/**
 * @file nodus_witness_ss_wire.c
 * @brief State sync: witness-side wiring of the statesync reactor and the
 *        pinned joiner's attempt. Contract: nodus_witness_ss_wire.h.
 */

#include "witness/nodus_witness_ss_wire.h"
#include "witness/nodus_witness_ss_app.h"
#include "witness/nodus_witness_ss_jrun.h"
#include "witness/nodus_witness_p2p.h"
#include "witness/nodus_witness_v2_gen.h"
#include "witness/nodus_witness_v2_join.h"

#include "storage/nodus_fs.h"   /* nodus_fs_fsync */
#include "crypto/utils/qgp_log.h"
#include "dnac/dnac.h"

#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define LOG_TAG "W_SS_WIRE"

/* ── the files of a stopped join ──────────────────────────────────────── */

static void rec_path(const nodus_witness_t *w, const char *name, char *out,
                     size_t cap)
{
    snprintf(out, cap, "%s/%s", w->data_path, name);
}

static bool lock_present(const nodus_witness_t *w)
{
    char p[640];
    struct stat st;
    rec_path(w, NSS_WIRE_LOCK_FILE, p, sizeof(p));
    return stat(p, &st) == 0;
}

static void hex_of(const uint8_t *b, size_t n, char *out)
{
    for (size_t i = 0; i < n; i++) snprintf(out + i * 2, 3, "%02x", b[i]);
}

/* A durable record: written, flushed, closed. Failure is logged (the join is
 * stopped either way). */
static void write_record(const nodus_witness_t *w, const char *name,
                         const char *what, const nss_r1_result_t *t)
{
    char p[640];
    char h1[CMT_TMHASH_SIZE * 2 + 1], h2[CMT_TMHASH_SIZE * 2 + 1];
    FILE *f;

    rec_path(w, name, p, sizeof(p));
    f = fopen(p, "w");
    if (!f) {
        QGP_LOG_ERROR(LOG_TAG, "the %s record %s could not be written", what, p);
        return;
    }
    hex_of(t->primary_hash, CMT_TMHASH_SIZE, h1);
    hex_of(t->conflict_hash, CMT_TMHASH_SIZE, h2);
    fprintf(f, "state sync %s\nheight=%lld\nwitness_peer=%zu\n"
            "walk_hash=%s\nwitness_hash=%s\nrequests=%llu\n", what,
            (long long)t->height, t->peer, h1, h2,
            (unsigned long long)t->requests);
    if (fflush(f) != 0 || nodus_fs_fsync(fileno(f)) != 0)
        QGP_LOG_ERROR(LOG_TAG, "the %s record %s was not flushed", what, p);
    fclose(f);
}

/* ── the pure decision ────────────────────────────────────────────────── */

nss_join_action_t nodus_ss_wire_decide(const nss_join_in_t *in) {
    if (!in) return NSS_JOIN_TODAY;
    if (!in->active) {
        if (!in->setting_join || !in->reactor_registered || in->tried ||
            !in->store_empty)
            return NSS_JOIN_TODAY;
        /* an attack lock refuses the attempt, and every adoption with it
         * (plan 4.4 item 3, K25-10); a manual root is the way out and is
         * decided by the caller (`locked` is false then) */
        if (in->locked) return NSS_JOIN_REFUSE;
        return NSS_JOIN_START;
    }
    if (in->syncing) return NSS_JOIN_WAIT;
    if (in->outcome == 1 && in->finish_ok) return NSS_JOIN_RESTORED;
    return NSS_JOIN_FALLBACK;      /* failed, no outcome, or finish refused */
}

/* ── the provider rows (the run answers; PENDING until it has) ─────────── */

static nss_jrun_t *run_of(void *ctx)
{
    nodus_witness_t *w = nodus_ss_app_host_ud((const nodus_ss_app_t *)ctx);
    return w ? (nss_jrun_t *)w->v2_join.ss_run : NULL;
}

static int row_app_hash(void *c, uint64_t h, uint8_t o[CMT_TMHASH_SIZE],
                        size_t *l) {
    nss_jrun_t *r = run_of(c);
    *l = 0;
    return r ? nss_jrun_row_app_hash(r, h, o, l) : CMT_REJECT;
}
static int row_state(void *c, uint64_t h, void **hd, uint64_t *v) {
    nss_jrun_t *r = run_of(c);
    return r ? nss_jrun_row_state(r, h, hd, v) : CMT_REJECT;
}
static int row_commit(void *c, uint64_t h, void **hd) {
    nss_jrun_t *r = run_of(c);
    return r ? nss_jrun_row_commit(r, h, hd) : CMT_REJECT;
}
static void row_release(void *c, void *hd) { (void)c; nss_jrun_row_release(hd); }

static int row_mono(void *ctx, int64_t *out) {
    struct timespec ts;
    (void)ctx;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return CMT_FAULT;
    *out = (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
    return CMT_OK;
}

/* the restore database of the attempt (the run creates it in its own scratch
 * directory; a node with no attempt running has none to give) */
static int open_restore(void *ud, uint64_t S, nodus_witness_t **R) {
    nodus_witness_t *w = ud;
    nss_jrun_t *r = w ? (nss_jrun_t *)w->v2_join.ss_run : NULL;
    return r ? nss_jrun_open_restore(r, S, R) : -1;
}
static void close_restore(void *ud, nodus_witness_t *R) {
    nodus_witness_t *w = ud;
    nss_jrun_close_restore(w ? (nss_jrun_t *)w->v2_join.ss_run : NULL, R);
}

/* ── bind ─────────────────────────────────────────────────────────────── */

int nodus_ss_wire_bind(nodus_witness_t *w) {
    if (!w || !w->p2p || !nodus_witness_p2p_ss_enabled(w->p2p) || w->ss_app)
        return 0;
    char dir[640];
    const char *snap_dir = NULL;
    if (w->config.state_sync_serve && w->db) {
        const char *p = sqlite3_db_filename(w->db, "main");
        const char *slash = p ? strrchr(p, '/') : NULL;
        if (slash &&
            snprintf(dir, sizeof(dir), "%.*s/snapshots", (int)(slash - p), p)
                < (int)sizeof(dir))
            snap_dir = dir;
    }
    nodus_ss_app_cfg_t ac;
    memset(&ac, 0, sizeof(ac));
    ac.epoch_length = (uint64_t)DNAC_EPOCH_LENGTH;
    ac.local_height = 0;
    ac.max_chunks = CMT_SS_DEFAULT_MAX_SNAPSHOT_CHUNKS;
    ac.max_chunk_bytes = NSS_CHUNK_SIZE_DEFAULT;
    ac.evidence_window_n = DNAC_HF10_MAX_AGE_BLOCKS;
    /* No catalog column is PENDING (every bound is its writer's), so the
     * decoder's host cap stays 0: a PENDING column, were one ever added
     * without a bound, would be refused */
    ac.limits.max_stream_bytes = 1ULL << 36;
    ac.limits.max_rows_per_table = 1ULL << 26;
    ac.limits.pending_len_cap = 0;
    ac.limits.max_evidence_len = 1u << 20;
    ac.max_restore_attempts = 3;
    ac.max_download_bytes = 1ULL << 35;
    ac.snapshot_dir = snap_dir;
    ac.host_ud = w;
    ac.open_restore = open_restore;
    ac.close_restore = close_restore;
    w->ss_app = (struct nodus_ss_app *)nodus_ss_app_new(&ac);
    if (!w->ss_app) return -1;

    cmt_ss_config_t cc;
    cmt_ss_config_default(&cc);
    cc.reject_advertisers_of_invalid = true;          /* DV-16 */
    cmt_ss_host_t rows;
    memset(&rows, 0, sizeof(rows));
    nodus_ss_app_fill_host((nodus_ss_app_t *)w->ss_app, &rows);
    rows.app_hash = row_app_hash;
    rows.state = row_state;
    rows.commit = row_commit;
    rows.release_handle = row_release;
    rows.mono = row_mono;
    int rc = nodus_witness_p2p_ss_bind(w->p2p, &cc, &rows);
    if (rc != CMT_OK) {
        QGP_LOG_ERROR(LOG_TAG, "the state sync reactor could not be bound "
                      "(rc %d): this node serves / joins no state sync", rc);
        nodus_ss_app_free((nodus_ss_app_t *)w->ss_app);
        w->ss_app = NULL;
        return -1;
    }
    QGP_LOG_INFO(LOG_TAG, "state sync reactor bound (serve=%d join=%d, "
                 "snapshots dir %s)", (int)w->config.state_sync_serve,
                 (int)w->config.state_sync_join, snap_dir ? snap_dir : "none");
    return 0;
}

/* ── the loop's side of one attempt ───────────────────────────────────── */

enum { LP_START = 0, LP_SYNCING, LP_FINISHING };

typedef struct {
    int               phase;
    cmt_ss_result_t   res;           /* the syncer's outcome (handles)      */
    bool              have_res;
    int64_t           t0_ms;         /* the sync started (monotonic)        */
    unsigned          budget_ms;     /* no restore began by then: fall back */
    int64_t           t_begin_ms;    /* the attempt began (monotonic)       */
    unsigned          walk_budget_ms; /* the root phase may take this long  */
} ss_loop_t;

static int64_t mono_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000 + (int64_t)ts.tv_nsec / 1000000;
}

/* End the run: stop the worker, release the syncer's outcome, free. The
 * restore database directory is cleared (a database that was adopted has
 * been renamed out of it already). */
static void run_end(nodus_witness_t *w) {
    nss_jrun_t *r = (nss_jrun_t *)w->v2_join.ss_run;
    ss_loop_t *lp;
    if (!r) return;
    lp = (ss_loop_t *)nss_jrun_user(r);
    /* at witness close the host is already gone (`nodus_witness_close` frees
     * it before this runs): nothing to cancel then, and the handles of the
     * syncer's outcome are released directly */
    if (w->p2p) nodus_witness_p2p_ss_cancel(w->p2p);
    w->v2_join.ss_run = NULL;                 /* the rows see no run now    */
    nss_jrun_discard(r);
    nss_jrun_free(r);                         /* joins the worker           */
    if (lp) {
        if (lp->have_res) {
            if (w->p2p) {
                nodus_witness_p2p_ss_release_result(w->p2p, &lp->res);
            } else {
                nss_jrun_row_release(lp->res.state);
                nss_jrun_row_release(lp->res.commit);
            }
        }
        free(lp);
    }
    w->v2_join.ss_active = false;
}

/* The attempt ended without a restore: today's adoption follows (the kept
 * derivation is the unchanged second half). */
static int run_fallback(nodus_witness_t *w, const char *why) {
    QGP_LOG_WARN(LOG_TAG, "state sync ended (%s): falling back to block sync "
                 "from genesis", why);
    run_end(w);
    return 0;
}

/* The join stops: an attack lock or an unresolved conflict (plan 4.4 items
 * 3 and 4). Nothing is adopted; the derivation and the bundle are dropped. */
static int run_stop_terminal(nodus_witness_t *w) {
    nss_jrun_t *r = (nss_jrun_t *)w->v2_join.ss_run;
    nss_r1_result_t t;
    bool manual = false;

    memset(&t, 0, sizeof(t));
    nss_jrun_terminal(r, &t, &manual);
    if (t.code == NSS_R1_ATTACK) {
        QGP_LOG_ERROR(LOG_TAG, "STATE SYNC ATTACK: two chains verify from the "
                      "pinned genesis and differ at height %lld (witness peer "
                      "%zu). The join stops and is LOCKED; wipe the data "
                      "directory's %s or give a manual root "
                      "(state_sync_trust_height / _hash) to join again",
                      (long long)t.height, t.peer, NSS_WIRE_LOCK_FILE);
        if (!manual) write_record(w, NSS_WIRE_LOCK_FILE, "attack lock", &t);
    } else {
        QGP_LOG_ERROR(LOG_TAG, "STATE SYNC UNRESOLVED CONFLICT: a witness "
                      "holds another header at height %lld and could not be "
                      "examined within the bounded attempts. Nothing is "
                      "adopted and nothing is locked; restart to try again, "
                      "or give a manual root (state_sync_trust_height / "
                      "_hash)", (long long)t.height);
        write_record(w, NSS_WIRE_UNRESOLVED_FILE, "unresolved conflict", &t);
    }
    run_end(w);
    nodus_witness_v2_join_derived_release(w);
    nodus_witness_v2_join_halt(w);
    return 2;
}

void nodus_ss_wire_free(nodus_witness_t *w) {
    if (!w) return;
    if (w->v2_join.ss_run) run_end(w);
    if (!w->ss_app) return;
    nodus_ss_app_free((nodus_ss_app_t *)w->ss_app);
    w->ss_app = NULL;
}

/* ── join ─────────────────────────────────────────────────────────────── */

static nss_join_in_t join_in(nodus_witness_t *w) {
    nss_join_in_t in;
    memset(&in, 0, sizeof(in));
    in.setting_join = w->config.state_sync_join;
    in.reactor_registered = w->p2p && nodus_witness_p2p_ss_bound(w->p2p);
    in.tried = w->v2_join.ss_tried;
    in.store_empty = true;       /* a bundle-derived genesis database: no block */
    in.active = w->v2_join.ss_active;
    in.syncing = in.active && nodus_witness_p2p_ss_syncing(w->p2p);
    in.locked = w->config.state_sync_trust_height == 0 && lock_present(w);
    return in;
}

int nodus_ss_wire_try_begin(nodus_witness_t *w) {
    nodus_v2_join_derived_t *d = NULL;
    nss_jrun_t *r;
    ss_loop_t *lp;

    if (!w) return 0;
    nss_join_in_t in = join_in(w);
    nss_join_action_t act = nodus_ss_wire_decide(&in);
    if (act == NSS_JOIN_REFUSE) {
        w->v2_join.ss_tried = true;
        QGP_LOG_ERROR(LOG_TAG, "this node is LOCKED by an earlier state sync "
                      "attack (%s in the data directory): it will not join. "
                      "Wipe that file, or give a manual root "
                      "(state_sync_trust_height / _hash)",
                      NSS_WIRE_LOCK_FILE);
        nodus_witness_v2_join_halt(w);
        return 2;
    }
    if (act != NSS_JOIN_START) return 0;
    /* the genesis-only database is derived and verified FIRST: the attempt
     * needs its genesis document, and it is the fallback's database. A
     * bundle that does not re-derive burns no attempt (today's adoption
     * rejects its source and the next complete bundle comes back here). */
    if (nodus_witness_v2_join_derive(w, &d) != 0) {
        QGP_LOG_WARN(LOG_TAG, "%s", "the bundle did not re-derive: no state "
                     "sync attempt (today's adoption handles it)");
        return 0;
    }
    w->v2_join.ss_tried = true;           /* one attempt per process */
    lp = calloc(1, sizeof(*lp));
    r = lp ? nss_jrun_start(w, d) : NULL;
    if (!r) {
        free(lp);
        QGP_LOG_WARN(LOG_TAG, "%s", "the state sync attempt could not be "
                     "started: joining by block sync from genesis as "
                     "without state sync");
        return 0;                  /* join_adopt installs the kept derivation */
    }
    {
        nss_jrun_params_t prm;
        nss_jrun_params_get(&prm);
        lp->t_begin_ms = mono_ms();
        lp->walk_budget_ms = prm.walk_budget_ms;
    }
    nss_jrun_set_user(r, lp);
    w->v2_join.ss_run = (struct nss_jrun *)r;
    w->v2_join.ss_active = true;
    QGP_LOG_INFO(LOG_TAG, "%s", "state sync attempt started before the "
                 "genesis adoption (state_sync_join): the root first");
    return 1;
}

int nodus_ss_wire_poll(nodus_witness_t *w) {
    nss_jrun_t *r;
    ss_loop_t *lp;
    int st;

    if (!w || !w->v2_join.ss_active) return 0;
    r = (nss_jrun_t *)w->v2_join.ss_run;
    if (!r) { w->v2_join.ss_active = false; return 0; }
    lp = (ss_loop_t *)nss_jrun_user(r);
    nss_jrun_pump(r);
    st = nss_jrun_state(r);
    if (st == NSS_JR_TERMINAL) return run_stop_terminal(w);
    if (st == NSS_JR_FAILED) return run_fallback(w, "no usable root");
    if (st != NSS_JR_READY) {                               /* the root walk */
        /* a bound that does not come from a peer: whatever the peers
         * advertise, the root phase ends after the budget (PROPOSAL) */
        if ((uint64_t)(mono_ms() - lp->t_begin_ms) > (uint64_t)lp->walk_budget_ms)
            return run_fallback(w, "the root phase took too long");
        return 1;
    }

    switch (lp->phase) {
    case LP_START:
        {
            nss_jrun_params_t prm;
            nss_jrun_params_get(&prm);
            lp->budget_ms = prm.discovery_budget_ms;
        }
        if (nodus_witness_p2p_ss_start_sync(w->p2p) != CMT_OK)
            return run_fallback(w, "the sync could not be started");
        lp->t0_ms = mono_ms();
        lp->phase = LP_SYNCING;
        return 1;
    case LP_SYNCING: {
        int64_t dl;
        nodus_ss_app_result_t ar;
        unsigned attempts = 0;

        (void)nodus_witness_p2p_ss_tick(w->p2p, &dl);
        if (nodus_witness_p2p_ss_syncing(w->p2p)) {
            /* the reference's sync waits for a snapshot without end; a join
             * must not: when no snapshot was taken for a restore within the
             * budget, today's adoption takes over. Once a restore began the
             * adapter's failed-work bound and the chunk timeouts govern. */
            nodus_ss_app_work((const nodus_ss_app_t *)w->ss_app, &attempts,
                              NULL);
            if (attempts == 0 && (uint64_t)(mono_ms() - lp->t0_ms) >
                                     (uint64_t)lp->budget_ms)
                return run_fallback(w, "no snapshot was offered in time");
            return 1;
        }
        /* the sync ended: its outcome */
        if (nodus_witness_p2p_ss_take_result(w->p2p, &lp->res) != CMT_OK)
            return run_fallback(w, "no outcome");
        lp->have_res = true;
        if (lp->res.status != CMT_SS_SYNC_DONE)
            return run_fallback(w, lp->res.detail ? lp->res.detail
                                                  : "no reason given");
        if (nodus_ss_app_take_result((nodus_ss_app_t *)w->ss_app, &ar) != 0)
            return run_fallback(w, "the adapter holds no restore");
        if (nss_jrun_finish_start(r, &ar, lp->res.state, lp->res.commit) != 0) {
            nss_jrun_close_restore(r, ar.R);
            return run_fallback(w, "the finish could not be started");
        }
        lp->phase = LP_FINISHING;
        QGP_LOG_INFO(LOG_TAG, "%s", "the restore verified (the composed root "
                     "equals the light-verified AppHash): backfilling the "
                     "evidence window and writing the durable unit");
        return 1;
    }
    case LP_FINISHING: {
        const char *path = NULL;
        int fs = nss_jrun_finish_state(r, &path);
        int ir;

        if (fs < 0) return 1;
        if (fs == 0) return run_fallback(w, "the finish failed");
        ir = nodus_witness_v2_join_install_restored(w, path);
        if (ir == 0) {
            QGP_LOG_INFO(LOG_TAG, "%s", "the restored database is adopted: "
                         "block sync continues at the snapshot height + 1");
            run_end(w);
            return 2;
        }
        if (ir == -2) {                  /* installed; local fault, halted */
            run_end(w);
            return 2;
        }
        return run_fallback(w, "the restored database could not be "
                            "installed");
    }
    }
    return 1;
}
