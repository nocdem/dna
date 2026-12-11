/**
 * @file nodus_witness_ss_wire.c
 * @brief State sync: witness-side wiring of the statesync reactor and the
 *        pinned joiner's attempt. Contract: nodus_witness_ss_wire.h.
 */

#include "witness/nodus_witness_ss_wire.h"
#include "witness/nodus_witness_ss_app.h"
#include "witness/nodus_witness_p2p.h"

#include "crypto/utils/qgp_log.h"
#include "dnac/dnac.h"

#include <sqlite3.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define LOG_TAG "W_SS_WIRE"

/* ── the pure decision ────────────────────────────────────────────────── */

nss_join_action_t nodus_ss_wire_decide(const nss_join_in_t *in) {
    if (!in) return NSS_JOIN_TODAY;
    if (!in->active) {
        if (!in->setting_join || !in->reactor_registered || in->tried ||
            !in->store_empty)
            return NSS_JOIN_TODAY;
        return NSS_JOIN_START;
    }
    if (in->syncing) return NSS_JOIN_WAIT;
    if (in->outcome == 1 && in->finish_ok) return NSS_JOIN_RESTORED;
    return NSS_JOIN_FALLBACK;      /* failed, no outcome, or finish refused */
}

/* ── the rows ─────────────────────────────────────────────────────────── */

/* The light-block transport (AD-5) does not exist yet: the provider rows say
 * so, and the syncer rejects the snapshot at its AppHash step. */
static int row_app_hash(void *c, uint64_t h, uint8_t o[CMT_TMHASH_SIZE],
                        size_t *l) {
    (void)c; (void)h; (void)o; *l = 0;
    return CMT_REJECT;
}
static int row_state(void *c, uint64_t h, void **hd, uint64_t *v) {
    (void)c; (void)h; (void)hd; (void)v;
    return CMT_REJECT;
}
static int row_commit(void *c, uint64_t h, void **hd) {
    (void)c; (void)h; (void)hd;
    return CMT_REJECT;
}
static void row_release(void *c, void *hd) { (void)c; (void)hd; }

static int row_mono(void *ctx, int64_t *out) {
    struct timespec ts;
    (void)ctx;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return CMT_FAULT;
    *out = (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
    return CMT_OK;
}

/* the restore database cannot be opened until the transport exists */
static int open_restore_unavailable(void *ud, uint64_t S, nodus_witness_t **R) {
    (void)ud; (void)S; (void)R;
    return -1;
}
static void close_restore_unavailable(void *ud, nodus_witness_t *R) {
    (void)ud; (void)R;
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
    ac.open_restore = open_restore_unavailable;
    ac.close_restore = close_restore_unavailable;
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

void nodus_ss_wire_free(nodus_witness_t *w) {
    if (!w || !w->ss_app) return;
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
    return in;
}

int nodus_ss_wire_try_begin(nodus_witness_t *w) {
    if (!w) return 0;
    nss_join_in_t in = join_in(w);
    if (nodus_ss_wire_decide(&in) != NSS_JOIN_START) return 0;
    w->v2_join.ss_tried = true;
    if (nodus_witness_p2p_ss_start_sync(w->p2p) != CMT_OK) {
        QGP_LOG_WARN(LOG_TAG, "the state sync could not be started: joining "
                     "by block sync from genesis as without state sync");
        return 0;
    }
    w->v2_join.ss_active = true;
    QGP_LOG_INFO(LOG_TAG, "state sync attempt started before the genesis "
                 "adoption (state_sync_join)");
    return 1;
}

int nodus_ss_wire_poll(nodus_witness_t *w) {
    if (!w || !w->v2_join.ss_active) return 0;
    int64_t dl;
    (void)nodus_witness_p2p_ss_tick(w->p2p, &dl);
    nss_join_in_t in = join_in(w);
    if (nodus_ss_wire_decide(&in) == NSS_JOIN_WAIT) return 1;

    /* the attempt ended: read its outcome */
    cmt_ss_result_t r;
    memset(&r, 0, sizeof(r));
    if (nodus_witness_p2p_ss_take_result(w->p2p, &r) == CMT_OK) {
        in.outcome = r.status == CMT_SS_SYNC_DONE ? 1 : 2;
        /* The hand-off needs the light-block rows (AD-5), which answer
         * "unavailable": a DONE outcome cannot occur today. If it ever does,
         * it is not adopted here (the restore database is never opened by
         * this wiring) and the join falls back. */
        in.finish_ok = false;
        QGP_LOG_WARN(LOG_TAG, "state sync ended (%s): falling back to block "
                     "sync from genesis",
                     r.detail ? r.detail : "no reason given");
        nodus_witness_p2p_ss_release_result(w->p2p, &r);
    } else {
        in.outcome = 0;
        QGP_LOG_WARN(LOG_TAG, "state sync ended without an outcome: falling "
                     "back to block sync from genesis");
    }
    w->v2_join.ss_active = false;
    /* nodus_ss_wire_decide of this state is NSS_JOIN_FALLBACK (outcome
     * failed / none, finish refused; test_ss_wire pins the table): the
     * caller adopts exactly as without state sync */
    return 0;
}
