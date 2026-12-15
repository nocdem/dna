/**
 * @file nodus_witness_ss_worker.c
 * @brief State sync SS-1: snapshot producer trigger, worker thread and the
 *        evidence host. Contract: nodus_witness_ss_worker.h; plan
 *        docs/plans/approved/2026-12-10-statesync.md §5.1 items 3, 4, 6, 7.
 */

#include "witness/nodus_witness_ss_worker.h"
#include "witness/nodus_witness_ss_producer.h"
#include "witness/nodus_witness_cmt_store.h"
#include "witness/nodus_witness_runtime.h"
#include "witness/nodus_witness_v2_epoch.h"
#include "witness/nodus_witness_v2_produce.h"
#include "witness/nodus_witness_v2_storage.h"

#include "crypto/utils/qgp_log.h"
#include "dnac/cmt_evidence.h"
#include "dnac/cmt_pb.h"
#include "dnac/cmt_validator_set.h"
#include "dnac/dnac.h"

#include <inttypes.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>

#define LOG_TAG "W_SS_WORKER"

/* the largest bare evidence message the host marshals: two votes carry two
 * ML-DSA-87 signatures (4 627 bytes each) plus the vote bodies */
#define EV_MARSHAL_CAP (1u << 16)

const char *nsw_result_name(int r) {
    switch (r) {
    case NSW_SUBMITTED: return "submitted";
    case NSW_OFF: return "off";
    case NSW_NOT_DUE: return "not_due";
    case NSW_GENERATION: return "generation";
    case NSW_BUSY: return "busy";
    case NSW_NOT_PINNED: return "not_pinned";
    case NSW_LOCAL: return "local";
    default: return "?";
    }
}

bool nodus_ss_schedule_due(uint64_t S, uint64_t E, unsigned interval) {
    if (interval == 0 || E == 0 || S == 0) return false;
    if (S % E != 0 || S < 3 * E) return false;
    return ((S / E) % (uint64_t)interval) == 0;
}

/* ══ the evidence host (plan §5.1 item 6, AD-7) ═══════════════════════════ */

enum { EV_UNKNOWN = 0, EV_DUPVOTE = 1, EV_ATTACK = 2 };

typedef struct {
    uint8_t  hash[NSS_HASH_LEN];
    int64_t  height;
    int      kind;
    uint8_t *body;               /* the marshalled bare evidence, kind 1  */
    size_t   len;
} evitem_t;

struct nodus_ss_evhost {
    sqlite3  *db;                /* the pinned connection (borrowed)      */
    evitem_t *it;                /* sorted by hash, committed rows        */
    size_t    n;
};

static int evitem_cmp(const void *a, const void *b) {
    return memcmp(((const evitem_t *)a)->hash, ((const evitem_t *)b)->hash,
                  NSS_HASH_LEN);
}

static evitem_t *evhost_find(nodus_ss_evhost_t *h, const uint8_t hash[64]) {
    evitem_t key;
    memcpy(key.hash, hash, NSS_HASH_LEN);
    return bsearch(&key, h->it, h->n, sizeof(*h->it), evitem_cmp);
}

/* the block decode storage of one scan (the handshaker's allocation) */
typedef struct {
    nodus_cmt_block_decode_t dec;
    cmt_pb_arena_t           arena;
    uint8_t                 *buf;
    size_t                   buf_cap;
} scan_store_t;

static void scan_store_free(scan_store_t *s) {
    free(s->dec.txs);
    free(s->dec.pb_evidence);
    free(s->dec.evidence);
    free(s->dec.pb_sigs);
    free(s->dec.sigs);
    free(s->arena.buf);
    free(s->buf);
    memset(s, 0, sizeof(*s));
}

static int scan_store_alloc(scan_store_t *s,
                            const nodus_cmt_host_limits_t *lim) {
    memset(s, 0, sizeof(*s));
    const size_t ne = lim->max_evidence ? lim->max_evidence : 1;
    s->dec.txs = calloc(lim->max_txs, sizeof(cmt_pb_bytes_t));
    s->dec.txs_cap = lim->max_txs;
    s->dec.pb_evidence = calloc(ne, sizeof(cmt_pb_evidence_t));
    s->dec.pb_evidence_cap = lim->max_evidence;
    s->dec.evidence = calloc(ne, sizeof(cmt_pb_evidence_t));
    s->dec.evidence_cap = lim->max_evidence;
    s->dec.pb_sigs = calloc(CMT_VALSET_MAX, sizeof(cmt_commit_sig_t));
    s->dec.pb_sigs_cap = CMT_VALSET_MAX;
    s->dec.sigs = calloc(CMT_VALSET_MAX, sizeof(cmt_commit_sig_t));
    s->dec.sigs_cap = CMT_VALSET_MAX;
    s->arena.buf = malloc(lim->tx_arena_cap);
    s->arena.cap = lim->tx_arena_cap;
    s->dec.arena = &s->arena;
    s->buf = malloc(lim->tx_arena_cap);
    s->buf_cap = lim->tx_arena_cap;
    if (!s->dec.txs || !s->dec.pb_evidence || !s->dec.evidence ||
        !s->dec.pb_sigs || !s->dec.sigs || !s->arena.buf || !s->buf) {
        scan_store_free(s);
        return -1;
    }
    return 0;
}

/* one block's evidence list against the committed set */
static int scan_block_evidence(nodus_ss_evhost_t *h, const cmt_block_t *b,
                               size_t *remaining) {
    for (size_t k = 0; k < b->evidence.evidence_len; k++) {
        const cmt_pb_evidence_t *ev = &b->evidence.evidence[k];
        uint8_t hash[CMT_TMHASH_SIZE];
        if (cmt_evidence_item_hash(ev, hash) != CMT_OK) continue;
        evitem_t *it = evhost_find(h, hash);
        if (!it || it->kind != EV_UNKNOWN) continue;
        if (ev->has_duplicate_vote_evidence) {
            uint8_t *m = malloc(EV_MARSHAL_CAP);
            size_t ml = 0;
            if (!m) return -1;
            if (cmt_pb_evidence_marshal(ev, m, EV_MARSHAL_CAP, &ml) != CMT_OK ||
                ml == 0) {
                free(m);
                QGP_LOG_ERROR(LOG_TAG, "a committed duplicate-vote item "
                              "could not be marshalled");
                return -1;
            }
            it->body = m;
            it->len = ml;
            it->kind = EV_DUPVOTE;
        } else {
            it->kind = EV_ATTACK;       /* light-client-attack: not shipped */
        }
        if (*remaining) (*remaining)--;
    }
    return 0;
}

nodus_ss_evhost_t *nodus_ss_evhost_new(sqlite3 *db, uint64_t S,
                                       int64_t min_evidence_height,
                                       const nodus_cmt_host_limits_t *limits) {
    if (!db || !limits || limits->max_txs == 0 || limits->tx_arena_cap == 0)
        return NULL;
    nodus_ss_evhost_t *h = calloc(1, sizeof(*h));
    if (!h) return NULL;
    h->db = db;

    /* the committed set of the window, sorted by hash */
    sqlite3_stmt *st = NULL;
    size_t cap = 0;
    int64_t lo = 0;
    if (sqlite3_prepare_v2(db, "SELECT hash, height FROM v2_evidence_committed "
                               "WHERE height >= ?1 ORDER BY hash ASC", -1, &st,
                           NULL) != SQLITE_OK) goto fail;
    sqlite3_bind_int64(st, 1, min_evidence_height);
    int rc;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        if (sqlite3_column_bytes(st, 0) != NSS_HASH_LEN) goto fail;
        if (h->n == cap) {
            size_t nc = cap ? cap * 2 : 16;
            evitem_t *g = realloc(h->it, nc * sizeof(*g));
            if (!g) goto fail;
            h->it = g; cap = nc;
        }
        evitem_t *it = &h->it[h->n++];
        memset(it, 0, sizeof(*it));
        memcpy(it->hash, sqlite3_column_blob(st, 0), NSS_HASH_LEN);
        it->height = sqlite3_column_int64(st, 1);
        if (h->n == 1 || it->height < lo) lo = it->height;
    }
    if (rc != SQLITE_DONE) goto fail;
    sqlite3_finalize(st); st = NULL;
    if (h->n == 0) return h;

    /* one scan of the block store: the item committed in block b has the
     * evidence height <= b - 1, so the first block that can hold a window
     * item is (lowest evidence height + 1) */
    {
        nodus_cmt_store_t store;
        scan_store_t ss;
        memset(&store, 0, sizeof(store));
        if (nodus_cmt_store_init(&store, db, false) != CMT_OK) goto fail;
        if (scan_store_alloc(&ss, limits) != 0) {
            nodus_cmt_store_release(&store);
            goto fail;
        }
        size_t remaining = h->n;
        int bad = 0;
        const int64_t first = lo + 1 > 1 ? lo + 1 : 1;
        for (int64_t b = first; b <= (int64_t)S && remaining && !bad; b++) {
            cmt_block_t *blk = calloc(1, sizeof(*blk));
            bool found = false;
            if (!blk) { bad = 1; break; }
            int lr = nodus_cmt_bs_load_block(&store, b, ss.buf, ss.buf_cap,
                                             &ss.dec, blk, &found);
            if (lr != CMT_OK) {
                /* An unreadable block resolves nothing; it is NOT an abort:
                 * every committed hash still has to be explained by some
                 * block or by the body cache, else evhost_body answers
                 * "unavailable" for it and the snapshot is not produced
                 * (fail closed per item, never a silent hole). */
                QGP_LOG_WARN(LOG_TAG, "block %" PRId64 " could not be read "
                             "(rc %d): its evidence, if any, is not "
                             "resolved from it", b, lr);
            } else if (found && scan_block_evidence(h, blk, &remaining) != 0) {
                bad = 1;
            }
            free(blk);
        }
        scan_store_free(&ss);
        nodus_cmt_store_release(&store);
        if (bad) goto fail;
    }
    return h;
fail:
    if (st) sqlite3_finalize(st);
    nodus_ss_evhost_free(h);
    return NULL;
}

void nodus_ss_evhost_free(nodus_ss_evhost_t *h) {
    if (!h) return;
    for (size_t i = 0; i < h->n; i++) free(h->it[i].body);
    free(h->it);
    free(h);
}

/* nss_enc_host_t.evidence_body: 1 body, 0 not a duplicate-vote item,
 * -1 unavailable */
static int evhost_body(void *ud, const uint8_t hash[NSS_HASH_LEN],
                       int64_t height, uint8_t **body, size_t *len) {
    nodus_ss_evhost_t *h = ud;
    (void)height;
    evitem_t *it = evhost_find(h, hash);
    if (it && it->kind == EV_ATTACK) return 0;
    if (it && it->kind == EV_DUPVOTE) {
        uint8_t *c = malloc(it->len);
        if (!c) return -1;
        memcpy(c, it->body, it->len);
        *body = c;
        *len = it->len;
        return 1;
    }
    /* not in any block of the pinned store: the restored node's cache holds
     * the verified bodies of items committed at or below its restore height */
    sqlite3_stmt *st = NULL;
    int ret = -1;
    if (sqlite3_prepare_v2(h->db, "SELECT bytes FROM v2_evidence_body_cache "
                                  "WHERE hash = ?1", -1, &st, NULL)
        == SQLITE_OK) {
        sqlite3_bind_blob(st, 1, hash, NSS_HASH_LEN, SQLITE_STATIC);
        if (sqlite3_step(st) == SQLITE_ROW) {
            int n = sqlite3_column_bytes(st, 0);
            uint8_t *c = n > 0 ? malloc((size_t)n) : NULL;
            if (c) {
                memcpy(c, sqlite3_column_blob(st, 0), (size_t)n);
                *body = c;
                *len = (size_t)n;
                ret = 1;
            }
        }
        sqlite3_finalize(st);
    }
    if (ret < 0)
        QGP_LOG_ERROR(LOG_TAG, "the body of a committed evidence item is in "
                      "no block and no cache: the snapshot is not produced");
    return ret;
}

nss_enc_host_t nodus_ss_evhost_enc_host(nodus_ss_evhost_t *h) {
    nss_enc_host_t e = { h, evhost_body };
    return e;
}

/* ══ the worker ═══════════════════════════════════════════════════════════ */

struct nodus_ss_worker {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    pthread_t       th;
    int             th_started;
    int             stop;
    sqlite3        *job_db;          /* queued, not yet taken              */
    uint64_t        job_S;
    int             running;         /* the thread is inside a job         */
    unsigned        interval;
    unsigned        keep;
    size_t          chunk_size;
    char            db_path[600];
    char            dir[640];
    nodus_cmt_host_limits_t limits;
    unsigned        produced, failed, skipped_busy;
};

static void run_job(nodus_ss_worker_t *wk, sqlite3 *db, uint64_t S) {
    const uint64_t E = (uint64_t)DNAC_EPOCH_LENGTH;
    const int64_t N = DNAC_HF10_MAX_AGE_BLOCKS;
    nss_enc_params_t p = { 0 };
    int64_t lo = (int64_t)S - N;
    p.min_evidence_height = lo > 0 ? lo : 0;
    (void)E;
    int ok = 0;
    nodus_ss_evhost_t *eh = nodus_ss_evhost_new(db, S, p.min_evidence_height,
                                                &wk->limits);
    if (eh) {
        nss_enc_host_t host = nodus_ss_evhost_enc_host(eh);
        nodus_ss_snap_info_t info;
        memset(&info, 0, sizeof(info));
        ok = nodus_ss_produce_pinned(db, wk->dir, S, wk->chunk_size, &p,
                                     &host, &info) == 0;
        free(info.metadata);
        nodus_ss_evhost_free(eh);
    } else {
        QGP_LOG_ERROR(LOG_TAG, "snapshot %" PRIu64 ": the evidence window "
                      "could not be read", S);
    }
    sqlite3_exec(db, "COMMIT", NULL, NULL, NULL);   /* no-op once ended */
    sqlite3_close(db);
    if (ok) (void)nodus_ss_prune(wk->dir, wk->keep ? wk->keep : 1);
    pthread_mutex_lock(&wk->mu);
    if (ok) wk->produced++; else wk->failed++;
    pthread_mutex_unlock(&wk->mu);
    QGP_LOG_INFO(LOG_TAG, "snapshot %" PRIu64 " %s", S,
                 ok ? "produced" : "FAILED");
}

static void *worker_main(void *arg) {
    nodus_ss_worker_t *wk = arg;
    pthread_mutex_lock(&wk->mu);
    for (;;) {
        while (!wk->job_db && !wk->stop) pthread_cond_wait(&wk->cv, &wk->mu);
        if (!wk->job_db) break;                   /* stop, nothing queued */
        sqlite3 *db = wk->job_db;
        uint64_t S = wk->job_S;
        wk->job_db = NULL;
        wk->running = 1;
        pthread_mutex_unlock(&wk->mu);
        run_job(wk, db, S);
        pthread_mutex_lock(&wk->mu);
        wk->running = 0;
        pthread_cond_broadcast(&wk->cv);
    }
    pthread_mutex_unlock(&wk->mu);
    return NULL;
}

nodus_ss_worker_t *nodus_ss_worker_new_ex(const char *db_path,
                                          const char *snap_dir,
                                          unsigned interval, unsigned keep,
                                          size_t chunk_size,
                                          const nodus_cmt_host_limits_t *limits) {
    if (interval == 0 || !db_path || !snap_dir || !limits || chunk_size == 0)
        return NULL;
    nodus_ss_worker_t *wk = calloc(1, sizeof(*wk));
    if (!wk) return NULL;
    if (snprintf(wk->db_path, sizeof(wk->db_path), "%s", db_path) >=
            (int)sizeof(wk->db_path) ||
        snprintf(wk->dir, sizeof(wk->dir), "%s", snap_dir) >=
            (int)sizeof(wk->dir)) {
        free(wk);
        return NULL;
    }
    wk->interval = interval;
    wk->keep = keep ? keep : 1;
    wk->chunk_size = chunk_size;
    wk->limits = *limits;
    pthread_mutex_init(&wk->mu, NULL);
    pthread_cond_init(&wk->cv, NULL);
    if (pthread_create(&wk->th, NULL, worker_main, wk) != 0) {
        pthread_cond_destroy(&wk->cv);
        pthread_mutex_destroy(&wk->mu);
        free(wk);
        return NULL;
    }
    wk->th_started = 1;
    return wk;
}

nodus_ss_worker_t *nodus_ss_worker_new(nodus_witness_t *w,
                                       const nodus_cmt_host_limits_t *limits) {
    if (!w || !w->db || w->config.snapshot_interval_epochs == 0) return NULL;
    const char *p = sqlite3_db_filename(w->db, "main");
    if (!p || !*p) return NULL;
    char dir[640];
    const char *slash = strrchr(p, '/');
    if (slash) {
        if (snprintf(dir, sizeof(dir), "%.*s/snapshots", (int)(slash - p), p)
            >= (int)sizeof(dir)) return NULL;
    } else if (snprintf(dir, sizeof(dir), "snapshots") >= (int)sizeof(dir)) {
        return NULL;
    }
    return nodus_ss_worker_new_ex(p, dir, w->config.snapshot_interval_epochs,
                                  w->config.snapshot_keep,
                                  NSS_CHUNK_SIZE_DEFAULT, limits);
}

int nodus_ss_worker_submit_pinned(nodus_ss_worker_t *wk, sqlite3 *db,
                                  uint64_t S) {
    if (!wk || !db) return NSW_LOCAL;
    pthread_mutex_lock(&wk->mu);
    if (wk->job_db || wk->running || wk->stop) {
        wk->skipped_busy++;
        pthread_mutex_unlock(&wk->mu);
        return NSW_BUSY;
    }
    wk->job_db = db;
    wk->job_S = S;
    pthread_cond_broadcast(&wk->cv);
    pthread_mutex_unlock(&wk->mu);
    return NSW_SUBMITTED;
}

void nodus_ss_worker_wait_idle(nodus_ss_worker_t *wk) {
    if (!wk) return;
    pthread_mutex_lock(&wk->mu);
    while (wk->job_db || wk->running) pthread_cond_wait(&wk->cv, &wk->mu);
    pthread_mutex_unlock(&wk->mu);
}

void nodus_ss_worker_counts(nodus_ss_worker_t *wk, unsigned *produced,
                            unsigned *failed, unsigned *skipped_busy) {
    if (!wk) return;
    pthread_mutex_lock(&wk->mu);
    if (produced) *produced = wk->produced;
    if (failed) *failed = wk->failed;
    if (skipped_busy) *skipped_busy = wk->skipped_busy;
    pthread_mutex_unlock(&wk->mu);
}

void nodus_ss_worker_free(nodus_ss_worker_t *wk) {
    if (!wk) return;
    pthread_mutex_lock(&wk->mu);
    wk->stop = 1;
    pthread_cond_broadcast(&wk->cv);
    pthread_mutex_unlock(&wk->mu);
    if (wk->th_started) pthread_join(wk->th, NULL);
    if (wk->job_db) {                        /* queued but never taken */
        sqlite3_exec(wk->job_db, "COMMIT", NULL, NULL, NULL);
        sqlite3_close(wk->job_db);
    }
    pthread_cond_destroy(&wk->cv);
    pthread_mutex_destroy(&wk->mu);
    free(wk);
}

/* ══ the block-saved entry (loop thread) ══════════════════════════════════ */

/* read one integer; -1 on any failure */
static int q_i64(sqlite3 *db, const char *sql, int64_t *out) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return -1;
    int rc = sqlite3_step(st) == SQLITE_ROW ? 0 : -1;
    if (rc == 0) *out = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    return rc;
}

int nodus_ss_worker_after_block(nodus_witness_t *w) {
    if (!w || !w->ss_worker || !w->db) return NSW_OFF;
    nodus_ss_worker_t *wk = w->ss_worker;
    const uint64_t E = (uint64_t)DNAC_EPOCH_LENGTH;
    uint64_t S = 0;
    if (nodus_witness_v2_tip_height(w, &S) != 0) return NSW_LOCAL;
    if (!nodus_ss_schedule_due(S, E, wk->interval)) return NSW_NOT_DUE;

    uint32_t gen = 0;
    if (nodus_witness_v2_key_generation(w, &gen) != 0 ||
        gen < NODUS_RT_GEN_SLASH ||
        nodus_witness_storage_gen6_at(w, S - 2 * E) != 1)
        return NSW_GENERATION;

    pthread_mutex_lock(&wk->mu);
    int busy = wk->job_db || wk->running;
    if (busy) wk->skipped_busy++;
    pthread_mutex_unlock(&wk->mu);
    if (busy) {
        QGP_LOG_WARN(LOG_TAG, "snapshot %" PRIu64 " skipped: the worker is "
                     "still producing the previous one", S);
        return NSW_BUSY;
    }

    sqlite3 *db = NULL;
    if (sqlite3_open_v2(wk->db_path, &db, SQLITE_OPEN_READONLY, NULL)
        != SQLITE_OK) {
        if (db) sqlite3_close(db);
        return NSW_LOCAL;
    }
    sqlite3_busy_timeout(db, 5000);
    if (sqlite3_exec(db, "BEGIN", NULL, NULL, NULL) != SQLITE_OK) {
        sqlite3_close(db);
        return NSW_LOCAL;
    }
    /* the first read PINS the snapshot; what it sees must be state S */
    int64_t tip = -1, n_pre = -1, n_att = -1, b_min = -1, b_max = -1;
    if (q_i64(db, "SELECT COALESCE(MAX(global_height), 0) FROM v2_blocks",
              &tip) != 0 ||
        q_i64(db, "SELECT COUNT(*) FROM v2_attendance_prereset", &n_pre) != 0 ||
        q_i64(db, "SELECT COUNT(*) FROM v2_attendance", &n_att) != 0 ||
        q_i64(db, "SELECT COALESCE(MIN(boundary_height), 0) FROM "
                  "v2_attendance_prereset", &b_min) != 0 ||
        q_i64(db, "SELECT COALESCE(MAX(boundary_height), 0) FROM "
                  "v2_attendance_prereset", &b_max) != 0) {
        sqlite3_exec(db, "COMMIT", NULL, NULL, NULL);
        sqlite3_close(db);
        return NSW_LOCAL;
    }
    if ((uint64_t)tip != S || n_pre != n_att ||
        (n_pre > 0 && ((uint64_t)b_min != S || (uint64_t)b_max != S))) {
        QGP_LOG_WARN(LOG_TAG, "snapshot %" PRIu64 " skipped: the pinned "
                     "state is not state S (tip %" PRId64 ", captured rows "
                     "%" PRId64 " of %" PRId64 ")", S, tip, n_pre, n_att);
        sqlite3_exec(db, "COMMIT", NULL, NULL, NULL);
        sqlite3_close(db);
        return NSW_NOT_PINNED;
    }
    int r = nodus_ss_worker_submit_pinned(wk, db, S);
    if (r != NSW_SUBMITTED) {
        sqlite3_exec(db, "COMMIT", NULL, NULL, NULL);
        sqlite3_close(db);
    }
    return r;
}
