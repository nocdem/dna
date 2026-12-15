/**
 * @file nodus_witness_ss_app.c
 * @brief State sync: the ABCI snapshot application over cmt_ss_host_t.
 *        Contract: nodus_witness_ss_app.h; plan docs/plans/approved/
 *        2026-12-10-statesync.md §5.4, DV-16.
 */

#include "witness/nodus_witness_ss_app.h"
#include "witness/nodus_witness_ss_producer.h"

#include "crypto/hash/qgp_sha3.h"
#include "crypto/utils/qgp_log.h"
#include "dnac/dnac.h"

#include <inttypes.h>
#ifdef QGP_FAULT_INJECT
#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LOG_TAG "W_SS_APP"

#define SERVE_MAX 10                 /* recentSnapshots (plan A1)            */
#define SENDERS_MAX 1024             /* distinct chunk senders remembered    */

struct nodus_ss_app {
    nodus_ss_app_cfg_t cfg;
    char *snapshot_dir;              /* owned copy                           */

    /* serving: valid until the next call of the same row */
    nodus_ss_snap_info_t serve[SERVE_MAX];
    cmt_ss_snapshot_t    serve_view[SERVE_MAX];
    size_t               n_serve;
    uint8_t             *serve_chunk;

    /* the restore in progress */
    bool       active;
    uint64_t   S;
    uint32_t   chunks;
    uint8_t    snap_hash[64];
    uint8_t   *meta;
    size_t     meta_len;
    uint8_t    trusted[64];
    uint32_t   next;                 /* the next chunk index the decoder takes */
    nodus_witness_t *R;
    nodus_ss_restore_ctx_t rctx;
    nss_dec_t *dec;
    char     (*senders)[CMT_P2P_ID_CAP];
    size_t     n_senders;

    /* the outcome */
    bool       restored;
    nodus_ss_restore_report_t rep;
    uint64_t   n_evidence;

    /* the failed-work bound, per join attempt */
    unsigned   attempts;
    uint64_t   bytes;

    /* the apply response's storage */
    uint32_t   refetch_one;
    char       bad_sender[CMT_P2P_ID_CAP];
    const char *rej_ptr[SENDERS_MAX];
};

static void be32r(const uint8_t *p, uint32_t *v) {
    *v = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
         ((uint32_t)p[2] << 8) | p[3];
}

/* ── lifecycle ──────────────────────────────────────────────────────────── */

static void serve_clear(nodus_ss_app_t *a) {
    for (size_t i = 0; i < a->n_serve; i++) free(a->serve[i].metadata);
    a->n_serve = 0;
    free(a->serve_chunk);
    a->serve_chunk = NULL;
}

/* drop the attempt in progress: the decoder, the restore database, the
 * senders. A COMPLETED restore (a->restored) is never dropped here. */
static void attempt_drop(nodus_ss_app_t *a) {
    if (a->dec) { nss_dec_free(a->dec); a->dec = NULL; }
    if (a->R && !a->restored) {
        a->cfg.close_restore(a->cfg.host_ud, a->R);
        a->R = NULL;
    }
    free(a->meta);
    a->meta = NULL;
    a->meta_len = 0;
    free(a->senders);
    a->senders = NULL;
    a->n_senders = 0;
    a->active = false;
    a->next = 0;
}

nodus_ss_app_t *nodus_ss_app_new(const nodus_ss_app_cfg_t *cfg) {
    if (!cfg || cfg->epoch_length == 0 || cfg->max_chunks == 0 ||
        cfg->max_chunk_bytes == 0 || cfg->max_restore_attempts == 0 ||
        cfg->max_download_bytes == 0 || !cfg->open_restore ||
        !cfg->close_restore || cfg->limits.max_stream_bytes == 0 ||
        cfg->limits.max_rows_per_table == 0 ||
        cfg->limits.max_evidence_len == 0)
        return NULL;
    nodus_ss_app_t *a = calloc(1, sizeof(*a));
    if (!a) return NULL;
    a->cfg = *cfg;
    if (cfg->snapshot_dir) {
        a->snapshot_dir = strdup(cfg->snapshot_dir);
        if (!a->snapshot_dir) { free(a); return NULL; }
        a->cfg.snapshot_dir = a->snapshot_dir;
    }
    return a;
}

void nodus_ss_app_free(nodus_ss_app_t *a) {
    if (!a) return;
    serve_clear(a);
    attempt_drop(a);
    if (a->R) {                       /* a completed restore nobody took */
        a->cfg.close_restore(a->cfg.host_ud, a->R);
        a->R = NULL;
    }
    free(a->snapshot_dir);
    free(a);
}

void nodus_ss_app_work(const nodus_ss_app_t *a, unsigned *attempts,
                       uint64_t *bytes) {
    if (!a) return;
    if (attempts) *attempts = a->attempts;
    if (bytes) *bytes = a->bytes;
}

void *nodus_ss_app_host_ud(const nodus_ss_app_t *a) {
    return a ? a->cfg.host_ud : NULL;
}

int nodus_ss_app_take_result(nodus_ss_app_t *a, nodus_ss_app_result_t *out) {
    if (!a || !out || !a->restored || !a->R) return 1;
    memset(out, 0, sizeof(*out));
    out->R = a->R;
    out->S = a->S;
    memcpy(out->snapshot_hash, a->snap_hash, 64);
    memcpy(out->app_hash, a->trusted, 64);
    out->n_evidence = a->n_evidence;
    out->report = a->rep;
    a->R = NULL;
    a->restored = false;
    return 0;
}

/* ── serving rows ───────────────────────────────────────────────────────── */

#ifdef QGP_FAULT_INJECT
/* NODUS_FAULT_SS_CORRUPT_BUDGET (see nodus_ss_app_row_load_chunk): true when
 * one corrupt answer was taken off the shared counter file. Any failure to
 * read or write the file serves the chunk honestly. */
static bool corrupt_budget_take(void) {
    const char *path = getenv("NODUS_FAULT_SS_CORRUPT_BUDGET");
    bool taken = false;
    if (!path || !*path) return false;
    int fd = open(path, O_RDWR);
    if (fd < 0) return false;
    if (flock(fd, LOCK_EX) == 0) {
        char buf[32];
        ssize_t n = pread(fd, buf, sizeof(buf) - 1, 0);
        if (n > 0) {
            buf[n] = '\0';
            long left = strtol(buf, NULL, 10);
            if (left > 0) {
                int m = snprintf(buf, sizeof(buf), "%ld\n", left - 1);
                if (m > 0 && ftruncate(fd, 0) == 0 &&
                    pwrite(fd, buf, (size_t)m, 0) == (ssize_t)m)
                    taken = true;
            }
        }
        (void)flock(fd, LOCK_UN);
    }
    close(fd);
    return taken;
}
#endif

/* The snapshots held under `dir`, newest first. REENTRANT (no adapter state):
 * the row below and the serving worker threads (nodus_ss_app_serve_request)
 * share it. `serve[0 .. *n_out)` own heap metadata the caller frees; `view`
 * borrows from `serve`. */
static int serve_list_core(const char *dir, nodus_ss_snap_info_t serve[SERVE_MAX],
                           cmt_ss_snapshot_t view[SERVE_MAX], size_t *n_out) {
    size_t n_serve = 0;
    *n_out = 0;
    if (!dir) return CMT_OK;
    int k = nodus_ss_list(dir, serve, SERVE_MAX);
    if (k < 0) return CMT_FAULT;
    n_serve = (size_t)k;
#ifdef QGP_FAULT_INJECT
    /* TEST ONLY (-DQGP_FAULT_INJECT=ON, Debug builds; the stagef scenario
     * test_ss_join.sh sets it on ONE node's restart): NODUS_FAULT_SS_FORGED_
     * SNAPSHOT=<m> (1..1000) makes this node advertise one more snapshot
     * than it holds: a copy of its newest with the height m epochs higher
     * (above the chain's tip) and the first byte of its hash flipped - "a
     * peer advertising a wrong root". Its chunks do not exist. */
    {
        const char *e = getenv("NODUS_FAULT_SS_FORGED_SNAPSHOT");
        long m = e ? strtol(e, NULL, 10) : 0;
        if (m >= 1 && m <= 1000 && n_serve > 0 && n_serve < SERVE_MAX) {
            size_t best = 0, i;
            nodus_ss_snap_info_t *f = &serve[n_serve];
            for (i = 1; i < n_serve; i++)
                if (serve[i].S > serve[best].S) best = i;
            *f = serve[best];
            f->metadata = malloc(f->metadata_len ? f->metadata_len : 1u);
            if (f->metadata) {
                if (f->metadata_len)
                    memcpy(f->metadata, serve[best].metadata,
                           f->metadata_len);
                f->S += (uint64_t)m * (uint64_t)DNAC_EPOCH_LENGTH;
                f->hash[0] ^= 0xffu;
                n_serve++;
            }
        }
    }
#endif
    for (size_t i = 0; i < n_serve; i++) {
        cmt_ss_snapshot_t *v = &view[i];
        cmt_ss_snapshot_init(v);
        v->height = serve[i].S;
        v->format = serve[i].format;
        v->chunks = serve[i].chunks;
        v->hash = serve[i].hash;
        v->hash_len = NSS_HASH_LEN;
        v->metadata = serve[i].metadata;
        v->metadata_len = serve[i].metadata_len;
    }
    *n_out = n_serve;
    return CMT_OK;
}

int nodus_ss_app_row_list(void *ctx, const cmt_ss_snapshot_t **out, size_t *n) {
    nodus_ss_app_t *a = ctx;
    size_t cnt = 0;
    serve_clear(a);
    *out = NULL;
    *n = 0;
    int rc = serve_list_core(a->snapshot_dir, a->serve, a->serve_view, &cnt);
    if (rc != CMT_OK) return rc;
    a->n_serve = cnt;
    *out = a->serve_view;
    *n = cnt;
    return CMT_OK;
}

/* One chunk of snapshot `height` from `dir`. REENTRANT (no adapter state).
 * CMT_OK with *found false = the reference's nil chunk; CMT_FAULT = a read
 * fault. On found, `*d` is malloc'd (the caller frees). */
static int serve_chunk_core(const char *dir, uint64_t height, uint32_t format,
                            uint32_t index, uint8_t **d_out, size_t *l_out,
                            bool *found) {
    *d_out = NULL;
    *l_out = 0;
    *found = false;
    if (!dir || format != NSS_SNAPSHOT_FORMAT) return CMT_OK;
    uint8_t *d = NULL;
    size_t l = 0;
    int r = nodus_ss_load_chunk(dir, height, index, &d, &l);
    if (r == 1) return CMT_OK;               /* the reference's nil chunk */
    if (r != 0) return CMT_FAULT;
#ifdef QGP_FAULT_INJECT
    /* TEST ONLY (-DQGP_FAULT_INJECT=ON, Debug builds): NODUS_FAULT_SS_CORRUPT_
     * CHUNK=1 flips one bit in the middle of every chunk this node serves -
     * "a corrupt serving peer" (stagef test_ss_join.sh, ONE node's restart) */
    if (l > 0 && getenv("NODUS_FAULT_SS_CORRUPT_CHUNK") != NULL)
        d[l / 2u] ^= 0x01u;
    /* NODUS_FAULT_SS_CORRUPT_BUDGET=<file>: the file holds one decimal
     * number, the corrupt chunk answers still to be served, shared by every
     * node that carries the variable (flock on the file). Each served chunk
     * takes one off while it is above 0 and is corrupted (one bit); at 0 the
     * chunks are served as they are. With more serving peers than the number,
     * the joiner's FIRST chunk answer is certainly corrupt and an honest
     * answer certainly follows: a deterministic corrupt-peer negative that
     * leaves a clean peer (test_ss_join.sh RUN B). */
    if (l > 0 && corrupt_budget_take()) {
        d[l / 2u] ^= 0x01u;
        QGP_LOG_WARN(LOG_TAG, "QGP_FAULT_INJECT: serving a corrupt chunk %u "
                     "of snapshot %" PRIu64, (unsigned)index, height);
    }
#endif
    *d_out = d;
    *l_out = l;
    *found = true;
    return CMT_OK;
}

int nodus_ss_app_row_load_chunk(void *ctx, uint64_t height, uint32_t format,
                                uint32_t index, const uint8_t **chunk,
                                size_t *len, bool *found) {
    nodus_ss_app_t *a = ctx;
    uint8_t *d = NULL;
    size_t l = 0;
    free(a->serve_chunk);
    a->serve_chunk = NULL;
    *chunk = NULL;
    *len = 0;
    *found = false;
    int rc = serve_chunk_core(a->snapshot_dir, height, format, index, &d, &l,
                              found);
    if (rc != CMT_OK) return rc;
    a->serve_chunk = d;
    *chunk = d;
    *len = l;
    return CMT_OK;
}

const char *nodus_ss_app_snapshot_dir(const nodus_ss_app_t *a) {
    return a ? a->snapshot_dir : NULL;
}

int nodus_ss_app_serve_request(const char *snapshot_dir, uint8_t channel,
                               uint64_t height, uint32_t format, uint32_t index,
                               cmt_ss_out_msg_t out[CMT_SS_RECENT_SNAPSHOTS],
                               size_t *n_out) {
    int rc = CMT_FAULT;
    if (!out || !n_out) return CMT_FAULT;
    *n_out = 0;
    if (channel == CMT_SS_SNAPSHOT_CHANNEL) {
        nodus_ss_snap_info_t serve[SERVE_MAX];
        cmt_ss_snapshot_t view[SERVE_MAX];
        size_t cnt = 0;
        memset(serve, 0, sizeof(serve));
        rc = serve_list_core(snapshot_dir, serve, view, &cnt);
        if (rc == CMT_OK) *n_out = cmt_ss_build_snapshot_responses(view, cnt, out);
        for (size_t i = 0; i < SERVE_MAX; i++) free(serve[i].metadata);
        return rc;
    }
    if (channel == CMT_SS_CHUNK_CHANNEL) {
        uint8_t *d = NULL;
        size_t l = 0;
        bool found = false;
        rc = serve_chunk_core(snapshot_dir, height, format, index, &d, &l, &found);
        if (rc == CMT_OK &&
            cmt_ss_build_chunk_response(height, format, index, d, l, found, &out[0]))
            *n_out = 1;
        free(d);
        return rc;
    }
    return CMT_REJECT;
}

/* ── restoring rows ─────────────────────────────────────────────────────── */

int nodus_ss_app_row_offer(void *ctx, const cmt_ss_snapshot_t *snap,
                           int *result) {
    nodus_ss_app_t *a = ctx;
    const uint64_t E = a->cfg.epoch_length;
    attempt_drop(a);
    if (a->restored) {                         /* one restore per join */
        *result = CMT_SS_OFFER_ABORT;
        return CMT_OK;
    }
    if (snap->format != NSS_SNAPSHOT_FORMAT) {
        *result = CMT_SS_OFFER_REJECT_FORMAT;
        return CMT_OK;
    }
    if (snap->chunks == 0 || snap->chunks > a->cfg.max_chunks) {
        *result = CMT_SS_OFFER_REJECT_FORMAT;
        return CMT_OK;
    }
    if (snap->height == 0 || snap->height % E != 0 || snap->height < 3 * E ||
        snap->height <= a->cfg.local_height ||
        snap->trusted_app_hash_len != 64) {
        *result = CMT_SS_OFFER_REJECT;
        return CMT_OK;
    }
    /* the advertisement must bind itself: AD-3 */
    uint8_t hh[64];
    uint32_t n = 0;
    if (snap->hash_len != 64 || !snap->hash || !snap->metadata ||
        snap->metadata_len != 4 + (size_t)64 * snap->chunks ||
        (be32r(snap->metadata, &n), n != snap->chunks) ||
        qgp_sha3_512(snap->metadata, snap->metadata_len, hh) != 0 ||
        memcmp(hh, snap->hash, 64) != 0) {
        QGP_LOG_WARN(LOG_TAG, "snapshot %" PRIu64 ": the advertised hash does "
                     "not bind its metadata", snap->height);
        *result = CMT_SS_OFFER_REJECT_SENDER;
        return CMT_OK;
    }
    /* the failed-work bound (DV-16, plan §5.4.2) */
    if (a->attempts >= a->cfg.max_restore_attempts ||
        a->bytes >= a->cfg.max_download_bytes) {
        QGP_LOG_ERROR(LOG_TAG, "failed-restore work bound reached (%u "
                      "restores, %" PRIu64 " bytes): the join stops",
                      a->attempts, a->bytes);
        *result = CMT_SS_OFFER_ABORT;
        return CMT_OK;
    }
    nodus_witness_t *R = NULL;
    if (a->cfg.open_restore(a->cfg.host_ud, snap->height, &R) != 0 || !R) {
        QGP_LOG_ERROR(LOG_TAG, "the restore database could not be opened");
        return CMT_FAULT;                       /* the ABCI error: fatal */
    }
    a->R = R;
    int64_t lo = (int64_t)snap->height - a->cfg.evidence_window_n;
    nodus_ss_restore_ctx_init(&a->rctx, R, snap->height, lo > 0 ? lo : 0);
    nss_dec_host_t dh = nodus_ss_restore_dec_host(&a->rctx);
    int derr = 0;
    a->dec = nss_dec_new(R->db, &a->cfg.limits, &dh, &derr);
    if (!a->dec) {
        QGP_LOG_ERROR(LOG_TAG, "the decoder could not be created (%s)",
                      nss_dec_err_name(derr));
        attempt_drop(a);
        return CMT_FAULT;
    }
    a->meta = malloc(snap->metadata_len);
    if (!a->meta) { attempt_drop(a); return CMT_FAULT; }
    memcpy(a->meta, snap->metadata, snap->metadata_len);
    a->meta_len = snap->metadata_len;
    a->S = snap->height;
    a->chunks = snap->chunks;
    memcpy(a->snap_hash, snap->hash, 64);
    memcpy(a->trusted, snap->trusted_app_hash, 64);
    a->attempts++;
    a->active = true;
    a->next = 0;
    *result = CMT_SS_OFFER_ACCEPT;
    return CMT_OK;
}

static int senders_note(nodus_ss_app_t *a, const char *who) {
    if (!who || !*who) return 0;
    for (size_t i = 0; i < a->n_senders; i++)
        if (strncmp(a->senders[i], who, CMT_P2P_ID_CAP) == 0) return 0;
    if (a->n_senders >= SENDERS_MAX) return 0;      /* bounded memory */
    char (*g)[CMT_P2P_ID_CAP] =
        realloc(a->senders, (a->n_senders + 1) * sizeof(*g));
    if (!g) return -1;
    a->senders = g;
    snprintf(a->senders[a->n_senders], CMT_P2P_ID_CAP, "%s", who);
    a->n_senders++;
    return 0;
}

/* the response for invalid content: reject the snapshot and every sender of
 * it (DV-16). The attempt is dropped; the strings stay valid until the next
 * call because they are copied into the response storage first. */
static void resp_reject_snapshot(nodus_ss_app_t *a, cmt_ss_apply_resp_t *resp) {
    resp->result = CMT_SS_APPLY_REJECT_SNAPSHOT;
    /* the pointers refer to a->senders; keep that array alive in `a` until
     * the next apply / offer call: attempt_drop is deferred to then */
    for (size_t i = 0; i < a->n_senders && i < SENDERS_MAX; i++)
        a->rej_ptr[i] = a->senders[i];
    resp->reject_senders = a->n_senders ? a->rej_ptr : NULL;
    resp->n_reject_senders = a->n_senders;
}

int nodus_ss_app_row_apply(void *ctx, uint32_t index, const uint8_t *chunk,
                           size_t len, const char *sender,
                           cmt_ss_apply_resp_t *resp) {
    nodus_ss_app_t *a = ctx;
    memset(resp, 0, sizeof(*resp));
    if (!a->active || !a->dec) return CMT_FAULT;
    if (index != a->next) {                 /* the queue never does this */
        resp->result = CMT_SS_APPLY_RETRY_SNAPSHOT;
        attempt_drop(a);
        return CMT_OK;
    }
    /* chunk hash vs the metadata: RETRY + refetch + reject the sender */
    uint8_t ch[64];
    if (len > a->cfg.max_chunk_bytes ||
        qgp_sha3_512(chunk, len, ch) != 0 ||
        memcmp(ch, a->meta + 4 + (size_t)64 * index, 64) != 0) {
        QGP_LOG_WARN(LOG_TAG, "chunk %u does not match the snapshot metadata",
                     (unsigned)index);
        a->refetch_one = index;
        resp->result = CMT_SS_APPLY_RETRY;
        resp->refetch_chunks = &a->refetch_one;
        resp->n_refetch = 1;
        if (sender && *sender) {
            snprintf(a->bad_sender, sizeof(a->bad_sender), "%s", sender);
            a->rej_ptr[0] = a->bad_sender;
            resp->reject_senders = a->rej_ptr;
            resp->n_reject_senders = 1;
        }
        return CMT_OK;
    }
    /* the failed-work bound on bytes */
    if (a->bytes + len > a->cfg.max_download_bytes) {
        a->bytes += len;
        QGP_LOG_ERROR(LOG_TAG, "download bound reached: the join stops");
        attempt_drop(a);
        resp->result = CMT_SS_APPLY_ABORT;
        return CMT_OK;
    }
    a->bytes += len;
    if (senders_note(a, sender) != 0) {
        resp->result = CMT_SS_APPLY_RETRY_SNAPSHOT;
        attempt_drop(a);
        return CMT_OK;
    }

    int rc = nss_dec_feed(a->dec, chunk, len);
    if (rc != 0) goto decode_failed;
    a->next++;
    if (a->next < a->chunks) {
        resp->result = CMT_SS_APPLY_ACCEPT;
        return CMT_OK;
    }
    rc = nss_dec_finish(a->dec);
    if (rc != 0) goto decode_failed;
    a->n_evidence = 0;
    {
        nodus_ss_restore_report_t rep;
        int rr = nodus_ss_restore_finish(&a->rctx, a->trusted, &rep);
        if (rr == NSR_OK) {
            a->rep = rep;
            a->n_evidence = a->rctx.n_evidence;
            a->restored = true;
            nss_dec_free(a->dec);
            a->dec = NULL;
            free(a->senders);
            a->senders = NULL;
            a->n_senders = 0;
            a->active = false;
            resp->result = CMT_SS_APPLY_ACCEPT;
            return CMT_OK;
        }
        QGP_LOG_ERROR(LOG_TAG, "restore check failed: %s (step %d): %s",
                      nsr_err_name(rr), rep.step, rep.detail);
        if (rr == NSR_LOCAL) {          /* local failure: nobody blamed */
            resp->result = CMT_SS_APPLY_RETRY_SNAPSHOT;
            attempt_drop(a);
            return CMT_OK;
        }
        resp_reject_snapshot(a, resp);
        /* the sender array stays until the next call */
        nss_dec_free(a->dec);
        a->dec = NULL;
        a->cfg.close_restore(a->cfg.host_ud, a->R);
        a->R = NULL;
        a->active = false;
        return CMT_OK;
    }
decode_failed:
    if (rc < 0) {                           /* NSS_DEC_LOCAL: nobody blamed */
        QGP_LOG_ERROR(LOG_TAG, "local failure while decoding chunk %u",
                      (unsigned)index);
        resp->result = CMT_SS_APPLY_RETRY_SNAPSHOT;
        attempt_drop(a);
        return CMT_OK;
    }
    QGP_LOG_ERROR(LOG_TAG, "invalid snapshot content at chunk %u: %s",
                  (unsigned)index, nss_dec_err_name(rc));
    resp_reject_snapshot(a, resp);
    nss_dec_free(a->dec);
    a->dec = NULL;
    a->cfg.close_restore(a->cfg.host_ud, a->R);
    a->R = NULL;
    a->active = false;
    return CMT_OK;
}

int nodus_ss_app_row_info(void *ctx, cmt_ss_info_t *out) {
    nodus_ss_app_t *a = ctx;
    memset(out, 0, sizeof(*out));
    out->app_version = 0;                    /* plan §5.3.2: Info reports 0 */
    if (a->restored) {
        out->last_block_height = (int64_t)a->S;
        memcpy(out->last_block_app_hash, a->rep.global_root, 64);
        out->last_block_app_hash_len = 64;
    }
    return CMT_OK;
}

void nodus_ss_app_fill_host(nodus_ss_app_t *a, cmt_ss_host_t *host) {
    if (!a || !host) return;
    host->ctx = a;
    host->list_snapshots = nodus_ss_app_row_list;
    host->load_snapshot_chunk = nodus_ss_app_row_load_chunk;
    host->offer_snapshot = nodus_ss_app_row_offer;
    host->apply_snapshot_chunk = nodus_ss_app_row_apply;
    host->info = nodus_ss_app_row_info;
}
