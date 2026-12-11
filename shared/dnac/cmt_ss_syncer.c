/**
 * @file shared/dnac/cmt_ss_syncer.c
 * @brief cometbft @v0.38.27 statesync syncer in C — see cmt_ss_syncer.h for
 *        the tick form, the clock rule, the host rows and the deviations
 *        SS2-D3, SS2-D6, SS2-D7.
 *
 * Reads the host's MONOTONIC clock once per tick; no wall clock, no
 * randomness, no map. The peer a chunk is asked from is the pool's round
 * robin (DV-8).
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "dnac/cmt_ss_syncer.h"

#include "crypto/utils/qgp_log.h"

#include <stdlib.h>
#include <string.h>

#define LOG_TAG "CMT_SS"

/** Phase transitions one tick may take before it yields (a guard against a
 *  host whose rows keep answering "again"; the next tick continues). */
#define MAX_STEPS 64

typedef enum {
    PH_DISCOVER = 0,    /* time.Sleep(discoveryTime)        (:158, :180) */
    PH_PICK,            /* the top of SyncAny's for loop    (:164-189)   */
    PH_APPHASH,         /* Sync: AppHash + offerSnapshot    (:261-285)   */
    PH_STATE,           /* Sync: State                      (:287-299)   */
    PH_COMMIT,          /* Sync: Commit                     (:300-306)   */
    PH_APPLY            /* Sync: applyChunks + verifyApp    (:309-326)   */
} phase_t;

/** The errors `Sync` returns, as SyncAny's switch sees them (:196-244). */
typedef enum {
    E_ABORT = 1,            /* errAbort             */
    E_RETRY_SNAPSHOT,       /* errRetrySnapshot     */
    E_REJECT_SNAPSHOT,      /* errRejectSnapshot    */
    E_REJECT_FORMAT,        /* errRejectFormat      */
    E_REJECT_SENDER,        /* errRejectSender      */
    E_REJECT_INVALID,       /* DV-16: errRejectSnapshot + every advertiser */
    E_TIMEOUT,              /* errTimeout           */
    E_NO_WITNESSES,         /* light.ErrNoWitnesses */
    E_FATAL                 /* every other error (:241-243) */
} sync_err_t;

typedef enum { STEP_AGAIN = 0, STEP_WAIT = 1 } step_t;

typedef struct {
    bool     has_index;
    uint32_t index;
    int64_t  deadline_ns;     /* the ticker (:450)  */
    int64_t  idle_until_ns;   /* time.Sleep(2 s)    */
} fetcher_t;

struct cmt_ss_syncer {
    cmt_ss_config_t   cfg;
    cmt_ss_host_t     host;
    cmt_ss_pool_t     pool;
    int64_t           discovery_ns;      /* normalised (:153-155) */

    phase_t           phase;
    int64_t           wake_ns;           /* PH_DISCOVER           */

    bool              have_snap;         /* `snapshot != nil`     */
    cmt_ss_snapshot_t snap;
    bool              have_chunks;       /* `chunks != nil`       */
    cmt_ss_chunkq_t   chunks;
    bool              attached;          /* `s.chunks != nil` (:91-94, :250-259) */
    uint32_t          retries;           /* SS2-D3                */

    bool              row_armed;         /* the 30 s provider context */
    int64_t           row_deadline_ns;

    bool              fetching;
    fetcher_t         fetch[CMT_SS_MAX_FETCHERS];

    bool              waiting;           /* the apply loop waits for chunk wait_index */
    uint32_t          wait_index;
    int64_t           wait_since_ns;

    void             *state;             /* provider objects, until handed on */
    void             *commit;
    uint64_t          app_version;       /* state.Version.Consensus.App */

    cmt_ss_result_t   result;            /* status RUNNING until it ends */
    bool              result_taken;
};

/* ══ config ═══════════════════════════════════════════════════════════ */

void cmt_ss_config_default(cmt_ss_config_t *cfg)
{
    if (cfg == NULL) {
        return;
    }
    memset(cfg, 0, sizeof(*cfg));
    cfg->max_snapshot_chunks      = CMT_SS_DEFAULT_MAX_SNAPSHOT_CHUNKS;
    cfg->chunk_fetchers           = CMT_SS_DEFAULT_CHUNK_FETCHERS;                 /* config.go:892 */
    cfg->chunk_request_timeout_ns = CMT_SS_DEFAULT_CHUNK_REQUEST_TIMEOUT_NS;       /* config.go:891 */
    cfg->discovery_time_ns        = CMT_SS_DEFAULT_DISCOVERY_NS;                   /* config.go:890 */
    cfg->max_snapshot_retries     = CMT_SS_DEFAULT_MAX_SNAPSHOT_RETRIES;
    cfg->apply_per_tick           = CMT_SS_DEFAULT_APPLY_PER_TICK;
    cfg->max_peers                = CMT_SS_DEFAULT_MAX_PEERS;
    cfg->pool_capacity            = CMT_SS_DEFAULT_POOL_CAPACITY;
    cfg->temp_dir                 = NULL;
}

int cmt_ss_config_validate(const cmt_ss_config_t *cfg)
{
    if (cfg == NULL) {
        return CMT_REJECT;
    }
    if (cfg->discovery_time_ns < 0 ||
        (cfg->discovery_time_ns != 0 &&
         cfg->discovery_time_ns < CMT_SS_MIN_DISCOVERY_NS)) {
        return CMT_REJECT;                               /* config.go:919-921 */
    }
    if (cfg->chunk_request_timeout_ns < CMT_SS_MIN_CHUNK_REQUEST_TIMEOUT_NS) {
        return CMT_REJECT;                               /* config.go:940-942 */
    }
    if (cfg->chunk_fetchers == 0 || cfg->chunk_fetchers > CMT_SS_MAX_FETCHERS) {
        return CMT_REJECT;                               /* config.go:944-946 */
    }
    if (!cmt_ss_max_chunks_fit(cfg->max_snapshot_chunks)) {
        return CMT_REJECT;                               /* config.go:948-950 + SS2-D4 */
    }
    if (cfg->max_snapshot_retries == 0 || cfg->apply_per_tick == 0) {
        return CMT_REJECT;                               /* SS2-D3, SS2-D6 */
    }
    if (cfg->max_peers == 0 ||
        cfg->pool_capacity < cmt_ss_pool_min_capacity(cfg->max_peers)) {
        return CMT_REJECT;                               /* SS2-D1: never below 10 x peers */
    }
    return CMT_OK;
}

/* ══ small helpers ════════════════════════════════════════════════════ */

static void deadline_min(int64_t *earliest, int64_t t)
{
    if (t < *earliest) {
        *earliest = t;
    }
}

static int read_mono(const cmt_ss_syncer_t *s, int64_t *out)
{
    if (s->host.mono == NULL || s->host.mono(s->host.mono_ctx, out) != CMT_OK) {
        return CMT_FAULT;
    }
    return CMT_OK;
}

static void release_handles(cmt_ss_syncer_t *s)
{
    if (s->state != NULL) {
        s->host.release_handle(s->host.ctx, s->state);
        s->state = NULL;
    }
    if (s->commit != NULL) {
        s->host.release_handle(s->host.ctx, s->commit);
        s->commit = NULL;
    }
}

void cmt_ss_result_release(cmt_ss_result_t *r, const cmt_ss_host_t *host)
{
    if (r == NULL) {
        return;
    }
    if (host != NULL && host->release_handle != NULL) {
        if (r->state != NULL) {
            host->release_handle(host->ctx, r->state);
        }
        if (r->commit != NULL) {
            host->release_handle(host->ctx, r->commit);
        }
    }
    cmt_ss_snapshot_release(&r->snapshot);
    memset(r, 0, sizeof(*r));
}

/* ══ lifecycle ════════════════════════════════════════════════════════ */

cmt_ss_syncer_t *cmt_ss_syncer_new(const cmt_ss_config_t *cfg,
                                   const cmt_ss_host_t *host)
{
    cmt_ss_syncer_t *s;
    int64_t          now;

    if (cfg == NULL || host == NULL || host->send == NULL ||
        host->broadcast == NULL || host->offer_snapshot == NULL ||
        host->apply_snapshot_chunk == NULL || host->info == NULL ||
        host->app_hash == NULL || host->state == NULL || host->commit == NULL ||
        host->release_handle == NULL || host->mono == NULL ||
        cfg->chunk_fetchers == 0 || cfg->chunk_fetchers > CMT_SS_MAX_FETCHERS ||
        cfg->chunk_request_timeout_ns <= 0 || cfg->discovery_time_ns < 0 ||
        cfg->max_snapshot_retries == 0 || cfg->apply_per_tick == 0 ||
        cfg->max_peers == 0 ||
        cfg->pool_capacity < cmt_ss_pool_min_capacity(cfg->max_peers)) {
        return NULL;
    }
    s = (cmt_ss_syncer_t *)calloc(1, sizeof(*s));
    if (s == NULL) {
        return NULL;
    }
    s->cfg  = *cfg;
    s->host = *host;
    if (read_mono(s, &now) != CMT_OK || cmt_ss_pool_init_cap(&s->pool, cfg->pool_capacity) != CMT_OK) {
        free(s);
        return NULL;
    }
    cmt_ss_snapshot_init(&s->snap);
    s->discovery_ns = cfg->discovery_time_ns;
    if (s->discovery_ns != 0 && s->discovery_ns < CMT_SS_MIN_DISCOVERY_NS) {
        s->discovery_ns = 5 * CMT_SS_MIN_DISCOVERY_NS;           /* :153-155 */
    }
    if (s->discovery_ns > 0) {                                   /* :157-160 */
        s->phase   = PH_DISCOVER;
        s->wake_ns = now + s->discovery_ns;
    } else {
        s->phase = PH_PICK;
    }
    s->result.status = CMT_SS_SYNC_RUNNING;
    return s;
}

void cmt_ss_syncer_free(cmt_ss_syncer_t *s)
{
    if (s == NULL) {
        return;
    }
    (void)cmt_ss_chunkq_close(&s->chunks);
    cmt_ss_snapshot_release(&s->snap);
    release_handles(s);
    cmt_ss_result_release(&s->result, &s->host);
    cmt_ss_pool_free(&s->pool);
    free(s);
}

/* ══ peers and the feed (syncer.go:87-160) ═════════════════════════════ */

int cmt_ss_syncer_add_snapshot(cmt_ss_syncer_t *s, const char *peer_id,
                               const cmt_ss_snapshot_t *snap, bool *added)
{
    bool is_new = false;
    int  rc;

    if (added != NULL) {
        *added = false;
    }
    if (s == NULL || peer_id == NULL || snap == NULL) {
        return CMT_FAULT;
    }
    rc = cmt_ss_pool_add(&s->pool, peer_id, snap, &is_new);
    if (rc != CMT_OK) {
        return rc;
    }
    if (is_new) {
        QGP_LOG_INFO(LOG_TAG, "Discovered new snapshot height=%llu format=%u",
                     (unsigned long long)snap->height, (unsigned)snap->format);
    }
    if (added != NULL) {
        *added = is_new;
    }
    return CMT_OK;
}

int cmt_ss_syncer_add_chunk(cmt_ss_syncer_t *s, uint64_t height, uint32_t format,
                            uint32_t index, const uint8_t *data, size_t len,
                            bool has_data, const char *sender, bool *added)
{
    bool is_new = false;
    int  rc;

    if (added != NULL) {
        *added = false;
    }
    if (s == NULL || sender == NULL) {
        return CMT_FAULT;
    }
    if (!s->attached) {
        return CMT_REJECT;                         /* :95-97 "no state sync in progress" */
    }
    rc = cmt_ss_chunkq_add(&s->chunks, height, format, index, data, len,
                           has_data, sender, &is_new);
    if (rc != CMT_OK) {
        return rc;                                 /* :98-100 */
    }
    if (is_new) {
        uint32_t i;

        QGP_LOG_DEBUG(LOG_TAG, "Added chunk to queue height=%llu format=%u chunk=%u",
                      (unsigned long long)height, (unsigned)format, (unsigned)index);
        /* `chunks.WaitFor(index)` fires at arrival (chunks.go:93-98): the
         * fetcher responsible for it is done, even if the chunk is discarded
         * before the next tick (:429-432 `next = true`). */
        for (i = 0; i < s->cfg.chunk_fetchers; i++) {
            if (s->fetch[i].has_index && s->fetch[i].index == index) {
                s->fetch[i].has_index = false;
            }
        }
    } else {
        QGP_LOG_DEBUG(LOG_TAG, "Ignoring duplicate chunk in queue chunk=%u", (unsigned)index);
    }
    if (added != NULL) {
        *added = is_new;
    }
    return CMT_OK;
}

void cmt_ss_syncer_add_peer(cmt_ss_syncer_t *s, const char *peer_id)
{
    cmt_ss_msg_t m;
    uint8_t      buf[8];
    size_t       n = 0;

    if (s == NULL || peer_id == NULL) {
        return;
    }
    cmt_ss_msg_init(&m);
    m.kind = CMT_SS_MSG_SNAPSHOTS_REQUEST;
    if (cmt_ss_msg_marshal(&m, buf, sizeof(buf), &n) == CMT_OK) {
        (void)s->host.send(s->host.ctx, peer_id, CMT_SS_SNAPSHOT_CHANNEL, buf, n);
    }
}

void cmt_ss_syncer_remove_peer(cmt_ss_syncer_t *s, const char *peer_id)
{
    if (s != NULL && peer_id != NULL) {
        cmt_ss_pool_remove_peer(&s->pool, peer_id);
    }
}

void cmt_ss_syncer_reject_peer(cmt_ss_syncer_t *s, const char *peer_id)
{
    if (s != NULL && peer_id != NULL) {
        cmt_ss_pool_reject_peer(&s->pool, peer_id);
    }
}

/* ══ the end of a sync ════════════════════════════════════════════════ */

/* Stops the fetchers, detaches and closes the chunk queue, drops the
 * snapshot — everything a finished or rejected snapshot leaves. */
static void drop_snapshot(cmt_ss_syncer_t *s)
{
    s->fetching = false;
    s->attached = false;
    s->waiting  = false;
    s->row_armed = false;
    release_handles(s);
    if (s->have_chunks) {
        if (cmt_ss_chunkq_close(&s->chunks) != CMT_OK) {
            QGP_LOG_ERROR(LOG_TAG, "Failed to clean up chunk queue");
        }
        s->have_chunks = false;
    }
    if (s->have_snap) {
        cmt_ss_snapshot_release(&s->snap);
        s->have_snap = false;
    }
    s->phase = PH_PICK;
}

static step_t fail(cmt_ss_syncer_t *s, cmt_ss_fail_t why, const char *detail)
{
    drop_snapshot(s);
    s->result.status = CMT_SS_SYNC_FAILED;
    s->result.fail   = why;
    s->result.detail = detail;
    QGP_LOG_INFO(LOG_TAG, "State sync ended: %s", detail);
    return STEP_WAIT;
}

/* SyncAny's switch over `Sync`'s error (:196-244). */
static step_t sync_error(cmt_ss_syncer_t *s, sync_err_t err, const char *detail)
{
    s->fetching  = false;                          /* cancel() of fetchCtx (:243) */
    s->attached  = false;                          /* s.chunks = nil (:258)       */
    s->waiting   = false;
    s->row_armed = false;
    release_handles(s);

    switch (err) {
    case E_ABORT:
        return fail(s, CMT_SS_FAIL_ABORT, "the app aborted the state sync");
    case E_NO_WITNESSES:
        return fail(s, CMT_SS_FAIL_NO_WITNESSES, "no witnesses");
    case E_FATAL:
        QGP_LOG_ERROR(LOG_TAG, "snapshot restoration failed: %s", detail);
        return fail(s, CMT_SS_FAIL_RESTORE_FAILED, detail);
    case E_RETRY_SNAPSHOT:                         /* :199-204 */
        cmt_ss_chunkq_retry_all(&s->chunks);
        QGP_LOG_INFO(LOG_TAG, "Retrying snapshot height=%llu format=%u",
                     (unsigned long long)s->snap.height, (unsigned)s->snap.format);
        s->phase = PH_PICK;                        /* same snapshot, same queue */
        return STEP_AGAIN;
    case E_TIMEOUT:                                /* :205-209 */
        QGP_LOG_ERROR(LOG_TAG, "Timed out waiting for snapshot chunks, rejected snapshot "
                      "height=%llu format=%u", (unsigned long long)s->snap.height,
                      (unsigned)s->snap.format);
        cmt_ss_pool_reject(&s->pool, &s->snap);
        break;
    case E_REJECT_SNAPSHOT:                        /* :210-214 */
        QGP_LOG_INFO(LOG_TAG, "Snapshot rejected height=%llu format=%u: %s",
                     (unsigned long long)s->snap.height, (unsigned)s->snap.format, detail);
        cmt_ss_pool_reject(&s->pool, &s->snap);
        break;
    case E_REJECT_FORMAT:                          /* :215-218 */
        QGP_LOG_INFO(LOG_TAG, "Snapshot format rejected format=%u", (unsigned)s->snap.format);
        cmt_ss_pool_reject_format(&s->pool, s->snap.format);
        break;
    case E_REJECT_INVALID: {                       /* DV-16 */
        char id[CMT_P2P_ID_CAP];

        QGP_LOG_INFO(LOG_TAG, "Snapshot content invalid height=%llu format=%u: "
                     "rejecting it and every peer that advertised it",
                     (unsigned long long)s->snap.height, (unsigned)s->snap.format);
        /* peers first: removing the last peer of an entry removes the entry
         * (and every other snapshot that peer advertised, snapshots.go:
         * 240-255); then the snapshot's own blacklist entry */
        while (cmt_ss_pool_peer_at(&s->pool, &s->snap, 0, id)) {
            cmt_ss_pool_reject_peer(&s->pool, id);
        }
        cmt_ss_pool_reject(&s->pool, &s->snap);
        break;
    }
    case E_REJECT_SENDER: {                        /* :219-226 */
        char id[CMT_P2P_ID_CAP];

        QGP_LOG_INFO(LOG_TAG, "Snapshot senders rejected height=%llu format=%u",
                     (unsigned long long)s->snap.height, (unsigned)s->snap.format);
        /* Each rejection removes the peer from the snapshot (and the snapshot
         * with its last peer), so asking for the first one until none is left
         * visits every sender once. */
        while (cmt_ss_pool_peer_at(&s->pool, &s->snap, 0, id)) {
            cmt_ss_pool_reject_peer(&s->pool, id);
            QGP_LOG_INFO(LOG_TAG, "Snapshot sender rejected");
        }
        break;
    }
    default:
        return fail(s, CMT_SS_FAIL_RESTORE_FAILED, detail);
    }
    drop_snapshot(s);                              /* :232-240 */
    return STEP_AGAIN;
}

/* ══ chunk requests and the fetchers (syncer.go:421-490) ═══════════════ */

/* `requestChunk` (:471-490). */
static void request_chunk(cmt_ss_syncer_t *s, uint32_t index)
{
    char         peer[CMT_P2P_ID_CAP];
    cmt_ss_msg_t m;
    uint8_t      buf[48];
    size_t       n = 0;

    if (!cmt_ss_pool_next_peer(&s->pool, &s->snap, peer)) {         /* DV-8 */
        QGP_LOG_ERROR(LOG_TAG, "No valid peers found for snapshot height=%llu format=%u",
                      (unsigned long long)s->snap.height, (unsigned)s->snap.format);
        return;                                                      /* :473-478 */
    }
    cmt_ss_msg_init(&m);
    m.kind   = CMT_SS_MSG_CHUNK_REQUEST;
    m.height = s->snap.height;
    m.format = s->snap.format;
    m.index  = index;
    if (cmt_ss_msg_marshal(&m, buf, sizeof(buf), &n) != CMT_OK) {
        return;
    }
    QGP_LOG_DEBUG(LOG_TAG, "Requesting snapshot chunk chunk=%u", (unsigned)index);
    (void)s->host.send(s->host.ctx, peer, CMT_SS_CHUNK_CHANNEL, buf, n);   /* :484-490 */
}

/* The `chunkFetchers` goroutines (:384-421), each a slot. */
static void fetch_tick(cmt_ss_syncer_t *s, int64_t now, int64_t *dl)
{
    uint32_t i;

    for (i = 0; i < s->cfg.chunk_fetchers; i++) {
        fetcher_t *f = &s->fetch[i];

        if (f->has_index) {
            if (cmt_ss_chunkq_has(&s->chunks, f->index)) {
                f->has_index = false;                                /* <-chunks.WaitFor(index) */
            } else if (now >= f->deadline_ns) {                      /* <-ticker.C */
                request_chunk(s, f->index);                          /* next = false: same index */
                f->deadline_ns = now + s->cfg.chunk_request_timeout_ns;
                deadline_min(dl, f->deadline_ns);
                continue;
            } else {
                deadline_min(dl, f->deadline_ns);
                continue;
            }
        }
        if (now < f->idle_until_ns) {
            deadline_min(dl, f->idle_until_ns);
            continue;
        }
        {
            uint32_t idx;
            int      rc = cmt_ss_chunkq_allocate(&s->chunks, &idx);

            if (rc != CMT_OK) {                                      /* errDone: check again in 2 s */
                f->idle_until_ns = now + CMT_SS_IDLE_FETCHER_NS;
                deadline_min(dl, f->idle_until_ns);
                continue;
            }
            f->has_index   = true;
            f->index       = idx;
            f->deadline_ns = now + s->cfg.chunk_request_timeout_ns;
            QGP_LOG_INFO(LOG_TAG, "Fetching snapshot chunk chunk=%u total=%u",
                         (unsigned)idx, (unsigned)cmt_ss_chunkq_size(&s->chunks));
            request_chunk(s, idx);
            deadline_min(dl, f->deadline_ns);
        }
    }
}

/* ══ Sync (syncer.go:247-326) ══════════════════════════════════════════ */

/* `offerSnapshot` (:328-362). */
static step_t do_offer(cmt_ss_syncer_t *s)
{
    int result = 0;

    QGP_LOG_INFO(LOG_TAG, "Offering snapshot to ABCI app height=%llu format=%u",
                 (unsigned long long)s->snap.height, (unsigned)s->snap.format);
    if (s->host.offer_snapshot(s->host.ctx, &s->snap, &result) != CMT_OK) {
        return sync_error(s, E_FATAL, "failed to offer snapshot");           /* :346-348 */
    }
    switch (result) {
    case CMT_SS_OFFER_ACCEPT:                                                /* :350-353 */
        QGP_LOG_INFO(LOG_TAG, "Snapshot accepted, restoring");
        /* the fetchers start here (:276-281): fresh slots */
        memset(s->fetch, 0, sizeof(s->fetch));
        s->fetching  = true;
        s->phase     = PH_STATE;
        s->row_armed = false;
        return STEP_AGAIN;
    case CMT_SS_OFFER_ABORT:
        return sync_error(s, E_ABORT, "abort");                              /* :354-355 */
    case CMT_SS_OFFER_REJECT:
        return sync_error(s, E_REJECT_SNAPSHOT, "rejected by the app");      /* :356-357 */
    case CMT_SS_OFFER_REJECT_FORMAT:
        return sync_error(s, E_REJECT_FORMAT, "format rejected");            /* :358-359 */
    case CMT_SS_OFFER_REJECT_SENDER:
        return sync_error(s, E_REJECT_SENDER, "senders rejected");           /* :360-361 */
    default:
        return sync_error(s, E_FATAL, "unknown ResponseOfferSnapshot result");  /* :362-363 */
    }
}

/* The result of a provider row, in the reference's terms (:262-271). */
static step_t provider_failure(cmt_ss_syncer_t *s, int rc, const char *what)
{
    QGP_LOG_INFO(LOG_TAG, "failed to fetch and verify %s", what);
    if (rc == CMT_SS_ROW_NO_WITNESSES) {
        return sync_error(s, E_NO_WITNESSES, what);                          /* :266-268 */
    }
    return sync_error(s, E_REJECT_SNAPSHOT, what);                           /* :269 */
}

/* A PENDING provider row: stay, or give up at the 30-second deadline. */
static step_t provider_pending(cmt_ss_syncer_t *s, int64_t now, int64_t *dl,
                               const char *what)
{
    if (now >= s->row_deadline_ns) {
        QGP_LOG_INFO(LOG_TAG, "timed out fetching and verifying %s", what);
        return sync_error(s, E_REJECT_SNAPSHOT, what);     /* context deadline -> :269 */
    }
    deadline_min(dl, s->row_deadline_ns);
    deadline_min(dl, now + CMT_SS_ROW_POLL_NS);
    return STEP_WAIT;
}

/* `verifyApp` (:491-522). */
static step_t verify_app(cmt_ss_syncer_t *s)
{
    cmt_ss_info_t info;

    memset(&info, 0, sizeof(info));
    if (s->host.info(s->host.ctx, &info) != CMT_OK) {
        return sync_error(s, E_FATAL, "failed to query ABCI app for appHash");   /* :492-495 */
    }
    if (info.app_version != s->app_version) {                                    /* :499-504 */
        return sync_error(s, E_FATAL, "app version mismatch");
    }
    if (info.last_block_app_hash_len != s->snap.trusted_app_hash_len ||
        (s->snap.trusted_app_hash_len != 0 &&
         memcmp(info.last_block_app_hash, s->snap.trusted_app_hash,
                s->snap.trusted_app_hash_len) != 0)) {                           /* :505-510 */
        QGP_LOG_ERROR(LOG_TAG, "appHash verification failed");
        return sync_error(s, E_FATAL, "verification failed: app hash");
    }
    if (info.last_block_height < 0 ||
        (uint64_t)info.last_block_height != s->snap.height) {                    /* :511-517 */
        QGP_LOG_ERROR(LOG_TAG, "ABCI app reported unexpected last block height");
        return sync_error(s, E_FATAL, "verification failed: height");
    }
    QGP_LOG_INFO(LOG_TAG, "Verified ABCI app height=%llu",
                 (unsigned long long)s->snap.height);

    /* Done (:320-325): hand the state, the commit and the snapshot on. */
    s->fetching  = false;
    s->attached  = false;
    s->result.state    = s->state;
    s->result.commit   = s->commit;
    s->state           = NULL;
    s->commit          = NULL;
    s->result.snapshot = s->snap;                   /* moved: owned buffer travels */
    cmt_ss_snapshot_init(&s->snap);
    s->have_snap       = false;
    if (s->have_chunks) {
        if (cmt_ss_chunkq_close(&s->chunks) != CMT_OK) {
            QGP_LOG_ERROR(LOG_TAG, "Failed to clean up chunk queue");
        }
        s->have_chunks = false;
    }
    s->result.status = CMT_SS_SYNC_DONE;
    QGP_LOG_INFO(LOG_TAG, "Snapshot restored");
    return STEP_WAIT;
}

/* SS2-D3: charges `events` retry events to the snapshot; true when the
 * budget is spent. */
static bool charge_retries(cmt_ss_syncer_t *s, uint32_t events)
{
    if (events > UINT32_MAX - s->retries) {
        s->retries = UINT32_MAX;
    } else {
        s->retries += events;
    }
    return s->retries > s->cfg.max_snapshot_retries;
}

/* One ApplySnapshotChunk and its consequences (:364-419). */
static step_t apply_one(cmt_ss_syncer_t *s, uint8_t *data, size_t len,
                        uint32_t index, const char *sender)
{
    cmt_ss_apply_resp_t resp;
    size_t              i;
    uint32_t            events;
    bool                over;
    int                 rc;

    memset(&resp, 0, sizeof(resp));
    rc = s->host.apply_snapshot_chunk(s->host.ctx, index, data, len, sender, &resp);
    free(data);
    if (rc != CMT_OK) {
        return sync_error(s, E_FATAL, "failed to apply chunk");               /* :383-385 */
    }
    QGP_LOG_INFO(LOG_TAG, "Applied snapshot chunk to ABCI app chunk=%u total=%u",
                 (unsigned)index, (unsigned)cmt_ss_chunkq_size(&s->chunks));

    /* Discard and refetch any chunks as requested by the app (:392-398). */
    for (i = 0; i < resp.n_refetch; i++) {
        if (cmt_ss_chunkq_discard(&s->chunks, resp.refetch_chunks[i]) != CMT_OK) {
            return sync_error(s, E_FATAL, "failed to discard chunk");
        }
    }
    /* Reject any senders as requested by the app (:400-411). */
    for (i = 0; i < resp.n_reject_senders; i++) {
        const char *who = resp.reject_senders[i];

        if (who != NULL && who[0] != '\0') {
            cmt_ss_pool_reject_peer(&s->pool, who);
            if (cmt_ss_chunkq_discard_sender(&s->chunks, who) != CMT_OK) {
                return sync_error(s, E_FATAL, "failed to reject sender");
            }
        }
    }

    /* SS2-D3: a retry, a snapshot retry and every refetched chunk cost one. */
    events = (uint32_t)(resp.n_refetch > UINT32_MAX ? UINT32_MAX : resp.n_refetch);
    if (resp.result == CMT_SS_APPLY_RETRY || resp.result == CMT_SS_APPLY_RETRY_SNAPSHOT) {
        events++;
    }
    over = events != 0 && charge_retries(s, events);
    if (over && (resp.result == CMT_SS_APPLY_ACCEPT || resp.result == CMT_SS_APPLY_RETRY ||
                 resp.result == CMT_SS_APPLY_RETRY_SNAPSHOT)) {
        return sync_error(s, E_REJECT_SNAPSHOT, "retry budget spent");
    }

    switch (resp.result) {
    case CMT_SS_APPLY_ACCEPT:
        return STEP_AGAIN;
    case CMT_SS_APPLY_ABORT:
        return sync_error(s, E_ABORT, "abort");
    case CMT_SS_APPLY_RETRY:
        cmt_ss_chunkq_retry(&s->chunks, index);                              /* :412-413 */
        return STEP_AGAIN;
    case CMT_SS_APPLY_RETRY_SNAPSHOT:
        return sync_error(s, E_RETRY_SNAPSHOT, "retry snapshot");
    case CMT_SS_APPLY_REJECT_SNAPSHOT:
        /* DV-16: invalid content rejects its advertisers too (opt-in) */
        return sync_error(s, s->cfg.reject_advertisers_of_invalid
                                 ? E_REJECT_INVALID : E_REJECT_SNAPSHOT,
                          "rejected by the app");
    default:
        return sync_error(s, E_FATAL, "unknown ResponseApplySnapshotChunk result");
    }
}

/* The apply loop of `applyChunks` (:364-419), at most `apply_per_tick`
 * chunks per tick; ends in `verifyApp`. */
static step_t apply_phase(cmt_ss_syncer_t *s, int64_t now, int64_t *dl)
{
    uint32_t budget;

    for (budget = 0; budget < s->cfg.apply_per_tick; budget++) {
        uint8_t *data = NULL;
        size_t   len = 0;
        uint32_t index = 0;
        char     sender[CMT_P2P_ID_CAP];
        int      rc = cmt_ss_chunkq_next(&s->chunks, &data, &len, &index, sender);

        if (rc == CMT_SS_DONE) {
            return verify_app(s);                                            /* :367-369 */
        }
        if (rc == CMT_SS_WAIT) {
            /* `Next()` starts chunkTimeout when it begins to wait (chunks.go:246). */
            if (!s->waiting || s->wait_index != index) {
                s->waiting       = true;
                s->wait_index    = index;
                s->wait_since_ns = now;
            }
            if (now - s->wait_since_ns >= CMT_SS_CHUNK_TIMEOUT_NS) {
                return sync_error(s, E_TIMEOUT, "timed out waiting for chunk");   /* errTimeout */
            }
            deadline_min(dl, s->wait_since_ns + CMT_SS_CHUNK_TIMEOUT_NS);
            return STEP_WAIT;
        }
        if (rc != CMT_OK) {
            return sync_error(s, E_FATAL, "failed to fetch chunk");          /* :370-371 */
        }
        s->waiting = false;
        if (apply_one(s, data, len, index, sender) == STEP_WAIT) {
            return STEP_WAIT;                       /* the sync ended */
        }
        if (s->phase != PH_APPLY || !s->attached) {
            return STEP_AGAIN;                      /* retried / rejected: the loop restarts */
        }
    }
    deadline_min(dl, now);                          /* more to apply: tick again at once */
    return STEP_WAIT;
}

/* ══ the state machine ════════════════════════════════════════════════ */

static step_t run_phase(cmt_ss_syncer_t *s, int64_t now, int64_t *dl)
{
    switch (s->phase) {
    case PH_DISCOVER:
        if (now < s->wake_ns) {
            deadline_min(dl, s->wake_ns);
            return STEP_WAIT;
        }
        s->phase = PH_PICK;
        return STEP_AGAIN;

    case PH_PICK:
        if (!s->have_snap) {                                         /* :164-166 */
            if (!cmt_ss_pool_best(&s->pool, &s->snap)) {
                cmt_ss_msg_t m;
                uint8_t      buf[8];
                size_t       n = 0;

                if (s->discovery_ns == 0) {
                    return fail(s, CMT_SS_FAIL_NO_SNAPSHOTS, "no suitable snapshots found");  /* :175-177 */
                }
                cmt_ss_msg_init(&m);                                 /* retryHook (:178) */
                m.kind = CMT_SS_MSG_SNAPSHOTS_REQUEST;
                if (cmt_ss_msg_marshal(&m, buf, sizeof(buf), &n) == CMT_OK) {
                    s->host.broadcast(s->host.ctx, CMT_SS_SNAPSHOT_CHANNEL, buf, n);
                }
                QGP_LOG_INFO(LOG_TAG, "Discovering snapshots");      /* :179 */
                s->wake_ns = now + s->discovery_ns;                  /* :180 */
                s->phase   = PH_DISCOVER;
                return STEP_AGAIN;
            }
            s->have_snap = true;            s->retries   = 0;
        }
        if (!s->have_chunks) {                                       /* :183-189 */
            int rc = cmt_ss_chunkq_init(&s->chunks, &s->snap, s->cfg.temp_dir);

            if (rc != CMT_OK) {
                return fail(s, CMT_SS_FAIL_CHUNK_QUEUE, "failed to create chunk queue");
            }
            s->have_chunks = true;
        }
        s->attached  = true;                                         /* :250-253 */
        s->phase     = PH_APPHASH;
        s->row_armed = false;
        return STEP_AGAIN;

    case PH_APPHASH: {
        int rc;

        if (!s->row_armed) {
            s->row_armed       = true;
            s->row_deadline_ns = now + CMT_SS_PROVIDER_TIMEOUT_NS;   /* :261 */
        }
        s->snap.trusted_app_hash_len = 0;
        rc = s->host.app_hash(s->host.ctx, s->snap.height, s->snap.trusted_app_hash,
                              &s->snap.trusted_app_hash_len);
        if (rc == CMT_SS_ROW_PENDING) {
            return provider_pending(s, now, dl, "app hash");
        }
        if (rc != CMT_OK || s->snap.trusted_app_hash_len > CMT_TMHASH_SIZE) {
            s->snap.trusted_app_hash_len = 0;
            return provider_failure(s, rc == CMT_OK ? CMT_REJECT : rc, "app hash");
        }
        s->row_armed = false;
        return do_offer(s);                                          /* :276 */
    }

    case PH_STATE: {
        int rc;

        if (!s->row_armed) {                                         /* pctx (:287) */
            s->row_armed       = true;
            s->row_deadline_ns = now + CMT_SS_PROVIDER_TIMEOUT_NS;
        }
        rc = s->host.state(s->host.ctx, s->snap.height, &s->state, &s->app_version);
        if (rc == CMT_SS_ROW_PENDING) {
            return provider_pending(s, now, dl, "state");
        }
        if (rc != CMT_OK) {
            s->state = NULL;
            return provider_failure(s, rc, "state");                 /* :290-299 */
        }
        s->phase = PH_COMMIT;
        return STEP_AGAIN;
    }

    case PH_COMMIT: {
        int rc = s->host.commit(s->host.ctx, s->snap.height, &s->commit);

        if (rc == CMT_SS_ROW_PENDING) {
            return provider_pending(s, now, dl, "commit");
        }
        if (rc != CMT_OK) {
            s->commit = NULL;
            return provider_failure(s, rc, "commit");                /* :300-307 */
        }
        s->row_armed = false;
        s->waiting   = false;
        s->phase     = PH_APPLY;
        return STEP_AGAIN;
    }

    case PH_APPLY:
        return apply_phase(s, now, dl);
    }
    return STEP_WAIT;
}

int cmt_ss_syncer_tick(cmt_ss_syncer_t *s, int64_t *out_deadline_ns)
{
    int64_t now = 0;
    int64_t dl  = INT64_MAX;
    int     steps;

    if (s == NULL) {
        return CMT_FAULT;
    }
    if (read_mono(s, &now) != CMT_OK) {
        return CMT_FAULT;
    }
    for (steps = 0; s->result.status == CMT_SS_SYNC_RUNNING; steps++) {
        if (steps >= MAX_STEPS) {
            deadline_min(&dl, now);               /* yield; the next tick continues */
            break;
        }
        if (run_phase(s, now, &dl) == STEP_WAIT) {
            break;
        }
    }
    if (s->result.status == CMT_SS_SYNC_RUNNING && s->fetching) {
        fetch_tick(s, now, &dl);
    }
    if (out_deadline_ns != NULL) {
        *out_deadline_ns = s->result.status == CMT_SS_SYNC_RUNNING ? dl : INT64_MAX;
    }
    return CMT_OK;
}

void cmt_ss_syncer_cancel(cmt_ss_syncer_t *s)
{
    if (s != NULL && s->result.status == CMT_SS_SYNC_RUNNING) {
        (void)fail(s, CMT_SS_FAIL_CANCELED, "canceled");
    }
}

cmt_ss_sync_status_t cmt_ss_syncer_status(const cmt_ss_syncer_t *s)
{
    return s == NULL ? CMT_SS_SYNC_FAILED : s->result.status;
}

int cmt_ss_syncer_take_result(cmt_ss_syncer_t *s, cmt_ss_result_t *out)
{
    if (s == NULL || out == NULL) {
        return CMT_FAULT;
    }
    if (s->result.status == CMT_SS_SYNC_RUNNING || s->result_taken) {
        return CMT_REJECT;
    }
    *out = s->result;
    memset(&s->result, 0, sizeof(s->result));
    s->result.status = out->status;
    s->result_taken  = true;
    return CMT_OK;
}

cmt_ss_pool_t *cmt_ss_syncer_pool(cmt_ss_syncer_t *s)
{
    return s == NULL ? NULL : &s->pool;
}

uint32_t cmt_ss_syncer_retries(const cmt_ss_syncer_t *s)
{
    return s == NULL ? 0u : s->retries;
}

bool cmt_ss_syncer_chunks_attached(const cmt_ss_syncer_t *s)
{
    return s != NULL && s->attached;
}
