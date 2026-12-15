/**
 * @file nodus_witness_ss_joiner.c
 * @brief State sync SS-4: the joiner's driver. Contract:
 *        nodus_witness_ss_joiner.h.
 */

#include "witness/nodus_witness_ss_joiner.h"

#include "crypto/utils/qgp_log.h"

#include <stdlib.h>
#include <string.h>

#define LOG_TAG "W_SS_JOINER"

struct nodus_ss_joiner {
    nodus_ss_joiner_cfg_t cfg;
    nodus_ss_app_t       *app;
    cmt_ss_syncer_t      *syncer;
    cmt_ss_host_t         host;       /* what the syncer sees (ctx = this) */
    nsj_status_t          status;
    cmt_ss_fail_t         fail;
    const char           *detail;
};

/* ── forwarders: one ctx for every row (cmt_ss_host_t), so the joiner
 *    receives each call and passes it on with its own context ─────────── */

static bool f_send(void *c, const char *peer, uint8_t ch, const uint8_t *m,
                   size_t n) {
    nodus_ss_joiner_t *j = c;
    return j->cfg.io.send ? j->cfg.io.send(j->cfg.io.ctx, peer, ch, m, n)
                          : false;
}
static void f_broadcast(void *c, uint8_t ch, const uint8_t *m, size_t n) {
    nodus_ss_joiner_t *j = c;
    if (j->cfg.io.broadcast) j->cfg.io.broadcast(j->cfg.io.ctx, ch, m, n);
}
static void f_stop(void *c, const char *peer, int reason) {
    nodus_ss_joiner_t *j = c;
    if (j->cfg.io.stop_peer_for_error)
        j->cfg.io.stop_peer_for_error(j->cfg.io.ctx, peer, reason);
}
static int f_app_hash(void *c, uint64_t h, uint8_t out[CMT_TMHASH_SIZE],
                      size_t *len) {
    nodus_ss_joiner_t *j = c;
    return j->cfg.io.app_hash(j->cfg.io.ctx, h, out, len);
}
static int f_state(void *c, uint64_t h, void **hd, uint64_t *ver) {
    nodus_ss_joiner_t *j = c;
    return j->cfg.io.state(j->cfg.io.ctx, h, hd, ver);
}
static int f_commit(void *c, uint64_t h, void **hd) {
    nodus_ss_joiner_t *j = c;
    return j->cfg.io.commit(j->cfg.io.ctx, h, hd);
}
static void f_release(void *c, void *hd) {
    nodus_ss_joiner_t *j = c;
    if (j->cfg.io.release_handle) j->cfg.io.release_handle(j->cfg.io.ctx, hd);
}
/* the ABCI rows take the adapter as ctx: wrappers pass j->app */
static int f_list(void *c, const cmt_ss_snapshot_t **o, size_t *n) {
    return nodus_ss_app_row_list(((nodus_ss_joiner_t *)c)->app, o, n);
}
static int f_load(void *c, uint64_t h, uint32_t f, uint32_t i,
                  const uint8_t **ck, size_t *l, bool *found) {
    return nodus_ss_app_row_load_chunk(((nodus_ss_joiner_t *)c)->app, h, f, i,
                                       ck, l, found);
}
static int f_offer(void *c, const cmt_ss_snapshot_t *s, int *r) {
    return nodus_ss_app_row_offer(((nodus_ss_joiner_t *)c)->app, s, r);
}
static int f_apply(void *c, uint32_t i, const uint8_t *ck, size_t l,
                   const char *who, cmt_ss_apply_resp_t *r) {
    return nodus_ss_app_row_apply(((nodus_ss_joiner_t *)c)->app, i, ck, l, who,
                                  r);
}
static int f_info(void *c, cmt_ss_info_t *o) {
    return nodus_ss_app_row_info(((nodus_ss_joiner_t *)c)->app, o);
}

nodus_ss_joiner_t *nodus_ss_joiner_new(const nodus_ss_joiner_cfg_t *cfg) {
    if (!cfg || !cfg->finish || !cfg->io.app_hash || !cfg->io.state ||
        !cfg->io.commit || !cfg->io.mono)
        return NULL;
    nodus_ss_joiner_t *j = calloc(1, sizeof(*j));
    if (!j) return NULL;
    j->cfg = *cfg;
    j->cfg.ss.reject_advertisers_of_invalid = true;      /* DV-16 */
    j->app = nodus_ss_app_new(&j->cfg.app);
    if (!j->app) { free(j); return NULL; }
    j->host.ctx = j;
    j->host.send = f_send;
    j->host.broadcast = f_broadcast;
    j->host.stop_peer_for_error = f_stop;
    j->host.list_snapshots = f_list;
    j->host.load_snapshot_chunk = f_load;
    j->host.offer_snapshot = f_offer;
    j->host.apply_snapshot_chunk = f_apply;
    j->host.info = f_info;
    j->host.app_hash = f_app_hash;
    j->host.state = f_state;
    j->host.commit = f_commit;
    j->host.release_handle = f_release;
    j->host.mono = j->cfg.io.mono;
    j->host.mono_ctx = j->cfg.io.mono_ctx;
    j->syncer = cmt_ss_syncer_new(&j->cfg.ss, &j->host);
    if (!j->syncer) { nodus_ss_app_free(j->app); free(j); return NULL; }
    j->status = NSJ_RUNNING;
    return j;
}

void nodus_ss_joiner_free(nodus_ss_joiner_t *j) {
    if (!j) return;
    cmt_ss_syncer_free(j->syncer);
    nodus_ss_app_free(j->app);
    free(j);
}

cmt_ss_syncer_t *nodus_ss_joiner_syncer(nodus_ss_joiner_t *j) {
    return j ? j->syncer : NULL;
}
nodus_ss_app_t *nodus_ss_joiner_app(nodus_ss_joiner_t *j) {
    return j ? j->app : NULL;
}
nsj_status_t nodus_ss_joiner_status(const nodus_ss_joiner_t *j) {
    return j ? j->status : NSJ_FAILED;
}
cmt_ss_fail_t nodus_ss_joiner_reason(const nodus_ss_joiner_t *j,
                                     const char **detail) {
    if (detail) *detail = j ? j->detail : NULL;
    return j ? j->fail : CMT_SS_FAIL_NONE;
}

nsj_status_t nodus_ss_joiner_tick(nodus_ss_joiner_t *j, int64_t *deadline_ns) {
    if (!j) return NSJ_FAILED;
    if (deadline_ns) *deadline_ns = INT64_MAX;
    if (j->status != NSJ_RUNNING) return j->status;
    if (cmt_ss_syncer_tick(j->syncer, deadline_ns) != CMT_OK) {
        j->status = NSJ_FAILED;
        j->fail = CMT_SS_FAIL_RESTORE_FAILED;
        j->detail = "the syncer tick failed";
        return j->status;
    }
    cmt_ss_sync_status_t st = cmt_ss_syncer_status(j->syncer);
    if (st == CMT_SS_SYNC_RUNNING) return j->status;
    cmt_ss_result_t r;
    memset(&r, 0, sizeof(r));
    if (cmt_ss_syncer_take_result(j->syncer, &r) != CMT_OK) {
        j->status = NSJ_FAILED;
        j->fail = CMT_SS_FAIL_RESTORE_FAILED;
        j->detail = "the syncer result could not be taken";
        return j->status;
    }
    if (st == CMT_SS_SYNC_FAILED) {
        j->status = NSJ_FAILED;
        j->fail = r.fail;
        j->detail = r.detail;
        QGP_LOG_ERROR(LOG_TAG, "state sync join stopped: %s",
                      r.detail ? r.detail : "?");
        cmt_ss_result_release(&r, &j->host);
        return j->status;
    }
    /* DONE: the restore verified (verifyApp passed): hand it on, once */
    nodus_ss_app_result_t res;
    if (nodus_ss_app_take_result(j->app, &res) != 0) {
        j->status = NSJ_FAILED;
        j->fail = CMT_SS_FAIL_RESTORE_FAILED;
        j->detail = "the syncer finished but the adapter holds no restore";
        cmt_ss_result_release(&r, &j->host);
        return j->status;
    }
    int fr = j->cfg.finish(j->cfg.finish_ctx, &res, &r);
    cmt_ss_result_release(&r, &j->host);
    if (fr != 0) {
        j->status = NSJ_FAILED;
        j->fail = NSJ_FAIL_FINISH;
        j->detail = "the finishing step (backfill, durable unit, adoption) "
                    "failed";
        QGP_LOG_ERROR(LOG_TAG, "%s", j->detail);
    } else {
        j->status = NSJ_DONE;
    }
    return j->status;
}
