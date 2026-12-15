/**
 * @file nodus_witness_ss_root.c
 * @brief State sync SS-R: the root sources of the state provider. Contract:
 *        nodus_witness_ss_root.h.
 */

#include "witness/nodus_witness_ss_root.h"

#include "crypto/utils/qgp_log.h"

#include <stdlib.h>
#include <string.h>

#define LOG_TAG "W_SS_ROOT"

/* ══ R1 ═══════════════════════════════════════════════════════════════ */

struct nss_root_r1 {
    nss_r1_t *r;
    int64_t   window, margin;
    bool      prepared;          /* a prepare(S) has ended with `last`      */
    int64_t   prepared_s;
    int       last_rc;           /* CMT_OK / CMT_REJECT of that prepare     */
    bool      stale;             /* that prepare failed the recency rule    */
    nss_r1_result_t last;
    bool      terminal;          /* ATTACK / UNRESOLVED latched             */
    nss_r1_result_t term;
};

nss_root_r1_t *nss_root_r1_new(const nss_r1_config_t *cfg,
                               const nss_r1_host_t *host,
                               int64_t recent_window, int64_t recent_margin)
{
    nss_root_r1_t *x;

    if (!cfg || !host || recent_window < 1 || recent_margin < 0) return NULL;
    x = (nss_root_r1_t *)calloc(1, sizeof(*x));
    if (!x) return NULL;
    x->r = nss_r1_new(cfg, host);
    if (!x->r) { free(x); return NULL; }
    x->window = recent_window;
    x->margin = recent_margin;
    return x;
}

void nss_root_r1_free(nss_root_r1_t *x)
{
    if (!x) return;
    nss_r1_free(x->r);
    free(x);
}

int64_t nss_root_r1_trusted_height(const nss_root_r1_t *x)
{
    return x ? nss_r1_trusted_height(x->r) : 0;
}

/* a terminal outcome, once seen, answers every later call */
static void latch(nss_root_r1_t *x, const nss_r1_result_t *res)
{
    if (!x->terminal &&
        (res->code == NSS_R1_ATTACK || res->code == NSS_R1_UNRESOLVED)) {
        x->terminal = true;
        x->term = *res;
    }
}

static int terminal_answer(const nss_root_r1_t *x, nss_r1_result_t *res)
{
    *res = x->term;
    return CMT_REJECT;
}

int nss_root_r1_walk(nss_root_r1_t *x, int64_t target, nss_r1_result_t *res)
{
    nss_r1_result_t local;
    int rc;

    if (!x || !res) return CMT_FAULT;
    memset(res, 0, sizeof(*res));
    res->code = NSS_R1_OK;
    if (x->terminal) return terminal_answer(x, res);
    if (nss_r1_trusted_height(x->r) == 0) {
        rc = nss_r1_anchor(x->r, &local);
        if (rc != CMT_OK) { *res = local; return rc; }
    }
    if (target <= nss_r1_trusted_height(x->r)) return CMT_OK;
    rc = nss_r1_walk_to(x->r, target, &local);
    *res = local;
    if (rc != CMT_OK) latch(x, res);
    return rc;
}

int nss_root_r1_screen(nss_root_r1_t *x, nss_r1_result_t *res)
{
    nss_r1_result_t local;
    int64_t newest;
    int rc;

    if (!x || !res) return CMT_FAULT;
    memset(res, 0, sizeof(*res));
    res->code = NSS_R1_OK;
    if (x->terminal) return terminal_answer(x, res);
    newest = nss_r1_trusted_height(x->r);
    if (newest < 1) return CMT_OK;                /* nothing walked yet     */
    rc = nss_r1_detect(x->r, newest, newest, &local);
    *res = local;
    if (rc == CMT_FAULT) return CMT_FAULT;
    if (rc != CMT_OK &&
        (local.code == NSS_R1_ATTACK || local.code == NSS_R1_UNRESOLVED)) {
        latch(x, res);
        return CMT_REJECT;
    }
    return CMT_OK;
}

int nss_root_r1_prepare(nss_root_r1_t *x, int64_t S, nss_r1_result_t *res)
{
    nss_r1_result_t local;
    int64_t newest;
    int rc;

    if (!x || !res || S < 1) return CMT_FAULT;
    memset(res, 0, sizeof(*res));
    res->code = NSS_R1_OK;
    if (x->terminal) return terminal_answer(x, res);
    if (x->prepared && x->prepared_s == S) {      /* idempotent per snapshot */
        *res = x->last;
        return x->last_rc;
    }
    x->prepared = false;
    x->stale = false;

    /* A snapshot whose S+2 lies above the highest height any peer
     * advertises now cannot be verified: no peer can serve that header, and
     * the walk toward it would hold the worker for the whole provider
     * deadline of every honest snapshot offered after it (a forged
     * advertisement far above the chain, plan 6 T-HX15). Refuse it at once
     * with the no-data reason, without a request and without latching or
     * remembering the answer: the chain advancing makes the same S usable
     * later. No advertisement at all leaves the walk as it was. */
    {
        int64_t high = nss_r1_advertised_high(x->r);

        if (high >= 1 && S + 2 > high &&
            S + 2 > nss_r1_trusted_height(x->r)) {
            memset(&local, 0, sizeof(local));
            local.code   = NSS_R1_FAILED;
            local.reason = NSS_R1_WHY_NO_DATA;
            local.height = S;
            *res = local;
            QGP_LOG_WARN(LOG_TAG, "snapshot %lld: its header %lld lies above "
                         "the highest height any peer advertises (%lld)",
                         (long long)S, (long long)(S + 2), (long long)high);
            return CMT_REJECT;
        }
    }

    rc = nss_root_r1_walk(x, S + 2, &local);          /* anchor + walk to S+2 */
    if (rc != CMT_OK) {
        *res = local;
        /* an abandoned walk is no verdict on S: not remembered, so the
         * same S asked again is walked again */
        if (rc == CMT_REJECT && !x->terminal &&
            !(local.code == NSS_R1_FAILED &&
              local.reason == NSS_R1_WHY_CANCELLED)) {
            x->prepared = true; x->prepared_s = S; x->last_rc = rc;
            x->last = local;
        }
        return rc;
    }
    newest = nss_r1_trusted_height(x->r);             /* >= S + 2 */
    if (!nss_r1_snapshot_recent(S, newest, x->window, x->margin)) {
        /* plan 4.4 item 2: S..S+2 must lie inside every honest pruned
         * node's retention; otherwise the joiner picks a newer snapshot */
        memset(&local, 0, sizeof(local));
        local.code   = NSS_R1_FAILED;
        local.reason = NSS_R1_WHY_NO_DATA;
        local.height = S;
        *res = local;
        x->prepared = true; x->prepared_s = S; x->last_rc = CMT_REJECT;
        x->last = local;
        x->stale = true;
        QGP_LOG_WARN(LOG_TAG, "snapshot %lld is too old for the newest "
                     "height %lld: a newer snapshot is needed",
                     (long long)S, (long long)newest);
        return CMT_REJECT;
    }
    rc = nss_r1_detect(x->r, S + 2, newest, &local);
    *res = local;
    if (rc == CMT_FAULT) return CMT_FAULT;
    if (rc != CMT_OK) latch(x, res);
    x->prepared = true; x->prepared_s = S; x->last_rc = rc; x->last = local;
    return rc;
}

int nss_root_r1_terminal(const nss_root_r1_t *x, nss_r1_result_t *res)
{
    if (!x || !res) return NSS_R1_BAD_CONFIG;
    if (!x->terminal) {
        memset(res, 0, sizeof(*res));
        res->code = NSS_R1_OK;
        return NSS_R1_OK;
    }
    *res = x->term;
    return x->term.code;
}

/* ── the provider's row ───────────────────────────────────────────────── */

static int r1_light_block(void *ctx, int64_t height, cmt_light_block_buf_t *out,
                          bool *backwards, int *root_code)
{
    nss_root_r1_t *x = ctx;
    nss_r1_result_t res;
    int rc;

    if (backwards) *backwards = false;          /* reached FORWARDS (DV-11) */
    if (!x || !out) return CMT_FAULT;
    if (x->terminal) {
        if (root_code) *root_code = x->term.code;
        return CMT_REJECT;
    }
    if (!x->prepared || height < x->prepared_s || height > x->prepared_s + 2) {
        if (root_code) *root_code = NSS_ROOT_R1_NOT_PREPARED;
        return CMT_REJECT;
    }
    if (x->last_rc != CMT_OK) {
        if (root_code)
            *root_code = x->stale ? NSS_ROOT_R1_STALE : x->last.code;
        return CMT_REJECT;
    }
    rc = nss_r1_verify_at(x->r, height, out, &res);
    if (rc != CMT_OK) {
        latch(x, &res);                       /* an equivocating primary */
        if (root_code) *root_code = res.code;
    }
    return rc;
}

/* The witnesses of DV-11 under R1: the peers nss_r1_witness_count counts,
 * defined in nodus_witness_ss_r1.h (the supplier of a set cannot
 * corroborate its own ProposerPriority vector — final-review blue team,
 * finding 2). */
static size_t r1_witness_count(void *ctx)
{
    const nss_root_r1_t *x = ctx;

    return x ? nss_r1_witness_count(x->r) : 0u;
}

static int r1_witness_light_block(void *ctx, size_t i, int64_t height,
                                  cmt_light_block_buf_t *out,
                                  cmt_light_provider_error_t *err)
{
    nss_root_r1_t *x = ctx;
    int rc;

    if (!x || !out) return CMT_FAULT;
    rc = nss_r1_witness_block(x->r, i, height, out);
    if (rc != CMT_OK && rc != CMT_FAULT && err) {
        err->code = CMT_LIGHT_PROVIDER_ERR_NO_RESPONSE;
        err->reason = 0;
    }
    return rc;
}

void nss_root_r1_source(nss_root_r1_t *x, nodus_ss_root_source_t *out)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->ctx = x;
    out->kind = NODUS_SS_ROOT_R1;
    out->priority_cross_check = true;   /* the R1 detector compares hashes only */
    out->light_block = r1_light_block;
    out->witness_count = r1_witness_count;
    out->witness_light_block = r1_witness_light_block;
}

/* ══ manual and stored roots ══════════════════════════════════════════ */

struct nss_root_lc {
    cmt_light_client_t       *c;
    int                       kind;
    cmt_light_client_peer_t  *witnesses;       /* copy, original order    */
    size_t                    n_witnesses;
    cmt_time_t              (*now)(void *);
    void                     *now_ctx;
    int                       last_error;
};

int nss_root_lc_new(const nss_root_lc_config_t *cfg, nss_root_lc_t **out,
                    cmt_light_client_error_t *err)
{
    nss_root_lc_t *x;
    cmt_light_client_error_t local;
    cmt_light_trust_options_t trust;
    int rc;

    if (out) *out = NULL;
    if (!cfg || !out || !cfg->now || !cfg->store || !cfg->chain_id ||
        cfg->trusting_period_ns <= 0 ||
        (cfg->has_root && cfg->trust_height < 1))
        return CMT_FAULT;
    if (!err) err = &local;
    memset(err, 0, sizeof(*err));
    x = (nss_root_lc_t *)calloc(1, sizeof(*x));
    if (!x) return CMT_FAULT;
    x->now = cfg->now;
    x->now_ctx = cfg->now_ctx;
    x->kind = cfg->has_root ? NODUS_SS_ROOT_MANUAL : NODUS_SS_ROOT_STORED;
    if (cfg->n_witnesses > 0) {
        x->witnesses = (cmt_light_client_peer_t *)calloc(
            cfg->n_witnesses, sizeof(*x->witnesses));
        if (!x->witnesses) { free(x); return CMT_FAULT; }
        memcpy(x->witnesses, cfg->witnesses,
               cfg->n_witnesses * sizeof(*x->witnesses));
        x->n_witnesses = cfg->n_witnesses;
    }
    if (cfg->has_root) {
        memset(&trust, 0, sizeof(trust));
        trust.period = cfg->trusting_period_ns;
        trust.height = cfg->trust_height;
        trust.hash = cfg->trust_hash;
        trust.hash_len = CMT_TMHASH_SIZE;
        rc = cmt_light_client_new(cfg->chain_id, cfg->chain_id_len, &trust,
                                  &cfg->primary, cfg->witnesses,
                                  cfg->n_witnesses, cfg->store, &cfg->opts,
                                  &x->c, err);
    } else {
        rc = cmt_light_client_new_from_trusted_store(
            cfg->chain_id, cfg->chain_id_len, cfg->trusting_period_ns,
            &cfg->primary, cfg->witnesses, cfg->n_witnesses, cfg->store,
            &cfg->opts, &x->c, err);
    }
    if (rc != CMT_OK) {
        free(x->witnesses);
        free(x);
        return rc;
    }
    *out = x;
    return CMT_OK;
}

void nss_root_lc_free(nss_root_lc_t *x)
{
    if (!x) return;
    cmt_light_client_free(x->c);
    free(x->witnesses);
    free(x);
}

bool nss_root_lc_locked(const nss_root_lc_t *x)
{
    return x && cmt_light_client_attack_locked(x->c);
}

int nss_root_lc_last_error(const nss_root_lc_t *x)
{
    return x ? x->last_error : 0;
}

static int lc_light_block(void *ctx, int64_t height, cmt_light_block_buf_t *out,
                          bool *backwards, int *root_code)
{
    nss_root_lc_t *x = ctx;
    cmt_light_client_error_t err;
    int64_t first = 0;
    int rc;

    if (backwards) *backwards = false;
    if (!x || !out) return CMT_FAULT;
    /* "reached BACKWARDS" = below the lowest block the client trusted when
     * this call began: the client then walks the hash chain down (:933-979)
     * and runs no detector (DV-11 supplies it) */
    if (cmt_light_client_first_trusted_height(x->c, &first) == CMT_OK &&
        first > 0 && height < first && backwards)
        *backwards = true;
    memset(&err, 0, sizeof(err));
    rc = cmt_light_client_verify_light_block_at_height(
        x->c, height, x->now(x->now_ctx), out, &err);
    if (rc != CMT_OK) {
        x->last_error = err.code;
        if (root_code) *root_code = err.code;
        if (backwards) *backwards = false;
    }
    return rc;
}

static size_t lc_witness_count(void *ctx)
{
    const nss_root_lc_t *x = ctx;
    return x ? x->n_witnesses : 0;
}

static int lc_witness_light_block(void *ctx, size_t i, int64_t height,
                                  cmt_light_block_buf_t *out,
                                  cmt_light_provider_error_t *err)
{
    nss_root_lc_t *x = ctx;
    if (!x || i >= x->n_witnesses || !out) return CMT_FAULT;
    return x->witnesses[i].provider.light_block(
        x->witnesses[i].provider.ctx, height, out, err);
}

void nss_root_lc_source(nss_root_lc_t *x, nodus_ss_root_source_t *out)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->ctx = x;
    out->kind = x ? x->kind : NODUS_SS_ROOT_MANUAL;
    out->light_block = lc_light_block;
    out->witness_count = lc_witness_count;
    out->witness_light_block = lc_witness_light_block;
}
