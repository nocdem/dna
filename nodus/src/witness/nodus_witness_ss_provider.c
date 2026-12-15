/**
 * @file nodus_witness_ss_provider.c
 * @brief State sync SS-3 core - the state provider. See the header for the
 *        governing records, the reference and the labelled deviations.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "witness/nodus_witness_ss_provider.h"

#include <stdlib.h>
#include <string.h>

#include "crypto/utils/qgp_log.h"

#include "dnac/cmt_block.h"
#include "dnac/cmt_light_detector.h"   /* cmt_light_priorities_equal (K25-3) */
#include "dnac/cmt_merkle.h"
#include "dnac/cmt_validator_set.h"

#define LOG_TAG "WITNESS-SS-PROV"

/* The software string must fit the state's field (cmt_state.c:478-486
 * copies the same constant the same way). */
_Static_assert(sizeof(CMT_SOFTWARE_VERSION) <= CMT_STATE_SOFTWARE_MAX,
               "CMT_SOFTWARE_VERSION must fit cmt_state_version_t.software");

struct nodus_ss_provider {
    uint8_t                    chain_id[CMT_PB_CHAINID_MAX];
    size_t                     chain_id_len;
    int64_t                    initial_height;
    uint64_t                   block_protocol;
    size_t                     min_witnesses;
    nodus_ss_root_source_t     root;
    int                      (*consensus_params)(void *ctx, int64_t height,
                                                 cmt_consensus_params_t *out);
    void                      *params_ctx;
};

/* ══ small helpers ════════════════════════════════════════════════════ */

static void err_set(nodus_ss_error_t *err, int code, int64_t height,
                    size_t index, int root_code)
{
    if (err != NULL) {
        err->code      = code;
        err->height    = height;
        err->index     = index;
        err->root_code = root_code;
    }
}

static bool bytes_eq(const uint8_t *a, size_t alen,
                     const uint8_t *b, size_t blen)
{
    return alen == blen && (alen == 0u || memcmp(a, b, alen) == 0);
}

/* ValidatorSet.Hash() with the leaf scratch heap-allocated (the stack
 * cannot hold CMT_VALSET_MAX leaves). CMT_OK, CMT_REJECT, CMT_FAULT. */
static int vset_hash(const cmt_validator_set_t *vs,
                     uint8_t out[CMT_TMHASH_SIZE])
{
    size_t             cap;
    uint8_t           *scratch;
    cmt_merkle_item_t *items;
    int                rc;

    if (vs == NULL || vs->validators_len > (size_t)CMT_VALSET_MAX) {
        return CMT_FAULT;
    }
    cap     = vs->validators_len * (size_t)CMT_VALIDATOR_BYTES_MAX;
    scratch = (uint8_t *)malloc(cap != 0u ? cap : 1u);
    items   = (cmt_merkle_item_t *)malloc(
                  (vs->validators_len != 0u ? vs->validators_len : 1u) *
                  sizeof(*items));
    if (scratch == NULL || items == NULL) {
        free(scratch);
        free(items);
        return CMT_FAULT;
    }
    rc = cmt_validator_set_hash(vs, scratch, cap, items,
                                vs->validators_len, out);
    free(scratch);
    free(items);
    return rc;
}

/* Header.Hash(); anything but CMT_OK is the header's failure. */
static int header_hash(const cmt_header_t *h, uint8_t out[CMT_TMHASH_SIZE])
{
    int rc = cmt_header_hash(h, out);

    if (rc == CMT_OK) {
        return CMT_OK;
    }
    return rc == CMT_FAULT ? CMT_FAULT : CMT_REJECT;
}

/* The members a verified light block must have, at the height asked, on
 * this chain, and LightBlock.ValidateBasic. CMT_OK, CMT_REJECT, CMT_FAULT. */
static int check_block(const nodus_ss_provider_t *p,
                       const cmt_light_block_buf_t *b, int64_t height)
{
    const cmt_light_block_t *lb = &b->lb;

    if (lb->signed_header == NULL || lb->signed_header->header == NULL ||
        lb->signed_header->commit == NULL || lb->validator_set == NULL) {
        return CMT_REJECT;
    }
    if (lb->signed_header->header->height != height ||
        lb->signed_header->commit->height != height) {
        return CMT_REJECT;
    }
    return cmt_light_block_validate_basic(lb, p->chain_id, p->chain_id_len,
                                          p->block_protocol);
}

/* One block from the root source, structurally checked. */
static int root_block(nodus_ss_provider_t *p, int64_t height,
                      cmt_light_block_buf_t *buf, bool *backwards,
                      nodus_ss_error_t *err)
{
    int  root_code = 0;
    bool bw        = false;
    int  rc;

    rc = p->root.light_block(p->root.ctx, height, buf, &bw, &root_code);
    if (rc == CMT_FAULT) {
        return CMT_FAULT;
    }
    if (rc != CMT_OK) {
        err_set(err, NODUS_SS_ERR_ROOT, height, 0u, root_code);
        return CMT_REJECT;
    }
    rc = check_block(p, buf, height);
    if (rc == CMT_FAULT) {
        return CMT_FAULT;
    }
    if (rc != CMT_OK) {
        err_set(err, NODUS_SS_ERR_BAD_BLOCK, height, 0u, 0);
        return CMT_REJECT;
    }
    if (backwards != NULL && bw) {
        *backwards = true;
    }
    return CMT_OK;
}

/* ══ lifecycle ════════════════════════════════════════════════════════ */

int nodus_ss_provider_new(const nodus_ss_provider_config_t *cfg,
                          nodus_ss_provider_t **out)
{
    nodus_ss_provider_t *p;

    if (cfg == NULL || out == NULL) {
        return CMT_FAULT;
    }
    *out = NULL;
    if (cfg->chain_id == NULL || cfg->chain_id_len == 0u ||
        cfg->chain_id_len > (size_t)CMT_PB_CHAINID_MAX ||
        cfg->initial_height < 0 || cfg->block_protocol == 0u ||
        cfg->min_witnesses < 1u ||
        cfg->root.light_block == NULL || cfg->root.witness_count == NULL ||
        cfg->root.witness_light_block == NULL ||
        cfg->root.kind < NODUS_SS_ROOT_R1 ||
        cfg->root.kind > NODUS_SS_ROOT_STORED ||
        cfg->consensus_params == NULL) {
        return CMT_REJECT;
    }
    p = (nodus_ss_provider_t *)calloc(1u, sizeof(*p));
    if (p == NULL) {
        return CMT_FAULT;
    }
    memcpy(p->chain_id, cfg->chain_id, cfg->chain_id_len);
    p->chain_id_len     = cfg->chain_id_len;
    p->initial_height   = cfg->initial_height == 0 ? 1 : cfg->initial_height;
    p->block_protocol   = cfg->block_protocol;
    p->min_witnesses    = cfg->min_witnesses;
    p->root             = cfg->root;
    p->consensus_params = cfg->consensus_params;
    p->params_ctx       = cfg->params_ctx;
    *out = p;
    return CMT_OK;
}

void nodus_ss_provider_free(nodus_ss_provider_t *p)
{
    free(p);
}

/* ══ AppHash / Commit (stateprovider.go:88-122) ═══════════════════════ */

int nodus_ss_provider_app_hash(nodus_ss_provider_t *p, int64_t height,
                               uint8_t out[CMT_TMHASH_SIZE], size_t *out_len,
                               nodus_ss_error_t *err)
{
    cmt_light_block_buf_t *b;
    int                    rc;

    err_set(err, NODUS_SS_ERR_NONE, 0, 0u, 0);
    if (p == NULL || out == NULL || out_len == NULL) {
        return CMT_FAULT;
    }
    if (height < p->initial_height || height > INT64_MAX - 2) {
        err_set(err, NODUS_SS_ERR_BAD_BLOCK, height, 0u, 0);
        return CMT_REJECT;
    }
    b = cmt_light_block_buf_new();
    if (b == NULL) {
        return CMT_FAULT;
    }
    /* :93-94 — "We have to fetch the next height, which contains the app
     * hash for the previous height." */
    rc = root_block(p, height + 1, b, NULL, err);
    if (rc == CMT_OK) {
        const cmt_header_t *h = b->lb.signed_header->header;

        memcpy(out, h->app_hash, h->app_hash_len);
        *out_len = h->app_hash_len;
        /* :95-107 — "We also try to fetch the blocks at height H and
         * H+2": the height H+2 must exist before a snapshot is accepted.
         * (H itself is fetched by State()/Commit() at restore time.) */
        rc = root_block(p, height + 2, b, NULL, err);
    }
    cmt_light_block_buf_free(b);
    return rc;
}

int nodus_ss_provider_commit(nodus_ss_provider_t *p, int64_t height,
                             cmt_light_block_buf_t *out,
                             nodus_ss_error_t *err)
{
    err_set(err, NODUS_SS_ERR_NONE, 0, 0u, 0);
    if (p == NULL || out == NULL) {
        return CMT_FAULT;
    }
    if (height < p->initial_height) {
        err_set(err, NODUS_SS_ERR_BAD_BLOCK, height, 0u, 0);
        return CMT_REJECT;
    }
    return root_block(p, height, out, NULL, err);
}

/* ══ DV-11 — the proposer-priority cross-check ════════════════════════ */

/* One height: every witness is asked once. A witness with another header
 * hash, or the same hash and another priority vector, STOPS (R5). Silence
 * and a bad block add nothing (R4). `*agreed` receives the agreeing count. */
static int cross_check_height(nodus_ss_provider_t *p, int64_t height,
                              const cmt_light_block_buf_t *primary,
                              cmt_light_block_buf_t *wbuf, size_t *agreed,
                              nodus_ss_error_t *err)
{
    uint8_t phash[CMT_TMHASH_SIZE];
    uint8_t whash[CMT_TMHASH_SIZE];
    size_t  n = p->root.witness_count(p->root.ctx);
    size_t  i;
    int     rc;

    *agreed = 0u;
    rc = header_hash(primary->lb.signed_header->header, phash);
    if (rc != CMT_OK) {
        return rc;
    }
    for (i = 0; i < n; i++) {
        cmt_light_provider_error_t perr;

        memset(&perr, 0, sizeof(perr));
        (void)cmt_light_block_buf_reset(wbuf);
        rc = p->root.witness_light_block(p->root.ctx, i, height, wbuf, &perr);
        if (rc == CMT_FAULT) {
            return CMT_FAULT;
        }
        if (rc != CMT_OK) {
            continue;                      /* R4: silence / bad adds nothing */
        }
        if (check_block(p, wbuf, height) != CMT_OK) {
            continue;                      /* R4: a bad block adds nothing   */
        }
        rc = header_hash(wbuf->lb.signed_header->header, whash);
        if (rc == CMT_FAULT) {
            return CMT_FAULT;
        }
        if (rc != CMT_OK) {
            continue;
        }
        if (memcmp(phash, whash, CMT_TMHASH_SIZE) != 0) {
            err_set(err, NODUS_SS_ERR_WITNESS_CONFLICT, height, i, 0);
            QGP_LOG_WARN(LOG_TAG, "witness %zu holds another header at %lld",
                         i, (long long)height);
            return CMT_REJECT;
        }
        if (!cmt_light_priorities_equal(primary->lb.validator_set,
                                        wbuf->lb.validator_set)) {
            err_set(err, NODUS_SS_ERR_PRIORITIES_DIVERGE, height, i, 0);
            QGP_LOG_WARN(LOG_TAG, "witness %zu: proposer priorities differ at %lld",
                         i, (long long)height);
            return CMT_REJECT;
        }
        (*agreed)++;
    }
    if (*agreed < p->min_witnesses) {
        err_set(err, NODUS_SS_ERR_WITNESS_SHORT, height, 0u, 0);
        return CMT_REJECT;
    }
    return CMT_OK;
}

/* ══ State (stateprovider.go:125-171) ═════════════════════════════════ */

/* Bind one of the state's three sets to its storage and copy `src` in. */
static int fill_set(cmt_validator_set_t *dst, cmt_validator_t *storage,
                    const cmt_validator_set_t *src)
{
    int rc = cmt_validator_set_init(dst, storage, (size_t)CMT_VALSET_MAX);

    if (rc != CMT_OK) {
        return CMT_FAULT;
    }
    return cmt_validator_set_copy(src, dst);
}

int nodus_ss_provider_state(nodus_ss_provider_t *p, int64_t height,
                            cmt_state_t *out, nodus_ss_state_info_t *info,
                            nodus_ss_error_t *err)
{
    cmt_light_block_buf_t *blk[3] = { NULL, NULL, NULL };   /* S, S+1, S+2 */
    cmt_light_block_buf_t *wbuf   = NULL;
    const cmt_header_t    *hs, *hn, *hx;
    const cmt_commit_t    *cs;
    cmt_consensus_params_t *params = NULL;
    uint8_t  hash_s[CMT_TMHASH_SIZE], hash_n[CMT_TMHASH_SIZE];
    uint8_t  set_x[CMT_TMHASH_SIZE], cons[CMT_TMHASH_SIZE];
    bool     backwards = false;
    bool     cross     = false;
    size_t   least     = 0u;
    int      rc        = CMT_REJECT;
    int      i;

    err_set(err, NODUS_SS_ERR_NONE, 0, 0u, 0);
    if (info != NULL) {
        memset(info, 0, sizeof(*info));
    }
    if (p == NULL || out == NULL || out->storage == NULL) {
        return CMT_FAULT;
    }
    if (height < p->initial_height || height > INT64_MAX - 2) {
        err_set(err, NODUS_SS_ERR_BAD_BLOCK, height, 0u, 0);
        return CMT_REJECT;
    }

    for (i = 0; i < 3; i++) {
        blk[i] = cmt_light_block_buf_new();
        if (blk[i] == NULL) {
            rc = CMT_FAULT;
            goto done;
        }
    }
    wbuf   = cmt_light_block_buf_new();
    params = (cmt_consensus_params_t *)calloc(1u, sizeof(*params));
    if (wbuf == NULL || params == NULL) {
        rc = CMT_FAULT;
        goto done;
    }

    /* :146-156 — last, current and next light block. */
    for (i = 0; i < 3; i++) {
        rc = root_block(p, height + i, blk[i], &backwards, err);
        if (rc != CMT_OK) {
            goto done;
        }
    }
    hs = blk[0]->lb.signed_header->header;
    hn = blk[1]->lb.signed_header->header;
    hx = blk[2]->lb.signed_header->header;
    cs = blk[0]->lb.signed_header->commit;

    /* D-2 — the three blocks form one chain. */
    if (header_hash(hs, hash_s) != CMT_OK ||
        header_hash(hn, hash_n) != CMT_OK) {
        err_set(err, NODUS_SS_ERR_BAD_BLOCK, height, 0u, 0);
        rc = CMT_REJECT;
        goto done;
    }
    if (!bytes_eq(hn->last_block_id.hash, hn->last_block_id.hash_len,
                  hash_s, CMT_TMHASH_SIZE) ||
        !cmt_block_id_equals(&cs->block_id, &hn->last_block_id)) {
        err_set(err, NODUS_SS_ERR_NOT_LINKED, height + 1, 0u, 0);
        rc = CMT_REJECT;
        goto done;
    }
    if (!bytes_eq(hx->last_block_id.hash, hx->last_block_id.hash_len,
                  hash_n, CMT_TMHASH_SIZE)) {
        err_set(err, NODUS_SS_ERR_NOT_LINKED, height + 2, 0u, 0);
        rc = CMT_REJECT;
        goto done;
    }
    /* :170 — NextValidators is the set at S+2; header(S+1) commits to it. */
    rc = vset_hash(blk[2]->lb.validator_set, set_x);
    if (rc == CMT_FAULT) {
        goto done;
    }
    if (rc != CMT_OK ||
        !bytes_eq(hn->next_validators_hash, hn->next_validators_hash_len,
                  set_x, CMT_TMHASH_SIZE)) {
        err_set(err, NODUS_SS_ERR_NEXT_SET, height + 2, 0u, 0);
        rc = CMT_REJECT;
        goto done;
    }

    /* DV-2 — the parameters in force at S+1 hash to the header's
     * ConsensusHash (the reference's RPC answer is bound by it too,
     * stateprovider.go:173-189). */
    rc = p->consensus_params(p->params_ctx, height + 1, params);
    if (rc == CMT_FAULT) {
        goto done;
    }
    if (rc != CMT_OK) {
        err_set(err, NODUS_SS_ERR_PARAMS_UNAVAILABLE, height + 1, 0u, 0);
        rc = CMT_REJECT;
        goto done;
    }
    rc = cmt_consensus_params_hash(params, cons);
    if (rc == CMT_FAULT) {
        goto done;
    }
    if (rc != CMT_OK ||
        !bytes_eq(hn->consensus_hash, hn->consensus_hash_len,
                  cons, CMT_TMHASH_SIZE)) {
        err_set(err, NODUS_SS_ERR_PARAMS_MISMATCH, height + 1, 0u, 0);
        rc = CMT_REJECT;
        goto done;
    }

    /* DV-11 — a backward walk runs no detector, and no hash commits to
     * ProposerPriority: ask the witnesses. The R1 detector compares header
     * hashes only, so under R1 the same check runs on the forward blocks
     * (K25-3: full-vector comparison; the witness did not supply the set,
     * final-review blue team finding 2; none answering is WITNESS_SHORT). */
    cross = backwards || p->root.priority_cross_check;
    if (cross) {
        for (i = 0; i < 3; i++) {
            size_t agreed = 0u;

            rc = cross_check_height(p, height + i, blk[i], wbuf, &agreed, err);
            if (rc != CMT_OK) {
                goto done;
            }
            if (i == 0 || agreed < least) {
                least = agreed;
            }
        }
    }

    /* :132-189 — the state. */
    if (fill_set(&out->last_validators, out->storage->last_validators,
                 blk[0]->lb.validator_set) != CMT_OK ||
        fill_set(&out->validators, out->storage->validators,
                 blk[1]->lb.validator_set) != CMT_OK ||
        fill_set(&out->next_validators, out->storage->next_validators,
                 blk[2]->lb.validator_set) != CMT_OK) {
        (void)cmt_state_init(out, out->storage);
        rc = CMT_FAULT;
        goto done;
    }
    memcpy(out->chain_id, p->chain_id, p->chain_id_len);
    out->chain_id_len   = p->chain_id_len;
    out->initial_height = p->initial_height;
    out->version.consensus = hn->version;               /* :159-162, App too */
    memset(out->version.software, 0, sizeof(out->version.software));
    memcpy(out->version.software, CMT_SOFTWARE_VERSION,
           sizeof(CMT_SOFTWARE_VERSION) - 1u);          /* D-1 */
    out->last_block_height = hs->height;                /* :163 */
    out->last_block_time   = hs->time;                  /* :164 */
    out->last_block_id     = cs->block_id;              /* :165 */
    memcpy(out->app_hash, hn->app_hash, hn->app_hash_len);          /* :166 */
    out->app_hash_len = hn->app_hash_len;
    memcpy(out->last_results_hash, hn->last_results_hash,
           hn->last_results_hash_len);                              /* :167 */
    out->last_results_hash_len = hn->last_results_hash_len;
    out->last_height_validators_changed = hx->height;   /* :171 */
    out->consensus_params = *params;                    /* :188 (DV-2) */
    out->last_height_consensus_params_changed = hn->height;  /* :189 */

    if (info != NULL) {
        info->reached_backwards = backwards;
        info->cross_checked     = cross;
        info->witnesses_agreed  = cross ? least : 0u;
    }
    rc = CMT_OK;

done:
    for (i = 0; i < 3; i++) {
        cmt_light_block_buf_free(blk[i]);
    }
    cmt_light_block_buf_free(wbuf);
    free(params);
    return rc;
}

/* ══ the light-provider binding to one pinned peer ════════════════════ */

static int peer_chain_id(void *ctx, const uint8_t **out, size_t *out_len)
{
    const nodus_ss_peer_provider_t *h = (const nodus_ss_peer_provider_t *)ctx;

    if (h == NULL || out == NULL || out_len == NULL) {
        return CMT_FAULT;
    }
    *out     = h->chain_id;
    *out_len = h->chain_id_len;
    return CMT_OK;
}

/* provider.go:15-25 — "height must be >= 0": a negative one is the
 * caller's error, CMT_FAULT. */
static int peer_light_block(void *ctx, int64_t height,
                            cmt_light_block_buf_t *out,
                            cmt_light_provider_error_t *err)
{
    const nodus_ss_peer_provider_t *h = (const nodus_ss_peer_provider_t *)ctx;
    cmt_light_provider_error_t      local;

    if (h == NULL || out == NULL || height < 0) {
        return CMT_FAULT;
    }
    if (err == NULL) {
        err = &local;
    }
    err->code   = CMT_LIGHT_PROVIDER_ERR_NONE;
    err->reason = 0;
    return h->peer.fetch(h->peer.ctx, height, out, err);
}

static int peer_record_evidence(void *ctx, const cmt_pb_evidence_t *ev)
{
    const nodus_ss_peer_provider_t *h = (const nodus_ss_peer_provider_t *)ctx;

    if (h == NULL || ev == NULL) {
        return CMT_FAULT;
    }
    return h->peer.record_evidence(h->peer.ctx, ev);
}

static int peer_send_evidence(void *ctx, const cmt_pb_evidence_t *ev,
                              bool *settled)
{
    const nodus_ss_peer_provider_t *h = (const nodus_ss_peer_provider_t *)ctx;

    if (h == NULL || ev == NULL || settled == NULL ||
        h->peer.send_evidence == NULL) {
        return CMT_FAULT;
    }
    *settled = false;
    return h->peer.send_evidence(h->peer.ctx, ev, settled);
}

/* provider.go:27-28 + the HF-10 text of cmt_light_provider.h: record
 * locally, then one best-effort send. A failed send changes no result. */
static int peer_report_evidence(void *ctx, const cmt_pb_evidence_t *ev)
{
    const nodus_ss_peer_provider_t *h = (const nodus_ss_peer_provider_t *)ctx;
    int                             rc;

    if (h == NULL || ev == NULL) {
        return CMT_FAULT;
    }
    rc = h->peer.record_evidence(h->peer.ctx, ev);
    if (rc != CMT_OK) {
        return rc;
    }
    if (h->peer.send_evidence != NULL) {
        bool settled = false;

        (void)h->peer.send_evidence(h->peer.ctx, ev, &settled);
    }
    return CMT_OK;
}

int nodus_ss_peer_provider_init(nodus_ss_peer_provider_t *holder,
                                const uint8_t *chain_id, size_t chain_id_len,
                                const nodus_ss_peer_t *peer,
                                cmt_light_provider_t *out)
{
    if (holder == NULL || chain_id == NULL || peer == NULL || out == NULL ||
        peer->fetch == NULL || peer->record_evidence == NULL) {
        return CMT_FAULT;
    }
    if (chain_id_len == 0u || chain_id_len > (size_t)CMT_PB_CHAINID_MAX) {
        return CMT_REJECT;
    }
    memset(holder, 0, sizeof(*holder));
    memcpy(holder->chain_id, chain_id, chain_id_len);
    holder->chain_id_len = chain_id_len;
    holder->peer         = *peer;

    memset(out, 0, sizeof(*out));
    out->ctx             = holder;
    out->chain_id        = peer_chain_id;
    out->light_block     = peer_light_block;
    out->report_evidence = peer_report_evidence;
    if (peer->send_evidence != NULL) {
        out->record_evidence = peer_record_evidence;
        out->send_evidence   = peer_send_evidence;
    }
    return CMT_OK;
}
