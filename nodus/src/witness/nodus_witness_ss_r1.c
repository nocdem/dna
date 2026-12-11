/**
 * @file nodus_witness_ss_r1.c
 * @brief State sync SS-R: the R1 walk, the retained pairs' memory store and
 *        the detector. Contract and reasons: nodus_witness_ss_r1.h.
 *
 * Copyright (c) 2026 nocdem - SPDX-License-Identifier: Apache-2.0
 */

#include "witness/nodus_witness_ss_r1.h"
#include "witness/nodus_witness_ss_r1mem.h"

#include <stdlib.h>
#include <string.h>

#include "crypto/utils/qgp_log.h"

#include "dnac/cmt_block.h"
#include "dnac/cmt_light_verifier.h"
#include "dnac/cmt_merkle.h"

#define LOG_TAG "WITNESS-SS-R1"

/* one request of the epoch scan asks for both heights of the pair */
#define R1_PAIR 2u

/* the trust level of every non-adjacent step (plan 4.3 item 2): > 2/3 of the
 * TRUSTED set, inside the reference's allowed range [1/3, 1] */
#define R1_LEVEL_NUM 2u
#define R1_LEVEL_DEN 3u

/* walk_with_peer() results */
enum { WS_OK = 0, WS_STEP_FAIL, WS_PEER_DEAD, WS_BOUND, WS_FAULT };
/* fetch_range() results */
enum { FR_OK = 0, FR_BAD, FR_SILENT, FR_BOUND, FR_FAULT };

struct nss_r1 {
    nss_r1_config_t cfg;
    nss_r1_host_t   host;
    cmt_light_block_buf_t *trusted;     /* the trusted block                 */
    cmt_light_block_buf_t *cand[R1_PAIR];/* fetch buffers                    */
    cmt_light_block_buf_t *floor;       /* verify_at / examine scratch       */
    bool     have_trusted;
    bool    *usable;                    /* per peer, for this object          */
    uint64_t requests;
    unsigned reasks;
    bool     had_step_fail;
    bool     has_ok_peer;
    size_t   ok_peer;                   /* the peer of the last good step     */
};

/* ══ small helpers ════════════════════════════════════════════════════ */

static bool bytes_eq(const uint8_t *a, size_t alen,
                     const uint8_t *b, size_t blen)
{
    return alen == blen && (alen == 0u || memcmp(a, b, alen) == 0);
}

static const cmt_header_t *hdr_of(const cmt_light_block_buf_t *b)
{
    return b->lb.signed_header != NULL ? b->lb.signed_header->header : NULL;
}

static int64_t height_of(const cmt_light_block_buf_t *b)
{
    const cmt_header_t *h = hdr_of(b);
    return h != NULL ? h->height : 0;
}

/* ValidatorSet.Hash() with heap scratch. CMT_OK, CMT_REJECT, CMT_FAULT. */
static int vset_hash(const cmt_validator_set_t *vs,
                     uint8_t out[CMT_TMHASH_SIZE])
{
    size_t             cap;
    uint8_t           *scratch;
    cmt_merkle_item_t *items;
    int                rc;

    if (vs->validators_len > (size_t)CMT_VALSET_MAX) {
        return CMT_REJECT;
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

bool nss_r1_snapshot_recent(int64_t s, int64_t newest, int64_t window,
                            int64_t margin)
{
    if (s < 1 || newest < 1 || window < 0 || margin < 0) {
        return false;
    }
    /* S+2 >= newest - window + margin, written without a subtraction that
     * could leave the int64 range */
    return s + 2 >= newest - window + margin;
}

/* ══ construction ═════════════════════════════════════════════════════ */

nss_r1_t *nss_r1_new(const nss_r1_config_t *cfg, const nss_r1_host_t *host)
{
    nss_r1_t *r;
    size_t    i;

    if (cfg == NULL || host == NULL || host->fetch == NULL ||
        host->reject_peer == NULL || host->pair_put == NULL ||
        host->pair_floor == NULL || host->peer_count == 0u ||
        cfg->chain_id == NULL || cfg->chain_id_len == 0u ||
        cfg->block_protocol == 0u || cfg->epoch_length < 2u ||
        cfg->genesis_set == NULL || cfg->genesis_app_hash_len == 0u ||
        cfg->genesis_app_hash_len > CMT_TMHASH_SIZE ||
        cfg->max_requests == 0u || cfg->max_reask == 0u ||
        cfg->max_examine_attempts == 0u || cfg->min_match == 0u ||
        cfg->initial_height < 0) {
        return NULL;
    }
    r = (nss_r1_t *)calloc(1, sizeof(*r));
    if (r == NULL) {
        return NULL;
    }
    r->cfg  = *cfg;
    r->host = *host;
    r->usable  = (bool *)calloc(host->peer_count, sizeof(bool));
    r->trusted = cmt_light_block_buf_new();
    r->floor   = cmt_light_block_buf_new();
    r->cand[0] = cmt_light_block_buf_new();
    r->cand[1] = cmt_light_block_buf_new();
    if (r->usable == NULL || r->trusted == NULL || r->floor == NULL ||
        r->cand[0] == NULL || r->cand[1] == NULL) {
        nss_r1_free(r);
        return NULL;
    }
    for (i = 0; i < host->peer_count; i++) {
        r->usable[i] = true;
    }
    return r;
}

void nss_r1_free(nss_r1_t *r)
{
    if (r == NULL) {
        return;
    }
    cmt_light_block_buf_free(r->trusted);
    cmt_light_block_buf_free(r->floor);
    cmt_light_block_buf_free(r->cand[0]);
    cmt_light_block_buf_free(r->cand[1]);
    free(r->usable);
    free(r);
}

int64_t nss_r1_trusted_height(const nss_r1_t *r)
{
    return (r != NULL && r->have_trusted) ? height_of(r->trusted) : 0;
}

static void res_init(nss_r1_result_t *res)
{
    memset(res, 0, sizeof(*res));
    res->code = NSS_R1_FAILED;
}

static int fail(nss_r1_result_t *res, const nss_r1_t *r, int reason,
                int64_t height)
{
    res->code     = NSS_R1_FAILED;
    res->reason   = reason;
    res->height   = height;
    res->requests = r->requests;
    res->reasks   = r->reasks;
    return CMT_REJECT;
}

static int ok(nss_r1_result_t *res, const nss_r1_t *r)
{
    res->code     = NSS_R1_OK;
    res->requests = r->requests;
    res->reasks   = r->reasks;
    return CMT_OK;
}

/* The lowest usable peer, in index order. */
static bool pick(const nss_r1_t *r, size_t *out)
{
    size_t i;

    for (i = 0; i < r->host.peer_count; i++) {
        if (r->usable[i]) {
            *out = i;
            return true;
        }
    }
    return false;
}

static void reject(nss_r1_t *r, size_t peer, int reason, int64_t height)
{
    r->usable[peer] = false;
    QGP_LOG_WARN(LOG_TAG, "peer %zu rejected at height %lld (reason %d)",
                 peer, (long long)height, reason);
    r->host.reject_peer(r->host.ctx, peer, reason, height);
}

/* ══ one request ══════════════════════════════════════════════════════ */

/* Ask `peer` for [from, to] (at most `max` blocks) into r->cand[]. The AD-5
 * answer rules (plan 5.3 item 5) are enforced here for the blocks R1 reads:
 * at most the count, every height in the range, strictly ascending, each
 * block LightBlock.ValidateBasic for the chain. FR_BAD rejects the peer.
 * FR_SILENT: no usable answer (the peer is marked unusable, not rejected). */
static int fetch_range(nss_r1_t *r, size_t peer, int64_t from, int64_t to,
                       size_t max, size_t *n_out)
{
    size_t  n = 0, k;
    bool    more = false;
    int     rc;

    *n_out = 0;
    if (r->requests >= r->cfg.max_requests) {
        return FR_BOUND;
    }
    r->requests++;
    rc = r->host.fetch(r->host.ctx, peer, from, to, max, r->cand, R1_PAIR,
                       &n, &more);
    if (rc == CMT_FAULT) {
        return FR_FAULT;
    }
    if (rc != CMT_OK) {
        r->usable[peer] = false;
        return FR_SILENT;
    }
    if (n > max || n > R1_PAIR) {
        reject(r, peer, NSS_R1_REJ_BAD_ANSWER, from);
        return FR_BAD;
    }
    for (k = 0; k < n; k++) {
        int64_t hk = height_of(r->cand[k]);

        if (hdr_of(r->cand[k]) == NULL || hk < from || hk > to ||
            (k > 0 && hk <= height_of(r->cand[k - 1]))) {
            reject(r, peer, NSS_R1_REJ_BAD_ANSWER, from);
            return FR_BAD;
        }
        rc = cmt_light_block_validate_basic(&r->cand[k]->lb, r->cfg.chain_id,
                                            r->cfg.chain_id_len,
                                            r->cfg.block_protocol);
        if (rc == CMT_FAULT) {
            return FR_FAULT;
        }
        if (rc != CMT_OK) {
            reject(r, peer, NSS_R1_REJ_BAD_SHAPE, hk);
            return FR_BAD;
        }
    }
    *n_out = n;
    return FR_OK;
}

/* ══ one step ═════════════════════════════════════════════════════════ */

/* One call of the verify function, no trusting-period check (U-20), trust
 * level 2/3. CMT_OK, CMT_REJECT, CMT_FAULT. */
static int do_step(const nss_r1_t *r, const cmt_light_block_buf_t *from,
                   cmt_light_block_buf_t *to)
{
    cmt_light_error_t err;
    cmt_fraction_t    level;

    level.numerator   = R1_LEVEL_NUM;
    level.denominator = R1_LEVEL_DEN;
    return cmt_light_verify_no_expiry(from->lb.signed_header,
                                      from->lb.validator_set,
                                      to->lb.signed_header,
                                      to->lb.validator_set, r->cfg.now,
                                      r->cfg.max_clock_drift, level,
                                      r->cfg.block_protocol, &err);
}

/* A deep copy of a light block through its own codec (the buffers hold
 * interior pointers, so a struct copy would alias the source). */
static int lb_copy(const nss_r1_t *r, cmt_light_block_buf_t *dst,
                   const cmt_light_block_t *src)
{
    uint8_t *bytes = NULL;
    size_t   len = 0;
    int      rc;

    if (cmt_light_block_encode(src, &bytes, &len) != CMT_OK) {
        return CMT_FAULT;
    }
    rc = cmt_light_block_decode(bytes, len, r->cfg.block_protocol, dst);
    free(bytes);
    return rc == CMT_OK ? CMT_OK : CMT_FAULT;
}

static int set_trusted(nss_r1_t *r, const cmt_light_block_buf_t *b)
{
    if (lb_copy(r, r->trusted, &b->lb) != CMT_OK) {
        return CMT_FAULT;
    }
    r->have_trusted = true;
    return CMT_OK;
}

/* ══ the anchor ═══════════════════════════════════════════════════════ */

int nss_r1_anchor(nss_r1_t *r, nss_r1_result_t *res)
{
    int64_t initial;
    uint8_t gh[CMT_TMHASH_SIZE];
    int     rc;
    size_t  peer;

    if (r == NULL || res == NULL) {
        return CMT_FAULT;
    }
    res_init(res);
    initial = r->cfg.initial_height == 0 ? 1 : r->cfg.initial_height;
    rc = vset_hash(r->cfg.genesis_set, gh);
    if (rc != CMT_OK) {
        return rc == CMT_FAULT ? CMT_FAULT : fail(res, r, NSS_R1_WHY_BAD_ANCHOR,
                                                  initial);
    }
    while (pick(r, &peer)) {
        size_t              n = 0;
        const cmt_header_t *h;
        cmt_vs_error_t      vs_err;

        rc = fetch_range(r, peer, initial, initial, 1u, &n);
        if (rc == FR_FAULT) {
            return CMT_FAULT;
        }
        if (rc == FR_BOUND) {
            return fail(res, r, NSS_R1_WHY_BOUND, initial);
        }
        if (rc != FR_OK) {
            continue;                       /* peer unusable now: the next */
        }
        if (n != 1u || height_of(r->cand[0]) != initial) {
            r->usable[peer] = false;        /* does not hold the genesis    */
            continue;
        }
        h = hdr_of(r->cand[0]);
        /* ValidatorsHash = the genesis set's hash, AppHash = the genesis
         * document's, > 2/3 of the genesis set's power signed it */
        if (!bytes_eq(h->validators_hash, h->validators_hash_len, gh,
                      CMT_TMHASH_SIZE) ||
            !bytes_eq(h->app_hash, h->app_hash_len, r->cfg.genesis_app_hash,
                      r->cfg.genesis_app_hash_len)) {
            reject(r, peer, NSS_R1_REJ_BAD_ANCHOR, initial);
            r->had_step_fail = true;
            continue;
        }
        rc = cmt_validator_set_verify_commit_light(
                r->cfg.genesis_set, r->cfg.chain_id, r->cfg.chain_id_len,
                &r->cand[0]->lb.signed_header->commit->block_id, initial,
                r->cand[0]->lb.signed_header->commit, &vs_err);
        if (rc == CMT_FAULT) {
            return CMT_FAULT;
        }
        if (rc != CMT_OK) {
            reject(r, peer, NSS_R1_REJ_BAD_ANCHOR, initial);
            r->had_step_fail = true;
            continue;
        }
        if (set_trusted(r, r->cand[0]) != CMT_OK ||
            r->host.pair_put(r->host.ctx, &r->trusted->lb) != CMT_OK) {
            return CMT_FAULT;
        }
        r->has_ok_peer = true;
        r->ok_peer     = peer;
        return ok(res, r);
    }
    return fail(res, r, r->had_step_fail ? NSS_R1_WHY_BAD_ANCHOR
                                         : NSS_R1_WHY_NO_PEERS, initial);
}

/* ══ the walk ═════════════════════════════════════════════════════════ */

/* The first epoch whose change height k*E+2 lies above `t`. */
static uint64_t first_epoch_above(int64_t t, uint64_t e)
{
    return t < 2 ? 0u : ((uint64_t)(t - 2)) / e + 1u;
}

/* One pass of the epoch scan and the final step with ONE peer, from the
 * trusted block. The trusted block only ever advances by a verified step. */
static int walk_with_peer(nss_r1_t *r, size_t peer, int64_t target)
{
    uint64_t e = r->cfg.epoch_length;
    uint64_t k;
    int64_t  t = height_of(r->trusted);
    size_t   n;
    int      rc;

    for (k = first_epoch_above(t, e);
         (int64_t)(k * e + 2u) <= target; k++) {
        int64_t a_h = (int64_t)(k * e + 1u);
        int64_t b_h = (int64_t)(k * e + 2u);
        cmt_light_block_buf_t *a, *b;

        rc = fetch_range(r, peer, a_h, b_h, R1_PAIR, &n);
        if (rc == FR_FAULT) {
            return WS_FAULT;
        }
        if (rc == FR_BOUND) {
            return WS_BOUND;
        }
        if (rc != FR_OK) {
            return WS_PEER_DEAD;
        }
        if (n != R1_PAIR || height_of(r->cand[0]) != a_h ||
            height_of(r->cand[1]) != b_h) {
            continue;                       /* not a pair this peer holds   */
        }
        a = r->cand[0];
        b = r->cand[1];
        if (bytes_eq(hdr_of(a)->validators_hash, hdr_of(a)->validators_hash_len,
                     hdr_of(b)->validators_hash,
                     hdr_of(b)->validators_hash_len)) {
            continue;                       /* no change at this epoch      */
        }

        /* a change pair: step to c-1 (the trusted set signs it), then the
         * adjacent step c-1 -> c */
        if (t == a_h) {
            uint8_t ha[CMT_TMHASH_SIZE], ht[CMT_TMHASH_SIZE];

            if (cmt_header_hash(hdr_of(a), ha) != CMT_OK ||
                cmt_header_hash(hdr_of(r->trusted), ht) != CMT_OK ||
                memcmp(ha, ht, CMT_TMHASH_SIZE) != 0) {
                return WS_STEP_FAIL;
            }
        } else {
            rc = do_step(r, r->trusted, a);
            if (rc == CMT_FAULT) {
                return WS_FAULT;
            }
            if (rc != CMT_OK) {
                return WS_STEP_FAIL;
            }
        }
        rc = do_step(r, a, b);
        if (rc == CMT_FAULT) {
            return WS_FAULT;
        }
        if (rc != CMT_OK) {
            return WS_STEP_FAIL;
        }
        if (r->host.pair_put(r->host.ctx, &a->lb) != CMT_OK ||
            r->host.pair_put(r->host.ctx, &b->lb) != CMT_OK ||
            set_trusted(r, b) != CMT_OK) {
            return WS_FAULT;
        }
        t = b_h;
        r->has_ok_peer = true;
        r->ok_peer     = peer;
    }

    if (t < target) {
        rc = fetch_range(r, peer, target, target, 1u, &n);
        if (rc == FR_FAULT) {
            return WS_FAULT;
        }
        if (rc == FR_BOUND) {
            return WS_BOUND;
        }
        if (rc != FR_OK) {
            return WS_PEER_DEAD;
        }
        if (n != 1u || height_of(r->cand[0]) != target) {
            r->usable[peer] = false;        /* does not hold the target     */
            return WS_PEER_DEAD;
        }
        rc = do_step(r, r->trusted, r->cand[0]);
        if (rc == CMT_FAULT) {
            return WS_FAULT;
        }
        if (rc != CMT_OK) {
            return WS_STEP_FAIL;
        }
        if (set_trusted(r, r->cand[0]) != CMT_OK) {
            return WS_FAULT;
        }
        r->has_ok_peer = true;
        r->ok_peer     = peer;
    }
    return WS_OK;
}

int nss_r1_walk_to(nss_r1_t *r, int64_t target, nss_r1_result_t *res)
{
    if (r == NULL || res == NULL) {
        return CMT_FAULT;
    }
    res_init(res);
    if (!r->have_trusted || target < height_of(r->trusted)) {
        res->code = NSS_R1_BAD_CONFIG;
        return CMT_REJECT;
    }
    for (;;) {
        size_t peer;
        int    ws;

        if (!pick(r, &peer)) {
            return fail(res, r, r->had_step_fail ? NSS_R1_WHY_BAD_STEP
                                                 : NSS_R1_WHY_NO_PEERS,
                        target);
        }
        ws = walk_with_peer(r, peer, target);
        if (ws == WS_OK) {
            return ok(res, r);
        }
        if (ws == WS_FAULT) {
            return CMT_FAULT;
        }
        if (ws == WS_BOUND) {
            return fail(res, r, NSS_R1_WHY_BOUND, target);
        }
        if (ws == WS_STEP_FAIL) {
            /* the gap restarts from the last VERIFIED block with another
             * peer; this one omitted or lied (plan 4.3 item 4). Nothing was
             * accepted: the trusted block moved only by verified steps. */
            r->usable[peer]  = false;
            r->had_step_fail = true;
            if (++r->reasks > r->cfg.max_reask) {
                return fail(res, r, NSS_R1_WHY_BAD_STEP, target);
            }
        }
        /* WS_PEER_DEAD: already marked unusable; the next peer continues
         * from the trusted block */
    }
}

/* ══ S, S+1, S+2 ══════════════════════════════════════════════════════ */

int nss_r1_verify_at(nss_r1_t *r, int64_t height, cmt_light_block_buf_t *out,
                     nss_r1_result_t *res)
{
    bool found = false;
    int  rc;

    if (r == NULL || out == NULL || res == NULL) {
        return CMT_FAULT;
    }
    res_init(res);
    if (!r->have_trusted || height < 1 || height > height_of(r->trusted)) {
        res->code = NSS_R1_BAD_CONFIG;
        return CMT_REJECT;
    }
    rc = r->host.pair_floor(r->host.ctx, height, r->floor, &found);
    if (rc != CMT_OK) {
        return CMT_FAULT;
    }
    if (!found) {
        return fail(res, r, NSS_R1_WHY_NO_DATA, height);
    }
    if (height_of(r->floor) == height) {
        if (lb_copy(r, out, &r->floor->lb) != CMT_OK) {
            return CMT_FAULT;
        }
        return ok(res, r);
    }
    for (;;) {
        size_t peer, n = 0;

        if (!pick(r, &peer)) {
            return fail(res, r, r->had_step_fail ? NSS_R1_WHY_BAD_STEP
                                                 : NSS_R1_WHY_NO_PEERS,
                        height);
        }
        rc = fetch_range(r, peer, height, height, 1u, &n);
        if (rc == FR_FAULT) {
            return CMT_FAULT;
        }
        if (rc == FR_BOUND) {
            return fail(res, r, NSS_R1_WHY_BOUND, height);
        }
        if (rc != FR_OK) {
            continue;
        }
        if (n != 1u || height_of(r->cand[0]) != height) {
            r->usable[peer] = false;
            continue;
        }
        rc = do_step(r, r->floor, r->cand[0]);
        if (rc == CMT_FAULT) {
            return CMT_FAULT;
        }
        if (rc != CMT_OK) {
            r->usable[peer]  = false;
            r->had_step_fail = true;
            if (++r->reasks > r->cfg.max_reask) {
                return fail(res, r, NSS_R1_WHY_BAD_STEP, height);
            }
            continue;
        }
        if (lb_copy(r, out, &r->cand[0]->lb) != CMT_OK) {
            return CMT_FAULT;
        }
        r->has_ok_peer = true;
        r->ok_peer     = peer;
        return ok(res, r);
    }
}

/* ══ the detector (DV-14) ═════════════════════════════════════════════ */

/* the examine walk's pair store: encoded blocks in memory, keyed by height,
 * never the node's own retention */
typedef struct {
    nss_r1_t *parent;
    size_t    peer;       /* the witness under examination (parent index)   */
    nss_r1_mem_t *mem;
} exm_ctx_t;

static int exm_fetch(void *ctx, size_t peer, int64_t from, int64_t to,
                     size_t max_count, cmt_light_block_buf_t **out,
                     size_t out_cap, size_t *out_n, bool *more)
{
    exm_ctx_t *x = (exm_ctx_t *)ctx;

    (void)peer;
    return x->parent->host.fetch(x->parent->host.ctx, x->peer, from, to,
                                 max_count, out, out_cap, out_n, more);
}

static void exm_reject(void *ctx, size_t peer, int reason, int64_t height)
{
    exm_ctx_t *x = (exm_ctx_t *)ctx;

    (void)peer;
    x->parent->host.reject_peer(x->parent->host.ctx, x->peer, reason, height);
}

static int exm_range(void *ctx, size_t peer, int64_t *lo, int64_t *hi)
{
    exm_ctx_t *x = (exm_ctx_t *)ctx;

    (void)peer;
    if (x->parent->host.peer_range == NULL) {
        return CMT_REJECT;
    }
    return x->parent->host.peer_range(x->parent->host.ctx, x->peer, lo, hi);
}

static int exm_put(void *ctx, const cmt_light_block_t *lb)
{
    return nss_r1_mem_put(((exm_ctx_t *)ctx)->mem, lb);
}

static int exm_floor(void *ctx, int64_t height, cmt_light_block_buf_t *out,
                     bool *found)
{
    return nss_r1_mem_floor(((exm_ctx_t *)ctx)->mem, height, out, found);
}

/* EX_ATTACK: the witness's block verifies from the pinned genesis;
 * EX_BAD: it served blocks that fail a check (a bad witness);
 * EX_UNRES: could not be examined (no data, a bound). */
enum { EX_ATTACK = 0, EX_BAD, EX_UNRES, EX_FAULT };

static int examine(nss_r1_t *r, size_t wpeer, int64_t height,
                   const uint8_t whash[CMT_TMHASH_SIZE])
{
    exm_ctx_t   x;
    nss_r1_host_t sh;
    nss_r1_t   *sub;
    nss_r1_result_t sres;
    int         verdict = EX_UNRES;
    int         rc;

    memset(&x, 0, sizeof(x));
    x.parent = r;
    x.peer   = wpeer;
    x.mem    = nss_r1_mem_new(r->cfg.block_protocol);
    if (x.mem == NULL) {
        return EX_FAULT;
    }
    memset(&sh, 0, sizeof(sh));
    sh.ctx         = &x;
    sh.peer_count  = 1u;
    sh.peer_range  = exm_range;
    sh.fetch       = exm_fetch;
    sh.reject_peer = exm_reject;
    sh.pair_put    = exm_put;
    sh.pair_floor  = exm_floor;
    sub = nss_r1_new(&r->cfg, &sh);
    if (sub == NULL) {
        nss_r1_mem_free(x.mem);
        return EX_FAULT;
    }

    rc = nss_r1_anchor(sub, &sres);
    if (rc == CMT_FAULT) {
        verdict = EX_FAULT;
    } else if (rc != CMT_OK) {
        verdict = (sres.reason == NSS_R1_WHY_BAD_ANCHOR) ? EX_BAD : EX_UNRES;
    } else {
        rc = nss_r1_walk_to(sub, height, &sres);
        if (rc == CMT_FAULT) {
            verdict = EX_FAULT;
        } else if (rc != CMT_OK) {
            verdict = (sres.reason == NSS_R1_WHY_BAD_STEP) ? EX_BAD : EX_UNRES;
        } else {
            uint8_t h2[CMT_TMHASH_SIZE];

            /* the walk's trusted block at `height` is the witness's own
             * block; it must be the one that conflicted */
            if (cmt_header_hash(hdr_of(sub->trusted), h2) != CMT_OK) {
                verdict = EX_FAULT;
            } else if (memcmp(h2, whash, CMT_TMHASH_SIZE) == 0) {
                verdict = EX_ATTACK;
            } else {
                verdict = EX_BAD;
            }
        }
    }
    nss_r1_free(sub);
    nss_r1_mem_free(x.mem);
    return verdict;
}

int nss_r1_detect(nss_r1_t *r, int64_t s2, int64_t newest,
                  nss_r1_result_t *res)
{
    bool                  *wok    = NULL;     /* a witness still in play */
    cmt_light_block_buf_t *mine   = NULL;
    cmt_light_block_buf_t *theirs = NULL;
    unsigned               attempt;
    int                    ret = CMT_FAULT;
    size_t                 i, np;

    if (r == NULL || res == NULL) {
        return CMT_FAULT;
    }
    res_init(res);
    if (!r->have_trusted || s2 < 1 || newest < s2 ||
        newest > height_of(r->trusted)) {
        res->code = NSS_R1_BAD_CONFIG;
        return CMT_REJECT;
    }
    np     = r->host.peer_count;
    wok    = (bool *)calloc(np, sizeof(bool));
    mine   = cmt_light_block_buf_new();
    theirs = cmt_light_block_buf_new();
    if (wok == NULL || mine == NULL || theirs == NULL) {
        goto out;
    }
    for (i = 0; i < np; i++) {
        wok[i] = !(r->has_ok_peer && i == r->ok_peer);
    }

    for (attempt = 0; attempt < r->cfg.max_examine_attempts; attempt++) {
        size_t matched = 0, unresolved = 0;

        for (i = 0; i < np; i++) {
            int64_t cmp[2];
            size_t  ncmp = 0, c;
            int64_t lo = 0, hi = 0;
            bool    has_range = false, all = true, pending = false;
            bool    any_match = false;   /* a lagging witness proves nothing */

            if (!wok[i]) {
                continue;
            }
            has_range = r->host.peer_range != NULL &&
                        r->host.peer_range(r->host.ctx, i, &lo, &hi) == CMT_OK;
            cmp[ncmp++] = s2;
            /* the newest height is re-taken at the witness's own latest */
            if (has_range && hi >= 1) {
                int64_t at = hi < newest ? hi : newest;

                if (at > s2) {
                    cmp[ncmp++] = at;
                }
            } else if (newest > s2) {
                cmp[ncmp++] = newest;
            }
            for (c = 0; c < ncmp && all; c++) {
                nss_r1_result_t vres;
                size_t          n = 0;
                int             rc;
                uint8_t         mh[CMT_TMHASH_SIZE], th[CMT_TMHASH_SIZE];

                if (r->requests >= r->cfg.max_requests) {
                    pending = true;
                    all     = false;
                    break;
                }
                r->requests++;
                n = 0;
                {
                    bool more = false;
                    rc = r->host.fetch(r->host.ctx, i, cmp[c], cmp[c], 1u,
                                       r->cand, R1_PAIR, &n, &more);
                }
                if (rc == CMT_FAULT) {
                    goto out;
                }
                if (rc != CMT_OK) {               /* silence / BUSY */
                    pending = true;
                    all     = false;
                    break;
                }
                if (n == 0u) {
                    /* NOT_FOUND: benign only ABOVE the witness's own
                     * latest height (it lags); else unresolved */
                    if (has_range && cmp[c] > hi) {
                        continue;
                    }
                    pending = true;
                    all     = false;
                    break;
                }
                if (n != 1u || height_of(r->cand[0]) != cmp[c] ||
                    cmt_light_block_validate_basic(&r->cand[0]->lb,
                        r->cfg.chain_id, r->cfg.chain_id_len,
                        r->cfg.block_protocol) != CMT_OK) {
                    /* a witness that sends an invalid block is removed
                     * (K25 item 2) and counts neither way */
                    reject(r, i, NSS_R1_REJ_BAD_SHAPE, cmp[c]);
                    wok[i] = false;
                    all    = false;
                    break;
                }
                if (lb_copy(r, theirs, &r->cand[0]->lb) != CMT_OK) {
                    goto out;
                }
                rc = nss_r1_verify_at(r, cmp[c], mine, &vres);
                if (rc == CMT_FAULT) {
                    goto out;
                }
                if (rc != CMT_OK) {
                    /* our own chain cannot produce the height: no
                     * detection is possible at it */
                    pending = true;
                    all     = false;
                    break;
                }
                if (cmt_header_hash(hdr_of(mine), mh) != CMT_OK ||
                    cmt_header_hash(hdr_of(theirs), th) != CMT_OK) {
                    goto out;
                }
                if (memcmp(mh, th, CMT_TMHASH_SIZE) == 0) {
                    any_match = true;              /* a match at this height */
                    continue;
                }
                /* a conflicting header: examine it from the pinned genesis */
                {
                    int ex = examine(r, i, cmp[c], th);

                    if (ex == EX_FAULT) {
                        goto out;
                    }
                    if (ex == EX_ATTACK) {
                        res->code   = NSS_R1_ATTACK;
                        res->height = cmp[c];
                        res->peer   = i;
                        memcpy(res->conflict_hash, th, CMT_TMHASH_SIZE);
                        memcpy(res->primary_hash, mh, CMT_TMHASH_SIZE);
                        res->requests = r->requests;
                        QGP_LOG_ERROR(LOG_TAG, "two valid chains from the "
                                      "pinned genesis differ at height %lld "
                                      "(witness %zu): stop and lock",
                                      (long long)cmp[c], i);
                        ret = CMT_REJECT;
                        goto out;
                    }
                    if (ex == EX_BAD) {
                        reject(r, i, NSS_R1_REJ_BAD_STEP, cmp[c]);
                        wok[i] = false;
                        all    = false;
                        break;
                    }
                    pending = true;               /* not examinable */
                    all     = false;
                    break;
                }
            }
            if (!wok[i]) {
                continue;
            }
            if (pending) {
                unresolved++;
            } else if (all && any_match) {
                matched++;
            }
        }
        res->matched    = matched;
        res->unresolved = unresolved;
        if (unresolved == 0u) {
            if (matched >= r->cfg.min_match) {
                ret = ok(res, r);
                res->matched = matched;
                goto out;
            }
            ret = fail(res, r, NSS_R1_WHY_NO_WITNESS, s2);
            res->matched = matched;
            goto out;
        }
    }
    /* the bound ran out with a witness still unresolved */
    res->code       = NSS_R1_UNRESOLVED;
    res->height     = s2;
    res->requests   = r->requests;
    ret = CMT_REJECT;
out:
    cmt_light_block_buf_free(mine);
    cmt_light_block_buf_free(theirs);
    free(wok);
    return ret;
}
