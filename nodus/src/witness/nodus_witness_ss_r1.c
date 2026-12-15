/**
 * @file nodus_witness_ss_r1.c
 * @brief State sync SS-R: the R1 walk, the retained pairs' memory store and
 *        the detector. Contract and reasons: nodus_witness_ss_r1.h.
 *
 * Copyright (c) 2026 nocdem - SPDX-License-Identifier: Apache-2.0
 */

#include "witness/nodus_witness_ss_r1.h"
#include "witness/nodus_witness_ss_r1mem.h"
#include "witness/nodus_witness_ss_bffetch.h"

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

/* verified-block registry slots */
#define R1_REG 32u

/* walk_with_peer() results */
enum { WS_OK = 0, WS_STEP_FAIL, WS_PEER_DEAD, WS_BOUND, WS_FAULT,
       WS_CANCEL };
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
    bool    *rejected;                  /* per peer: rejected for its data by
                                         * this object; never a witness of a
                                         * later detection either (reference
                                         * light/client.go:1019-1034
                                         * removeWitnesses)                  */
    bool    *fed;                       /* per peer: it answered a fetch of
                                         * nss_r1_verify_at, i.e. it supplied
                                         * a block of S, S+1 or S+2 (the
                                         * walk's own pair fetches, which the
                                         * prefetch spreads over every peer,
                                         * do not count); such a peer is never
                                         * an independent witness of those
                                         * blocks, whose ProposerPriority no
                                         * hash binds                        */
    uint64_t requests;
    unsigned reasks;
    unsigned free_reasks;               /* restarts that blamed nobody (at
                                         * most one per walk: the prefetch
                                         * is off after it), not counted
                                         * against max_reask                 */
    bool     had_step_fail;
    bool     has_ok_peer;
    size_t   ok_peer;                   /* the peer of the last good step     */
    bool     peer_rejected;             /* a served block failed a check      */
    /* a step failed on a block that does not verify by itself: the reference's
     * ErrInvalidHeader or an error it does not wrap (light/verifier.go:54-75,
     * :113-128), or a block at a trusted height with another hash. Never set
     * for ErrNewValSetCantBeTrusted (the trusted set signed too little: an
     * honest node that lacks a change pair). Read by examine only, where the
     * one peer answered every block */
    bool     served_invalid;
    nss_pf_t *pf;                       /* the epoch walk's prefetch, only
                                         * while nss_r1_walk_to runs          */
    size_t   last_src;                  /* the peer that answered the last
                                         * fetch_range (a prefetched answer
                                         * is another peer's than the walk's) */
    /* who answered the positions used since the trusted block last advanced
     * (src_reset): one peer, or several. A pair of equal validators_hash is
     * skipped without a signature check, so with several answering peers a
     * failing step does not tell which of them omitted (walk_to_inner). */
    bool     src_any, src_multi;
    size_t   src_first;
    /* the heights this object VERIFIED and their header hashes: the detector
     * compares exactly these blocks, and a later re-fetch that differs is an
     * equivocating primary (BUG-01 correction 3) */
    struct { int64_t h; uint8_t hash[CMT_TMHASH_SIZE]; } reg[R1_REG];
    size_t   reg_n, reg_next;
    bool     equivocated;
    /* who supplied each block this object retained with pair_put (the
     * anchor and both blocks of every change pair). nss_r1_verify_at may
     * answer S, S+1 or S+2 from such a retained block without a fetch; its
     * supplier is then marked `fed` from here (DV-11). A retained height
     * with no recorded supplier (a store this object did not fill) leaves
     * no independent witness at all (`fed_unknown`) */
    struct nss_r1_psrc { int64_t h; size_t src; } *psrc;
    size_t   psrc_n, psrc_cap;
    bool     fed_unknown;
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
        cfg->genesis_set == NULL || cfg->now == NULL ||
        cfg->genesis_app_hash_len == 0u ||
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
    r->rejected = (bool *)calloc(host->peer_count, sizeof(bool));
    r->fed     = (bool *)calloc(host->peer_count, sizeof(bool));
    r->trusted = cmt_light_block_buf_new();
    r->floor   = cmt_light_block_buf_new();
    r->cand[0] = cmt_light_block_buf_new();
    r->cand[1] = cmt_light_block_buf_new();
    if (r->usable == NULL || r->rejected == NULL || r->fed == NULL ||
        r->trusted == NULL || r->floor == NULL ||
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
    free(r->rejected);
    free(r->fed);
    free(r->psrc);
    free(r);
}

int64_t nss_r1_trusted_height(const nss_r1_t *r)
{
    return (r != NULL && r->have_trusted) ? height_of(r->trusted) : 0;
}

bool nss_r1_peer_usable(const nss_r1_t *r, size_t peer)
{
    return r != NULL && peer < r->host.peer_count && r->usable[peer];
}

int64_t nss_r1_advertised_high(const nss_r1_t *r)
{
    int64_t best = 0;
    size_t  i;

    if (r == NULL || r->host.peer_range == NULL) {
        return 0;
    }
    for (i = 0; i < r->host.peer_count; i++) {
        int64_t lo = 0, hi = 0;

        if (r->host.peer_range(r->host.ctx, i, &lo, &hi) == CMT_OK &&
            hi > best) {
            best = hi;
        }
    }
    return best;
}

/* r->requests counts the requests SENT: the prefetch's helper threads add to
 * it too, so it is only touched atomically (bound reserved before sending) */
static uint64_t req_load(const nss_r1_t *r)
{
    return __atomic_load_n(&r->requests, __ATOMIC_ACQUIRE);
}

static bool req_reserve(nss_r1_t *r)
{
    uint64_t c = __atomic_load_n(&r->requests, __ATOMIC_ACQUIRE);

    do {
        if (c >= r->cfg.max_requests) {
            return false;
        }
    } while (!__atomic_compare_exchange_n(&r->requests, &c, c + 1u, false,
                                          __ATOMIC_ACQ_REL,
                                          __ATOMIC_ACQUIRE));
    return true;
}

static void src_reset(nss_r1_t *r)
{
    r->src_any = false;
    r->src_multi = false;
}

static void src_note(nss_r1_t *r, size_t peer)
{
    if (!r->src_any) {
        r->src_any = true;
        r->src_first = peer;
    } else if (r->src_first != peer) {
        r->src_multi = true;
    }
}

/* the supplier of a block retained with pair_put (see `psrc`) */
static int psrc_add(nss_r1_t *r, int64_t h, size_t src)
{
    if (r->psrc_n == r->psrc_cap) {
        size_t cap = r->psrc_cap ? 2u * r->psrc_cap : 16u;
        struct nss_r1_psrc *n = (struct nss_r1_psrc *)realloc(
                                    r->psrc, cap * sizeof(*n));

        if (n == NULL) {
            return CMT_FAULT;
        }
        r->psrc = n;
        r->psrc_cap = cap;
    }
    r->psrc[r->psrc_n].h = h;
    r->psrc[r->psrc_n].src = src;
    r->psrc_n++;
    return CMT_OK;
}

/* every peer recorded as a supplier of retained height `h` is `fed` */
static void psrc_mark_fed(nss_r1_t *r, int64_t h)
{
    size_t i;
    bool   any = false;

    for (i = 0; i < r->psrc_n; i++) {
        if (r->psrc[i].h == h && r->psrc[i].src < r->host.peer_count) {
            r->fed[r->psrc[i].src] = true;
            any = true;
        }
    }
    if (!any) {
        r->fed_unknown = true;      /* no supplier known: no witness either */
    }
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
    res->requests = req_load(r);
    res->reasks   = r->reasks;
    return CMT_REJECT;
}

static int ok(nss_r1_result_t *res, const nss_r1_t *r)
{
    res->code     = NSS_R1_OK;
    res->requests = req_load(r);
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

/* a peer is not asked again by this object, nor by its prefetch */
static void mark_dead(nss_r1_t *r, size_t peer)
{
    r->usable[peer] = false;
    if (r->pf != NULL) {
        nss_pf_blame(r->pf, peer);
    }
}

static void reject(nss_r1_t *r, size_t peer, int reason, int64_t height)
{
    mark_dead(r, peer);
    r->rejected[peer] = true;
    r->peer_rejected = true;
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
    size_t  n = 0, k, src = 0;
    bool    more = false, hit = false;
    int     rc = CMT_OK;

    *n_out = 0;
    /* The walk's prefetch (plan 4.3 items 4 and 6) may already hold the
     * answer, fetched from another peer: it is taken where the request
     * would have been sent and then checked below EXACTLY as a direct
     * answer. An answer that is not the full count asked (a peer that does
     * not hold the heights) is not used: the walking peer is asked, as it
     * always was. The request of a taken answer was counted when the engine
     * sent it; a direct fetch is counted here, BEFORE it is sent (one bound
     * for the engine and the walk, nss_r1_config_t.max_requests). */
    if (r->pf != NULL &&
        nss_pf_take(r->pf, from, to, r->cand, R1_PAIR, &n, &more, &src)) {
        if (n == max && src < r->host.peer_count) {
            hit = true;
            peer = src;           /* from here on `peer` = who answered   */
        }
    }
    if (!hit) {
        if (!req_reserve(r)) {
            return FR_BOUND;
        }
        n = 0;
        more = false;
        rc = r->host.fetch(r->host.ctx, peer, from, to, max, r->cand, R1_PAIR,
                           &n, &more);
    }
    r->last_src = peer;
    src_note(r, peer);
    if (rc == CMT_FAULT) {
        return FR_FAULT;
    }
    if (rc != CMT_OK) {
        mark_dead(r, peer);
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
static int do_step(nss_r1_t *r, const cmt_light_block_buf_t *from,
                   cmt_light_block_buf_t *to)
{
    cmt_light_error_t err;
    cmt_fraction_t    level;
    int               rc;

    memset(&err, 0, sizeof(err));
    level.numerator   = R1_LEVEL_NUM;
    level.denominator = R1_LEVEL_DEN;
    rc = cmt_light_verify_no_expiry(from->lb.signed_header,
                                    from->lb.validator_set,
                                    to->lb.signed_header,
                                    to->lb.validator_set,
                                    r->cfg.now(r->cfg.now_ctx),
                                    r->cfg.max_clock_drift, level,
                                    r->cfg.block_protocol, &err);
    if (rc == CMT_REJECT &&
        err.code != CMT_LIGHT_ERR_NEW_VAL_SET_CANT_BE_TRUSTED) {
        r->served_invalid = true;
    }
    return rc;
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

static bool reg_get(const nss_r1_t *r, int64_t h, uint8_t out[CMT_TMHASH_SIZE])
{
    size_t i;

    for (i = 0; i < r->reg_n; i++) {
        if (r->reg[i].h == h) {
            memcpy(out, r->reg[i].hash, CMT_TMHASH_SIZE);
            return true;
        }
    }
    return false;
}

/* Record the verified block `b`. Returns 0 recorded / already recorded the
 * same; 1 when the height was recorded with ANOTHER hash (the old hash in
 * `old`); -1 fault. */
static int reg_put(nss_r1_t *r, const cmt_light_block_buf_t *b,
                   uint8_t hash[CMT_TMHASH_SIZE], uint8_t old[CMT_TMHASH_SIZE])
{
    int64_t h = height_of(b);

    if (cmt_header_hash(hdr_of(b), hash) != CMT_OK) {
        return -1;
    }
    if (reg_get(r, h, old)) {
        return memcmp(old, hash, CMT_TMHASH_SIZE) == 0 ? 0 : 1;
    }
    if (r->reg_n < R1_REG) {
        r->reg[r->reg_n].h = h;
        memcpy(r->reg[r->reg_n].hash, hash, CMT_TMHASH_SIZE);
        r->reg_n++;
    } else {
        r->reg[r->reg_next].h = h;
        memcpy(r->reg[r->reg_next].hash, hash, CMT_TMHASH_SIZE);
        r->reg_next = (r->reg_next + 1u) % R1_REG;
    }
    return 0;
}

static int set_trusted(nss_r1_t *r, const cmt_light_block_buf_t *b)
{
    uint8_t hash[CMT_TMHASH_SIZE], old[CMT_TMHASH_SIZE];
    int     rr;

    if (lb_copy(r, r->trusted, &b->lb) != CMT_OK) {
        return CMT_FAULT;
    }
    rr = reg_put(r, b, hash, old);
    if (rr < 0) {
        return CMT_FAULT;
    }
    if (rr == 1) {
        r->equivocated = true;
    }
    r->have_trusted = true;
    return CMT_OK;
}

/* verify_at: record the block, or report a primary that now serves another
 * valid block at a verified height (code ATTACK). 0 ok, 1 equivocation,
 * -1 fault. */
static int reg_check(nss_r1_t *r, const cmt_light_block_buf_t *b,
                     nss_r1_result_t *res)
{
    uint8_t hash[CMT_TMHASH_SIZE], old[CMT_TMHASH_SIZE];
    int     rr = reg_put(r, b, hash, old);

    if (rr < 0) {
        return -1;
    }
    if (rr == 1) {
        res->code   = NSS_R1_ATTACK;
        res->height = height_of(b);
        res->peer   = r->has_ok_peer ? r->ok_peer : 0u;
        memcpy(res->primary_hash, old, CMT_TMHASH_SIZE);
        memcpy(res->conflict_hash, hash, CMT_TMHASH_SIZE);
        res->requests = r->requests;
        QGP_LOG_ERROR(LOG_TAG, "a peer serves another valid block at the "
                      "verified height %lld: equivocation",
                      (long long)res->height);
        return 1;
    }
    return 0;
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
            r->host.pair_put(r->host.ctx, &r->trusted->lb) != CMT_OK ||
            psrc_add(r, initial, r->last_src) != CMT_OK) {
            return CMT_FAULT;
        }
        r->has_ok_peer = true;
        r->ok_peer     = peer;
        src_reset(r);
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

/* The host abandoned this walk (the syncer asked for another snapshot while
 * this one was still being verified). Checked between two requests of a WALK
 * only: the detector and verify_at never stop on it, because a request that
 * fails there is read as an unresolved witness and would latch. */
static bool walk_cancelled(const nss_r1_t *r)
{
    return r->host.cancelled != NULL && r->host.cancelled(r->host.ctx);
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

    src_reset(r);                           /* a pass starts at the trusted
                                             * block: its answers only */
    for (k = first_epoch_above(t, e);
         (int64_t)(k * e + 2u) <= target; k++) {
        int64_t a_h = (int64_t)(k * e + 1u);
        int64_t b_h = (int64_t)(k * e + 2u);
        cmt_light_block_buf_t *a, *b;

        if (walk_cancelled(r)) {
            return WS_CANCEL;
        }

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
                r->served_invalid = true;   /* another block at a trusted
                                             * height */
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
            psrc_add(r, a_h, r->last_src) != CMT_OK ||
            psrc_add(r, b_h, r->last_src) != CMT_OK ||
            set_trusted(r, b) != CMT_OK) {
            return WS_FAULT;
        }
        t = b_h;
        r->has_ok_peer = true;
        r->ok_peer     = r->last_src;
        src_reset(r);                       /* the trusted block advanced   */
    }

    if (t < target) {
        if (walk_cancelled(r)) {
            return WS_CANCEL;
        }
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
            mark_dead(r, r->last_src);      /* does not hold the target     */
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
        r->ok_peer     = r->last_src;
        src_reset(r);
    }
    return WS_OK;
}

/* the prefetch plan of one walk: the epoch pairs from epoch k0 up to the
 * target, then the target itself when the last pair does not end on it */
typedef struct {
    uint64_t k0, e, n_pairs;
    int64_t  target;
    bool     has_final;
} walk_plan_t;

static bool walk_plan(void *ctx, uint64_t idx, int64_t *from, int64_t *to,
                      size_t *max_count)
{
    const walk_plan_t *p = (const walk_plan_t *)ctx;

    if (idx < p->n_pairs) {
        *from = (int64_t)((p->k0 + idx) * p->e + 1u);
        *to = (int64_t)((p->k0 + idx) * p->e + 2u);
        *max_count = R1_PAIR;
        return true;
    }
    if (idx == p->n_pairs && p->has_final) {
        *from = p->target;
        *to = p->target;
        *max_count = 1u;
        return true;
    }
    return false;
}

static int walk_to_inner(nss_r1_t *r, int64_t target, nss_r1_result_t *res);

int nss_r1_walk_to(nss_r1_t *r, int64_t target, nss_r1_result_t *res)
{
    walk_plan_t plan;
    nss_pf_config_t pc;
    int64_t t0;
    size_t i, usable_n = 0;
    int rc;

    if (r == NULL || res == NULL) {
        return CMT_FAULT;
    }
    if (r->cfg.prefetch_window == 0u || !r->have_trusted ||
        target < height_of(r->trusted) ||
        r->requests >= r->cfg.max_requests) {
        return walk_to_inner(r, target, res);
    }
    /* the pipelined walk (nss_r1_config_t.prefetch_window): the same walk,
     * with the answers of the next epochs requested ahead from the usable
     * peers; every check below is the walk's own */
    t0 = height_of(r->trusted);
    plan.e = r->cfg.epoch_length;
    plan.k0 = first_epoch_above(t0, plan.e);
    plan.target = target;
    plan.n_pairs = (target >= 2 && (uint64_t)(target - 2) / plan.e >= plan.k0)
                       ? (uint64_t)(target - 2) / plan.e - plan.k0 + 1u : 0u;
    {
        int64_t last_b = plan.n_pairs > 0u
            ? (int64_t)((plan.k0 + plan.n_pairs - 1u) * plan.e + 2u) : t0;
        plan.has_final = last_b < target;
    }
    for (i = 0; i < r->host.peer_count; i++) {
        if (r->usable[i]) {
            usable_n++;
        }
    }
    memset(&pc, 0, sizeof(pc));
    pc.fetch = r->host.fetch;
    pc.fetch_ctx = r->host.ctx;
    pc.plan = walk_plan;
    pc.plan_ctx = &plan;
    pc.n_peers = r->host.peer_count;
    pc.usable = r->usable;
    pc.window = r->cfg.prefetch_window > NSS_PF_WINDOW_MAX
                    ? NSS_PF_WINDOW_MAX : r->cfg.prefetch_window;
    pc.per_peer = r->cfg.prefetch_per_peer;
    pc.budget = r->cfg.max_requests;      /* the shared counter's limit   */
    pc.shared_requests = &r->requests;
    pc.out_cap = R1_PAIR;
    if (usable_n >= 2u && (plan.n_pairs > 0u || plan.has_final)) {
        r->pf = nss_pf_new(&pc);          /* NULL: the walk goes unpipelined */
    }
    rc = walk_to_inner(r, target, res);
    nss_pf_free(r->pf);
    r->pf = NULL;
    /* the helper threads are joined: the requests actually sent */
    res->requests = req_load(r);
    return rc;
}

static int walk_to_inner(nss_r1_t *r, int64_t target, nss_r1_result_t *res)
{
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
        if (ws == WS_CANCEL) {
            return fail(res, r, NSS_R1_WHY_CANCELLED, target);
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
             * accepted: the trusted block moved only by verified steps.
             * The liar is whoever ANSWERED the failing step: with the
             * prefetch that is not always the walking peer. */
            if (!r->src_multi) {
                mark_dead(r, r->last_src);
            } else {
                /* the positions since the last verified block came from
                 * several peers and a pair of equal validators_hash is
                 * skipped without a signature check: the failing answer's
                 * peer cannot be told from the one that omitted. Nobody is
                 * blamed; the prefetch stops for the rest of this walk and
                 * the gap restarts from the trusted block with one peer. */
                QGP_LOG_WARN(LOG_TAG, "a step failed on answers of several "
                             "peers: nobody blamed, the walk restarts from "
                             "height %lld without the prefetch",
                             (long long)height_of(r->trusted));
                nss_pf_free(r->pf);
                r->pf = NULL;
                r->free_reasks++;
            }
            r->had_step_fail = true;
            /* max_reask bounds the restarts that blame a peer: the one
             * restart without blame does not use up a re-ask the hostile
             * peers would otherwise each cost (plan 4.3 item 4: the walk
             * stops when no peer supplies the gap) */
            if (++r->reasks - r->free_reasks > r->cfg.max_reask) {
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
        int rr;

        /* a retained block: its supplier supplied a block of the set */
        psrc_mark_fed(r, height);
        rr = reg_check(r, r->floor, res);

        if (rr < 0 || lb_copy(r, out, &r->floor->lb) != CMT_OK) {
            return CMT_FAULT;
        }
        if (rr == 1) {
            return CMT_REJECT;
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
        r->fed[r->last_src] = true;     /* supplied a block of the set */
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
        r->has_ok_peer = true;
        r->ok_peer     = peer;
        {
            int rr = reg_check(r, r->cand[0], res);

            if (rr < 0 || lb_copy(r, out, &r->cand[0]->lb) != CMT_OK) {
                return CMT_FAULT;
            }
            if (rr == 1) {
                return CMT_REJECT;
            }
        }
        return ok(res, r);
    }
}

/* ══ independent witnesses of S..S+2 (DV-11) ═════════════════════════ */

/* the peers not marked `fed` (nss_r1_verify_at suppliers) and not rejected:
 * the i-th */
static bool indep_peer(const nss_r1_t *r, size_t i, size_t *peer)
{
    size_t p, k = 0;

    for (p = 0; p < r->host.peer_count; p++) {
        if (r->fed[p] || r->rejected[p]) {
            continue;
        }
        if (k++ == i) {
            *peer = p;
            return true;
        }
    }
    return false;
}

size_t nss_r1_witness_count(const nss_r1_t *r)
{
    size_t p, n = 0;

    if (r == NULL || r->fed_unknown) {
        return 0u;
    }
    for (p = 0; p < r->host.peer_count; p++) {
        if (!r->fed[p] && !r->rejected[p]) {
            n++;
        }
    }
    return n;
}

int nss_r1_witness_block(nss_r1_t *r, size_t i, int64_t height,
                         cmt_light_block_buf_t *out)
{
    size_t peer, n = 0;
    bool   more = false;
    int    rc;

    if (r == NULL || out == NULL) {
        return CMT_FAULT;
    }
    if (r->fed_unknown || !indep_peer(r, i, &peer) || !req_reserve(r)) {
        return CMT_REJECT;
    }
    rc = r->host.fetch(r->host.ctx, peer, height, height, 1u, r->cand,
                       R1_PAIR, &n, &more);
    if (rc == CMT_FAULT) {
        return CMT_FAULT;
    }
    if (rc != CMT_OK || n != 1u || hdr_of(r->cand[0]) == NULL ||
        height_of(r->cand[0]) != height) {
        return CMT_REJECT;                 /* silence / NOT_FOUND / odd      */
    }
    /* the caller checks the block's shape and compares it with ours */
    return lb_copy(r, out, &r->cand[0]->lb) == CMT_OK ? CMT_OK : CMT_FAULT;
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
    nss_r1_config_t sc;
    nss_r1_result_t sres;
    int         verdict = EX_UNRES;
    int         rc;

    QGP_LOG_WARN(LOG_TAG, "witness %zu serves a block at height %lld that "
                 "differs from ours: examining it from the pinned genesis",
                 wpeer, (long long)height);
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
    /* ONE budget for the whole detect: the sub-walk gets what the parent has
     * left and its use is added back (a free-identity witness cannot buy a
     * fresh max_requests) */
    sc = r->cfg;
    if (r->requests >= r->cfg.max_requests) {
        nss_r1_mem_free(x.mem);
        return EX_UNRES;
    }
    sc.max_requests = r->cfg.max_requests - r->requests;
    sub = nss_r1_new(&sc, &sh);
    if (sub == NULL) {
        nss_r1_mem_free(x.mem);
        return EX_FAULT;
    }

    /* A walk that fails because the witness lacks a block or a change pair
     * (a pruned node before the one-time fill) cannot be examined: UNRES,
     * never a bad witness. EX_BAD only when the witness SERVED a block that
     * failed a shape, hash or signature check: the sub-walk rejected it, or
     * one of its steps failed on a block that does not verify by itself
     * (served_invalid; the witness is the sub-walk's only peer, so it served
     * every block of the step). A step that fails only because the trusted
     * set signed too little (ErrNewValSetCantBeTrusted, the skip over an
     * omitted change pair) stays UNRES. */
    rc = nss_r1_anchor(sub, &sres);
    if (rc == CMT_FAULT) {
        verdict = EX_FAULT;
    } else if (rc != CMT_OK) {
        verdict = (sub->peer_rejected || sub->served_invalid)
                      ? EX_BAD : EX_UNRES;
    } else {
        rc = nss_r1_walk_to(sub, height, &sres);
        if (rc == CMT_FAULT) {
            verdict = EX_FAULT;
        } else if (rc != CMT_OK) {
            verdict = (sub->peer_rejected || sub->served_invalid)
                          ? EX_BAD : EX_UNRES;
        } else {
            uint8_t h2[CMT_TMHASH_SIZE];

            /* the walk's trusted block at `height` is the witness's own
             * block; it must be the one that conflicted */
            if (cmt_header_hash(hdr_of(sub->trusted), h2) != CMT_OK) {
                verdict = EX_FAULT;
            } else if (memcmp(h2, whash, CMT_TMHASH_SIZE) == 0) {
                verdict = EX_ATTACK;
            } else {
                verdict = EX_UNRES;      /* it served two different blocks */
            }
        }
    }
    r->requests += sub->requests;
    nss_r1_free(sub);
    nss_r1_mem_free(x.mem);
    return verdict;
}

int nss_r1_detect(nss_r1_t *r, int64_t s2, int64_t newest,
                  nss_r1_result_t *res)
{
    bool                  *wok    = NULL;     /* a witness still in play */
    uint8_t               *memo   = NULL;     /* examine verdict + 1 per
                                               * (witness, compared slot) */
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
    memo   = (uint8_t *)calloc(np * 2u, sizeof(uint8_t));
    mine   = cmt_light_block_buf_new();
    theirs = cmt_light_block_buf_new();
    if (wok == NULL || memo == NULL || mine == NULL || theirs == NULL) {
        goto out;
    }
    if (r->equivocated) {
        res->code   = NSS_R1_ATTACK;
        res->height = s2;
        ret = CMT_REJECT;
        goto out;
    }
    /* the witnesses: every peer but the primary that supplied the
     * verified block, less the peers this object already rejected for their
     * data - in this detection or an earlier one of the same join (the
     * reference removes a bad witness from the client's list for good,
     * light/client.go:1019-1034 removeWitnesses, detector.go:87-98) */
    for (i = 0; i < np; i++) {
        wok[i] = !r->rejected[i] && !(r->has_ok_peer && i == r->ok_peer);
    }

    for (attempt = 0; attempt < r->cfg.max_examine_attempts; attempt++) {
        size_t matched = 0, unresolved = 0;

        for (i = 0; i < np; i++) {
            int64_t cmp[2];
            size_t  ncmp = 0, c;
            int64_t lo = 0, hi = 0;
            bool    has_range = false, all = true, pending = false;
            bool    any_match = false;   /* a match at S+2 or above; a
                                          * lagging witness proves nothing */

            if (!wok[i]) {
                continue;
            }
            has_range = r->host.peer_range != NULL &&
                        r->host.peer_range(r->host.ctx, i, &lo, &hi) == CMT_OK;
            cmp[ncmp++] = s2;
            /* the newest height is re-taken at the witness's own latest
             * (plan 4.4 item 2). A witness whose latest height is BELOW S+2
             * is compared there as well: the primary's block at that height
             * is verified from the trusted chain below, so a forged chain
             * that departs from the real one is caught by a lagging honest
             * witness; a match below S+2 does not count (any_match). */
            if (has_range && hi >= 1) {
                int64_t at = hi < newest ? hi : newest;

                if (at != s2) {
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
                    /* Plan 4.4 item 1: a witness is a peer that answers the
                     * AD-5 request. A peer that gives no usable answer (the
                     * host has already spent its bounded tries) is not a
                     * witness for this detection: neither a match nor a
                     * conflict, and it is not rejected. Only a witness that
                     * ALREADY served a conflicting header in this detection
                     * (its examination is memoised) and then goes silent
                     * stays unresolved (item 4): that is a conflicting
                     * witness that cannot be examined. */
                    if (memo[i * 2u] != 0u || memo[i * 2u + 1u] != 0u) {
                        pending = true;
                    } else {
                        wok[i] = false;
                    }
                    all = false;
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
                /* compare EXACTLY the block this object verified (BUG-01
                 * correction 3): a registered height is not fetched again;
                 * an unregistered one is verified now and registered */
                if (!reg_get(r, cmp[c], mh)) {
                    rc = nss_r1_verify_at(r, cmp[c], mine, &vres);
                    if (rc == CMT_FAULT) {
                        goto out;
                    }
                    if (rc != CMT_OK) {
                        if (vres.code == NSS_R1_ATTACK) {
                            *res = vres;      /* an equivocating primary */
                            ret  = CMT_REJECT;
                            goto out;
                        }
                        /* our own chain cannot produce the height: no
                         * detection is possible at it */
                        pending = true;
                        all     = false;
                        break;
                    }
                    if (!reg_get(r, cmp[c], mh)) {
                        goto out;
                    }
                }
                if (cmt_header_hash(hdr_of(theirs), th) != CMT_OK) {
                    goto out;
                }
                if (memcmp(mh, th, CMT_TMHASH_SIZE) == 0) {
                    /* only a match at S+2 or above corroborates the root; a
                     * match at a lower height only rules out a fork there */
                    if (cmp[c] >= s2) {
                        any_match = true;
                    }
                    continue;
                }
                /* a conflicting header: examine it from the pinned genesis */
                {
                    /* a (witness, height) is examined at most once */
                    uint8_t *mm = &memo[i * 2u + (c < 2u ? c : 1u)];
                    int      ex;

                    if (*mm != 0u) {
                        ex = (int)*mm - 1;
                    } else {
                        ex = examine(r, i, cmp[c], th);
                        if (ex != EX_FAULT) {
                            *mm = (uint8_t)(ex + 1);
                        }
                    }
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
                        QGP_LOG_WARN(LOG_TAG, "witness %zu examined: its "
                                     "conflicting block does not verify from "
                                     "the pinned genesis, the witness is "
                                     "removed", i);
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
    free(memo);
    return ret;
}
