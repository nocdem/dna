/**
 * @file shared/dnac/cmt_evpool.c
 * @brief cometbft @v0.38.26 evidence pool and verification in C — see
 *        cmt_evpool.h for the contract and the deviations.
 *
 * NOTHING HERE READS A CLOCK OR DRAWS RANDOMNESS. A verdict is a function
 * of the block height b, the item's own bytes, the rooted committed set
 * and the stored headers, commits and validator sets at heights every node
 * holds (plan 5.1). The pending store and the consensus buffer are
 * node-local and never decide a verdict.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "dnac/cmt_evpool.h"

#include "dnac/cmt_block.h"
#include "dnac/cmt_evr.h"
#include "dnac/cmt_light_detector.h"
#include "dnac/cmt_light_verifier.h"
#include "dnac/cmt_validation.h"
#include "dnac/cmt_vote.h"

#include <stdlib.h>
#include <string.h>

#define MODE_FULL      0   /* every check                                    */
#define MODE_SKIP_SIGS 1   /* a pending duplicate vote: no signature re-check */
#define MODE_PREDICATE 2   /* rows 1-4 and expiry only (the proposer filter)  */
#define MODE_CHEAP     3   /* rows 1-4, expiry and the stored-header time check
                              only: every rejection that needs no signature
                              (intake, before the node-wide token)           */

/* ══ lifecycle ════════════════════════════════════════════════════════ */

int cmt_evpool_init(cmt_evpool_t *p, const cmt_evpool_env_t *env,
                    const cmt_evpool_store_t *store,
                    const uint8_t *chain_id, size_t chain_id_len)
{
    if (p == NULL || env == NULL || store == NULL ||
        (chain_id == NULL && chain_id_len != 0u) ||
        chain_id_len > sizeof(p->chain_id)) {
        return CMT_FAULT;
    }
    memset(p, 0, sizeof(*p));
    p->env   = *env;
    p->store = *store;
    memcpy(p->chain_id, chain_id, chain_id_len);
    p->chain_id_len = chain_id_len;
    p->buffer = (cmt_evpool_pair_t *)calloc(CMT_EVPOOL_BUFFER_MAX,
                                            sizeof(*p->buffer));
    return p->buffer != NULL ? CMT_OK : CMT_FAULT;
}

void cmt_evpool_free(cmt_evpool_t *p)
{
    if (p == NULL) {
        return;
    }
    free(p->buffer);
    memset(p, 0, sizeof(*p));
}

/* ══ small helpers ════════════════════════════════════════════════════ */

static int is_active(cmt_evpool_t *p, bool *active)
{
    *active = false;
    if (p->env.active == NULL) {
        return CMT_OK;
    }
    return p->env.active(p->env.ctx, active);
}

static bool time_equal(cmt_time_t a, cmt_time_t b)
{
    return a.seconds == b.seconds && a.nanos == b.nanos;
}

/* Load the parts of `want` at `height` into a fresh buffer. On CMT_OK
 * `*have_all` says whether every wanted part exists. */
static int load_parts(cmt_evpool_t *p, int64_t height, unsigned want,
                      cmt_light_block_buf_t *buf, bool *have_all)
{
    unsigned have = 0;
    int      rc;

    if (cmt_light_block_buf_reset(buf) != CMT_OK) {
        return CMT_FAULT;
    }
    rc = p->env.load(p->env.ctx, height, want, buf, &have);
    if (rc != CMT_OK) {
        return CMT_FAULT;
    }
    *have_all = (have & want) == want;
    if (*have_all) {
        buf->signed_header.header = &buf->header;
        buf->signed_header.commit = (want & CMT_EVPOOL_LOAD_COMMIT) ?
                                    &buf->commit : NULL;
    }
    return CMT_OK;
}

/* ══ VerifyDuplicateVote (evidence/verify.go:168-225) ═════════════════ */

static int verify_dve(cmt_evpool_t *p, const cmt_pb_duplicate_vote_evidence_t *e,
                      cmt_validator_set_t *vals, bool check_sigs, int *verdict)
{
    cmt_validator_t val;
    int32_t         idx = -1;
    uint8_t         addr[CMT_ADDRESS_SIZE];
    int64_t         total;
    int             rc;

    *verdict = CMT_EVV_REJECT;
    rc = cmt_validator_set_get_by_address(vals, e->vote_a.validator_address,
                                          e->vote_a.validator_address_len,
                                          &idx, &val);               /* :169 */
    if (rc != CMT_OK) {
        return CMT_FAULT;
    }
    if (idx == -1) {
        return CMT_OK;                                               /* :171 */
    }
    if (e->vote_a.height != e->vote_b.height ||
        e->vote_a.round != e->vote_b.round ||
        e->vote_a.type != e->vote_b.type) {
        return CMT_OK;                                               /* :177 */
    }
    if (e->vote_a.validator_address_len != e->vote_b.validator_address_len ||
        memcmp(e->vote_a.validator_address, e->vote_b.validator_address,
               e->vote_a.validator_address_len) != 0) {
        return CMT_OK;                                               /* :186 */
    }
    if (cmt_block_id_equals(&e->vote_a.block_id, &e->vote_b.block_id)) {
        return CMT_OK;                                               /* :194 */
    }
    if (!val.pub_key.present ||
        cmt_pubkey_address(val.pub_key.key, addr) != CMT_OK ||
        e->vote_a.validator_address_len != (size_t)CMT_ADDRESS_SIZE ||
        memcmp(addr, e->vote_a.validator_address, CMT_ADDRESS_SIZE) != 0) {
        return CMT_OK;                                               /* :202 */
    }
    if (val.voting_power != e->validator_power) {
        return CMT_OK;                                               /* :210 */
    }
    if (cmt_validator_set_total_voting_power(vals, &total) != CMT_OK) {
        return CMT_FAULT;
    }
    if (total != e->total_voting_power) {
        return CMT_OK;                                               /* :214 */
    }
    if (check_sigs) {
        rc = cmt_vote_verify(p->chain_id, p->chain_id_len, &e->vote_a,
                             val.pub_key.key);                       /* :221 */
        if (rc == CMT_FAULT) {
            return CMT_FAULT;
        }
        if (rc != CMT_OK) {
            return CMT_OK;
        }
        rc = cmt_vote_verify(p->chain_id, p->chain_id_len, &e->vote_b,
                             val.pub_key.key);                       /* :224 */
        if (rc == CMT_FAULT) {
            return CMT_FAULT;
        }
        if (rc != CMT_OK) {
            return CMT_OK;
        }
    }
    *verdict = CMT_EVV_OK;
    return CMT_OK;
}

/* ══ the light-client-attack verification (verify.go:111-160, :232-290) ═ */

/* GetByzantineValidators (types/evidence.go:252-299): `out` holds
 * CMT_VALSET_MAX slots. *verdict stays OK unless the item is malformed
 * (a signer outside the conflicting set, where the reference panics). */
static int byzantine_list(const cmt_lca_evidence_t *l,
                          cmt_validator_set_t *common_vals,
                          const cmt_header_t *trusted_h,
                          const cmt_commit_t *trusted_c,
                          cmt_validator_t *out, size_t *n_out, int *verdict)
{
    const cmt_light_block_t *lb = &l->conflicting_block->lb;
    const cmt_commit_t      *cc = lb->signed_header->commit;
    size_t                   i, j, n = 0;

    *n_out = 0;
    if (cmt_light_conflicting_header_is_invalid(
            trusted_h, lb->signed_header->header)) {                 /* :257 */
        for (i = 0; i < cc->signatures_len; i++) {
            cmt_validator_t v;
            int32_t         idx = -1;

            if (cc->signatures[i].block_id_flag != (int32_t)CMT_BLOCK_ID_FLAG_COMMIT) {
                continue;                                            /* :259 */
            }
            if (cmt_validator_set_get_by_address(
                    common_vals, cc->signatures[i].validator_address,
                    cc->signatures[i].validator_address_len, &idx, &v)
                != CMT_OK) {
                return CMT_FAULT;
            }
            if (idx == -1) {
                continue;                                            /* :264 */
            }
            if (n >= (size_t)CMT_VALSET_MAX) {
                *verdict = CMT_EVV_REJECT;
                return CMT_OK;
            }
            out[n++] = v;
        }
    } else if (trusted_c->round == cc->round) {                      /* :272 */
        for (i = 0; i < cc->signatures_len; i++) {
            cmt_validator_t v;
            int32_t         idx = -1;

            if (cc->signatures[i].block_id_flag != (int32_t)CMT_BLOCK_ID_FLAG_COMMIT) {
                continue;
            }
            if (i >= trusted_c->signatures_len) {
                return CMT_FAULT;     /* stored commit and set disagree */
            }
            if (trusted_c->signatures[i].block_id_flag !=
                (int32_t)CMT_BLOCK_ID_FLAG_COMMIT) {
                continue;
            }
            if (cmt_validator_set_get_by_address(
                    lb->validator_set, cc->signatures[i].validator_address,
                    cc->signatures[i].validator_address_len, &idx, &v)
                != CMT_OK) {
                return CMT_FAULT;
            }
            if (idx == -1) {
                /* the reference appends a nil validator and panics in the
                 * sort (:288-291); here the item is refused (Z-42) */
                *verdict = CMT_EVV_REJECT;
                return CMT_OK;
            }
            if (n >= (size_t)CMT_VALSET_MAX) {
                *verdict = CMT_EVV_REJECT;
                return CMT_OK;
            }
            out[n++] = v;
        }
    } else {
        return CMT_OK;                  /* amnesia: nobody named (:294-298) */
    }
    /* sort.Sort(ValidatorsByVotingPower): power desc, address asc — a
     * total order, so insertion sort gives the one result */
    for (i = 1; i < n; i++) {
        cmt_validator_t key = out[i];

        for (j = i; j > 0 && cmt_validators_by_voting_power_less(&key, &out[j - 1]);
             j--) {
            out[j] = out[j - 1];
        }
        out[j] = key;
    }
    *n_out = n;
    return CMT_OK;
}

static int verify_lca(cmt_evpool_t *p, const cmt_lca_evidence_t *l,
                      int64_t he, int64_t hc, int mode)
{
    cmt_light_block_buf_t *common = NULL, *trusted = NULL;
    cmt_validator_t       *byz = NULL;
    size_t                 nb = 0, i;
    bool                   have;
    int64_t                total;
    const cmt_light_block_t *cb = &l->conflicting_block->lb;
    const cmt_header_t     *th;
    const cmt_commit_t     *tc;
    uint8_t                 h1[CMT_TMHASH_SIZE], h2[CMT_TMHASH_SIZE];
    int                     verdict = CMT_EVV_OK;
    int                     rc, out = CMT_EVV_FAULT;

    common = cmt_light_block_buf_new();
    byz    = (cmt_validator_t *)calloc(CMT_VALSET_MAX, sizeof(*byz));
    if (common == NULL || byz == NULL) {
        goto done;
    }
    rc = load_parts(p, he, CMT_EVPOOL_LOAD_HEADER | CMT_EVPOOL_LOAD_COMMIT |
                           CMT_EVPOOL_LOAD_VALSET, common, &have);
    if (rc != CMT_OK || !have) {
        goto done;                      /* read failure / missing: FAULT */
    }
    if (hc == he) {
        trusted = NULL;
        th = &common->header;
        tc = &common->commit;
    } else {
        trusted = cmt_light_block_buf_new();
        if (trusted == NULL) {
            goto done;
        }
        rc = load_parts(p, hc, CMT_EVPOOL_LOAD_HEADER | CMT_EVPOOL_LOAD_COMMIT,
                        trusted, &have);
        if (rc != CMT_OK || !have) {
            goto done;
        }
        th = &trusted->header;
        tc = &trusted->commit;
    }
    /* verify.go:27-35 — the evidence time must equal the stored header's */
    if (!time_equal(l->timestamp, common->header.time)) {
        out = CMT_EVV_REJECT;
        goto done;
    }
    /* verify.go:130 for a same-height item: field comparisons only, no
     * signature — decided here too, so the cheap and the full path give
     * the same verdict and a refusal of this kind never reaches the token
     * (the full path below repeats it, unchanged) */
    if (mode == MODE_CHEAP && he == cb->signed_header->header->height &&
        cmt_light_conflicting_header_is_invalid(th, cb->signed_header->header)) {
        out = CMT_EVV_REJECT;
        goto done;
    }
    if (mode == MODE_CHEAP) {
        out = CMT_EVV_OK;               /* every cheap check passed */
        goto done;
    }
    /* VerifyLightClientAttack (:111-160) */
    if (he != cb->signed_header->header->height) {                   /* :121 */
        rc = cmt_verify_commit_light_trusting_all_signatures(
            th->chain_id, th->chain_id_len, &common->validator_set,
            cb->signed_header->commit, CMT_LIGHT_DEFAULT_TRUST_LEVEL, NULL);
        if (rc == CMT_FAULT) {
            goto done;
        }
        if (rc != CMT_OK) {
            out = CMT_EVV_REJECT;
            goto done;
        }
    } else if (cmt_light_conflicting_header_is_invalid(
                   th, cb->signed_header->header)) {                 /* :130 */
        out = CMT_EVV_REJECT;
        goto done;
    }
    rc = cmt_verify_commit_light_all_signatures(
        th->chain_id, th->chain_id_len, cb->validator_set,
        &cb->signed_header->commit->block_id,
        cb->signed_header->header->height, cb->signed_header->commit,
        NULL);                                                       /* :135 */
    if (rc == CMT_FAULT) {
        goto done;
    }
    if (rc != CMT_OK) {
        out = CMT_EVV_REJECT;
        goto done;
    }
    if (cmt_validator_set_total_voting_power(&common->validator_set, &total)
        != CMT_OK) {
        goto done;
    }
    if (l->total_voting_power != total) {                            /* :141 */
        out = CMT_EVV_REJECT;
        goto done;
    }
    if (cb->signed_header->header->height > th->height &&
        cmt_time_after(cb->signed_header->header->time, th->time)) { /* :149 */
        out = CMT_EVV_REJECT;
        goto done;
    }
    if (cmt_header_hash(th, h1) != CMT_OK ||
        cmt_header_hash(cb->signed_header->header, h2) != CMT_OK) {
        goto done;
    }
    if (memcmp(h1, h2, CMT_TMHASH_SIZE) == 0) {                      /* :156 */
        out = CMT_EVV_REJECT;
        goto done;
    }
    /* validateABCIEvidence (:232-290) */
    rc = byzantine_list(l, &common->validator_set, th, tc, byz, &nb, &verdict);
    if (rc != CMT_OK) {
        goto done;
    }
    if (verdict != CMT_EVV_OK) {
        out = verdict;
        goto done;
    }
    if (nb == 0u && l->n_byzantine != 0u) {                          /* :255 */
        out = CMT_EVV_REJECT;
        goto done;
    }
    if (nb != l->n_byzantine) {                                      /* :262 */
        out = CMT_EVV_REJECT;
        goto done;
    }
    for (i = 0; i < nb; i++) {
        const cmt_validator_t *e = &l->byzantine_validators[i];
        uint8_t                addr[CMT_ADDRESS_SIZE];

        if (e->address_len != byz[i].address_len ||
            memcmp(e->address, byz[i].address, e->address_len) != 0 ||
            e->voting_power != byz[i].voting_power ||
            !e->pub_key.present ||
            cmt_pubkey_address(e->pub_key.key, addr) != CMT_OK ||
            e->address_len != (size_t)CMT_ADDRESS_SIZE ||
            memcmp(addr, e->address, CMT_ADDRESS_SIZE) != 0) {
            out = CMT_EVV_REJECT;
            goto done;
        }
    }
    out = CMT_EVV_OK;
done:
    cmt_light_block_buf_free(common);
    cmt_light_block_buf_free(trusted);
    free(byz);
    return out;
}

/* ══ the ordered verdict (plan 5.1) ═══════════════════════════════════ */

static int judge(cmt_evpool_t *p, int64_t b, const cmt_pb_evidence_t *ev,
                 int mode, int *verdict)
{
    cmt_lca_evidence_t     l;
    bool                   is_lca, have;
    int64_t                he, n = 0, hc = 0;
    cmt_light_block_buf_t *buf = NULL;
    int                    rc;

    if (p == NULL || ev == NULL || verdict == NULL) {
        return CMT_FAULT;
    }
    memset(&l, 0, sizeof(l));
    *verdict = CMT_EVV_REJECT;
    rc = cmt_evidence_item_validate(ev);
    if (rc == CMT_FAULT) {
        return CMT_FAULT;
    }
    if (rc != CMT_OK) {
        return CMT_OK;                              /* malformed: REJECT */
    }
    if (cmt_evidence_item_height(ev, &he) != CMT_OK) {
        return CMT_OK;
    }
    is_lca = ev->has_light_client_attack_evidence;
    if (he >= b) {
        *verdict = CMT_EVV_NOTYET;                  /* row 1 */
        return CMT_OK;
    }
    if (p->env.max_age_blocks(p->env.ctx, &n) != CMT_OK) {
        *verdict = CMT_EVV_FAULT;
        return CMT_OK;
    }
    if ((b - 1) - he > n) {
        return CMT_OK;                              /* row 2: expired */
    }
    if (is_lca) {
        if (he == b - 1) {
            *verdict = CMT_EVV_NOTYET;              /* row 3 */
            return CMT_OK;
        }
        if (cmt_evpool_conflicting_height(ev, &hc) != CMT_OK) {
            return CMT_OK;
        }
        if (hc >= b - 1) {
            *verdict = CMT_EVV_NOTYET;              /* row 4 */
            return CMT_OK;
        }
    }
    if (mode == MODE_PREDICATE) {
        *verdict = CMT_EVV_OK;
        return CMT_OK;
    }
    /* row 5: the reference verification; a read failure is row 6 */
    if (is_lca) {
        rc = cmt_lca_decode(ev->light_client_attack_evidence.data,
                            ev->light_client_attack_evidence.len, &l);
        if (rc != CMT_OK) {
            return rc == CMT_FAULT ? CMT_FAULT : CMT_OK;
        }
        *verdict = verify_lca(p, &l, he, hc, mode);
        cmt_lca_release(&l);
        return CMT_OK;
    }
    buf = cmt_light_block_buf_new();
    if (buf == NULL) {
        return CMT_FAULT;
    }
    rc = load_parts(p, he, CMT_EVPOOL_LOAD_HEADER | CMT_EVPOOL_LOAD_VALSET,
                    buf, &have);
    if (rc != CMT_OK || !have) {
        *verdict = CMT_EVV_FAULT;
        cmt_light_block_buf_free(buf);
        return CMT_OK;
    }
    if (!time_equal(ev->duplicate_vote_evidence.timestamp, buf->header.time)) {
        *verdict = CMT_EVV_REJECT;                  /* verify.go:27-35 */
        cmt_light_block_buf_free(buf);
        return CMT_OK;
    }
    if (mode == MODE_CHEAP) {
        *verdict = CMT_EVV_OK;                      /* cheap checks passed */
        cmt_light_block_buf_free(buf);
        return CMT_OK;
    }
    rc = verify_dve(p, &ev->duplicate_vote_evidence, &buf->validator_set,
                    mode != MODE_SKIP_SIGS, verdict);
    if (rc != CMT_OK) {
        *verdict = CMT_EVV_FAULT;
    }
    cmt_light_block_buf_free(buf);
    return CMT_OK;
}

int cmt_evpool_judge(cmt_evpool_t *p, int64_t b, const cmt_pb_evidence_t *ev,
                     bool skip_sig_reverify, int *verdict)
{
    return judge(p, b, ev, skip_sig_reverify ? MODE_SKIP_SIGS : MODE_FULL,
                 verdict);
}

int cmt_evpool_conflicting_height(const cmt_pb_evidence_t *ev, int64_t *out)
{
    cmt_lca_evidence_t l;
    int                rc;

    if (ev == NULL || out == NULL) {
        return CMT_FAULT;
    }
    if (!ev->has_light_client_attack_evidence ||
        ev->has_duplicate_vote_evidence) {
        return CMT_REJECT;
    }
    rc = cmt_lca_decode(ev->light_client_attack_evidence.data,
                        ev->light_client_attack_evidence.len, &l);
    if (rc != CMT_OK) {
        return rc;
    }
    *out = l.conflicting_block->lb.signed_header->header->height;
    cmt_lca_release(&l);
    return CMT_OK;
}

/* ══ pending-store helpers ════════════════════════════════════════════ */

static int pending_put(cmt_evpool_t *p, const cmt_pb_evidence_t *ev,
                       int64_t he, const uint8_t hash[CMT_TMHASH_SIZE])
{
    /* what is stored is the CANONICAL form — the bytes that are hashed */
    cmt_pb_evidence_t canon;
    uint8_t          *cb = NULL, *buf;
    size_t            cap, n = 0;
    int               rc;

    rc = cmt_evidence_item_canonical(ev, &cb, &canon);
    if (rc != CMT_OK) {
        return rc;
    }
    cap = cmt_evidence_item_upper_bound(&canon) + 64u;
    buf = (uint8_t *)malloc(cap);
    if (buf == NULL) {
        free(cb);
        return CMT_FAULT;
    }
    rc = cmt_pb_evidence_marshal(&canon, buf, cap, &n);
    if (rc == CMT_OK) {
        rc = p->store.put(p->store.ctx, he, hash, buf, n);
    }
    free(buf);
    free(cb);
    return rc;
}

/* ── node-local semantic duplicate suppression (intake only) ───────────
 * `Vote.validator_index` is not in the signed vote bytes but is in the
 * evidence hash, so one real double sign has unboundedly many valid
 * duplicate-vote items that differ only in that index. At intake an item
 * whose validator, height, round, vote type and pair of block ids match a
 * pending item is answered "already known" and not stored (ValidateBasic
 * has already required the two votes sorted by BlockID key, so the pair
 * has one order). Since the operator's decision of 2026-12-07 (B-3 b) the same
 * answer is given for a variant of a pair a COMMITTED block already carried,
 * through the node-local key table below. This
 * decides no block: block validation (`cmt_evpool_check_evidence`) never
 * calls it, and the evidence hash is unchanged. */

static bool pb_block_id_eq(const cmt_pb_block_id_t *a, const cmt_pb_block_id_t *b)
{
    return a->hash_len == b->hash_len &&
           memcmp(a->hash, b->hash, a->hash_len) == 0 &&
           a->part_set_header.total == b->part_set_header.total &&
           a->part_set_header.hash_len == b->part_set_header.hash_len &&
           memcmp(a->part_set_header.hash, b->part_set_header.hash,
                  a->part_set_header.hash_len) == 0;
}

/* the two votes of one item name one validator, height, round and type */
static bool dve_votes_agree(const cmt_pb_duplicate_vote_evidence_t *d)
{
    return d->vote_a.validator_address_len == d->vote_b.validator_address_len &&
           memcmp(d->vote_a.validator_address, d->vote_b.validator_address,
                  d->vote_a.validator_address_len) == 0 &&
           d->vote_a.height == d->vote_b.height &&
           d->vote_a.round == d->vote_b.round &&
           d->vote_a.type == d->vote_b.type;
}

static bool dve_same_pair(const cmt_pb_duplicate_vote_evidence_t *x,
                          const cmt_pb_duplicate_vote_evidence_t *y)
{
    if (x->vote_a.validator_address_len != y->vote_a.validator_address_len ||
        memcmp(x->vote_a.validator_address, y->vote_a.validator_address,
               x->vote_a.validator_address_len) != 0 ||
        x->vote_a.height != y->vote_a.height ||
        x->vote_a.round != y->vote_a.round ||
        x->vote_a.type != y->vote_a.type) {
        return false;
    }
    return pb_block_id_eq(&x->vote_a.block_id, &y->vote_a.block_id) &&
           pb_block_id_eq(&x->vote_b.block_id, &y->vote_b.block_id);
}

/* ── node-local table of COMMITTED duplicate-vote pairs (B-3 b) ─────────
 * The key is the pair exactly as `dve_same_pair` compares it, as a
 * length-prefixed byte string (cmt_evpool.h `cmt_evpool_dup_key`): no hash,
 * no domain string. Written by `cmt_evpool_update` for the duplicate-vote
 * items of a committed block, read ONLY by intake (precheck, add_evidence),
 * the proposer's selection (pending) and the buffer conversion
 * (flush_buffer), pruned with the pending store's expiry. NEVER read by
 * check_evidence or judge: whether a block is valid does not depend on this
 * node's table. A missing row or a read failure means "not known". */

static void k_u8(uint8_t *k, size_t *n, uint8_t v)
{
    k[(*n)++] = v;
}

static void k_be(uint8_t *k, size_t *n, uint64_t v, unsigned bytes)
{
    while (bytes-- > 0u) {
        k[(*n)++] = (uint8_t)(v >> (8u * bytes));
    }
}

static void k_bytes(uint8_t *k, size_t *n, const uint8_t *b, size_t len)
{
    k_u8(k, n, (uint8_t)len);
    if (len > 0u) {
        memcpy(k + *n, b, len);
        *n += len;
    }
}

static void k_block_id(uint8_t *k, size_t *n, const cmt_pb_block_id_t *id)
{
    k_bytes(k, n, id->hash, id->hash_len);
    k_be(k, n, id->part_set_header.total, 4u);
    k_bytes(k, n, id->part_set_header.hash, id->part_set_header.hash_len);
}

bool cmt_evpool_dup_key(const cmt_pb_evidence_t *ev,
                        uint8_t key[CMT_EVPOOL_DUPKEY_MAX], size_t *len)
{
    const cmt_pb_duplicate_vote_evidence_t *d;
    size_t                                  n = 0u;

    if (ev == NULL || key == NULL || len == NULL ||
        !ev->has_duplicate_vote_evidence || ev->has_light_client_attack_evidence ||
        !ev->duplicate_vote_evidence.has_vote_a ||
        !ev->duplicate_vote_evidence.has_vote_b ||
        !dve_votes_agree(&ev->duplicate_vote_evidence)) {
        return false;
    }
    d = &ev->duplicate_vote_evidence;
    if (d->vote_a.validator_address_len > sizeof(d->vote_a.validator_address) ||
        d->vote_a.block_id.hash_len > CMT_PB_HASH_MAX ||
        d->vote_b.block_id.hash_len > CMT_PB_HASH_MAX ||
        d->vote_a.block_id.part_set_header.hash_len > CMT_PB_HASH_MAX ||
        d->vote_b.block_id.part_set_header.hash_len > CMT_PB_HASH_MAX) {
        return false;
    }
    k_bytes(key, &n, d->vote_a.validator_address,
            d->vote_a.validator_address_len);
    k_be(key, &n, (uint64_t)d->vote_a.height, 8u);
    k_be(key, &n, (uint32_t)d->vote_a.round, 4u);
    k_be(key, &n, (uint32_t)d->vote_a.type, 4u);
    k_block_id(key, &n, &d->vote_a.block_id);
    k_block_id(key, &n, &d->vote_b.block_id);
    *len = n;
    return true;
}

/* Is `ev` a variant of a pair a COMMITTED block already carried? A NULL row
 * or a failed read answers false: the caller goes on to judge in full. */
static bool committed_pair_known(cmt_evpool_t *p, const cmt_pb_evidence_t *ev,
                                 int64_t he)
{
    uint8_t key[CMT_EVPOOL_DUPKEY_MAX];
    size_t  len = 0u;
    bool    found = false;

    if (p->store.dup_has == NULL || !cmt_evpool_dup_key(ev, key, &len)) {
        return false;
    }
    if (p->store.dup_has(p->store.ctx, he, key, len, &found) != CMT_OK) {
        return false;
    }
    return found;
}

/* Is a duplicate-vote item with the same semantic pair already pending at
 * `he`? The scan reads only the items at that height. A read failure leaves
 * `*dup` false (the item is then judged in full). */
static int pending_semantic_dup(cmt_evpool_t *p, const cmt_pb_evidence_t *ev,
                                int64_t he, bool *dup)
{
    const size_t cap = (size_t)CMT_EVR_MAX_MSG_BYTES;
    uint8_t     *buf, *abuf;
    int64_t      ch = he - 1;
    uint8_t      chash[CMT_TMHASH_SIZE];
    int          rc = CMT_OK;

    *dup = false;
    if (!ev->has_duplicate_vote_evidence || ev->has_light_client_attack_evidence ||
        !ev->duplicate_vote_evidence.has_vote_a ||
        !ev->duplicate_vote_evidence.has_vote_b ||
        !dve_votes_agree(&ev->duplicate_vote_evidence)) {
        return CMT_OK;
    }
    buf  = (uint8_t *)malloc(cap);
    abuf = (uint8_t *)malloc(cap);
    if (buf == NULL || abuf == NULL) {
        free(buf);
        free(abuf);
        return CMT_FAULT;
    }
    memset(chash, 0xff, sizeof(chash));   /* after every hash of height he-1 */
    for (;;) {
        int64_t           h;
        uint8_t           hash[CMT_TMHASH_SIZE];
        size_t            len = 0;
        bool              found = false;
        cmt_pb_evidence_t item;
        cmt_pb_arena_t    ar;
        int               r;

        r = p->store.next(p->store.ctx, true, ch, chash, &h, hash, buf, cap,
                          &len, &found);
        if ((r != CMT_OK && r != CMT_REJECT) || !found || h != he) {
            rc = (r != CMT_OK && r != CMT_REJECT) ? CMT_FAULT : CMT_OK;
            break;
        }
        ch = h;
        memcpy(chash, hash, CMT_TMHASH_SIZE);
        if (r == CMT_REJECT) {
            continue;
        }
        ar.buf = abuf; ar.cap = cap; ar.used = 0;
        if (cmt_pb_evidence_unmarshal(buf, len, &item, &ar) != CMT_OK ||
            !item.has_duplicate_vote_evidence ||
            !item.duplicate_vote_evidence.has_vote_a ||
            !item.duplicate_vote_evidence.has_vote_b) {
            continue;
        }
        if (dve_same_pair(&ev->duplicate_vote_evidence,
                          &item.duplicate_vote_evidence)) {
            *dup = true;
            break;
        }
    }
    free(buf);
    free(abuf);
    return rc;
}

/* ══ CheckEvidence (pool.go:134-176) ══════════════════════════════════ */

int cmt_evpool_check_evidence(cmt_evpool_t *p, int64_t b,
                              const cmt_pb_evidence_t *evl, size_t n)
{
    uint8_t (*hashes)[CMT_TMHASH_SIZE] = NULL;
    bool     active;
    size_t   i, j;
    int      rc, result = CMT_OK;

    if (p == NULL || (evl == NULL && n != 0u)) {
        return CMT_FAULT;
    }
    if (is_active(p, &active) != CMT_OK) {
        return CMT_FAULT;
    }
    if (!active) {
        /* below generation 7: today's behaviour (DV-6) */
        for (i = 0; i < n; i++) {
            if (evl[i].has_light_client_attack_evidence) {
                return CMT_REJECT;
            }
        }
        return CMT_OK;
    }
    if (n == 0u) {
        return CMT_OK;
    }
    hashes = (uint8_t (*)[CMT_TMHASH_SIZE])malloc(n * CMT_TMHASH_SIZE);
    if (hashes == NULL) {
        return CMT_FAULT;
    }
    for (i = 0; i < n && result == CMT_OK; i++) {
        const cmt_pb_evidence_t *ev = &evl[i];
        bool    pending = false, committed = false;
        int64_t he;
        int     verdict;

        if (cmt_evidence_item_hash(ev, hashes[i]) != CMT_OK ||
            cmt_evidence_item_height(ev, &he) != CMT_OK) {
            result = CMT_REJECT;
            break;
        }
        rc = p->store.has(p->store.ctx, he, hashes[i], &pending);
        if (rc != CMT_OK) {
            pending = false;                 /* node-local: just re-verify */
        }
        /* DV-16: committed and expiry always from committed state */
        if (p->env.committed_has(p->env.ctx, hashes[i], &committed) != CMT_OK) {
            result = CMT_FAULT;
            break;
        }
        if (committed) {
            result = CMT_REJECT;
            break;
        }
        rc = judge(p, b, ev,
                   (pending && ev->has_duplicate_vote_evidence) ?
                       MODE_SKIP_SIGS : MODE_FULL, &verdict);
        if (rc != CMT_OK || verdict == CMT_EVV_FAULT) {
            result = CMT_FAULT;
            break;
        }
        if (verdict != CMT_EVV_OK) {
            result = CMT_REJECT;
            break;
        }
        if (!pending) {
            (void)pending_put(p, ev, he, hashes[i]);   /* node-local */
        }
        for (j = 0; j < i; j++) {                      /* duplicate in block */
            if (memcmp(hashes[j], hashes[i], CMT_TMHASH_SIZE) == 0) {
                result = CMT_REJECT;
                break;
            }
        }
    }
    free(hashes);
    return result;
}

/* ══ the cheap part of intake ═════════════════════════════════════════ */

int cmt_evpool_precheck(cmt_evpool_t *p, const cmt_pb_evidence_t *ev,
                        int *state)
{
    uint8_t hash[CMT_TMHASH_SIZE];
    bool    active, known = false, dup = false;
    int64_t he, tip;
    int     verdict, rc;

    if (p == NULL || ev == NULL || state == NULL) {
        return CMT_FAULT;
    }
    *state = CMT_EVPOOL_PRE_FRESH;
    if (is_active(p, &active) != CMT_OK) {
        *state = CMT_EVPOOL_PRE_DEFER;     /* the registry read failed, as add */
        return CMT_OK;
    }
    if (!active) {
        *state = CMT_EVPOOL_PRE_INERT;
        return CMT_OK;
    }
    if (cmt_evidence_item_hash(ev, hash) != CMT_OK ||
        cmt_evidence_item_height(ev, &he) != CMT_OK) {
        return CMT_OK;                     /* the caller validated; verify */
    }
    if (p->store.has(p->store.ctx, he, hash, &known) == CMT_OK && known) {
        *state = CMT_EVPOOL_PRE_KNOWN;
        return CMT_OK;
    }
    known = false;
    if (p->env.committed_has(p->env.ctx, hash, &known) != CMT_OK) {
        *state = CMT_EVPOOL_PRE_DEFER;     /* a read failure: defer, as add */
        return CMT_OK;
    }
    if (known) {
        *state = CMT_EVPOOL_PRE_KNOWN;
        return CMT_OK;
    }
    if (pending_semantic_dup(p, ev, he, &dup) == CMT_OK && dup) {
        *state = CMT_EVPOOL_PRE_KNOWN;     /* a variant of a pending pair */
        return CMT_OK;
    }
    if (committed_pair_known(p, ev, he)) {
        *state = CMT_EVPOOL_PRE_KNOWN;     /* a variant of a committed pair
                                              (node-local; intake only) */
        return CMT_OK;
    }
    /* every rejection that needs no signature (rows 1-4, expiry, the stored
     * header's time) is answered here, so a body refused cheaply never
     * reaches the node-wide verification token. The verdict classes and
     * their order are those of `cmt_evpool_add_evidence`. */
    if (p->env.tip_height(p->env.ctx, &tip) != CMT_OK) {
        *state = CMT_EVPOOL_PRE_DEFER;     /* local read failure: nobody blamed */
        return CMT_OK;
    }
    rc = judge(p, tip + 1, ev, MODE_CHEAP, &verdict);
    if (rc != CMT_OK) {
        return rc;
    }
    if (verdict == CMT_EVV_REJECT) {
        *state = CMT_EVPOOL_PRE_INVALID;
    } else if (verdict == CMT_EVV_NOTYET || verdict == CMT_EVV_FAULT) {
        *state = CMT_EVPOOL_PRE_DEFER;
    }
    return CMT_OK;
}

/* ══ AddEvidence (pool.go:106-131) ════════════════════════════════════ */

int cmt_evpool_add_evidence(cmt_evpool_t *p, const cmt_pb_evidence_t *ev,
                            int *result)
{
    uint8_t hash[CMT_TMHASH_SIZE];
    bool    active, pending = false, committed = false, dup = false;
    int64_t he, tip;
    int     verdict, rc;

    if (p == NULL || ev == NULL || result == NULL) {
        return CMT_FAULT;
    }
    *result = CMT_EVPOOL_ADD_DEFER;
    if (is_active(p, &active) != CMT_OK) {
        return CMT_OK;
    }
    if (!active) {
        *result = CMT_EVPOOL_ADD_OK;                    /* inert: ignored */
        return CMT_OK;
    }
    if (cmt_evidence_item_validate(ev) != CMT_OK) {
        *result = CMT_EVPOOL_ADD_INVALID;               /* ValidateBasic */
        return CMT_OK;
    }
    if (cmt_evidence_item_hash(ev, hash) != CMT_OK ||
        cmt_evidence_item_height(ev, &he) != CMT_OK) {
        *result = CMT_EVPOOL_ADD_INVALID;
        return CMT_OK;
    }
    if (p->store.has(p->store.ctx, he, hash, &pending) == CMT_OK && pending) {
        *result = CMT_EVPOOL_ADD_OK;                    /* :111-114 */
        return CMT_OK;
    }
    if (p->env.committed_has(p->env.ctx, hash, &committed) != CMT_OK) {
        return CMT_OK;                                  /* read failure: defer */
    }
    if (committed) {
        *result = CMT_EVPOOL_ADD_OK;                    /* :118-122 */
        return CMT_OK;
    }
    if (pending_semantic_dup(p, ev, he, &dup) == CMT_OK && dup) {
        *result = CMT_EVPOOL_ADD_OK;   /* a variant of a pending pair: known */
        return CMT_OK;
    }
    if (committed_pair_known(p, ev, he)) {
        *result = CMT_EVPOOL_ADD_OK;   /* a variant of a committed pair: known,
                                          not stored (node-local; intake only) */
        return CMT_OK;
    }
    if (p->env.tip_height(p->env.ctx, &tip) != CMT_OK) {
        return CMT_OK;
    }
    rc = judge(p, tip + 1, ev, MODE_FULL, &verdict);
    if (rc != CMT_OK) {
        return rc;
    }
    if (verdict == CMT_EVV_OK) {
        *result = pending_put(p, ev, he, hash) == CMT_OK ?
                  CMT_EVPOOL_ADD_OK : CMT_EVPOOL_ADD_DEFER;
    } else if (verdict == CMT_EVV_REJECT) {
        *result = CMT_EVPOOL_ADD_INVALID;
    }   /* NOTYET, FAULT: defer — nobody is blamed */
    return CMT_OK;
}

/* ══ PendingEvidence + the proposer filter ════════════════════════════ */

int cmt_evpool_pending(cmt_evpool_t *p, int64_t b, int64_t max_bytes,
                       size_t max_items, cmt_pb_evidence_t *out,
                       size_t out_cap, cmt_pb_arena_t *arena, size_t *out_len,
                       int64_t *out_size)
{
    uint8_t  *buf;
    size_t    buf_cap, count = 0;
    int64_t   size = 0, ch = 0;
    uint8_t   chash[CMT_TMHASH_SIZE];
    bool      have_cursor = false, active;
    int       rc = CMT_OK;

    if (p == NULL || out == NULL || arena == NULL || out_len == NULL ||
        out_size == NULL) {
        return CMT_FAULT;
    }
    *out_len = 0;
    *out_size = 0;
    if (is_active(p, &active) != CMT_OK) {
        return CMT_FAULT;
    }
    if (!active) {
        return CMT_OK;                  /* inert: PendingEvidence -> none */
    }
    if (max_items > out_cap) {
        max_items = out_cap;
    }
    buf_cap = max_bytes > 0 ? (size_t)max_bytes + 32u : (size_t)(4u << 20);
    buf = (uint8_t *)malloc(buf_cap);
    if (buf == NULL) {
        return CMT_FAULT;
    }
    while (count < max_items) {
        int64_t           he;
        uint8_t           hash[CMT_TMHASH_SIZE];
        size_t            len = 0, used0;
        bool              found = false, committed = false;
        cmt_pb_evidence_t item;
        int               verdict;
        int64_t           entry;

        rc = p->store.next(p->store.ctx, have_cursor, ch, chash, &he, hash,
                           buf, buf_cap, &len, &found);
        if (rc != CMT_OK && rc != CMT_REJECT) {
            rc = CMT_FAULT;
            goto done;
        }
        if (!found) {
            rc = CMT_OK;
            goto done;
        }
        have_cursor = true;
        ch = he;
        memcpy(chash, hash, CMT_TMHASH_SIZE);
        if (rc == CMT_REJECT) {                 /* longer than any block holds */
            (void)p->store.del(p->store.ctx, he, hash);
            rc = CMT_OK;
            continue;
        }
        if (arena->used > arena->cap || len > arena->cap - arena->used) {
            rc = CMT_OK;                        /* arena full: stop here */
            goto done;
        }
        /* a skipped candidate gives its arena bytes back, so skipped items
         * cannot stop the listing before the eligible ones (plan 5.5) */
        used0 = arena->used;
        if (cmt_pb_evidence_unmarshal(buf, len, &item, arena) != CMT_OK) {
            arena->used = used0;
            (void)p->store.del(p->store.ctx, he, hash);   /* undecodable */
            continue;
        }
        /* DV-16: the SAME committed-state predicate as check_evidence */
        if (judge(p, b, &item, MODE_PREDICATE, &verdict) != CMT_OK ||
            verdict == CMT_EVV_FAULT) {
            rc = CMT_FAULT;                     /* the proposer's own FAULT */
            goto done;
        }
        if (verdict != CMT_EVV_OK) {
            arena->used = used0;
            (void)p->store.del(p->store.ctx, he, hash);
            continue;
        }
        if (p->env.committed_has(p->env.ctx, hash, &committed) != CMT_OK) {
            rc = CMT_FAULT;
            goto done;
        }
        if (committed) {
            arena->used = used0;
            (void)p->store.del(p->store.ctx, he, hash);
            continue;
        }
        /* the proposer's OWN choice (never block validity): a variant of a
         * pair a committed block already carried adds nothing — skipped and
         * dropped. A failed read of the key table keeps the candidate. */
        if (committed_pair_known(p, &item, he)) {
            arena->used = used0;
            (void)p->store.del(p->store.ctx, he, hash);
            continue;
        }
        /* the EvidenceList proto size the reference compares (:309-318):
         * tag + uvarint(len) + len per item */
        entry = 1 + (int64_t)cmt_pb_uvarint_size((uint64_t)len) + (int64_t)len;
        if (max_bytes != -1 && size + entry > max_bytes) {
            arena->used = used0;
            rc = CMT_OK;                        /* :318 stop */
            goto done;
        }
        out[count++] = item;
        size += entry;
    }
    rc = CMT_OK;
done:
    free(buf);
    if (rc == CMT_OK) {
        *out_len = count;
        *out_size = size;
    }
    return rc;
}

/* ══ Update (pool.go:101-131, :459-538) ═══════════════════════════════ */

static void flush_buffer(cmt_evpool_t *p, int64_t height)
{
    size_t                 i;
    cmt_light_block_buf_t *buf = cmt_light_block_buf_new();

    if (buf == NULL) {
        p->buffer_len = 0;
        return;
    }
    for (i = 0; i < p->buffer_len; i++) {
        const cmt_evpool_pair_t       *pr = &p->buffer[i];
        cmt_duplicate_vote_evidence_t  dve;
        cmt_pb_evidence_t              ev;
        uint8_t                        hash[CMT_TMHASH_SIZE];
        bool                           have, pending = false, committed = false;
        int64_t                        vh = pr->a.height;

        if (vh <= 0 || vh > height) {
            continue;                                           /* :508 */
        }
        if (load_parts(p, vh, CMT_EVPOOL_LOAD_HEADER | CMT_EVPOOL_LOAD_VALSET,
                       buf, &have) != CMT_OK || !have) {
            continue;                                           /* :488, :494 */
        }
        if (cmt_new_duplicate_vote_evidence(&pr->a, &pr->b, buf->header.time,
                                            &buf->validator_set, &dve)
            != CMT_OK) {
            continue;                                           /* :517 */
        }
        if (cmt_evidence_to_proto(&dve, &ev) != CMT_OK ||
            cmt_dve_hash(&dve, hash) != CMT_OK) {
            continue;
        }
        if ((p->store.has(p->store.ctx, vh, hash, &pending) == CMT_OK &&
             pending) ||
            p->env.committed_has(p->env.ctx, hash, &committed) != CMT_OK ||
            committed) {
            continue;                                           /* :521-531 */
        }
        if (committed_pair_known(p, &ev, vh)) {
            continue;       /* a variant of a committed pair: not made fresh */
        }
        (void)pending_put(p, &ev, vh, hash);                    /* :533 */
    }
    cmt_light_block_buf_free(buf);
    p->buffer_len = 0;                                          /* :537 */
}

int cmt_evpool_update(cmt_evpool_t *p, int64_t height,
                      const cmt_pb_evidence_t *evl, size_t n)
{
    bool    active, have_cursor = false;
    int64_t n_blocks = 0, ch = 0;
    uint8_t chash[CMT_TMHASH_SIZE];
    size_t  i;

    if (p == NULL || (evl == NULL && n != 0u)) {
        return CMT_FAULT;
    }
    if (is_active(p, &active) != CMT_OK || !active) {
        p->buffer_len = 0;
        return CMT_OK;
    }
    /* B-3 b: the semantic keys of the block's duplicate-vote items go into
     * the node-local committed-pair table FIRST, so the conversion of the
     * consensus buffer below does not make a variant of a pair this very
     * block carried fresh. A failed write only leaves the key out (node-
     * local; the table decides no block). */
    if (p->store.dup_put != NULL) {
        for (i = 0; i < n; i++) {
            uint8_t key[CMT_EVPOOL_DUPKEY_MAX];
            size_t  klen = 0u;
            int64_t he;

            if (cmt_evpool_dup_key(&evl[i], key, &klen) &&
                cmt_evidence_item_height(&evl[i], &he) == CMT_OK) {
                (void)p->store.dup_put(p->store.ctx, he, key, klen);
            }
        }
    }
    flush_buffer(p, height);                                    /* :111 */
    for (i = 0; i < n; i++) {                                   /* :117 */
        uint8_t hash[CMT_TMHASH_SIZE];
        int64_t he;

        if (cmt_evidence_item_hash(&evl[i], hash) == CMT_OK &&
            cmt_evidence_item_height(&evl[i], &he) == CMT_OK) {
            (void)p->store.del(p->store.ctx, he, hash);
        }
    }
    /* prune expired pending evidence: the store lists by ascending height,
     * so the expired ones come first (node-local hygiene) */
    if (p->env.max_age_blocks(p->env.ctx, &n_blocks) != CMT_OK) {
        return CMT_OK;
    }
    /* the committed-pair keys expire with the pending evidence: the same
     * rule, height - he > N, i.e. he < height - N */
    if (p->store.dup_prune != NULL) {
        (void)p->store.dup_prune(p->store.ctx, height - n_blocks);
    }
    for (;;) {
        int64_t he;
        uint8_t hash[CMT_TMHASH_SIZE];
        size_t  len = 0;
        bool    found = false;
        int     rc = p->store.next(p->store.ctx, have_cursor, ch, chash, &he,
                                   hash, NULL, 0, &len, &found);

        if ((rc != CMT_OK && rc != CMT_REJECT) || !found) {
            break;
        }
        if (height - he <= n_blocks) {
            break;                       /* the rest are younger */
        }
        (void)p->store.del(p->store.ctx, he, hash);
        have_cursor = true;
        ch = he;
        memcpy(chash, hash, CMT_TMHASH_SIZE);
    }
    return CMT_OK;
}

int cmt_evpool_report_conflicting_votes(cmt_evpool_t *p, const cmt_vote_t *a,
                                        const cmt_vote_t *b)
{
    bool active;

    if (p == NULL || a == NULL || b == NULL) {
        return CMT_FAULT;
    }
    if (is_active(p, &active) != CMT_OK || !active) {
        return CMT_OK;
    }
    if (p->buffer_len >= CMT_EVPOOL_BUFFER_MAX) {
        return CMT_OK;
    }
    p->buffer[p->buffer_len].a = *a;
    p->buffer[p->buffer_len].b = *b;
    p->buffer_len++;
    return CMT_OK;
}
