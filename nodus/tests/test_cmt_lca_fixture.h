/**
 * Nodus — HF-10 WP2 test fixture: light blocks and light-client-attack
 * evidence built from eight fixed ML-DSA-87 keys.
 *
 * HEADER-ONLY, every function `static`; included by test_cmt_evidence.c
 * and test_cmt_evpool.c. It asserts nothing by itself.
 *
 * ── WHAT IT REQUIRES ───────────────────────────────────────────────────
 * A default build. No flags, no environment, no files, no network, no
 * clock. Keys come from `qgp_dsa87_keypair_derand` over fixed seeds, so
 * every public key is the same on every run. Signatures are RANDOMIZED
 * (shared/crypto/sign/dsa/config.h), so commit bytes differ between runs
 * and no test may assert on a signature byte; every comparison is between
 * values built inside one run.
 *
 * ── WHAT IT LEAVES BEHIND ──────────────────────────────────────────────
 * Heap only: `tl_init` allocates one validator-set scratch, `tl_free`
 * frees it. Nothing on disk.
 *
 * ── HOW IT CAN LIE ─────────────────────────────────────────────────────
 * The headers are fixed patterns, not the product of executing blocks, so
 * "a validly derived header" here means only "the five derived fields
 * (validators, next validators, consensus, app, last results hash) equal
 * the trusted header's" — which is all `ConflictingHeaderIsInvalid`
 * reads. The commits are signed with the same keys as the sets, the only
 * signing the verification needs.
 */

#ifndef NODUS_TEST_CMT_LCA_FIXTURE_H
#define NODUS_TEST_CMT_LCA_FIXTURE_H

#include "dnac/cmt_block.h"
#include "dnac/cmt_evidence.h"
#include "dnac/cmt_light_block.h"
#include "dnac/cmt_light_verifier.h"
#include "dnac/cmt_pb.h"
#include "dnac/cmt_time.h"
#include "dnac/cmt_tmhash.h"
#include "dnac/cmt_validator_set.h"
#include "dnac/cmt_vote.h"

#include "crypto/sign/qgp_dilithium.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TL_NKEYS 8

static uint8_t tl_pk[TL_NKEYS][QGP_DSA87_PUBLICKEYBYTES];
static uint8_t tl_sk[TL_NKEYS][QGP_DSA87_SECRETKEYBYTES];
static uint8_t tl_addr[TL_NKEYS][CMT_ADDRESS_SIZE];
static cmt_valset_scratch_t *tl_scratch;

typedef struct {
    cmt_validator_t     storage[TL_NKEYS];
    cmt_validator_set_t vs;
} tl_vals_t;

typedef struct {
    cmt_commit_sig_t sigs[TL_NKEYS];
    cmt_commit_t     c;
} tl_commit_t;

/* One light block with all its own storage. */
typedef struct {
    tl_vals_t           vals;
    tl_commit_t         commit;
    cmt_header_t        header;
    cmt_signed_header_t sh;
    cmt_light_block_t   lb;
} tl_block_t;

static void tl_pat(uint8_t *dst, size_t n, uint8_t seed)
{
    size_t i;

    for (i = 0; i < n; i++) {
        dst[i] = (uint8_t)((seed + 7u * (unsigned)i) & 0xFFu);
    }
}

static int tl_init(void)
{
    uint8_t seed[32];
    int     i;

    tl_scratch = (cmt_valset_scratch_t *)malloc(sizeof(*tl_scratch));
    if (tl_scratch == NULL) {
        return 1;
    }
    for (i = 0; i < TL_NKEYS; i++) {
        memset(seed, (uint8_t)(0x41 + i), sizeof(seed));
        if (qgp_dsa87_keypair_derand(tl_pk[i], tl_sk[i], seed) != 0 ||
            cmt_pubkey_address(tl_pk[i], tl_addr[i]) != CMT_OK) {
            fprintf(stderr, "tl_init: key %d failed\n", i);
            return 1;
        }
    }
    return 0;
}

static void tl_free(void)
{
    free(tl_scratch);
    tl_scratch = NULL;
}

static int tl_key_of_address(const uint8_t *addr, size_t len)
{
    int i;

    if (len != (size_t)CMT_ADDRESS_SIZE) {
        return -1;
    }
    for (i = 0; i < TL_NKEYS; i++) {
        if (memcmp(tl_addr[i], addr, CMT_ADDRESS_SIZE) == 0) {
            return i;
        }
    }
    return -1;
}

/* A validator set over keys[first .. first+n), every member at `power`. */
static int tl_make_vals(tl_vals_t *out, int first, size_t n, int64_t power)
{
    cmt_validator_t     list[TL_NKEYS];
    cmt_pb_public_key_t pk;
    size_t              i;

    if ((size_t)first + n > TL_NKEYS) {
        return 1;
    }
    for (i = 0; i < n; i++) {
        memset(&pk, 0, sizeof(pk));
        pk.present = true;
        memcpy(pk.key, tl_pk[first + (int)i], QGP_DSA87_PUBLICKEYBYTES);
        if (cmt_validator_new(&pk, power, &list[i]) != CMT_OK) {
            return 1;
        }
    }
    if (cmt_validator_set_init(&out->vs, out->storage, TL_NKEYS) != CMT_OK ||
        cmt_validator_set_new(&out->vs, list, n, tl_scratch) != CMT_OK) {
        return 1;
    }
    return 0;
}

static int tl_vals_hash(const cmt_validator_set_t *vs,
                        uint8_t out[CMT_TMHASH_SIZE])
{
    uint8_t           *scratch;
    cmt_merkle_item_t  items[TL_NKEYS];
    int                rc;

    scratch = (uint8_t *)malloc(TL_NKEYS * (size_t)CMT_VALIDATOR_BYTES_MAX);
    if (scratch == NULL) {
        return 1;
    }
    rc = cmt_validator_set_hash(vs, scratch,
                                TL_NKEYS * (size_t)CMT_VALIDATOR_BYTES_MAX,
                                items, TL_NKEYS, out);
    free(scratch);
    return rc == CMT_OK ? 0 : 1;
}

/* Header fields every test shares; `data_seed` varies a field the
 * derivation does not cover, `app_seed` one it does. */
static void tl_header(cmt_header_t *h, const char *chain, int64_t height,
                      int64_t time_s, uint8_t data_seed, uint8_t app_seed)
{
    cmt_pb_header_init(h);
    h->version.block = CMT_BLOCK_PROTOCOL;
    h->version.app   = 1;
    memcpy(h->chain_id, chain, strlen(chain));
    h->chain_id_len = strlen(chain);
    h->height       = height;
    h->time.seconds = time_s;
    h->time.nanos   = 0;
    tl_pat(h->last_commit_hash, CMT_TMHASH_SIZE, 0x10);
    h->last_commit_hash_len = CMT_TMHASH_SIZE;
    tl_pat(h->data_hash, CMT_TMHASH_SIZE, data_seed);
    h->data_hash_len = CMT_TMHASH_SIZE;
    tl_pat(h->next_validators_hash, CMT_TMHASH_SIZE, 0x12);
    h->next_validators_hash_len = CMT_TMHASH_SIZE;
    tl_pat(h->consensus_hash, CMT_TMHASH_SIZE, 0x13);
    h->consensus_hash_len = CMT_TMHASH_SIZE;
    tl_pat(h->app_hash, CMT_TMHASH_SIZE, app_seed);
    h->app_hash_len = CMT_TMHASH_SIZE;
    tl_pat(h->last_results_hash, CMT_TMHASH_SIZE, 0x15);
    h->last_results_hash_len = CMT_TMHASH_SIZE;
    tl_pat(h->evidence_hash, CMT_TMHASH_SIZE, 0x16);
    h->evidence_hash_len = CMT_TMHASH_SIZE;
    tl_pat(h->proposer_address, CMT_ADDRESS_SIZE, 0x30);
    h->proposer_address_len = CMT_ADDRESS_SIZE;
}

/* A signed COMMIT entry for validator `vs[idx]`, or an ABSENT one. */
static int tl_sign_entry(cmt_commit_t *c, const cmt_validator_set_t *vs,
                         size_t idx, const char *chain, int64_t vote_s,
                         int sign)
{
    uint8_t           sb[CMT_VOTE_SIGN_BYTES_MAX];
    size_t            sb_len, siglen;
    cmt_commit_sig_t *cs = &c->signatures[idx];
    int               k;

    memset(cs, 0, sizeof(*cs));
    if (!sign) {
        cs->block_id_flag = (int32_t)CMT_BLOCK_ID_FLAG_ABSENT;
        cs->timestamp     = CMT_TIME_ZERO;
        return 0;
    }
    cs->block_id_flag = (int32_t)CMT_BLOCK_ID_FLAG_COMMIT;
    memcpy(cs->validator_address, vs->validators[idx].address,
           CMT_ADDRESS_SIZE);
    cs->validator_address_len = CMT_ADDRESS_SIZE;
    cs->timestamp.seconds     = vote_s;
    cs->timestamp.nanos       = 0;
    k = tl_key_of_address(vs->validators[idx].address,
                          vs->validators[idx].address_len);
    if (k < 0 ||
        cmt_commit_vote_sign_bytes(c, (const uint8_t *)chain, strlen(chain),
                                   (int32_t)idx, sb, sizeof(sb),
                                   &sb_len) != CMT_OK ||
        qgp_dsa87_sign(cs->signature, &siglen, sb, sb_len, tl_sk[k]) != 0) {
        fprintf(stderr, "tl_sign_entry %zu failed\n", idx);
        return 1;
    }
    cs->signature_len = siglen;
    return 0;
}

/**
 * Build one light block: validator set keys[first .. first+n) at `power`,
 * a header at `height` / `time_s`, and a commit of round `round` in which
 * the first `nsign` members (set order) signed COMMIT and the rest are
 * ABSENT. `b` must stay where it is: `b->lb` points into it.
 */
static int tl_block(tl_block_t *b, const char *chain, int64_t height,
                    int32_t round, int first, size_t n, int64_t power,
                    size_t nsign, int64_t time_s, uint8_t data_seed,
                    uint8_t app_seed)
{
    size_t i;

    memset(b, 0, sizeof(*b));
    if (tl_make_vals(&b->vals, first, n, power) != 0) {
        return 1;
    }
    tl_header(&b->header, chain, height, time_s, data_seed, app_seed);
    if (tl_vals_hash(&b->vals.vs, b->header.validators_hash) != 0) {
        return 1;
    }
    b->header.validators_hash_len = CMT_TMHASH_SIZE;

    cmt_pb_commit_init(&b->commit.c);
    b->commit.c.height = height;
    b->commit.c.round  = round;
    if (cmt_header_hash(&b->header, b->commit.c.block_id.hash) != CMT_OK) {
        return 1;
    }
    b->commit.c.block_id.hash_len              = CMT_TMHASH_SIZE;
    b->commit.c.block_id.part_set_header.total = 1000u;
    tl_pat(b->commit.c.block_id.part_set_header.hash, CMT_TMHASH_SIZE, 0x77);
    b->commit.c.block_id.part_set_header.hash_len = CMT_TMHASH_SIZE;
    b->commit.c.signatures     = b->commit.sigs;
    b->commit.c.signatures_cap = TL_NKEYS;
    b->commit.c.signatures_len = n;
    for (i = 0; i < n; i++) {
        if (tl_sign_entry(&b->commit.c, &b->vals.vs, i, chain,
                          time_s + 1, i < nsign) != 0) {
            return 1;
        }
    }
    b->sh.header = &b->header;
    b->sh.commit = &b->commit.c;
    b->lb.signed_header = &b->sh;
    b->lb.validator_set = &b->vals.vs;
    return 0;
}

/* Deep-copy a light block into a heap buffer through its own wire codec. */
static cmt_light_block_buf_t *tl_to_buf(const cmt_light_block_t *lb)
{
    uint8_t               *bytes = NULL;
    size_t                 len = 0;
    cmt_light_block_buf_t *buf;

    if (cmt_light_block_encode(lb, &bytes, &len) != CMT_OK) {
        return NULL;
    }
    buf = cmt_light_block_buf_new();
    if (buf == NULL ||
        cmt_light_block_decode(bytes, len, CMT_BLOCK_PROTOCOL, buf) != CMT_OK) {
        cmt_light_block_buf_free(buf);
        buf = NULL;
    }
    free(bytes);
    return buf;
}

/**
 * An evidence over `conflicting`: the byzantine list is given as key
 * indices (in the order the caller wants it written) at `power` each.
 * `*out` owns a copy of the light block.
 */
static int tl_lca(cmt_lca_evidence_t *out, const tl_block_t *conflicting,
                  int64_t common_height, const int *byz, size_t n_byz,
                  int64_t byz_power, int64_t total_power, int64_t time_s)
{
    size_t i;

    memset(out, 0, sizeof(*out));
    out->conflicting_block = tl_to_buf(&conflicting->lb);
    if (out->conflicting_block == NULL) {
        return 1;
    }
    out->common_height      = common_height;
    out->total_voting_power = total_power;
    out->timestamp.seconds  = time_s;
    out->timestamp.nanos    = 0;
    if (n_byz != 0u) {
        out->byzantine_validators =
            (cmt_validator_t *)calloc(n_byz, sizeof(cmt_validator_t));
        if (out->byzantine_validators == NULL) {
            return 1;
        }
        for (i = 0; i < n_byz; i++) {
            cmt_pb_public_key_t pk;

            memset(&pk, 0, sizeof(pk));
            pk.present = true;
            memcpy(pk.key, tl_pk[byz[i]], QGP_DSA87_PUBLICKEYBYTES);
            if (cmt_validator_new(&pk, byz_power,
                                  &out->byzantine_validators[i]) != CMT_OK) {
                return 1;
            }
        }
        out->n_byzantine = n_byz;
    }
    return 0;
}

/* The wire wrapper of an evidence whose body is `body` (borrowed). */
static void tl_wrap(cmt_pb_evidence_t *w, const uint8_t *body, size_t len)
{
    cmt_pb_evidence_init(w);
    w->has_light_client_attack_evidence = true;
    w->light_client_attack_evidence.data = body;
    w->light_client_attack_evidence.len  = len;
}

#endif /* NODUS_TEST_CMT_LCA_FIXTURE_H */
