/**
 * @file nodus/tests/test_hf10_client_ids.c
 * @brief HF-10 WP8, plan docs/plans/approved/2026-12-04-hf10.md §8.1 (Z-32),
 *        §8.2 (Z-22), rows T-6 / T-7 client part: the wallet-side output
 *        identity and the descriptor-bound kind-3 digest, against the NODE's
 *        own functions.
 *
 * ── WHAT IT PROVES ──────────────────────────────────────────────────────
 *  I1  nodus_v2_out_id equals the node's nodus_rt_core_wire_out_id for both
 *      derivations: `chain32` NULL is SHA3-512(fp_hex ‖ seed) (generation
 *      <= 6, byte-identical to today) and a chain id gives
 *      SHA3-512(TAG16 "NDS.OUTID.v1" ‖ chain ‖ fp_hex ‖ seed); the two
 *      differ, and two chains give two ids (the node's z22 pins the same
 *      bytes to python3 literals).
 *  I2  a spend built over the generation-7 pins carries ids that equal the
 *      node's describer (nodus_rt_native_describe_leg_ex with the chain id):
 *      the ids the client reads back (nodus_v2_spend_decode_ex) are the coins
 *      that will exist. The same build at generation 6 reports the old ids,
 *      and nodus_v2_spend_decode (no chain id) still reports the old ids
 *      for any envelope (control: byte-identical below generation 7).
 *      The name builder's change id is checked the same way.
 *  Z1  nodus_v2_msig_auth_digest equals the node's nodus_rt_msig_auth_digest
 *      for dcount 1..7.
 *  Z2  a vault SPEND built over the generation-7 pins exports the
 *      descriptor-bound digest: it differs from the leg digest, equals the
 *      node's digest over (leg digest, the vault's address), signatures
 *      over it combine and satisfy the NODE's auth hook at generation 7;
 *      signatures over the old (leg) digest are refused by the combine and
 *      by the node's hook (control: they would verify at generation 6).
 *      At generation 6 the exported digest IS the leg digest (byte-identical
 *      to today).
 *
 * ── FLAGS vs ENVIRONMENT ────────────────────────────────────────────────
 * Default build with NODUS_EVM_ENABLED (the generation-6 CORE runtime the
 * hook copy is made from is compiled only with it); no environment, no
 * network, no clock. The generation-7 hook runtime is a COPY of the
 * generation-6 CORE entry with .generation = 7, as nodus/tests/
 * test_hf10_z32.c does.
 *
 * ── WHAT IT LEAVES BEHIND ───────────────────────────────────────────────
 * Nothing.
 *
 * ── HOW IT CAN LIE ──────────────────────────────────────────────────────
 *  - The node functions are the reference: if they and this file's client
 *    mirror shared a mistake in the plan's preimage (which z22 / z32 pin to
 *    python3 literals and row T-4's independent oracle reviews), this test
 *    would pass.
 *  - Z2 combines two of two members of a synthetic vault; the node's hook
 *    is run over the combined envelope with the RAW leg digest the way
 *    nodus-cli does, so it proves the exported digest is the one the hook
 *    derives — not that a chain admits the envelope.
 *  - Only the single-descriptor shape (dcount 1) of the vault flows is
 *    built; dcount 2..7 is covered at the digest-function level (Z1).
 *  - Written and compiled, NOT RUN by its author (the BUILDER rule).
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#define NODUS_WITNESS_INTERNAL_API 1

#include "nodus/nodus_v2_spend.h"
#include "nodus/nodus_ruleset_pins.h"
#include "client/nodus_v2_name.h"
#include "client/nodus_v2_stake.h"
#include "client/nodus_v2_msig.h"
#include "witness/nodus_witness_runtime.h"
#include "witness/nodus_witness_rt_native.h"

#include "dnac/dnac.h"
#include "dnac/env_wire.h"
#include "dnac/env_preflight.h"
#include "dnac/msig_wire.h"
#include "crypto/hash/qgp_sha3.h"
#include "crypto/sign/qgp_dilithium.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, \
                (msg)); \
        return 1; \
    } \
} while (0)

static int g_checks = 0;
#define OK() do { g_checks++; } while (0)

#define TIP    1000u
#define EXPIRY 1090u

static uint8_t g_pk[3][QGP_DSA87_PUBLICKEYBYTES], g_sk[3][QGP_DSA87_SECRETKEYBYTES];
static uint8_t g_chain[DNA_CHAIN_ID_LEN];
static uint8_t g_own_hex[128], g_own_raw[64], g_to[64];
static nodus_v2_ruleset_id_t g_rs7, g_rs6;
static dna_meter_policy_t g_pol7, g_pol6;

static void hex_of(const uint8_t *raw, size_t n, uint8_t *out) {
    static const char hx[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[2 * i]     = (uint8_t)hx[raw[i] >> 4];
        out[2 * i + 1] = (uint8_t)hx[raw[i] & 15];
    }
}

static int ctr_rand(void *ctx, uint8_t *buf, size_t len) {
    static uint8_t c;
    (void)ctx;
    for (size_t i = 0; i < len; i++) buf[i] = (uint8_t)(++c * 29u + 3u);
    return 0;
}

static int setup(void) {
    for (int i = 0; i < 3; i++) {
        uint8_t seed[32];
        memset(seed, 0x71 + i, sizeof(seed));
        if (qgp_dsa87_keypair_derand(g_pk[i], g_sk[i], seed) != 0) return -1;
    }
    if (qgp_sha3_512(g_pk[0], sizeof(g_pk[0]), g_own_raw) != 0) return -1;
    hex_of(g_own_raw, 64, g_own_hex);
    memset(g_to, 0xC3, sizeof(g_to));
    memset(g_chain, 0x42, sizeof(g_chain));
    return nodus_v2_ruleset_from_pins_gen(7, &g_rs7, &g_pol7) == NODUS_V2_SPEND_OK &&
           nodus_v2_ruleset_from_pins_gen(6, &g_rs6, &g_pol6) == NODUS_V2_SPEND_OK
               ? 0 : -1;
}

/* ── I1 ───────────────────────────────────────────────────────────────── */

static int test_out_id(void) {
    uint8_t fp[128], seed[32], seed2[32], a[64], b[64], c[64], d[64];
    uint8_t chain2[32];
    memset(fp, 'a', sizeof(fp));
    for (int i = 0; i < 32; i++) { seed[i] = (uint8_t)i; seed2[i] = (uint8_t)(i + 1); }
    memset(chain2, 0x43, sizeof(chain2));

    CHECK(nodus_v2_out_id(fp, seed, NULL, a) == NODUS_V2_SPEND_OK &&
          nodus_rt_core_wire_out_id(fp, seed, NULL, b) == 0 &&
          memcmp(a, b, 64) == 0, "I1: NULL chain == the node's pre-7 id");
    {
        uint8_t pre[160], want[64];
        memcpy(pre, fp, 128);
        memcpy(pre + 128, seed, 32);
        CHECK(qgp_sha3_512(pre, sizeof(pre), want) == 0 && memcmp(a, want, 64) == 0,
              "I1: the pre-7 id is SHA3-512(fp ‖ seed)");
    }
    CHECK(nodus_v2_out_id(fp, seed, g_chain, c) == NODUS_V2_SPEND_OK &&
          nodus_rt_core_wire_out_id(fp, seed, g_chain, d) == 0 &&
          memcmp(c, d, 64) == 0, "I1: a chain id == the node's generation-7 id");
    {
        uint8_t pre[16 + 32 + 128 + 32], want[64];
        memset(pre, 0, 16);
        memcpy(pre, "NDS.OUTID.v1", 12);
        memcpy(pre + 16, g_chain, 32);
        memcpy(pre + 48, fp, 128);
        memcpy(pre + 176, seed, 32);
        CHECK(qgp_sha3_512(pre, sizeof(pre), want) == 0 && memcmp(c, want, 64) == 0,
              "I1: the generation-7 id is SHA3-512(TAG16 ‖ chain ‖ fp ‖ seed)");
    }
    CHECK(memcmp(a, c, 64) != 0, "I1: the two derivations differ");
    CHECK(nodus_v2_out_id(fp, seed, chain2, d) == NODUS_V2_SPEND_OK &&
          memcmp(c, d, 64) != 0, "I1: two chains give two ids");
    CHECK(nodus_v2_out_id(fp, seed2, g_chain, d) == NODUS_V2_SPEND_OK &&
          memcmp(c, d, 64) != 0, "I1: two seeds give two ids");
    CHECK(nodus_v2_out_id(NULL, seed, NULL, a) == NODUS_V2_SPEND_ERR_ARG, "I1: NULL");
    CHECK(nodus_v2_core_version_is_gen7(NODUS_PIN_G7_CORE_RULESET_VERSION) == 1 &&
          nodus_v2_core_version_is_gen7(NODUS_PIN_G6_CORE_RULESET_VERSION) == 0,
          "I1: the generation test follows the CORE ruleset version");
    OK();
    return 0;
}

/* ── I2 ───────────────────────────────────────────────────────────────── */

static int spend_once(const nodus_v2_ruleset_id_t *rs, nodus_v2_spend_built_t *b) {
    nodus_v2_coin_t coins[1];
    nodus_v2_spend_plan_req_t preq;
    nodus_v2_spend_plan_t *plans = NULL;
    nodus_v2_spend_err_t e;
    long count = 0;
    uint64_t fee = 0;
    memset(coins, 0, sizeof(coins));
    memset(coins[0].nul, 0x20, 64);
    coins[0].amount = 6000000000ULL;
    memset(&preq, 0, sizeof(preq));
    memset(&e, 0, sizeof(e));
    preq.rs = rs;
    preq.order = NODUS_V2_SPEND_ORDER_LARGEST_FIRST;
    preq.is_native = 1;
    preq.amount = 1000000000ULL;
    preq.fee = 1000000;
    preq.count = 1;
    int rc = nodus_v2_spend_plan(&preq, coins, 1, &plans, &count, &fee, &e);
    if (rc != NODUS_V2_SPEND_OK || count != 1) { free(plans); return -1; }
    nodus_v2_spend_build_req_t br;
    memset(&br, 0, sizeof(br));
    br.rs = rs; br.chain32 = g_chain; br.tip = TIP; br.expiry_height = EXPIRY;
    br.pk = g_pk[0]; br.sk = g_sk[0]; br.to_fp = g_to; br.amount = 1000000000ULL;
    br.fee = fee; br.coins = coins; br.plan = &plans[0];
    br.rand = ctr_rand; br.shard_m = 1;
    memset(b, 0, sizeof(*b));
    rc = nodus_v2_spend_build(&br, b, &e);
    free(plans);
    return rc == NODUS_V2_SPEND_OK ? 0 : -2;
}

static int test_built_ids(void) {
    nodus_v2_spend_built_t b;
    static dna_env_view_t view;
    nodus_rt_leg_desc_t desc;

    /* generation 7: the ids the builder derived == the node's describer
     * with the chain id */
    CHECK(spend_once(&g_rs7, &b) == 0, "I2 gen 7 build");
    CHECK(dna_env_decode(b.env, b.env_len, &view) == 0, "I2 decode");
    memset(&desc, 0, sizeof(desc));
    CHECK(nodus_rt_native_describe_leg_ex(&view, 0, TIP + 1, b.intent_id,
                                          g_chain, &desc) == 0, "I2 describe 7");
    CHECK(desc.n_created == b.dec.n_out && b.dec.n_out >= 1, "I2: the same outputs");
    for (int o = 0; o < b.dec.n_out; o++)
        CHECK(memcmp(desc.created[o].id, b.dec.out_id[o], 64) == 0,
              "I2: generation 7 — the client's out_id == the node's describer id");
    {
        /* the id WITHOUT the chain id is a different coin */
        nodus_rt_leg_desc_t old;
        memset(&old, 0, sizeof(old));
        CHECK(nodus_rt_native_describe_leg_ex(&view, 0, TIP + 1, b.intent_id,
                                              NULL, &old) == 0, "I2 describe old");
        CHECK(memcmp(old.created[0].id, b.dec.out_id[0], 64) != 0,
              "I2: the old-style id would name a coin that does not exist");
        nodus_v2_spend_decoded_t nochain;
        CHECK(nodus_v2_spend_decode(b.env, b.env_len, &nochain) ==
                  NODUS_V2_SPEND_ERR_ARG,
              "I2: a generation-7 envelope decoded WITHOUT the chain id is "
              "refused, never given the old-style id");
        CHECK(nodus_v2_spend_decode_ex(b.env, b.env_len, g_chain, &nochain) ==
                  NODUS_V2_SPEND_OK &&
              memcmp(nochain.out_id[0], desc.created[0].id, 64) == 0,
              "I2: decode_ex with the chain id returns the node's id");
    }
    nodus_v2_spend_built_free(&b);

    /* generation 6: byte-identical derivation */
    CHECK(spend_once(&g_rs6, &b) == 0, "I2 gen 6 build");
    CHECK(dna_env_decode(b.env, b.env_len, &view) == 0, "I2 decode 6");
    memset(&desc, 0, sizeof(desc));
    CHECK(nodus_rt_native_describe_leg_ex(&view, 0, TIP + 1, b.intent_id, NULL,
                                          &desc) == 0, "I2 describe 6");
    CHECK(desc.n_created == b.dec.n_out, "I2 gen 6: the same outputs");
    for (int o = 0; o < b.dec.n_out; o++)
        CHECK(memcmp(desc.created[o].id, b.dec.out_id[o], 64) == 0,
              "I2: generation 6 — the client's out_id == the describer id "
              "(the node's pre-7 derivation)");
    nodus_v2_spend_built_free(&b);

    /* the name builder's change id */
    {
        nodus_v2_name_coin_t nc[1];
        nodus_v2_name_req_t r;
        nodus_v2_name_err_t ne;
        nodus_v2_name_built_t nb;
        memset(nc, 0, sizeof(nc));
        memset(nc[0].nul, 0x20, 64);
        nc[0].amount = 6000000000ULL;
        memset(&r, 0, sizeof(r));
        memset(&ne, 0, sizeof(ne));
        memset(&nb, 0, sizeof(nb));
        r.rs = &g_rs7; r.chain32 = g_chain; r.tip = TIP; r.expiry_height = EXPIRY;
        r.pk = g_pk[0]; r.sk = g_sk[0]; r.name = "testname"; r.price = 2000000;
        r.coins = nc; r.n_coins = 1; r.rand = ctr_rand;
        CHECK(nodus_v2_name_build(&r, &nb, &ne) == NODUS_V2_SPEND_OK, "I2 name build");
        CHECK(dna_env_decode(nb.env, nb.env_len, &view) == 0, "I2 name decode");
        memset(&desc, 0, sizeof(desc));
        CHECK(nodus_rt_native_describe_leg_ex(&view, 0, TIP + 1, nb.intent_id,
                                              g_chain, &desc) == 0, "I2 name describe");
        CHECK(desc.n_created == 1 && nb.dec.n_out == 1 &&
              memcmp(desc.created[0].id, nb.dec.change_id, 64) == 0,
              "I2: the name builder's change id == the node's describer id");
        {
            nodus_v2_name_decoded_t *nd = calloc(1, sizeof(*nd));
            CHECK(nd != NULL, "alloc");
            CHECK(nodus_v2_name_decode(nb.env, nb.env_len, nd) ==
                      NODUS_V2_SPEND_ERR_ARG,
                  "I2: name decode without the chain id refuses a generation-7 change");
            CHECK(nodus_v2_name_decode_ex(nb.env, nb.env_len, g_chain, nd) ==
                      NODUS_V2_SPEND_OK &&
                  memcmp(nd->change_id, desc.created[0].id, 64) == 0,
                  "I2: name decode_ex with the chain id returns the node's id");
            free(nd);
        }
        nodus_v2_name_built_free(&nb);
    }
    OK();
    return 0;
}

/* ── Z1 ───────────────────────────────────────────────────────────────── */

static int test_digest_fn(void) {
    uint8_t leg[64], a[7][64], x[64], y[64];
    memset(leg, 0x11, sizeof(leg));
    for (int i = 0; i < 7; i++) memset(a[i], 0x20 + i, 64);
    for (uint8_t n = 1; n <= 7; n++) {
        CHECK(nodus_v2_msig_auth_digest(leg, n, (const uint8_t (*)[64])a, x) ==
              NODUS_V2_SPEND_OK, "Z1 client");
        CHECK(nodus_rt_msig_auth_digest(leg, n, (const uint8_t (*)[64])a, y) == 0,
              "Z1 node");
        CHECK(memcmp(x, y, 64) == 0, "Z1: the client digest == the node's, dcount 1..7");
    }
    CHECK(nodus_v2_msig_auth_digest(leg, 0, (const uint8_t (*)[64])a, x) ==
              NODUS_V2_SPEND_ERR_ARG &&
          nodus_v2_msig_auth_digest(leg, 8, (const uint8_t (*)[64])a, x) ==
              NODUS_V2_SPEND_ERR_ARG, "Z1: dcount 0 / 8 refused");
    OK();
    return 0;
}

/* ── Z2 ───────────────────────────────────────────────────────────────── */

static int vault(const nodus_v2_ruleset_id_t *rs, nodus_v2_msig_built_t *b,
                 uint8_t desc[DNA_MSIG_MAX_DESC_LEN], size_t *dlen,
                 uint8_t addr[64]) {
    uint8_t keys[2 * QGP_DSA87_PUBLICKEYBYTES];
    nodus_v2_msig_build_req_t r;
    nodus_v2_spend_err_t e;
    nodus_v2_coin_t coin;
    memcpy(keys, g_pk[0], QGP_DSA87_PUBLICKEYBYTES);
    memcpy(keys + QGP_DSA87_PUBLICKEYBYTES, g_pk[1], QGP_DSA87_PUBLICKEYBYTES);
    if (nodus_v2_msig_desc_from_keys(2, 2, keys, desc, DNA_MSIG_MAX_DESC_LEN,
                                     dlen, addr) != NODUS_V2_SPEND_OK)
        return -1;
    memset(&coin, 0, sizeof(coin));
    memset(coin.nul, 0x20, 64);
    coin.amount = 6000000000ULL;
    memset(&r, 0, sizeof(r));
    r.rs = rs; r.chain32 = g_chain; r.tip = TIP; r.expiry_height = EXPIRY;
    r.desc = desc; r.desc_len = *dlen; r.coins = &coin; r.n_coins = 1;
    r.to_fp = g_to; r.amount = 1000000000ULL; r.rand = ctr_rand;
    memset(b, 0, sizeof(*b));
    return nodus_v2_msig_build(&r, b, &e) == NODUS_V2_SPEND_OK ? 0 : -2;
}

static int sign_with(int who, const uint8_t digest[64], uint8_t sig[NODUS_V2_MSIG_SIG_LEN]) {
    size_t sl = 0;
    return qgp_dsa87_sign(sig, &sl, digest, 64, g_sk[who]) == 0 &&
                   sl == NODUS_V2_MSIG_SIG_LEN ? 0 : -1;
}

static int test_vault_digest(void) {
    uint8_t desc[DNA_MSIG_MAX_DESC_LEN], addr[64];
    size_t dlen = 0;
    nodus_v2_msig_built_t b;
    static dna_env_preflight_t pf;
    nodus_v2_msig_export_t x;
    const nodus_domain_runtime_t *c6 =
        nodus_runtime_for_generation(NODUS_RT_GEN_TRIE, DNA_DOMAIN_CORE);
    CHECK(c6 != NULL, "the generation-6 CORE runtime is compiled");
    nodus_domain_runtime_t c7 = *c6;
    c7.generation = NODUS_RT_GEN_SLASH;

    /* generation 6: the exported digest IS the leg digest */
    CHECK(vault(&g_rs6, &b, desc, &dlen, addr) == 0, "Z2 gen 6 build");
    memset(&x, 0, sizeof(x));
    memcpy(x.chain32, g_chain, 32);
    x.tip = TIP; x.signers = b.signers; x.env = b.env; x.env_len = b.env_len;
    CHECK(nodus_v2_msig_digest(&x, g_rs6.core_ruleset_version,
                               g_rs6.core_ruleset_hash, &pf) == NODUS_V2_SPEND_OK,
          "Z2 gen 6 preflight");
    CHECK(memcmp(b.digest, pf.auth_digest[0], 64) == 0,
          "Z2: generation 6 — the exported digest is the leg digest, as today");
    nodus_v2_msig_built_free(&b);

    /* generation 7 */
    CHECK(vault(&g_rs7, &b, desc, &dlen, addr) == 0, "Z2 gen 7 build");
    memset(&x, 0, sizeof(x));
    memcpy(x.chain32, g_chain, 32);
    x.tip = TIP; x.signers = b.signers;
    x.env = malloc(b.env_len);
    CHECK(x.env != NULL, "alloc");
    memcpy(x.env, b.env, b.env_len);
    x.env_len = b.env_len;
    memcpy(x.digest, b.digest, 64);
    CHECK(nodus_v2_msig_digest(&x, g_rs7.core_ruleset_version,
                               g_rs7.core_ruleset_hash, &pf) == NODUS_V2_SPEND_OK,
          "Z2 gen 7 preflight");
    uint8_t raw[64], want[64];
    memcpy(raw, pf.auth_digest[0], 64);
    CHECK(memcmp(b.digest, raw, 64) != 0,
          "Z2: generation 7 — the exported digest differs from the leg digest");
    CHECK(nodus_rt_msig_auth_digest(raw, 1, (const uint8_t (*)[64])&addr, want) == 0 &&
          memcmp(b.digest, want, 64) == 0,
          "Z2: the exported digest == the NODE's digest over (leg digest, vault address)");

    /* a co-signer who re-derives accepts it; signatures over it combine
     * and satisfy the node's hook */
    {
        nodus_v2_msig_review_t rv;
        CHECK(nodus_v2_msig_review(&x, g_rs7.core_ruleset_version,
                                   g_rs7.core_ruleset_hash, g_pk[1], &pf, &rv) ==
              NODUS_V2_SPEND_OK, "Z2: the co-signer's review re-derives the bound digest");
    }
    static uint8_t pks[2][NODUS_V2_MSIG_PK_LEN], sigs[2][NODUS_V2_MSIG_SIG_LEN];
    uint8_t dg[2][64];
    memcpy(pks[0], g_pk[0], NODUS_V2_MSIG_PK_LEN);
    memcpy(pks[1], g_pk[1], NODUS_V2_MSIG_PK_LEN);
    CHECK(sign_with(0, b.digest, sigs[0]) == 0 && sign_with(1, b.digest, sigs[1]) == 0,
          "Z2 sign");
    memcpy(dg[0], b.digest, 64);
    memcpy(dg[1], b.digest, 64);
    int bad = -1;
    CHECK(nodus_v2_msig_combine(&x, g_rs7.core_ruleset_version,
                                g_rs7.core_ruleset_hash,
                                (const uint8_t (*)[64])dg,
                                (const uint8_t (*)[NODUS_V2_MSIG_PK_LEN])pks,
                                (const uint8_t (*)[NODUS_V2_MSIG_SIG_LEN])sigs, 2,
                                &pf, &bad) == NODUS_V2_SPEND_OK,
          "Z2: signatures over the bound digest combine");
    {
        static dna_env_view_t view;
        nodus_rt_auth_verdict_t v;
        nodus_rt_exec_ctx_t ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.leg_auth_digest = pf.auth_digest[0];            /* the RAW digest */
        CHECK(dna_env_decode(x.env, x.env_len, &view) == 0, "Z2 decode");
        CHECK(nodus_rt_auth_dsa87_v1(&c7, &view, 0, &ctx, &v) == 0 &&
              v.n_msig == 1 && v.msig_satisfied[0] == 1 &&
              memcmp(v.msig_addr[0], addr, 64) == 0,
              "Z2: the NODE's generation-7 hook accepts the combined envelope");
    }
    nodus_v2_msig_export_free(&x);

    /* control: signatures over the OLD (leg) digest */
    memset(&x, 0, sizeof(x));
    memcpy(x.chain32, g_chain, 32);
    x.tip = TIP; x.signers = b.signers;
    x.env = malloc(b.env_len);
    CHECK(x.env != NULL, "alloc");
    memcpy(x.env, b.env, b.env_len);
    x.env_len = b.env_len;
    memcpy(x.digest, b.digest, 64);
    CHECK(sign_with(0, raw, sigs[0]) == 0 && sign_with(1, raw, sigs[1]) == 0, "Z2 sign old");
    memcpy(dg[0], raw, 64);
    memcpy(dg[1], raw, 64);
    CHECK(nodus_v2_msig_combine(&x, g_rs7.core_ruleset_version,
                                g_rs7.core_ruleset_hash,
                                (const uint8_t (*)[64])dg,
                                (const uint8_t (*)[NODUS_V2_MSIG_PK_LEN])pks,
                                (const uint8_t (*)[NODUS_V2_MSIG_SIG_LEN])sigs, 2,
                                &pf, &bad) != NODUS_V2_SPEND_OK,
          "Z2: signatures over the OLD digest are refused by the combine at generation 7");
    /* the NODE's hook, not only the client's combine, refuses them: write the
     * old-digest signatures into the blob directly and run the node's
     * generation-7 hook; the same bytes under the generation-6 hook verify
     * (so the signatures themselves are good: only the digest differs) */
    {
        static dna_env_view_t vw, vn;
        nodus_v2_msig_leg_t lg;
        nodus_rt_auth_verdict_t vd;
        nodus_rt_exec_ctx_t ctx;
        CHECK(nodus_v2_msig_leg_open(&x, &vw, &lg) == NODUS_V2_SPEND_OK, "Z2 leg");
        CHECK(nodus_v2_msig_assemble(&x, &vw,
                  (const uint8_t (*)[NODUS_V2_MSIG_PK_LEN])pks,
                  (const uint8_t (*)[NODUS_V2_MSIG_SIG_LEN])sigs, 2) ==
              NODUS_V2_SPEND_OK, "Z2 assemble the old-digest signatures");
        CHECK(dna_env_decode(x.env, x.env_len, &vn) == 0, "Z2 decode");
        memset(&ctx, 0, sizeof(ctx));
        ctx.leg_auth_digest = raw;
        memset(&vd, 0, sizeof(vd));
        CHECK(nodus_rt_auth_dsa87_v1(&c7, &vn, 0, &ctx, &vd) != 0,
              "Z2: the NODE's generation-7 hook refuses signatures over the old digest");
        memset(&vd, 0, sizeof(vd));
        CHECK(nodus_rt_auth_dsa87_v1(c6, &vn, 0, &ctx, &vd) == 0 &&
              vd.n_msig == 1 && vd.msig_satisfied[0] == 1,
              "Z2: the same signatures verify under the generation-6 hook (control)");
    }
    nodus_v2_msig_export_free(&x);
    nodus_v2_msig_built_free(&b);
    OK();
    return 0;
}

/* ── Z3: the vault's two-leg owner operation (stake-msig, v2 export) ─────
 * An UNDELEGATE of the vault at generation 7: leg 0 SYSTEM, leg 1 CORE
 * SYSFUND, both kind 3. PROVES: each exported leg digest is the NODE's
 * descriptor-bound digest of that leg's raw digest; the co-signer's v2 review
 * re-derives them; two members' signatures over both digests combine; the
 * node's hook (SYSTEM and CORE runtime copies at generation 7) accepts both
 * legs of the combined envelope; the funding leg's change id is the
 * chain-bound id when decoded with the chain id and refused without it; and
 * the leading sub-fee vault coin is left out of the funding. */
static int test_stake_vault_v2(void) {
    uint8_t keys[2 * QGP_DSA87_PUBLICKEYBYTES];
    uint8_t desc[DNA_MSIG_MAX_DESC_LEN], addr[64], vid[64];
    size_t dlen = 0;
    nodus_v2_stake_ruleset_t sr;
    nodus_v2_stake_req_t r;
    nodus_v2_stake_built_t b;
    nodus_v2_stake_err_t e;
    nodus_v2_stake_coin_t coins[2];
    dna_env_leg_ctx_t lctx[2];
    static dna_env_preflight_t pf;
    nodus_v2_msig_export2_t x;

    memcpy(keys, g_pk[0], QGP_DSA87_PUBLICKEYBYTES);
    memcpy(keys + QGP_DSA87_PUBLICKEYBYTES, g_pk[1], QGP_DSA87_PUBLICKEYBYTES);
    CHECK(nodus_v2_msig_desc_from_keys(2, 2, keys, desc, sizeof(desc), &dlen,
                                       addr) == NODUS_V2_SPEND_OK, "Z3 desc");
    CHECK(nodus_v2_stake_ruleset_from_pins_gen(7, &sr) == NODUS_V2_SPEND_OK, "Z3 pins");
    memset(vid, 0x41, sizeof(vid));
    memset(coins, 0, sizeof(coins));
    memset(coins[0].nul, 0x01, 64); coins[0].amount = 5000;       /* sub-fee, first */
    memset(coins[1].nul, 0x20, 64); coins[1].amount = 6000000ULL;
    memset(&r, 0, sizeof(r));
    memset(&e, 0, sizeof(e));
    memset(&b, 0, sizeof(b));
    r.rs = &sr;
    r.op = NODUS_V2_STAKE_OP_UNDELEGATE;
    r.chain32 = g_chain;
    r.tip = TIP;
    r.expiry_height = EXPIRY;
    r.amount = 1000;
    r.validator_id = vid;
    r.generation = NODUS_RT_GEN_SLASH;
    r.msig_desc = desc;
    r.msig_desc_len = dlen;
    r.msig_signers = 2;
    r.coins = coins;
    r.n_coins = 2;
    r.rand = ctr_rand;                  /* the change output's fresh seed */
    CHECK(nodus_v2_stake_build(&r, &b, &e) == NODUS_V2_SPEND_OK, "Z3 build");
    CHECK(b.n_in == 1 && b.dec.in_nul[0][0] == 0x20,
          "Z3: the leading sub-fee vault coin is left out of the funding");

    memset(lctx, 0, sizeof(lctx));
    lctx[0].domain_id = DNA_DOMAIN_SYSTEM;
    lctx[0].ruleset_version = sr.sys_ruleset_version;
    memcpy(lctx[0].ruleset_hash, sr.sys_ruleset_hash, 64);
    lctx[1].domain_id = DNA_DOMAIN_CORE;
    lctx[1].ruleset_version = sr.core_ruleset_version;
    memcpy(lctx[1].ruleset_hash, sr.core_ruleset_hash, 64);

    memset(&x, 0, sizeof(x));
    memcpy(x.chain32, g_chain, 32);
    x.tip = TIP;
    x.signers = 2;
    x.n_digests = 2;
    x.leg_index[0] = 0;
    x.leg_index[1] = 1;
    memcpy(x.digest[0], b.leg_digest[0], 64);
    memcpy(x.digest[1], b.leg_digest[1], 64);
    x.env = malloc(b.env_len);
    CHECK(x.env != NULL, "alloc");
    memcpy(x.env, b.env, b.env_len);
    x.env_len = b.env_len;
    CHECK(nodus_v2_msig_digests2(&x, lctx, 2, &pf) == NODUS_V2_SPEND_OK, "Z3 preflight");
    uint8_t raw[2][64];
    for (int L = 0; L < 2; L++) {
        uint8_t want[64];
        memcpy(raw[L], pf.auth_digest[L], 64);
        CHECK(nodus_rt_msig_auth_digest(raw[L], 1, (const uint8_t (*)[64])&addr,
                                        want) == 0 &&
              memcmp(want, b.leg_digest[L], 64) == 0 &&
              memcmp(raw[L], b.leg_digest[L], 64) != 0,
              "Z3: each exported leg digest is the node's descriptor-bound digest");
    }
    {
        nodus_v2_msig_review2_t *rv = calloc(1, sizeof(*rv));
        CHECK(rv != NULL, "alloc");
        CHECK(nodus_v2_msig_review2(&x, lctx, 2, g_pk[1], &pf, rv) ==
              NODUS_V2_SPEND_OK, "Z3: the co-signer's v2 review re-derives both digests");
        CHECK(memcmp(rv->op.change_id, b.dec.change_id, 64) == 0,
              "Z3: the review's decoded change id is the chain-bound id (chain id passed)");
        free(rv);
    }
    {
        nodus_v2_stake_decoded_t *d = calloc(1, sizeof(*d));
        CHECK(d != NULL, "alloc");
        CHECK(nodus_v2_stake_decode(b.env, b.env_len, d) == NODUS_V2_SPEND_ERR_ARG,
              "Z3: decode without the chain id refuses a generation-7 change");
        free(d);
    }
    {
        nodus_v2_msig_sig2_t *s0 = calloc(1, sizeof(*s0)), *s1 = calloc(1, sizeof(*s1));
        const nodus_v2_msig_sig2_t *sg[2];
        int bad = -1;
        CHECK(s0 && s1, "alloc");
        for (int w = 0; w < 2; w++) {
            nodus_v2_msig_sig2_t *s = w ? s1 : s0;
            memcpy(s->pk, g_pk[w], NODUS_V2_MSIG_PK_LEN);
            s->n = 2;
            for (uint32_t j = 0; j < 2; j++) {
                size_t sl = 0;
                s->leg_index[j] = (uint16_t)j;
                memcpy(s->digest[j], b.leg_digest[j], 64);
                CHECK(qgp_dsa87_sign(s->sig[j], &sl, b.leg_digest[j], 64, g_sk[w]) == 0 &&
                      sl == NODUS_V2_MSIG_SIG_LEN, "Z3 sign");
            }
            sg[w] = s;
        }
        CHECK(nodus_v2_msig_combine2(&x, lctx, 2, sg, 2, &pf, &bad) ==
              NODUS_V2_SPEND_OK, "Z3: the two signatures over both digests combine");
        free(s0);
        free(s1);
    }
    {
        static dna_env_view_t vw;
        nodus_domain_runtime_t sys7, core7;
        const nodus_domain_runtime_t *s6 =
            nodus_runtime_for_generation(NODUS_RT_GEN_TRIE, DNA_DOMAIN_SYSTEM);
        const nodus_domain_runtime_t *c6 =
            nodus_runtime_for_generation(NODUS_RT_GEN_TRIE, DNA_DOMAIN_CORE);
        CHECK(s6 && c6, "Z3 runtimes");
        sys7 = *s6; sys7.generation = NODUS_RT_GEN_SLASH;
        core7 = *c6; core7.generation = NODUS_RT_GEN_SLASH;
        CHECK(dna_env_decode(x.env, x.env_len, &vw) == 0 && vw.leg_count == 2, "Z3 decode");
        for (uint16_t L = 0; L < 2; L++) {
            nodus_rt_auth_verdict_t av;
            nodus_rt_exec_ctx_t ctx;
            memset(&ctx, 0, sizeof(ctx));
            ctx.leg_auth_digest = pf.auth_digest[L];     /* the RAW digest */
            memset(&av, 0, sizeof(av));
            CHECK(nodus_rt_auth_dsa87_v1(L == 0 ? &sys7 : &core7, &vw, L, &ctx, &av) == 0 &&
                  av.n_msig == 1 && av.msig_satisfied[0] == 1 &&
                  memcmp(av.msig_addr[0], addr, 64) == 0,
                  "Z3: the NODE's generation-7 hook accepts the combined leg");
        }
    }
    nodus_v2_msig_export2_free(&x);
    nodus_v2_stake_built_free(&b);
    OK();
    return 0;
}

int main(void) {
    if (setup() != 0) {
        fprintf(stderr, "setup failed\n");
        return 1;
    }
    if (test_out_id() || test_built_ids() || test_digest_fn() ||
        test_vault_digest() || test_stake_vault_v2())
        return 1;
    printf("test_hf10_client_ids: %d checks passed\n", g_checks);
    return 0;
}
