/**
 * @file nodus/tests/test_hf10_z22.c
 * @brief HF-10 Z-22 (plan docs/plans/approved/2026-12-04-hf10.md §8.2,
 *        §15 T-7 node side; P-2 approved 2026-12-04): the chain id in the
 *        output identity, the settlement tx_hash, and the classes of
 *        nodus_witness_v2_runtime_for.
 *
 * ── WHAT IT PROVES ──────────────────────────────────────────────────────
 *  K1  nodus_rt_core_wire_out_id: the generation <= 6 id (chain_id NULL)
 *      equals SHA3-512(fp_hex ‖ seed) and the generation-7 id equals
 *      SHA3-512(TAG16 "NDS.OUTID.v1" ‖ chain_id ‖ fp_hex ‖ seed), both
 *      against literals the builder computed with python3 hashlib.sha3_512
 *      (an independent implementation of SHA3-512, not this tree's C), and
 *      the two ids differ; two chains give two ids for one (fp, seed).
 *  K2  nodus_witness_v2_settlement_tx_hash (generation <= 6) is
 *      byte-identical to the shipped derivation (literal) and
 *      nodus_witness_v2_settlement_tx_hash_v2 equals
 *      SHA3-512(TAG16 "NDS.SETTLE.v2" ‖ chain_id ‖ u64be(H)) (literal).
 *  H1  HOOK LEVEL, nodus_rt_core_exec over a CORE SPEND leg with fabricated
 *      verdict and reads: under a generation-6 runtime the created coin is
 *      keyed SHA3-512(fp ‖ seed) (control: byte-identical to before); under
 *      the same runtime with `generation` 7 it is keyed by the chain-bound
 *      id; a generation-7 ctx without a chain id is a node FAULT (-2).
 *  D1  nodus_rt_native_describe_leg (the scan describer) reports the old
 *      id and nodus_rt_native_describe_leg_ex with the chain id reports the
 *      id the exec wrote (so a caller that wires the generation reports
 *      coins that exist).
 *  R1  nodus_witness_v2_runtime_for classes over a real version-3 chain:
 *      a registered ACTIVE domain with its tuple resolves (0); a domain
 *      that is not in the registry is NODUS_V2_RTFOR_ABSENT (1); the same
 *      domain with a runtime table that does not carry its tuple is
 *      NODUS_V2_RTFOR_UNCARRIED (2); a NULL handle is -1.
 *
 * ── WHAT IT REQUIRES ────────────────────────────────────────────────────
 * Compile flag NODUS_EVM_ENABLED (the generation-6 runtimes are compiled
 * only with it; the CMake target is registered only then). No environment.
 * The generation-7 runtime is a COPY of the generation-6 CORE entry with
 * `.generation` set to 7: no compiled generation-7 table entry exists yet
 * (its ruleset hash comes from the HF-10 vote oracle, WP7).
 *
 * ── WHAT IT LEAVES BEHIND ───────────────────────────────────────────────
 * R1 creates one temporary chain directory under /tmp and removes it.
 *
 * ── HOW IT CAN LIE ──────────────────────────────────────────────────────
 *  - H1 uses fabricated engine facts (verdict, reads); no block is applied,
 *    so the engine's own use of the id (touched sets, roots) is not driven.
 *  - K1 / K2 literals were computed by the same author who wrote the C;
 *    the independent-oracle review of the preimages is plan row T-4's.
 *  - D1 proves the describer's two entry points, not that every caller
 *    (address index, block query) passes the generation-7 chain id: those
 *    callers are outside WP4's files.
 *  - R1 does not drive the registry-read-fault class (-1 for a corrupt
 *    registry row), which is the pre-existing branch.
 *  - Written and compiled, NOT RUN by its author (the BUILDER rule).
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#define NODUS_WITNESS_INTERNAL_API 1

#include "witness/nodus_witness_runtime.h"
#include "witness/nodus_witness_rt_native.h"
#include "witness/nodus_witness_v2_econ.h"

#include "dnac/dnac.h"
#include "dnac/env_wire.h"
#include "dnac/effect_wire.h"
#include "crypto/hash/qgp_sha3.h"

#include "v2_genesis_fixture.h"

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

#define FEE      ((uint64_t)DNAC_MIN_FEE_RAW)
#define H_EXEC   9u

_Static_assert(FEE >= (uint64_t)NODUS_W_BASE_TX_FEE,
               "the fee must clear both shipped floors");

static void put64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (56 - 8 * i));
}

static int hex2bin(const char *hex, uint8_t *out, size_t n) {
    for (size_t i = 0; i < n; i++) {
        unsigned v;
        if (sscanf(hex + 2 * i, "%2x", &v) != 1) return -1;
        out[i] = (uint8_t)v;
    }
    return 0;
}

static void hex_of(const uint8_t raw[64], uint8_t out[128]) {
    static const char hx[] = "0123456789abcdef";
    for (int i = 0; i < 64; i++) {
        out[2 * i]     = (uint8_t)hx[raw[i] >> 4];
        out[2 * i + 1] = (uint8_t)hx[raw[i] & 15];
    }
}

/* python3 hashlib.sha3_512 over: fp = 128 x 'a','b' alternating ("ab"*64),
 * seed = 32 x 0x07, chain = 32 x 0x42, H = 640000 */
static const char K_LEGACY[] =
    "eeb483d101028e84161927313ba3379d0a10144f86c08b1d48b1c31f63793d2b"
    "538300f9b4f6dc27672b969aebde9c3e9baf61008be3499a1afb0f6c7b0b2ed9";
static const char K_OUTID7[] =
    "627f8d7d53353c8f274914ddfcba89acc247c0c3fc20f50350b99fc0a9fd0ec7"
    "4dd140cdbf88556a2f4439e80418de2a0273de8aec5640b411416ecc8670c2ae";
static const char K_SETTLE7[] =
    "9f11ab07454a9ab4e27293d761feed8bc444889f30273f636c5c05281d34b3af"
    "e080fc3c80f11f2bc8b00cbd139e27925a80a92a42d65c9841591be8f581160c";
static const char K_SETTLE6[] =
    "e2325856ed4a65d78d602d18cd76bd4687db4d62bdadb9af7e36d147ccacb30f"
    "bddd05be9ef9484b37c8dc0a326649519fd3b8becc94e17527606415e0867385";

/* ── K1 / K2 ──────────────────────────────────────────────────────────── */

static int test_kat(void) {
    uint8_t fp[128], seed[32], chain[32], chain2[32], want[64], got[64];
    for (int i = 0; i < 64; i++) { fp[2 * i] = 'a'; fp[2 * i + 1] = 'b'; }
    memset(seed, 0x07, sizeof(seed));
    memset(chain, 0x42, sizeof(chain));
    memset(chain2, 0x43, sizeof(chain2));

    CHECK(nodus_rt_core_wire_out_id(fp, seed, NULL, got) == 0, "K1 legacy");
    CHECK(hex2bin(K_LEGACY, want, 64) == 0, "K1 literal");
    CHECK(memcmp(got, want, 64) == 0,
          "K1: chain_id NULL is SHA3-512(fp_hex || seed)");
    OK();

    uint8_t id7[64], id7b[64];
    CHECK(nodus_rt_core_wire_out_id(fp, seed, chain, id7) == 0, "K1 g7");
    CHECK(hex2bin(K_OUTID7, want, 64) == 0, "K1 literal 7");
    CHECK(memcmp(id7, want, 64) == 0,
          "K1: the generation-7 id is SHA3-512(TAG16 NDS.OUTID.v1 || chain "
          "|| fp_hex || seed)");
    CHECK(memcmp(id7, got, 64) != 0, "K1: the two generations differ");
    OK();

    CHECK(nodus_rt_core_wire_out_id(fp, seed, chain2, id7b) == 0, "K1 chain2");
    CHECK(memcmp(id7, id7b, 64) != 0,
          "K1: the same (fp, seed) on another chain is another coin");
    CHECK(nodus_rt_core_wire_out_id(NULL, seed, chain, got) == -1 &&
          nodus_rt_core_wire_out_id(fp, NULL, chain, got) == -1 &&
          nodus_rt_core_wire_out_id(fp, seed, chain, NULL) == -1,
          "K1: a NULL argument is refused");
    OK();

    uint8_t t6[64], t7[64];
    CHECK(nodus_witness_v2_settlement_tx_hash(640000u, t6) == 0, "K2 old");
    CHECK(hex2bin(K_SETTLE6, want, 64) == 0, "K2 literal 6");
    CHECK(memcmp(t6, want, 64) == 0,
          "K2: the generation <= 6 settlement tx_hash is unchanged");
    CHECK(nodus_witness_v2_settlement_tx_hash_v2(640000u, chain, t7) == 0,
          "K2 new");
    CHECK(hex2bin(K_SETTLE7, want, 64) == 0, "K2 literal 7");
    CHECK(memcmp(t7, want, 64) == 0,
          "K2: SHA3-512(TAG16 NDS.SETTLE.v2 || chain || u64be(H))");
    CHECK(nodus_witness_v2_settlement_tx_hash_v2(640000u, NULL, t7) == -2,
          "K2: a NULL chain id is refused");
    OK();
    return 0;
}

/* ── H1 / D1: a CORE SPEND leg through the hook ───────────────────────── */

typedef struct {
    uint8_t  call[1 + 64 + 1 + 232];
    uint32_t call_len;
    uint8_t  auth[1 + NODUS_RT_AUTH_SIGNER_LEN];
    uint8_t  bytes[16384];       /* one 7 220-byte auth blob + call + head */
    size_t   len;
    dna_env_view_t view;
} spend_env_t;

static uint8_t g_signer[64], g_owner_hex[128];
static const uint64_t k_in_amt = 1000000000ULL;

/* one input (nullifier 0xA1 x 64), one native output to the signer (seed
 * 0x07 x 32) of in - FEE, so native in == out + fee */
static int spend_build(spend_env_t *e, uint32_t ruleset_version) {
    size_t off = 0;
    e->call[off++] = 1;
    memset(e->call + off, 0xA1, 64);
    off += 64;
    e->call[off++] = 1;
    memcpy(e->call + off, g_owner_hex, 128);
    put64(e->call + off + 128, k_in_amt - FEE);
    memset(e->call + off + 136, 0, 64);                   /* native        */
    memset(e->call + off + 200, 0x07, 32);                /* seed          */
    off += 232;
    e->call_len = (uint32_t)off;
    memset(e->auth, 0, sizeof(e->auth));
    e->auth[0] = 1;
    dna_env_leg_in_t leg;
    memset(&leg, 0, sizeof(leg));
    leg.hdr.domain_id = DNA_DOMAIN_CORE;
    leg.hdr.runtime_op = DNA_CORERULE_SPEND;
    leg.hdr.ruleset_version = ruleset_version;
    leg.hdr.access_mode = DNA_ENV_ACCESS_INVOKE;
    leg.hdr.auth_kind = NODUS_RT_AUTHKIND_DSA87_MULTI_V1;
    leg.hdr.call_len = e->call_len;
    leg.hdr.auth_len = (uint32_t)sizeof(e->auth);
    leg.hdr.res_max_effects = 40;
    leg.hdr.res_max_effect_bytes = 16384;
    leg.call_data = e->call;
    leg.auth_data = e->auth;
    dna_env_in_t in;
    memset(&in, 0, sizeof(in));
    in.fee_amount = FEE;
    in.res_max_total_units = 400000;
    in.leg_count = 1;
    in.legs = &leg;
    if (dna_env_encode(&in, e->bytes, sizeof(e->bytes), &e->len) != 0)
        return -1;
    return dna_env_decode(e->bytes, e->len, &e->view);
}

static nodus_rt_auth_verdict_t g_av;
static nodus_rt_exec_ctx_t     g_ctx;
static nodus_rt_read_res_t     g_reads[NODUS_RT_MAX_READS];
static uint8_t g_res[DNA_EFFECT_MAX_TOTAL_LEN];
static uint8_t g_chain[DNA_CHAIN_ID_LEN], g_intent[64], g_dig[64];

static void ctx_reset(int with_chain) {
    memset(&g_ctx, 0, sizeof(g_ctx));
    memset(g_chain, 0x42, sizeof(g_chain));
    memset(g_intent, 0x5D, sizeof(g_intent));
    memset(g_dig, 0x3C, sizeof(g_dig));
    g_ctx.chain_id = with_chain ? g_chain : NULL;
    g_ctx.global_height = H_EXEC;
    g_ctx.epoch = H_EXEC / (uint64_t)DNAC_EPOCH_LENGTH;
    g_ctx.wire_id = g_intent;
    g_ctx.intent_id = g_intent;
    g_ctx.auth_context_commit = g_dig;
    g_ctx.leg_auth_digest = g_dig;
    g_ctx.auth = &g_av;
    memset(&g_av, 0, sizeof(g_av));
    g_av.n_signers = 1;
    memcpy(g_av.signer_fp[0], g_signer, 64);
}

/* the input row (owner = the signer, native, unlocked) and the pool row */
static void reads_set(void) {
    memset(g_reads, 0, sizeof(g_reads));
    g_reads[0].present = 1;
    g_reads[0].value_len = 284;
    memcpy(g_reads[0].value, g_owner_hex, 128);
    put64(g_reads[0].value + 128, k_in_amt);
    put64(g_reads[0].value + 276, 0);                     /* unlock        */
    g_reads[1].present = 1;
    g_reads[1].value_len = 8;
    put64(g_reads[1].value, 1000u);
}

/* the key of the one UTXO CREATE (op 1, kind CREATE) in the exec result */
static int created_key(const uint8_t *res, size_t rl, uint8_t key[64]) {
    dna_effect_view_t ev;
    if (dna_effect_result_decode(res, rl, &ev) != 0) return -1;
    int found = 0;
    for (uint16_t i = 0; i < ev.effect_count; i++) {
        if (ev.eff[i].op_id == 1u &&
            ev.eff[i].effect_kind == DNA_EFFECT_CREATE &&
            ev.eff[i].key_len == 64) {
            memcpy(key, ev.buf + ev.key_off[i], 64);
            found++;
        }
    }
    return found == 1 ? 0 : -1;
}

static int test_hook(void) {
    memset(g_signer, 0x77, sizeof(g_signer));
    hex_of(g_signer, g_owner_hex);

    const nodus_domain_runtime_t *c6 =
        nodus_runtime_for_generation(NODUS_RT_GEN_TRIE, DNA_DOMAIN_CORE);
    CHECK(c6 != NULL, "H1: the generation-6 CORE runtime is compiled");
    nodus_domain_runtime_t c7 = *c6;
    c7.generation = NODUS_RT_GEN_SLASH;                   /* the copy      */

    spend_env_t *e = calloc(1, sizeof(*e));
    CHECK(e != NULL, "alloc");
    CHECK(spend_build(e, c6->ruleset_version) == 0, "H1 envelope");

    uint8_t want_old[64], want_new[64], got[64];
    {
        uint8_t pre[160];
        memcpy(pre, g_owner_hex, 128);
        memset(pre + 128, 0x07, 32);
        CHECK(qgp_sha3_512(pre, sizeof(pre), want_old) == 0, "old preimage");
        uint8_t pre7[16 + 32 + 128 + 32];
        memset(pre7, 0, 16);
        memcpy(pre7, "NDS.OUTID.v1", 12);
        memset(pre7 + 16, 0x42, 32);
        memcpy(pre7 + 48, g_owner_hex, 128);
        memset(pre7 + 176, 0x07, 32);
        CHECK(qgp_sha3_512(pre7, sizeof(pre7), want_new) == 0, "new");
    }

    size_t rl = 0;
    /* control: generation 6 */
    ctx_reset(1);
    reads_set();
    CHECK(nodus_rt_core_exec(c6, &e->view, 0, &g_ctx, g_reads, 2, g_res,
                             sizeof(g_res), &rl) == 0,
          "H1: the generation-6 SPEND applies");
    CHECK(created_key(g_res, rl, got) == 0, "H1: one created coin");
    CHECK(memcmp(got, want_old, 64) == 0,
          "H1: generation 6 keys the output SHA3-512(fp || seed) "
          "(byte-identical to before)");
    OK();

    /* generation 7 */
    ctx_reset(1);
    reads_set();
    CHECK(nodus_rt_core_exec(&c7, &e->view, 0, &g_ctx, g_reads, 2, g_res,
                             sizeof(g_res), &rl) == 0,
          "H1: the generation-7 SPEND applies");
    CHECK(created_key(g_res, rl, got) == 0, "H1: one created coin (7)");
    CHECK(memcmp(got, want_new, 64) == 0,
          "H1: generation 7 keys the output by the chain-bound id");
    CHECK(memcmp(got, want_old, 64) != 0, "H1: and not the old one");
    OK();

    /* generation 7 without a chain id in the ctx: a node fault */
    ctx_reset(0);
    reads_set();
    CHECK(nodus_rt_core_exec(&c7, &e->view, 0, &g_ctx, g_reads, 2, g_res,
                             sizeof(g_res), &rl) == -2,
          "H1: a generation-7 ctx without chain_id is a node fault");
    OK();

    /* D1: the describer */
    {
        nodus_rt_leg_desc_t d;
        uint8_t chain[32];
        memset(chain, 0x42, sizeof(chain));
        CHECK(nodus_rt_native_describe_leg(&e->view, 0, H_EXEC, g_intent,
                                           &d) == 0, "D1 old");
        CHECK(d.n_created == 1 && memcmp(d.created[0].id, want_old, 64) == 0,
              "D1: the legacy describer reports the generation-6 id");
        CHECK(nodus_rt_native_describe_leg_ex(&e->view, 0, H_EXEC, g_intent,
                                              NULL, &d) == 0 &&
              d.n_created == 1 &&
              memcmp(d.created[0].id, want_old, 64) == 0,
              "D1: _ex with a NULL chain id is the legacy describer");
        CHECK(nodus_rt_native_describe_leg_ex(&e->view, 0, H_EXEC, g_intent,
                                              chain, &d) == 0 &&
              d.n_created == 1 &&
              memcmp(d.created[0].id, want_new, 64) == 0,
              "D1: _ex with the chain id reports the id the generation-7 "
              "exec wrote");
        OK();
    }
    free(e);
    return 0;
}

/* ── R1: the runtime_for classes ──────────────────────────────────────── */

static int test_runtime_for(void) {
    v2x_chain_t c;
    CHECK(v2x_chain_open(&c, "z22", 0x3A) == 0, "R1: a version-3 chain");
    const nodus_domain_runtime_t *rt = NULL;

    CHECK(nodus_witness_v2_runtime_for(c.w, DNA_DOMAIN_CORE, 1, &rt) == 0 &&
          rt != NULL, "R1: CORE resolves (0)");
    OK();

    rt = (const nodus_domain_runtime_t *)(uintptr_t)1;
    CHECK(nodus_witness_v2_runtime_for(c.w, 4242u, 0, &rt) ==
              NODUS_V2_RTFOR_ABSENT && rt == NULL,
          "R1: a domain that is not in the registry is class 1");
    OK();

    /* a table that does not carry CORE's committed tuple */
    {
        nodus_domain_runtime_t other;
        memset(&other, 0, sizeof(other));
        other.domain_id = 4242u;
        const nodus_domain_runtime_t *keep = c.w->v2_runtime_table;
        size_t keep_n = c.w->v2_runtime_table_n;
        c.w->v2_runtime_table = &other;
        c.w->v2_runtime_table_n = 1;
        CHECK(nodus_witness_v2_runtime_for(c.w, DNA_DOMAIN_CORE, 1, &rt) ==
                  NODUS_V2_RTFOR_UNCARRIED && rt == NULL,
              "R1: a committed tuple the table does not carry is class 2");
        c.w->v2_runtime_table = keep;
        c.w->v2_runtime_table_n = keep_n;
    }
    OK();

    CHECK(nodus_witness_v2_runtime_for(NULL, DNA_DOMAIN_CORE, 1, &rt) == -1,
          "R1: no handle is -1");
    OK();
    v2x_chain_close(&c);
    return 0;
}

int main(void) {
    if (test_kat() != 0) return 1;
    if (test_hook() != 0) return 1;
    if (test_runtime_for() != 0) return 1;
    printf("test_hf10_z22: %d checks passed\n", g_checks);
    return 0;
}
