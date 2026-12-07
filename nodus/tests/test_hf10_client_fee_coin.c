/**
 * @file nodus/tests/test_hf10_client_fee_coin.c
 * @brief HF-10 WP8, plan docs/plans/approved/2026-12-04-hf10.md §12 and
 *        row T-17 (revision 2, R32; operator "a", 2026-12-04): the wallet's
 *        first-native-input selection. From generation 7 the FINAL input set
 *        of every transaction a builder makes has its first native input in
 *        ascending nullifier order cover the final fee alone (the node's
 *        P_fee, nodus_rt_core_fee_coin); a sub-fee coin is left out of THAT
 *        transaction only when it would sort before the fee-paying coin,
 *        never for its low value.
 *
 * ── WHAT IT PROVES ──────────────────────────────────────────────────────
 *  S1  spend planner + builder, generation 7: a sub-fee coin that sorts
 *      BEFORE the fee coin is left out (inputs {A, B}); the same coin
 *      sorting AFTER it is still consolidated (inputs {A, B, S}) — it is not
 *      left out for its low value. Generation 6, same coins: byte-identical
 *      selection to today (all three, the sub-fee coin first).
 *  S2  a fee increase from the consolidation (gas price 121): the first coin
 *      covers the fee of the one-input shape but not of the swept shape; the
 *      final set leaves it out and its first input covers the FINAL fee.
 *  S3  the covering pick itself puts a sub-fee coin first: it is made again
 *      with the fee coin forced in; and when the amount needs that coin the
 *      refusal is the distinct NODUS_V2_SPEND_ERR_SUB_FEE_FIRST (not
 *      "insufficient").
 *  S4  dust with the lowest nullifier is left out (inputs {A}); generation 6
 *      sweeps it in.
 *  S5  a wallet whose coins are each below the fee: generation 7 refuses
 *      with NODUS_V2_SPEND_ERR_ONLY_SUB_FEE (the balance would cover the
 *      amount); a short balance stays NODUS_V2_SPEND_ERR_INSUFFICIENT;
 *      generation 6 builds as before.
 *  N1  NODE CROSS-CHECK: every envelope the builders return at generation 7
 *      is judged by the node's own nodus_rt_core_fee_coin over a reader of
 *      the wallet's coins — NODUS_RT_FEE_HOLDS — and the envelope's fee is
 *      the one the planner returned.
 *  M1  name builder (largest-first pick): sub-fee coin first -> the forced
 *      fee coin and the next coin; generation 6 control; the node judges
 *      the NAME_REGISTER leg.
 *  K1  stake builder (ascending pick): the leading sub-fee coin is skipped
 *      at generation 7, taken at generation 6; all-sub-fee wallet ->
 *      ONLY_SUB_FEE.
 *  E1  EVM builder (ascending pick): the same.
 *  V1  vault (msig) builder: the caller's coins are all spent, so a set
 *      whose first coin cannot pay the fee is refused with
 *      NODUS_V2_SPEND_ERR_FEE_COIN; the same coins in the other order are
 *      built and judged by the node (kind-3 verdict).
 *  P1  nodus_v2_fee_coin_holds, the client mirror of P_fee, agrees with the
 *      node's predicate on a table of cases (token input skipped, amount ==
 *      fee holds, fee 0 holds, no native input does not).
 *  C2  (HF-10 final review, C-2) the stake and EVM builders draw the change
 *      output's seed from the caller's `rand`, never from the inputs: two
 *      builds over the same coin set give different change ids; each id is
 *      the chain's id of exactly the seed the source returned; the id the
 *      old SHA3-512(input nullifiers) seed gave (computable by anyone who
 *      knows the coin, so a third party could create it first) is not the
 *      built change id, for both orderings of the same coin set (which
 *      select the same inputs); a NULL rand is NODUS_V2_SPEND_ERR_ARG, a
 *      failing one NODUS_V2_SPEND_ERR_RANDOM; no change output draws no seed.
 *      The red team's own attack: the wallet lists its fee coin together
 *      with a 1-unit coin whose nullifier IS the old change id, once sorting
 *      after the fee coin and once before it (premise asserted with memcmp):
 *      the selection is the fee coin alone either way and the built change
 *      id is not the pre-created coin's.
 *      False if a builder kept the input-derived seed (the old id would
 *      equal the built one), reused a seed across builds, or took a NULL
 *      source.
 *
 * ── FLAGS vs ENVIRONMENT ────────────────────────────────────────────────
 * No compile flag beyond the default build with NODUS_EVM_ENABLED (E1 needs
 * the EVM runtime's ruleset hash; the CMake target is registered only then).
 * No environment variable, no network, no clock: keys from fixed seeds, the
 * "random" seeds a counter. Pins of generations 6 and 7 come from the
 * generated nodus_ruleset_pins.h.
 *
 * ── WHAT IT LEAVES BEHIND ───────────────────────────────────────────────
 * Nothing: no file, no database, no port.
 *
 * ── HOW IT CAN LIE ──────────────────────────────────────────────────────
 *  - Fixtures are synthetic (coin ids are a fill byte x 64; the fee floor is
 *    max(DNAC_MIN_FEE_RAW, NODUS_W_BASE_TX_FEE) = 10^6 raw). S2's premise —
 *    the swept shape's fee exceeds the one-input coin — is asserted, not
 *    assumed; if the meter weights ever made it false the case would fail
 *    loudly rather than pass without exercising the retry.
 *  - N1 reads fabricated UTXO rows (owner, amount, native, unlock 0) and a
 *    fabricated verdict; it proves the node's predicate holds over what the
 *    builders chose, not that a chain would admit the envelope (signatures,
 *    CheckTx and the apply engine are not driven: nodus/tests/test_hf10_z04.c
 *    and the stagef harness own those).
 *  - Stake and EVM envelopes are judged by the client mirror and by the
 *    decoded inputs only: their SYSFUND / EVMFUND legs pair with a sibling
 *    leg the node's parser inspects, and that fixture is z04's (U4 / U5).
 *  - A builder not listed above (nodus-cli token-create, faucet, amm bot,
 *    the wallet module) is the same library call; the wallet module's
 *    parity is web-wallet/test/nodus-send-wasm.test.js.
 *  - Written and compiled, NOT RUN by its author (the BUILDER rule).
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#define NODUS_WITNESS_INTERNAL_API 1

#include "nodus/nodus_v2_spend.h"
#include "nodus/nodus_ruleset_pins.h"
#include "nodus/nodus_types.h"       /* NODUS_W_BASE_TX_FEE */
#include "client/nodus_v2_name.h"
#include "client/nodus_v2_stake.h"
#include "client/nodus_v2_msig.h"
#include "client/nodus_v2_evm.h"
#include "witness/nodus_witness_runtime.h"

#include "dnac/dnac.h"
#include "dnac/env_wire.h"
#include "crypto/hash/qgp_sha3.h"
#include "crypto/sign/qgp_dilithium.h"
#include "crypto/utils/qgp_fingerprint.h"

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

#define FLOOR_FEE ((uint64_t)(DNAC_MIN_FEE_RAW > NODUS_W_BASE_TX_FEE \
                              ? DNAC_MIN_FEE_RAW : NODUS_W_BASE_TX_FEE))
#define TIP     1000u
#define EXPIRY  1090u
#define UTXO_REC_LEN 284u

/* ── fixtures ─────────────────────────────────────────────────────────── */

static uint8_t g_pk[QGP_DSA87_PUBLICKEYBYTES], g_sk[QGP_DSA87_SECRETKEYBYTES];
static uint8_t g_pk2[QGP_DSA87_PUBLICKEYBYTES], g_sk2[QGP_DSA87_SECRETKEYBYTES];
static uint8_t g_own_raw[64], g_own_hex[128], g_to[64];
static uint8_t g_chain[DNA_CHAIN_ID_LEN];

static nodus_v2_ruleset_id_t g_rs7, g_rs6;
static dna_meter_policy_t g_pol7, g_pol6;

static void put64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (56 - 8 * i));
}
static void hex_of(const uint8_t *raw, size_t n, uint8_t *out) {
    static const char hx[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[2 * i]     = (uint8_t)hx[raw[i] >> 4];
        out[2 * i + 1] = (uint8_t)hx[raw[i] & 15];
    }
}

static int setup(void) {
    uint8_t seed[32];
    memset(seed, 0x5A, sizeof(seed));
    if (qgp_dsa87_keypair_derand(g_pk, g_sk, seed) != 0) return -1;
    memset(seed, 0x6B, sizeof(seed));
    if (qgp_dsa87_keypair_derand(g_pk2, g_sk2, seed) != 0) return -1;
    if (qgp_sha3_512(g_pk, sizeof(g_pk), g_own_raw) != 0) return -1;
    hex_of(g_own_raw, 64, g_own_hex);
    memset(g_to, 0xC3, sizeof(g_to));
    memset(g_chain, 0x42, sizeof(g_chain));
    if (nodus_v2_ruleset_from_pins_gen(7, &g_rs7, &g_pol7) != NODUS_V2_SPEND_OK ||
        nodus_v2_ruleset_from_pins_gen(6, &g_rs6, &g_pol6) != NODUS_V2_SPEND_OK)
        return -1;
    return 0;
}

static int ctr_rand(void *ctx, uint8_t *buf, size_t len) {
    static uint8_t c;
    (void)ctx;
    for (size_t i = 0; i < len; i++) buf[i] = (uint8_t)(++c * 31u + 7u);
    return 0;
}

static nodus_v2_coin_t mk(uint8_t fill, uint64_t amount) {
    nodus_v2_coin_t c;
    memset(&c, 0, sizeof(c));
    memset(c.nul, fill, 64);
    c.amount = amount;
    return c;
}

/* the fills of a built envelope's inputs, ascending as on the wire */
typedef struct {
    int      n;
    uint8_t  fill[16];
    uint64_t fee;
} sel_t;

static void sel_from(sel_t *s, int n_in, const uint8_t (*nul)[64],
                     uint64_t fee) {
    memset(s, 0, sizeof(*s));
    s->n = n_in;
    for (int i = 0; i < n_in; i++) s->fill[i] = nul[i][0];
    s->fee = fee;
}

static int sel_is(const sel_t *s, int n, const uint8_t *want) {
    if (s->n != n) return 0;
    for (int i = 0; i < n; i++)
        if (s->fill[i] != want[i]) return 0;
    return 1;
}

/* ── the node's P_fee over a built envelope (N1) ───────────────────────── */

typedef struct {
    const nodus_v2_coin_t *coins;
    int                    n;
    const uint8_t         *owner_hex;      /* 128 hex of the coins' owner */
} rows_t;

static int rows_read(void *ud, const uint8_t nul[64], nodus_rt_read_res_t *out) {
    const rows_t *r = ud;
    memset(out, 0, sizeof(*out));
    for (int i = 0; i < r->n; i++)
        if (memcmp(r->coins[i].nul, nul, 64) == 0) {
            out->present = 1;
            out->value_len = UTXO_REC_LEN;
            memcpy(out->value, r->owner_hex, 128);
            put64(out->value + 128, r->coins[i].amount);
            if (r->coins[i].kind != 0) memset(out->value + 136, 0x99, 64);
            put64(out->value + 276, 0);                  /* unlock 0 */
            return 0;
        }
    return 0;                                            /* absent */
}

/* @return the node's answer: NODUS_RT_FEE_* or a negative fault */
static int node_pfee(const uint8_t *env, size_t len, const nodus_v2_coin_t *coins,
                     int n, const uint8_t owner_hex[128],
                     const nodus_rt_auth_verdict_t *verdict) {
    static dna_env_view_t view;
    nodus_rt_auth_verdict_t av[4];
    nodus_rt_fee_coin_t coin;
    rows_t rows = { coins, n, owner_hex };
    if (dna_env_decode(env, len, &view) != 0 || view.leg_count > 4) return -50;
    for (int i = 0; i < 4; i++) av[i] = *verdict;
    return nodus_rt_core_fee_coin(&view, av, TIP + 1, rows_read, &rows, &coin);
}

static void verdict_k1(nodus_rt_auth_verdict_t *v) {
    memset(v, 0, sizeof(*v));
    v->n_signers = 1;
    memcpy(v->signer_fp[0], g_own_raw, 64);
}

/* ── S: the spend planner + builder ───────────────────────────────────── */

/* plan + build a native spend of `amount` over `coins`; returns the first
 * refusal (plan or build) or 0, with the chosen inputs in *s. */
static int run_spend(const nodus_v2_ruleset_id_t *rs, nodus_v2_coin_t *coins,
                     int n, uint64_t amount, uint64_t gas, sel_t *s,
                     nodus_v2_spend_built_t *built) {
    nodus_v2_spend_plan_req_t preq;
    nodus_v2_spend_plan_t *plans = NULL;
    nodus_v2_spend_err_t pe;
    long count = 0;
    uint64_t fee = 0;
    memset(&preq, 0, sizeof(preq));
    memset(&pe, 0, sizeof(pe));
    memset(s, 0, sizeof(*s));
    preq.rs = rs;
    preq.order = NODUS_V2_SPEND_ORDER_LARGEST_FIRST;
    preq.is_native = 1;
    preq.amount = amount;
    preq.fee = FLOOR_FEE;
    preq.gas_price = gas;
    preq.count = 1;
    int rc = nodus_v2_spend_plan(&preq, coins, n, &plans, &count, &fee, &pe);
    if (rc != NODUS_V2_SPEND_OK || count != 1 || !plans) {
        free(plans);
        return rc != NODUS_V2_SPEND_OK ? rc : -999;
    }
    nodus_v2_spend_build_req_t b;
    memset(&b, 0, sizeof(b));
    b.rs = rs;
    b.chain32 = g_chain;
    b.tip = TIP;
    b.expiry_height = EXPIRY;
    b.pk = g_pk;
    b.sk = g_sk;
    b.to_fp = g_to;
    b.amount = amount;
    b.fee = fee;
    b.gas_price = gas;
    b.coins = coins;
    b.plan = &plans[0];
    b.rand = ctr_rand;
    b.shard_m = 1;
    memset(built, 0, sizeof(*built));
    rc = nodus_v2_spend_build(&b, built, &pe);
    free(plans);
    if (rc != NODUS_V2_SPEND_OK) return rc;
    sel_from(s, built->dec.n_in, (const uint8_t (*)[64])built->dec.in_nul,
             built->dec.fee);
    return 0;
}

static int test_spend_order(void) {
    nodus_v2_coin_t coins[3];
    nodus_v2_spend_built_t b;
    sel_t s;
    nodus_rt_auth_verdict_t v;
    verdict_k1(&v);

    /* S1 — the sub-fee coin sorts BEFORE the fee coin */
    coins[0] = mk(0x01, 5000); coins[1] = mk(0x20, 6000000000ULL);
    coins[2] = mk(0x30, 6000000000ULL);
    CHECK(run_spend(&g_rs7, coins, 3, 1000000000ULL, 0, &s, &b) == 0, "S1 build");
    {
        const uint8_t want[2] = { 0x20, 0x30 };
        CHECK(sel_is(&s, 2, want), "S1: gen 7, the sub-fee coin 0x01 is left out");
    }
    CHECK(node_pfee(b.env, b.env_len, coins, 3, g_own_hex, &v) ==
              NODUS_RT_FEE_HOLDS, "N1: the node's P_fee holds (S1)");
    nodus_v2_spend_built_free(&b);

    /* ... and AFTER it: still consolidated (no coin is left out for its
     * low value) */
    coins[0] = mk(0x70, 5000); coins[1] = mk(0x20, 6000000000ULL);
    coins[2] = mk(0x30, 6000000000ULL);
    CHECK(run_spend(&g_rs7, coins, 3, 1000000000ULL, 0, &s, &b) == 0, "S1b build");
    {
        const uint8_t want[3] = { 0x20, 0x30, 0x70 };
        CHECK(sel_is(&s, 3, want), "S1: gen 7, a sub-fee coin sorting after is kept");
    }
    CHECK(node_pfee(b.env, b.env_len, coins, 3, g_own_hex, &v) ==
              NODUS_RT_FEE_HOLDS, "N1: the node's P_fee holds (S1b)");
    nodus_v2_spend_built_free(&b);

    /* generation 6, the sub-fee coin first: selection unchanged */
    coins[0] = mk(0x01, 5000); coins[1] = mk(0x20, 6000000000ULL);
    coins[2] = mk(0x30, 6000000000ULL);
    CHECK(run_spend(&g_rs6, coins, 3, 1000000000ULL, 0, &s, &b) == 0, "S1c build");
    {
        const uint8_t want[3] = { 0x01, 0x20, 0x30 };
        CHECK(sel_is(&s, 3, want), "S1: gen 6 takes the sub-fee coin first, as today");
    }
    nodus_v2_spend_built_free(&b);
    OK();
    return 0;
}

static int test_spend_fee_increase(void) {
    enum { N_DUST = 5 };
    nodus_v2_coin_t one[1], coins[1 + N_DUST];
    nodus_v2_spend_built_t b;
    sel_t s;
    nodus_rt_auth_verdict_t v;
    verdict_k1(&v);
    const uint64_t gas = 121;

    /* the fee of the ONE-input shape */
    one[0] = mk(0x20, 6000000000ULL);
    CHECK(run_spend(&g_rs7, one, 1, 1, gas, &s, &b) == 0, "S2 one-input build");
    const uint64_t f1 = s.fee;
    nodus_v2_spend_built_free(&b);
    CHECK(f1 >= FLOOR_FEE, "S2: the one-input fee is at least the floor");

    /* a first coin worth exactly that fee + 2, then five big coins that the
     * consolidation sweeps in: the swept shape's fee exceeds the first coin */
    coins[0] = mk(0x20, f1 + 2);
    for (int i = 0; i < N_DUST; i++) coins[1 + i] = mk((uint8_t)(0x31 + i), 1000000000ULL);
    CHECK(run_spend(&g_rs7, coins, 1 + N_DUST, 1, gas, &s, &b) == 0, "S2 build");
    CHECK(s.fee > f1 + 2, "S2 premise: the swept shape's fee exceeds the first coin");
    for (int i = 0; i < s.n; i++)
        CHECK(s.fill[i] != 0x20, "S2: the coin that no longer covers the fee is left out");
    CHECK(s.n >= 1 && s.fill[0] == 0x31, "S2: the first input is the smallest fee-capable coin");
    CHECK(node_pfee(b.env, b.env_len, coins, 1 + N_DUST, g_own_hex, &v) ==
              NODUS_RT_FEE_HOLDS, "N1: the node's P_fee holds at the FINAL fee (S2)");
    nodus_v2_spend_built_free(&b);
    OK();
    return 0;
}

static int test_spend_cover_and_refusal(void) {
    nodus_v2_coin_t coins[3];
    nodus_v2_spend_built_t b;
    sel_t s;
    nodus_rt_auth_verdict_t v;
    verdict_k1(&v);

    /* S3 — largest-first covering pick takes A, then S (the larger of the
     * rest); S sorts first and is below the fee. need = 3 000 100. */
    coins[0] = mk(0x20, 3000000ULL);
    coins[1] = mk(0x01, FLOOR_FEE - 100);
    coins[2] = mk(0x60, 800000ULL);
    CHECK(run_spend(&g_rs7, coins, 3, 3000000ULL + 100 - FLOOR_FEE, 0, &s, &b) == 0,
          "S3 build");
    {
        const uint8_t want[2] = { 0x20, 0x60 };
        CHECK(sel_is(&s, 2, want), "S3: the pick is made again — S left out, T covers");
    }
    CHECK(node_pfee(b.env, b.env_len, coins, 3, g_own_hex, &v) ==
              NODUS_RT_FEE_HOLDS, "N1: the node's P_fee holds (S3)");
    nodus_v2_spend_built_free(&b);

    /* the amount needs S: refused with the DISTINCT code */
    coins[0] = mk(0x20, 3000000ULL);
    coins[1] = mk(0x01, FLOOR_FEE - 100);
    memset(&s, 0, sizeof(s));
    CHECK(run_spend(&g_rs7, coins, 2, 3000000ULL + 100 - FLOOR_FEE, 0, &s, &b) ==
              NODUS_V2_SPEND_ERR_SUB_FEE_FIRST,
          "S3: a send that needs the first-sorting sub-fee coin is SUB_FEE_FIRST");
    /* the same wallet at generation 6 pays */
    CHECK(run_spend(&g_rs6, coins, 2, 3000000ULL + 100 - FLOOR_FEE, 0, &s, &b) == 0,
          "S3: generation 6 builds it");
    nodus_v2_spend_built_free(&b);

    /* a coin that is really short stays "insufficient" */
    coins[0] = mk(0x20, 3000000ULL);
    CHECK(run_spend(&g_rs7, coins, 1, 9000000ULL, 0, &s, &b) ==
              NODUS_V2_SPEND_ERR_INSUFFICIENT, "S3: a short balance is still INSUFFICIENT");
    OK();
    return 0;
}

static int test_spend_dust_and_only_sub_fee(void) {
    nodus_v2_coin_t coins[3];
    nodus_v2_spend_built_t b;
    sel_t s;
    nodus_rt_auth_verdict_t v;
    verdict_k1(&v);

    /* S4 — dust with the lowest nullifier */
    coins[0] = mk(0x00, 1);
    coins[1] = mk(0x20, 6000000000ULL);
    CHECK(run_spend(&g_rs7, coins, 2, 1000000000ULL, 0, &s, &b) == 0, "S4 build");
    {
        const uint8_t want[1] = { 0x20 };
        CHECK(sel_is(&s, 1, want), "S4: gen 7 leaves the lowest-nullifier dust out");
    }
    CHECK(node_pfee(b.env, b.env_len, coins, 2, g_own_hex, &v) ==
              NODUS_RT_FEE_HOLDS, "N1: the node's P_fee holds (S4)");
    nodus_v2_spend_built_free(&b);
    CHECK(run_spend(&g_rs6, coins, 2, 1000000000ULL, 0, &s, &b) == 0, "S4 gen 6");
    {
        const uint8_t want[2] = { 0x00, 0x20 };
        CHECK(sel_is(&s, 2, want), "S4: gen 6 sweeps the dust in, as today");
    }
    nodus_v2_spend_built_free(&b);

    /* S5 — every coin below the fee, the sum covers the amount */
    coins[0] = mk(0x01, 600000); coins[1] = mk(0x02, 600000);
    coins[2] = mk(0x03, 600000);
    CHECK(run_spend(&g_rs7, coins, 3, 1000, 0, &s, &b) ==
              NODUS_V2_SPEND_ERR_ONLY_SUB_FEE,
          "S5: gen 7, an all-sub-fee wallet gets ONLY_SUB_FEE");
    CHECK(run_spend(&g_rs7, coins, 3, 5000000ULL, 0, &s, &b) ==
              NODUS_V2_SPEND_ERR_INSUFFICIENT,
          "S5: a short balance of sub-fee coins is INSUFFICIENT");
    CHECK(run_spend(&g_rs6, coins, 3, 1000, 0, &s, &b) == 0,
          "S5: generation 6 builds the same wallet's send");
    nodus_v2_spend_built_free(&b);
    OK();
    return 0;
}

/* ── M1: the name builder ──────────────────────────────────────────────── */

static nodus_v2_name_coin_t nc(uint8_t fill, uint64_t amount) {
    nodus_v2_name_coin_t c;
    memset(&c, 0, sizeof(c));
    memset(c.nul, fill, 64);
    c.amount = amount;
    return c;
}

static int name_run(const nodus_v2_ruleset_id_t *rs, nodus_v2_name_coin_t *nc_,
                    int n, sel_t *s, nodus_v2_name_built_t *b) {
    nodus_v2_name_req_t r;
    nodus_v2_name_err_t e;
    memset(&r, 0, sizeof(r));
    memset(&e, 0, sizeof(e));
    memset(b, 0, sizeof(*b));
    r.rs = rs;
    r.chain32 = g_chain;
    r.tip = TIP;
    r.expiry_height = EXPIRY;
    r.pk = g_pk;
    r.sk = g_sk;
    r.name = "testname";
    r.price = 2000100ULL;
    r.coins = nc_;
    r.n_coins = n;
    r.rand = ctr_rand;
    int rc = nodus_v2_name_build(&r, b, &e);
    if (rc == NODUS_V2_SPEND_OK)
        sel_from(s, b->dec.n_in, (const uint8_t (*)[64])b->dec.in_nul, b->fee);
    return rc;
}

static int test_name(void) {
    nodus_v2_name_coin_t nc3[3];
    nodus_v2_coin_t as_coins[3];
    nodus_v2_name_built_t b;
    sel_t s;
    nodus_rt_auth_verdict_t v;
    verdict_k1(&v);

    nc3[0] = nc(0x20, 3000000ULL);
    nc3[1] = nc(0x01, FLOOR_FEE - 100);
    nc3[2] = nc(0x60, 800000ULL);
    for (int i = 0; i < 3; i++) {
        memcpy(as_coins[i].nul, nc3[i].nul, 64);
        as_coins[i].amount = nc3[i].amount;
        as_coins[i].kind = 0;
        as_coins[i].used = 0;
    }
    CHECK(name_run(&g_rs7, nc3, 3, &s, &b) == NODUS_V2_SPEND_OK, "M1 gen 7 build");
    {
        const uint8_t want[2] = { 0x20, 0x60 };
        CHECK(sel_is(&s, 2, want), "M1: gen 7 — the forced fee coin and the next coin, S left out");
    }
    CHECK(node_pfee(b.env, b.env_len, as_coins, 3, g_own_hex, &v) ==
              NODUS_RT_FEE_HOLDS, "N1: the node's P_fee holds for the NAME_REGISTER leg");
    nodus_v2_name_built_free(&b);
    CHECK(name_run(&g_rs6, nc3, 3, &s, &b) == NODUS_V2_SPEND_OK, "M1 gen 6 build");
    {
        const uint8_t want[2] = { 0x01, 0x20 };
        CHECK(sel_is(&s, 2, want), "M1: gen 6 takes the sub-fee coin (largest first, A then S), as today");
    }
    nodus_v2_name_built_free(&b);

    /* every coin below the fee */
    nc3[0] = nc(0x01, 600000); nc3[1] = nc(0x02, 600000); nc3[2] = nc(0x03, 600000);
    memset(&s, 0, sizeof(s));
    {
        nodus_v2_name_req_t r;
        nodus_v2_name_err_t e;
        memset(&r, 0, sizeof(r));
        memset(&e, 0, sizeof(e));
        memset(&b, 0, sizeof(b));
        r.rs = &g_rs7; r.chain32 = g_chain; r.tip = TIP; r.expiry_height = EXPIRY;
        r.pk = g_pk; r.sk = g_sk; r.name = "testname"; r.price = 1000;
        r.coins = nc3; r.n_coins = 3; r.rand = ctr_rand;
        CHECK(nodus_v2_name_build(&r, &b, &e) == NODUS_V2_SPEND_ERR_ONLY_SUB_FEE,
              "M1: an all-sub-fee wallet gets ONLY_SUB_FEE");
    }
    OK();
    return 0;
}

/* ── K1: the stake builder ─────────────────────────────────────────────── */

static int stake_run(const nodus_v2_ruleset_id_t *rs7_or_6, int gen7,
                     nodus_v2_stake_coin_t *coins, int n, uint64_t amount,
                     sel_t *s, nodus_v2_stake_built_t *b) {
    nodus_v2_stake_ruleset_t sr;
    nodus_v2_stake_req_t r;
    nodus_v2_stake_err_t e;
    (void)rs7_or_6;
    if (nodus_v2_stake_ruleset_from_pins_gen(gen7 ? 7 : 6, &sr) != NODUS_V2_SPEND_OK)
        return -998;
    memset(&r, 0, sizeof(r));
    memset(&e, 0, sizeof(e));
    memset(b, 0, sizeof(*b));
    r.rs = &sr;
    r.op = NODUS_V2_STAKE_OP_DELEGATE;
    r.chain32 = g_chain;
    r.tip = TIP;
    r.expiry_height = EXPIRY;
    r.pk = g_pk;
    r.sk = g_sk;
    r.validator_pk = g_pk2;
    r.amount = amount;
    r.coins = coins;
    r.n_coins = n;
    r.rand = ctr_rand;
    int rc = nodus_v2_stake_build(&r, b, &e);
    if (rc == NODUS_V2_SPEND_OK)
        sel_from(s, b->dec.n_in, (const uint8_t (*)[64])b->dec.in_nul, b->dec.fee);
    return rc;
}

static nodus_v2_stake_coin_t sc(uint8_t fill, uint64_t amount) {
    nodus_v2_stake_coin_t c;
    memset(&c, 0, sizeof(c));
    memset(c.nul, fill, 64);
    c.amount = amount;
    return c;
}

static int test_stake(void) {
    nodus_v2_stake_coin_t coins[3];
    nodus_v2_stake_built_t b;
    sel_t s;

    coins[0] = sc(0x01, 5000);
    coins[1] = sc(0x20, 7000000ULL);        /* change 1 000 000 > 0 */
    coins[2] = sc(0x30, 6000000ULL);
    CHECK(stake_run(NULL, 1, coins, 3, 5000000ULL, &s, &b) == NODUS_V2_SPEND_OK,
          "K1 gen 7 build");
    {
        const uint8_t want[1] = { 0x20 };
        CHECK(sel_is(&s, 1, want), "K1: gen 7 skips the leading sub-fee coin");
    }
    /* Z-22 on the decode path: the change id of a generation-7 envelope is
     * the chain-bound one — with the chain id; without it the decode refuses
     * instead of returning the legacy id of a coin that does not exist */
    {
        nodus_v2_stake_decoded_t *d = calloc(1, sizeof(*d));
        CHECK(d != NULL && b.dec.n_out == 1, "K1: a change output exists");
        CHECK(nodus_v2_stake_decode_ex(b.env, b.env_len, g_chain, d) ==
                  NODUS_V2_SPEND_OK &&
              memcmp(d->change_id, b.dec.change_id, 64) == 0,
              "K1: decode_ex with the chain id returns the built (chain-bound) id");
        CHECK(nodus_v2_stake_decode(b.env, b.env_len, d) ==
                  NODUS_V2_SPEND_ERR_ARG,
              "K1: decode without the chain id refuses a generation-7 change");
        free(d);
    }
    {
        nodus_v2_coin_t m[1];
        int idx[1] = { 0 };
        m[0] = mk(s.fill[0], 6000000ULL);
        CHECK(nodus_v2_fee_coin_holds(m, idx, 1, s.fee), "K1: the first input covers the fee");
    }
    nodus_v2_stake_built_free(&b);
    CHECK(stake_run(NULL, 0, coins, 3, 5000000ULL, &s, &b) == NODUS_V2_SPEND_OK,
          "K1 gen 6 build");
    {
        const uint8_t want[2] = { 0x01, 0x20 };
        CHECK(sel_is(&s, 2, want), "K1: gen 6 takes the sub-fee coin first, as today");
    }
    nodus_v2_stake_built_free(&b);

    coins[0] = sc(0x01, 600000); coins[1] = sc(0x02, 600000); coins[2] = sc(0x03, 600000);
    CHECK(stake_run(NULL, 1, coins, 3, 1000ULL, &s, &b) ==
              NODUS_V2_SPEND_ERR_ONLY_SUB_FEE, "K1: an all-sub-fee wallet gets ONLY_SUB_FEE");
    OK();
    return 0;
}

/* ── E1: the EVM builder ───────────────────────────────────────────────── */

static int evm_run(int gen7, nodus_v2_coin_t *coins, int n, uint64_t deposit,
                   sel_t *s, nodus_v2_evm_built_t *b) {
    /* the EVM domain's runtime exists only in the EVM generation's slice
     * (later generations carry no EVM slot: EVM v1 unchanged, runtime.c
     * GEN_SLICES), so it is looked up there */
    const nodus_domain_runtime_t *evm =
        nodus_runtime_for_generation(NODUS_RT_GEN_EVM, DNA_DOMAIN_EVM);
    nodus_v2_evm_req_t r;
    nodus_v2_evm_err_t e;
    if (!evm) return -997;
    memset(&r, 0, sizeof(r));
    memset(&e, 0, sizeof(e));
    memset(b, 0, sizeof(*b));
    r.rs = gen7 ? &g_rs7 : &g_rs6;
    r.evm_ruleset_version = evm->ruleset_version;
    r.evm_ruleset_hash = evm->ruleset_hash;
    r.chain32 = g_chain;
    r.tip = TIP;
    r.expiry_height = EXPIRY;
    r.pk = g_pk;
    r.sk = g_sk;
    r.call.op = DNA_EVM_OP_DEPOSIT;
    r.call.amount_raw = deposit;
    r.coins = coins;
    r.n_coins = n;
    r.rand = ctr_rand;
    int rc = nodus_v2_evm_build(&r, b, &e);
    if (rc == NODUS_V2_SPEND_OK)
        sel_from(s, b->n_in, (const uint8_t (*)[64])b->in_nul, b->fee);
    return rc;
}

static int test_evm(void) {
    nodus_v2_coin_t coins[3];
    nodus_v2_evm_built_t b;
    sel_t s;

    coins[0] = mk(0x01, 5000);
    coins[1] = mk(0x20, 6000000ULL);
    coins[2] = mk(0x30, 6000000ULL);
    CHECK(evm_run(1, coins, 3, 5000000ULL, &s, &b) == NODUS_V2_SPEND_OK, "E1 gen 7 build");
    {
        const uint8_t want[1] = { 0x20 };
        CHECK(sel_is(&s, 1, want), "E1: gen 7 skips the leading sub-fee coin");
    }
    {
        nodus_v2_coin_t m[1];
        int idx[1] = { 0 };
        m[0] = mk(s.fill[0], 6000000ULL);
        CHECK(nodus_v2_fee_coin_holds(m, idx, 1, s.fee), "E1: the first input covers the fee");
    }
    nodus_v2_evm_built_free(&b);
    CHECK(evm_run(0, coins, 3, 5000000ULL, &s, &b) == NODUS_V2_SPEND_OK, "E1 gen 6 build");
    {
        const uint8_t want[2] = { 0x01, 0x20 };
        CHECK(sel_is(&s, 2, want), "E1: gen 6 takes the sub-fee coin first, as today");
    }
    nodus_v2_evm_built_free(&b);

    coins[0] = mk(0x01, 600000); coins[1] = mk(0x02, 600000); coins[2] = mk(0x03, 600000);
    CHECK(evm_run(1, coins, 3, 1000ULL, &s, &b) == NODUS_V2_SPEND_ERR_ONLY_SUB_FEE,
          "E1: an all-sub-fee wallet gets ONLY_SUB_FEE");
    OK();
    return 0;
}

/* ── V1: the vault (msig) builder ──────────────────────────────────────── */

static int test_vault(void) {
    uint8_t keys[2 * QGP_DSA87_PUBLICKEYBYTES];
    uint8_t desc[DNA_MSIG_MAX_DESC_LEN], addr[64];
    size_t dlen = 0;
    nodus_v2_msig_build_req_t r;
    nodus_v2_msig_built_t b;
    nodus_v2_spend_err_t e;
    nodus_v2_coin_t coins[2];
    nodus_rt_auth_verdict_t v;

    memcpy(keys, g_pk, QGP_DSA87_PUBLICKEYBYTES);
    memcpy(keys + QGP_DSA87_PUBLICKEYBYTES, g_pk2, QGP_DSA87_PUBLICKEYBYTES);
    CHECK(nodus_v2_msig_desc_from_keys(2, 2, keys, desc, sizeof(desc), &dlen,
                                       addr) == NODUS_V2_SPEND_OK, "V1 descriptor");
    uint8_t addr_hex[128];
    hex_of(addr, 64, addr_hex);

    memset(&r, 0, sizeof(r));
    r.rs = &g_rs7;
    r.chain32 = g_chain;
    r.tip = TIP;
    r.expiry_height = EXPIRY;
    r.desc = desc;
    r.desc_len = dlen;
    r.coins = coins;
    r.n_coins = 2;
    r.to_fp = g_to;
    r.amount = 1000;
    r.rand = ctr_rand;

    /* the first coin by nullifier is below the fee: it is left out of THIS
     * payment (the coin that sorts before the first fee-capable one), the
     * rest pays; the node holds over the envelope */
    coins[0] = mk(0x01, 5000);
    coins[1] = mk(0x20, 6000000ULL);
    memset(&b, 0, sizeof(b));
    memset(&v, 0, sizeof(v));
    v.n_signers = 2;
    memset(v.signer_fp[0], 0xE1, 64);
    memset(v.signer_fp[1], 0xE2, 64);
    v.n_msig = 1;
    memcpy(v.msig_addr[0], addr, 64);
    v.msig_satisfied[0] = 1;
    v.msig_signers_in_desc = 1u;
    CHECK(nodus_v2_msig_build(&r, &b, &e) == NODUS_V2_SPEND_OK,
          "V1: gen 7, the leading sub-fee vault coin is left out and the "
          "payment builds");
    CHECK(b.n_in == 1, "V1: only the fee-capable coin is spent");
    CHECK(node_pfee(b.env, b.env_len, coins, 2, addr_hex, &v) == NODUS_RT_FEE_HOLDS,
          "N1: the node's P_fee holds for the vault SPEND without the left-out coin");
    nodus_v2_msig_built_free(&b);
    /* the same coins at generation 6: both spent, as before */
    r.rs = &g_rs6;
    CHECK(nodus_v2_msig_build(&r, &b, &e) == NODUS_V2_SPEND_OK && b.n_in == 2,
          "V1: gen 6 builds the same set, both coins");
    nodus_v2_msig_built_free(&b);
    r.rs = &g_rs7;

    /* C-2 option (a): fee 1 000 000; nul20 3 000 000, nul01 999 900, nul60
     * 800 000; pay 2 000 100 -> {nul20, nul60} */
    {
        nodus_v2_coin_t c3[3];
        c3[0] = mk(0x20, 3000000ULL);
        c3[1] = mk(0x01, 999900ULL);
        c3[2] = mk(0x60, 800000ULL);
        r.coins = c3;
        r.n_coins = 3;
        r.amount = 2000100ULL;
        memset(&b, 0, sizeof(b));
        CHECK(nodus_v2_msig_build(&r, &b, &e) == NODUS_V2_SPEND_OK && b.n_in == 2,
              "V1: the verifier's example builds with two coins");
        {
            static dna_env_view_t vw;
            nodus_v2_msig_export_t x;
            nodus_v2_msig_leg_t lg;
            memset(&x, 0, sizeof(x));
            x.env = b.env;
            x.env_len = b.env_len;
            x.signers = b.signers;
            CHECK(nodus_v2_msig_leg_open(&x, &vw, &lg) == NODUS_V2_SPEND_OK,
                  "V1 leg");
            const uint8_t *cl = vw.buf + vw.call_off[0];
            CHECK(cl[0] == 2 && cl[1] == 0x20 && cl[1 + 64] == 0x60,
                  "V1: the inputs are nul20 and nul60, nul01 is left out");
        }
        CHECK(node_pfee(b.env, b.env_len, c3, 3, addr_hex, &v) == NODUS_RT_FEE_HOLDS,
              "N1: the node's P_fee holds (alternative selection)");
        nodus_v2_msig_built_free(&b);
        /* the amount needs the leading sub-fee coin: the distinct refusal */
        r.n_coins = 2;
        r.amount = 2900000ULL;                 /* needs nul20 + nul01: 3 900 000 */
        c3[0] = mk(0x20, 3000000ULL);
        c3[1] = mk(0x01, 999900ULL);
        CHECK(nodus_v2_msig_build(&r, &b, &e) == NODUS_V2_SPEND_ERR_SUB_FEE_FIRST,
              "V1: needing the first-sorting sub-fee coin is SUB_FEE_FIRST");
        /* no coin can pay the fee: FEE_COIN */
        c3[0] = mk(0x20, 500000ULL);
        c3[1] = mk(0x01, 400000ULL);
        r.amount = 1000;
        CHECK(nodus_v2_msig_build(&r, &b, &e) == NODUS_V2_SPEND_ERR_FEE_COIN,
              "V1: no coin able to pay the fee is FEE_COIN");
        r.coins = coins;
        r.n_coins = 2;
        r.amount = 1000;
    }

    /* the sub-fee coin sorting after the fee coin: built, node holds */
    coins[0] = mk(0x20, 6000000ULL);
    coins[1] = mk(0x70, 5000);
    memset(&b, 0, sizeof(b));
    CHECK(nodus_v2_msig_build(&r, &b, &e) == NODUS_V2_SPEND_OK, "V1: gen 7 build");
    memset(&v, 0, sizeof(v));
    v.n_signers = 2;
    memset(v.signer_fp[0], 0xE1, 64);
    memset(v.signer_fp[1], 0xE2, 64);
    v.n_msig = 1;
    memcpy(v.msig_addr[0], addr, 64);
    v.msig_satisfied[0] = 1;
    v.msig_signers_in_desc = 1u;
    CHECK(node_pfee(b.env, b.env_len, coins, 2, addr_hex, &v) == NODUS_RT_FEE_HOLDS,
          "N1: the node's P_fee holds for the vault SPEND");
    nodus_v2_msig_built_free(&b);
    OK();
    return 0;
}

/* ── P1: the client mirror against the node's predicate ────────────────── */

static int test_mirror(void) {
    nodus_v2_coin_t c[3];
    int all[3] = { 0, 1, 2 };
    int tok_first[3] = { 1, 0, 2 };
    (void)tok_first;

    c[0] = mk(0x30, 100); c[1] = mk(0x10, 5000); c[2] = mk(0x20, 9000);
    /* the first native by nullifier is 0x10 (5000) */
    CHECK(nodus_v2_fee_coin_holds(c, all, 3, 5000) == 1, "P1: amount == fee holds");
    CHECK(nodus_v2_fee_coin_holds(c, all, 3, 5001) == 0, "P1: amount < fee does not");
    CHECK(nodus_v2_fee_coin_holds(c, all, 3, 0) == 1, "P1: fee 0 holds");
    c[1].kind = 1;                     /* a token input is skipped */
    CHECK(nodus_v2_fee_coin_holds(c, all, 3, 9000) == 1, "P1: a token input is skipped (0x20 is first)");
    c[0].kind = 1; c[2].kind = 1;
    CHECK(nodus_v2_fee_coin_holds(c, all, 3, 1) == 0, "P1: no native input does not hold");

    /* the same table through the node's predicate, SPEND legs */
    {
        nodus_v2_coin_t cc[2];
        nodus_v2_spend_built_t b;
        sel_t s;
        nodus_rt_auth_verdict_t v;
        verdict_k1(&v);
        cc[0] = mk(0x20, 6000000000ULL);
        cc[1] = mk(0x30, 6000000000ULL);
        CHECK(run_spend(&g_rs7, cc, 2, 1000000ULL, 0, &s, &b) == 0, "P1 build");
        {
            /* amount == fee: shrink the node's row to exactly the fee */
            nodus_v2_coin_t exact[2];
            exact[0] = mk(0x20, s.fee);
            exact[1] = mk(0x30, 6000000000ULL);
            CHECK(node_pfee(b.env, b.env_len, exact, 2, g_own_hex, &v) ==
                      NODUS_RT_FEE_HOLDS, "P1: the node holds at amount == fee");
            exact[0].amount = s.fee - 1;
            CHECK(node_pfee(b.env, b.env_len, exact, 2, g_own_hex, &v) ==
                      NODUS_RT_FEE_NO, "P1: the node refuses at amount < fee");
        }
        nodus_v2_spend_built_free(&b);
    }
    OK();
    return 0;
}

/* ── P1b: the node's predicate over the SAME table the mirror is checked on ── */

/* One CORE SPEND leg over `n` inputs (fills ascending, kinds / amounts as
 * the reader serves them), the envelope's fee `fee`: the node's answer. */
static int table_node(const uint8_t *fills, const uint8_t *kinds,
                      const uint64_t *amts, int n, uint64_t fee) {
    static uint8_t call[2 + 8 * 64 + 232], auth[1 + NODUS_RT_AUTH_SIGNER_LEN];
    static uint8_t bytes[32768];
    nodus_v2_coin_t rows[8];
    nodus_rt_auth_verdict_t v;
    dna_env_leg_in_t leg;
    dna_env_in_t in;
    size_t off = 0, len = 0;
    call[off++] = (uint8_t)n;
    for (int i = 0; i < n; i++) {
        memset(call + off, fills[i], 64);
        off += 64;
        rows[i] = mk(fills[i], amts[i]);
        rows[i].kind = kinds[i];
    }
    call[off++] = 1;
    memcpy(call + off, g_own_hex, 128);
    put64(call + off + 128, 1000);
    memset(call + off + 136, 0, 64);
    memset(call + off + 200, 0x07, 32);
    off += 232;
    memset(auth, 0, sizeof(auth));
    memset(&leg, 0, sizeof(leg));
    leg.hdr.domain_id = DNA_DOMAIN_CORE;
    leg.hdr.runtime_op = DNA_CORERULE_SPEND;
    leg.hdr.ruleset_version = g_rs7.core_ruleset_version;
    leg.hdr.access_mode = DNA_ENV_ACCESS_INVOKE;
    leg.hdr.auth_kind = NODUS_RT_AUTHKIND_DSA87_MULTI_V1;
    leg.hdr.call_len = (uint32_t)off;
    leg.hdr.auth_len = (uint32_t)sizeof(auth);
    leg.hdr.res_max_effects = 40;
    leg.hdr.res_max_effect_bytes = 16384;
    leg.call_data = call;
    leg.auth_data = auth;
    memset(&in, 0, sizeof(in));
    in.fee_amount = fee;
    in.res_max_total_units = 400000;
    in.leg_count = 1;
    in.legs = &leg;
    if (dna_env_encode(&in, bytes, sizeof(bytes), &len) != 0) return -60;
    verdict_k1(&v);
    return node_pfee(bytes, len, rows, n, g_own_hex, &v);
}

static int test_mirror_table(void) {
    /* {fills, kinds (0 native, 1 token), amounts, fee, node answer} */
    static const struct {
        uint8_t f[2], k[2];
        uint64_t a[2], fee;
        int node, client;
    } T[] = {
        { {0x10, 0x20}, {0, 0}, {5000, 9000}, 5000, NODUS_RT_FEE_HOLDS, 1 },
        { {0x10, 0x20}, {0, 0}, {5000, 9000}, 5001, NODUS_RT_FEE_NO, 0 },
        { {0x10, 0x20}, {0, 0}, {5000, 9000}, 0, NODUS_RT_FEE_NONE, 1 },
        { {0x10, 0x20}, {1, 0}, {5000, 9000}, 9000, NODUS_RT_FEE_HOLDS, 1 },
        { {0x10, 0x20}, {1, 1}, {5000, 9000}, 1, NODUS_RT_FEE_NO, 0 },
    };
    for (size_t t = 0; t < sizeof(T) / sizeof(T[0]); t++) {
        nodus_v2_coin_t c[2];
        int idx[2] = { 0, 1 };
        for (int i = 0; i < 2; i++) {
            c[i] = mk(T[t].f[i], T[t].a[i]);
            c[i].kind = T[t].k[i];
        }
        CHECK(table_node(T[t].f, T[t].k, T[t].a, 2, T[t].fee) == T[t].node,
              "P1b: the node's answer over the table row");
        CHECK(nodus_v2_fee_coin_holds(c, idx, 2, T[t].fee) == T[t].client,
              "P1b: the client mirror agrees on the same row");
    }
    OK();
    return 0;
}

/* ── the shared pick (token-create's and the name builder's) ──────────── */

static int test_shared_pick(void) {
    nodus_v2_coin_t c[3];
    nodus_v2_spend_plan_t p;
    uint64_t sum = 0;

    c[0] = mk(0x20, 3000000ULL);
    c[1] = mk(0x01, FLOOR_FEE - 100);
    c[2] = mk(0x60, 800000ULL);
    CHECK(nodus_v2_spend_sort_coins(c, 3, NODUS_V2_SPEND_ORDER_LARGEST_FIRST) == 0,
          "sort");
    memset(&p, 0, sizeof(p));
    CHECK(nodus_v2_spend_pick_native_fee(c, 3, 3000100ULL, FLOOR_FEE, 1, &p,
                                         &sum) == 0 && p.n_in == 2 &&
          sum == 3800000ULL, "pick: gen 7 forces the fee coin and the next coin");
    {
        int has20 = 0, has60 = 0, has01 = 0;
        for (int j = 0; j < p.n_in; j++) {
            has20 |= c[p.idx[j]].nul[0] == 0x20;
            has60 |= c[p.idx[j]].nul[0] == 0x60;
            has01 |= c[p.idx[j]].nul[0] == 0x01;
        }
        CHECK(has20 && has60 && !has01, "pick: {nul20, nul60}, nul01 left out");
    }
    memset(&p, 0, sizeof(p));
    CHECK(nodus_v2_spend_pick_native_fee(c, 3, 3000100ULL, FLOOR_FEE, 0, &p,
                                         &sum) == 0 && p.n_in == 2 &&
          sum == 3999900ULL, "pick: gen 6 is the earlier pick (A then S)");
    memset(&p, 0, sizeof(p));
    CHECK(nodus_v2_spend_pick_native_fee(c, 2, 3900000ULL, FLOOR_FEE, 1, &p,
                                         &sum) == NODUS_V2_PICK_SUB_FEE_FIRST,
          "pick: the need includes the first-sorting sub-fee coin -> SUB_FEE_FIRST");
    c[0] = mk(0x01, 600000); c[1] = mk(0x02, 600000); c[2] = mk(0x03, 600000);
    memset(&p, 0, sizeof(p));
    CHECK(nodus_v2_spend_pick_native_fee(c, 3, 1001000ULL, FLOOR_FEE, 1, &p,
                                         &sum) == NODUS_V2_PICK_ONLY_SUB_FEE,
          "pick: every coin below the fee -> ONLY_SUB_FEE");
    OK();
    return 0;
}

/* ── a token spend and amount_all ─────────────────────────────────────── */

static int test_token_and_all(void) {
    nodus_v2_coin_t coins[3];
    nodus_v2_spend_plan_req_t preq;
    nodus_v2_spend_plan_t *plans = NULL;
    nodus_v2_spend_err_t e;
    nodus_v2_spend_built_t b;
    nodus_rt_auth_verdict_t v;
    long count = 0;
    uint64_t fee = 0;
    uint8_t tok[64];
    sel_t s;
    verdict_k1(&v);
    memset(tok, 0x77, sizeof(tok));

    /* token spend: the token coin sorts FIRST (skipped by P_fee), the native
     * sub-fee coin sorts before the fee coin */
    coins[0] = mk(0x00, 100); coins[0].kind = 1;
    coins[1] = mk(0x01, 5000);
    coins[2] = mk(0x20, 6000000000ULL);
    memset(&preq, 0, sizeof(preq));
    memset(&e, 0, sizeof(e));
    preq.rs = &g_rs7;
    preq.order = NODUS_V2_SPEND_ORDER_LARGEST_FIRST;
    preq.is_native = 0;
    preq.amount = 50;
    preq.fee = FLOOR_FEE;
    preq.count = 1;
    CHECK(nodus_v2_spend_plan(&preq, coins, 3, &plans, &count, &fee, &e) ==
              NODUS_V2_SPEND_OK && count == 1, "token plan");
    {
        nodus_v2_spend_build_req_t br;
        memset(&br, 0, sizeof(br));
        br.rs = &g_rs7; br.chain32 = g_chain; br.tip = TIP; br.expiry_height = EXPIRY;
        br.pk = g_pk; br.sk = g_sk; br.to_fp = g_to; br.token = tok; br.amount = 50;
        br.fee = fee; br.coins = coins; br.plan = &plans[0];
        br.rand = ctr_rand; br.shard_m = 1;
        memset(&b, 0, sizeof(b));
        CHECK(nodus_v2_spend_build(&br, &b, &e) == NODUS_V2_SPEND_OK, "token build");
    }
    free(plans);
    sel_from(&s, b.dec.n_in, (const uint8_t (*)[64])b.dec.in_nul, b.dec.fee);
    {
        const uint8_t want[2] = { 0x00, 0x20 };
        CHECK(sel_is(&s, 2, want), "token spend: the token coin and the fee coin; the native sub-fee coin left out");
    }
    CHECK(node_pfee(b.env, b.env_len, coins, 3, g_own_hex, &v) == NODUS_RT_FEE_HOLDS,
          "N1: the node's P_fee holds (token spend, token coin first is skipped)");
    nodus_v2_spend_built_free(&b);

    /* amount_all */
    coins[0] = mk(0x01, 5000);
    coins[1] = mk(0x20, 6000000000ULL);
    memset(&preq, 0, sizeof(preq));
    preq.rs = &g_rs7;
    preq.order = NODUS_V2_SPEND_ORDER_LARGEST_FIRST;
    preq.is_native = 1;
    preq.amount_all = 1;
    preq.fee = FLOOR_FEE;
    preq.count = 1;
    CHECK(nodus_v2_spend_plan(&preq, coins, 2, &plans, &count, &fee, &e) ==
              NODUS_V2_SPEND_OK && count == 1, "amount_all plan");
    {
        nodus_v2_spend_build_req_t br;
        memset(&br, 0, sizeof(br));
        br.rs = &g_rs7; br.chain32 = g_chain; br.tip = TIP; br.expiry_height = EXPIRY;
        br.pk = g_pk; br.sk = g_sk; br.to_fp = g_to; br.amount_all = 1;
        br.fee = fee; br.coins = coins; br.plan = &plans[0];
        br.rand = ctr_rand; br.shard_m = 1;
        memset(&b, 0, sizeof(b));
        CHECK(nodus_v2_spend_build(&br, &b, &e) == NODUS_V2_SPEND_OK, "amount_all build");
    }
    free(plans);
    sel_from(&s, b.dec.n_in, (const uint8_t (*)[64])b.dec.in_nul, b.dec.fee);
    {
        const uint8_t want[1] = { 0x20 };
        CHECK(sel_is(&s, 1, want), "amount_all: the sub-fee coin that sorts first is left out");
    }
    CHECK(node_pfee(b.env, b.env_len, coins, 2, g_own_hex, &v) == NODUS_RT_FEE_HOLDS,
          "N1: the node's P_fee holds (amount_all)");
    nodus_v2_spend_built_free(&b);
    /* generation 6, the same coins: both swept */
    preq.rs = &g_rs6;
    CHECK(nodus_v2_spend_plan(&preq, coins, 2, &plans, &count, &fee, &e) ==
              NODUS_V2_SPEND_OK && count == 1 && plans[0].n_in == 2,
          "amount_all gen 6: both coins swept, as today");
    free(plans);
    /* every coin below the fee: amount_all has no eligible coin (accurate,
     * distinct from ONLY_SUB_FEE: the code names "no coin above the fee") */
    coins[0] = mk(0x01, 600000); coins[1] = mk(0x02, 600000);
    preq.rs = &g_rs7;
    CHECK(nodus_v2_spend_plan(&preq, coins, 2, &plans, &count, &fee, &e) ==
              NODUS_V2_SPEND_ERR_NO_COIN_ALL, "amount_all: no coin above the fee");
    OK();
    return 0;
}

/* ── the vault NAME_REGISTER builder ──────────────────────────────────── */

static int test_name_vault(void) {
    uint8_t keys[2 * QGP_DSA87_PUBLICKEYBYTES];
    uint8_t desc[DNA_MSIG_MAX_DESC_LEN], addr[64], addr_hex[128];
    size_t dlen = 0;
    nodus_v2_name_msig_req_t r;
    nodus_v2_name_msig_built_t b;
    nodus_v2_name_err_t e;
    nodus_v2_coin_t coins[2];
    nodus_rt_auth_verdict_t v;
    memcpy(keys, g_pk, QGP_DSA87_PUBLICKEYBYTES);
    memcpy(keys + QGP_DSA87_PUBLICKEYBYTES, g_pk2, QGP_DSA87_PUBLICKEYBYTES);
    CHECK(nodus_v2_msig_desc_from_keys(2, 2, keys, desc, sizeof(desc), &dlen,
                                       addr) == NODUS_V2_SPEND_OK, "NV desc");
    hex_of(addr, 64, addr_hex);
    memset(&r, 0, sizeof(r));
    r.rs = &g_rs7; r.chain32 = g_chain; r.tip = TIP; r.expiry_height = EXPIRY;
    r.desc = desc; r.desc_len = dlen; r.name = "testname"; r.price = 2000000ULL;
    r.coins = coins; r.n_coins = 2; r.rand = ctr_rand;

    /* the first coin by nullifier is below the fee: every listed coin is
     * spent, so the set cannot satisfy P_fee -> FEE_COIN */
    coins[0] = mk(0x01, 5000); coins[1] = mk(0x20, 6000000ULL);
    memset(&b, 0, sizeof(b));
    CHECK(nodus_v2_name_msig_build(&r, &b, &e) == NODUS_V2_SPEND_ERR_FEE_COIN,
          "NV: gen 7, a vault name set whose first coin is below the fee is refused");
    r.rs = &g_rs6;
    CHECK(nodus_v2_name_msig_build(&r, &b, &e) == NODUS_V2_SPEND_OK,
          "NV: gen 6 builds the same set");
    nodus_v2_name_msig_built_free(&b);
    r.rs = &g_rs7;

    /* a sub-fee coin sorting after the fee coin: builds; the digest is the
     * descriptor-bound one, the review re-derives it, the node holds */
    coins[0] = mk(0x20, 6000000ULL); coins[1] = mk(0x70, 5000);
    memset(&b, 0, sizeof(b));
    CHECK(nodus_v2_name_msig_build(&r, &b, &e) == NODUS_V2_SPEND_OK, "NV gen 7 build");
    memset(&v, 0, sizeof(v));
    v.n_signers = 2;
    memset(v.signer_fp[0], 0xE1, 64);
    memset(v.signer_fp[1], 0xE2, 64);
    v.n_msig = 1;
    memcpy(v.msig_addr[0], addr, 64);
    v.msig_satisfied[0] = 1;
    v.msig_signers_in_desc = 1u;
    CHECK(node_pfee(b.env, b.env_len, coins, 2, addr_hex, &v) == NODUS_RT_FEE_HOLDS,
          "N1: the node's P_fee holds for the vault NAME_REGISTER");
    {
        static dna_env_preflight_t pf;
        nodus_v2_msig_export_t x;
        nodus_v2_name_msig_review_t rv;
        uint8_t want[64];
        memset(&x, 0, sizeof(x));
        memcpy(x.chain32, g_chain, 32);
        x.tip = TIP; x.signers = b.signers;
        x.env = b.env; x.env_len = b.env_len;
        memcpy(x.digest, b.digest, 64);
        CHECK(nodus_v2_msig_digest(&x, g_rs7.core_ruleset_version,
                                   g_rs7.core_ruleset_hash, &pf) == NODUS_V2_SPEND_OK,
              "NV preflight");
        CHECK(nodus_rt_msig_auth_digest(pf.auth_digest[0], 1,
                                        (const uint8_t (*)[64])&addr, want) == 0 &&
              memcmp(want, b.digest, 64) == 0 &&
              memcmp(pf.auth_digest[0], b.digest, 64) != 0,
              "NV: the exported digest is the node's descriptor-bound digest");
        CHECK(nodus_v2_name_msig_review(&x, g_rs7.core_ruleset_version,
                                        g_rs7.core_ruleset_hash, g_pk2, &pf, &rv) ==
              NODUS_V2_SPEND_OK, "NV: the co-signer's review re-derives it and reads the call");
    }
    nodus_v2_name_msig_built_free(&b);
    OK();
    return 0;
}

/* ── C-2: the change seed of the stake and EVM builders ────────────────── */

/* A random source that records what it returned: the test knows the exact
 * seed the builder was given, how many times it was asked, and can make it
 * fail. */
typedef struct {
    uint8_t base;       /* distinguishes two sources                      */
    int     calls;
    int     fail;       /* 1: every call returns -1                       */
    uint8_t last[32];   /* the last seed handed out                       */
} rec_rand_t;

static int rec_rand(void *ctx, uint8_t *buf, size_t len) {
    rec_rand_t *s = (rec_rand_t *)ctx;
    s->calls++;
    if (s->fail) return -1;
    for (size_t i = 0; i < len; i++)
        buf[i] = (uint8_t)(s->base * 53u + (unsigned)s->calls * 17u +
                           (unsigned)i * 3u + 1u);
    memcpy(s->last, buf, len < sizeof(s->last) ? len : sizeof(s->last));
    return 0;
}

/* the output id the CHAIN derives for the signer's own change output with
 * this seed (the node's rtn_out_ids; generation 7 mixes the chain id in) */
static int change_id_of(const uint8_t seed[32], uint32_t core_ver,
                        uint64_t change, uint8_t out[64]) {
    uint8_t rec[NODUS_V2_SPEND_OUT_LEN];
    nodus_v2_xfer_out_put(rec, (const char *)g_own_hex, change, NULL, seed);
    return nodus_v2_out_id(rec, seed, nodus_v2_out_id_chain(core_ver, g_chain),
                           out);
}

/* the id the builders used to give the change output: seed =
 * SHA3-512(input nullifiers)[0..32] — computable by ANYONE who knows the
 * coin, which is the defect (a third party creates this id first and the
 * envelope fails on every retry) */
static int old_change_id(const uint8_t (*nulls)[64], int n, uint32_t core_ver,
                         uint64_t change, uint8_t out[64]) {
    uint8_t full[64];
    if (qgp_sha3_512((const uint8_t *)nulls, (size_t)n * 64, full) != 0)
        return -1;
    return change_id_of(full, core_ver, change, out);
}

static int stake_with(nodus_v2_rand_fn rnd, void *ctx,
                      nodus_v2_stake_coin_t *coins, int n,
                      nodus_v2_stake_built_t *b) {
    nodus_v2_stake_ruleset_t sr;
    nodus_v2_stake_req_t r;
    nodus_v2_stake_err_t e;
    if (nodus_v2_stake_ruleset_from_pins_gen(7, &sr) != NODUS_V2_SPEND_OK)
        return -998;
    memset(&r, 0, sizeof(r));
    memset(&e, 0, sizeof(e));
    memset(b, 0, sizeof(*b));
    r.rs = &sr;
    r.op = NODUS_V2_STAKE_OP_DELEGATE;
    r.chain32 = g_chain;
    r.tip = TIP;
    r.expiry_height = EXPIRY;
    r.pk = g_pk;
    r.sk = g_sk;
    r.validator_pk = g_pk2;
    r.amount = 5000000ULL;
    r.coins = coins;
    r.n_coins = n;
    r.rand = rnd;
    r.rand_ctx = ctx;
    return nodus_v2_stake_build(&r, b, &e);
}

static int evm_with(nodus_v2_rand_fn rnd, void *ctx, nodus_v2_coin_t *coins,
                    int n, nodus_v2_evm_built_t *b) {
    const nodus_domain_runtime_t *evm =
        nodus_runtime_for_generation(NODUS_RT_GEN_EVM, DNA_DOMAIN_EVM);
    nodus_v2_evm_req_t r;
    nodus_v2_evm_err_t e;
    if (!evm) return -997;
    memset(&r, 0, sizeof(r));
    memset(&e, 0, sizeof(e));
    memset(b, 0, sizeof(*b));
    r.rs = &g_rs7;
    r.evm_ruleset_version = evm->ruleset_version;
    r.evm_ruleset_hash = evm->ruleset_hash;
    r.chain32 = g_chain;
    r.tip = TIP;
    r.expiry_height = EXPIRY;
    r.pk = g_pk;
    r.sk = g_sk;
    r.call.op = DNA_EVM_OP_DEPOSIT;
    r.call.amount_raw = 5000000ULL;
    r.coins = coins;
    r.n_coins = n;
    r.rand = rnd;
    r.rand_ctx = ctx;
    return nodus_v2_evm_build(&r, b, &e);
}

static int test_change_seed(void) {
    rec_rand_t ra, rb;
    uint8_t want[64], old_a[64], old_b[64];

    /* ── stake: coin 0x20 funds the delegation, change > 0 ── */
    nodus_v2_stake_coin_t asc[2], desc[2];
    asc[0]  = sc(0x20, 7000000ULL); asc[1]  = sc(0x30, 6000000ULL);
    desc[0] = asc[1];               desc[1] = asc[0];   /* the other order */

    nodus_v2_stake_built_t b1, b2, b3;
    memset(&ra, 0, sizeof(ra)); ra.base = 1;
    memset(&rb, 0, sizeof(rb)); rb.base = 2;
    CHECK(stake_with(rec_rand, &ra, asc, 2, &b1) == NODUS_V2_SPEND_OK,
          "C2 stake build 1");
    CHECK(stake_with(rec_rand, &rb, asc, 2, &b2) == NODUS_V2_SPEND_OK,
          "C2 stake build 2");
    CHECK(b1.dec.n_out == 1 && b1.change > 0 && b2.dec.n_out == 1,
          "C2 stake: both builds have a change output");
    CHECK(ra.calls == 1 && rb.calls == 1,
          "C2 stake: one seed is drawn per build with change");
    /* the change id IS the id of the seed the random source gave (used
     * verbatim, not mixed with anything the inputs fix) */
    CHECK(change_id_of(ra.last, g_rs7.core_ruleset_version, b1.change, want) ==
              NODUS_V2_SPEND_OK &&
          memcmp(want, b1.dec.change_id, 64) == 0,
          "C2 stake: build 1's change id derives from the drawn seed");
    CHECK(change_id_of(rb.last, g_rs7.core_ruleset_version, b2.change, want) ==
              NODUS_V2_SPEND_OK &&
          memcmp(want, b2.dec.change_id, 64) == 0,
          "C2 stake: build 2's change id derives from the drawn seed");
    /* the same coin set, two builds: two different change ids */
    CHECK(b1.n_in == b2.n_in &&
          memcmp(b1.dec.in_nul, b2.dec.in_nul, (size_t)b1.n_in * 64) == 0,
          "C2 stake: the same inputs were chosen");
    CHECK(memcmp(b1.dec.change_id, b2.dec.change_id, 64) != 0,
          "C2 stake: two builds over the same coin set give different change ids");
    /* the id a third party could pre-create from the public coin set does
     * not collide with either build's change output */
    CHECK(old_change_id((const uint8_t (*)[64])b1.dec.in_nul, b1.n_in,
                        g_rs7.core_ruleset_version, b1.change, old_a) ==
              NODUS_V2_SPEND_OK,
          "C2 stake: the old deterministic id");
    CHECK(memcmp(old_a, b1.dec.change_id, 64) != 0 &&
          memcmp(old_a, b2.dec.change_id, 64) != 0,
          "C2 stake: a pre-created output with the OLD deterministic id does not collide");

    /* both nullifier orderings of the same coin set: the same selection and
     * the same pre-computable old id, a fresh seed (so a new id) each time */
    memset(&ra, 0, sizeof(ra)); ra.base = 3;
    CHECK(stake_with(rec_rand, &ra, desc, 2, &b3) == NODUS_V2_SPEND_OK,
          "C2 stake build, reversed coin order");
    CHECK(b3.n_in == b1.n_in &&
          memcmp(b3.dec.in_nul, b1.dec.in_nul, (size_t)b1.n_in * 64) == 0,
          "C2 stake: the reversed order picks the same inputs");
    CHECK(old_change_id((const uint8_t (*)[64])b3.dec.in_nul, b3.n_in,
                        g_rs7.core_ruleset_version, b3.change, old_b) ==
              NODUS_V2_SPEND_OK && memcmp(old_a, old_b, 64) == 0,
          "C2 stake: the old id was the same for both orders (anyone could compute it)");
    CHECK(memcmp(old_b, b3.dec.change_id, 64) != 0 &&
          memcmp(b3.dec.change_id, b1.dec.change_id, 64) != 0,
          "C2 stake: reversed order, the change id is fresh and not the old one");
    nodus_v2_stake_built_free(&b1);
    nodus_v2_stake_built_free(&b2);
    nodus_v2_stake_built_free(&b3);

    /* NULL rand is refused, nothing is built */
    CHECK(stake_with(NULL, NULL, asc, 2, &b1) == NODUS_V2_SPEND_ERR_ARG,
          "C2 stake: a NULL rand is refused");
    /* a failing source is an error, not a fixed fallback seed */
    memset(&ra, 0, sizeof(ra)); ra.fail = 1;
    CHECK(stake_with(rec_rand, &ra, asc, 2, &b1) == NODUS_V2_SPEND_ERR_RANDOM &&
          ra.calls == 1, "C2 stake: a failing random source is ERR_RANDOM");
    /* exact funding (coin = lock + fee): no change output, no seed drawn */
    {
        nodus_v2_stake_coin_t exact[1];
        exact[0] = sc(0x30, 6000000ULL);      /* 5 000 000 + the 1 000 000 floor */
        memset(&ra, 0, sizeof(ra));
        CHECK(stake_with(rec_rand, &ra, exact, 1, &b1) == NODUS_V2_SPEND_OK &&
              b1.dec.n_out == 0 && ra.calls == 0,
              "C2 stake: no change output, no seed drawn");
        nodus_v2_stake_built_free(&b1);
    }

    /* ── EVM: a DEPOSIT funded by coin 0x20 (9 000 000), change > 0 ── */
    nodus_v2_coin_t ea[2], ed[2];
    ea[0] = mk(0x20, 9000000ULL); ea[1] = mk(0x30, 6000000ULL);
    ed[0] = ea[1];                ed[1] = ea[0];
    nodus_v2_evm_built_t e1, e2, e3;
    memset(&ra, 0, sizeof(ra)); ra.base = 4;
    memset(&rb, 0, sizeof(rb)); rb.base = 5;
    CHECK(evm_with(rec_rand, &ra, ea, 2, &e1) == NODUS_V2_SPEND_OK,
          "C2 evm build 1");
    CHECK(evm_with(rec_rand, &rb, ea, 2, &e2) == NODUS_V2_SPEND_OK,
          "C2 evm build 2");
    CHECK(e1.change > 0 && e2.change > 0 && ra.calls == 1 && rb.calls == 1,
          "C2 evm: change exists and one seed is drawn per build");
    CHECK(change_id_of(ra.last, g_rs7.core_ruleset_version, e1.change, want) ==
              NODUS_V2_SPEND_OK && memcmp(want, e1.change_id, 64) == 0 &&
          change_id_of(rb.last, g_rs7.core_ruleset_version, e2.change, want) ==
              NODUS_V2_SPEND_OK && memcmp(want, e2.change_id, 64) == 0,
          "C2 evm: each change id derives from the drawn seed");
    CHECK(e1.n_in == e2.n_in &&
          memcmp(e1.in_nul, e2.in_nul, (size_t)e1.n_in * 64) == 0 &&
          memcmp(e1.change_id, e2.change_id, 64) != 0,
          "C2 evm: two builds over the same coin set give different change ids");
    CHECK(old_change_id((const uint8_t (*)[64])e1.in_nul, e1.n_in,
                        g_rs7.core_ruleset_version, e1.change, old_a) ==
              NODUS_V2_SPEND_OK &&
          memcmp(old_a, e1.change_id, 64) != 0 &&
          memcmp(old_a, e2.change_id, 64) != 0,
          "C2 evm: a pre-created output with the OLD deterministic id does not collide");
    memset(&ra, 0, sizeof(ra)); ra.base = 6;
    CHECK(evm_with(rec_rand, &ra, ed, 2, &e3) == NODUS_V2_SPEND_OK &&
          e3.n_in == e1.n_in &&
          memcmp(e3.in_nul, e1.in_nul, (size_t)e1.n_in * 64) == 0,
          "C2 evm build, reversed coin order, the same inputs");
    CHECK(old_change_id((const uint8_t (*)[64])e3.in_nul, e3.n_in,
                        g_rs7.core_ruleset_version, e3.change, old_b) ==
              NODUS_V2_SPEND_OK && memcmp(old_a, old_b, 64) == 0 &&
          memcmp(old_b, e3.change_id, 64) != 0 &&
          memcmp(e3.change_id, e1.change_id, 64) != 0,
          "C2 evm: reversed order, the change id is fresh and not the old one");
    nodus_v2_evm_built_free(&e1);
    nodus_v2_evm_built_free(&e2);
    nodus_v2_evm_built_free(&e3);

    CHECK(evm_with(NULL, NULL, ea, 2, &e1) == NODUS_V2_SPEND_ERR_ARG,
          "C2 evm: a NULL rand is refused");
    memset(&ra, 0, sizeof(ra)); ra.fail = 1;
    CHECK(evm_with(rec_rand, &ra, ea, 2, &e1) == NODUS_V2_SPEND_ERR_RANDOM &&
          ra.calls == 1, "C2 evm: a failing random source is ERR_RANDOM");
    OK();
    return 0;
}

/* The attacker's coin of red team C-2: a 1-unit coin whose id is the OLD
 * deterministic change id of the wallet's fee coin, listed together with it.
 * That id depends on the fee coin's own nullifier, so the fee coin's fill
 * byte is searched until the attacker's coin sorts AFTER (want_after) or
 * BEFORE the fee coin by nullifier. */
static int pick_fill(int want_after, uint8_t *fill_out, uint8_t old_id[64]) {
    for (int f = 1; f < 256; f++) {
        uint8_t nul[1][64], d[64];
        memset(nul[0], f, 64);
        if (old_change_id((const uint8_t (*)[64])nul, 1,
                          g_rs7.core_ruleset_version, 0, d) != NODUS_V2_SPEND_OK)
            return -1;
        const int c = memcmp(nul[0], d, 64);        /* fee coin vs the attacker's */
        if (want_after ? c < 0 : c > 0) {
            *fill_out = (uint8_t)f;
            memcpy(old_id, d, 64);
            return 0;
        }
    }
    return -1;
}

static int test_change_precreated_coin(void) {
    for (int after = 0; after < 2; after++) {
        uint8_t fill, old_id[64];
        rec_rand_t ra;
        CHECK(pick_fill(after, &fill, old_id) == 0, "C2 order: a fill byte exists");

        /* stake: the fee coin (7 000 000) and the attacker's 1-unit coin */
        nodus_v2_stake_coin_t sc2[2];
        nodus_v2_stake_built_t b;
        sc2[0] = sc(fill, 7000000ULL);
        sc2[1] = sc(0x00, 1);
        memcpy(sc2[1].nul, old_id, 64);
        CHECK(after ? memcmp(sc2[0].nul, sc2[1].nul, 64) < 0
                    : memcmp(sc2[0].nul, sc2[1].nul, 64) > 0,
              "C2 order: the attacker's coin sorts as intended (premise)");
        memset(&ra, 0, sizeof(ra)); ra.base = 7;
        CHECK(stake_with(rec_rand, &ra, sc2, 2, &b) == NODUS_V2_SPEND_OK,
              "C2 order: stake builds");
        CHECK(b.n_in == 1 && memcmp(b.dec.in_nul[0], sc2[0].nul, 64) == 0,
              "C2 order: the selection is the fee coin alone either way "
              "(the 1-unit coin is skipped before it, never reached after it)");
        CHECK(b.dec.n_out == 1 && memcmp(b.dec.change_id, old_id, 64) != 0,
              "C2 order: the change id is not the pre-created coin's id");
        nodus_v2_stake_built_free(&b);

        /* EVM: the same with a 9 000 000 fee coin (a deposit of 5 000 000) */
        uint8_t eold[64], efill;
        CHECK(pick_fill(after, &efill, eold) == 0, "C2 order: evm fill byte");
        nodus_v2_coin_t ec[2];
        nodus_v2_evm_built_t e;
        ec[0] = mk(efill, 9000000ULL);
        ec[1] = mk(0x00, 1);
        memcpy(ec[1].nul, eold, 64);
        CHECK(after ? memcmp(ec[0].nul, ec[1].nul, 64) < 0
                    : memcmp(ec[0].nul, ec[1].nul, 64) > 0,
              "C2 order: the attacker's EVM-side coin sorts as intended (premise)");
        memset(&ra, 0, sizeof(ra)); ra.base = 8;
        CHECK(evm_with(rec_rand, &ra, ec, 2, &e) == NODUS_V2_SPEND_OK,
              "C2 order: evm builds");
        CHECK(e.n_in == 1 && memcmp(e.in_nul[0], ec[0].nul, 64) == 0 &&
              e.change > 0 && memcmp(e.change_id, eold, 64) != 0,
              "C2 order: the EVM selection is unchanged and the change id is not "
              "the pre-created coin's id");
        nodus_v2_evm_built_free(&e);
    }
    OK();
    return 0;
}

int main(void) {
    if (setup() != 0) {
        fprintf(stderr, "setup failed\n");
        return 1;
    }
    if (test_spend_order() || test_spend_fee_increase() ||
        test_spend_cover_and_refusal() || test_spend_dust_and_only_sub_fee() ||
        test_name() || test_stake() || test_evm() || test_vault() ||
        test_mirror() || test_mirror_table() || test_shared_pick() ||
        test_token_and_all() || test_name_vault() || test_change_seed() ||
        test_change_precreated_coin())
        return 1;
    printf("test_hf10_client_fee_coin: %d checks passed\n", g_checks);
    return 0;
}
