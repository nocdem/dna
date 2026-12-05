/**
 * @file nodus/tests/test_hf10_z04.c
 * @brief HF-10 Z-04 (plan docs/plans/approved/2026-12-04-hf10.md §8.3,
 *        §15 T-8 / T-16 node side; P-7 and P-20 approved 2026-12-04;
 *        decision docs/plans/decisions/2026-09-25-failed-tx-pays-fee.md):
 *        a failed item pays its fee — the CORE side: the shared predicate
 *        P_fee, the charge's effect list, and the "no charge" class of
 *        every exec refusal that reads an authorization verdict (U-16).
 *
 * ── WHAT IT PROVES ──────────────────────────────────────────────────────
 *  P   nodus_rt_core_fee_coin (P_fee), over an in-memory UTXO reader:
 *      P1 a native first input owned by the signer that covers the fee
 *      holds; P2 amount == fee holds (remainder 0), amount < fee does not;
 *      P3 a locked coin does not hold, unlock == height - 1 holds; P4 a coin
 *      the verdict does not own does not hold; P5 an absent first input
 *      does not hold; P6 [token, native]: the token input is skipped and
 *      the native one is THE fee coin; [absent, native] and [token, absent
 *      native] do not hold (an absent input before the first native one
 *      means NO charge — no skipping); P7 only token inputs do not hold;
 *      P8 fee 0 answers NONE (nothing to collect); P9 [sub-fee native,
 *      covering native]: the FIRST native input decides — does not hold;
 *      P10 the first CORE leg that carries inputs is read (SYSTEM leg 0 +
 *      CORE SYSFUND leg 1); P11 a kind-3 coin of a satisfied vault holds,
 *      of an unsatisfied one does not; P12 a malformed verdict and a
 *      faulting reader are -2.
 *  C   nodus_rt_core_fee_charge_result: the canonical list CREATE (refund
 *      coin: owner = the fee coin's owner, amount - fee, native, unlock 0,
 *      tx_hash = intent_id, output_index 300, key SHA3-512(intent ‖ 0x24 ‖
 *      u32be(300)) — a python3 literal), SET pool + fee bound to the
 *      observed counter, DELETE the fee coin bound to its exact record;
 *      the CREATE is absent when the remainder is 0; fee 0 and an
 *      uncovered fee are refused.
 *  U   U-16 — every exec refusal that reads an authorization verdict
 *      returns NODUS_RT_REFUSE_AUTHBIND (-3) under a generation-7 runtime
 *      and -1 under generation 6 (byte-identical below 7), and the same
 *      call with the AUTHORIZED verdict returns the same answer at both
 *      generations and never -3:
 *        U1 rtn_sys_owner_auth — SYSTEM DELEGATE, UNDELEGATE, STAKE,
 *           STORAGE_REGISTER (before any read), UNSTAKE, VALIDATOR_UPDATE
 *           (after the row read);
 *        U2 rtn_name_owner_of — CORE NAME_REGISTER read plan and exec, two
 *           kind-1 signers;
 *        U3 rtn_sysfund_payer_bound — SYSFUND with a kind-3 payer that is
 *           not the signed owner;
 *        U4 rtn_input_owned — SPEND with an input the verdict does not
 *           own; U5 rtn_owners_all_used — SPEND with a carried descriptor
 *           that owns no input;
 *        U3b rtn_input_owned — the CORE EVMFUND leg, an input the verdict
 *           does not own;
 *        U6 SYSTEM CHAIN_CONFIG quorum — a verdict with no committee;
 *        U7 the EVM prologue (ctx.rule_generation 7 -> -3, 0 -> -1):
 *           (a) two verified signers on the EVM leg, (b) the cross-leg
 *           signer binding — the EVM sender does not sign the funding leg,
 *           (c) control: a bound signer is never -3.
 *      A genuinely AUTHORIZED failure (a SPEND whose conservation fails)
 *      is -1 at generation 7: it stays charged.
 *
 * ── WHAT IT REQUIRES ────────────────────────────────────────────────────
 * Compile flag NODUS_EVM_ENABLED (the generation-6 runtimes). No database,
 * no network, no files, no environment. The generation-7 runtimes are
 * COPIES of the generation-6 entries with `.generation` = 7.
 *
 * ── WHAT IT LEAVES BEHIND ───────────────────────────────────────────────
 * Nothing.
 *
 * ── HOW IT CAN LIE — and what it does NOT prove ─────────────────────────
 *  - Hook level over fabricated verdicts and reads: NOTHING here drives
 *    the ENGINE's use of the pieces. NOT driven (they need a chain that
 *    judges under generation 7, i.e. the HF-10 edge of WP7): the charge
 *    after the savepoint rollback, the v2_replay row and the recreate-the-
 *    fee-coin + re-include sequence (P-20), the touched CORE root, the
 *    block that carries a charged item being accepted, the item code
 *    ERR_AUTHBIND in a block result, the CheckTx refusal, the U-7 "EVM
 *    item applied, never charged twice" assertion.
 *  - U-16 readers NOT driven here (listed in the work report with their
 *    file:line): rtn_strep_exec (STORAGE_REPORT), the SYSTEM STORAGE_EXIT
 *    owner check (needs a committed storage row), and the input-ownership
 *    / all-used refusals of TOKEN_CREATE, NAME_REGISTER and SYSFUND, the
 *    unused-descriptor refusal of EVMFUND and BURN's (BURN shares
 *    rtn_xfer_exec with SPEND): each returns the same constant from the
 *    same helpers U4 / U5 / U3b drive through SPEND and EVMFUND.
 *  - The refund-id literal and the charge shape were computed by this
 *    file's author (python3 hashlib for the hash); the independent oracle
 *    of the preimages is plan row T-4's.
 *  - Written and compiled, NOT RUN by its author (the BUILDER rule).
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#define NODUS_WITNESS_INTERNAL_API 1

#include "witness/nodus_witness_runtime.h"
#include "witness/nodus_witness_rt_native.h"
#include "witness/nodus_witness_rt_evm.h"
#include "nodus/nodus_types.h"
#include "client/nodus_v2_stake.h"   /* NODUS_V2_*_CALL_LEN (call layouts) */

#include "dnac/dnac.h"
#include "dnac/env_wire.h"
#include "dnac/effect_wire.h"
#include "crypto/hash/qgp_sha3.h"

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
#define AUTH1    (1u + NODUS_RT_AUTH_SIGNER_LEN)
#define UTXO_REC_LEN  284u
#define UTXO_AMT_OFF  128u
#define UTXO_UNL_OFF  276u
#define LOCK_AMT 5000000000ULL

_Static_assert(FEE >= (uint64_t)NODUS_W_BASE_TX_FEE,
               "the fee must clear both shipped floors");

static void put64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (56 - 8 * i));
}
static uint64_t get64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | p[i];
    return v;
}
static void hex_of(const uint8_t raw[64], uint8_t out[128]) {
    static const char hx[] = "0123456789abcdef";
    for (int i = 0; i < 64; i++) {
        out[2 * i]     = (uint8_t)hx[raw[i] >> 4];
        out[2 * i + 1] = (uint8_t)hx[raw[i] & 15];
    }
}
static int hex2bin(const char *hex, uint8_t *out, size_t n) {
    for (size_t i = 0; i < n; i++) {
        unsigned v;
        if (sscanf(hex + 2 * i, "%2x", &v) != 1) return -1;
        out[i] = (uint8_t)v;
    }
    return 0;
}

/* identities: the signer, another key, the signed owner, a vault */
static uint8_t g_sig[64], g_oth[64], g_own[64], g_vault[64];
static uint8_t g_sig_hex[128], g_oth_hex[128], g_vault_hex[128];

/* ══ envelopes ════════════════════════════════════════════════════════ */

typedef struct {
    uint32_t       domain, op, version;
    uint8_t        kind;
    const uint8_t *call;
    uint32_t       call_len;
} leg_spec_t;

typedef struct {
    uint8_t  auth[2][AUTH1];
    uint8_t  bytes[32768];
    size_t   len;
    dna_env_view_t view;
} env_t;

static int env_make(env_t *e, int n, const leg_spec_t *sp, uint64_t fee) {
    dna_env_leg_in_t legs[2];
    memset(legs, 0, sizeof(legs));
    memset(e->auth, 0, sizeof(e->auth));
    for (int i = 0; i < n; i++) {
        legs[i].hdr.domain_id = sp[i].domain;
        legs[i].hdr.runtime_op = sp[i].op;
        legs[i].hdr.ruleset_version = sp[i].version;
        legs[i].hdr.access_mode = DNA_ENV_ACCESS_INVOKE;
        legs[i].hdr.auth_kind = sp[i].kind;
        legs[i].hdr.call_len = sp[i].call_len;
        legs[i].hdr.auth_len = AUTH1;
        legs[i].hdr.res_max_effects = 40;
        legs[i].hdr.res_max_effect_bytes = 16384;
        legs[i].call_data = sp[i].call;
        legs[i].auth_data = e->auth[i];
    }
    dna_env_in_t in;
    memset(&in, 0, sizeof(in));
    in.fee_amount = fee;
    in.res_max_total_units = 400000;
    in.leg_count = (uint16_t)n;
    in.legs = legs;
    if (dna_env_encode(&in, e->bytes, sizeof(e->bytes), &e->len) != 0)
        return -1;
    return dna_env_decode(e->bytes, e->len, &e->view);
}

/* a SPEND call: n inputs (nullifier = fill[i] x 64, ascending) and one
 * native output of `out_amt` to the signer */
static uint32_t spend_call(uint8_t *d, int n, const uint8_t *fill,
                           uint64_t out_amt) {
    size_t off = 0;
    d[off++] = (uint8_t)n;
    for (int i = 0; i < n; i++) {
        memset(d + off, fill[i], 64);
        off += 64;
    }
    d[off++] = 1;
    memcpy(d + off, g_sig_hex, 128);
    put64(d + off + 128, out_amt);
    memset(d + off + 136, 0, 64);
    memset(d + off + 200, 0x07, 32);
    off += 232;
    return (uint32_t)off;
}

/* ══ the engine facts ═════════════════════════════════════════════════ */

static nodus_rt_auth_verdict_t g_av[2];
static nodus_rt_exec_ctx_t     g_ctx;
static nodus_rt_read_res_t     g_reads[NODUS_RT_MAX_READS];
static uint8_t g_res[DNA_EFFECT_MAX_TOTAL_LEN];
static uint8_t g_chain[DNA_CHAIN_ID_LEN], g_intent[64], g_dig[64];

static void av_k1(nodus_rt_auth_verdict_t *a, int n, const uint8_t *fp0,
                  const uint8_t *fp1) {
    memset(a, 0, sizeof(*a));
    a->n_signers = (uint16_t)n;
    memcpy(a->signer_fp[0], fp0, 64);
    if (n > 1) memcpy(a->signer_fp[1], fp1, 64);
}

/* kind 3: two verified signers, one carried descriptor at `addr` */
static void av_k3(nodus_rt_auth_verdict_t *a, const uint8_t addr[64],
                  int satisfied) {
    memset(a, 0, sizeof(*a));
    a->n_signers = 2;
    memset(a->signer_fp[0], 0xE1, 64);
    memset(a->signer_fp[1], 0xE2, 64);
    a->n_msig = 1;
    memcpy(a->msig_addr[0], addr, 64);
    a->msig_satisfied[0] = (uint8_t)satisfied;
    a->msig_signers_in_desc = 1u;
}

static void ctx_set(const nodus_rt_auth_verdict_t *a) {
    memset(&g_ctx, 0, sizeof(g_ctx));
    memset(g_chain, 0x42, sizeof(g_chain));
    memset(g_intent, 0x5D, sizeof(g_intent));
    memset(g_dig, 0x3C, sizeof(g_dig));
    g_ctx.chain_id = g_chain;
    g_ctx.global_height = H_EXEC;
    g_ctx.epoch = H_EXEC / (uint64_t)DNAC_EPOCH_LENGTH;
    g_ctx.wire_id = g_intent;
    g_ctx.intent_id = g_intent;
    g_ctx.auth_context_commit = g_dig;
    g_ctx.leg_auth_digest = g_dig;
    g_ctx.auth = a;
    g_ctx.stake_min = (uint64_t)DNAC_HF6_STAKE_MIN_DEFAULT;
    g_ctx.storage_bond = (uint64_t)DNAC_HF6_STORAGE_BOND_DEFAULT;
}

/* a UTXO read row */
static void rd_row(nodus_rt_read_res_t *r, const uint8_t owner_hex[128],
                   uint64_t amount, int native, uint64_t unlock) {
    memset(r, 0, sizeof(*r));
    r->present = 1;
    r->value_len = UTXO_REC_LEN;
    memcpy(r->value, owner_hex, 128);
    put64(r->value + UTXO_AMT_OFF, amount);
    if (!native) memset(r->value + 136, 0x99, 64);          /* a token  */
    put64(r->value + UTXO_UNL_OFF, unlock);
}

/* ══ P — the predicate over an in-memory reader ═══════════════════════ */

typedef struct {
    uint8_t              fill[4];
    nodus_rt_read_res_t  row[4];
    int                  n;
    int                  fault;
} mem_t;

static int mem_read(void *ud, const uint8_t nul[64], nodus_rt_read_res_t *out) {
    mem_t *m = ud;
    if (m->fault) return -1;
    memset(out, 0, sizeof(*out));
    for (int i = 0; i < m->n; i++)
        if (nul[0] == m->fill[i]) {
            *out = m->row[i];
            return 0;
        }
    return 0;                             /* absent */
}

/* one SPEND leg over the inputs of `m` (their fills ascend) */
static int pfee(const mem_t *m, uint64_t fee, uint8_t kind,
                const nodus_rt_auth_verdict_t *a, uint64_t height,
                nodus_rt_fee_coin_t *coin) {
    static env_t e;
    uint8_t call[1 + 4 * 64 + 1 + 232];
    leg_spec_t sp = { DNA_DOMAIN_CORE, DNA_CORERULE_SPEND,
                      nodus_runtime_for_generation(NODUS_RT_GEN_TRIE,
                                                   DNA_DOMAIN_CORE)
                          ->ruleset_version,
                      kind, call, 0 };
    sp.call_len = spend_call(call, m->n, m->fill, 1000);
    if (env_make(&e, 1, &sp, fee) != 0) return -9;
    nodus_rt_auth_verdict_t av2[2];
    av2[0] = *a;
    av2[1] = *a;
    return nodus_rt_core_fee_coin(&e.view, av2, height, mem_read,
                                  (void *)m, coin);
}

static int test_pfee(void) {
    nodus_rt_auth_verdict_t k1, k3, bad;
    av_k1(&k1, 1, g_sig, NULL);
    mem_t m;
    nodus_rt_fee_coin_t coin;

    /* P1 — holds */
    memset(&m, 0, sizeof(m));
    m.n = 1; m.fill[0] = 0xA1;
    rd_row(&m.row[0], g_sig_hex, FEE + 5, 1, 0);
    CHECK(pfee(&m, FEE, NODUS_RT_AUTHKIND_DSA87_MULTI_V1, &k1, H_EXEC,
               &coin) == NODUS_RT_FEE_HOLDS &&
          coin.leg == 0 && coin.nullifier[0] == 0xA1 &&
          get64(coin.record + UTXO_AMT_OFF) == FEE + 5,
          "P1: first native input owned by the signer, covering the fee");
    OK();

    /* P2 — amount == fee holds, amount < fee does not */
    rd_row(&m.row[0], g_sig_hex, FEE, 1, 0);
    CHECK(pfee(&m, FEE, NODUS_RT_AUTHKIND_DSA87_MULTI_V1, &k1, H_EXEC,
               &coin) == NODUS_RT_FEE_HOLDS, "P2: amount == fee holds");
    rd_row(&m.row[0], g_sig_hex, FEE - 1, 1, 0);
    CHECK(pfee(&m, FEE, NODUS_RT_AUTHKIND_DSA87_MULTI_V1, &k1, H_EXEC,
               &coin) == NODUS_RT_FEE_NO, "P2: amount < fee does not");
    OK();

    /* P3 — locked */
    rd_row(&m.row[0], g_sig_hex, FEE, 1, H_EXEC);
    CHECK(pfee(&m, FEE, NODUS_RT_AUTHKIND_DSA87_MULTI_V1, &k1, H_EXEC,
               &coin) == NODUS_RT_FEE_NO, "P3: unlock == height is locked");
    rd_row(&m.row[0], g_sig_hex, FEE, 1, H_EXEC - 1);
    CHECK(pfee(&m, FEE, NODUS_RT_AUTHKIND_DSA87_MULTI_V1, &k1, H_EXEC,
               &coin) == NODUS_RT_FEE_HOLDS,
          "P3: unlock == height - 1 is spendable");
    OK();

    /* P4 — unowned */
    rd_row(&m.row[0], g_oth_hex, FEE, 1, 0);
    CHECK(pfee(&m, FEE, NODUS_RT_AUTHKIND_DSA87_MULTI_V1, &k1, H_EXEC,
               &coin) == NODUS_RT_FEE_NO, "P4: not owned by the verdict");
    OK();

    /* P5 — absent: ONE input whose row is absent (a zero-input call would
     * fail the parse and never reach the reader) */
    m.n = 1; m.fill[0] = 0xA1;
    memset(&m.row[0], 0, sizeof(m.row[0]));               /* present 0 */
    CHECK(pfee(&m, FEE, NODUS_RT_AUTHKIND_DSA87_MULTI_V1, &k1, H_EXEC,
               &coin) == NODUS_RT_FEE_NO, "P5: the first input is absent");
    OK();

    /* P6 — [token, native]: THE fee coin is the native one */
    memset(&m, 0, sizeof(m));
    m.n = 2; m.fill[0] = 0xA1; m.fill[1] = 0xA2;
    rd_row(&m.row[0], g_sig_hex, 7, 0, 0);               /* token  */
    rd_row(&m.row[1], g_sig_hex, FEE, 1, 0);             /* native */
    CHECK(pfee(&m, FEE, NODUS_RT_AUTHKIND_DSA87_MULTI_V1, &k1, H_EXEC,
               &coin) == NODUS_RT_FEE_HOLDS && coin.nullifier[0] == 0xA2,
          "P6: the token input is skipped; the native one is the fee coin");
    /* [absent, native]: an absent input before the first native one */
    {
        mem_t m2;
        memset(&m2, 0, sizeof(m2));
        m2.n = 2; m2.fill[0] = 0xA1; m2.fill[1] = 0xA2;
        rd_row(&m2.row[1], g_sig_hex, FEE, 1, 0);
        m2.row[0].present = 0;                           /* absent */
        CHECK(pfee(&m2, FEE, NODUS_RT_AUTHKIND_DSA87_MULTI_V1, &k1, H_EXEC,
                   &coin) == NODUS_RT_FEE_NO,
              "P6: [absent, native] — an absent input before the first "
              "native one is NO charge (no skipping)");
        /* [token, absent native] */
        rd_row(&m2.row[0], g_sig_hex, 7, 0, 0);
        m2.row[1].present = 0;
        CHECK(pfee(&m2, FEE, NODUS_RT_AUTHKIND_DSA87_MULTI_V1, &k1, H_EXEC,
                   &coin) == NODUS_RT_FEE_NO,
              "P6: [token, absent] — the first native input is absent");
    }
    OK();

    /* P7 — only token inputs */
    memset(&m, 0, sizeof(m));
    m.n = 2; m.fill[0] = 0xA1; m.fill[1] = 0xA2;
    rd_row(&m.row[0], g_sig_hex, 7, 0, 0);
    rd_row(&m.row[1], g_sig_hex, 9, 0, 0);
    CHECK(pfee(&m, FEE, NODUS_RT_AUTHKIND_DSA87_MULTI_V1, &k1, H_EXEC,
               &coin) == NODUS_RT_FEE_NO, "P7: no native input at all");
    OK();

    /* P8 — fee 0 */
    memset(&m, 0, sizeof(m));
    m.n = 1; m.fill[0] = 0xA1;
    rd_row(&m.row[0], g_sig_hex, FEE, 1, 0);
    CHECK(pfee(&m, 0, NODUS_RT_AUTHKIND_DSA87_MULTI_V1, &k1, H_EXEC,
               &coin) == NODUS_RT_FEE_NONE, "P8: fee 0 pays nothing");
    OK();

    /* P9 — the FIRST native input decides */
    memset(&m, 0, sizeof(m));
    m.n = 2; m.fill[0] = 0xA1; m.fill[1] = 0xA2;
    rd_row(&m.row[0], g_sig_hex, FEE - 1, 1, 0);         /* dust   */
    rd_row(&m.row[1], g_sig_hex, 10 * FEE, 1, 0);        /* covers */
    CHECK(pfee(&m, FEE, NODUS_RT_AUTHKIND_DSA87_MULTI_V1, &k1, H_EXEC,
               &coin) == NODUS_RT_FEE_NO,
          "P9: a sub-fee first native input does not hold even if a later "
          "native input would cover the fee");
    OK();

    /* P11 — a vault's coin */
    memset(&m, 0, sizeof(m));
    m.n = 1; m.fill[0] = 0xA1;
    rd_row(&m.row[0], g_vault_hex, FEE, 1, 0);
    av_k3(&k3, g_vault, 1);
    CHECK(pfee(&m, FEE, NODUS_RT_AUTHKIND_DSA87_MSIG_V1, &k3, H_EXEC,
               &coin) == NODUS_RT_FEE_HOLDS,
          "P11: a satisfied vault owns its coin");
    av_k3(&k3, g_vault, 0);
    CHECK(pfee(&m, FEE, NODUS_RT_AUTHKIND_DSA87_MSIG_V1, &k3, H_EXEC,
               &coin) == NODUS_RT_FEE_NO,
          "P11: an unsatisfied vault does not");
    OK();

    /* P12 — a malformed verdict (kind 3 leg, no descriptor facts) and a
     * faulting reader */
    memset(&bad, 0, sizeof(bad));
    bad.n_signers = 1;
    memcpy(bad.signer_fp[0], g_sig, 64);
    CHECK(pfee(&m, FEE, NODUS_RT_AUTHKIND_DSA87_MSIG_V1, &bad, H_EXEC,
               &coin) == -2, "P12: a malformed verdict is a node fault");
    m.fault = 1;
    CHECK(pfee(&m, FEE, NODUS_RT_AUTHKIND_DSA87_MULTI_V1, &k1, H_EXEC,
               &coin) == -2, "P12: a reader fault is a node fault");
    OK();

    /* P10 — SYSTEM leg 0 + CORE SYSFUND leg 1: the first CORE leg that
     * carries inputs is leg 1 */
    {
        static env_t e;
        uint8_t sys_call[8] = { 0 };
        uint8_t fund[1 + 64 + 1];
        fund[0] = 1;
        memset(fund + 1, 0xA1, 64);
        fund[65] = 0;
        leg_spec_t sp[2] = {
            { DNA_DOMAIN_SYSTEM, DNA_SYSRULE_STAKE, 10,
              NODUS_RT_AUTHKIND_DSA87_MULTI_V1, sys_call, sizeof(sys_call) },
            { DNA_DOMAIN_CORE, DNA_CORERULE_SYSFUND, 9,
              NODUS_RT_AUTHKIND_DSA87_MULTI_V1, fund, sizeof(fund) }
        };
        nodus_rt_auth_verdict_t av2[2];
        mem_t mm;
        memset(&mm, 0, sizeof(mm));
        mm.n = 1; mm.fill[0] = 0xA1;
        rd_row(&mm.row[0], g_sig_hex, FEE, 1, 0);
        av_k1(&av2[0], 1, g_oth, NULL);             /* SYSTEM leg: other */
        av_k1(&av2[1], 1, g_sig, NULL);             /* CORE leg: signer  */
        CHECK(env_make(&e, 2, sp, FEE) == 0, "P10 envelope");
        CHECK(nodus_rt_core_fee_coin(&e.view, av2, H_EXEC, mem_read, &mm,
                                     &coin) == NODUS_RT_FEE_HOLDS &&
              coin.leg == 1,
              "P10: the fee coin is read from the first CORE leg with "
              "inputs (leg 1), owned by THAT leg's verdict");
    }
    OK();
    return 0;
}

/* ══ C — the charge's effect list ═════════════════════════════════════ */

static int test_charge(void) {
    nodus_rt_fee_coin_t coin;
    memset(&coin, 0, sizeof(coin));
    coin.leg = 0;
    memset(coin.nullifier, 0xA1, 64);
    memcpy(coin.record, g_sig_hex, 128);
    put64(coin.record + UTXO_AMT_OFF, FEE + 12345);
    uint8_t intent[64], want_id[64];
    memset(intent, 0x5D, 64);
    CHECK(hex2bin("bc08fb0059489e7cdaa198886ffab37fb2ac14d5dfe94005927d0d7"
                  "550b24662cc0f629612866d63b0fbd7db09d12e208438e98d68a3d0"
                  "d62e81dc154a1568de", want_id, 64) == 0, "literal");

    uint8_t id[64];
    CHECK(nodus_rt_core_fee_refund_id(intent, id) == 0 &&
          memcmp(id, want_id, 64) == 0,
          "C1: the refund id is the python3 SHA3-512 of intent || 0x24 || "
          "u32be(300)");
    OK();

    size_t rl = 0;
    CHECK(nodus_rt_core_fee_charge_result(&coin, FEE, intent, 77, 1000,
                                          g_res, sizeof(g_res), &rl) == 0,
          "C2 builds");
    dna_effect_view_t ev;
    CHECK(dna_effect_result_decode(g_res, rl, &ev) == 0 &&
          ev.effect_count == 3, "C2: three effects");
    /* CREATE (op 1): the refund coin */
    CHECK(ev.eff[0].op_id == 1u && ev.eff[0].effect_kind == DNA_EFFECT_CREATE &&
          ev.eff[0].precond_tag == DNA_EFFECT_PRE_ABSENT &&
          ev.eff[0].key_len == 64 && ev.eff[0].value_len == UTXO_REC_LEN &&
          memcmp(ev.buf + ev.key_off[0], want_id, 64) == 0,
          "C2: CREATE keyed by the refund id");
    {
        const uint8_t *v = ev.buf + ev.val_off[0];
        static const uint8_t native[64] = { 0 };
        CHECK(memcmp(v, g_sig_hex, 128) == 0 &&
              get64(v + UTXO_AMT_OFF) == 12345 &&
              memcmp(v + 136, native, 64) == 0 &&
              memcmp(v + 200, intent, 64) == 0 &&
              v[264] == 0 && v[265] == 0 && v[266] == 0x01 &&
              v[267] == 0x2C &&                      /* index 300 BE    */
              get64(v + 268) == 77 && get64(v + 276) == 0,
              "C2: owner = the fee coin's owner, amount - fee, native, "
              "tx_hash = intent_id, output_index 300, height, unlock 0");
    }
    /* SET (op 3, selector 3): pool + fee, bound to the observed counter */
    CHECK(ev.eff[1].op_id == 3u && ev.eff[1].effect_kind == DNA_EFFECT_SET &&
          ev.eff[1].precond_tag == DNA_EFFECT_PRE_EXISTS_VERSION &&
          ev.eff[1].expected_version == 1000 && ev.eff[1].key_len == 1 &&
          ev.buf[ev.key_off[1]] == 3 && ev.eff[1].value_len == 8 &&
          get64(ev.buf + ev.val_off[1]) == 1000 + FEE,
          "C2: SET the reward pool to pool + fee");
    /* DELETE (op 2): the fee coin */
    CHECK(ev.eff[2].op_id == 2u && ev.eff[2].effect_kind == DNA_EFFECT_DELETE &&
          ev.eff[2].precond_tag == DNA_EFFECT_PRE_EXISTS_VHASH &&
          ev.eff[2].key_len == 64 &&
          memcmp(ev.buf + ev.key_off[2], coin.nullifier, 64) == 0,
          "C2: DELETE the fee coin");
    {
        /* the DELETE is bound to the EXACT record P_fee read: its
         * expected_vhash is the value hash of that record, and a record
         * differing in one byte (the amount) gives a different hash. */
        uint8_t dvh[64], other_vh[64], other[UTXO_REC_LEN];
        memcpy(other, coin.record, UTXO_REC_LEN);
        put64(other + UTXO_AMT_OFF, FEE + 12346);
        CHECK(dna_effect_value_hash(coin.record, UTXO_REC_LEN, dvh) == 0 &&
              dna_effect_value_hash(other, UTXO_REC_LEN, other_vh) == 0 &&
              memcmp(dvh, other_vh, 64) != 0 &&
              memcmp(ev.eff[2].expected_vhash, dvh, 64) == 0,
              "C2: the DELETE's expected_vhash is the read record's value hash");
    }
    OK();

    /* remainder 0: no CREATE */
    put64(coin.record + UTXO_AMT_OFF, FEE);
    CHECK(nodus_rt_core_fee_charge_result(&coin, FEE, intent, 77, 1000,
                                          g_res, sizeof(g_res), &rl) == 0 &&
          dna_effect_result_decode(g_res, rl, &ev) == 0 &&
          ev.effect_count == 2 && ev.eff[0].op_id == 3u &&
          ev.eff[1].op_id == 2u,
          "C3: amount == fee creates no refund coin");
    CHECK(nodus_rt_core_fee_charge_result(&coin, 0, intent, 77, 1000, g_res,
                                          sizeof(g_res), &rl) == -2 &&
          nodus_rt_core_fee_charge_result(&coin, FEE + 1, intent, 77, 1000,
                                          g_res, sizeof(g_res), &rl) == -2,
          "C3: fee 0 and an uncovered fee are refused");
    OK();
    return 0;
}

/* ══ U — the verdict-reading refusals ═════════════════════════════════ */

static const nodus_domain_runtime_t *g_s6, *g_c6;
static nodus_domain_runtime_t g_s7, g_c7;

/* leg 0 SYSTEM `op` with `sys_call`, leg 1 CORE SYSFUND over one input */
static int sysfund_env(env_t *e, uint32_t op, const uint8_t *sys_call,
                       uint32_t sys_len, uint8_t core_kind) {
    uint8_t fund[1 + 64 + 1];
    static uint8_t keep[1 + 64 + 1];
    fund[0] = 1;
    memset(fund + 1, 0xA1, 64);
    fund[65] = 0;
    memcpy(keep, fund, sizeof(fund));
    leg_spec_t sp[2] = {
        { DNA_DOMAIN_SYSTEM, op, g_s6->ruleset_version,
          NODUS_RT_AUTHKIND_DSA87_MULTI_V1, sys_call, sys_len },
        { DNA_DOMAIN_CORE, DNA_CORERULE_SYSFUND, g_c6->ruleset_version,
          core_kind, keep, sizeof(keep) }
    };
    return env_make(e, 2, sp, FEE);
}

static uint32_t sys_call_v2(uint8_t *d, uint32_t op, const uint8_t owner[64]) {
    switch (op) {
    case DNA_SYSRULE_STAKE:
        memset(d, 0x5A, NODUS_V2_STAKE2_CALL_LEN);
        memcpy(d, owner, 64);
        d[NODUS_V2_STAKE2_CALL_LEN - 10] = 0;
        d[NODUS_V2_STAKE2_CALL_LEN - 9]  = 0;
        put64(d + NODUS_V2_STAKE2_CALL_LEN - 8, LOCK_AMT);
        return NODUS_V2_STAKE2_CALL_LEN;
    case DNA_SYSRULE_DELEGATE:
    case DNA_SYSRULE_UNDELEGATE:
        memcpy(d, owner, 64);
        memset(d + 64, 0x6B, 64);
        put64(d + 128, LOCK_AMT);
        return NODUS_V2_DELEG2_CALL_LEN;
    case DNA_SYSRULE_UNSTAKE:
        memset(d, 0x6B, 64);
        memcpy(d + 64, owner, 64);
        return NODUS_V2_UNSTAKE2_CALL_LEN;
    case DNA_SYSRULE_VALIDATOR_UPDATE:
        memset(d, 0x6B, 64);
        memcpy(d + 64, owner, 64);
        d[128] = 0;
        d[129] = 100;
        return NODUS_V2_VUPD2_CALL_LEN;
    case DNA_SYSRULE_STORAGE_REGISTER:
        memset(d, 0x5A, NODUS_V2_STREG_CALL_LEN);
        memcpy(d, owner, 64);
        put64(d + NODUS_V2_STREG_CALL_LEN - 8, LOCK_AMT);
        return NODUS_V2_STREG_CALL_LEN;
    default:
        return 0;
    }
}

/* the committed validator row of an UNSTAKE / VALIDATOR_UPDATE: id 0x6B,
 * owner g_own */
static uint16_t val_row(void) {
    memset(g_reads, 0, sizeof(g_reads));
    g_reads[0].present = 1;
    g_reads[0].value_len = 5389;                     /* RTN_VAL2_REC_LEN  */
    memset(g_reads[0].value, 0x6B, 64);
    memcpy(g_reads[0].value + 64, g_own, 64);
    return 1;
}

static int sys_exec(const nodus_domain_runtime_t *rt, const env_t *e,
                    uint16_t n_reads) {
    size_t rl = 0;
    return nodus_rt_system_exec(rt, &e->view, 0, &g_ctx, g_reads, n_reads,
                                g_res, sizeof(g_res), &rl);
}

static int test_u_system(void) {
    static const uint32_t ops[6] = {
        DNA_SYSRULE_STAKE, DNA_SYSRULE_DELEGATE, DNA_SYSRULE_UNDELEGATE,
        DNA_SYSRULE_STORAGE_REGISTER, DNA_SYSRULE_UNSTAKE,
        DNA_SYSRULE_VALIDATOR_UPDATE
    };
    static env_t e;
    static uint8_t call[8192];   /* STAKE v2 / STORAGE_REGISTER calls are
                                  * 7 301 / 7 299 bytes */
    nodus_rt_auth_verdict_t wrong, right;
    av_k1(&wrong, 1, g_oth, NULL);                   /* not the owner     */
    av_k1(&right, 1, g_own, NULL);                   /* the signed owner  */
    for (int k = 0; k < 6; k++) {
        const uint32_t op = ops[k];
        const uint32_t len = sys_call_v2(call, op, g_own);
        char what[120];
        CHECK(len > 0 && sysfund_env(&e, op, call, len,
                                     NODUS_RT_AUTHKIND_DSA87_MULTI_V1) == 0,
              "U1 envelope");
        const uint16_t nr = (op == DNA_SYSRULE_UNSTAKE ||
                             op == DNA_SYSRULE_VALIDATOR_UPDATE)
                                ? val_row() : 0;
        if (nr == 0) memset(g_reads, 0, sizeof(g_reads));

        ctx_set(&wrong);
        snprintf(what, sizeof(what), "U1 op %u: a signer that is not the "
                 "owner is -3 under generation 7", (unsigned)op);
        CHECK(sys_exec(&g_s7, &e, nr) == NODUS_RT_REFUSE_AUTHBIND, what);
        snprintf(what, sizeof(what), "U1 op %u: -1 under generation 6 "
                 "(byte-identical below 7)", (unsigned)op);
        CHECK(sys_exec(g_s6, &e, nr) == -1, what);

        ctx_set(&right);
        const int r7 = sys_exec(&g_s7, &e, nr);
        const int r6 = sys_exec(g_s6, &e, nr);
        snprintf(what, sizeof(what), "U1 op %u: the AUTHORIZED call is "
                 "never -3 and answers alike at 7 and 6", (unsigned)op);
        CHECK(r7 != NODUS_RT_REFUSE_AUTHBIND && r7 == r6, what);
    }
    OK();
    return 0;
}

static int test_u_name(void) {
    /* NAME_REGISTER "abc", price P, one input, no change */
    static env_t e;
    uint8_t call[1 + 3 + 8 + 1 + 64 + 1];
    size_t off = 0;
    call[off++] = 3;
    memcpy(call + off, "abc", 3);
    off += 3;
    put64(call + off, 1000);
    off += 8;
    call[off++] = 1;
    memset(call + off, 0xA1, 64);
    off += 64;
    call[off++] = 0;
    leg_spec_t sp = { DNA_DOMAIN_CORE, DNA_CORERULE_NAME_REGISTER,
                      g_c6->ruleset_version,
                      NODUS_RT_AUTHKIND_DSA87_MULTI_V1, call, (uint32_t)off };
    CHECK(env_make(&e, 1, &sp, FEE) == 0, "U2 envelope");

    nodus_rt_auth_verdict_t two, one;
    av_k1(&two, 2, g_sig, g_oth);                    /* two signers       */
    av_k1(&one, 1, g_sig, NULL);

    nodus_rt_read_req_t reqs[NODUS_RT_MAX_READS];
    uint16_t n = 0;
    ctx_set(&two);
    CHECK(nodus_rt_core_read_plan(&g_c7, &e.view, 0, &g_ctx, reqs,
                                  NODUS_RT_MAX_READS, &n) ==
              NODUS_RT_REFUSE_AUTHBIND,
          "U2: the read plan of a two-signer registration is -3 at 7");
    CHECK(nodus_rt_core_read_plan(g_c6, &e.view, 0, &g_ctx, reqs,
                                  NODUS_RT_MAX_READS, &n) == -1,
          "U2: -1 at generation 6");
    size_t rl = 0;
    memset(g_reads, 0, sizeof(g_reads));
    CHECK(nodus_rt_core_exec(&g_c7, &e.view, 0, &g_ctx, g_reads, 0, g_res,
                             sizeof(g_res), &rl) == NODUS_RT_REFUSE_AUTHBIND,
          "U2: the exec of a two-signer registration is -3 at 7");
    CHECK(nodus_rt_core_exec(g_c6, &e.view, 0, &g_ctx, g_reads, 0, g_res,
                             sizeof(g_res), &rl) == -1, "U2: -1 at 6");
    ctx_set(&one);
    CHECK(nodus_rt_core_read_plan(&g_c7, &e.view, 0, &g_ctx, reqs,
                                  NODUS_RT_MAX_READS, &n) ==
              nodus_rt_core_read_plan(g_c6, &e.view, 0, &g_ctx, reqs,
                                      NODUS_RT_MAX_READS, &n) &&
          nodus_rt_core_read_plan(&g_c7, &e.view, 0, &g_ctx, reqs,
                                  NODUS_RT_MAX_READS, &n) !=
              NODUS_RT_REFUSE_AUTHBIND,
          "U2: the single-signer plan answers alike at 7 and 6, never -3");
    OK();
    return 0;
}

static int test_u_payer(void) {
    /* SYSFUND under a kind-3 payer that is not the SYSTEM call's owner */
    static env_t e;
    uint8_t call[512];
    const uint32_t len = sys_call_v2(call, DNA_SYSRULE_DELEGATE, g_own);
    CHECK(sysfund_env(&e, DNA_SYSRULE_DELEGATE, call, len,
                      NODUS_RT_AUTHKIND_DSA87_MSIG_V1) == 0, "U3 envelope");
    nodus_rt_auth_verdict_t av;
    av_k3(&av, g_vault, 1);                          /* vault != g_own    */
    ctx_set(&av);
    memset(g_reads, 0, sizeof(g_reads));
    rd_row(&g_reads[0], g_vault_hex, FEE + LOCK_AMT, 1, 0);
    g_reads[1].present = 1;
    g_reads[1].value_len = 8;
    put64(g_reads[1].value, 1000);
    size_t rl = 0;
    CHECK(nodus_rt_core_exec(&g_c7, &e.view, 1, &g_ctx, g_reads, 2, g_res,
                             sizeof(g_res), &rl) == NODUS_RT_REFUSE_AUTHBIND,
          "U3: a payer vault that is not the signed owner is -3 at 7");
    CHECK(nodus_rt_core_exec(g_c6, &e.view, 1, &g_ctx, g_reads, 2, g_res,
                             sizeof(g_res), &rl) == -1, "U3: -1 at 6");
    OK();
    return 0;
}

static int test_u_spend(void) {
    static env_t e;
    uint8_t call[1 + 64 + 1 + 232];
    const uint8_t fill[1] = { 0xA1 };
    leg_spec_t sp = { DNA_DOMAIN_CORE, DNA_CORERULE_SPEND,
                      g_c6->ruleset_version,
                      NODUS_RT_AUTHKIND_DSA87_MULTI_V1, call, 0 };
    sp.call_len = spend_call(call, 1, fill, 1000);
    CHECK(env_make(&e, 1, &sp, FEE) == 0, "U4 envelope");
    nodus_rt_auth_verdict_t av;
    size_t rl = 0;

    /* U4 — the input is another key's */
    av_k1(&av, 1, g_sig, NULL);
    ctx_set(&av);
    memset(g_reads, 0, sizeof(g_reads));
    rd_row(&g_reads[0], g_oth_hex, 1000 + FEE, 1, 0);
    g_reads[1].present = 1; g_reads[1].value_len = 8; put64(g_reads[1].value, 5);
    CHECK(nodus_rt_core_exec(&g_c7, &e.view, 0, &g_ctx, g_reads, 2, g_res,
                             sizeof(g_res), &rl) == NODUS_RT_REFUSE_AUTHBIND,
          "U4: an input the verdict does not own is -3 at 7");
    CHECK(nodus_rt_core_exec(g_c6, &e.view, 0, &g_ctx, g_reads, 2, g_res,
                             sizeof(g_res), &rl) == -1, "U4: -1 at 6");

    /* the control: an AUTHORIZED failure (conservation off by one) is -1
     * at 7 — it stays charged */
    rd_row(&g_reads[0], g_sig_hex, 1000 + FEE + 1, 1, 0);
    CHECK(nodus_rt_core_exec(&g_c7, &e.view, 0, &g_ctx, g_reads, 2, g_res,
                             sizeof(g_res), &rl) == -1 &&
          nodus_rt_core_exec(g_c6, &e.view, 0, &g_ctx, g_reads, 2, g_res,
                             sizeof(g_res), &rl) == -1,
          "U4 control: a genuinely authorized execution failure is -1 at "
          "both generations (charged)");
    /* and the exact-value call applies at both */
    rd_row(&g_reads[0], g_sig_hex, 1000 + FEE, 1, 0);
    CHECK(nodus_rt_core_exec(&g_c7, &e.view, 0, &g_ctx, g_reads, 2, g_res,
                             sizeof(g_res), &rl) == 0 &&
          nodus_rt_core_exec(g_c6, &e.view, 0, &g_ctx, g_reads, 2, g_res,
                             sizeof(g_res), &rl) == 0,
          "U4 control: the authorized, balanced SPEND applies at both");
    OK();

    /* U5 — a kind-3 leg carries a descriptor that owns no input: the
     * input is the SIGNER's own (owned), the satisfied descriptor owns
     * none */
    {
        static env_t e3;
        leg_spec_t sp3 = sp;
        sp3.kind = NODUS_RT_AUTHKIND_DSA87_MSIG_V1;
        CHECK(env_make(&e3, 1, &sp3, FEE) == 0, "U5 envelope");
        nodus_rt_auth_verdict_t a3;
        av_k3(&a3, g_vault, 1);
        memcpy(a3.signer_fp[0], g_sig, 64);          /* signer owns coin  */
        ctx_set(&a3);
        CHECK(nodus_rt_core_exec(&g_c7, &e3.view, 0, &g_ctx, g_reads, 2,
                                 g_res, sizeof(g_res), &rl) ==
                  NODUS_RT_REFUSE_AUTHBIND,
              "U5: a carried descriptor that owns no input is -3 at 7");
        CHECK(nodus_rt_core_exec(g_c6, &e3.view, 0, &g_ctx, g_reads, 2,
                                 g_res, sizeof(g_res), &rl) == -1,
              "U5: -1 at 6");
    }
    OK();
    return 0;
}

static int test_u_cc(void) {
    /* CHAIN_CONFIG: a verdict with no committee approvals */
    static env_t e;
    uint8_t call[41];
    memset(call, 0, sizeof(call));
    call[0] = 4;
    leg_spec_t sp = { DNA_DOMAIN_SYSTEM, DNA_SYSRULE_CHAIN_CONFIG,
                      g_s6->ruleset_version,
                      NODUS_RT_AUTHKIND_DSA87_MULTI_V1, call, sizeof(call) };
    CHECK(env_make(&e, 1, &sp, 0) == 0, "U6 envelope");
    nodus_rt_auth_verdict_t av;
    av_k1(&av, 1, g_sig, NULL);                      /* committee_n == 0  */
    ctx_set(&av);
    memset(g_reads, 0, sizeof(g_reads));
    CHECK(sys_exec(&g_s7, &e, 0) == NODUS_RT_REFUSE_AUTHBIND,
          "U6: a CHAIN_CONFIG verdict without a committee quorum is -3 at 7");
    CHECK(sys_exec(g_s6, &e, 0) == -1, "U6: -1 at generation 6");
    OK();
    return 0;
}

static int stub_read(void *c, uint32_t op, const uint8_t *key,
                     uint16_t key_len, nodus_rt_read_res_t *res) {
    (void)c; (void)op; (void)key; (void)key_len; (void)res;
    return -2;
}

static int stub_gas(void *c, uint64_t gas_limit, uint64_t n_access_keys) {
    (void)c; (void)gas_limit; (void)n_access_keys;
    return -2;
}

/* the paired envelope [CORE EVMFUND (role FEE, one input), EVM CALL]:
 * the pairing rule's bytes (nodus_rt_evm_pair_check) and an 81-byte CALL
 * head (ver ‖ to ‖ value ‖ gas ‖ nonce) the EVMFUND leg's sibling decode
 * accepts */
static int evm_env(env_t *e) {
    static uint8_t fund[2 + 1 + 64 + 1];
    static uint8_t evm[81];
    fund[0] = (uint8_t)NODUS_RT_EVMFUND_CALL_VER;
    fund[1] = nodus_rt_evm_role_for_op(NODUS_RT_EVM_CALL);
    fund[2] = 1;
    memset(fund + 3, 0xA1, 64);
    fund[67] = 0;
    memset(evm, 0, sizeof(evm));
    evm[0] = (uint8_t)NODUS_RT_EVM_CALL_VER;
    leg_spec_t sp[2] = {
        { DNA_DOMAIN_CORE, DNA_CORERULE_EVMFUND, g_c6->ruleset_version,
          NODUS_RT_AUTHKIND_DSA87_MULTI_V1, fund, sizeof(fund) },
        { DNA_DOMAIN_EVM, NODUS_RT_EVM_CALL, 1,
          NODUS_RT_AUTHKIND_DSA87_MULTI_V1, evm, sizeof(evm) }
    };
    return env_make(e, 2, sp, FEE);
}

static int test_u_evm(void) {
    static env_t e;
    CHECK(evm_env(&e) == 0 && nodus_rt_evm_pair_check(&e.view) == 0,
          "U7 envelope: the pairing rule accepts it");

    /* U3b — the EVMFUND leg's input ownership (the CORE side): the input
     * is another key's */
    nodus_rt_auth_verdict_t sig;
    av_k1(&sig, 1, g_sig, NULL);
    ctx_set(&sig);
    memset(g_reads, 0, sizeof(g_reads));
    rd_row(&g_reads[0], g_oth_hex, 1000 + FEE, 1, 0);
    g_reads[1].present = 1; g_reads[1].value_len = 8; put64(g_reads[1].value, 5);
    size_t rl = 0;
    CHECK(nodus_rt_core_exec(&g_c7, &e.view, 0, &g_ctx, g_reads, 2, g_res,
                             sizeof(g_res), &rl) == NODUS_RT_REFUSE_AUTHBIND,
          "U3b: an EVMFUND input the verdict does not own is -3 at 7");
    CHECK(nodus_rt_core_exec(g_c6, &e.view, 0, &g_ctx, g_reads, 2, g_res,
                             sizeof(g_res), &rl) == -1, "U3b: -1 at 6");

    /* U7 — the EVM prologue. nodus_rt_evm_exec ignores its `rt` argument
     * (one compiled entry across generations; the judging generation is
     * the ctx's rule_generation), so NULL is passed. The reader needs both
     * functions for the prologue's argument check; the stubs are never
     * called before the verdict refusal (a call would be a node fault, -2,
     * and fail the checks). */
    nodus_rt_v2_reader_t rdr;
    memset(&rdr, 0, sizeof(rdr));
    rdr.read = stub_read;
    rdr.declare_gas = stub_gas;
    nodus_rt_v2_out_t out;

    /* (a) two verified signers on the EVM leg */
    nodus_rt_auth_verdict_t two;
    av_k1(&two, 2, g_sig, g_oth);
    ctx_set(&two);
    g_ctx.env_auths = g_av;
    g_ctx.env_auth_count = 2;
    g_ctx.rule_generation = NODUS_RT_GEN_SLASH;
    CHECK(nodus_rt_evm_exec(NULL, &e.view, 1, &g_ctx, &rdr, &out) ==
              NODUS_RT_REFUSE_AUTHBIND,
          "U7a: two verified signers on the EVM leg are -3 when the engine "
          "judges under generation 7");
    if (out.release) out.release(&out);
    g_ctx.rule_generation = 0;
    CHECK(nodus_rt_evm_exec(NULL, &e.view, 1, &g_ctx, &rdr, &out) == -1,
          "U7a: -1 below generation 7 (rule_generation 0)");
    if (out.release) out.release(&out);

    /* (b) the cross-leg signer binding: the EVM leg's one signer (g_sig)
     * is NOT a signer of the CORE EVMFUND leg (g_oth) — a swapped auth */
    av_k1(&g_av[0], 1, g_oth, NULL);                 /* CORE EVMFUND leg  */
    av_k1(&g_av[1], 1, g_sig, NULL);                 /* EVM leg           */
    ctx_set(&g_av[1]);
    g_ctx.env_auths = g_av;
    g_ctx.env_auth_count = 2;
    g_ctx.rule_generation = NODUS_RT_GEN_SLASH;
    CHECK(nodus_rt_evm_exec(NULL, &e.view, 1, &g_ctx, &rdr, &out) ==
              NODUS_RT_REFUSE_AUTHBIND,
          "U7b: an EVM sender that does not sign the funding leg is -3 at 7");
    if (out.release) out.release(&out);
    g_ctx.rule_generation = 0;
    CHECK(nodus_rt_evm_exec(NULL, &e.view, 1, &g_ctx, &rdr, &out) == -1,
          "U7b: -1 below generation 7");
    if (out.release) out.release(&out);

    /* (c) control: the EVM sender IS a signer of the funding leg — the
     * answer is the same at both settings and never -3 */
    av_k1(&g_av[0], 1, g_sig, NULL);
    ctx_set(&g_av[1]);
    g_ctx.env_auths = g_av;
    g_ctx.env_auth_count = 2;
    g_ctx.rule_generation = NODUS_RT_GEN_SLASH;
    const int r7 = nodus_rt_evm_exec(NULL, &e.view, 1, &g_ctx, &rdr, &out);
    if (out.release) out.release(&out);
    g_ctx.rule_generation = 0;
    const int r0 = nodus_rt_evm_exec(NULL, &e.view, 1, &g_ctx, &rdr, &out);
    if (out.release) out.release(&out);
    CHECK(r7 != NODUS_RT_REFUSE_AUTHBIND && r7 == r0,
          "U7c: a bound signer is never -3 and answers alike at both");
    OK();
    return 0;
}

int main(void) {
    memset(g_sig, 0x11, 64);
    memset(g_oth, 0x22, 64);
    memset(g_own, 0x33, 64);
    memset(g_vault, 0x44, 64);
    hex_of(g_sig, g_sig_hex);
    hex_of(g_oth, g_oth_hex);
    hex_of(g_vault, g_vault_hex);

    g_s6 = nodus_runtime_for_generation(NODUS_RT_GEN_TRIE, DNA_DOMAIN_SYSTEM);
    g_c6 = nodus_runtime_for_generation(NODUS_RT_GEN_TRIE, DNA_DOMAIN_CORE);
    if (!g_s6 || !g_c6) {
        fprintf(stderr, "the generation-6 runtimes are not compiled\n");
        return 1;
    }
    g_s7 = *g_s6;
    g_c7 = *g_c6;
    g_s7.generation = g_c7.generation = NODUS_RT_GEN_SLASH;

    if (test_pfee() != 0) return 1;
    if (test_charge() != 0) return 1;
    if (test_u_system() != 0) return 1;
    if (test_u_name() != 0) return 1;
    if (test_u_payer() != 0) return 1;
    if (test_u_spend() != 0) return 1;
    if (test_u_cc() != 0) return 1;
    if (test_u_evm() != 0) return 1;
    printf("test_hf10_z04: %d checks passed\n", g_checks);
    return 0;
}
