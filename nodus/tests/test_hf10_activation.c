/**
 * @file nodus/tests/test_hf10_activation.c
 * @brief HF-10 WP7, plan rows T-9 (param 26) and T-5 (the generation-7
 *        edge), plus the generation-7 rows the earlier packages could not
 *        reach before a registry resolved to generation 7: the penalty
 *        phase 6d' on a real generation-7 chain.
 *
 * Plan docs/plans/approved/2026-12-04-hf10.md §4.1 (generation 7, param
 * 26, D7, grace class), §4.2 (the edge, steps 1-7 and the boundary row),
 * §4.3 (S21 and the second capture gate), §4.4 (cmt-layer gating), §5.5,
 * §6.5, §14 P-1 (approved 2026-12-04 as listed), §15 T-5 / T-9, §16 WP7.
 *
 * ── WHAT IT PROVES ──────────────────────────────────────────────────────
 *  A. TABLE: generation 7 is compiled — two slots (SYSTEM, CORE) right
 *     after GEN_TRIE (index 13-14), no EVM slot; SYSTEM v13 / CORE v12,
 *     each the generation-6 descriptor with ONLY ruleset_version moved;
 *     same hooks, adapters, allowlists; its own sealed SYSTEM policy with
 *     the generation-6 digest; NODUS_RT_GEN_MAX == NODUS_RT_GEN_SLASH;
 *     the descriptor hash re-derives each pin; selfcheck() == 0 (which
 *     includes the D7 re-derivation and the "pre-A envelopes are dead at
 *     A" rule for generation 7).
 *  B. THE LITERAL: dna_rolegen_vote_digest(7, 6, S7, C7, 1, owner, [1, 100,
 *     3, 84, 83 E - 1, 1]) == nodus_runtime_gen7_vote_digest ==
 *     DNAC_CFG_RULESET_GEN_SLASH_D; D7 <= INT64_MAX and differs from every
 *     earlier vote literal. (The hex KAT is test_hf10_kat.c, T-4.)
 *  C. PARAM 26 (T-9): scalar — D7 accepted, D7 +- 1, 0, D6, every earlier
 *     literal and UINT64_MAX refused; params 9 / 18 / 22 / 24 refuse D7;
 *     the window shape binds; grace SAFETY and not param 22's ERGONOMIC;
 *     the vote is on the consensus-read list; stateful matrix — accepted
 *     only with HF-2 on, judging generation EXACTLY 6, A-1 and A not epoch
 *     boundaries, A != 0, each single violation refused (generations 0-5
 *     and 7 too); the single-use fact (a) refuses a second vote.
 *  D. THE EDGE ON A REAL CHAIN (T-5, production runtimes, EVM-enabled
 *     build; a seeded S21 chain climbing 1 -> 2 -> 3 -> 4 -> 5 -> 6 by
 *     params 9 / 14 / 18 / 22 / 24, then param 26 at A7 = HA + 3):
 *     before A7 - 1 the registry is generation 6, the second gate reads 0
 *     and v2_trie_roots has no row of legs 9-13 (and the gen-6 edge was
 *     passed on an S21 database); a token row written between blocks
 *     leaves ONE dirty key of leg 2; block A7 - 1 commits and then
 *       (a) the registry is SYSTEM v13 / CORE v12 with the compiled
 *           generation-7 hashes, both resolving generation 7;
 *       (b) the engine reported the edge (out_gen7_edge 1) — the flag the
 *           FinalizeBlock evidence-parameter update is driven from;
 *       (c) the second gate reads 1, both dirty tables are empty, the S20
 *           shape (24 triggers) and the S21 shape (18 + 3 triggers, 42 in
 *           all) are intact;
 *       (d) v2_trie_roots has a row for each of legs 9-13, and EVERY leg
 *           1-13 equals this test's recomputation (incremental ==
 *           full-rebuild == stored); the leg-2 key captured earlier in
 *           A7 - 1 was KEPT by the edge and FLUSHED by 8-pre (the root
 *           moved and equals the recomputation including the planted row);
 *       (e) the committed SYSTEM root is "NDS.SYS.v8" (== nodus_witness_
 *           system_root_v8, not v7) and CORE is "NDS.CORE.v4";
 *     block A7 (idle) commits under generation 7 with the flag 0 (the
 *     edge runs once).
 *  E. BRANCHES OF STEP 2 AND THE TRIE STEP (each a node FAULT with the
 *     database byte-identical, v2x_cmt_fault_why): the row's value D7 + 1;
 *     schema S20 (no S21 migration); a registry at generation 5 (the
 *     param-24 row absent); one of the 18 S21 triggers dropped (the 42
 *     check). The build-without-generation-7 branch and the unreadable
 *     param-26 row are not reachable here (see HOW IT CAN LIE).
 *  F. THE PENALTY PHASE 6d' ON GENERATION 7 (T-3 / T-13 rows WP3 could not
 *     reach): a block at A7 + 1 carrying a duplicate-vote Misbehavior of a
 *     genesis validator and its evidence item writes ONE v2_slash_record
 *     row (kind 1, status 1, cut boundary the first boundary above the
 *     block) and ONE v2_evidence_committed row (hash and the evidence's own
 *     height), the L11 / L12 leg roots equal their recomputation and are
 *     not the empty root, and the block commits (SYSTEM touched); the SAME
 *     list in block A7 - 1 — the edge block, judged by the generation at
 *     its START, 6 — writes NO row and the two legs stay empty.
 *
 * ── WHAT IT REQUIRES ────────────────────────────────────────────────────
 * Compile flag NODUS_EVM_ENABLED (generations 3-7 exist only there; the
 * target is registered only in that configuration). The chain sections D-F
 * need the compiled epoch length E > A7 + 3 (A7 = HA + 3 with HA = 14, or
 * 13 at E <= 16: the first boundary must lie after block A7 + 1); at the
 * short-epoch setting (E = 15) they print SKIP and are NOT run — missing
 * coverage, never a pass (plan §15 T-11 / §16 WP9 put the short-epoch
 * harness run there).
 * Sections A-C run at every epoch length. No environment, no fault
 * injection.
 *
 * ── WHAT IT LEAVES BEHIND ───────────────────────────────────────────────
 * /tmp/test_hf10_activation_XXXXXX per chain, removed on exit (a failed
 * CHECK leaves one).
 *
 * ── HOW IT CAN LIE ──────────────────────────────────────────────────────
 *  - The generation-7 pins and D7 are the C code's own: this file compares
 *    the table, the constructor and the compiled literal with each other
 *    (the hex literals and the independent oracle are test_hf10_kat.c /
 *    WP9).
 *  - The single-use rule of param 26 is tested on the pure rule with a
 *    hand-set fact (section C); that the engine derives the fact
 *    (env_ruleset_gen_slash_voted) and the SYSTEM exec transfers it is
 *    the source read, not this file (test_hf9_edge case L is the
 *    block-path shape for param 24).
 *  - The evidence-parameter update itself (nodus_witness_cmt_app.c,
 *    FinalizeBlock answers has_consensus_param_updates for N, D) is driven
 *    by the engine flag asserted in D(b); the app function is not called
 *    here (it needs a live cometbft host). The reading side (N, D from the
 *    vote-bound constants) is the evidence pool's, WP2.
 *  - D's idle blocks carry no items: Z-04 (a failed item pays its fee) at
 *    generation 7 on the engine path is NOT driven here — it needs a
 *    signed envelope on a seeded UTXO; the hook-level rows are
 *    test_hf10_z04.c. Listed in the WP7 report.
 *  - Phase 6d' is driven with a hand-built Misbehavior (the host's
 *    hand-off shape, test_v2_slash.c mk_mis); the host that builds it from
 *    verified evidence is WP2's.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#define NODUS_WITNESS_INTERNAL_API 1

#include "witness/nodus_witness.h"
#include "witness/nodus_witness_db.h"
#include "witness/nodus_witness_runtime.h"
#include "witness/nodus_witness_roots_v2.h"
#include "witness/nodus_witness_v2_apply.h"
#include "witness/nodus_witness_v2_claims.h"
#include "witness/nodus_witness_v2_epoch.h"
#include "witness/nodus_witness_v2_schema.h"
#include "witness/nodus_witness_v2_slash.h"
#include "witness/nodus_witness_v2_trie.h"
#include "nodus/nodus_chain_config.h"

#include "dnac/dnac.h"
#include "dnac/cmt_pb.h"
#include "dnac/domain_wire.h"
#include "dnac/ledger_ids.h"
#include "dnac/ledger_roots_v2.h"
#include "crypto/hash/qgp_sha3.h"

#include "v2_genesis_fixture.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sqlite3.h>
#include <unistd.h>

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "CHECK failed at %s:%d: %s\n", \
                __FILE__, __LINE__, (msg)); \
        return 1; \
    } \
    g_checks++; \
} while (0)

static int g_checks = 0;

#define E_LEN   ((uint64_t)DNAC_EPOCH_LENGTH)
#define GRACE_E ((uint64_t)DNAC_CHAIN_CONFIG_GRACE_ERGONOMIC_BLOCKS)
#define GRACE_S ((uint64_t)DNAC_CHAIN_CONFIG_GRACE_SAFETY_BLOCKS)

/* the HF-9 ladder of test_hf9_edge.c / test_v2_slash_chain.c (params 9 / 14
 * / 18 / 22 / 24 at these blocks); HA = 14 above E = 16, 13 below */
#define H9 3u
#define HE 5u
#define HS 8u
#define H5 11u
#define HA (E_LEN > 16u ? 14u : 13u)
/* the param-26 row's effective block A7: A7 - 1 is the edge block */
#define A7 (HA + 3u)

/* ══ A. the compiled generation 7 ══════════════════════════════════════ */

static int desc_same_but_version(const dna_ruleset_desc_t *a,
                                 const dna_ruleset_desc_t *b) {
    return a->descriptor_version == b->descriptor_version &&
           a->domain_id == b->domain_id &&
           memcmp(a->name, b->name, sizeof(a->name)) == 0 &&
           a->runtime_abi == b->runtime_abi &&
           a->rule_count == b->rule_count &&
           memcmp(a->rule_ids, b->rule_ids,
                  a->rule_count * sizeof(a->rule_ids[0])) == 0 &&
           a->tx_type_count == b->tx_type_count &&
           memcmp(a->tx_types, b->tx_types, a->tx_type_count) == 0 &&
           memcmp(a->meter_policy_digest, b->meter_policy_digest, 64) == 0;
}

static int t_table(void) {
    CHECK(NODUS_RT_GEN_SLASH == 7u &&
          NODUS_RT_GEN_SLASH_BASE == NODUS_RT_GEN_TRIE, "constants");
    CHECK(NODUS_RT_GEN_MAX == NODUS_RT_GEN_SLASH, "GEN_MAX is generation 7");
    CHECK(nodus_runtime_generation_count() == 7u, "seven generations");
    size_t n_all = 0, n7 = 0, n6 = 0;
    const nodus_domain_runtime_t *all = nodus_runtime_all_table(&n_all);
    const nodus_domain_runtime_t *g7 =
        nodus_runtime_generation_table(NODUS_RT_GEN_SLASH, &n7);
    const nodus_domain_runtime_t *g6 =
        nodus_runtime_generation_table(NODUS_RT_GEN_TRIE, &n6);
    CHECK(all && n_all == 15u, "fifteen slots");
    CHECK(g6 && n6 == 2u && g6 == &all[11], "generation 6 at 11-12");
    CHECK(g7 && n7 == 2u && g7 == &all[13], "generation 7 at 13-14");
    CHECK(g7[0].domain_id == DNA_DOMAIN_SYSTEM &&
          g7[1].domain_id == DNA_DOMAIN_CORE, "SYSTEM then CORE");
    CHECK(g7[0].generation == NODUS_RT_GEN_SLASH &&
          g7[1].generation == NODUS_RT_GEN_SLASH, "generation field");
    CHECK(nodus_runtime_for_generation(NODUS_RT_GEN_SLASH, DNA_DOMAIN_EVM)
          == NULL, "no EVM slot at generation 7");
    CHECK(g6[0].ruleset_version == 12u && g6[1].ruleset_version == 11u,
          "generation 6 is v12 / v11");
    CHECK(g7[0].ruleset_version == 13u && g7[1].ruleset_version == 12u,
          "generation 7 is v13 / v12");
    CHECK(g7[0].descriptor.ruleset_version == 13u &&
          g7[1].descriptor.ruleset_version == 12u, "descriptor versions");
    CHECK(desc_same_but_version(&g7[0].descriptor, &g6[0].descriptor) &&
          desc_same_but_version(&g7[1].descriptor, &g6[1].descriptor),
          "descriptors differ from generation 6's only in the version");
    for (int k = 0; k < 2; k++) {
        CHECK(g7[k].runtime_kind == g6[k].runtime_kind &&
              g7[k].runtime_abi == g6[k].runtime_abi &&
              g7[k].allowed_auth_kinds == g6[k].allowed_auth_kinds &&
              g7[k].admit == g6[k].admit && g7[k].tx_cost == g6[k].tx_cost &&
              g7[k].auth == g6[k].auth &&
              g7[k].read_plan == g6[k].read_plan &&
              g7[k].exec == g6[k].exec &&
              g7[k].state_root == g6[k].state_root &&
              g7[k].payload_root == g6[k].payload_root &&
              g7[k].asset_check == g6[k].asset_check &&
              g7[k].claim_apply == g6[k].claim_apply &&
              g7[k].invariant == g6[k].invariant &&
              g7[k].state_init == g6[k].state_init &&
              g7[k].adapter == g6[k].adapter, "hooks carried unchanged");
    }
    CHECK(g7[0].meter_policy != NULL && g7[1].meter_policy == NULL,
          "SYSTEM carries the policy, CORE none");
    CHECK(g7[0].meter_policy != g6[0].meter_policy,
          "the SYSTEM policy is generation 7's own sealed object");
    CHECK(memcmp(g7[0].descriptor.meter_policy_digest,
                 g6[0].descriptor.meter_policy_digest, 64) == 0,
          "the same op set: the generation-6 policy digest");
    CHECK(memcmp(g7[0].ruleset_hash, g6[0].ruleset_hash, 64) != 0 &&
          memcmp(g7[1].ruleset_hash, g6[1].ruleset_hash, 64) != 0,
          "the pins moved");
    {
        uint8_t h[64];
        CHECK(dna_ruleset_desc_hash(&g7[0].descriptor, h) == 0 &&
              memcmp(h, g7[0].ruleset_hash, 64) == 0, "SYSTEM pin re-derives");
        CHECK(dna_ruleset_desc_hash(&g7[1].descriptor, h) == 0 &&
              memcmp(h, g7[1].ruleset_hash, 64) == 0, "CORE pin re-derives");
    }
    CHECK(nodus_runtime_lookup(DNA_DOMAIN_SYSTEM, g7[0].runtime_kind,
                               g7[0].runtime_abi, 13, g7[0].ruleset_hash)
          == &g7[0], "SYSTEM v13 tuple resolves");
    CHECK(nodus_runtime_lookup(DNA_DOMAIN_CORE, g7[1].runtime_kind,
                               g7[1].runtime_abi, 12, g7[1].ruleset_hash)
          == &g7[1], "CORE v12 tuple resolves");
    CHECK(nodus_runtime_lookup(DNA_DOMAIN_SYSTEM, g6[0].runtime_kind,
                               g6[0].runtime_abi, 12, g6[0].ruleset_hash)
          == &g6[0], "generation 6's SYSTEM tuple still resolves");
    CHECK(nodus_witness_runtime_selfcheck() == 0, "selfcheck (incl. D7)");
    return 0;
}

/* ══ B. the literal D7 ═════════════════════════════════════════════════ */

static int t_literal(void) {
    static const uint8_t owner[] = DNAC_HF6_FOUNDATION_OWNER;
    _Static_assert(sizeof(owner) == 64, "the compiled owner is 64 bytes");
    const nodus_domain_runtime_t *s =
        nodus_runtime_for_generation(NODUS_RT_GEN_SLASH, DNA_DOMAIN_SYSTEM);
    const nodus_domain_runtime_t *c =
        nodus_runtime_for_generation(NODUS_RT_GEN_SLASH, DNA_DOMAIN_CORE);
    CHECK(s && c, "generation 7 resolves");
    const uint64_t k[6] = {
        DNAC_HF10_BASE_CUT_NUM, DNAC_HF10_BASE_CUT_DEN, DNAC_HF10_CORR_MULT,
        DNAC_HF10_WINDOW_EPOCHS, (uint64_t)DNAC_HF10_MAX_AGE_BLOCKS,
        (uint64_t)DNAC_HF10_MAX_AGE_DURATION_NS };
    CHECK(k[0] == 1 && k[1] == 100 && k[2] == 3 && k[3] == 84 &&
          k[4] == 83u * E_LEN - 1u && k[5] == 1, "[1, 100, 3, 84, 83E-1, 1]");
    CHECK(DNAC_HF10_SWITCH_SPEC_VERSION == 1u, "spec version 1");
    uint64_t d0 = 0, w = 0;
    CHECK(dna_rolegen_vote_digest(NODUS_RT_GEN_SLASH, NODUS_RT_GEN_SLASH_BASE,
                                  s->ruleset_hash, c->ruleset_hash,
                                  DNAC_HF10_SWITCH_SPEC_VERSION, owner, k, 6,
                                  &d0) == 0, "constructor");
    CHECK(nodus_runtime_gen7_vote_digest(&w) == 0 && w == d0,
          "wrapper == constructor");
    CHECK(d0 == (uint64_t)DNAC_CFG_RULESET_GEN_SLASH_D,
          "constructor == the compiled literal");
    CHECK(nodus_runtime_gen7_vote_digest(NULL) == -1, "NULL refused");
    CHECK((uint64_t)DNAC_CFG_RULESET_GEN_SLASH_D <= 0x7FFFFFFFFFFFFFFFULL,
          "D7 fits int64");
    CHECK((uint64_t)DNAC_CFG_RULESET_GEN_SLASH_D !=
              (uint64_t)DNAC_CFG_RULESET_GEN_TRIE_D &&
          (uint64_t)DNAC_CFG_RULESET_GEN_SLASH_D !=
              (uint64_t)DNAC_CFG_RULESET_GEN_ROOTS_D &&
          (uint64_t)DNAC_CFG_RULESET_GEN_SLASH_D !=
              (uint64_t)DNAC_CFG_RULESET_GEN_ROLES_D &&
          (uint64_t)DNAC_CFG_RULESET_GEN_SLASH_D !=
              (uint64_t)DNAC_CFG_RULESET_GEN2_D2 &&
          (uint64_t)DNAC_CFG_RULESET_GEN_SLASH_D !=
              (uint64_t)DNAC_CFG_EVM_ACTIVE_D &&
          (uint64_t)DNAC_CFG_RULESET_GEN_SLASH_D !=
              (uint64_t)DNAC_CFG_MLDSA_ACTIVE_D, "differs from every vote");
    return 0;
}

/* ══ C. the param-26 vote rules (T-9) ══════════════════════════════════ */

/* the smallest effective >= floor_h whose A-1 and A are both off an epoch
 * boundary */
static uint64_t eff_ok(uint64_t floor_h) {
    uint64_t e = floor_h;
    for (;;) {
        int b1 = ((e - 1u) != 0) && ((e - 1u) % E_LEN) == 0;
        int b0 = (e % E_LEN) == 0;
        if (!b1 && !b0) return e;
        e++;
    }
}

static int t_param26(void) {
    const uint8_t P = (uint8_t)DNAC_CFG_RULESET_GEN_SLASH;
    const uint64_t D7 = (uint64_t)DNAC_CFG_RULESET_GEN_SLASH_D;
    CHECK(P == 26u && DNAC_CFG_PARAM_MAX_ID == 26, "param id 26 is the last");
    CHECK(dnac_cfg_param_read_by_consensus(P), "26 is read by consensus");
    CHECK(!nodus_chain_config_param_unknown(26) &&
          nodus_chain_config_param_unknown(27), "26 known, 27 unknown");
    /* scalar: exactly D7 */
    CHECK(nodus_chain_config_scalar_rules(P, D7, 1, 5000, 4000, 7) == 0,
          "D7 accepted");
    {
        const uint64_t bad[] = {
            D7 + 1u, D7 - 1u, 0u,
            (uint64_t)DNAC_CFG_RULESET_GEN_TRIE_D,
            (uint64_t)DNAC_CFG_RULESET_GEN_ROOTS_D,
            (uint64_t)DNAC_CFG_RULESET_GEN_ROLES_D,
            (uint64_t)DNAC_CFG_RULESET_GEN2_D2,
            (uint64_t)DNAC_CFG_EVM_ACTIVE_D,
            (uint64_t)DNAC_CFG_MLDSA_ACTIVE_D, UINT64_MAX };
        for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
            CHECK(nodus_chain_config_scalar_rules(P, bad[i], 1, 5000, 4000,
                                                  7) == -1,
                  "every other value refused");
    }
    {
        const uint8_t others[] = { (uint8_t)DNAC_CFG_RULESET_GEN2,
                                   (uint8_t)DNAC_CFG_RULESET_GEN_ROLES,
                                   (uint8_t)DNAC_CFG_RULESET_GEN_ROOTS,
                                   (uint8_t)DNAC_CFG_RULESET_GEN_TRIE };
        for (size_t i = 0; i < sizeof(others); i++)
            CHECK(nodus_chain_config_scalar_rules(others[i], D7, 1, 5000,
                                                  4000, 7) == -1,
                  "the other ruleset votes refuse D7");
    }
    CHECK(nodus_chain_config_scalar_rules(P, D7, 0, 5000, 4000, 7) == -1,
          "the window shape still applies");
    /* grace: SAFETY (the param-24 class, P-1 approved) */
    CHECK(nodus_chain_config_grace_for_param(P) == GRACE_S, "grace SAFETY");
    CHECK(nodus_chain_config_grace_for_param(P) ==
          nodus_chain_config_grace_for_param(
              (uint8_t)DNAC_CFG_RULESET_GEN_TRIE), "= param 24's class");
    if (GRACE_S != GRACE_E)
        CHECK(nodus_chain_config_grace_for_param(P) !=
              nodus_chain_config_grace_for_param(
                  (uint8_t)DNAC_CFG_RULESET_GEN_ROOTS),
              "not param 22's ERGONOMIC class");
    /* stateful matrix */
    {
        const uint64_t ok_eff = eff_ok(40u);
        nodus_cc_state_facts_t f;
        memset(&f, 0, sizeof(f));
        f.hf2_active = 1;
        f.judging_generation = NODUS_RT_GEN_TRIE;
        CHECK(nodus_chain_config_stateful_rules_ex(P, ok_eff, &f) == 0,
              "accepted: HF-2 on, generation 6, off the boundaries");
        f.hf2_active = 0;
        CHECK(nodus_chain_config_stateful_rules_ex(P, ok_eff, &f) == -1,
              "HF-2 off refused");
        f.hf2_active = 1;
        for (uint32_t g = 0; g <= 8; g++) {
            if (g == NODUS_RT_GEN_TRIE) continue;
            f.judging_generation = g;
            CHECK(nodus_chain_config_stateful_rules_ex(P, ok_eff, &f) == -1,
                  "judged under any generation but exactly 6: refused");
        }
        f.judging_generation = NODUS_RT_GEN_TRIE;
        CHECK(nodus_chain_config_stateful_rules_ex(P, 0, &f) == -1,
              "effective 0 refused");
        {
            /* A-1 an epoch boundary, A a boundary */
            const uint64_t a1b = 2u * E_LEN + 1u;      /* A-1 = 2E */
            const uint64_t ab = 3u * E_LEN;            /* A = 3E   */
            CHECK(nodus_chain_config_stateful_rules_ex(P, a1b, &f) == -1,
                  "A-1 a boundary refused");
            CHECK(nodus_chain_config_stateful_rules_ex(P, ab, &f) == -1,
                  "A a boundary refused");
            CHECK(nodus_chain_config_stateful_rules_ex(P, 1u, &f) == 0 ||
                  E_LEN == 1u, "A = 1: A-1 = 0 is not a boundary");
            CHECK(nodus_chain_config_stateful_rules_ex(P, E_LEN + 2u, &f)
                  == 0, "off the boundaries");
        }
        /* the earlier votes' facts do not gate it, nor it them */
        f.ruleset_gen_trie_voted = 1;
        f.ruleset_gen_roots_voted = 1;
        f.ruleset_gen_roles_voted = 1;
        f.mldsa_active_voted = 1;
        CHECK(nodus_chain_config_stateful_rules_ex(P, ok_eff, &f) == 0,
              "other single-use facts do not gate param 26");
        /* param 24 is judged under generation exactly 5 (its rule (c)), so
         * the param-24 rows below set that generation: under 6 rule (c)
         * alone would refuse it and the single-use rows would pass
         * vacuously. */
        f.judging_generation = NODUS_RT_GEN_ROOTS;
        CHECK(nodus_chain_config_stateful_rules_ex(
                  (uint8_t)DNAC_CFG_RULESET_GEN_TRIE, ok_eff, &f) == -1,
              "param 24's own single-use fact still refuses param 24");
        f.judging_generation = NODUS_RT_GEN_TRIE;
        /* (a) single use: any committed param-26 row refuses a vote, and
         * only param 26 reads that fact */
        f.ruleset_gen_slash_voted = 1;
        CHECK(nodus_chain_config_stateful_rules_ex(P, ok_eff, &f) == -1,
              "a committed param-26 row refuses a second vote");
        f.ruleset_gen_trie_voted = 0;
        f.judging_generation = NODUS_RT_GEN_ROOTS;
        CHECK(nodus_chain_config_stateful_rules_ex(
                  (uint8_t)DNAC_CFG_RULESET_GEN_TRIE, ok_eff, &f) == 0,
              "the param-26 fact does not gate param 24");
        f.judging_generation = NODUS_RT_GEN_TRIE;
        CHECK(nodus_chain_config_stateful_rules(P, ok_eff, 1, 1,
                                                NODUS_RT_GEN_TRIE) == -1 &&
              nodus_chain_config_stateful_rules(P, ok_eff, 1, 0,
                                                NODUS_RT_GEN_TRIE) == 0,
              "the 5-argument form carries the single-use fact");
    }
    return 0;
}

/* ══ D-F. the edge on a real chain ═════════════════════════════════════ */

typedef struct {
    nodus_witness_t *w;
    char             dir[128];
    uint8_t          chain16[16];
    uint8_t          chain32[DNA_CHAIN_ID_LEN];
} fixture_t;

static int run_sql(sqlite3 *db, const char *sql) {
    char *err = NULL;
    if (sqlite3_exec(db, sql, NULL, NULL, &err) != SQLITE_OK) {
        fprintf(stderr, "SQL failed: %s\n  %s\n", err ? err : "?", sql);
        sqlite3_free(err);
        return -1;
    }
    return 0;
}

static long long q1(sqlite3 *db, const char *sql) {
    sqlite3_stmt *st = NULL;
    long long v = -1;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return -1;
    if (sqlite3_step(st) == SQLITE_ROW) v = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    return v;
}

static void fx_close(fixture_t *fx) {
    if (!fx->w) return;
    fx->w->v2_runtime_table = NULL;
    fx->w->v2_runtime_table_n = 0;
    if (fx->w->db) sqlite3_close(fx->w->db);
    free(fx->w);
    fx->w = NULL;
    char cmd[200];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", fx->dir);
    if (system(cmd) != 0) { /* best effort */ }
}

static int cc_row(nodus_witness_t *w, unsigned param, uint64_t value,
                  uint64_t effective, uint64_t nonce) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "INSERT INTO chain_config_history (param_id, new_value, "
            "effective_block, commit_block, tx_hash, proposal_nonce, "
            "created_at_unix) VALUES (?1, ?2, ?3, 0, zeroblob(64), ?4, 0)",
            -1, &st, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_int64(st, 1, (sqlite3_int64)param);
    sqlite3_bind_int64(st, 2, (sqlite3_int64)value);
    sqlite3_bind_int64(st, 3, (sqlite3_int64)effective);
    sqlite3_bind_int64(st, 4, (sqlite3_int64)nonce);
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    w->chain_config_cache_warm = false;
    return rc == SQLITE_DONE ? 0 : -1;
}

/* opts: `s21` migrate to S21 (else the chain stays at S20), `v26` the
 * param-26 value (0 = no row), `with24` plant the param-24 row (else the
 * ladder stops at generation 5) */
static int fx_open(fixture_t *fx, const char *tag, int s21, uint64_t v26,
                   int with24) {
    memset(fx, 0, sizeof(*fx));
    fx->w = calloc(1, sizeof(*fx->w));      /* multi-MB — ALWAYS heap */
    if (!fx->w) return -1;
    snprintf(fx->dir, sizeof(fx->dir), "/tmp/test_hf10_activation_%s_XXXXXX",
             tag);
    if (!mkdtemp(fx->dir)) { free(fx->w); fx->w = NULL; return -1; }
    snprintf(fx->w->data_path, sizeof(fx->w->data_path), "%s", fx->dir);
    memset(fx->chain16, 0x5E, sizeof(fx->chain16));
    if (v2x_seed_prepare(fx->w, fx->chain16, 0) != 0) return -1;
    {
        uint32_t ver = 0;
        if (nodus_witness_db_migrate_v2s20(fx->w) != 0 ||
            nodus_witness_db_schema_version(fx->w, &ver) != 0 ||
            ver != NODUS_V2_SCHEMA_VERSION_S20)
            return -1;
    }
    if (cc_row(fx->w, DNAC_CFG_HF2_ACTIVE, DNAC_CFG_HF2_ACTIVE_ON, 1, 11) ||
        cc_row(fx->w, DNAC_CFG_RULESET_GEN2,
               (uint64_t)DNAC_CFG_RULESET_GEN2_D2, H9, 12) ||
        cc_row(fx->w, DNAC_CFG_EVM_ACTIVE,
               (uint64_t)DNAC_CFG_EVM_ACTIVE_D, HE, 14) ||
        cc_row(fx->w, DNAC_CFG_RULESET_GEN_ROLES,
               (uint64_t)DNAC_CFG_RULESET_GEN_ROLES_D, HS, 13) ||
        cc_row(fx->w, DNAC_CFG_RULESET_GEN_ROOTS,
               (uint64_t)DNAC_CFG_RULESET_GEN_ROOTS_D, H5, 15))
        return -1;
    if (with24 && cc_row(fx->w, DNAC_CFG_RULESET_GEN_TRIE,
                         (uint64_t)DNAC_CFG_RULESET_GEN_TRIE_D, HA, 16))
        return -1;
    if (v26 && cc_row(fx->w, DNAC_CFG_RULESET_GEN_SLASH, v26, A7, 17))
        return -1;
    if (v2x_seed_genesis(fx->w, fx->chain16, 0, NULL, 0, NULL) != 0)
        return -1;
    /* S21 after the genesis: the genesis seeder climbs to S20 and the S20
     * rung fails closed over a newer schema, so the chain is born at S20 and
     * upgraded in place — the order a live node follows (binary first,
     * schema climbed at open, before the param-26 vote's A). */
    if (s21) {
        uint32_t ver = 0;
        if (nodus_witness_db_migrate_v2s21(fx->w) != 0 ||
            nodus_witness_db_schema_version(fx->w, &ver) != 0 ||
            ver != NODUS_V2_SCHEMA_VERSION_S21)
            return -1;
    }
    return nodus_witness_v2_chain_id(fx->w, fx->chain32);
}

typedef struct {
    nodus_v2_block_t b;
    uint8_t          addrs[16][32];
    int32_t          flags[16];
    uint8_t          vid0[64];     /* validator 0 (pubkey_hash ASC)        */
    uint8_t          addr0[32];    /* its cometbft address                 */
} blk_t;

/* One block at `h` with a COMMIT vote from every ACTIVE validator (the
 * test_v2_slash_chain apply_voted shape), carrying the optional misbehavior
 * and evidence lists. Fills `bx->b`, `vid0`, `addr0`. */
static int build_block(fixture_t *fx, blk_t *bx, uint64_t h,
                       const nodus_v2_misbehavior_t *m, size_t nm,
                       const nodus_v2_evidence_item_t *it, size_t ni) {
    size_t n = 0;
    memset(bx, 0, sizeof(*bx));
    bx->b.global_height = h;
    bx->b.epoch = nodus_v2_epoch_for_height(h);
    if (h > 1) {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(fx->w->db,
                "SELECT pubkey FROM validators WHERE status = 0 "
                "ORDER BY pubkey ASC", -1, &st, NULL) != SQLITE_OK)
            return -1;
        while (sqlite3_step(st) == SQLITE_ROW) {
            uint8_t full[64];
            const void *pk = sqlite3_column_blob(st, 0);
            if (n >= 16 || !pk ||
                sqlite3_column_bytes(st, 0) != DNAC_PUBKEY_SIZE ||
                qgp_sha3_512(pk, DNAC_PUBKEY_SIZE, full) != 0) {
                sqlite3_finalize(st);
                return -1;
            }
            memcpy(bx->addrs[n], full, 32);
            bx->flags[n] = CMT_PB_BLOCK_ID_FLAG_COMMIT;
            n++;
        }
        sqlite3_finalize(st);
        if (n) {
            bx->b.cmt.votes_address = (const uint8_t (*)[32])bx->addrs;
            bx->b.cmt.votes_block_id_flag = bx->flags;
            bx->b.cmt.votes_len = n;
        }
    }
    bx->b.cmt.misbehavior = m;
    bx->b.cmt.misbehavior_len = nm;
    bx->b.cmt.evidence = it;
    bx->b.cmt.evidence_len = ni;
    return 0;
}

static int apply_blk(fixture_t *fx, uint64_t h,
                     const nodus_v2_misbehavior_t *m, size_t nm,
                     const nodus_v2_evidence_item_t *it, size_t ni,
                     int *edge_out) {
    blk_t *bx = calloc(1, sizeof(*bx));
    int rc = -1;
    if (!bx) return -1;
    if (build_block(fx, bx, h, m, nm, it, ni) == 0 &&
        v2x_cmt_apply_ok(fx->w, &bx->b) == 0) {
        if (edge_out) *edge_out = bx->b.out_gen7_edge;
        rc = 0;
    }
    free(bx);
    return rc;
}

/* the fault form: the block is a node FAULT naming `why`, database
 * byte-identical (v2x_cmt_fault_why) */
static int fault_blk(fixture_t *fx, uint64_t h, const char *why) {
    blk_t *bx = calloc(1, sizeof(*bx));
    int rc = -1;
    if (!bx) return -1;
    if (build_block(fx, bx, h, NULL, 0, NULL, 0) == 0)
        rc = v2x_cmt_fault_why(fx->w, &bx->b, V2X_FAULT, why);
    free(bx);
    return rc;
}

static int head_root(nodus_witness_t *w, uint32_t dom, uint8_t out[64]) {
    sqlite3_stmt *st = NULL;
    int ok = -1;
    if (sqlite3_prepare_v2(w->db, "SELECT head FROM v2_domain_heads WHERE "
                           "domain_id = ?1", -1, &st, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_int64(st, 1, (sqlite3_int64)dom);
    if (sqlite3_step(st) == SQLITE_ROW &&
        sqlite3_column_bytes(st, 0) == DNA_V2_DOMHEAD_ENC_LEN) {
        memcpy(out, (const uint8_t *)sqlite3_column_blob(st, 0) + 4, 64);
        ok = 0;
    }
    sqlite3_finalize(st);
    return ok;
}

/* leg `leg`: stored v2_trie_roots == this test's recomputation, both
 * incremental and full */
static int leg_matches(nodus_witness_t *w, int leg) {
    uint8_t stored[64], inc[64], full[64];
    if (nodus_witness_v2_trie_leg_root(w, leg, stored) != 0) return 0;
    if (nodus_witness_v2_trie_build_leg(w, leg, inc, full) != 0) return 0;
    return memcmp(stored, inc, 64) == 0 && memcmp(inc, full, 64) == 0;
}

static int leg_root_of(nodus_witness_t *w, int leg, uint8_t out[64]) {
    return nodus_witness_v2_trie_leg_root(w, leg, out);
}

static int gen_of(nodus_witness_t *w) {
    uint32_t g = 0;
    if (nodus_witness_v2_key_generation(w, &g) != 0) return -1;
    return (int)g;
}

static int g7_gate(nodus_witness_t *w) {
    int cap = -1;
    if (nodus_witness_db_s21_trie_capture(w, &cap) != 0) return -1;
    return cap;
}

/* blocks 1 .. up_to inclusive */
static int apply_to(fixture_t *fx, uint64_t up_to) {
    for (uint64_t h = 1; h <= up_to; h++) {
        if (apply_blk(fx, h, NULL, 0, NULL, 0, NULL) != 0) {
            fprintf(stderr, "block %llu failed\n", (unsigned long long)h);
            return -1;
        }
    }
    return 0;
}

static int t_edge(void) {
    fixture_t fx;
    uint8_t sys_before[64], tok_before[64], tok_after[64];
    uint8_t sys_head[64], core_head[64], root[64];
    int edge = -1;
    CHECK(E_LEN > A7 + 3u, "the edge fits below the first boundary");
    CHECK(fx_open(&fx, "edge", 1, (uint64_t)DNAC_CFG_RULESET_GEN_SLASH_D, 1)
          == 0, "seeded S21 ladder chain with the param-26 row");
    /* the gen-6 edge passed on an S21 database ("S21 accepted at the gen-6
     * edge", plan §4.3) and the registry sits at 6 before the edge */
    if (apply_to(&fx, A7 - 2u) != 0) {
        fx_close(&fx);
        CHECK(0, "blocks 1 .. A7-2 commit (the generation-6 edge on S21)");
    }
    CHECK(gen_of(fx.w) == (int)NODUS_RT_GEN_TRIE, "registry generation 6");
    CHECK(g7_gate(fx.w) == 0, "the second gate reads 0 before the edge");
    CHECK(q1(fx.w->db, "SELECT COUNT(*) FROM v2_trie_roots WHERE leg >= 9")
          == 0, "no leg-9..13 root before the edge");
    CHECK(q1(fx.w->db, "SELECT COUNT(*) FROM v2_trie_dirty2") == 0 &&
          q1(fx.w->db, "SELECT COUNT(*) FROM v2_trie_dirty") == 0,
          "both dirty tables empty");
    CHECK(nodus_witness_db_s20_trie_shape_ok(fx.w) == 1 &&
          nodus_witness_db_s21_shape_ok(fx.w) == 1, "42 triggers present");
    CHECK(leg_root_of(fx.w, 2, tok_before) == 0, "leg-2 root before");
    CHECK(head_root(fx.w, DNA_DOMAIN_SYSTEM, sys_before) == 0, "SYSTEM head");
    /* a leg-2 key captured earlier in A7-1 (gate 1, generation 6) */
    CHECK(run_sql(fx.w->db,
            "INSERT INTO tokens (token_id, name, symbol, decimals, supply, "
            "creator_fp, flags, block_height, timestamp) VALUES "
            "(CAST(zeroblob(63)||x'a1' AS BLOB), 'tokone', 'T1', 8, 1000, "
            "'fp1', 1, 7, 99)") == 0, "plant a token row");
    CHECK(q1(fx.w->db, "SELECT COUNT(*) FROM v2_trie_dirty WHERE leg = 2")
          == 1, "exactly one dirty leg-2 key");

    /* THE EDGE: block A7-1 */
    if (apply_blk(&fx, A7 - 1u, NULL, 0, NULL, 0, &edge) != 0) {
        fx_close(&fx);
        CHECK(0, "block A7-1 (the edge) commits");
    }
    CHECK(edge == 1, "(b) the engine reported the edge");
    {
        const nodus_domain_runtime_t *s = NULL, *c = NULL;
        const nodus_domain_runtime_t *g7s = nodus_runtime_for_generation(
            NODUS_RT_GEN_SLASH, DNA_DOMAIN_SYSTEM);
        const nodus_domain_runtime_t *g7c = nodus_runtime_for_generation(
            NODUS_RT_GEN_SLASH, DNA_DOMAIN_CORE);
        CHECK(gen_of(fx.w) == (int)NODUS_RT_GEN_SLASH, "(a) generation 7");
        CHECK(nodus_witness_v2_runtime_for(fx.w, DNA_DOMAIN_SYSTEM, 1, &s)
              == 0 && s == g7s && s->ruleset_version == 13u,
              "(a) SYSTEM resolves to v13");
        CHECK(nodus_witness_v2_runtime_for(fx.w, DNA_DOMAIN_CORE, 1, &c)
              == 0 && c == g7c && c->ruleset_version == 12u,
              "(a) CORE resolves to v12");
    }
    CHECK(g7_gate(fx.w) == 1, "(c) the second gate reads 1");
    CHECK(q1(fx.w->db, "SELECT capture FROM v2_trie_state") == 1,
          "(c) the first gate stays 1");
    CHECK(q1(fx.w->db, "SELECT COUNT(*) FROM v2_trie_dirty") == 0 &&
          q1(fx.w->db, "SELECT COUNT(*) FROM v2_trie_dirty2") == 0,
          "(c) both dirty tables empty after 8-pre");
    CHECK(nodus_witness_db_s20_trie_shape_ok(fx.w) == 1 &&
          nodus_witness_db_s21_shape_ok(fx.w) == 1,
          "(c) the 24 + 18 + 3 triggers are intact");
    CHECK(q1(fx.w->db, "SELECT COUNT(*) FROM v2_trie_roots WHERE leg >= 9 "
                       "AND leg <= 13") == 5, "(d) a root row per leg 9-13");
    for (int leg = 1; leg <= 13; leg++)
        CHECK(leg_matches(fx.w, leg), "(d) every leg equals its recompute");
    CHECK(leg_root_of(fx.w, 2, tok_after) == 0 &&
          memcmp(tok_before, tok_after, 64) != 0,
          "(d) the leg-2 key captured in A7-1 was kept and flushed");
    CHECK(head_root(fx.w, DNA_DOMAIN_SYSTEM, sys_head) == 0 &&
          head_root(fx.w, DNA_DOMAIN_CORE, core_head) == 0, "heads");
    CHECK(memcmp(sys_head, sys_before, 64) != 0, "SYSTEM root moved");
    CHECK(nodus_witness_system_root_v8(fx.w, root) == 0 &&
          memcmp(root, sys_head, 64) == 0, "(e) SYSTEM is NDS.SYS.v8");
    CHECK(nodus_witness_system_root_v7(fx.w, root) == 0 &&
          memcmp(root, sys_head, 64) != 0, "(e) and not v7");
    CHECK(nodus_witness_core_root_v4(fx.w, root) == 0 &&
          memcmp(root, core_head, 64) == 0, "(e) CORE is NDS.CORE.v4");

    /* block A7: judged under generation 7, the edge does not repeat */
    edge = -1;
    CHECK(apply_blk(&fx, A7, NULL, 0, NULL, 0, &edge) == 0,
          "block A7 commits under generation 7");
    CHECK(edge == 0, "the edge ran exactly once");
    CHECK(gen_of(fx.w) == (int)NODUS_RT_GEN_SLASH && g7_gate(fx.w) == 1,
          "still generation 7, gate 1");
    for (int leg = 1; leg <= 13; leg++)
        CHECK(leg_matches(fx.w, leg), "legs equal their recompute at A7");
    /* the second gate is live after the edge: a chain_config row planted
     * between blocks captures ONE two-column leg-13 key in v2_trie_dirty2
     * (the proof that the 18 new triggers fire), and the row is then
     * removed again — a raw SYSTEM-leg change with no declared domain
     * would be refused by phase 8's untouched-domain guard (test_hf9_edge
     * case f), so the block that follows carries a pending key whose row
     * is absent: 8-pre deletes the absent key from the trie (no root
     * change) and flushes it */
    CHECK(cc_row(fx.w, DNAC_CFG_GAS_PRICE_RAW_PER_UNIT, 121, A7 + 100u, 18)
          == 0, "plant a chain_config row");
    CHECK(q1(fx.w->db, "SELECT COUNT(*) FROM v2_trie_dirty2 WHERE leg = 13")
          == 1, "one dirty two-column leg-13 key");
    {
        char del[160];
        snprintf(del, sizeof(del), "DELETE FROM chain_config_history WHERE "
                 "param_id = 5 AND proposal_nonce = 18 AND "
                 "effective_block = %llu", (unsigned long long)(A7 + 100u));
        CHECK(run_sql(fx.w->db, del) == 0 &&
              q1(fx.w->db, "SELECT COUNT(*) FROM chain_config_history "
                           "WHERE proposal_nonce = 18") == 0,
              "remove the planted row again");
    }
    fx.w->chain_config_cache_warm = false;
    CHECK(apply_blk(&fx, A7 + 1u, NULL, 0, NULL, 0, NULL) == 0,
          "block A7+1 flushes the pending key");
    CHECK(q1(fx.w->db, "SELECT COUNT(*) FROM v2_trie_dirty2") == 0 &&
          leg_matches(fx.w, 13), "leg 13 equals its recompute");
    fx_close(&fx);
    return 0;
}

/* E: the FAULT branches of step 2 and the trie step */
static int t_faults(void) {
    fixture_t fx;
    CHECK(E_LEN > A7 + 3u, "the edge fits below the first boundary");

    /* E1: value D7 + 1 */
    CHECK(fx_open(&fx, "e1", 1, (uint64_t)DNAC_CFG_RULESET_GEN_SLASH_D + 1u,
                  1) == 0, "E1: fixture");
    if (apply_to(&fx, A7 - 2u) != 0) { fx_close(&fx); CHECK(0, "E1: ramp"); }
    CHECK(fault_blk(&fx, A7 - 1u, "generation-7 vote D7") == 0,
          "E1: a value other than D7 is a node FAULT, database identical");
    CHECK(gen_of(fx.w) == (int)NODUS_RT_GEN_TRIE && g7_gate(fx.w) == 0,
          "E1: registry 6, gate 0");
    fx_close(&fx);

    /* E2: schema S20. The fixture's reopen climbs every database to S21
     * (the at-open ladder), so an S20 database under this binary is
     * reached only by rewinding the stored version: the ramp runs on S21,
     * then PRAGMA user_version is set back to 20 before block A7-1 — the
     * state of a node whose climb did not happen. */
    CHECK(fx_open(&fx, "e2", 0, (uint64_t)DNAC_CFG_RULESET_GEN_SLASH_D, 1)
          == 0, "E2: fixture");
    if (apply_to(&fx, A7 - 2u) != 0) { fx_close(&fx); CHECK(0, "E2: ramp"); }
    CHECK(sqlite3_exec(fx.w->db, "PRAGMA user_version = 20", NULL, NULL,
                       NULL) == SQLITE_OK, "E2: stored version set to S20");
    CHECK(fault_blk(&fx, A7 - 1u, "needs schema S21 exactly") == 0,
          "E2: schema != S21 is a node FAULT, database identical");
    CHECK(gen_of(fx.w) == (int)NODUS_RT_GEN_TRIE, "E2: registry 6");
    fx_close(&fx);

    /* E3: the registry is generation 5 (no param-24 row) */
    CHECK(fx_open(&fx, "e3", 1, (uint64_t)DNAC_CFG_RULESET_GEN_SLASH_D, 0)
          == 0, "E3: fixture, ladder stops at generation 5");
    if (apply_to(&fx, A7 - 2u) != 0) { fx_close(&fx); CHECK(0, "E3: ramp"); }
    CHECK(gen_of(fx.w) == (int)NODUS_RT_GEN_ROOTS, "E3: registry 5");
    CHECK(fault_blk(&fx, A7 - 1u, "is not generation 6") == 0,
          "E3: a registry not at generation 6 is a node FAULT");
    CHECK(gen_of(fx.w) == (int)NODUS_RT_GEN_ROOTS, "E3: still 5");
    fx_close(&fx);

    /* E4: one of the S21 triggers missing (the 42-trigger check) */
    CHECK(fx_open(&fx, "e4", 1, (uint64_t)DNAC_CFG_RULESET_GEN_SLASH_D, 1)
          == 0, "E4: fixture");
    if (apply_to(&fx, A7 - 2u) != 0) { fx_close(&fx); CHECK(0, "E4: ramp"); }
    {
        sqlite3_stmt *st = NULL;
        char drop[200];
        CHECK(sqlite3_prepare_v2(fx.w->db,
                "SELECT name FROM sqlite_master WHERE type = 'trigger' AND "
                "tbl_name = 'v2_slash_record' ORDER BY name LIMIT 1", -1,
                &st, NULL) == SQLITE_OK &&
              sqlite3_step(st) == SQLITE_ROW, "E4: a v2_slash_record trigger");
        snprintf(drop, sizeof(drop), "DROP TRIGGER \"%s\"",
                 (const char *)sqlite3_column_text(st, 0));
        sqlite3_finalize(st);
        CHECK(run_sql(fx.w->db, drop) == 0, "E4: drop it");
    }
    CHECK(fault_blk(&fx, A7 - 1u, "generation-7 trie edge failed") == 0,
          "E4: a missing trigger is a node FAULT, database identical");
    CHECK(gen_of(fx.w) == (int)NODUS_RT_GEN_TRIE && g7_gate(fx.w) == 0,
          "E4: registry 6, gate 0");
    fx_close(&fx);
    return 0;
}

/* F: phase 6d' on generation 7 (and not in the edge block) */
static int first_validator(fixture_t *fx, uint8_t vid[64], uint8_t addr[32]) {
    sqlite3_stmt *st = NULL;
    uint8_t full[64];
    int ok = -1;
    if (sqlite3_prepare_v2(fx->w->db,
            "SELECT pubkey_hash, pubkey FROM validators WHERE status = 0 "
            "ORDER BY pubkey ASC LIMIT 1", -1, &st, NULL) != SQLITE_OK)
        return -1;
    if (sqlite3_step(st) == SQLITE_ROW &&
        sqlite3_column_bytes(st, 0) == 64 &&
        sqlite3_column_bytes(st, 1) == DNAC_PUBKEY_SIZE &&
        qgp_sha3_512(sqlite3_column_blob(st, 1), DNAC_PUBKEY_SIZE, full)
            == 0) {
        memcpy(vid, sqlite3_column_blob(st, 0), 64);
        memcpy(addr, full, 32);
        ok = 0;
    }
    sqlite3_finalize(st);
    return ok;
}

static nodus_v2_misbehavior_t mk_dve(const uint8_t addr[32], int64_t h) {
    nodus_v2_misbehavior_t m;
    memset(&m, 0, sizeof(m));
    m.type = 1;                       /* duplicate vote */
    memcpy(m.address, addr, 32);
    m.address_len = 32;
    m.height = h;
    m.power = 1;
    m.total_voting_power = 8;
    return m;
}

static int t_penalty_gate(void) {
    fixture_t fx;
    uint8_t vid[64], addr[32];
    uint8_t empty11[64], empty12[64], r11[64], r12[64];
    nodus_v2_evidence_item_t it;
    CHECK(E_LEN > A7 + 3u, "the chain fits below the first boundary");
    memset(&it, 0, sizeof(it));
    memset(it.hash, 0xC7, 64);
    it.height = 1;

    /* F1: the same list in the EDGE block A7-1 writes nothing */
    CHECK(fx_open(&fx, "f1", 1, (uint64_t)DNAC_CFG_RULESET_GEN_SLASH_D, 1)
          == 0, "F1: fixture");
    if (apply_to(&fx, A7 - 2u) != 0) { fx_close(&fx); CHECK(0, "F1: ramp"); }
    CHECK(first_validator(&fx, vid, addr) == 0, "F1: a genesis validator");
    {
        nodus_v2_misbehavior_t m = mk_dve(addr, 1);
        int edge = 0;
        CHECK(apply_blk(&fx, A7 - 1u, &m, 1, &it, 1, &edge) == 0 &&
              edge == 1, "F1: the edge block with a forged list commits");
    }
    CHECK(gen_of(fx.w) == (int)NODUS_RT_GEN_SLASH, "F1: generation 7");
    CHECK(q1(fx.w->db, "SELECT COUNT(*) FROM v2_slash_record") == 0 &&
          q1(fx.w->db, "SELECT COUNT(*) FROM v2_evidence_committed") == 0,
          "F1: A-1 records nothing, whatever its evidence list holds");
    CHECK(leg_matches(fx.w, 11) && leg_matches(fx.w, 12),
          "F1: legs 11 / 12 are the (empty) recompute");
    CHECK(leg_root_of(fx.w, 11, empty11) == 0 &&
          leg_root_of(fx.w, 12, empty12) == 0, "F1: the empty roots");
    CHECK(apply_blk(&fx, A7, NULL, 0, NULL, 0, NULL) == 0, "F1: block A7");

    /* F2: a list at A7+1 (generation 7 at the start of the block) records */
    {
        nodus_v2_misbehavior_t m = mk_dve(addr, 1);
        CHECK(apply_blk(&fx, A7 + 1u, &m, 1, &it, 1, NULL) == 0,
              "F2: block A7+1 with the list commits");
    }
    CHECK(q1(fx.w->db, "SELECT COUNT(*) FROM v2_slash_record") == 1,
          "F2: one slash record");
    CHECK(q1(fx.w->db, "SELECT kind FROM v2_slash_record") ==
              NODUS_V2_SLASH_KIND_DVE &&
          q1(fx.w->db, "SELECT status FROM v2_slash_record") ==
              NODUS_V2_SLASH_ST_RECORDED &&
          q1(fx.w->db, "SELECT infraction_height FROM v2_slash_record") == 1,
          "F2: kind 1, recorded, infraction height 1");
    {
        uint64_t x = 0;
        CHECK(nodus_v2_slash_cut_boundary(A7 + 1u, &x) == 0 &&
              q1(fx.w->db, "SELECT cut_boundary FROM v2_slash_record") ==
                  (long long)x && x == E_LEN,
              "F2: the cut boundary is the first boundary above the block");
    }
    CHECK(q1(fx.w->db, "SELECT COUNT(*) FROM v2_evidence_committed") == 1 &&
          q1(fx.w->db, "SELECT height FROM v2_evidence_committed") == 1,
          "F2: one committed-evidence row at the evidence's own height");
    {
        /* the stored key is the carried item's own hash, byte for byte (a
         * different 64-byte value would still give count 1 and a leg 12 that
         * equals its recompute from the same rows) */
        sqlite3_stmt *st = NULL;
        int same = 0;
        if (sqlite3_prepare_v2(fx.w->db,
                "SELECT hash FROM v2_evidence_committed", -1, &st, NULL)
                == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW &&
            sqlite3_column_bytes(st, 0) == 64 &&
            memcmp(sqlite3_column_blob(st, 0), it.hash, 64) == 0)
            same = 1;
        sqlite3_finalize(st);
        CHECK(same, "F2: the committed-evidence key is the item's hash");
    }
    CHECK(q1(fx.w->db, "SELECT COUNT(*) FROM v2_trie_dirty") == 0 &&
          q1(fx.w->db, "SELECT COUNT(*) FROM v2_trie_dirty2") == 0,
          "F2: flushed in the same block");
    CHECK(leg_matches(fx.w, 11) && leg_matches(fx.w, 12),
          "F2: legs 11 / 12 equal their recompute");
    CHECK(leg_root_of(fx.w, 11, r11) == 0 && leg_root_of(fx.w, 12, r12) == 0
          && memcmp(r11, empty11, 64) != 0 && memcmp(r12, empty12, 64) != 0,
          "F2: legs 11 / 12 left the empty root");
    {
        uint8_t sys_head[64], root[64];
        CHECK(head_root(fx.w, DNA_DOMAIN_SYSTEM, sys_head) == 0 &&
              nodus_witness_system_root_v8(fx.w, root) == 0 &&
              memcmp(root, sys_head, 64) == 0,
              "F2: SYSTEM (declared touched) committed the v8 root");
    }
    fx_close(&fx);
    return 0;
}

int main(void) {
    int rc = t_table();
    if (!rc) rc = t_literal();
    if (!rc) rc = t_param26();
    if (!rc && E_LEN > A7 + 3u) {
        rc = t_edge();
        if (!rc) rc = t_faults();
        if (!rc) rc = t_penalty_gate();
    } else if (!rc) {
        printf("test_hf10_activation: SKIP the chain sections D-F: epoch "
               "length %llu <= A7 + 3 = %llu (missing coverage at this "
               "setting)\n", (unsigned long long)E_LEN,
               (unsigned long long)(A7 + 3u));
    }
    if (rc) {
        fprintf(stderr, "test_hf10_activation: FAILED\n");
        return 1;
    }
    printf("test_hf10_activation: %d checks passed\n", g_checks);
    return 0;
}
