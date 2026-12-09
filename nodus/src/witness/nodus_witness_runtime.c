/**
 * @file nodus_witness_runtime.c
 * @brief Ledger V2 Season 4 — compiled NATIVE_BUILTIN runtime table
 *        implementation (INACTIVE).
 *
 * See nodus_witness_runtime.h. The pinned ruleset digests below were
 * produced by an INDEPENDENT python3 oracle over the canonical descriptor
 * layout in shared/dnac/domain_wire.h (execution season: scratchpad
 * exec_season_oracle.py over the v2 layout, which also derives the
 * SYSTEM meter-policy identity digest; earlier pins came from
 * s4_oracle.py / s9_w4_ruleset_oracle.py and are retired) — and
 * nodus_witness_runtime_selfcheck() re-derives them through the C encoder
 * on every run, so oracle, encoder and table can never drift apart
 * silently. The same literals are pinned again in
 * nodus/tests/test_domain_runtime.c (KAT_RS_SYSTEM / KAT_RS_CORE /
 * KAT_METPOL_SYSTEM).
 *
 * S9 (W4): DNA_CORE's descriptor OWNS tx types 12 (SHIELD) and 13
 * (UNSHIELD) alongside 11 (SHIELDED) so the domain boundary is
 * expressible — admission REJECTS all three unconditionally until the
 * single atomic C3 activation gate.
 *
 * O11 (stake lifecycle): BOTH rulesets advance 2 → 3. SYSTEM enables
 * runtime ops 1..4 (STAKE / DELEGATE / UNSTAKE / UNDELEGATE) and
 * re-prices its metering policy over ops 1..7; CORE APPENDS rule 7
 * (DNA_CORERULE_SYSFUND, the staking funding/release leg) and enables
 * it. The version advanced ONCE for the whole op set. Neither tx_type list
 * moves — runtime_op and tx_type are different axes. All three pinned
 * digests were re-derived by the O11 oracle (scratchpad
 * o11_season_oracle.py), whose control legs reproduced the shipped
 * capacity-season SYSTEM pin and burn-season CORE pin first.
 *
 * HF-4 (design docs/plans/2026-10-02-onchain-names-design.md rev 4 §1.1;
 * decision docs/plans/decisions/2026-10-02-onchain-names.md): the table is
 * an ordered list of rule-set GENERATIONS — generation 1 (SYSTEM v6 /
 * CORE v4 / policy 8f1f9cb2…, byte-identical to the pre-HF-4 table, the
 * one genesis seeds) and generation 2 (SYSTEM v7 / CORE v5, CORE rule 8
 * NAME_REGISTER, the policy pricing ops 1..8). The registry's committed
 * manifests choose the generation that judges a block (exact-tuple
 * lookup across every generation); the engine's phase 6b' moves the
 * registry from 1 to 2 at the end of block H-1 of the RULESET_GEN2 vote.
 * The generation-2 pins (G1-G3) are INDEPENDENT-oracle literals, filled
 * from shared/dnac/tests/hf4_oracle.py (commit 89f9da09, with D2 in
 * dnac.h); selfcheck re-derives them and the D2 vote literal on every
 * start.
 *
 * Storage reward v1 (decision docs/plans/decisions/2026-10-04-storage-
 * reward-approved.md; design docs/plans/2026-10-04-storage-reward-v1-
 * design.md rev 2.2 §6): generation 4, GEN_STORAGE (SYSTEM v10 — ops
 * 7..9 STORAGE_REGISTER / STORAGE_EXIT / STORAGE_REPORT appended to the
 * EVM generation's, policy ops 1..9 — / CORE v9 / no EVM slot; v9 / v7
 * until HF-6 D2, Kurultay #18 item 3; CORE v8 until the payer binding,
 * design 2026-10-03-hf5-validator-owner-stake §2), reached
 * from the EVM generation by the phase-6b''' switch on the chain_config
 * param-18 RULESET_GEN_ROLES vote (HF-6 slice 8c; param 16 RETIRED).
 * Numbers assigned in main merge order (decision
 * 2026-10-04-storage-reward-approved.md; QEVM merged first). EVM-only
 * like the EVM generation (decision 2026-10-05-storage-reward-is-for-
 * archive.md K10). Its pins (and the vote literal in dnac.h) are
 * INDEPENDENT-oracle literals (STORAGE-ORACLE markers), filled from
 * shared/dnac/tests/storage_oracle.py over the generation-4 preimages
 * (output: storage_oracle_out.txt); selfcheck re-derives them on every
 * start.
 *
 * HF-7 P1d (design docs/plans/2026-09-11-nodus-ledger-snapshot-design.md
 * §10, §10.9, §10.11; decision docs/plans/decisions/2026-10-20-kurultay-
 * 27-hf7-p1-summary.md): generation 5, GEN_ROOTS (SYSTEM v11 / CORE v10 —
 * the generation-4 descriptors with only the version moved; no EVM slot),
 * reached from GEN_STORAGE by the phase-6b'''' switch on the chain_config
 * param-22 RULESET_GEN_ROOTS vote. EVM-only like generations 3 and 4. Its
 * pins, policy digest and the vote literal D5 (dnac.h) are INDEPENDENT-
 * oracle literals (HF7-ORACLE markers) from shared/dnac/tests/
 * hf7_vote_oracle.py (output hf7_vote_oracle_out.txt); selfcheck re-
 * derives them on every start.
 *
 * HF-9 WP3 (plan docs/plans/approved/2026-11-04-hf9.md §7.1): generation 6,
 * GEN_TRIE (SYSTEM v12 / CORE v11 — the generation-5 descriptors with only
 * the version moved; no EVM slot), reached from GEN_ROOTS by the
 * phase-6b''''' switch on the chain_config param-24 RULESET_GEN_TRIE vote.
 * EVM-only like generations 3-5. Its pins and the vote literal D6 (dnac.h)
 * are INDEPENDENT-oracle literals (HF9-ORACLE markers) from shared/dnac/
 * tests/hf9_vote_oracle.py (author != the C author; it re-derives D4 and
 * D5 as controls first); selfcheck re-derives them on every start.
 *
 * @file nodus_witness_runtime.c
 */

#include "nodus_witness_runtime.h"
#include "nodus_witness_v2_adapter.h"   /* nodus_adapter_selfcheck — the
                                         * adapter contract is pure
                                         * compiled data + fn pointers,
                                         * so this module stays free of
                                         * witness/db dependencies       */
#include "dnac/dnac.h"                  /* HF-4: DNAC_CFG_RULESET_GEN2_D2,
                                         * DNAC_RULESET_SWITCH_SPEC_VERSION */
#ifdef NODUS_EVM_ENABLED
#include "nodus_witness_rt_evm.h"       /* Nodus EVM: the EVM generation's hooks
                                         * (compiled only where the EVM
                                         * runtime is — nodus/CMakeLists.txt) */
#include "dnac/power_cap.h"             /* HF-6 8b: DNA_POWER_CAP_BPS_MIN /
                                         * _MAX (D4 consts[3..4])        */
#include "dnac/valbind_wire.h"          /* HF-6 8b: DNA_VALBIND_MAX_EXPIRY_
                                         * BLOCKS (D4 consts[8])         */
#endif
#include "crypto/utils/qgp_log.h"

#include <string.h>

#define LOG_TAG "W_RUNTIME"

/* ── Checked-in canonical descriptors (pure data) ───────────────────── */

static const uint32_t SYS_RULES[6] = {
    DNA_SYSRULE_STAKE, DNA_SYSRULE_DELEGATE, DNA_SYSRULE_UNSTAKE,
    DNA_SYSRULE_UNDELEGATE, DNA_SYSRULE_VALIDATOR_UPDATE,
    DNA_SYSRULE_CHAIN_CONFIG
};
static const uint8_t SYS_TYPES[6] = { 4, 5, 6, 7, 9, 10 };

/* Ledger V2 S9 — rule ids for the V3 boundary types 12 (SHIELD) and 13
 * (UNSHIELD), continuing the DNA_CORERULE_* namespace and its strictly
 * ascending order (nodus_witness_runtime.h holds ids 1-4). Like
 * DNA_CORERULE_SHIELDED_C3_REJECT, each names the SHIPPED behavior rather
 * than the intended one: both types are owned so the domain boundary is
 * expressible, and both are REJECTED unconditionally until the single
 * atomic C3 activation flip. The descriptor digest commits the VALUES
 * (5, 6), never the declaration site. */
#define DNA_CORERULE_SHIELD_C3_REJECT   ((uint32_t)5)
#define DNA_CORERULE_UNSHIELD_C3_REJECT ((uint32_t)6)

/* O11 appends DNA_CORERULE_SYSFUND (7, declared in the header — both
 * domains' hooks name it): the CORE funding/release half of every SYSTEM
 * stake-lifecycle envelope. The tx_type list is UNCHANGED — runtime_op
 * and tx_type are different axes, and this op carries no legacy type of
 * its own (the staking types 4..7 are SYSTEM's). */
static const uint32_t CORE_RULES[7] = {
    DNA_CORERULE_SPEND, DNA_CORERULE_BURN, DNA_CORERULE_TOKEN_CREATE,
    DNA_CORERULE_SHIELDED_C3_REJECT, DNA_CORERULE_SHIELD_C3_REJECT,
    DNA_CORERULE_UNSHIELD_C3_REJECT, DNA_CORERULE_SYSFUND
};
/* HF-4 (design docs/plans/2026-10-02-onchain-names-design.md rev 4
 * §1.1): generation 2's CORE (v5) owns rules {1..8} — generation 1's list
 * with DNA_CORERULE_NAME_REGISTER appended. Its tx_type list is the SAME
 * CORE_TYPES array below (op and tx_type are different axes). Generation
 * 2's SYSTEM (v7) reuses SYS_RULES / SYS_TYPES unchanged. */
static const uint32_t CORE_RULES_G2[8] = {
    DNA_CORERULE_SPEND, DNA_CORERULE_BURN, DNA_CORERULE_TOKEN_CREATE,
    DNA_CORERULE_SHIELDED_C3_REJECT, DNA_CORERULE_SHIELD_C3_REJECT,
    DNA_CORERULE_UNSHIELD_C3_REJECT, DNA_CORERULE_SYSFUND,
    DNA_CORERULE_NAME_REGISTER
};
/* Nodus EVM (design docs/plans/2026-10-04-nodus-evm-chain-integration-design.md rev
 * 3 §9): the EVM generation's CORE (v6) owns rules {1..9} — generation 2's
 * list with DNA_CORERULE_EVMFUND appended. Same tx_type list. The EVM
 * generation's SYSTEM (v8) reuses SYS_RULES / SYS_TYPES unchanged; its
 * EVM entry's rule list is nodus_witness_rt_evm.c NODUS_RT_EVM_RULES. */
#ifdef NODUS_EVM_ENABLED
static const uint32_t CORE_RULES_GEVM[9] = {
    DNA_CORERULE_SPEND, DNA_CORERULE_BURN, DNA_CORERULE_TOKEN_CREATE,
    DNA_CORERULE_SHIELDED_C3_REJECT, DNA_CORERULE_SHIELD_C3_REJECT,
    DNA_CORERULE_UNSHIELD_C3_REJECT, DNA_CORERULE_SYSFUND,
    DNA_CORERULE_NAME_REGISTER, DNA_CORERULE_EVMFUND
};
/* Storage reward v1 (design docs/plans/2026-10-04-storage-reward-v1-
 * design.md rev 2.2 §1, §4, §6): the GEN_STORAGE SYSTEM (v10) owns rules
 * {1..9} — the EVM generation's six ops with STORAGE_REGISTER (7),
 * STORAGE_EXIT (8) and STORAGE_REPORT (9) appended. Its tx_type list is
 * the SAME SYS_TYPES (the storage ops carry no legacy tx type — op and
 * tx_type are different axes). Its CORE (v9) reuses CORE_RULES_GEVM
 * unchanged: the version advances because SYSFUND (rule 7) now also pairs
 * with the two storage record ops (rtn_sysfund_shape) — a hook-side
 * semantics change, the W-C / general-multisig precedent
 * (CORE_RULESET_HASH block below). EVM-only like the EVM generation.
 * HF-6 slice 6a (design docs/plans/2026-10-03-hf5-validator-owner-stake-
 * design.md rev 6 §2, §8 — ONE generation 4 carries storage and the
 * validator role; decision 2026-10-08-kurultay-14-hf6-summary.md K7):
 * added ROTATE_CONSENSUS_KEY (10); the khan REMOVED it again (decision
 * docs/plans/decisions/2026-10-13-kurultay-18-summary.md item 1: no key
 * rotation in HF-6 — a key is changed by UNSTAKE + a new STAKE), so the
 * list is {1..9} and op 10 is owned by no generation (admission refuses
 * it like any unowned op). The same decision (item 3) bumped the
 * versions — SYSTEM 9 -> 10, CORE 7 -> 8 — because item 2 ("C2") changed
 * three call layouts (UNSTAKE 128 / VALIDATOR_UPDATE 130 / STORAGE_EXIT
 * 128 B) and the ruleset hash does not commit call layouts
 * (shared/dnac/domain_wire.h); the pins below were re-derived by the
 * independent oracle. The payer binding (design 2026-10-03-hf5-validator-
 * owner-stake §2, 2026-10-13) bumped CORE 8 -> 9 once more (a kind-3
 * SYSFUND leg must carry the SYSTEM leg's signed owner's vault). */
static const uint32_t SYS_RULES_GST[9] = {
    DNA_SYSRULE_STAKE, DNA_SYSRULE_DELEGATE, DNA_SYSRULE_UNSTAKE,
    DNA_SYSRULE_UNDELEGATE, DNA_SYSRULE_VALIDATOR_UPDATE,
    DNA_SYSRULE_CHAIN_CONFIG, DNA_SYSRULE_STORAGE_REGISTER,
    DNA_SYSRULE_STORAGE_EXIT, DNA_SYSRULE_STORAGE_REPORT
};
#endif
/* ASCENDING is load-bearing twice over: rt_owns_type() stops at the first
 * greater element, and dna_ruleset_desc_hash() refuses a non-ascending
 * list outright (shared/dnac/domain_wire.c:207-208). */
static const uint8_t CORE_TYPES[6] = { 1, 2, 3, 11, 12, 13 };

/* ── The compiled SYSTEM metering policy (execution season) ───────────
 *
 * PLACEHOLDER ECONOMICS, JUDGMENT-labelled exactly like the S4 tx_cost
 * values: every scalar weight is 1 and runtime ops 1..6 (the union of
 * the two descriptors' rule-id ranges) are authoritative with weight 1.
 * The devnet reset repins real economics behind a new policy digest —
 * which re-derives the SYSTEM ruleset hash by construction, making any
 * price change a visible committed event.
 *
 * The identity digest below (SYS_METER_POLICY_DIGEST) was produced by an
 * INDEPENDENT python3 oracle (scratchpad exec_season_oracle.py) over the
 * canonical "NDS.METPOLID.v1" preimage, and selfcheck re-derives it
 * through the C serializer on every run. */
static dna_meter_policy_t g_sys_policy;
static int g_sys_policy_ready = 0;          /* 0 until built+sealed OK   */

static const uint8_t SYS_METER_POLICY_DIGEST[DNA_DOM_HASH_LEN] = {
    /* O11 — the policy SHAPE is unchanged (still v2, same seven scalar
     * weights, same max_block_env_bytes); the AUTHORITATIVE OP SET grew
     * to 1..7 because DNA_CORERULE_SYSFUND must be priced (an op with no
     * committed weight is an "absent op weight" reject at reservation,
     * nodus_witness_v2_apply.c). The identity digest commits w_op and the
     * presence bitmap, so it moves by construction. Oracle: scratchpad
     * o11_season_oracle.py, whose control legs reproduced the shipped
     * pins first; selfcheck re-derives this value through the C
     * serializer on every run. The capacity-season digest dfebb82a…c2de
     * and the v1 digest fad572e9…0537 are both dead. */
    0x8f, 0x1f, 0x9c, 0xb2, 0xa5, 0x32, 0xbb, 0x28,
    0x7f, 0xc0, 0xd5, 0xa1, 0xd6, 0x3d, 0xa2, 0xca,
    0xb5, 0xc4, 0x86, 0x1a, 0x53, 0xe3, 0x91, 0xc3,
    0xf5, 0xb4, 0xb7, 0xdb, 0xdd, 0x36, 0x49, 0x8b,
    0xd8, 0xca, 0x8b, 0x14, 0x50, 0x1d, 0x69, 0x54,
    0xfd, 0x5a, 0xc0, 0x6a, 0x5e, 0x3c, 0x12, 0xbd,
    0xf4, 0xaf, 0x05, 0x71, 0xf3, 0x31, 0xd4, 0xf5,
    0x29, 0x9d, 0xaf, 0x26, 0x68, 0x74, 0x6f, 0x32
};

/* HF-4 — generation 2's SYSTEM (v7) metering policy: the SAME shape v2
 * (seven scalar weights 1, the 2 MiB max_block_env_bytes field KEPT —
 * decision 2026-10-02-onchain-names.md item 12) with the authoritative op
 * set grown to 1..8 so generation 2's CORE rule 8 (NAME_REGISTER) has a
 * committed weight (1). The identity digest commits w_op and the presence
 * bitmap, so it differs from generation 1's by construction. The literal
 * comes from the INDEPENDENT oracle (shared/dnac/tests/hf4_oracle.py,
 * built on ruleset_desc_oracle.py's helpers; its control legs must first
 * reproduce SYSTEM v6, CORE v4 and 8f1f9cb2…) — never this build's
 * serializer. Selfcheck re-derives it on every start. */
static dna_meter_policy_t g_sys_policy_g2;
static int g_sys_policy_g2_ready = 0;

static const uint8_t SYS_METER_POLICY_DIGEST_G2[DNA_DOM_HASH_LEN] = {
    /* Generation-2 SYSTEM meter-policy identity digest ("NDS.METPOLID.v1",
     * ops 1..8 weight 1) — G1 of shared/dnac/tests/hf4_oracle.py, whose
     * control legs reproduced 8f1f9cb2…, SYSTEM v6 and CORE v4 first
     * (written by an agent that read no HF-4 C). */
    0x0c, 0x25, 0x1c, 0xa2, 0x92, 0x0d, 0x77, 0x88,
    0x2b, 0xca, 0xb2, 0x94, 0x31, 0x10, 0x52, 0xa0,
    0x68, 0x13, 0x62, 0xc5, 0x5b, 0x06, 0xf4, 0x17,
    0xf6, 0xaa, 0xda, 0x46, 0xfe, 0xb7, 0x55, 0xb3,
    0xab, 0x30, 0x47, 0x76, 0xed, 0x33, 0x53, 0x7a,
    0xe0, 0x7e, 0x73, 0xf7, 0x9a, 0x10, 0xda, 0x3d,
    0x3f, 0x4b, 0x78, 0x8b, 0xd5, 0x6e, 0x4c, 0x06,
    0xa7, 0x17, 0x2a, 0x6f, 0x19, 0xce, 0xec, 0x87
};

/* The highest authoritative runtime op of each generation's SYSTEM policy:
 * the union of that generation's two descriptors' rule-id ranges
 * (generation 1: CORE 1..7 / SYSTEM 1..6; generation 2: CORE 1..8;
 * the EVM generation and GEN_STORAGE: below). */
#define SYS_POLICY_MAX_OP_G1  7u
#define SYS_POLICY_MAX_OP_G2  8u

#ifdef NODUS_EVM_ENABLED
/* Nodus EVM — the EVM generation's SYSTEM (v8) metering policy: the SAME shape
 * v2 (seven scalar weights 1, the 2 MiB max_block_env_bytes) with the
 * authoritative op set grown to 1..9 so CORE rule 9 (EVMFUND) has a
 * weight; the EVM descriptor's rules {1..5} are inside it. w_gas,
 * FAIL_RESERVE and the stream caps STAY compiled constants
 * (shared/dnac/res_meter.h DNA_METER_EVM_*): the policy codec accepts ONE
 * version (DNA_METER_POLICY_VERSION 2, "a v1 struct no longer seals"),
 * so carrying them in the policy needs a codec v3 with dual-version
 * acceptance — the reinterpretation surface the codec header forbids. They
 * are bound to the vote instead (evm_act_consts, the D literal).
 * ⚠ SELF-DERIVED digest (shared/dnac/tests/nodus_evm_activation_oracle.py, the
 * implementing agent's; control legs reproduce the shipped pins first) —
 * NOT an independent pin; re-derivation by an agent that has not read
 * this C is required before any vote. Selfcheck re-derives it on every
 * start. */
#define SYS_POLICY_MAX_OP_GEVM 9u
static dna_meter_policy_t g_sys_policy_gevm;
static int g_sys_policy_gevm_ready = 0;
static const uint8_t SYS_METER_POLICY_DIGEST_GEVM[DNA_DOM_HASH_LEN] = {
    /* E1 of nodus_evm_activation_oracle.py (ops 1..9 weight 1) */
    0x0a, 0xa4, 0xc6, 0x90, 0xa0, 0x5a, 0xf8, 0x82,
    0x7a, 0x32, 0x29, 0x12, 0xa4, 0x02, 0xd8, 0x7b,
    0x26, 0x42, 0xc9, 0x9e, 0xdc, 0x1d, 0xb8, 0x3f,
    0x28, 0x71, 0xaf, 0x64, 0xda, 0x18, 0xc3, 0xf8,
    0xb7, 0x4a, 0x6e, 0x5c, 0x87, 0x0e, 0xdc, 0x34,
    0x50, 0xae, 0x04, 0x74, 0xa3, 0xc8, 0xd7, 0x27,
    0x9e, 0xfb, 0x88, 0x4d, 0xf8, 0xb2, 0x85, 0xc8,
    0x84, 0x8b, 0xef, 0xfb, 0x25, 0x92, 0x27, 0x66
};

/* Storage reward v1 + HF-6 — the GEN_STORAGE SYSTEM (v10) metering
 * policy: the EVM generation's policy SHAPE — v2, seven scalar weights 1,
 * the 2 MiB max_block_env_bytes field kept — over the authoritative op set
 * 1..9 at weight 1: SYSTEM 1..9 / CORE 1..9 / EVM 1..5. The three
 * storage ops 7..9 are priced by the rows CORE SYSFUND / NAME_REGISTER /
 * EVMFUND already own (w_op is keyed by runtime_op across domains). HF-6
 * slice 6a had added a row for op 10 (ROTATE_CONSENSUS_KEY); the khan
 * removed op 10 from HF-6 (decision 2026-10-13-kurultay-18-summary.md
 * item 1), so the row is gone and op 10 is unreservable. Built by
 * sys_policy_build(p, 9); its identity digest is pinned separately (one
 * literal per generation) and filled by the INDEPENDENT oracle, never this
 * build's serializer. Selfcheck re-derives it on every start. With op 10
 * gone the policy prices exactly the EVM generation's op set, so its
 * digest EQUALS SYS_METER_POLICY_DIGEST_GEVM byte for byte (the oracle
 * asserts it): selfcheck requires each SYSTEM entry's policy to be ITS
 * generation's sealed object and its digest to equal the descriptor's,
 * never that two generations' digests differ — the generation-4 SYSTEM
 * descriptor still differs from the EVM one (version 10 vs 8, rules
 * {1..9} vs {1..6}). */
#define SYS_POLICY_MAX_OP_GST 9u
static dna_meter_policy_t g_sys_policy_gst;
static int g_sys_policy_gst_ready = 0;
static const uint8_t SYS_METER_POLICY_DIGEST_GST[DNA_DOM_HASH_LEN] = {
    /* STORAGE-ORACLE: GEN_STORAGE SYSTEM meter-policy identity digest
     * ("NDS.METPOLID.v1", ops 1..9 weight 1) — S1 of the INDEPENDENT
     * oracle shared/dnac/tests/storage_oracle.py (generation 4, HF-6 D2),
     * whose control legs reproduced every generation-1/2 pin, D2, the
     * EVM generation's policy / SYSTEM v8 / CORE v6 / EVM v2 and the
     * param-14 literal first. Equal to the EVM generation's 0aa4c690…
     * (same op set — see above). The ops-1..10 value (e5d96b4a…, HF-6
     * slice 6a) is dead. */
    0x0a, 0xa4, 0xc6, 0x90, 0xa0, 0x5a, 0xf8, 0x82,
    0x7a, 0x32, 0x29, 0x12, 0xa4, 0x02, 0xd8, 0x7b,
    0x26, 0x42, 0xc9, 0x9e, 0xdc, 0x1d, 0xb8, 0x3f,
    0x28, 0x71, 0xaf, 0x64, 0xda, 0x18, 0xc3, 0xf8,
    0xb7, 0x4a, 0x6e, 0x5c, 0x87, 0x0e, 0xdc, 0x34,
    0x50, 0xae, 0x04, 0x74, 0xa3, 0xc8, 0xd7, 0x27,
    0x9e, 0xfb, 0x88, 0x4d, 0xf8, 0xb2, 0x85, 0xc8,
    0x84, 0x8b, 0xef, 0xfb, 0x25, 0x92, 0x27, 0x66
};

/* HF-7 P1d — the GEN_ROOTS SYSTEM (v11) metering policy: generation 4's
 * policy unchanged (shape v2, seven scalar weights 1, the 2 MiB
 * max_block_env_bytes, ops 1..9 at weight 1 — the generation-5 SYSTEM and
 * CORE rule lists are generation 4's). Its own sealed object and pinned
 * literal per generation, because selfcheck requires each SYSTEM entry's
 * policy to be ITS generation's; the bytes equal SYS_METER_POLICY_DIGEST_GST
 * (the same op set). Digest = C1 of the INDEPENDENT oracle
 * shared/dnac/tests/hf7_vote_oracle.py (hf7_vote_oracle_out.txt, "R1 …
 * meter_policy_digest = C1 (ops 1..9 weight 1)"), never this build's
 * serializer; selfcheck re-derives it on every start. */
#define SYS_POLICY_MAX_OP_GRT 9u
static dna_meter_policy_t g_sys_policy_grt;
static int g_sys_policy_grt_ready = 0;
static const uint8_t SYS_METER_POLICY_DIGEST_GRT[DNA_DOM_HASH_LEN] = {
    /* HF7-ORACLE: C1 of hf7_vote_oracle.py (= storage_oracle.py S1) */
    0x0a, 0xa4, 0xc6, 0x90, 0xa0, 0x5a, 0xf8, 0x82,
    0x7a, 0x32, 0x29, 0x12, 0xa4, 0x02, 0xd8, 0x7b,
    0x26, 0x42, 0xc9, 0x9e, 0xdc, 0x1d, 0xb8, 0x3f,
    0x28, 0x71, 0xaf, 0x64, 0xda, 0x18, 0xc3, 0xf8,
    0xb7, 0x4a, 0x6e, 0x5c, 0x87, 0x0e, 0xdc, 0x34,
    0x50, 0xae, 0x04, 0x74, 0xa3, 0xc8, 0xd7, 0x27,
    0x9e, 0xfb, 0x88, 0x4d, 0xf8, 0xb2, 0x85, 0xc8,
    0x84, 0x8b, 0xef, 0xfb, 0x25, 0x92, 0x27, 0x66
};
#endif

static int sys_policy_build(dna_meter_policy_t *p, uint32_t max_op) {
    memset(p, 0, sizeof(*p));
    p->policy_version = DNA_METER_POLICY_VERSION;   /* v2 — capacity season */
    p->w_base = 1; p->w_callbyte = 1; p->w_authbyte = 1;
    p->w_effect = 1; p->w_effectbyte = 1; p->w_read = 1; p->w_write = 1;
    /* The ABSOLUTE per-block V2 envelope byte bound (policy v2 field —
     * res_meter.h). 2 MiB = 2 * DNA_ENV_MAX_TOTAL_LEN: admits at least
     * TWO worst-case legal envelopes (819,098 B each since O11 — the
     * derivation pinned in nodus_witness_rt_native.c, "O11 capacity
     * derivation") per block while bounding a
     * full block's admitted envelope bytes to 2 MiB — a block can never
     * carry the 1 MiB envelope maximum repeatedly up to the 16-slot
     * batch/tx-count cap (16 MiB). JUDGMENT value, same placeholder
     * class as the weight-1 economics: the devnet reset repins real
     * economics behind a new policy digest. Raw wire-byte bound,
     * separate from the unit budget by construction. */
    p->max_block_env_bytes = 2u * DNA_ENV_MAX_TOTAL_LEN;
    /* O11: the authoritative op set is the UNION of the two descriptors'
     * rule-id ranges, which grew to 1..7 when DNA_CORERULE_SYSFUND was
     * appended to CORE_RULES. An op with no committed weight has NO
     * price at all (fail-closed: reservation rejects it), so a missing
     * row here would make every staking envelope unreservable.
     * HF-4: `max_op` is the generation's own bound (SYS_POLICY_MAX_OP_*);
     * generation 1 passes 7, so its policy is byte-identical to the
     * pre-HF-4 one (pinned: SYS_METER_POLICY_DIGEST). */
    for (uint32_t op = 1; op <= max_op; op++) {
        /* HF-11: op 10 (ROTATE_CONSENSUS_KEY, retired — the khan's decision
         * 2026-10-13-kurultay-18-summary.md item 1: "no SYSTEM policy
         * prices op 10") and op 11 (TRANSFER_OWNER, reserved) stay
         * unpriced when a generation prices up to op 13. Generations 1-7
         * stop at op 9, so nothing below moves. */
        if (op == DNA_SYSRULE_ROTATE_CONSENSUS_KEY || op == 11u) continue;
        if (dna_meter_op_set(p, op, 1) != 0) return -1;
    }
    return dna_meter_policy_seal(p);
}

/* Pinned digests — python3 oracle (scratchpad exec_season_oracle.py),
 * RE-DERIVED for the execution season: RulesetDescriptor v2 appends the
 * committed meter_policy_digest, so BOTH digests move by construction.
 * The S9 values (SYSTEM f2dcdefa…4cce / CORE e0a0bc43…7429) are dead.
 * SYSTEM's digest commits SYS_METER_POLICY_DIGEST; CORE's commits the
 * all-zero "no policy declared" field. */
static const uint8_t SYS_RULESET_HASH[DNA_DOM_HASH_LEN] = {
    /* Final pre-testnet wipe, W-A (design 2026-09-28-final-wipe-package-
     * design.md §7 Fable F3): SYSTEM ruleset_version 5 → 6. The SYSTEM
     * runtime's committed state changed meaning — system_state_root
     * gained the treasury_root leg ("NDS.SYS.v4"), its genesis payload
     * root moved to "NDS.SYSPAYL.v3" (W-A also credited a genesis seat's
     * graduation refund to the Foundation pool — WITHDRAWN by general
     * multisig, decision 2026-09-29-general-multisig.md: every seat
     * releases a UTXO to its unstake destination again, a genesis seat's
     * being the Foundation multisig address; the descriptor preimage is
     * unaffected, so v6 stands);
     * and (W-B, same v6) STAKE accepts only a bond of EXACTLY
     * DNAC_SELF_STAKE_AMOUNT and DELEGATE accepts a validator delegating
     * to itself (Rule S removed); and (W-C, same v6) CHAIN_CONFIG
     * accepts param id 6 TOKEN_CREATE_FEE_RAW (hook-side scalar rules,
     * not the descriptor, so the pinned v6 digest below is unaffected) —
     * and the exact-tuple identity IS the activation mechanism, so the
     * version advances. The descriptor preimage differs from v5 ONLY in
     * the ruleset_version field (rule list {1..6}, type list
     * {4,5,6,7,9,10} and the meter-policy digest are byte-identical), so
     * the digest moves by construction.
     *
     * The v6 digest comes from the INDEPENDENT python3 ruleset oracle,
     * never from this build's own encoder; the same value is
     * nodus/tests/test_domain_runtime.c KAT_RS_SYSTEM, and
     * nodus_witness_runtime_selfcheck() re-derives it through the C
     * encoder on every start. The retired v5 value 701d7876…2d7e is
     * dead: old SYSTEM legs are never reinterpreted.
     *
     * HISTORY — O15F, SYSTEM ruleset_version 4 → 5: the V2-lane CHAIN_CONFIG
     * (runtime op 6) NARROWS the accepted TARGET_ACTIVE_COUNT range to
     * [7..30] (a proposal for 31 is a deterministic reject in
     * rtn_cc_exec). Narrowing the accepted runtime-op-6 semantics changes
     * this ruleset, and no separate versioned activation mechanism commits
     * that change — the exact-tuple identity IS the activation mechanism —
     * so the version advances and the digest moves by construction. The
     * descriptor commits ruleset_version; the rule list {1..6}, the type
     * list {4,5,6,7,9,10} and the meter-policy digest are all byte-
     * identical to v4 — the CC range is enforced in the HOOK, not the
     * descriptor, so the v5 preimage differs from v4 ONLY in the version
     * field. The retired SYSTEM v4 (like v3/v2/v1) resolves NOTHING: old
     * SYSTEM legs are never reinterpreted. Oracle: scratchpad
     * o15f_ruleset_oracle.py, whose control legs reproduced BOTH shipped
     * pins (SYSTEM v4 4fe76fed…7736 and CORE v3 ed4b1bcd…4437)
     * byte-exactly before this value was accepted; selfcheck re-derives
     * it through the C encoder on every run. */
    /* W-A PINNED (2026-09-29): SYSTEM v6 from the independent
     * shared/dnac/tests/ruleset_desc_oracle.py, whose control legs
     * reproduced SYSTEM v4 4fe76fed…7736, SYSTEM v5 0efc48bf…f350, CORE v3
     * ed4b1bcd…4437 and the meter-policy digest 8d038f1e…f5cc byte-exactly
     * first (written by an agent that did not read this build's C). */
    0xca, 0x05, 0xb4, 0xd9, 0x57, 0xd9, 0x0b, 0xab,
    0x1b, 0x7b, 0xe1, 0xf4, 0xb9, 0xac, 0x81, 0x44,
    0xc5, 0xdf, 0xa8, 0x7d, 0x4c, 0x88, 0x94, 0x8b,
    0x46, 0xad, 0xc7, 0x11, 0xd6, 0xde, 0x6c, 0x39,
    0x00, 0x3b, 0x33, 0x65, 0xfa, 0x01, 0xac, 0x28,
    0xef, 0x95, 0xce, 0x36, 0xf3, 0x77, 0xe1, 0x12,
    0xd1, 0xbd, 0xd3, 0x5b, 0x6a, 0x0b, 0xe6, 0xe5,
    0x72, 0x08, 0x32, 0x92, 0x1c, 0xdb, 0xef, 0xa3
};
static const uint8_t CORE_RULESET_HASH[DNA_DOM_HASH_LEN] = {
    /* Final pre-testnet wipe, W-C (design 2026-09-28-final-wipe-package-
     * design.md §1 W-C and §7 Fable F3): CORE ruleset_version 3 → 4. The
     * CORE TOKEN_CREATE fee rule changes meaning — rtn_tc_exec
     * (nodus_witness_rt_native.c) enforces fee >= ctx->token_create_fee,
     * the COMMITTED chain_config param 6 (TOKEN_CREATE_FEE_RAW, decision
     * 2026-09-28-token-create-fee-governance.md) active at the block's
     * height, read by the engine (nodus_witness_v2_apply.c
     * env_token_create_fee) instead of the compiled
     * NODUS_W_TOKEN_CREATE_FEE (still the no-row value). The exact-tuple
     * identity IS the activation mechanism, so the version advances. The
     * descriptor preimage differs from v3 ONLY in the
     * ruleset_version field (rule list {1..7}, type list
     * {1,2,3,11,12,13} and the all-zero "no policy declared" digest are
     * byte-identical), so the digest moves by construction.
     *
     * AND (general multisig, same v4 — ONE bump for the whole final-wipe
     * release, decision 2026-09-29-general-multisig.md "CORE 3→4 tek
     * artış"): CORE accepts auth_kind 3 (the M-of-N address scheme) and
     * every CORE op decides input ownership through the one predicate
     * that honours a satisfied multisig address
     * (nodus_witness_rt_native.c rtn_input_owned). The auth-kind
     * allowlist is NOT a descriptor field (rule list, type list and
     * meter-policy digest are), so the multisig change leaves the v4
     * preimage exactly the W-C one — the version field alone moved.
     *
     * The same value is nodus/tests/test_domain_runtime.c KAT_RS_CORE,
     * and nodus_witness_runtime_selfcheck() re-derives it through the C
     * encoder on every start. The retired v3 value 08a204d6…15dc (below,
     * in HISTORY) is dead: old CORE legs are never reinterpreted.
     * PINNED 2026-09-29 from shared/dnac/tests/ruleset_desc_oracle.py
     * (independent; control legs SYSTEM v4/v5, CORE v3 and the meter-policy
     * digest reproduced first). */
    0xb8, 0x7a, 0xab, 0xb8, 0x32, 0x4d, 0xc0, 0x5f,
    0xd0, 0x54, 0x46, 0x90, 0x18, 0x0c, 0xec, 0xe1,
    0x3b, 0x6e, 0x28, 0x60, 0x78, 0xdb, 0x99, 0x73,
    0x9c, 0xaa, 0x65, 0xf0, 0x06, 0xd0, 0xb1, 0xd1,
    0x41, 0x54, 0xed, 0x74, 0xea, 0xb7, 0x8c, 0xf4,
    0x8b, 0x7f, 0xc4, 0x18, 0xde, 0xdc, 0xad, 0x86,
    0x84, 0xa4, 0x85, 0x77, 0x9a, 0xac, 0xf2, 0xa0,
    0xa6, 0xae, 0x40, 0xe0, 0x0d, 0x81, 0x88, 0x52
    /* HISTORY — the retired CORE v3 digest, kept as the oracle's control
     * leg (NOT compiled):
     *   08a204d6 6357b75b d2ec0d45 310e7750 3cc3eed0 53f7249b 246671cf
     *   7c9b3631 1d51fac2 e406b158 a2a77afd 00658330 03171b57 6963a796
     *   3bb1c7c5 26a115dc
     * O11 — CORE ruleset_version 2 → 3: the rule list GREW to {1..7}
     * (DNA_CORERULE_SYSFUND appended) and op 7 became executable. Adding
     * an owned op changes the accepted runtime semantics exactly as
     * enabling one does, and the descriptor commits the rule list
     * itself, so the digest moves twice over. The tx_type list
     * {1,2,3,11,12,13} and the all-zero "no policy declared" digest are
     * byte-identical. The retired CORE v2 resolves NOTHING: v2 legs are
     * never reinterpreted. Same oracle + control legs as the SYSTEM pin
     * above; the burn-season value 746f584a…67a1 is dead. */
};

/* HF-4 — the GENERATION-2 pins (design docs/plans/2026-10-02-onchain-
 * names-design.md rev 4 §1.1). Both from the INDEPENDENT oracle
 * (shared/dnac/tests/hf4_oracle.py, on ruleset_desc_oracle.py's helpers — its
 * control legs reproduce SYSTEM v6 ca05b4d9…, CORE v4 b87aabb8… and the
 * policy 8f1f9cb2… first), never from this build's encoder. Preimages:
 *   SYSTEM v7: version 2, domain 0, "SYSTEM", abi 1, ruleset_version 7,
 *              rules {1..6}, types {4,5,6,7,9,10},
 *              meter_policy_digest = SYS_METER_POLICY_DIGEST_G2;
 *   CORE v5:   version 2, domain 1, "DNA_CORE", abi 1, ruleset_version 5,
 *              rules {1..8}, types {1,2,3,11,12,13},
 *              meter_policy_digest = 64 zero bytes.
 * Selfcheck re-derives both through the C encoder on every start, and
 * the D2 vote literal (dnac.h DNAC_CFG_RULESET_GEN2_D2) from them. */
static const uint8_t SYS_RULESET_HASH_G2[DNA_DOM_HASH_LEN] = {
    /* Generation-2 SYSTEM v7 ruleset_hash — G2 of hf4_oracle.py. */
    0x87, 0x80, 0xa3, 0xa9, 0x12, 0x90, 0x41, 0xe1,
    0x6d, 0xb2, 0x75, 0xfc, 0xa2, 0xe2, 0xbf, 0xb8,
    0xd2, 0x1a, 0xae, 0x33, 0x37, 0x1c, 0x0b, 0x4c,
    0xaf, 0xdb, 0xcb, 0x62, 0x31, 0x59, 0xea, 0xcb,
    0x74, 0x85, 0x41, 0x07, 0xfa, 0xd3, 0x50, 0x3e,
    0xe2, 0xe0, 0x18, 0xec, 0x25, 0x78, 0x37, 0x7a,
    0x63, 0x00, 0x1e, 0x51, 0x56, 0xa0, 0x7d, 0x38,
    0x6a, 0x7c, 0x7b, 0x55, 0x31, 0x1d, 0x14, 0xb4
};
static const uint8_t CORE_RULESET_HASH_G2[DNA_DOM_HASH_LEN] = {
    /* Generation-2 CORE v5 ruleset_hash — G3 of hf4_oracle.py. */
    0x20, 0xc7, 0x23, 0x5b, 0x13, 0xdb, 0x0f, 0x02,
    0x9a, 0x8c, 0x3b, 0xe0, 0x96, 0xe2, 0x44, 0x03,
    0xfd, 0x3a, 0x3e, 0x39, 0x3e, 0x9f, 0xf7, 0x23,
    0xe0, 0x67, 0x2a, 0x60, 0x27, 0x60, 0x1a, 0x35,
    0x05, 0x86, 0xdb, 0x18, 0x98, 0x5e, 0x7a, 0x6a,
    0xc7, 0x33, 0x65, 0xbe, 0x6c, 0xfe, 0x65, 0xf0,
    0xfb, 0x9a, 0xd5, 0x33, 0x57, 0xdb, 0x2d, 0x53,
    0x9a, 0x1c, 0x69, 0xd9, 0x3d, 0x81, 0xca, 0xe5
};

#ifdef NODUS_EVM_ENABLED
/* Nodus EVM — the EVM GENERATION pins (design docs/plans/2026-10-04-nodus-evm-chain-
 * integration-design.md rev 3 §9). Preimages:
 *   SYSTEM v8: version 2, domain 0, "SYSTEM", abi 1, ruleset_version 8,
 *              rules {1..6}, types {4,5,6,7,9,10},
 *              meter_policy_digest = SYS_METER_POLICY_DIGEST_GEVM;
 *   CORE v6:   version 2, domain 1, "DNA_CORE", abi 1, ruleset_version 6,
 *              rules {1..9}, types {1,2,3,11,12,13}, policy 64 zeros;
 *   EVM v2:    version 2, domain 2, "EVM", abi 2, ruleset_version 2,
 *              rules {1..5}, no types, policy 64 zeros (v1 → v2:
 *              Kurultay #9 — the bridge's EIP-3607 refusal and the
 *              address width in D; runtime.h).
 * ⚠ SELF-DERIVED (E2..E4 of shared/dnac/tests/nodus_evm_activation_oracle.py,
 * written by the implementing agent; its control legs reproduce every
 * shipped generation-1/2 pin and D2 first) — NOT independent pins. An
 * agent that has not read this C must re-derive them before the vote.
 * Selfcheck re-derives them through the C encoder on every start. */
static const uint8_t SYS_RULESET_HASH_GEVM[DNA_DOM_HASH_LEN] = {
    0xfe, 0x4a, 0xc5, 0x85, 0xfb, 0xa5, 0x70, 0x28,
    0x0b, 0x87, 0xec, 0x10, 0xce, 0xa8, 0x19, 0x5a,
    0xca, 0xfb, 0xe1, 0x62, 0x4c, 0x38, 0xe1, 0xef,
    0xe4, 0x76, 0xaf, 0xc9, 0x7c, 0x88, 0x64, 0x57,
    0x45, 0x56, 0x7d, 0x29, 0x17, 0x96, 0xcb, 0xdb,
    0x12, 0xa8, 0x05, 0xed, 0xe4, 0x76, 0xef, 0xc3,
    0x37, 0x8d, 0x3c, 0x22, 0xd1, 0xc7, 0x33, 0x4b,
    0x18, 0x23, 0x20, 0x0a, 0xc7, 0x40, 0x51, 0x6b
};
static const uint8_t CORE_RULESET_HASH_GEVM[DNA_DOM_HASH_LEN] = {
    0xdd, 0xde, 0x5a, 0xcb, 0xd8, 0x11, 0xaa, 0xd6,
    0x24, 0xcd, 0xdb, 0xf6, 0xd6, 0xd0, 0xd3, 0xd4,
    0xc1, 0x45, 0x2e, 0x02, 0xce, 0x83, 0x50, 0x7b,
    0x5e, 0xdc, 0xe9, 0x4e, 0x6a, 0x43, 0xf9, 0xef,
    0xe6, 0xd7, 0x9b, 0x7b, 0x35, 0xc0, 0x0a, 0x34,
    0xf5, 0x88, 0x91, 0x60, 0xb5, 0xa0, 0x99, 0x2a,
    0xf6, 0x7c, 0x69, 0x9c, 0xd6, 0x09, 0xbb, 0xe2,
    0x18, 0x64, 0x47, 0x6c, 0xcf, 0x6d, 0x1f, 0xc8
};
/* Nodus EVM Faz 4: the bytes live in nodus_witness_runtime.h
 * (NODUS_RT_EVM_RULESET_HASH_GEVM_INIT) — ONE definition, which the web
 * wallet's send.wasm (no witness link) builds its EVM leg against. */
static const uint8_t EVM_RULESET_HASH_GEVM[DNA_DOM_HASH_LEN] =
    NODUS_RT_EVM_RULESET_HASH_GEVM_INIT;

/* Storage reward v1 — the GEN_STORAGE pins (design docs/plans/2026-10-04-
 * storage-reward-v1-design.md rev 2.2 §6; bytes doc item 8: "its
 * descriptor digest and the SYSTEM/CORE version numbers are computed by
 * the existing registry code, not chosen by hand"). Numbering in main
 * merge order (decision 2026-10-04-storage-reward-approved.md; QEVM merged
 * first): generation 4 on the EVM generation. Preimages (the
 * RulesetDescriptor v2 layout, shared/dnac/domain_wire.h):
 *   SYSTEM v10: version 2, domain 0, "SYSTEM", abi 1, ruleset_version 10,
 *              rules {1,2,3,4,5,6,7,8,9}, types {4,5,6,7,9,10},
 *              meter_policy_digest = SYS_METER_POLICY_DIGEST_GST
 *              (policy v2, seven scalar weights 1, max_block_env_bytes
 *              2 * DNA_ENV_MAX_TOTAL_LEN, ops 1..9 weight 1);
 *   CORE v9:   version 2, domain 1, "DNA_CORE", abi 1, ruleset_version 9,
 *              rules {1..9}, types {1,2,3,11,12,13},
 *              meter_policy_digest = 64 zero bytes.
 * Vote literal: dnac.h DNAC_CFG_RULESET_GEN_ROLES_D (D4, param 18) =
 *   dna_rolegen_vote_digest over these two hashes, the 3 -> 4 spec
 *   version, the Foundation owner and GEN4_VOTE_CONSTS (HF-6 slice 8b/8c;
 *   the param-16 RSGEN literal is deleted with the param).
 * The EVM domain has no GEN_STORAGE entry (EVM v1 unchanged).
 * HISTORY (none of it activated on any chain): the storage-only SYSTEM v9
 * b37f489d…; HF-6 slice 6a's SYSTEM v9 with rule 10 c347ddd7… (khan
 * decision A6 kept the versions 9 / 7) and CORE v7 fb25e5c4…. HF-6 D2
 * (khan decision 2026-10-13-kurultay-18-summary.md): op 10 removed (item
 * 1) and the versions bumped SYSTEM 9 -> 10 / CORE 7 -> 8 (item 3 — the
 * ruleset hash does not commit call layouts, and item 2 "C2" changed
 * three of them; CORE decodes the sibling calls). The payer binding
 * (design 2026-10-03-hf5-validator-owner-stake §2 "ÖDEYİCİ BAĞLAMA — han
 * kararı 2026-10-13", operator "Yap") bumped CORE 8 -> 9: a kind-3 SYSFUND
 * leg must carry exactly the vault the SYSTEM leg's signed owner field
 * names (nodus_witness_rt_native.c rtn_sysfund_payer_bound); the D2 CORE
 * v8 hash db32614f… never activated. The versions skip 9 (SYSTEM) and 7,
 * 8 (CORE) relative to the EVM generation's 8 / 6: selfcheck requires only
 * that each domain's version strictly increases with the generation.
 *
 * Both are filled by the INDEPENDENT oracle over the preimages above
 * (shared/dnac/tests/storage_oracle.py S2 / S3), never from this build's
 * encoder; selfcheck re-derives them on every start, so a build whose
 * tables disagree with them refuses to start. */
static const uint8_t SYS_RULESET_HASH_GST[DNA_DOM_HASH_LEN] = {
    /* STORAGE-ORACLE: GEN_STORAGE SYSTEM v10 ruleset_hash (rules {1..9})
     * — S2 of shared/dnac/tests/storage_oracle.py (generation 4, HF-6
     * D2). */
    0xa0, 0x12, 0xcc, 0x08, 0xbb, 0xf9, 0x65, 0x24,
    0xfa, 0x2d, 0xac, 0xe3, 0x31, 0x92, 0x1f, 0x9d,
    0x39, 0x10, 0x7a, 0xa5, 0x26, 0x43, 0xfc, 0x99,
    0x39, 0x2c, 0x14, 0x14, 0x6e, 0xf0, 0x91, 0x59,
    0xa5, 0x4d, 0x11, 0x50, 0x2d, 0x53, 0x8d, 0x42,
    0x4f, 0x1e, 0x5b, 0xde, 0x9a, 0x49, 0x3e, 0x2a,
    0xba, 0xb2, 0x73, 0x8b, 0xf2, 0x0c, 0x3e, 0x26,
    0x1f, 0xe5, 0x62, 0x7c, 0x09, 0xbb, 0x66, 0x2a
};
static const uint8_t CORE_RULESET_HASH_GST[DNA_DOM_HASH_LEN] = {
    /* STORAGE-ORACLE: GEN_STORAGE CORE v9 ruleset_hash — S3 of
     * shared/dnac/tests/storage_oracle.py (generation 4, the payer
     * binding). */
    0x96, 0x4f, 0x30, 0x06, 0x29, 0xcd, 0xbe, 0xa0,
    0xa5, 0x43, 0xc5, 0x2a, 0xa8, 0x15, 0x03, 0x4a,
    0x61, 0xdf, 0x83, 0x77, 0xf3, 0x33, 0xdd, 0xbb,
    0xd4, 0xf6, 0xf7, 0xa0, 0xc3, 0x49, 0x76, 0x3b,
    0xe1, 0xb0, 0x8e, 0x70, 0x21, 0x5d, 0xda, 0x92,
    0x44, 0x02, 0xfd, 0x19, 0x9c, 0xca, 0xd6, 0x97,
    0xa3, 0xbf, 0xb6, 0xcc, 0x68, 0xef, 0x7f, 0x10,
    0x2d, 0x8c, 0x1f, 0xad, 0x4c, 0xb0, 0xaa, 0xc0
};

/* HF-7 P1d — the GEN_ROOTS pins (design docs/plans/2026-09-11-nodus-
 * ledger-snapshot-design.md §10.2 item 3, §10.9; Kurultay #27 summary item
 * 1: generation 5 MUST bump SYSTEM and CORE, so every pre-A SYSTEM / CORE
 * leg fails preflight at A and an EVM envelope dies through its mandatory
 * CORE EVMFUND leg). Preimages (RulesetDescriptor v2, shared/dnac/
 * domain_wire.h) = the GEN_STORAGE ones with ONLY ruleset_version moved:
 *   SYSTEM v11: version 2, domain 0, "SYSTEM", abi 1, ruleset_version 11,
 *              rules {1..9}, types {4,5,6,7,9,10},
 *              meter_policy_digest = SYS_METER_POLICY_DIGEST_GRT;
 *   CORE v10:  version 2, domain 1, "DNA_CORE", abi 1, ruleset_version 10,
 *              rules {1..9}, types {1,2,3,11,12,13}, policy 64 zeros.
 * No EVM slot (the EVM domain's EVM-generation v2 entry stays its one
 * tuple). Vote literal: dnac.h DNAC_CFG_RULESET_GEN_ROOTS_D (D5, param
 * 22). Both are R1 / R2 of the INDEPENDENT oracle shared/dnac/tests/
 * hf7_vote_oracle.py (hf7_vote_oracle_out.txt), never this build's
 * encoder; selfcheck re-derives them on every start, so a build whose
 * tables disagree with them refuses to start. */
static const uint8_t SYS_RULESET_HASH_GRT[DNA_DOM_HASH_LEN] = {
    /* HF7-ORACLE: GEN_ROOTS SYSTEM v11 ruleset_hash — R1 (bbd0a18d…71ae9) */
    0xbb, 0xd0, 0xa1, 0x8d, 0x8b, 0x78, 0x1d, 0x01,
    0x23, 0x19, 0x5e, 0x5a, 0xb4, 0x81, 0x70, 0x64,
    0xaf, 0xb8, 0x31, 0x7f, 0x12, 0x4f, 0xdb, 0xbf,
    0xbc, 0x71, 0x84, 0x22, 0x5b, 0xad, 0xd1, 0x6c,
    0xd3, 0x16, 0xdc, 0x16, 0x1f, 0x00, 0xe3, 0x8d,
    0x30, 0x73, 0x19, 0x0e, 0x71, 0xdb, 0xb0, 0xe4,
    0x9e, 0x32, 0x54, 0x64, 0x1d, 0x4f, 0x91, 0xbc,
    0x41, 0x6d, 0x06, 0x03, 0x76, 0x67, 0x1a, 0xe9
};
static const uint8_t CORE_RULESET_HASH_GRT[DNA_DOM_HASH_LEN] = {
    /* HF7-ORACLE: GEN_ROOTS CORE v10 ruleset_hash — R2 (ff06f682…bb870) */
    0xff, 0x06, 0xf6, 0x82, 0x7e, 0x66, 0xcc, 0xa2,
    0x0c, 0x45, 0x1b, 0x76, 0x45, 0x3d, 0xf0, 0xa4,
    0x6f, 0x2a, 0xdc, 0xf0, 0x3b, 0x9a, 0xa6, 0xed,
    0x66, 0xf5, 0x6c, 0xbd, 0x58, 0xf0, 0xb2, 0xe2,
    0xf4, 0x1e, 0x7f, 0x43, 0xcf, 0x89, 0xa7, 0x01,
    0xdd, 0x23, 0x13, 0xd3, 0x98, 0x13, 0x6e, 0xdf,
    0x52, 0x40, 0xd1, 0x85, 0xb5, 0x86, 0x25, 0x19,
    0x0c, 0x39, 0x76, 0x02, 0x38, 0xbb, 0xb8, 0x70
};

/* HF-9 WP3 — the GEN_TRIE SYSTEM (v12) metering policy: generation 5's
 * policy unchanged (shape v2, seven scalar weights 1, the 2 MiB
 * max_block_env_bytes, ops 1..9 at weight 1 — the generation-6 SYSTEM and
 * CORE rule lists are generation 5's). Its own sealed object and pinned
 * literal per generation (selfcheck requires each SYSTEM entry's policy to
 * be ITS generation's); the bytes equal SYS_METER_POLICY_DIGEST_GRT (the
 * same op set). Digest = "meter policy digest (ops 1..9)" of the
 * INDEPENDENT oracle shared/dnac/tests/hf9_vote_oracle.py control C1,
 * which equals the pinned NODUS_PIN_G5_SYS_METER_POLICY_DIGEST_INIT;
 * selfcheck re-derives it on every start. */
#define SYS_POLICY_MAX_OP_GTR 9u
static dna_meter_policy_t g_sys_policy_gtr;
static int g_sys_policy_gtr_ready = 0;
static const uint8_t SYS_METER_POLICY_DIGEST_GTR[DNA_DOM_HASH_LEN] = {
    /* HF9-ORACLE: C1 of hf9_vote_oracle.py (= hf7_vote_oracle.py C1) */
    0x0a, 0xa4, 0xc6, 0x90, 0xa0, 0x5a, 0xf8, 0x82,
    0x7a, 0x32, 0x29, 0x12, 0xa4, 0x02, 0xd8, 0x7b,
    0x26, 0x42, 0xc9, 0x9e, 0xdc, 0x1d, 0xb8, 0x3f,
    0x28, 0x71, 0xaf, 0x64, 0xda, 0x18, 0xc3, 0xf8,
    0xb7, 0x4a, 0x6e, 0x5c, 0x87, 0x0e, 0xdc, 0x34,
    0x50, 0xae, 0x04, 0x74, 0xa3, 0xc8, 0xd7, 0x27,
    0x9e, 0xfb, 0x88, 0x4d, 0xf8, 0xb2, 0x85, 0xc8,
    0x84, 0x8b, 0xef, 0xfb, 0x25, 0x92, 0x27, 0x66
};

/* HF-9 WP3 — the GEN_TRIE pins (plan §7.1: "SYSTEM and CORE descriptors =
 * generation-5 ones with only ruleset_version bumped (SYSTEM v12, CORE
 * v11) — the generation-5 precedent 'must bump both'"). Preimages
 * (RulesetDescriptor v2, shared/dnac/domain_wire.h) = the GEN_ROOTS ones
 * with ONLY ruleset_version moved:
 *   SYSTEM v12: version 2, domain 0, "SYSTEM", abi 1, ruleset_version 12,
 *              rules {1..9}, types {4,5,6,7,9,10},
 *              meter_policy_digest = SYS_METER_POLICY_DIGEST_GTR;
 *   CORE v11:  version 2, domain 1, "DNA_CORE", abi 1, ruleset_version 11,
 *              rules {1..9}, types {1,2,3,11,12,13}, policy 64 zeros.
 * No EVM slot. Vote literal: dnac.h DNAC_CFG_RULESET_GEN_TRIE_D (D6, param
 * 24). Both hashes are the INDEPENDENT oracle's "SYSTEM v12 ruleset hash"
 * / "CORE v11 ruleset hash" (shared/dnac/tests/hf9_vote_oracle.py, run
 * 2026-11-04; the oracle labels the generation-6 values SELF-CONSISTENT:
 * they rest on the plan's rule "only ruleset_version bumped"), never this
 * build's encoder; selfcheck re-derives them on every start through the
 * descriptor code, so a build whose tables disagree with them refuses to
 * start. */
static const uint8_t SYS_RULESET_HASH_GTR[DNA_DOM_HASH_LEN] = {
    /* HF9-ORACLE: GEN_TRIE SYSTEM v12 ruleset_hash (817ec157…c5494f) */
    0x81, 0x7e, 0xc1, 0x57, 0x03, 0x3a, 0xfe, 0x44,
    0xc8, 0x8a, 0x3a, 0x01, 0xca, 0xb7, 0x96, 0x38,
    0x09, 0x07, 0xf1, 0x7a, 0xa5, 0x0b, 0x55, 0xd6,
    0x07, 0xde, 0x10, 0xe6, 0x20, 0xeb, 0x4e, 0x63,
    0x28, 0x2a, 0xab, 0xad, 0x56, 0x3c, 0xe4, 0xff,
    0x43, 0xb3, 0x13, 0xde, 0x7d, 0x51, 0x57, 0x9a,
    0x76, 0x31, 0x9d, 0x95, 0xf5, 0x0c, 0x58, 0x3c,
    0x7d, 0x66, 0xbc, 0xe2, 0x21, 0xc5, 0x49, 0x4f
};
static const uint8_t CORE_RULESET_HASH_GTR[DNA_DOM_HASH_LEN] = {
    /* HF9-ORACLE: GEN_TRIE CORE v11 ruleset_hash (2b841a28…156b26) */
    0x2b, 0x84, 0x1a, 0x28, 0xbe, 0xdd, 0xfa, 0xc9,
    0xbc, 0xde, 0xdd, 0x41, 0x26, 0x14, 0x9a, 0x60,
    0xf1, 0xe9, 0xc7, 0xcf, 0xd8, 0x96, 0xc1, 0x9b,
    0xd7, 0xdf, 0x72, 0x12, 0x44, 0x3a, 0x04, 0xaf,
    0xf5, 0xb8, 0x8a, 0x06, 0x6e, 0x6a, 0xd6, 0xb9,
    0x74, 0x1a, 0x85, 0x56, 0x56, 0xd2, 0x36, 0x20,
    0x04, 0x91, 0x09, 0xf3, 0xa5, 0x45, 0xc1, 0xab,
    0x4a, 0x9f, 0x30, 0xf2, 0xc0, 0x15, 0x6b, 0x26
};

/* HF-10 WP7 — the GEN_SLASH SYSTEM (v13) metering policy: generation 6's
 * policy unchanged (shape v2, seven scalar weights 1, the 2 MiB
 * max_block_env_bytes, ops 1..9 at weight 1 — neither HF-10 WP3 nor WP4
 * added a SYSTEM op). Its own sealed object and pinned literal per
 * generation (selfcheck requires each SYSTEM entry's policy to be ITS
 * generation's); the bytes equal SYS_METER_POLICY_DIGEST_GTR (the same op
 * set, control C1 of hf9_vote_oracle.py). */
#define SYS_POLICY_MAX_OP_GSL 9u
static dna_meter_policy_t g_sys_policy_gsl;
static int g_sys_policy_gsl_ready = 0;
static const uint8_t SYS_METER_POLICY_DIGEST_GSL[DNA_DOM_HASH_LEN] = {
    /* = SYS_METER_POLICY_DIGEST_GTR: control C1 of hf9_vote_oracle.py */
    0x0a, 0xa4, 0xc6, 0x90, 0xa0, 0x5a, 0xf8, 0x82,
    0x7a, 0x32, 0x29, 0x12, 0xa4, 0x02, 0xd8, 0x7b,
    0x26, 0x42, 0xc9, 0x9e, 0xdc, 0x1d, 0xb8, 0x3f,
    0x28, 0x71, 0xaf, 0x64, 0xda, 0x18, 0xc3, 0xf8,
    0xb7, 0x4a, 0x6e, 0x5c, 0x87, 0x0e, 0xdc, 0x34,
    0x50, 0xae, 0x04, 0x74, 0xa3, 0xc8, 0xd7, 0x27,
    0x9e, 0xfb, 0x88, 0x4d, 0xf8, 0xb2, 0x85, 0xc8,
    0x84, 0x8b, 0xef, 0xfb, 0x25, 0x92, 0x27, 0x66
};

/* HF-10 WP7 — the GEN_SLASH pins (plan §4.1: "SYSTEM and CORE descriptors =
 * generation-6 ones with rule lists changed as §6-§8 require and
 * ruleset_version bumped once each (SYSTEM 12 -> 13, CORE 11 -> 12; the
 * 'must bump both' precedent)"). No §6-§8 rule adds a rule id, a type or an
 * op (the item code of Z-04, the digest of Z-32 and the output id of Z-22
 * are call / signing / identity rules the ruleset hash does not commit; the
 * version bump is the rule, §8.4), so the lists are generation 6's.
 * Preimages (RulesetDescriptor v2, shared/dnac/domain_wire.h) = the
 * GEN_TRIE ones with ONLY ruleset_version moved:
 *   SYSTEM v13: version 2, domain 0, "SYSTEM", abi 1, ruleset_version 13,
 *              rules {1..9}, types {4,5,6,7,9,10},
 *              meter_policy_digest = SYS_METER_POLICY_DIGEST_GSL;
 *   CORE v12:  version 2, domain 1, "DNA_CORE", abi 1, ruleset_version 12,
 *              rules {1..9}, types {1,2,3,11,12,13}, policy 64 zeros.
 * No EVM slot. Vote literal: dnac.h DNAC_CFG_RULESET_GEN_SLASH_D (D7,
 * param 26). The two hashes are computed with the descriptor layout helpers
 * of shared/dnac/tests/hf9_vote_oracle.py (whose controls reproduce the
 * pinned generation-4 / -5 / -6 hashes); the generation-7 values rest on
 * the plan's rule "only ruleset_version bumped" — the oracle labels
 * generation-6 the same way. The independent HF-10 oracle
 * (shared/dnac/tests/hf10_vote_oracle.py, written by another author after
 * this change) cross-checks them. Selfcheck re-derives them on every start through the
 * descriptor code, so a build whose tables disagree with them refuses to
 * start. */
static const uint8_t SYS_RULESET_HASH_GSL[DNA_DOM_HASH_LEN] = {
    /* GEN_SLASH SYSTEM v13 ruleset_hash (9610e9f4…19e374) */
    0x96, 0x10, 0xe9, 0xf4, 0x73, 0xbe, 0x3f, 0xc6,
    0xba, 0xb7, 0x6c, 0x46, 0x87, 0x1a, 0xf7, 0x71,
    0x49, 0x74, 0x25, 0x12, 0xea, 0x12, 0xeb, 0x2b,
    0x55, 0x6a, 0xde, 0x78, 0x37, 0x7e, 0x98, 0xe8,
    0x1a, 0xeb, 0x05, 0x45, 0xc2, 0x7e, 0xc3, 0x31,
    0x2f, 0x45, 0x02, 0x21, 0x5f, 0xb2, 0x70, 0xc3,
    0x18, 0x1d, 0xc9, 0x71, 0x68, 0xfd, 0xed, 0xfa,
    0xdb, 0xcc, 0xde, 0xd3, 0x84, 0x19, 0xe3, 0x74
};
static const uint8_t CORE_RULESET_HASH_GSL[DNA_DOM_HASH_LEN] = {
    /* GEN_SLASH CORE v12 ruleset_hash (9ae3677a…3299c2) */
    0x9a, 0xe3, 0x67, 0x7a, 0x1b, 0xfc, 0x45, 0x18,
    0x42, 0x85, 0x11, 0xaa, 0x24, 0xb3, 0x3e, 0x93,
    0x2f, 0xbf, 0x80, 0xf7, 0xf9, 0x8c, 0xac, 0xd2,
    0xca, 0xdb, 0x8e, 0xd2, 0x0a, 0xaf, 0x2f, 0xc4,
    0x30, 0x9f, 0x34, 0x4b, 0x39, 0x23, 0x58, 0x15,
    0x5c, 0xb1, 0xc5, 0xab, 0x83, 0xec, 0x49, 0xef,
    0xbc, 0xcd, 0x94, 0x51, 0xaf, 0x71, 0xf8, 0x4e,
    0xb9, 0x6b, 0x6e, 0x24, 0x67, 0x32, 0x99, 0xc2
};

/* HF-11 — the GEN_GOV SYSTEM (v14) rule list: generation 7's {1..9} plus
 * the two new governance ops GOV_PROPOSE (12) and GOV_VOTE (13). The ids
 * are the next free SYSTEM rule ids: 10 (ROTATE_CONSENSUS_KEY) is retired
 * and never reused and 11 is reserved (TRANSFER_OWNER, K3) — the ids the
 * "next free id" rule of the storage ops (7-9) and of op 10 follows. */
static const uint32_t SYS_RULES_GGV[11] = {
    DNA_SYSRULE_STAKE, DNA_SYSRULE_DELEGATE, DNA_SYSRULE_UNSTAKE,
    DNA_SYSRULE_UNDELEGATE, DNA_SYSRULE_VALIDATOR_UPDATE,
    DNA_SYSRULE_CHAIN_CONFIG, DNA_SYSRULE_STORAGE_REGISTER,
    DNA_SYSRULE_STORAGE_EXIT, DNA_SYSRULE_STORAGE_REPORT,
    DNA_SYSRULE_GOV_PROPOSE, DNA_SYSRULE_GOV_VOTE
};

/* HF-11 — the GEN_GOV SYSTEM (v14) metering policy: generation 7's policy
 * (shape v2, seven scalar weights 1, the 2 MiB max_block_env_bytes) with
 * op set {1..9, 12, 13} at weight 1: sys_policy_build skips op 10
 * (retired — the khan's "no SYSTEM policy prices op 10") and op 11
 * (reserved), so exactly the owned ops are priced. Its own sealed object
 * and pinned literal per generation (selfcheck requires each SYSTEM
 * entry's policy to be ITS generation's). Digest = the NDS.METPOLID.v1
 * identity of that op set, computed with the layout helper of
 * shared/dnac/tests/hf9_vote_oracle.py (whose meter_policy_identity(9)
 * reproduces the pinned NODUS_PIN_G5_SYS_METER_POLICY_DIGEST_INIT);
 * selfcheck re-derives it on every start. */
#define SYS_POLICY_MAX_OP_GGV 13u
static dna_meter_policy_t g_sys_policy_ggv;
static int g_sys_policy_ggv_ready = 0;
static const uint8_t SYS_METER_POLICY_DIGEST_GGV[DNA_DOM_HASH_LEN] = {
    /* ops {1..9, 12, 13} (b958ab9d…41ffbc) */
    0xb9, 0x58, 0xab, 0x9d, 0x41, 0xa3, 0x27, 0xa1,
    0xe7, 0xba, 0x82, 0xe5, 0x3f, 0xb7, 0xa2, 0x7f,
    0xed, 0x6b, 0xd1, 0x6d, 0xce, 0x02, 0xb3, 0x26,
    0xe9, 0xe6, 0x31, 0x86, 0x43, 0x6c, 0x27, 0x08,
    0x1b, 0x8b, 0x82, 0x8c, 0xda, 0xf1, 0x6d, 0x62,
    0x5e, 0x11, 0x5c, 0xd6, 0xac, 0xdd, 0xde, 0xa7,
    0x0d, 0xfd, 0xc0, 0x72, 0x95, 0xe2, 0x1f, 0xec,
    0x30, 0xa8, 0x55, 0xda, 0x87, 0x41, 0xff, 0xbc
};

/* HF-11 — the GEN_GOV pins (plan §2.4: "SYSTEM and CORE descriptors bumped
 * once each": SYSTEM 13 -> 14, CORE 12 -> 13). Preimages (RulesetDescriptor
 * v2, shared/dnac/domain_wire.h):
 *   SYSTEM v14: version 2, domain 0, "SYSTEM", abi 1, ruleset_version 14,
 *              rules {1..9, 12, 13}, types {4,5,6,7,9,10},
 *              meter_policy_digest = SYS_METER_POLICY_DIGEST_GGV;
 *   CORE v13:  version 2, domain 1, "DNA_CORE", abi 1, ruleset_version 13,
 *              rules {1..9}, types {1,2,3,11,12,13}, policy 64 zeros.
 * No EVM slot. Vote literal: dnac.h DNAC_CFG_RULESET_GEN_GOV_D (D8, param
 * 27). Both hashes are computed with the descriptor layout helpers of
 * shared/dnac/tests/hf9_vote_oracle.py, whose controls reproduce the pinned
 * generation-7 SYSTEM v13 / CORE v12 hashes (9610e9f4... / 9ae3677a...)
 * byte for byte before these were accepted; they rest on the plan's rule
 * "bumped once each" and on the two added rule ids. The independent
 * HF-11 oracle (shared/dnac/tests/hf11_vote_oracle.py, written by another
 * author) cross-checks them. Selfcheck re-derives them on every start
 * through the descriptor code, so a build whose tables disagree with them
 * refuses to start. */
static const uint8_t SYS_RULESET_HASH_GGV[DNA_DOM_HASH_LEN] = {
    /* GEN_GOV SYSTEM v14 ruleset_hash (78bc4adc…d223) */
    0x78, 0xbc, 0x4a, 0xdc, 0xc2, 0x22, 0x39, 0xa1,
    0xa6, 0xeb, 0x05, 0xb1, 0x88, 0xf7, 0x2a, 0x8b,
    0x3c, 0x4c, 0xb8, 0xf5, 0x95, 0x6a, 0xd5, 0xd9,
    0xa8, 0xff, 0x54, 0xe2, 0xdf, 0x8c, 0x11, 0x23,
    0x0c, 0x8b, 0x7e, 0x6d, 0xc5, 0xa1, 0xd5, 0xde,
    0xde, 0xbd, 0x8d, 0xbb, 0x2d, 0x2d, 0xbd, 0xde,
    0x10, 0x42, 0x4c, 0xf1, 0x1a, 0x57, 0x92, 0x1a,
    0xe0, 0x40, 0x5b, 0x11, 0x32, 0xf7, 0xd2, 0x23
};
static const uint8_t CORE_RULESET_HASH_GGV[DNA_DOM_HASH_LEN] = {
    /* GEN_GOV CORE v13 ruleset_hash (8d4fa677…103e) */
    0x8d, 0x4f, 0xa6, 0x77, 0x7a, 0x7f, 0xed, 0xb2,
    0x01, 0xfe, 0xe7, 0xdc, 0xd6, 0xe0, 0xc7, 0xe2,
    0x15, 0x72, 0xd0, 0x81, 0x07, 0x64, 0xb6, 0xdf,
    0x63, 0x5d, 0x5e, 0xed, 0x99, 0xac, 0xeb, 0xde,
    0x07, 0x7b, 0xb0, 0x56, 0xe4, 0xd0, 0x2d, 0x20,
    0x00, 0x69, 0x7c, 0xe9, 0xdc, 0xb3, 0x06, 0x4b,
    0xef, 0xf5, 0xc0, 0xfc, 0x6e, 0xdb, 0xb0, 0x6e,
    0xdb, 0x3b, 0x7c, 0xa4, 0x10, 0x3a, 0x10, 0x3e
};
#endif

/* ── Function tables ────────────────────────────────────────────────── */

/* Both runtimes share one shape: a type is admissible iff the descriptor
 * owns it AND the pool rule for that type holds. The pool-carrying types
 * in this release are 11 (SHIELDED), 12 (SHIELD) and 13 (UNSHIELD), all
 * on pool DNAC_SHIELDED_POOL_V1 — and all three are consensus-REJECTED
 * until C3, enforced HERE as well as in the legacy admission gate, so the
 * stop cannot be bypassed through the new boundary. */
static int rt_owns_type(const nodus_domain_runtime_t *rt, uint8_t tx_type) {
    const dna_ruleset_desc_t *d = &rt->descriptor;
    for (size_t i = 0; i < d->tx_type_count; i++) {
        if (d->tx_types[i] == tx_type) return 1;
        if (d->tx_types[i] > tx_type) break;      /* ascending list        */
    }
    return 0;
}

static int rt_admit_common(const nodus_domain_runtime_t *rt,
                           uint8_t tx_type, uint32_t pool_id) {
    if (!rt || !rt_owns_type(rt, tx_type)) return -1;
    if (tx_type == 11 || tx_type == 12 || tx_type == 13) {
        /* C3/ACTIVATION HARD STOP (S9 posture): the descriptor OWNS 11
         * SHIELDED, 12 SHIELD and 13 UNSHIELD so the domain boundary is
         * expressible and testable — but all three stay REJECTED
         * unconditionally until the single atomic activation gate flips
         * them together with the shielded apply case. The stop comes
         * BEFORE the pool rule precisely so that carrying the legitimate
         * DNAC_SHIELDED_POOL_V1 id can never become an admit path. */
        (void)pool_id;
        return -1;
    }
    if (pool_id != DNA_POOL_NONE) return -1;      /* no other type pools   */
    return 0;
}

/* Deterministic work-unit declarations (S4 JUDGMENT values, pinned by
 * test_domain_runtime.c). Dominated by Dilithium5 verifies today. */
static int sys_cost(const nodus_domain_runtime_t *rt,
                    uint8_t tx_type, uint32_t *cost_out) {
    if (!rt || !cost_out || !rt_owns_type(rt, tx_type)) return -1;
    switch (tx_type) {
        case 10: *cost_out = 2; return 0;  /* CHAIN_CONFIG: quorum of sigs */
        default: *cost_out = 1; return 0;  /* STAKE/DELEGATE/UNSTAKE/...   */
    }
}

static int core_cost(const nodus_domain_runtime_t *rt,
                     uint8_t tx_type, uint32_t *cost_out) {
    if (!rt || !cost_out || !rt_owns_type(rt, tx_type)) return -1;
    switch (tx_type) {
        case 3:  *cost_out = 2;   return 0;   /* TOKEN_CREATE              */
        case 11: *cost_out = 100; return 0;   /* STARK batch verify class —
                                               * declared, unreachable
                                               * until C3 (admit rejects) */
        case 12: *cost_out = 101; return 0;   /* SHIELD: same STARK class
                                               * plus one unit for its
                                               * transparent Dilithium5
                                               * spend authority — declared,
                                               * unreachable until C3      */
        case 13: *cost_out = 100; return 0;   /* UNSHIELD: STARK class only
                                               * (authority is the proof,
                                               * no transparent signer) —
                                               * declared, unreachable      */
        default: *cost_out = 1;   return 0;   /* SPEND / BURN              */
    }
}

/* ── The compiled production table (SYSTEM + DNA_CORE, ascending) ───── */

static const nodus_domain_runtime_t BUILTIN[] = {
    {
        .domain_id       = DNA_DOMAIN_SYSTEM,
        .runtime_kind    = DNA_RUNTIME_NATIVE_BUILTIN,
        /* ruleset_version 6 — final pre-testnet wipe, W-A (Fable F3):
         * the SYSTEM state root gained the treasury leg ("NDS.SYS.v4"),
         * the payload root moved to "NDS.SYSPAYL.v3" (the W-A genesis-
         * seat refund to the Foundation pool is withdrawn by general
         * multisig — a genesis seat releases a UTXO to its destination,
         * the Foundation multisig address) — see
         * SYS_RULESET_HASH above (its v6 digest is pinned from the
         * independent oracle). The preimage differs from v5 ONLY in this
         * field.
         *
         * HISTORY — ruleset_version 5 — O15F: the V2-lane CHAIN_CONFIG (runtime
         * op 6) now NARROWS the accepted TARGET_ACTIVE_COUNT range to
         * [7..30] (a proposal for 31 is a deterministic reject). That
         * changes the accepted runtime-op-6 semantics, and no separate
         * versioned activation mechanism exists (the exact-tuple identity
         * IS the mechanism), so the version advances and the digest moves
         * by construction. The rule list {1..6}, the type list
         * {4,5,6,7,9,10} and the meter-policy digest are all byte-
         * identical to v4 — the CC range is enforced in the HOOK
         * (rtn_cc_exec), not in this descriptor, so the v5 preimage
         * differs from v4 ONLY in the ruleset_version field. The retired
         * v4 (like v3/v2/v1) resolves NOTHING: old SYSTEM legs are never
         * reinterpreted. */
        .runtime_abi     = NODUS_DOMAIN_RUNTIME_ABI_V1,
        .ruleset_version = 6,
        .generation      = NODUS_RT_GEN_1,
        .ruleset_hash    = { 0 },   /* set via memcpy-free static init below
                                     * is impossible for a named array —
                                     * selfcheck compares against the pinned
                                     * constant instead; lookup uses the
                                     * SYS_RULESET_HASH accessor path. */
        .descriptor = {
            .descriptor_version = DNA_RULESET_DESC_VERSION,
            .domain_id = DNA_DOMAIN_SYSTEM,
            .name = "SYSTEM",
            .runtime_abi = NODUS_DOMAIN_RUNTIME_ABI_V1,
            .ruleset_version = 6,
            .rule_count = 6, .rule_ids = SYS_RULES,
            .tx_type_count = 6, .tx_types = SYS_TYPES
        },
        .admit = rt_admit_common,
        .tx_cost = sys_cost,
        /* The REAL compiled execution surface. read_plan/exec implement
         * every owned SYSTEM op: the O11 stake lifecycle
         * (DNA_SYSRULE_STAKE / DELEGATE / UNSTAKE / UNDELEGATE), the O12
         * VALIDATOR_UPDATE (op 5) and DNA_SYSRULE_CHAIN_CONFIG. */
        .auth      = nodus_rt_auth_dsa87_v1,
        /* capacity season: SYSTEM legs may carry the ordinary submitter
         * scheme AND the committee-indexed carrier. */
        .allowed_auth_kinds =
            NODUS_RT_AUTHKIND_BIT(NODUS_RT_AUTHKIND_DSA87_MULTI_V1) |
            NODUS_RT_AUTHKIND_BIT(NODUS_RT_AUTHKIND_DSA87_CC_V1),
        .read_plan = nodus_rt_system_read_plan,
        .exec      = nodus_rt_system_exec,
        .state_root   = nodus_rt_system_state_root,
        .payload_root = nodus_rt_system_payload_root,  /* cycle break   */
        .asset_check = NULL,     /* SYSTEM is never a distribution target */
        .claim_apply = NULL,
        .invariant   = NULL,     /* SYSTEM declares no asset state        */
        .state_init  = NULL,     /* SYSTEM initializes no activation state*/
        .adapter     = &NODUS_RT_SYSTEM_ADAPTER,
        .meter_policy = NULL     /* &g_sys_policy — bound in table_get()
                                  * after the seal (array-field literals
                                  * cannot name it here; the descriptor's
                                  * meter_policy_digest is copied there
                                  * for the same reason as ruleset_hash) */
    },
    {
        .domain_id       = DNA_DOMAIN_CORE,
        .runtime_kind    = DNA_RUNTIME_NATIVE_BUILTIN,
        /* ruleset_version 4 — final pre-testnet wipe: W-C (Fable F3) —
         * the TOKEN_CREATE fee floor is the governed chain_config param
         * 6 at the block's height (ctx->token_create_fee, engine-read) —
         * AND general multisig — auth_kind 3 accepted, one ownership
         * predicate (ONE bump for both). See CORE_RULESET_HASH above
         * (its v4 digest is pinned from the independent oracle). The
         * preimage differs
         * from v3 ONLY in this field.
         *
         * HISTORY — ruleset_version 3 — O11: the rule list GREW (op 7,
         * DNA_CORERULE_SYSFUND) and that op is executable. Adding an
         * owned op changes this ruleset's accepted semantics exactly as
         * enabling one does, and the exact-tuple identity IS the
         * activation mechanism, so the version advances. The retired v2
         * (like v1) resolves NOTHING — old CORE envelopes are never
         * reinterpreted. */
        .runtime_abi     = NODUS_DOMAIN_RUNTIME_ABI_V1,
        .ruleset_version = 4,
        .generation      = NODUS_RT_GEN_1,
        .ruleset_hash    = { 0 },
        .descriptor = {
            .descriptor_version = DNA_RULESET_DESC_VERSION,
            .domain_id = DNA_DOMAIN_CORE,
            .name = "DNA_CORE",
            .runtime_abi = NODUS_DOMAIN_RUNTIME_ABI_V1,
            .ruleset_version = 4,
            .rule_count = 7, .rule_ids = CORE_RULES,
            .tx_type_count = 6, .tx_types = CORE_TYPES
        },
        .admit = rt_admit_common,
        .tx_cost = core_cost,
        /* O11: DNA_CORERULE_SPEND + DNA_CORERULE_BURN +
         * DNA_CORERULE_TOKEN_CREATE + DNA_CORERULE_SYSFUND (ops 4..6
         * still reject inside the hooks); shared auth implementation. */
        .auth      = nodus_rt_auth_dsa87_v1,
        /* capacity season: CORE consumes ordinary multi-signer
         * authorization — no CORE operation reads committee approvals,
         * so a CORE leg can never be made to carry (or a block to pay
         * for) a committee-approval blob. General multisig (CORE v4,
         * decision 2026-09-29-general-multisig.md): CORE also accepts
         * auth_kind 3, the M-of-N address scheme — every CORE op decides
         * input ownership through the one predicate that reads it
         * (nodus_witness_rt_native.c rtn_input_owned). */
        .allowed_auth_kinds =
            NODUS_RT_AUTHKIND_BIT(NODUS_RT_AUTHKIND_DSA87_MULTI_V1) |
            NODUS_RT_AUTHKIND_BIT(NODUS_RT_AUTHKIND_DSA87_MSIG_V1),
        .read_plan = nodus_rt_core_read_plan,
        .exec      = nodus_rt_core_exec,
        .state_root   = nodus_rt_core_state_root,
        .payload_root = NULL,    /* generic: payload ≡ state root         */
        .asset_check = nodus_rt_core_asset_check,
        .claim_apply = nodus_rt_core_claim_apply,
        .invariant   = nodus_rt_core_invariant,
        .state_init  = nodus_rt_core_state_init,  /* S7: native pool     */
        .adapter     = &NODUS_RT_CORE_ADAPTER,
        .meter_policy = NULL     /* CORE declares no policy (zero digest)*/
    },
    /* ── HF-4 GENERATION 2 (design docs/plans/2026-10-02-onchain-names-
     * design.md rev 4 §1.1). Never seeded at genesis (domreg seeds
     * generation 1 only); it starts judging blocks when the engine's
     * phase 6b' rewrites the SYSTEM and CORE registry records at the end
     * of block H-1 (H = the committed chain_config param-9 row's
     * effective height). Same hooks, adapters, auth implementation and
     * allowlists as generation 1 — the generation differs ONLY in the
     * descriptor (version, CORE rule list, SYSTEM policy digest) and in
     * what the hooks do with rule 8 (refused until the op-8 package). */
    {
        .domain_id       = DNA_DOMAIN_SYSTEM,
        .runtime_kind    = DNA_RUNTIME_NATIVE_BUILTIN,
        /* ruleset_version 7 — bumped (rule list and type list unchanged)
         * so a generation-1 SYSTEM envelope fails preflight step 5
         * cheaply after the switch (shared/dnac/env_preflight.c), and
         * because the committed policy digest moved (op 8 priced). */
        .runtime_abi     = NODUS_DOMAIN_RUNTIME_ABI_V1,
        .ruleset_version = 7,
        .generation      = NODUS_RT_GEN_2,
        .ruleset_hash    = { 0 },   /* SYS_RULESET_HASH_G2 via table_get */
        .descriptor = {
            .descriptor_version = DNA_RULESET_DESC_VERSION,
            .domain_id = DNA_DOMAIN_SYSTEM,
            .name = "SYSTEM",
            .runtime_abi = NODUS_DOMAIN_RUNTIME_ABI_V1,
            .ruleset_version = 7,
            .rule_count = 6, .rule_ids = SYS_RULES,
            .tx_type_count = 6, .tx_types = SYS_TYPES
        },
        .admit = rt_admit_common,
        .tx_cost = sys_cost,
        .auth      = nodus_rt_auth_dsa87_v1,
        .allowed_auth_kinds =
            NODUS_RT_AUTHKIND_BIT(NODUS_RT_AUTHKIND_DSA87_MULTI_V1) |
            NODUS_RT_AUTHKIND_BIT(NODUS_RT_AUTHKIND_DSA87_CC_V1),
        .read_plan = nodus_rt_system_read_plan,
        .exec      = nodus_rt_system_exec,
        .state_root   = nodus_rt_system_state_root,
        .payload_root = nodus_rt_system_payload_root,
        .asset_check = NULL,
        .claim_apply = NULL,
        .invariant   = NULL,
        .state_init  = NULL,
        .adapter     = &NODUS_RT_SYSTEM_ADAPTER,
        .meter_policy = NULL     /* &g_sys_policy_g2 — bound in table_get */
    },
    {
        .domain_id       = DNA_DOMAIN_CORE,
        .runtime_kind    = DNA_RUNTIME_NATIVE_BUILTIN,
        /* ruleset_version 5 — the rule list GREW to {1..8}
         * (DNA_CORERULE_NAME_REGISTER appended); the tx_type list and the
         * all-zero "no policy declared" field are unchanged. */
        .runtime_abi     = NODUS_DOMAIN_RUNTIME_ABI_V1,
        .ruleset_version = 5,
        .generation      = NODUS_RT_GEN_2,
        .ruleset_hash    = { 0 },   /* CORE_RULESET_HASH_G2 via table_get */
        .descriptor = {
            .descriptor_version = DNA_RULESET_DESC_VERSION,
            .domain_id = DNA_DOMAIN_CORE,
            .name = "DNA_CORE",
            .runtime_abi = NODUS_DOMAIN_RUNTIME_ABI_V1,
            .ruleset_version = 5,
            .rule_count = 8, .rule_ids = CORE_RULES_G2,
            .tx_type_count = 6, .tx_types = CORE_TYPES
        },
        .admit = rt_admit_common,
        .tx_cost = core_cost,
        .auth      = nodus_rt_auth_dsa87_v1,
        .allowed_auth_kinds =
            NODUS_RT_AUTHKIND_BIT(NODUS_RT_AUTHKIND_DSA87_MULTI_V1) |
            NODUS_RT_AUTHKIND_BIT(NODUS_RT_AUTHKIND_DSA87_MSIG_V1),
        .read_plan = nodus_rt_core_read_plan,
        .exec      = nodus_rt_core_exec,
        .state_root   = nodus_rt_core_state_root,
        .payload_root = NULL,
        .asset_check = nodus_rt_core_asset_check,
        .claim_apply = nodus_rt_core_claim_apply,
        .invariant   = nodus_rt_core_invariant,
        .state_init  = nodus_rt_core_state_init,
        .adapter     = &NODUS_RT_CORE_ADAPTER,
        .meter_policy = NULL     /* CORE declares no policy (zero digest)*/
    }
#ifdef NODUS_EVM_ENABLED
    ,
    /* ── Nodus EVM — THE EVM GENERATION (design docs/plans/2026-10-04-nodus-evm-
     * chain-integration-design.md rev 3 §9). Never seeded at genesis; it
     * starts judging blocks when the engine's phase 6b'' (the EVM_ACTIVE
     * edge, end of block H-1) registers the EVM domain ACTIVE and
     * rewrites SYSTEM and CORE from the BASE generation
     * (NODUS_RT_GEN_EVM_BASE) to this one. SYSTEM differs from the base
     * only in its version and policy (ops 1..9 priced); CORE in its
     * version, rule list (+9 EVMFUND) and — by its generation — its root
     * and invariant (the reserve bucket, nodus_witness_v2_claims.c);
     * EVM is the third domain, runtime ABI 2. */
    {
        .domain_id       = DNA_DOMAIN_SYSTEM,
        .runtime_kind    = DNA_RUNTIME_NATIVE_BUILTIN,
        .runtime_abi     = NODUS_DOMAIN_RUNTIME_ABI_V1,
        .ruleset_version = 8,
        .generation      = NODUS_RT_GEN_EVM,
        .ruleset_hash    = { 0 },   /* SYS_RULESET_HASH_GEVM via table_get */
        .descriptor = {
            .descriptor_version = DNA_RULESET_DESC_VERSION,
            .domain_id = DNA_DOMAIN_SYSTEM,
            .name = "SYSTEM",
            .runtime_abi = NODUS_DOMAIN_RUNTIME_ABI_V1,
            .ruleset_version = 8,
            .rule_count = 6, .rule_ids = SYS_RULES,
            .tx_type_count = 6, .tx_types = SYS_TYPES
        },
        .admit = rt_admit_common,
        .tx_cost = sys_cost,
        .auth      = nodus_rt_auth_dsa87_v1,
        .allowed_auth_kinds =
            NODUS_RT_AUTHKIND_BIT(NODUS_RT_AUTHKIND_DSA87_MULTI_V1) |
            NODUS_RT_AUTHKIND_BIT(NODUS_RT_AUTHKIND_DSA87_CC_V1),
        .read_plan = nodus_rt_system_read_plan,
        .exec      = nodus_rt_system_exec,
        .state_root   = nodus_rt_system_state_root,
        .payload_root = nodus_rt_system_payload_root,
        .asset_check = NULL,
        .claim_apply = NULL,
        .invariant   = NULL,
        .state_init  = NULL,
        .adapter     = &NODUS_RT_SYSTEM_ADAPTER,
        .meter_policy = NULL     /* &g_sys_policy_gevm — bound in table_get */
    },
    {
        .domain_id       = DNA_DOMAIN_CORE,
        .runtime_kind    = DNA_RUNTIME_NATIVE_BUILTIN,
        .runtime_abi     = NODUS_DOMAIN_RUNTIME_ABI_V1,
        .ruleset_version = 6,
        .generation      = NODUS_RT_GEN_EVM,
        .ruleset_hash    = { 0 },   /* CORE_RULESET_HASH_GEVM via table_get */
        .descriptor = {
            .descriptor_version = DNA_RULESET_DESC_VERSION,
            .domain_id = DNA_DOMAIN_CORE,
            .name = "DNA_CORE",
            .runtime_abi = NODUS_DOMAIN_RUNTIME_ABI_V1,
            .ruleset_version = 6,
            .rule_count = 9, .rule_ids = CORE_RULES_GEVM,
            .tx_type_count = 6, .tx_types = CORE_TYPES
        },
        .admit = rt_admit_common,
        .tx_cost = core_cost,
        .auth      = nodus_rt_auth_dsa87_v1,
        .allowed_auth_kinds =
            NODUS_RT_AUTHKIND_BIT(NODUS_RT_AUTHKIND_DSA87_MULTI_V1) |
            NODUS_RT_AUTHKIND_BIT(NODUS_RT_AUTHKIND_DSA87_MSIG_V1),
        .read_plan = nodus_rt_core_read_plan,
        .exec      = nodus_rt_core_exec,
        .state_root   = nodus_rt_core_state_root,  /* by generation: the
                                                    * reserved supply leaf */
        .payload_root = NULL,
        .asset_check = nodus_rt_core_asset_check,
        .claim_apply = nodus_rt_core_claim_apply,
        .invariant   = nodus_rt_core_invariant,    /* + evm_reserve       */
        .state_init  = nodus_rt_core_state_init,
        .adapter     = &NODUS_RT_CORE_ADAPTER,
        .meter_policy = NULL
    },
    {
        .domain_id       = DNA_DOMAIN_EVM,
        .runtime_kind    = DNA_RUNTIME_NATIVE_BUILTIN,
        .runtime_abi     = NODUS_DOMAIN_RUNTIME_ABI_V2,
        .ruleset_version = NODUS_RT_EVM_RULESET_VERSION_GEVM,
        .generation      = NODUS_RT_GEN_EVM,
        .ruleset_hash    = { 0 },   /* EVM_RULESET_HASH_GEVM via table_get */
        .descriptor = {
            .descriptor_version = DNA_RULESET_DESC_VERSION,
            .domain_id = DNA_DOMAIN_EVM,
            .name = "EVM",
            .runtime_abi = NODUS_DOMAIN_RUNTIME_ABI_V2,
            .ruleset_version = NODUS_RT_EVM_RULESET_VERSION_GEVM,
            .rule_count = NODUS_RT_EVM_N_RULES,
            .rule_ids = NODUS_RT_EVM_RULES,
            .tx_type_count = 0, .tx_types = NULL
        },
        .admit = nodus_rt_evm_admit,
        .tx_cost = nodus_rt_evm_tx_cost,
        .auth      = nodus_rt_auth_dsa87_v1,
        /* design §2: one ML-DSA-87 signer — the EVM sender */
        .allowed_auth_kinds =
            NODUS_RT_AUTHKIND_BIT(NODUS_RT_AUTHKIND_DSA87_MULTI_V1),
        .read_plan = NULL,
        .exec      = NULL,
        .exec_evm  = nodus_rt_evm_exec,
        .prevalidate_evm = nodus_rt_evm_prevalidate,
        .state_root   = nodus_rt_evm_state_root,
        .payload_root = NULL,
        .asset_check = NULL,
        .claim_apply = NULL,
        .invariant   = nodus_rt_evm_invariant,
        .state_init  = nodus_rt_evm_state_init,
        .adapter     = &NODUS_RT_EVM_ADAPTER,
        .meter_policy = NULL
    },
    /* ── Storage reward v1 — GEN_STORAGE (design docs/plans/2026-10-04-
     * storage-reward-v1-design.md rev 2.2 §6). Never seeded at genesis;
     * it starts judging blocks when the engine's phase 6b''' rewrites the
     * SYSTEM and CORE registry records FROM THE EVM GENERATION
     * (NODUS_RT_GEN_STORAGE_BASE) at the end of block H-1 (H = the
     * committed chain_config param-18 row's effective height). Same hooks,
     * adapters, auth implementation and allowlists as the EVM generation —
     * the generation differs in the descriptor (versions, the SYSTEM rule
     * list, the SYSTEM policy digest) and in what the hooks do under it:
     * the storage record ops execute, SYSFUND pairs with them, and the
     * SYSTEM state root is "NDS.SYS.v5" (nodus_rt_system_state_root — the
     * hook reads rt->generation). CORE keeps every EVM-generation
     * behaviour (the reserved supply leaf, EVMFUND, the reserve invariant
     * — all `generation >= NODUS_RT_GEN_EVM`). The EVM domain has NO slot
     * here: its v1 entry above stays the one tuple its registry record
     * resolves (exact-tuple uniqueness and strictly increasing versions,
     * selfcheck), so the EVM domain is unchanged by this generation. */
    {
        .domain_id       = DNA_DOMAIN_SYSTEM,
        .runtime_kind    = DNA_RUNTIME_NATIVE_BUILTIN,
        /* ruleset_version 10 — the rule list GREW (ops 7..9 appended) and
         * the state root composition changed (v5); the policy prices ops
         * 1..9 (SYS_POLICY_MAX_OP_GST). Op 10 (HF-6 slice 6a) was removed
         * again and the version bumped 9 -> 10 by the khan (decision
         * 2026-10-13-kurultay-18-summary.md items 1 and 3: the C2 call
         * layouts of UNSTAKE / VALIDATOR_UPDATE / STORAGE_EXIT are not in
         * the descriptor hash, the version is) */
        .runtime_abi     = NODUS_DOMAIN_RUNTIME_ABI_V1,
        .ruleset_version = 10,
        .generation      = NODUS_RT_GEN_STORAGE,
        .ruleset_hash    = { 0 },   /* SYS_RULESET_HASH_GST via table_get */
        .descriptor = {
            .descriptor_version = DNA_RULESET_DESC_VERSION,
            .domain_id = DNA_DOMAIN_SYSTEM,
            .name = "SYSTEM",
            .runtime_abi = NODUS_DOMAIN_RUNTIME_ABI_V1,
            .ruleset_version = 10,
            .rule_count = 9, .rule_ids = SYS_RULES_GST,
            .tx_type_count = 6, .tx_types = SYS_TYPES
        },
        .admit = rt_admit_common,
        .tx_cost = sys_cost,
        .auth      = nodus_rt_auth_dsa87_v1,
        /* HF-6 sub-slice 3c (design rev 6 §1.3): + kind 3, general
         * multisig — a validator / delegation OWNER may be an M-of-N
         * address (the Foundation is one, K8). Only the generation-4
         * owner rule (nodus_witness_rt_native.c rtn_sys_owner_auth)
         * accepts it — since HF-6 slice 6b-1 that includes the storage
         * record ops (STORAGE_REGISTER by the call's owner, STORAGE_EXIT
         * by the row's owner; design rev 6 §11.3 / §11.5); every other
         * SYSTEM op refuses a kind-3 leg (STORAGE_REPORT requires kind 1,
         * CHAIN_CONFIG a kind-2 committee count). The allowlist is NOT
         * part of the ruleset
         * descriptor (shared/dnac/domain_wire.h dna_ruleset_desc_t), so
         * the pinned SYS_RULESET_HASH_GST does not move. */
        .allowed_auth_kinds =
            NODUS_RT_AUTHKIND_BIT(NODUS_RT_AUTHKIND_DSA87_MULTI_V1) |
            NODUS_RT_AUTHKIND_BIT(NODUS_RT_AUTHKIND_DSA87_CC_V1) |
            NODUS_RT_AUTHKIND_BIT(NODUS_RT_AUTHKIND_DSA87_MSIG_V1),
        .read_plan = nodus_rt_system_read_plan,
        .exec      = nodus_rt_system_exec,
        .state_root   = nodus_rt_system_state_root,
        .payload_root = nodus_rt_system_payload_root,
        .asset_check = NULL,
        .claim_apply = NULL,
        .invariant   = NULL,
        .state_init  = NULL,
        .adapter     = &NODUS_RT_SYSTEM_ADAPTER,
        .meter_policy = NULL     /* &g_sys_policy_gst — bound in table_get */
    },
    {
        .domain_id       = DNA_DOMAIN_CORE,
        .runtime_kind    = DNA_RUNTIME_NATIVE_BUILTIN,
        /* ruleset_version 8 — rule list {1..9}, tx_type list and the
         * all-zero "no policy declared" field UNCHANGED from v6; the
         * version advances because SYSFUND's pairing rule widened (the
         * exact-tuple identity IS the activation mechanism) and — 7 -> 8,
         * khan decision 2026-10-13-kurultay-18-summary.md item 3 — because
         * the SYSFUND leg decodes the C2 sibling calls (UNSTAKE 128 /
         * VALIDATOR_UPDATE 130 / STORAGE_EXIT 128 B); 8 -> 9 (design
         * 2026-10-03-hf5-validator-owner-stake §2 "ÖDEYİCİ BAĞLAMA — han
         * kararı 2026-10-13") because a kind-3 SYSFUND leg must carry the
         * vault the SYSTEM leg's signed owner field names
         * (rtn_sysfund_payer_bound) */
        .runtime_abi     = NODUS_DOMAIN_RUNTIME_ABI_V1,
        .ruleset_version = 9,
        .generation      = NODUS_RT_GEN_STORAGE,
        .ruleset_hash    = { 0 },   /* CORE_RULESET_HASH_GST via table_get */
        .descriptor = {
            .descriptor_version = DNA_RULESET_DESC_VERSION,
            .domain_id = DNA_DOMAIN_CORE,
            .name = "DNA_CORE",
            .runtime_abi = NODUS_DOMAIN_RUNTIME_ABI_V1,
            .ruleset_version = 9,
            .rule_count = 9, .rule_ids = CORE_RULES_GEVM,
            .tx_type_count = 6, .tx_types = CORE_TYPES
        },
        .admit = rt_admit_common,
        .tx_cost = core_cost,
        .auth      = nodus_rt_auth_dsa87_v1,
        .allowed_auth_kinds =
            NODUS_RT_AUTHKIND_BIT(NODUS_RT_AUTHKIND_DSA87_MULTI_V1) |
            NODUS_RT_AUTHKIND_BIT(NODUS_RT_AUTHKIND_DSA87_MSIG_V1),
        .read_plan = nodus_rt_core_read_plan,
        .exec      = nodus_rt_core_exec,
        .state_root   = nodus_rt_core_state_root,  /* by generation: the
                                                    * reserved supply leaf */
        .payload_root = NULL,
        .asset_check = nodus_rt_core_asset_check,
        .claim_apply = nodus_rt_core_claim_apply,
        .invariant   = nodus_rt_core_invariant,    /* + evm_reserve       */
        .state_init  = nodus_rt_core_state_init,
        .adapter     = &NODUS_RT_CORE_ADAPTER,
        .meter_policy = NULL
    },
    /* ── HF-7 P1d — GEN_ROOTS (design docs/plans/2026-09-11-nodus-ledger-
     * snapshot-design.md §10, §10.9, §10.11). Never seeded at genesis; it
     * starts judging blocks when the engine's phase 6b'''' rewrites the
     * SYSTEM and CORE registry records FROM GEN_STORAGE
     * (NODUS_RT_GEN_ROOTS_BASE) at the end of block A-1 (A = the committed
     * chain_config param-22 row's effective height). Every hook, adapter,
     * auth implementation and allowlist is GEN_STORAGE's; the descriptors
     * are GEN_STORAGE's with ONLY ruleset_version bumped (the oracle's
     * preimages, SYS_RULESET_HASH_GRT above). What the generation changes
     * lives in the readers of rt->generation (`>= NODUS_RT_GEN_ROOTS`):
     * SYSTEM state root "NDS.SYS.v6", segment leaf v2, DomainHead v2,
     * GLOBAL v2 with the replay leg, the v2_replay guard and the D2 expiry
     * rule (HF-7 P1c). The version bump is itself a rule (Kurultay #27
     * summary item 1): a pre-A SYSTEM / CORE leg names v10 / v9 and fails
     * preflight at A. No EVM slot (selfcheck: exact-tuple uniqueness and
     * strictly increasing versions keep EVM v2 the EVM domain's one entry). */
    {
        .domain_id       = DNA_DOMAIN_SYSTEM,
        .runtime_kind    = DNA_RUNTIME_NATIVE_BUILTIN,
        /* ruleset_version 11 — GEN_STORAGE's v10 descriptor, version
         * moved only (Kurultay #27 summary item 1) */
        .runtime_abi     = NODUS_DOMAIN_RUNTIME_ABI_V1,
        .ruleset_version = 11,
        .generation      = NODUS_RT_GEN_ROOTS,
        .ruleset_hash    = { 0 },   /* SYS_RULESET_HASH_GRT via table_get */
        .descriptor = {
            .descriptor_version = DNA_RULESET_DESC_VERSION,
            .domain_id = DNA_DOMAIN_SYSTEM,
            .name = "SYSTEM",
            .runtime_abi = NODUS_DOMAIN_RUNTIME_ABI_V1,
            .ruleset_version = 11,
            .rule_count = 9, .rule_ids = SYS_RULES_GST,
            .tx_type_count = 6, .tx_types = SYS_TYPES
        },
        .admit = rt_admit_common,
        .tx_cost = sys_cost,
        .auth      = nodus_rt_auth_dsa87_v1,
        /* GEN_STORAGE's {1,2,3} (selfcheck: SYSTEM {1,2,3} from
         * generation 4 on) */
        .allowed_auth_kinds =
            NODUS_RT_AUTHKIND_BIT(NODUS_RT_AUTHKIND_DSA87_MULTI_V1) |
            NODUS_RT_AUTHKIND_BIT(NODUS_RT_AUTHKIND_DSA87_CC_V1) |
            NODUS_RT_AUTHKIND_BIT(NODUS_RT_AUTHKIND_DSA87_MSIG_V1),
        .read_plan = nodus_rt_system_read_plan,
        .exec      = nodus_rt_system_exec,
        .state_root   = nodus_rt_system_state_root,  /* v6 by generation */
        .payload_root = nodus_rt_system_payload_root,
        .asset_check = NULL,
        .claim_apply = NULL,
        .invariant   = NULL,
        .state_init  = NULL,
        .adapter     = &NODUS_RT_SYSTEM_ADAPTER,
        .meter_policy = NULL     /* &g_sys_policy_grt — bound in table_get */
    },
    {
        .domain_id       = DNA_DOMAIN_CORE,
        .runtime_kind    = DNA_RUNTIME_NATIVE_BUILTIN,
        /* ruleset_version 10 — GEN_STORAGE's v9 descriptor, version
         * moved only (Kurultay #27 summary item 1; an EVM envelope's
         * mandatory CORE EVMFUND leg carries it, so a generation-4-signed
         * EVM envelope fails preflight at A too) */
        .runtime_abi     = NODUS_DOMAIN_RUNTIME_ABI_V1,
        .ruleset_version = 10,
        .generation      = NODUS_RT_GEN_ROOTS,
        .ruleset_hash    = { 0 },   /* CORE_RULESET_HASH_GRT via table_get */
        .descriptor = {
            .descriptor_version = DNA_RULESET_DESC_VERSION,
            .domain_id = DNA_DOMAIN_CORE,
            .name = "DNA_CORE",
            .runtime_abi = NODUS_DOMAIN_RUNTIME_ABI_V1,
            .ruleset_version = 10,
            .rule_count = 9, .rule_ids = CORE_RULES_GEVM,
            .tx_type_count = 6, .tx_types = CORE_TYPES
        },
        .admit = rt_admit_common,
        .tx_cost = core_cost,
        .auth      = nodus_rt_auth_dsa87_v1,
        .allowed_auth_kinds =
            NODUS_RT_AUTHKIND_BIT(NODUS_RT_AUTHKIND_DSA87_MULTI_V1) |
            NODUS_RT_AUTHKIND_BIT(NODUS_RT_AUTHKIND_DSA87_MSIG_V1),
        .read_plan = nodus_rt_core_read_plan,
        .exec      = nodus_rt_core_exec,
        .state_root   = nodus_rt_core_state_root,
        .payload_root = NULL,
        .asset_check = nodus_rt_core_asset_check,
        .claim_apply = nodus_rt_core_claim_apply,
        .invariant   = nodus_rt_core_invariant,
        .state_init  = nodus_rt_core_state_init,
        .adapter     = &NODUS_RT_CORE_ADAPTER,
        .meter_policy = NULL
    },
    /* ── HF-9 WP3 — GEN_TRIE (plan docs/plans/approved/2026-11-04-hf9.md
     * §6, §7.1). Never seeded at genesis; it starts judging blocks when
     * the engine's phase 6b''''' rewrites the SYSTEM and CORE registry
     * records FROM GEN_ROOTS (NODUS_RT_GEN_TRIE_BASE) at the end of block
     * A-1 (A = the committed chain_config param-24 row's effective
     * height). Every hook, adapter, auth implementation and allowlist is
     * GEN_ROOTS's; the descriptors are GEN_ROOTS's with ONLY
     * ruleset_version bumped (the oracle's preimages,
     * SYS_RULESET_HASH_GTR above). What the generation changes lives in
     * the readers of rt->generation (`>= NODUS_RT_GEN_TRIE`): the SYSTEM /
     * CORE state-root hooks' compositions "NDS.SYS.v7" / "NDS.CORE.v4" and
     * the storage composition "NDS.STOR.v3" over the eight keyed tries
     * (nodus_witness_v2_trie.h), the phase-8-pre flush. The version bump
     * is itself a rule (the generation-5 precedent, Kurultay #27 summary
     * item 1): a pre-A SYSTEM / CORE leg names v11 / v10 and fails
     * preflight at A. No EVM slot (selfcheck: exact-tuple uniqueness and
     * strictly increasing versions keep EVM v2 the EVM domain's one
     * entry). */
    {
        .domain_id       = DNA_DOMAIN_SYSTEM,
        .runtime_kind    = DNA_RUNTIME_NATIVE_BUILTIN,
        /* ruleset_version 12 — GEN_ROOTS's v11 descriptor, version
         * moved only */
        .runtime_abi     = NODUS_DOMAIN_RUNTIME_ABI_V1,
        .ruleset_version = 12,
        .generation      = NODUS_RT_GEN_TRIE,
        .ruleset_hash    = { 0 },   /* SYS_RULESET_HASH_GTR via table_get */
        .descriptor = {
            .descriptor_version = DNA_RULESET_DESC_VERSION,
            .domain_id = DNA_DOMAIN_SYSTEM,
            .name = "SYSTEM",
            .runtime_abi = NODUS_DOMAIN_RUNTIME_ABI_V1,
            .ruleset_version = 12,
            .rule_count = 9, .rule_ids = SYS_RULES_GST,
            .tx_type_count = 6, .tx_types = SYS_TYPES
        },
        .admit = rt_admit_common,
        .tx_cost = sys_cost,
        .auth      = nodus_rt_auth_dsa87_v1,
        /* GEN_STORAGE's {1,2,3}, carried through GEN_ROOTS */
        .allowed_auth_kinds =
            NODUS_RT_AUTHKIND_BIT(NODUS_RT_AUTHKIND_DSA87_MULTI_V1) |
            NODUS_RT_AUTHKIND_BIT(NODUS_RT_AUTHKIND_DSA87_CC_V1) |
            NODUS_RT_AUTHKIND_BIT(NODUS_RT_AUTHKIND_DSA87_MSIG_V1),
        .read_plan = nodus_rt_system_read_plan,
        .exec      = nodus_rt_system_exec,
        .state_root   = nodus_rt_system_state_root,  /* v7 by generation */
        .payload_root = nodus_rt_system_payload_root,
        .asset_check = NULL,
        .claim_apply = NULL,
        .invariant   = NULL,
        .state_init  = NULL,
        .adapter     = &NODUS_RT_SYSTEM_ADAPTER,
        .meter_policy = NULL     /* &g_sys_policy_gtr — bound in table_get */
    },
    {
        .domain_id       = DNA_DOMAIN_CORE,
        .runtime_kind    = DNA_RUNTIME_NATIVE_BUILTIN,
        /* ruleset_version 11 — GEN_ROOTS's v10 descriptor, version moved
         * only (an EVM envelope's mandatory CORE EVMFUND leg carries it,
         * so a generation-5-signed EVM envelope fails preflight at A too) */
        .runtime_abi     = NODUS_DOMAIN_RUNTIME_ABI_V1,
        .ruleset_version = 11,
        .generation      = NODUS_RT_GEN_TRIE,
        .ruleset_hash    = { 0 },   /* CORE_RULESET_HASH_GTR via table_get */
        .descriptor = {
            .descriptor_version = DNA_RULESET_DESC_VERSION,
            .domain_id = DNA_DOMAIN_CORE,
            .name = "DNA_CORE",
            .runtime_abi = NODUS_DOMAIN_RUNTIME_ABI_V1,
            .ruleset_version = 11,
            .rule_count = 9, .rule_ids = CORE_RULES_GEVM,
            .tx_type_count = 6, .tx_types = CORE_TYPES
        },
        .admit = rt_admit_common,
        .tx_cost = core_cost,
        .auth      = nodus_rt_auth_dsa87_v1,
        .allowed_auth_kinds =
            NODUS_RT_AUTHKIND_BIT(NODUS_RT_AUTHKIND_DSA87_MULTI_V1) |
            NODUS_RT_AUTHKIND_BIT(NODUS_RT_AUTHKIND_DSA87_MSIG_V1),
        .read_plan = nodus_rt_core_read_plan,
        .exec      = nodus_rt_core_exec,
        .state_root   = nodus_rt_core_state_root,
        .payload_root = NULL,
        .asset_check = nodus_rt_core_asset_check,
        .claim_apply = nodus_rt_core_claim_apply,
        .invariant   = nodus_rt_core_invariant,
        .state_init  = nodus_rt_core_state_init,
        .adapter     = &NODUS_RT_CORE_ADAPTER,
        .meter_policy = NULL
    },
    /* ── HF-10 WP7 — GEN_SLASH (plan docs/plans/approved/2026-12-04-hf10.md
     * §4.1, §8.4). Never seeded at genesis; it starts judging blocks when
     * the engine's phase 6b'''''' rewrites the SYSTEM and CORE registry
     * records FROM GEN_TRIE (NODUS_RT_GEN_SLASH_BASE) at the end of block
     * A-1 (A = the committed chain_config param-26 row's effective
     * height). Every hook, adapter, auth implementation and allowlist is
     * GEN_TRIE's; the descriptors are GEN_TRIE's with ONLY ruleset_version
     * bumped (SYS_RULESET_HASH_GSL above: no rule id, type or op was added
     * by HF-10). What the generation changes lives in the readers of
     * rt->generation (`>= NODUS_RT_GEN_SLASH`): the SYSTEM state-root
     * hook's composition "NDS.SYS.v8", the 8-pre flush of legs 1-13, the
     * penalty phases (6d' and the boundary step 1d), the Z-22 wire output
     * identity, the Z-32 signed digest, the Z-04 failed-item charge. The
     * version bump is itself a rule (the generation-5 precedent): a pre-A
     * SYSTEM / CORE leg names v12 / v11 and fails preflight at A, which is
     * the signing cutover of plan §8.4. No EVM slot. */
    {
        .domain_id       = DNA_DOMAIN_SYSTEM,
        .runtime_kind    = DNA_RUNTIME_NATIVE_BUILTIN,
        /* ruleset_version 13 — GEN_TRIE's v12 descriptor, version moved
         * only */
        .runtime_abi     = NODUS_DOMAIN_RUNTIME_ABI_V1,
        .ruleset_version = 13,
        .generation      = NODUS_RT_GEN_SLASH,
        .ruleset_hash    = { 0 },   /* SYS_RULESET_HASH_GSL via table_get */
        .descriptor = {
            .descriptor_version = DNA_RULESET_DESC_VERSION,
            .domain_id = DNA_DOMAIN_SYSTEM,
            .name = "SYSTEM",
            .runtime_abi = NODUS_DOMAIN_RUNTIME_ABI_V1,
            .ruleset_version = 13,
            .rule_count = 9, .rule_ids = SYS_RULES_GST,
            .tx_type_count = 6, .tx_types = SYS_TYPES
        },
        .admit = rt_admit_common,
        .tx_cost = sys_cost,
        .auth      = nodus_rt_auth_dsa87_v1,
        /* GEN_STORAGE's {1,2,3}, carried through GEN_ROOTS and GEN_TRIE */
        .allowed_auth_kinds =
            NODUS_RT_AUTHKIND_BIT(NODUS_RT_AUTHKIND_DSA87_MULTI_V1) |
            NODUS_RT_AUTHKIND_BIT(NODUS_RT_AUTHKIND_DSA87_CC_V1) |
            NODUS_RT_AUTHKIND_BIT(NODUS_RT_AUTHKIND_DSA87_MSIG_V1),
        .read_plan = nodus_rt_system_read_plan,
        .exec      = nodus_rt_system_exec,
        .state_root   = nodus_rt_system_state_root,  /* v8 by generation */
        .payload_root = nodus_rt_system_payload_root,
        .asset_check = NULL,
        .claim_apply = NULL,
        .invariant   = NULL,
        .state_init  = NULL,
        .adapter     = &NODUS_RT_SYSTEM_ADAPTER,
        .meter_policy = NULL     /* &g_sys_policy_gsl — bound in table_get */
    },
    {
        .domain_id       = DNA_DOMAIN_CORE,
        .runtime_kind    = DNA_RUNTIME_NATIVE_BUILTIN,
        /* ruleset_version 12 — GEN_TRIE's v11 descriptor, version moved
         * only (an EVM envelope's mandatory CORE EVMFUND leg carries it,
         * so a generation-6-signed EVM envelope fails preflight at A too) */
        .runtime_abi     = NODUS_DOMAIN_RUNTIME_ABI_V1,
        .ruleset_version = 12,
        .generation      = NODUS_RT_GEN_SLASH,
        .ruleset_hash    = { 0 },   /* CORE_RULESET_HASH_GSL via table_get */
        .descriptor = {
            .descriptor_version = DNA_RULESET_DESC_VERSION,
            .domain_id = DNA_DOMAIN_CORE,
            .name = "DNA_CORE",
            .runtime_abi = NODUS_DOMAIN_RUNTIME_ABI_V1,
            .ruleset_version = 12,
            .rule_count = 9, .rule_ids = CORE_RULES_GEVM,
            .tx_type_count = 6, .tx_types = CORE_TYPES
        },
        .admit = rt_admit_common,
        .tx_cost = core_cost,
        .auth      = nodus_rt_auth_dsa87_v1,
        .allowed_auth_kinds =
            NODUS_RT_AUTHKIND_BIT(NODUS_RT_AUTHKIND_DSA87_MULTI_V1) |
            NODUS_RT_AUTHKIND_BIT(NODUS_RT_AUTHKIND_DSA87_MSIG_V1),
        .read_plan = nodus_rt_core_read_plan,
        .exec      = nodus_rt_core_exec,
        .state_root   = nodus_rt_core_state_root,
        .payload_root = NULL,
        .asset_check = nodus_rt_core_asset_check,
        .claim_apply = nodus_rt_core_claim_apply,
        .invariant   = nodus_rt_core_invariant,
        .state_init  = nodus_rt_core_state_init,
        .adapter     = &NODUS_RT_CORE_ADAPTER,
        .meter_policy = NULL
    },
    /* ── HF-11 — GEN_GOV (plan docs/plans/approved/2026-12-09-hf11.md
     * §2.4). Never seeded at genesis; it starts judging blocks when the
     * engine's phase 6b'''''''' rewrites the SYSTEM and CORE registry
     * records FROM GEN_SLASH (NODUS_RT_GEN_GOV_BASE) at the end of block
     * A-1 (A = the committed chain_config param-27 row's effective
     * height). Every hook, adapter, auth implementation and allowlist is
     * GEN_SLASH's; the SYSTEM descriptor adds the two governance rule ids
     * GOV_PROPOSE (12) / GOV_VOTE (13) (SYS_RULES_GGV) and both
     * descriptors bump ruleset_version once. What the generation changes
     * lives in the readers of rt->generation (`>= NODUS_RT_GEN_GOV`): the
     * two ops' read plans and execs, the transition gate of the
     * CHAIN_CONFIG path, the tally phase and the unknown-parameter stop.
     * (The SYSTEM state-root composition changes with it: from the
     * generation-8 edge the SYSTEM root is "NDS.SYS.v9", which composes
     * legs L14 / L15 — nodus_witness_v2_apply.c, commit 419ede378.) The
     * version bump is itself a rule
     * (the generation-5 precedent): a pre-A SYSTEM / CORE leg names v13 /
     * v12 and fails preflight at A, which is the signing cutover. No EVM
     * slot. */
    {
        .domain_id       = DNA_DOMAIN_SYSTEM,
        .runtime_kind    = DNA_RUNTIME_NATIVE_BUILTIN,
        /* ruleset_version 14 — GEN_SLASH's v13 descriptor, version moved
         * and the two governance ops appended */
        .runtime_abi     = NODUS_DOMAIN_RUNTIME_ABI_V1,
        .ruleset_version = 14,
        .generation      = NODUS_RT_GEN_GOV,
        .ruleset_hash    = { 0 },   /* SYS_RULESET_HASH_GGV via table_get */
        .descriptor = {
            .descriptor_version = DNA_RULESET_DESC_VERSION,
            .domain_id = DNA_DOMAIN_SYSTEM,
            .name = "SYSTEM",
            .runtime_abi = NODUS_DOMAIN_RUNTIME_ABI_V1,
            .ruleset_version = 14,
            .rule_count = 11, .rule_ids = SYS_RULES_GGV,
            .tx_type_count = 6, .tx_types = SYS_TYPES
        },
        .admit = rt_admit_common,
        .tx_cost = sys_cost,
        .auth      = nodus_rt_auth_dsa87_v1,
        /* GEN_STORAGE's {1,2,3}, carried through GEN_ROOTS, GEN_TRIE and
         * GEN_SLASH */
        .allowed_auth_kinds =
            NODUS_RT_AUTHKIND_BIT(NODUS_RT_AUTHKIND_DSA87_MULTI_V1) |
            NODUS_RT_AUTHKIND_BIT(NODUS_RT_AUTHKIND_DSA87_CC_V1) |
            NODUS_RT_AUTHKIND_BIT(NODUS_RT_AUTHKIND_DSA87_MSIG_V1),
        .read_plan = nodus_rt_system_read_plan,
        .exec      = nodus_rt_system_exec,
        .state_root   = nodus_rt_system_state_root,  /* still "NDS.SYS.v8":
                                          * legs L14 / L15 are NOT yet
                                          * composed into the root (the
                                          * root-composition package) */
        .payload_root = nodus_rt_system_payload_root,
        .asset_check = NULL,
        .claim_apply = NULL,
        .invariant   = NULL,
        .state_init  = NULL,
        .adapter     = &NODUS_RT_SYSTEM_ADAPTER,
        .meter_policy = NULL     /* &g_sys_policy_ggv — bound in table_get */
    },
    {
        .domain_id       = DNA_DOMAIN_CORE,
        .runtime_kind    = DNA_RUNTIME_NATIVE_BUILTIN,
        /* ruleset_version 13 — GEN_SLASH's v12 descriptor, version moved
         * only (an EVM envelope's mandatory CORE EVMFUND leg carries it,
         * so a generation-7-signed EVM envelope fails preflight at A too) */
        .runtime_abi     = NODUS_DOMAIN_RUNTIME_ABI_V1,
        .ruleset_version = 13,
        .generation      = NODUS_RT_GEN_GOV,
        .ruleset_hash    = { 0 },   /* CORE_RULESET_HASH_GGV via table_get */
        .descriptor = {
            .descriptor_version = DNA_RULESET_DESC_VERSION,
            .domain_id = DNA_DOMAIN_CORE,
            .name = "DNA_CORE",
            .runtime_abi = NODUS_DOMAIN_RUNTIME_ABI_V1,
            .ruleset_version = 13,
            .rule_count = 9, .rule_ids = CORE_RULES_GEVM,
            .tx_type_count = 6, .tx_types = CORE_TYPES
        },
        .admit = rt_admit_common,
        .tx_cost = core_cost,
        .auth      = nodus_rt_auth_dsa87_v1,
        .allowed_auth_kinds =
            NODUS_RT_AUTHKIND_BIT(NODUS_RT_AUTHKIND_DSA87_MULTI_V1) |
            NODUS_RT_AUTHKIND_BIT(NODUS_RT_AUTHKIND_DSA87_MSIG_V1),
        .read_plan = nodus_rt_core_read_plan,
        .exec      = nodus_rt_core_exec,
        .state_root   = nodus_rt_core_state_root,
        .payload_root = NULL,
        .asset_check = nodus_rt_core_asset_check,
        .claim_apply = nodus_rt_core_claim_apply,
        .invariant   = nodus_rt_core_invariant,
        .state_init  = nodus_rt_core_state_init,
        .adapter     = &NODUS_RT_CORE_ADAPTER,
        .meter_policy = NULL
    }
#endif
};
#define BUILTIN_COUNT (sizeof(BUILTIN) / sizeof(BUILTIN[0]))

/* Nodus EVM: the table is generation-major; each generation is one contiguous
 * SLICE whose first two slots are SYSTEM then CORE (the protocol domains
 * every generation carries) followed by any further domains in ascending
 * id (the EVM generation adds DNA_DOMAIN_EVM). Generations 1 and 2 are
 * exactly the two-slot slices they were before Nodus EVM (slots 0-3 unmoved);
 * nodus_runtime_generation_table and selfcheck slice by this list. */
typedef struct {
    size_t first;
    size_t count;
} rt_gen_slice_t;
static const rt_gen_slice_t GEN_SLICES[] = {
    { 0, 2 },                                     /* generation 1          */
    { 2, 2 }                                      /* generation 2          */
#ifdef NODUS_EVM_ENABLED
    , { 4, 3 }                                    /* the EVM generation    */
    , { 7, 2 }                                    /* GEN_STORAGE (no EVM
                                                   * slot: EVM v1 unchanged) */
    , { 9, 2 }                                    /* GEN_ROOTS (no EVM slot,
                                                   * HF-7 P1d) */
    , { 11, 2 }                                   /* GEN_TRIE (no EVM slot,
                                                   * HF-9 WP3) */
    , { 13, 2 }                                   /* GEN_SLASH (no EVM slot,
                                                   * HF-10 WP7) */
    , { 15, 2 }                                   /* GEN_GOV (no EVM slot,
                                                   * HF-11) */
#endif
};
#define BUILTIN_GENS ((uint32_t)(sizeof(GEN_SLICES) / sizeof(GEN_SLICES[0])))
_Static_assert(sizeof(GEN_SLICES) / sizeof(GEN_SLICES[0]) ==
                   NODUS_RT_GEN_MAX,
               "NODUS_RT_GEN_MAX names the newest compiled generation");
#ifdef NODUS_EVM_ENABLED
_Static_assert(NODUS_RT_GEN_EVM == 3u && NODUS_RT_GEN_EVM_BASE == 2u,
               "the EVM slice above is generation 3 on base 2 — a merge "
               "that renumbers the EVM generation reorders the slices");
_Static_assert(NODUS_RT_GEN_STORAGE == 4u &&
                   NODUS_RT_GEN_STORAGE_BASE == NODUS_RT_GEN_EVM,
               "the GEN_STORAGE slice above is generation 4 on the EVM "
               "generation — a merge that renumbers it reorders the slices");
_Static_assert(NODUS_RT_GEN_ROOTS == 5u &&
                   NODUS_RT_GEN_ROOTS_BASE == NODUS_RT_GEN_STORAGE,
               "the GEN_ROOTS slice above is generation 5 on GEN_STORAGE — "
               "a merge that renumbers it reorders the slices");
_Static_assert(NODUS_RT_GEN_TRIE == 6u &&
                   NODUS_RT_GEN_TRIE_BASE == NODUS_RT_GEN_ROOTS,
               "the GEN_TRIE slice above is generation 6 on GEN_ROOTS — "
               "a merge that renumbers it reorders the slices");
_Static_assert(NODUS_RT_GEN_SLASH == 7u &&
                   NODUS_RT_GEN_SLASH_BASE == NODUS_RT_GEN_TRIE,
               "the GEN_SLASH slice above is generation 7 on GEN_TRIE — "
               "a merge that renumbers it reorders the slices");
_Static_assert(NODUS_RT_GEN_GOV == 8u &&
                   NODUS_RT_GEN_GOV_BASE == NODUS_RT_GEN_SLASH,
               "the GEN_GOV slice above is generation 8 on GEN_SLASH — "
               "a merge that renumbers it reorders the slices");
_Static_assert(BUILTIN_COUNT == 17u,
               "two 2-slot generations + the EVM one + GEN_STORAGE + "
               "GEN_ROOTS + GEN_TRIE + GEN_SLASH + GEN_GOV");
#else
_Static_assert(BUILTIN_COUNT == 4u, "two 2-slot generations");
#endif

/* The pinned digest for each builtin slot (parallel to BUILTIN). */
static const uint8_t *const BUILTIN_PINNED_HASH[] = {
    SYS_RULESET_HASH, CORE_RULESET_HASH,          /* generation 1 */
    SYS_RULESET_HASH_G2, CORE_RULESET_HASH_G2     /* generation 2 */
#ifdef NODUS_EVM_ENABLED
    , SYS_RULESET_HASH_GEVM, CORE_RULESET_HASH_GEVM,
    EVM_RULESET_HASH_GEVM                         /* the EVM generation */
    , SYS_RULESET_HASH_GST, CORE_RULESET_HASH_GST /* GEN_STORAGE        */
    , SYS_RULESET_HASH_GRT, CORE_RULESET_HASH_GRT /* GEN_ROOTS          */
    , SYS_RULESET_HASH_GTR, CORE_RULESET_HASH_GTR /* GEN_TRIE           */
    , SYS_RULESET_HASH_GSL, CORE_RULESET_HASH_GSL /* GEN_SLASH          */
    , SYS_RULESET_HASH_GGV, CORE_RULESET_HASH_GGV /* GEN_GOV            */
#endif
};
_Static_assert(sizeof(BUILTIN_PINNED_HASH) / sizeof(BUILTIN_PINNED_HASH[0])
                   == BUILTIN_COUNT, "one pinned digest per builtin slot");

static const uint8_t *builtin_pinned_hash(size_t i) {
    return BUILTIN_PINNED_HASH[i];
}

/* The SYSTEM policy object, its pinned identity digest and its op bound,
 * per generation (index = generation - 1). */
static dna_meter_policy_t *const GEN_SYS_POLICY[] = {
    &g_sys_policy, &g_sys_policy_g2
#ifdef NODUS_EVM_ENABLED
    , &g_sys_policy_gevm, &g_sys_policy_gst, &g_sys_policy_grt,
    &g_sys_policy_gtr, &g_sys_policy_gsl, &g_sys_policy_ggv
#endif
};
static int *const GEN_SYS_POLICY_READY[] = {
    &g_sys_policy_ready, &g_sys_policy_g2_ready
#ifdef NODUS_EVM_ENABLED
    , &g_sys_policy_gevm_ready, &g_sys_policy_gst_ready,
    &g_sys_policy_grt_ready, &g_sys_policy_gtr_ready,
    &g_sys_policy_gsl_ready, &g_sys_policy_ggv_ready
#endif
};
static const uint8_t *const GEN_SYS_POLICY_DIGEST[] = {
    SYS_METER_POLICY_DIGEST, SYS_METER_POLICY_DIGEST_G2
#ifdef NODUS_EVM_ENABLED
    , SYS_METER_POLICY_DIGEST_GEVM, SYS_METER_POLICY_DIGEST_GST,
    SYS_METER_POLICY_DIGEST_GRT, SYS_METER_POLICY_DIGEST_GTR,
    SYS_METER_POLICY_DIGEST_GSL, SYS_METER_POLICY_DIGEST_GGV
#endif
};
static const uint32_t GEN_SYS_POLICY_MAX_OP[] = {
    SYS_POLICY_MAX_OP_G1, SYS_POLICY_MAX_OP_G2
#ifdef NODUS_EVM_ENABLED
    , SYS_POLICY_MAX_OP_GEVM, SYS_POLICY_MAX_OP_GST, SYS_POLICY_MAX_OP_GRT,
    SYS_POLICY_MAX_OP_GTR, SYS_POLICY_MAX_OP_GSL, SYS_POLICY_MAX_OP_GGV
#endif
};
_Static_assert(sizeof(GEN_SYS_POLICY_MAX_OP) /
                   sizeof(GEN_SYS_POLICY_MAX_OP[0]) == BUILTIN_GENS,
               "one SYSTEM policy per generation");

/* A mutable mirror whose ruleset_hash fields are filled from the pinned
 * constants on first use — C's const-initializer rules cannot copy an
 * array into a designated initializer, and duplicating 64 hex bytes in two
 * places would invite drift. Everything except the hash bytes is copied
 * verbatim from BUILTIN. */
static nodus_domain_runtime_t g_table[BUILTIN_COUNT];
static int g_table_ready = 0;

static const nodus_domain_runtime_t *table_get(size_t *n_out) {
    if (!g_table_ready) {
        memcpy(g_table, BUILTIN, sizeof(BUILTIN));
        for (size_t i = 0; i < BUILTIN_COUNT; i++)
            memcpy(g_table[i].ruleset_hash, builtin_pinned_hash(i),
                   DNA_DOM_HASH_LEN);
        /* SYSTEM carries THE block metering policy: build + seal the
         * compiled policy and bind the descriptor-committed identity
         * digest. A build/seal failure leaves the generation's ready flag
         * 0 and meter_policy NULL — selfcheck and every engine consumer
         * then fail closed (an unsealed policy prices nothing). HF-4: one
         * policy per generation, bound to that generation's SYSTEM slot
         * (the first slot of its slice, GEN_SLICES). */
        for (uint32_t g = 0; g < BUILTIN_GENS; g++) {
            size_t sys = GEN_SLICES[g].first;
            *GEN_SYS_POLICY_READY[g] =
                (sys_policy_build(GEN_SYS_POLICY[g],
                                  GEN_SYS_POLICY_MAX_OP[g]) == 0);
            if (*GEN_SYS_POLICY_READY[g])
                g_table[sys].meter_policy = GEN_SYS_POLICY[g];
            memcpy(g_table[sys].descriptor.meter_policy_digest,
                   GEN_SYS_POLICY_DIGEST[g], DNA_DOM_HASH_LEN);
        }
        /* CORE's descriptors keep the all-zero "no policy" digest. */
        g_table_ready = 1;
    }
    if (n_out) *n_out = BUILTIN_COUNT;
    return g_table;
}

/* ── Lookup ─────────────────────────────────────────────────────────── */

const nodus_domain_runtime_t *
nodus_runtime_lookup_in(const nodus_domain_runtime_t *table, size_t n,
                        uint32_t domain_id, uint8_t runtime_kind,
                        uint32_t runtime_abi, uint32_t ruleset_version,
                        const uint8_t ruleset_hash[DNA_DOM_HASH_LEN]) {
    if (!table || !ruleset_hash) return NULL;
    for (size_t i = 0; i < n; i++) {
        const nodus_domain_runtime_t *rt = &table[i];
        if (rt->domain_id != domain_id) continue;
        if (rt->runtime_kind != runtime_kind) continue;
        if (rt->runtime_abi != runtime_abi) continue;
        if (rt->ruleset_version != ruleset_version) continue;
        if (memcmp(rt->ruleset_hash, ruleset_hash, DNA_DOM_HASH_LEN) != 0)
            continue;
        return rt;
    }
    return NULL;
}

const nodus_domain_runtime_t *
nodus_runtime_lookup(uint32_t domain_id, uint8_t runtime_kind,
                     uint32_t runtime_abi, uint32_t ruleset_version,
                     const uint8_t ruleset_hash[DNA_DOM_HASH_LEN]) {
    size_t n = 0;
    const nodus_domain_runtime_t *t = table_get(&n);
    return nodus_runtime_lookup_in(t, n, domain_id, runtime_kind,
                                   runtime_abi, ruleset_version,
                                   ruleset_hash);
}

/* The genesis generation only (header contract) — the two entries every
 * pre-HF-4 consumer saw, in the same order. */
const nodus_domain_runtime_t *nodus_runtime_builtin_table(size_t *n_out) {
    return nodus_runtime_generation_table(NODUS_RT_GEN_1, n_out);
}

const nodus_domain_runtime_t *nodus_runtime_all_table(size_t *n_out) {
    return table_get(n_out);
}

uint32_t nodus_runtime_generation_count(void) {
    return BUILTIN_GENS;
}

const nodus_domain_runtime_t *
nodus_runtime_generation_table(uint32_t generation, size_t *n_out) {
    if (n_out) *n_out = 0;
    if (generation < NODUS_RT_GEN_1 || generation > BUILTIN_GENS)
        return NULL;
    const nodus_domain_runtime_t *t = table_get(NULL);
    const rt_gen_slice_t *s = &GEN_SLICES[generation - 1u];
    if (n_out) *n_out = s->count;
    return &t[s->first];
}

const nodus_domain_runtime_t *
nodus_runtime_for_generation(uint32_t generation, uint32_t domain_id) {
    size_t n = 0;
    const nodus_domain_runtime_t *g =
        nodus_runtime_generation_table(generation, &n);
    for (size_t i = 0; g && i < n; i++)
        if (g[i].domain_id == domain_id) return &g[i];
    return NULL;
}

/* ── Self-check ─────────────────────────────────────────────────────── */

/* HF-4: one generation-list invariant failed — named, because a node that
 * refuses to start must say which pin is wrong (the oracle-filled ones
 * are the likely culprit after a table change). */
#define SC_FAIL(...)                                                    \
    do {                                                                \
        QGP_LOG_ERROR(LOG_TAG, __VA_ARGS__);                            \
        return -1;                                                      \
    } while (0)

/* Nodus EVM — contract: nodus_witness_runtime.h. */
int nodus_runtime_hooks_check(const nodus_domain_runtime_t *rt) {
    if (!rt) return -1;
    if (!rt->auth) return -1;
    switch (rt->runtime_abi) {
        case NODUS_DOMAIN_RUNTIME_ABI_V1:
            /* the native auth season's rule, unchanged */
            if (!rt->read_plan || !rt->exec || rt->exec_evm ||
                rt->prevalidate_evm)
                return -1;
            break;
        case NODUS_DOMAIN_RUNTIME_ABI_V2:
            /* design §3: run-time mediated reads — no plan, no ABI-1 exec;
             * design §8: the shared pre-validation the recheck runs */
            if (rt->read_plan || rt->exec || !rt->exec_evm ||
                !rt->prevalidate_evm)
                return -1;
            break;
        default:
            return -1;
    }
    if (!rt->adapter) return -1;
    if (nodus_adapter_selfcheck(rt->adapter) != 0) return -1;
    if (!rt->state_root) return -1;
    return 0;
}

/* ── Nodus EVM: the call-head decoder and the pairing rule (contract:
 *    nodus_witness_runtime.h). ─────────────────────────────────────────── */

/* ONE CODEC (Nodus EVM Faz 4): the node decodes EVM call bytes and the CORE
 * EVMFUND call through shared/dnac/evm_call_wire.c — the codec the wallet
 * and nodus-cli build with. Every constant that codec restates is pinned
 * to the node's own here. */
_Static_assert(DNA_EVM_OP_CALL == NODUS_RT_EVM_CALL &&
               DNA_EVM_OP_CREATE == NODUS_RT_EVM_CREATE &&
               DNA_EVM_OP_DEPOSIT == NODUS_RT_EVM_DEPOSIT &&
               DNA_EVM_OP_WITHDRAW == NODUS_RT_EVM_WITHDRAW &&
               DNA_EVM_OP_REDEEM == NODUS_RT_EVM_REDEEM,
               "the shared codec's EVM op ids drifted from the node's");
_Static_assert(DNA_EVM_CALL_VER == NODUS_RT_EVM_CALL_VER,
               "the shared codec's EVM call ver drifted");
_Static_assert(DNA_EVMFUND_CORE_OP == DNA_CORERULE_EVMFUND &&
               DNA_EVMFUND_VER == NODUS_RT_EVMFUND_CALL_VER &&
               DNA_EVMFUND_ROLE_FEE == NODUS_RT_EVMFUND_ROLE_FEE &&
               DNA_EVMFUND_ROLE_DEPOSIT == NODUS_RT_EVMFUND_ROLE_DEPOSIT &&
               DNA_EVMFUND_ROLE_RELEASE == NODUS_RT_EVMFUND_ROLE_RELEASE,
               "the shared codec's EVMFUND op / ver / roles drifted");

int nodus_rt_evm_call_head(uint32_t op, const uint8_t *c, size_t len,
                           nodus_rt_evm_head_t *k) {
    return dna_evm_call_head(op, c, len, k);
}

uint8_t nodus_rt_evm_role_for_op(uint32_t evm_op) {
    return dna_evmfund_role_for_op(evm_op);
}

int nodus_rt_evm_pair_check(const dna_env_view_t *env) {
    if (!env || !env->buf || env->leg_count != 2) return -1;
    if (env->leg[0].domain_id != DNA_DOMAIN_CORE ||
        env->leg[0].runtime_op != DNA_CORERULE_EVMFUND)
        return -1;
    if (env->leg[1].domain_id != DNA_DOMAIN_EVM) return -1;
    uint8_t want = nodus_rt_evm_role_for_op(env->leg[1].runtime_op);
    if (want == 0) return -1;
    if (env->leg[0].call_len < 2) return -1;
    const uint8_t *cc = env->buf + env->call_off[0];
    if (cc[0] != NODUS_RT_EVMFUND_CALL_VER || cc[1] != want) return -1;
    return 0;
}

int nodus_rt_evm_conflict_keys(const dna_env_view_t *env, uint16_t leg,
                               const nodus_rt_auth_verdict_t *verdict,
                               nodus_rt_v2_keys_t *keys) {
    if (!keys) return -1;
    memset(keys, 0, sizeof(*keys));
    if (!env || !env->buf || leg >= env->leg_count || !verdict ||
        verdict->n_signers != 1)
        return -1;
    nodus_rt_evm_head_t h;
    if (nodus_rt_evm_call_head(env->leg[leg].runtime_op,
                               env->buf + env->call_off[leg],
                               env->leg[leg].call_len, &h) != 0)
        return -1;
    if (h.op == NODUS_RT_EVM_REDEEM) {
        keys->k[0].op_id = NODUS_RT_EVM_KEY_TICKET;
        keys->k[0].key_len = 64;
        memcpy(keys->k[0].key, h.ticket_id, 64);
    } else {
        keys->k[0].op_id = NODUS_RT_EVM_KEY_SENDER_NONCE;
        keys->k[0].key_len = 40;
        memcpy(keys->k[0].key, verdict->signer_fp[0], 32);
        for (int i = 0; i < 8; i++)
            keys->k[0].key[32 + i] = (uint8_t)(h.nonce >> (56 - 8 * i));
    }
    keys->n = 1;
    return 0;
}

uint64_t nodus_rt_evm_env_block_gas(const dna_env_view_t *env,
                                    uint32_t evm_domain) {
    if (!env || !env->buf) return 0;
    for (uint16_t l = 0; l < env->leg_count; l++) {
        if (env->leg[l].domain_id != evm_domain) continue;
        uint32_t op = env->leg[l].runtime_op;
        if (op == NODUS_RT_EVM_DEPOSIT || op == NODUS_RT_EVM_WITHDRAW ||
            op == NODUS_RT_EVM_REDEEM)
            return NODUS_RT_EVM_BRIDGE_GAS;
        if (op == NODUS_RT_EVM_CALL || op == NODUS_RT_EVM_CREATE) {
            nodus_rt_evm_head_t h;
            if (nodus_rt_evm_call_head(op, env->buf + env->call_off[l],
                                       env->leg[l].call_len, &h) != 0)
                return 0;
            return h.gas_limit;
        }
        return 0;                 /* domain-strict legs: one per domain */
    }
    return 0;
}

int nodus_witness_runtime_selfcheck(void) {
    size_t n = 0;
    const nodus_domain_runtime_t *t = table_get(&n);
    /* HF-4 shape: generation-major, generation ids 1..BUILTIN_GENS with no
     * gap. Nodus EVM: per generation ONE contiguous slice (GEN_SLICES) whose
     * slots 0 and 1 are SYSTEM and CORE, every further slot a domain id
     * strictly above the previous slot's; the slices tile the table. */
    if (n != BUILTIN_COUNT || n == 0)
        SC_FAIL("selfcheck: table holds %zu entries", n);
    {
        size_t at = 0;
        for (uint32_t g = 0; g < BUILTIN_GENS; g++) {
            const rt_gen_slice_t *s = &GEN_SLICES[g];
            if (s->first != at || s->count < 2)
                SC_FAIL("selfcheck: generation %u's slice (%zu, %zu) does "
                        "not tile the table at %zu", (unsigned)(g + 1u),
                        s->first, s->count, at);
            for (size_t k = 0; k < s->count; k++) {
                size_t i = s->first + k;
                if (i >= n)
                    SC_FAIL("selfcheck: generation %u's slice leaves the "
                            "table", (unsigned)(g + 1u));
                int dom_ok = (k == 0) ? t[i].domain_id == DNA_DOMAIN_SYSTEM
                           : (k == 1) ? t[i].domain_id == DNA_DOMAIN_CORE
                                      : t[i].domain_id > t[i - 1].domain_id;
                if (t[i].generation != g + 1u || !dom_ok)
                    SC_FAIL("selfcheck: slot %zu is (generation %u, domain "
                            "%u) — not slot %zu of generation %u's "
                            "SYSTEM, CORE, ascending list", i,
                            (unsigned)t[i].generation,
                            (unsigned)t[i].domain_id, k,
                            (unsigned)(g + 1u));
            }
            at += s->count;
        }
        if (at != n)
            SC_FAIL("selfcheck: the generation slices cover %zu of %zu "
                    "slots", at, n);
    }

    for (size_t i = 0; i < n; i++) {
        const nodus_domain_runtime_t *rt = &t[i];
        const int is_sys = (rt->domain_id == DNA_DOMAIN_SYSTEM);
        if (rt->runtime_kind != DNA_RUNTIME_NATIVE_BUILTIN) return -1;
        if (!rt->admit || !rt->tx_cost) return -1;
        /* Native auth season: both production runtimes own executable
         * operations, so the FULL execution surface must be present and
         * healthy — a missing authorization/read/exec hook or a broken
         * compiled adapter is a broken table, never a soft skip. Nodus EVM:
         * the presence rule is the ABI's (nodus_runtime_hooks_check) —
         * for these ABI-1 entries exactly the rule it replaces, and it
         * repeats the adapter + state_root checks below. */
        if (nodus_runtime_hooks_check(rt) != 0) return -1;
        /* capacity season: the auth-kind allowlist is part of the
         * table's health — a runtime accepting no kind cannot authorize
         * anything (broken), and a bit naming an uncompiled kind would
         * admit legs the shared implementation must reject. The exact
         * configured shape is pinned below with the policy shape. */
        if (rt->allowed_auth_kinds == 0) return -1;
        if (rt->allowed_auth_kinds &
            ~(NODUS_RT_AUTHKIND_BIT(NODUS_RT_AUTHKIND_DSA87_MULTI_V1) |
              NODUS_RT_AUTHKIND_BIT(NODUS_RT_AUTHKIND_DSA87_CC_V1) |
              NODUS_RT_AUTHKIND_BIT(NODUS_RT_AUTHKIND_DSA87_MSIG_V1)))
            return -1;
        if (!rt->adapter) return -1;
        if (nodus_adapter_selfcheck(rt->adapter) != 0) return -1;
        if (!rt->state_root) return -1;                /* root is REAL   */
        /* claim-target capability is all-or-nothing */
        if ((rt->asset_check == NULL) != (rt->claim_apply == NULL))
            return -1;
        /* descriptor identity must equal the tuple identity */
        if (rt->descriptor.domain_id != rt->domain_id) return -1;
        if (rt->descriptor.runtime_abi != rt->runtime_abi) return -1;
        if (rt->descriptor.ruleset_version != rt->ruleset_version) return -1;
        /* metering-policy coupling: presence ⇔ non-zero committed
         * digest; a present policy passes its self-check AND its
         * identity digest equals the descriptor-committed one. */
        {
            uint8_t zero[DNA_DOM_HASH_LEN] = { 0 };
            int declared = memcmp(rt->descriptor.meter_policy_digest, zero,
                                  DNA_DOM_HASH_LEN) != 0;
            if (declared != (rt->meter_policy != NULL)) return -1;
            if (rt->meter_policy) {
                uint8_t pd[64];
                if (dna_meter_policy_check(rt->meter_policy) != 0) return -1;
                if (dna_meter_policy_digest(rt->meter_policy, pd) != 0)
                    return -1;
                if (memcmp(pd, rt->descriptor.meter_policy_digest, 64) != 0)
                    return -1;
            }
        }
        /* the exact configured policy shape: SYSTEM (the block-policy
         * authority) carries one — sealed, of ITS generation — CORE none */
        if (is_sys && (!*GEN_SYS_POLICY_READY[rt->generation - 1u] ||
                       rt->meter_policy !=
                           GEN_SYS_POLICY[rt->generation - 1u]))
            return -1;
        if (!is_sys && rt->meter_policy) return -1;
        /* the exact configured auth-kind shape (header contract):
         * SYSTEM {1,2} — submitter + committee carrier — in generations
         * 1-3, where its ops decide authority on exactly one signer;
         * SYSTEM {1,2,3} from the HF-6 generation on (HF-6 sub-slice 3c,
         * design rev 6 §1.3: the validator-record owner may be a general
         * multisig address); CORE {1,3} — submitter + general multisig
         * (CORE v4). */
        if (is_sys && rt->allowed_auth_kinds !=
                (rt->generation >= NODUS_RT_GEN_STORAGE
                     ? (NODUS_RT_AUTHKIND_BIT(
                            NODUS_RT_AUTHKIND_DSA87_MULTI_V1) |
                        NODUS_RT_AUTHKIND_BIT(NODUS_RT_AUTHKIND_DSA87_CC_V1) |
                        NODUS_RT_AUTHKIND_BIT(
                            NODUS_RT_AUTHKIND_DSA87_MSIG_V1))
                     : (NODUS_RT_AUTHKIND_BIT(
                            NODUS_RT_AUTHKIND_DSA87_MULTI_V1) |
                        NODUS_RT_AUTHKIND_BIT(
                            NODUS_RT_AUTHKIND_DSA87_CC_V1))))
            return -1;
        if (rt->domain_id == DNA_DOMAIN_CORE && rt->allowed_auth_kinds !=
                (NODUS_RT_AUTHKIND_BIT(NODUS_RT_AUTHKIND_DSA87_MULTI_V1) |
                 NODUS_RT_AUTHKIND_BIT(NODUS_RT_AUTHKIND_DSA87_MSIG_V1)))
            return -1;
        /* Nodus EVM: the EVM domain — exactly kind 1 (one ML-DSA-87 signer,
         * the EVM sender; design §2) and the ABI-2 surface */
        if (!is_sys && rt->domain_id != DNA_DOMAIN_CORE) {
            if (rt->domain_id != DNA_DOMAIN_EVM ||
                rt->runtime_abi != NODUS_DOMAIN_RUNTIME_ABI_V2 ||
                rt->allowed_auth_kinds !=
                    NODUS_RT_AUTHKIND_BIT(NODUS_RT_AUTHKIND_DSA87_MULTI_V1))
                SC_FAIL("selfcheck: generation %u carries domain %u, not "
                        "the EVM domain's configured shape",
                        (unsigned)rt->generation, (unsigned)rt->domain_id);
        }
        /* pinned digest must equal a FRESH recomputation */
        uint8_t fresh[DNA_DOM_HASH_LEN];
        if (dna_ruleset_desc_hash(&rt->descriptor, fresh) != 0) return -1;
        if (memcmp(fresh, rt->ruleset_hash, DNA_DOM_HASH_LEN) != 0)
            SC_FAIL("selfcheck: generation %u domain %u ruleset_hash does "
                    "not re-derive from its descriptor",
                    (unsigned)rt->generation, (unsigned)rt->domain_id);
        if (memcmp(fresh, builtin_pinned_hash(i), DNA_DOM_HASH_LEN) != 0)
            return -1;
    }

    /* ── HF-4 generation-list invariants (design §1.1) ─────────────── */

    /* exact-tuple uniqueness: one committed tuple resolves ONE entry */
    for (size_t i = 0; i < n; i++)
        for (size_t j = i + 1; j < n; j++)
            if (t[i].domain_id == t[j].domain_id &&
                t[i].runtime_kind == t[j].runtime_kind &&
                t[i].runtime_abi == t[j].runtime_abi &&
                t[i].ruleset_version == t[j].ruleset_version &&
                memcmp(t[i].ruleset_hash, t[j].ruleset_hash,
                       DNA_DOM_HASH_LEN) == 0)
                SC_FAIL("selfcheck: slots %zu and %zu carry the same "
                        "exact tuple", i, j);

    /* per domain: versions strictly increase with the generation, and
     * kind / abi never change (the switch copies them, §1.4). Nodus EVM: the
     * predecessor is the SAME domain's entry in the previous generation; a
     * domain a generation introduces (EVM) has none. */
    for (size_t i = 0; i < n; i++) {
        if (t[i].generation <= NODUS_RT_GEN_1) continue;
        const nodus_domain_runtime_t *prev =
            nodus_runtime_for_generation(t[i].generation - 1u,
                                         t[i].domain_id);
        if (!prev) continue;              /* introduced by this generation */
        if (t[i].ruleset_version <= prev->ruleset_version)
            SC_FAIL("selfcheck: domain %u ruleset_version %u in generation "
                    "%u does not exceed %u", (unsigned)t[i].domain_id,
                    (unsigned)t[i].ruleset_version,
                    (unsigned)t[i].generation,
                    (unsigned)prev->ruleset_version);
        if (t[i].runtime_kind != prev->runtime_kind ||
            t[i].runtime_abi != prev->runtime_abi)
            SC_FAIL("selfcheck: domain %u changes runtime kind/abi in "
                    "generation %u", (unsigned)t[i].domain_id,
                    (unsigned)t[i].generation);
    }

    /* generation 1 is today's chain, byte-identical — never re-pinned:
     * SYSTEM v6 + policy 8f1f9cb2…, CORE v4 (the literals above) */
    if (t[0].ruleset_version != 6 || t[1].ruleset_version != 4 ||
        memcmp(t[0].ruleset_hash, SYS_RULESET_HASH, DNA_DOM_HASH_LEN) != 0 ||
        memcmp(t[1].ruleset_hash, CORE_RULESET_HASH, DNA_DOM_HASH_LEN) != 0 ||
        memcmp(t[0].descriptor.meter_policy_digest, SYS_METER_POLICY_DIGEST,
               DNA_DOM_HASH_LEN) != 0)
        SC_FAIL("selfcheck: generation 1 is not the genesis generation "
                "(SYSTEM v6 / CORE v4 / policy 8f1f9cb2...)");

    /* each generation's SYSTEM policy prices every rule id of that
     * generation's SYSTEM and CORE descriptors — an unpriced op is an
     * "absent op weight" refusal at reservation for every leg naming it */
    for (size_t g = 0; g < BUILTIN_GENS; g++) {
        const dna_meter_policy_t *p = t[GEN_SLICES[g].first].meter_policy;
        for (size_t k = 0; k < GEN_SLICES[g].count; k++) {
            const dna_ruleset_desc_t *d =
                &t[GEN_SLICES[g].first + k].descriptor;
            for (size_t r = 0; r < d->rule_count; r++) {
                uint64_t w = 0;
                if (!p || dna_meter_op_weight(p, d->rule_ids[r], &w) != 0)
                    SC_FAIL("selfcheck: generation %zu's SYSTEM policy does "
                            "not price rule %u of domain %u", g + 1,
                            (unsigned)d->rule_ids[r], (unsigned)d->domain_id);
            }
        }
    }

    /* each RSGEN-built compiled vote literal re-derives from its
     * generation's pins (dnac.h DNAC_CFG_RULESET_GEN2_D2; no hashing in
     * the vote path). Generation 4's vote is not an RSGEN digest: its
     * row (D4, the ROLEGEN constructor) is below; the param-16 RSGEN row
     * left with the param (HF-6 slice 8c). */
    {
        static const struct { uint32_t gen; uint64_t lit; } VOTES[] = {
            { NODUS_RT_GEN_2,       (uint64_t)DNAC_CFG_RULESET_GEN2_D2 }
        };
        for (size_t v = 0; v < sizeof(VOTES) / sizeof(VOTES[0]); v++) {
            const nodus_domain_runtime_t *sg =
                nodus_runtime_for_generation(VOTES[v].gen,
                                             DNA_DOMAIN_SYSTEM);
            const nodus_domain_runtime_t *cg =
                nodus_runtime_for_generation(VOTES[v].gen, DNA_DOMAIN_CORE);
            uint64_t d = 0;
            if (!sg || !cg ||
                dna_ruleset_gen_digest(VOTES[v].gen, sg->ruleset_hash,
                                       cg->ruleset_hash,
                                       DNAC_RULESET_SWITCH_SPEC_VERSION,
                                       &d) != 0)
                SC_FAIL("selfcheck: the generation-%u vote digest could "
                        "not be derived", (unsigned)VOTES[v].gen);
            if (d != VOTES[v].lit)
                SC_FAIL("selfcheck: the compiled generation-%u vote "
                        "literal 0x%016llx does not re-derive (0x%016llx) "
                        "from that generation's pins",
                        (unsigned)VOTES[v].gen,
                        (unsigned long long)VOTES[v].lit,
                        (unsigned long long)d);
        }
    }
#ifdef NODUS_EVM_ENABLED
    /* Nodus EVM: the compiled EVM_ACTIVE literal re-derives from the EVM
     * generation (its pins, the manifest phase 6b'' registers, the spec
     * version and the compiled EVM constants) — dnac.h
     * DNAC_CFG_EVM_ACTIVE_D, the vote path compares only against it */
    {
        uint64_t d = 0;
        if (nodus_runtime_evm_activation_digest(&d, NULL) != 0)
            SC_FAIL("selfcheck: the EVM activation digest could not be "
                    "derived");
        if (d != (uint64_t)DNAC_CFG_EVM_ACTIVE_D)
            SC_FAIL("selfcheck: the compiled EVM_ACTIVE literal 0x%016llx "
                    "does not re-derive (0x%016llx) from the EVM generation",
                    (unsigned long long)DNAC_CFG_EVM_ACTIVE_D,
                    (unsigned long long)d);
    }
    /* HF-6 slice 8b: the compiled generation-4 vote literal D4 re-derives
     * from the generation-4 pins, the 3 → 4 spec version, the compiled
     * Foundation owner and GEN4_VOTE_CONSTS (design rev 6 §8.1) — dnac.h
     * DNAC_CFG_RULESET_GEN_ROLES_D. A test build that overrides
     * DNAC_HF6_FOUNDATION_OWNER without the matching literal (or the
     * literal without the owner) stops HERE. Since slice 8c this is the
     * only generation-4 vote row (the param-16 development trigger and its
     * RSGEN row are deleted). */
    {
        uint64_t d = 0;
        if (nodus_runtime_gen4_vote_digest(&d) != 0)
            SC_FAIL("selfcheck: the generation-4 vote digest D4 could not "
                    "be derived");
        if (d != (uint64_t)DNAC_CFG_RULESET_GEN_ROLES_D)
            SC_FAIL("selfcheck: the compiled RULESET_GEN_ROLES literal "
                    "0x%016llx does not re-derive (0x%016llx) from the "
                    "generation-4 pins, the compiled Foundation owner and "
                    "constants",
                    (unsigned long long)DNAC_CFG_RULESET_GEN_ROLES_D,
                    (unsigned long long)d);
    }
    /* HF-7 P1d: the compiled generation-5 vote literal D5 re-derives from
     * the generation-5 pins, the 4 → 5 spec version, the compiled
     * Foundation owner and GEN5_VOTE_CONSTS (snapshot design §10.2 item
     * 1, §10.11 C) — dnac.h DNAC_CFG_RULESET_GEN_ROOTS_D. A test build
     * that overrides the owner without that owner's D5 stops HERE (the
     * D4 row's coupling). */
    {
        uint64_t d = 0;
        if (nodus_runtime_gen5_vote_digest(&d) != 0)
            SC_FAIL("selfcheck: the generation-5 vote digest D5 could not "
                    "be derived");
        if (d != (uint64_t)DNAC_CFG_RULESET_GEN_ROOTS_D)
            SC_FAIL("selfcheck: the compiled RULESET_GEN_ROOTS literal "
                    "0x%016llx does not re-derive (0x%016llx) from the "
                    "generation-5 pins, the compiled Foundation owner and "
                    "the expiry window",
                    (unsigned long long)DNAC_CFG_RULESET_GEN_ROOTS_D,
                    (unsigned long long)d);
    }
    /* HF-7 P1d (Kurultay #27 summary item 1, the ORCHESTRATOR's addendum):
     * every pre-A envelope is dead at A. An envelope carries one leg per
     * domain and every leg names its domain's ruleset_version, which
     * preflight compares with the registry's (shared/dnac/env_preflight.h
     * step 5, ERR_CTX_VERSION). So every domain the table knows must, at
     * generation 5, either carry an entry whose version exceeds its
     * generation-4 one (SYSTEM, CORE — strict increase is already checked
     * above; here PRESENCE in the generation-5 slice is required too), or
     * be a domain whose every envelope also carries a CORE leg: the EVM
     * domain, by the pair rule (nodus_rt_evm_pair_check: exactly [CORE
     * EVMFUND] + [EVM op]; enforced from both sides, nodus_witness_rt_
     * native.c rtn_evmfund_shape and nodus_witness_rt_evm.c). Any other
     * domain without a bumped generation-5 entry refuses the start. */
    for (size_t i = 0; i < n; i++) {
        const uint32_t dom = t[i].domain_id;
        const nodus_domain_runtime_t *g5 =
            nodus_runtime_for_generation(NODUS_RT_GEN_ROOTS, dom);
        const nodus_domain_runtime_t *g4 =
            nodus_runtime_for_generation(NODUS_RT_GEN_ROOTS_BASE, dom);
        if (g5 && g4 && g5->ruleset_version > g4->ruleset_version)
            continue;                    /* bumped at generation 5        */
        if (g5 && !g4)
            continue;                    /* introduced by generation 5    */
        if (!g5 && dom == DNA_DOMAIN_EVM) {
            const nodus_domain_runtime_t *c5 =
                nodus_runtime_for_generation(NODUS_RT_GEN_ROOTS,
                                             DNA_DOMAIN_CORE);
            const nodus_domain_runtime_t *c4 =
                nodus_runtime_for_generation(NODUS_RT_GEN_ROOTS_BASE,
                                             DNA_DOMAIN_CORE);
            if (c5 && c4 && c5->ruleset_version > c4->ruleset_version)
                continue;                /* covered by the pair rule      */
        }
        SC_FAIL("selfcheck: domain %u has no generation-%u entry with a "
                "bumped ruleset_version and no pair rule that ties its "
                "envelopes to one — its generation-%u envelopes would stay "
                "valid at the generation-5 edge", (unsigned)dom,
                (unsigned)NODUS_RT_GEN_ROOTS,
                (unsigned)NODUS_RT_GEN_ROOTS_BASE);
    }
    /* HF-9 WP3 (plan §7.1, Kurultay 55 A9 / F-15 / F-17): the compiled
     * generation-6 vote literal D6 re-derives from the generation-6 pins,
     * the 5 -> 6 spec version, the compiled Foundation owner and
     * GEN6_VOTE_CONSTS — dnac.h DNAC_CFG_RULESET_GEN_TRIE_D. A test build
     * that overrides the owner without that owner's D6 stops HERE (the
     * D4 / D5 rows' coupling). */
    {
        uint64_t d = 0;
        if (nodus_runtime_gen6_vote_digest(&d) != 0)
            SC_FAIL("selfcheck: the generation-6 vote digest D6 could not "
                    "be derived");
        if (d != (uint64_t)DNAC_CFG_RULESET_GEN_TRIE_D)
            SC_FAIL("selfcheck: the compiled RULESET_GEN_TRIE literal "
                    "0x%016llx does not re-derive (0x%016llx) from the "
                    "generation-6 pins, the compiled Foundation owner and "
                    "the HF-9 constants",
                    (unsigned long long)DNAC_CFG_RULESET_GEN_TRIE_D,
                    (unsigned long long)d);
    }
    /* HF-9 WP3: the generation-5 rule again for generation 6 — every
     * pre-A envelope is dead at A. SYSTEM and CORE must carry a
     * generation-6 entry whose ruleset_version exceeds generation 5's
     * (the EVM domain only through the pair rule, as at generation 5). */
    for (size_t i = 0; i < n; i++) {
        const uint32_t dom = t[i].domain_id;
        const nodus_domain_runtime_t *g6 =
            nodus_runtime_for_generation(NODUS_RT_GEN_TRIE, dom);
        const nodus_domain_runtime_t *g5 =
            nodus_runtime_for_generation(NODUS_RT_GEN_TRIE_BASE, dom);
        if (g6 && g5 && g6->ruleset_version > g5->ruleset_version)
            continue;                    /* bumped at generation 6        */
        if (g6 && !g5)
            continue;                    /* introduced by generation 6    */
        if (!g6 && dom == DNA_DOMAIN_EVM) {
            const nodus_domain_runtime_t *c6 =
                nodus_runtime_for_generation(NODUS_RT_GEN_TRIE,
                                             DNA_DOMAIN_CORE);
            const nodus_domain_runtime_t *c5 =
                nodus_runtime_for_generation(NODUS_RT_GEN_TRIE_BASE,
                                             DNA_DOMAIN_CORE);
            if (c6 && c5 && c6->ruleset_version > c5->ruleset_version)
                continue;                /* covered by the pair rule      */
        }
        SC_FAIL("selfcheck: domain %u has no generation-%u entry with a "
                "bumped ruleset_version and no pair rule that ties its "
                "envelopes to one — its generation-%u envelopes would stay "
                "valid at the generation-6 edge", (unsigned)dom,
                (unsigned)NODUS_RT_GEN_TRIE,
                (unsigned)NODUS_RT_GEN_TRIE_BASE);
    }
    /* HF-10 WP7 (plan §4.1, P-1): the compiled generation-7 vote literal
     * D7 re-derives from the generation-7 pins, the 6 -> 7 spec version,
     * the compiled Foundation owner and GEN7_VOTE_CONSTS — dnac.h
     * DNAC_CFG_RULESET_GEN_SLASH_D. A test build that overrides the owner
     * (or whose epoch length has no literal) without that build's D7
     * stops HERE (the D4 / D5 / D6 rows' coupling). */
    {
        uint64_t d = 0;
        if (nodus_runtime_gen7_vote_digest(&d) != 0)
            SC_FAIL("selfcheck: the generation-7 vote digest D7 could not "
                    "be derived");
        if (d != (uint64_t)DNAC_CFG_RULESET_GEN_SLASH_D)
            SC_FAIL("selfcheck: the compiled RULESET_GEN_SLASH literal "
                    "0x%016llx does not re-derive (0x%016llx) from the "
                    "generation-7 pins, the compiled Foundation owner and "
                    "the HF-10 constants (epoch length %d)",
                    (unsigned long long)DNAC_CFG_RULESET_GEN_SLASH_D,
                    (unsigned long long)d, (int)DNAC_EPOCH_LENGTH);
    }
    /* HF-11: the compiled generation-8 vote literal D8 re-derives from the
     * generation-8 pins, the 7 -> 8 spec version, the compiled Foundation
     * owner and GEN8_VOTE_CONSTS — dnac.h DNAC_CFG_RULESET_GEN_GOV_D. A
     * test build that overrides the owner without the matching literal (or
     * the literal without the owner) stops HERE. */
    {
        uint64_t d = 0;
        if (nodus_runtime_gen8_vote_digest(&d) != 0)
            SC_FAIL("selfcheck: the generation-8 vote digest D8 could not "
                    "be derived");
        if (d != (uint64_t)DNAC_CFG_RULESET_GEN_GOV_D)
            SC_FAIL("selfcheck: the compiled RULESET_GEN_GOV literal "
                    "0x%016llx does not re-derive (0x%016llx) from the "
                    "generation-8 pins, the compiled Foundation owner and "
                    "the HF-11 governance constants",
                    (unsigned long long)DNAC_CFG_RULESET_GEN_GOV_D,
                    (unsigned long long)d);
    }
    /* HF-11: the generation-5 / -6 / -7 rule again for generation 8 —
     * every pre-A envelope is dead at A. SYSTEM and CORE must carry a
     * generation-8 entry whose ruleset_version exceeds generation 7's
     * (the EVM domain only through the pair rule, as at generation 5). */
    for (size_t i = 0; i < n; i++) {
        const uint32_t dom = t[i].domain_id;
        const nodus_domain_runtime_t *g8 =
            nodus_runtime_for_generation(NODUS_RT_GEN_GOV, dom);
        const nodus_domain_runtime_t *g7 =
            nodus_runtime_for_generation(NODUS_RT_GEN_GOV_BASE, dom);
        if (g8 && g7 && g8->ruleset_version > g7->ruleset_version)
            continue;                    /* bumped at generation 8        */
        if (g8 && !g7)
            continue;                    /* introduced by generation 8    */
        if (!g8 && dom == DNA_DOMAIN_EVM) {
            const nodus_domain_runtime_t *c8 =
                nodus_runtime_for_generation(NODUS_RT_GEN_GOV,
                                             DNA_DOMAIN_CORE);
            const nodus_domain_runtime_t *c7 =
                nodus_runtime_for_generation(NODUS_RT_GEN_GOV_BASE,
                                             DNA_DOMAIN_CORE);
            if (c8 && c7 && c8->ruleset_version > c7->ruleset_version)
                continue;                /* covered by the pair rule      */
        }
        SC_FAIL("selfcheck: domain %u has no generation-%u entry with a "
                "bumped ruleset_version and no pair rule that ties its "
                "envelopes to one — its generation-%u envelopes would stay "
                "valid at the generation-8 edge", (unsigned)dom,
                (unsigned)NODUS_RT_GEN_GOV,
                (unsigned)NODUS_RT_GEN_GOV_BASE);
    }
    /* HF-10 WP7: the generation-5 / -6 rule again for generation 7 — every
     * pre-A envelope is dead at A. SYSTEM and CORE must carry a
     * generation-7 entry whose ruleset_version exceeds generation 6's
     * (the EVM domain only through the pair rule, as at generation 5). */
    for (size_t i = 0; i < n; i++) {
        const uint32_t dom = t[i].domain_id;
        const nodus_domain_runtime_t *g7 =
            nodus_runtime_for_generation(NODUS_RT_GEN_SLASH, dom);
        const nodus_domain_runtime_t *g6 =
            nodus_runtime_for_generation(NODUS_RT_GEN_SLASH_BASE, dom);
        if (g7 && g6 && g7->ruleset_version > g6->ruleset_version)
            continue;                    /* bumped at generation 7        */
        if (g7 && !g6)
            continue;                    /* introduced by generation 7    */
        if (!g7 && dom == DNA_DOMAIN_EVM) {
            const nodus_domain_runtime_t *c7 =
                nodus_runtime_for_generation(NODUS_RT_GEN_SLASH,
                                             DNA_DOMAIN_CORE);
            const nodus_domain_runtime_t *c6 =
                nodus_runtime_for_generation(NODUS_RT_GEN_SLASH_BASE,
                                             DNA_DOMAIN_CORE);
            if (c7 && c6 && c7->ruleset_version > c6->ruleset_version)
                continue;                /* covered by the pair rule      */
        }
        SC_FAIL("selfcheck: domain %u has no generation-%u entry with a "
                "bumped ruleset_version and no pair rule that ties its "
                "envelopes to one — its generation-%u envelopes would stay "
                "valid at the generation-7 edge", (unsigned)dom,
                (unsigned)NODUS_RT_GEN_SLASH,
                (unsigned)NODUS_RT_GEN_SLASH_BASE);
    }
#endif
    return 0;
}

/* ── Nodus EVM: the manifest builder and the activation digest ────────── */

void nodus_runtime_manifest_init(const nodus_domain_runtime_t *rt,
                                 const uint8_t genesis_payload_root[64],
                                 dna_domain_manifest_t *m) {
    memset(m, 0, sizeof(*m));
    m->manifest_version = DNA_DOMMAN_VERSION;
    m->domain_id = rt->domain_id;
    memcpy(m->name, rt->descriptor.name, DNA_DOM_NAME_LEN);
    m->runtime_kind = rt->runtime_kind;
    m->runtime_abi = rt->runtime_abi;
    m->ruleset_version = rt->ruleset_version;
    memcpy(m->ruleset_hash, rt->ruleset_hash, DNA_DOM_HASH_LEN);
    memcpy(m->genesis_state_root, genesis_payload_root, DNA_DOM_HASH_LEN);
    m->tx_type_count = rt->descriptor.tx_type_count;
    if (rt->descriptor.tx_type_count)
        memcpy(m->tx_types, rt->descriptor.tx_types,
               rt->descriptor.tx_type_count);
    m->fee_policy = DNA_FEEPOL_GLOBAL_BURN;
    m->quota_tx_per_block = 0;
    m->quota_verify_cost = 0;
    m->upgrade_authority = DNA_UPGAUTH_CHAIN_CONFIG;
    m->activation_epoch = 0;
    m->readiness_policy = DNA_RDYPOL_STAGED_V1;
}

#ifdef NODUS_EVM_ENABLED
/* The compiled EVM constants the vote binds (dna_evm_activation_digest's
 * `consts`), in THIS order — shared/dnac/tests/nodus_evm_activation_oracle.py
 * EVM_CONSTS lists the same. A change to any of them changes D: two
 * binaries that price or bound EVM work differently cannot share a vote
 * value. The LAST entry is the address width (Kurultay #9,
 * docs/plans/decisions/2026-10-06-kurultay-9-evm-address-width-summary.md
 * item 2): the same constant configures the engine (rtevm_vm_pre), so two
 * binaries that differ only in width cannot share a vote value either
 * (appended at the end; the order of the entries above is unchanged). */
static const uint64_t EVM_ACT_CONSTS[] = {
    NODUS_RT_EVM_Q,
    NODUS_RT_EVM_TICKET_GAS,
    NODUS_RT_EVM_TX_GAS_CAP,
    NODUS_RT_EVM_READS_BASE,
    NODUS_RT_EVM_MAX_READ_BYTES,
    DNA_METER_EVM_W_GAS,
    DNA_METER_EVM_FAIL_RESERVE,
    DNA_METER_EVM_FAIL_EFFECTS,
    DNA_METER_EVM_FAIL_BYTES,
    DNA_METER_STREAM_MAX_EFFECTS,
    DNA_METER_STREAM_MAX_EFFECT_BYTES,
    NODUS_RT_EVM_BRIDGE_GAS,
    DNAC_EVM_BLOCK_GAS_LIMIT_DEFAULT,
    DNAC_CFG_MIN_EVM_BLOCK_GAS,
    DNAC_CFG_MAX_EVM_BLOCK_GAS,
    NODUS_RT_EVM_ADDR_BYTES
};
_Static_assert(NODUS_RT_EVM_BLOCK_GAS_LIMIT ==
                   DNAC_EVM_BLOCK_GAS_LIMIT_DEFAULT,
               "the runtime's block gas default drifted from dnac.h's");

int nodus_runtime_evm_activation_digest(uint64_t *d_out,
                                        dna_domain_manifest_t *evm_man_out) {
    if (!d_out) return -1;
    const nodus_domain_runtime_t *s =
        nodus_runtime_for_generation(NODUS_RT_GEN_EVM, DNA_DOMAIN_SYSTEM);
    const nodus_domain_runtime_t *c =
        nodus_runtime_for_generation(NODUS_RT_GEN_EVM, DNA_DOMAIN_CORE);
    const nodus_domain_runtime_t *e =
        nodus_runtime_for_generation(NODUS_RT_GEN_EVM, DNA_DOMAIN_EVM);
    if (!s || !c || !e) return -1;
    uint8_t root[64], mh[DNA_DOM_HASH_LEN];
    dna_domain_manifest_t m;
    if (nodus_rt_evm_empty_state_root(root) != 0) return -1;
    nodus_runtime_manifest_init(e, root, &m);
    if (dna_domman_validate(&m) != 0 || dna_domman_hash(&m, mh) != 0)
        return -1;
    if (dna_evm_activation_digest(NODUS_RT_GEN_EVM, NODUS_RT_GEN_EVM_BASE,
                                  s->ruleset_hash, c->ruleset_hash,
                                  e->ruleset_hash, mh,
                                  DNAC_EVM_ACTIVATION_SPEC_VERSION,
                                  EVM_ACT_CONSTS,
                                  (uint32_t)(sizeof(EVM_ACT_CONSTS) /
                                             sizeof(EVM_ACT_CONSTS[0])),
                                  d_out) != 0)
        return -1;
    if (evm_man_out) *evm_man_out = m;
    return 0;
}

/* HF-6 slice 8b — the compiled constants the generation-4 vote binds
 * (dna_rolegen_vote_digest's `consts`), in EXACTLY design rev 6 §8.1's
 * order — shared/dnac/tests/hf6_vote_oracle.py lists the same nine. On a
 * chain with no param-19/20/21 row the defaults and the vote ranges are
 * consensus rules, so two binaries that differ in any of them cannot
 * share a vote value (the EVM_ACT_CONSTS precedent). */
static const uint64_t GEN4_VOTE_CONSTS[] = {
    DNAC_HF6_STAKE_MIN_DEFAULT,         /* 0 STAKE_MIN default (2M raw)     */
    DNAC_HF6_STAKE_MIN_MIN,             /* 1 STAKE_MIN lower (100k raw)     */
    DNAC_HF6_POWER_CAP_BPS_DEFAULT,     /* 2 POWER_CAP_BPS default (3000)   */
    DNA_POWER_CAP_BPS_MIN,              /* 3 POWER_CAP_BPS lower (500)      */
    DNA_POWER_CAP_BPS_MAX,              /* 4 POWER_CAP_BPS upper (3000)     */
    DNAC_HF6_STORAGE_BOND_DEFAULT,      /* 5 STORAGE_BOND default (1M raw)  */
    DNAC_HF6_STORAGE_BOND_MIN,          /* 6 STORAGE_BOND lower (100k raw)  */
    DNAC_HF6_STORAGE_BOND_MAX,          /* 7 STORAGE_BOND upper (1M raw)    */
    DNA_VALBIND_MAX_EXPIRY_BLOCKS       /* 8 consent window (720 blocks)    */
};
_Static_assert(sizeof(GEN4_VOTE_CONSTS) / sizeof(GEN4_VOTE_CONSTS[0]) == 9,
               "design §8.1: D4 binds exactly nine constants");

int nodus_runtime_gen4_vote_digest(uint64_t *d_out) {
    if (!d_out) return -1;
    const nodus_domain_runtime_t *s =
        nodus_runtime_for_generation(NODUS_RT_GEN_STORAGE, DNA_DOMAIN_SYSTEM);
    const nodus_domain_runtime_t *c =
        nodus_runtime_for_generation(NODUS_RT_GEN_STORAGE, DNA_DOMAIN_CORE);
    if (!s || !c) return -1;
    static const uint8_t foundation[] = DNAC_HF6_FOUNDATION_OWNER;
    _Static_assert(sizeof(foundation) == DNA_ROLEGEN_OWNER_LEN,
                   "DNAC_HF6_FOUNDATION_OWNER must be exactly 64 bytes");
    return dna_rolegen_vote_digest(NODUS_RT_GEN_STORAGE,
                                   NODUS_RT_GEN_STORAGE_BASE,
                                   s->ruleset_hash, c->ruleset_hash,
                                   DNAC_HF6_SWITCH_SPEC_VERSION,
                                   foundation, GEN4_VOTE_CONSTS,
                                   (uint32_t)(sizeof(GEN4_VOTE_CONSTS) /
                                              sizeof(GEN4_VOTE_CONSTS[0])),
                                   d_out);
}

/* HF-7 P1d — the compiled constants the generation-5 vote binds, in THIS
 * order — shared/dnac/tests/hf7_vote_oracle.py lists the same ONE: the D2
 * expiry window (khan decision C, docs/plans/decisions/2026-10-20-
 * kurultay-27-hf7-p1-summary.md: "the vote carries 720"; the node-local
 * mempool window 100 is NOT bound). Two binaries that judge the whole-
 * block expiry rule with a different window cannot share a vote value. */
static const uint64_t GEN5_VOTE_CONSTS[] = {
    NODUS_RT_GEN5_VOTE_EXPIRY_WINDOW    /* 0 D2 expiry window (720 blocks) */
};
_Static_assert(sizeof(GEN5_VOTE_CONSTS) / sizeof(GEN5_VOTE_CONSTS[0]) == 1,
               "snapshot design §10.11 C: D5 binds exactly one constant");

int nodus_runtime_gen5_vote_digest(uint64_t *d_out) {
    if (!d_out) return -1;
    const nodus_domain_runtime_t *s =
        nodus_runtime_for_generation(NODUS_RT_GEN_ROOTS, DNA_DOMAIN_SYSTEM);
    const nodus_domain_runtime_t *c =
        nodus_runtime_for_generation(NODUS_RT_GEN_ROOTS, DNA_DOMAIN_CORE);
    if (!s || !c) return -1;
    static const uint8_t foundation[] = DNAC_HF6_FOUNDATION_OWNER;
    _Static_assert(sizeof(foundation) == DNA_ROLEGEN_OWNER_LEN,
                   "DNAC_HF6_FOUNDATION_OWNER must be exactly 64 bytes");
    return dna_rolegen_vote_digest(NODUS_RT_GEN_ROOTS,
                                   NODUS_RT_GEN_ROOTS_BASE,
                                   s->ruleset_hash, c->ruleset_hash,
                                   DNAC_HF7_SWITCH_SPEC_VERSION,
                                   foundation, GEN5_VOTE_CONSTS,
                                   (uint32_t)(sizeof(GEN5_VOTE_CONSTS) /
                                              sizeof(GEN5_VOTE_CONSTS[0])),
                                   d_out);
}

/* HF-9 WP3 — the compiled constants the generation-6 vote binds, in THIS
 * order — shared/dnac/tests/hf9_vote_oracle.py HF9_VOTE_CONSTS lists the
 * same four: the storage member cap, the copies-per-segment default, its
 * vote minimum and maximum (plan §7.1: [1024, 4, 4, 16]). Two binaries
 * with another cap or range cannot share a vote value. */
static const uint64_t GEN6_VOTE_CONSTS[] = {
    DNAC_HF9_MEMBER_CAP,            /* 0 storage member cap (1024)       */
    DNAC_STORAGE_COPIES_DEFAULT,    /* 1 copies per segment, default (4) */
    DNAC_CFG_MIN_STORAGE_COPIES,    /* 2 copies, vote minimum (4)        */
    DNAC_CFG_MAX_STORAGE_COPIES     /* 3 copies, vote maximum (16)       */
};
_Static_assert(sizeof(GEN6_VOTE_CONSTS) / sizeof(GEN6_VOTE_CONSTS[0]) == 4,
               "plan §7.1: D6 binds exactly four constants");

int nodus_runtime_gen6_vote_digest(uint64_t *d_out) {
    if (!d_out) return -1;
    const nodus_domain_runtime_t *s =
        nodus_runtime_for_generation(NODUS_RT_GEN_TRIE, DNA_DOMAIN_SYSTEM);
    const nodus_domain_runtime_t *c =
        nodus_runtime_for_generation(NODUS_RT_GEN_TRIE, DNA_DOMAIN_CORE);
    if (!s || !c) return -1;
    static const uint8_t foundation[] = DNAC_HF6_FOUNDATION_OWNER;
    _Static_assert(sizeof(foundation) == DNA_ROLEGEN_OWNER_LEN,
                   "DNAC_HF6_FOUNDATION_OWNER must be exactly 64 bytes");
    return dna_rolegen_vote_digest(NODUS_RT_GEN_TRIE,
                                   NODUS_RT_GEN_TRIE_BASE,
                                   s->ruleset_hash, c->ruleset_hash,
                                   DNAC_HF9_SWITCH_SPEC_VERSION,
                                   foundation, GEN6_VOTE_CONSTS,
                                   (uint32_t)(sizeof(GEN6_VOTE_CONSTS) /
                                              sizeof(GEN6_VOTE_CONSTS[0])),
                                   d_out);
}

/* HF-10 WP7 — the compiled constants the generation-7 vote binds, in THIS
 * order (plan §4.1 HF10_VOTE_CONSTS, §6.4, §6.5, P-9, P-12): the base cut
 * numerator and denominator, the correlation multiplier, the correlation
 * window W in epochs, the evidence max age N in blocks (83 E - 1) and its
 * duration D in nanoseconds. Every entry is dnac.h's ONE definition, which
 * the penalty arithmetic (nodus_witness_v2_slash.h) and the host's
 * evidence parameters read too. Two binaries with another cut, window or
 * evidence bound cannot share a vote value. */
static const uint64_t GEN7_VOTE_CONSTS[] = {
    DNAC_HF10_BASE_CUT_NUM,                    /* 0 base cut numerator (1)  */
    DNAC_HF10_BASE_CUT_DEN,                    /* 1 base cut denominator    */
    DNAC_HF10_CORR_MULT,                       /* 2 correlation multiplier  */
    DNAC_HF10_WINDOW_EPOCHS,                   /* 3 W, epochs (84)          */
    (uint64_t)DNAC_HF10_MAX_AGE_BLOCKS,        /* 4 N = 83 E - 1 blocks     */
    (uint64_t)DNAC_HF10_MAX_AGE_DURATION_NS    /* 5 D, nanoseconds (1)      */
};
_Static_assert(sizeof(GEN7_VOTE_CONSTS) / sizeof(GEN7_VOTE_CONSTS[0]) == 6,
               "plan §4.1: D7 binds exactly six constants");

int nodus_runtime_gen7_vote_digest(uint64_t *d_out) {
    if (!d_out) return -1;
    const nodus_domain_runtime_t *s =
        nodus_runtime_for_generation(NODUS_RT_GEN_SLASH, DNA_DOMAIN_SYSTEM);
    const nodus_domain_runtime_t *c =
        nodus_runtime_for_generation(NODUS_RT_GEN_SLASH, DNA_DOMAIN_CORE);
    if (!s || !c) return -1;
    static const uint8_t foundation[] = DNAC_HF6_FOUNDATION_OWNER;
    _Static_assert(sizeof(foundation) == DNA_ROLEGEN_OWNER_LEN,
                   "DNAC_HF6_FOUNDATION_OWNER must be exactly 64 bytes");
    return dna_rolegen_vote_digest(NODUS_RT_GEN_SLASH,
                                   NODUS_RT_GEN_SLASH_BASE,
                                   s->ruleset_hash, c->ruleset_hash,
                                   DNAC_HF10_SWITCH_SPEC_VERSION,
                                   foundation, GEN7_VOTE_CONSTS,
                                   (uint32_t)(sizeof(GEN7_VOTE_CONSTS) /
                                              sizeof(GEN7_VOTE_CONSTS[0])),
                                   d_out);
}

/* HF-11 — the compiled constants the generation-8 vote binds, in THIS
 * order (the operator's answers of 2026-12-08, dnac.h DNAC_GOV_*): the
 * voting window in blocks, the participation minimum (numerator,
 * denominator), the veto share (numerator, denominator), the chain-rule
 * pass share (numerator, denominator), the effective-height upper bound B,
 * the transition length of the committee-approved CHAIN_CONFIG path and the
 * cap of open proposals per proposer. Every entry is dnac.h's ONE
 * definition, which the tally and the transition gate
 * (nodus_chain_config.h) read too. Two binaries with another window,
 * threshold or bound cannot share a vote value. */
static const uint64_t GEN8_VOTE_CONSTS[] = {
    DNAC_GOV_WINDOW_BLOCKS,                    /* 0 voting window (17280)   */
    DNAC_GOV_QUORUM_NUM,                       /* 1 participation, num (1)  */
    DNAC_GOV_QUORUM_DEN,                       /* 2 participation, den (3)  */
    DNAC_GOV_VETO_NUM,                         /* 3 veto share, num (1)     */
    DNAC_GOV_VETO_DEN,                         /* 4 veto share, den (3)     */
    DNAC_GOV_PASS_NUM,                         /* 5 chain-rule pass, num    */
    DNAC_GOV_PASS_DEN,                         /* 6 chain-rule pass, den    */
    DNAC_GOV_MAX_AHEAD_BLOCKS,                 /* 7 B (241920)              */
    DNAC_GOV_TRANSITION_BLOCKS,                /* 8 transition (241920)     */
    DNAC_GOV_MAX_OPEN_PER_PROPOSER             /* 9 open per proposer (1)   */
};
_Static_assert(sizeof(GEN8_VOTE_CONSTS) / sizeof(GEN8_VOTE_CONSTS[0]) == 10,
               "plan §2.4: D8 binds exactly ten constants");

int nodus_runtime_gen8_vote_digest(uint64_t *d_out) {
    if (!d_out) return -1;
    const nodus_domain_runtime_t *s =
        nodus_runtime_for_generation(NODUS_RT_GEN_GOV, DNA_DOMAIN_SYSTEM);
    const nodus_domain_runtime_t *c =
        nodus_runtime_for_generation(NODUS_RT_GEN_GOV, DNA_DOMAIN_CORE);
    if (!s || !c) return -1;
    static const uint8_t foundation[] = DNAC_HF6_FOUNDATION_OWNER;
    _Static_assert(sizeof(foundation) == DNA_ROLEGEN_OWNER_LEN,
                   "DNAC_HF6_FOUNDATION_OWNER must be exactly 64 bytes");
    return dna_rolegen_vote_digest(NODUS_RT_GEN_GOV,
                                   NODUS_RT_GEN_GOV_BASE,
                                   s->ruleset_hash, c->ruleset_hash,
                                   DNAC_HF11_SWITCH_SPEC_VERSION,
                                   foundation, GEN8_VOTE_CONSTS,
                                   (uint32_t)(sizeof(GEN8_VOTE_CONSTS) /
                                              sizeof(GEN8_VOTE_CONSTS[0])),
                                   d_out);
}
#endif
