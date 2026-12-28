/**
 * @file nodus/tests/test_gov_vote.c
 * @brief HF-11 (plan docs/plans/approved/2026-12-09-hf11.md §2.6, bullets
 *        1-4) — the on-chain stake-weighted governance vote, rule-set
 *        generation 8 (param 27): the pure rules, the generation-8 runtime
 *        table, the GOV_PROPOSE / GOV_VOTE hooks, the transition gate of the
 *        committee-approved CHAIN_CONFIG path, and the governance rows /
 *        legs L14, L15 / third capture gate in a real database.
 *
 * Governing records: docs/plans/approved/2026-12-09-hf11.md (the plan and
 * the operator answers of 2026-12-08 / 2026-12-09: Q-1 window 17 280, Q-2
 * participation 1/3, Q-5 veto 1/3, Q-8 one vote, Q-9 B = 241 920, Q-12
 * transition 241 920, Q-16 one open proposal per proposer, G3 classes, A4
 * epoch arithmetic, A5 generation gate), docs/plans/decisions/2026-09-26-
 * hard-fork-lagging-node.md (G6 b), docs/plans/decisions/2026-09-30-chain-
 * config-int64-bounds.md. Reference: cosmos-sdk v0.53.4 x/gov tally.go.
 *
 * ── WHAT IT PROVES ──────────────────────────────────────────────────────
 *  A. nodus_gov_tally_decide (bullet 1): the chain-rule class passes at
 *     yes EXACTLY 2/3 of (yes + no) and fails one unit below; the settings
 *     class fails at yes = no and passes at yes = no + 1; abstain is
 *     outside the denominator; all-abstain and zero votes fail; the
 *     participation minimum (1/3 of the committee's power) passes at
 *     exactly 1/3 and fails one unit below; the veto fails above 1/3 of the
 *     power that voted and not at exactly 1/3; a u64 overflow of any sum or
 *     product passes nothing; no committee power fails.
 *  B. dnac_cfg_gov_class (bullet 1): every id 1..27 explicit (the retired
 *     1, 2, 3, 16 refused; the twelve settings ids; the eleven chain-rule
 *     ids; 28 STORAGE_FAIL_LIMIT is chain-rule), every id not listed (29,
 *     99, 255) chain-rule.
 *  C. nodus_gov_effective_rules (bullet 1): effective = T + 1 + grace
 *     passes, one below fails, T + B passes, T + B + 1 fails; an undefined
 *     id takes the SAFETY grace; a checked-add overflow refuses.
 *  D. nodus_gov_propose_rules (bullets 1, 4): the id-independent bounds for
 *     a KNOWN id (5), an id this build knows but generation 8 does not
 *     define (28) and an UNKNOWN id (29): nonce / valid_before = INT64_MAX
 *     accepted and INT64_MAX + 1 refused; signed_at and effective top out
 *     at INT64_MAX - 1 (the window rule valid_before > signed_at, effective
 *     forces it — a plan inaccuracy recorded in the report), value =
 *     INT64_MAX + 1 refused for the unknown id; id 0, the retired ids and
 *     200-202 refused whatever the facts; the id-agnostic epoch arithmetic
 *     (step 1a (iii) (3), A4) at the COMPILED epoch length E: effective 0,
 *     E and E + 1 (> 1) refused, 1 and E - 1 passes, with the same verdicts
 *     for every fact combination (the verdict of an undefined id depends on
 *     effective and the history count only — the property that makes a
 *     binary that knows the id and one that does not agree); single use
 *     (history rows != 0 refuses).
 *  D2. Setting 28 defined by a row (storage-offline package 5, plan docs/
 *     plans/approved/2026-12-25-storage-offline.md §5.6): see t_storage_
 *     defined — admission, class and the committee path with the fact fed
 *     by hand (every build); the GOV_PROPOSE hook with the ctx fact set
 *     (section H, EVM builds); the CHAIN_CONFIG exec refusing 28 with an
 *     in-range value at every height and generation (section I); the
 *     reader nodus_chain_config_storage_limit_defined and the re-judge on a
 *     real database at A - 1 and A, and a first row of 2 / 73 leaving 28
 *     undefined (section J). The count of a whole vote cycle at A - 1 / A is
 *     test_gov_phases.c section C.c (window-45 build; SKIPPED elsewhere).
 *  E. nodus_cc_transition_rules (bullet 3, A5): below generation 8 nothing
 *     is gated; at generation 8 the path is open at A + 241 919, closed at
 *     A + 241 920, refuses ids 28 and 29 (and every id above 27), applies B
 *     (the effective bound H + 241 920), and fails closed without an
 *     activation height; checked add refuses overflow. Compiled WITH and
 *     WITHOUT -DDNAC_TEST_KNOWS_ID_29 the verdicts for id 29 (and for id
 *     28, which both builds know) are identical.
 *  F. Param 27 itself: scalar = EXACTLY D8, grace SAFETY, stateful (a)-(e)
 *     (single use, HF-2, judged under generation exactly 7, A-1 and A not
 *     epoch boundaries).
 *  G. The generation-8 runtime table (EVM builds): nodus_witness_runtime_
 *     selfcheck passes (it re-derives the pinned SYSTEM v14 / CORE v13
 *     hashes, the policy digest and the compiled D8); the descriptor owns
 *     the rule ids 12 and 13 and prices ops 1..9, 12, 13 (10 and 11
 *     unpriced); generation 7's
 *     descriptors did not move.
 *  H. The GOV_PROPOSE / GOV_VOTE hooks over fabricated reads (bullet 1):
 *     the read plans (keys, ascending (op, key)), the CREATE / ABSENT
 *     effects, and the refusals: a generation below 8, two legs, auth kind
 *     2, fee != 0, a wrong call length, a seat that is not in the snapshot,
 *     a signer that is not the seat's key (the AUTHBIND class), two
 *     signers, an existing history key, a second open proposal of one
 *     proposer, a stale valid_before; for a vote: the window edges (the
 *     proposal height and height + n + 1 refused, + 1 and + n accepted), a
 *     closed proposal, a second vote of one voter, a missing proposal.
 *  I. The CHAIN_CONFIG exec through the real hook (bullet 3): a
 *     generation-7 runtime accepts the item exactly as today; a
 *     generation-8 runtime accepts it inside the transition with B applied
 *     and refuses it after, for ids above 27, beyond B and without an
 *     activation height.
 *  J. A real database (EVM builds): the S22 rung (shape, the third gate at
 *     0, the gate-0 capture writes nothing), the HF-11 trie edge (the
 *     roots of L14 / L15 written, the gate 1, a dirty row before it is a
 *     fault), the flush of both legs equal to a full rebuild, a status
 *     change moves the leaf, proposals ending at a height in ascending key
 *     order, votes in ascending voter order, a final status written once,
 *     the history row of a passed proposal through the adapter's PRE_ABSENT
 *     path (an occupied key answers 1, nothing written), the lagging-binary
 *     row read (an unknown id with effective <= h + 1; a far-ahead row and
 *     a known id read nothing), the activation height and the id row count.
 *
 * ── FLAGS vs ENVIRONMENT ────────────────────────────────────────────────
 *  Compile flags: NODUS_EVM_ENABLED (sections G-J; without it they print
 *  SKIPPED and the run is NOT a pass of them), DNAC_EPOCH_LENGTH (15 for
 *  the short-epoch build, 720 production — the test reads the compiled
 *  value; section D runs at both), DNAC_TEST_KNOWS_ID_29 (TEST-ONLY: the
 *  id space ends at 29 so one item is judged by a binary that KNOWS id 29;
 *  sections D and I print the verdict lines "id29: ..." (and "id28: ...")
 *  that must be identical in both builds). No environment variable is
 *  read.
 *
 * ── WHAT IT LEAVES ──────────────────────────────────────────────────────
 *  One temporary data directory under /tmp for section J, removed on exit.
 *
 * ── HOW IT CAN FALSELY PASS OR SKIP ─────────────────────────────────────
 *  - Sections G-J are compiled out without NODUS_EVM_ENABLED (printed).
 *  - The hooks of H are fed FABRICATED reads: they prove the hook's rule
 *    over the reads' shape, not that the engine's mediated reads return
 *    those answers (the engine side, the tally phase through real blocks,
 *    the A-1 stop with the store = A-1 / state = app = A-2 assertions and
 *    the REAL_APP replay are the harness scenario test_cmt_hf11.sh).
 *  - The expected values of A-F are written out by hand (2/3 edges, the
 *    12 / 11 id split); an error in the rule AND in the same hand
 *    calculation could agree.
 *  - The hash pins of G come from the oracle helpers of hf9_vote_oracle.py,
 *    the same author as the C; the independent HF-11 oracle is the
 *    orchestrator's separate check.
 */

#define NODUS_WITNESS_INTERNAL_API 1

#include "nodus/nodus_chain_config.h"
#include "nodus/nodus_types.h"

#include "witness/nodus_witness.h"
#include "witness/nodus_witness_db.h"
#include "witness/nodus_witness_runtime.h"
#include "witness/nodus_witness_rt_native.h"
#include "witness/nodus_witness_v2_adapter.h"   /* nodus_adapter_op_lookup */
#include "witness/nodus_witness_v2_apply.h"
#include "witness/nodus_witness_v2_schema.h"
#include "witness/nodus_witness_v2_trie.h"

#include "dnac/dnac.h"
#include "dnac/env_wire.h"
#include "dnac/effect_wire.h"
#include "dnac/ledger_ids.h"
#include "dnac/ledger_roots_v2.h"
#include "dnac/res_meter.h"
#include "crypto/hash/qgp_sha3.h"

#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sqlite3.h>
#include <sys/stat.h>
#include <unistd.h>

/* A failed check names itself on BOTH streams (a runner that keeps only
 * stdout used to see the output stop silently) and flushes before exit. */
#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "CHECK fail at %s:%d: %s\n", \
                __FILE__, __LINE__, #cond); \
        printf("CHECK fail at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        fflush(stdout); fflush(stderr); exit(1); } } while (0)

/* The window / D8 pairing of THIS build, at compile time (orchestrator
 * decision 2026-12-09, dnac.h DNAC_GOV_WINDOW_BLOCKS): a production-epoch
 * build carries the production window, the production window carries the
 * production literal D8, and the window-45 test window carries ITS literal
 * (derived by the independent oracle hf11_vote_oracle.py, never by this
 * file); any other window has no literal (0), which the runtime selfcheck
 * (section G) refuses. A build that overrides the literal itself
 * (-DDNAC_CFG_RULESET_GEN_GOV_D) does not compile this file. */
_Static_assert(DNAC_EPOCH_LENGTH != 720 || DNAC_GOV_WINDOW_BLOCKS == 17280u,
               "a production-epoch build carries the production window");
#if DNAC_GOV_WINDOW_BLOCKS == 17280
_Static_assert(DNAC_CFG_RULESET_GEN_GOV_D == 0x1c67d5b82b9debccULL,
               "window 17280 pairs with the production D8");
#elif DNAC_GOV_WINDOW_BLOCKS == 45
_Static_assert(DNAC_CFG_RULESET_GEN_GOV_D == 0x31586f6ee7a6dd14ULL,
               "window 45 pairs with the test-build D8 of the oracle");
#else
_Static_assert(DNAC_CFG_RULESET_GEN_GOV_D == 0ULL,
               "an unknown window has no D8 literal");
#endif

#define E_LEN   ((uint64_t)DNAC_EPOCH_LENGTH)
#define I64MAX  ((uint64_t)INT64_MAX)
#define PK_LEN  ((size_t)DNAC_PUBKEY_SIZE)
#define AUTH_LEN (1u + NODUS_RT_AUTH_SIGNER_LEN)

static inline void put64(uint8_t *p, uint64_t v) {
    for (int i = 7; i >= 0; i--) { p[i] = (uint8_t)v; v >>= 8; }
}
static inline void put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}
static inline uint64_t get64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | p[i];
    return v;
}

/* ═══ A. the tally decision ═══════════════════════════════════════════ */

static void t_tally(void) {
    nodus_gov_counts_t c;
    /* 300 units of committee power: every case below keeps it */
#define CNT(y, n, a, v, t) do { memset(&c, 0, sizeof(c)); c.yes = (y); \
    c.no = (n); c.abstain = (a); c.veto = (v); c.total_power = (t); } while (0)
    CHECK(nodus_gov_tally_decide(1, NULL) == -1);

    /* chain-rule class: yes >= 2/3 of (yes + no), exact edge */
    CNT(200, 100, 0, 0, 300);  CHECK(nodus_gov_tally_decide(1, &c) == 1);
    CNT(199, 101, 0, 0, 300);  CHECK(nodus_gov_tally_decide(1, &c) == 0);
    CNT(201, 99, 0, 0, 300);   CHECK(nodus_gov_tally_decide(1, &c) == 1);
    /* the same counts under the settings class: yes > no */
    CNT(199, 101, 0, 0, 300);  CHECK(nodus_gov_tally_decide(0, &c) == 1);
    CNT(150, 150, 0, 0, 300);  CHECK(nodus_gov_tally_decide(0, &c) == 0);
    CNT(151, 149, 0, 0, 300);  CHECK(nodus_gov_tally_decide(0, &c) == 1);
    CNT(150, 150, 0, 0, 300);  CHECK(nodus_gov_tally_decide(1, &c) == 0);
    /* abstain is outside the denominator (and counts as participation) */
    CNT(200, 100, 1000, 0, 2000);
    CHECK(nodus_gov_tally_decide(1, &c) == 1);
    /* all abstain; zero votes; no committee power */
    CNT(0, 0, 300, 0, 300);    CHECK(nodus_gov_tally_decide(0, &c) == 0);
    CNT(0, 0, 0, 0, 300);      CHECK(nodus_gov_tally_decide(0, &c) == 0);
    CNT(1, 0, 0, 0, 0);        CHECK(nodus_gov_tally_decide(0, &c) == 0);
    /* participation: exactly 1/3 of the power voted passes, one below fails */
    CNT(100, 0, 0, 0, 300);    CHECK(nodus_gov_tally_decide(0, &c) == 1);
    CNT(99, 0, 0, 0, 300);     CHECK(nodus_gov_tally_decide(0, &c) == 0);
    CNT(0, 0, 100, 0, 300);    /* abstain counts as voted but passes nothing */
    CHECK(nodus_gov_tally_decide(0, &c) == 0);
    CNT(60, 0, 39, 0, 300);    CHECK(nodus_gov_tally_decide(0, &c) == 0);
    CNT(60, 0, 40, 0, 300);    CHECK(nodus_gov_tally_decide(0, &c) == 1);
    /* veto: not MORE than 1/3 of the power that voted */
    CNT(200, 0, 0, 100, 300);  CHECK(nodus_gov_tally_decide(1, &c) == 1);
    CNT(199, 0, 0, 101, 300);  CHECK(nodus_gov_tally_decide(1, &c) == 0);
    CNT(0, 0, 0, 300, 300);    CHECK(nodus_gov_tally_decide(0, &c) == 0);
    /* no-with-veto stays in the pass denominator (cosmos-sdk tally.go:204,
     * yes / (total - abstain)): at the 2/3 edge with veto votes present */
    CNT(190, 10, 0, 100, 300); CHECK(nodus_gov_tally_decide(1, &c) == 0);
    CNT(200, 0, 0, 100, 300);  CHECK(nodus_gov_tally_decide(1, &c) == 1);
    CNT(160, 40, 0, 100, 300); CHECK(nodus_gov_tally_decide(1, &c) == 0);
    CNT(210, 0, 0, 90, 300);   CHECK(nodus_gov_tally_decide(1, &c) == 1);
    /* settings class: yes > no + veto */
    CNT(110, 50, 40, 100, 300); CHECK(nodus_gov_tally_decide(0, &c) == 0);
    CNT(150, 50, 0, 100, 300);  CHECK(nodus_gov_tally_decide(0, &c) == 0);
    CNT(151, 49, 0, 100, 300);  CHECK(nodus_gov_tally_decide(0, &c) == 1);
    /* every sum and product is checked: an overflow passes nothing */
    CNT(UINT64_MAX, 1, 0, 0, UINT64_MAX);
    CHECK(nodus_gov_tally_decide(0, &c) == 0);
    CNT(UINT64_MAX, 0, 0, 0, UINT64_MAX);     /* voted * 3 overflows */
    CHECK(nodus_gov_tally_decide(0, &c) == 0);
    CNT(1, 0, 0, 0, UINT64_MAX);              /* total * 1 fine, quorum fails */
    CHECK(nodus_gov_tally_decide(0, &c) == 0);
#undef CNT
    printf("  A. tally decision: edges, quorum, veto, overflow     OK\n");
}

/* ═══ B. the class table ══════════════════════════════════════════════ */

static void t_class(void) {
    static const uint8_t SETTINGS[] = { 4, 5, 6, 10, 11, 12, 13, 15, 19, 20,
                                        21, 25 };
    /* 28 STORAGE_FAIL_LIMIT is chain-rule here and stays so until a later
     * step defines it (the count must judge it as an undefined id: the
     * static table answers the same on every binary) */
    static const uint8_t CHAIN[] = { 7, 8, 9, 14, 17, 18, 22, 23, 24, 26,
                                     27, 28 };
    static const uint8_t REFUSED[] = { 1, 2, 3, 16 };
    int seen[256];
    memset(seen, 0, sizeof(seen));
    for (size_t i = 0; i < sizeof(SETTINGS); i++) {
        CHECK(dnac_cfg_gov_class(SETTINGS[i]) == DNAC_GOV_CLASS_SETTINGS);
        seen[SETTINGS[i]]++;
    }
    for (size_t i = 0; i < sizeof(CHAIN); i++) {
        CHECK(dnac_cfg_gov_class(CHAIN[i]) == DNAC_GOV_CLASS_CHAIN_RULE);
        seen[CHAIN[i]]++;
    }
    for (size_t i = 0; i < sizeof(REFUSED); i++) {
        CHECK(dnac_cfg_gov_class(REFUSED[i]) == DNAC_GOV_CLASS_REFUSED);
        seen[REFUSED[i]]++;
    }
    /* ids 1..28 each appear in exactly one list */
    for (int id = 1; id <= 28; id++) CHECK(seen[id] == 1);
    /* every id not listed — a later fork's 29 included — is chain-rule */
    CHECK(dnac_cfg_gov_class(29) == DNAC_GOV_CLASS_CHAIN_RULE);
    CHECK(dnac_cfg_gov_class(99) == DNAC_GOV_CLASS_CHAIN_RULE);
    CHECK(dnac_cfg_gov_class(255) == DNAC_GOV_CLASS_CHAIN_RULE);
    printf("  B. class table 1..28 explicit, unknown -> chain-rule OK\n");
}

/* ═══ C. effective-height re-judge at the tally ═══════════════════════ */

static void t_effective(void) {
    const uint64_t T = 5000;
    const uint64_t B = (uint64_t)DNAC_GOV_MAX_AHEAD_BLOCKS;
    const uint8_t id = 5;                  /* GAS_PRICE: defined, ergonomic */
    const uint64_t grace = nodus_chain_config_grace_for_param(id);
    CHECK(nodus_gov_effective_rules(id, 8, T, T + 1 + grace) == 0);
    CHECK(nodus_gov_effective_rules(id, 8, T, T + grace) == -1);
    CHECK(nodus_gov_effective_rules(id, 8, T, T + B) == 0);
    CHECK(nodus_gov_effective_rules(id, 8, T, T + B + 1) == -1);
    /* an id the generation does not define: SAFETY grace, whatever the
     * default branch of nodus_chain_config_grace_for_param says */
    const uint64_t safety = (uint64_t)DNAC_CHAIN_CONFIG_GRACE_SAFETY_BLOCKS;
    /* id 28 (the storage-offline setting: KNOWN to this build, NOT defined
     * by generation 8) and id 29 (unknown) wait alike */
    for (uint8_t u = 28; u <= 29; u++) {
        CHECK(nodus_gov_effective_rules(u, 8, T, T + 1 + safety) == 0);
        CHECK(nodus_gov_effective_rules(u, 8, T, T + safety) == -1);
        CHECK(nodus_gov_effective_rules(u, 8, T, T + B) == 0);
        CHECK(nodus_gov_effective_rules(u, 8, T, T + B + 1) == -1);
    }
    /* ... and 28 waits SAFETY once defined, too: its own grace equals the
     * undefined wait, so the wait does not change at the height that
     * defines it */
    CHECK(nodus_chain_config_grace_for_param(28) == safety);
    /* checked arithmetic: a tally height near the u64 end refuses */
    CHECK(nodus_gov_effective_rules(id, 8, UINT64_MAX, UINT64_MAX) == -1);
    CHECK(nodus_gov_effective_rules(id, 8, UINT64_MAX - 1, UINT64_MAX) == -1);
    printf("  C. effective floor / upper bound at the tally        OK\n");
}

/* ═══ D. the admission rules ══════════════════════════════════════════ */

static nodus_cc_state_facts_t facts8(void) {
    nodus_cc_state_facts_t f;
    memset(&f, 0, sizeof(f));
    f.hf2_active = 1;
    f.judging_generation = 8;
    return f;
}

static void t_propose_rules(void) {
    nodus_cc_state_facts_t f = facts8();
    const uint64_t eff = 7;                /* neither 7 nor 6 is a boundary */
    CHECK(E_LEN > 7);

    /* the id-independent bound step, directly */
    CHECK(nodus_cc_bounds_rules(1, 100, 50, 1) == 0);
    CHECK(nodus_cc_bounds_rules(0, 100, 50, 1) == -1);           /* signed_at */
    CHECK(nodus_cc_bounds_rules(1, 50, 50, 1) == -1);            /* window    */
    CHECK(nodus_cc_bounds_rules(100, 100, 50, 1) == -1);
    CHECK(nodus_cc_bounds_rules(1, I64MAX, 50, 1) == 0);         /* valid_before max */
    CHECK(nodus_cc_bounds_rules(1, I64MAX + 1, 50, 1) == -1);
    CHECK(nodus_cc_bounds_rules(1, 100, 50, I64MAX) == 0);       /* nonce max */
    CHECK(nodus_cc_bounds_rules(1, 100, 50, I64MAX + 1) == -1);
    CHECK(nodus_cc_bounds_rules(I64MAX - 1, I64MAX, 50, 1) == 0);/* signed_at max legal */
    CHECK(nodus_cc_bounds_rules(1, I64MAX, I64MAX - 1, 1) == 0); /* effective max legal */
    CHECK(nodus_cc_bounds_rules(1, I64MAX, I64MAX, 1) == -1);    /* window rule */

    /* through the admission rules, for a KNOWN id (5), an id this build
     * KNOWS but generation 8 does not define (28, the storage-offline
     * setting) and an UNKNOWN id (29): the same bound verdicts, before any
     * id handling */
    const uint8_t ids[3] = { 5, 28, 29 };
    for (int k = 0; k < 3; k++) {
        const uint8_t id = ids[k];
        CHECK(nodus_gov_propose_rules(id, 100, 1, 1000, eff, 1, &f, 0) == 0);
        CHECK(nodus_gov_propose_rules(id, 100, 1, I64MAX, eff, 1, &f, 0) == 0);
        CHECK(nodus_gov_propose_rules(id, 100, 1, I64MAX + 1, eff, 1, &f, 0)
              == -1);
        CHECK(nodus_gov_propose_rules(id, 100, 1, 1000, eff, I64MAX, &f, 0)
              == 0);
        CHECK(nodus_gov_propose_rules(id, 100, 1, 1000, eff, I64MAX + 1, &f,
                                      0) == -1);
        CHECK(nodus_gov_propose_rules(id, 100, 0, 1000, eff, 1, &f, 0) == -1);
        CHECK(nodus_gov_propose_rules(id, 100, 1, I64MAX, I64MAX + 1, 1, &f,
                                      0) == -1);
    }
    /* the value of an id nothing defines is stored as an INTEGER: INT64_MAX
     * accepted, INT64_MAX + 1 refused (the value bound added by this
     * package). Id 28 (generation 8 does not define it) is judged without
     * its value like any undefined id: a value of 0, 2, 24, 73 and
     * INT64_MAX are all accepted at the proposal — the range [3, 72] is
     * the reader's, a value outside it has no effect */
    for (uint8_t u = 28; u <= 29; u++) {
        CHECK(nodus_gov_propose_rules(u, I64MAX, 1, 1000, eff, 1, &f, 0) == 0);
        CHECK(nodus_gov_propose_rules(u, I64MAX + 1, 1, 1000, eff, 1, &f, 0)
              == -1);
    }
    {
        static const uint64_t V28[] = { 0, 2, 3, 24, 72, 73 };
        for (size_t i = 0; i < sizeof(V28) / sizeof(V28[0]); i++)
            CHECK(nodus_gov_propose_rules(28, V28[i], 1, 1000, eff, 1, &f, 0)
                  == 0);
    }

    /* id 0, the retired ids, the genesis-only band: refused on every
     * binary, under both the generation-7 and the generation-8 facts */
    static const uint8_t BAD[] = { 0, 1, 2, 3, 16, 200, 201, 202 };
    for (int g = 7; g <= 8; g++) {
        nodus_cc_state_facts_t fg = facts8();
        fg.judging_generation = (uint32_t)g;
        for (size_t i = 0; i < sizeof(BAD); i++)
            CHECK(nodus_gov_propose_rules(BAD[i], 100, 1, 1000, eff, 1, &fg,
                                          0) == -1);
    }

    /* the id-agnostic epoch arithmetic (A4) at the COMPILED E */
    CHECK(nodus_cc_id_agnostic_rules(0) == -1);
    CHECK(nodus_cc_id_agnostic_rules(1) == 0);             /* h1 = 0 exempt */
    CHECK(nodus_cc_id_agnostic_rules(2) == 0);
    CHECK(nodus_cc_id_agnostic_rules(E_LEN - 1) == 0);
    CHECK(nodus_cc_id_agnostic_rules(E_LEN) == -1);        /* A is a boundary */
    CHECK(nodus_cc_id_agnostic_rules(E_LEN + 1) == -1);    /* A-1 is one */
    CHECK(nodus_cc_id_agnostic_rules(E_LEN + 2) == 0);
    CHECK(nodus_cc_id_agnostic_rules(2 * E_LEN) == -1);
    CHECK(nodus_cc_id_agnostic_rules(2 * E_LEN + 1) == -1);
    CHECK(nodus_cc_id_agnostic_rules(2 * E_LEN + 2) == 0);
    /* an undefined id is judged by the arithmetic alone — 28 (known to this
     * build, not defined by generation 8) and 29 (unknown) alike */
    for (uint8_t u = 28; u <= 29; u++) {
        CHECK(nodus_gov_propose_rules(u, 5, 1, I64MAX, E_LEN, 1, &f, 0) == -1);
        CHECK(nodus_gov_propose_rules(u, 5, 1, I64MAX, E_LEN + 1, 1, &f, 0)
              == -1);
        CHECK(nodus_gov_propose_rules(u, 5, 1, I64MAX, 1, 1, &f, 0) == 0);
        CHECK(nodus_gov_propose_rules(u, 5, 1, I64MAX, 0, 1, &f, 0) == -1);
        /* ... and by NOTHING else: every combination of the facts a binary
         * that knows the id could hold differently answers alike */
        for (unsigned m = 0; m < 256; m++) {
            nodus_cc_state_facts_t fm = facts8();
            fm.hf2_active = (uint8_t)(m & 1);
            fm.hf3_active = (uint8_t)((m >> 1) & 1);
            fm.gas_price_on = (uint8_t)((m >> 2) & 1);
            fm.ruleset_gen2_voted = (uint8_t)((m >> 3) & 1);
            fm.evm_active_voted = (uint8_t)((m >> 4) & 1);
            fm.ruleset_gen_slash_voted = (uint8_t)((m >> 5) & 1);
            fm.ruleset_gen_gov_voted = (uint8_t)((m >> 6) & 1);
            fm.mldsa_active_voted = (uint8_t)((m >> 7) & 1);
            CHECK(nodus_gov_propose_rules(u, 5, 1, I64MAX, E_LEN + 2, 1, &fm,
                                          0) == 0);
            CHECK(nodus_gov_propose_rules(u, 5, 1, I64MAX, E_LEN + 1, 1, &fm,
                                          0) == -1);
        }
        /* single use of an undefined id: any committed row refuses */
        CHECK(nodus_gov_propose_rules(u, 5, 1, I64MAX, eff, 1, &f, 1) == -1);
        CHECK(nodus_gov_propose_rules(u, 5, 1, I64MAX, eff, 1, &f, 7) == -1);
    }
    /* a DEFINED id is judged by its own rules: gas price out of range;
     * param 27 itself (judged under generation 8 -> stateful rule (c)) */
    CHECK(nodus_gov_propose_rules(5, 1000001, 1, 1000, eff, 1, &f, 0) == -1);
    CHECK(nodus_gov_propose_rules(27, (uint64_t)DNAC_CFG_RULESET_GEN_GOV_D,
                                  1, 1000, eff, 1, &f, 0) == -1);
    /* a defined id under generation 7 facts is not defined: id-agnostic */
    {
        nodus_cc_state_facts_t f7 = facts8();
        f7.judging_generation = 7;
        CHECK(nodus_gov_propose_rules(5, 100, 1, 1000, E_LEN, 1, &f7, 0)
              == -1);                       /* arithmetic refuses E */
    }
    CHECK(nodus_cc_id_defined(5, 8) == 1);
    CHECK(nodus_cc_id_defined(27, 8) == 1);
    CHECK(nodus_cc_id_defined(28, 8) == 0);   /* known, NOT defined by 8 */
    CHECK(nodus_cc_id_defined(29, 8) == 0);
    CHECK(nodus_cc_id_defined(1, 8) == 0);
    CHECK(nodus_cc_id_defined(5, 7) == 0);
    CHECK(nodus_cc_id_defined(0, 8) == 0);
    printf("  D. admission rules: bounds, ids, A4 at E=%llu, single use OK\n",
           (unsigned long long)E_LEN);
    /* the line the two builds (with / without -DDNAC_TEST_KNOWS_ID_29)
     * must print identically; and the same for id 28, which both builds
     * know */
    printf("  id29: propose(eff=%llu)=%d propose(eff=%llu)"
           "=%d transition=%d\n",
           (unsigned long long)(E_LEN + 2),
           nodus_gov_propose_rules(29, 5, 1, I64MAX, E_LEN + 2, 1, &f, 0),
           (unsigned long long)(E_LEN + 1),
           nodus_gov_propose_rules(29, 5, 1, I64MAX, E_LEN + 1, 1, &f, 0),
           nodus_cc_transition_rules(29, 8, 1000, 1, 1100));
    printf("  id28: propose(eff=%llu)=%d propose(eff=%llu)"
           "=%d transition=%d\n",
           (unsigned long long)(E_LEN + 2),
           nodus_gov_propose_rules(28, 5, 1, I64MAX, E_LEN + 2, 1, &f, 0),
           (unsigned long long)(E_LEN + 1),
           nodus_gov_propose_rules(28, 5, 1, I64MAX, E_LEN + 1, 1, &f, 0),
           nodus_cc_transition_rules(28, 8, 1000, 1, 1100));
}

/* ═══ D2. setting 28 defined by a row (storage-offline, package 5) ═════ */

/* WHAT IT PROVES (pure, every build; plan docs/plans/approved/2026-12-25-
 * storage-offline.md §5.6, build conditions §3 "Package 5"; expected values
 * written from the plan's table, not from the code's output):
 *  - before the fact (storage_limit_defined = 0) every verdict on 28 is the
 *    undefined id's: value not judged (0, 2, 24, 73 accepted at the
 *    proposal), single use (a committed row refuses), the id-agnostic epoch
 *    rule (effective = E refused), chain-rule class;
 *  - with the fact at generation 8: value judged [3, 72] (2, 73, 0, 100
 *    refused; 3, 24, 72 accepted), a committed row does NOT refuse a further
 *    proposal, class = settings (yes > no): 160/140 of 300 passes where the
 *    chain-rule class fails it, exactly 2/3 passes under both;
 *  - the fact counts only from generation 8 (generation 7 with the fact is
 *    still the undefined id's) and only for id 28 (27, 29, retired ids do
 *    not change);
 *  - the static pieces stay: nodus_cc_id_defined(28, 8) == 0, dnac_cfg_gov_
 *    class(28) = chain rule, dnac_cfg_gen_highest_id(8) == 27;
 *  - the committee-approved path: the stateful rule refuses 28 unless the
 *    fact is set, and that path never sets it; the transition gate refuses
 *    28 at generation 8 at every height (checked at three heights around an
 *    activation 1000); the scalar rule alone accepts value 24 (the control
 *    that shows the stateful line is what refuses below generation 8).
 * HOW IT CAN PASS FALSELY: it feeds the fact by hand; that the engine reads
 * it at the right height is section J's and test_gov_phases.c's (real
 * database). The decision "no epoch-boundary rule once defined" is pinned
 * here as built (effective = E accepted with the fact). */
static void t_storage_defined(void) {
    nodus_cc_state_facts_t f0 = facts8();            /* fact 0 */
    nodus_cc_state_facts_t f1 = facts8();
    f1.storage_limit_defined = 1;
    const uint64_t eff = 7;
    CHECK(E_LEN > 7);

    /* the pure fact function */
    CHECK(nodus_cc_id_defined_at(28, 8, 0) == 0);
    CHECK(nodus_cc_id_defined_at(28, 8, 1) == 1);
    CHECK(nodus_cc_id_defined_at(28, 7, 1) == 0);    /* no vote mechanism */
    CHECK(nodus_cc_id_defined_at(28, 9, 1) == 1);
    CHECK(nodus_cc_id_defined_at(5, 8, 0) == 1);
    CHECK(nodus_cc_id_defined_at(27, 8, 0) == 1);
    CHECK(nodus_cc_id_defined_at(29, 8, 1) == 0);    /* only id 28 */
    CHECK(nodus_cc_id_defined_at(1, 8, 1) == 0);     /* retired stays so */
    CHECK(nodus_cc_id_defined_at(0, 8, 1) == 0);
    CHECK(nodus_cc_id_defined(28, 8) == 0);          /* the static one */
    CHECK(dnac_cfg_gov_class(28) == DNAC_GOV_CLASS_CHAIN_RULE);
    CHECK(dnac_cfg_gen_highest_id(8) == 27);

    /* the class at the count */
    CHECK(nodus_cc_gov_class_at(28, 0) == (int)DNAC_GOV_CLASS_CHAIN_RULE);
    CHECK(nodus_cc_gov_class_at(28, 1) == (int)DNAC_GOV_CLASS_SETTINGS);
    CHECK(nodus_cc_gov_class_at(25, 0) == (int)DNAC_GOV_CLASS_SETTINGS);
    CHECK(nodus_cc_gov_class_at(25, 1) == (int)DNAC_GOV_CLASS_SETTINGS);
    CHECK(nodus_cc_gov_class_at(27, 1) == (int)DNAC_GOV_CLASS_CHAIN_RULE);
    CHECK(nodus_cc_gov_class_at(29, 1) == (int)DNAC_GOV_CLASS_CHAIN_RULE);
    CHECK(nodus_cc_gov_class_at(16, 1) == (int)DNAC_GOV_CLASS_REFUSED);
    {
        nodus_gov_counts_t c;
        memset(&c, 0, sizeof(c));
        c.yes = 160; c.no = 140; c.total_power = 300;     /* 53 % yes */
        CHECK(nodus_gov_tally_decide(
                  nodus_cc_gov_class_at(28, 0) == (int)DNAC_GOV_CLASS_CHAIN_RULE,
                  &c) == 0);                              /* before: 2/3 */
        CHECK(nodus_gov_tally_decide(
                  nodus_cc_gov_class_at(28, 1) == (int)DNAC_GOV_CLASS_CHAIN_RULE,
                  &c) == 1);                              /* after: yes > no */
        c.yes = 150; c.no = 150;                          /* a tie */
        CHECK(nodus_gov_tally_decide(
                  nodus_cc_gov_class_at(28, 1) == (int)DNAC_GOV_CLASS_CHAIN_RULE,
                  &c) == 0);
        c.yes = 200; c.no = 100;                          /* exactly 2/3 */
        CHECK(nodus_gov_tally_decide(1, &c) == 1);
        CHECK(nodus_gov_tally_decide(0, &c) == 1);
    }

    /* admission, fact 0: the undefined id's verdicts, nothing new */
    {
        static const uint64_t ANY[] = { 0, 2, 3, 24, 72, 73, 100 };
        for (size_t i = 0; i < sizeof(ANY) / sizeof(ANY[0]); i++) {
            CHECK(nodus_gov_propose_rules(28, ANY[i], 1, 1000, eff, 1, &f0, 0)
                  == 0);                                  /* value not judged */
            CHECK(nodus_gov_propose_rules(28, ANY[i], 1, 1000, eff, 1, &f0, 1)
                  == -1);                                 /* single use */
        }
        CHECK(nodus_gov_propose_rules(28, 24, 1, 1000, E_LEN, 1, &f0, 0) == -1);
        /* generation 7 with the fact set: still the undefined id's */
        nodus_cc_state_facts_t f7 = f1;
        f7.judging_generation = 7;
        CHECK(nodus_gov_propose_rules(28, 2, 1, 1000, eff, 1, &f7, 0) == 0);
        CHECK(nodus_gov_propose_rules(28, 24, 1, 1000, eff, 1, &f7, 1) == -1);
    }
    /* admission, fact 1: value judged, no single use, no boundary rule */
    {
        static const uint64_t OK28[] = { 3, 24, 72 };
        static const uint64_t BAD28[] = { 0, 1, 2, 73, 100, I64MAX };
        for (size_t i = 0; i < sizeof(OK28) / sizeof(OK28[0]); i++) {
            CHECK(nodus_gov_propose_rules(28, OK28[i], 1, 1000, eff, 1, &f1, 0)
                  == 0);
            CHECK(nodus_gov_propose_rules(28, OK28[i], 1, 1000, eff, 1, &f1, 1)
                  == 0);                  /* a row exists: still allowed */
            CHECK(nodus_gov_propose_rules(28, OK28[i], 1, 1000, eff, 1, &f1, 5)
                  == 0);
            CHECK(nodus_gov_propose_rules(28, OK28[i], 1, 1000, E_LEN, 1, &f1,
                                          0) == 0);        /* as built */
        }
        for (size_t i = 0; i < sizeof(BAD28) / sizeof(BAD28[0]); i++) {
            CHECK(nodus_gov_propose_rules(28, BAD28[i], 1, 1000, eff, 1, &f1, 0)
                  == -1);
            CHECK(nodus_gov_propose_rules(28, BAD28[i], 1, 1000, eff, 1, &f1, 1)
                  == -1);
        }
        CHECK(nodus_gov_propose_rules(28, I64MAX + 1, 1, 1000, eff, 1, &f1, 0)
              == -1);
        /* the id-independent bounds still come first */
        CHECK(nodus_gov_propose_rules(28, 24, 0, 1000, eff, 1, &f1, 0) == -1);
        CHECK(nodus_gov_propose_rules(28, 24, 1, 1000, eff, I64MAX + 1, &f1, 0)
              == -1);
        /* the fact changes nothing for any other id */
        CHECK(nodus_gov_propose_rules(29, 2, 1, 1000, eff, 1, &f1, 1) == -1);
        CHECK(nodus_gov_propose_rules(29, 2, 1, 1000, eff, 1, &f1, 0) == 0);
        CHECK(nodus_gov_propose_rules(5, 1000001, 1, 1000, eff, 1, &f1, 0)
              == -1);
    }
    /* the wait is the same before and after: SAFETY, in both branches */
    {
        const uint64_t T = 5000;
        const uint64_t g = (uint64_t)DNAC_CHAIN_CONFIG_GRACE_SAFETY_BLOCKS;
        CHECK(nodus_chain_config_grace_for_param(28) == g);
        CHECK(nodus_gov_effective_rules(28, 8, T, T + 1 + g) == 0);
        CHECK(nodus_gov_effective_rules(28, 8, T, T + g) == -1);
    }
    /* the committee-approved path: the stateful rule refuses 28 without the
     * fact, at generation 8 and below; the committee path never sets it */
    {
        nodus_cc_state_facts_t fc = facts8();
        for (uint32_t g = 1; g <= 8; g++) {
            fc.judging_generation = g;
            CHECK(nodus_chain_config_stateful_rules_ex(28, 20000, &fc) == -1);
        }
        CHECK(nodus_chain_config_stateful_rules_ex(28, 20000, &f1) == 0);
        /* the scalar rule alone accepts value 24 (so below generation 8,
         * where the transition gate is off, the stateful line refuses) */
        CHECK(nodus_chain_config_scalar_rules(28, 24, 1, 100000, 50000, 1)
              == 0);
        CHECK(nodus_chain_config_scalar_rules(28, 2, 1, 100000, 50000, 1)
              == -1);
        CHECK(nodus_chain_config_scalar_rules(28, 73, 1, 100000, 50000, 1)
              == -1);
        CHECK(nodus_cc_transition_rules(28, 8, 1000 + 10, 1000, 1000 + 100000)
              == -1);
        CHECK(nodus_cc_transition_rules(28, 8, 1000 + 241919, 1000,
                                        1000 + 241919 + 800) == -1);
        CHECK(nodus_cc_transition_rules(28, 8, 1000, 1000, 1000 + 800) == -1);
    }
    printf("  D2. setting 28 defined by a row: admission, class, "
           "committee path  OK\n");
}

/* ═══ E. the transition gate ══════════════════════════════════════════ */

static void t_transition(void) {
    const uint64_t A = 1000;
    const uint64_t N = (uint64_t)DNAC_GOV_TRANSITION_BLOCKS;
    const uint64_t B = (uint64_t)DNAC_GOV_MAX_AHEAD_BLOCKS;
    /* below generation 8 nothing is gated, whatever the other arguments */
    CHECK(nodus_cc_transition_rules(28, 7, 5, 0, 99999999) == 0);
    CHECK(nodus_cc_transition_rules(29, 7, 5, 0, 99999999) == 0);
    CHECK(nodus_cc_transition_rules(5, 6, A + N + 5, A, 99999999) == 0);
    /* generation 8: open inside the window, closed from A + 241920 */
    CHECK(nodus_cc_transition_rules(5, 8, A + N - 1, A, A + N - 1 + 720) == 0);
    CHECK(nodus_cc_transition_rules(5, 8, A + N, A, A + N + 720) == -1);
    CHECK(nodus_cc_transition_rules(5, 8, A, A, A + 720) == 0);
    /* only ids the committed generation defines (<= 27): 28, which this
     * build knows but generation 8 does not define, is refused like 29 */
    CHECK(nodus_cc_transition_rules(27, 8, A + 10, A, A + 100000) == 0);
    CHECK(nodus_cc_transition_rules(28, 8, A + 10, A, A + 100000) == -1);
    CHECK(nodus_cc_transition_rules(29, 8, A + 10, A, A + 100000) == -1);
    CHECK(nodus_cc_transition_rules(255, 8, A + 10, A, A + 100000) == -1);
    /* B applied at apply: effective <= height + 241920 */
    CHECK(nodus_cc_transition_rules(5, 8, A + 10, A, A + 10 + B) == 0);
    CHECK(nodus_cc_transition_rules(5, 8, A + 10, A, A + 10 + B + 1) == -1);
    /* no activation height at generation >= 8: fail closed */
    CHECK(nodus_cc_transition_rules(5, 8, A + 10, 0, A + 100) == -1);
    /* checked arithmetic */
    CHECK(nodus_cc_transition_rules(5, 8, 10, UINT64_MAX, 100) == -1);
    CHECK(nodus_cc_transition_rules(5, 8, UINT64_MAX, A, UINT64_MAX) == -1);
    CHECK(nodus_cc_transition_rules(5, 9, A + 10, A, A + 100) == 0);
    CHECK(dnac_cfg_gen_highest_id(8) == 27);
    printf("  E. transition gate: window, ids, B, fail-closed      OK\n");
}

/* ═══ F. param 27 ═════════════════════════════════════════════════════ */

static void t_param27(void) {
    const uint8_t P = (uint8_t)DNAC_CFG_RULESET_GEN_GOV;
    const uint64_t D8 = (uint64_t)DNAC_CFG_RULESET_GEN_GOV_D;
    CHECK(P == 27 && D8 != 0 && D8 <= I64MAX);
    CHECK(dnac_cfg_param_read_by_consensus(P));
    CHECK(!nodus_chain_config_param_unknown(27));
    CHECK(nodus_chain_config_scalar_rules(P, D8, 1, 5000, 4000, 7) == 0);
    CHECK(nodus_chain_config_scalar_rules(P, D8 + 1, 1, 5000, 4000, 7) == -1);
    CHECK(nodus_chain_config_scalar_rules(P, 0, 1, 5000, 4000, 7) == -1);
    CHECK(nodus_chain_config_grace_for_param(P) ==
          (uint64_t)DNAC_CHAIN_CONFIG_GRACE_SAFETY_BLOCKS);
    nodus_cc_state_facts_t f;
    memset(&f, 0, sizeof(f));
    f.hf2_active = 1;
    f.judging_generation = NODUS_RT_GEN_GOV_BASE;          /* exactly 7 */
    CHECK(nodus_chain_config_stateful_rules_ex(P, 7, &f) == 0);
    f.ruleset_gen_gov_voted = 1;                           /* (a) */
    CHECK(nodus_chain_config_stateful_rules_ex(P, 7, &f) == -1);
    f.ruleset_gen_gov_voted = 0;
    f.hf2_active = 0;                                      /* (b) */
    CHECK(nodus_chain_config_stateful_rules_ex(P, 7, &f) == -1);
    f.hf2_active = 1;
    f.judging_generation = NODUS_RT_GEN_GOV_BASE - 1u;     /* (c) below */
    CHECK(nodus_chain_config_stateful_rules_ex(P, 7, &f) == -1);
    f.judging_generation = NODUS_RT_GEN_GOV;               /* (c) above */
    CHECK(nodus_chain_config_stateful_rules_ex(P, 7, &f) == -1);
    f.judging_generation = NODUS_RT_GEN_GOV_BASE;
    CHECK(nodus_chain_config_stateful_rules_ex(P, 0, &f) == -1);       /* (d) */
    CHECK(nodus_chain_config_stateful_rules_ex(P, E_LEN + 1, &f) == -1);
    CHECK(nodus_chain_config_stateful_rules_ex(P, E_LEN, &f) == -1);   /* (e) */
    CHECK(nodus_chain_config_stateful_rules_ex(P, E_LEN + 2, &f) == 0);
    printf("  F. param 27: scalar D8, SAFETY grace, rules (a)-(e)  OK\n");
}

/* ═══ K. the SYSTEM root composition v9 (and v8 unchanged) ════════════ */

static void sha_tagged(const char *tag, const uint8_t (*legs)[64], int n,
                       uint8_t out[64]) {
    uint8_t pre[16 + 16 * 64];
    memset(pre, 0, sizeof(pre));
    memcpy(pre, tag, strlen(tag));
    for (int i = 0; i < n; i++) memcpy(pre + 16 + 64 * i, legs[i], 64);
    CHECK(qgp_sha3_512(pre, 16 + 64u * (unsigned)n, out) == 0);
}

static void t_root_v9(void) {
    uint8_t sys[16][64];
    for (int i = 0; i < 16; i++) memset(sys[i], 0x40 + i, 64);
    uint8_t r8[64], r9[64], want[64];
    /* v8 is UNCHANGED: SHA3-512("NDS.SYS.v8" padded to 16 || 14 legs),
     * recomputed here from the bytes, not through the function under test */
    CHECK(dna_v2_system_root_v8(sys[0], sys[1], sys[2], sys[3], sys[4],
          sys[5], sys[6], sys[7], sys[8], sys[9], sys[10], sys[11], sys[12],
          sys[13], r8) == 0);
    sha_tagged("NDS.SYS.v8", (const uint8_t (*)[64])sys, 14, want);
    CHECK(memcmp(r8, want, 64) == 0);
    /* v9 = the same constructor with the next tag and the two new legs
     * appended after the committed-evidence leg */
    CHECK(dna_v2_system_root_v9(sys[0], sys[1], sys[2], sys[3], sys[4],
          sys[5], sys[6], sys[7], sys[8], sys[9], sys[10], sys[11], sys[12],
          sys[13], sys[14], sys[15], r9) == 0);
    sha_tagged("NDS.SYS.v9", (const uint8_t (*)[64])sys, 16, want);
    CHECK(memcmp(r9, want, 64) == 0 && memcmp(r8, r9, 64) != 0);
    /* a change of either governance leg moves the root */
    uint8_t alt[64], r9b[64];
    memset(alt, 0x99, 64);
    CHECK(dna_v2_system_root_v9(sys[0], sys[1], sys[2], sys[3], sys[4],
          sys[5], sys[6], sys[7], sys[8], sys[9], sys[10], sys[11], sys[12],
          sys[13], alt, sys[15], r9b) == 0 && memcmp(r9, r9b, 64) != 0);
    CHECK(dna_v2_system_root_v9(sys[0], sys[1], sys[2], sys[3], sys[4],
          sys[5], sys[6], sys[7], sys[8], sys[9], sys[10], sys[11], sys[12],
          sys[13], sys[14], alt, r9b) == 0 && memcmp(r9, r9b, 64) != 0);
    CHECK(dna_v2_system_root_v9(NULL, sys[1], sys[2], sys[3], sys[4],
          sys[5], sys[6], sys[7], sys[8], sys[9], sys[10], sys[11], sys[12],
          sys[13], sys[14], sys[15], r9b) == -1);

    /* the proof chains: legs 14 / 15 exist only under v9 and verify only
     * under the v9 verifier */
    uint8_t core[7][64], stor[4][64];
    for (int i = 0; i < 7; i++) memset(core[i], 0x10 + i, 64);
    for (int i = 0; i < 4; i++) memset(stor[i], 0x20 + i, 64);
    dna_v2_domain_head_t head;
    memset(&head, 0, sizeof(head));
    head.domain_id = DNA_DOMAIN_SYSTEM;
    head.domain_height = 5;
    head.last_updated_global_height = 5;
    head.ruleset_version = 14;
    head.status = (uint8_t)DNA_DOMST_ACTIVE;
    memcpy(head.domain_state_root, r9, 64);
    uint8_t luh[1][64];
    memset(luh[0], 0x77, 64);
    dna_v2_proof_legs_t in;
    memset(&in, 0, sizeof(in));
    in.core = (const uint8_t (*)[64])core;
    in.stor = (const uint8_t (*)[64])stor;
    in.sys = (const uint8_t (*)[64])sys;
    in.heads = &head;
    in.luh = (const uint8_t (*)[64])luh;
    in.n_heads = 1;
    memset(in.replay, 0x88, 64);
    in.sys_v8 = 1;
    in.sys_v9 = 1;
    for (int leg = 14; leg <= 15; leg++) {
        dna_v2_proof_step_t *st = calloc(DNA_V2_PROOF_STEPS_MAX, sizeof(*st));
        CHECK(st != NULL);
        size_t ns = 0;
        uint8_t lr[64], app[64];
        CHECK(dna_v2_state_proof_cp_build(leg, &in, st, &ns, lr, app) == 0 &&
              ns == 4 && memcmp(lr, sys[leg], 64) == 0 &&
              st[0].n_legs == 16 && st[0].i == (uint64_t)leg);
        CHECK(dna_v2_state_proof_cp_verify_v9(leg, lr, st, ns, app) == 0);
        CHECK(dna_v2_state_proof_cp_verify_v8(leg, lr, st, ns, app) == -1);
        CHECK(dna_v2_state_proof_cp_verify(leg, lr, st, ns, app) == -1);
        /* the same legs built as v8 (sys_v9 = 0) have no leg 14 / 15 */
        dna_v2_proof_legs_t in8 = in;
        in8.sys_v9 = 0;
        CHECK(dna_v2_state_proof_cp_build(leg, &in8, st, &ns, NULL, NULL)
              == -1);
        free(st);
    }
    /* a v9 chain of an older leg is bound to its composition too */
    {
        dna_v2_proof_step_t *st = calloc(DNA_V2_PROOF_STEPS_MAX, sizeof(*st));
        CHECK(st != NULL);
        size_t ns = 0;
        uint8_t lr[64], app[64];
        CHECK(dna_v2_state_proof_cp_build(13, &in, st, &ns, lr, app) == 0 &&
              memcmp(lr, sys[2], 64) == 0);          /* chain_config at 2 */
        CHECK(dna_v2_state_proof_cp_verify_v9(13, lr, st, ns, app) == 0 &&
              dna_v2_state_proof_cp_verify_v8(13, lr, st, ns, app) == -1);
        free(st);
    }
    printf("  K. SYS composition v8 unchanged, v9 + proofs 14/15   OK\n");
}

#ifdef NODUS_EVM_ENABLED

/* ═══ G. the generation-8 runtime table ═══════════════════════════════ */

static void t_runtime(void) {
    CHECK(nodus_witness_runtime_selfcheck() == 0);
    const nodus_domain_runtime_t *s8 =
        nodus_runtime_for_generation(NODUS_RT_GEN_GOV, DNA_DOMAIN_SYSTEM);
    const nodus_domain_runtime_t *c8 =
        nodus_runtime_for_generation(NODUS_RT_GEN_GOV, DNA_DOMAIN_CORE);
    const nodus_domain_runtime_t *s7 =
        nodus_runtime_for_generation(NODUS_RT_GEN_SLASH, DNA_DOMAIN_SYSTEM);
    const nodus_domain_runtime_t *c7 =
        nodus_runtime_for_generation(NODUS_RT_GEN_SLASH, DNA_DOMAIN_CORE);
    CHECK(s8 && c8 && s7 && c7);
    CHECK(s8->ruleset_version == 14 && c8->ruleset_version == 13);
    CHECK(s7->ruleset_version == 13 && c7->ruleset_version == 12);
    int has12 = 0, has13 = 0;
    for (size_t i = 0; i < s8->descriptor.rule_count; i++) {
        if (s8->descriptor.rule_ids[i] == DNA_SYSRULE_GOV_PROPOSE) has12 = 1;
        if (s8->descriptor.rule_ids[i] == DNA_SYSRULE_GOV_VOTE) has13 = 1;
    }
    CHECK(has12 && has13 && s8->descriptor.rule_count == 11);
    for (size_t i = 0; i < s7->descriptor.rule_count; i++) {
        CHECK(s7->descriptor.rule_ids[i] != DNA_SYSRULE_GOV_PROPOSE);
        CHECK(s7->descriptor.rule_ids[i] != DNA_SYSRULE_GOV_VOTE);
    }
    CHECK(s8->meter_policy != NULL);
    for (uint32_t op = 1; op <= 13; op++) {
        uint64_t w = 0;
        const int priced = dna_meter_op_weight(s8->meter_policy, op, &w) == 0;
        /* 10 is retired and 11 reserved: no policy prices them */
        CHECK(priced == (op != 10 && op != 11));
        if (priced) CHECK(w == 1);
    }
    uint64_t d = 0;
    CHECK(nodus_runtime_gen8_vote_digest(&d) == 0);
    CHECK(d == (uint64_t)DNAC_CFG_RULESET_GEN_GOV_D);
    CHECK(DNAC_CFG_RULESET_GEN_GOV_D != DNAC_CFG_RULESET_GEN_SLASH_D);
    printf("  G. generation-8 table: selfcheck, v14/v13, ops, D8   OK\n");
}

/* ═══ H. the hooks ════════════════════════════════════════════════════ */

typedef struct {
    uint8_t  call[64];
    uint8_t  auth[2][AUTH_LEN];
    /* room for the two-leg envelope: two AUTH_LEN (7 220 B) auth blobs plus
     * the calls and headers exceed 8 KiB, so dna_env_encode refused it */
    uint8_t  bytes[2 * AUTH_LEN + 4096];
    size_t   len;
    dna_env_view_t view;
} henv_t;

static int henv(henv_t *e, uint32_t op, uint32_t call_len, uint64_t fee,
                uint8_t kind, int legs) {
    static uint8_t fund[66];
    memset(fund, 0xA5, sizeof(fund));
    fund[0] = 1;
    dna_env_leg_in_t lg[2];
    memset(lg, 0, sizeof(lg));
    lg[0].hdr.domain_id = DNA_DOMAIN_SYSTEM;
    lg[0].hdr.runtime_op = op;
    lg[0].hdr.ruleset_version = 14;
    lg[0].hdr.access_mode = DNA_ENV_ACCESS_INVOKE;
    lg[0].hdr.auth_kind = kind;
    lg[0].hdr.call_len = call_len;
    lg[0].hdr.auth_len = AUTH_LEN;
    lg[0].hdr.res_max_effects = 8;
    lg[0].hdr.res_max_effect_bytes = 16384;
    lg[0].call_data = e->call;
    lg[0].auth_data = e->auth[0];
    lg[1].hdr.domain_id = DNA_DOMAIN_CORE;
    lg[1].hdr.runtime_op = DNA_CORERULE_SYSFUND;
    lg[1].hdr.ruleset_version = 13;
    lg[1].hdr.access_mode = DNA_ENV_ACCESS_INVOKE;
    lg[1].hdr.auth_kind = NODUS_RT_AUTHKIND_DSA87_MULTI_V1;
    lg[1].hdr.call_len = sizeof(fund);
    lg[1].hdr.auth_len = AUTH_LEN;
    lg[1].hdr.res_max_effects = 40;
    lg[1].hdr.res_max_effect_bytes = 16384;
    lg[1].call_data = fund;
    lg[1].auth_data = e->auth[1];
    dna_env_in_t in;
    memset(&in, 0, sizeof(in));
    in.fee_amount = fee;
    in.res_max_total_units = 400000;
    in.leg_count = (uint16_t)legs;
    in.legs = lg;
    if (dna_env_encode(&in, e->bytes, sizeof(e->bytes), &e->len) != 0)
        return -1;
    return dna_env_decode(e->bytes, e->len, &e->view);
}

static nodus_rt_auth_verdict_t g_av;
static nodus_rt_exec_ctx_t     g_ctx;
static uint8_t g_chain[DNA_CHAIN_ID_LEN], g_intent[64], g_dig[64];
static nodus_rt_read_res_t g_reads[4];
static uint8_t g_res[DNA_EFFECT_MAX_TOTAL_LEN];
static uint8_t g_pk[3][PK_LEN], g_fp[3][64];       /* seats 0..2's keys     */

static void keys_make(void) {
    for (int i = 0; i < 3; i++) {
        memset(g_pk[i], 0x30 + i, PK_LEN);
        CHECK(qgp_sha3_512(g_pk[i], PK_LEN, g_fp[i]) == 0);
    }
}

static void h_ctx(int signer, int two, uint64_t height) {
    memset(&g_av, 0, sizeof(g_av));
    g_av.n_signers = two ? 2 : 1;
    memcpy(g_av.signer_fp[0], g_fp[signer], 64);
    if (two) memcpy(g_av.signer_fp[1], g_fp[2], 64);
    memset(&g_ctx, 0, sizeof(g_ctx));
    memset(g_intent, 0x6E, sizeof(g_intent));
    g_ctx.chain_id = g_chain;
    g_ctx.global_height = height;
    g_ctx.epoch = height / E_LEN;
    g_ctx.wire_id = g_intent;
    g_ctx.intent_id = g_intent;
    g_ctx.auth_context_commit = g_dig;
    g_ctx.leg_auth_digest = g_dig;
    g_ctx.auth = &g_av;
    g_ctx.hf2_active = 1;
}

/* GOV_PROPOSE call: param 5 (gas price) = 100, effective 7, nonce 1,
 * signed_at 1, valid_before `vb`, the proposer's seat */
static uint32_t prop_call(uint8_t *dst, uint8_t pid, uint64_t value,
                          uint64_t eff, uint64_t vb, uint32_t seat) {
    dst[0] = pid;
    put64(dst + 1, value);
    put64(dst + 9, eff);
    put64(dst + 17, 1);
    put64(dst + 25, 1);
    put64(dst + 33, vb);
    put32(dst + 41, seat);
    return 45;
}

static uint32_t vote_call(uint8_t *dst, uint32_t pid, uint64_t eff,
                          uint8_t opt, uint32_t seat) {
    put32(dst, pid);
    put64(dst + 4, eff);
    dst[12] = opt;
    put32(dst + 13, seat);
    return 17;
}

/* propose reads: [0] history key (present?), [1] the seat's key (seat
 * index < 0: absent), [2] open proposals of the proposer, [3] history rows
 * of the id */
static void p_reads(int hist, int seat_key, uint64_t open, uint64_t idrows) {
    memset(g_reads, 0, sizeof(g_reads));
    if (hist) { g_reads[0].present = 1; g_reads[0].value_len = 88; }
    if (seat_key >= 0) {
        g_reads[1].present = 1;
        g_reads[1].value_len = (uint32_t)PK_LEN;
        memcpy(g_reads[1].value, g_pk[seat_key], PK_LEN);
    }
    g_reads[2].present = 1; g_reads[2].value_len = 8;
    put64(g_reads[2].value, open);
    g_reads[3].present = 1; g_reads[3].value_len = 8;
    put64(g_reads[3].value, idrows);
}

static int hexec(const nodus_domain_runtime_t *rt, const henv_t *e,
                 uint16_t nr, dna_effect_view_t *ev) {
    size_t rl = 0;
    int rc = nodus_rt_system_exec(rt, &e->view, 0, &g_ctx, g_reads, nr,
                                  g_res, sizeof(g_res), &rl);
    if (rc == 0 && ev && dna_effect_result_decode(g_res, rl, ev) != 0)
        return -9;
    return rc;
}

static void t_hooks(void) {
    keys_make();
    memset(g_chain, 0x11, sizeof(g_chain));
    memset(g_dig, 0x22, sizeof(g_dig));
    const nodus_domain_runtime_t *s8 =
        nodus_runtime_for_generation(NODUS_RT_GEN_GOV, DNA_DOMAIN_SYSTEM);
    const nodus_domain_runtime_t *s7 =
        nodus_runtime_for_generation(NODUS_RT_GEN_SLASH, DNA_DOMAIN_SYSTEM);
    CHECK(s8 && s7);
    static henv_t e;
    dna_effect_view_t ev;
    nodus_rt_read_req_t rq[NODUS_RT_MAX_READS];
    uint16_t nr = 0;
    const uint64_t H = 3 * E_LEN + 5;             /* governing epoch 3E     */
    const uint64_t EG = 3 * E_LEN;

    /* ── GOV_PROPOSE: read plan ── */
    uint32_t cl = prop_call(e.call, 5, 100, 7, 100000, 1);
    CHECK(henv(&e, DNA_SYSRULE_GOV_PROPOSE, cl, 0,
               NODUS_RT_AUTHKIND_DSA87_MULTI_V1, 1) == 0);
    h_ctx(1, 0, H);
    CHECK(nodus_rt_system_read_plan(s8, &e.view, 0, &g_ctx, rq,
                                    NODUS_RT_MAX_READS, &nr) == 0 && nr == 4);
    CHECK(rq[0].op_id == 1 && rq[0].key_len == 12 &&
          get64(rq[0].key + 4) == 7 && rq[0].key[3] == 5);     /* CC key */
    CHECK(rq[1].op_id == 11 && rq[1].key_len == 12 &&
          get64(rq[1].key) == EG && rq[1].key[11] == 1);       /* seat 1 */
    CHECK(rq[2].op_id == 20 && rq[2].key_len == 64 &&
          memcmp(rq[2].key, g_fp[1], 64) == 0);                /* proposer */
    CHECK(rq[3].op_id == 21 && rq[3].key_len == 4 && rq[3].key[3] == 5);
    CHECK(rq[0].op_id < rq[1].op_id && rq[1].op_id < rq[2].op_id &&
          rq[2].op_id < rq[3].op_id);                          /* ascending */
    /* a generation below 8 owns no governance op */
    CHECK(nodus_rt_system_read_plan(s7, &e.view, 0, &g_ctx, rq,
                                    NODUS_RT_MAX_READS, &nr) == -1);

    /* ── GOV_PROPOSE: exec ── */
    p_reads(0, 1, 0, 0);
    CHECK(hexec(s8, &e, 4, &ev) == 0);
    CHECK(ev.effect_count == 1 && ev.eff[0].op_id == 18 &&
          ev.eff[0].effect_kind == DNA_EFFECT_CREATE &&
          ev.eff[0].precond_tag == DNA_EFFECT_PRE_ABSENT &&
          ev.eff[0].key_len == 12 && ev.eff[0].value_len == 153);
    {
        const uint8_t *k = ev.buf + ev.key_off[0];
        const uint8_t *v = ev.buf + ev.val_off[0];
        CHECK(k[3] == 5 && get64(k + 4) == 7);
        CHECK(get64(v) == 100 && get64(v + 8) == H && get64(v + 16) == 1);
        CHECK(memcmp(v + 24, g_fp[1], 64) == 0);          /* the proposer */
        CHECK(memcmp(v + 88, g_intent, 64) == 0);         /* the intent   */
        CHECK(v[152] == DNAC_GOV_STATUS_OPEN);
    }
    CHECK(hexec(s7, &e, 4, NULL) == -1);                   /* generation 7  */
    p_reads(0, -1, 0, 0);  CHECK(hexec(s8, &e, 4, NULL) == -1);   /* no seat */
    p_reads(0, 0, 0, 0);                                   /* seat 0's key  */
    CHECK(hexec(s8, &e, 4, NULL) == NODUS_RT_REFUSE_AUTHBIND);    /* not it */
    h_ctx(1, 1, H);
    p_reads(0, 1, 0, 0);
    CHECK(hexec(s8, &e, 4, NULL) == NODUS_RT_REFUSE_AUTHBIND);    /* 2 signers */
    h_ctx(1, 0, H);
    p_reads(1, 1, 0, 0);   CHECK(hexec(s8, &e, 4, NULL) == -1);   /* key held */
    p_reads(0, 1, DNAC_GOV_MAX_OPEN_PER_PROPOSER, 0);
    CHECK(hexec(s8, &e, 4, NULL) == -1);                   /* Q-16 cap      */
    p_reads(0, 1, 0, 0);
    CHECK(hexec(s8, &e, 3, NULL) == -2);                   /* read count    */
    {   /* stale valid_before */
        uint32_t c2 = prop_call(e.call, 5, 100, 7, H - 1, 1);
        CHECK(henv(&e, DNA_SYSRULE_GOV_PROPOSE, c2, 0,
                   NODUS_RT_AUTHKIND_DSA87_MULTI_V1, 1) == 0);
        CHECK(hexec(s8, &e, 4, NULL) == -1);
        uint32_t c3 = prop_call(e.call, 5, 100, 7, H, 1);          /* == H ok */
        CHECK(henv(&e, DNA_SYSRULE_GOV_PROPOSE, c3, 0,
                   NODUS_RT_AUTHKIND_DSA87_MULTI_V1, 1) == 0);
        CHECK(hexec(s8, &e, 4, NULL) == 0);
        /* an undefined id: judged by effective alone; a boundary refuses */
        /* 28 (known to this build, not defined by generation 8) and 29
         * (unknown) are judged alike */
        for (uint8_t u = 28; u <= 29; u++) {
            uint32_t c4 = prop_call(e.call, u, 5, 7, 100000, 1);
            CHECK(henv(&e, DNA_SYSRULE_GOV_PROPOSE, c4, 0,
                       NODUS_RT_AUTHKIND_DSA87_MULTI_V1, 1) == 0);
            CHECK(hexec(s8, &e, 4, NULL) == 0);
            p_reads(0, 1, 0, 1);                           /* single use  */
            CHECK(hexec(s8, &e, 4, NULL) == -1);
            p_reads(0, 1, 0, 0);
            uint32_t c5 = prop_call(e.call, u, 5, E_LEN, 100000, 1);
            CHECK(henv(&e, DNA_SYSRULE_GOV_PROPOSE, c5, 0,
                       NODUS_RT_AUTHKIND_DSA87_MULTI_V1, 1) == 0);
            CHECK(hexec(s8, &e, 4, NULL) == -1);
        }
        /* storage-offline rule (plan §5.6): with the engine fact "28 is
         * defined at this block's height" set in the ctx, the hook judges
         * the value [3, 72], and a committed row (read [3] != 0) no longer
         * refuses; the fact is the ENGINE's (exec_one_env fills it from
         * committed state at the block's height) — here fabricated */
        g_ctx.storage_limit_defined = 1;
        {
            static const uint64_t OKV[] = { 3, 24, 72 };
            static const uint64_t BADV[] = { 0, 2, 73, 100 };
            for (size_t i = 0; i < sizeof(OKV) / sizeof(OKV[0]); i++) {
                uint32_t c7 = prop_call(e.call, 28, OKV[i], 7, 100000, 1);
                CHECK(henv(&e, DNA_SYSRULE_GOV_PROPOSE, c7, 0,
                           NODUS_RT_AUTHKIND_DSA87_MULTI_V1, 1) == 0);
                p_reads(0, 1, 0, 0);
                CHECK(hexec(s8, &e, 4, NULL) == 0);
                p_reads(0, 1, 0, 1);                 /* a row exists */
                CHECK(hexec(s8, &e, 4, NULL) == 0);
            }
            for (size_t i = 0; i < sizeof(BADV) / sizeof(BADV[0]); i++) {
                uint32_t c8 = prop_call(e.call, 28, BADV[i], 7, 100000, 1);
                CHECK(henv(&e, DNA_SYSRULE_GOV_PROPOSE, c8, 0,
                           NODUS_RT_AUTHKIND_DSA87_MULTI_V1, 1) == 0);
                p_reads(0, 1, 0, 0);
                CHECK(hexec(s8, &e, 4, NULL) == -1);
            }
            /* the history KEY is still the exec's own check */
            uint32_t c9 = prop_call(e.call, 28, 24, 7, 100000, 1);
            CHECK(henv(&e, DNA_SYSRULE_GOV_PROPOSE, c9, 0,
                       NODUS_RT_AUTHKIND_DSA87_MULTI_V1, 1) == 0);
            p_reads(1, 1, 0, 0);
            CHECK(hexec(s8, &e, 4, NULL) == -1);
            /* the fact is for 28 only: id 29 keeps its single use */
            uint32_t c10 = prop_call(e.call, 29, 5, 7, 100000, 1);
            CHECK(henv(&e, DNA_SYSRULE_GOV_PROPOSE, c10, 0,
                       NODUS_RT_AUTHKIND_DSA87_MULTI_V1, 1) == 0);
            p_reads(0, 1, 0, 1);
            CHECK(hexec(s8, &e, 4, NULL) == -1);
        }
        g_ctx.storage_limit_defined = 0;
        p_reads(0, 1, 0, 0);
        /* the retired ids and the band, whatever */
        uint8_t bad[] = { 0, 1, 2, 3, 16, 200, 201, 202 };
        for (size_t i = 0; i < sizeof(bad); i++) {
            uint32_t c6 = prop_call(e.call, bad[i], 5, 7, 100000, 1);
            CHECK(henv(&e, DNA_SYSRULE_GOV_PROPOSE, c6, 0,
                       NODUS_RT_AUTHKIND_DSA87_MULTI_V1, 1) == 0);
            CHECK(hexec(s8, &e, 4, NULL) == -1);
        }
    }
    cl = prop_call(e.call, 5, 100, 7, 100000, 1);
    CHECK(henv(&e, DNA_SYSRULE_GOV_PROPOSE, cl, 0,
               NODUS_RT_AUTHKIND_DSA87_CC_V1, 1) == 0);
    CHECK(hexec(s8, &e, 4, NULL) == -1);                   /* auth kind 2   */
    CHECK(henv(&e, DNA_SYSRULE_GOV_PROPOSE, cl, 1,
               NODUS_RT_AUTHKIND_DSA87_MULTI_V1, 1) == 0);
    CHECK(hexec(s8, &e, 4, NULL) == -1);                   /* fee != 0      */
    CHECK(henv(&e, DNA_SYSRULE_GOV_PROPOSE, cl, 0,
               NODUS_RT_AUTHKIND_DSA87_MULTI_V1, 2) == 0);
    CHECK(hexec(s8, &e, 4, NULL) == -1);                   /* two legs      */
    CHECK(henv(&e, DNA_SYSRULE_GOV_PROPOSE, cl - 1, 0,
               NODUS_RT_AUTHKIND_DSA87_MULTI_V1, 1) == 0);
    CHECK(hexec(s8, &e, 4, NULL) == -1);                   /* one byte short */
    h_ctx(1, 0, 1);                                        /* no governing  */
    CHECK(henv(&e, DNA_SYSRULE_GOV_PROPOSE, cl, 0,
               NODUS_RT_AUTHKIND_DSA87_MULTI_V1, 1) == 0);
    CHECK(hexec(s8, &e, 4, NULL) == -1);                   /* snapshot      */

    /* ── GOV_VOTE ── */
    const uint64_t PH = 3 * E_LEN;                 /* proposal height       */
    const uint64_t N = (uint64_t)DNAC_GOV_WINDOW_BLOCKS;
    cl = vote_call(e.call, 5, 7, DNAC_GOV_OPT_YES, 2);
    CHECK(henv(&e, DNA_SYSRULE_GOV_VOTE, cl, 0,
               NODUS_RT_AUTHKIND_DSA87_MULTI_V1, 1) == 0);
    h_ctx(2, 0, PH + 3);
    CHECK(nodus_rt_system_read_plan(s8, &e.view, 0, &g_ctx, rq,
                                    NODUS_RT_MAX_READS, &nr) == 0 && nr == 3);
    CHECK(rq[0].op_id == 11 && rq[0].key_len == 12 &&
          get64(rq[0].key) == ((PH + 2) / E_LEN) * E_LEN &&
          rq[0].key[11] == 2);
    CHECK(rq[1].op_id == 18 && rq[1].key_len == 12 && rq[1].key[3] == 5 &&
          get64(rq[1].key + 4) == 7);
    CHECK(rq[2].op_id == 19 && rq[2].key_len == 76 &&
          memcmp(rq[2].key, rq[1].key, 12) == 0 &&
          memcmp(rq[2].key + 12, g_fp[2], 64) == 0);
    CHECK(nodus_rt_system_read_plan(s7, &e.view, 0, &g_ctx, rq,
                                    NODUS_RT_MAX_READS, &nr) == -1);
    /* reads: [0] seat key, [1] the proposal row, [2] an existing vote */
    #define V_READS(seat, status, ph, dup) do { \
        memset(g_reads, 0, sizeof(g_reads)); \
        if ((seat) >= 0) { g_reads[0].present = 1; \
            g_reads[0].value_len = (uint32_t)PK_LEN; \
            memcpy(g_reads[0].value, g_pk[seat], PK_LEN); } \
        if ((status) != 0) { g_reads[1].present = 1; \
            g_reads[1].value_len = 153; put64(g_reads[1].value + 8, (ph)); \
            g_reads[1].value[152] = (uint8_t)(status); } \
        if (dup) { g_reads[2].present = 1; g_reads[2].value_len = 9; } \
    } while (0)
    V_READS(2, DNAC_GOV_STATUS_OPEN, PH, 0);
    CHECK(hexec(s8, &e, 3, &ev) == 0);
    CHECK(ev.effect_count == 1 && ev.eff[0].op_id == 19 &&
          ev.eff[0].effect_kind == DNA_EFFECT_CREATE &&
          ev.eff[0].precond_tag == DNA_EFFECT_PRE_ABSENT &&
          ev.eff[0].key_len == 76 && ev.eff[0].value_len == 9);
    {
        const uint8_t *k = ev.buf + ev.key_off[0];
        const uint8_t *v = ev.buf + ev.val_off[0];
        CHECK(k[3] == 5 && get64(k + 4) == 7 &&
              memcmp(k + 12, g_fp[2], 64) == 0);
        CHECK(v[0] == DNAC_GOV_OPT_YES && get64(v + 1) == PH + 3);
    }
    /* the window: height = proposal height and n + 1 refused, + 1 and + n ok */
    h_ctx(2, 0, PH);       V_READS(2, DNAC_GOV_STATUS_OPEN, PH, 0);
    CHECK(hexec(s8, &e, 3, NULL) == -1);
    h_ctx(2, 0, PH + 1);   CHECK(hexec(s8, &e, 3, NULL) == 0);
    h_ctx(2, 0, PH + N);   CHECK(hexec(s8, &e, 3, NULL) == 0);
    h_ctx(2, 0, PH + N + 1); CHECK(hexec(s8, &e, 3, NULL) == -1);
    h_ctx(2, 0, PH + 3);
    V_READS(2, DNAC_GOV_STATUS_PASSED, PH, 0);
    CHECK(hexec(s8, &e, 3, NULL) == -1);                   /* closed        */
    V_READS(2, 0, PH, 0);
    CHECK(hexec(s8, &e, 3, NULL) == -1);                   /* no proposal   */
    V_READS(2, DNAC_GOV_STATUS_OPEN, PH, 1);
    CHECK(hexec(s8, &e, 3, NULL) == -1);                   /* second vote   */
    V_READS(-1, DNAC_GOV_STATUS_OPEN, PH, 0);
    CHECK(hexec(s8, &e, 3, NULL) == -1);                   /* not a seat    */
    V_READS(0, DNAC_GOV_STATUS_OPEN, PH, 0);
    CHECK(hexec(s8, &e, 3, NULL) == NODUS_RT_REFUSE_AUTHBIND);   /* not it  */
    for (uint8_t o = 1; o <= 4; o++) {
        cl = vote_call(e.call, 5, 7, o, 2);
        CHECK(henv(&e, DNA_SYSRULE_GOV_VOTE, cl, 0,
                   NODUS_RT_AUTHKIND_DSA87_MULTI_V1, 1) == 0);
        V_READS(2, DNAC_GOV_STATUS_OPEN, PH, 0);
        CHECK(hexec(s8, &e, 3, NULL) == 0);                /* every option  */
    }
    cl = vote_call(e.call, 5, 7, 0, 2);                    /* option 0, 5   */
    CHECK(henv(&e, DNA_SYSRULE_GOV_VOTE, cl, 0,
               NODUS_RT_AUTHKIND_DSA87_MULTI_V1, 1) == 0);
    CHECK(hexec(s8, &e, 3, NULL) == -1);
    cl = vote_call(e.call, 5, 7, 5, 2);
    CHECK(henv(&e, DNA_SYSRULE_GOV_VOTE, cl, 0,
               NODUS_RT_AUTHKIND_DSA87_MULTI_V1, 1) == 0);
    CHECK(hexec(s8, &e, 3, NULL) == -1);
    cl = vote_call(e.call, 256, 7, DNAC_GOV_OPT_YES, 2);   /* id > 255      */
    CHECK(henv(&e, DNA_SYSRULE_GOV_VOTE, cl, 0,
               NODUS_RT_AUTHKIND_DSA87_MULTI_V1, 1) == 0);
    CHECK(hexec(s8, &e, 3, NULL) == -1);
    #undef V_READS
    printf("  H. GOV_PROPOSE / GOV_VOTE hooks: plans, effects, refusals OK\n");
}

/* ═══ I. the CHAIN_CONFIG exec through the real hook ═════════════════ */

/* One CHAIN_CONFIG item (param `id` = 100, effective `eff`, valid_before
 * INT64_MAX) judged by `rt` at `height` with the engine fact `act` =
 * A(HF-11); the verdict of nodus_rt_system_exec (0 accepted, -1 refused).
 * `g_cc_value` is the item's value (default 100) and `g_cc_st28` the engine
 * fact ctx.storage_limit_defined the ctx carries (default 0): only the
 * storage-offline cases of t_cc_exec change them. */
static uint64_t g_cc_value = 100;
static uint8_t  g_cc_st28 = 0;
static int cc_run(const nodus_domain_runtime_t *rt, uint8_t id,
                  uint64_t height, uint64_t act, uint64_t eff) {
    static henv_t e;
    dna_effect_view_t ev;
    e.call[0] = id;
    put64(e.call + 1, g_cc_value);
    put64(e.call + 9, eff);
    put64(e.call + 17, 1);
    put64(e.call + 25, 1);
    put64(e.call + 33, (uint64_t)INT64_MAX);
    CHECK(henv(&e, DNA_SYSRULE_CHAIN_CONFIG, 41, 0,
               NODUS_RT_AUTHKIND_DSA87_CC_V1, 1) == 0);
    h_ctx(1, 0, height);
    g_ctx.gov_activation_height = act;
    g_ctx.storage_limit_defined = g_cc_st28;
    g_av.committee_n = 7;
    g_av.committee_power = 700;
    g_av.approved_power = 700;
    g_av.n_approvals = 7;
    memset(g_reads, 0, sizeof(g_reads));
    return hexec(rt, &e, 0, &ev);
}

static void t_cc_exec(void) {
    keys_make();
    const nodus_domain_runtime_t *s8 =
        nodus_runtime_for_generation(NODUS_RT_GEN_GOV, DNA_DOMAIN_SYSTEM);
    const nodus_domain_runtime_t *s7 =
        nodus_runtime_for_generation(NODUS_RT_GEN_SLASH, DNA_DOMAIN_SYSTEM);
    CHECK(s8 && s7);
    const uint64_t A = 100000;
    const uint64_t N = (uint64_t)DNAC_GOV_TRANSITION_BLOCKS;
    const uint64_t B = (uint64_t)DNAC_GOV_MAX_AHEAD_BLOCKS;
    memset(g_chain, 0x11, sizeof(g_chain));
    memset(g_dig, 0x22, sizeof(g_dig));
    /* a generation-7 runtime: exactly today's path, whatever the fact */
    CHECK(cc_run(s7, 5, A + 5, 0, A + 5 + 800) == 0);
    CHECK(cc_run(s7, 5, A + N + 50, A, A + N + 50 + B + 800) == 0);
    /* generation 8, inside the transition, B applied */
    CHECK(cc_run(s8, 5, A + 5, A, A + 5 + 800) == 0);
    CHECK(cc_run(s8, 5, A + 5, A, A + 5 + B) == 0);
    CHECK(cc_run(s8, 5, A + 5, A, A + 5 + B + 1) == -1);
    CHECK(cc_run(s8, 5, A + N - 1, A, A + N - 1 + 800) == 0);
    /* ... closed from A + 241920 */
    CHECK(cc_run(s8, 5, A + N, A, A + N + 800) == -1);
    /* ids above 27 refused at the gate (before the scalar rule) — 28, which
     * this build knows (value 100 would be out of its range 3..72 anyway),
     * and 29 */
    CHECK(cc_run(s8, 28, A + 5, A, A + 5 + 800) == -1);
    CHECK(cc_run(s8, 29, A + 5, A, A + 5 + 800) == -1);
    CHECK(cc_run(s8, 200, A + 5, A, A + 5 + 800) == -1);
    /* no activation height at generation 8: fail closed */
    CHECK(cc_run(s8, 5, A + 5, 0, A + 5 + 800) == -1);
    /* storage-offline rule (plan §5.6): the committee-approved path refuses
     * setting 28 at EVERY height, with an IN-RANGE value (24, so the scalar
     * rule alone would accept it) and whatever the ctx carries: under
     * generation 8 (the transition gate) before and after any height, and
     * below generation 8 (where the gate is off and only the stateful line
     * refuses), also with the GOV_PROPOSE path's fact set in the ctx. The
     * effective is above the SAFETY wait so the grace floor does not
     * refuse first. */
    {
        const uint64_t ef = (uint64_t)DNAC_CHAIN_CONFIG_GRACE_SAFETY_BLOCKS + 20000;
        g_cc_value = 24;
        for (int fact = 0; fact <= 1; fact++) {
            g_cc_st28 = (uint8_t)fact;
            CHECK(cc_run(s8, 28, A + 5, A, A + 5 + ef) == -1);
            CHECK(cc_run(s8, 28, A + N - 1, A, A + N - 1 + ef) == -1);
            CHECK(cc_run(s8, 28, A + N + 50, A, A + N + 50 + ef) == -1);
            CHECK(cc_run(s7, 28, A + 5, 0, A + 5 + ef) == -1);
            CHECK(cc_run(s7, 28, A + N + 50, A, A + N + 50 + ef) == -1);
        }
        /* the control: the same item for a setting the path DOES accept at
         * generation 7 (id 5 with an in-range value) is accepted, so the
         * refusals above come from id 28 */
        g_cc_st28 = 0;
        g_cc_value = 100;
        CHECK(cc_run(s7, 5, A + 5, 0, A + 5 + 800) == 0);
    }
    printf("  I. CHAIN_CONFIG exec: gen 7 as today, gen 8 gate     OK\n");
    /* the line the two builds must print identically */
    printf("  id29: cc-exec gen8=%d gen7=%d\n",
           cc_run(s8, 29, A + 5, A, A + 5 + 800),
           cc_run(s7, 29, A + 5, A, A + 5 + 800));
    printf("  id28: cc-exec gen8=%d gen7=%d\n",
           cc_run(s8, 28, A + 5, A, A + 5 + 800),
           cc_run(s7, 28, A + 5, A, A + 5 + 800));
}

/* ═══ J. a real database ══════════════════════════════════════════════ */

static nodus_witness_t *setup_witness(char data_path[64]) {
    nodus_witness_t *w = calloc(1, sizeof(*w));
    CHECK(w != NULL);
    snprintf(data_path, 64, "/tmp/test_gov_vote_XXXXXX");
    CHECK(mkdtemp(data_path) != NULL);
    snprintf(w->data_path, sizeof(w->data_path), "%s", data_path);
    uint8_t chain_id[16];
    memset(chain_id, 0xC8, sizeof(chain_id));
    CHECK(nodus_witness_create_chain_db(w, chain_id) == 0);
    CHECK(w->db != NULL);
    return w;
}

static void teardown_witness(nodus_witness_t *w, const char *data_path) {
    if (w && w->db) { sqlite3_close(w->db); w->db = NULL; }
    free(w);
    char cmd[512];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", data_path);
    int rc = system(cmd);
    (void)rc;
}

static void sql(nodus_witness_t *w, const char *s) {
    char *err = NULL;
    int rc = sqlite3_exec(w->db, s, NULL, NULL, &err);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "SQL fail: %s: %s\n", s, err ? err : "?");
        exit(1);
    }
}

static int64_t scalar(nodus_witness_t *w, const char *q) {
    sqlite3_stmt *st = NULL;
    CHECK(sqlite3_prepare_v2(w->db, q, -1, &st, NULL) == SQLITE_OK);
    CHECK(sqlite3_step(st) == SQLITE_ROW);
    int64_t v = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    return v;
}

static void pkey(uint8_t k[12], uint32_t pid, uint64_t eff) {
    put32(k, pid);
    put64(k + 4, eff);
}

static void ins_prop(nodus_witness_t *w, uint32_t pid, uint64_t eff,
                     uint64_t value, uint64_t ph, uint8_t who) {
    uint8_t k[12], pr[64], tx[64];
    pkey(k, pid, eff);
    memset(pr, who, 64);
    memset(tx, (uint8_t)(0x80 + who), 64);
    sqlite3_stmt *st = NULL;
    CHECK(sqlite3_prepare_v2(w->db,
            "INSERT INTO v2_gov_proposals (pkey, new_value, proposal_height, "
            "nonce, proposer, tx_hash, status) VALUES (?1, ?2, ?3, 9, ?4, ?5, 2)",
            -1, &st, NULL) == SQLITE_OK);
    sqlite3_bind_blob(st, 1, k, 12, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 2, (sqlite3_int64)value);
    sqlite3_bind_int64(st, 3, (sqlite3_int64)ph);
    sqlite3_bind_blob(st, 4, pr, 64, SQLITE_TRANSIENT);
    sqlite3_bind_blob(st, 5, tx, 64, SQLITE_TRANSIENT);
    CHECK(sqlite3_step(st) == SQLITE_DONE);
    sqlite3_finalize(st);
}

static void ins_vote(nodus_witness_t *w, uint32_t pid, uint64_t eff,
                     uint8_t voter, uint8_t opt) {
    uint8_t k[76];
    pkey(k, pid, eff);
    memset(k + 12, voter, 64);
    sqlite3_stmt *st = NULL;
    CHECK(sqlite3_prepare_v2(w->db,
            "INSERT INTO v2_gov_votes (pkey, opt, vote_height) "
            "VALUES (?1, ?2, 77)", -1, &st, NULL) == SQLITE_OK);
    sqlite3_bind_blob(st, 1, k, 76, SQLITE_TRANSIENT);
    sqlite3_bind_int(st, 2, opt);
    CHECK(sqlite3_step(st) == SQLITE_DONE);
    sqlite3_finalize(st);
}

static void ins_hist_v(nodus_witness_t *w, int pid, uint64_t value,
                       uint64_t eff) {
    uint8_t tx[64];
    memset(tx, 0x5A, sizeof(tx));
    sqlite3_stmt *st = NULL;
    CHECK(sqlite3_prepare_v2(w->db,
            "INSERT INTO chain_config_history (param_id, new_value, "
            "effective_block, commit_block, tx_hash, proposal_nonce, "
            "created_at_unix) VALUES (?1, ?4, ?2, 1, ?3, 1, 0)",
            -1, &st, NULL) == SQLITE_OK);
    sqlite3_bind_int(st, 1, pid);
    sqlite3_bind_int64(st, 2, (sqlite3_int64)eff);
    sqlite3_bind_blob(st, 3, tx, 64, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 4, (sqlite3_int64)value);
    CHECK(sqlite3_step(st) == SQLITE_DONE);
    sqlite3_finalize(st);
}

static void ins_hist(nodus_witness_t *w, int pid, uint64_t eff) {
    ins_hist_v(w, pid, 1, eff);
}

/* ── governance readers: a failed bind is a fault ───────────────────────
 * WHAT IT PROVES (blue team row A2 of docs/plans/2026-12-10-hf11-code.
 * blueteam.md; red team A Finding 2; the pattern of commit 90ad78eec):
 * each governance row reader answers its fault result when a bind fails,
 * where an unbound statement used to read as an ABSENT row (govprop,
 * govvote), a ZERO count (govopen, ccidcnt) or an EMPTY list (proposals
 * ending at a height, the votes of a proposal). The three adapter readers
 * are driven through NODUS_RT_SYSTEM_ADAPTER's read / probe (ops 18-21) and
 * must answer NODUS_ADAPTER_ERR_STORAGE_FAULT; the two list functions must
 * return -1 with no list. Every case has an unfaulted CONTROL on the same
 * data that answers a value (present row, count, list).
 *
 * THE SEAMS. (1) ALWAYS COMPILED: SQLITE_LIMIT_LENGTH lowered below the
 * bound blob's length makes that blob bind fail (SQLITE_TOOBIG; the
 * precedent is test_v2_apply.c's z49 bind-fault case). Covers the readers
 * that bind a blob of 64 or more bytes: govvote / votes_of (76 bytes) and
 * govopen (64-byte proposer), all at limit 63. (govprop's 12-byte key
 * cannot: below 12 its column names no longer prepare; SQLite caps every
 * string, SQL identifiers included, at the limit.) Each case first
 * prepares the reader's own SQL under the SAME limit and names the reader
 * if that fails, so a prepare failure cannot stand in for the bind
 * failure. rtn_sys_strep_fetch binds integers only: seam (2). (2) ONLY WITH
 * -DQGP_FAULT_INJECT=ON (a separate build directory; a Release build
 * refuses the flag): nodus_rt_native_test_gov_bind_fault(n) makes the n-th
 * governance bind report SQLITE_NOMEM. Needed because an integer bind
 * cannot be made to fail from outside SQLite: it is the ONLY way to reach
 * proposals_ending_at (two integer binds) and ccidcnt (one), and it also
 * faults govopen's integer bind and every reader's first / second bind.
 * After each armed call the case asserts nodus_rt_native_test_gov_bind_
 * pending() == 0 (the armed bind really fired - the false-pass guard).
 *
 * HOW THEY CAN FALSELY PASS: seam (1) proves a failed bind is a fault, not
 * that no OTHER bind fails first; a fault from an unrelated cause would
 * look the same - the controls and the prepare guard rule out the obvious
 * ones. In a build without QGP_FAULT_INJECT the integer-bind cases (and the
 * count / list readers' bind-1 cases) are NOT compiled: they are missing
 * coverage there, not passes. Compile flag: -DQGP_FAULT_INJECT=ON (cmake
 * option, Debug only). Leaves nothing behind (the caller's temp database). */
#ifdef QGP_FAULT_INJECT
extern int nodus_rt_native_test_gov_bind_fault(int nth);
extern int nodus_rt_native_test_gov_bind_pending(void);
#endif

static int limit_set(nodus_witness_t *w, int v) {
    return sqlite3_limit(w->db, SQLITE_LIMIT_LENGTH, v);
}

/* the reader's own SQL must still PREPARE under the limit (guard) */
static void prepare_ok_under_limit(nodus_witness_t *w, const char *name,
                                   const char *sql, int limit) {
    sqlite3_stmt *st = NULL;
    int old = limit_set(w, limit);
    int rc = sqlite3_prepare_v2(w->db, sql, -1, &st, NULL);
    sqlite3_finalize(st);
    (void)limit_set(w, old);
    if (rc != SQLITE_OK) {
        printf("guard: the %s SQL does not prepare under limit %d (rc %d)\n",
               name, limit, rc);
        fflush(stdout);
    }
    CHECK(rc == SQLITE_OK);
}

static nodus_adapter_status_t sys_read(nodus_witness_t *w, uint32_t op_id,
                                       const uint8_t *key, uint16_t kl,
                                       int *present, uint32_t *vlen) {
    static uint8_t buf[DNA_EFFECT_MAX_VALUE_LEN];
    const nodus_adapter_op_t *op =
        nodus_adapter_op_lookup(&NODUS_RT_SYSTEM_ADAPTER, op_id);
    CHECK(op != NULL);
    return NODUS_RT_SYSTEM_ADAPTER.read(&NODUS_RT_SYSTEM_ADAPTER,
                                        (struct nodus_witness *)w,
                                        DNA_DOMAIN_SYSTEM, op, key, kl,
                                        present, buf, sizeof(buf), vlen);
}

static nodus_adapter_status_t sys_probe(nodus_witness_t *w, uint32_t op_id,
                                        const uint8_t *key, uint16_t kl,
                                        nodus_adapter_row_facts_t *f) {
    const nodus_adapter_op_t *op =
        nodus_adapter_op_lookup(&NODUS_RT_SYSTEM_ADAPTER, op_id);
    CHECK(op != NULL);
    memset(f, 0, sizeof(*f));
    return NODUS_RT_SYSTEM_ADAPTER.probe(&NODUS_RT_SYSTEM_ADAPTER,
                                         (struct nodus_witness *)w,
                                         DNA_DOMAIN_SYSTEM, op, key, kl, f);
}

/* ops 18 govprop, 19 govvote, 20 govopen, 21 ccidcnt (rt_native.c) */
static void t_bind_faults(nodus_witness_t *w, const uint8_t k5[12]) {
    uint8_t vkey[76], who[64], hid[4] = { 0, 0, 0, 5 }, missing[12],
            skey[12];
    int present = -1;
    uint32_t vlen = 0;
    nodus_adapter_row_facts_t f;
    nodus_rt_gov_prop_t *ps = NULL;
    nodus_rt_gov_vote_t *vs = NULL;
    size_t np = 99, nv = 99;
    const int orig_limit = limit_set(w, -1);   /* -1 only reads the limit */

    memcpy(vkey, k5, 12);
    memset(vkey + 12, 4, 64);                 /* the voter planted above */
    memset(who, 3, 64);                       /* proposer of (5, 200)    */
    pkey(missing, 9, 9);

    /* CONTROLS: the unfaulted readers answer VALUES */
    CHECK(sys_read(w, 18, k5, 12, &present, &vlen) == NODUS_ADAPTER_OK &&
          present == 1 && vlen == 153);
    CHECK(sys_read(w, 18, missing, 12, &present, &vlen) == NODUS_ADAPTER_OK &&
          present == 0);
    CHECK(sys_probe(w, 18, k5, 12, &f) == NODUS_ADAPTER_OK && f.exists);
    CHECK(sys_read(w, 19, vkey, 76, &present, &vlen) == NODUS_ADAPTER_OK &&
          present == 1 && vlen == 9);
    CHECK(sys_probe(w, 19, vkey, 76, &f) == NODUS_ADAPTER_OK && f.exists);
    CHECK(sys_read(w, 20, who, 64, &present, &vlen) == NODUS_ADAPTER_OK &&
          present == 1 && vlen == 8);
    CHECK(sys_read(w, 21, hid, 4, &present, &vlen) == NODUS_ADAPTER_OK &&
          present == 1 && vlen == 8);
    /* storage report (op 12, key epoch_start u64 ‖ seat u32): no row
     * planted - the control answers ABSENT with status OK */
    put64(skey, 5);
    put32(skey + 8, 1);
    present = -1;
    CHECK(sys_read(w, 12, skey, 12, &present, &vlen) == NODUS_ADAPTER_OK &&
          present == 0);

    /* seam (1): a blob bind that fails, always compiled */
    /* (govprop's 12-byte key cannot use this seam: the limit would have to
     * be below 12, and its column names - proposal_height is 15 - then no
     * longer prepare; it is covered by seam (2) only) */
    present = -1;
    prepare_ok_under_limit(w, "govvote",
        "SELECT opt, vote_height FROM v2_gov_votes WHERE pkey = ?1", 63);
    (void)limit_set(w, 63);
    CHECK(sys_read(w, 19, vkey, 76, &present, &vlen) ==
          NODUS_ADAPTER_ERR_STORAGE_FAULT);
    CHECK(sys_probe(w, 19, vkey, 76, &f) == NODUS_ADAPTER_ERR_STORAGE_FAULT);
    prepare_ok_under_limit(w, "govopen",
        "SELECT COUNT(*) FROM v2_gov_proposals "
        "WHERE status = ?1 AND proposer = ?2", 63);
    CHECK(sys_read(w, 20, who, 64, &present, &vlen) ==
          NODUS_ADAPTER_ERR_STORAGE_FAULT);       /* not "zero rows"     */
    prepare_ok_under_limit(w, "votes_of",
        "SELECT pkey, opt FROM v2_gov_votes "
        "WHERE pkey >= ?1 AND pkey <= ?2 ORDER BY pkey ASC", 63);
    CHECK(nodus_rt_gov_votes_of(w, k5, &vs, &nv) == -1 && vs == NULL &&
          nv == 0);                               /* not an empty list   */
    (void)limit_set(w, orig_limit);
    /* the limit is restored: the same calls answer values again */
    CHECK(sys_read(w, 18, k5, 12, &present, &vlen) == NODUS_ADAPTER_OK &&
          present == 1);
    CHECK(nodus_rt_gov_votes_of(w, k5, &vs, &nv) == 0 && nv == 3);
    free(vs);
    vs = NULL;

#ifdef QGP_FAULT_INJECT
    /* seam (2): the n-th governance bind reports SQLITE_NOMEM */
    for (int n = 1; n <= 2; n++) {
        CHECK(nodus_rt_native_test_gov_bind_fault(n) == 0);
        CHECK(nodus_rt_gov_proposals_ending_at(w, 5000, &ps, &np) == -1 &&
              ps == NULL && np == 0);             /* not an empty list   */
        CHECK(nodus_rt_native_test_gov_bind_pending() == 0);
        np = 99;
        CHECK(nodus_rt_native_test_gov_bind_fault(n) == 0);
        CHECK(nodus_rt_gov_votes_of(w, k5, &vs, &nv) == -1 && vs == NULL &&
              nv == 0);
        CHECK(nodus_rt_native_test_gov_bind_pending() == 0);
        nv = 99;
        CHECK(nodus_rt_native_test_gov_bind_fault(n) == 0);
        CHECK(sys_read(w, 20, who, 64, &present, &vlen) ==
              NODUS_ADAPTER_ERR_STORAGE_FAULT);   /* not a zero count    */
        CHECK(nodus_rt_native_test_gov_bind_pending() == 0);
        CHECK(nodus_rt_native_test_gov_bind_fault(n) == 0);
        present = -1;
        CHECK(sys_read(w, 12, skey, 12, &present, &vlen) ==
              NODUS_ADAPTER_ERR_STORAGE_FAULT);   /* not an absent report */
        CHECK(nodus_rt_native_test_gov_bind_pending() == 0);
    }
    CHECK(nodus_rt_native_test_gov_bind_fault(1) == 0);
    CHECK(sys_read(w, 21, hid, 4, &present, &vlen) ==
          NODUS_ADAPTER_ERR_STORAGE_FAULT);       /* not a zero count    */
    CHECK(nodus_rt_native_test_gov_bind_pending() == 0);
    CHECK(nodus_rt_native_test_gov_bind_fault(1) == 0);
    CHECK(sys_read(w, 18, k5, 12, &present, &vlen) ==
          NODUS_ADAPTER_ERR_STORAGE_FAULT);       /* not an absent row   */
    CHECK(nodus_rt_native_test_gov_bind_pending() == 0);
    CHECK(nodus_rt_native_test_gov_bind_fault(1) == 0);
    CHECK(sys_read(w, 19, vkey, 76, &present, &vlen) ==
          NODUS_ADAPTER_ERR_STORAGE_FAULT);
    CHECK(nodus_rt_native_test_gov_bind_pending() == 0);
    /* disarmed again: the controls answer values */
    CHECK(nodus_rt_gov_proposals_ending_at(w, 5000, &ps, &np) == 0 &&
          np == 2);
    free(ps);
    ps = NULL;
    CHECK(sys_read(w, 21, hid, 4, &present, &vlen) == NODUS_ADAPTER_OK &&
          present == 1);
#else
    (void)ps;
    (void)np;
    printf("    SKIPPED: integer-bind fault cases (build without "
           "-DQGP_FAULT_INJECT=ON)\n");
#endif
}

static void t_database(void) {
    char dp[64];
    nodus_witness_t *w = setup_witness(dp);

    /* the S22 rung */
    CHECK(nodus_witness_db_migrate_v2s22(w) == 0);
    uint32_t ver = 0;
    CHECK(nodus_witness_db_schema_version(w, &ver) == 0 &&
          ver == NODUS_V2_SCHEMA_VERSION_S22);
    CHECK(nodus_witness_db_migrate_v2s22(w) == 0);             /* idempotent */
    CHECK(nodus_witness_db_s22_shape_ok(w) == 1);
    int gate = -1;
    CHECK(nodus_witness_db_s22_trie_capture(w, &gate) == 0 && gate == 0);

    /* the third gate at 0: the governance triggers write nothing */
    ins_prop(w, 28, 100, 5, 50, 1);
    ins_vote(w, 28, 100, 1, 1);
    CHECK(scalar(w, "SELECT COUNT(*) FROM v2_trie_dirty WHERE leg >= 14") == 0);
    sql(w, "DELETE FROM v2_gov_votes");
    sql(w, "DELETE FROM v2_gov_proposals");

    /* the HF-11 trie edge: the first two gates must be 1 */
    sql(w, "BEGIN IMMEDIATE");
    CHECK(nodus_witness_v2_trie_g8_edge(w) == -1);              /* gates 0 */
    sql(w, "UPDATE v2_trie_state SET capture = 1 WHERE id = 1");
    sql(w, "UPDATE v2_trie_state_g7 SET capture = 1 WHERE id = 1");
    sql(w, "INSERT INTO v2_trie_dirty (leg, key) VALUES (14, x'00')");
    CHECK(nodus_witness_v2_trie_g8_edge(w) == -1);        /* dirty row of 14 */
    sql(w, "DELETE FROM v2_trie_dirty WHERE leg >= 14");
    CHECK(nodus_witness_v2_trie_g8_edge(w) == 0);
    sql(w, "COMMIT");
    CHECK(nodus_witness_db_s22_trie_capture(w, &gate) == 0 && gate == 1);
    CHECK(scalar(w, "SELECT COUNT(*) FROM v2_trie_roots WHERE leg IN (14, 15)")
          == 2);
    uint8_t r14a[64], r15a[64];
    CHECK(nodus_witness_v2_trie_leg_root(w, 14, r14a) == 0);
    CHECK(nodus_witness_v2_trie_leg_root(w, 15, r15a) == 0);

    /* the flush of both legs equals a full rebuild */
    sql(w, "BEGIN IMMEDIATE");
    ins_prop(w, 28, 100, 5, 5000, 2);       /* inserted descending: 28 first */
    ins_prop(w, 5, 200, 100, 5000, 3);
    ins_prop(w, 7, 300, 1, 9999, 4);
    ins_vote(w, 5, 200, 9, 3);              /* voters inserted descending */
    ins_vote(w, 5, 200, 4, 1);
    ins_vote(w, 5, 200, 6, 2);
    CHECK(scalar(w, "SELECT COUNT(*) FROM v2_trie_dirty WHERE leg = 14") == 3);
    CHECK(scalar(w, "SELECT COUNT(*) FROM v2_trie_dirty WHERE leg = 15") == 3);
    CHECK(nodus_witness_v2_trie_flush_for_generation(w, NODUS_RT_GEN_GOV) == 0);
    CHECK(scalar(w, "SELECT COUNT(*) FROM v2_trie_dirty WHERE leg >= 14") == 0);
    uint8_t r14b[64], r15b[64], inc[64], full[64];
    CHECK(nodus_witness_v2_trie_leg_root(w, 14, r14b) == 0 &&
          memcmp(r14a, r14b, 64) != 0);
    CHECK(nodus_witness_v2_trie_leg_root(w, 15, r15b) == 0 &&
          memcmp(r15a, r15b, 64) != 0);
    CHECK(nodus_witness_v2_trie_build_leg(w, 14, inc, full) == 0 &&
          memcmp(inc, full, 64) == 0 && memcmp(full, r14b, 64) == 0);
    CHECK(nodus_witness_v2_trie_build_leg(w, 15, inc, full) == 0 &&
          memcmp(inc, full, 64) == 0 && memcmp(full, r15b, 64) == 0);
    /* a flush below the GOV generation while the third gate is 1 is a fault */
    CHECK(nodus_witness_v2_trie_flush_for_generation(w, NODUS_RT_GEN_SLASH)
          == -1);

    /* proposals ending at a height: ascending proposal-key bytes */
    nodus_rt_gov_prop_t *ps = NULL;
    size_t np = 0;
    CHECK(nodus_rt_gov_proposals_ending_at(w, 5000, &ps, &np) == 0 && np == 2);
    CHECK(ps[0].pkey[3] == 5 && get64(ps[0].pkey + 4) == 200 &&
          ps[0].new_value == 100 && ps[0].nonce == 9 &&
          ps[0].proposal_height == 5000 && ps[0].proposer[0] == 3 &&
          ps[0].tx_hash[0] == 0x83);
    CHECK(ps[1].pkey[3] == 28 && get64(ps[1].pkey + 4) == 100);
    free(ps);
    CHECK(nodus_rt_gov_proposals_ending_at(w, 4999, &ps, &np) == 0 &&
          np == 0 && ps == NULL);
    /* the votes of one proposal: ascending voter, one proposal only */
    nodus_rt_gov_vote_t *vs = NULL;
    size_t nv = 0;
    uint8_t k5[12];
    pkey(k5, 5, 200);
    CHECK(nodus_rt_gov_votes_of(w, k5, &vs, &nv) == 0 && nv == 3);
    CHECK(vs[0].voter[0] == 4 && vs[0].option == 1 &&
          vs[1].voter[0] == 6 && vs[1].option == 2 &&
          vs[2].voter[0] == 9 && vs[2].option == 3);
    free(vs);
    uint8_t k28[12];
    pkey(k28, 28, 100);
    CHECK(nodus_rt_gov_votes_of(w, k28, &vs, &nv) == 0 && nv == 0);
    free(vs);

    /* a failed bind in a governance reader is a FAULT, never absent, zero
     * or an empty list (blue team row A2, after 90ad78eec) */
    t_bind_faults(w, k5);

    /* a final status is written once, moves the leaf, and takes the
     * proposal out of the tally's reach */
    CHECK(nodus_rt_gov_set_status(w, k5, 1) == -1);             /* not final */
    CHECK(nodus_rt_gov_set_status(w, k5, DNAC_GOV_STATUS_PASSED) == 0);
    CHECK(nodus_rt_gov_set_status(w, k5, DNAC_GOV_STATUS_FAILED) == -1);
    CHECK(nodus_witness_v2_trie_flush_for_generation(w, NODUS_RT_GEN_GOV) == 0);
    {
        uint8_t r14c[64];
        CHECK(nodus_witness_v2_trie_leg_root(w, 14, r14c) == 0 &&
              memcmp(r14b, r14c, 64) != 0);
        CHECK(nodus_witness_v2_trie_build_leg(w, 14, inc, full) == 0 &&
              memcmp(full, r14c, 64) == 0);
    }
    CHECK(nodus_rt_gov_proposals_ending_at(w, 5000, &ps, &np) == 0 &&
          np == 1);
    free(ps);

    /* the history row of a passed proposal, through the adapter */
    uint8_t tx[64];
    memset(tx, 0xAB, sizeof(tx));
    CHECK(nodus_rt_gov_history_create(w, 5, 12345, 100, 5000, 9, tx) == 0);
    CHECK(scalar(w, "SELECT COUNT(*) FROM chain_config_history WHERE "
                    "param_id = 5 AND effective_block = 12345 AND "
                    "new_value = 100 AND commit_block = 5000 AND "
                    "proposal_nonce = 9") == 1);
    CHECK(nodus_rt_gov_history_create(w, 5, 12345, 7, 5000, 9, tx) == 1);
    CHECK(scalar(w, "SELECT new_value FROM chain_config_history WHERE "
                    "param_id = 5 AND effective_block = 12345") == 100);
    sql(w, "COMMIT");

    /* the single-use input, the activation height and the lagging-binary
     * read of plan step 8 */
    uint64_t rows = 99, a = 0, eff = 0;
    uint8_t id = 0;
    CHECK(nodus_chain_config_id_rows(w, 5, &rows) == 0 && rows == 1);
    CHECK(nodus_chain_config_id_rows(w, 28, &rows) == 0 && rows == 0);
    CHECK(nodus_chain_config_gov_activation(w, &a) == 1);
    ins_hist(w, DNAC_CFG_RULESET_GEN_GOV, 7777);
    CHECK(nodus_chain_config_gov_activation(w, &a) == 0 && a == 7777);
    ins_hist(w, (int)NODUS_CC_ECON_EPOCH_LENGTH, 0);   /* the band is known */
    CHECK(nodus_chain_config_unknown_row_due(w, UINT64_MAX, &id, &eff) == 0);
    ins_hist(w, 40, 600);
    CHECK(nodus_chain_config_unknown_row_due(w, 599, &id, &eff) == 0);
    CHECK(nodus_chain_config_unknown_row_due(w, 600, &id, &eff) == 1 &&
          id == 40 && eff == 600);
    ins_hist(w, 250, 300);
    CHECK(nodus_chain_config_unknown_row_due(w, 300, &id, &eff) == 1 &&
          id == 250 && eff == 300);
    CHECK(nodus_chain_config_unknown_row_due(w, 299, &id, &eff) == 0);
    ins_hist(w, 28, 100);
    /* 28 (the storage-offline setting) is KNOWN to this build, in the
     * ordinary and in the id-29 test build alike: a committed row of it
     * stops nothing */
    CHECK(nodus_chain_config_unknown_row_due(w, 100, &id, &eff) == 0);
    ins_hist(w, 29, 100);
    {
        /* 29 is unknown to this build unless it is the id-29 test build */
        const int r = nodus_chain_config_unknown_row_due(w, 100, &id, &eff);
#ifdef DNAC_TEST_KNOWS_ID_29
        CHECK(r == 0);
#else
        CHECK(r == 1 && id == 29 && eff == 100);
#endif
    }
    /* the tally re-judge of a DEFINED id (coordinator correction): the
     * admission rules re-run on the facts at T. Param 9 (RULESET_GEN2):
     * single use + HF-2 active + effective not at a boundary. */
    {
        const uint64_t T = 200000, D2v = (uint64_t)DNAC_CFG_RULESET_GEN2_D2;
        const uint64_t eff9 = T + 40000 + 2;
        /* the re-judge's verdict, printed when it is not the expected one
         * (-1 refused, 0 valid, -2 node fault) */
#define RJ(want, ...) do { \
        int rj_ = nodus_witness_v2_gov_rejudge(w, __VA_ARGS__); \
        if (rj_ != (want)) { \
            fprintf(stderr, "rejudge returned %d, expected %d at %s:%d\n", \
                    rj_, (want), __FILE__, __LINE__); \
            printf("rejudge returned %d, expected %d at %s:%d\n", rj_, \
                   (want), __FILE__, __LINE__); \
            fflush(stdout); exit(1); } } while (0)
        w->chain_config_cache_warm = false;
        /* HF-2 not active yet: the proposal that was valid when HF-2 was
         * (or would be) on is refused at T */
        RJ(-1, 9, NODUS_RT_GEN_GOV, T, D2v, eff9, 1);
        ins_hist(w, 7, 1);                       /* HF2_ACTIVE on from 1 */
        w->chain_config_cache_warm = false;
        RJ(0, 9, NODUS_RT_GEN_GOV, T, D2v, eff9, 1);
        /* a wrong literal, a boundary effective: refused */
        RJ(-1, 9, NODUS_RT_GEN_GOV, T, D2v + 1, eff9, 1);
        /* param 9's rule (c) refuses when H-1 is an epoch boundary
         * (nodus_witness_chain_config.c CC_PARAM_RULESET_GEN2), so the
         * boundary case is effective = k*E + 1; effective = k*E itself is
         * valid for param 9 */
        RJ(-1, 9, NODUS_RT_GEN_GOV, T, D2v, 2 * E_LEN * 1000 + 1, 1);
        RJ(0, 9, NODUS_RT_GEN_GOV, T, D2v, 2 * E_LEN * 1000, 1);
        /* the single-use row of the id appears (an earlier proposal of the
         * same tally phase passed): the later one is refused, and the
         * history key it would use stays untouched */
        ins_hist(w, 9, eff9 + 3);
        w->chain_config_cache_warm = false;
        RJ(-1, 9, NODUS_RT_GEN_GOV, T, D2v, eff9, 1);
        CHECK(scalar(w, "SELECT COUNT(*) FROM chain_config_history WHERE "
                        "param_id = 9") == 1);
        /* TARGET_ACTIVE_COUNT above the active-set ceiling */
        RJ(-1, 4, NODUS_RT_GEN_GOV, T,
           (uint64_t)NODUS_V2_ACTIVE_SET_MAX + 1, eff9, 1);
        RJ(0, 4, NODUS_RT_GEN_GOV, T, (uint64_t)NODUS_V2_ACTIVE_SET_MAX,
           eff9, 1);
        /* storage-offline rule (plan §5.6), a real database: "setting 28
         * is defined at h" is a row of 28 with a value in [3, 72] and
         * effective_block <= h, h the height of the block judged; the
         * re-judge reads it at its tally height. Expected values from the
         * plan, row planted at effective A = 300000 (value 24). */
        {
            const uint64_t A28 = 300000;
            const uint64_t e28 = A28 + 40000 + 2;
            uint8_t d = 7;
            w->chain_config_cache_warm = false;
            CHECK(nodus_chain_config_storage_limit_defined(w, A28, &d) == 0 &&
                  d == 0);                               /* no row at all */
            CHECK(nodus_chain_config_storage_limit_defined(w, 0, &d) == 0 &&
                  d == 0);
            RJ(-1, 28, NODUS_RT_GEN_GOV, A28, 24, e28, 1);  /* undefined */
            ins_hist_v(w, 28, 24, A28);
            w->chain_config_cache_warm = false;
            CHECK(nodus_chain_config_storage_limit_defined(w, A28 - 1, &d)
                  == 0 && d == 0);                       /* A - 1: not yet */
            CHECK(nodus_chain_config_storage_limit_defined(w, A28, &d) == 0 &&
                  d == 1);                               /* A: defined */
            CHECK(nodus_chain_config_storage_limit_defined(w, A28 + 1, &d)
                  == 0 && d == 1);
            CHECK(nodus_chain_config_storage_limit_defined(w, I64MAX, &d)
                  == 0 && d == 1);
            CHECK(nodus_chain_config_storage_limit_defined(w, 0, &d) == 0 &&
                  d == 0);
            /* the re-judge at the tally height: at A - 1 the id is still
             * undefined (the stateful line refuses), at A and later the
             * value decides; a row exists and does not refuse */
            RJ(-1, 28, NODUS_RT_GEN_GOV, A28 - 1, 24, e28, 1);
            RJ(0, 28, NODUS_RT_GEN_GOV, A28, 24, e28, 1);
            RJ(0, 28, NODUS_RT_GEN_GOV, A28 + 9, 3, e28, 1);
            RJ(0, 28, NODUS_RT_GEN_GOV, A28 + 9, 72, e28, 1);
            RJ(-1, 28, NODUS_RT_GEN_GOV, A28, 2, e28, 1);
            RJ(-1, 28, NODUS_RT_GEN_GOV, A28, 73, e28, 1);
            RJ(-1, 28, NODUS_RT_GEN_SLASH, A28, 24, e28, 1);  /* generation 7 */
            /* a read that cannot be answered is a fault, never an answer */
            d = 7;
            CHECK(nodus_chain_config_storage_limit_defined(NULL, A28, &d)
                  == -1);
        }
#undef RJ
    }
    teardown_witness(w, dp);
    /* storage-offline rule (plan §5.6): a FIRST row of 28 whose value is
     * outside [3, 72] (2, 73) leaves 28 undefined at every height — the
     * re-judge keeps refusing it, a row exists so single use also holds. One
     * fresh database per value (a chain could not hold a later in-range row
     * of an undefined id, so there is none). */
    {
        static const uint64_t FIRST[] = { 2, 73 };
        for (size_t i = 0; i < sizeof(FIRST) / sizeof(FIRST[0]); i++) {
            char dp2[64];
            nodus_witness_t *w2 = setup_witness(dp2);
            uint8_t d = 7;
            ins_hist_v(w2, 28, FIRST[i], 5000);
            w2->chain_config_cache_warm = false;
            CHECK(nodus_chain_config_storage_limit_defined(w2, 4999, &d) == 0 &&
                  d == 0);
            CHECK(nodus_chain_config_storage_limit_defined(w2, 5000, &d) == 0 &&
                  d == 0);
            CHECK(nodus_chain_config_storage_limit_defined(w2, I64MAX, &d)
                  == 0 && d == 0);
            CHECK(nodus_witness_v2_gov_rejudge(w2, 28, NODUS_RT_GEN_GOV, 5000,
                                               24, 90000, 1) == -1);
            teardown_witness(w2, dp2);
        }
    }
    printf("  J. database: S22, gates, legs L14/L15, tally access   OK\n");
}

#endif /* NODUS_EVM_ENABLED */

int main(void) {
    printf("test_gov_vote (epoch length %llu)\n", (unsigned long long)E_LEN);
    t_tally();
    t_class();
    t_effective();
    t_propose_rules();
    t_storage_defined();
    t_transition();
    t_param27();
    t_root_v9();
#ifdef NODUS_EVM_ENABLED
    t_runtime();
    t_hooks();
    t_cc_exec();
    t_database();
#else
    printf("  G-J. SKIPPED: built without NODUS_EVM_ENABLED (generation 8 "
           "is EVM-only) — NOT a pass of the runtime, hook and database "
           "sections\n");
#endif
    printf("test_gov_vote: ALL OK\n");
    return 0;
}
