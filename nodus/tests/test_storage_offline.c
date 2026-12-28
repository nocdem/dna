/**
 * @file nodus/tests/test_storage_offline.c
 * @brief Storage-offline rule (chain setting 28 STORAGE_FAIL_LIMIT), package
 *        1 — the pure part: the rule from a row, the counter step against a
 *        frozen copy of today's step and against the settlement table, the
 *        weight / W and question-list gates, and the selector with the
 *        limit as an argument.
 *
 * Governing text: docs/plans/approved/2026-12-25-storage-offline.md §1.3,
 * §1.5, §8.1 tests A, B, C (and its "Operator clarifications" of
 * 2026-12-26 and 2026-12-28); docs/plans/2026-12-25-storage-offline-
 * build-conditions.md §1 (L = 24 beside the listed values) and §2 (THE
 * TABLE: every expected value below is written from that table, or from
 * the plan's arithmetic, never read off the code).
 *
 * ── WHAT IT PROVES ──────────────────────────────────────────────────────
 *  A  nodus_storage_rule_of: no row, a value of 0, 1, 2, 73 and UINT64_MAX
 *     with a row are the OLD rule {3, no pay in grace}; 3, 4, 24, 72 with
 *     a row are the NEW rule at that L — a row of 3 is the NEW rule, not
 *     the old one. A NULL output is refused.
 *  B0 THE OLD RULE EQUALS TODAY'S CODE. The test carries a VERBATIM frozen
 *     copy of today's counter step (nodus_storage_fail_streak_next as it
 *     stood before the change) and of today's settlement-loop gates (a
 *     member in grace is skipped, a NO_EVIDENCE member is skipped, then the
 *     step with had_eligible = weight > 0 and ok = verdict OK). For every
 *     counter 0..20 (and 31, 100, 1000, UINT32_MAX - 1, UINT32_MAX) x hold
 *     {0, 1} x grace {0, 1} x verdict {NO_EVIDENCE, OK, NOT_OK} the three
 *     ways of getting the old rule (no row; a row of 2; a row of 73) and
 *     the exported nodus_storage_fail_streak_next give the frozen value.
 *     The old rule never counts a member in grace in W and always removes
 *     it from the list it is asked over; both equal today's gate.
 *  B  THE NEW RULE, step by step, at L = 3, 4, 24, 72: (1) literal
 *     anchors for L = 24 and L = 3 written from the table; (2) a second,
 *     independently written reading of the table (a class per row, no
 *     shared helper with the code) compared for every counter 0..L + 15 x
 *     hold x grace x verdict; (3) the shape claims of the table: a
 *     counter of 0 is not moved by a NOT OK in grace, nothing below L is
 *     moved without files, nothing moves with no evidence, the counter
 *     never exceeds L + 11 by a step and a counter above L + 11 (after a
 *     vote that lowers L) comes down to L + 11, the epoch that brings a
 *     skipped member to L + 11 does not itself reset it, only an OK epoch
 *     does; a member that holds nothing, skipped, in grace, seen at L + 3
 *     gives L + 4 (not 0).
 *  C  SETTLEMENT COMPOSED (pure): a small epoch of members with holds in
 *     blocks, grace flags and verdicts: W is summed behind the verdicts
 *     with nodus_storage_weight_counts, shares are floor(budget x w / W)
 *     (written here with 128-bit integers), counters by the step. In
 *     grace and OK: exact share and counter 0; in grace and failed (NOT OK
 *     and NO_EVIDENCE): nobody else's share differs by one unit from the
 *     same epoch WITHOUT that member; every member in grace and failed: W =
 *     0, nothing paid; the same inputs under the OLD rule: a member in
 *     grace is never in W. The budget is required > 0 and every expected
 *     share > 0 (a pool of 0 pays nothing in both worlds).
 *  D  THE LISTS: the question list gate (nodus_storage_grace_gate) at
 *     H = grace_until - 1, grace_until and grace_until + 1 under both
 *     rules.
 *  E  CHAINS OF EPOCHS (counter sequences with the real selector): five
 *     members, 24 files, copies 3, a frozen counter per boundary. Two
 *     members switched off a few epochs apart, the second taking over
 *     older files of the first while off: at L = 24 the first is dropped
 *     when its counter reaches 24, its files move at that boundary and
 *     only then; the second takes them over in grace, where its counter
 *     stays 0 (it goes off inside a grace with counter 0 and is counted
 *     only after that grace); both end parked at 35 = L + 11 while off; a
 *     parked member that is NOT seen stays at 35 and holds nothing; one
 *     that is seen returns to 0 and is placed again at the next boundary.
 *     The model of this part takes the counter that settles an epoch to
 *     be the one frozen at the next boundary (it leaves out the two
 *     epochs that separate an epoch from its settlement: the chain
 *     adds them to every time here, it changes no order).
 *  F  THE SELECTOR (dna_v2_segment_holders_hrw) with the limit as an
 *     argument: counters {0, 3, 23, 24, 35, 71, 72} at L = 3, 4, 24, 36,
 *     72, 73 give the eligible members by "counter < L" (written here),
 *     the holders equal an independent recomputation (filter, then the
 *     rank order of dna_v2_segment_score / dna_v2_hrw_rank_cmp by
 *     insertion), a limit of 0 is refused, and L = 3 equals the result of
 *     the old constant.
 *  G  THE PRESENCE QUESTION (package 4), nodus_storage_presence_question:
 *     no question under the old rule (no row, a voted 2, a voted 73) for
 *     any counter and any hold list; under the new rule at L = 3 (a row of
 *     3 is the new rule), 4, 24, 72 a question iff the frozen counter is at
 *     or above L AND the hold list is empty, for every counter 0..L + 15
 *     and a huge one; a NULL rule asks nothing.
 *
 * ── FLAGS / ENVIRONMENT ─────────────────────────────────────────────────
 *  register_witness_test (NODUS_WITNESS_INTERNAL_API); no environment, no
 *  database, no file, no clock, no network. Parts A..G are pure; the
 *  settlement and the height on a REAL database are test_storage_offline_db
 *  (tests C and D of the plan, §8.1). Epoch-length agnostic (every
 *  height is a multiple of an arbitrary E = 1000 here; nothing reads
 *  DNAC_EPOCH_LENGTH). Run at E = 720 and E = 15: identical.
 *
 * ── WHAT IT LEAVES BEHIND ───────────────────────────────────────────────
 *  Nothing.
 *
 * ── HOW IT CAN PASS FALSELY ─────────────────────────────────────────────
 *  - B2 and the literal anchors are written from the table; if the table
 *    itself is wrong the test is wrong with it (the table is the khan's
 *    decision, build conditions §2).
 *  - C and E build their world with the step and the gates under test; a
 *    wrong gate that is also wrong in the world model would pass. The
 *    literal numbers of C (333 / 500 / ...) and of E (24, 35, 36) are
 *    arithmetic done by hand and do not come from the code.
 *  - Part E leaves out the two epochs between an epoch and its
 *    settlement and the one-epoch trail of placement (the engine's, tested
 *    by test_storage_b2.c and by the harness); it proves the ORDER of
 *    events of the counter and the placement, not their absolute heights.
 *  - This file touches no database. That the node reads the row at H for the
 *    verdict and at B for the placement, and that the settlement and the
 *    placement of a real chain follow the table, is proven by
 *    test_storage_offline_db.c (settlement through
 *    nodus_witness_storage_boundary_apply, the height) and
 *    test_storage_hrw.c (the rule at a boundary). Part C here is the pure
 *    composition of the table, not the settlement of a database.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "storage/nodus_storage_pure.h"
#include "witness/nodus_witness_v2_storage.h"

#include "dnac/dnac.h"
#include "dnac/ledger_roots_v2.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_checks = 0;
static int g_fail = 0;

#define CHECK(cond, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fail++; \
        fprintf(stderr, "CHECK failed at %s:%d: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fputc('\n', stderr); \
    } \
} while (0)

#define NE   NODUS_ST_EPOCH_NO_EVIDENCE
#define OK_  NODUS_ST_EPOCH_OK
#define NOK  NODUS_ST_EPOCH_NOT_OK

/* ══════════════════════════════════════════════════════════════════════
 * The FROZEN copy of today's code. Verbatim from
 * nodus_witness_v2_storage.c nodus_storage_fail_streak_next and from the
 * settlement loop of st_settle as they stood at base bb45d4ef1 (DNA_V2_
 * STORAGE_FAIL_LIMIT 3, NODUS_STORAGE_FAIL_RETURN 15). Never edited to
 * follow the code: if the old rule must change, that is a consensus
 * change and this copy is the thing that says so.
 * ══════════════════════════════════════════════════════════════════════ */
#define FROZEN_FAIL_LIMIT   3u
#define FROZEN_FAIL_RETURN  15u

static uint32_t frozen_next(uint32_t old, int had_eligible, int ok) {
    if (had_eligible && ok) return 0u;               /* K5a: even at ≥ 3  */
    if (old >= FROZEN_FAIL_LIMIT) {                  /* skipped (K5)      */
        if (old >= FROZEN_FAIL_RETURN - 1u) return 0u;
        return old + 1u;
    }
    if (!had_eligible) return old;
    return old + 1u;                                 /* weight, NOT OK    */
}

/* the loop of st_settle: grace -> skip, NO_EVIDENCE -> skip, else step
 * with had_eligible = weight > 0 (a member in grace had weight 0, but it
 * is skipped before the step) */
static uint32_t frozen_loop(uint32_t old, int hold, int in_grace, int v) {
    if (in_grace) return old;
    if (v == NE) return old;
    return frozen_next(old, hold, v == OK_);
}

/* ══════════════════════════════════════════════════════════════════════
 * A — the rule from a row
 * ══════════════════════════════════════════════════════════════════════ */
static void part_a(void) {
    nodus_storage_rule_t r;
    CHECK(nodus_storage_rule_of(0, 0, NULL) == -1, "A: NULL out refused");
    /* no row: whatever value the caller holds is not a row */
    const uint64_t junk[] = { 0, 3, 24, 72, 73, UINT64_MAX };
    for (size_t i = 0; i < sizeof(junk) / sizeof(junk[0]); i++) {
        memset(&r, 0xA5, sizeof(r));
        CHECK(nodus_storage_rule_of(0, junk[i], &r) == 0 &&
              r.fail_limit == 3u && r.paid_in_grace == 0,
              "A: no row (value %llu) is the old rule",
              (unsigned long long)junk[i]);
    }
    /* a row, value outside 3..72: the old rule, NOT an error */
    const uint64_t bad[] = { 0, 1, 2, 73, 74, 100, 1000, UINT64_MAX };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        memset(&r, 0xA5, sizeof(r));
        CHECK(nodus_storage_rule_of(1, bad[i], &r) == 0 &&
              r.fail_limit == 3u && r.paid_in_grace == 0,
              "A: a row of %llu has no effect (old rule)",
              (unsigned long long)bad[i]);
    }
    /* a row inside 3..72: the new rule at L; L = 3 is the NEW rule */
    for (uint64_t v = 3; v <= 72; v++) {
        memset(&r, 0xA5, sizeof(r));
        CHECK(nodus_storage_rule_of(1, v, &r) == 0 &&
              r.fail_limit == (uint32_t)v && r.paid_in_grace == 1,
              "A: a row of %llu is the new rule at L = %llu",
              (unsigned long long)v, (unsigned long long)v);
    }
}

/* ══════════════════════════════════════════════════════════════════════
 * B0 — the old rule equals today's code
 * ══════════════════════════════════════════════════════════════════════ */
static void part_b0(void) {
    nodus_storage_rule_t rules[3];
    (void)nodus_storage_rule_of(0, 0, &rules[0]);     /* no row           */
    (void)nodus_storage_rule_of(1, 2, &rules[1]);     /* a row of 2       */
    (void)nodus_storage_rule_of(1, 73, &rules[2]);    /* a row of 73      */
    uint32_t olds[32];
    size_t n = 0;
    for (uint32_t o = 0; o <= 20; o++) olds[n++] = o;
    olds[n++] = 31u; olds[n++] = 100u; olds[n++] = 1000u;
    olds[n++] = UINT32_MAX - 1u; olds[n++] = UINT32_MAX;
    size_t compared = 0;
    for (int ri = 0; ri < 3; ri++)
        for (size_t oi = 0; oi < n; oi++)
            for (int hold = 0; hold <= 1; hold++)
                for (int gr = 0; gr <= 1; gr++)
                    for (int v = 0; v <= 2; v++) {
                        const uint32_t want = frozen_loop(olds[oi], hold, gr, v);
                        const uint32_t got = nodus_storage_fail_streak_step(
                            &rules[ri], olds[oi], hold, gr,
                            (nodus_storage_epoch_t)v);
                        compared++;
                        CHECK(got == want,
                              "B0: rule %d old %u hold %d grace %d verdict "
                              "%d: frozen %u, step %u", ri,
                              (unsigned)olds[oi], hold, gr, v,
                              (unsigned)want, (unsigned)got);
                    }
    /* the exported old-rule function: the frozen step, for the two
     * verdicts it knows, outside grace */
    for (size_t oi = 0; oi < n; oi++)
        for (int hold = 0; hold <= 1; hold++)
            for (int ok = 0; ok <= 1; ok++) {
                const uint32_t want = frozen_next(olds[oi], hold, ok);
                const uint32_t got =
                    nodus_storage_fail_streak_next(olds[oi], hold, ok);
                compared++;
                CHECK(got == want, "B0: fail_streak_next(%u, %d, %d): "
                      "frozen %u, got %u", (unsigned)olds[oi], hold, ok,
                      (unsigned)want, (unsigned)got);
            }
    CHECK(compared > 1000, "B0: the comparison actually ran (%zu)", compared);
    /* the two gates of the old rule: grace removes a member from the
     * question list and from W, whatever the verdict */
    for (int ri = 0; ri < 3; ri++) {
        for (int gr = 0; gr <= 1; gr++)
            for (int v = 0; v <= 2; v++)
                CHECK(nodus_storage_weight_counts(
                          &rules[ri], gr, (nodus_storage_epoch_t)v) == !gr,
                      "B0: old rule weight, grace %d verdict %d", gr, v);
        CHECK(nodus_storage_grace_gate(&rules[ri], 1000, 1001) == 1 &&
              nodus_storage_grace_gate(&rules[ri], 1000, 1000) == 0 &&
              nodus_storage_grace_gate(&rules[ri], 1000, 0) == 0,
              "B0: old rule question-list gate, rule %d", ri);
    }
}

/* ══════════════════════════════════════════════════════════════════════
 * B — the new rule. A second, independent reading of the build
 * conditions' table (§2): a class per row.
 * ══════════════════════════════════════════════════════════════════════ */
static uint32_t table_oracle(uint32_t L, uint32_t old, int hold, int gr,
                             int v) {
    const uint32_t park = L + 11u;
    uint32_t step = old <= L + 10u ? old + 1u : park;      /* STEP        */
    if (hold) {
        if (v == NE) return old;                  /* no evidence          */
        if (v == OK_) return 0u;                  /* OK, grace or not     */
        if (gr) return old == 0u ? 0u : step;     /* NOT OK in grace      */
        return step;                              /* NOT OK, no grace     */
    }
    if (old < L) return old;                      /* holds nothing, below */
    if (v == NE) return old;
    if (v == OK_) return old <= L + 10u ? old + 1u : 0u;   /* presence    */
    return step;
}

static void part_b(void) {
    /* (1) literal anchors, L = 24, from the table (park = 35) */
    nodus_storage_rule_t r24, r3;
    (void)nodus_storage_rule_of(1, 24, &r24);
    (void)nodus_storage_rule_of(1, 3, &r3);
#define S24(old, hold, gr, v) \
    nodus_storage_fail_streak_step(&r24, (old), (hold), (gr), (v))
#define S3(old, hold, gr, v) \
    nodus_storage_fail_streak_step(&r3, (old), (hold), (gr), (v))
    /* hold > 0, no grace */
    CHECK(S24(0, 1, 0, OK_) == 0 && S24(23, 1, 0, OK_) == 0 &&
          S24(30, 1, 0, OK_) == 0, "B: hold, no grace, OK -> 0");
    CHECK(S24(0, 1, 0, NOK) == 1 && S24(22, 1, 0, NOK) == 23 &&
          S24(23, 1, 0, NOK) == 24 && S24(34, 1, 0, NOK) == 35 &&
          S24(35, 1, 0, NOK) == 35 && S24(60, 1, 0, NOK) == 35,
          "B: hold, no grace, NOT OK -> STEP (35 is the ceiling)");
    CHECK(S24(0, 1, 0, NE) == 0 && S24(23, 1, 0, NE) == 23 &&
          S24(30, 1, 0, NE) == 30, "B: hold, no evidence -> unchanged");
    /* hold > 0, in grace */
    CHECK(S24(5, 1, 1, OK_) == 0 && S24(0, 1, 1, OK_) == 0,
          "B: hold, grace, OK -> 0");
    CHECK(S24(0, 1, 1, NOK) == 0, "B: hold, grace, NOT OK, counter 0 stays 0");
    CHECK(S24(1, 1, 1, NOK) == 2 && S24(23, 1, 1, NOK) == 24 &&
          S24(35, 1, 1, NOK) == 35, "B: hold, grace, NOT OK, counter > 0 steps");
    CHECK(S24(0, 1, 1, NE) == 0 && S24(7, 1, 1, NE) == 7,
          "B: hold, grace, no evidence -> unchanged");
    /* hold = 0, old >= L */
    CHECK(S24(24, 0, 0, OK_) == 25 && S24(30, 0, 1, OK_) == 31 &&
          S24(34, 0, 0, OK_) == 35 && S24(35, 0, 0, OK_) == 0 &&
          S24(35, 0, 1, OK_) == 0 && S24(50, 0, 0, OK_) == 0,
          "B: no hold, old >= L, OK (seen): +1 up to 35, at 35 -> 0, grace "
          "makes no difference");
    CHECK(S24(24, 0, 0, NOK) == 25 && S24(34, 0, 1, NOK) == 35 &&
          S24(35, 0, 0, NOK) == 35 && S24(60, 0, 0, NOK) == 35,
          "B: no hold, old >= L, NOT OK: STEP, parked at 35");
    CHECK(S24(24, 0, 0, NE) == 24 && S24(35, 0, 1, NE) == 35,
          "B: no hold, old >= L, no evidence -> unchanged");
    /* hold = 0, old < L: nothing, whatever the verdict */
    for (int v = 0; v <= 2; v++)
        for (int gr = 0; gr <= 1; gr++)
            CHECK(S24(0, 0, gr, (nodus_storage_epoch_t)v) == 0 &&
                  S24(23, 0, gr, (nodus_storage_epoch_t)v) == 23,
                  "B: no hold, old < L -> unchanged (v %d gr %d)", v, gr);
    /* the extra case: skipped, in grace, seen at L + 3 gives L + 4 */
    CHECK(S24(27, 0, 1, OK_) == 28, "B: skipped member in grace seen at L+3 "
          "gives L+4, not 0");
    /* the same anchors at L = 3 (park = 14): a row of 3 is the new rule */
    CHECK(S3(2, 1, 0, NOK) == 3 && S3(13, 1, 0, NOK) == 14 &&
          S3(14, 1, 0, NOK) == 14 && S3(3, 0, 0, NOK) == 4 &&
          S3(13, 0, 0, OK_) == 14 && S3(14, 0, 0, OK_) == 0 &&
          S3(14, 0, 0, NOK) == 14, "B: L = 3 anchors (park 14)");
    /* the old rule DIFFERS from a row of 3 exactly where the plan says:
     * today a skipped counter at 14 goes to 0 whatever the verdict; the
     * new rule at 3 parks it unless it was seen; in grace the new rule
     * counts and the old one does not */
    nodus_storage_rule_t old;
    (void)nodus_storage_rule_of(0, 0, &old);
    CHECK(nodus_storage_fail_streak_step(&old, 13, 0, 0, NOK) == 14 &&
          nodus_storage_fail_streak_step(&old, 14, 0, 0, NOK) == 0 &&
          S3(14, 0, 0, NOK) == 14,
          "B: old rule returns a skipped counter at 14 (any verdict); a row "
          "of 3 parks it");
    CHECK(nodus_storage_fail_streak_step(&old, 5, 1, 1, NOK) == 5 &&
          S3(5, 1, 1, NOK) == 6,
          "B: old rule leaves a counter in grace; a row of 3 steps it");
#undef S24
#undef S3

    /* (2) the independent reading, for every input, at several L */
    const uint32_t Ls[] = { 3, 4, 12, 24, 36, 71, 72 };
    size_t compared = 0;
    for (size_t li = 0; li < sizeof(Ls) / sizeof(Ls[0]); li++) {
        nodus_storage_rule_t r;
        (void)nodus_storage_rule_of(1, Ls[li], &r);
        for (uint32_t old = 0; old <= Ls[li] + 15u; old++)
            for (int hold = 0; hold <= 1; hold++)
                for (int gr = 0; gr <= 1; gr++)
                    for (int v = 0; v <= 2; v++) {
                        const uint32_t want =
                            table_oracle(Ls[li], old, hold, gr, v);
                        const uint32_t got = nodus_storage_fail_streak_step(
                            &r, old, hold, gr, (nodus_storage_epoch_t)v);
                        compared++;
                        CHECK(got == want, "B: L %u old %u hold %d grace %d "
                              "verdict %d: table %u, step %u",
                              (unsigned)Ls[li], (unsigned)old, hold, gr, v,
                              (unsigned)want, (unsigned)got);
                    }
    }
    CHECK(compared > 1500, "B: the table comparison ran (%zu)", compared);

    /* (3) the shape claims of the table, as properties */
    for (size_t li = 0; li < sizeof(Ls) / sizeof(Ls[0]); li++) {
        const uint32_t L = Ls[li], park = L + 11u;
        nodus_storage_rule_t r;
        (void)nodus_storage_rule_of(1, L, &r);
        for (uint32_t old = 0; old <= L + 15u; old++) {
            /* no evidence never moves anything */
            for (int hold = 0; hold <= 1; hold++)
                for (int gr = 0; gr <= 1; gr++)
                    CHECK(nodus_storage_fail_streak_step(&r, old, hold, gr,
                                                         NE) == old,
                          "B: L %u no evidence moves %u", (unsigned)L,
                          (unsigned)old);
            /* a NOT OK step is old + 1 up to the ceiling, never above it
             * unless the counter already was above it (then it comes down) */
            const uint32_t s = nodus_storage_fail_streak_step(&r, old, 1, 0,
                                                              NOK);
            CHECK(s == (old <= park - 1u ? old + 1u : park) &&
                  s <= park, "B: L %u STEP of %u is %u", (unsigned)L,
                  (unsigned)old, (unsigned)s);
            /* the epoch that brings a skipped member to L + 11 does not
             * reset it: no-hold OK at L + 10 gives L + 11, not 0 */
            if (old == L + 10u)
                CHECK(nodus_storage_fail_streak_step(&r, old, 0, 0, OK_) ==
                      park, "B: L %u the epoch that reaches the park does "
                      "not reset", (unsigned)L);
            /* only an OK epoch resets a parked member */
            if (old >= park) {
                CHECK(nodus_storage_fail_streak_step(&r, old, 0, 0, OK_) == 0,
                      "B: L %u parked %u seen -> 0", (unsigned)L,
                      (unsigned)old);
                CHECK(nodus_storage_fail_streak_step(&r, old, 0, 0, NOK) ==
                      park, "B: L %u parked %u not seen -> %u", (unsigned)L,
                      (unsigned)old, (unsigned)park);
            }
        }
    }
    /* the weight gate of the new rule: in W when not in grace, and in
     * grace only with an OK verdict */
    for (int v = 0; v <= 2; v++) {
        CHECK(nodus_storage_weight_counts(&r24, 0,
                                          (nodus_storage_epoch_t)v) == 1,
              "B: new rule, no grace: in W (verdict %d)", v);
        CHECK(nodus_storage_weight_counts(&r24, 1,
                                          (nodus_storage_epoch_t)v) ==
              (v == OK_ ? 1 : 0), "B: new rule, grace: in W only if OK (%d)", v);
    }
    CHECK(nodus_storage_grace_gate(&r24, 1000, 1001) == 0 &&
          nodus_storage_grace_gate(&r3, 1000, 1001) == 0,
          "B: the new rule never removes a member in grace from the list");
}

/* ══════════════════════════════════════════════════════════════════════
 * C — settlement composed
 * ══════════════════════════════════════════════════════════════════════ */
typedef struct {
    uint64_t hold;           /* P x held (blocks)                         */
    uint32_t old;
    int      in_grace;
    nodus_storage_epoch_t verdict;
} cmem_t;

typedef struct {
    uint64_t weight[8], share[8], total, W;
    uint32_t counter[8];
} csettle_t;

/* the composition the node performs in st_settle: W behind the verdicts
 * (new rule) / before them (old rule: a member in grace has weight 0),
 * shares floor(budget x w / W) for OK members, counters by the step */
static void csettle(const nodus_storage_rule_t *rule, const cmem_t *m,
                    size_t n, uint64_t budget, csettle_t *out) {
    memset(out, 0, sizeof(*out));
    for (size_t i = 0; i < n; i++) {
        out->weight[i] = m[i].hold;
        if (!nodus_storage_weight_counts(rule, m[i].in_grace, m[i].verdict))
            out->weight[i] = 0;
        out->W += out->weight[i];
    }
    for (size_t i = 0; i < n; i++) {
        if (out->W > 0 && m[i].verdict == OK_ && out->weight[i] > 0) {
            out->share[i] = (uint64_t)(((unsigned __int128)budget *
                                        out->weight[i]) / out->W);
            out->total += out->share[i];
        }
        out->counter[i] = nodus_storage_fail_streak_step(
            rule, m[i].old, m[i].hold > 0, m[i].in_grace, m[i].verdict);
    }
}

static void part_c(void) {
    const uint64_t budget = 1000;
    for (int pass = 0; pass < 2; pass++) {
        const uint32_t L = pass == 0 ? 4u : 24u;
        nodus_storage_rule_t rule;
        (void)nodus_storage_rule_of(1, L, &rule);
        csettle_t s, sw;
        /* members: 0 and 1 hold 100 and are OK, outside grace; member 2
         * holds 100 and is in grace with counter 0 */
        cmem_t m[3] = {
            { 100, 0, 0, OK_ }, { 100, 2, 0, OK_ }, { 100, 0, 1, OK_ }
        };
        /* in grace and OK: weight 100, W 300, share 333 each, counter 0 */
        csettle(&rule, m, 3, budget, &s);
        CHECK(s.W == 300 && s.share[0] == 333 && s.share[1] == 333 &&
              s.share[2] == 333 && s.total == 999,
              "C L%u: in grace and OK is paid its exact share (W %llu)",
              (unsigned)L, (unsigned long long)s.W);
        CHECK(s.counter[2] == 0 && s.counter[1] == 0,
              "C L%u: in grace and OK -> counter 0", (unsigned)L);
        /* the same epoch WITHOUT member 2 */
        csettle(&rule, m, 2, budget, &sw);
        CHECK(sw.W == 200 && sw.share[0] == 500 && sw.share[1] == 500,
              "C L%u: control without the member: 500 / 500", (unsigned)L);
        /* in grace and failed (NOT OK, then NO_EVIDENCE): not in W, no
         * pay, and the others' shares are exactly those of the control */
        for (int v = 0; v <= 1; v++) {
            m[2].verdict = v == 0 ? NOK : NE;
            m[2].old = 0;
            csettle(&rule, m, 3, budget, &s);
            CHECK(s.W == 200 && s.share[0] == sw.share[0] &&
                  s.share[1] == sw.share[1] && s.share[2] == 0 &&
                  s.weight[2] == 0 && s.counter[2] == 0,
                  "C L%u: in grace and %s: not in W, no share, counter 0 "
                  "stays 0, others identical to the control", (unsigned)L,
                  v == 0 ? "NOT OK" : "no evidence");
            m[2].old = 6;
            csettle(&rule, m, 3, budget, &s);
            CHECK(s.counter[2] == (v == 0 ? 7u : 6u),
                  "C L%u: in grace, counter 6: NOT OK -> 7, no evidence -> "
                  "6 (got %u)", (unsigned)L, (unsigned)s.counter[2]);
        }
        /* every member in grace and failed: W 0, nothing is paid */
        cmem_t g[2] = { { 100, 0, 1, NOK }, { 100, 0, 1, NOK } };
        csettle(&rule, g, 2, budget, &s);
        CHECK(s.W == 0 && s.total == 0, "C L%u: all in grace and failed: "
              "W 0, nothing paid", (unsigned)L);
        /* a member that holds files outside grace and fails stays in W
         * (its share stays in the pool) */
        cmem_t f[2] = { { 100, 0, 0, OK_ }, { 100, 0, 0, NOK } };
        csettle(&rule, f, 2, budget, &s);
        CHECK(s.W == 200 && s.share[0] == 500 && s.share[1] == 0 &&
              s.total == 500 && s.counter[1] == 1,
              "C L%u: NOT OK outside grace stays in W, unpaid, counter +1",
              (unsigned)L);
    }
    /* the SAME inputs under the OLD rule: a member in grace is never in W */
    nodus_storage_rule_t old;
    (void)nodus_storage_rule_of(0, 0, &old);
    cmem_t m[3] = { { 100, 0, 0, OK_ }, { 100, 2, 0, OK_ },
                    { 100, 0, 1, OK_ } };
    csettle_t s;
    csettle(&old, m, 3, budget, &s);
    CHECK(s.W == 200 && s.share[0] == 500 && s.share[1] == 500 &&
          s.share[2] == 0 && s.counter[2] == 0,
          "C old: a member in grace is never in W and is not paid");
    m[2].old = 9;
    csettle(&old, m, 3, budget, &s);
    CHECK(s.counter[2] == 9, "C old: a counter in grace is unchanged");
    /* F1 not met is the caller's: nothing moves — not a part of this pure
     * composition (the F1 check stays in front in st_settle) */
}

/* ══════════════════════════════════════════════════════════════════════
 * D — the question-list gate around grace_until
 * ══════════════════════════════════════════════════════════════════════ */
static void part_d(void) {
    nodus_storage_rule_t o, n24;
    (void)nodus_storage_rule_of(0, 0, &o);
    (void)nodus_storage_rule_of(1, 24, &n24);
    const uint64_t gu = 5000;
    CHECK(nodus_storage_grace_gate(&o, gu - 1, gu) == 1 &&
          nodus_storage_grace_gate(&o, gu, gu) == 0 &&
          nodus_storage_grace_gate(&o, gu + 1, gu) == 0,
          "D: old rule removes a member from the list while H < grace_until");
    CHECK(nodus_storage_grace_gate(&n24, gu - 1, gu) == 0 &&
          nodus_storage_grace_gate(&n24, gu, gu) == 0 &&
          nodus_storage_grace_gate(&n24, gu + 1, gu) == 0,
          "D: the new rule asks a member in grace");
    CHECK(nodus_storage_in_grace(gu - 1, gu) == 1 &&
          nodus_storage_in_grace(gu, gu) == 0, "D: in_grace unchanged");
}

/* ══════════════════════════════════════════════════════════════════════
 * E — chains of epochs with the real selector
 * ══════════════════════════════════════════════════════════════════════ */
#define E_M    5            /* members                                    */
#define E_S    24           /* segments (all published at epoch 0)        */
#define E_R    3            /* copies                                     */

static uint8_t g_fp[E_M][64];
static uint8_t g_ak[E_S][64];

static void e_fixture(void) {
    for (int i = 0; i < E_M; i++) {
        for (int b = 0; b < 64; b++)
            g_fp[i][b] = (uint8_t)(0x40 + i * 0x20 + b * 7 + i);
        g_fp[i][0] = (uint8_t)(0x10 + i * 0x30);          /* strictly ascending */
    }
    for (int k = 0; k < E_S; k++)
        for (int b = 0; b < 64; b++)
            g_ak[k][b] = (uint8_t)(k * 29 + b * 13 + 5);
}

typedef struct {
    uint32_t counter[E_M];       /* live                                  */
    uint64_t grace_until[E_M];   /* in epochs                             */
    int      held[E_S][E_M];     /* holders at the latest boundary        */
    int      prev[E_S][E_M];     /* holders at the boundary before        */
} emodel_t;

/* boundary e: freeze the counters, place with limit L, count the files a
 * member newly holds (all segments are old) and give grace = e + n */
static int e_boundary(emodel_t *m, uint32_t L, uint64_t e) {
    memcpy(m->prev, m->held, sizeof(m->held));
    for (int k = 0; k < E_S; k++) {
        size_t idx[DNA_V2_STORAGE_HOLDERS_CAP], nh = 0;
        if (dna_v2_segment_holders_hrw(g_ak[k], (const uint8_t (*)[64])g_fp,
                                       m->counter, E_M, L, E_R, idx, &nh) != 0)
            return -1;
        memset(m->held[k], 0, sizeof(m->held[k]));
        for (size_t j = 0; j < nh; j++) m->held[k][idx[j]] = 1;
    }
    for (int i = 0; i < E_M; i++) {
        uint64_t nnew = 0;
        for (int k = 0; k < E_S; k++)
            if (m->held[k][i] && !m->prev[k][i]) nnew++;
        if (e > 1 && nnew > 0) {            /* first boundary: no grace   */
            const uint64_t g = e + nnew;
            if (g > m->grace_until[i]) m->grace_until[i] = g;
        }
    }
    return 0;
}

static int e_hold(const emodel_t *m, int i) {         /* union count      */
    int n = 0;
    for (int k = 0; k < E_S; k++)
        if (m->held[k][i] || m->prev[k][i]) n++;
    return n;
}

static int e_holds_now(const emodel_t *m, int i) {
    for (int k = 0; k < E_S; k++)
        if (m->held[k][i]) return 1;
    return 0;
}

/* settle epoch e (started at boundary e): `off[i]` the members that do not
 * answer; a member answers OK when on (files or presence), NOT OK when off.
 * A member holding nothing is only ever judged on its presence. */
static void e_settle(emodel_t *m, const nodus_storage_rule_t *rule,
                     uint64_t e, const int off[E_M]) {
    for (int i = 0; i < E_M; i++) {
        const nodus_storage_epoch_t v = off[i] ? NOK : OK_;
        m->counter[i] = nodus_storage_fail_streak_step(
            rule, m->counter[i], e_hold(m, i) > 0,
            nodus_storage_in_grace(e, m->grace_until[i]), v);
    }
}

static void part_e(void) {
    e_fixture();
    const uint32_t L = 24, park = L + 11;
    nodus_storage_rule_t rule;
    (void)nodus_storage_rule_of(1, L, &rule);
    emodel_t m;
    memset(&m, 0, sizeof(m));
    /* member 0 is off from epoch 3 to epoch 80 and then on; member 1 is
     * off from epoch 6 (three epochs later) to epoch 80; the others are on */
    const uint64_t off0 = 3, off1 = 6, back = 80;
    uint64_t dropped0 = 0, dropped1 = 0, parked0 = 0, parked1 = 0;
    uint64_t placed0 = 0;
    int moved_ok = 1;
    for (uint64_t e = 1; e <= 130; e++) {
        if (e_boundary(&m, L, e) != 0) { CHECK(0, "E: selector failed"); return; }
        if (e == 1)                       /* the guard of a dead fixture  */
            CHECK(e_holds_now(&m, 0) && e_holds_now(&m, 1),
                  "E: members 0 and 1 hold files at the first boundary");
        /* observations at the boundary (the counters are the frozen ones) */
        if (!dropped0 && e > off0 && !e_holds_now(&m, 0)) dropped0 = e;
        if (!dropped1 && e > off1 && !e_holds_now(&m, 1)) dropped1 = e;
        if (dropped0 && !placed0 && e > back && e_holds_now(&m, 0)) placed0 = e;
        int off[E_M] = { 0 };
        off[0] = e >= off0 && e < back;
        off[1] = e >= off1 && e < 110;      /* member 1 is back later      */
        e_settle(&m, &rule, e, off);
        if (!parked0 && m.counter[0] == park) parked0 = e;
        if (!parked1 && m.counter[1] == park) parked1 = e;
        /* a member that is on never has a counter above 0 for long: the
         * others stay at 0 throughout */
        for (int i = 2; i < E_M; i++)
            if (m.counter[i] != 0) moved_ok = 0;
    }
    CHECK(moved_ok, "E: a member that is always on never gets a counter");
    /* member 0: NOT OK from epoch 3 with files and no grace: the counter is
     * 1 after epoch 3 and reaches L = 24 after epoch 3 + 24 - 1 = 26; its
     * files move at the first boundary that sees 24: boundary 27 */
    CHECK(dropped0 == off0 + L, "E: member 0 is dropped at boundary %llu "
          "(L epochs after it went off), got %llu",
          (unsigned long long)(off0 + L), (unsigned long long)dropped0);
    /* member 1 went off three epochs later. At boundary 27 it takes over
     * files of member 0 and is in grace, but its counter is above 0
     * (21), so the running counter GOES ON in grace (the khan's objection O,
     * 2026-12-26): it is dropped exactly L epochs after it went off, as if
     * there were no grace: boundary 6 + 24 = 30 */
    CHECK(dropped1 == off1 + L, "E: member 1, off three epochs after member "
          "0, is dropped at boundary %llu although it took over files in "
          "grace (got %llu)", (unsigned long long)(off1 + L),
          (unsigned long long)dropped1);
    /* both wait at L + 11 = 35 while off and hold nothing there: the
     * counter after epoch e is e - off + 1, so it is 35 after epoch
     * off + 34 */
    CHECK(parked0 == off0 + park - 1, "E: member 0 reaches the park after "
          "epoch %llu (got %llu)", (unsigned long long)(off0 + park - 1),
          (unsigned long long)parked0);
    CHECK(parked1 == off1 + park - 1, "E: member 1 reaches the park after "
          "epoch %llu (got %llu)", (unsigned long long)(off1 + park - 1),
          (unsigned long long)parked1);
    /* member 0 is back at epoch 80: it is seen, goes 35 -> 0 and is placed
     * again at the next boundary (the counter frozen there is 0) */
    CHECK(placed0 == back + 1, "E: member 0 seen at epoch %llu is placed "
          "again at boundary %llu (got %llu)", (unsigned long long)back,
          (unsigned long long)(back + 1), (unsigned long long)placed0);
    /* member 1 stayed off until 110: it was not seen between 80 and 109 and
     * stayed parked; it returns at 110 */
    CHECK(m.counter[1] == 0 && m.counter[0] == 0,
          "E: after both are seen both counters are 0");
}

/* a member that goes off INSIDE a grace with counter 0 is counted only
 * after that grace (table row "hold > 0, in grace, NOT OK, counter 0
 * stays 0"; objection O). Member 0 goes off at epoch 3 and is dropped at
 * boundary 27; the member that took over the most of its files at that
 * boundary (the grace is the largest) goes off at epoch 28. */
static void part_e3(void) {
    e_fixture();
    const uint32_t L = 24;
    nodus_storage_rule_t rule;
    (void)nodus_storage_rule_of(1, L, &rule);
    emodel_t m;
    memset(&m, 0, sizeof(m));
    int x = -1;
    uint64_t gu = 0;
    for (uint64_t e = 1; e <= 27; e++) {
        if (e_boundary(&m, L, e) != 0) { CHECK(0, "E3: selector"); return; }
        int off[E_M] = { 0 };
        off[0] = e >= 3;
        e_settle(&m, &rule, e, off);
        if (e == 27) {
            CHECK(!e_holds_now(&m, 0), "E3: member 0 is dropped at 27");
            for (int i = 1; i < E_M; i++)
                if (m.grace_until[i] > gu) { gu = m.grace_until[i]; x = i; }
        }
    }
    CHECK(x > 0 && gu >= 30, "E3: a member took over at least 3 files of "
          "member 0 at boundary 27 (grace_until %llu), so that a grace of "
          "two or more epochs lies after epoch 28", (unsigned long long)gu);
    if (x < 0) return;
    CHECK(m.counter[x] == 0, "E3: the taker is at counter 0 after epoch 27");
    uint64_t dropped = 0;
    for (uint64_t e = 28; e <= 120; e++) {
        if (e_boundary(&m, L, e) != 0) { CHECK(0, "E3: selector"); return; }
        if (!dropped && !e_holds_now(&m, x)) dropped = e;
        int off[E_M] = { 0 };
        off[0] = 1;                              /* member 0 stays off     */
        off[x] = 1;                              /* the taker goes off     */
        e_settle(&m, &rule, e, off);
        if (e < gu)
            CHECK(m.counter[x] == 0, "E3: epoch %llu is in the taker's "
                  "grace (until %llu): its counter stays 0 (got %u)",
                  (unsigned long long)e, (unsigned long long)gu,
                  (unsigned)m.counter[x]);
        if (e == gu)
            CHECK(m.counter[x] == 1, "E3: the first epoch after the grace "
                  "is counted: 1 (got %u)", (unsigned)m.counter[x]);
    }
    CHECK(dropped == gu + L, "E3: the taker is dropped L epochs after its "
          "grace ended: boundary %llu (got %llu)",
          (unsigned long long)(gu + L), (unsigned long long)dropped);
}

static void part_e2(void) {
    /* a parked member that is NOT seen stays at L + 11 for as long as it
     * is off, and one that is seen returns: counters only */
    const uint32_t L = 24;
    nodus_storage_rule_t rule;
    (void)nodus_storage_rule_of(1, L, &rule);
    uint32_t c = 0;
    int hold = 1;
    for (int e = 0; e < 24; e++)                 /* 24 failed epochs        */
        c = nodus_storage_fail_streak_step(&rule, c, hold, 0, NOK);
    CHECK(c == 24, "E2: 24 failed epochs give 24 (got %u)", (unsigned)c);
    hold = 0;                                    /* files moved: holds none */
    for (int e = 0; e < 11; e++)
        c = nodus_storage_fail_streak_step(&rule, c, hold, 0, NOK);
    CHECK(c == 35, "E2: eleven more not-seen epochs park it at 35 (got %u)",
          (unsigned)c);
    for (int e = 0; e < 50; e++)
        c = nodus_storage_fail_streak_step(&rule, c, hold, 0, NOK);
    CHECK(c == 35, "E2: not seen, it stays at 35 (got %u)", (unsigned)c);
    c = nodus_storage_fail_streak_step(&rule, c, hold, 0, OK_);
    CHECK(c == 0, "E2: seen, it returns to 0 (got %u)", (unsigned)c);
    /* seen on the way (at 27): it goes on by one a step until the park,
     * the epoch that reaches 35 does not reset it, only the next OK does */
    c = 24;
    for (int e = 0; e < 11; e++)
        c = nodus_storage_fail_streak_step(&rule, c, 0, 0, OK_);
    CHECK(c == 35, "E2: seen 11 times from 24 reaches 35, not 0 (got %u)",
          (unsigned)c);
    c = nodus_storage_fail_streak_step(&rule, c, 0, 0, OK_);
    CHECK(c == 0, "E2: the next seen epoch resets it");
}

/* ══════════════════════════════════════════════════════════════════════
 * F — the selector with the limit as an argument
 * ══════════════════════════════════════════════════════════════════════ */
static void part_f(void) {
    e_fixture();
    const uint32_t ctr[E_M + 2] = { 0, 3, 23, 24, 35, 71, 72 };
    uint8_t fps[E_M + 2][64];
    for (int i = 0; i < E_M + 2; i++) {
        for (int b = 0; b < 64; b++) fps[i][b] = (uint8_t)(i * 17 + b * 3 + 1);
        fps[i][0] = (uint8_t)(0x10 + i * 0x20);        /* ascending        */
    }
    const uint32_t limits[] = { 3, 4, 24, 36, 72, 73 };
    int wrote_something = 0;
    for (size_t li = 0; li < sizeof(limits) / sizeof(limits[0]); li++) {
        const uint32_t L = limits[li];
        for (int k = 0; k < E_S; k++) {
            size_t idx[DNA_V2_STORAGE_HOLDERS_CAP], nh = 0;
            CHECK(dna_v2_segment_holders_hrw(g_ak[k], (const uint8_t (*)[64])fps,
                                             ctr, E_M + 2, L, 4, idx,
                                             &nh) == 0,
                  "F: selector refused L %u", (unsigned)L);
            /* independent recomputation: filter by "counter < L", rank by
             * the score order, top 4 */
            size_t el[E_M + 2], nel = 0;
            for (size_t i = 0; i < E_M + 2; i++)
                if (ctr[i] < L) el[nel++] = i;
            uint8_t sc[E_M + 2][64];
            for (size_t j = 0; j < nel; j++)
                CHECK(dna_v2_segment_score(g_ak[k], fps[el[j]], sc[j]) == 0,
                      "F: score");
            size_t ord[E_M + 2];
            for (size_t j = 0; j < nel; j++) ord[j] = j;
            for (size_t a = 1; a < nel; a++)             /* insertion sort */
                for (size_t b = a; b > 0 &&
                     dna_v2_hrw_rank_cmp(sc[ord[b]], fps[el[ord[b]]],
                                         sc[ord[b - 1]],
                                         fps[el[ord[b - 1]]]) > 0; b--) {
                    size_t t = ord[b]; ord[b] = ord[b - 1]; ord[b - 1] = t;
                }
            const size_t want_n = nel < 4 ? nel : 4;
            CHECK(nh == want_n, "F: L %u k %d: %zu holders, want %zu",
                  (unsigned)L, k, nh, want_n);
            for (size_t j = 0; j < nh && j < want_n; j++) {
                CHECK(idx[j] == el[ord[j]], "F: L %u k %d rank %zu",
                      (unsigned)L, k, j);
                CHECK(ctr[idx[j]] < L, "F: a holder is below the limit");
                wrote_something = 1;
            }
        }
    }
    CHECK(wrote_something, "F: some selection was made");
    /* eligible counts by the written rule: L=3 -> {0}; L=4 -> {0,3};
     * L=24 -> {0,3,23}; L=36 -> {0,3,23,24,35}; L=72 -> 6 (71 yes, 72 no);
     * L=73 -> all 7 */
    const size_t want_el[] = { 1, 2, 3, 5, 6, 7 };
    for (size_t li = 0; li < 6; li++) {
        size_t idx[DNA_V2_STORAGE_HOLDERS_CAP], nh = 0, n_el = 0;
        for (size_t i = 0; i < E_M + 2; i++) if (ctr[i] < limits[li]) n_el++;
        CHECK(n_el == want_el[li], "F: eligible count at L %u",
              (unsigned)limits[li]);
        /* with copies 16 every eligible member is a holder */
        CHECK(dna_v2_segment_holders_hrw(g_ak[0], (const uint8_t (*)[64])fps,
                                         ctr, E_M + 2, limits[li], 16, idx,
                                         &nh) == 0 && nh == want_el[li],
              "F: copies 16 returns every eligible member at L %u",
              (unsigned)limits[li]);
    }
    size_t idx[DNA_V2_STORAGE_HOLDERS_CAP], nh = 7;
    CHECK(dna_v2_segment_holders_hrw(g_ak[0], (const uint8_t (*)[64])fps, ctr,
                                     E_M + 2, 0, 4, idx, &nh) == -1 && nh == 0,
          "F: a limit of 0 is refused");
}

/* ── G: the presence question (package 4), pure ────────────────────────
 * Written from build conditions §3 "Package 4": a member is asked the
 * presence question iff the rule is the NEW rule, its FROZEN counter is at
 * or above L and its hold list is empty. Nothing else is. */
static void part_g(void) {
    /* the old rule, three ways: no row, a voted 2, a voted 73 */
    nodus_storage_rule_t olds[3];
    CHECK(nodus_storage_rule_of(0, 0, &olds[0]) == 0 &&
          nodus_storage_rule_of(1, 2, &olds[1]) == 0 &&
          nodus_storage_rule_of(1, 73, &olds[2]) == 0, "G: old rules");
    static const uint32_t ctrs[] = { 0, 2, 3, 4, 14, 15, 23, 24, 35, 36, 72,
                                     83, 1000, UINT32_MAX - 1, UINT32_MAX };
    static const size_t holds[] = { 0, 1, 5 };
    for (int r = 0; r < 3; r++)
        for (size_t c = 0; c < sizeof(ctrs) / sizeof(ctrs[0]); c++)
            for (size_t h = 0; h < 3; h++)
                CHECK(nodus_storage_presence_question(&olds[r], ctrs[c],
                                                      holds[h]) == 0,
                      "G: the old rule asks nothing (rule %d counter %u "
                      "hold %zu)", r, (unsigned)ctrs[c], holds[h]);
    CHECK(nodus_storage_presence_question(NULL, 30, 0) == 0,
          "G: NULL rule asks nothing");
    /* the new rule at L = 3, 4, 24, 72 (a row of 3 is the new rule) */
    static const uint32_t limits[] = { 3, 4, 24, 72 };
    int saw_yes = 0, saw_no_below = 0, saw_no_files = 0;
    for (size_t li = 0; li < sizeof(limits) / sizeof(limits[0]); li++) {
        const uint32_t L = limits[li];
        nodus_storage_rule_t nr;
        CHECK(nodus_storage_rule_of(1, L, &nr) == 0 && nr.paid_in_grace == 1,
              "G: the new rule at L %u", (unsigned)L);
        for (uint32_t c = 0; c <= L + 15; c++)
            for (size_t h = 0; h < 3; h++) {
                const int want = (c >= L && holds[h] == 0) ? 1 : 0;
                CHECK(nodus_storage_presence_question(&nr, c, holds[h]) ==
                      want, "G: L %u counter %u hold %zu -> %d", (unsigned)L,
                      (unsigned)c, holds[h], want);
                if (want) saw_yes = 1;
                else if (holds[h] == 0) saw_no_below = 1;
                else if (c >= L) saw_no_files = 1;
            }
        CHECK(nodus_storage_presence_question(&nr, UINT32_MAX, 0) == 1 &&
              nodus_storage_presence_question(&nr, UINT32_MAX, 1) == 0,
              "G: a huge counter, L %u", (unsigned)L);
    }
    CHECK(saw_yes && saw_no_below && saw_no_files,
          "G: the loops covered a question asked, a member below L not "
          "asked and a member with files not asked");
}

int main(void) {
    part_a();
    part_b0();
    part_b();
    part_c();
    part_d();
    part_e();
    part_e3();
    part_e2();
    part_f();
    part_g();
    if (g_fail) {
        fprintf(stderr, "test_storage_offline: %d of %d checks FAILED\n",
                g_fail, g_checks);
        return 1;
    }
    printf("test_storage_offline: %d checks passed\n", g_checks);
    return 0;
}
