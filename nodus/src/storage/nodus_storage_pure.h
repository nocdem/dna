/**
 * @file nodus_storage_pure.h
 * @brief The storage functions a program WITHOUT a witness database needs,
 *        moved unchanged out of nodus_witness_v2_storage.c (the position →
 *        height map) and nodus_witness_storage_segment_export.c (one 0x72
 *        sample read from a held segment file). The second of those files
 *        is in the Linux-only source list (it needs the block store), so a
 *        Windows program could not link the sample function there; the
 *        first compiles on Windows but carries the witness database. This
 *        pair needs neither. The witness calls them through this header
 *        (nodus_witness_v2_storage.h and nodus_witness_storage_segment.h
 *        include it); nothing about their behaviour changed by the move.
 *
 * DETERMINISM: no clock, no locale, no randomness, no unordered result;
 * the same inputs give the same bytes on every platform.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_STORAGE_PURE_H
#define NODUS_STORAGE_PURE_H

#include "witness/nodus_witness_storage_probe.h"   /* nodus_stprobe_code_t */

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Position → height within the eligible blocks (pure): the blocks of
 *  ks[0..n) (k strictly ascending) in ascending height; position p is
 *  height (ks[p / P] − 1)·P + 1 + p % P. @return 0 / -1 (out of range,
 *  a non-ascending list, overflow). */
int nodus_storage_eligible_height(const uint64_t *ks, size_t n,
                                  uint64_t position, uint64_t *height_out);

/** 1 iff epoch (H, H+E] is in grace for a member whose grace_until (the
 *  value frozen with storage_set(H), i.e. AFTER the update at H) is
 *  `grace_until`: H < grace_until. Pure. */
int nodus_storage_in_grace(uint64_t H, uint64_t grace_until);

/* ── The storage-offline rule (chain setting 28 STORAGE_FAIL_LIMIT) ──────
 *
 * Decisions: docs/plans/decisions/2026-12-25-storage-offline-rule.md,
 * 2026-12-25-storage-offline-limit-24.md (L is the value of setting 28,
 * never compiled in), build conditions docs/plans/2026-12-25-storage-
 * offline-build-conditions.md §2 (the settlement table built here); it
 * changes sentences K2, K5, K5a, K9 of 2026-10-05-storage-reward-is-for-
 * archive.md from the first height at which a row of setting 28 is in
 * effect.
 *
 * The rule in force at a height X is a pure function of ONE committed
 * fact: the latest row of setting 28 with effective_block <= X (found or
 * not) and its value. NO ROW, or a value outside [3, 72], is the OLD rule
 * — {limit 3, return 15, no pay in grace, no waiting to be seen} — whose
 * every output is today's, byte for byte. A row of 28 with a value in
 * [3, 72] is the NEW rule at L = value, including L = 3 (paid in grace,
 * counting in grace, return line L + 11): "3" is NOT the old rule.
 *
 * Which height governs which thing (plan §1.2): everything about epoch
 * (H, H+E] — the question list, the verdict, the weight, the counter
 * step — follows the rule at H; everything about WHO HOLDS FILES at
 * boundary X (the eligible members of set(X), the selector) follows the
 * rule at X. A caller never mixes the two.
 *
 * DETERMINISM: integers only; no clock; the same inputs give the same
 * outputs on every platform and in every program (node, light program). */
#define NODUS_STORAGE_RULE_LIMIT_MIN   3u    /* = DNAC_CFG_MIN_STORAGE_FAIL_LIMIT */
#define NODUS_STORAGE_RULE_LIMIT_MAX   72u   /* = DNAC_CFG_MAX_STORAGE_FAIL_LIMIT */
#define NODUS_STORAGE_RULE_OLD_LIMIT   3u    /* = DNA_V2_STORAGE_FAIL_LIMIT       */
#define NODUS_STORAGE_RULE_OLD_RETURN  15u   /* = NODUS_STORAGE_FAIL_RETURN       */

typedef struct {
    uint32_t fail_limit;      /* L: counter >= L = skipped for placement;
                               * the old rule's is 3                      */
    int      paid_in_grace;   /* 1 = the NEW rule: a member in grace is
                               * asked over its hold list, an OK epoch is
                               * paid and the running counter goes on; 0 =
                               * the old rule (grace: not asked, weight 0,
                               * counter unchanged)                       */
} nodus_storage_rule_t;

/** The rule from the reader's answer. `have_row` = the reader found a row
 *  of setting 28 with effective_block <= X (nodus_chain_config_get_u64
 *  returned 0; a default value is NEVER passed as a row), `value` its
 *  value. @return 0; *out is the old rule for no row or a value outside
 *  [3, 72], else {value, 1}. -1 only for a NULL `out`. */
int nodus_storage_rule_of(int have_row, uint64_t value,
                          nodus_storage_rule_t *out);

/** The three outcomes of an epoch for one member (the values of
 *  nodus_storage_verdict_t in nodus_witness_v2_storage.h, asserted equal
 *  there). */
typedef enum {
    NODUS_ST_EPOCH_NO_EVIDENCE = 0,
    NODUS_ST_EPOCH_OK          = 1,
    NODUS_ST_EPOCH_NOT_OK      = 2
} nodus_storage_epoch_t;

/** The counter after one SETTLED epoch (the table of the build
 *  conditions §2; the old rule: K5 + K5a exactly as before, the grace
 *  and NO_EVIDENCE gates folded in). `old` the live counter, `hold` 1 iff
 *  the member held files in the epoch (P x held_union(m, H) > 0 — the
 *  member's own weight BEFORE the grace gate), `in_grace` 1 iff
 *  nodus_storage_in_grace(H, grace_until). Not called under a failed F1
 *  floor (nothing moves). New rule, STEP(old) = old + 1 when old <= L + 10,
 *  else L + 11 (a counter above L + 11, possible after a vote that
 *  lowers L, comes down to L + 11):
 *    hold, OK (in grace or not)            -> 0
 *    hold, NOT OK, not in grace            -> STEP
 *    hold, NOT OK, in grace                -> old == 0 ? 0 : STEP
 *    hold, NO_EVIDENCE                     -> old
 *    no hold, old >= L, OK (presence)      -> old <= L + 10 ? old + 1 : 0
 *    no hold, old >= L, NOT OK             -> STEP
 *    no hold, old >= L, NO_EVIDENCE        -> old
 *    no hold, old <  L                     -> old
 *  (for no hold, grace makes no difference). A skipped member therefore
 *  waits at L + 11 and only an OK epoch resets it. */
uint32_t nodus_storage_fail_streak_step(const nodus_storage_rule_t *rule,
                                        uint32_t old, int hold,
                                        int in_grace,
                                        nodus_storage_epoch_t verdict);

/** 1 iff a validator asks this member the PRESENCE question in epoch
 *  (H, H+E] (build conditions §3 "Package 4"): the rule at H is the NEW
 *  rule (paid_in_grace; the old rule asks no member without a hold list),
 *  the member's FROZEN counter in set(H) (`frozen_counter`, not the live
 *  registry value the settlement later steps) is at or above L, and its
 *  hold list for H is empty (`n_hold` = 0: the list the asking and the
 *  answering side both compute with nodus_witness_storage_eligible_
 *  segments). A member with a hold list is asked over it (the files
 *  question), a member below L with no hold list is not asked at all. The
 *  answer that makes the bit 1 for this question alone is code 9 (nothing
 *  to answer for) in time from the registered key
 *  (nodus_stprobe_answer_bit, nodus_witness_storage_probe.h). Pure. */
int nodus_storage_presence_question(const nodus_storage_rule_t *rule,
                                    uint32_t frozen_counter, size_t n_hold);

/** 1 iff the member's blocks count in W (and so may be paid) in this
 *  epoch: not in grace; or in grace under the new rule AND the verdict is
 *  OK. The old rule never counts a member in grace. Called after the
 *  verdict (plan §1.3: W is summed behind the verdicts). */
int nodus_storage_weight_counts(const nodus_storage_rule_t *rule,
                                int in_grace, nodus_storage_epoch_t verdict);

/** 1 iff grace removes the member from the list it is asked over (the
 *  eligible list / the probe list of epoch (H, H+E]): the member is in
 *  grace and the rule does not pay in grace. Under the new rule a member
 *  in grace is asked like everybody else. */
int nodus_storage_grace_gate(const nodus_storage_rule_t *rule, uint64_t H,
                             uint64_t grace_until);

/**
 * One 0x72 SAMPLE for height h from the held segment of h in `dir`:
 * header(h+1) and part index (x mod B, mod the part count — bytes doc §6)
 * with its proof, appended at *off exactly as
 * nodus_stprobe_sample_from_store would. @return NODUS_STPROBE_OK,
 * NODUS_STPROBE_REF_NOT_HELD (the segment is not held here),
 * NODUS_STPROBE_REF_FAULT.
 */
nodus_stprobe_code_t nodus_seg_probe_sample(const char *dir,
                                            const uint8_t x[64], uint64_t B,
                                            uint64_t h, uint8_t *out,
                                            size_t cap, size_t *off);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_STORAGE_PURE_H */
