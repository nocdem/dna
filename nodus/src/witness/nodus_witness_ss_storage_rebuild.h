/**
 * @file nodus_witness_ss_storage_rebuild.h
 * @brief State sync PO-1: rebuild the storage-assignment family of a
 *        restored node from rooted inputs only (fresh rendezvous).
 *
 * Governing plan: docs/plans/approved/2026-12-10-statesync.md §3.3 PO-1
 * ("Storage assignment = fresh rendezvous"), §5.4 item d (the storage
 * family, window S - 2E..S), §6 row T-SA.
 *
 * ── THE RULE ────────────────────────────────────────────────────────────
 *  At every generation-6 boundary B the current rows of segment k are
 *  HRW(eligible(set(B)), R(B), key(k)) for every segment published at or
 *  before B (PO-1 induction). This function evaluates that closed form at
 *  the three window boundaries X in {S - 2E, S - E, S} with the SAME
 *  functions the chain uses: dna_v2_segment_assign_key,
 *  dna_v2_segment_holders_hrw (the one total order: score, then
 *  fingerprint) and dna_v2_segment_score. Nothing here scores or orders.
 *
 * ── ROOTED INPUTS (read, never written) ─────────────────────────────────
 *   v2_storage_sets / v2_storage_set_members for X in the window (the
 *     members, their fail_streak), via nodus_witness_storage_set_get;
 *   chain_config_history param 25 (copies) via
 *     nodus_witness_storage_copies_at, param 24 via
 *     nodus_witness_storage_gen6_at;
 *   v2_storage_segments (k, root, published_height).
 *
 * ── WHAT IT WRITES (the five tables of PO-1 "What restore must
 *    reproduce") ─────────────────────────────────────────────────────────
 *   (i)   v2_storage_assign: every current row (to_h IS NULL) with its
 *         score; plus, for readers with from_h <= X < to_h, X in the
 *         window, the plan's PROPOSAL: one row per (k, member) interval
 *         inside the window, from_h = the first window boundary of the
 *         interval, to_h = the window boundary where it ended (NULL when
 *         it is current). A replaying node's from_h may be OLDER than the
 *         first window boundary (the original insert height); answers for
 *         X >= S - 2E are equal, the from_h column is not.
 *   (ii)  v2_storage_held: current rows per member (members with none
 *         have no row).
 *   (iii) v2_storage_assign_basis = eligible(set(S)); v2_storage_assign_
 *         state = (R(S), S, xfer 0).
 *   (iv)  v2_storage_member_epoch for the epochs S - E and S, one row for
 *         EVERY member of the epoch's set (zero counts included - a
 *         missing row is a settlement fault): held_union = rows held at
 *         the epoch + segments the member held at the previous boundary
 *         and no longer holds; n_new = segments it newly holds; both
 *         counted only over segments published at or before epoch - E
 *         (K9a) and only for members of set(epoch). The S - 2E row is not
 *         produced: it needs the assignment at S - 3E, outside the
 *         window (plan: "needs HRW at S - 2E, S - E and S").
 *
 * ── PRECONDITIONS (checked; a violation returns -1, nothing written) ────
 *   S is a multiple of DNAC_EPOCH_LENGTH, S >= 3E, param 24 is in effect
 *   at S - 2E (so S >= B1 + 2E: S - 2E is not before the generation-6
 *   edge), the target tables are empty, set(S - 2E), set(S - E), set(S)
 *   exist, and no segment is published after S. Because answers for
 *   X < S - 2E are not rebuilt, nodus_witness_storage_member_ks(H) is
 *   equal to a replaying node's for H in {S - E, S} (it reads rows at H
 *   and H - E); H = S - 2E reads S - 3E and is not.
 *
 * The caller owns the transaction (the restore's durable unit); this
 * function only brackets its own writes in a SAVEPOINT so a failure
 * leaves the five tables as they were.
 */
#ifndef NODUS_WITNESS_SS_STORAGE_REBUILD_H
#define NODUS_WITNESS_SS_STORAGE_REBUILD_H

#include "witness/nodus_witness.h"

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Rebuild the storage-assignment family at snapshot height S (see the
 *  header comment for the contract). @return 0 on success, -1 on a
 *  violated precondition, malformed rooted input or a database error. */
int nodus_witness_ss_storage_rebuild(nodus_witness_t *w, uint64_t S);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_WITNESS_SS_STORAGE_REBUILD_H */
