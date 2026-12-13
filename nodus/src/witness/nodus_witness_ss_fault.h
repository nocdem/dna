/**
 * @file nodus_witness_ss_fault.h
 * @brief State sync SS-5: named crash points for the T-CR tests (plan
 *        docs/plans/approved/2026-12-10-statesync.md section 5.5, section 6
 *        row T-CR). TEST ONLY: compiled only under -DQGP_FAULT_INJECT=ON
 *        (nodus/CMakeLists.txt, never in a Release build); without it
 *        NSS_FAULT_POINT is an empty expression and nothing of this file is
 *        in the binary.
 *
 * A point is a place in the restore / adoption path where a process can
 * die between two durable steps: the test arms ONE name and the Nth time
 * the point is reached the process ends at once with `_exit(NSS_FAULT_EXIT)`
 * - no atexit handler, no flush, no sqlite close - which is what a kill -9
 * leaves behind. The test forks a child for each point and asserts the
 * sentinel exit status, so a point that was never reached cannot pass
 * (false-pass guard).
 *
 * Named points (each documents where it sits):
 *   restore.chunk_apply   nss_dec_feed, one hit per fed chunk, after its rows
 *                         were written and before the savepoint is released
 *   restore.rebuild       nodus_ss_restore_finish, after each rebuild step:
 *                         1 pools, 2 evm, 3 storage assignment, 4 keyed tries
 *                         (the restore transaction is open)
 *   backfill.row          nodus_ss_bf_store_emit, after a row is written and
 *                         before its batch commits
 *   unit.before_commit    nodus_ss_unit_write, all rows written, COMMIT not
 *                         yet issued
 *   unit.after_commit     nodus_ss_unit_write, after COMMIT
 *   adopt.before_rename   nodus_ss_unit_adopt, sidecars removed, rename not
 *                         yet done
 *   adopt.after_rename    nodus_ss_unit_adopt, after the rename
 *   start.offline_kept    nodus_cmt_node_init (nodus_witness_cmt_node.c), a
 *                         start that KEEPS the offline state sync height
 *                         (empty block store, key > 0, DV-10), before any
 *                         block is saved
 *
 * Besides nss_fault_arm, a process is armed by the environment variable
 * NODUS_FAULT_SS_POINT=<name>[:<nth>] (read once, at the first point
 * reached; ignored when a point is already armed). An armed hit writes one
 * line "QGP_FAULT_INJECT: state sync crash point <name> hit <n>, exit 77"
 * to stderr before it ends the process.
 *
 * Copyright (c) 2026 nocdem - SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_WITNESS_SS_FAULT_H
#define NODUS_WITNESS_SS_FAULT_H

#ifdef QGP_FAULT_INJECT

#ifdef __cplusplus
extern "C" {
#endif

/** The exit status of a process ended by an armed point. */
#define NSS_FAULT_EXIT 77

/** Arm `name`: its `nth` (1-based) hit ends the process. One point at a
 *  time; arming replaces the previous one and resets the counter. NULL
 *  disarms. */
void nss_fault_arm(const char *name, unsigned nth);

/** Reached by the code. Returns unless `name` is armed and this is the
 *  armed hit, when the process ends with _exit(NSS_FAULT_EXIT). */
void nss_fault_point(const char *name);

#ifdef __cplusplus
}
#endif

#define NSS_FAULT_POINT(name) nss_fault_point(name)

#else

#define NSS_FAULT_POINT(name) ((void)0)

#endif /* QGP_FAULT_INJECT */

#endif /* NODUS_WITNESS_SS_FAULT_H */
