/**
 * @file nodus_witness_ss_pools.h
 * @brief State sync SS-4: verification of the shielded-pool tables of a
 *        restored database (plan docs/plans/approved/2026-12-10-statesync.md
 *        §3.2 row `v2_pool_notes, v2_pool_nullifiers`, §5.4 item 3 d/f,
 *        U-13; K24 item 2: "a stored root is never proof").
 *
 * `v2_pool_notes` and `v2_pool_nullifiers` are class A rows shipped in the
 * stream; the roots they must reproduce live in `v2_pools` (note_root,
 * frontier, note_count, nul_root, nul_count), which the CORE state root
 * covers through `pools_root`. This module recomputes them from the rows:
 *   1. `nodus_witness_v2_pool_load` (existing): per pool, the stored
 *      frontier, count and root verify each other (root recomputed from the
 *      frontier equals the stored root) and the derived tables' tips agree
 *      with the counters;
 *   2. the note tree is REBUILT: the commitments of `v2_pool_notes` in
 *      position order (contiguous from 0, every one 32 canonical bytes) are
 *      appended through `shielded_tree_append`; the rebuilt root must equal
 *      the stored `note_root` and the persisted frontier must equal the
 *      rebuilt filled-subtree digests (canonical blob);
 *   3. the nullifier log: `nodus_witness_v2_pools_startup_check` (existing,
 *      composes under the caller's transaction) replays every
 *      NDS.PNUL.v1 step in order against `nul_root` / `nul_count`.
 * Nothing is repaired or written.
 *
 * Copyright (c) 2026 nocdem — SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_WITNESS_SS_POOLS_H
#define NODUS_WITNESS_SS_POOLS_H

#include "witness/nodus_witness.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Verify every pool of `R` against its rows (above). A database with no
 *  pool row passes trivially. @return 0 verified, 1 a pool disagrees with
 *  its rows (`detail`, when non-NULL, says which), -1 local failure. */
int nodus_ss_pools_verify(nodus_witness_t *R, char *detail, size_t detail_cap);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_WITNESS_SS_POOLS_H */
