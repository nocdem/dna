/**
 * @file nodus_witness_ss_fill.h
 * @brief State sync SS-R: the ONE-TIME FILL of the retained change-height
 *        pairs (plan docs/plans/approved/2026-12-10-statesync.md section
 *        4.3 item 3, "These rows exist today only on archive nodes for old
 *        heights; SS-R therefore includes a one-time fill: a node verifies
 *        the change-height chain by the walk itself ... and stores the
 *        rows").
 *
 * WHY. The retention tick (nodus_witness_ss_r1store.h, which runs on EVERY
 * node) keeps the pairs of every height the node still holds; it cannot
 * recover those below the block-store base. Until the fill has run on a
 * non-archive node, only the archives can serve R1 or be examined as
 * witnesses (plan 4.4). The fill is tied to the settings below because the
 * 0x62 channel it walks over is registered only when state_sync_serve or
 * state_sync_join is on: pairs pruned BEFORE the tick first ran on a node
 * are restored by the fill once one of the settings is turned on. A gap the
 * tick finds later (its watermark behind the block-store base) clears the
 * marker and writes a gap row; the finished fill notices the missing marker
 * and walks again, and a fill that is RUNNING at that moment (it holds the
 * older target) writes its rows but not its marker (nss_fill_drain) and
 * walks again to the new base. A gap found while a fill runs with a target
 * equal to the current base also costs one such re-walk (one of the
 * NSS_FILL_ATTEMPTS): the gap row cannot tell the two cases apart.
 *
 * WHAT. A node with state_sync_serve / state_sync_join on, a chain database
 * and a block-store base above the initial height, and no fill marker, runs
 * the R1 walk from the genesis anchor to the base against its peers (the
 * same walk a joiner runs; nodus_witness_ss_r1.h) on ONE worker thread, and
 * keeps the verified pairs in memory. The witness LOOP then drains them into
 * `cmt_ss_r1` in bounded batches (the retention tick's pattern: outside any
 * open transaction, a few rows per call) and writes the marker row
 * (NSS_R1_ROW_FILL) LAST. The worker never writes the live database (a
 * second writer on it could make the consensus loop's own BEGIN hit
 * SQLITE_BUSY); it only reads the genesis document through a private
 * read-only connection.
 *
 * IDEMPOTENT ACROSS RESTARTS. The marker is the last write, every row is an
 * INSERT OR REPLACE: a restart before the marker walks and writes again to
 * the same rows; a restart after it does nothing. BOUNDED: the walk has a
 * request budget, the loop drains at most NSS_FILL_BATCH rows per call, and
 * a failed attempt waits NSS_FILL_RETRY_MS before the next, at most
 * NSS_FILL_ATTEMPTS per process.
 *
 * Copyright (c) 2026 nocdem - SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_WITNESS_SS_FILL_H
#define NODUS_WITNESS_SS_FILL_H

#include <sqlite3.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "witness/nodus_witness.h"
#include "witness/nodus_witness_ss_r1mem.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NSS_FILL_BATCH      32u        /* rows written per loop call        */
#define NSS_FILL_ATTEMPTS    3u        /* walks per process                  */
#define NSS_FILL_RETRY_MS  120000      /* after a failed walk                */
#define NSS_FILL_CHECK_MS   60000      /* between looks at "is a fill due"   */

/** Whether the fill marker row is present (false also when the table does not
 *  exist). */
bool nss_fill_marker(sqlite3 *db);

/**
 * Write up to `max_rows` retained pairs of `mem`, from index `*cursor`, in
 * ONE transaction; advance `*cursor`. When the last pair is written the
 * marker row is written in the same transaction and `*done` is true, UNLESS
 * the gap row is present in that transaction (the retention tick found a gap
 * below the block-store base while the fill ran with its older target,
 * nss_r1store_note_gap): then the rows are kept, no marker is written and
 * `*gapped` is true (with `*done`), so the caller runs the fill again with
 * the new base. A transaction already open on `db` is never joined: -1 with
 * nothing written. Idempotent (INSERT OR REPLACE).
 * @return 0 / -1 (nothing was committed).
 */
int nss_fill_drain(sqlite3 *db, nss_r1_mem_t *mem, size_t *cursor,
                   size_t max_rows, uint64_t block_protocol, bool *done,
                   bool *gapped);

/** From the witness tick (loop thread). A no-op unless a fill is due. */
void nodus_witness_ss_fill_tick(nodus_witness_t *w);
/** At witness close: stops the worker, frees everything. NULL-safe. */
void nodus_witness_ss_fill_free(nodus_witness_t *w);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_WITNESS_SS_FILL_H */
