/**
 * @file nodus_witness_ss_worker.h
 * @brief State sync SS-1: the snapshot producer's trigger and worker thread
 *        (plan docs/plans/approved/2026-12-10-statesync.md §5.1 items 3, 4, 6,
 *        7).
 *
 * WHEN (item 3). Only at S % E == 0, every `snapshot_interval_epochs` epochs
 * ((S / E) % I == 0), S >= 3E, the key generation at S >= 7 and the storage
 * generation-6 rule in effect at S - 2E (S >= B1 + 2E; the same predicate the
 * restorer's PO-1 rebuild applies, nodus_witness_ss_storage_rebuild.c).
 * Settings: nodus_witness_config_t.snapshot_interval_epochs (0 = OFF, the
 * default) and .snapshot_keep. With the interval 0 no worker exists: the hook
 * returns before it reads anything.
 *
 * WHERE (item 4). The block-saved hook (nodus_cmt_blockexec_set_block_saved_
 * hook) fires on the witness loop AFTER the commit of block S, the state save
 * and the pruning, with no transaction open, before block S + 1 starts - so
 * the hook is the one moment the committed state IS state S. On the loop
 * thread it opens ONE read-only connection, begins a read transaction and
 * PINS it with its first read (a deferred BEGIN pins nothing in WAL until the
 * first read; opening the connection on the worker would race with S + 1),
 * checks inside that pinned transaction that the ledger tip is S and that
 * `v2_attendance_prereset` was captured at S, and hands the connection to
 * the worker thread. The worker never touches the live handle, a consensus
 * table or any state of the witness: it produces files from the pinned
 * snapshot (nodus_ss_produce_pinned) and prunes old snapshots. One job at a
 * time: a snapshot due while the worker is busy is skipped (logged), never
 * queued - the next due boundary produces the next one.
 *
 * EVIDENCE (item 6, AD-7). The encoder's host callback (nss_enc_host_t)
 * answers each committed evidence hash of the window from (1) the blocks of
 * the pinned snapshot's block store (one scan of the window, duplicate-vote
 * items marshalled, light-client-attack items recognised and skipped - the
 * operator's clarification 2026-12-10), then (2) `v2_evidence_body_cache`
 * (items committed at or below the restore height of a restored node). A hash
 * found in neither is NOT skipped: the answer is "unavailable" and the
 * snapshot is not produced, so a producer never ships a stream with a silent
 * hole. (The restorer's side of completeness cannot be closed within the
 * approved bytes - see the report; it is not decided here.)
 *
 * DETERMINISM / SAFETY. Nothing here writes a consensus table or any table
 * of the live database; the connection is SQLITE_OPEN_READONLY. The worker is
 * node-local and read by no block execution.
 *
 * Copyright (c) 2026 nocdem — SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_WITNESS_SS_WORKER_H
#define NODUS_WITNESS_SS_WORKER_H

#include "witness/nodus_witness.h"
#include "witness/nodus_witness_cmt_host.h"
#include "witness/nodus_witness_ss_stream.h"

#include <sqlite3.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Why a block-saved call did not hand a job to the worker (tests assert the
 *  reason, not just "nothing happened"). */
typedef enum {
    NSW_SUBMITTED = 0,       /* a pinned connection went to the worker      */
    NSW_OFF,                 /* no worker (interval 0 / not created)        */
    NSW_NOT_DUE,             /* S is not a snapshot height of the settings  */
    NSW_GENERATION,          /* key generation < 7 or storage rule not yet  */
    NSW_BUSY,                /* the worker still runs the previous job      */
    NSW_NOT_PINNED,          /* tip or prereset boundary != S in the pinned
                              * transaction: the committed state moved      */
    NSW_LOCAL                /* connection / allocation failure             */
} nsw_result_t;

const char *nsw_result_name(int r);

/** Pure schedule rule of item 3: S is a boundary, at or above 3E, on the
 *  interval. `interval` 0 is never due. */
bool nodus_ss_schedule_due(uint64_t S, uint64_t E, unsigned interval);

/** Evidence host over the pinned connection `db` (item 6). Scans the block
 *  store window once and keeps what the committed set needs; `limits` bound
 *  the block decode storage (the node's own host limits). Free with
 *  nodus_ss_evhost_free. NULL on failure. */
typedef struct nodus_ss_evhost nodus_ss_evhost_t;
nodus_ss_evhost_t *nodus_ss_evhost_new(sqlite3 *db, uint64_t S,
                                       int64_t min_evidence_height,
                                       const nodus_cmt_host_limits_t *limits);
nss_enc_host_t nodus_ss_evhost_enc_host(nodus_ss_evhost_t *h);
void nodus_ss_evhost_free(nodus_ss_evhost_t *h);

typedef struct nodus_ss_worker nodus_ss_worker_t;

/** Create the worker (and its thread) for the database of `w`. NULL when
 *  `w->config.snapshot_interval_epochs` is 0 (production off: nothing is
 *  created) or on failure. `limits` = the node's block decode limits. */
nodus_ss_worker_t *nodus_ss_worker_new(nodus_witness_t *w,
                                       const nodus_cmt_host_limits_t *limits);

/** Like _new with the directory and chunk size given (tests). */
nodus_ss_worker_t *nodus_ss_worker_new_ex(const char *db_path,
                                          const char *snap_dir,
                                          unsigned interval, unsigned keep,
                                          size_t chunk_size,
                                          const nodus_cmt_host_limits_t *limits);

/** The block-saved entry, ON THE LOOP THREAD (see the file header). Safe to
 *  call with a NULL worker or a NULL witness. @return a nsw_result_t. */
int nodus_ss_worker_after_block(nodus_witness_t *w);

/** Hand an already pinned connection to the worker. The worker owns `db`
 *  from here (it ends the transaction and closes the connection). @return
 *  NSW_SUBMITTED, NSW_BUSY (the caller keeps `db`) or NSW_LOCAL. */
int nodus_ss_worker_submit_pinned(nodus_ss_worker_t *wk, sqlite3 *db,
                                  uint64_t S);

/** Wait until no job runs and none is queued (tests, shutdown). */
void nodus_ss_worker_wait_idle(nodus_ss_worker_t *wk);

/** Snapshots produced / failed so far (tests). */
void nodus_ss_worker_counts(nodus_ss_worker_t *wk, unsigned *produced,
                            unsigned *failed, unsigned *skipped_busy);

/** Stops the thread after the running job and frees the worker. NULL ok. */
void nodus_ss_worker_free(nodus_ss_worker_t *wk);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_WITNESS_SS_WORKER_H */
