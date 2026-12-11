/**
 * @file nodus_witness_ss_joiner.h
 * @brief State sync SS-4: the joiner's driver - the syncer, the ABCI
 *        application and the finishing hand-off tied together (plan
 *        docs/plans/approved/2026-12-10-statesync.md §5.4 items 1-7, §2.3
 *        DV-16, §5.5).
 *
 * SANS-I/O. The joiner owns no socket and no thread. The host (the witness
 * loop of nodus_witness_v2_join.c, or a test) supplies:
 *   - the p2p rows (`send`, `broadcast`, `stop_peer_for_error`) and the
 *     monotonic clock of `cmt_ss_host_t`;
 *   - the state provider rows (`app_hash`, `state`, `commit`,
 *     `release_handle`): the light-verified AppHash of header S+1 and the
 *     objects the hand-off stores;
 *   - `open_restore` / `close_restore` of the adapter (the schema-only
 *     restore database of the joiner's scratch directory);
 *   - `finish`: after a restore VERIFIED (nodus_ss_restore_finish equal to
 *     the light-verified AppHash), the host runs the backfill walk onto the
 *     restore database (nodus_witness_ss_join.h glue over nodus_ss_bf_run),
 *     the durable unit (nodus_ss_unit_write), closes the database and adopts
 *     it (nodus_ss_unit_adopt: the rename is the only adoption step).
 * `nodus_ss_joiner_tick` runs the syncer once; the host calls it from its
 * loop and after every received message, and waits until the deadline it
 * returns.
 *
 * WHAT IS FIXED HERE. The syncer is always built with
 * `reject_advertisers_of_invalid` set (DV-16 as the plan writes it), whatever
 * the caller's config says; the adapter's failed-work bound answers ABORT, so
 * a join that keeps meeting invalid snapshots stops and reports
 * (NSJ_FAILED, `nodus_ss_joiner_reason`) instead of restoring fresh variants
 * forever. A join that never starts costs nothing: nothing in the witness
 * creates a joiner unless the node was started to join by state sync.
 *
 * Copyright (c) 2026 nocdem - SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_WITNESS_SS_JOINER_H
#define NODUS_WITNESS_SS_JOINER_H

#include "witness/nodus_witness_ss_app.h"

#include "dnac/cmt_ss_syncer.h"

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    NSJ_RUNNING = 0,
    NSJ_DONE    = 1,     /* restored, `finish` succeeded, adopted            */
    NSJ_FAILED  = 2      /* see nodus_ss_joiner_reason                       */
} nsj_status_t;

typedef struct {
    cmt_ss_config_t  ss;      /* syncer config (DV-16 is forced on)          */
    nodus_ss_app_cfg_t app;   /* adapter config (open/close_restore set)     */
    /** Rows used from `io`: send, broadcast, stop_peer_for_error, app_hash,
     *  state, commit, release_handle, mono / mono_ctx; all with `io.ctx`.
     *  The ABCI rows are the adapter's, whatever `io` holds. */
    cmt_ss_host_t    io;
    /** Called ONCE after a verified restore, with the restored database
     *  handed out of the adapter (ownership of `res->R` passes: the callee
     *  closes or adopts it) and the syncer's result (`sync->state`,
     *  `sync->commit`: the provider's objects, still owned by the joiner,
     *  valid for the call only). 0 = adopted; non-zero = the join failed. */
    int (*finish)(void *ctx, nodus_ss_app_result_t *res,
                  const cmt_ss_result_t *sync);
    void *finish_ctx;
} nodus_ss_joiner_cfg_t;

typedef struct nodus_ss_joiner nodus_ss_joiner_t;

/** NULL on a bad config (a NULL required row / callback) or allocation
 *  failure. Starts the syncer's discovery wait now. */
nodus_ss_joiner_t *nodus_ss_joiner_new(const nodus_ss_joiner_cfg_t *cfg);
void nodus_ss_joiner_free(nodus_ss_joiner_t *j);

/** The syncer, for the reactor glue (add_snapshot / add_chunk / add_peer /
 *  remove_peer) and for tests. */
cmt_ss_syncer_t *nodus_ss_joiner_syncer(nodus_ss_joiner_t *j);

/** One step. `*deadline_ns` (may be NULL) = the earliest pending deadline on
 *  the host's monotonic clock (INT64_MAX when nothing is pending). */
nsj_status_t nodus_ss_joiner_tick(nodus_ss_joiner_t *j, int64_t *deadline_ns);

nsj_status_t nodus_ss_joiner_status(const nodus_ss_joiner_t *j);

/** Why a failed join failed: the syncer's reason (cmt_ss_fail_t) or
 *  NSJ_FAIL_FINISH when the `finish` callback refused; text for the log. */
#define NSJ_FAIL_FINISH ((cmt_ss_fail_t)100)
cmt_ss_fail_t nodus_ss_joiner_reason(const nodus_ss_joiner_t *j,
                                     const char **detail);

/** The adapter (failed-work counters, tests). */
nodus_ss_app_t *nodus_ss_joiner_app(nodus_ss_joiner_t *j);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_WITNESS_SS_JOINER_H */
