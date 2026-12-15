/**
 * @file nodus_witness_ss_jrun.h
 * @brief State sync: the joiner's RUN - the worker thread, the state
 *        provider rows and the finishing hand-off of one join attempt (plan
 *        docs/plans/approved/2026-12-10-statesync.md section 5.3 items 1-3,
 *        section 5.4 items 4, 5 and 7, section 4.3 items 5 and 6, section
 *        4.4 items 3 and 4).
 *
 * WHY A WORKER. The light client, the R1 walk and the backfill walk are
 * SYNCHRONOUS: each fetch blocks until the answer to its 0x62 request has
 * been received, and the receive runs on the witness loop. So everything
 * that fetches runs on ONE worker thread (nss_bf_client is the mailbox
 * between the two, nodus_witness_ss_bfclient.h) and the loop never blocks.
 * The loop only (a) pumps the client, (b) answers the statesync reactor's
 * provider rows from a mailbox - PENDING until the worker has the answer,
 * which is what CMT_SS_ROW_PENDING exists for - and (c) installs the
 * result. The worker touches no witness field: it works on copies of what
 * the loop gave it at start, on the restore database it owns after the
 * hand-off, and on the request table.
 *
 * THE WORKER'S JOBS, in order:
 *   A  the root. R1 (automatic): the genesis document of the verified
 *      genesis-only database, anchor, and the walk to the newest height any
 *      peer advertises (phase one: it needs no snapshot, and the 30-second
 *      row deadline of the syncer could never hold it). Manual root
 *      (nodus.json state_sync_trust_height / _hash) or a stored light block:
 *      the one light client. Then the state provider is built over the
 *      chosen root source and the run is READY: the loop starts the sync.
 *   B  the provider requests of the syncer, one at a time: AppHash(S),
 *      State(S), Commit(S); for R1 each starts with prepare(S) (the
 *      detector, the recency rule). A terminal R1 outcome (ATTACK /
 *      UNRESOLVED) is latched for the loop.
 *   C  the finish, after the restore verified: the backfill walk onto the
 *      restore database, the retained R1 pairs, the durable unit; the
 *      worker closes the database and the loop renames it in
 *      (nodus_witness_v2_join_install_restored).
 *
 * DV-2. The consensus parameters of State(S) are a fixed function of the
 * genesis document (nodus_witness_ss_gdoc.h). The provider's State row
 * (asked before any chunk) carries the genesis candidate; the finish
 * replaces it, before the durable unit persists the State, by the candidate
 * the RESTORED database selects (is the generation-7 vote's row effective at
 * S+1) and checks its hash against header(S+1).ConsensusHash. The header
 * hash alone cannot select: it binds only the block fields.
 *
 * Copyright (c) 2026 nocdem - SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_WITNESS_SS_JRUN_H
#define NODUS_WITNESS_SS_JRUN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "witness/nodus_witness.h"
#include "witness/nodus_witness_ss_app.h"
#include "witness/nodus_witness_ss_r1.h"
#include "witness/nodus_witness_v2_join.h"

#include "dnac/cmt_time.h"

#ifdef __cplusplus
extern "C" {
#endif

/** One join attempt's run (= struct nss_jrun, nodus_witness.h). */
typedef struct nss_jrun nss_jrun_t;

/** Run states, read by the loop. */
#define NSS_JR_WALKING    0   /* phase A is running                          */
#define NSS_JR_READY      1   /* the root and the provider exist             */
#define NSS_JR_FAILED     2   /* phase A failed: the attempt falls back      */
#define NSS_JR_TERMINAL   3   /* ATTACK / UNRESOLVED (nss_jrun_terminal)     */

/** The parameters of a run. The defaults are production's; tests set their
 *  own through nss_jrun_params_set (process-wide, single test process). */
typedef struct {
    uint64_t epoch_length;          /* E: DNAC_EPOCH_LENGTH                   */
    int64_t  evidence_window_n;     /* N: DNAC_HF10_MAX_AGE_BLOCKS            */
    int64_t  recent_window;         /* an honest pruned node's retention
                                     * (120 960 = 7 paydays), plan 4.4 item 2 */
    int64_t  recent_margin;         /* its margin                             */
    uint64_t block_protocol;        /* CMT_BLOCK_PROTOCOL                     */
    unsigned max_reask;             /* gap restarts of one walk               */
    unsigned max_examine_attempts;  /* detector rounds                        */
    int64_t  trusting_period_ns;    /* K25-2: 48 h                            */
    uint64_t backwards_cap;         /* the default of a manual root above S   */
    unsigned peer_wait_polls;       /* x 100 ms: how long the worker waits for
                                     * the first peer                         */
    uint64_t max_walk_requests;     /* the R1 request budget of a run (walk,
                                     * detector and its examine walks); a
                                     * fixed ceiling, never sized by a peer's
                                     * advertised height. PROPOSAL: 200 000
                                     * (about 25 000 epochs of 8 requests)   */
    unsigned walk_budget_ms;        /* the root phase (phase A) is cancelled
                                     * (fall back) after this long, whatever
                                     * the peers advertise. PROPOSAL: 30 min  */
    unsigned detect_fetch_timeout_ms; /* one detector request's deadline
                                     * (after the walk): the syncer's provider
                                     * row has 30 s in all (reference
                                     * CMT_SS_PROVIDER_TIMEOUT_NS)           */
    unsigned discovery_budget_ms;   /* the sync is cancelled (fall back) when
                                     * no snapshot has been taken for a
                                     * restore by then; once a restore began
                                     * the app's failed-work bound and the
                                     * syncer's chunk timeouts govern         */
    unsigned prefetch_window;       /* plan 4.3 items 4 and 6: the walks (the R1
                                     * epoch walk, a manual or stored root's
                                     * backwards walk) request this many
                                     * positions ahead from several peers
                                     * (<= 32); 0 = one request at a time.
                                     * Default 32 (PROPOSAL)                  */
    unsigned prefetch_per_peer;     /* in flight to one peer; 0 = 2, the
                                     * serving default peer_inflight_max      */
    int64_t  fetch_timeout_ns;      /* one request's deadline; 0 = default    */
    int64_t  fetch_busy_wait_ns;    /* the wait between BUSY retries; 0 = def */
    cmt_time_t (*now)(void *ctx);   /* the reference's own clock read         */
    void      *now_ctx;
} nss_jrun_params_t;

void nss_jrun_params_default(nss_jrun_params_t *p);
/** Replace the process-wide parameters (tests). NULL restores the defaults. */
void nss_jrun_params_set(const nss_jrun_params_t *p);
/** The parameters in force (the process-wide ones, else the defaults). */
void nss_jrun_params_get(nss_jrun_params_t *out);

/** One opaque pointer per run for the loop's own bookkeeping
 *  (nodus_witness_ss_wire.c); the run never reads it. */
void *nss_jrun_user(nss_jrun_t *r);
void  nss_jrun_set_user(nss_jrun_t *r, void *u);

/** Create the run and start its worker. `d` is the pin-verified
 *  genesis-only derivation (kept by the join code for the run's life).
 *  Reads the manual root from `w->config`. Creates `w->ss_bf_client`.
 *  NULL on failure (nothing left behind). Loop thread. */
nss_jrun_t *nss_jrun_start(nodus_witness_t *w,
                           const nodus_v2_join_derived_t *d);

/** Stop the worker, free everything, `w->ss_bf_client` = NULL. NULL-safe.
 *  Loop thread. */
void nss_jrun_free(nss_jrun_t *r);

int  nss_jrun_state(nss_jrun_t *r);
/** NSS_JR_TERMINAL: the R1 result (ATTACK / UNRESOLVED), or for a manual
 *  root the light client's attack / lock as ATTACK (`*manual` true). */
void nss_jrun_terminal(nss_jrun_t *r, nss_r1_result_t *res, bool *manual);
/** The root kind in use (NODUS_SS_ROOT_*), 0 before the worker chose. */
int  nss_jrun_root_kind(nss_jrun_t *r);

/** Publish the loop's peers to the worker and send its parked requests. */
void nss_jrun_pump(nss_jrun_t *r);

/* ── the reactor's provider rows (loop thread; PENDING until answered) ─── */
int  nss_jrun_row_app_hash(nss_jrun_t *r, uint64_t S, uint8_t out[64],
                           size_t *len);
int  nss_jrun_row_state(nss_jrun_t *r, uint64_t S, void **handle,
                        uint64_t *app_version);
int  nss_jrun_row_commit(nss_jrun_t *r, uint64_t S, void **handle);
void nss_jrun_row_release(void *handle);

/* ── the restore database rows of the ABCI adapter (loop thread) ───────── */
int  nss_jrun_open_restore(nss_jrun_t *r, uint64_t S, nodus_witness_t **R);
void nss_jrun_close_restore(nss_jrun_t *r, nodus_witness_t *R);

/* ── the finish ───────────────────────────────────────────────────────── */
/** Hand the verified restore to the worker (ownership of `res->R` passes)
 *  with the syncer's `state` / `commit` handles (still owned by the syncer's
 *  result: they must stay valid until the finish has ended). 0 = started. */
int  nss_jrun_finish_start(nss_jrun_t *r, const nodus_ss_app_result_t *res,
                           void *state_handle, void *commit_handle);
/** -1 running, 0 failed, 1 done (`*restore_path` = the database to install). */
int  nss_jrun_finish_state(nss_jrun_t *r, const char **restore_path);

/** The directory of the restore database (cleared by nss_jrun_discard). */
void nss_jrun_discard(nss_jrun_t *r);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_WITNESS_SS_JRUN_H */
