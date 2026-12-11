/**
 * @file nodus_witness_ss_wire.h
 * @brief State sync: the witness-side wiring of the statesync reactor
 *        (0x60 / 0x61) and the pinned joiner's attempt, both behind node
 *        settings that default OFF (plan docs/plans/approved/2026-12-10-
 *        statesync.md §5.2, §5.4.5, §5.5; DV-16).
 *
 * BIND (`nodus_ss_wire_bind`, from witness init). When the p2p host
 * registered the reactor (state_sync_serve / state_sync_join), build the ABCI
 * application (nodus_witness_ss_app.h) and bind it to the reactor: the
 * serving rows read `<db dir>/snapshots` (the producer's directory) when the
 * node holds a database, the restoring rows are the application's.
 *
 * JOIN (`nodus_ss_wire_try_begin` / `_poll`, from nodus_witness_v2_join.c).
 * Only with `state_sync_join`, once per process, when the bundle of a pinned
 * joiner is complete and the database about to be adopted holds no block:
 * a state sync is started BEFORE the genesis-only database is adopted. While
 * it runs the join tick drives it; when it ends without a verified,
 * hand-off-complete restore the join falls back to TODAY's adoption (block
 * sync from genesis) and logs why. A node without the setting runs exactly
 * today's code path: `try_begin` answers 0 before touching anything.
 *
 * THE ATTEMPT (plan §5.3, §5.4 items 5 and 7, §4.3, §4.4). `try_begin`
 * derives and VERIFIES the genesis-only database first
 * (nodus_witness_v2_join_derive: kept, it is the fallback's database and
 * the attempt's genesis document) and starts a RUN (nodus_witness_ss_jrun.h):
 * one worker thread that chooses the root (a manual root of nodus.json, a
 * stored light block, else R1 from the genesis) and answers the reactor's
 * provider rows. `poll`, from the join tick, then drives:
 *   root walk -> the reactor's sync (0x60 / 0x61) -> the restore, verified
 *   against the light-verified AppHash -> the finish on the worker (backfill,
 *   retained pairs, durable unit) -> the install of the restored database
 *   (nodus_witness_v2_join_install_restored).
 * Any failure that is not a lock or an unresolved conflict ends in TODAY's
 * adoption of the kept genesis-only database. An R1 ATTACK stops the join
 * and writes NSS_WIRE_LOCK_FILE into the data directory; a restart refuses
 * to join (NSS_JOIN_REFUSE) until the file is wiped or a manual root is
 * given. An UNRESOLVED conflict stops the join with
 * NSS_WIRE_UNRESOLVED_FILE and no lock: a restart tries again.
 *
 * Copyright (c) 2026 nocdem - SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_WITNESS_SS_WIRE_H
#define NODUS_WITNESS_SS_WIRE_H

#include "witness/nodus_witness.h"

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/** What the join tick does next. Pure: the decision of nodus_witness_v2_join.c
 *  (setting off -> today's path; on + empty store -> the joiner; the joiner
 *  failing -> the fallback). */
typedef enum {
    NSS_JOIN_TODAY = 0,        /* adopt now, exactly as without state sync   */
    NSS_JOIN_START,            /* start the state sync attempt               */
    NSS_JOIN_WAIT,             /* the attempt is running                      */
    NSS_JOIN_FALLBACK,         /* the attempt ended without a restore: adopt
                                * now (today's path) and log the reason      */
    NSS_JOIN_RESTORED,         /* verified restore handed off and adopted    */
    NSS_JOIN_REFUSE            /* an attack lock is on disk and no manual root
                                * is given: no attempt, no adoption (plan 4.4
                                * item 3, K25-10)                            */
} nss_join_action_t;

/** The records a stopped join leaves in the data directory. */
#define NSS_WIRE_LOCK_FILE        "state_sync_attack.lock"
#define NSS_WIRE_UNRESOLVED_FILE  "state_sync_unresolved.record"

typedef struct {
    bool setting_join;         /* nodus_witness_config_t.state_sync_join     */
    bool reactor_registered;   /* the p2p host registered 0x60 / 0x61 and the
                                * application is bound                       */
    bool tried;                /* an attempt was made in this process        */
    bool store_empty;          /* the database about to be adopted holds no
                                * block (true for a bundle-derived joiner)   */
    bool active;               /* an attempt is running                      */
    bool syncing;              /* the reactor's sync has not ended           */
    int  outcome;              /* 0 none, 1 verified restore, 2 failed       */
    bool finish_ok;            /* the hand-off (backfill, unit, adoption) ok */
    bool locked;               /* NSS_WIRE_LOCK_FILE exists and no manual root
                                * is configured                              */
} nss_join_in_t;

nss_join_action_t nodus_ss_wire_decide(const nss_join_in_t *in);

/** Build and bind the application to the p2p reactor (see the file header).
 *  A no-op returning 0 when the host registered no reactor. @return 0 / -1. */
int nodus_ss_wire_bind(nodus_witness_t *w);
/** Free the application (after the p2p host is freed). */
void nodus_ss_wire_free(nodus_witness_t *w);

/** Join: 1 = an attempt was started (the caller defers its adoption and
 *  calls _poll every tick), 0 = today's path (the caller adopts now),
 *  2 = the join is refused (locked): the joiner is halted, nothing adopts. */
int nodus_ss_wire_try_begin(nodus_witness_t *w);
/** Join: 1 = still running (the caller returns); 0 = the attempt ended
 *  without a restore (the caller adopts now, today's path, on the kept
 *  derivation); 2 = the join is over (the restored database is installed, or
 *  the join stopped on an attack / unresolved conflict): the caller returns. */
int nodus_ss_wire_poll(nodus_witness_t *w);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_WITNESS_SS_WIRE_H */
