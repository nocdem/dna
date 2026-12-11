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
 * THE TRANSPORT IS NOT THERE YET (AD-5, plan §2.4: the light-block range
 * channel waits for the SS-0 measurements). The state provider rows
 * (app_hash / state / commit) therefore answer "unavailable" and the restore
 * rows' `open_restore` refuses: the syncer rejects every offered snapshot
 * at its AppHash step and the attempt ends with no restore, so the join
 * falls back cleanly. `finish` (backfill, durable unit, adoption: the pieces
 * of nodus_witness_ss_join.h / nodus_witness_ss_unit.h) is the one place the
 * hand-off will be wired once those rows exist; until then it refuses and
 * closes the restore database.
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
    NSS_JOIN_RESTORED          /* verified restore handed off and adopted    */
} nss_join_action_t;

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
} nss_join_in_t;

nss_join_action_t nodus_ss_wire_decide(const nss_join_in_t *in);

/** Build and bind the application to the p2p reactor (see the file header).
 *  A no-op returning 0 when the host registered no reactor. @return 0 / -1. */
int nodus_ss_wire_bind(nodus_witness_t *w);
/** Free the application (after the p2p host is freed). */
void nodus_ss_wire_free(nodus_witness_t *w);

/** Join: 1 = an attempt was started (the caller defers its adoption and
 *  calls _poll every tick), 0 = today's path (the caller adopts now). */
int nodus_ss_wire_try_begin(nodus_witness_t *w);
/** Join: 1 = still running (the caller returns); 0 = the attempt ended
 *  without a restore (the caller adopts now, today's path). */
int nodus_ss_wire_poll(nodus_witness_t *w);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_WITNESS_SS_WIRE_H */
