/**
 * Nodus — DHT node lookup
 *
 * The iterative lookup: ask the closest known nodes in parallel, learn closer
 * ones from their answers, ask those, until the 8 closest heard of have all
 * answered. Many lookups run at once on one routing table.
 *
 * Governing record: docs/plans/approved/2026-12-22-new-dht-kademlia.md
 * (4.5; 7.4 L1, L2, L11, L19, L27, L29) with its Errata.
 *
 * No socket, file, thread, clock, randomness, logging or global state; "now" as
 * in kad_routing.h. All memory is taken by kad_lookups_new.
 *
 * ── Outcome ────────────────────────────────────────────────────────────
 *   COMPLETE  no request of the lookup is outstanding, and either the 8 closest
 *             candidates that have not failed have all answered, or no
 *             candidate is left that has neither answered nor failed (the
 *             normal end in a small network).
 *   CUT       10 seconds passed first. Nothing may be concluded from it, so
 *             the result carries no closest set at all.
 * A request is outstanding from the moment its candidate is chosen: the time to
 * open the session is inside its 3 seconds and inside the 10.
 *
 * ── The closest set C ──────────────────────────────────────────────────
 * The up to 8 ids closest to the target among the nodes that answered THIS
 * lookup, are on the role list at its end, and this node itself.
 *
 * ── Candidates ─────────────────────────────────────────────────────────
 *   heard     named by the table or by an answer; not asked yet
 *   waiting   chosen: its session is being opened, or it was asked
 *   answered
 *   failed    no session, no answer in 3 seconds, an error answer ("busy"), or
 *             not on the role list. For this lookup only.
 * A named id that is not on the role list does not become a candidate.
 * When the session breaks while the answer is awaited, the request is repeated
 * once on a new session, inside the same 3 seconds: an idle session may be
 * closed just as it is used. A candidate that failed because no address let a
 * session open is heard again when an answer names a further address for it
 * (at most 4, L27).
 * While the role list cannot be read (the transport says so for this node's own
 * id too), nobody is dialled and the lookup does not end COMPLETE; if that
 * lasts, it ends CUT. "Cannot be read" is never "nobody is there".
 *
 * ── Use ────────────────────────────────────────────────────────────────
 * The owner passes every event of the transport to the kad_lookup_on_*
 * functions here (they pass it on to the table), and calls kad_lookup_tick when
 * the time of kad_lookup_next_due has come. Each of them first does what is due
 * at `now`, so an answer that is processed at or after its deadline is late
 * however seldom the owner ticks.
 *
 * @file kad_lookup.h
 */

#ifndef KAD_LOOKUP_H
#define KAD_LOOKUP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kad/kad_routing.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ── Constants (7.4) ─────────────────────────────────────────────── */

#define KAD_ALPHA        3          /* L2                                   */
#define KAD_LOOKUP_MS    10000u     /* L11: a whole lookup                  */
#define KAD_LOOKUPS_MAX  32         /* L19: the node's number of lookups    */

/* ── Types ───────────────────────────────────────────────────────── */

typedef enum {
    KAD_LOOKUP_COMPLETE = 0,
    KAD_LOOKUP_CUT      = 1
} kad_outcome_t;

typedef struct {
    uint64_t      lookup;               /* what kad_lookup_start returned   */
    nodus_key_t   target;
    kad_outcome_t outcome;

    /** C, closest first. Empty after CUT. This node itself, when in C, has the
     *  address 0.0.0.0:0; the others the address that answered. */
    kad_contact_t closest[KAD_K];
    int           count;
    int           self_at;              /* index of this node, -1: not in C */

    int           asked;                /* candidates chosen                */
    int           answered;
    int           failed;
} kad_lookup_result_t;

/** Called once when a lookup ends, never from inside kad_lookup_start and not
 *  for a cancelled one. The lookup is over: its place is free again, and the
 *  callback may start and cancel lookups. It must not free the engine. */
typedef void (*kad_lookup_done_fn)(void *ctx, const kad_lookup_result_t *res);

typedef struct kad_lookups kad_lookups_t;

/* ── Engine ──────────────────────────────────────────────────────── */

/** max: lookups at the same time, 1 to KAD_LOOKUPS_MAX. The table must outlive
 *  the engine. NULL on a bad argument or no memory. */
kad_lookups_t *kad_lookups_new(kad_routing_t *rt, int max);

/** Ends every lookup without a callback. */
void kad_lookups_free(kad_lookups_t *e);

/**
 * Start a lookup. refresh: it belongs to a refresh round (4.4 rule 5) and does
 * not count as "a lookup in the bucket". Returns its number, or 0 when max
 * lookups are running.
 */
uint64_t kad_lookup_start(kad_lookups_t *e, const nodus_key_t *target,
                          bool refresh, kad_lookup_done_fn done, void *ctx,
                          uint64_t now);

/** End a lookup without a callback; nothing happens for a number that is not
 *  running. Its open requests stay the table's. */
void kad_lookup_cancel(kad_lookups_t *e, uint64_t lookup);

int kad_lookup_running(const kad_lookups_t *e);

/* ── Events of the transport ─────────────────────────────────────── */

void kad_lookup_on_dial(kad_lookups_t *e, const nodus_key_t *id, uint64_t sid,
                        bool ok, uint64_t now);
void kad_lookup_on_closed(kad_lookups_t *e, const nodus_key_t *id,
                          uint64_t sid, uint64_t now);

/**
 * An answer to find-node (M1). 0: taken, or it answers nothing that is open and
 * is dropped. -1: it names more than 8 nodes or an id twice, which no decoder
 * lets pass (7.5); the request counts as answered with an error.
 */
int kad_lookup_on_answer(kad_lookups_t *e, const nodus_key_t *from,
                         uint64_t sid, uint64_t tx,
                         const kad_contact_t *nodes, size_t count,
                         uint64_t now);

/** An error answer to find-node, such as "busy" (L20). */
void kad_lookup_on_error(kad_lookups_t *e, const nodus_key_t *from,
                         uint64_t sid, uint64_t tx, uint64_t now);

void kad_lookup_on_role_list(kad_lookups_t *e, uint64_t now);

/** Do what is due. */
void kad_lookup_tick(kad_lookups_t *e, uint64_t now);

/** Time of the next thing due in the engine or its table: 0 = at once,
 *  UINT64_MAX = nothing. It changes with every call of either module. */
uint64_t kad_lookup_next_due(const kad_lookups_t *e);

#ifdef __cplusplus
}
#endif

#endif /* KAD_LOOKUP_H */
