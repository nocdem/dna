/**
 * Nodus — DHT transport interface
 *
 * What the routing table (kad_routing) and the lookup engine (kad_lookup) ask
 * of the node-to-node sessions, passed in as functions, and the types both
 * sides share. The real side is the pinned 4002 session pool
 * (server/nodus_inter_dial.h); the tests put a simulated network behind it.
 *
 * Governing record: docs/plans/approved/2026-12-22-new-dht-kademlia.md
 * (4.3, 4.4, 4.5).
 *
 * ── Sessions ───────────────────────────────────────────────────────────
 * Only sessions THIS node opens are named here. A session has a number, sid,
 * chosen by kad_routing when it asks for the dial; every later call and event
 * about that session carries it, so that a late event about an abandoned dial
 * or an ended session is never taken for the present one. Sessions the peer
 * opened are the owner's own business; what the modules need from them is told
 * with kad_routing_on_request.
 *
 * The node logic puts its other messages (store, get, offer) on the same
 * sessions: kad_routing_session gives the sid of the open session to an id,
 * kad_routing_connect opens one, kad_routing_next_number gives a transaction
 * number that no other request of this node uses.
 *
 * ── Rules for the implementer ──────────────────────────────────────────
 *  - No function calls back into kad_routing or kad_lookup. An outcome known
 *    at once is the return value; every other outcome is reported later, from
 *    the owner's loop, with kad_lookup_on_dial / _on_closed / _on_answer /
 *    _on_error.
 *  - One thread owns a table, its engine and its transport.
 *  - The pointers passed in are valid during the call only.
 *
 * @file kad_transport.h
 */

#ifndef KAD_TRANSPORT_H
#define KAD_TRANSPORT_H

#include <stdint.h>

#include "nodus/nodus_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/** An IPv4 address and a TCP port, both in host byte order:
 *  127.0.0.1 is 0x7f000001. */
typedef struct {
    uint32_t ip;
    uint16_t port;
} kad_addr_t;

typedef struct {
    nodus_key_t id;
    kad_addr_t  addr;
} kad_contact_t;

/** Is an id on the chain's role list now. "Cannot be read" is never taken for
 *  "no": nobody is removed and nobody is used on it. It is a state of the list,
 *  so it is the answer for every id, this node's own included. */
typedef enum {
    KAD_ROLE_UNREADABLE = -1,
    KAD_ROLE_NO         = 0,
    KAD_ROLE_YES        = 1
} kad_role_t;

typedef struct {
    void *ctx;

    kad_role_t (*role)(void *ctx, const nodus_key_t *id);

    /** Start opening a session to to->addr with to->id pinned. 0: started, one
     *  kad_lookup_on_dial(sid) follows; -1: failed at once, nothing follows. */
    int (*dial)(void *ctx, const kad_contact_t *to, uint64_t sid);

    /** End a session or give up a dial. No event has to follow; one that still
     *  comes is ignored. */
    void (*close)(void *ctx, const nodus_key_t *id, uint64_t sid);

    /** Send find-node (M1) on an open session. 0: queued; -1: it could not be
     *  queued and the session is over, no kad_lookup_on_closed has to follow. */
    int (*find_node)(void *ctx, const nodus_key_t *id, uint64_t sid,
                     uint64_t tx, const nodus_key_t *target);
} kad_transport_t;

#ifdef __cplusplus
}
#endif

#endif /* KAD_TRANSPORT_H */
