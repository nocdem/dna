/**
 * Nodus — DHT routing table
 *
 * 512 buckets of 8 contacts, by shared prefix length with this node's id; the
 * sessions this node opens to other nodes; what is outstanding on them.
 *
 * Governing record: docs/plans/approved/2026-12-22-new-dht-kademlia.md
 * (4.4; 4.8 rule 2; 4.9; 7.4 L1, L12, L13, L21, L27, L29) with its Errata.
 *
 * No socket, file, thread, clock, randomness, logging or global state. "now" is
 * the caller's monotonic clock in milliseconds and never goes backwards. All
 * memory is taken by kad_routing_new; nothing is allocated afterwards.
 *
 * ── Four states of an id, kept apart ───────────────────────────────────
 *   candidate         somebody named it; it has addresses to dial, no more
 *   authenticated     a session this node opened to it, id pinned, is open
 *   on the role list  asked from the transport at every use, never remembered
 *   contact           it answered a find-node on a session this node opened,
 *                     and its bucket and address group had room
 * Only contacts are in the table: only they are counted, returned by
 * kad_routing_closest and refreshed.
 *
 * ── Dialling ───────────────────────────────────────────────────────────
 * At most one dial per id is in progress. A candidate keeps the first 4
 * distinct addresses named for it (L27). They are dialled one after another
 * inside the 3 seconds of one request (L11): an address gets an equal share of
 * the time left with the addresses not tried yet, so that one address that never
 * answers cannot use up the time of the right one. A contact is only ever
 * dialled at the address its own session proved.
 *
 * ── Removal (L21) ──────────────────────────────────────────────────────
 *   its session closes and one redial fails. The redial starts at once. A
 *     redialled session that closes again within 3 seconds and before any
 *     answer is a failed redial; otherwise a peer that accepts and closes
 *     would be dialled in an endless loop;
 *   two time-outs in a row, over all requests to it. Any answer, also an
 *     error such as "busy", ends the row;
 *   it leaves the role list (kad_routing_role_list_changed, or seen when the
 *     id is used).
 *
 * ── Choices of this module (C level) ───────────────────────────────────
 * Peers are one array of KAD_NODES_MAX entries: an entry exists only for an id
 * on the role list, and the list cannot be longer. A bucket is the set of
 * contacts with the same bucket number; counts are taken from the array.
 *
 * @file kad_routing.h
 */

#ifndef KAD_ROUTING_H
#define KAD_ROUTING_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kad/kad_transport.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ── Constants (7.4) ─────────────────────────────────────────────── */

#define KAD_K                8          /* L1                              */
#define KAD_BUCKETS          512        /* one per bit of an id            */
#define KAD_REQUEST_MS       3000u      /* L11: one find-node, dial included */
#define KAD_REFRESH_MS       600000u    /* L12: 10 minutes                 */
#define KAD_TIMEOUTS_MAX     2          /* L21                             */
#define KAD_ADDRS_MAX        4          /* L27                             */
#define KAD_GROUP_TABLE_MAX  3          /* L29: in the table, in an answer */
#define KAD_GROUP_BUCKET_MAX 2          /* L29: in one bucket              */

/** The role list holds at most 128 validators and 1 024 storage nodes. */
#define KAD_NODES_MAX        1152

/** Find-node requests outstanding at once. When it is full, the oldest one
 *  whose lookup has ended is given up. */
#define KAD_REQUESTS_MAX     2048

/* ── Addresses ───────────────────────────────────────────────────── */

/** The first distinct addresses named for one id, in the order named. */
typedef struct {
    kad_addr_t list[KAD_ADDRS_MAX];
    int        count;
} kad_addrs_t;

/** Add an address. false: it is there already, there are 4 (it is ignored), or
 *  it is no address (0.0.0.0 or port 0). */
bool kad_addrs_add(kad_addrs_t *addrs, const kad_addr_t *addr);

/** The address group (L29): the first 16 bits, or the first 8 inside 12, 17,
 *  19, 38, 48, 56, 73 and 53, with the rest zero. false: a loopback or private
 *  address, which is not counted and not limited. */
bool kad_addr_group(uint32_t ip, uint32_t *group_out);

/** The group rule on one find-node answer (4.5): when it names more than 3
 *  nodes of one group, all nodes of that group are taken out. The order of the
 *  rest stays. Returns the new count. */
size_t kad_answer_filter(kad_contact_t *nodes, size_t count);

/* ── Table ───────────────────────────────────────────────────────── */

typedef struct kad_routing kad_routing_t;

/**
 * A new contact entered the table: the start of the transfer of 4.8 rule 2.
 * before holds the ids that were in the table just before it, in no meaningful
 * order, without this node; it is valid during the call only. Copy it when the
 * records are gone through later, because the table changes meanwhile.
 */
typedef struct {
    kad_contact_t      contact;
    const nodus_key_t *before;
    size_t             before_count;
} kad_entered_t;

typedef struct {
    void *ctx;
    /** May be NULL. It is called in the middle of handling an answer: it may
     *  read the table (the functions that take it const) and must call nothing
     *  that changes the table or a lookup. */
    void (*entered)(void *ctx, const kad_entered_t *ev);
} kad_routing_events_t;

/** Does rule 2 of 4.8 send the record of this key to the newcomer: this node
 *  was the closest to the key of all it knew before (itself and `before`), and
 *  the newcomer is among the 8 closest it knows now (this node counted). */
bool kad_transfer_due(const nodus_key_t *self,
                      const nodus_key_t *before, size_t before_count,
                      const nodus_key_t *newcomer, const nodus_key_t *key);

/** NULL on a missing argument or no memory. The transport and events structs
 *  are copied. events may be NULL. */
kad_routing_t *kad_routing_new(const nodus_key_t *self,
                               const kad_transport_t *transport,
                               const kad_routing_events_t *events);

/** Frees the table. It closes no session: the transport is the owner's. */
void kad_routing_free(kad_routing_t *rt);

const nodus_key_t *kad_routing_self(const kad_routing_t *rt);

/** The role of an id, asked from the transport now. */
kad_role_t kad_routing_role(const kad_routing_t *rt, const nodus_key_t *id);

/** Bucket of an id: 0 to 511; -1 for this node's own id. */
int kad_routing_bucket(const kad_routing_t *rt, const nodus_key_t *id);

size_t kad_routing_count(const kad_routing_t *rt);
size_t kad_routing_bucket_count(const kad_routing_t *rt, int bucket);
bool   kad_routing_has(const kad_routing_t *rt, const nodus_key_t *id);

/**
 * The contacts closest to target, closest first, at most cap; without this
 * node, without `without` (the asker of a find-node; may be NULL) and without
 * an id that has left the role list. A contact stays in while the list cannot
 * be read: it was on it, and whoever uses it asks again. Returns how many.
 */
size_t kad_routing_closest(const kad_routing_t *rt, const nodus_key_t *target,
                           const nodus_key_t *without,
                           kad_contact_t *out, size_t cap);

/* ── Learning of a node ──────────────────────────────────────────── */

/**
 * Dial a node and ask it one find-node; it becomes a contact when it answers.
 * For a first contact (4.9). Does nothing for this node, a contact, an id not
 * on the role list, or an id that would find no room in its bucket or group.
 * Called again while the dial is in progress it adds the address.
 */
void kad_routing_probe(kad_routing_t *rt, const kad_contact_t *node,
                       uint64_t now);

/**
 * A peer's request came in on a session the PEER opened: its proven id, the
 * source address of the session, and the listening port the request states. This
 * is the dial back of 4.4 rule 2: until a request has stated the port there is
 * nothing to call.
 */
void kad_routing_on_request(kad_routing_t *rt, const nodus_key_t *from,
                            uint32_t source_ip, uint16_t listen_port,
                            uint64_t now);

/* ── Sessions this node opens ────────────────────────────────────── */

typedef enum {
    KAD_SESSION_NONE = 0,
    KAD_SESSION_DIALING,
    KAD_SESSION_OPEN
} kad_session_t;

/** State of the session to an id. sid_out and addr_out may be NULL and are set
 *  only for OPEN; the address is the one the session proved. */
kad_session_t kad_routing_session(const kad_routing_t *rt,
                                  const nodus_key_t *id,
                                  uint64_t *sid_out, kad_addr_t *addr_out);

/**
 * Have a session to an id. OPEN: there is one. DIALING: a dial is in progress,
 * with these addresses added to it; ask again after the next event. NONE: not
 * possible (not on the role list, no address, or every dial failed at once).
 * `until` is the time by which the caller needs the session: the dials share
 * the time up to it. The addresses are not looked at for a contact.
 */
kad_session_t kad_routing_connect(kad_routing_t *rt, const nodus_key_t *id,
                                  const kad_addr_t *addrs, int addr_count,
                                  uint64_t until, uint64_t now);

/** A number no other session or request of this table has: 1, 2, 3, ... */
uint64_t kad_routing_next_number(kad_routing_t *rt);

/**
 * Send a find-node for a lookup. owner is the lookup's number, not 0. Returns
 * the transaction number, or 0 when there is no open session or it broke on
 * sending (it is then treated as closed).
 */
uint64_t kad_routing_ask(kad_routing_t *rt, const nodus_key_t *id,
                         const nodus_key_t *target, uint64_t owner,
                         uint64_t deadline, uint64_t now);

/** Is that find-node still waiting for its answer. */
bool kad_routing_asked(const kad_routing_t *rt, uint64_t tx);

/** The lookup that asked has ended. The request itself lives on until its
 *  answer or its time-out, because both say something about the peer. */
void kad_routing_disown(kad_routing_t *rt, uint64_t owner);

/** A request the caller sent by itself (store, get, offer) was answered / timed
 *  out: counts for the "two in a row" of L21 only. */
void kad_routing_peer_answered(kad_routing_t *rt, const nodus_key_t *id);
void kad_routing_peer_timed_out(kad_routing_t *rt, const nodus_key_t *id);

/* ── Events. An owner with a lookup engine calls the functions of the same
 *    name in kad_lookup.h, which call these. ─────────────────────── */

void kad_routing_on_dial(kad_routing_t *rt, const nodus_key_t *id,
                         uint64_t sid, bool ok, uint64_t now);
void kad_routing_on_closed(kad_routing_t *rt, const nodus_key_t *id,
                           uint64_t sid, uint64_t now);

/** A find-node was answered (answered = true) or refused with an error such as
 *  "busy" (false). Matched by id, session and transaction number. true: it was
 *  open; *owner_out is the lookup, or 0 (none, or one that has ended). The peer
 *  enters the table here. */
bool kad_routing_on_reply(kad_routing_t *rt, const nodus_key_t *id,
                          uint64_t sid, uint64_t tx, bool answered,
                          uint64_t now, uint64_t *owner_out);

/** The role list was read again: removes everybody who is no longer on it. */
void kad_routing_role_list_changed(kad_routing_t *rt, uint64_t now);

/** Do what is due: time-outs of requests and of dials. */
void kad_routing_expire(kad_routing_t *rt, uint64_t now);

/** Time of the next thing due; UINT64_MAX when there is none. */
uint64_t kad_routing_next_due(const kad_routing_t *rt);

/* ── Refresh (4.4 rule 5) ────────────────────────────────────────── */

/** Target of a bucket in a refresh round (L13); it falls into that bucket.
 *  -1: bucket not 0 to 511, or the hash failed. */
int kad_refresh_target(const nodus_key_t *self, int bucket, uint64_t round,
                       nodus_key_t *target_out);

/**
 * Begin a refresh round when none was begun yet or the last began 10 minutes
 * ago. true: begun; the targets are then taken with kad_routing_refresh_next,
 * as fast as the caller has lookups to spare. What is left of the round before
 * is dropped. A round has this node's own id and one target in every bucket
 * that is not empty and had no lookup in the last 10 minutes.
 */
bool kad_routing_refresh_begin(kad_routing_t *rt, uint64_t now);

/** Next target of the round. 1: *target_out is set; 0: the round is through;
 *  -1: the hash failed for this one, there may be more. */
int kad_routing_refresh_next(kad_routing_t *rt, nodus_key_t *target_out);

/** A lookup for this target finished. Not called for the lookups of a refresh
 *  round: they would hold back the next round, 10 minutes after this one. */
void kad_routing_note_lookup(kad_routing_t *rt, const nodus_key_t *target,
                             uint64_t now);

#ifdef __cplusplus
}
#endif

#endif /* KAD_ROUTING_H */
