/**
 * Nodus — DHT node
 *
 * One node of the DHT: it answers the messages of other nodes (M1 to M4), it
 * stores and reads for its clients (the coordinator), and it keeps the copies:
 * republish, maintenance, hand-off, transfer to a new contact, expiry, refresh.
 * It owns a routing table (kad_routing.h) and a lookup engine (kad_lookup.h) and
 * uses a store (kad_store.h) that the owner opened.
 *
 * Governing record: docs/plans/approved/2026-12-22-new-dht-kademlia.md
 * (4.4 to 4.9; 7.4; 7.5 M1 to M4; 7.6) with its Errata.
 *
 * No socket, thread, clock or randomness. It logs in one case, the old frames of
 * 7.6. It is driven from outside:
 *
 * ── How the owner drives it ────────────────────────────────────────────
 *  - Every event goes in through one of the functions below, with the present
 *    time. Two times are passed: monotonic milliseconds for everything that
 *    waits, and wall clock seconds for the end times of records and the two
 *    times of the store.
 *  - kad_node_tick is called when kad_node_next_due has come (milliseconds,
 *    monotonic; it changes with every call). Calling it more often does no harm.
 *  - Everything that goes out goes through the functions of kad_owner_t. They are
 *    called from inside the functions below. NONE OF THEM MAY CALL BACK into this
 *    node; an outcome that is known at once is the return value, every other one
 *    is reported later from the owner's loop.
 *  - One thread owns the node and its store. Pointers passed in either direction
 *    are valid during the call only; a frame may be freed when kad_node_on_frame
 *    has returned.
 *
 * ── Sessions ───────────────────────────────────────────────────────────
 * A 4002 session is named by kad_session_ref_t. Of the sessions this node opened
 * the number is the one passed to dial (kad_transport.h); of those a peer opened
 * it is any number the owner has not used before. Requests to other nodes go out
 * on sessions this node opened; their answers are taken on that session only.
 *
 * ── Clients ────────────────────────────────────────────────────────────
 * A connection has a number of the owner's that is not used again. req is the
 * owner's and comes back unchanged with the answer; a frame with 8 gets is 8 calls
 * of kad_node_get. Every request is answered once with put_done or get_done,
 * possibly before the call returns, unless the client is gone first. The 60
 * stores a minute of L18 are the owner's to count.
 *
 * ── The chain-name question ────────────────────────────────────────────
 * ask_name starts it; the answer comes with kad_node_on_name. The record waits
 * meanwhile and nothing else does. When KAD_NAME_MS pass without an answer, the
 * chain "cannot be read now". kad_store_put judges the record with the answer.
 *
 * ── Choices of this module where the plan names none (C level) ─────────
 *  - A store ended by L28 whose holders sent a valid newer version is STALE: of
 *    the two rules of the plan, the order of 4.6 step 6 stands before L28's STORED.
 *  - Of the lifetime rule (L8) the coordinator refuses itself what needs no chain:
 *    an ended record and an OPEN entry beyond 30 days. Whether the writer of an
 *    OWNED record has a chain name each holder asks its own chain.
 *  - NOT STORED when no holder sent a refusal (they were silent): reason "busy",
 *    as L28 has it for the time that has passed.
 *  - A node that is itself not on the role list looks nothing up: a store is NOT
 *    STORED and a read UNAVAILABLE with "lookup cut" (4.10, last rule).
 *  - A continuation that is not answered makes that holder's answer unusable for
 *    the page, as one that is answered wrongly does.
 *  - A page of which every record expired on the way is UNAVAILABLE: nothing can
 *    be returned, and it was not empty. A holder that has been asked on twice,
 *    ends before the border and gave none but ended entries is unusable for the
 *    page: the border is not pulled back to it.
 *  - A run that was cut moves the record's republish time, so that it is repeated
 *    an hour later and not at once. When a maintenance run did not finish, the
 *    time of its repetition is kept in memory: offers of other nodes cannot move
 *    it. After a restart such a record is maintained at once.
 *
 * @file kad_node.h
 */

#ifndef KAD_NODE_H
#define KAD_NODE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kad/kad_lookup.h"
#include "kad/kad_store.h"
#include "kad/kad_wire.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ── Limits ──────────────────────────────────────────────────────────
 * PROVISIONAL (plan 7.4, R26 item 9): the operator confirms or changes them after
 * T9 and T13. Of the same kind but used by the lower modules: KAD_REQUEST_MS,
 * KAD_ADDRS_MAX (kad_routing.h), KAD_LOOKUP_MS, KAD_LOOKUPS_MAX (kad_lookup.h),
 * KAD_STORE_MAINTAIN_SEC (kad_store.h). */

#define KAD_HOLDER_MS          10000u   /* L11: one store or get to a holder    */
#define KAD_SESSION_BUSY       32       /* L20: requests in flight per session  */
#define KAD_CONN_GETS          8        /* L23: gets worked on per connection   */
#define KAD_GETS_PER_MIN       120      /* L23: per connection and per identity */
#define KAD_CLIENT_LOOKUPS     24       /* L24: of the 32 of L19                */
#define KAD_READ_ROOM          134217728ull     /* L25: 128 MiB                 */
#define KAD_READ_RESERVE       (8ull * KAD_STORE_PAGE_BYTES)    /* L25          */
#define KAD_CONTINUE_MAX       2        /* L26                                  */
#define KAD_PUT_MS             20000u   /* L28: a store                         */
#define KAD_GET_MS             30000u   /* L28: a read                          */
#define KAD_CONTINUE_MS        10000u   /* L28: all continuations of a page     */

/* Bounds the plan asks for without a number (memory and work are bounded
 * whatever clients and nodes send). This module's values, provisional too. */
#define KAD_NAME_MS            5000u    /* wait for a chain-name answer         */
#define KAD_NAME_WAITS         256      /* records waiting for one ...          */
#define KAD_NAME_ROOM          33554432ull      /* ... and their bytes, 32 MiB  */
#define KAD_NAME_PEER_ROOM     8388608ull       /* of which one session's       */
#define KAD_PUT_ROOM           67108864ull      /* clients' records, 64 MiB     */
#define KAD_PUT_CONN_ROOM      16777216ull      /* of which one connection's    */
#define KAD_CLIENT_REQUESTS    512      /* client requests at one time          */
#define KAD_CONNS_MAX          2048     /* connections and incoming sessions    */
#define KAD_IDENTITIES_MAX     4096     /* identities whose gets are counted    */
#define KAD_CORRECT_MS         10000u   /* entry correction after one request   */
#define KAD_CORRECT_WINDOW     4        /* of it at once to one node            */
#define KAD_KEEP_JOBS          64       /* republish and maintenance at once    */
#define KAD_TRANSFER_JOBS      8        /* offers to new contacts at once       */
#define KAD_KEEP_ROOM          67108864ull      /* record bytes on their way    */
#define KAD_NEWCOMER_ROOM      4194304u         /* tables kept for transfers    */
#define KAD_FIRST_MAX          64       /* first contacts                       */

#define KAD_Q                  5        /* L4, decided                          */
#define KAD_SWEEP_MS           600000u  /* L15                                  */

/* ── Types ───────────────────────────────────────────────────────── */

typedef struct {
    uint64_t ms;                /* monotonic, never goes backwards          */
    uint64_t wall;              /* seconds since 1970 UTC                   */
} kad_now_t;

typedef struct {
    bool        incoming;       /* the peer opened it                       */
    uint64_t    sid;
    nodus_key_t peer;           /* its proven id                            */
} kad_session_ref_t;

typedef struct {
    uint8_t  code;              /* KAD_PUT_*                                */
    uint8_t  reason;            /* KAD_REASON_*, with NOT_STORED or REFUSED */
    int      stored;            /* nodes that answered STORED               */
    int      asked;             /* nodes asked                              */
    uint64_t seq;               /* with STALE: of the newer version         */
} kad_put_result_t;

typedef struct {
    uint8_t                    code;    /* KAD_GET_*                        */
    uint8_t                    reason;  /* with UNAVAILABLE: BUSY,
                                         * LOOKUP_CUT, or NONE: fewer than 5
                                         * holders gave a usable answer     */
    const kad_record_t *const *recs;    /* with FOUND, in writer order      */
    size_t                     count;
    bool                       more;
    nodus_key_t                next;    /* with more: last writer returned  */
    int                        usable;  /* usable answers                   */
    int                        asked;   /* nodes asked                      */
} kad_get_result_t;

typedef struct {
    void *ctx;

    /** As in kad_transport.h. */
    kad_role_t (*role)(void *ctx, const nodus_key_t *id);
    int (*dial)(void *ctx, const kad_contact_t *to, uint64_t sid);

    /** End a session. The owner may report its end or not. */
    void (*close)(void *ctx, const kad_session_ref_t *s);

    /** Queue a frame. 0: queued. -1: it could not be, and the session is over;
     *  its end need not be reported. */
    int (*send)(void *ctx, const kad_session_ref_t *s, const uint8_t *frame,
                size_t len);

    /** Has this fingerprint a chain name. 0: kad_node_on_name(ask) follows.
     *  -1: the chain cannot be read now, nothing follows. */
    int (*ask_name)(void *ctx, const nodus_key_t *writer, uint64_t ask);

    void (*put_done)(void *ctx, uint64_t conn, uint64_t req,
                     const kad_put_result_t *res);
    void (*get_done)(void *ctx, uint64_t conn, uint64_t req,
                     const kad_get_result_t *res);
} kad_owner_t;

/** What a lookup or a request to another node was for. */
typedef enum {
    KAD_FOR_PUT = 0,            /* a client's store                         */
    KAD_FOR_GET,                /* a client's read                          */
    KAD_FOR_CORRECT,            /* entry correction                         */
    KAD_FOR_REPUBLISH,          /* rule 1 of 4.8, with its hand-off         */
    KAD_FOR_MAINTAIN,           /* rule 3a                                  */
    KAD_FOR_TRANSFER,           /* rule 2                                   */
    KAD_FOR_REFRESH,            /* 4.4 rule 5                               */
    KAD_CAUSES
} kad_cause_t;

/** Counters since the start; the last group is the present state. */
typedef struct {
    uint64_t sent[KAD_METHODS][KAD_TYPES];
    uint64_t received[KAD_METHODS][KAD_TYPES];
    uint64_t requests[KAD_CAUSES][KAD_METHODS];     /* M2 to M4 sent        */
    uint64_t lookups[KAD_CAUSES];
    uint64_t lookup_asked[KAD_CAUSES];              /* nodes their M1 asked */
    uint64_t lookups_cut;
    uint64_t busy_clients;      /* client requests answered "busy"          */
    uint64_t busy_peers;        /* requests of nodes answered "busy" (L20)  */
    uint64_t bad_frames;        /* did not decode; the session was closed   */
    uint64_t old_frames;        /* removed methods, dropped                 */
    uint64_t stray_answers;     /* answered nothing that is open            */
    uint64_t names_asked;
    uint64_t maintained;        /* records whose own maintenance finished   */
    uint64_t handed_off;        /* records deleted by hand-off              */
    uint64_t swept;             /* records deleted at their end             */
    uint64_t transfers_lost;    /* new contacts left to republish           */

    uint64_t read_room;         /* reserved for client reads (L25)          */
    uint64_t read_room_max;
    uint64_t put_room;          /* records of clients' stores               */
    uint64_t keep_room;         /* records of rules 1 to 3a on their way    */
    uint64_t name_room;         /* records waiting for the chain            */
    int      lookups_running;
    int      client_requests;
    int      jobs;              /* republish, maintenance, transfer         */
} kad_counters_t;

typedef struct kad_node kad_node_t;

/* ── The node ────────────────────────────────────────────────────── */

/**
 * port: this node's own listening port for 4002, stated in its requests. The
 * store stays the owner's and must outlive the node. owner is copied. NULL on a
 * bad argument or no memory.
 */
kad_node_t *kad_node_new(const nodus_key_t *self, uint16_t port,
                         kad_store_t *store, const kad_owner_t *owner);

/** Answers nobody any more, closes no session. NULL is fine. */
void kad_node_free(kad_node_t *n);

/** The first contacts (4.9), at most KAD_FIRST_MAX, copied; dialled at once and,
 *  while the table holds fewer than 8 contacts, at every refresh round. */
void kad_node_first_contacts(kad_node_t *n, const kad_contact_t *list,
                             size_t count, const kad_now_t *now);

void     kad_node_tick(kad_node_t *n, const kad_now_t *now);
uint64_t kad_node_next_due(const kad_node_t *n);

/* ── Sessions ────────────────────────────────────────────────────── */

/** Outcome of a dial. */
void kad_node_on_dial(kad_node_t *n, const nodus_key_t *id, uint64_t sid,
                      bool ok, const kad_now_t *now);

/** A peer opened a session; ip is its source address (host byte order). -1: there
 *  are too many, the owner closes it. */
int kad_node_on_incoming(kad_node_t *n, const kad_session_ref_t *s, uint32_t ip,
                         const kad_now_t *now);

/** A session ended, whoever opened it. */
void kad_node_on_closed(kad_node_t *n, const kad_session_ref_t *s,
                        const kad_now_t *now);

/**
 * A 4002 frame. KAD_FRAME_OTHER: it is not the DHT's and nothing was done with it.
 * KAD_FRAME_NEW: taken; when it did not decode, close was called for the session.
 * KAD_FRAME_OLD: a method of the old DHT, dropped.
 */
kad_frame_t kad_node_on_frame(kad_node_t *n, const kad_session_ref_t *s,
                              const uint8_t *frame, size_t len,
                              const kad_now_t *now);

/** The role list was read again (or can be read again). */
void kad_node_on_role_list(kad_node_t *n, const kad_now_t *now);

/** The answer to ask_name: HAS, NONE or UNREADABLE. */
void kad_node_on_name(kad_node_t *n, uint64_t ask, kad_name_t name,
                      const kad_now_t *now);

/* ── Clients ─────────────────────────────────────────────────────── */

void kad_node_put(kad_node_t *n, uint64_t conn, uint64_t req,
                  const kad_record_t *rec, const kad_now_t *now);

/** identity: the client's authenticated fingerprint. budget of want is not read:
 *  a page is KAD_STORE_PAGE_BYTES. */
void kad_node_get(kad_node_t *n, uint64_t conn, const nodus_key_t *identity,
                  uint64_t req, const kad_want_t *want, const kad_now_t *now);

/** The connection is gone: its reads end, its stores go on, nobody is told. */
void kad_node_client_gone(kad_node_t *n, uint64_t conn, const kad_now_t *now);

/** Answers to reads that the owner still holds because their clients have not
 *  taken them: `held` returns their bytes, and they count against KAD_READ_ROOM
 *  as the reservations do (L25). It is called from inside the functions above and
 *  must not call back. When they become fewer the owner calls kad_node_tick: a
 *  read may be waiting for the room. Without this call nothing is counted. */
void kad_node_count_held(kad_node_t *n, uint64_t (*held)(void *ctx), void *ctx);

/* ── Reading ─────────────────────────────────────────────────────── */

void                 kad_node_counters(const kad_node_t *n, kad_counters_t *out);
const kad_routing_t *kad_node_routing(const kad_node_t *n);

#ifdef __cplusplus
}
#endif

#endif /* KAD_NODE_H */
