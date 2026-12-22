/**
 * Nodus — simulated DHT network (tests only)
 *
 * Every node of a test lives in this process. Time moves only when the test
 * moves it, and everything that takes time is an event in one queue, ordered by
 * time and then by the order in which it was put there. There is no socket,
 * thread, real clock or random number: the same test gives the same sequence of
 * messages every time (kad_sim_trace).
 * Section 6.2 of docs/plans/approved/2026-12-22-new-dht-kademlia.md.
 *
 * ── What is like the real 4002 sessions ────────────────────────────────
 *  - A dial takes time, pins an id, and fails when another id or nobody is at the
 *    address. An address that does not even refuse (KAD_SIM_BLACKHOLE, a node
 *    stopped silently) lets the dial hang for ever.
 *  - Both ends check the role list when a session opens.
 *  - Messages take time; on an ended session they are lost. The opener is told
 *    when its session ends, some time later.
 *  - Idle sessions can be closed by the transport (idle_close_ms).
 * What is not: bandwidth, frame sizes, encryption, CPU time.
 *
 * ── Nodes ──────────────────────────────────────────────────────────────
 * kad_sim_add gives a node with a routing table and a lookup engine that answers
 * find-node by itself. A test of more than that puts its own node logic in its
 * place with kad_sim_set_ops; it sends its own kinds of messages with
 * kad_sim_send, the payload is any bytes, and the queue does not change.
 * Node i has the id SHA3-512("kad-sim" || seed || i) (both 4 bytes, big-endian),
 * the address (80 + i / 250).(i % 250).0.1 (an address group of its own), and
 * port 4002, unless the test sets others before the node is used.
 *
 * ── Rules ──────────────────────────────────────────────────────────────
 * A test that calls a node's table or engine directly does so between two calls
 * of kad_sim_run*, or from a callback of that same node. Any misuse and running
 * out of memory end the process with a message.
 *
 * @file kad_sim.h
 */

#ifndef KAD_SIM_H
#define KAD_SIM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kad/kad_lookup.h"

typedef struct kad_sim kad_sim_t;

typedef struct {
    uint32_t seed;              /* of the ids                               */
    uint32_t latency_ms;        /* one way                                  */
    uint32_t spread_ms;         /* a fixed 0 .. spread_ms more, per pair    */
    uint32_t setup_ms;          /* from the dial to its outcome             */
    uint32_t idle_close_ms;     /* 0 = sessions are never closed for idling */
    int      lookups_max;       /* per node; 0 = 8                          */
} kad_sim_config_t;

/** Kinds of messages; the counters are kept per kind. */
enum {
    KAD_SIM_FIND = 0,
    KAD_SIM_FIND_ANSWER,
    KAD_SIM_ERROR,              /* an error answer to find-node ("busy")    */
    KAD_SIM_OTHER,              /* first kind free for a test               */
    KAD_SIM_KINDS = 16
};

typedef struct {
    int            from;
    int            to;
    int            opener;      /* the node that opened the session         */
    uint64_t       sid;         /* the opener's number of the session       */
    int            kind;
    const uint8_t *data;        /* valid during the delivery only           */
    size_t         len;
} kad_sim_msg_t;

/** Node logic put in by a test. Every member is set. */
typedef struct {
    void *ctx;
    void     (*message)(void *ctx, const kad_sim_msg_t *msg, uint64_t now);
    void     (*dialled)(void *ctx, const nodus_key_t *id, uint64_t sid, bool ok,
                        uint64_t now);
    void     (*closed)(void *ctx, const nodus_key_t *id, uint64_t sid,
                       uint64_t now);
    void     (*role_list)(void *ctx, uint64_t now);
    void     (*tick)(void *ctx, uint64_t now);
    uint64_t (*next_due)(void *ctx);
} kad_sim_ops_t;

typedef enum {
    KAD_SIM_HONEST = 0,
    KAD_SIM_SILENT,             /* accepts sessions, answers no find-node   */
    KAD_SIM_BUSY                /* answers every find-node with an error    */
} kad_sim_mode_t;

#define KAD_SIM_ANSWER_MAX 16

/** A node that lies: may rewrite the nodes of an answer before it is sent, up to
 *  KAD_SIM_ANSWER_MAX of them. */
typedef void (*kad_sim_lie_fn)(void *ctx, kad_sim_t *s, int node, int asker,
                               const nodus_key_t *target,
                               kad_contact_t *nodes, size_t *count);

/** The n-th address at which nothing answers, not even a refusal. Each is in an
 *  address group of its own. n is 0 to 255. */
#define KAD_SIM_BLACKHOLE(n) (0xf0000001u | ((uint32_t)(n) << 16))

/* ── Building ────────────────────────────────────────────────────── */

kad_sim_t *kad_sim_new(const kad_sim_config_t *cfg);
void       kad_sim_free(kad_sim_t *s);

/** Add a node, up and on the role list. Returns its number: 0, 1, 2, ... */
int  kad_sim_add(kad_sim_t *s);
int  kad_sim_nodes(const kad_sim_t *s);

/** Before the node has taken part in anything. */
void kad_sim_set_addr(kad_sim_t *s, int node, uint32_t ip, uint16_t port);

/** Put other node logic in the place of the built-in table and engine, which are
 *  freed. The ops are the test's to free. */
void kad_sim_set_ops(kad_sim_t *s, int node, const kad_sim_ops_t *ops);

/** The transport of a node: role, dial and close for any node logic; find_node
 *  sends the built-in message. */
kad_transport_t kad_sim_transport(kad_sim_t *s, int node);

/* ── Behaviour, changeable at any time between runs ───────────────── */

void kad_sim_set_mode(kad_sim_t *s, int node, kad_sim_mode_t mode);
void kad_sim_set_lie(kad_sim_t *s, int node, kad_sim_lie_fn lie, void *ctx);

/** Time from a dial to this node until its outcome, in the place of setup_ms. */
void kad_sim_set_setup(kad_sim_t *s, int node, uint32_t setup_ms);

/** Put a node on the role list or take it off, and tell every node that is up. */
void kad_sim_set_role(kad_sim_t *s, int node, bool on);

/** The list as this one node sees it cannot be read / can be read again. */
void kad_sim_set_role_readable(kad_sim_t *s, int node, bool readable);

/** Stop a node. silent: nobody is told and dials to it hang (a power cut);
 *  otherwise its sessions close and dials are refused (a stopped program). */
void kad_sim_stop(kad_sim_t *s, int node, bool silent);

/** Start it again: a built-in node with an empty table. */
void kad_sim_start(kad_sim_t *s, int node);

/** End the session `opener` has open to `peer`. false: there is none. */
bool kad_sim_break(kad_sim_t *s, int opener, int peer);

/* ── Reading ─────────────────────────────────────────────────────── */

const nodus_key_t *kad_sim_id(const kad_sim_t *s, int node);
kad_contact_t      kad_sim_contact(const kad_sim_t *s, int node);
int                kad_sim_find(const kad_sim_t *s, const nodus_key_t *id);
bool               kad_sim_up(const kad_sim_t *s, int node);
kad_routing_t     *kad_sim_table(kad_sim_t *s, int node);
kad_lookups_t     *kad_sim_engine(kad_sim_t *s, int node);
uint64_t           kad_sim_now(const kad_sim_t *s);

/** By brute force over all nodes: the up to 8 closest to target that are up,
 *  honest and on the role list, closest first; `always` (or -1) is counted even
 *  if it is not. Returns how many. */
int kad_sim_closest(const kad_sim_t *s, const nodus_key_t *target, int always,
                    int out[KAD_K]);

uint64_t kad_sim_sent(const kad_sim_t *s, int kind);
uint64_t kad_sim_dials(const kad_sim_t *s);
/** A hash over every message sent so far: time, ends, kind and bytes. */
uint64_t kad_sim_trace(const kad_sim_t *s);

/* ── Sending, for node logic of a test ───────────────────────────── */

/** Send on a session, from either of its two ends. The bytes are copied. false:
 *  there is no such open session. */
bool kad_sim_send(kad_sim_t *s, int from, int opener, uint64_t sid, int kind,
                  const void *data, size_t len);

/* ── Moving time ─────────────────────────────────────────────────── */

/** Handle everything up to and including now + ms. */
void kad_sim_run(kad_sim_t *s, uint64_t ms);

/** Run until *flag is true. false: `ms` passed first. */
bool kad_sim_run_flag(kad_sim_t *s, const bool *flag, uint64_t ms);

/* ── Built-in nodes ──────────────────────────────────────────────── */

/** Let a node dial another as its first contact. */
void kad_sim_join(kad_sim_t *s, int node, int first);

/** Begin a refresh round if one is due and run its lookups as places in the
 *  engine come free. */
void kad_sim_refresh(kad_sim_t *s, int node);

/** One lookup, run to its end. */
kad_lookup_result_t kad_sim_lookup(kad_sim_t *s, int node,
                                   const nodus_key_t *target);

/** Let nodes 1, 2, ... join through node 0 one after another, 2 s apart, then
 *  run `rounds` refresh rounds of all nodes. */
void kad_sim_converge(kad_sim_t *s, int rounds);

#endif /* KAD_SIM_H */
