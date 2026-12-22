/**
 * Nodus — whole DHT nodes on the simulated network (tests only)
 *
 * Puts a kad_node with a store of its own on every node of kad_sim.h: frames as
 * they are on the wire, sessions, chain-name answers, clients. Shared by
 * test_kad_node, test_kad_replication and test_kad_faults.
 *
 * ── What is like the real thing ────────────────────────────────────────
 *  - The frames are the bytes kad_wire makes; the store is a file (dht.db).
 *  - The peer's end of a session has a number of its own; a restarted program
 *    begins its numbers anew.
 *  - A chain-name answer comes later, or never.
 * What is not: see kad_sim.h.
 *
 * ── Files ──────────────────────────────────────────────────────────────
 * The stores lie in a fresh directory /tmp/kad_net_XXXXXX. kad_net_free removes
 * the files it made there and the directory; a killed run leaves them.
 *
 * ── Rules ──────────────────────────────────────────────────────────────
 * As in kad_sim.h: a test calls a node or store between two runs of the clock, or
 * from a hook of that same node (the store only). Misuse ends the process.
 *
 * @file kad_net.h
 */

#ifndef KAD_NET_H
#define KAD_NET_H

#include "kad_sim.h"
#include "kad/kad_node.h"

/** Wall clock at simulated time 0. */
#define KAD_NET_WALL   1800000000ull
#define KAD_NET_DAY    86400ull

/** Kind of the frames sent with kad_net_raw in kad_sim's counters; the DHT's own
 *  are KAD_NET_KIND(method, type). */
#define KAD_NET_KIND_RAW        15
#define KAD_NET_KIND(m, t)      (KAD_SIM_OTHER + (int)(m) * KAD_TYPES + (int)(t))

typedef struct kad_net kad_net_t;

/* ── Records ─────────────────────────────────────────────────────── */

/** A signed record with its body and digest. */
typedef struct {
    kad_record_t rec;
    nodus_key_t  digest;
    uint8_t     *body;
} krec_t;

/** Fingerprint of test identity i (0 to 1023); the key pair comes from i. */
const nodus_key_t *kad_net_identity(int i);

/** label: the label is this number, repeated. The body is made from the label,
 *  the identity and seq. */
krec_t *krec_new(int identity, uint8_t kind, uint32_t label, uint64_t seq,
                 uint64_t end, size_t body_len);
void    krec_free(krec_t *r);

/** The key such a record has. */
nodus_key_t kad_net_key(int identity, uint8_t kind, uint32_t label);

/* ── Network ─────────────────────────────────────────────────────── */

/** `nodes` nodes, up, on the role list, not joined. limits NULL = the plan's. */
kad_net_t *kad_net_new(int nodes, uint32_t seed, const kad_store_limits_t *limits);
void       kad_net_free(kad_net_t *net);

/** Add a node; it has no first contact yet. */
int  kad_net_add(kad_net_t *net);

/** Give a node its first contact. */
void kad_net_join(kad_net_t *net, int node, int first);

/** Nodes 1, 2, ... join through node 0, 2 s apart; then 31 minutes pass: three
 *  refresh rounds. */
void kad_net_converge(kad_net_t *net);

kad_sim_t   *kad_net_sim(kad_net_t *net);
kad_node_t  *kad_net_node(kad_net_t *net, int node);
kad_store_t *kad_net_store(kad_net_t *net, int node);
void         kad_net_counters(kad_net_t *net, int node, kad_counters_t *out);

/** Let time pass. */
void kad_net_run(kad_net_t *net, uint64_t ms);

/** This node's wall clock, and how far it is ahead (or behind). */
uint64_t kad_net_wall(kad_net_t *net, int node);
void     kad_net_skew(kad_net_t *net, int node, int64_t seconds);

/** The program ends and starts again, with its store or an empty one. */
void kad_net_stop(kad_net_t *net, int node, bool silent);
void kad_net_start(kad_net_t *net, int node, bool empty_store, int first);

/* ── The chain ───────────────────────────────────────────────────── */

typedef enum {
    KAD_NET_NAMED = 0,          /* everybody has a name                     */
    KAD_NET_UNNAMED,
    KAD_NET_CHAIN_UNREADABLE,   /* said at once                             */
    KAD_NET_CHAIN_SILENT        /* no answer ever                           */
} kad_net_chain_t;

/** What one node's chain says, delay_ms after it was asked. */
void kad_net_chain(kad_net_t *net, int node, kad_net_chain_t chain,
                   uint32_t delay_ms);

/* ── Lying nodes ─────────────────────────────────────────────────── */

/** Sees every request (M1 to M4) that reaches the node before the node does.
 *  true: it has dealt with it, the node does not see it. */
typedef bool (*kad_net_hook_fn)(void *ctx, kad_net_t *net, int node, int from,
                                const kad_session_ref_t *s,
                                const kad_msg_t *msg);
void kad_net_hook(kad_net_t *net, int node, kad_net_hook_fn hook, void *ctx);

/** Answer in a hook; raw: with bytes that need not decode. */
void kad_net_reply(kad_net_t *net, int node, const kad_session_ref_t *s,
                   const uint8_t *frame, size_t len);
void kad_net_reply_raw(kad_net_t *net, int node, const kad_session_ref_t *s,
                       const uint8_t *frame, size_t len);

/** Send any bytes on the session `from` has open to `to`. false: none is open. */
bool kad_net_raw(kad_net_t *net, int from, int to, const uint8_t *frame,
                 size_t len);

/** Has `from` a session open to `to`. */
bool kad_net_open(kad_net_t *net, int from, int to);

/** A node that has a session open to every other one. After kad_net_converge
 *  there is one among up to 16 nodes: a node of the larger half of the ids has
 *  room in its table for all of the other half. The process ends if not. */
int kad_net_hub(kad_net_t *net);

/** Frames that reached the node and are not the DHT's. */
int kad_net_others(const kad_net_t *net, int node);

/* ── Clients ─────────────────────────────────────────────────────── */

typedef struct {
    nodus_key_t writer;
    nodus_key_t digest;
    uint64_t    seq;
    uint64_t    end;
    uint64_t    size;           /* of R                                     */
} kad_got_t;

/** One client request and its answer. */
typedef struct {
    bool             done;
    int              answers;   /* must end as 1                            */
    uint64_t         began, ended;      /* ms                               */
    kad_put_result_t put;
    kad_get_result_t get;       /* recs is NULL; the records are in got     */
    kad_got_t       *got;
} kad_call_t;

kad_call_t *kad_net_put_begin(kad_net_t *net, int node, uint64_t conn,
                              const krec_t *rec);
kad_call_t *kad_net_get_begin(kad_net_t *net, int node, uint64_t conn,
                              const nodus_key_t *identity,
                              const kad_want_t *want);
void        kad_call_free(kad_call_t *c);

/** The same, run to the answer. */
kad_put_result_t kad_net_put(kad_net_t *net, int node, const krec_t *rec);
kad_call_t      *kad_net_get(kad_net_t *net, int node, const kad_want_t *want);

kad_want_t kad_want(uint8_t kind, const nodus_key_t *key,
                    const nodus_key_t *writer, const nodus_key_t *after);

/* ── Stores, read directly ───────────────────────────────────────── */

/** Put a record into a node's store past the network; everybody has a name. */
void kad_net_seed(kad_net_t *net, int node, const krec_t *rec);

/** Does the node's store hold exactly this version. */
bool kad_net_holds(kad_net_t *net, int node, const krec_t *rec);

/** Do exactly the nodes closest to the key hold it: the up to 8 closest that are
 *  up and on the role list, by brute force, and nobody else that is up. */
bool kad_net_placed(kad_net_t *net, const krec_t *rec);

/** The closest nodes of a key by brute force. Returns how many. */
int kad_net_closest(kad_net_t *net, const nodus_key_t *key, int out[KAD_K]);

#endif /* KAD_NET_H */
