/**
 * Nodus — the owner of a DHT node
 *
 * Holds what kad_node.h leaves to its owner: the store file, the clock, the
 * 4002 sessions this node opens (its own pool, every dial pinned), and the
 * clients' frames M5 and M6. One module for both places the DHT runs in: the
 * storage program (dht/nodus_dht_ipc.c) and the combined nodus-server
 * (server/nodus_dht_backend_inproc.c). Everything that comes from outside
 * comes through the functions below, everything that goes out goes through the
 * host view (dht/nodus_dht.h).
 *
 * Governing record: docs/plans/approved/2026-12-22-new-dht-kademlia.md (4.3,
 * 4.4, 4.9, 4.10, 4.12; 7.4 L18, L23, L25; 7.5; 7.6; 7.7) with its Errata.
 *
 * ── Threads and calls back ─────────────────────────────────────────────
 * One thread. A host function that is called from inside this module may call
 * kad_host_session_closed (a session it had to end) and kad_host_on_name (an
 * answer known at once), nothing else.
 *
 * ── Sessions ───────────────────────────────────────────────────────────
 * Requests to other nodes leave on sessions of this module's own pool. A
 * session a peer opened is core's; it becomes known here with its first DHT
 * frame, and its answers go back through the host. No session of the pool is
 * closed for being idle: a contact of the table has an open session (4.4 rule
 * 3). The peer's own core may close one that was idle; the table then dials
 * again.
 *
 * ── First contacts (4.9) ───────────────────────────────────────────────
 * An entry is "id@ip:port" as in persistent_peers: 32 bytes of the node's
 * fingerprint and the node's CHAIN port. The port to dial is the chain port
 * minus 2: a node's ports are udp, udp + 2 for 4002 (server/nodus_server.c,
 * the seed list and the harness's stagef_peer_port) and udp + 4 for 4004
 * (tools/nodus_node_config.c add_seed_entry, stagef_witness_port). The expected
 * id is the one id of the role list that begins with the 32 bytes; an entry
 * with none or with more than one is skipped, and looked at again with every
 * role list. They are handed to the node when the role list and the chain id
 * are there, and again with every new list.
 *
 * ── Answers to clients (L25) ───────────────────────────────────────────
 * The 128 MiB of L25 are two halves. The node reserves room for a read before
 * it starts it: KAD_READ_ROOM (kad_node.h), 64 MiB for reads being worked on.
 * Once a read is answered the answer is this module's: at most KAD_HOST_WINDOW
 * bytes of answers are under way to one client; further ones wait here. What
 * clients have not taken yet, under way and waiting, counts against
 * KAD_HOST_UNTAKEN_ROOM, the other 64 MiB, and not against the node's half, so
 * it never keeps a read from starting.
 * When the answers of all clients together pass that half, the session that
 * has held untaken answers without a break for the longest time is ended
 * through close_origin, and so on until the sum is within the half. A client
 * begins to hold when its untaken bytes go from 0 to more than 0 and stops when
 * they are 0 again; taking a part does not make it younger, taking everything
 * and asking again does. The order is a counter of who began first (not the
 * clock, which may stand still), so there are no equal places. The amount does
 * not choose: a client reading a large page is not ended before the holders
 * that began earlier, however little each holds. Progress is not asked: one that
 * has not taken everything yet can be ended when it is the oldest that is left.
 * One WARN line (slot, how long it held, bytes) names each session
 * ended. The end is done where the outermost call of this
 * module leaves, never from inside a call of the node (settle), because
 * close_origin may report the end at once (kad_host_session_closed).
 *
 * ── Choices of this module where the plan names none (C level) ─────────
 *  - A store beyond the 60 a minute of L18 is answered NOT STORED with reason
 *    "busy", the answer L23 has for reads.
 *  - A dput or dget frame that does not decode is answered with an error frame
 *    (NODUS_ERR_PROTOCOL_ERROR); the client's session stays, as with every
 *    other malformed request on 4001.
 *
 * @file kad_host.h
 */

#ifndef KAD_HOST_H
#define KAD_HOST_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "dht/nodus_dht.h"
#include "kad/kad_node.h"

#ifdef __cplusplus
extern "C" {
#endif

/** The store, in the data directory (7.7, S1). */
#define KAD_HOST_DB_NAME        "dht.db"

/** L18: stores of one connection in one minute. */
#define KAD_HOST_PUTS_PER_MIN   60

/** Answers to reads under way to one client at once. Below what the client
 *  transport closes a connection for (NODUS_CLIENT_OUT_CEILING_BYTES, 12 MiB)
 *  by more than one largest frame, so that other answers still fit. */
#define KAD_HOST_WINDOW         6291456u

/** L25, second half: answers to reads that clients have not taken yet, of all
 *  clients together (64 MiB, with KAD_READ_ROOM the 128 MiB of L25). Provisional
 *  like the rest of L25: the operator confirms it before the node release. */
#define KAD_HOST_UNTAKEN_ROOM   67108864ull

/** From a node's chain port to its node-to-node port. */
#define KAD_HOST_CHAIN_PORT_OFFSET  2u

typedef struct kad_host kad_host_t;

/** Nothing is opened yet. now_ms: a clock for tests, monotonic milliseconds;
 *  NULL = the system's. NULL on a missing host function or no memory. */
kad_host_t *kad_host_new(const nodus_dht_host_t *host,
                         uint64_t (*now_ms)(void *ctx), void *now_ctx);

/** Open the store and start the node. host->identity must be loaded now.
 *  0 / -1 (logged). */
int kad_host_open(kad_host_t *h, const nodus_dht_open_t *open);

/** Ends every session of the pool, frees the node, closes the store. NULL is
 *  fine. */
void kad_host_free(kad_host_t *h);

/* ── The owner's loop ────────────────────────────────────────────── */

/** Events of the pool, waiting up to timeout_ms for one. */
void kad_host_poll(kad_host_t *h, int timeout_ms);

/** What is due: once per pass. */
void kad_host_tick(kad_host_t *h);

/** Input is left on the pool's pending-read list: do not wait elsewhere. */
bool kad_host_read_pending(const kad_host_t *h);

/** A file descriptor that becomes readable when kad_host_poll has work: for an
 *  owner that waits for something else too. */
int  kad_host_fd(const kad_host_t *h);

/* ── From core ───────────────────────────────────────────────────── */

/** A session began in, or ended in, a slot of core's. An ended one is ended
 *  whatever generation is given. */
void kad_host_session_opened(kad_host_t *h, nodus_dht_origin_t origin);
void kad_host_session_closed(kad_host_t *h, nodus_dht_origin_t origin);

/** A request of an authenticated client: a frame whose method is dput or dget.
 *  client: its fingerprint. */
void kad_host_client_frame(kad_host_t *h, int slot, const nodus_key_t *client,
                           const uint8_t *frame, size_t len);

/** A 4002 frame kad_wire_classify calls the DHT's (new or old), on a session
 *  the peer opened. peer: its proven id; ip: its address. */
void kad_host_inter_frame(kad_host_t *h, int slot, const nodus_key_t *peer,
                          const char *ip, const uint8_t *frame, size_t len);

/** The answer to the host's ask_name. */
void kad_host_on_name(kad_host_t *h, uint64_t ask, kad_name_t name);

/* ── Reading ─────────────────────────────────────────────────────── */

/** The contacts of the routing table, closest to this node first. Returns how
 *  many. */
int kad_host_routing(const kad_host_t *h, nodus_dht_peer_addr_t *out, int max);

/** Bytes of answers to reads that clients have not taken yet; within
 *  KAD_HOST_UNTAKEN_ROOM whenever a call of this module has returned. */
uint64_t kad_host_held(const kad_host_t *h);

/** For tests: the node, and the sessions of the pool that are open. */
kad_node_t *kad_host_node(kad_host_t *h);
int         kad_host_open_sessions(const kad_host_t *h);

#ifdef __cplusplus
}
#endif

#endif /* KAD_HOST_H */
