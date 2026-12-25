/**
 * @file nodus/src/net/nodus_p2p_reach.h
 * @brief The reachability check of the light storage node plan (section
 *        5.8): the check connection, channel 0x74 and the check itself.
 *
 * ── THE CHECK CONNECTION ───────────────────────────────────────────────
 * A SEPARATE connection between two 4004 hosts that are already connected
 * to each other, authenticated by the ordinary 4004 handshake, outside the
 * host's connection set. The reach pool is a SECOND `cmt_p2p_transport_t`
 * (reach mode) whose sockets share the host's readiness set. The handshake
 * code is the transport's own, run unchanged: the dial is pinned to the
 * asker's key, both sides sign and verify under purpose 0x0A, ML-KEM-1024
 * and ML-DSA-87. Only what follows differs: no NodeInfo. Because the pool's
 * connection set and inbound count are its own, a check connection is never
 * in the host's connection set, never counted as an inbound or outbound
 * peer, and never reaches the switch, the peer set, the address book or a
 * channel.
 *
 * CHECKER (dials): the asker's address, pinned to the asker's key; after
 * authentication it sends DIALBACK (32 bytes: tag16 | request id) and waits
 * for ONE byte (0x01), then closes.
 * ASKER (listens): one WINDOW per checker (up to the pool's 16): the
 * checker's key, IP and request id, and an end time. One incoming
 * connection from that IP is taken out of the host's accept loop before the
 * ordinary filters see it — the narrow hole in "one connection per IP"
 * (decision 2026-09-26-witness-port-session.md K2 layer 2; plan 13.2 A-6).
 * A connection from ANOTHER IP passes the ordinary filters by itself; when
 * its handshake ends authenticated, incoming, with the key of a checker
 * that has an open, unused window, the host claims it at that point (the
 * transport's `claim_inbound` row): it leaves the ordinary connection set
 * and inbound count and never starts NodeInfo. No filter is widened.
 * After authentication the asker's key check is the only guard: another key
 * is closed and the window stays open until its end; then exactly the
 * announced 32 bytes are read, 0x01 answered, and the connection closed
 * once that byte is written.
 *
 * ── CHANNEL 0x74 (plan 6.3; bytes: nodus_p2p_reach_wire.h) ─────────────
 * The host carries the channel when built with
 * `nodus_p2p_host_params_t.reach_channel`; `nodus_p2p_reach_enable` then
 * turns the service on. Asker: `nodus_p2p_reach_ask` sends REQUEST; NOTICE
 * opens the window and is answered with READY; DATA_REQUEST is paid only by
 * a node with `pay_data` (never above 100 000 bytes for one request);
 * ANSWER is kept.
 * Checker: REQUEST goes into a queue (8 dial places for members, 2 for
 * others, a member is never answered busy, a non-member is served once in
 * 60 s), NOTICE / READY, DATA_REQUEST / DATA before a dial to an address
 * with another IP than the observed one, the dial, ANSWER with the code of
 * 6.3 and the observed address always filled. A failed dial (codes 1, 2) is
 * repeated after floor(E/4) blocks, at most 3 dials for one recorded
 * address and 6 for one member in an epoch; a request without its turn is
 * dropped when the epoch ends. RECORD_REQUEST / RECORD_ANSWER carry one
 * signed address record; what is received goes through
 * cmt_p2p_addrbook_add_signed. A message of any other length or kind, or in
 * a wrong state, stops the peer.
 *
 * The end of a dial for a member's mode-1 request is told to the embedder
 * (policy `member_check`, `nodus_p2p_reach_check_t`: code, the committed
 * height at the start and at the end of the dial, the record's sequence
 * number). A witness keeps it as the evidence of the payment condition
 * (plan 5.8 "When it stops holding", package 9; witness/
 * nodus_witness_storage_reporter.h). The module itself decides nothing
 * from it.
 *
 * ── WHEN A MEMBER ASKS, AND WHEN THE CHECKER READS ITS RECORD ──────────
 * (light storage plan 5.8; an honest node with an open port must be dialed in
 * every epoch.) The ASKER'S epoch is not the checker's: a checker further away
 * commits the same block some 10 to 100 ms later and would put the request in
 * the old epoch. So `nodus_p2p_reach_epoch_tick` asks a checker once per epoch
 * OF THAT CHECKER (policy `checker_height`), never while that is unknown or
 * more than one epoch away from this node's own height, ahead or behind (the
 * height is the checker's word: without the two bounds it could have itself
 * asked, and paid dial data, as often as it likes). The
 * request follows this node's own signed record on the same connection: it is
 * sent only when the CURRENT record has left completely (peer exchange handed
 * it over, nothing of that channel waits: `nodus_p2p_host_own_record_state`
 * LEFT), so the byte stream carries the record first; without a record of its
 * own a node asks nobody (one log line per epoch). It asks again in the same
 * epoch when its record is newer than at the last request (sequence number;
 * no call from outside is needed), and after an answer 6 it has the record
 * pushed to that checker once more and asks when it has left.
 * The CHECKER reads a member's record only when the request's TURN comes
 * (before the NOTICE; `resolve_record`), not when the request arrives, and
 * not while a record of that member is still in verification
 * (`cmt_p2p_addrbook_verifying`): such a request waits for a later pass and
 * keeps its place. No record then: answer 6. The address rules (strict,
 * routable), the dial data and the record's sequence number follow the record
 * read; a repeat reads it again. A non-member's mode-1 request is answered 6
 * at once.
 *
 * ── CALLER'S OBLIGATIONS ───────────────────────────────────────────────
 * Same thread as every other host call. `nodus_p2p_reach_enable` after
 * `nodus_p2p_host_init`; the host's own poll drives the pool and the
 * service (`nodus_p2p_host_poll_io`), and `nodus_p2p_host_free` frees them.
 * An embedder that asks (`nodus_p2p_reach_epoch_tick`) gives policy
 * `checker_height` (a checker's height is otherwise taken to be its own) and
 * calls the tick every pass AFTER the host's poll, so that the request is
 * sent behind the record. It closes its mode-0 requests
 * (`nodus_p2p_reach_ask_close`) when it has its verdict or gives up: the
 * epoch question to that checker waits for it.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_P2P_REACH_H
#define NODUS_P2P_REACH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "net/nodus_p2p_host.h"
#include "net/nodus_p2p_reach_wire.h"

#ifdef __cplusplus
extern "C" {
#endif

/** The bytes the checker sends over the check connection: DIALBACK. */
#define NODUS_P2P_REACH_TOKEN_LEN NODUS_REACH_DIALBACK_LEN
/** The acknowledgement byte the asker answers with. */
#define NODUS_P2P_REACH_ACK 0x01

/** Most simultaneous check connections of both ends together, and most
 *  windows at once. The plan's pool is 16 (5.7). */
#define NODUS_P2P_REACH_POOL_MAX 16
/** Own time-out of one check connection, dial to acknowledgement (5.8: 5 s
 *  in all), and the default window length (5.8: 8 s after READY). */
#define NODUS_P2P_REACH_TIMEOUT_NS (5LL * 1000 * 1000 * 1000)
#define NODUS_P2P_REACH_WINDOW_NS  (8LL * 1000 * 1000 * 1000)

/* ── the numbers of the plan (5.8, 6.3) ──────────────────────────────── */
/** The port a mode-0 request may name unless addr_book_strict is off. */
#define NODUS_P2P_REACH_PORT        4004
/** DATA_REQUEST always asks this many bytes; an asker sends at most the
 *  second number for one request of its own, all DATA_REQUESTs together. */
#define NODUS_P2P_REACH_DATA_BYTES      30000
#define NODUS_P2P_REACH_DATA_ASKER_MAX  100000
/** Dials at once: for members, and separately for everyone else. */
#define NODUS_P2P_REACH_PLACES_MEMBER   8
#define NODUS_P2P_REACH_PLACES_OTHER    2
/** READY must follow NOTICE within this; else a member's request goes to the
 *  end of the queue and a non-member's is answered busy. The data wait after DATA_REQUEST uses the same bound. */
#define NODUS_P2P_REACH_READY_WAIT_NS   (5LL * 1000 * 1000 * 1000)
/** A non-member is served once in this. */
#define NODUS_P2P_REACH_OTHER_INTERVAL_NS (60LL * 1000 * 1000 * 1000)
/** Dials for one recorded address and for one member, per epoch. */
#define NODUS_P2P_REACH_DIALS_PER_ADDR  3
#define NODUS_P2P_REACH_DIALS_PER_MEMBER 6
/** One RECORD_REQUEST per peer in this. */
#define NODUS_P2P_REACH_RECORD_INTERVAL_NS (1000LL * 1000 * 1000)
/** A RECORD_REQUEST without an answer is waited for this long, then the peer
 *  can be asked again (the other side drops a request that comes within the
 *  interval above, and a message its queue has no room for). As long as the
 *  fetch client waits after it asked (NODUS_SEG_FETCH_DIAL_WAIT_MS). */
#define NODUS_P2P_REACH_RECORD_WAIT_NS  (7LL * 1000 * 1000 * 1000)
/** The queue holds this many requests (1024 members + others, 6.3). */
#define NODUS_P2P_REACH_QUEUE_MAX       2048
/** The reason code the host's stop-peer call is given. */
#define NODUS_P2P_REACH_STOP_PROTOCOL   0x74

typedef struct nodus_p2p_reach nodus_p2p_reach_t;

/** What ended a check. Values 0, 1, 2, 5 are the plan's codes (6.3). */
typedef enum {
    NODUS_P2P_REACH_REACHED         = 0,  /* token delivered and acknowledged */
    NODUS_P2P_REACH_NO_CONNECTION   = 1,  /* no connection / no authentication */
    NODUS_P2P_REACH_OTHER_IDENTITY  = 2,  /* authenticated as another key     */
    NODUS_P2P_REACH_FAULT           = 5   /* authenticated with the right key,
                                             no valid token / acknowledgement */
} nodus_p2p_reach_code_t;

typedef enum {
    NODUS_P2P_REACH_CHECKER = 1,
    NODUS_P2P_REACH_ASKER   = 2
} nodus_p2p_reach_role_t;

typedef enum {
    NODUS_P2P_REACH_EV_CHECK  = 0,  /* a check connection ended (role, code) */
    NODUS_P2P_REACH_EV_ANSWER = 1,  /* an ANSWER arrived (asker): code, ip, port */
    NODUS_P2P_REACH_EV_RECORD = 2   /* a RECORD_ANSWER arrived (asker)         */
} nodus_p2p_reach_ev_kind_t;

typedef struct {
    nodus_p2p_reach_ev_kind_t kind;
    nodus_p2p_reach_role_t role;
    nodus_p2p_reach_code_t code;   /* EV_ANSWER: the wire code 0..6          */
    bool     timed_out;        /* ended by its own time-out / window end     */
    /** The handshake's cmt_p2p_err_t when it failed before authentication
     *  (checker: the dial; asker: the incoming one); 0 otherwise. */
    int      transport_err;
    /** EV_CHECK checker: the asker's ID that was dialed. EV_CHECK asker: the
     *  ID that authenticated, or the window's checker ("" if none). EV_ANSWER:
     *  the checker. EV_RECORD: the peer that answered. */
    char     peer_id[CMT_P2P_ID_CAP];
    uint8_t  request_id[NODUS_REACH_ID_LEN];   /* EV_ANSWER                   */
    uint8_t  ip[NODUS_REACH_IP_LEN];           /* EV_ANSWER: observed address */
    uint16_t port;                             /* EV_ANSWER: port dialed      */
    bool     found;                            /* EV_RECORD                   */
    int      record_result;                    /* EV_RECORD: add_signed's rc  */
    uint8_t  fp[NODUS_REACH_FP_LEN];           /* EV_RECORD                   */
} nodus_p2p_reach_event_t;

/** One dial of THIS node (a checker) for a member's mode-1 request, as the
 *  embedder is told about it when the dial ends (policy `member_check`). It
 *  is the only way the result of a member's check leaves the module; the
 *  light storage plan's payment condition (5.8, package 9) reads it. Only
 *  dials count: the connection the member already has with this node is
 *  never reported here. */
typedef struct {
    char     peer_id[CMT_P2P_ID_CAP];   /* the member's ID (the one dialed)      */
    nodus_p2p_reach_code_t code;        /* how the dial ended: 0, 1, 2 or 5      */
    /** false: a committed height could not be read; the heights are 0 and the
     *  result is no evidence for any epoch. */
    bool     heights_known;
    uint64_t dial_height;               /* committed height when the dial began  */
    uint64_t end_height;                /* ... and when it ended                 */
    /** Sequence number of the member's signed record the dial was made to
     *  (the record held when the request arrived). */
    uint64_t record_seq;
    uint8_t  ip[NODUS_REACH_IP_LEN];    /* the address dialed (::ffff:a.b.c.d)   */
    uint16_t port;
} nodus_p2p_reach_check_t;

/** What the embedder knows (NULL row = the neutral answer). */
typedef struct {
    void *ctx;
    /** Member of the storage set(H) or set(H-E): never answered "busy",
     *  may ask in mode 1. NULL: nobody. */
    bool (*is_member)(void *ctx, const char *peer_id);
    /** A verified validator or pin: its answers count for the verdict and
     *  the node asks it once per epoch (`nodus_p2p_reach_epoch_tick`).
     *  NULL: nobody. */
    bool (*is_checker)(void *ctx, const char *peer_id);
    /** The node's committed height; with `epoch_len` it gives the epoch and
     *  the repeat distance. NULL: epoch 0 forever, no repeats. */
    uint64_t (*height)(void *ctx);
    /** The committed height by which a member's dial is stamped (its start and
     *  its end, `nodus_p2p_reach_check_t`). Written to `*h`; false = it could
     *  not be read. NULL: the `height` row. A witness gives the height the
     *  storage reporter chooses its epoch by. */
    bool (*check_height)(void *ctx, uint64_t *h);
    /** A dial for a member's mode-1 request ended (also one whose request was
     *  replaced or whose epoch ended meanwhile: the dial happened). NULL:
     *  nothing is told. Called on the host's thread, inside a poll. */
    void (*member_check)(void *ctx, const nodus_p2p_reach_check_t *c);
    /** ASKER: the height the checker `peer_id` is known to have COMMITTED,
     *  from what it announced itself on its connection to this node. Written
     *  to `*h`; false = not known (yet). NULL: every checker is taken to be
     *  at this node's own height. */
    bool (*checker_height)(void *ctx, const char *peer_id, uint64_t *h);
} nodus_p2p_reach_policy_t;

typedef struct {
    int pool_max;              /* 1..NODUS_P2P_REACH_POOL_MAX; 0 = the max   */
    int64_t timeout_ns;        /* 0 = NODUS_P2P_REACH_TIMEOUT_NS             */
    nodus_p2p_reach_policy_t policy;
    uint64_t epoch_len;        /* E in blocks; 0 = no epochs                 */
    bool checker;              /* answer other nodes' requests (a full node) */
    bool pay_data;             /* pay a DATA_REQUEST (a full node; a light
                                  node does not: its address has changed)   */
    bool events;               /* queue events for nodus_p2p_reach_next_event
                                  (a test, the light program); false: none  */
} nodus_p2p_reach_cfg_t;

/** What a test reads to see that every place is free again. */
typedef struct {
    int  entries;              /* check connections in progress (both ends) */
    int  transport_slots;      /* live connections of the pool's transport  */
    int  transport_inbound;    /* its inbound count                         */
    int  open_sockets;         /* sockets of the pool in the host's set     */
    int  windows;              /* open windows                              */
    bool window_open;          /* windows > 0                               */
    int  requests;             /* checker: requests held (any stage)        */
    int  dialing;              /* checker: dials in progress                */
    int  asks;                 /* asker: open requests                      */
    int  events_dropped;       /* events lost to a full queue               */
    uint64_t data_paid;        /* asker: dial data bytes sent since enable  */
} nodus_p2p_reach_stats_t;

/** Build the pool (and, when the host carries the channel, the service)
 *  beside an init'ed host (not necessarily started).
 *  @return 0; -1 (logged) when the host is not init_ok, the pool exists
 *  already, or something could not be built — nothing is left half-built. */
int  nodus_p2p_reach_enable(nodus_p2p_host_t *h, const nodus_p2p_reach_cfg_t *cfg);

/* ── the pool: one check connection, no channel ────────────────────────
 * (What the service uses; a test may call them directly.) */

/** ASKER: open a window for ONE connection from `checker_ip`, whose key
 *  must hash to `checker_id`, carrying exactly `token`, until `ttl_ns` from
 *  now (<= 0: NODUS_P2P_REACH_WINDOW_NS). One window per checker and per IP;
 *  a window of the same checker that is not in use is replaced. @return 0;
 *  -1 when the pool is not enabled, the pool is full, an argument is bad,
 *  or the checker's window is in use. */
int  nodus_p2p_reach_expect(nodus_p2p_host_t *h, const char *checker_id,
                            const cmt_p2p_ip_t *checker_ip,
                            const uint8_t token[NODUS_P2P_REACH_TOKEN_LEN],
                            int64_t ttl_ns);

/** CHECKER: dial `asker` (its ID, IP and port) and deliver `token` over the
 *  authenticated connection. At most one in progress per IP. @return 0
 *  (started; the outcome arrives as an event); 1 when there is no place now
 *  (the pool is full, or a dial to that IP is in progress); -1 when the pool
 *  is not enabled or the dial could not be started at all. */
int  nodus_p2p_reach_dial(nodus_p2p_host_t *h, const cmt_p2p_netaddr_t *asker,
                          const uint8_t token[NODUS_P2P_REACH_TOKEN_LEN]);

/* ── the service: channel 0x74 ─────────────────────────────────────── */

/** ASKER: send a REQUEST to the connected peer `checker_id` (one open per
 *  peer, a new one replaces the old). Mode 0 names `port` (the asker's
 *  listening port), mode 1 ignores it. @return 0 and the request id in
 *  `id_out` (may be NULL); -1 when the service is off, the peer is not
 *  connected or the message could not be queued. */
int  nodus_p2p_reach_ask(nodus_p2p_host_t *h, const char *checker_id,
                         uint8_t mode, uint16_t port,
                         uint8_t id_out[NODUS_REACH_ID_LEN]);

/** ASKER: close the open request to `checker_id`; what its checker already
 *  sent for it is dropped when it arrives. */
void nodus_p2p_reach_ask_close(nodus_p2p_host_t *h, const char *checker_id);

/** ASKER: the held answers of the open requests (one per checker, the last
 *  answer), as the verdict function takes them. `eligible` comes from the
 *  policy's is_checker, `confirmed` from this node's own listener.
 *  @return how many were written (at most `max`). */
int  nodus_p2p_reach_answers(const nodus_p2p_host_t *h,
                             nodus_reach_answer_t *out, int max);

/** ASKER: the verdict about (`ip`, `port`) over the held answers. */
nodus_reach_verdict_t nodus_p2p_reach_verdict(const nodus_p2p_host_t *h,
                                              const uint8_t ip[NODUS_REACH_IP_LEN],
                                              uint16_t port);

/** ASKER (a full storage node): ask every connected checker (policy
 *  is_checker) in mode 1, once per epoch OF THAT CHECKER (its height from
 *  policy `checker_height`, / epoch_len): not while its height is unknown, not
 *  twice in one epoch of the checker, and the request of a checker is sent only
 *  after this node's CURRENT signed record has left on the connection to it
 *  (nodus_p2p_host_own_record_state: LEFT). While this node has no record of
 *  its own nobody is asked (one log line per epoch). Asked again in the same
 *  epoch: when this node's record is a newer one (sequence number) than at the
 *  last request to that checker, and after an answer 6 (the record is then
 *  pushed to that checker once more, nodus_p2p_host_push_own_record, and the
 *  request follows once it has left). A host without peer exchange
 *  (NODUS_P2P_OWNREC_NO_EXCHANGE) waits for nothing and repeats nothing. With
 *  the row NULL every checker is taken to be at this node's own height.
 *  What this question has asked of a checker (its epoch, the record's number,
 *  "ask again after 6") is kept per checker APART from the open request: a
 *  mode-0 request (`nodus_p2p_reach_ask`) neither sets nor loses it, and does
 *  not count as the question of the epoch. A checker whose open entry is a
 *  mode-0 request, answered or not, is left alone by the tick until the
 *  EMBEDDER CLOSES that request (`nodus_p2p_reach_ask_close`, when it has its
 *  verdict or gives up; the epoch question waits for it) or the peer goes;
 *  then the question is asked if it is still due. A mode-0 request that
 *  replaces a mode-1 request which has no answer yet, or whose failed dial the
 *  checker was still going to repeat (codes 1 and 2), makes that epoch's question
 *  due again (the checker drops the older request: no dial would come).
 *  Call it from the host's loop. */
void nodus_p2p_reach_epoch_tick(nodus_p2p_host_t *h);

/** ASKER: a checker is still going to dial the address in this node's signed
 *  record: a question in mode 1 is open that has no answer yet, or whose dial
 *  failed (codes 1 and 2) fewer than NODUS_P2P_REACH_DIALS_PER_ADDR times. Not
 *  for longer than twice the distance of a repeat (2 x E/4 blocks of this node's
 *  own height) after the question or the last answer. While it is true a
 *  request in mode 0 would take the place of that dial: an embedder that only
 *  wants to look again waits. */
bool nodus_p2p_reach_record_pending(const nodus_p2p_host_t *h);

/** ASKER without `pay_data` (a light node): how many different checkers, asked about
 *  this node's record (mode 1), want dial data because they see one and the same
 *  other address for it. One of them can say so falsely; at least
 *  NODUS_REACH_VERDICT_MIN mean that this node's address has changed (plan 5.8),
 *  and a check in mode 0 cannot give a verdict with fewer. The embedder then checks
 *  in mode 0 and, when that says reachable, sets the new address. The count falls to
 *  0 with the requests of that check. */
int nodus_p2p_reach_other_address(const nodus_p2p_host_t *h);

/** Ask the connected peer `peer_id` for the signed address record of the
 *  identity whose SHA3-512 key fingerprint is `fp` (one open per peer). The
 *  answer arrives as EV_RECORD after cmt_p2p_addrbook_add_signed. @return 0;
 *  -1 when the service is off, the peer is not connected, one is open (for at
 *  most NODUS_P2P_REACH_RECORD_WAIT_NS), or the peer left four without an
 *  answer. An answer that comes after the wait is still taken. */
int  nodus_p2p_reach_ask_record(nodus_p2p_host_t *h, const char *peer_id,
                                const uint8_t fp[NODUS_REACH_FP_LEN]);

bool nodus_p2p_reach_next_event(nodus_p2p_host_t *h, nodus_p2p_reach_event_t *ev);

void nodus_p2p_reach_stats(const nodus_p2p_host_t *h, nodus_p2p_reach_stats_t *st);

/** TEST ONLY: the local address the pool's dials bind to (the checker's
 *  check connection then leaves from another IP than its ordinary one). */
int  nodus_p2p_reach_set_source(nodus_p2p_host_t *h, const char *ip);
/** TEST ONLY: a checker that authenticates and then sends nothing. */
void nodus_p2p_reach_test_silent_checker(nodus_p2p_host_t *h, bool silent);

/** The address rule of a checker with addr_book_strict on: may `ip` be dialled
 *  for the asker `peer_id`? True for an address of the open internet, whatever
 *  the port (that mode 0 is for port 4004 only is the caller's rule)
 *  (cmt_p2p_netaddr_routable, the reference's Routable()). That function
 *  judges the WHOLE address: one without a valid ID is not routable whatever
 *  its IP is, so the asker's ID belongs to the question. Pure. */
bool nodus_p2p_reach_routable(const char *peer_id, const cmt_p2p_ip_t *ip,
                              uint16_t port);

/* ── called by the host (nodus_p2p_host.c) ────────────────────────────── */

/** One pass: sockets, handshake steps, results, time-outs, the queue. */
void nodus_p2p_reach_poll(nodus_p2p_reach_t *r);
/** The continuous write of the pool's sockets. */
void nodus_p2p_reach_flush(nodus_p2p_reach_t *r);
/** The dial source of the pool's own io (nodus_p2p_host_set_dial_source). */
int  nodus_p2p_reach_io_source(nodus_p2p_reach_t *r, const char *ip);
/** A worker's handshake job came back for the pool's transport. */
void nodus_p2p_reach_job_done(nodus_p2p_reach_t *r, cmt_p2p_hs_job_t *job);
/** True while a check connection, a window or a request is in progress. */
bool nodus_p2p_reach_active(const nodus_p2p_reach_t *r);
/** Free everything the pool holds; call after the host's worker stopped. */
void nodus_p2p_reach_free(nodus_p2p_reach_t *r);
/** One message of channel 0x74 from `src`. @return 0; -1 = stop the peer. */
int  nodus_p2p_reach_on_message(nodus_p2p_host_t *h, cmt_p2p_peer_t *src,
                                const uint8_t *msg, size_t len);
/** A peer left: its requests, asks and open record request are dropped. */
void nodus_p2p_reach_on_peer_gone(nodus_p2p_host_t *h, const char *peer_id);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_P2P_REACH_H */
