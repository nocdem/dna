/**
 * @file shared/dnac/cmt_memr.h
 * @brief cometbft @v0.38.26 `mempool/reactor.go` ported to C — the Flood
 *        gossip of the mempool, receiver `memR`.
 *
 * ═══ STATUS: LIVE ═══════════════════════════════════════════════════════
 * Wave R3-M of the cometbft → C consensus port. Constructed on every
 * version-3 node by `nodus_witness_cmt_live_init`
 * (nodus/src/witness/nodus_witness.c:2343 `cmt_memr_init`) since THE LIVE
 * FLIP (4a43e3a96, v0.19.61); its peers come from the 4004 p2p host
 * (nodus_witness_p2p.c:2166 `cmt_memr_add_peer`).
 * ════════════════════════════════════════════════════════════════════════
 *
 * ── WHAT IT DOES ───────────────────────────────────────────────────────
 * Every transaction that enters the local mempool is offered, one per
 * message, to every connected peer that did not send it, in mempool
 * order; every `Txs` message a peer sends is fed transaction by
 * transaction into `cmt_mem_check_tx`. Batching is DISABLED in the
 * reference (:240-241, tendermint#5796): one transaction per `Txs` on
 * send; receive accepts any number, as the reference does (:165-179).
 *
 * ── GOROUTINES → A TICK (umbrella rev 4, substitution item 7) ──────────
 * The reference runs one `broadcastTxRoutine` (:195-264) per peer, a
 * goroutine that walks the mempool's CList from `TxsFront()` and blocks
 * at five places: the empty list (:210), the three `time.Sleep(100 ms)`
 * sites (:229, :236, :249), the `NextWaitChan` at the tail (:255), and
 * — inside `peer.Send` (p2p/peer.go:260-262) — the MConnection's send
 * queue. Here every peer has a CURSOR (`next`, :197) and `cmt_memr_tick`
 * runs each peer's routine, in ascending slot order, from where it left
 * off until it would block; the blocking points become:
 *   · empty list                 → the pass ends; next tick re-reads Front
 *   · NextWaitChan not ready     → the pass ends PARKED IN THE SELECT on
 *                                  that element (`waiting_next`); the
 *                                  next tick re-reads `cmt_clist_elem_
 *                                  next_wait_ready` and, when ready,
 *                                  resumes at :257 (advance), never at
 *                                  the loop top — the goroutine does not
 *                                  re-send the element it is parked on
 *   · the three sleeps           → DEVIATION R3-M-1: a per-peer
 *                                  `not_before` deadline of now + 100 ms
 *                                  (PeerCatchupSleepIntervalMS,
 *                                  mempool.go:16); the routine is skipped
 *                                  until the host's clock passes it. The
 *                                  reactor takes `cmt_mono_fn`
 *                                  (CLOCK_MONOTONIC — a `time.Sleep` is
 *                                  a monotonic wait; decision
 *                                  2026-09-30-monotonic-waits.md) for
 *                                  these three sites and for NOTHING
 *                                  ELSE.
 *   · `Send` blocking            → the host's `send` row is NON-BLOCKING
 *                                  and returns false when it cannot queue;
 *                                  the reference's `false` after the
 *                                  MConnection timeout (peer.go:258-259)
 *                                  and this false take the same branch
 *                                  (:248-251): sleep, and RETRY THE SAME
 *                                  TRANSACTION — the cursor does not move.
 * `peer.Quit()` / `memR.Quit()` (:214-217, :258-261) end a routine; here
 * `cmt_memr_remove_peer` and `cmt_memr_stop` end it. A routine that has
 * ended is not restarted by a later start, exactly as a returned
 * goroutine is not.
 *
 * ── THE EXPERIMENTAL GOSSIP LIMITS (:30-34, :45-46, :94-131) ───────────
 * `semaphore.Weighted` of capacity `ExperimentalMaxGossipConnectionsTo
 * {Persistent,NonPersistent}Peers` (0 = unlimited, config.go:786-787);
 * an unconditional peer skips it (:96-97). The semaphore is
 * golang.org/x/sync v0.11.0 semaphore/semaphore.go (pinned, rev 17; its
 * line numbers as corrected in rev 18), and the port keeps its rules by
 * line:
 *   · `Acquire` (:113 here; semaphore.go:38-107) takes a slot AT ONCE
 *     only if capacity is free AND `s.waiters.Len() == 0` (:52);
 *     otherwise the caller joins the BACK of the waiter list (:69-71).
 *     → `cmt_memr_add_peer`: a newcomer starts its routine only when a
 *     slot is free AND no present peer is WAITING on the same semaphore;
 *     otherwise it is WAITING. A peer added between a release and the
 *     next tick therefore does NOT overtake a peer already waiting.
 *   · `Release` (:121 here; semaphore.go:122-131) → `notifyWaiters`
 *     (:133-160) serves the waiter list from the FRONT, each waiter on
 *     capacity alone (:141, :156), stopping at the first that does not
 *     fit (:153). → the WAITING loop of `cmt_memr_tick` is that call,
 *     run at the tick: the waiter list is the set of WAITING slots and
 *     "front" is the LOWEST SLOT — DEVIATION R3-M-6, the approved
 *     determinization of the library's arrival-order list; what the
 *     test pins (reactor_test.go:267-305, and this port's own
 *     newcomer case in test_cmt_memr.c) is stated there.
 *   · The `for peer.IsRunning()` loop around `Acquire` with its 30 s
 *     context timeout and `continue` (:107-118) has NO COUNTERPART —
 *     DEVIATION, labelled: in Go the timeout exists only so a peer that
 *     disconnected before acquiring does not block its goroutine
 *     forever (it re-checks IsRunning and re-acquires; semaphore.go:75-92
 *     removes the timed-out waiter); here `cmt_memr_remove_peer` and
 *     `cmt_memr_stop` clear the WAITING state structurally, so no clock
 *     is read for it.
 * Here the two semaphores are COUNTERS (`active_*_peers`) plus the
 * WAITING states; nothing else of the library is reproduced.
 *
 * ── RECEIVE: what the p2p layer did before `Receive` ───────────────────
 * The reference's `Receive` (:150-187) is handed an already DECODED and
 * UNWRAPPED message: p2p/peer.go:400-438 unmarshals the channel's
 * `Message` (:415-420) and calls `Unwrap` (:425-430); an error at either
 * step panics into the connection's recover, which stops the peer for
 * error. Here `cmt_memr_receive` takes the raw bytes and does both steps,
 * so a payload that does not decode, or a `Message` with no `sum`
 * (message.go:42-43), calls the host's `stop_peer_for_error` and returns
 * CMT_REJECT — which is also what `Receive`'s own `default` branch
 * (:180-183) does for a message that is not a `Txs`. Since the v0.38.26
 * re-pin (decisions/2026-09-30-cometbft-pin-v0.38.26.md) the step BEFORE
 * the unmarshal is ported too: p2p/peer.go:408-413 hands the raw bytes to
 * the reactor's `FilterMsgBytes` (v0.38.26 reactor.go:140-146 →
 * mempool/filter.go, #5946), and a refusal stops the peer. So a `Txs`
 * with NO entry, an EMPTY entry, an entry above `max_tx_bytes`, entries
 * summing above max(max_tx_bytes, max_batch_bytes) (both defaults leave
 * that at 1 MiB — `max_batch_bytes` is 0), or malformed framing now
 * DISCONNECTS; the "EMPTY `Txs` is logged and ignored" branch of
 * :155-158 is kept, as the reference keeps it, and IS still reachable
 * from the wire, in the reference as here: the filter tallies the entries
 * of EVERY `Txs` submessage in the message (filter.go:51-78), while the
 * decode keeps only the LAST one (types.pb.go:447-451 — a fresh `Txs`,
 * `Sum` replaced; cmt_pb_mempool.c mem_message_merge), so a message
 * whose earlier `Txs` carries an entry and whose last `Txs` is empty
 * passes the filter and reaches the branch. Its effect is one ERROR log
 * line and nothing else, on every node alike. The descriptor's
 * `RecvMessageCapacity` (:85) is enforced by the reference's transport
 * (p2p/conn, deliberately unpinned — pin record rev 15); it is enforced
 * HERE at the reactor boundary, so the decoder never sees more bytes than
 * the descriptor allows, and a longer payload also stops the peer.
 *
 * ── DECODE STORAGE (D-14 rev 4 per-class heap rule) ────────────────────
 * `Txs.Unmarshal` allocates a fresh slice per element; here the reactor
 * owns, from init: an ARENA of `RecvMessageCapacity` bytes (every
 * element of a message that fits the capacity fits the arena), a SLOT
 * array of `RecvMessageCapacity / 2 + 1` entries (an element is at least
 * `0a 00`, two bytes, so no message within the capacity can carry more),
 * and a SEND buffer of `RecvMessageCapacity` bytes for the one-tx
 * `Message` of :244-247. At the default `MaxTxBytes` (1 MiB) that is
 * 1 048 584 + 16 × 524 293 + 1 048 584 ≈ 10.4 MB per reactor, allocated
 * once.
 *
 * ── Panics ─────────────────────────────────────────────────────────────
 * reactor.go has none of its own. The host-contract errors this port
 * adds are CMT_FAULT (node-local): `add_peer` on a slot already present
 * (a Go peer is a distinct object; a slot re-added without removal is the
 * host's defect), a NULL host row reached at run time, and a clock that
 * fails.
 *
 * ── DETERMINISM ────────────────────────────────────────────────────────
 * Slot order is the only order; the clock is read at the three sleep
 * sites and compared against deadlines it produced; no randomness; no
 * hash map. Nothing here decides a vote, a block or a stored row —
 * gossip order affects only which peer learns a transaction first.
 *
 * ── taşınmadı (not ported), with the reason ────────────────────────────
 *   · `SetLogger` (:58-61)                    — QGP_LOG (port map YOK)
 *   · `TxsMessage` / `String` (:266-274)      — a log type (YOK)
 *   · `p2p.BaseReactor` embedding (:25, :44)  — the service scaffold; its
 *     `IsRunning` is the `running` flag, its Quit the stop
 *   · `metrics.ActiveOutboundConnections` (:127-128) — metrics (YOK)
 *
 * Reference @v0.38.26 (SHA-256 verified before use; pin record rev 12 →
 * rev 15, atlas-dec-483ec17cbb352ef0ec2267ccd953339c):
 *   mempool/reactor.go   274 lines  f5644ce6…
 *   mempool/mempool.go   149 lines  1fab7e19… (:13-22)
 *   p2p/peer.go          451 lines  de9d3744… (:258-295 Send, :400-438 onReceive)
 * The library reactor.go:95-123 limits gossip with (pin record rev 17,
 * PROPOSED 2026-09-14 at the operator's direction, line numbers
 * corrected in rev 18; cometbft go.mod:45, go.sum:437; local copy
 * .claude/ref/golang.org-x-sync-v0.11.0/):
 *   golang.org/x/sync v0.11.0 semaphore/semaphore.go
 *                        160 lines  c3673708… (:52, :69-71, :111-119, :122-160)
 * Governing records: D-4 rev 3 (atlas-dec-d5ddcba654eb48d861c03a0ecd170718),
 * umbrella rev 4 (atlas-dec-d5e766defde138eb6dd02e5b81e735a8),
 * PQ POLICY (atlas-dec-652be084b95d02d253834906271e9fb0) — the p2p
 * security around these messages is Nodus's own and out of scope,
 * D-20 rev 3 (atlas-dec-fb3ed0315ffbfd0459efa779a2e00c19).
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef SHARED_DNAC_CMT_MEMR_H
#define SHARED_DNAC_CMT_MEMR_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#include "cmt_mem.h"          /* cmt_mem_t, cmt_mem_ids_t, cmt_mempool_config_t */
#include "cmt_pb_mempool.h"   /* the wire                                        */
#include "cmt_time.h"         /* cmt_mono_fn                                     */

#ifdef __cplusplus
extern "C" {
#endif

/** Longest source address the accounting keys on: a 16-byte IPv6 (an
 *  IPv4 is 4 bytes). */
#define CMT_MEMR_ADDR_MAX 16

/** mempool.go:16 — `PeerCatchupSleepIntervalMS`, as nanoseconds. */
#define CMT_MEMR_PEER_CATCHUP_SLEEP_NS \
    ((int64_t)CMT_MEM_PEER_CATCHUP_SLEEP_INTERVAL_MS * (int64_t)1000000)

/** reactor.go:81-88 — the channel descriptor's fields this port carries
 *  (`MessageType` is the codec, cmt_pb_mempool). */
typedef struct {
    uint8_t id;                       /* :83 MempoolChannel 0x30 */
    int     priority;                 /* :84 5 */
    size_t  recv_message_capacity;    /* :85 Message{Txs{[MaxTxBytes]}}.Size() */
} cmt_memr_channel_descriptor_t;

/** The state of one peer's `broadcastTxRoutine`. */
typedef enum {
    CMT_MEMR_ROUTINE_NONE    = 0,   /* no routine: not started, or ended */
    CMT_MEMR_ROUTINE_WAITING = 1,   /* :106-123 blocked on the semaphore   */
    CMT_MEMR_ROUTINE_RUNNING = 2    /* :195-264 walking the list           */
} cmt_memr_routine_state_t;

/** Which semaphore (:33-34) a peer's routine holds or waits on. */
typedef enum {
    CMT_MEMR_SEM_NONE           = 0,
    CMT_MEMR_SEM_PERSISTENT     = 1,   /* :101 */
    CMT_MEMR_SEM_NON_PERSISTENT = 2    /* :103 */
} cmt_memr_semaphore_t;

/** One peer slot. Private; the accessors below are for the host and the
 *  tests. */
typedef struct {
    bool                     present;          /* peer.IsRunning() (:201)  */
    bool                     is_persistent;    /* peer.IsPersistent() (:100) */
    bool                     is_unconditional; /* IsPeerUnconditional (:97) */
    cmt_memr_routine_state_t state;
    cmt_memr_semaphore_t     semaphore;        /* held (RUNNING) or wanted (WAITING) */
    uint16_t                 peer_id;          /* :196, read when the routine starts */
    cmt_clist_elem_t        *next;             /* :197 — holds a cursor reference */
    /** The routine is parked in the `select` of :254-262, waiting for
     *  `next`'s NextWaitChan. It resumes at :257 — advancing — and NOT
     *  at the loop top, so the element it sits on is not sent twice. */
    bool                     waiting_next;
    bool                     sleeping;         /* R3-M-1 */
    int64_t                  not_before_ns;    /* R3-M-1, host.mono ns */
} cmt_memr_peer_t;

/**
 * Everything `mempool/reactor.go` reaches outside its package, as one
 * table. EVERY ROW IS REQUIRED; a NULL row reached at run time is
 * CMT_FAULT. A callback MUST NOT re-enter the reactor or the mempool.
 */
typedef struct {
    void *ctx;

    /** p2p/peer.go:260-262 `Send` → :270-295: the message is already
     *  wrapped and marshalled here (:277-280), so the host sees the
     *  bytes of a `Message` for channel `channel_id`. NON-BLOCKING:
     *  return true when queued, false when it cannot be (the queue is
     *  full, the peer is gone) — the header's R3-M-1. The bytes are
     *  valid only for the duration of the call. */
    bool (*send)(void *ctx, int peer_slot, uint8_t channel_id,
                 const uint8_t *msg, size_t msg_len);

    /** `Switch.StopPeerForError` (reactor.go:182; p2p/peer.go:418-429
     *  through the connection's recover). The host disconnects the
     *  peer; it will call `cmt_memr_remove_peer` for it as the switch
     *  calls `RemovePeer`. */
    void (*stop_peer_for_error)(void *ctx, int peer_slot);

    /** `peer.Get(types.PeerStateKey).(PeerState).GetHeight()`
     *  (reactor.go:190-192, :222-235). `*out_known` false is the
     *  "peer does not have a state yet" branch (:223-231) — the
     *  consensus reactor has not set the state — and the height is then
     *  ignored. R3-C2 wires this to the consensus peer state. */
    int64_t (*peer_height)(void *ctx, int peer_slot, bool *out_known);

    /** THE ONLY CLOCK IN THIS MODULE: the three `time.Sleep` sites
     *  (:229, :236, :249) under R3-M-1. Read at most once per tick.
     *  CLOCK_MONOTONIC (`cmt_mono_fn`, decision 2026-09-30-monotonic-
     *  waits.md): a `time.Sleep` is a monotonic wait, and this reactor
     *  stamps nothing, so it has no wall-clock row at all. REQUIRED —
     *  `cmt_memr_init` refuses NULL. */
    cmt_mono_fn mono;

    /* ── BUGS.md Z-39 (docs/plans/approved/2026-12-09-hf11.md §6) — the
     * refusal accounting. NO REFERENCE COUNTERPART (the reference's
     * Receive only logs, reactor.go:150-179, and carries its own TODO:
     * "consider punishing peer for dups", clist_mempool.go:255-268).
     * Every row below is OPTIONAL; a NULL row switches its part off, so a
     * host that sets none of them — and a reactor whose limits were never
     * set (`cmt_memr_set_limits`) — behaves exactly as the reference.
     * A callback MUST NOT re-enter the reactor or the mempool. */

    /** Is the peer in `peer_slot` exempt from the budget and the work cap
     *  (the current set's validators, operator answer Q-15)? NULL: no
     *  peer is exempt. */
    bool (*peer_exempt)(void *ctx, int peer_slot);

    /** The peer's source address as bytes (4 for IPv4, 16 for IPv6) into
     *  `out`; the number of bytes, 0 = unknown (the peer then has no
     *  per-address allowance). NULL: no address accounting. */
    size_t (*peer_addr)(void *ctx, int peer_slot,
                        uint8_t out[CMT_MEMR_ADDR_MAX]);

    /** Does an application refusal with `code` count against the
     *  budget? ONLY the classes an honest relay cannot produce in volume
     *  (a structural decode failure, a signature the bytes alone prove
     *  bad); everything else, including a code the host does not list, is
     *  not counted. NULL: nothing counts. */
    bool (*refusal_counts)(void *ctx, uint32_t code);

    /** Called before every tx of a received message is handed to
     *  `cmt_mem_check_tx`, with `non_exempt` = the sender is not exempt.
     *  false: the host's per-height work cap is reached — the tx is
     *  DROPPED before CheckTx (never cached, no offence, no disconnect).
     *  The host may mark the scope of the following CheckTx here. A
     *  `non_exempt` false call must answer true. NULL: never drops. */
    bool (*gossip_begin)(void *ctx, bool non_exempt);

    /** Called after every CheckTx that `gossip_begin` allowed. NULL: no
     *  call. */
    void (*gossip_end)(void *ctx);
} cmt_memr_host_t;

/**
 * The accounting limits (BUGS.md Z-39). NODE SETTINGS, never chain values:
 * the host sets them from its own configuration; this module has no
 * default (all zero = accounting off).
 */
typedef struct {
    /** N: counted refusals one authenticated identity may cause inside
     *  one committed height; the N+1st disconnects it. 0 = off. */
    uint32_t offence_budget;
    /** Counted refusals all non-exempt identities together may cause from
     *  one address inside one height; the next one disconnects. 0 = no
     *  address cap. */
    uint32_t addr_budget;
    /** Rows of each table (identities, addresses). Rows are never evicted
     *  inside a height; a NEW offender that finds the table full is
     *  treated as exhausted. Must be > 0 when `offence_budget` is. */
    size_t   table_cap;
} cmt_memr_limits_t;

/** An offender row's identity key: the host's authenticated peer id
 *  (nodus: SHA3-512 of the secret-connection key, first 32 bytes). */
#define CMT_MEMR_ID_MAX 64

/** One identity's counted offences in the current height. Private. */
typedef struct {
    uint8_t  id[CMT_MEMR_ID_MAX];
    uint8_t  id_len;
    uint32_t count;
} cmt_memr_offender_t;

/** One address's counted offences in the current height. Private. */
typedef struct {
    uint8_t  addr[CMT_MEMR_ADDR_MAX];
    uint8_t  addr_len;
    uint32_t count;
} cmt_memr_addr_row_t;

/**
 * reactor.go:24-35 — `type Reactor struct`, plus the per-slot routine
 * state and the decode storage of the header. Private; use the
 * functions.
 */
typedef struct {
    const cmt_mempool_config_t *config;     /* :26, borrowed */
    cmt_mem_t                  *mempool;    /* :27, borrowed */
    cmt_mem_ids_t               ids;        /* :28 */
    int active_persistent_peers;            /* :33 — held count */
    int active_non_persistent_peers;        /* :34 — held count */
    const cmt_memr_host_t      *host;       /* borrowed */
    bool                        running;    /* BaseReactor.IsRunning() */
    cmt_memr_peer_t             peers[CMT_MEM_MAX_PEERS];

    /* decode / send storage (header) */
    size_t          recv_message_capacity;
    uint8_t        *arena_buf;
    cmt_pb_arena_t  arena;
    cmt_pb_bytes_t *rx_slots;
    size_t          rx_slots_cap;
    uint8_t        *tx_buf;
    size_t          tx_buf_cap;

    /* BUGS.md Z-39 — the refusal accounting (`cmt_memr_set_limits`). Both
     * tables are plain arrays searched in row order: no hash map, no
     * eviction, cleared wholesale when the mempool's height changes. */
    cmt_memr_limits_t    limits;
    cmt_memr_offender_t *offenders;
    size_t               offenders_n;
    cmt_memr_addr_row_t *addrs;
    size_t               addrs_n;
    int64_t              acct_height;     /* the height the rows belong to */
    bool                 acct_height_set;
} cmt_memr_t;

/**
 * reactor.go:38-49 — `NewReactor(config, mempool)`: the ids (:42), the
 * two semaphore capacities from the config (:45-46). `config`,
 * `mempool` and `host` are BORROWED and must outlive the reactor. The
 * decode storage of the header is allocated here, sized from the
 * descriptor's `RecvMessageCapacity`.
 * @return CMT_OK; CMT_FAULT on NULL, a NULL `host->mono` (the required
 *         wait clock, decision 2026-09-30-monotonic-waits.md), a negative
 *         `max_tx_bytes`, or allocation failure.
 */
int cmt_memr_init(cmt_memr_t *memR, const cmt_mempool_config_t *config,
                  cmt_mem_t *mempool, const cmt_memr_host_t *host);

/** C-only: ends every routine (releasing its cursor) and frees the
 *  storage. NULL is a no-op. */
void cmt_memr_free(cmt_memr_t *memR);

/** reactor.go:52-55 — `InitPeer(peer)`: `ids.ReserveForPeer` (:53).
 *  @return the reserve's result. */
int cmt_memr_init_peer(cmt_memr_t *memR, int peer_slot);

/** reactor.go:64-69 — `OnStart()`: the reactor is running; "Tx
 *  broadcasting is disabled" is logged when `!config.Broadcast` (:65-67).
 *  @return CMT_OK (the reference's nil), CMT_FAULT on NULL. */
int cmt_memr_start(cmt_memr_t *memR);

/** C-only — the reference's `Stop()` is `BaseService`'s: `memR.Quit()`
 *  closes and every routine returns (:201-203, :216-217, :260-261).
 *  Every cursor is released, every held semaphore slot given back.
 *  @return CMT_OK, CMT_FAULT on NULL. */
int cmt_memr_stop(cmt_memr_t *memR);

/** reactor.go:73-91 — `GetChannels()`: id 0x30, priority 5, and the
 *  exact size of a `Message{Txs{[one tx of MaxTxBytes]}}` (:74-79, :85)
 *  computed by the ported `Size()` functions.
 *  @return CMT_OK, CMT_FAULT on NULL. */
int cmt_memr_get_channels(const cmt_memr_t *memR,
                          cmt_memr_channel_descriptor_t *out);

/**
 * reactor.go:93-132 — `AddPeer(peer)`. When `config.Broadcast`: an
 * unconditional peer starts its routine at once (:96-97); otherwise the
 * semaphore for its persistence class is chosen (:98-104), acquired if
 * a slot is free AND no present peer is WAITING on it (semaphore.go:52 —
 * the header's first rule), or WAITED on (:106-124), and the routine
 * starts (:129). `is_persistent` and `is_unconditional` are the switch's
 * knowledge of the peer (p2p), supplied by the host.
 * @return CMT_OK; CMT_REJECT for a slot out of range; CMT_FAULT on NULL
 *         or a slot that is already present (host contract, header).
 */
int cmt_memr_add_peer(cmt_memr_t *memR, int peer_slot, bool is_persistent,
                      bool is_unconditional);

/** reactor.go:135-138 — `RemovePeer(peer, reason)`: `ids.Reclaim`
 *  (:136); the routine "checks if peer is gone and returns" (:137) —
 *  here it ends now, releasing its cursor and its semaphore slot (the
 *  deferred Release of :121).
 *  @return CMT_OK; CMT_REJECT for a slot out of range; CMT_FAULT on NULL.
 *  A slot that is not present is a no-op (the reference's RemovePeer
 *  for an unknown peer reclaims nothing). */
int cmt_memr_remove_peer(cmt_memr_t *memR, int peer_slot);

/**
 * BUGS.md Z-39 — set (or, with an all-zero `limits`, switch off) the
 * refusal accounting; see `cmt_memr_limits_t` and the host rows. The rows
 * of both tables are allocated here (`limits->table_cap` each) and any
 * earlier rows are dropped. Without this call (or with `offence_budget`
 * 0) `cmt_memr_receive` behaves as the reference.
 *
 * What `cmt_memr_receive` then does for a peer that is not exempt, per
 * committed height (`mempool->height`; the tables are cleared when it
 * changes): an application refusal whose code `refusal_counts` names adds
 * one to the row of the peer's authenticated identity (`peer_p2p_id`,
 * NEVER the slot or the 16-bit sender id, which are reclaimed and reused)
 * and one to the row of its address. The identity's N+1st offence, or the
 * address's `addr_budget`+1st, stops the peer (`stop_peer_for_error`) and
 * ends the message: the allowance is not reset by the disconnect, so an
 * exhausted identity or address that reconnects is stopped at its next
 * counted offence in the same height. A NEW identity or address that
 * finds its table full is treated as exhausted; no row is ever evicted
 * inside a height. An exempt peer is never counted and adds nothing to its
 * address. Before CheckTx, `gossip_begin` may drop a tx (the work cap).
 * @return CMT_OK; CMT_FAULT on NULL, `offence_budget` > 0 with a zero
 *         `table_cap`, or allocation failure.
 */
int cmt_memr_set_limits(cmt_memr_t *memR, const cmt_memr_limits_t *limits);

/** Test and host accessor: the counted offences of identity `id` in the
 *  current rows (0 when it has no row). */
uint32_t cmt_memr_identity_offences(const cmt_memr_t *memR,
                                    const uint8_t *id, size_t id_len);

/** Test and host accessor: the counted offences from address `addr` in
 *  the current rows (0 when it has no row). */
uint32_t cmt_memr_addr_offences(const cmt_memr_t *memR,
                                const uint8_t *addr, size_t addr_len);

/**
 * reactor.go:150-187 — `Receive(envelope)`, preceded by the p2p decode
 * of the header. `peer_p2p_id`/`_len` is `e.Src.ID()` (:160-162), used
 * only for the log line; may be NULL/0. The slot need not be present:
 * an unreserved slot's sender id is 0 (:159, ids.go:62).
 *
 * @return CMT_OK when the message was a `Txs` (empty or not) and every
 *         transaction was offered to the mempool — a refused transaction
 *         is logged (:168-178), never returned; CMT_REJECT when the bytes
 *         did not decode, exceeded the capacity, or were not a `Txs`
 *         (the peer has been stopped for error), or — BUGS.md Z-39 — the
 *         peer exhausted its refusal budget on this message (stopped; the
 *         rest of the message was not checked); CMT_FAULT on NULL or a
 *         FAULT from `cmt_mem_check_tx`.
 */
int cmt_memr_receive(cmt_memr_t *memR, int peer_slot,
                     const uint8_t *bytes, size_t len,
                     const uint8_t *peer_p2p_id, size_t peer_p2p_id_len);

/**
 * cometbft@v0.38.26 mempool/reactor.go:140-146 — `FilterMsgBytes`, the
 * reactor's `p2p.MsgBytesFilter` (base_reactor.go:46-52; declared at
 * reactor.go:19). Not the mempool channel, or no bytes → CMT_OK (:142-143);
 * otherwise `cmt_pb_mempool_filter_msg_bytes` with the config's
 * `max_tx_bytes` and `max_batch_bytes` (:145). `cmt_memr_receive` calls it
 * before decoding (p2p/peer.go:408-413, folded — header "RECEIVE").
 * Exposed for the host and for filter_test.go's channel guard.
 * @param out_err may be NULL.
 * @return CMT_OK; CMT_REJECT (the peer is to be stopped); CMT_FAULT on NULL.
 */
int cmt_memr_filter_msg_bytes(const cmt_memr_t *memR, uint8_t channel_id,
                              const uint8_t *bytes, size_t len,
                              cmt_pb_mempool_filter_err_t *out_err);

/**
 * reactor.go:195-264 — every peer's `broadcastTxRoutine`, one pass each
 * in ascending slot order, as the header describes. Waiting routines
 * (:106-123) are served first, in slot order, on capacity alone — the
 * library's `notifyWaiters` (semaphore.go:133-160) run at the tick.
 *
 * @param out_next_deadline_ns the earliest `not_before` among sleeping
 *        peers, when `*out_has_deadline` — the host should tick again
 *        by then; otherwise nothing is sleeping and the next tick is
 *        due when the mempool changes or a peer changes. Either may be
 *        NULL.
 * @return CMT_OK; CMT_FAULT on NULL, a NULL host row, or a failed clock.
 */
int cmt_memr_tick(cmt_memr_t *memR, int64_t *out_next_deadline_ns,
                  bool *out_has_deadline);

/** Test and host accessors: the routine state of a slot, and its cursor
 *  (NULL when none). Out-of-range slots read as NONE / NULL. */
cmt_memr_routine_state_t cmt_memr_peer_routine_state(const cmt_memr_t *memR,
                                                     int peer_slot);
const cmt_clist_elem_t *cmt_memr_peer_cursor(const cmt_memr_t *memR,
                                             int peer_slot);

#ifdef __cplusplus
}
#endif

#endif /* SHARED_DNAC_CMT_MEMR_H */
