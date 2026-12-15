/**
 * @file shared/dnac/cmt_ss_reactor.h
 * @brief cometbft @v0.38.27 `statesync/reactor.go` ported to C — the state
 *        sync reactor: it serves this node's snapshots and chunks to peers
 *        (always), and while a sync runs feeds the received snapshots and
 *        chunks into the syncer.
 *
 * Governing plan: docs/plans/approved/2026-12-10-statesync.md §2.2 A1/A2,
 * §2.3 DV-7, §5.2.
 *
 * ── CHANNELS (reactor.go:19-26, :64-81) ────────────────────────────────
 *   0x60 snapshots  priority 5  send queue 10  receive cap 4 000 000
 *   0x61 chunks     priority 3  send queue 10  receive cap 16 000 000
 * The reactor does NOT register them: registering 0x60 / 0x61 in the
 * witness p2p host (nodus_witness_p2p.c, HF-11's file) is the integration
 * package's, after the HF-11 merge. `cmt_ss_reactor_get_channels` only
 * describes them.
 *
 * ── RECEIVE (reactor.go:107-229) ───────────────────────────────────────
 * In the reference's order: a message longer than the channel's cap never
 * reaches the reactor (the connection stops the peer, p2p/conn/connection.go
 * recvMsg: `RecvMessageCapacity`); here `cmt_ss_reactor_receive` checks the
 * length FIRST and stops the peer. Then the generated decode (an
 * undecodable message stops the peer, p2p/peer.go:407-422), then
 * `validateMsg` (an invalid message stops the peer; a snapshot above the
 * chunk-count cap also rejects the peer from the sync), then the channel
 * switch. A message of a kind the channel does not carry is logged and
 * ignored, as the reference does (:168-170, :222-224, :226-228).
 *
 * ── DEVIATIONS (labelled) ───────────────────────────────────────────────
 *   DV-7  `r.syncer.RejectPeer(e.Src)` on the over-cap path (reactor.go:114-116)
 *         has no nil check, unlike the other syncer uses (:92, :101, :149,
 *         :203), and `r.syncer` is nil outside `Sync` (:267-296): a serving node
 *         with no sync in progress would dereference nil. Here the syncer
 *         is NULL outside a sync and the call is guarded; the peer is
 *         stopped either way. No protocol byte changes.
 *   SS2-D5 a message this node would SEND that is longer than the channel's
 *         cap (an app chunk above 16 000 000 - framing bytes, a snapshot
 *         whose metadata does not fit 4 000 000) is not sent: the reference
 *         would send it and the receiving peer would stop THIS node for
 *         oversize. Nothing changes for a conforming app.
 *   Reference quirk kept: a ChunkResponse with `missing` set and a present
 *         but EMPTY chunk passes validateMsg (messages_test.go "missing with
 *         empty") and `chunkQueue.Add` stores it (a non-nil empty chunk,
 *         chunks.go:64); the app then refuses it (a corrupt chunk: RETRY +
 *         reject sender). A serving app that returns an empty non-nil chunk
 *         is answered with `missing = false` and NO chunk field, which the
 *         requester refuses as "chunk cannot be nil" (reactor.go:189-198).
 *   (the tick form and the host rows are cmt_ss_syncer.h's.)
 *
 * ── DETERMINISM ────────────────────────────────────────────────────────
 * Node-local; no consensus input. No clock is read here (the syncer reads
 * the host's monotonic row).
 *
 * Reference @v0.38.27: statesync/reactor.go 296 lines
 * (/home/nocdem/refs/cometbft-v0.38.27; byte-identical in v0.38.26).
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef SHARED_DNAC_CMT_SS_REACTOR_H
#define SHARED_DNAC_CMT_SS_REACTOR_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#include "cmt_ss_syncer.h"

#ifdef __cplusplus
extern "C" {
#endif

/** reactor.go:64-81 — `GetChannels()`, one descriptor. */
typedef struct {
    uint8_t id;                     /* 0x60 / 0x61                    */
    int     priority;               /* 5 / 3                          */
    int     send_queue_capacity;    /* 10                             */
    size_t  recv_message_capacity;  /* 4 000 000 / 16 000 000         */
} cmt_ss_channel_desc_t;

/** One built response, ready for `host.send` on `channel`; `bytes` is
 *  malloc'd, owned by the holder. */
typedef struct {
    uint8_t  channel;
    uint8_t *bytes;
    size_t   len;
} cmt_ss_out_msg_t;

/**
 * The serve row (C-only, optional; see cmt_ss_reactor_set_serve): takes one
 * VALIDATED request instead of the reactor answering it inline. `channel` is
 * 0x60 (a snapshots request: `height`, `format`, `index` are 0) or 0x61 (a
 * chunk request). Called on the receive thread; it must not block and must
 * not read a file. @return CMT_OK when the request was taken (the host
 * answers later through `cmt_ss_build_*` and `host.send`); anything else =
 * refused for capacity, dropped exactly as an unsendable response is.
 */
typedef int (*cmt_ss_serve_fn)(void *ctx, const char *peer_id, uint8_t channel,
                               uint64_t height, uint32_t format, uint32_t index);

/** reactor.go:36-49 — `type Reactor struct`. Private; use the functions. */
typedef struct {
    cmt_ss_config_t   cfg;
    cmt_ss_host_t     host;
    cmt_ss_serve_fn   serve;        /* NULL: answered inline (the default) */
    void             *serve_ctx;
    bool              running;
    cmt_ss_syncer_t  *syncer;       /* NULL outside a sync (DV-7)        */
    cmt_ss_result_t   result;       /* the last sync's outcome            */
    bool              have_result;
} cmt_ss_reactor_t;

/** reactor.go:64-81 — the two descriptors, snapshots first. */
void cmt_ss_reactor_get_channels(cmt_ss_channel_desc_t out[2]);

/**
 * reactor.go:46-62 `NewReactor`. `cfg` is validated (`cmt_ss_config_validate`:
 * the chunk-count cap must fit the snapshots message, SS2-D4) and copied.
 * The serving rows (`send`, `broadcast`, `stop_peer_for_error`,
 * `list_snapshots`, `load_snapshot_chunk`) are required here; the restoring
 * rows are checked when a sync starts.
 * @return CMT_OK; CMT_REJECT for an invalid config; CMT_FAULT on NULL or a
 *         NULL serving row.
 */
int cmt_ss_reactor_init(cmt_ss_reactor_t *r, const cmt_ss_config_t *cfg,
                        const cmt_ss_host_t *host);

/**
 * C-only. Hand the serving of SnapshotsRequest (0x60) and ChunkRequest (0x61)
 * to the host: every validated request goes to `fn` instead of being
 * answered on the receive thread, whose `list_snapshots` /
 * `load_snapshot_chunk` rows read files. The reference serves a peer's
 * requests on that peer's own receive routine, so a flooding peer stalls
 * only itself; a single-threaded host (the witness loop, which also runs
 * consensus) needs the work elsewhere. The answer is built by the two pure,
 * thread-safe functions below and sent with `host.send` from the host's own
 * thread. `fn == NULL` restores the inline answer. Call after init.
 */
void cmt_ss_reactor_set_serve(cmt_ss_reactor_t *r, cmt_ss_serve_fn fn, void *ctx);

/**
 * The SnapshotsResponse messages of reactor.go:125-145 for `list` (the best
 * CMT_SS_RECENT_SNAPSHOTS by height then format, :231-263), one per snapshot
 * that fits the channel cap (SS2-D5). Pure and thread-safe: no host row.
 * @return the count written to `out`; the caller frees each `bytes`.
 */
size_t cmt_ss_build_snapshot_responses(const cmt_ss_snapshot_t *list, size_t n,
                                       cmt_ss_out_msg_t out[CMT_SS_RECENT_SNAPSHOTS]);

/**
 * The ChunkResponse of reactor.go:174-198: `found == false` is the
 * `missing` answer, `chunk` is borrowed. Pure and thread-safe.
 * @return true with `out` filled (the caller frees `out->bytes`); false when
 *         the message exceeds the channel cap (SS2-D5) or on allocation
 *         failure.
 */
bool cmt_ss_build_chunk_response(uint64_t height, uint32_t format, uint32_t index,
                                 const uint8_t *chunk, size_t len, bool found,
                                 cmt_ss_out_msg_t *out);

/** C-only: frees a running sync (without calling a host row except
 *  `release_handle`) and the held result. NULL is a no-op. */
void cmt_ss_reactor_free(cmt_ss_reactor_t *r);

/** reactor.go:84-86 `OnStart` / BaseService Stop: `receive` ignores
 *  everything while not running (:108-110). */
int  cmt_ss_reactor_start(cmt_ss_reactor_t *r);
void cmt_ss_reactor_stop(cmt_ss_reactor_t *r);

/** reactor.go:89-95 `AddPeer`: with a sync running, one SnapshotsRequest
 *  to the peer. */
int cmt_ss_reactor_add_peer(cmt_ss_reactor_t *r, const char *peer_id);

/** reactor.go:98-104 `RemovePeer`: the syncer forgets the peer's adverts
 *  when a sync runs. */
void cmt_ss_reactor_remove_peer(cmt_ss_reactor_t *r, const char *peer_id);

/**
 * reactor.go:107-229 — one message received on `channel` from `peer_id`
 * (file header, "RECEIVE").
 * @return CMT_OK when handled (also every outcome the reference only logs);
 *         CMT_REJECT when the peer was stopped for error; CMT_FAULT on NULL.
 */
int cmt_ss_reactor_receive(cmt_ss_reactor_t *r, uint8_t channel,
                           const char *peer_id, const uint8_t *bytes, size_t len);

/**
 * reactor.go:267-296 — `Sync(stateProvider, discoveryTime)`'s start: refuses
 * when a sync is already running (:269-272), creates the syncer (:274),
 * broadcasts SnapshotsRequest on 0x60 (:277-287 "hook()"). The provider rows are the
 * host's.
 * @return CMT_OK; CMT_REJECT when a sync is in progress; CMT_FAULT on a NULL
 *         restoring row or allocation failure.
 */
int cmt_ss_reactor_start_sync(cmt_ss_reactor_t *r);

/**
 * The syncer's tick (cmt_ss_syncer.h) while a sync runs. When the sync
 * ends, its outcome is kept for `cmt_ss_reactor_take_result` and the syncer
 * is dropped (`r.syncer = nil`, :291-294), so the node serves again with no
 * syncer (DV-7).
 * @param out_deadline_ns earliest pending monotonic deadline (INT64_MAX when
 *        no sync is running); may be NULL.
 * @return CMT_OK; CMT_FAULT on NULL or a failed clock row.
 */
int cmt_ss_reactor_tick(cmt_ss_reactor_t *r, int64_t *out_deadline_ns);

/** True while a sync is running. */
bool cmt_ss_reactor_syncing(const cmt_ss_reactor_t *r);

/** C-only: moves the last sync's outcome out. @return CMT_OK; CMT_REJECT when
 *  there is none (no sync ended, or already taken). */
int cmt_ss_reactor_take_result(cmt_ss_reactor_t *r, cmt_ss_result_t *out);

/** C-only: ends a running sync (the caller aborting). The outcome is
 *  CMT_SS_FAIL_CANCELED. */
void cmt_ss_reactor_cancel_sync(cmt_ss_reactor_t *r);

/** For tests and the host: the running syncer, or NULL (DV-7). */
cmt_ss_syncer_t *cmt_ss_reactor_syncer(cmt_ss_reactor_t *r);

#ifdef __cplusplus
}
#endif

#endif /* SHARED_DNAC_CMT_SS_REACTOR_H */
