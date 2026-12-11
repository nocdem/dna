/**
 * @file shared/dnac/cmt_ss_syncer.h
 * @brief cometbft @v0.38.27 `statesync/syncer.go` ported to C — the state
 *        sync state machine: discover snapshots, pick the best, ask the app
 *        to accept it, fetch its chunks from peers, feed them to the app
 *        and verify the restored app against the light-verified hash.
 *
 * Governing plan: docs/plans/approved/2026-12-10-statesync.md §2.2 A3,
 * §2.3 DV-8, §5.2; Operator clarifications (2026-12-10: AD-7 scope).
 *
 * ── GOROUTINES → ONE TICK (the cmt_bsync_pool pattern) ─────────────────
 * The reference blocks: `SyncAny` sleeps for the discovery time (syncer.go
 * :158, :180), `Sync` waits on the state provider with 30-second
 * contexts (:261, :287), `chunkQueue.Next` waits up to
 * `chunkTimeout` (chunks.go:246) and `chunkFetchers` goroutines each loop
 * Allocate / request / wait-or-retry (:421-469). Here nothing blocks and
 * nothing runs by itself: `cmt_ss_syncer_tick(now)` runs each of them
 * until it would wait, and every wait is a DEADLINE on the host's
 * CLOCK_MONOTONIC (`cmt_mono_fn`), compared against `now`:
 *   · `time.Sleep(discoveryTime)` (:158, :180)       -> `wake_ns`;
 *   · the provider contexts `WithTimeout(30 s)`       -> a row deadline;
 *   · `chunkTimeout` = 2 min (:24)                    -> armed when the apply
 *     loop starts waiting for an index, cleared when it gets one (the
 *     reference's `Next()` starts its timer per call);
 *   · each fetcher's `time.NewTicker(retryTimeout)` (:450) -> one deadline
 *     per fetcher slot; the idle `time.Sleep(2 * time.Second)` (:439) ->
 *     `idle_until`.
 * The returned deadline is the earliest one left pending, so the host can
 * wait exactly that long; `tick` also must run after every received
 * message (a chunk arriving frees a fetcher slot and advances the apply
 * loop). `tick` reads the clock ONCE per call.
 *
 * ── THE CLOCK ──────────────────────────────────────────────────────────
 * ONLY `host.mono` (monotonic) — timeouts and retry deadlines. No wall
 * clock is read or needed: nothing here is a consensus input. A mono read
 * that fails makes `tick` return CMT_FAULT and changes nothing.
 *
 * ── THE HOST (everything syncer.go reaches outside its package) ────────
 *   p2p      : `send` (peer.Send), `broadcast` (Switch.Broadcast),
 *              `stop_peer_for_error` (Switch.StopPeerForError — the
 *              REACTOR calls it, cmt_ss_reactor.h);
 *   ABCI     : `list_snapshots`, `load_snapshot_chunk` (serving, reactor),
 *              `offer_snapshot`, `apply_snapshot_chunk`, `info`
 *              (restoring: syncer.go:328-362, :364-419, :491-522). The
 *              four snapshot calls are implemented by SS-1 (producer side)
 *              and SS-4 (restore side); NOTHING HERE implements them;
 *   provider : `app_hash`, `state`, `commit` — the StateProvider
 *              (stateprovider.go, package SS-3) — and `release_handle` for
 *              the opaque `state` / `commit` objects it returns.
 * Rows of the provider may answer CMT_SS_ROW_PENDING and be asked again at
 * the next tick (the 30-second deadline is the SYNCER's); a synchronous
 * implementation never does. A row MUST NOT re-enter the syncer. A peer is
 * named by its p2p ID string. Storage a row hands back through an
 * out-pointer is valid until the next call of the SAME row.
 *
 * ── DEVIATIONS (labelled; the plan's DV-1, DV-7, DV-8 are in
 *    cmt_ss_snapshots.h and cmt_ss_reactor.h) ────────────────────────────
 *   SS2-D3  BOUNDED RETRIES. The reference loops without limit on an app
 *           that answers RETRY / RETRY_SNAPSHOT or keeps asking for
 *           RefetchChunks (:199-203 re-enter `Sync` on errRetrySnapshot
 *           forever). Here each snapshot has a budget of
 *           `max_snapshot_retries` retry events (a RETRY, a RETRY_SNAPSHOT
 *           and each refetched chunk each cost one); the event that
 *           exceeds it is treated as REJECT_SNAPSHOT (the snapshot is
 *           blacklisted, the next one is tried). The value is NOT GROUNDED
 *           in any reference or plan figure: it is a node setting with a
 *           default of CMT_SS_DEFAULT_MAX_SNAPSHOT_RETRIES.
 *   SS2-D6  Tick form: provider rows may answer PENDING; the apply loop
 *           applies at most `apply_per_tick` chunks per tick so one slow
 *           ABCI call cannot starve the loop that runs this reactor; the
 *           chunk fetchers are slots, not goroutines. Which peer a request
 *           goes to is DV-8 (round robin).
 *   SS2-D7  `SyncAny`'s `context.DeadlineExceeded` branch (:227-230)
 *           cannot occur here: nothing wraps a context around the ABCI
 *           calls. A provider row that exceeds its 30 seconds is the
 *           reference's other outcome for the same cause: errRejectSnapshot
 *           (:265-272, :289-306 return errRejectSnapshot for every provider
 *           error but ErrNoWitnesses).
 *
 * ── DETERMINISM ────────────────────────────────────────────────────────
 * Node-local: which snapshot, which peer and when are not consensus. What
 * a node ends with is fixed by `verifyApp`: the restored app's last
 * block height and app hash must equal the light-verified ones (:491-522).
 *
 * Reference @v0.38.27: statesync/syncer.go 522 lines
 * (/home/nocdem/refs/cometbft-v0.38.27; byte-identical in v0.38.26).
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef SHARED_DNAC_CMT_SS_SYNCER_H
#define SHARED_DNAC_CMT_SS_SYNCER_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#include "cmt_ss_messages.h"
#include "cmt_ss_snapshots.h"
#include "cmt_ss_chunks.h"
#include "cmt_time.h"            /* cmt_mono_fn */

#ifdef __cplusplus
extern "C" {
#endif

/* ══ constants (syncer.go:22-29, config.go:886-895, :917-950) ═════════ */

#define CMT_SS_NS_PER_S ((int64_t)1000000000)

/** syncer.go:24 — `chunkTimeout` = 2 minutes. */
#define CMT_SS_CHUNK_TIMEOUT_NS        (120 * CMT_SS_NS_PER_S)
/** syncer.go:28 — `minimumDiscoveryTime` = 5 seconds. */
#define CMT_SS_MIN_DISCOVERY_NS        (5 * CMT_SS_NS_PER_S)
/** syncer.go:261, :287 — the provider contexts, 30 seconds. */
#define CMT_SS_PROVIDER_TIMEOUT_NS     (30 * CMT_SS_NS_PER_S)
/** syncer.go:439 — an idle fetcher polls Allocate every 2 seconds. */
#define CMT_SS_IDLE_FETCHER_NS         (2 * CMT_SS_NS_PER_S)
/** config.go:891 — `ChunkRequestTimeout` default; config.go:940 minimum 5 s. */
#define CMT_SS_DEFAULT_CHUNK_REQUEST_TIMEOUT_NS (10 * CMT_SS_NS_PER_S)
#define CMT_SS_MIN_CHUNK_REQUEST_TIMEOUT_NS     (5 * CMT_SS_NS_PER_S)
/** config.go:890 — `DiscoveryTime` default 15 s. */
#define CMT_SS_DEFAULT_DISCOVERY_NS    (15 * CMT_SS_NS_PER_S)
/** config.go:892 — `ChunkFetchers` default. */
#define CMT_SS_DEFAULT_CHUNK_FETCHERS  4u
/** Most fetcher slots a node may configure (node-local bound). */
#define CMT_SS_MAX_FETCHERS            64u
/** SS2-D3 — NOT GROUNDED (header): the per-snapshot retry budget default. */
#define CMT_SS_DEFAULT_MAX_SNAPSHOT_RETRIES 32u
/** SS2-D6 — chunks applied per tick, default. */
#define CMT_SS_DEFAULT_APPLY_PER_TICK  4u
/** SS2-D6 — how soon a PENDING provider row is asked again. */
#define CMT_SS_ROW_POLL_NS             (50 * (CMT_SS_NS_PER_S / 1000))

/** Provider row answers beyond CMT_OK / CMT_REJECT / CMT_FAULT. */
#define CMT_SS_ROW_PENDING       1      /* not yet; ask again at a later tick */
#define CMT_SS_ROW_NO_WITNESSES (-3)    /* light.ErrNoWitnesses (:266-268)    */

/** abci ResponseOfferSnapshot.Result (types.proto:291-298). */
typedef enum {
    CMT_SS_OFFER_UNKNOWN       = 0,
    CMT_SS_OFFER_ACCEPT        = 1,
    CMT_SS_OFFER_ABORT         = 2,
    CMT_SS_OFFER_REJECT        = 3,
    CMT_SS_OFFER_REJECT_FORMAT = 4,
    CMT_SS_OFFER_REJECT_SENDER = 5
} cmt_ss_offer_result_t;

/** abci ResponseApplySnapshotChunk.Result (types.proto:310-317). */
typedef enum {
    CMT_SS_APPLY_UNKNOWN         = 0,
    CMT_SS_APPLY_ACCEPT          = 1,
    CMT_SS_APPLY_ABORT           = 2,
    CMT_SS_APPLY_RETRY           = 3,
    CMT_SS_APPLY_RETRY_SNAPSHOT  = 4,
    CMT_SS_APPLY_REJECT_SNAPSHOT = 5
} cmt_ss_apply_result_t;

/** abci ResponseApplySnapshotChunk (types.proto:305-308). The arrays are
 *  host storage, valid until the next call of the row. */
typedef struct {
    int                 result;            /* cmt_ss_apply_result_t */
    const uint32_t     *refetch_chunks;
    size_t              n_refetch;
    const char *const  *reject_senders;    /* NUL-terminated peer IDs */
    size_t              n_reject_senders;
} cmt_ss_apply_resp_t;

/** abci ResponseInfo, the three fields `verifyApp` reads (types.proto:236-240). */
typedef struct {
    uint64_t app_version;
    int64_t  last_block_height;
    uint8_t  last_block_app_hash[CMT_TMHASH_SIZE];
    size_t   last_block_app_hash_len;
} cmt_ss_info_t;

/** `Switch.StopPeerForError` reasons the reactor passes to the host. */
typedef enum {
    CMT_SS_STOP_OVERSIZE           = 1,  /* RecvMessageCapacity (reactor.go:64-81)  */
    CMT_SS_STOP_UNDECODABLE        = 2,  /* p2p/peer.go:407-422                     */
    CMT_SS_STOP_INVALID_MSG        = 3,  /* reactor.go:112-120 validateMsg          */
    CMT_SS_STOP_EXCEEDS_MAX_CHUNKS = 4   /* reactor.go:114-116 + :118               */
} cmt_ss_stop_reason_t;

/**
 * Everything the reference's statesync package reaches outside itself.
 * `serve` rows are used by a node that serves snapshots (reactor); `sync`
 * rows only while a state sync runs. The syncer requires the sync rows,
 * the reactor requires the serving rows at init and the sync rows at
 * start-of-sync.
 */
typedef struct {
    void *ctx;

    /* ── p2p (reactor.go:129-143, :189-198, syncer.go:127-135, :471-490) ─ */
    /** `peer.Send(e)` on `channel`; false when the peer is gone or its
     *  queue is full (the reference ignores the result). `msg` is a whole
     *  marshalled Message, valid for the call only. */
    bool (*send)(void *ctx, const char *peer_id, uint8_t channel,
                 const uint8_t *msg, size_t len);
    /** `Switch.Broadcast(e)` (reactor.go:281-284). */
    void (*broadcast)(void *ctx, uint8_t channel, const uint8_t *msg, size_t len);
    /** `Switch.StopPeerForError(peer, err)` (reactor.go:119). The host
     *  DEFERS the stop until the reactor call has returned. */
    void (*stop_peer_for_error)(void *ctx, const char *peer_id, int reason);

    /* ── ABCI, serving (reactor.go:126, :177-198, :231-263) ───────────── */
    /** `ListSnapshots`: the app's snapshots as VIEWS (hash / metadata
     *  point at host storage valid until the next call). */
    int (*list_snapshots)(void *ctx, const cmt_ss_snapshot_t **out, size_t *n);
    /** `LoadSnapshotChunk`: `*found` false is the reference's nil chunk. */
    int (*load_snapshot_chunk)(void *ctx, uint64_t height, uint32_t format,
                               uint32_t index, const uint8_t **chunk,
                               size_t *len, bool *found);

    /* ── ABCI, restoring (syncer.go:328-419, :491-522) ───────────────── */
    /** `OfferSnapshot` with the trusted app hash of header S+1; `*result`
     *  is a cmt_ss_offer_result_t. CMT_FAULT is the ABCI error. */
    int (*offer_snapshot)(void *ctx, const cmt_ss_snapshot_t *snap, int *result);
    /** `ApplySnapshotChunk`. CMT_FAULT is the ABCI error. */
    int (*apply_snapshot_chunk)(void *ctx, uint32_t index, const uint8_t *chunk,
                                size_t len, const char *sender,
                                cmt_ss_apply_resp_t *resp);
    /** `connQuery.Info` (verifyApp). CMT_FAULT is the ABCI error. */
    int (*info)(void *ctx, cmt_ss_info_t *out);

    /* ── the state provider (stateprovider.go; package SS-3) ─────────── */
    /** `AppHash(height)` — the light-verified app hash of header height+1
     *  (stateprovider.go:88-122). `*len` <= CMT_TMHASH_SIZE. CMT_OK;
     *  CMT_SS_ROW_PENDING; CMT_SS_ROW_NO_WITNESSES; any other value is the
     *  reference's "failed to fetch and verify" -> reject the snapshot. */
    int (*app_hash)(void *ctx, uint64_t height, uint8_t out[CMT_TMHASH_SIZE],
                    size_t *len);
    /** `State(height)` (:125-171): an opaque object and the app version
     *  `state.Version.Consensus.App` that `verifyApp` compares. */
    int (*state)(void *ctx, uint64_t height, void **handle, uint64_t *app_version);
    /** `Commit(height)`: an opaque object. */
    int (*commit)(void *ctx, uint64_t height, void **handle);
    /** Frees a `state` / `commit` object the syncer did not hand on. */
    void (*release_handle)(void *ctx, void *handle);

    /* ── the clock (CLOCK_MONOTONIC only) ────────────────────────────── */
    cmt_mono_fn mono;
    void       *mono_ctx;
} cmt_ss_host_t;

/** config.go:866-895 `StateSyncConfig`, the fields this package reads. */
typedef struct {
    uint32_t    max_snapshot_chunks;        /* default CMT_SS_DEFAULT_MAX_SNAPSHOT_CHUNKS (SS2-D4) */
    uint32_t    chunk_fetchers;             /* config.go:892 */
    int64_t     chunk_request_timeout_ns;   /* config.go:891 */
    int64_t     discovery_time_ns;          /* config.go:890; 0 = do not wait */
    uint32_t    max_snapshot_retries;       /* SS2-D3 */
    uint32_t    apply_per_tick;             /* SS2-D6 */
    uint32_t    max_peers;                  /* SS2-D1: the switch's max_num_inbound_peers +
                                             * max_num_outbound_peers + unconditional peers */
    size_t      pool_capacity;              /* SS2-D1: never below 10 x max_peers */
    const char *temp_dir;                   /* config.go:866 TempDir; NULL = system */
    /** DV-16 (plan docs/plans/approved/2026-12-10-statesync.md §2.3, §5.4.2;
     *  default false = the reference's behaviour). When true, an app answer
     *  REJECT_SNAPSHOT to a chunk apply means "the chunks matched the
     *  advertised metadata and the content then failed a check": the
     *  snapshot is rejected AND every peer that advertised it is rejected
     *  (the reference's own errRejectSender path, syncer.go:219-222), their
     *  other queued snapshots dropped with them. The app must answer
     *  REJECT_SNAPSHOT for invalid content only - a local failure is
     *  RETRY_SNAPSHOT, which rejects nobody. */
    bool        reject_advertisers_of_invalid;
} cmt_ss_config_t;

/** The defaults of the fields above. */
void cmt_ss_config_default(cmt_ss_config_t *cfg);

/** config.go:917-950 `ValidateBasic` for the fields here, plus SS2-D4
 *  (`cmt_ss_max_chunks_fit`) and the fetcher bound: discovery 0 or >= 5 s,
 *  request timeout >= 5 s, fetchers 1..CMT_SS_MAX_FETCHERS, max chunks
 *  non-zero and fitting the 4 000 000-byte message, retries and apply
 *  per tick non-zero. @return CMT_OK; CMT_REJECT. */
int cmt_ss_config_validate(const cmt_ss_config_t *cfg);

/* ══ the outcome ═══════════════════════════════════════════════════════ */

typedef enum {
    CMT_SS_SYNC_RUNNING = 0,
    CMT_SS_SYNC_DONE    = 1,
    CMT_SS_SYNC_FAILED  = 2
} cmt_ss_sync_status_t;

/** Why a sync ended without a restored state (syncer.go:32-47, :151-243,
 *  :247-326). */
typedef enum {
    CMT_SS_FAIL_NONE           = 0,
    CMT_SS_FAIL_ABORT          = 1,  /* errAbort: the app said ABORT          */
    CMT_SS_FAIL_NO_SNAPSHOTS   = 2,  /* errNoSnapshots (discovery disabled)   */
    CMT_SS_FAIL_CHUNK_QUEUE    = 3,  /* "failed to create chunk queue"        */
    CMT_SS_FAIL_NO_WITNESSES   = 4,  /* light.ErrNoWitnesses                  */
    CMT_SS_FAIL_RESTORE_FAILED = 5,  /* "snapshot restoration failed": an ABCI
                                      * error, an unknown result, a failed
                                      * chunk load or verifyApp failing
                                      * (errVerifyFailed / app version)       */
    CMT_SS_FAIL_CANCELED       = 6   /* C-only: cmt_ss_syncer_cancel          */
} cmt_ss_fail_t;

/** `SyncAny`'s return values. On DONE, `state` and `commit` are the
 *  provider's objects (the caller stores them, then releases them with the
 *  host's `release_handle`) and `snapshot` is the restored snapshot
 *  (height, format, hash, metadata, trusted app hash). */
typedef struct {
    cmt_ss_sync_status_t status;
    cmt_ss_fail_t        fail;
    const char          *detail;    /* static text of the failing step */
    void                *state;
    void                *commit;
    cmt_ss_snapshot_t    snapshot;
} cmt_ss_result_t;

/** C-only: frees what a result holds (the snapshot copy; `state` / `commit`
 *  through `host->release_handle` when non-NULL) and zeroes it. */
void cmt_ss_result_release(cmt_ss_result_t *r, const cmt_ss_host_t *host);

/* ══ the syncer ════════════════════════════════════════════════════════ */

typedef struct cmt_ss_syncer cmt_ss_syncer_t;

/**
 * syncer.go:68-86 `newSyncer` + the start of `SyncAny` (:151-160): the
 * discovery wait begins now (`discovery_time_ns` of 0 < x < 5 s becomes
 * 25 s, :152-154). The caller broadcasts the first SnapshotsRequest
 * (reactor.go:287, "hook()").
 * @return the syncer; NULL on bad arguments, a NULL required row or
 *         allocation failure.
 */
cmt_ss_syncer_t *cmt_ss_syncer_new(const cmt_ss_config_t *cfg,
                                   const cmt_ss_host_t *host);

/** C-only: frees everything; releases a state / commit still held through
 *  the host. Does not call any other host row. NULL is a no-op. */
void cmt_ss_syncer_free(cmt_ss_syncer_t *s);

/** syncer.go:113-125 `AddSnapshot`: `*added` is the reference's bool.
 *  @return CMT_OK; CMT_REJECT for a bad peer id; CMT_FAULT. */
int cmt_ss_syncer_add_snapshot(cmt_ss_syncer_t *s, const char *peer_id,
                               const cmt_ss_snapshot_t *snap, bool *added);

/** syncer.go:91-111 `AddChunk`: CMT_REJECT is the reference's error ("no
 *  state sync in progress", a nil chunk, a wrong height / format / index);
 *  `*added` false with CMT_OK is a duplicate. @return CMT_OK / CMT_REJECT /
 *  CMT_FAULT (a failed write). */
int cmt_ss_syncer_add_chunk(cmt_ss_syncer_t *s, uint64_t height, uint32_t format,
                            uint32_t index, const uint8_t *data, size_t len,
                            bool has_data, const char *sender, bool *added);

/** syncer.go:127-135 `AddPeer`: one SnapshotsRequest to the peer. */
void cmt_ss_syncer_add_peer(cmt_ss_syncer_t *s, const char *peer_id);
/** syncer.go:137-141 `RemovePeer`. */
void cmt_ss_syncer_remove_peer(cmt_ss_syncer_t *s, const char *peer_id);
/** syncer.go:143-147 `RejectPeer`. */
void cmt_ss_syncer_reject_peer(cmt_ss_syncer_t *s, const char *peer_id);

/**
 * The whole of `SyncAny` and `Sync` and the fetchers, once (file header).
 * @param out_deadline_ns the earliest pending deadline on the host's
 *        MONOTONIC clock (INT64_MAX when nothing is pending, i.e. the sync
 *        has ended); may be NULL.
 * @return CMT_OK (also when the sync ended — read the status); CMT_FAULT on
 *         NULL or a failed clock row.
 */
int cmt_ss_syncer_tick(cmt_ss_syncer_t *s, int64_t *out_deadline_ns);

/** C-only: ends a running sync with CMT_SS_FAIL_CANCELED. */
void cmt_ss_syncer_cancel(cmt_ss_syncer_t *s);

cmt_ss_sync_status_t cmt_ss_syncer_status(const cmt_ss_syncer_t *s);

/** C-only: moves the outcome out (the syncer keeps no copy). Only after the
 *  status is no longer RUNNING. @return CMT_OK; CMT_REJECT while running or
 *  already taken; CMT_FAULT on NULL. */
int cmt_ss_syncer_take_result(cmt_ss_syncer_t *s, cmt_ss_result_t *out);

/** Accessors for the host and the tests. */
cmt_ss_pool_t *cmt_ss_syncer_pool(cmt_ss_syncer_t *s);
/** Retry events charged to the snapshot being restored (SS2-D3). */
uint32_t cmt_ss_syncer_retries(const cmt_ss_syncer_t *s);
/** True while a snapshot's chunk queue is attached (the reference's
 *  `s.chunks != nil`, i.e. AddChunk is accepted). */
bool cmt_ss_syncer_chunks_attached(const cmt_ss_syncer_t *s);

#ifdef __cplusplus
}
#endif

#endif /* SHARED_DNAC_CMT_SS_SYNCER_H */
