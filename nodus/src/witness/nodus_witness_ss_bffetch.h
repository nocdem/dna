/**
 * @file nodus_witness_ss_bffetch.h
 * @brief State sync AD-6 / SS-3: the joiner worker's synchronous fetches over
 *        the 0x62 request table (nodus_witness_ss_bfclient.h) - one light
 *        block from one peer (the light provider's `light_block`) and one
 *        window from one peer (the backfill walk's `fetch`). Plan
 *        docs/plans/approved/2026-12-10-statesync.md §2.4 AD-5 / AD-6, §5.3
 *        items 4 and 5.
 *
 * RUNS ON THE JOINER'S WORKER THREAD AND ON THE PREFETCH ENGINE'S HELPER
 * THREADS (nss_pf_*, below) - never the loop (it blocks, bounded). It never
 * touches the witness or the host: the request table is the whole interface.
 *
 * WHAT IS CHECKED HERE. Only that a response is a well-formed envelope for
 * the request, that it holds at most the count asked, that every light block
 * DECODES (cmt_light_block_decode: LightBlock.ValidateBasic against the
 * block protocol) and, for a single block, that its header height is the one
 * asked. Everything an answer must satisfy to be TRUSTED (the hash chain, the
 * heights outside the range, out of order, duplicated, above the count, the
 * signatures) is the verifier's: nodus_ss_bf_run for a backfill window (its
 * reasons BAD_ANSWER / BAD_HEADER / ...), the light client for a root path.
 * The four bad-answer rules of plan §5.3.5 are therefore enforced once, in
 * nodus_ss_bf_run (it already owns them), not a second time here.
 *
 * BUSY AND SILENCE. A responder that answers BUSY (a bound, or it serves
 * nothing) or does not answer inside the deadline is not a liar: the fetch
 * waits `busy_wait_ns` (a real wait on the worker, which is how a token
 * bucket refills) and asks the SAME peer again, up to `busy_retries` times,
 * then reports "no usable answer" (CMT_REJECT, NO_RESPONSE), which the walk
 * treats as "do not ask this peer again" without blaming it.
 *
 * Copyright (c) 2026 nocdem - SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_WITNESS_SS_BFFETCH_H
#define NODUS_WITNESS_SS_BFFETCH_H

#include "witness/nodus_witness_ss_backfill.h"
#include "witness/nodus_witness_ss_bfclient.h"

#include "dnac/cmt_light_provider.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    nss_bf_client_t *client;
    char     peers[NSS_BFC_PEERS_MAX][NSS_BFC_PEER_CAP];  /* snapshot       */
    int64_t  peer_hi[NSS_BFC_PEERS_MAX];  /* advertised latest, 0 = none     */
    size_t   n_peers;
    uint64_t block_protocol;      /* the value Version.Block must equal     */
    int64_t  timeout_ns;          /* one request's deadline (monotonic)      */
    unsigned busy_retries;        /* same-peer retries after BUSY / silence  */
    int64_t  busy_wait_ns;        /* the wait between them                   */
    /* counters (diagnostics; updated atomically: the prefetch threads share
     * this object) */
    uint64_t requests, busy_seen, silent, undecodable;
} nss_bf_fetch_t;

/** Take the peer snapshot the loop last published. Defaults: 10 s deadline,
 *  8 retries, 500 ms wait (PROPOSAL: a requester's bucket at the serving
 *  default refills 16 builds/s = two windows of M per second). */
void nss_bf_fetch_init(nss_bf_fetch_t *f, nss_bf_client_t *client,
                       uint64_t block_protocol);

/** Re-read the advertised latest height of every peer of the snapshot from
 *  the client (the loop keeps it current); a peer no longer listed reads 0.
 *  The peer list itself (indices) never changes. Worker thread only. */
void nss_bf_fetch_refresh_heights(nss_bf_fetch_t *f);

/** The light provider's `light_block` for peer `idx`: height >= 1 only
 *  (AD-5 has no "latest": a 0 answers LIGHT_BLOCK_NOT_FOUND). An empty answer
 *  is LIGHT_BLOCK_NOT_FOUND, BUSY / silence is NO_RESPONSE, an answer that
 *  does not decode or names another height is BAD_LIGHT_BLOCK.
 *  @return CMT_OK, CMT_REJECT with `err`, CMT_FAULT. */
int nss_bf_fetch_light_block(nss_bf_fetch_t *f, size_t idx, int64_t height,
                             cmt_light_block_buf_t *out,
                             cmt_light_provider_error_t *err);

/** nodus_ss_bf_host_t.fetch over peer `peer` (an index of the snapshot).
 *  @return CMT_OK, CMT_REJECT (no usable answer), CMT_FAULT. */
int nss_bf_fetch_window(void *ctx, size_t peer, int64_t from, int64_t to,
                        size_t max_count, cmt_light_block_buf_t **out,
                        size_t out_cap, size_t *out_n, bool *more);

/** The R1 host row `peer_range` (nss_r1_host_t.peer_range) over the snapshot:
 *  CMT_OK with 1..advertised latest height, CMT_REJECT when the peer
 *  advertised none. */
int nss_bf_fetch_range(void *ctx, size_t peer, int64_t *lo, int64_t *hi);

/** nodus_ss_bf_host_t.reject_peer: logs; the walk itself stops asking. */
void nss_bf_fetch_reject(void *ctx, size_t peer, int reason, int64_t height);

/* ══ the bounded prefetch ════════════════════════════════════════════════
 *
 * Plan 4.3 items 4 and 6: the walk "fetches ... from several peers in
 * parallel (each step is a hash check)" and its requests are "spread over
 * peers and pipelined". The two walks that run on the joiner's worker thread
 * (the R1 epoch-pair walk, the manual root's backwards walk) consume their
 * answers strictly in order, one at a time; this engine only has the ANSWERS
 * READY: helper threads issue the requests of the next `window` positions of
 * a plan concurrently, round robin over the usable peers, at most `per_peer`
 * at a time to one peer, and park the answers in a fixed ring. The consumer
 * then takes an answer instead of asking and checks it EXACTLY as it checks
 * a direct answer (nss_pf_take hands back what the fetch row decoded and
 * nothing more): a prefetched answer is untrusted input. A bad answer is
 * reported with nss_pf_blame (that peer is not asked again and its other
 * parked answers are dropped); an entry that was not prefetched, failed or
 * was dropped is a miss and the consumer asks directly, as it always did.
 *
 * BOUNDS. At most `window` positions ahead of the consumer (memory = window
 * x out_cap decoded blocks, allocated once); at most `per_peer` requests in
 * flight to any peer and at most min(window, per_peer x peers) threads; at
 * most `budget` requests issued in total. A peer whose fetch row reports "no
 * usable answer" is not asked again by the engine; a position every usable
 * peer failed is a miss.
 *
 * THREADS. The `fetch` row is called from the engine's threads, several at
 * once: it must be thread-safe (nss_bf_fetch_window is: the request table is
 * a mutex-guarded mailbox and the counters are atomic). `plan` is called
 * under the engine's lock and must be a pure function of its index. */

#define NSS_PF_WINDOW_MAX   32u
#define NSS_PF_BLOCKS_MAX    2u     /* blocks of one answer                  */
#define NSS_PF_PER_PEER_DEF  2u     /* the serving default peer_inflight_max */

typedef int (*nss_pf_fetch_fn)(void *ctx, size_t peer, int64_t from,
                               int64_t to, size_t max_count,
                               cmt_light_block_buf_t **out, size_t out_cap,
                               size_t *out_n, bool *more);
/** The idx-th request of the plan (idx = 0, 1, ...); false = the plan has
 *  ended (every larger idx also false). */
typedef bool (*nss_pf_plan_fn)(void *ctx, uint64_t idx, int64_t *from,
                               int64_t *to, size_t *max_count);

typedef struct {
    nss_pf_fetch_fn fetch;
    void           *fetch_ctx;
    nss_pf_plan_fn  plan;
    void           *plan_ctx;
    size_t          n_peers;      /* peers 0..n-1; at most 64 are used        */
    const bool     *usable;       /* per peer, copied; NULL = all usable      */
    unsigned        window;       /* positions ahead, 1..NSS_PF_WINDOW_MAX    */
    unsigned        per_peer;     /* in flight per peer; 0 = the default      */
    uint64_t        budget;       /* requests the engine may issue in all; with
                                   * `shared_requests`: the LIMIT of that
                                   * counter                                 */
    /** OPTIONAL. A counter shared with the consumer (it increments it with
     *  its own direct fetches, atomically): every request the engine sends
     *  first reserves one (compare-and-swap, only while the counter is below
     *  `budget`), so engine requests and the consumer's direct fetches obey
     *  ONE bound. NULL = the engine counts its own requests against
     *  `budget`. */
    uint64_t       *shared_requests;
    size_t          out_cap;      /* blocks per answer, 1..NSS_PF_BLOCKS_MAX  */
} nss_pf_config_t;

typedef struct nss_pf nss_pf_t;

typedef struct {
    uint64_t issued;              /* requests sent by the engine              */
    uint64_t hits;                /* answers handed to the consumer           */
    unsigned peak_inflight;       /* most requests in flight at once          */
    unsigned peers_asked;         /* distinct peers the engine asked          */
} nss_pf_stats_t;

/** Start the engine (its threads run at once). NULL on a bad configuration
 *  or when no thread could start: the consumer then asks directly. */
nss_pf_t *nss_pf_new(const nss_pf_config_t *cfg);
/** Stop and join the threads (an answer in flight is awaited: the fetch row
 *  is bounded by its own deadline), free everything. NULL-safe. */
void nss_pf_free(nss_pf_t *p);
/** The answer to the request [from, to] if it is a position of the window
 *  that was fetched: the decoded blocks are SWAPPED into `out[0..out_cap)`
 *  (caller-owned buffers, each from cmt_light_block_buf_new; the engine takes
 *  the caller's), `*n` / `*more` / `*src` (the peer that answered) are set
 *  and true is returned. A position still in flight is awaited. False = a
 *  miss (not planned, not fetched, failed): the caller asks directly. */
bool nss_pf_take(nss_pf_t *p, int64_t from, int64_t to,
                 cmt_light_block_buf_t **out, size_t out_cap, size_t *n,
                 bool *more, size_t *src);
/** The consumer found `peer`'s answer bad (or the peer dead): the engine
 *  asks it no more and drops its parked answers. */
void nss_pf_blame(nss_pf_t *p, size_t peer);
void nss_pf_stats(nss_pf_t *p, nss_pf_stats_t *out);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_WITNESS_SS_BFFETCH_H */
