/**
 * @file nodus_witness_ss_r1.h
 * @brief State sync SS-R: the automatic root R1 - the genesis-anchored walk
 *        over the validator-set change heights, the retention pairs it needs
 *        and the detector over unfiltered witnesses.
 *
 * GOVERNING RECORDS.
 *   docs/plans/approved/2026-12-10-statesync.md section 4.3 (anchor, walk,
 *   retention, transport, pluggable root source), section 4.4 (witnesses,
 *   unresolved and attack outcomes), section 4.5 (determinism and the
 *   red-team lines), rows DV-12, DV-13 b, DV-14, DV-15, U-20.
 *   docs/plans/decisions/2026-10-16-kurultay-25-summary.md items 2, 10, 11
 *   (a bad witness never halts the node; an attack locks).
 *   Operator decisions of the plan header: Q1 approved (the root is taken
 *   from the validators by voting-power majority, no static node list),
 *   DV-12 accepted (no trusting period inside the walk).
 *   Reference: cometbft v0.38.27 (5c01e19cd89342a8f9687000be177786f1014b2a;
 *   the files used are byte-identical in v0.38.26) light/verifier.go
 *   :19-79 / :81-132 (the steps), :57-58 and :194-203 (trust level),
 *   light/detector.go :62-75, :96-106, :128-140, :240-250 (witnesses).
 *
 * WHAT THIS MODULE IS. Sans-I/O: no thread, no socket, no store of its own.
 * Light blocks come through `fetch` (the AD-5 range row, the same shape as
 * the backfill walk's), the retained change-height pairs go through
 * `pair_put` / `pair_floor`. The walk reads one clock, `cfg.now`, the
 * caller's wall clock (the reference's own clock read: time.Now() at every
 * verification); it is read once per verification step and only by the
 * future-time check of verifyNewHeaderAndVals.
 *
 * THE STEP RULE (DV-15, U-20 settled). The walk is an explicit step list:
 *   anchor -> for each epoch k in ascending order whose change pair
 *   (k*E+1, k*E+2) differs in ValidatorsHash: step to k*E+1 (the set
 *   already trusted signs it), the adjacent step k*E+1 -> k*E+2
 *   (NextValidatorsHash(c-1) = ValidatorsHash(c) and > 2/3 of the new set)
 *   -> finally a step to the target.
 * Every step is ONE call of cmt_light_verify_no_expiry at trust level 2/3
 * (U-20: the verifier has an explicit variant that skips ONLY the
 * trusting-period check; nothing relies on a huge period or on the wrap of
 * a time addition). A non-adjacent step therefore needs > 2/3 of the
 * TRUSTED set and > 2/3 of the new set. It never bisects.
 *
 * ANCHOR (item 1). The light block at the initial height is accepted only
 * when its header names the chain, ValidatorsHash equals the hash of the
 * genesis document's validator set, its commit carries > 2/3 of that set's
 * power and its AppHash equals the genesis document's app hash.
 *
 * OMISSION AND LIES (item 4). An empty answer for an epoch is allowed. A
 * peer that omits a real change pair makes the next step fail (its set is
 * not the trusted one); the walk then restarts from the last VERIFIED block
 * with another peer, up to `max_reask` times, and ends FAILED (liveness,
 * never an accepted header). A restart that blames nobody (a failing step
 * on answers of several prefetching peers, at most one per walk) is not
 * counted: `max_reask` bounds the restarts that blame a peer. An answer outside the request, out of order,
 * duplicated or above the count rejects the peer.
 *
 * THE DETECTOR (DV-14). Witnesses are every peer other than the one that
 * served the walk, with no set filter and none this object has rejected
 * (a rejected peer stays removed for every later detection of the join,
 * reference light/client.go:1019-1034), that ANSWER the compare request
 * (plan 4.4 item 1): a peer that gives no usable answer (silence, BUSY after
 * the host's bounded tries) is not a witness for this detection - neither a
 * match nor a conflict, and not rejected; with no answering witness at all
 * the result is FAILED (WHY_NO_WITNESS). Compared heights are S+2 and the
 * witness's own latest height. A NOT_FOUND is benign only above the
 * witness's own latest height; below it is UNRESOLVED. A witness that has
 * already served a conflicting header and then goes silent stays
 * UNRESOLVED (item 4). A
 * conflicting header is examined by running this same walk from the
 * pinned genesis with the witness as the only source: verified = two
 * valid chains = NSS_R1_ATTACK (the caller stops and locks, K25-10); not
 * verifiable (it served blocks that fail a check, a step's block that does
 * not verify by itself included) = a bad witness, removed; not examinable
 * (no data, a change pair it lacks, bound) = UNRESOLVED. UNRESOLVED never adopts and
 * never locks.
 *
 * DETERMINISM. Node-local; no consensus byte. Peers are visited in index
 * order; the retained pairs are a function of the chain.
 *
 * Copyright (c) 2026 nocdem - SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_WITNESS_SS_R1_H
#define NODUS_WITNESS_SS_R1_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "dnac/cmt_light_block.h"
#include "dnac/cmt_time.h"
#include "dnac/cmt_tmhash.h"
#include "dnac/cmt_validator_set.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ══ outcomes ═════════════════════════════════════════════════════════ */

#define NSS_R1_OK          0
/** No usable root: no peer answered, a bound was reached, the walk could
 *  not be completed. The join falls back (today's adoption). */
#define NSS_R1_FAILED      1
/** A conflicting chain from a witness verified from the pinned genesis:
 *  two valid chains. The caller stops and locks (K25-10). */
#define NSS_R1_ATTACK      2
/** A CONFLICTING witness (one that served a header that differs from the
 *  walk's) could not be examined (also: it went silent after serving it, or
 *  the request budget ran out). A peer that merely never answers is not a
 *  witness and does not cause this (plan 4.4 item 1). Within the bounded
 *  attempts nothing is adopted and nothing is locked;
 *  the node's operator restarts or gives a manual root (plan 4.4 item 4). */
#define NSS_R1_UNRESOLVED  3
/** The configuration or the arguments are invalid. */
#define NSS_R1_BAD_CONFIG  4

/** `reason` of a NSS_R1_FAILED. */
#define NSS_R1_WHY_NONE        0
#define NSS_R1_WHY_NO_PEERS    1   /* every peer exhausted or unusable      */
#define NSS_R1_WHY_BOUND       2   /* the request bound of this walk        */
#define NSS_R1_WHY_BAD_ANCHOR  3   /* the genesis anchor did not verify     */
#define NSS_R1_WHY_BAD_STEP    4   /* a step failed after the re-asks       */
#define NSS_R1_WHY_NO_DATA     5   /* a needed height is held by nobody     */
#define NSS_R1_WHY_NO_WITNESS  6   /* fewer matching witnesses than needed  */
#define NSS_R1_WHY_CANCELLED   7   /* the host abandoned the walk between two
                                    * requests; nothing latches or is kept   */

/** Reasons a peer is rejected through `reject_peer` (G2). */
#define NSS_R1_REJ_BAD_SHAPE   1   /* does not decode / wrong chain / height */
#define NSS_R1_REJ_BAD_ANSWER  2   /* outside the range, out of order, dup,
                                    * above the count                        */
#define NSS_R1_REJ_BAD_STEP    3   /* a served block failed a verify step in
                                    * an examine walk (a bad witness)        */
#define NSS_R1_REJ_BAD_ANCHOR  4

typedef struct {
    int      code;        /* NSS_R1_*                                        */
    int      reason;      /* NSS_R1_WHY_* (FAILED)                           */
    int64_t  height;      /* the height the outcome is about, else 0         */
    size_t   peer;        /* ATTACK / UNRESOLVED: the witness (peer index)   */
    uint8_t  conflict_hash[CMT_TMHASH_SIZE];  /* ATTACK: the witness's hash   */
    uint8_t  primary_hash[CMT_TMHASH_SIZE];   /* ATTACK: the walk's hash      */
    uint64_t requests;    /* requests spent                                  */
    unsigned reasks;      /* gap restarts                                    */
    size_t   matched;     /* detector: witnesses that matched at every height */
    size_t   unresolved;  /* detector: witnesses still unresolved             */
} nss_r1_result_t;

/* ══ configuration and host rows ══════════════════════════════════════ */

typedef struct {
    const uint8_t *chain_id;           /* 32 bytes in production           */
    size_t         chain_id_len;
    uint64_t       block_protocol;     /* the value Version.Block must equal */
    int64_t        initial_height;     /* the genesis document's; 0 = 1     */
    uint64_t       epoch_length;       /* E: change heights are k*E+2       */
    /** The genesis document's validator set (borrowed; the walk hashes it
     *  and verifies the anchor's commit against it). */
    cmt_validator_set_t *genesis_set;
    uint8_t        genesis_app_hash[CMT_TMHASH_SIZE];
    size_t         genesis_app_hash_len;
    /** The wall clock of the future-time check (see the header), REQUIRED.
     *  Read once per verification step, as the reference reads time.Now()
     *  at every verification (statesync/stateprovider.go:94,106,117,146);
     *  never one value kept for a whole join. */
    cmt_time_t   (*now)(void *ctx);
    void          *now_ctx;
    int64_t        max_clock_drift;    /* ns; the future-time bound         */
    /** Bounds, ALL required (zero is refused). */
    uint64_t       max_requests;       /* requests of one walk              */
    unsigned       max_reask;          /* gap restarts of one walk that
                                        * blame a peer                      */
    unsigned       max_examine_attempts;  /* detector rounds                 */
    size_t         min_match;          /* witnesses that must match (>= 1)  */
    /** OPTIONAL pipelining of the epoch walk (plan 4.3 items 4 and 6: the
     *  requests are "spread over peers and pipelined"). 0 = off: one request
     *  at a time to one peer (the default of a zero-initialised config).
     *  Otherwise the answers of the next `prefetch_window` (<= 32) epoch
     *  pairs are requested concurrently from the usable peers, at most
     *  `prefetch_per_peer` (0 = 2) at once to one peer, by helper threads
     *  that call `host.fetch` (it must then be thread-safe) - see
     *  nodus_witness_ss_bffetch.h nss_pf_*. The walk takes a prefetched
     *  answer where it would have asked and checks it exactly as a direct
     *  one; a peer whose answer fails a check is rejected as before.
     *  `max_requests` bounds the requests actually SENT: an answer taken
     *  from the prefetch is not counted again, every helper-thread request
     *  and every direct fetch counts against one shared counter checked
     *  before sending (`nss_r1_result_t.requests` reports it). A failed step
     *  whose answers since the last verified step came from more than one
     *  peer blames nobody: the prefetch stops for the rest of that walk and
     *  the gap restarts from the trusted block with one peer. */
    unsigned       prefetch_window;
    unsigned       prefetch_per_peer;
} nss_r1_config_t;

typedef struct {
    void  *ctx;
    size_t peer_count;     /* peers 0..peer_count-1, fixed for the object   */

    /** OPTIONAL. The range peer advertised (block-sync status); CMT_OK with
     *  lo..hi, anything else = no advertisement. */
    int (*peer_range)(void *ctx, size_t peer, int64_t *lo, int64_t *hi);

    /** OPTIONAL. True when the host no longer wants this walk (the syncer
     *  moved to another snapshot). Read between two requests of a walk, from
     *  the thread that runs it; the host sets it from another thread. The
     *  walk then ends FAILED / NSS_R1_WHY_CANCELLED: the blocks it verified
     *  stay, no peer is marked, nothing latches, the budget is unchanged. */
    bool (*cancelled)(void *ctx);

    /** REQUIRED. The AD-5 range request: the light blocks `peer` holds in
     *  [from, to], ascending, at most `max_count` (caller buffers, `out_cap`
     *  slots, each already allocated). @return CMT_OK; CMT_REJECT = no
     *  usable answer (silence, BUSY, undecodable: the peer is not asked
     *  again for this walk, it is not rejected); CMT_FAULT. */
    int (*fetch)(void *ctx, size_t peer, int64_t from, int64_t to,
                 size_t max_count, cmt_light_block_buf_t **out,
                 size_t out_cap, size_t *out_n, bool *more);

    /** REQUIRED. Called once per rejected peer. */
    void (*reject_peer)(void *ctx, size_t peer, int reason, int64_t height);

    /** REQUIRED. A VERIFIED light block of the retained set: the anchor and
     *  both blocks of every change pair, ascending. Idempotent.
     *  @return CMT_OK / CMT_FAULT. */
    int (*pair_put)(void *ctx, const cmt_light_block_t *lb);

    /** REQUIRED. The retained block with the greatest height <= `height`
     *  into caller-owned `out`; `*found` false when none. */
    int (*pair_floor)(void *ctx, int64_t height, cmt_light_block_buf_t *out,
                      bool *found);
} nss_r1_host_t;

typedef struct nss_r1 nss_r1_t;

/** @return NULL on a bad configuration (NSS_R1_BAD_CONFIG cases: a missing
 *  row, a zero bound, no chain id, no genesis set / epoch length) or an
 *  allocation failure. The object copies `cfg` and `host`; the chain id and
 *  the genesis set must outlive it. */
nss_r1_t *nss_r1_new(const nss_r1_config_t *cfg, const nss_r1_host_t *host);
void nss_r1_free(nss_r1_t *r);

/* ══ the walk ═════════════════════════════════════════════════════════ */

/** Item 1: fetch and verify the anchor; retain it (pair_put). */
int nss_r1_anchor(nss_r1_t *r, nss_r1_result_t *res);

/**
 * Item 2: walk from the trusted block to `target` (ascending only; a target
 * below the trusted height is refused). On NSS_R1_OK the target is the
 * trusted block and every change pair on the way was retained.
 * @return CMT_OK with res->code NSS_R1_OK; CMT_REJECT with res->code
 *         NSS_R1_FAILED; CMT_FAULT on NULL / allocation / a failed store row.
 */
int nss_r1_walk_to(nss_r1_t *r, int64_t target, nss_r1_result_t *res);

/** The height of the trusted block (0 before the anchor). */
int64_t nss_r1_trusted_height(const nss_r1_t *r);

/** Whether this object still asks `peer` (false after the walk blamed it,
 *  it gave no usable answer or `peer` is out of range). Read by the tests
 *  that pin down who is blamed. */
bool nss_r1_peer_usable(const nss_r1_t *r, size_t peer);

/** The highest latest-height any peer advertises RIGHT NOW (asks the host's
 *  `peer_range` row each call, so a host that refreshes its view is seen),
 *  0 when no peer advertises one or the host has no such row. */
int64_t nss_r1_advertised_high(const nss_r1_t *r);

/**
 * The verified light block at `height` (<= the walked newest height), taken
 * from the retained pair at or below it and one step: used for S, S+1, S+2
 * (they are reached FORWARDS, so DV-11's backwards rule does not apply).
 * `out` is caller-owned. Same return convention as nss_r1_walk_to.
 */
int nss_r1_verify_at(nss_r1_t *r, int64_t height, cmt_light_block_buf_t *out,
                     nss_r1_result_t *res);

/**
 * DV-11 under R1: the witnesses of the blocks S..S+2 are the peers that
 * answered no nss_r1_verify_at fetch of this object (S, S+1, S+2 and the
 * detector's compared heights) and supplied no retained block that
 * nss_r1_verify_at answered for S..S+2, and were not rejected for their data.
 * The supplier of a set cannot corroborate it (final-review blue team,
 * finding 2); no hash binds ProposerPriority. A retained height with no
 * recorded supplier leaves no witness. The comparison itself is K25-3's
 * full-vector one, done by the provider. `count` is the number of them now;
 * `witness_block` asks the i-th (0 <= i < count) for the light block at
 * `height` into caller-owned `out`, one request of the object's budget.
 * @return CMT_OK; CMT_REJECT on silence, NOT_FOUND, an unusable answer, an
 *         exhausted budget or an unknown `i`; CMT_FAULT.
 */
size_t nss_r1_witness_count(const nss_r1_t *r);
int nss_r1_witness_block(nss_r1_t *r, size_t i, int64_t height,
                         cmt_light_block_buf_t *out);

/**
 * Item 3 / section 4.4: the detector. `s2` = the height S+2 and `newest` =
 * the newest height the walk reached; both must already be verified by this
 * object. Compares at S+2 and, per witness, at min(newest, the witness's
 * own latest height) - also when that is BELOW S+2 (a lagging honest
 * witness still exposes a forged chain at its own tip; the primary's block
 * there is verified from the trusted chain first). A NOT_FOUND above the
 * witness's latest height is benign, at or below it unresolved. Only a
 * match at S+2 or above counts toward min_match.
 * @return CMT_OK with res->code NSS_R1_OK (>= min_match witnesses matched,
 *         none unresolved); CMT_REJECT with NSS_R1_ATTACK / NSS_R1_UNRESOLVED /
 *         NSS_R1_FAILED(NO_WITNESS); CMT_FAULT.
 */
int nss_r1_detect(nss_r1_t *r, int64_t s2, int64_t newest,
                  nss_r1_result_t *res);

/** Plan 4.4 item 2: the snapshot must satisfy S+2 >= newest - window +
 *  margin, so that S..S+2 lie inside every honest pruned node's retention.
 *  Pure. */
bool nss_r1_snapshot_recent(int64_t s, int64_t newest, int64_t window,
                            int64_t margin);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_WITNESS_SS_R1_H */
