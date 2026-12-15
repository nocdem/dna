/**
 * @file nodus_witness_ss_backfill.h
 * @brief State sync SS-3 core - the backfill verifier (DV-9): headers,
 *        canonical commits and validator sets of the evidence window below
 *        the snapshot height S, verified top-down by HASHES ONLY.
 *
 * GOVERNING RECORDS.
 *   docs/plans/approved/2026-12-10-statesync.md section 5.3 items 4 and 5
 *   (range, verification, AD-5 serving rules), section 3.5 (why a restored
 *   node needs the window), DV-9, DV-13, AD-5, AD-9, threat model G1-G3,
 *   open items U-8 and U-19.
 *   Reference: none. The reference has no backfill (plan DV-9); the hash
 *   rules are the ones the plan states and the reference's own hash
 *   definitions (types/block.go Header.Hash :445-480, Commit.Hash :941-960,
 *   ValidatorSet.Hash validator_set.go:376-382) - all through the existing
 *   port (cmt_header_hash, cmt_commit_hash, cmt_validator_set_hash).
 *
 * WHAT THIS MODULE IS. Sans-I/O: a driver loop over host callbacks. It
 * writes nothing. Every VERIFIED row is handed to the host's `emit_row`,
 * which is where SS-4 writes `H:h`, `C:h`, the validator set and the
 * `v2_blocks` row (plan section 5.4.4). Rows are emitted as a stream, top
 * down, so memory stays at one request window (a light block buffer is over
 * 1 MB; the range is up to N = 59 759 heights at E = 720).
 *
 * THE RULES (plan section 5.3 item 4), for height h = S, S-1, ... , L, with
 * `next` = the already verified header(h+1) (the anchor for h = S: the
 * light-verified header S+1):
 *   header h  hash(header h)  = next.LastBlockID.Hash            -> BAD_HEADER
 *   commit h  hash(commit h)  = next.LastCommitHash              -> BAD_COMMIT
 *   set h     hash(set h)     = header(h).ValidatorsHash         -> BAD_SET
 * LastCommitHash is the Merkle root of the CommitSig entries ONLY
 * (cmt_block.h cmt_commit_hash): it binds no height, round or BlockID of
 * the commit. This module therefore also requires commit(h).BlockID to
 * equal next.LastBlockID (hash AND part-set header) and the height to be h
 * (BAD_COMMIT / BAD_SHAPE). The round is bound by no hash; it stays bound
 * only by the signatures, which the plan does not verify here (hashes only).
 *
 * THE FIRST MISMATCH REJECTS THE PEER (G2): `reject_peer` is called once
 * with the reason and the height, the rows verified before it stay, and the
 * walk resumes at the same height with another peer.
 *
 * G1  Nothing is emitted before it passed every check above plus
 *     SignedHeader.ValidateBasic and ValidatorSet.ValidateBasic.
 * G3  Every download is bounded by the host's limits below; a zero limit is
 *     refused (no default is invented here). The plan's M (SS-0 item 3) is
 *     not a constant of this module: `window` is the host's setting.
 *
 * PROPOSER PRIORITIES (plan section 5.3 item 4, U-8). ValidatorSet.Hash
 * covers each member's public key and voting power and NOTHING else
 * (SimpleValidator, cmt_pb.h). The ProposerPriority values and the
 * `proposer` of a backfilled set are bound by no hash. Every emitted row
 * carries `priorities_unbound = true`; the plan requires that they reach no
 * reader (never served, rows below the block-store base).
 *
 * THE ROOTED SEGMENT IDS (AD-9). `v2_blocks.block_id` is the CometBFT
 * header hash (nodus_witness_v2_apply.c:9085-9097 on the base tree). For a
 * height inside a published segment the host's `rooted_block_id` returns the
 * id the snapshot's segment roots bind; it MUST equal hash(header h). A
 * disagreement cannot come from a peer that passed the chain above (its
 * header is hash-chained to the light-verified S+1), so it is its own
 * fatal code and blames no peer.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_WITNESS_SS_BACKFILL_H
#define NODUS_WITNESS_SS_BACKFILL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "dnac/cmt_block.h"
#include "dnac/cmt_light_block.h"
#include "dnac/cmt_tmhash.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ══ reasons a peer is rejected (G2) ══════════════════════════════════ */

/** A member is missing, the height or chain id is wrong, or a basic check
 *  (SignedHeader / ValidatorSet ValidateBasic) failed. */
#define NODUS_SS_BF_REASON_BAD_SHAPE    1
/** hash(header h) != header(h+1).LastBlockID.Hash. */
#define NODUS_SS_BF_REASON_BAD_HEADER   2
/** hash(commit h) != header(h+1).LastCommitHash, or its BlockID differs
 *  from header(h+1).LastBlockID. */
#define NODUS_SS_BF_REASON_BAD_COMMIT   3
/** hash(set h) != header(h).ValidatorsHash. */
#define NODUS_SS_BF_REASON_BAD_SET      4
/** A response with a height outside the request, out of order, duplicated
 *  or above the count (plan section 5.3 item 5). */
#define NODUS_SS_BF_REASON_BAD_ANSWER   5
/** The peer advertised a range covering the height and did not deliver it. */
#define NODUS_SS_BF_REASON_NOT_HELD     6

/* ══ result codes ═════════════════════════════════════════════════════ */

#define NODUS_SS_BF_OK                  0
/** Every peer was rejected, exhausted or out of bound before the walk
 *  reached L. `next_height` is the height still missing. */
#define NODUS_SS_BF_ERR_NO_PEERS        1
/** The node-wide bound of this download was reached. */
#define NODUS_SS_BF_ERR_BOUND           2
/** hash(header h) differs from the host's rooted segment id (AD-9). */
#define NODUS_SS_BF_ERR_SEGMENT_MISMATCH 3
/** The configuration or the arguments are invalid. */
#define NODUS_SS_BF_ERR_CONFIG          4

/** The row handed to `emit_row`. The pointers are valid for the call only. */
typedef struct {
    int64_t                    height;
    const cmt_header_t        *header;
    const cmt_commit_t        *commit;
    const cmt_validator_set_t *set;
    uint8_t                    block_hash[CMT_TMHASH_SIZE]; /* = block id */
    size_t                     peer;
    bool                       priorities_unbound;          /* always true */
} nodus_ss_bf_row_t;

/** G3 limits, all REQUIRED (zero is refused). Counted in light blocks and
 *  requests; a block's size is bounded by CMT_VALSET_MAX of the codec. */
typedef struct {
    size_t   window;               /* heights per request (the plan's M) */
    uint64_t per_peer_max_blocks;  /* light blocks accepted from one peer */
    uint64_t per_peer_max_requests;
    uint64_t total_max_blocks;     /* this download, all peers            */
    uint64_t total_max_requests;
} nodus_ss_bf_limits_t;

typedef struct {
    const uint8_t       *chain_id;
    size_t               chain_id_len;
    uint64_t             block_protocol;
    nodus_ss_bf_limits_t limits;
} nodus_ss_bf_config_t;

typedef struct {
    void  *ctx;
    size_t peer_count;      /* peers 0..peer_count-1, fixed for the call */

    /** OPTIONAL. The range peer `peer` advertised (block-sync status).
     *  CMT_OK with `*lo`..`*hi`; anything else = no advertisement. */
    int (*peer_range)(void *ctx, size_t peer, int64_t *lo, int64_t *hi);

    /** REQUIRED. The AD-5 range request: ask `peer` for the light blocks it
     *  holds in [from, to] (at most `max_count`, ascending). The host
     *  decodes into `out[0..*out_n)` (caller-owned buffers, `out_cap`
     *  slots, each cmt_light_block_buf_t already allocated). `*more` is the
     *  response flag and is informational here.
     *  @return CMT_OK; CMT_REJECT = no usable answer (the peer is not
     *  asked again, it is not rejected); CMT_FAULT. */
    int (*fetch)(void *ctx, size_t peer, int64_t from, int64_t to,
                 size_t max_count, cmt_light_block_buf_t **out,
                 size_t out_cap, size_t *out_n, bool *more);

    /** REQUIRED. Called once per rejected peer. */
    void (*reject_peer)(void *ctx, size_t peer, int reason, int64_t height);

    /** REQUIRED. A verified row. CMT_OK, or CMT_FAULT to abort (the host's
     *  store failed); the walk then returns CMT_FAULT. */
    int (*emit_row)(void *ctx, const nodus_ss_bf_row_t *row);

    /** OPTIONAL (AD-9). `*found` = true and `out` = the rooted block id when
     *  `height` lies in a published segment the snapshot roots. */
    int (*rooted_block_id)(void *ctx, int64_t height,
                           uint8_t out[CMT_TMHASH_SIZE], bool *found);
} nodus_ss_bf_host_t;

typedef struct {
    int      code;            /* NODUS_SS_BF_* */
    int64_t  low;             /* L as given */
    int64_t  next_height;     /* the highest height NOT yet verified (L-1
                                 when complete) */
    int64_t  failed_height;   /* SEGMENT_MISMATCH: the height */
    uint64_t blocks_received;
    uint64_t requests;
    size_t   peers_rejected;
} nodus_ss_bf_result_t;

/**
 * Plan section 5.3 item 4: L = max(initial height, S - N), without
 * underflow when N > S. `initial_height` 0 means 1 (the reference's
 * default). Returns -1 for S < 1, N < 0 or S below the initial height.
 */
int64_t nodus_ss_bf_low_height(int64_t initial_height, int64_t snapshot_height,
                               int64_t evidence_window_n);

/**
 * Walk [low, S] top-down, where S = anchor->height - 1 and `anchor` is the
 * light-verified header S+1 (it binds header S and commit S by hash).
 * `low` should come from nodus_ss_bf_low_height; 1 <= low <= S.
 *
 * @return CMT_OK with res->code NODUS_SS_BF_OK when every height of
 *         [low, S] was verified and emitted; CMT_REJECT with res->code and
 *         the position reached; CMT_FAULT on NULL, an allocation failure or
 *         a failed `emit_row` / `fetch`.
 */
int nodus_ss_bf_run(const nodus_ss_bf_config_t *cfg,
                    const nodus_ss_bf_host_t *host,
                    const cmt_header_t *anchor, int64_t low,
                    nodus_ss_bf_result_t *res);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_WITNESS_SS_BACKFILL_H */
