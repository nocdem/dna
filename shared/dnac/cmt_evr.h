/**
 * @file shared/dnac/cmt_evr.h
 * @brief cometbft @v0.38.26 `evidence/reactor.go` — the message rules of the
 *        evidence reactor on channel 0x38, as pure functions over the pool.
 *
 * ═══ STATUS: HF-10 WP2 — NOT YET ATTACHED TO THE P2P SWITCH ════════════
 * This file holds what the reactor DECIDES: which evidence a peer is sent,
 * how a received list is decoded and judged, and the list wire bytes. The
 * per-peer broadcast routine and the channel registration belong to
 * nodus_witness_p2p.c and are not part of this file; see the WP2 report.
 * ════════════════════════════════════════════════════════════════════════
 *
 * Reference @v0.38.26 evidence/reactor.go: channel :17, max message
 * :19, Receive :72-97, prepareEvidenceMessage :172-215,
 * evidenceListToProto / FromProto :217-250. Plan: 5.2 (send rule
 * `peerHeight - maxAge <= evHeight < peerHeight`, errata 2026-11-26).
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef SHARED_DNAC_CMT_EVR_H
#define SHARED_DNAC_CMT_EVR_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#include "cmt_evpool.h"

#ifdef __cplusplus
extern "C" {
#endif

/** reactor.go:17 */
#define CMT_EVR_CHANNEL        0x38
/** reactor.go:19 — `maxMsgSize` (1 MiB). */
#define CMT_EVR_MAX_MSG_BYTES  1048576u

/** `prepareEvidenceMessage`'s height rule (:188-205) for one item. */
#define CMT_EVR_SEND      1   /* evidence is inside the peer's window        */
#define CMT_EVR_WAIT      0   /* peerHeight <= evHeight: the peer is behind  */
#define CMT_EVR_TOO_OLD  -1   /* ageNumBlocks > maxAge: skip, never sent     */

int cmt_evr_send_rule(int64_t peer_height, int64_t ev_height,
                      int64_t max_age_blocks);

/** `evidenceListToProto` for one item (:217-231): the marshal of an
 *  EvidenceList holding it, into `out`. @return CMT_OK, CMT_REJECT, CMT_FAULT. */
int cmt_evr_encode(const cmt_pb_evidence_t *ev, uint8_t *out, size_t cap,
                   size_t *out_len);

/**
 * `Receive` (:72-97) with `evidenceListFromProto` (:233-250): decode the
 * list (over the message bound), `ValidateBasic` every item, then offer
 * each to `cmt_evpool_add_evidence`. The whole list is walked, one item at
 * a time: its length is bounded only by the 1 MiB message. An item that is
 * provably invalid ends the message and tells the caller to drop the peer
 * (the reference's `StopPeerForError`); an item that is already known, that
 * cannot be judged now, or a LOCAL fault (allocation, store) is skipped and
 * nobody is blamed (plan 5.1, rev 2 A-1: intake never FAULTs).
 * @param scratch one item's storage; @param arena at least `len + 1` bytes
 *        (reset for every item).
 * @return CMT_OK; CMT_REJECT = drop the peer (undecodable, over the bound,
 *         invalid item); CMT_FAULT only on NULL arguments.
 */
int cmt_evr_receive(cmt_evpool_t *pool, const uint8_t *msg, size_t len,
                    cmt_pb_evidence_t *scratch, cmt_pb_arena_t *arena);

/** One send: peer `peer_idx`, the EvidenceList message. Returns false when
 *  the peer's queue is full (the reference then retries after 100 ms; here
 *  the next pass does). */
typedef bool (*cmt_evr_send_fn)(void *ctx, size_t peer_idx,
                                const uint8_t *msg, size_t len);

/** Where the next broadcast pass resumes in the pending store (the last
 *  item of the previous pass). Zeroed = start from the front. The caller
 *  keeps one per broadcast routine; the pool does not. */
typedef struct {
    bool    have;
    int64_t height;
    uint8_t hash[CMT_TMHASH_SIZE];
} cmt_evr_cursor_t;

/**
 * One broadcast pass (`broadcastEvidenceRoutine`, :115-165, in the
 * event-loop form: the caller runs it every `broadcastEvidenceIntervalS`
 * = 10 s).
 * INERT below the activation generation: the pool's `active` row false
 * sends nothing. Every pending item is offered to every peer whose height
 * puts it inside `cmt_evr_send_rule`; `peer_heights[i]` < 0 marks a slot
 * without a connected peer. A peer whose state is unknown (height 0) is
 * never sent to (the rule waits).
 *
 * BOUNDED WORK PER PASS. The pass resumes after `cursor` and stops AFTER
 * the item whose read brings the stored bytes read in this pass to
 * >= CMT_EVR_MAX_MSG_BYTES, so it may overshoot that bound by one item (at
 * least one item is always taken, so a pass always advances); it saves its position in
 * `cursor`; when the store ends the cursor is cleared and the next pass
 * starts from the front, which is the reference's restart. A small pool
 * therefore finishes in one pass exactly as before, while a large one is
 * covered over successive passes, so the consensus loop never walks the whole
 * table in one tick. Node-local gossip scheduling only: it decides no block.
 * @return CMT_OK; CMT_FAULT on NULL or allocation failure. A store read
 *         failure ends the pass quietly (node-local) and clears `cursor`.
 */
int cmt_evr_broadcast(cmt_evpool_t *pool, int64_t max_age_blocks,
                      const int64_t *peer_heights, size_t n_peers,
                      cmt_evr_send_fn send, void *send_ctx,
                      cmt_evr_cursor_t *cursor);

#ifdef __cplusplus
}
#endif

#endif /* SHARED_DNAC_CMT_EVR_H */
