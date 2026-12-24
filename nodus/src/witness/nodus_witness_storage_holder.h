/**
 * @file nodus_witness_storage_holder.h
 * @brief Storage reward v1 rev 4 (the ARCHIVE reward), package B2b-2 —
 *        the HOLDER's runtime on a live node: which segments this node
 *        must hold, exporting them from its own block store, fetching
 *        them over channel 0x73 when it cannot, deleting them once the
 *        handoff overlap has passed, and the 0x73 serving side's message
 *        handling.
 *        File layout: nodus_witness_storage_segment.h; the 0x73 wire and
 *        admission: nodus_witness_storage_fetch.h.
 *
 * Decisions: docs/plans/decisions/2026-10-05-storage-reward-is-for-
 * archive.md (R = 3; K9 grace = new segments × E; K6a no fetch byte
 * budget), 2026-10-05-kurultay-7-archive-reward-
 * summary.md (items 4, 5, 7: exported files; bounded, verified fetch;
 * the outgoing holder keeps serving for an overlap epoch), 2026-10-03-
 * block-pruning-7-paydays.md (the 2026-10-05 rollout change). Design
 * docs/plans/2026-10-05-archive-reward-design.md rev 4 §2 (handoff), §3.
 *
 * ── MUST HOLD (design rev 4 §2; nodus_witness_v2_storage.h
 *    "ELIGIBILITY") ────────────────────────────────────────────────────
 *   At the current epoch H = floor(tip / E) · E this node (node_fp = me)
 *   must hold segment k iff
 *       me ∈ holders(k, H)                         (assigned now — a NEW
 *                                                   holder fetches during
 *                                                   its K9 grace: n new
 *                                                   segments, n epochs)
 *    or published_height(k) <= H − E  and  me ∈ holders(k, H − E)
 *                                                  (displaced at H: still
 *                                                   probed and paid
 *                                                   through (H, H+E] —
 *                                                   the overlap epoch)
 *   holders(k, X) = bytes item 3 over storage_set(X) with the
 *   fail_streaks frozen at X (nodus_witness_storage_holders). These two
 *   lines are the probe's eligibility rule (nodus_witness_v2_storage.h
 *   "ELIGIBILITY") WITHOUT its grace gate: a member in grace is not
 *   probed but must still fetch and keep its segments, so a file is
 *   never deleted while a reporter can still sample it.
 *   DELETE segment k's files iff k is a published segment and this node
 *   must not hold it — i.e. no longer a holder AND the overlap epoch has
 *   passed (at H + E the displaced holder is in neither line). Fail-safe:
 *   when storage_set(H) is absent or a read faults, nothing is deleted;
 *   an absent storage_set(H − E) counts as empty (the eligibility
 *   reader's rule).
 *
 * ── THE JOB (one segment at a time, k ascending) ───────────────────────
 *   The smallest must-hold k that is not held is opened
 *   (nodus_seg_build_open — a partial file is resumed, re-verified in
 *   steps of NODUS_STHOLD_SCAN_HEIGHTS); then EXPORT when this node's
 *   block store still has the whole range (nodus_seg_store_has),
 *   NODUS_STHOLD_EXPORT_HEIGHTS heights per pass; else FETCH over 0x73.
 *   Done → atomic publish → held. Every pass is bounded so the witness
 *   thread (which also runs consensus) is never held for a whole segment.
 *
 * ── THE FETCH CLIENT ───────────────────────────────────────────────────
 *   Implemented by the portable module nodus/src/storage/nodus_seg_fetch.*
 *   (the light node uses it too); this file supplies its rows (holders from
 *   the committed assignment, the 4004 host's peers, the send on 0x73) and
 *   keeps the job, the tick and the publish. Proven by test_holder_trace:
 *   without the optional rows the behaviour is the one before the module.
 *   THE OPTIONAL ROWS (package 5, step 2; plan 9 D-7 said that the full node
 *   fetches only from peers it happens to be connected to — that is the case
 *   WITHOUT them): when the 4004 host's adapter
 *   (storage/nodus_seg_fetch_p2p.h) has been given to this runtime
 *   (nodus_witness_sthold_set_fetch_p2p, by nodus_witness_p2p_poll), the
 *   client also DIALS a holder that is not connected, from the signed
 *   address record the host's address book holds, asks the validators for
 *   that record by name when it is missing, and tells the host when a
 *   connection was used so that the host closes an idle one after 60 s
 *   (8 places at most). Without the adapter (no host, a test) the rows are
 *   unset and only connected peers are asked.
 *   ONE request outstanding (one block in flight, from one peer). The
 *   peer order: the other holders of k (holders(k, H), then holders(k,
 *   H−E); their p2p ID is the hex of the REGISTERED node_fp[0..31]) that
 *   are connected — or, with the optional rows, dialled —, then every other
 *   connected peer — a full archive node
 *   (EU-6, US-1) or any node whose store still has the blocks. An answer
 *   is taken only from that peer for that rq; a refusal, a chunk that
 *   fails verification or NODUS_STFETCH_TIMEOUT_MS of silence moves to
 *   the next peer; a full round of peers without progress waits
 *   NODUS_STFETCH_RETRY_MS. A verified answer is written and the next
 *   request leaves at once. Restart: the partial file is resumed (above).
 *
 * ── THE SERVING SIDE (0x73) ────────────────────────────────────────────
 *   decode (an undecodable message stops the peer) →
 *   nodus_witness_stfetch_serve (admission, the piece) → the answer or
 *   the refusal. No per-requester byte budget (K6a, decision 2026-10-05-
 *   storage-reward-is-for-archive.md): the load is bounded by the
 *   admission (only ACTIVE members of the current frozen set), the
 *   client's one request in flight and the connection's send / recv
 *   rate limit.
 *
 * ── BLOCK RETENTION ────────────────────────────────────────────────────
 *   The block store's pruning consults this list: the Commit's retain
 *   height never passes the first block of a must-hold segment whose
 *   file is not complete, nor the first block of the period not yet
 *   published (nodus_witness_role_prune.h; decision 2026-10-14-role-
 *   based-pruning.md). It replaces the retain_blocks warning this
 *   runtime used to log (decision 2026-10-03-block-pruning-7-paydays.md,
 *   rollout change).
 *
 * ── DETERMINISM (design rev 4 §7 D3, D4) ──────────────────────────────
 * Nothing here writes the database or is read by the state machine:
 * the assignment is READ from committed rows; clocks (the tick gap, the
 * fetch timeout and retry), the network and the disk decide only which
 * files this node keeps. The probe and its signed report remain the one
 * path to state.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_WITNESS_STORAGE_HOLDER_H
#define NODUS_WITNESS_STORAGE_HOLDER_H

#include "witness/nodus_witness.h"
#include "witness/nodus_witness_storage_fetch.h"
#include "storage/nodus_seg_fetch.h"     /* NODUS_STFETCH_TIMEOUT_MS, _RETRY_MS */
#include "storage/nodus_seg_fetch_p2p.h" /* the dial / record rows over the host */

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** The holder's tick gap (monotonic). ⚠ NOT GROUNDED — local policy. */
#define NODUS_STHOLD_TICK_MS         200
/** Heights exported per pass. ⚠ NOT GROUNDED — local policy: ≈ 32 × 100
 *  KB read and hashed per pass; a segment in ≈ 540 passes. */
#define NODUS_STHOLD_EXPORT_HEIGHTS  32u
/** Heights re-verified per pass of a resume scan. ⚠ NOT GROUNDED. */
#define NODUS_STHOLD_SCAN_HEIGHTS    32u
/* NODUS_STFETCH_TIMEOUT_MS (10 000: a fetch request unanswered this long
 * moves to the next peer) and NODUS_STFETCH_RETRY_MS (30 000: after a full
 * round of peers without progress) are defined, with their values
 * unchanged, in storage/nodus_seg_fetch.h, which this header includes. */
/* There is no cap on the must-hold list: it is sized by the data (light
 * storage plan D-4; operator 2026-10-21, K29 Q4 "Olmaz bu"). */

/** Is segment k complete in `dir` (nodus_seg_held) AND a segment of the
 *  chain in w->db? A segment file agrees with itself whatever chain it is of,
 *  and the directory's name does not carry the chain: a data path that served
 *  another chain before (the old witness_*.db is archived, the segments stay)
 *  would otherwise keep those files for ever and never fetch its own — unpaid,
 *  and the block store pruned as if they were complete. The file's header
 *  after its last height must name the block the ledger has there.
 *  @return 1 / 0 (not complete, or of another chain: the tick builds it
 *  again) / -1 fault, also when the ledger has no row at that height (k is not
 *  published yet; a published k always has the row, Root(k) is computed over
 *  it). Asked for a k that must be held (the tick, the prune rule) and for a
 *  published k before its file is read for a peer (0x73, 0x72). */
int nodus_witness_sthold_held(nodus_witness_t *w, const char *dir, uint64_t k);

/** This node's segment directory: <data_path>/<segment_dir or
 *  NODUS_SEG_DIR_DEFAULT>. @return 0 / -1 (no data path, a segment_dir
 *  that is not one plain path component, does not fit). */
int nodus_witness_sthold_dir(nodus_witness_t *w, char *out, size_t cap);

/** The segments `me` must hold at epoch H (header "MUST HOLD"), k
 *  ascending, into ks[0..*n_out) (cap entries). @return 0 / 1 no
 *  storage_set(H) (nothing may be deleted) / -1 fault or cap too small. */
int nodus_witness_sthold_must_hold(nodus_witness_t *w, uint64_t H,
                                   const uint8_t me[64], uint64_t *ks,
                                   size_t cap, size_t *n_out);
/* When the list is longer than `cap` the function writes the first `cap`
 * entries, returns -1 and sets *n_out to the FULL count (0 on any other
 * fault), so a caller can size a second call - which is what
 * nodus_witness_sthold_must_hold_alloc does. */

/** The same list in a buffer sized by the data: `*ks_out` is malloc'd by this
 *  call (NULL when the list is empty), free it with free().
 *  @return 0 / 1 no storage_set(H) / -1 fault. */
int nodus_witness_sthold_must_hold_alloc(nodus_witness_t *w, uint64_t H,
                                         const uint8_t me[64],
                                         uint64_t **ks_out, size_t *n_out);

/** Delete the files of every published segment in `dir` that `me` must
 *  not hold at epoch H (header "MUST HOLD"). Nothing is deleted unless
 *  the must-hold list was computed (return 0 of the function above).
 *  @return the number of segments deleted, or -1. */
int nodus_witness_sthold_gc(nodus_witness_t *w, const char *dir, uint64_t H,
                            const uint8_t me[64]);

/** One pass of the holder (header "THE JOB", "THE FETCH CLIENT"); a no-op
 *  until the node runs a live, caught-up version-3 lane. Called by the
 *  witness tick. */
void nodus_witness_sthold_tick(nodus_witness_t *w);

/**
 * A channel 0x73 message from the connected peer `peer_id`, whose
 * AUTHENTICATED node key hashes to `sender_fp` (64 bytes). A REQUEST is
 * served (header "THE SERVING SIDE"); an ANSWER is taken only by this
 * node's own outstanding request (same peer, same rq), every other answer
 * is dropped (DEBUG — a late honest answer looks the same).
 * @return 0 handled or dropped; -1 the message does not decode (the
 *         caller stops the peer, as for 0x70-0x72).
 */
int nodus_witness_sthold_on_msg(nodus_witness_t *w, const char *peer_id,
                                const uint8_t sender_fp[64],
                                const uint8_t *msg, size_t len);

/** Give the runtime the 4004 host's fetch adapter (or take it away with
 *  NULL): its fetch client then has the dial, record and used rows (header,
 *  "THE OPTIONAL ROWS"). Called every pass by nodus_witness_p2p_poll with the
 *  same pointer (that is a store and nothing more); never creates the runtime
 *  (nothing is done before the first tick created it). Same thread as the
 *  tick. */
void nodus_witness_sthold_set_fetch_p2p(nodus_witness_t *w,
                                        nodus_seg_fetch_p2p_t *a);

/** Free the runtime (the witness close, before the p2p host goes); an
 *  open build is closed and its partial file kept. NULL-safe. */
void nodus_witness_sthold_free(nodus_witness_t *w);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_WITNESS_STORAGE_HOLDER_H */
