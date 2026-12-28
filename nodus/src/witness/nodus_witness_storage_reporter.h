/**
 * @file nodus_witness_storage_reporter.h
 * @brief Storage reward v1 rev 4 (the ARCHIVE reward), package B2b-1 —
 *        the RUNTIME of the archive probe on a live node: the serving
 *        side (a storage member answers probes from its block store) and
 *        the reporter (a seated validator probes every other storage
 *        member once per epoch and submits its STORAGE_REPORT in the
 *        report window). The wire, the checks and the builders:
 *        nodus_witness_storage_probe.h.
 *
 * Decisions: docs/plans/decisions/2026-10-05-storage-reward-is-for-
 * archive.md, 2026-10-05-archive-reward-bytes-approved.md (bytes doc §6),
 * 2026-10-05-kurultay-7-archive-reward-summary.md, 2026-10-04-storage-
 * reward-who-earns.md. Design docs/plans/2026-10-05-archive-reward-
 * design.md rev 4 §4 (probe), rev 2.2 §4 (report, window, expiry).
 *
 * ── TRANSPORT ──────────────────────────────────────────────────────────
 * Channel 0x72 (NODUS_P2P_CH_STPROBE) on the 4004 p2p host, over the
 * EXISTING authenticated connection to the target — the 0x71 approval
 * collection's model (nodus_witness_chain_config.c): no new connection is
 * dialed; a target that is not a connected peer (or does not list 0x72)
 * at its slot is retried at every later pass of the same epoch, and is
 * NOT OK if never reached. The pin: the target's p2p ID is the hex of
 * its REGISTERED node_fp[0..31] (the registry is the source; the p2p ID
 * of a peer is SHA3-512(its authenticated ML-DSA-87 key)[0..31],
 * nodus_witness_p2p.h), and an answer is taken only when SHA3-512 of the
 * SENDER's authenticated key equals the registered node_fp in full (64
 * bytes).
 *
 * ── THE REPORTER (a seated validator) ─────────────────────────────────
 * Runs only on a version-3 chain whose consensus lane is live and caught
 * up (not block-syncing), at most once per NODUS_STPROBE_TICK_MS.
 *   probing epoch H = floor(tip / E) · E, opened ONCE per H when this node
 *     holds a seat in snapshot(H) and storage_set(H) exists with >= 1
 *     member. Targets = every member but this node (F2), in set order;
 *     each one's eligible segments (nodus_witness_storage_eligible_
 *     segments) give B; B == 0 → no files question, bit 0 and nothing
 *     sent — except the presence question below. Target j is first tried
 *     at nodus_stprobe_slot_height (the first 3/4 of the epoch).
 *   a probe: fresh 32-byte nonce (nodus_random — the OS CSPRNG),
 *     deadline_ms = wall clock + NODUS_STPROBE_BUDGET_MS; the three
 *     sampled heights and this node's own v2_blocks hashes at h and h+1
 *     are read BEFORE the request leaves; the answer is judged by
 *     nodus_stprobe_answer_ok against a MONOTONIC deadline of the same
 *     budget. No answer by then = NOT OK.
 *   closing: at tip >= H + E the epoch moves to "reporting"; once no
 *     probe is outstanding, inside the window (H+E, H+E+⌊E/2⌋] the
 *     report (bit i = member i OK, from the payment release on AND dialed
 *     back, see "THE BIT") is built,
 *     signed by this node's
 *     identity — the seat key — and handed to this node's own mempool
 *     (cmt_mem_check_tx, the dnac_spend path), expiry = min(tip + 100,
 *     window close). Resubmitted when its expiry passed with no committed
 *     (H, seat) row, or NODUS_STPROBE_RESUBMIT_GAP blocks after a refused
 *     CheckTx; given up when the window closes.
 *   A restart loses an epoch's probe results: no report is sent for an
 *   epoch this process did not probe (a missing report only lowers the
 *   reporting power; a report of zeros would be a false attestation).
 *
 * ── THE PRESENCE QUESTION (storage-offline rule, chain setting 28) ────────
 * Decisions: docs/plans/decisions/2026-12-25-storage-offline-rule.md
 * ("Added 2026-12-28": the bytes-doc sentence "B = 0 → no probe is sent and
 * the bit is 0" changes); build conditions docs/plans/2026-12-25-storage-
 * offline-build-conditions.md §3 "Package 4".
 * When it opens epoch H the reporter marks every question as "files" (the
 * member has a hold list for H, B > 0) or "presence". A question is
 * "presence" iff the rule at H is the new rule (nodus_witness_storage_epoch_
 * rule: generation 6 in effect and a row of setting 28 with a value in
 * [3, 72]), the member's FROZEN counter in set(H) is at or above L and its
 * hold list for H is empty (nodus_storage_presence_question; the list is
 * the one the answering side computes, so both sides agree; a failed read
 * of the list is never "empty"). It goes through the same slot, request
 * bytes, deadline and sending pass as a files question, but takes no sample
 * (nodus_stprobe_samples refuses an empty list on purpose) and reads no
 * block hash. Its answer is judged by nodus_stprobe_answer_bit: ONLY code 9
 * ("nothing to answer for") to this request, in time, from the member's
 * registered key (the same key and rq match as every answer) gives bit 1;
 * code 0 never does. For a files question only code 0 with three valid
 * samples gives bit 1 and a code 9 gives bit 0 — a member that holds files
 * cannot buy a bit by claiming it holds none. The bit then goes through
 * report_bits like every other, so the closed-port rule (NODUS_STPAY_
 * REQUIRED, below) applies to it unchanged. Under the old rule (no row of
 * setting 28, a value outside [3, 72], generations up to 5) no presence
 * question is asked and no bit changes. No new message, field or code. The
 * kind is the reporter's own memory (a restart loses the epoch, as ever);
 * nothing here is a consensus input (DETERMINISM below).
 *
 * ── THE BIT: A POSITIVE BIT ONLY AFTER AN ACKNOWLEDGED DIAL (package 9) ──
 * Light storage plan docs/plans/approved/2026-12-23-light-storage-node.md
 * 5.8 "When it stops holding" (operator W17 "a) Port kapaliyken odeme almaz",
 * W20 "only a validator that really connected gives a positive bit").
 * NODUS_STPAY_REQUIRED (below) says which release this is. 0, the tree until the
 * payment release: everything here is collected, closed and logged, and the bit is
 * the probe's result alone. 1, the payment release: the bit
 * of member i in the report is 1 only if BOTH hold:
 *   · the probe was answered correctly (as before), and
 *   · a check in mode 1 dialed by THIS validator succeeded for the member in
 *     the same epoch: the dial began and its acknowledgement came while this
 *     validator's own committed height (nodus_witness_v2_tip_height, the one
 *     the reporter chooses its epoch by, nodus_stprobe_epoch_for_tip) was in
 *     H .. H + E - 1; the dial was to the member's CURRENT signed record.
 * Probe not OK: 0. Probe OK and one dial succeeded: 1 (earlier or later
 * failures do not matter). Probe OK and only failed dials (codes 1, 2), or
 * the validator could not dial (codes 3, 4, 5), or the member never asked, or
 * has no record (code 6): 0. A connection the member already holds with this
 * validator, whoever opened it, is no evidence: only the end of a dial that
 * the reach service reports (nodus_p2p_reach_check_t) is.
 * The evidence (nodus_stpay_*) is kept in memory per member, epoch, record
 * sequence number and result, like the probe results (a restart loses it; the
 * member reconnects, asks again and is dialed again). A dial that finishes
 * after the epoch ended counts for none. A new record of the member cancels
 * the evidence of the running epoch: the evidence is closed together with the
 * probe results when the epoch is closed (tip >= H + E), against the record
 * held at that moment, and a record that arrives after that cannot cancel it.
 * When the epoch is closed, one log line per member whose probe was OK and
 * whom this validator did not dial back gives the reason (and says whether its
 * bit is 0 for it, or 1 because the dial is only measured).
 * Nothing else of the report changes: the bytes (nodus_stprobe_report_call),
 * the signature, the window, the probe slots and the case of a validator
 * that was down. The chain takes the bits as it takes them today
 * (nodus_storage_member_verdict, nodus_witness_v2_storage.c; the settlement
 * counts the reporting power Y with the bit set): no consensus rule changes.
 *
 * ── THE SERVING SIDE (a storage member) ───────────────────────────────
 * Answers a REQUEST only after, in order: the per-requester gap
 * (NODUS_STPROBE_SERVE_GAP_MS), the request decode, the pure checks
 * (chain, addressed to this node, reporter == the authenticated sender,
 * epoch_start a boundary, deadline not passed by this node's wall clock),
 * storage_set(H) known here with the request's S(H), this node a member
 * with B > 0, and the requester seated in snapshot(H) — then the three
 * samples, each from its own block store (header(h+1) meta, the part and
 * its proof) while the store still has that block, else from its held
 * segment file (package B2b-2, nodus_seg_probe_sample — the same bytes) when
 * nodus_witness_sthold_held says 1 for its segment (a file of another chain is
 * "not held", a fault of that question is a FAULT).
 * Any refusal is answered with its code.
 *
 * ── DETERMINISM ───────────────────────────────────────────────────────
 * Nothing here writes state. Clocks (wall: the deadline; monotonic: the
 * waits, the rate limit, the tick gap), the nonce and the network decide
 * only the bits THIS node signs into its report — design rev 4 §7 D3.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_WITNESS_STORAGE_REPORTER_H
#define NODUS_WITNESS_STORAGE_REPORTER_H

#include "witness/nodus_witness.h"
#include "witness/nodus_witness_storage_probe.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** The reporter's tick gap (monotonic). Local policy. */
#define NODUS_STPROBE_TICK_MS          500
/** At most this many probes leave per tick (bounds one pass's work). */
#define NODUS_STPROBE_SENDS_PER_TICK   4u
/** Blocks between two submissions after a refused CheckTx. Local
 *  policy. */
#define NODUS_STPROBE_RESUBMIT_GAP     10u
/** The serving side's requester table (one slot per connectable peer). */
#define NODUS_STPROBE_SERVE_SLOTS      64u

/**
 * The serving side's whole decision for one decoded request from the
 * peer whose authenticated node key hashes to `sender_fp`: the checks in
 * the header's order (the rate limit is the caller's), then the answer
 * read from `store` (may be NULL); a sample the store does not hold is
 * read from the held segment file under the witness data path
 * (nodus_witness_sthold_dir; package B2b-2) when that file is of this chain
 * (nodus_witness_sthold_held == 1). `out` / `cap` receive the OK
 * answer (cap >= NODUS_STPROBE_MSG_MAX); a refusal sets no length. `E`
 * the epoch length.
 * Exported for the unit tests; the runtime calls it with the live store.
 * @return NODUS_STPROBE_OK (*len_out set) or the refusal code.
 */
nodus_stprobe_code_t nodus_witness_stprobe_serve(
        nodus_witness_t *w, nodus_cmt_store_t *store,
        const uint8_t sender_fp[64], const nodus_stprobe_req_t *req,
        uint64_t E, uint64_t now_wall_ms,
        uint8_t *out, size_t cap, size_t *len_out);

/** The eligible segments of `fp` at epoch H (nodus_witness_storage_eligible_
 *  segments), k ascending, in a list sized by the data: no cap, so no number of
 *  segments makes the probe fail (light storage plan D-4; operator 2026-10-21,
 *  K29 Q4 "Olmaz bu"). `*ks_out` is malloc'd by this call (NULL when the list
 *  is empty); free it with free().
 *  @return 0 / 1 no storage_set(H) / -1 fault. */
int nodus_witness_stprobe_eligible_alloc(nodus_witness_t *w, uint64_t H,
                                         const uint8_t fp[64],
                                         uint64_t **ks_out, size_t *n_out);

/** TEST SEAM: one sending pass of the reporter (the very function the tick
 *  runs, with a recorder in place of the p2p send) over `n` PENDING targets (n
 *  at most NODUS_STPROBE_SENDS_PER_TICK) whose first slots are `slots[]`, in
 *  epoch H at committed tip `tip`. `sent_out[i]` = 1 when target i left.
 *  @return how many left. */
size_t nodus_witness_stprobe_test_sending_pass(uint64_t H, const uint64_t *slots,
                                               size_t n, uint64_t tip,
                                               uint8_t *sent_out);

/** Is a STORAGE_REPORT for (epoch_start H, seat) committed
 *  (v2_storage_reports)? Read-only. Exported for dnac_node_duties.
 *  @return 1 committed / 0 not / -1 fault (or H above INT64_MAX). */
int nodus_witness_stprobe_report_committed(nodus_witness_t *w, uint64_t H,
                                           uint32_t seat);

/* ── the evidence of the payment condition (package 9; pure, no database,
 *    no clock, no p2p: the unit tests call it directly) ─────────────────── */

/** What this validator's mode-1 checks show about one member in one closed
 *  epoch. */
typedef enum {
    NODUS_STPAY_NONE = 0,          /* no dial result of this validator in the
                                      epoch: never asked, queue not reached,
                                      refused, no record (codes 3, 4, 6), or
                                      this validator restarted. Zero on
                                      purpose: an unset field is bit 0       */
    NODUS_STPAY_DIALED,            /* a dial succeeded in the epoch (code 0)   */
    NODUS_STPAY_FAILED,            /* only failed dials (codes 1, 2, 5)        */
    NODUS_STPAY_RECORD_CHANGED     /* the member has a newer record than the
                                      dial's: the evidence is cancelled      */
} nodus_stpay_state_t;

typedef struct nodus_stpay nodus_stpay_t;

/** What the evidence of one member in one epoch holds besides its state: for
 *  the log line that tells a node's owner why its bit is 0. */
typedef struct {
    uint8_t  code;                 /* NODUS_STPAY_FAILED: the last failed
                                      dial's code (1, 2 or 5), else 0        */
    uint64_t record_seq;           /* the record the dials were made to        */
    uint8_t  ip[16];               /* the address dialed (::ffff:a.b.c.d)      */
    uint16_t port;
} nodus_stpay_info_t;

/** An empty table (NULL on out of memory). */
nodus_stpay_t *nodus_stpay_new(void);
/** NULL-safe. */
void nodus_stpay_free(nodus_stpay_t *t);

/** Take the end of one dial of this validator for the member `peer_id` (the
 *  hex ID of its registered key). `heights_known` false, or a dial and an
 *  end in different epochs (or below the first epoch), count for no epoch:
 *  returns false and nothing is kept. Otherwise the result is kept for the
 *  epoch of the dial: a success stays (later failures do not undo it), a
 *  failure is remembered when there is none yet, a record number above the
 *  held one replaces the held evidence (the earlier dials were to an older
 *  address), a number below it is ignored. `ip` / `port` the address dialed
 *  (kept with the evidence). `E` the epoch length.
 *  @return true when it was kept for an epoch. */
bool nodus_stpay_note(nodus_stpay_t *t, const char *peer_id, uint8_t code,
                      bool heights_known, uint64_t dial_h, uint64_t end_h,
                      uint64_t record_seq, const uint8_t ip[16], uint16_t port,
                      uint64_t E);

/** The evidence about `peer_id` in the closed epoch `H`, against the record
 *  the member holds now (`have_seq` false: none could be read; evidence then
 *  stands, only a newer record cancels it). `info` (may be NULL) is filled
 *  from the evidence when there is any, else zeroed. */
nodus_stpay_state_t nodus_stpay_close(const nodus_stpay_t *t,
                                      const char *peer_id, uint64_t H,
                                      bool have_seq, uint64_t cur_seq,
                                      nodus_stpay_info_t *info);

/** Forget the evidence of every epoch below `H` (what is not closed against
 *  a report any more). */
void nodus_stpay_drop_below(nodus_stpay_t *t, uint64_t H);

/** The payment condition is a node release of its own, LATER than the rest of the
 *  light storage work (plan §11.2 items 1 and 4: release A measures, release B
 *  pays by it, after every validator has been seen to dial back every live
 *  storage node). 0 = release A: the evidence is collected, closed and logged,
 *  the report carries the probe's result alone. 1 = release B. The operator's
 *  word switches it; not a configuration key. Tests and the harness of release B
 *  build with -DNODUS_STPAY_REQUIRED=1. */
#ifndef NODUS_STPAY_REQUIRED
#define NODUS_STPAY_REQUIRED 0
#endif

/** The table of plan 5.8, one line each: the bit of a member whose probe was
 *  `probe_ok` and whose evidence is `s`. `required` (NODUS_STPAY_REQUIRED in the
 *  report): only a good probe and a successful dial give 1; not required: the
 *  probe alone decides, as before this work. */
bool nodus_stpay_bit(bool probe_ok, nodus_stpay_state_t s, bool required);

/** The reason for a bit 0 whose probe was OK (a fixed string, never NULL),
 *  for the log line of the closed epoch. */
const char *nodus_stpay_reason(nodus_stpay_state_t s, uint8_t last_code);

/** A dial of this validator for a member's mode-1 request ended (the reach
 *  service's `member_check` row, nodus_p2p_reach.h): the evidence. Arguments
 *  as `nodus_stpay_note`; `w` the witness whose reporter keeps it. */
void nodus_witness_stprobe_on_member_check(nodus_witness_t *w,
                                           const char *peer_id, uint8_t code,
                                           bool heights_known, uint64_t dial_h,
                                           uint64_t end_h, uint64_t record_seq,
                                           const uint8_t ip[16], uint16_t port);

/** TEST SEAM: what the reporter does with the evidence this witness holds
 *  (`on_member_check`) when it closes epoch `H`, over `n` hand-made members:
 *  the evidence is closed against `cur_seq[i]` (the record the member holds
 *  now; 0 = none held) by the function the tick runs (pay_close), and
 *  `bits_out[i]` is made from `probe_ok[i]` by the function report_submit
 *  signs from (report_bits), with `required` in place of the build's
 *  NODUS_STPAY_REQUIRED. `peer_ids[i]` the member's hex ID. The reasons of
 *  the log lines are logged as at a real close. @return n, 0 on a fault. */
size_t nodus_witness_stprobe_test_bits(nodus_witness_t *w, uint64_t H, size_t n,
                                       const char *const *peer_ids,
                                       const bool *probe_ok,
                                       const uint64_t *cur_seq, bool required,
                                       bool *bits_out);

/** TEST SEAM (storage-offline rule, "THE PRESENCE QUESTION"): ONE answer
 *  through the reporter's own entry. A target of `kind` (fingerprint
 *  `target_fp`, request id `rq`) is put in the state "request sent" in the
 *  probing epoch `H` with an answer deadline `budget_ms` from now (negative:
 *  already late); `answer` (`answer_len` bytes, a 0x72 ANSWER message) is
 *  handed to nodus_witness_stprobe_on_msg as sent by the node whose
 *  authenticated key hashes to `sender_fp` — the very path a live answer
 *  takes (the key and rq match, the deadline, nodus_stprobe_answer_bit by
 *  kind); a target still waiting afterwards is NOT OK. The dial evidence the
 *  witness holds (nodus_witness_stprobe_on_member_check) is closed against
 *  `cur_seq` (the record the member holds now; 0 = none) by the function the
 *  tick runs, and `*bit_out` is the bit report_bits makes with `required` in
 *  place of NODUS_STPAY_REQUIRED. Replaces the witness's probing epoch; call
 *  nodus_witness_stprobe_free when done. @return nodus_witness_stprobe_on_msg's
 *  return (0 handled / -1 the answer does not decode), -1 on a seam fault. */
int nodus_witness_stprobe_test_judge(nodus_witness_t *w, uint64_t H,
                                     nodus_stprobe_kind_t kind,
                                     const uint8_t target_fp[64],
                                     const uint8_t sender_fp[64],
                                     const uint8_t rq[64],
                                     const uint8_t *answer, size_t answer_len,
                                     int64_t budget_ms, uint64_t cur_seq,
                                     bool required, bool *bit_out);

/** One pass of the reporter (header "THE REPORTER"); a no-op until the
 *  node runs a live, caught-up version-3 lane. Called by the witness tick. */
void nodus_witness_stprobe_tick(nodus_witness_t *w);

/**
 * A channel 0x72 message from the connected peer `peer_id`, whose
 * AUTHENTICATED node key hashes to `sender_fp` (64 bytes). A REQUEST is
 * served (header "THE SERVING SIDE"); an ANSWER is taken only by this
 * node's own outstanding probe with the same `rq` from that same
 * identity, every other answer is dropped (DEBUG — a late honest answer
 * looks the same).
 * @return 0 handled or dropped; -1 the message does not decode (the
 *         caller stops the peer, as for 0x70 / 0x71).
 */
int nodus_witness_stprobe_on_msg(nodus_witness_t *w, const char *peer_id,
                                 const uint8_t sender_fp[64],
                                 const uint8_t *msg, size_t len);

/** Free the runtime state (the witness close, before the p2p host goes).
 *  NULL-safe; idempotent. */
void nodus_witness_stprobe_free(nodus_witness_t *w);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_WITNESS_STORAGE_REPORTER_H */
