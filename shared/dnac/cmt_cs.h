/**
 * @file shared/dnac/cmt_cs.h
 * @brief cometbft @v0.38.26 `consensus/state.go` ported to C — the
 *        consensus state machine itself.
 *
 * ═══ STATUS: LIVE ═══════════════════════════════════════════════════════
 * Wave R2-C of the cometbft → C consensus port. THE consensus state
 * machine of every version-3 node: constructed by `nodus_cmt_node_init`
 * (nodus/src/witness/nodus_witness_cmt_node.c:2226 `cmt_cs_init`) since
 * THE LIVE FLIP (4a43e3a96, v0.19.61).
 * ════════════════════════════════════════════════════════════════════════
 *
 * The receiver in `consensus/state.go` is `cs`, so every function here is
 * `cmt_cs_*`: `(cs *State) enterPrecommit` → `cmt_cs_enter_precommit`.
 * `cmt_state_*` is `state/state.go`, whose receiver is `state`, and is a
 * different module (cmt_state.h).
 *
 * ── ONE THREAD, ONE ROTATING POLL ──────────────────────────────────────
 * The reference is `receiveRoutine` (:784-872), a goroutine selecting over
 * five channels. Go's `select` picks one of the READY cases UNIFORMLY AT
 * RANDOM — the language specification's "Select statements" clause; STATED
 * LIMIT: the Go specification is NOT in the pinned tarball, so that rule
 * is cited from it as the dispatch record atlas-dec-efa4d29c… quotes it,
 * not read from a pinned file — so a source that is ready on every
 * iteration can never starve another. This
 * port has no scheduler to draw from: `cmt_cs_step` polls the four event
 * sources in the reference's listed order but from a ROTATING start,
 * which is the behavioural determinization the umbrella record names
 * (rev 5, atlas-dec-d5e766de…; the rule itself is atlas-dec-efa4d29c…
 * rev 2):
 *
 *   0. txs available      (:827-828)
 *   1. the peer queue     (:830-836)
 *   2. the internal queue (:838-856)
 *   3. the timer tock     (:858-865)
 *   ·  quit               (:867-869) — LAST, and only when none of the
 *                                     four is ready; it does not rotate.
 *
 * The walk begins at `poll_start`, wraps, and handles the FIRST source
 * that is ready; after serving source i the next call begins at i+1 (mod
 * 4) — the source just served goes to the back. A call that serves
 * nothing leaves the start where it was. THE PROPERTY: a source that is
 * ready on every call is served at least once in any four consecutive
 * working calls, because every call that serves some OTHER source moves
 * the start strictly closer to it, and the start is never more than three
 * away. That is the deterministic form of the fairness Go's random
 * select gives probabilistically; it adds no priority the reference does
 * not have.
 *
 * WHY (deviation register row R2C-12): through wave R2 the poll began at
 * source 0 on every call. A peer that kept the peer queue non-empty then
 * starved this node's OWN internal queue — its proposal, its block parts
 * and its votes (:1239, :1243, :2465) — and its timeouts, indefinitely.
 * The reference's random select starves nothing; the fixed order did.
 *
 * `cmt_cs_step` handles AT MOST ONE of them per call, because one
 * iteration of the reference's `for` handles exactly one case; draining a
 * queue inside a single call would change how queue work interleaves with
 * the timer.
 *
 * ⚠ NO RECURSION INTO `handle_msg`. This node's own proposal, block parts
 * and votes go onto the internal queue (:1239, :1243, :2465) and are
 * handled on a LATER `cmt_cs_step`, after the WriteSync at :839. Calling
 * `cmt_cs_handle_msg` from inside an `enter_*` function is exactly the
 * re-entrancy the queue exists to prevent, and this module never does it.
 *
 * ── THE INTERNAL QUEUE OVERFLOWS INTO A FAULT, DELIBERATELY ────────────
 * `sendInternalMessage` (:568-579) pushes, and on a full channel spawns a
 * goroutine to push later. The reference's own comment at :572-575 says
 * what that costs: "using the go-routine means our votes can be processed
 * out of order". Out of order is not available to a chain that must not
 * fork, so an overflow here is CMT_FAULT — the node stops rather than
 * reorder its own messages. Recorded as a deviation.
 *
 * ── THE PEER QUEUE REFUSES WHERE GO BLOCKS ─────────────────────────────
 * `AddVote`/`SetProposal`/`AddProposalBlockPart` (:477-510) send on an
 * unbuffered-once-full channel, so the REACTOR GOROUTINE BLOCKS. A single
 * event loop has nobody to block, so `cmt_cs_enqueue_peer_msg` returns
 * CMT_REJECT when the queue is full and the host applies backpressure to
 * that peer. REJECT rather than FAULT because a peer must never be able to
 * stop this node. QUESTION for the operator: the reference's blocking is a
 * third behaviour, and neither C answer reproduces it.
 *
 * ── WHAT IS HOST ───────────────────────────────────────────────────────
 * Everything `state.go` reaches outside its own package is a function
 * pointer in `cmt_cs_host_t`, each row carrying the Go call site. Three
 * rows are NOT in the wave's dispatch table and are named here as
 * additions, with the reason:
 *   · `decode_block` — :2000-2014 is `io.ReadAll` + `proto.Unmarshal` +
 *     `types.BlockFromProto`. cmt_pb.h:1043 states there is deliberately
 *     no `cmt_pb_block_unmarshal` in this tree, so the wire decoder does
 *     not exist to be called; the host supplies it and owns the storage
 *     the decoded block points into.
 *   · `wal_search_end_height` — replay.go:106 and :129.
 *   · `wal_read_next` — replay.go:147.
 *   The dispatch's table covers only the WAL WRITE side; `catchupReplay`
 *   cannot be ported without the read side.
 *   · `wal_repair` — state.go:352-385, added later with the file WAL
 *     (decision 2026-09-26-cmt-wal-file-group.md item 4b).
 *
 * NOT host and NOT ported, deliberately: `eventBus.PublishEvent*` and
 * every `metrics.*` call. They are neither PORT nor HOST rows of the port
 * map, and no consensus decision reads them. `evsw.FireEvent` WAS in that
 * list through R2; wave R3-A ported its five sites as the three callbacks
 * of `cmt_cs_listener_t` below, because the reactor's broadcasts are what
 * those events drive (reactor.go:420-442).
 *
 * ── OWNERSHIP, AND THE THREE WAYS IT CAN GO WRONG ──────────────────────
 *
 * (1) BLOCK AND PART-SET SLOTS. Go aliases three block pointers freely —
 *     `LockedBlock = ProposalBlock` (:1526-1527), `ProposalBlock =
 *     LockedBlock` (:1626-1627), `ValidBlock = ProposalBlock` (:2041-2042,
 *     :2278-2279) — and the GC keeps whatever is still named. Here the
 *     storage is the HOST's `cmt_cs_slots_t`: THREE block slots and THREE
 *     part-set slots, because at most three names exist (proposal, locked,
 *     valid) and therefore at most three distinct objects are alive.
 *     THE RULE: a slot may be rewritten only while NO name points at it.
 *     `cs` enforces it by clearing the name first and then taking a slot
 *     no name refers to; if none is free that is CMT_FAULT, because the
 *     derivation above says it cannot happen.
 *     Blocks and part sets are allocated INDEPENDENTLY: :2291-2293
 *     replaces `ProposalBlockParts` while `ValidBlockParts` still aliases
 *     the old one and `ProposalBlock` is untouched.
 *
 * (2) THE VOTE EXTENSION ARENA. `cmt_vote_copy` copies a vote's extension
 *     DESCRIPTOR and SHARES its bytes (cmt_vote.h:241, wave R2-A register
 *     row R2A-3). Every vote this module hands to `cmt_hvs_add_vote` or
 *     `cmt_vote_set_add_vote` therefore leaves a pointer inside the vote
 *     set. THE HOST SUPPLIES `ext_arena` — now TWO arenas, `ext_arena[2]`,
 *     alternating by HEIGHT PARITY (PACKAGE W4-X, register R3-W3-C2e-4,
 *     closing the reset gap C2e opened). The host writes extension bytes
 *     into arena[vote's height & 1] from `extend_vote` (:2393,
 *     `nodus_cmt_host_extend_vote`, nodus_witness_cmt_host.c) for this
 *     node's OWN votes; `cmt_cs_try_add_vote` copies a PEER's vote's
 *     extension into arena[vote's height & 1] too (register R3-A-5),
 *     before the vote reaches either vote set, because the vote it is
 *     handed may point into a dequeued queue element or the WAL replay's
 *     reused scratch, neither of which outlives the call (see that
 *     function's own comment). BOTH writers pick by the VOTE's OWN
 *     height, never `cs->rs.height`: `cmt_cs_try_add_vote` copies before
 *     `cs_add_vote` branches on height (:2132's LastCommit path, a
 *     height-H vote arriving while the machine is at H+1), so picking by
 *     `cs->rs.height` there would put an H-vote's bytes in the arena that
 *     H+2's entry resets — freeing them while H's LastCommit still needs
 *     them.
 *
 *     RESET POLICY. `ext_arena` (either half) is a bump allocator
 *     (cmt_pb_arena_t: buf/cap/used, reset by zeroing `used` — no
 *     `cmt_pb_arena_reset` function exists in this tree; every arena here
 *     and in its host is reset by direct assignment). arena[p] holds
 *     every height whose `height & 1 == p`. At any moment the bytes live
 *     in the CURRENT height's arena AND the PREVIOUS height's — kept
 *     alive one extra height because `create_proposal_block` for height
 *     H+1 reads height H's LastCommit (`last_ext_commit`,
 *     `cs_create_proposal_block`, :1274-1308) — and since H and H+1
 *     always differ in parity, those two heights are ALWAYS in different
 *     arenas. `cmt_cs_update_to_state` (state.go:647-774's port) resets
 *     `ext_arena[N & 1]` immediately after moving the machine to height
 *     N: that arena last held N-2's bytes, which are referenced by
 *     nothing at that point (`cs_release_last_commit` already freed the
 *     vote set `prev_votes` pointed at, one call earlier, before
 *     `prev_votes` was reassigned to N-1's set — cmt_cs.c's own comment
 *     at the reset site); N-1's bytes (prev_votes / the LastCommit N+1's
 *     proposal will embed) live in the OTHER arena and are untouched.
 *     OVERFLOW has two classes (ORCHESTRATOR correction W4-X ORC-2, the
 *     independent verifier's finding A): a QUEUED vote whose extension
 *     does not fit its height's arena is a logged CMT_REJECT at
 *     `cmt_cs_try_add_vote`'s copy site — the vote is refused, the
 *     event loop goes on — because that check runs on a PEER's bytes
 *     before any signature is verified and before the extensions-
 *     disabled refusal, and the reference has no such bound at all
 *     (`Vote.ValidateBasic`, types/vote.go:322-354, never bounds
 *     `len(Extension)`), so the umbrella's rule (rev 4) puts it in the
 *     REJECT class; the node's OWN extension not fitting at
 *     `nodus_cmt_host_extend_vote` stays CMT_FAULT (node-local). NOT
 *     inert today: `VoteExtensionsEnableHeight` is unset on this chain,
 *     so every non-empty extension is refused anyway (:2211-2219) — but
 *     that refusal comes AFTER the copy, so a peer could still reach the
 *     capacity check with a 65 KiB extension, and before ORC-2 that
 *     stopped the node. Sizing the arena for a whole committee's honest
 *     extended precommits is the obligation of the season that sets
 *     VoteExtensionsEnableHeight (an honest overflow is refused the same
 *     way: liveness, never a wrong vote). The parity must be correct
 *     before then, since a wrong parity is silent-looking memory
 *     corruption, not a refusal.
 *
 *     DEVIATION FROM THE REFERENCE (register `tasks/r3-w4/
 *     register-x-writer.md`): this two-arena scheme is a HOST-side memory
 *     policy the reference does not have at all. Go's `ExtendedCommit`
 *     and `Vote.Extension` are garbage-collected byte slices
 *     (state.go:1274-1308, :610-624's `votesFromExtendedCommit`); the
 *     collector frees an old commit's extension bytes whenever nothing
 *     references them, with no arena, no parity and no reset call
 *     anywhere in the reference to port. The parity scheme exists only
 *     because this port trades the collector for one bump allocator per
 *     height-class, and is this package's own invention, not a line of
 *     Go translated.
 *
 * (3) `LastCommit` HAS THREE POSSIBLE OWNERS. :701 points it INTO the
 *     current height vote set, which :743-746 then replaces; Go's GC keeps
 *     the old set alive, `cmt_hvs_free` would not. So `cs` keeps
 *     `prev_votes` — the height vote set the current `last_commit` points
 *     into — and frees it one height later. `last_commit_owner` says which
 *     of the three cases holds: nothing (:692), the previous height vote
 *     set (:701), or a standalone set this module allocated
 *     (`reconstructSeenCommit` :590, `reconstructLastCommit` :607).
 *
 * ── DETERMINISM ────────────────────────────────────────────────────────
 * No randomness anywhere. No unordered iteration: every collection this
 * module walks is an array in validator-index order or a queue in arrival
 * order. THE CLOCK IS READ THROUGH `host.now` AND NOWHERE ELSE, at exactly
 * SIX sites, each of which the reference has:
 *   state.go:558, :728, :1028, :1609, :2410 — the five `cmttime.Now()`
 *   calls in the ported bodies; and
 *   types/proposal.go:44, reached from state.go:1233 — `NewProposal`
 *   stamps the proposal. The reference reads the clock INSIDE
 *   NewProposal; this tree's `cmt_new_proposal` takes the instant as an
 *   argument (cmt_proposal.h:98-101) so that every clock read sits at a
 *   call site, which is why the read appears here rather than there. It
 *   is the same instant the reference stamps, and it is a site the
 *   dispatch's own five-item list did not enumerate.
 * (:1059 is a log line the port does not carry; wal.go:189's record stamp
 * is the HOST's, taken from the same callback.)
 * `host.now` is the WALL clock (canonical UTC, `cmttime.Now()`), and it is
 * the only clock this module reads. The TIMER is the host's and is NOT
 * armed on this clock: `timer_arm` receives a DURATION — some computed
 * here from two wall instants (cometbft@v0.38.26 state.go:558
 * `StartTime.Sub(cmttime.Now())`, :1028 the remaining commit wait — the
 * port's body cites the same line), exactly as the
 * reference hands such a
 * duration to a Go runtime timer (ticker.go:126) — and the host arms its
 * deadline on CLOCK_MONOTONIC (decision docs/plans/decisions/
 * 2026-09-30-monotonic-waits.md; nodus_witness_cmt_host.c
 * `host_timer_arm`). A wall-clock step therefore moves no pending
 * timeout; it only changes the durations computed from wall instants
 * after it, as in the reference.
 * Two nodes with different timeouts still decide the same blocks: the
 * durations here are a LOCAL scheduling policy, not consensus state.
 *
 * ── THE ValidateBasic GATE: THE REACTOR'S, AND THE REPLAY'S ────────────
 * In the reference a peer's message becomes a `msgInfo` only after
 * `MsgFromProto` has run `pb.ValidateBasic()` (msgs.go:232-234), which is
 * where a vote with a non-positive height (types/vote.go:287-289), an
 * invalid type or an out-of-range index is refused. `cmt_msg_from_proto`
 * STOPS BEFORE THAT CALL (cmt_msgs.h); the gate is
 * `cmt_msg_validate_basic` (cmt_msgs.h — it lives BESIDE the conversion,
 * not in the reactor, precisely so this module can reach it without
 * including cmt_conr.h). TWO callers run it, and both must:
 *   · R3-A's `cmt_conr_receive`, right after the decode and before
 *     anything reaches this module (register R3-A-6);
 *   · `cmt_cs_read_replay_message` BELOW, on every WAL MsgInfo record —
 *     the reference reaches the same line through wal.go:410 from
 *     replay.go:147, and a failure there is a DataCorruptionError. The
 *     nodus host's decoder now runs the gate itself, inside its `Decode`
 *     (nodus_witness_cmt_wal.c), so such a record reaches this module
 *     as `wal_read_next`'s CMT_REJECT and is repaired (state.go:338-386,
 *     decision 2026-09-26-cmt-wal-file-group.md item 4b). The gate here
 *     stays, and answers CMT_FAULT: it is reached only through a host
 *     whose decoder skipped the check, which is that host's defect, not
 *     a record to repair. Register R3-AUD-5.
 * Through R2 nothing ran it and every message field was a raw peer
 * number; two guards added then are KEPT (a test or a future caller may
 * feed this module directly): the `vote.Height+1` of :2132 is formed as
 * `cs.Height - 1` so a height of INT64_MAX cannot overflow, and a peer id
 * that is neither empty nor 32 bytes is refused at the message boundary.
 * Anything else assumed about a peer's numbers is stated at its site.
 *
 * ── THE PANIC RULE ─────────────────────────────────────────────────────
 * Umbrella revision 4 (atlas-dec-d5e766defde138eb6dd02e5b81e735a8 — see
 * the note below): a Go `panic` a PEER'S INPUT can reach becomes
 * CMT_REJECT; one that guards a NODE-LOCAL invariant becomes CMT_FAULT and
 * the node stops. Every ported panic site says which class it is and why,
 * in a comment at the site. Return contract: CMT_OK 0, CMT_REJECT −1,
 * CMT_FAULT −2 (cmt_tmhash.h:109-111).
 *
 * Revision 4 was APPROVED by the operator on 2026-09-10, after this wave
 * was written against it; waves R2-A and R2-B shipped under the same
 * rule. Revision 5 (2026-09-14) carries it unchanged and amends only the
 * event-loop sentence — see "ONE THREAD, ONE ROTATING POLL" above.
 *
 * ── FAIL POINTS ────────────────────────────────────────────────────────
 * The six `fail.Fail()` calls at :852, :1722, :1739, :1762, :1782 and
 * :1790 are `CMT_FAIL_POINT()`, compiled only under QGP_FAULT_INJECT
 * (nodus/CMakeLists.txt refuses that option in a Release build — the
 * `option(QGP_FAULT_INJECT …)` block, which moves as the file grows, so
 * it is named rather than pinned to a line).
 * Semantics are libs/fail/fail.go:9-47 exactly: the environment variable
 * `FAIL_TEST_INDEX` — the reference's own name — a process-global call
 * counter, and on a match the line `*** fail-test N ***` followed by
 * `exit(1)`.
 *
 * ── taşınmadı (not ported), with the reason ────────────────────────────
 * The full Go → C closure table is in this wave's report; the entries a
 * reader of this header needs are:
 *   · `recordMetrics` (:1807-1894), `emitPrecommitTimeoutMetrics`
 *     (:2512-2540), `calculatePrecommitMessageDelayMetrics` (:2542-2563),
 *     `calculatePrevoteMessageDelayMetrics` (:2565-2589) — metrics only.
 *     `recordMetrics` contains ONE non-metric check, the panic at
 *     :1826-1829 (commit size against validator-set length). It is NOT
 *     ported, and NOTHING IS LOST BY THAT: the same property is enforced
 *     one call earlier, by `ValidateBlock` → `VerifyCommit`, which refuses
 *     a commit whose signature count differs from the validator set's size
 *     (types/validation.go:422-424, ported at cmt_validation.c:112-114).
 *     `finalizeCommit` runs that check at :1708 before it would ever reach
 *     :1827. Raised as a question by this wave and answered by the
 *     ORCHESTRATOR at O6 by opening both sites.
 *   · `String` (:234-237), `GetRoundStateJSON` (:263-267),
 *     `GetRoundStateSimpleJSON` (:270-274) — display and RPC.
 *   · `SetLogger` (:211-214), `SetEventBus` (:217-220), `StateMetrics`
 *     (:223-225), `OfflineStateSyncHeight` (:229-231) — logger, event bus
 *     and metrics wiring, none of which this port carries;
 *     `offline_state_sync_height` itself IS carried, because :194 branches
 *     on it.
 *   · `SetTimeoutTicker` (:298-302) — the reference swaps the ticker
 *     through an interface for its tests; the ticker is a value here
 *     (cmt_ticker.h) and there is nothing to swap.
 *   · `OpenWAL` (:452-467), `loadWalFile` (:420-429) and `repairWalFile`
 *     (:2614-2646) — the WAL file itself is the host's
 *     (nodus_witness_cmt_wal.h); they are the host row `wal_repair`.
 *     The retry LOOP inside OnStart (:338-386) IS ported, in
 *     `cmt_cs_start` (decision 2026-09-26-cmt-wal-file-group.md 4b).
 *   · `startRoutines` (:409-417), `Wait` (:446-448), the `recover()`
 *     handler and `onExit` (:785-812) — goroutine lifecycle.
 *   · `(ti *timeoutInfo) String()` (:61-63) — a two-line Sprintf for a log
 *     line. It falls in a gap between modules: cmt_msgs.h:66 scopes itself
 *     to ":45-59, msgInfo and timeoutInfo", one line short of it. Named
 *     here so the closure table has no silent hole (verifier C, claim 1).
 *   · `type StateOption` (:151) — the option type itself. Its two setters
 *     are named above; the only one whose value the port carries is
 *     `offline_state_sync_height`, which is a parameter of cmt_cs_init.
 *
 * Reference @v0.38.26 (SHA-256 verified before use):
 *   consensus/state.go               2646 lines
 *     ac2f65f60cdcfe971aba9c34322b03c031460382ec361e8d18023876d1a3e772
 *   consensus/replay.go               565 lines
 *     5609c4d4174a536389cb2814bac09557a66e3299292141b54c635e31425284fe
 *     (only :39-167, readReplayMessage and catchupReplay)
 *   consensus/ticker.go               143 lines
 *     f08d7195f0a6ba820243d0e6aed9499f1cc334984a665d5d0bd6da394de1b26c
 *   consensus/wal.go                  434 lines
 *     f6bd6d512bbda08f31231d535b97df3c9c6feb3ddaf01a2054e2f0cf994f2a2d
 *   consensus/types/round_state.go    224 lines
 *     44404a9f7c8125449edc3756c50c5f7575a9de45db6fb2b568ead80ac3e8c354
 *   consensus/types/height_vote_set.go 286 lines
 *     d6793961c6f113acad7fa153cf2d912224191350f547860812d623e9ca13964c
 *   types/vote_set.go                 724 lines
 *     548a256c311755a4a2d83696c90030f144952c64c0e3a459ac86baf844c56880
 *   types/block.go                   1561 lines
 *     33ba0d2c8040449e96dca739708106e6044101af3ad6ba33945ea1949c0e0889
 *   types/vote.go                     458 lines
 *     ef9fc496c0dbebecb810b0c1a117fa7651e6602bb348cde3a2dfe56e1af183f3
 *   types/proposal.go                 177 lines
 *     8c6e73fa3e5b00824a6b311b05d997c4d0e8039ec34d114421faa6c8418a85eb
 *   types/validator_set.go           1113 lines
 *     c2b47e6097647281c4fe2b33687116559608fb26ff1f65bfde6d7076af59735e
 *   config/config.go                 1304 lines
 *     761c747fa0c41cbfd48aa840adad77d3559a64a6a4197b000f2cecb0be70d4f2
 *   state/execution.go                820 lines
 *     a928de838673694e1114199d8a51b47259d8f98cb7a88fdd25fdba75f941ab69
 *   state/state.go                    361 lines
 *     38e6ca9be265c9e55bfffcaf40e04cd1368e00563af7dc2c321e95613ae6940f
 *   libs/fail/fail.go                  47 lines
 *     c47b87d25a4232d825f4283d7bfe0dc2a81aaceb977e4ab8ea4dda42ac8a32a9
 *
 * Governing records, all APPROVED: umbrella rev 5
 * (atlas-dec-d5e766defde138eb6dd02e5b81e735a8), the event-loop rotation
 * rev 2 (atlas-dec-efa4d29c345f9e9cd7e2baa797b1ed2a), K-1 rev 2
 * (atlas-dec-3ba8153088b0d60c63083028023b61be), INVARIANT explicit bounds
 * (atlas-dec-7495d3372e004b24b4f6cc7bff5caf07), D-4 rev 2
 * (atlas-dec-d5ddcba654eb48d861c03a0ecd170718), D-15 rev 5
 * (atlas-dec-c0bfc5344204b9282ceaaa5e06042350), clock POLICY
 * (atlas-dec-4ac0423068085c100fdfa3e264ca16bc), pin record rev 7
 * (atlas-dec-483ec17cbb352ef0ec2267ccd953339c).
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef SHARED_DNAC_CMT_CS_H
#define SHARED_DNAC_CMT_CS_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#include "cmt_tmhash.h"        /* CMT_OK / CMT_REJECT / CMT_FAULT         */
#include "cmt_time.h"          /* cmt_time_t, cmt_now_fn                  */
#include "cmt_config.h"        /* cmt_config_t                            */
#include "cmt_state.h"         /* cmt_state_t, cmt_state_storage_t        */
#include "cmt_block.h"         /* cmt_block_t, cmt_commit_t, block id     */
#include "cmt_part_set.h"      /* cmt_part_set_t, cmt_part_t              */
#include "cmt_proposal.h"      /* cmt_proposal_t                          */
#include "cmt_vote.h"          /* cmt_vote_t, cmt_sign_vote_fn            */
#include "cmt_vote_set.h"      /* cmt_vote_set_t, cmt_peer_id_t           */
#include "cmt_hvs.h"           /* cmt_hvs_t                               */
#include "cmt_round_state.h"   /* cmt_round_state_t, the eight steps      */
#include "cmt_msgs.h"          /* cmt_msg_t, cmt_msg_info_t, timeout info */
#include "cmt_wal.h"           /* cmt_wal_message_t, timed WAL message    */
#include "cmt_ticker.h"        /* cmt_ticker_t                            */
#include "cmt_validator_set.h" /* cmt_validator_set_t, cmt_validator_t    */

#ifdef __cplusplus
extern "C" {
#endif

/* ══ constants ════════════════════════════════════════════════════════ */

/** cometbft@v0.38.26 consensus/state.go:45 — `var msgQueueSize = 1000`.
 *  The capacity of BOTH queues (:168, :169). */
#define CMT_CS_MSG_QUEUE_SIZE 1000

/** cometbft@v0.38.26 consensus/ticker.go:11 — `tickTockBufferSize = 10`,
 *  the depth of the `tockChan` the ticker delivers expiries on (:48).
 *  The reference's timer goroutine sends each expiry from a goroutine of
 *  its own (:137) so the routine never blocks, which means up to ten
 *  undelivered tocks can be in flight; the stale ones are dropped by
 *  handleTimeout's height/round/step test (state.go:965). An ELEVENTH is
 *  CMT_FAULT here — the internal-queue rule, since the reference's
 *  eleventh send would block a goroutine rather than be lost. */
#define CMT_CS_TOCK_QUEUE_SIZE 10

/** Go's `time.Millisecond` in nanoseconds — the `timeIota` of :2413 and
 *  the "+1ms" of :1027. cmt_config.h defines the same value as
 *  CMT_MILLISECOND; this name is the reference's, at the two sites that
 *  use it as a time increment rather than as a timeout unit. */
#define CMT_CS_TIME_IOTA_NS ((int64_t)1000000)

/** How many block slots and part-set slots the host must supply. THREE,
 *  because `ProposalBlock`, `LockedBlock` and `ValidBlock` are the only
 *  names and Go keeps exactly what is named. See "OWNERSHIP" (1). */
#define CMT_CS_BLOCK_SLOTS 3

/* ══ the fail point (libs/fail/fail.go:9-47) ══════════════════════════ */

#ifdef QGP_FAULT_INJECT
/**
 * cometbft@v0.38.26 libs/fail/fail.go:28-39 — `fail.Fail()`.
 *
 * Reads `FAIL_TEST_INDEX` (:10, the reference's own variable name). Unset
 * or unparseable is −1 (:12-14, :17-20) and the call does nothing —
 * INCLUDING not advancing the counter, because :30-32 returns before the
 * increment at :38. On a match it prints `*** fail-test N ***` (:42) and
 * exits with status 1 (:43).
 */
void cmt_cs_fail_point(void);
#define CMT_FAIL_POINT() cmt_cs_fail_point()
#else
/** QGP_FAULT_INJECT is off: the six fail points compile to nothing. */
#define CMT_FAIL_POINT() ((void)0)
#endif

/* ══ the host ═════════════════════════════════════════════════════════ */

/**
 * Everything `consensus/state.go` reaches outside its own package, as one
 * table the caller supplies. Every row carries the Go call site.
 *
 * ⚠ EVERY POINTER IS REQUIRED — all 27 — and `cmt_cs_init` REFUSES a
 * table with any of them NULL (CMT_FAULT), rather than letting the site
 * that calls it segfault mid-round; the sites themselves do not test.
 * The 27: create_proposal_block, process_proposal, validate_block,
 * apply_verified_block, extend_vote, verify_vote_extension, bs_height,
 * bs_load_block_commit, bs_load_block_extended_commit,
 * bs_load_block_meta, bs_load_seen_commit, bs_save_block,
 * bs_save_block_with_extended_commit, report_conflicting_votes,
 * sign_vote, sign_proposal, get_pub_key, wal_write, wal_write_sync,
 * wal_flush_and_sync, wal_search_end_height, wal_read_next, wal_repair,
 * decode_block, now, timer_arm, timer_disarm. The reference's only DEFAULTED row is
 * `wal`, and its default is `nilWAL{}` (state.go:174) — a no-op
 * implementation (wal.go:426-434), NOT a nil pointer — so a host that
 * wants the WAL to do nothing supplies rows that do nothing, exactly as
 * the reference does. Deviation register R3-AUD-7.
 *
 * A node that is not a validator supplies the three privValidator rows
 * anyway and calls `cmt_cs_set_priv_validator(cs, false)` — that is the
 * reference's `cs.privValidator == nil` (:1165, :1275, :2438), a state of
 * the STATE machine rather than of the table.
 *
 * ⚠ A callback MUST NOT re-enter `cs`. The reference's callees are in
 * other packages and cannot; a C host that called back into
 * `cmt_cs_handle_msg` would break the no-recursion rule above.
 */
typedef struct {
    /* ── sm.BlockExecutor (state/execution.go) ─────────────────────── */

    /** state.go:1303 — `blockExec.CreateProposalBlock(ctx, height, state,
     *  lastExtCommit, proposerAddr)`. Writes into the block slot `out`,
     *  which `cs` has already taken and which no name points at yet; the
     *  host owns whatever storage the block's `data.txs`, evidence and
     *  `last_commit` point into and must keep it alive as long as the
     *  slot is named.
     *  @return CMT_OK; anything else is the reference's error at :1304,
     *          which :1305 turns into a panic — see the site. */
    int (*create_proposal_block)(void *ctx, int64_t height,
                                 const cmt_state_t *state,
                                 const cmt_extended_commit_t *last_ext_commit,
                                 const uint8_t *proposer_addr,
                                 size_t proposer_addr_len,
                                 cmt_block_t *out);

    /** state.go:1377 — `blockExec.ProcessProposal(block, state)`.
     *  @param out_accept the reference's `isAppValid`.
     *  @return CMT_OK; anything else is the error :1378-1382 panics on. */
    int (*process_proposal)(void *ctx, cmt_block_t *block,
                            const cmt_state_t *state, bool *out_accept);

    /** state.go:1358, :1521, :1708 — `blockExec.ValidateBlock(state,
     *  block)`. CMT_OK accepts; any other value is the reference's error.
     *  The three call sites treat that error very differently — see each
     *  one. */
    int (*validate_block)(void *ctx, const cmt_state_t *state,
                          cmt_block_t *block);

    /** state.go:1770 — `blockExec.ApplyVerifiedBlock(stateCopy, blockID,
     *  block)`. `in_out_state` arrives as the reference's `stateCopy`
     *  (:1765) and the host OVERWRITES it with the state the reference
     *  returns at :1770.
     *  @return CMT_OK; anything else is the error :1778-1780 panics on. */
    int (*apply_verified_block)(void *ctx, const cmt_block_id_t *block_id,
                                cmt_block_t *block,
                                cmt_state_t *in_out_state);

    /** state.go:2393 — `blockExec.ExtendVote(ctx, vote, block, state)`.
     *  The bytes MUST live in the per-height extension arena (see
     *  "OWNERSHIP" (2)); `cmt_vote_copy` shares them into every vote set
     *  the vote is added to.
     *  @param out_ext receives the descriptor. */
    int (*extend_vote)(void *ctx, const cmt_vote_t *vote, cmt_block_t *block,
                       const cmt_state_t *state, cmt_pb_bytes_t *out_ext);

    /** state.go:2205 — `blockExec.VerifyVoteExtension(ctx, vote)`.
     *  CMT_OK accepts; anything else is the error :2207-2209 returns. */
    int (*verify_vote_extension)(void *ctx, const cmt_vote_t *vote);

    /* ── sm.BlockStore (state/services.go) ─────────────────────────── */

    /** state.go:309, :1725 — `blockStore.Height()`. */
    int (*bs_height)(void *ctx, int64_t *out);

    /** state.go:313, :629 — `blockStore.LoadBlockCommit(height)`.
     *  @param out_found false is the reference's nil.
     *  @param out the host fills it, including pointing `signatures` at
     *         storage the host owns; that storage must stay valid until
     *         the next call of this same row. */
    int (*bs_load_block_commit)(void *ctx, int64_t height,
                                cmt_commit_t *out, bool *out_found);

    /** state.go:611 — `blockStore.LoadBlockExtendedCommit(height)`. Same
     *  storage contract as `bs_load_block_commit`. */
    int (*bs_load_block_extended_commit)(void *ctx, int64_t height,
                                         cmt_extended_commit_t *out,
                                         bool *out_found);

    /** state.go:1119 — `blockStore.LoadBlockMeta(height)`. The ported code
     *  reads exactly one field of the BlockMeta, `Header.AppHash` (:1126),
     *  so the row hands back the HEADER. (:1881, the other Go call site,
     *  is inside `recordMetrics`, which is not ported.)
     *  @param out_found false is the reference's nil (:1120). */
    int (*bs_load_block_meta)(void *ctx, int64_t height,
                              cmt_header_t *out, bool *out_found);

    /** state.go:310, :627, :2495 — `blockStore.LoadSeenCommit(height)`.
     *  Same storage contract as `bs_load_block_commit`. */
    int (*bs_load_seen_commit)(void *ctx, int64_t height,
                               cmt_commit_t *out, bool *out_found);

    /** state.go:1732 — `blockStore.SaveBlock(block, blockParts,
     *  seenExtendedCommit.ToCommit())`. */
    int (*bs_save_block)(void *ctx, cmt_block_t *block,
                         const cmt_part_set_t *parts,
                         const cmt_commit_t *seen_commit);

    /** state.go:1730 — `blockStore.SaveBlockWithExtendedCommit(block,
     *  blockParts, seenExtendedCommit)`. */
    int (*bs_save_block_with_extended_commit)(
            void *ctx, cmt_block_t *block, const cmt_part_set_t *parts,
            const cmt_extended_commit_t *seen_extended_commit);

    /* ── evidencePool (state.go:71-74) ─────────────────────────────── */

    /** state.go:2089 — `evpool.ReportConflictingVotes(voteA, voteB)`.
     *  The reference's method returns nothing; a non-CMT_OK here is
     *  treated as a local failure at the site. */
    int (*report_conflicting_votes)(void *ctx, const cmt_vote_t *vote_a,
                                    const cmt_vote_t *vote_b);

    /* ── types.PrivValidator ───────────────────────────────────────── */

    /** The signer `types.SignAndCheckVote` drives, reached from :2401.
     *  `cmt_vote.h:337-351` explains why the shape is the reference's
     *  interface and not a raw byte signer. */
    cmt_sign_vote_fn sign_vote;

    /** state.go:1235 — `privValidator.SignProposal(chainID, p)`. The host
     *  computes the sign bytes with `cmt_proposal_sign_bytes`, signs, and
     *  writes the signature into `p->signature` / `p->signature_len`.
     *  @return CMT_OK; anything else is the reference's error, which :1247
     *          only logs. */
    int (*sign_proposal)(void *ctx, const uint8_t *chain_id,
                         size_t chain_id_len, cmt_proposal_t *p);

    /** state.go:2477 — `privValidator.GetPubKey()`.
     *  @return CMT_OK; anything else is the reference's error at :2478,
     *          which leaves the memoized key UNCHANGED (:2479-2482 are
     *          not reached). */
    int (*get_pub_key)(void *ctx, cmt_pb_public_key_t *out);

    /* ── WAL, write side (D-15) ────────────────────────────────────── */

    /** state.go:760 (round state), :831 (a peer message), :859 (a
     *  timeout) — `wal.Write(...)`. The reference only LOGS a failure at
     *  all three sites, and so does this port.
     *  The `TimedWALMessage.Time` stamp is the HOST's, taken from the
     *  same `now` callback (wal.go:189; the field's own comment at
     *  wal.go:34 says it is for debugging). */
    int (*wal_write)(void *ctx, const cmt_wal_message_t *msg);

    /** state.go:839 (own message) and :1755 (EndHeight) —
     *  `wal.WriteSync(...)`. A failure at EITHER site is a panic in the
     *  reference (:841-844, :1756-1759) and CMT_FAULT here. */
    int (*wal_write_sync)(void *ctx, const cmt_wal_message_t *msg);

    /** state.go:1227 (before publishing our own proposal) and :2367
     *  (before signing a vote) — `wal.FlushAndSync()`. Every row written
     *  before this point must be durable before the signature exists. */
    int (*wal_flush_and_sync)(void *ctx);

    /* ── WAL, read side — ADDED, not in the wave dispatch's table ───── */

    /** replay.go:106 and :129 — `wal.SearchForEndHeight(height, …)`. On
     *  CMT_OK with `*out_found` true the read cursor is positioned just
     *  after that END_HEIGHT record, which is where `wal_read_next`
     *  continues from. */
    int (*wal_search_end_height)(void *ctx, int64_t height, bool *out_found);

    /** replay.go:147 — `dec.Decode()`. Reads the next record from the
     *  cursor `wal_search_end_height` left.
     *  @param out_eof true is the reference's `io.EOF` (:149-150), which
     *         ends the replay loop normally.
     *  @return CMT_OK; CMT_REJECT for the reference's DataCorruptionError
     *          and for NOTHING ELSE — THIS REJECT IS THE CORRUPTION CLASS:
     *          `catchupReplay` returns the decoder's error (replay.go:
     *          151-156) and `OnStart` asks `IsDataCorruptionError(err)`
     *          (state.go:348, wal.go:333-336) to choose between repairing
     *          and proceeding. The reference's `Decode` has no other
     *          error class (wal.go:366-420 wraps every failure), so a
     *          host must not return CMT_REJECT here for any other reason;
     *          cmt_cs_start repairs on it (state.go:338-386, the
     *          `wal_repair` row below). CMT_FAULT for a host failure
     *          (the node does not start). Decision
     *          docs/plans/decisions/2026-09-26-cmt-wal-file-group.md
     *          item 4b; the D-15 "corruption = stop" rule this row used
     *          to carry is superseded there. */
    int (*wal_read_next)(void *ctx, cmt_timed_wal_message_t *out,
                         bool *out_eof);

    /** state.go:352-385 — the WAL repair `OnStart` runs when the catch-up
     *  replay failed with a DataCorruptionError: `cs.wal.Stop()`
     *  (:359-361), copy the WAL file to `<file>.CORRUPTED` (:365-369),
     *  `repairWalFile` (:374-377, :2614-2646: re-encode every record up
     *  to the first decode error into a fresh file), `loadWalFile()`
     *  (:382-384). ONE row because every step is the host's (the WAL is
     *  the host's) and the reference returns at the first failing one.
     *  ADDED with decision 2026-09-26-cmt-wal-file-group.md item 4b.
     *  After CMT_OK the `wal_*` rows read and write the reloaded WAL.
     *  @return CMT_OK; any other value is the reference's `return err`
     *          (:360, :367, :376, :383) — cmt_cs_start returns it and the
     *          state machine does not start. */
    int (*wal_repair)(void *ctx);

    /* ── the block wire decoder — ADDED; see the header ────────────── */

    /** state.go:2000-2014 — `io.ReadAll(GetReader())`,
     *  `proto.Unmarshal(bz, pbb)` and `types.BlockFromProto(pbb)` as one
     *  row, because this tree has no `cmt_pb_block_unmarshal`
     *  (cmt_pb.h:1043) for the middle step.
     *  @param out a block slot `cs` has already taken; the host owns the
     *         storage its `data.txs`, evidence and `last_commit` point at
     *         and must keep it alive while the slot is named.
     *  @return CMT_OK; CMT_REJECT for bytes that do not decode or a block
     *          that fails ValidateBasic — :2002/:2008/:2013 all return the
     *          error to `addProposalBlockPart`'s caller. */
    int (*decode_block)(void *ctx, const uint8_t *bytes, size_t len,
                        cmt_block_t *out);

    /* ── the clock and the timer ───────────────────────────────────── */

    /** THE ONLY CLOCK IN THIS MODULE — the WALL clock. Reached at :558,
     *  :728, :1028, :1609 and :2410 and nowhere else. */
    cmt_now_fn now;

    /** `ticker.timer.Reset(ti.Duration)` (ticker.go:126). The duration is
     *  NANOSECONDS and MAY BE ZERO OR NEGATIVE (ticker.go:16, :124); a
     *  non-positive duration must fire immediately. The host arms the
     *  deadline on its MONOTONIC clock, not on `now` (file header,
     *  "DETERMINISM"; decision 2026-09-30-monotonic-waits.md). */
    int (*timer_arm)(void *ctx, int64_t duration_ns);

    /** `ticker.stopTimer()` (ticker.go:83-92): cancel, and DISCARD an
     *  expiry that has already happened but has not been delivered. That
     *  discard is the whole point of :88-90 — a fired-but-unread timeout
     *  must never reach the state machine. */
    int (*timer_disarm)(void *ctx);

#ifdef QGP_FAULT_INJECT
    /* ── test-only (QGP_FAULT_INJECT builds) ───────────────────────── */

    /** OPTIONAL — the one row `cmt_cs_init` does NOT require, and the one
     *  row that exists only in a fault-inject build. Signs `v` with this
     *  node's consensus key WITHOUT the last-sign-state check, so the
     *  double-sign hook (`NODUS_FAULT_DOUBLE_SIGN_HEIGHT`, cmt_cs.c
     *  `cs_fault_double_sign`) can produce the second, conflicting prevote
     *  the double-sign protection of `sign_vote` exists to refuse. The
     *  host must NOT record the signature in its persisted last-sign
     *  state. NULL = the hook logs and injects nothing. */
    cmt_sign_vote_fn sign_vote_unprotected;
#endif
} cmt_cs_host_t;

/* ══ host-owned block and part-set storage ════════════════════════════ */

/**
 * The three block slots and three part-set slots of "OWNERSHIP" (1),
 * plus the arrays a `cmt_part_set_t` needs, because `cmt_part_set_t.parts`
 * is caller-owned (cmt_part_set.h:225) and the parts POINT INTO the
 * marshalled block (cmt_part_set.h's payload note).
 *
 * ⚠ NEVER A STACK OBJECT — a block carries its transaction list and a
 * part set up to CMT_PART_SET_MAX_PARTS parts of 64 KiB each. The HOST
 * allocates every pointer below and owns every lifetime; `cmt_cs` only
 * chooses free indices, and never allocates or frees anything here.
 *
 * `payload[i]` is the buffer the assembled parts of slot `i` are read back
 * into before `decode_block` on the receiver's path (:2000). Its capacity
 * must cover `ConsensusParams.Block.MaxBytes`.
 *
 * ── WHY THE PROPOSER HAS ITS OWN BUFFER, AND WHAT THE HOST OWES IT ─────
 * `marshal_*` is NOT one of the three slots, and that is deliberate. On
 * the proposer's path :1218 marshals the block and splits it into parts
 * whose payloads POINT INTO that marshalled copy (cmt_part_set.h's
 * payload note), and :1241-1244 then queues those parts as messages. A
 * queued `cmt_part_t` carries only a POINTER to its bytes, so the bytes
 * must outlive the queue entry. If the proposer had marshalled into one
 * of the three slots, `defaultSetProposal` (:1940) — which runs on the
 * very next step, from the proposal this node just queued — could take
 * that same slot, because no name points at it, and overwrite the bytes
 * its own queued parts still refer to.
 *
 * ⚠ HOST OBLIGATION, STATED BECAUSE THIS PORT DOES NOT ENFORCE IT:
 * `marshal_scratch` must stay valid until every block part queued out of
 * it has been handled. One buffer is enough for a host that cannot begin
 * a second proposal before the internal queue has drained; a host that
 * can must double-buffer. The event loop may serve a peer's vote before
 * this node's own queued parts — exactly as the reference's `select` may
 * (:826-870) — so a peer's vote can carry this node into a new round, and
 * a new proposal, while its own parts are still queued. The rotating poll
 * (file header) changes nothing here; the obligation stands unchanged.
 * Raised as a RISK in wave R2-C's report.
 */
typedef struct {
    cmt_block_t     blocks[CMT_CS_BLOCK_SLOTS];
    cmt_part_set_t  part_sets[CMT_CS_BLOCK_SLOTS];
    cmt_part_t     *parts[CMT_CS_BLOCK_SLOTS];
    size_t          parts_cap[CMT_CS_BLOCK_SLOTS];
    uint8_t        *payload[CMT_CS_BLOCK_SLOTS];
    size_t          payload_cap[CMT_CS_BLOCK_SLOTS];

    /**
     * PACKAGE C2e (register R3-A-5): the payload store `cs_new_part_set_
     * from_header` binds to `part_sets[i]` via `cmt_part_set_bind_
     * payload_store` (cmt_part_set.h) — sized `parts_cap[i] *
     * CMT_BLOCK_PART_SIZE_BYTES` by the host (node_slots_alloc,
     * nodus_witness_cmt_node.c), so every part index the set can ever
     * hold has a slot. OPTIONAL: NULL means "no store", which
     * `cs_new_part_set_from_header` reads as "old descriptor behaviour" —
     * the contract a host that never sets this (an off-whitelist test's
     * own `cmt_cs_slots_t`) keeps automatically, because the struct is
     * zeroed before use exactly as every other field here is. THIS IS NOT
     * `payload[i]` above: that is the ASSEMBLED block image a separate
     * readback writes once the set is complete; this is the RECEIVED
     * part bytes, written incrementally, one AddPart at a time, before
     * completion — see cmt_part_set.h's field comment for why the two
     * are kept apart.
     */
    uint8_t        *part_bytes[CMT_CS_BLOCK_SLOTS];
    size_t          part_bytes_cap[CMT_CS_BLOCK_SLOTS];

    /** The proposer's own marshal target (:1218) — see above. */
    uint8_t        *marshal_scratch;
    size_t          marshal_scratch_cap;
    cmt_part_t     *marshal_parts;
    size_t          marshal_parts_cap;
    cmt_part_set_t  marshal_part_set;
} cmt_cs_slots_t;

/* ══ the event switch (state.go:113 `evsw`, libs/events/events.go) ════ */

/**
 * cometbft@v0.38.26 consensus/reactor.go:420-442 — the three callbacks
 * the reactor registers on `cs.evsw` with `AddListenerForEvent`
 * (libs/events/events.go:77-99), one listener id "consensus-reactor".
 *
 * Added in wave R3-A, the first live consumer of this module. Before it,
 * cmt_cs.h:98-103 listed `evsw.FireEvent` as "not ported"; the five fire
 * sites are now ported as calls through this table, and NOTHING ELSE of
 * events.go is: the switch has exactly one listener (the reactor) and
 * exactly three events, so a map of cells (:58-59) would be two names for
 * one thing.
 *
 * ⚠ THE CALLBACK RUNS INSIDE THE STATE MACHINE. events.go:147-158
 * `FireEvent` → :189-200 `cell.FireEvent` calls every callback on the
 * FIRING goroutine, synchronously, and so does this port. A listener MUST
 * NOT re-enter `cs` (the rule at :363-365 above): the reactor's three
 * broadcasts only read the `rs` / `vote` they are handed and call the
 * host's `send`; they never call a `cmt_cs_*` function.
 *
 * No listener installed = no fire, which is the reference before
 * `OnStart` (reactor.go:74-80) and the `cs.eventBus != nil` guard at
 * state.go:767.
 */
typedef struct {
    /** state.go:772 (`EventNewRoundStep`, inside `newStep`) —
     *  reactor.go:421-425. */
    void (*on_new_round_step)(void *ctx, const cmt_round_state_t *rs);
    /** state.go:1648 and :2295 (`EventValidBlock`) — reactor.go:428-432. */
    void (*on_valid_block)(void *ctx, const cmt_round_state_t *rs);
    /** state.go:2153 and :2241 (`EventVote`) — reactor.go:435-439. */
    void (*on_vote)(void *ctx, const cmt_vote_t *vote);
#ifdef QGP_FAULT_INJECT
    /** TEST-ONLY, OPTIONAL (QGP_FAULT_INJECT builds; NULL = nothing is
     *  sent). Fired by the double-sign hook (cmt_cs.c `cs_fault_double_sign`)
     *  with this node's honest prevote and the conflicting prevote it just
     *  signed at the same height, round and type. The listener must send
     *  BOTH to every peer on the vote channel, back to back, and must not
     *  put the injected one into any vote set (a vote set refuses it).
     *  It is NOT part of the reference's event switch. */
    void (*on_fault_double_sign)(void *ctx, const cmt_vote_t *honest,
                                 const cmt_vote_t *injected);
#endif
} cmt_cs_listener_t;

/* ══ who owns cs.LastCommit ═══════════════════════════════════════════ */

/** The state machine, defined below. Named early because three of its own
 *  fields are function pointers that take it (state.go:132-134). */
typedef struct cmt_cs_s cmt_cs_t;

/** See "OWNERSHIP" (3). C only; Go has a garbage collector instead. */
typedef enum {
    /** `cs.LastCommit == nil` — state.go:692. */
    CMT_CS_LC_NONE = 0,
    /** It points INTO `cs->prev_votes`, the height vote set of the
     *  previous height — state.go:701. Freed with that set. */
    CMT_CS_LC_PREV_HVS = 1,
    /** A standalone vote set this module allocated with
     *  `cmt_commit_to_vote_set` / `cmt_extended_commit_to_extended_vote_set`
     *  — state.go:590, :607. Freed with `cmt_vote_set_free`. */
    CMT_CS_LC_OWNED = 2
} cmt_cs_lc_owner_t;

/* ══ the state ════════════════════════════════════════════════════════ */

/**
 * cometbft@v0.38.26 consensus/state.go:80-148 — `type State struct`.
 *
 * The embedded `cstypes.RoundState` (:102) is the `rs` field here; the
 * reference reads it as `cs.Height`, this port as `cs->rs.height`.
 *
 * ⚠ LARGE, AND NEVER A STACK OBJECT. `state` alone carries three
 * validator sets by value through its storage, and the two message queues
 * are rings of POINTERS to heap messages precisely so that the struct does
 * not carry 1000 × ~10 KB twice. Construct it with `cmt_cs_init` over
 * heap storage, exactly as the reference's `NewState` returns a pointer.
 */
struct cmt_cs_s {
    /* ── the reference's fields ────────────────────────────────────── */

    const cmt_config_t *config;              /* :84  */
    /** :85 — `privValidator types.PrivValidator`. A POINTER in Go, whose
     *  nil is a state the reference tests at :1165, :1275 and :2438; here
     *  the presence flag, set by `cmt_cs_set_priv_validator`. */
    bool                has_priv_validator;
    cmt_round_state_t   rs;                  /* :102 embedded */
    cmt_state_t         state;               /* :103 State until height-1 */
    /** :106 — the memoized `privValidatorPubKey`. `present` false is the
     *  reference's nil, which several sites test for. */
    cmt_pb_public_key_t priv_validator_pub_key;
    bool                priv_validator_pub_key_present;

    cmt_ticker_t        ticker;              /* :112 */
    bool                replay_mode;         /* :125 */
    bool                do_wal_catchup;      /* :126 */
    int                 n_steps;             /* :129 */
    int                 max_steps;           /* :784's argument, kept    */
    int64_t             offline_state_sync_height;   /* :147 */

    /** :132-134 — the three overridable functions. Defaulted by
     *  `cmt_cs_init` to the `cmt_cs_default_*` below, exactly as :183-185
     *  does; a caller may replace them, which is what the reference's own
     *  tests do. */
    int (*decide_proposal)(cmt_cs_t *cs, int64_t height, int32_t round);
    int (*do_prevote)(cmt_cs_t *cs, int64_t height, int32_t round);
    int (*set_proposal)(cmt_cs_t *cs, const cmt_proposal_t *proposal);

    /* ── the host ──────────────────────────────────────────────────── */

    cmt_cs_host_t       host;
    void               *host_ctx;
    cmt_cs_slots_t     *slots;

    /* ── the two queues (:110, :111) ───────────────────────────────── */

    /** Rings of POINTERS to heap `cmt_msg_info_t`, which is what a Go
     *  `chan msgInfo` really is: the channel buffer holds an interface
     *  word and the message lives on the heap. Each element is malloc'd on
     *  enqueue and freed on dequeue; a failed malloc is CMT_FAULT. */
    cmt_msg_info_t     *peer_q[CMT_CS_MSG_QUEUE_SIZE];
    size_t              peer_q_head;
    size_t              peer_q_len;
    cmt_msg_info_t     *internal_q[CMT_CS_MSG_QUEUE_SIZE];
    size_t              internal_q_head;
    size_t              internal_q_len;

    /** The reference's `<-cs.txNotifier.TxsAvailable()` (:827). A signal,
     *  set by `cmt_cs_notify_txs_available` and consumed by one
     *  `cmt_cs_step`. */
    bool                txs_available;
    /** The reference's `<-cs.Quit()` (:867). */
    bool                quit;
    /** The tocks the ticker produced (ticker.go:137, state.go:858), as a
     *  FIFO ring of CMT_CS_TOCK_QUEUE_SIZE — the reference's `tockChan`,
     *  which is `tickTockBufferSize` = 10 deep (ticker.go:11, :48).
     *  `cmt_cs_step` serves ONE per call through source 3, in the order
     *  they arrived; `handleTimeout`'s :965 test drops the stale ones.
     *  Through wave R3 W1 this was a single slot and a second undelivered
     *  tock was CMT_FAULT, which a node could reach with no byzantine
     *  input at all (deviation register R3-AUD-8). */
    cmt_timeout_info_t  tock_q[CMT_CS_TOCK_QUEUE_SIZE];
    size_t              tock_q_head;
    size_t              tock_q_len;

    /** C only — the rotating start of `cmt_cs_step`'s poll (file header,
     *  "ONE THREAD, ONE ROTATING POLL"): the index in 0..3 of the source
     *  the NEXT poll begins at — 0 txs available (:827), 1 the peer queue
     *  (:830), 2 the internal queue (:838), 3 the tock (:858). Set to i+1
     *  (mod 4) after source i is served; left alone by a call that serves
     *  nothing. Zero from `cmt_cs_init`'s memset, which is the reference
     *  before its first iteration at :814 — a `select` carries no state
     *  between draws. NOT persisted, in NO hash, NOT touched by
     *  `updateToState`: scheduling state of this loop, exactly as the
     *  reference's random draw is, never consensus state. Deviation
     *  register R2C-12, atlas-dec-efa4d29c… rev 2. */
    uint8_t             poll_start;

    /* ── C-only lifetime bookkeeping ───────────────────────────────── */

    /** The height vote set the current `rs.last_commit` points into.
     *  See "OWNERSHIP" (3). */
    cmt_hvs_t          *prev_votes;
    cmt_cs_lc_owner_t   last_commit_owner;
    /** The standalone set of CMT_CS_LC_OWNED, so it can be freed. */
    cmt_vote_set_t     *last_commit_owned;

    /** Storage for `state` and for the `stateCopy` of :1765. Both are
     *  the caller's; `cmt_state_t` needs one `cmt_state_storage_t` each
     *  (cmt_state.h:229). */
    cmt_state_t         state_scratch;

    /** The two buffers the `validators.Copy()` of :1068 alternates
     *  between, so a copy never has its own source as its destination.
     *  `rs.validators` points at `&state.validators` or at one of these.
     *  Their storage is allocated by `cmt_cs_init` and freed by
     *  `cmt_cs_free`. */
    cmt_validator_set_t vals_buf[2];
    cmt_validator_t    *vals_buf_storage[2];
    size_t              vals_next;

    /** C-only. The validator set a CMT_CS_LC_OWNED `last_commit` borrows.
     *
     * In Go, `commit.ToVoteSet(state.ChainID, state.LastValidators)`
     * (:638) hands the vote set the SAME `*ValidatorSet` that `cs.state =
     * state` (:752) then names, so the two can never disagree and neither
     * can outlive the other. Here `cmt_state_t` is a value and the copy
     * into `cs->state` produces a second object, so a vote set borrowing
     * the caller's state would be left pointing at storage that
     * `finalizeCommit` reuses at :1765. This is that borrow's own copy; it
     * lives exactly as long as `last_commit_owned`. */
    cmt_validator_set_t last_commit_vals;
    cmt_validator_t    *last_commit_vals_storage;

    /** C-only. Storage for the proposal `rs.proposal` names.
     *
     * :1935 stores the caller's `*types.Proposal` POINTER, and in Go that
     * object is on the heap and outlives the `msgInfo` that carried it.
     * Here the message is a queue element this module frees the moment
     * `handleMsg` returns, so the proposal is COPIED into this field and
     * `rs.proposal` points here. Nothing else in the round state has this
     * problem: block parts and votes are copied into the part set and the
     * vote sets by the modules that own them. Their variable-length
     * payloads — a part's bytes and a vote's extension — are still the
     * HOST's arena, exactly as "OWNERSHIP" (2) states. */
    cmt_proposal_t      proposal_storage;

    /** The two extension arenas of "OWNERSHIP" (2), alternating by height
     *  parity: `ext_arena[p]` holds every height whose `height & 1 == p`.
     *  BORROWED from the host and never touched here except for the
     *  per-height reset (`cs_ext_arena_for`, cmt_cs.c); recorded so the
     *  contract has a place to live and so the host can be asked for it
     *  once. Either or both may be NULL only on a chain where vote
     *  extensions are never enabled. */
    cmt_pb_arena_t     *ext_arena[2];

    /** state.go:113 — `evsw`, reduced to its one listener (see
     *  `cmt_cs_listener_t`). Zeroed by `cmt_cs_init`'s memset, which is
     *  the reference's "not before the node is wired" (:766-767). */
    cmt_cs_listener_t   listener;
    void               *listener_ctx;

#ifdef QGP_FAULT_INJECT
    /** Test-only: the height the double-sign hook has already fired at
     *  (0 = never), so it fires once per height. Zeroed by cmt_cs_init. */
    int64_t             fault_ds_done_height;
#endif
};

/* ══ construction (state.go:154-208) ══════════════════════════════════ */

/**
 * cometbft@v0.38.26 consensus/state.go:154-208 — `NewState()`.
 *
 * `config`, `host`, `slots` and the storages are BORROWED and must outlive
 * the state machine. The reference's `options ...StateOption` are two
 * setters (:223-231); `offline_state_sync_height` is the one the ported
 * code branches on (:194) and is a parameter here.
 *
 * The reference reconstructs `LastCommit` from the store when
 * `state.LastBlockHeight > 0` (:188-199) and then calls `updateToState`
 * (:201). Both happen here. It does NOT call `scheduleRound0` (:203) —
 * that is `cmt_cs_start`'s.
 *
 * The FIRST PRODUCTION CONSTRUCTOR is the startup table's
 * `nodus_cmt_node_init` (nodus/src/witness/nodus_witness_cmt_node.c,
 * R3 wave W2 / package C1c — D-23 rev 5 (8)); it is still dormant until
 * W3 wires the node into nodus-server, so the tests remain the only
 * callers that run.
 *
 * @param state_storage storage for `cs->state`; must not be shared with
 *        `scratch_storage`.
 * @param scratch_storage storage for the `stateCopy` of :1765. The
 *        incoming `state` is copied here first, so that `cs->state` is
 *        still EMPTY when `updateToState` runs its :655-685 checks — the
 *        reference's `cs.state` is the OLD state at that point and a
 *        pre-copied one would trip the panic at :659.
 * @param ext_arena the two per-height-parity vote extension arenas; see
 *        "OWNERSHIP" (2). A plain NULL (not a pair of NULLs) is accepted
 *        only on a chain where vote extensions are never enabled, and
 *        then `extend_vote` is never reached.
 * @return CMT_OK; CMT_REJECT from the state or vote sets it builds;
 *         CMT_FAULT on NULL, on allocation failure, or at the reference's
 *         panics in `reconstruct*Commit` (:588, :605) and `updateToState`.
 */
int cmt_cs_init(cmt_cs_t *cs,
                const cmt_config_t *config,
                const cmt_state_t *state,
                const cmt_cs_host_t *host, void *host_ctx,
                cmt_cs_slots_t *slots,
                cmt_state_storage_t *state_storage,
                cmt_state_storage_t *scratch_storage,
                cmt_pb_arena_t *ext_arena[2],
                int64_t offline_state_sync_height);

/** C only — releases everything `cs` allocated: both message queues, the
 *  height vote sets and any standalone LastCommit. Borrowed storage is not
 *  touched. NULL is a no-op. */
void cmt_cs_free(cmt_cs_t *cs);

/* ══ the event switch (state.go:113, libs/events/events.go) ═══════════ */

/**
 * cometbft@v0.38.26 libs/events/events.go:77-99 — `AddListenerForEvent`,
 * for the one listener id the reference ever registers here,
 * "consensus-reactor" (reactor.go:421), and its three events (:422,
 * :429, :436) at once.
 *
 * A second call REPLACES the callbacks, which is what :175-178
 * (`cell.listeners[listenerID] = cb`, a map write) does for the same id.
 * A NULL entry in `l` is an event the listener did not subscribe to.
 *
 * @param l copied; `ctx` is handed back to every callback.
 * @return CMT_OK, CMT_FAULT on NULL.
 */
int cmt_cs_add_listener(cmt_cs_t *cs, const cmt_cs_listener_t *l, void *ctx);

/** cometbft@v0.38.26 libs/events/events.go:101-119 — `RemoveListener`,
 *  reached from reactor.go:444-447. After it no site fires. NULL is a
 *  no-op. */
void cmt_cs_remove_listener(cmt_cs_t *cs);

/* ══ accessors (state.go:240-314) ═════════════════════════════════════ */

/** cometbft@v0.38.26 consensus/state.go:240-244 — `GetState()`. A COPY,
 *  as the reference's `cs.state.Copy()` is.
 *  @param out must already carry its own `cmt_state_storage_t`. */
int cmt_cs_get_state(const cmt_cs_t *cs, cmt_state_t *out);

/** cometbft@v0.38.26 consensus/state.go:248-252 — `GetLastHeight()`. */
int64_t cmt_cs_get_last_height(const cmt_cs_t *cs);

/** cometbft@v0.38.26 consensus/state.go:255-260 — `GetRoundState()`.
 *  The reference returns a SHALLOW copy; so does this, which means every
 *  pointer in it still refers to storage `cs` owns. */
int cmt_cs_get_round_state(const cmt_cs_t *cs, cmt_round_state_t *out);

/** cometbft@v0.38.26 consensus/state.go:277-281 — `GetValidators()`.
 *  @param out_height receives `state.LastBlockHeight`.
 *  @param out receives a COPY of the current validator set; it must
 *         already be `cmt_validator_set_init`ialised with storage. */
int cmt_cs_get_validators(const cmt_cs_t *cs, int64_t *out_height,
                          cmt_validator_set_t *out);

/** cometbft@v0.38.26 consensus/state.go:285-294 — `SetPrivValidator()`.
 *  Sets the presence flag and immediately refreshes the memoized public
 *  key (:291); a failure there is only logged, as at :292. */
int cmt_cs_set_priv_validator(cmt_cs_t *cs, bool present);

/** cometbft@v0.38.26 consensus/state.go:305-314 — `LoadCommit()`.
 *  @param out_found false is the reference's nil. */
int cmt_cs_load_commit(cmt_cs_t *cs, int64_t height, cmt_commit_t *out,
                       bool *out_found);

/* ══ lifecycle (state.go:318-441) ═════════════════════════════════════ */

/**
 * cometbft@v0.38.26 consensus/state.go:318-405 — `OnStart()`, minus the
 * WAL open (:319-325, the host's).
 *
 * PORTED: the catch-up replay and its repair loop when `do_wal_catchup`
 * is set (:338-386), the double-signing check (:393-395) and
 * `scheduleRound0` (:402). NOT PORTED: `evsw.Start` (:388) and `go
 * cs.receiveRoutine` (:398) — the caller drives `cmt_cs_step`.
 *
 * The loop (:341-386): a replay that succeeds ends it; one that fails
 * with anything other than data corruption is LOGGED ("error on catchup
 * replay; proceeding to start state anyway", :348-350) and the state
 * machine starts anyway; data corruption — `wal_read_next`'s CMT_REJECT,
 * the only corruption carrier (see that row) — is repaired through the
 * host's `wal_repair` row (:356-384) and the replay retried ONCE; a
 * second corruption is returned (:352-353) and the state machine does
 * not start. A port-local CMT_FAULT from the replay is returned at once,
 * as before (a host failure, not a reference error).
 *
 * @return CMT_OK; CMT_REJECT when the double-sign check found this key in
 *         a past block (:393-395 returning ErrSignatureFoundInPastBlocks)
 *         or when the WAL was still corrupt after one repair (:352-353);
 *         the `wal_repair` row's own failure value when the repair failed
 *         (:360, :367, :376, :383); CMT_FAULT on NULL or a host failure.
 */
int cmt_cs_start(cmt_cs_t *cs);

/** cometbft@v0.38.26 consensus/state.go:432-441 — `OnStop()`. Stops the
 *  ticker (:437) and applies its action to the host's timer. The event
 *  switch of :433 is not ported. */
int cmt_cs_stop(cmt_cs_t *cs);

/* ══ inputs (state.go:477-532) ════════════════════════════════════════ */

/**
 * cometbft@v0.38.26 consensus/state.go:477-486 — `AddVote()`.
 *
 * The reference chooses the queue by `peerID == ""` (:478): an empty id is
 * internal. Here the empty id is `cmt_peer_id_self()` (cmt_vote_set.h:233)
 * and a message from this node carries `peer_id_len == 0`
 * (cmt_msgs.h:241-245).
 *
 * ⚠ The reference's two return values are `(false, nil)` ALWAYS (:485);
 * the vote has only been QUEUED. This returns CMT_OK for the same reason,
 * and CMT_REJECT when the peer queue is full — see the header.
 */
int cmt_cs_add_vote(cmt_cs_t *cs, const cmt_vote_t *vote,
                    const uint8_t *peer_id, size_t peer_id_len);

/** cometbft@v0.38.26 consensus/state.go:489-498 — `SetProposal()`. */
int cmt_cs_set_proposal_input(cmt_cs_t *cs, const cmt_proposal_t *proposal,
                              const uint8_t *peer_id, size_t peer_id_len);

/** cometbft@v0.38.26 consensus/state.go:501-510 — `AddProposalBlockPart()`. */
int cmt_cs_add_proposal_block_part_input(cmt_cs_t *cs, int64_t height,
                                         int32_t round,
                                         const cmt_part_t *part,
                                         const uint8_t *peer_id,
                                         size_t peer_id_len);

/** cometbft@v0.38.26 consensus/state.go:513-532 — `SetProposalAndBlock()`.
 *  The proposal, then every part of `parts` in index order (:524-529).
 *  The `block` parameter of :515 is unused in the reference too — its own
 *  TODO at :519 says so — and is not taken here. */
int cmt_cs_set_proposal_and_block(cmt_cs_t *cs, const cmt_proposal_t *proposal,
                                  const cmt_part_set_t *parts,
                                  const uint8_t *peer_id, size_t peer_id_len);

/** C only — the reference's `<-cs.txNotifier.TxsAvailable()` (:827) as a
 *  signal the host raises. One `cmt_cs_step` consumes it. */
void cmt_cs_notify_txs_available(cmt_cs_t *cs);

/** C only — the reference's `<-cs.Quit()` (:867). */
void cmt_cs_quit(cmt_cs_t *cs);

/**
 * C only — the host's timer expired. Takes the pending timeout out of the
 * ticker (ticker.go:130-137) and QUEUES it for a later `cmt_cs_step`,
 * which is the reference's `go func(toi timeoutInfo) { t.tockChan <- toi }`
 * (ticker.go:137) onto a channel `tickTockBufferSize` = 10 deep (:11, :48).
 * Up to CMT_CS_TOCK_QUEUE_SIZE tocks may therefore be undelivered at once,
 * and they are served in arrival order; a stale one is dropped by
 * `handleTimeout`'s height/round/step test (state.go:965), not here.
 *
 * @return CMT_OK; CMT_FAULT when NO TIMER WAS ARMED — the HOST fired a
 *         timer this module did not ask for, which `stopTimer`'s drain of
 *         `timer.C` (ticker.go:88-90) exists to prevent — or when the
 *         queue is FULL, which is the internal-queue rule: the reference's
 *         eleventh send parks a goroutine until the receiver catches up,
 *         and a single-threaded port has no such wait. Both are local
 *         defects, never a peer's doing.
 */
int cmt_cs_on_timer_expired(cmt_cs_t *cs);

/* ══ the event loop (state.go:784-872) ════════════════════════════════ */

/**
 * cometbft@v0.38.26 consensus/state.go:784-872 — `receiveRoutine`, one
 * iteration.
 *
 * Handles AT MOST ONE event: the four sources are polled from the rotating
 * start `poll_start` in the reference's listed order (file header, "ONE
 * THREAD, ONE ROTATING POLL") and the FIRST one that is ready is served;
 * quit (:867-869) is checked last, only when none of the four is ready.
 * The round state is snapshotted before the poll (:823) and the snapshot —
 * not the live one — is what `handleTimeout` compares against (:865).
 *
 * @param out_worked false means every source was empty; the caller waits.
 *        May be NULL.
 * @return CMT_OK; CMT_REJECT is never returned (the reference's `handleMsg`
 *         swallows every message error into a log line at :949-958);
 *         CMT_FAULT on NULL, a WriteSync failure (:841-844), an internal
 *         queue overflow, or any node-local invariant below.
 */
int cmt_cs_step(cmt_cs_t *cs, bool *out_worked);

/** True when `cmt_cs_step` would do something — a signal, a queued
 *  message, a tock or a quit. C only; Go blocks in `select` instead. */
bool cmt_cs_has_work(const cmt_cs_t *cs);

/* ══ the transitions (state.go:875-2061) ══════════════════════════════ */
/* Public because wave T's scenario suite drives them directly, exactly as
 * consensus/state_test.go does. Every one takes `cs` where the reference
 * has a receiver. */

/** cometbft@v0.38.26 consensus/state.go:875-959 — `handleMsg`. */
int cmt_cs_handle_msg(cmt_cs_t *cs, const cmt_msg_info_t *mi);

/** cometbft@v0.38.26 consensus/state.go:961-1009 — `handleTimeout`.
 *  @param rs the round state as it was when the tock was taken off the
 *         queue (:823, :865), NOT the live one. */
int cmt_cs_handle_timeout(cmt_cs_t *cs, const cmt_timeout_info_t *ti,
                          const cmt_round_state_t *rs);

/** cometbft@v0.38.26 consensus/state.go:1011-1034 — `handleTxsAvailable`. */
int cmt_cs_handle_txs_available(cmt_cs_t *cs);

/** cometbft@v0.38.26 consensus/state.go:1048-1110 — `enterNewRound`. */
int cmt_cs_enter_new_round(cmt_cs_t *cs, int64_t height, int32_t round);

/** cometbft@v0.38.26 consensus/state.go:1114-1127 — `needProofBlock`. */
int cmt_cs_need_proof_block(cmt_cs_t *cs, int64_t height, bool *out);

/** cometbft@v0.38.26 consensus/state.go:1135-1193 — `enterPropose`. */
int cmt_cs_enter_propose(cmt_cs_t *cs, int64_t height, int32_t round);

/** cometbft@v0.38.26 consensus/state.go:1199-1250 — `defaultDecideProposal`. */
int cmt_cs_default_decide_proposal(cmt_cs_t *cs, int64_t height,
                                   int32_t round);

/** cometbft@v0.38.26 consensus/state.go:1254-1265 — `isProposalComplete`. */
int cmt_cs_is_proposal_complete(cmt_cs_t *cs, bool *out);

/** cometbft@v0.38.26 consensus/state.go:1314-1338 — `enterPrevote`. */
int cmt_cs_enter_prevote(cmt_cs_t *cs, int64_t height, int32_t round);

/** cometbft@v0.38.26 consensus/state.go:1340-1398 — `defaultDoPrevote`. */
int cmt_cs_default_do_prevote(cmt_cs_t *cs, int64_t height, int32_t round);

/** cometbft@v0.38.26 consensus/state.go:1401-1429 — `enterPrevoteWait`. */
int cmt_cs_enter_prevote_wait(cmt_cs_t *cs, int64_t height, int32_t round);

/** cometbft@v0.38.26 consensus/state.go:1437-1556 — `enterPrecommit`. */
int cmt_cs_enter_precommit(cmt_cs_t *cs, int64_t height, int32_t round);

/** cometbft@v0.38.26 consensus/state.go:1559-1588 — `enterPrecommitWait`. */
int cmt_cs_enter_precommit_wait(cmt_cs_t *cs, int64_t height, int32_t round);

/** cometbft@v0.38.26 consensus/state.go:1591-1651 — `enterCommit`. */
int cmt_cs_enter_commit(cmt_cs_t *cs, int64_t height, int32_t commit_round);

/** cometbft@v0.38.26 consensus/state.go:1654-1679 — `tryFinalizeCommit`. */
int cmt_cs_try_finalize_commit(cmt_cs_t *cs, int64_t height);

/** cometbft@v0.38.26 consensus/state.go:1682-1805 — `finalizeCommit`. */
int cmt_cs_finalize_commit(cmt_cs_t *cs, int64_t height);

/** cometbft@v0.38.26 consensus/state.go:1898-1945 — `defaultSetProposal`. */
int cmt_cs_default_set_proposal(cmt_cs_t *cs, const cmt_proposal_t *proposal);

/** cometbft@v0.38.26 consensus/state.go:1950-2026 — `addProposalBlockPart`.
 *  @param out_added the reference's `added`; may be NULL. */
int cmt_cs_add_proposal_block_part(cmt_cs_t *cs,
                                   const cmt_block_part_msg_t *msg,
                                   const cmt_peer_id_t *peer,
                                   bool *out_added);

/** cometbft@v0.38.26 consensus/state.go:2028-2061 — `handleCompleteProposal`. */
int cmt_cs_handle_complete_proposal(cmt_cs_t *cs, int64_t block_height);

/** cometbft@v0.38.26 consensus/state.go:2064-2113 — `tryAddVote`.
 *
 *  `addVote` (:2115-2356) is NOT exported. In the reference it is a
 *  private method with exactly one caller, this one, and the only safe
 *  way to add a vote IS through this one: it is where a conflicting vote
 *  reaches the evidence pool (:2089). Wave C exported a wrapper around it
 *  "for wave T"; wave T never called it, and verifier BYZ found that the
 *  wrapper passed no conflict sink, so an equivocation entering through it
 *  would have been swallowed. Removed as dead code that bypassed the
 *  evidence pool. */
int cmt_cs_try_add_vote(cmt_cs_t *cs, const cmt_vote_t *vote,
                        const cmt_peer_id_t *peer, bool *out_added);

/** cometbft@v0.38.26 consensus/state.go:2409-2428 — `voteTime()`.
 *  `now`, raised to `LockedBlock.Time + 1ms` or `ProposalBlock.Time + 1ms`
 *  when either of those is later. THE ONLY CLOCK READ IN A VOTE'S LIFE
 *  besides the signer's. */
int cmt_cs_vote_time(cmt_cs_t *cs, cmt_time_t *out);

/** cometbft@v0.38.26 consensus/state.go:2432-2467 — `signAddVote`.
 *  Signs and pushes onto the internal queue; it never transitions. */
int cmt_cs_sign_add_vote(cmt_cs_t *cs, int32_t msg_type,
                         const uint8_t *hash, size_t hash_len,
                         const cmt_part_set_header_t *header,
                         cmt_block_t *block);

/** cometbft@v0.38.26 consensus/state.go:2472-2483 —
 *  `updatePrivValidatorPubKey`. */
int cmt_cs_update_priv_validator_pub_key(cmt_cs_t *cs);

/** cometbft@v0.38.26 consensus/state.go:2486-2508 —
 *  `checkDoubleSigningRisk` (#5668: checks exactly
 *  `min(double_sign_check_height, height-1)` heights below `height`).
 *  @return CMT_OK; CMT_REJECT for the reference's
 *          ErrSignatureFoundInPastBlocks (:2500). */
int cmt_cs_check_double_signing_risk(cmt_cs_t *cs, int64_t height);

/** cometbft@v0.38.26 consensus/state.go:2593-2610 — `CompareHRS()`.
 *  −1, 0 or 1. Its consumer is the reactor (reactor.go:1377), wave R3.
 *  A free function in Go, so no `cs` in the name (the map's naming rule;
 *  it shipped as `cmt_cs_compare_hrs` and was renamed at the R2 close). */
int cmt_compare_hrs(int64_t h1, int32_t r1, cmt_round_step_t s1,
                    int64_t h2, int32_t r2, cmt_round_step_t s2);

/* ══ internal transitions the loop uses, exposed for wave T ═══════════ */

/** cometbft@v0.38.26 consensus/state.go:647-756 — `updateToState`. */
int cmt_cs_update_to_state(cmt_cs_t *cs, const cmt_state_t *state);

/**
 * cometbft@v0.38.26 consensus/state.go:597-608 — `reconstructLastCommit`.
 *
 * Exposed in wave R3-A for the reactor's `SwitchToConsensus`
 * (reactor.go:116), whose call is the ONLY one outside this module; the
 * body is unchanged and stays the file-local `cs_reconstruct_last_commit`
 * that `cmt_cs_init` also calls (:198) — this is a one-line public wrapper
 * over it, not a rename, so that the two callers keep one definition.
 *
 * @return CMT_OK; CMT_FAULT where the reference panics (:605, and :588
 *         through `reconstructSeenCommit`) — NODE-LOCAL, the commit came
 *         out of this node's own store; or from a host row.
 */
int cmt_cs_reconstruct_last_commit(cmt_cs_t *cs, const cmt_state_t *state);

/** cometbft@v0.38.26 consensus/state.go:556-560 — `scheduleRound0`. */
int cmt_cs_schedule_round0(cmt_cs_t *cs, const cmt_round_state_t *rs);

/** cometbft@v0.38.26 consensus/state.go:563-565 — `scheduleTimeout`. */
int cmt_cs_schedule_timeout(cmt_cs_t *cs, int64_t duration_ns, int64_t height,
                            int32_t round, cmt_round_step_t step);

/* ══ replay (replay.go:39-167) ════════════════════════════════════════ */

/**
 * cometbft@v0.38.26 consensus/replay.go:39-90 — `readReplayMessage`.
 *
 * One WAL record applied as if it had arrived in the event loop. An
 * END_HEIGHT record is skipped (:41-43); a round-state record is COMPARED
 * against the live one when `newStepSub` is set, and `catchupReplay`
 * passes nil (:161), so the comparison never runs on this path and the
 * `newStepSub` parameter has no C counterpart. A message record goes
 * through `handleMsg` (:82) and a timeout record through `handleTimeout`
 * against the LIVE round state (:85).
 *
 * @return CMT_OK; CMT_REJECT for a record kind the WAL should not contain
 *         (:86-88); CMT_FAULT on NULL or a node-local failure below.
 */
int cmt_cs_read_replay_message(cmt_cs_t *cs,
                               const cmt_timed_wal_message_t *msg);

/**
 * cometbft@v0.38.26 consensus/replay.go:94-167 — `catchupReplay`.
 *
 * THE END_HEIGHT RULE, which is the whole sanity check: a record for
 * `cs_height` must NOT exist (:106-117) and one for `cs_height − 1` MUST
 * (:129-137), except that at the initial height the marker looked for is 0
 * (:126-128). `replay_mode` is set for the duration (:97-98) so that
 * signing failures are not logged.
 *
 * ⚠ The reference WRITES to the WAL during replay: the replayed messages
 * go through the same `handleMsg`/`handleTimeout` paths as live ones, so
 * the same `wal.Write` sites fire. wal.go:73-75's own TODO says the WAL
 * is "currently … overwritten during replay catchup" and asks for a
 * read-or-append mode that does not exist at the pin — it does NOT say
 * the reference appends cleanly. The ported core calls the same WAL
 * callbacks it does live — D-15 rev 5 states the host must not suppress
 * them — and what the host does with a replay-time write is the host's
 * (the nodus file WAL appends it to the head buffer; the replay reader
 * sees it once it is flushed — wal.go:73-75's own TODO). W1.7 audit-4
 * finding, corrected in W2.
 *
 * @return CMT_OK; CMT_REJECT when the END_HEIGHT rule is violated, the
 *         height is below the initial height (:122-124), a replayed
 *         record is refused, or `wal_read_next` reported data corruption;
 *         CMT_FAULT on NULL or a host failure. The REJECT classes are not
 *         told apart here; `cmt_cs_start` uses the internal form that
 *         reports the corruption class separately (cmt_cs.c).
 */
int cmt_cs_catchup_replay(cmt_cs_t *cs, int64_t cs_height);

#ifdef __cplusplus
}
#endif

#endif /* SHARED_DNAC_CMT_CS_H */
