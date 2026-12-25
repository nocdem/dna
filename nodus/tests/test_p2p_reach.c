/**
 * @file nodus/tests/test_p2p_reach.c
 * @brief The check connection (net/nodus_p2p_reach.{h,c}, light storage node
 *        plan 5.8 "The check connection", test T11 "first: the handshake
 *        runs outside the connection set") — REAL loopback sockets, REAL
 *        ML-DSA-87 / ML-KEM-1024 keys, the REAL worker threads, and the
 *        PRODUCTION filters.
 *
 * ── WHAT IT PROVES ─────────────────────────────────────────────────────
 *  Setup. Hosts A (127.0.0.2), B (127.0.0.3) and C (127.0.0.4), each bound
 *  to its own loopback address, each dialing from it (a test-only dial
 *  source, nodus_p2p_host_set_dial_source). allow_duplicate_ip is OFF
 *  everywhere (the production setting); only addr_book_strict is off. B has
 *  A as its persistent peer, so A and B are connected before every case,
 *  and — asserted, not assumed — each one's connection set holds the other's
 *  IP: an ordinary second connection from that IP is refused by
 *  cmt_p2p_transport_accept with CMT_P2P_ERR_REJECTED_FILTERED.
 *  (a) A asks, B checks. A opens its window for B's key, IP and a 32-byte
 *      token; B dials A pinned to A's key. The handshake runs on a second
 *      connection although B's IP is already in A's connection set; B sends
 *      the 32 bytes, A answers one byte, both ends close. Both ends report
 *      REACHED; every place, descriptor and socket of the pool is free
 *      again; the FIRST connection is the same peer object throughout (its
 *      transport counters, connection-set size and peer count are compared
 *      on every pass) and carries a message each way afterwards.
 *  (b) The same with the two identities in the other order (B asks, A
 *      checks).
 *  (c) The checker dials an address where ANOTHER identity (C) listens, with
 *      C's window open for this very checker and token: the dial is pinned
 *      to A's key and refused; C never sees the token. The window and the
 *      token fit, so only the pin keeps this from succeeding.
 *  (d) With NO window open on the asker, the checker's dial is refused as
 *      today: the checker ends NO_CONNECTION, the asker's pool never sees
 *      it (no event), and cmt_p2p_transport_accept itself answers
 *      CMT_P2P_ERR_REJECTED_FILTERED for that IP.
 *  (e) A window is open for B's IP, but for C's key: B's connection comes
 *      from the right IP and authenticates with the wrong key, with the
 *      right token. The asker closes it (OTHER_IDENTITY, naming B), the
 *      checker is NOT reached, the window stays open until its end, and the
 *      ordinary side is untouched.
 *  (i) Two nodes that check each other at the same time both reach the other
 *      (one connection per direction; the pool's transport has no
 *      one-connection-per-IP filter, a second dial to the same IP is held
 *      back by the pool).
 *  (g) A wrong token is refused (asker FAULT, checker FAULT); the window
 *      survives it, and a second dial with the right token then succeeds
 *      and closes the window.
 *  (h) A dial from another IP than the window's (C, while the window is for
 *      B) is not taken by the pool: it falls to the ordinary accept path,
 *      never reaches REACHED, and leaves the window open and unused.
 *  (f) Places: after success, failure, time-out (the asker is not polled; the
 *      checker's own time-out ends the connection while it is still in the
 *      handshake), window end and shutdown (both hosts freed in the middle
 *      of a check), the pool holds no entry, no transport slot, no inbound
 *      count and no socket, and the process's descriptor count is the one
 *      from before the case.
 *
 * ── THE SERVICE CASES (run_service; channel 0x74, twelve hosts) ───────
 *  S1  A asks four checkers at once as a stranger (mode 0): four windows
 *      are open together (seen), each dial comes from its own IP, four
 *      ANSWERs carry the observed address and the port dialed, A's own
 *      listener confirms each; the verdict is REACHABLE.
 *  S3  The same checker again within 60 s: busy (code 3), no connection.
 *  S2  As a member A is served again; with three eligible checkers the
 *      verdict is unknown, with four it is reachable.
 *  S5  Mode 1 without a record, and for a non-member: code 6.
 *  S6  A checker with addr_book_strict ON refuses a port other than 4004
 *      and then 4004 on a loopback address: code 4, no connection. What it
 *      does dial is asked of nodus_p2p_reach_routable: public IPv4 and IPv6
 *      addresses yes, loopback, private and link-local ones no, and nothing
 *      without the asker's ID (nodus 0.27.2 asked without it, so every live
 *      node refused every address). The whole way with addr_book_strict ON needs
 *      public addresses: test_light_storage.sh with STAGEF_PUBLIC_IPS=1.
 *  S7  Three strangers and one member ask one checker at once: two
 *      strangers are served, one is answered busy, the member is served.
 *  S8  The checker's check connection leaves from ANOTHER IP than the
 *      window names: the asker's ordinary transport accepts it, claims it
 *      by its key (the pool's own transport is never used), it is REACHED,
 *      and A's connection set and inbound count are as before.
 *  S9  The checker authenticates and says nothing: the asker's own time-out
 *      AFTER authentication ends its side (FAULT, timed out) and the
 *      checker answers 5.
 *      S2, S7, S8 and S9 are four dials for A at one observed address in one
 *      epoch: the limit of three is for a RECORDED address only (plan 5.8).
 *  S18 A replaces its request while B's NOTICE for the old one is on its way,
 *      and A answers a NOTICE only after B's 5 s (B sends a second one, so a
 *      READY arrives late): the check is answered and neither side ends the
 *      connection.
 *  S10 Mode 1 as a non-member: 6; as a member with a record that names
 *      another IP than the observed one: dial data (30 000 bytes, paid),
 *      then the dial: reached at the record's port, observed IP in the
 *      answer.
 *  S11 The same for a node that does not pay: refused (code 4) after the
 *      data wait, and no check connection is ever made.
 *  S19 A record B cannot even start to dial (IPv6, B's test dial source is
 *      IPv4): code 5 at once, and the request behind it is served.
 *  S12 A record that does not answer: dial, answer 1, no repeat before
 *      floor(E/4) = 6 blocks, three dials for one address, none more; three
 *      more dials for three NEW records (6 for the member); the seventh is
 *      refused; in a new epoch the counters are new; a request waiting for
 *      its repeat is dropped when its epoch ends.
 *  S14 A forged DATA_REQUEST of 100 001 bytes is not paid (the checker would
 *      have stopped the peer for unasked data).
 *  S15 A peer that does not list channel 0x74 gets nothing.
 *  S16 RECORD_REQUEST / RECORD_ANSWER: the record asked for arrives and goes
 *      through cmt_p2p_addrbook_add_signed into the asker's book.
 *  S17 The full node's own question: once per epoch per checker, again in
 *      the next epoch of the checker and, to a checker the record is pushed
 *      to, after A signed a newer record (no call from outside: the sequence
 *      number tells). The request goes only after A's record has left on the
 *      connection (B); C, D and E list no peer exchange: asked at once.
 *  S24 (step 2 of package 9: WHEN a member asks) A asks B once per epoch OF
 *      B (policy `checker_height`): not while B's height is unknown; asked once
 *      when B has committed the first block of its epoch; not again for more
 *      blocks of it, nor while A itself is an epoch further; asked again in
 *      B's next epoch; and a B an epoch AHEAD of A is asked once, for its own.
 *      A B that announces heights of its choice gets no further question: not
 *      for a height that goes back and up again, not for one more than an
 *      epoch ahead of A, not for each step of a climb from far behind; within
 *      one epoch of A it is asked.
 *  S25 A's old record names a port nobody listens on and B holds it; A signs a
 *      newer one naming its listener: nothing is asked before the newer record
 *      has left, then the answer is 0 at the NEW port, and B never dialed the
 *      old address for that request (no answer 1).
 *  S26 A holds no record of B (refused: B not bonded for A's book): answer 6; B
 *      has the record pushed once more (pushes are spaced, 300 ms here), asks
 *      again when it has left, and is dialed (answer 0).
 *  S27 A checker without a record of a member answers 6; when the record is
 *      in the book the next request dials it (answer 0).
 *  S28 The book names a record of a member that is still being verified
 *      (cmt_p2p_addrbook_verifying) until the verdict is applied.
 *  S29 The wait for it, on the real hosts: B holds an older record of A naming
 *      a port nobody listens on and is not polled while A alone signs a newer
 *      one, pushes it and, once it has left, sends the request; B's first pass
 *      reads both, queues the record for verification (the verdict comes at
 *      the start of the next pass) and `svc_tick` of the same pass meets the
 *      request: it waits. Answer 0 at the new port, no dial to the old one. The
 *      case asserts after that pass that a verification is pending, the
 *      request is held and B still has the old record, so it fails (and does
 *      not pass falsely) if B needed two reads.
 *  S30 The epoch question and a mode-0 check: with the record left and a mode-0
 *      request open (answered) the tick leaves the checker alone, the answer
 *      stays readable (nodus_p2p_reach_answers); after nodus_p2p_reach_ask_close
 *      the mode-1 question goes out. A's epoch equals B's, so a mode-0 request
 *      that counted as the question of the epoch would keep it from being asked.
 *  S31 A mode-0 request replaces an unanswered mode-1 request: after the close
 *      the question of that epoch is asked again.
 *  S37 The two halves of the payment condition together: A has the first block
 *      of an epoch, B is one block behind. B was asked in the old epoch; A asks
 *      nothing more until B has announced that block too; then ONE dial begins and ends in the new epoch, and the
 *      evidence functions of the storage reporter (nodus_stpay_note, _close,
 *      _bit) make it a good bit for that epoch and for no other.
 *      The waits of S17 and S24 to S32 are by the clock, with a condition,
 *      never by a count of passes; the only fixed times are the 600 ms in
 *      which a case watches that something does NOT happen.
 *  S32 A replaces its request while the check of the OLD one is under way (the
 *      checker is silent, then sends its token): that check ends well and
 *      confirms nothing about the new request (a forged answer to it is shown
 *      unconfirmed); the new request's own check confirms it. B holds the new
 *      request back until the old dial is over.
 *  S33 The same with an address that accepts a connection and never answers: a
 *      member that renames its address and asks again gets no second dial
 *      while the first is under way, and gets it when that one ended.
 *  S34 Three dials for one recorded address, one for another, and the first
 *      address again: refused (code 4), its three are used up.
 *  S35 A RECORD_REQUEST of a peer that is neither a member nor a checker is
 *      answered "not found" for a record B holds; as a member it gets it.
 *  S36 As S33, and the member says READY for the request that has to wait: it
 *      got no NOTICE, so B ends the connection and makes no second dial. (An
 *      honest member shows nothing here: it opens one window per address, and
 *      the first one is still open.)
 *  S20 Two strangers ask and never answer the NOTICE: after 5 s each is
 *      answered busy and its place is free, a third stranger is served; the
 *      late READY of the two costs nobody the connection. (A member in the
 *      same state is asked again: S18.)
 *  S21 Four DATA_REQUESTs of 30 000 bytes for ONE request: 90 000 bytes are
 *      paid, the fourth is refused (the bound is for the request).
 *  S22 A RECORD_REQUEST without an answer: the peer can be asked again after
 *      7 s; the answer that comes late is taken and costs nobody the
 *      connection.
 *  S13 A REQUEST of 35 bytes and a NOTICE nobody asked for each stop the peer
 *      that sent them.
 *  S23 (package 9) Four members, each with a record naming its own address,
 *      ask one checker in mode 1 at once: all four are dialed and answered
 *      0, and the end of each dial is handed to the embedder (policy
 *      `member_check`) once, with code 0, the record's number 30, the address
 *      dialed and both heights read through the `check_height` row. S1 shows a
 *      mode-0 check hands nothing over; S10 one reached dial (code 0, record
 *      1); S12 the failed dials (code 1, record 3, three of them), six dials
 *      in all for the member, and the refused seventh (code 4, no dial) is not
 *      handed over. The rows are the test's own (`pol_check_height` gives
 *      g_height + 1000, so a stamp read from the `height` row would fail).
 *  Repeat distance: epoch 24 blocks, so 6; heights are the test's own
 *  (policy row) and only rise, epoch 4 = 96..119.
 *
 *  Single-line breaks for the service cases (one at a time, the named case
 *  must FAIL):
 *   S1  nodus_p2p_reach.c nodus_p2p_reach_expect: add `slot = 0;` after its
 *       loop (every window overwrites the first).
 *   S3  svc_on_request: change `pt->t != 0 &&` to `0 &&` (no 60 s rule).
 *   S5/S10 svc_on_request mode 1: change `if (!member) {` (the one that
 *       answers NO_RECORD) to `if (0) {` (a non-member is answered from the
 *       book).
 *   S6  svc_on_request mode 0: change `strict &&` to `0 &&`;
 *       nodus_p2p_reach_routable: delete the memcpy of the ID.
 *   S7  svc_on_request: change NODUS_P2P_REACH_PLACES_OTHER in the `others`
 *       test to 3.
 *   S8  r_claim: add `return false;` as its first statement.
 *   S9  step_entry: change `if (now >= e->deadline_ns &&` to
 *       `if (c == NULL && now >= e->deadline_ns &&`.
 *   S18 ask_match: return -1 instead of `ask_was(a, id) ? 0 : -1` (the late
 *       NOTICE), or svc_on_ready: `return 0` -> `return -1` (the late READY).
 *   S19 svc_tick: change `if (rc > 0 && q->member)` to `if (rc != 0 && q->member)`
 *       (R waits, no code 5).
 *   S11 svc_on_ready: change `if (q->amplify) {` to `if (0 && q->amplify) {`
 *       (the dial comes before the data).
 *   S12 NODUS_P2P_REACH_DIALS_PER_ADDR to 4 (the 4th dial), or
 *       NODUS_P2P_REACH_DIALS_PER_MEMBER to 7 (the 7th), or in svc_tick
 *       `if (q->epoch != epoch) {` to `if (0) {` (nothing is dropped at the
 *       epoch end).
 *   S32 svc_asker_done: change `if (memcmp(own, token, sizeof(own)) == 0) {` to
 *       `if (1) {` (the old check confirms the new request).
 *   S36 svc_tick: change `if (dial_of_peer(r, q->peer)) {` to `if (0) {` (two
 *       dials for one member at once; S33 alone does not notice it).
 *   S34 quota_count: change `a = quota_addr(qt, q);` to
 *       `a = NULL; qt->n_addr = 0;` (only the last address is counted).
 *   S35 svc_on_record_request: change `(is_member(r, peer) || ...)` to `1`.
 *   No case covers that a replaced dial keeps its place among the 8 (svc_tick,
 *   `if (q->superseded) {`): that needs nine members with dials under way.
 *   S14/S21 svc_on_data_request: change `- a->paid` to `- 0` (S21: the fourth
 *       is paid), or the whole comparison to `0` (S14).
 *   S20 svc_tick R_NOTICED: change `if (q->member) {` to `if (1) {` (the
 *       silent two keep the places).
 *   S16 svc_on_record_answer: replace the add_signed call with `add = 0;`.
 *   S22 nodus_p2p_reach_ask_record: change `now - o->at_ns <` to `0 <` (never
 *       asked again), or svc_on_record_answer: `i < o->n_old` to `i < 0` (the
 *       late answer stops the peer).
 *   S17 nodus_p2p_reach_epoch_tick: replace `cep > a->asked_epoch` with `1`
 *       (asked on every pass), or `own_seq > a->rec_seq` with `0` (a newer
 *       record is not asked again).
 *   S24 nodus_p2p_reach.c checker_epoch: replace `*epoch = r->cfg.epoch_len != 0
 *       ? ch / r->cfg.epoch_len : 0;` with `*epoch = cur_epoch(r);` (the asker's
 *       own epoch: the "epoch ahead" and "next epoch of B" steps fail), or
 *       `if (!r->cfg.policy.checker_height(r->cfg.policy.ctx, id, &ch)) {` with
 *       `if (0) {` (a checker of unknown height is asked: the first step
 *       fails); `return *epoch <= mine + 1u && *epoch + 1u >= mine;`
 *       with either half alone (a checker 5 epochs ahead is asked; or one that
 *       climbs from far behind, on every step); in epoch_tick `cep > a->asked_epoch`
 *       with `cep != a->asked_epoch` (asked again when the height goes back).
 *   S25 nodus_p2p_reach.c epoch_tick: replace `if (st == NODUS_P2P_OWNREC_WAITING) {`
 *       with `if (0) {` (the request leaves before the record, B reads the
 *       older record and answers 1; the "nothing is asked before the newer
 *       record has left" step fails at once).
 *   S26 svc_on_answer: replace `a->redo = true;` with `a->redo = false;` (never
 *       asked again after 6).
 *   S27 resolve_record: in its first `answer_undialed(` replace
 *       NODUS_REACH_CODE_NO_RECORD with NODUS_REACH_CODE_REFUSED (code 4, not 6).
 *   S28 cmt_p2p_addrbook_verifying: `return true;` -> `return false;`.
 *   S29 resolve_record: delete the `if (cmt_p2p_addrbook_verifying(...)) {
 *       return 1; }` block (the request reads B's OLD record in the pass in which
 *       the new one is only queued for verification, dials the port nobody
 *       listens on: answer 1, the case fails).
 *   S30 nodus_p2p_reach.c ask_send: delete the `a->asked_epoch = prev.asked_epoch;`
 *       line and set `a->asked_epoch = epoch;` for every mode (a mode-0 request
 *       counts as the question of the epoch), or in epoch_tick delete the
 *       `if (a != NULL && !a->closed && a->mode == NODUS_REACH_MODE_OBSERVED) {`
 *       skip (the tick replaces the open mode-0 request: the answer is lost).
 *   S31 ask_send: delete `a->due = true;` (the replaced unanswered question is
 *       not asked again: the second answer never comes).
 *   S38 ask_send: `!prev.have_answer` in place of `!prev.final` (a question whose
 *       failed dial was still to be repeated is lost with its repeat: the port
 *       that is open again is not dialled in that epoch). Or
 *       nodus_p2p_reach_record_pending: drop `a->final ||`, or the comparison
 *       with a->h_at.
 *   S37 nodus_p2p_reach.c checker_epoch: `*epoch = mine;` instead of the
 *       checker's (A asks at once: B's dial counts for the epoch before, or for
 *       none).
 *   S13 nodus_p2p_host.c reach_receive: delete the stop-peer call.
 *   S10/S12/S23 nodus_p2p_reach.c svc_checker_done: change
 *       `if (q->mode == NODUS_REACH_MODE_RECORD && q->member) {` to
 *       `if (0) {` (nothing is handed over); or in report_member_check change
 *       `c.record_seq = q->rec_seq;` to `c.record_seq = 0;` (S10, S23: the
 *       record's number); or in svc_tick change
 *       `q->dial_h_ok = stamp_height(r, &q->dial_h);` to `q->dial_h_ok = true;`
 *       (S10, S23: the start height is 0).
 *   S1  svc_checker_done: change `q->mode == NODUS_REACH_MODE_RECORD && q->member`
 *       to `q->mode == NODUS_REACH_MODE_RECORD` (a stranger's mode-1 dial would
 *       be handed over; S1 itself is mode 0, so for S1 delete the mode test
 *       too: `if (1) {`).
 *
 * ── PARAMETERS ─────────────────────────────────────────────────────────
 * Release or ASan/UBSan build, no flag. allow_duplicate_ip off, PEX off
 * (on at B and A in the service cases: their address books hold records),
 * addr_book_strict off (on at S), default handshake times (3 s), the pool's
 * own time-out 1.5 s, windows of 3 s in (e, g, h: the case waits for their
 * end) and 8 s in the service cases (a few of them wait for it).
 * Ports: none fixed — each host listens on port 0 of its own 127.0.0.x
 * address (Linux routes all of 127.0.0.0/8 to loopback; R and R2 listen on
 * 0.0.0.0, and 127.0.0.9 reaches them). Running time: the first part about
 * 15 s, the service cases about 60 s (S9, S11, S12 and S10 wait for window
 * ends of 8 s and a data wait of 5 s).
 *
 * ── WHAT IT LEAVES BEHIND ──────────────────────────────────────────────
 * /tmp/test_p2p_reach_XXXXXX with one directory per host holding
 * nodus.addr_seq; removed on success (the removal is a CHECK), kept (path
 * logged) on failure.
 *
 * ── HOW IT CAN PASS FALSELY ────────────────────────────────────────────
 *  · The waits are bounded by PASSES of one nodus_p2p_host_poll per host
 *    (1 ms each), not by a clock; an expired cap is a FAIL. The pool's own
 *    time-out and the windows run on the host's monotonic clock; a machine
 *    so slow that a handshake needs more than 1.5 s fails (a) instead of
 *    passing falsely.
 *  · The refusal evidence in (d) is the checker's NO_CONNECTION, the
 *    asker's empty event list and the transport's own FILTERED answer for
 *    the same IP; it does not show which line of the accept loop closed the
 *    socket. (c) shows the pin only through the REACHED that its absence
 *    would produce (window, key and token all fit), not through a counter.
 *  · The asker's own time-out AFTER authentication (a checker that
 *    authenticates and then says nothing) is not exercised: it shares the
 *    entry deadline code with the checker's, which is.
 *  · Distinct source addresses are loopback addresses of one machine; they
 *    do not show NAT (plan T15).
 *  · Descriptor counts are compared after each case; a descriptor opened
 *    and closed inside a case is invisible.
 *
 * ── SINGLE-LINE BREAKS (apply one, rebuild, the named case must FAIL) ──
 *  (a) nodus_p2p_reach.c, step_entry, case E_SEND_ACK: change
 *          static const uint8_t ack = NODUS_P2P_REACH_ACK;
 *      to  static const uint8_t ack = 0x02;
 *      (the asker acknowledges with a byte the checker does not accept).
 *  (c) the pin is enforced twice, so two lines together:
 *      cmt_p2p_transport.c submit_job: `strcmp(claimed, c->dialed.id) != 0`
 *      -> `0`, and secret_done: `strcmp(c->remote_id, c->dialed.id) != 0`
 *      -> `0`. (Either one alone leaves the refusal in force.)
 *  (d) nodus_p2p_reach.c, win_for_ip: add `return 0;` as its first
 *      statement (the pool takes every accepted socket under window 0; the
 *      connection then ends in an ASKER event that (d) says must not exist).
 *  (e) nodus_p2p_reach.c, on_authenticated: replace
 *          strcmp(c->remote_id, e->peer) != 0
 *      with `0` (any key is accepted as the checker).
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include <arpa/inet.h>
#include <dirent.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "net/nodus_p2p_host.h"
#include "net/nodus_p2p_reach.h"
#include "crypto/nodus_sign.h"
#include "crypto/hash/qgp_sha3.h"
#include "crypto/sign/qgp_dilithium.h"
#include "crypto/enc/qgp_mlkem.h"
#include "crypto/utils/qgp_log.h"
#include "dnac/cmt_p2p_peer.h"
#include "witness/nodus_witness_storage_reporter.h"

#define LOG_TAG "TEST_P2P_REACH"

#define TEST_CH        0x7E
#define MAX_PASSES     30000
/* What a host polled alone needs to write what it queued: three times the
 * flush throttle (nodus_p2p_host.h, 100 ms). */
#define SENT_MS        300
/* The pool's own time-out in this test (header, PARAMETERS). */
#define POOL_TIMEOUT_NS (1500LL * 1000 * 1000)
/* A window kept open until its end in cases (e), (g), (h), (c). */
#define WINDOW_NS       (3000LL * 1000 * 1000)
#define EVN             64

static int g_checks = 0;

#define CHECK(cond, msg) do {                                              \
    if (!(cond)) {                                                         \
        QGP_LOG_ERROR(LOG_TAG, "CHECK failed at %s:%d: %s", __FILE__,      \
                      __LINE__, (msg));                                    \
        rc = 1;                                                            \
        goto out;                                                          \
    }                                                                      \
    g_checks++;                                                            \
} while (0)

/* ── identities ─────────────────────────────────────────────────────── */

static int ident_make(nodus_identity_t *id, uint8_t dsa_seed, uint8_t kem_coin)
{
    uint8_t seed[32];
    uint8_t coins[QGP_MLKEM1024_COINS_BYTES];

    memset(id, 0, sizeof(*id));
    memset(seed, dsa_seed, sizeof(seed));
    if (qgp_dsa87_keypair_derand(id->pk.bytes, id->sk.bytes, seed) != 0) {
        return -1;
    }
    if (qgp_sha3_512(id->pk.bytes, NODUS_PK_BYTES, id->node_id.bytes) != 0) {
        return -1;
    }
    memset(coins, kem_coin, sizeof(coins));
    if (qgp_mlkem1024_keypair_derand(id->mlkem_pk, id->mlkem_sk, coins) != 0) {
        return -1;
    }
    id->has_mlkem = true;
    return 0;
}

/* ── the ordinary channel, to show the first connection still works ─── */

#define RX_CAP 64

typedef struct {
    int     n;
    char    from[CMT_P2P_ID_CAP];
    uint8_t buf[RX_CAP];
    size_t  len;
} rx_t;

static const cmt_p2p_ch_desc_t g_test_desc[1] = { {
    .id = TEST_CH,
    .priority = 1,
    .send_queue_capacity = 4,
    .recv_buffer_capacity = 0,
    .recv_message_capacity = RX_CAP,
} };

static const cmt_p2p_ch_desc_t *t_channels(void *ctx, int *n)
{
    (void)ctx;
    *n = 1;
    return g_test_desc;
}

static void t_add_peer(void *ctx, cmt_p2p_peer_t *peer)
{
    (void)ctx;
    (void)peer;
}

static void t_remove_peer(void *ctx, cmt_p2p_peer_t *peer, int reason)
{
    (void)ctx;
    (void)peer;
    (void)reason;
}

static void t_receive(void *ctx, cmt_p2p_peer_t *src, uint8_t ch_id,
                      const uint8_t *msg, size_t len)
{
    rx_t *rx = (rx_t *)ctx;

    (void)ch_id;
    if (rx->n == 0) {
        snprintf(rx->from, sizeof(rx->from), "%s", cmt_p2p_peer_id(src));
        rx->len = len <= sizeof(rx->buf) ? len : sizeof(rx->buf);
        memcpy(rx->buf, msg, rx->len);
    }
    rx->n++;
}

/* ── nodes ──────────────────────────────────────────────────────────── */

typedef struct {
    nodus_identity_t         id;
    nodus_p2p_host_t         h;
    rx_t                     rx;
    char                     dir[256];
    char                     sid[CMT_P2P_ID_CAP];
    char                     ipstr[24];
    cmt_p2p_ip_t             ip;
    uint16_t                 port;
    bool                     built;
    nodus_p2p_reach_event_t  ev[EVN];
    int                      nev;
    int                      ev_lost;
} node_t;

#define NNODES 12
static node_t N[NNODES];

static void cfg_prod(nodus_p2p_config_t *c)
{
    nodus_p2p_config_default(c);
    c->pex = false;
    c->addr_book_strict = false;         /* the only filter off (plan T11) */
    c->allow_duplicate_ip = false;       /* production */
}

/* Build node `i`: identity, host on `ipstr`:0, dial source = its own
 * address, the reach pool, started. `persist` = "id@ip:port" or NULL. */
static int node_build(int i, const char *root, const uint8_t chain[32],
                      const char *ipstr, const char *persist)
{
    static const uint8_t chans[1] = { TEST_CH };
    node_t *n = &N[i];
    nodus_p2p_host_params_t prm;
    nodus_p2p_reach_cfg_t rcfg;
    nodus_p2p_config_t cfg;
    cmt_p2p_reactor_t r;

    memset(n, 0, sizeof(*n));
    snprintf(n->dir, sizeof(n->dir), "%s/N%d", root, i);
    snprintf(n->ipstr, sizeof(n->ipstr), "%s", ipstr);
    if (mkdir(n->dir, 0700) != 0 ||
        ident_make(&n->id, (uint8_t)(0x41 + i), (uint8_t)(0x81 + i)) != 0 ||
        cmt_p2p_pubkey_to_id(n->id.pk.bytes, n->sid) != CMT_OK ||
        !cmt_p2p_ip_parse(ipstr, strlen(ipstr), &n->ip)) {
        return -1;
    }
    cfg_prod(&cfg);
    if (persist != NULL && nodus_p2p_config_add_persistent(&cfg, persist) != 0) {
        return -1;
    }
    memset(&r, 0, sizeof(r));
    r.name = "TEST";
    r.ctx = &n->rx;
    r.get_channels = t_channels;
    r.add_peer = t_add_peer;
    r.remove_peer = t_remove_peer;
    r.receive = t_receive;
    memset(&prm, 0, sizeof(prm));
    prm.identity = &n->id;
    prm.chain_id = chain;
    prm.cfg = &cfg;
    prm.listen_ip = ipstr;
    prm.listen_port = 0;
    prm.external_ip = "";
    prm.data_path = n->dir;
    prm.seq_dir = n->dir;
    prm.open_listener = true;
    prm.channels = chans;
    prm.n_channels = 1;
    prm.reactors = &r;
    prm.n_reactors = 1;
    n->built = true;                       /* nodus_p2p_host_free is safe */
    if (nodus_p2p_host_init(&n->h, &prm) != 0 ||
        nodus_p2p_host_set_dial_source(&n->h, ipstr) != 0) {
        return -1;
    }
    memset(&rcfg, 0, sizeof(rcfg));
    rcfg.timeout_ns = POOL_TIMEOUT_NS;
    rcfg.events = true;
    if (nodus_p2p_reach_enable(&n->h, &rcfg) != 0 ||
        nodus_p2p_host_start(&n->h) != 0) {
        return -1;
    }
    n->port = nodus_p2p_host_listen_port(&n->h);
    return n->port != 0 ? 0 : -1;
}

static void node_free(int i)
{
    if (N[i].built) {
        nodus_p2p_host_free(&N[i].h);
        N[i].built = false;
    }
}

/* ── driving ────────────────────────────────────────────────────────── */

typedef bool (*pred_fn)(void *ctx);

static void collect(node_t *n)
{
    nodus_p2p_reach_event_t ev;

    while (nodus_p2p_reach_next_event(&n->h, &ev)) {
        if (n->nev < EVN) {
            n->ev[n->nev++] = ev;
        } else {
            n->ev_lost++;
        }
    }
}

/* Poll the first `count` nodes' hosts in turn (those in `mask`), collecting
 * events, until `pred` holds. `watch` (may be NULL) is called after every
 * pass and must stay true. False on the cap, a dead host or a failed watch. */
static bool drive(unsigned mask, pred_fn pred, void *ctx, pred_fn watch, void *wctx)
{
    int pass, i;

    for (pass = 0; pass < MAX_PASSES; pass++) {
        for (i = 0; i < NNODES; i++) {
            if ((mask & (1u << i)) == 0 || !N[i].built) {
                continue;
            }
            if (nodus_p2p_host_poll(&N[i].h, 1) != 0) {
                return false;
            }
            collect(&N[i]);
        }
        if (watch != NULL && !watch(wctx)) {
            return false;
        }
        if (pred(ctx)) {
            return true;
        }
    }
    return false;
}

static bool quiet(const node_t *n)
{
    nodus_p2p_reach_stats_t st;

    nodus_p2p_reach_stats(&n->h, &st);
    return st.entries == 0 && st.transport_slots == 0 &&
           st.transport_inbound == 0 && st.open_sockets == 0 &&
           !st.window_open && st.events_dropped == 0;
}

static int count_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    int n = 0;

    if (d == NULL) {
        return -1;
    }
    while (readdir(d) != NULL) {
        n++;
    }
    closedir(d);
    return n;
}

typedef struct {
    int a, b;                          /* node indexes                       */
    int na, nb;                        /* events wanted on each              */
    bool quiet_too;                    /* and both pools free                */
    bool seen_active_a, seen_active_b; /* a pool entry was observed          */
} wait_t;

static bool pred_wait(void *ctx)
{
    wait_t *w = (wait_t *)ctx;
    nodus_p2p_reach_stats_t sa, sb;

    nodus_p2p_reach_stats(&N[w->a].h, &sa);
    nodus_p2p_reach_stats(&N[w->b].h, &sb);
    if (sa.entries > 0 || sa.open_sockets > 0) {
        w->seen_active_a = true;
    }
    if (sb.entries > 0 || sb.open_sockets > 0) {
        w->seen_active_b = true;
    }
    if (N[w->a].nev < w->na || N[w->b].nev < w->nb) {
        return false;
    }
    return !w->quiet_too || (quiet(&N[w->a]) && quiet(&N[w->b]));
}

/* The ordinary side of A and B must not move: counters of both transports,
 * connection-set sizes, peer counts and the peer objects themselves. */
typedef struct {
    int a, b;
    int a_inb, a_conns, b_inb, b_conns;
    void *a_peer, *b_peer;             /* the peer object each holds         */
    const char *why;
} inv_t;

static void inv_take(inv_t *v, int a, int b)
{
    memset(v, 0, sizeof(*v));
    v->a = a;
    v->b = b;
    v->a_inb = N[a].h.t.n_inbound;
    v->a_conns = N[a].h.t.conns.n;
    v->b_inb = N[b].h.t.n_inbound;
    v->b_conns = N[b].h.t.conns.n;
    v->a_peer = cmt_p2p_peer_set_get(cmt_p2p_switch_peers(&N[a].h.sw), N[b].sid);
    v->b_peer = cmt_p2p_peer_set_get(cmt_p2p_switch_peers(&N[b].h.sw), N[a].sid);
}

static bool inv_watch(void *ctx)
{
    inv_t *v = (inv_t *)ctx;
    node_t *a = &N[v->a], *b = &N[v->b];

    if (a->h.t.n_inbound != v->a_inb || b->h.t.n_inbound != v->b_inb) {
        v->why = "an ordinary transport's inbound count moved";
    } else if (a->h.t.conns.n != v->a_conns || b->h.t.conns.n != v->b_conns) {
        v->why = "an ordinary connection set changed size";
    } else if (nodus_p2p_host_peer_count(&a->h) != 1 ||
               nodus_p2p_host_peer_count(&b->h) != 1) {
        v->why = "a peer count is not 1";
    } else if (cmt_p2p_peer_set_get(cmt_p2p_switch_peers(&a->h.sw), b->sid) != v->a_peer ||
               cmt_p2p_peer_set_get(cmt_p2p_switch_peers(&b->h.sw), a->sid) != v->b_peer) {
        v->why = "the first connection is no longer the same peer";
    }
    return v->why == NULL;
}

static bool pred_linked(void *ctx)
{
    inv_t *v = (inv_t *)ctx;

    return nodus_p2p_host_has_peer(&N[v->a].h, N[v->b].sid) &&
           nodus_p2p_host_has_peer(&N[v->b].h, N[v->a].sid);
}

typedef struct {
    int a, b;
} rx_pair_t;

static bool pred_rx(void *ctx)
{
    rx_pair_t *p = (rx_pair_t *)ctx;

    return N[p->a].rx.n >= 1 && N[p->b].rx.n >= 1;
}

static void reset_events(void)
{
    int i;

    for (i = 0; i < NNODES; i++) {
        N[i].nev = 0;
        N[i].ev_lost = 0;
    }
}

static void rmrf(const char *root)
{
    static const char *const files[] = { "nodus.addr_seq", "nodus.addr_seq.tmp",
                                         "p2p_addrbook.pb", "p2p_addrbook.pb.tmp" };
    static const char part[2] = { 'N', 'S' };      /* node_build, svc_build */
    char p[512];
    size_t k, f;
    int i;

    for (k = 0; k < sizeof(part); k++) {
        for (i = 0; i < NNODES; i++) {
            for (f = 0; f < sizeof(files) / sizeof(files[0]); f++) {
                snprintf(p, sizeof(p), "%s/%c%d/%s", root, part[k], i, files[f]);
                (void)unlink(p);
            }
            snprintf(p, sizeof(p), "%s/%c%d", root, part[k], i);
            (void)rmdir(p);
        }
    }
}

static cmt_p2p_netaddr_t addr_of(int i)
{
    cmt_p2p_netaddr_t na;

    memset(&na, 0, sizeof(na));
    (void)cmt_p2p_netaddr_new(N[i].sid, &N[i].ip, N[i].port, &na);
    return na;
}

static void token_make(uint8_t t[NODUS_P2P_REACH_TOKEN_LEN], uint8_t k)
{
    int i;

    for (i = 0; i < NODUS_P2P_REACH_TOKEN_LEN; i++) {
        t[i] = (uint8_t)(k + 7 * i);
    }
}

/* One ordinary message each way over the FIRST connection. */
static const char *ordinary_traffic(int a, int b)
{
    static const uint8_t ab[5] = { 1, 2, 3, 4, 5 };
    static const uint8_t ba[3] = { 9, 8, 7 };
    rx_pair_t p = { a, b };

    memset(&N[a].rx, 0, sizeof(N[a].rx));
    memset(&N[b].rx, 0, sizeof(N[b].rx));
    if (!nodus_p2p_host_send(&N[a].h, N[b].sid, TEST_CH, ab, sizeof(ab)) ||
        !nodus_p2p_host_send(&N[b].h, N[a].sid, TEST_CH, ba, sizeof(ba))) {
        return "the first connection would not take a message";
    }
    if (!drive((1u << a) | (1u << b), pred_rx, &p, NULL, NULL)) {
        return "the first connection no longer carries traffic";
    }
    if (N[b].rx.len != sizeof(ab) || memcmp(N[b].rx.buf, ab, sizeof(ab)) != 0 ||
        strcmp(N[b].rx.from, N[a].sid) != 0 ||
        N[a].rx.len != sizeof(ba) || memcmp(N[a].rx.buf, ba, sizeof(ba)) != 0 ||
        strcmp(N[a].rx.from, N[b].sid) != 0) {
        return "a message over the first connection arrived changed";
    }
    return NULL;
}

/* The two hosts' own transports refuse a second ordinary connection from
 * the other's IP, exactly as in production. */
static bool filtered(int host, int from)
{
    int slot = -1;
    uint64_t gen = 0;
    int inb = N[host].h.t.n_inbound;
    int rc = cmt_p2p_transport_accept(&N[host].h.t, &N[from].ip, 55555, 0, &slot, &gen);

    return rc == CMT_P2P_ERR_REJECTED_FILTERED && N[host].h.t.n_inbound == inb;
}

/* ══ the service: channel 0x74, the complete check ═══════════════════════
 *
 * Twelve hosts, each on its own 127.0.0.x, production filters:
 *   A asker (persistent peers B C D E S O), PEX on (it keeps a received record)
 *   B checker, PEX on (its book holds the records the test injects)
 *   C D E checkers; S a checker with addr_book_strict ON
 *   F G H strangers asking B
 *   R  asker listening on 0.0.0.0, pays the dial data
 *   R2 asker listening on 0.0.0.0, does NOT pay
 *   O  an "older" node: no channel 0x74
 */
enum { SA = 0, SB, SC, SD, SE, SF, SG, SH, SS, SR, SR2, SO };

static const char *const SIP[NNODES] = {
    "127.0.0.2", "127.0.0.3", "127.0.0.4", "127.0.0.5", "127.0.0.6", "127.0.0.7",
    "127.0.0.8", "127.0.0.11", "127.0.0.10", "127.0.0.12", "127.0.0.13", "127.0.0.15" };
/* the address the records of R and R2 name: both hosts listen on 0.0.0.0, so
 * it reaches them, and it is not the IP their connection comes from */
#define REC_IP "127.0.0.9"
/* a check epoch of 24 blocks: the repeat distance is floor(24 / 4) = 6 */
#define SVC_EPOCH_LEN 24

static bool g_is_member[NNODES];
static bool g_is_checker[NNODES];
static uint64_t g_height = 96;               /* epoch 4 = 96..119 */
/* A height of host i's own, where a case needs two nodes at different heights
 * (S37); 0 = g_height, and the dial's stamps are then g_height + CHECK_BASE. */
static uint64_t g_own_height[NNODES];

static uint64_t own_height_of(const void *ctx)
{
    int i;

    for (i = 0; i < NNODES; i++) {
        if (ctx == (const void *)&N[i]) {
            return g_own_height[i];
        }
    }
    return 0;
}

/* The rows of package 9 (light storage plan 5.8): the end of a dial for a
 * member's mode-1 request. pol_check_height stamps with g_height + CHECK_BASE,
 * a different number than the `height` row gives, so that the cases show which
 * row the stamps come from. Every call is recorded (any host); new_case clears
 * the list. */
#define CHECK_BASE 1000
#define MC_CAP     64
static nodus_p2p_reach_check_t g_mc[MC_CAP];
static int g_mc_n;
static int g_check_height_calls;

static bool pol_check_height(void *ctx, uint64_t *h)
{
    const uint64_t own = own_height_of(ctx);

    g_check_height_calls++;
    *h = own != 0 ? own : g_height + CHECK_BASE;
    return true;
}

static void pol_member_check(void *ctx, const nodus_p2p_reach_check_t *c)
{
    (void)ctx;
    if (g_mc_n < MC_CAP) {
        g_mc[g_mc_n++] = *c;
    }
}

static int idx_of(const char *id)
{
    int i;

    for (i = 0; i < NNODES; i++) {
        if (N[i].sid[0] != '\0' && strcmp(N[i].sid, id) == 0) {
            return i;
        }
    }
    return -1;
}

static bool pol_member(void *ctx, const char *id)
{
    int i = idx_of(id);

    (void)ctx;
    return i >= 0 && g_is_member[i];
}

static bool pol_checker(void *ctx, const char *id)
{
    int i = idx_of(id);

    (void)ctx;
    return i >= 0 && g_is_checker[i];
}

static uint64_t pol_height(void *ctx)
{
    const uint64_t own = own_height_of(ctx);

    return own != 0 ? own : g_height;
}

/* The height each node is known to have COMMITTED, as the asker's policy row
 * `checker_height` reads it (0 = not known). A test sets it per checker. */
static uint64_t g_ch_height[NNODES];

static bool pol_checker_height(void *ctx, const char *id, uint64_t *h)
{
    int i = idx_of(id);

    (void)ctx;
    if (i < 0 || g_ch_height[i] == 0) {
        return false;
    }
    *h = g_ch_height[i];
    return true;
}

/* A node the chain does not bond (for the address books): its pushed record
 * is refused (CMT_P2P_AB_ERR_NOT_BONDED). */
static bool g_unbonded[NNODES];

static bool pol_bonded_pubkey(void *ctx, const char *id,
                              uint8_t pk[QGP_DSA87_PUBLICKEYBYTES])
{
    int i = idx_of(id);

    (void)ctx;
    if (i < 0 || g_unbonded[i]) {
        return false;
    }
    memcpy(pk, N[i].id.pk.bytes, QGP_DSA87_PUBLICKEYBYTES);
    return true;
}

typedef struct {
    const char *listen;      /* NULL = the node's own address               */
    int         npersist;
    int         persist[6];  /* node indexes this node dials                */
    bool        strict;      /* addr_book_strict ON                         */
    bool        pex;
    bool        pay;
    bool        channel;     /* carries 0x74 and runs the service           */
} spec_t;

static int svc_build(int i, const char *root, const uint8_t chain[32],
                     const spec_t *s)
{
    static const uint8_t chans[1] = { TEST_CH };
    node_t *n = &N[i];
    nodus_p2p_host_params_t prm;
    nodus_p2p_reach_cfg_t rcfg;
    nodus_p2p_config_t cfg;
    cmt_p2p_reactor_t r;
    char persist[CMT_P2P_NETADDR_STR_MAX];
    int k;

    memset(n, 0, sizeof(*n));
    /* "S": the first part's nodes left their directories "N0".."N4" */
    snprintf(n->dir, sizeof(n->dir), "%s/S%d", root, i);
    snprintf(n->ipstr, sizeof(n->ipstr), "%s", SIP[i]);
    if (mkdir(n->dir, 0700) != 0 ||
        ident_make(&n->id, (uint8_t)(0x61 + i), (uint8_t)(0xa1 + i)) != 0 ||
        cmt_p2p_pubkey_to_id(n->id.pk.bytes, n->sid) != CMT_OK ||
        !cmt_p2p_ip_parse(SIP[i], strlen(SIP[i]), &n->ip)) {
        return -1;
    }
    cfg_prod(&cfg);
    cfg.pex = s->pex;
    cfg.addr_book_strict = s->strict;
    for (k = 0; k < s->npersist; k++) {
        snprintf(persist, sizeof(persist), "%s@%s:%u", N[s->persist[k]].sid,
                 N[s->persist[k]].ipstr, (unsigned)N[s->persist[k]].port);
        if (nodus_p2p_config_add_persistent(&cfg, persist) != 0) {
            return -1;
        }
    }
    memset(&r, 0, sizeof(r));
    r.name = "TEST";
    r.ctx = &n->rx;
    r.get_channels = t_channels;
    r.add_peer = t_add_peer;
    r.remove_peer = t_remove_peer;
    r.receive = t_receive;
    memset(&prm, 0, sizeof(prm));
    prm.identity = &n->id;
    prm.chain_id = chain;
    prm.cfg = &cfg;
    prm.listen_ip = s->listen != NULL ? s->listen : SIP[i];
    prm.listen_port = 0;
    prm.external_ip = "";
    prm.data_path = n->dir;
    prm.seq_dir = n->dir;
    prm.open_listener = true;
    prm.channels = chans;
    prm.n_channels = 1;
    prm.reactors = &r;
    prm.n_reactors = 1;
    prm.reach_channel = s->channel;
    prm.policy.bonded_pubkey = pol_bonded_pubkey;
    n->built = true;
    if (nodus_p2p_host_init(&n->h, &prm) != 0 ||
        nodus_p2p_host_set_dial_source(&n->h, SIP[i]) != 0) {
        return -1;
    }
    if (s->channel) {
        memset(&rcfg, 0, sizeof(rcfg));
        rcfg.timeout_ns = POOL_TIMEOUT_NS;
        rcfg.events = true;
        rcfg.policy.ctx = n;
        rcfg.policy.is_member = pol_member;
        rcfg.policy.is_checker = pol_checker;
        rcfg.policy.height = pol_height;
        rcfg.policy.check_height = pol_check_height;
        rcfg.policy.member_check = pol_member_check;
        rcfg.policy.checker_height = pol_checker_height;
        rcfg.epoch_len = SVC_EPOCH_LEN;
        rcfg.checker = true;
        rcfg.pay_data = s->pay;
        if (nodus_p2p_reach_enable(&n->h, &rcfg) != 0) {
            return -1;
        }
    }
    if (nodus_p2p_host_start(&n->h) != 0) {
        return -1;
    }
    n->port = nodus_p2p_host_listen_port(&n->h);
    return n->port != 0 ? 0 : -1;
}

/* ── waiting on events ──────────────────────────────────────────────── */

typedef struct {
    int       node;          /* -1 ends the list                            */
    int       kind;          /* nodus_p2p_reach_ev_kind_t                   */
    int       code;          /* -1 = any                                    */
    int       role;          /* 0 = any (EV_CHECK only)                     */
    int       peer;          /* node index of event.peer_id, -1 = any       */
    int       min;           /* at least this many                          */
} evwant_t;

static int ev_count(int node, int kind, int code, int role, int peer)
{
    int i, n = 0;

    for (i = 0; i < N[node].nev; i++) {
        const nodus_p2p_reach_event_t *e = &N[node].ev[i];

        if ((int)e->kind != kind || (code >= 0 && (int)e->code != code) ||
            (role != 0 && (int)e->role != role) ||
            (peer >= 0 && strcmp(e->peer_id, N[peer].sid) != 0)) {
            continue;
        }
        n++;
    }
    return n;
}

static bool pred_evwant(void *ctx)
{
    const evwant_t *w = (const evwant_t *)ctx;

    for (; w->node >= 0; w++) {
        if (ev_count(w->node, w->kind, w->code, w->role, w->peer) < w->min) {
            return false;
        }
    }
    return true;
}

static bool pred_all_quiet(void *ctx)
{
    int i;

    (void)ctx;
    for (i = 0; i < NNODES; i++) {
        if (N[i].built && N[i].h.reach != NULL) {
            nodus_p2p_reach_stats_t st;

            nodus_p2p_reach_stats(&N[i].h, &st);
            if (st.entries != 0 || st.transport_slots != 0 ||
                st.transport_inbound != 0 || st.open_sockets != 0 ||
                st.windows != 0 || st.dialing != 0 || st.events_dropped != 0) {
                return false;
            }
        }
    }
    return true;
}

/* All the waits of the pass in one: the events wanted, and every pool free. */
typedef struct {
    const evwant_t *want;
    bool            quiet;
} wait2_t;

static bool pred_wait2(void *ctx)
{
    const wait2_t *w = (const wait2_t *)ctx;

    return pred_evwant((void *)w->want) && (!w->quiet || pred_all_quiet(NULL));
}

/* What the pass saw of the pools while it ran. */
static int g_max_windows[NNODES];
static int g_max_slots[NNODES];

static bool watch_pools(void *ctx)
{
    int i;

    (void)ctx;
    for (i = 0; i < NNODES; i++) {
        if (N[i].built && N[i].h.reach != NULL) {
            nodus_p2p_reach_stats_t st;

            nodus_p2p_reach_stats(&N[i].h, &st);
            if (st.windows > g_max_windows[i]) {
                g_max_windows[i] = st.windows;
            }
            if (st.transport_slots > g_max_slots[i]) {
                g_max_slots[i] = st.transport_slots;
            }
        }
    }
    return true;
}

/* S7: the three strangers have each been answered. */
static bool pred_three_answers(void *ctx)
{
    (void)ctx;
    return ev_count(SF, NODUS_P2P_REACH_EV_ANSWER, -1, 0, SB) +
           ev_count(SG, NODUS_P2P_REACH_EV_ANSWER, -1, 0, SB) +
           ev_count(SH, NODUS_P2P_REACH_EV_ANSWER, -1, 0, SB) >= 3;
}

static unsigned all_mask(void)
{
    unsigned m = 0;
    int i;

    for (i = 0; i < NNODES; i++) {
        if (N[i].built) {
            m |= 1u << i;
        }
    }
    return m;
}

static void new_case(void)
{
    int i;

    reset_events();
    g_mc_n = 0;
    for (i = 0; i < NNODES; i++) {
        g_max_windows[i] = 0;
        g_max_slots[i] = 0;
    }
}

/* How many member-check rows name `who` with this code (-1: any) and record
 * number (0: any). */
static int mc_count(int who, int code, uint64_t seq)
{
    int i, n = 0;

    for (i = 0; i < g_mc_n; i++) {
        if (strcmp(g_mc[i].peer_id, N[who].sid) == 0 &&
            (code < 0 || (int)g_mc[i].code == code) &&
            (seq == 0 || g_mc[i].record_seq == seq)) {
            n++;
        }
    }
    return n;
}

/* The row of `who` that is the nth (0-based) of its dials. */
static const nodus_p2p_reach_check_t *mc_nth(int who, int n)
{
    int i;

    for (i = 0; i < g_mc_n; i++) {
        if (strcmp(g_mc[i].peer_id, N[who].sid) == 0 && n-- == 0) {
            return &g_mc[i];
        }
    }
    return NULL;
}

/* A fixed number of passes of every host (nothing is waited FOR: used to
 * let sent bytes travel, and to show that something does NOT happen). */
static void spin(int passes)
{
    int p, i;

    for (p = 0; p < passes; p++) {
        for (i = 0; i < NNODES; i++) {
            if (N[i].built) {
                (void)nodus_p2p_host_poll(&N[i].h, 1);
                collect(&N[i]);
            }
        }
    }
}

/* ONE host is polled for `ms` by the clock (a message waits for the
 * connection's flush throttle, 100 ms, before it is written; the number of
 * passes says nothing about that: a busy host's pass ends at once). */
static void poll_alone(int node, int ms)
{
    struct timespec t0, t1;

    (void)clock_gettime(CLOCK_MONOTONIC, &t0);
    do {
        (void)nodus_p2p_host_poll(&N[node].h, 1);
        collect(&N[node]);
        (void)clock_gettime(CLOCK_MONOTONIC, &t1);
    } while ((t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000 < ms);
}

/* Every host but `except` (-1 = every host) is polled for `ms` by the clock. */
static void poll_but(int except, int ms)
{
    struct timespec t0, t1;
    int i;

    (void)clock_gettime(CLOCK_MONOTONIC, &t0);
    do {
        for (i = 0; i < NNODES; i++) {
            if (i != except && N[i].built) {
                (void)nodus_p2p_host_poll(&N[i].h, 1);
                collect(&N[i]);
            }
        }
        (void)clock_gettime(CLOCK_MONOTONIC, &t1);
    } while ((t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000 < ms);
}

/* The checker `node` holds `n` requests. */
typedef struct {
    int node, n;
} holds_t;

static bool pred_holds(void *ctx)
{
    const holds_t *x = ctx;
    nodus_p2p_reach_stats_t st;

    nodus_p2p_reach_stats(&N[x->node].h, &st);
    return st.requests == x->n;
}

static void ip16_of(const cmt_p2p_ip_t *ip, uint8_t out[NODUS_REACH_IP_LEN])
{
    uint8_t v4[4];

    memset(out, 0, NODUS_REACH_IP_LEN);
    if (cmt_p2p_ip_to4(ip, v4)) {
        out[10] = 0xff;
        out[11] = 0xff;
        memcpy(out + 12, v4, 4);
    }
}

/* The first event of `kind` on `node` that names `peer` (and `code`). */
static const nodus_p2p_reach_event_t *find_ev(int node, int kind, int code, int peer)
{
    int i;

    for (i = 0; i < N[node].nev; i++) {
        const nodus_p2p_reach_event_t *e = &N[node].ev[i];

        if ((int)e->kind == kind && (code < 0 || (int)e->code == code) &&
            (peer < 0 || strcmp(e->peer_id, N[peer].sid) == 0)) {
            return e;
        }
    }
    return NULL;
}

/* A signed address record of node `who` naming REC_IP:`port`, `seq`. */
static const char *g_rec_ip = REC_IP;          /* the IP the next record names */

static int make_record(int who, uint16_t port, uint64_t seq, const uint8_t chain[32],
                       uint8_t rec[CMT_P2P_ADDR_REC_SIZE])
{
    uint8_t fp[QGP_SHA3_512_DIGEST_LENGTH];
    cmt_p2p_ip_t ip;
    nodus_sig_t sig;

    if (!cmt_p2p_ip_parse(g_rec_ip, strlen(g_rec_ip), &ip) ||
        qgp_sha3_512(N[who].id.pk.bytes, NODUS_PK_BYTES, fp) != 0 ||
        cmt_p2p_addr_rec_payload(chain, fp, &ip, port, seq, rec) != CMT_OK ||
        nodus_sign_witness_addr(&sig, rec, CMT_P2P_ADDR_REC_PAYLOAD_SIZE,
                                &N[who].id.sk) != 0) {
        return -1;
    }
    memcpy(rec + CMT_P2P_ADDR_REC_PAYLOAD_SIZE, sig.bytes, CMT_P2P_ADDR_REC_SIG_SIZE);
    return 0;
}

typedef struct {
    int      book_node;
    int      who;
    uint64_t seq;
} recwait_t;

static bool pred_record_in_book(void *ctx)
{
    const recwait_t *w = (const recwait_t *)ctx;
    uint64_t seq = 0;
    const uint8_t *rec;

    if (N[w->book_node].h.book == NULL) {
        return false;
    }
    rec = cmt_p2p_addrbook_record(N[w->book_node].h.book, N[w->who].sid, &seq);
    return rec != NULL && seq == w->seq;
}

/* Put `who`'s record (REC_IP:port, seq) into `book_node`'s address book the
 * way a received one goes in, and wait until it is held. */
static const char *inject_record(int book_node, int who, uint16_t port, uint64_t seq,
                                 const uint8_t chain[32])
{
    static uint8_t rec[CMT_P2P_ADDR_REC_SIZE];
    cmt_p2p_netaddr_t src;
    recwait_t w;
    int arc;

    if (make_record(who, port, seq, chain, rec) != 0) {
        return "could not build a record";
    }
    if (cmt_p2p_netaddr_new(N[who].sid, &N[who].ip, N[who].port, &src) != CMT_OK) {
        return "source address";
    }
    arc = cmt_p2p_addrbook_add_signed(N[book_node].h.book, NULL, &src, rec,
                                      CMT_P2P_ADDR_REC_SIZE, NULL);
    if (arc != CMT_P2P_AB_OK && arc != CMT_P2P_AB_PENDING) {
        return "the address book refused the record";
    }
    w.book_node = book_node;
    w.who = who;
    w.seq = seq;
    if (!drive(all_mask(), pred_record_in_book, &w, NULL, NULL)) {
        return "the record did not reach the address book";
    }
    return NULL;
}

/* ── the asker's cases (S17, S24 to S27): waits by the clock ───────────── */

/* The longest any of these cases waits for a condition. A wait ends when its
 * condition holds; this is only the bound whose expiry fails the case (the
 * machine is shared and slow). */
#define ASK_WAIT_MS   60000
/* How long a case watches that something does NOT happen. */
#define ASK_QUIET_MS  600
/* The peer exchange period of A and B in these cases: a record is pushed again
 * after it (default 30 s), and a receiver tolerates one push in a third of it. */
#define ASK_PEX_PERIOD_NS (300LL * 1000 * 1000)

static long ms_since(const struct timespec *t0)
{
    struct timespec t1;

    (void)clock_gettime(CLOCK_MONOTONIC, &t1);
    return (long)((t1.tv_sec - t0->tv_sec) * 1000 + (t1.tv_nsec - t0->tv_nsec) / 1000000);
}

/* Poll the hosts in `mask`, collecting events, until `pred` holds or `ms` ms
 * have passed. False = the condition never came. */
static bool drive_ms(unsigned mask, pred_fn pred, void *ctx, long ms)
{
    struct timespec t0;
    int i;

    (void)clock_gettime(CLOCK_MONOTONIC, &t0);
    do {
        for (i = 0; i < NNODES; i++) {
            if ((mask & (1u << i)) != 0 && N[i].built) {
                if (nodus_p2p_host_poll(&N[i].h, 1) != 0) {
                    return false;
                }
                collect(&N[i]);
            }
        }
        if (pred(ctx)) {
            return true;
        }
    } while (ms_since(&t0) < ms);
    return false;
}

/* Asker `from`: its CURRENT own record has left on the connection to `to`. */
typedef struct {
    int from, to;
} own_t;

static bool pred_own_left(void *ctx)
{
    const own_t *o = (const own_t *)ctx;

    return nodus_p2p_host_own_record_state(&N[o->from].h, N[o->to].sid, NULL) ==
           NODUS_P2P_OWNREC_LEFT;
}

/* `asker` has `min` answers (code `code`, -1 = any) from `checker`; with
 * `tick` the asker's epoch tick runs on every pass (it asks only when its
 * rules say so). */
typedef struct {
    int  asker, checker, code, min;
    bool tick;
} ans_t;

static bool pred_ans(void *ctx)
{
    const ans_t *a = (const ans_t *)ctx;

    if (a->tick) {
        nodus_p2p_reach_epoch_tick(&N[a->asker].h);
    }
    return ev_count(a->asker, NODUS_P2P_REACH_EV_ANSWER, a->code, 0, a->checker) >= a->min;
}

/* Run `asker`'s epoch tick on every pass and poll everybody for `ms` ms. */
static void tick_for(int asker, long ms)
{
    struct timespec t0;
    int i;

    (void)clock_gettime(CLOCK_MONOTONIC, &t0);
    do {
        nodus_p2p_reach_epoch_tick(&N[asker].h);
        for (i = 0; i < NNODES; i++) {
            if (N[i].built) {
                (void)nodus_p2p_host_poll(&N[i].h, 1);
                collect(&N[i]);
            }
        }
    } while (ms_since(&t0) < ms);
}

/* The book of `book` holds the record of `who` that `who` signed last. */
typedef struct {
    int book, who;
} heldrec_t;

/* `node` has `entries` check connections, holds `requests` requests and has
 * `dialing` dials under way (-1 = any). */
typedef struct {
    int node, entries, requests, dialing;
} pool_t;

static bool pred_gone(void *ctx)
{
    const inv_t *v = (const inv_t *)ctx;

    return !nodus_p2p_host_has_peer(&N[v->a].h, N[v->b].sid);
}

static bool pred_pool(void *ctx)
{
    const pool_t *w = (const pool_t *)ctx;
    nodus_p2p_reach_stats_t s;

    nodus_p2p_reach_stats(&N[w->node].h, &s);
    return (w->entries < 0 || s.entries == w->entries) &&
           (w->requests < 0 || s.requests == w->requests) &&
           (w->dialing < 0 || s.dialing == w->dialing);
}

/* The answer `asker` holds of `checker`; false when it holds none. */
static bool answer_of(int asker, int checker, nodus_reach_answer_t *out)
{
    nodus_reach_answer_t a[32];
    int i, n = nodus_p2p_reach_answers(&N[asker].h, a, 32);

    for (i = 0; i < n; i++) {
        if (strcmp(a[i].checker, N[checker].sid) == 0) {
            *out = a[i];
            return true;
        }
    }
    return false;
}

/* A plain TCP listener that accepts (the kernel does) and never says a word.
 * @return its socket, -1; its port in *port. */
static int mute_listener(const char *ip, uint16_t *port)
{
    struct sockaddr_in sa;
    socklen_t sl = sizeof(sa);
    int fd = socket(AF_INET, SOCK_STREAM, 0);

    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    if (fd < 0 || inet_pton(AF_INET, ip, &sa.sin_addr) != 1 ||
        bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(fd, 8) != 0 ||
        getsockname(fd, (struct sockaddr *)&sa, &sl) != 0) {
        if (fd >= 0) {
            (void)close(fd);
        }
        return -1;
    }
    *port = ntohs(sa.sin_port);
    return fd;
}

static bool pred_held_current(void *ctx)
{
    const heldrec_t *w = (const heldrec_t *)ctx;
    uint64_t seq = 0;

    return N[w->book].h.book != NULL && N[w->who].h.own_seq != 0 &&
           cmt_p2p_addrbook_record(N[w->book].h.book, N[w->who].sid, &seq) != NULL &&
           seq == N[w->who].h.own_seq;
}

static bool pred_not_verifying(void *ctx)
{
    const heldrec_t *w = (const heldrec_t *)ctx;

    return !cmt_p2p_addrbook_verifying(N[w->book].h.book, N[w->who].sid);
}

static void set_ch_all(uint64_t h)
{
    g_ch_height[SB] = g_ch_height[SC] = g_ch_height[SD] = g_ch_height[SE] = h;
}

static bool pred_all_linked(void *ctx)
{
    const int(*l)[2] = (const int(*)[2])ctx;

    for (; (*l)[0] >= 0; l++) {
        if (!nodus_p2p_host_has_peer(&N[(*l)[0]].h, N[(*l)[1]].sid) ||
            !nodus_p2p_host_has_peer(&N[(*l)[1]].h, N[(*l)[0]].sid)) {
            return false;
        }
    }
    return true;
}

/* S13: B lost H and lost G, each seen on some pass. */
typedef struct {
    bool h, g;
} stopped_t;

static bool pred_stopped(void *ctx)
{
    stopped_t *s = (stopped_t *)ctx;

    s->h = s->h || !nodus_p2p_host_has_peer(&N[SB].h, N[SH].sid);
    s->g = s->g || !nodus_p2p_host_has_peer(&N[SB].h, N[SG].sid);
    return s->h && s->g;
}

static int run_service(const char *root, const uint8_t chain[32])
{
    static const int links[][2] = {
        { SA, SB }, { SA, SC }, { SA, SD }, { SA, SE }, { SA, SS }, { SA, SO },
        { SF, SB }, { SG, SB }, { SH, SB }, { SR, SB }, { SR2, SB }, { -1, -1 } };
    int rc = 0, fd_svc, i;
    spec_t sp;
    wait2_t w2;
    evwant_t want[8];
    uint8_t aip[NODUS_REACH_IP_LEN];
    uint8_t rid[NODUS_REACH_ID_LEN];
    const nodus_p2p_reach_event_t *ev;
    int base_inb, base_conns;
    stopped_t gone;
    uint16_t closed_port = 1;                 /* nothing listens there */
    int unserved = -1;                        /* S7: the stranger answered busy */
    nodus_p2p_reach_stats_t st;

    /* ── setup ── */
    memset(&sp, 0, sizeof(sp));
    sp.channel = true;
    sp.pex = true;                            /* B: its book holds records */
    CHECK(svc_build(SB, root, chain, &sp) == 0, "svc: host B");
    sp.pex = false;
    CHECK(svc_build(SC, root, chain, &sp) == 0, "svc: host C");
    CHECK(svc_build(SD, root, chain, &sp) == 0, "svc: host D");
    CHECK(svc_build(SE, root, chain, &sp) == 0, "svc: host E");
    sp.strict = true;
    CHECK(svc_build(SS, root, chain, &sp) == 0, "svc: host S (addr_book_strict on)");
    sp.strict = false;
    sp.channel = false;
    CHECK(svc_build(SO, root, chain, &sp) == 0, "svc: host O (no channel 0x74)");
    sp.channel = true;
    sp.pex = true;                            /* A keeps a received record */
    sp.npersist = 6;
    sp.persist[0] = SB; sp.persist[1] = SC; sp.persist[2] = SD;
    sp.persist[3] = SE; sp.persist[4] = SS; sp.persist[5] = SO;
    CHECK(svc_build(SA, root, chain, &sp) == 0, "svc: host A");
    sp.pex = false;
    sp.npersist = 1;
    sp.persist[0] = SB;
    CHECK(svc_build(SF, root, chain, &sp) == 0, "svc: host F");
    CHECK(svc_build(SG, root, chain, &sp) == 0, "svc: host G");
    CHECK(svc_build(SH, root, chain, &sp) == 0, "svc: host H");
    sp.listen = "0.0.0.0";
    sp.pay = true;
    CHECK(svc_build(SR, root, chain, &sp) == 0, "svc: host R (pays dial data)");
    sp.pay = false;
    CHECK(svc_build(SR2, root, chain, &sp) == 0, "svc: host R2 (does not pay)");
    CHECK(drive(all_mask(), pred_all_linked, (void *)links, NULL, NULL), "svc: linked");
    for (i = 0; i < NNODES; i++) {
        CHECK(!N[i].h.cfg.allow_duplicate_ip, "svc: production filter");
    }
    g_is_checker[SB] = g_is_checker[SC] = g_is_checker[SD] = g_is_checker[SE] = true;
    ip16_of(&N[SA].ip, aip);
    base_inb = N[SA].h.t.n_inbound;
    base_conns = N[SA].h.t.conns.n;
    fd_svc = count_fds();

    /* ── S1: A asks four checkers at once, as a stranger: four windows ── */
    new_case();
    for (i = SB; i <= SE; i++) {
        CHECK(nodus_p2p_reach_ask(&N[SA].h, N[i].sid, NODUS_REACH_MODE_OBSERVED,
                                  N[SA].port, NULL) == 0, "S1: ask");
    }
    memset(want, 0, sizeof(want));
    for (i = 0; i < 4; i++) {
        want[i].node = SA;
        want[i].kind = NODUS_P2P_REACH_EV_ANSWER;
        want[i].code = 0;
        want[i].peer = SB + i;
        want[i].min = 1;
    }
    want[4].node = -1;
    w2.want = want;
    w2.quiet = true;
    CHECK(drive(all_mask(), pred_wait2, &w2, watch_pools, NULL), "S1: the four answers");
    for (i = SB; i <= SE; i++) {
        ev = find_ev(SA, NODUS_P2P_REACH_EV_ANSWER, 0, i);
        CHECK(ev != NULL && memcmp(ev->ip, aip, 16) == 0 && ev->port == N[SA].port,
              "S1: the answer names the observed address and the port dialed");
        CHECK(ev_count(SA, NODUS_P2P_REACH_EV_CHECK, 0, NODUS_P2P_REACH_ASKER, i) == 1,
              "S1: A's own listener saw that checker's connection");
    }
    CHECK(g_max_windows[SA] >= 2, "S1: several windows were open at once");
    CHECK(nodus_p2p_reach_verdict(&N[SA].h, aip, N[SA].port) ==
              NODUS_REACH_VERDICT_REACHABLE, "S1: four checkers: reachable");
    CHECK(count_fds() == fd_svc, "S1: no descriptor left");
    CHECK(N[SA].h.t.n_inbound == base_inb && N[SA].h.t.conns.n == base_conns,
          "S1: A's ordinary side did not move");
    CHECK(g_mc_n == 0 && g_check_height_calls == 0,
          "S1: a mode-0 check hands nothing over (the payment evidence is mode 1 only)");

    /* ── S3: a stranger is served once in 60 s: busy ── */
    new_case();
    CHECK(nodus_p2p_reach_ask(&N[SA].h, N[SB].sid, NODUS_REACH_MODE_OBSERVED,
                              N[SA].port, NULL) == 0, "S3: ask again");
    memset(want, 0, sizeof(want));
    want[0].node = SA; want[0].kind = NODUS_P2P_REACH_EV_ANSWER; want[0].code = 3;
    want[0].peer = SB; want[0].min = 1;
    want[1].node = -1;
    w2.quiet = true;
    CHECK(drive(all_mask(), pred_wait2, &w2, watch_pools, NULL),
          "S3: the stranger is answered busy");
    CHECK(g_max_slots[SA] == 0 && g_max_slots[SB] == 0, "S3: no check connection was made");

    /* ── S2: as a member A is served again; only eligible checkers count ── */
    new_case();
    g_is_member[SA] = true;
    g_is_checker[SE] = false;
    for (i = SB; i <= SE; i++) {
        CHECK(nodus_p2p_reach_ask(&N[SA].h, N[i].sid, NODUS_REACH_MODE_OBSERVED,
                                  N[SA].port, NULL) == 0, "S2: ask");
    }
    memset(want, 0, sizeof(want));
    for (i = 0; i < 4; i++) {
        want[i].node = SA;
        want[i].kind = NODUS_P2P_REACH_EV_ANSWER;
        want[i].code = 0;
        want[i].peer = SB + i;
        want[i].min = 1;
    }
    want[4].node = -1;
    w2.quiet = true;
    CHECK(drive(all_mask(), pred_wait2, &w2, watch_pools, NULL), "S2: the four answers");
    CHECK(nodus_p2p_reach_verdict(&N[SA].h, aip, N[SA].port) ==
              NODUS_REACH_VERDICT_UNKNOWN, "S2: three eligible checkers: unknown");
    g_is_checker[SE] = true;
    CHECK(nodus_p2p_reach_verdict(&N[SA].h, aip, N[SA].port) ==
              NODUS_REACH_VERDICT_REACHABLE, "S2: four eligible checkers: reachable");
    CHECK(count_fds() == fd_svc, "S2: no descriptor left");

    /* ── S5: mode 1 without a record or for a non-member: code 6 ── */
    new_case();
    CHECK(nodus_p2p_reach_ask(&N[SA].h, N[SC].sid, NODUS_REACH_MODE_RECORD, 0, NULL) == 0,
          "S5: member, no record");
    memset(want, 0, sizeof(want));
    want[0].node = SA; want[0].kind = NODUS_P2P_REACH_EV_ANSWER; want[0].code = 6;
    want[0].peer = SC; want[0].min = 1;
    want[1].node = -1;
    CHECK(drive(all_mask(), pred_wait2, &w2, watch_pools, NULL), "S5: member, no record: 6");
    g_is_member[SA] = false;
    CHECK(nodus_p2p_reach_ask(&N[SA].h, N[SD].sid, NODUS_REACH_MODE_RECORD, 0, NULL) == 0,
          "S5: non-member");
    want[0].peer = SD;
    CHECK(drive(all_mask(), pred_wait2, &w2, watch_pools, NULL), "S5: non-member: 6");
    g_is_member[SA] = true;

    /* ── S6: a strict checker refuses a port other than 4004 and a
     *        loopback address ── */
    new_case();
    CHECK(nodus_p2p_reach_ask(&N[SA].h, N[SS].sid, NODUS_REACH_MODE_OBSERVED,
                              N[SA].port, NULL) == 0, "S6: other port");
    memset(want, 0, sizeof(want));
    want[0].node = SA; want[0].kind = NODUS_P2P_REACH_EV_ANSWER; want[0].code = 4;
    want[0].peer = SS; want[0].min = 1;
    want[1].node = -1;
    CHECK(drive(all_mask(), pred_wait2, &w2, watch_pools, NULL), "S6: refused (port)");
    CHECK(nodus_p2p_reach_ask(&N[SA].h, N[SS].sid, NODUS_REACH_MODE_OBSERVED,
                              NODUS_P2P_REACH_PORT, NULL) == 0, "S6: port 4004");
    want[0].min = 2;
    CHECK(drive(all_mask(), pred_wait2, &w2, watch_pools, NULL), "S6: refused (address)");
    CHECK(g_max_slots[SA] == 0 && g_max_slots[SS] == 0, "S6: no check connection was made");
    {   /* the other half of the rule: what a strict checker does dial. Both
         * callers (mode 0, the signed record of mode 1) ask this function */
        static const struct { const char *ip; bool ok; } A[] = {
            { "203.0.113.7", true },  { "8.8.8.8", true },
            { "2001:4860:4860::8888", true },
            { "127.0.0.1", false },   { "10.1.2.3", false },
            { "172.16.0.9", false },  { "192.168.0.88", false },
            { "169.254.1.1", false }, { "0.0.0.0", false },
            { "::1", false },         { "fe80::1", false }, { "fd00::1", false },
        };
        cmt_p2p_ip_t ip;
        size_t k;

        for (k = 0; k < sizeof(A) / sizeof(A[0]); k++) {
            CHECK(cmt_p2p_ip_parse(A[k].ip, strlen(A[k].ip), &ip) &&
                  nodus_p2p_reach_routable(N[SA].sid, &ip, NODUS_P2P_REACH_PORT) ==
                      A[k].ok, "S6: public addresses are dialled, others are not");
        }
        CHECK(cmt_p2p_ip_parse("8.8.8.8", 7, &ip) &&
              !nodus_p2p_reach_routable("", &ip, NODUS_P2P_REACH_PORT) &&
              !nodus_p2p_reach_routable(NULL, &ip, NODUS_P2P_REACH_PORT),
              "S6: no ID, no answer 'routable'");
    }

    /* ── S7: two stranger places; a member is never busy ── */
    new_case();
    CHECK(nodus_p2p_reach_ask(&N[SF].h, N[SB].sid, 0, N[SF].port, NULL) == 0 &&
          nodus_p2p_reach_ask(&N[SG].h, N[SB].sid, 0, N[SG].port, NULL) == 0 &&
          nodus_p2p_reach_ask(&N[SH].h, N[SB].sid, 0, N[SH].port, NULL) == 0,
          "S7: three strangers ask B");
    CHECK(nodus_p2p_reach_ask(&N[SA].h, N[SB].sid, 0, N[SA].port, NULL) == 0,
          "S7: the member asks B");
    {
        unsigned askers = (1u << SF) | (1u << SG) | (1u << SH) | (1u << SA);
        int p;

        for (p = 0; p < 6; p++) {            /* the requests leave, B is not polled */
            for (i = 0; i < NNODES; i++) {
                if ((askers & (1u << i)) != 0) {
                    (void)nodus_p2p_host_poll(&N[i].h, 1);
                    collect(&N[i]);
                }
            }
        }
    }
    memset(want, 0, sizeof(want));
    want[0].node = SA; want[0].kind = NODUS_P2P_REACH_EV_ANSWER; want[0].code = 0;
    want[0].peer = SB; want[0].min = 1;
    want[1].node = -1;
    w2.quiet = true;
    CHECK(drive(all_mask(), pred_wait2, &w2, watch_pools, NULL), "S7: the member is served");
    CHECK(drive(all_mask(), pred_three_answers, NULL, NULL, NULL),
          "S7: every stranger is answered");
    {
        int busy = ev_count(SF, NODUS_P2P_REACH_EV_ANSWER, 3, 0, SB) +
                   ev_count(SG, NODUS_P2P_REACH_EV_ANSWER, 3, 0, SB) +
                   ev_count(SH, NODUS_P2P_REACH_EV_ANSWER, 3, 0, SB);
        int ok = ev_count(SF, NODUS_P2P_REACH_EV_ANSWER, 0, 0, SB) +
                 ev_count(SG, NODUS_P2P_REACH_EV_ANSWER, 0, 0, SB) +
                 ev_count(SH, NODUS_P2P_REACH_EV_ANSWER, 0, 0, SB);

        CHECK(busy == 1 && ok == 2,
              "S7: of three strangers two are served and one is answered busy");
        for (i = SF; i <= SH; i++) {
            if (ev_count(i, NODUS_P2P_REACH_EV_ANSWER, 3, 0, SB) == 1) {
                unserved = i;
            }
        }
    }
    CHECK(ev_count(SA, NODUS_P2P_REACH_EV_ANSWER, 3, 0, SB) == 0,
          "S7: a member is never answered busy");
    CHECK(drive(all_mask(), pred_all_quiet, NULL, NULL, NULL), "S7: pools free");

    /* ── S8: a checker whose check connection comes from ANOTHER IP ── */
    new_case();
    CHECK(nodus_p2p_reach_set_source(&N[SB].h, "127.0.0.20") == 0, "S8: B's dial source");
    CHECK(nodus_p2p_reach_ask(&N[SA].h, N[SB].sid, 0, N[SA].port, NULL) == 0, "S8: ask");
    memset(want, 0, sizeof(want));
    want[0].node = SA; want[0].kind = NODUS_P2P_REACH_EV_ANSWER; want[0].code = 0;
    want[0].peer = SB; want[0].min = 1;
    want[1].node = SA; want[1].kind = NODUS_P2P_REACH_EV_CHECK; want[1].code = 0;
    want[1].role = NODUS_P2P_REACH_ASKER; want[1].peer = SB; want[1].min = 1;
    want[2].node = -1;
    w2.quiet = true;
    CHECK(drive(all_mask(), pred_wait2, &w2, watch_pools, NULL),
          "S8: reached over a connection from another IP");
    CHECK(g_max_slots[SA] == 0,
          "S8: A's pool transport was not used: the ordinary one claimed it");
    CHECK(N[SA].h.t.n_inbound == base_inb && N[SA].h.t.conns.n == base_conns,
          "S8: the claimed connection left A's connection set and inbound count");
    CHECK(count_fds() == fd_svc, "S8: no descriptor left");
    CHECK(nodus_p2p_reach_set_source(&N[SB].h, SIP[SB]) == 0, "S8: B's source back");

    /* ── S9: the checker authenticates and says nothing: the asker's own
     *        time-out after authentication ── */
    new_case();
    nodus_p2p_reach_test_silent_checker(&N[SB].h, true);
    CHECK(nodus_p2p_reach_ask(&N[SA].h, N[SB].sid, 0, N[SA].port, NULL) == 0, "S9: ask");
    memset(want, 0, sizeof(want));
    want[0].node = SA; want[0].kind = NODUS_P2P_REACH_EV_ANSWER; want[0].code = 5;
    want[0].peer = SB; want[0].min = 1;
    want[1].node = SA; want[1].kind = NODUS_P2P_REACH_EV_CHECK; want[1].code = 5;
    want[1].role = NODUS_P2P_REACH_ASKER; want[1].peer = SB; want[1].min = 1;
    want[2].node = -1;
    w2.quiet = true;
    CHECK(drive(all_mask(), pred_wait2, &w2, watch_pools, NULL), "S9: both ended");
    ev = find_ev(SA, NODUS_P2P_REACH_EV_CHECK, 5, SB);
    CHECK(ev != NULL && ev->timed_out && ev->role == NODUS_P2P_REACH_ASKER,
          "S9: the asker's connection ended by ITS OWN time-out, after authentication");
    nodus_p2p_reach_test_silent_checker(&N[SB].h, false);
    CHECK(count_fds() == fd_svc, "S9: no descriptor left");

    /* ── S18: a request replaced while its NOTICE is on the way, and a READY
     *         that comes after its 5 s: both peers stay, the check goes on ── */
    new_case();
    g_height = 120;                          /* epoch 5: a fresh counter for A */
    spin(20);
    CHECK(nodus_p2p_reach_ask(&N[SA].h, N[SB].sid, 0, N[SA].port, rid) == 0, "S18: ask");
    poll_alone(SA, SENT_MS);                 /* the request leaves (B is not polled) */
    poll_alone(SB, SENT_MS);                 /* B takes it and its NOTICE leaves     */
    nodus_p2p_reach_stats(&N[SB].h, &st);
    CHECK(st.requests == 1, "S18: B holds the first request");
    CHECK(nodus_p2p_reach_ask(&N[SA].h, N[SB].sid, 0, N[SA].port, rid) == 0,
          "S18: a new request before the NOTICE was read");
    memset(want, 0, sizeof(want));
    want[0].node = SA; want[0].kind = NODUS_P2P_REACH_EV_ANSWER; want[0].code = 0;
    want[0].peer = SB; want[0].min = 1;
    want[1].node = -1;
    w2.quiet = true;
    CHECK(drive(all_mask(), pred_wait2, &w2, watch_pools, NULL),
          "S18: the new request is answered");
    ev = find_ev(SA, NODUS_P2P_REACH_EV_ANSWER, 0, SB);
    CHECK(ev != NULL && memcmp(ev->request_id, rid, sizeof(rid)) == 0 &&
          ev_count(SA, NODUS_P2P_REACH_EV_ANSWER, -1, 0, SB) == 1,
          "S18: one answer, to the new id");
    CHECK(nodus_p2p_host_has_peer(&N[SA].h, N[SB].sid) &&
          nodus_p2p_host_has_peer(&N[SB].h, N[SA].sid),
          "S18: the late NOTICE of the old request cost nobody the connection");
    new_case();
    CHECK(nodus_p2p_reach_ask(&N[SA].h, N[SB].sid, 0, N[SA].port, rid) == 0,
          "S18: ask (late READY)");
    poll_alone(SA, SENT_MS);
    {
        /* A is not polled until B's 5 s for READY are over: B sends a second
         * NOTICE, so A answers twice and the second READY comes when the
         * request is already past that stage. */
        struct timespec t0, t1;

        (void)clock_gettime(CLOCK_MONOTONIC, &t0);
        do {
            for (i = 0; i < NNODES; i++) {
                if (i != SA && N[i].built) {
                    (void)nodus_p2p_host_poll(&N[i].h, 1);
                    collect(&N[i]);
                }
            }
            (void)clock_gettime(CLOCK_MONOTONIC, &t1);
        } while ((t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000 <
                 NODUS_P2P_REACH_READY_WAIT_NS / 1000000 + 300);
    }
    CHECK(drive(all_mask(), pred_wait2, &w2, watch_pools, NULL),
          "S18: answered after the second NOTICE");
    spin(200);
    CHECK(nodus_p2p_host_has_peer(&N[SA].h, N[SB].sid) &&
          nodus_p2p_host_has_peer(&N[SB].h, N[SA].sid),
          "S18: the second READY cost nobody the connection");

    /* ── S10: mode 1, a record naming another IP: dial data first, paid ── */
    new_case();
    g_is_member[SR] = true;
    g_is_member[SR2] = true;
    {
        const char *why = inject_record(SB, SR, N[SR].port, 1, chain);

        CHECK(why == NULL, why);
    }
    /* mode 1 is for a member only: B holds R's record, R is no member yet */
    g_is_member[SR] = false;
    CHECK(nodus_p2p_reach_ask(&N[SR].h, N[SB].sid, NODUS_REACH_MODE_RECORD, 0, NULL) == 0,
          "S10: ask in mode 1 as a non-member");
    memset(want, 0, sizeof(want));
    want[0].node = SR; want[0].kind = NODUS_P2P_REACH_EV_ANSWER; want[0].code = 6;
    want[0].peer = SB; want[0].min = 1;
    want[1].node = -1;
    w2.quiet = true;
    CHECK(drive(all_mask(), pred_wait2, &w2, watch_pools, NULL),
          "S10: a non-member's mode-1 request is answered 6 (no record for it)");
    g_is_member[SR] = true;
    new_case();
    CHECK(nodus_p2p_reach_ask(&N[SR].h, N[SB].sid, NODUS_REACH_MODE_RECORD, 0, NULL) == 0,
          "S10: ask in mode 1");
    memset(want, 0, sizeof(want));
    want[0].node = SR; want[0].kind = NODUS_P2P_REACH_EV_ANSWER; want[0].code = 0;
    want[0].peer = SB; want[0].min = 1;
    want[1].node = SR; want[1].kind = NODUS_P2P_REACH_EV_CHECK; want[1].code = 0;
    want[1].role = NODUS_P2P_REACH_ASKER; want[1].peer = SB; want[1].min = 1;
    want[2].node = -1;
    w2.quiet = true;
    CHECK(drive(all_mask(), pred_wait2, &w2, watch_pools, NULL),
          "S10: reached at the record's address");
    ev = find_ev(SR, NODUS_P2P_REACH_EV_ANSWER, 0, SB);
    {
        uint8_t rip[NODUS_REACH_IP_LEN];

        ip16_of(&N[SR].ip, rip);
        CHECK(ev != NULL && ev->port == N[SR].port && memcmp(ev->ip, rip, 16) == 0,
              "S10: the answer carries the observed IP and the record's port");
    }
    {   /* package 9: the end of the dial reaches the embedder, once, stamped */
        const nodus_p2p_reach_check_t *mc = mc_nth(SR, 0);

        CHECK(g_mc_n == 1 && mc != NULL && mc_count(SR, -1, 0) == 1,
              "S10: exactly one member-check row, for R");
        CHECK(mc->code == NODUS_P2P_REACH_REACHED && mc->heights_known &&
              mc->record_seq == 1 && mc->port == N[SR].port,
              "S10: code 0, heights known, the record's number and port");
        CHECK(mc->dial_height == g_height + CHECK_BASE &&
              mc->end_height == g_height + CHECK_BASE && g_check_height_calls >= 2,
              "S10: stamped by the check_height row at the start and at the end");
    }

    /* ── S11: R2 does not pay the dial data: refused, no dial ── */
    new_case();
    {
        const char *why = inject_record(SB, SR2, N[SR2].port, 1, chain);

        CHECK(why == NULL, why);
    }
    CHECK(nodus_p2p_reach_ask(&N[SR2].h, N[SB].sid, NODUS_REACH_MODE_RECORD, 0, NULL) == 0,
          "S11: ask in mode 1");
    memset(want, 0, sizeof(want));
    want[0].node = SR2; want[0].kind = NODUS_P2P_REACH_EV_ANSWER; want[0].code = 4;
    want[0].peer = SB; want[0].min = 1;
    want[1].node = -1;
    w2.quiet = true;
    CHECK(drive(all_mask(), pred_wait2, &w2, watch_pools, NULL),
          "S11: refused after the data wait");
    CHECK(ev_count(SR2, NODUS_P2P_REACH_EV_CHECK, -1, NODUS_P2P_REACH_ASKER, -1) == 1 &&
          ev_count(SR2, NODUS_P2P_REACH_EV_CHECK, 0, 0, -1) == 0 &&
          g_max_slots[SR2] == 0, "S11: no check connection was ever made "
          "(only the window's end)");

    /* ── S19: a dial the checker cannot even start (an IPv6 record; B's dial
     *         source is IPv4, so the bind fails at once): code 5, and the
     *         request behind it is served ── */
    new_case();
    g_height = 144;                                      /* epoch 6 */
    spin(20);
    g_rec_ip = "::1";
    {
        const char *why = inject_record(SB, SR, N[SR].port, 2, chain);

        CHECK(why == NULL, why);
    }
    g_rec_ip = REC_IP;
    CHECK(nodus_p2p_reach_ask(&N[SR].h, N[SB].sid, NODUS_REACH_MODE_RECORD, 0, NULL) == 0 &&
          nodus_p2p_reach_ask(&N[SA].h, N[SB].sid, 0, N[SA].port, NULL) == 0, "S19: ask");
    memset(want, 0, sizeof(want));
    want[0].node = SR; want[0].kind = NODUS_P2P_REACH_EV_ANSWER; want[0].code = 5;
    want[0].peer = SB; want[0].min = 1;
    want[1].node = SA; want[1].kind = NODUS_P2P_REACH_EV_ANSWER; want[1].code = 0;
    want[1].peer = SB; want[1].min = 1;
    want[2].node = -1;
    w2.quiet = false;
    CHECK(drive(all_mask(), pred_wait2, &w2, watch_pools, NULL),
          "S19: the one that cannot be dialed is told so, the other is reached");
    CHECK(ev_count(SR, NODUS_P2P_REACH_EV_ANSWER, -1, 0, SB) == 1, "S19: one answer");

    /* ── S12: repeats and limits on a record that does not answer ── */
    new_case();
    g_height = 168;                                      /* epoch 7 */
    spin(20);
    w2.quiet = false;          /* a window of R stays until its end: not waited for */
    {
        const char *why = inject_record(SB, SR, closed_port, 3, chain);

        CHECK(why == NULL, why);
    }
    CHECK(nodus_p2p_reach_ask(&N[SR].h, N[SB].sid, NODUS_REACH_MODE_RECORD, 0, NULL) == 0,
          "S12: ask");
    memset(want, 0, sizeof(want));
    want[0].node = SR; want[0].kind = NODUS_P2P_REACH_EV_ANSWER; want[0].code = 1;
    want[0].peer = SB; want[0].min = 1;
    want[1].node = -1;
    CHECK(drive(all_mask(), pred_wait2, &w2, watch_pools, NULL), "S12: dial 1 failed");
    spin(200);
    CHECK(ev_count(SR, NODUS_P2P_REACH_EV_ANSWER, 1, 0, SB) == 1,
          "S12: no repeat before floor(E/4) blocks");
    g_height += SVC_EPOCH_LEN / 4;
    want[0].min = 2;
    CHECK(drive(all_mask(), pred_wait2, &w2, watch_pools, NULL), "S12: dial 2 failed");
    g_height += SVC_EPOCH_LEN / 4;
    want[0].min = 3;
    CHECK(drive(all_mask(), pred_wait2, &w2, watch_pools, NULL), "S12: dial 3 failed");
    g_height += SVC_EPOCH_LEN / 4;
    spin(300);
    CHECK(ev_count(SR, NODUS_P2P_REACH_EV_ANSWER, 1, 0, SB) == 3,
          "S12: at most 3 dials for one recorded address in an epoch");
    CHECK(mc_count(SR, 1, 3) == 3 && g_mc_n == 3 &&
          mc_nth(SR, 0)->heights_known && mc_nth(SR, 2)->heights_known,
          "S12: each of the three failed dials is handed over (code 1, record 3)");
    nodus_p2p_reach_stats(&N[SB].h, &st);
    CHECK(st.requests == 0, "S12: the request is gone after the third");
    /* three more dials, each for a NEW record (a new request): 6 in all */
    for (i = 0; i < 3; i++) {
        const char *why = inject_record(SB, SR, (uint16_t)(closed_port + 1 + i),
                                        (uint64_t)(4 + i), chain);

        CHECK(why == NULL, why);
        CHECK(nodus_p2p_reach_ask(&N[SR].h, N[SB].sid, NODUS_REACH_MODE_RECORD, 0,
                                  NULL) == 0, "S12: new request, new record");
        want[0].min = 3 + (i + 1);
        CHECK(drive(all_mask(), pred_wait2, &w2, watch_pools, NULL),
              "S12: a dial for the new record");
    }
    {
        const char *why = inject_record(SB, SR, (uint16_t)(closed_port + 9), 7, chain);

        CHECK(why == NULL, why);
        CHECK(nodus_p2p_reach_ask(&N[SR].h, N[SB].sid, NODUS_REACH_MODE_RECORD, 0,
                                  NULL) == 0, "S12: the seventh dial's request");
        want[0].code = 4;
        want[0].min = 1;
        CHECK(drive(all_mask(), pred_wait2, &w2, watch_pools, NULL),
              "S12: the 7th dial in the epoch is refused");
        spin(100);
        CHECK(g_mc_n == 6 && mc_count(SR, -1, 0) == 6 && mc_count(SR, 4, 0) == 0,
              "S12: six dials handed over; the refused request (code 4, no dial) is not evidence");
    }
    /* a new epoch: the member's counters are fresh, and a request waiting
     * for its repeat is dropped when ITS epoch ends */
    g_height = 192;                                      /* epoch 8 */
    {
        const char *why = inject_record(SB, SR, closed_port + 20, 8, chain);

        CHECK(why == NULL, why);
    }
    reset_events();
    CHECK(nodus_p2p_reach_ask(&N[SR].h, N[SB].sid, NODUS_REACH_MODE_RECORD, 0, NULL) == 0,
          "S12: ask in the new epoch");
    want[0].code = 1;
    want[0].min = 1;
    CHECK(drive(all_mask(), pred_wait2, &w2, watch_pools, NULL),
          "S12: the counters are new in a new epoch (dial 1 again)");
    nodus_p2p_reach_stats(&N[SB].h, &st);
    CHECK(st.requests == 1, "S12: the request waits for its repeat");
    g_height = 216;                                      /* epoch 9 */
    spin(100);
    nodus_p2p_reach_stats(&N[SB].h, &st);
    CHECK(st.requests == 0, "S12: dropped when its epoch ended");
    CHECK(ev_count(SR, NODUS_P2P_REACH_EV_ANSWER, -1, 0, SB) == 1,
          "S12: and never dialed again");
    CHECK(drive(all_mask(), pred_all_quiet, NULL, NULL, NULL), "S12: pools free");

    /* ── S23: package 9, a small number of members ask one checker at once:
     *         every one is dialed in the epoch and every end is handed over
     *         with the record's number and heights (plan T16 "all members ask
     *         at once"; the 1024 are a calculation, test_storage_payday_port).
     *         Each record names the member's OWN address, so no dial data. ── */
    new_case();
    {
        static const int who[4] = { SG, SH, SR, SR2 };   /* not F: S27 needs a
                                                              member without a record */
        const char *saved_ip = g_rec_ip;
        const uint64_t h0 = g_height;
        int k;

        g_is_member[SG] = g_is_member[SH] = true;
        for (k = 0; k < 4; k++) {
            const char *why;

            g_rec_ip = N[who[k]].ipstr;
            why = inject_record(SB, who[k], N[who[k]].port, 30, chain);
            CHECK(why == NULL, why);
        }
        g_rec_ip = saved_ip;
        for (k = 0; k < 4; k++) {
            CHECK(nodus_p2p_reach_ask(&N[who[k]].h, N[SB].sid, NODUS_REACH_MODE_RECORD, 0,
                                      NULL) == 0, "S23: a member asks in mode 1");
        }
        memset(want, 0, sizeof(want));
        for (k = 0; k < 4; k++) {
            want[k].node = who[k];
            want[k].kind = NODUS_P2P_REACH_EV_ANSWER;
            want[k].code = 0;
            want[k].peer = SB;
            want[k].min = 1;
        }
        want[4].node = -1;
        w2.quiet = false;
        CHECK(drive(all_mask(), pred_wait2, &w2, watch_pools, NULL),
              "S23: all four are dialed and answered code 0");
        spin(100);
        CHECK(g_mc_n == 4, "S23: four dials handed over, no more");
        for (k = 0; k < 4; k++) {
            const nodus_p2p_reach_check_t *mc = mc_nth(who[k], 0);
            uint8_t ip16[NODUS_REACH_IP_LEN];

            CHECK(mc != NULL && mc_count(who[k], 0, 30) == 1,
                  "S23: one code-0 row for each, with the record's number");
            ip16_of(&N[who[k]].ip, ip16);
            CHECK(mc->heights_known && mc->dial_height == h0 + CHECK_BASE &&
                  mc->end_height == h0 + CHECK_BASE && mc->port == N[who[k]].port &&
                  memcmp(mc->ip, ip16, NODUS_REACH_IP_LEN) == 0,
                  "S23: stamped, the address dialed is the member's record");
        }
        g_is_member[SG] = g_is_member[SH] = false;
        CHECK(drive(all_mask(), pred_all_quiet, NULL, NULL, NULL), "S23: pools free");
    }

    /* ── S14: an asker refuses more than 100 000 bytes of dial data ── */
    new_case();
    nodus_p2p_reach_stats(&N[SR].h, &st);
    CHECK(nodus_p2p_reach_ask(&N[SR].h, N[SB].sid, 0, N[SR].port, rid) == 0, "S14: ask B");
    {
        const uint64_t before = st.data_paid;
        uint8_t buf[NODUS_REACH_LEN_DATA_REQUEST], ip[NODUS_REACH_IP_LEN];

        memset(ip, 0, sizeof(ip));
        /* B is not polled until the forged request is queued behind R's */
        (void)nodus_p2p_host_poll(&N[SR].h, 1);
        (void)nodus_p2p_host_poll(&N[SR].h, 1);
        CHECK(nodus_p2p_host_send(&N[SB].h, N[SR].sid, NODUS_REACH_CHANNEL, buf,
                                  nodus_reach_enc_data_request(
                                      buf, rid, NODUS_P2P_REACH_DATA_ASKER_MAX + 1, ip)),
              "S14: the forged DATA_REQUEST is queued");
        spin(400);
        nodus_p2p_reach_stats(&N[SR].h, &st);
        CHECK(st.data_paid == before, "S14: R paid nothing");
    }
    CHECK(nodus_p2p_host_has_peer(&N[SB].h, N[SR].sid) &&
          nodus_p2p_host_has_peer(&N[SR].h, N[SB].sid),
          "S14: both still connected");

    /* ── S15: a node that does not list the channel gets nothing ── */
    CHECK(nodus_p2p_reach_ask(&N[SA].h, N[SO].sid, 0, N[SA].port, NULL) != 0 &&
          nodus_p2p_reach_ask_record(&N[SA].h, N[SO].sid, N[SA].id.pk.bytes) != 0,
          "S15: nothing is sent to a peer without channel 0x74");

    /* ── S16: one signed record, asked for and received ── */
    new_case();
    {
        uint8_t fp[QGP_SHA3_512_DIGEST_LENGTH];
        recwait_t rw;
        uint64_t seq = 0;

        CHECK(qgp_sha3_512(N[SR].id.pk.bytes, NODUS_PK_BYTES, fp) == 0, "S16: fp");
        CHECK(nodus_p2p_reach_ask_record(&N[SA].h, N[SB].sid, fp) == 0, "S16: ask");
        CHECK(nodus_p2p_reach_ask_record(&N[SA].h, N[SB].sid, fp) != 0,
              "S16: one open request per peer");
        memset(want, 0, sizeof(want));
        want[0].node = SA; want[0].kind = NODUS_P2P_REACH_EV_RECORD; want[0].code = -1;
        want[0].peer = SB; want[0].min = 1;
        want[1].node = -1;
        w2.quiet = false;
        CHECK(drive(all_mask(), pred_wait2, &w2, NULL, NULL), "S16: the answer arrived");
        ev = find_ev(SA, NODUS_P2P_REACH_EV_RECORD, -1, SB);
        CHECK(ev != NULL && ev->found && memcmp(ev->fp, fp, 64) == 0,
              "S16: found, for the identity asked");
        rw.book_node = SA;
        rw.who = SR;
        (void)cmt_p2p_addrbook_record(N[SB].h.book, N[SR].sid, &seq);
        rw.seq = seq;
        CHECK(drive(all_mask(), pred_record_in_book, &rw, NULL, NULL),
              "S16: the record went through add_signed into A's book");
    }

    /* ── S22: a record request without an answer is waited for 7 s, not for
     *         ever, and an answer that comes later costs nobody the connection ── */
    new_case();
    {
        uint8_t fp[64], fp2[64];
        const int wait_ms = (int)(NODUS_P2P_REACH_RECORD_WAIT_NS / 1000000) + 100;

        CHECK(qgp_sha3_512(N[SR].id.pk.bytes, NODUS_PK_BYTES, fp) == 0 &&
              qgp_sha3_512(N[SR2].id.pk.bytes, NODUS_PK_BYTES, fp2) == 0, "S22: fp");
        poll_but(-1, 1100);                  /* B answers one a second */
        CHECK(nodus_p2p_reach_ask_record(&N[SA].h, N[SB].sid, fp) == 0, "S22: ask");
        poll_but(SB, wait_ms / 2);           /* B is not polled: no answer */
        CHECK(nodus_p2p_reach_ask_record(&N[SA].h, N[SB].sid, fp2) != 0,
              "S22: one open request per peer");
        poll_but(SB, wait_ms / 2 + 100);
        CHECK(nodus_p2p_reach_ask_record(&N[SA].h, N[SB].sid, fp2) == 0,
              "S22: after 7 s B can be asked again");
        poll_but(SB, SENT_MS);               /* both questions lie before B: it   */
        memset(want, 0, sizeof(want));       /* answers the first, drops the other */
        want[0].node = SA; want[0].kind = NODUS_P2P_REACH_EV_RECORD; want[0].code = -1;
        want[0].peer = SB; want[0].min = 1;
        want[1].node = -1;
        w2.quiet = false;
        CHECK(drive(all_mask(), pred_wait2, &w2, NULL, NULL), "S22: the late answer arrived");
        ev = find_ev(SA, NODUS_P2P_REACH_EV_RECORD, -1, SB);
        CHECK(ev != NULL && ev->found && memcmp(ev->fp, fp, 64) == 0,
              "S22: it is the one to the first question");
        poll_but(-1, wait_ms);
        CHECK(ev_count(SA, NODUS_P2P_REACH_EV_RECORD, -1, 0, SB) == 1 &&
              nodus_p2p_host_has_peer(&N[SA].h, N[SB].sid),
              "S22: the second got none, and B is still a peer");
        CHECK(nodus_p2p_reach_ask_record(&N[SA].h, N[SB].sid, fp2) == 0,
              "S22: B can be asked again after it, too");
        want[0].min = 2;
        CHECK(drive(all_mask(), pred_wait2, &w2, NULL, NULL), "S22: and answers");
    }

    /* ── S17: the full storage node's own question, once per epoch ── */
    new_case();
    g_is_member[SA] = true;
    /* A has a signed record of its own (it is bonded) and pushes it, as the
     * witness does when it becomes bonded; the request follows only once it has
     * left on the connection (B lists peer exchange; C, D and E do not, nothing
     * can be pushed to them: they are asked at once). */
    cmt_p2p_pex_set_ensure_peers_period(N[SA].h.pex, ASK_PEX_PERIOD_NS);
    cmt_p2p_pex_set_ensure_peers_period(N[SB].h.pex, ASK_PEX_PERIOD_NS);
    /* A's mode-0 requests of the cases above are still open: the embedder
     * closes them when it has its verdict, and the epoch question waits for it */
    for (i = SB; i <= SE; i++) {
        nodus_p2p_reach_ask_close(&N[SA].h, N[i].sid);
    }
    N[SA].h.self_bonded = true;
    cmt_p2p_pex_own_record_changed(N[SA].h.pex);
    set_ch_all(g_height);                    /* the checkers have committed g_height */
    {
        own_t o = { SA, SB };

        CHECK(drive_ms(all_mask(), pred_own_left, &o, ASK_WAIT_MS),
              "S17: A's record has left on the connection to B");
    }
    nodus_p2p_reach_epoch_tick(&N[SA].h);
    want[0].node = SA; want[0].kind = NODUS_P2P_REACH_EV_ANSWER; want[0].code = -1;
    want[0].peer = -1; want[0].min = 4;
    want[1].node = -1;
    w2.quiet = false;
    CHECK(drive(all_mask(), pred_wait2, &w2, NULL, NULL), "S17: four checkers asked");
    tick_for(SA, ASK_QUIET_MS);
    CHECK(ev_count(SA, NODUS_P2P_REACH_EV_ANSWER, -1, 0, -1) == 4,
          "S17: not asked again in the same epoch");
    g_height += SVC_EPOCH_LEN;
    set_ch_all(g_height);                    /* the checkers commit the next epoch's first block */
    nodus_p2p_reach_epoch_tick(&N[SA].h);
    want[0].min = 8;
    CHECK(drive(all_mask(), pred_wait2, &w2, NULL, NULL), "S17: asked again in the next epoch");
    /* A signs a newer record (a new address): B, to which it is pushed, is
     * asked again in the same epoch once it has left; C, D and E get no
     * record and are not asked again. */
    {
        ans_t again = { SA, SB, -1, 3, true };

        CHECK(nodus_p2p_host_set_own_address(&N[SA].h, N[SA].ipstr, N[SA].port) == 0,
              "S17: A signs a newer record");
        CHECK(drive_ms(all_mask(), pred_ans, &again, ASK_WAIT_MS),
              "S17: asked again after the record changed");
    }
    tick_for(SA, ASK_QUIET_MS);
    CHECK(ev_count(SA, NODUS_P2P_REACH_EV_ANSWER, -1, 0, SC) == 2,
          "S17: C, which holds no record of A, is not asked again for it");

    /* ── S20: two strangers ask and then say nothing: their places are free
     *         again after the 5 s for READY, a third stranger is served ── */
    new_case();
    g_is_member[SR] = g_is_member[SR2] = false;
    CHECK(unserved >= 0, "S20: a stranger B has not served yet");
    CHECK(nodus_p2p_reach_ask(&N[SR].h, N[SB].sid, 0, N[SR].port, NULL) == 0 &&
          nodus_p2p_reach_ask(&N[SR2].h, N[SB].sid, 0, N[SR2].port, NULL) == 0,
          "S20: two strangers ask B");
    poll_alone(SR, SENT_MS);                 /* the requests leave ...          */
    poll_alone(SR2, SENT_MS);
    {
        holds_t both = { SB, 2 };

        CHECK(drive(1u << SB, pred_holds, &both, NULL, NULL), "S20: B holds both");
    }
    {                                        /* ... and the two are not polled */
        struct timespec t0, t1;

        (void)clock_gettime(CLOCK_MONOTONIC, &t0);
        do {
            for (i = 0; i < NNODES; i++) {
                if (i != SR && i != SR2 && N[i].built) {
                    (void)nodus_p2p_host_poll(&N[i].h, 1);
                    collect(&N[i]);
                }
            }
            (void)clock_gettime(CLOCK_MONOTONIC, &t1);
        } while ((t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000 <
                 NODUS_P2P_REACH_READY_WAIT_NS / 1000000 + 300);
    }
    nodus_p2p_reach_stats(&N[SB].h, &st);
    CHECK(st.requests == 0, "S20: two silent strangers gave their places back");
    CHECK(nodus_p2p_reach_ask(&N[unserved].h, N[SB].sid, 0, N[unserved].port, NULL) == 0,
          "S20: a third stranger asks");
    memset(want, 0, sizeof(want));
    want[0].node = unserved; want[0].kind = NODUS_P2P_REACH_EV_ANSWER; want[0].code = 0;
    want[0].peer = SB; want[0].min = 1;
    want[1].node = SR; want[1].kind = NODUS_P2P_REACH_EV_ANSWER; want[1].code = 3;
    want[1].peer = SB; want[1].min = 1;
    want[2].node = SR2; want[2].kind = NODUS_P2P_REACH_EV_ANSWER; want[2].code = 3;
    want[2].peer = SB; want[2].min = 1;
    want[3].node = -1;
    w2.quiet = true;
    CHECK(drive(all_mask(), pred_wait2, &w2, watch_pools, NULL),
          "S20: the third is served, the silent two are answered busy");
    CHECK(nodus_p2p_host_has_peer(&N[SB].h, N[SR].sid) &&
          nodus_p2p_host_has_peer(&N[SB].h, N[SR2].sid),
          "S20: their late READY cost nobody the connection");

    memset(&gone, 0, sizeof(gone));
    /* ── S13: a message of any other length, or out of state, stops the peer ── */
    {
        uint8_t odd[35], notice[NODUS_REACH_LEN_NOTICE], fake[NODUS_REACH_ID_LEN];

        memset(odd, 0x11, sizeof(odd));
        odd[0] = NODUS_REACH_K_REQUEST;
        CHECK(nodus_p2p_host_send(&N[SH].h, N[SB].sid, NODUS_REACH_CHANNEL, odd,
                                  sizeof(odd)), "S13: a 35-byte REQUEST is queued");
        memset(fake, 0x22, sizeof(fake));
        CHECK(nodus_p2p_host_send(&N[SG].h, N[SB].sid, NODUS_REACH_CHANNEL, notice,
                                  nodus_reach_enc_id_only(notice, NODUS_REACH_K_NOTICE,
                                                          fake)),
              "S13: a NOTICE nobody asked for is queued");
    }
    /* H and G have B as a persistent peer and dial again some seconds later,
     * so the stop is looked for on every pass, not at the end. */
    CHECK(drive(all_mask(), pred_stopped, &gone, NULL, NULL),
          "S13: B stopped the peer that sent the wrong length and the one that "
          "sent a message out of state");

    /* ── S21: the 100 000 bytes are for a whole request: four forged
     *         DATA_REQUESTs of 30 000 for one request, three are paid (last
     *         case: B, which asked for none of it, ends the connection) ── */
    g_is_member[SR] = true;
    nodus_p2p_reach_stats(&N[SR].h, &st);
    {
        const uint64_t before = st.data_paid;
        uint8_t buf[NODUS_REACH_LEN_DATA_REQUEST], ip[NODUS_REACH_IP_LEN];

        memset(ip, 0, sizeof(ip));
        CHECK(nodus_p2p_reach_ask(&N[SR].h, N[SB].sid, 0, N[SR].port, rid) == 0, "S21: ask B");
        for (i = 0; i < 4; i++) {            /* before B reads the request */
            CHECK(nodus_p2p_host_send(&N[SB].h, N[SR].sid, NODUS_REACH_CHANNEL, buf,
                                      nodus_reach_enc_data_request(
                                          buf, rid, NODUS_P2P_REACH_DATA_BYTES, ip)),
                  "S21: a forged DATA_REQUEST is queued");
        }
        poll_alone(SB, SENT_MS);
        poll_alone(SR, SENT_MS);
        nodus_p2p_reach_stats(&N[SR].h, &st);
        CHECK(st.data_paid - before == 3u * NODUS_P2P_REACH_DATA_BYTES,
              "S21: three times 30 000 bytes are paid, the fourth is refused");
    }

    /* ── S24: an honest member asks a checker once per epoch OF THE CHECKER
     *         (A is the asker, B the only checker; A's record has left) ── */
    new_case();
    {
        const uint64_t e0 = (uint64_t)SVC_EPOCH_LEN * 50;     /* first block of epoch 50 */
        ans_t got = { SA, SB, -1, 1, true };
        own_t o = { SA, SB };
        int n_before;

        g_is_member[SA] = true;
        g_is_checker[SC] = g_is_checker[SD] = g_is_checker[SE] = false;
        g_is_checker[SB] = true;
        g_ch_height[SC] = g_ch_height[SD] = g_ch_height[SE] = 0;
        cmt_p2p_pex_set_ensure_peers_period(N[SA].h.pex, ASK_PEX_PERIOD_NS);
        cmt_p2p_pex_set_ensure_peers_period(N[SB].h.pex, ASK_PEX_PERIOD_NS);
        CHECK(drive_ms(all_mask(), pred_own_left, &o, ASK_WAIT_MS),
              "S24: A's record has left on the connection to B");
        g_height = e0 + 30;                  /* A's own height: epoch 51 */
        g_ch_height[SB] = 0;                 /* B's height is unknown */
        tick_for(SA, ASK_QUIET_MS);
        CHECK(ev_count(SA, NODUS_P2P_REACH_EV_ANSWER, -1, 0, SB) == 0,
              "S24: a checker whose height is unknown is not asked");
        g_ch_height[SB] = e0;                /* B announces the first block of epoch 50 */
        got.min = 1;
        CHECK(drive_ms(all_mask(), pred_ans, &got, ASK_WAIT_MS),
              "S24: asked once when B has committed the first block of its epoch");
        g_ch_height[SB] = e0 + 5;            /* more blocks of the same epoch */
        tick_for(SA, ASK_QUIET_MS);
        n_before = ev_count(SA, NODUS_P2P_REACH_EV_ANSWER, -1, 0, SB);
        CHECK(n_before == 1, "S24: not asked again in the same epoch of the checker");
        /* A is in epoch 51 already; B is still in epoch 50 and was asked in it */
        tick_for(SA, ASK_QUIET_MS);
        CHECK(ev_count(SA, NODUS_P2P_REACH_EV_ANSWER, -1, 0, SB) == 1,
              "S24: a checker behind the asker is not asked again for the epoch it was asked in");
        g_ch_height[SB] = e0 + SVC_EPOCH_LEN;      /* B's next epoch */
        got.min = 2;
        CHECK(drive_ms(all_mask(), pred_ans, &got, ASK_WAIT_MS),
              "S24: the next epoch of the checker: asked again");
        g_ch_height[SB] = e0 + 2 * SVC_EPOCH_LEN + 1;   /* an epoch AHEAD of A's (51) */
        got.min = 3;
        CHECK(drive_ms(all_mask(), pred_ans, &got, ASK_WAIT_MS),
              "S24: a checker an epoch ahead of the asker is asked once, for its epoch");
        tick_for(SA, ASK_QUIET_MS);
        CHECK(ev_count(SA, NODUS_P2P_REACH_EV_ANSWER, -1, 0, SB) == 3,
              "S24: and not again in that epoch");
        /* B announces what it likes: back an epoch and up again, three times */
        for (i = 0; i < 3; i++) {
            g_ch_height[SB] = e0 + SVC_EPOCH_LEN;
            tick_for(SA, ASK_QUIET_MS / 2);
            g_ch_height[SB] = e0 + 2 * SVC_EPOCH_LEN + 1;
            tick_for(SA, ASK_QUIET_MS / 2);
        }
        g_ch_height[SB] = e0 + 6 * SVC_EPOCH_LEN;  /* and five epochs ahead of A */
        tick_for(SA, ASK_QUIET_MS);
        CHECK(ev_count(SA, NODUS_P2P_REACH_EV_ANSWER, -1, 0, SB) == 3,
              "S24: heights that go back and up, or far ahead, cause no question");
        g_height = e0 + 6 * SVC_EPOCH_LEN;         /* A is there now */
        got.min = 4;
        CHECK(drive_ms(all_mask(), pred_ans, &got, ASK_WAIT_MS),
              "S24: once this node is there, it is asked");
        /* A is far ahead of what B announces: B starts low and climbs one epoch
         * at a time, each a new one and none above A's */
        g_height = e0 + 20 * SVC_EPOCH_LEN;
        for (i = 7; i <= 18; i++) {
            g_ch_height[SB] = e0 + (uint64_t)i * SVC_EPOCH_LEN;
            tick_for(SA, ASK_QUIET_MS / 2);
        }
        tick_for(SA, ASK_QUIET_MS);
        CHECK(ev_count(SA, NODUS_P2P_REACH_EV_ANSWER, -1, 0, SB) == 4,
              "S24: a checker that climbs from far behind causes no question");
        g_ch_height[SB] = e0 + 19 * SVC_EPOCH_LEN;
        got.min = 5;
        CHECK(drive_ms(all_mask(), pred_ans, &got, ASK_WAIT_MS),
              "S24: within one epoch of this node it is asked");
    }

    /* ── S25: the asker's old record names an address where nobody listens and
     *         the checker holds it; the asker signs a newer record naming its
     *         listener: the next request ends in answer 0 with the new port
     *         and the checker never dials the old address for it (A, B) ── */
    new_case();
    {
        const uint64_t e0 = (uint64_t)SVC_EPOCH_LEN * 50;
        heldrec_t held = { SB, SA };
        ans_t got = { SA, SB, -1, 1, true };
        const nodus_p2p_reach_event_t *ev1;

        g_height = e0 + 3 * SVC_EPOCH_LEN + 2;       /* epoch 53: fresh dial counters */
        CHECK(nodus_p2p_host_set_own_address(&N[SA].h, N[SA].ipstr, 1) == 0,
              "S25: A signs a record naming a port nobody listens on");
        CHECK(drive_ms(all_mask(), pred_held_current, &held, ASK_WAIT_MS),
              "S25: B holds the old record");
        CHECK(nodus_p2p_host_set_own_address(&N[SA].h, N[SA].ipstr, N[SA].port) == 0,
              "S25: A signs a newer record naming its listener");
        g_ch_height[SB] = e0 + 4 * SVC_EPOCH_LEN;   /* a new epoch of B: A asks at once... */
        nodus_p2p_reach_epoch_tick(&N[SA].h);        /* ...but its record has not left yet */
        CHECK(ev_count(SA, NODUS_P2P_REACH_EV_ANSWER, -1, 0, SB) == 0,
              "S25: nothing is asked before the newer record has left");
        CHECK(drive_ms(all_mask(), pred_ans, &got, ASK_WAIT_MS),
              "S25: asked after the record has left");
        tick_for(SA, ASK_QUIET_MS);
        ev1 = find_ev(SA, NODUS_P2P_REACH_EV_ANSWER, -1, SB);
        CHECK(ev1 != NULL && ev1->code == 0 && ev1->port == N[SA].port,
              "S25: the first answer is 0 at the NEW port");
        CHECK(ev_count(SA, NODUS_P2P_REACH_EV_ANSWER, -1, 0, SB) == 1 &&
              ev_count(SA, NODUS_P2P_REACH_EV_ANSWER, 1, 0, SB) == 0,
              "S25: the old address was never dialed for this request");
    }

    /* ── S26: A holds no record of B (B is not bonded for A's book, so the push
     *         is refused): answer 6; B has the record pushed once more, asks
     *         again when it has left, and is dialed. B is the asker, A the
     *         checker (A never held a record of B: B was not bonded before) ── */
    new_case();
    {
        const uint64_t e0 = (uint64_t)SVC_EPOCH_LEN * 50;
        ans_t six = { SB, SA, 6, 1, true };
        ans_t zero = { SB, SA, 0, 1, true };
        own_t o = { SB, SA };

        g_height = e0 + 5 * SVC_EPOCH_LEN + 2;       /* epoch 55: fresh dial counters */
        g_is_member[SB] = true;
        g_is_checker[SA] = true;
        g_unbonded[SB] = true;
        N[SB].h.self_bonded = true;
        cmt_p2p_pex_own_record_changed(N[SB].h.pex);
        CHECK(drive_ms(all_mask(), pred_own_left, &o, ASK_WAIT_MS),
              "S26: B's record has left (and A refused it)");
        g_ch_height[SA] = e0 + 5 * SVC_EPOCH_LEN;
        CHECK(drive_ms(all_mask(), pred_ans, &six, ASK_WAIT_MS),
              "S26: A answers 6: no record of B");
        g_unbonded[SB] = false;              /* A accepts the record the next time */
        CHECK(drive_ms(all_mask(), pred_ans, &zero, ASK_WAIT_MS),
              "S26: B pushed it again, asked again and was dialed (answer 0)");
        g_is_member[SB] = false;
    }

    /* ── S27: a member that the checker holds no record of: answer 6; the
     *         record arrives (a node with no peer exchange: nothing is
     *         pushed, nothing waits) and the next request dials it ── */
    new_case();
    {
        const char *why;

        g_is_member[SF] = true;
        CHECK(nodus_p2p_reach_ask(&N[SF].h, N[SB].sid, NODUS_REACH_MODE_RECORD, 0, NULL) == 0,
              "S27: F asks in mode 1");
        memset(want, 0, sizeof(want));
        want[0].node = SF; want[0].kind = NODUS_P2P_REACH_EV_ANSWER; want[0].code = 6;
        want[0].peer = SB; want[0].min = 1;
        want[1].node = -1;
        w2.quiet = false;
        CHECK(drive_ms(all_mask(), pred_wait2, &w2, ASK_WAIT_MS),
              "S27: no record: answer 6");
        g_rec_ip = N[SF].ipstr;
        why = inject_record(SB, SF, N[SF].port, 40, chain);
        g_rec_ip = REC_IP;
        CHECK(why == NULL, why);
        CHECK(nodus_p2p_reach_ask(&N[SF].h, N[SB].sid, NODUS_REACH_MODE_RECORD, 0, NULL) == 0,
              "S27: F asks again");
        want[0].code = 0;
        CHECK(drive_ms(all_mask(), pred_wait2, &w2, ASK_WAIT_MS),
              "S27: the record is there: dialed (answer 0)");
        g_is_member[SF] = false;
    }

    /* ── S28: a record of the member that is still in verification is not
     *         read: the book says so until the verdict is applied (B's own
     *         book, a record of A signed one step later) ── */
    new_case();
    {
        heldrec_t held = { SB, SA };
        uint8_t rec[CMT_P2P_ADDR_REC_SIZE];
        cmt_p2p_netaddr_t src;
        uint64_t seq = 0;
        int arc;

        CHECK(nodus_p2p_host_set_own_address(&N[SA].h, N[SA].ipstr, N[SA].port) == 0,
              "S28: A signs a newer record");
        memcpy(rec, N[SA].h.own_rec, sizeof(rec));
        CHECK(cmt_p2p_netaddr_new(N[SA].sid, &N[SA].ip, N[SA].port, &src) == CMT_OK,
              "S28: source address");
        /* handed to B's book from the test, B not polled: the verification runs
         * on B's worker and its verdict is applied only when B polls */
        arc = cmt_p2p_addrbook_add_signed(N[SB].h.book, NULL, &src, rec,
                                          CMT_P2P_ADDR_REC_SIZE, NULL);
        CHECK(arc == CMT_P2P_AB_PENDING || arc == CMT_P2P_AB_OK,
              "S28: the record is queued for verification");
        if (arc == CMT_P2P_AB_PENDING) {
            CHECK(cmt_p2p_addrbook_verifying(N[SB].h.book, N[SA].sid),
                  "S28: the book says a record of A is in verification");
        }
        CHECK(drive_ms(all_mask(), pred_not_verifying, &held, ASK_WAIT_MS),
              "S28: the verdict is applied");
        CHECK(cmt_p2p_addrbook_record(N[SB].h.book, N[SA].sid, &seq) != NULL &&
              seq == N[SA].h.own_seq, "S28: B holds the newer record now");
    }

    /* ── S29: the wait for a record in verification, on the real hosts. B holds
     *         an older record of A naming a port nobody listens on. B is NOT
     *         polled while A alone signs a newer record, pushes it and, once it
     *         has left, sends the request: B then finds the record and the
     *         request together in its socket. The record is queued for
     *         verification in that pass and its verdict is applied at the
     *         start of the next one, so `svc_tick` of the SAME pass meets a
     *         request whose member's record is still in verification: it waits.
     *         The answer is 0 at the NEW port, no dial went to the old one. ── */
    new_case();
    {
        const uint64_t e0 = (uint64_t)SVC_EPOCH_LEN * 50;
        heldrec_t held = { SB, SA };
        own_t o = { SA, SB };
        ans_t got = { SA, SB, -1, 1, true };
        const nodus_p2p_reach_event_t *ev1;
        nodus_p2p_reach_stats_t bst;
        struct timespec t0;
        uint64_t seq = 0;

        g_height = e0 + 7 * SVC_EPOCH_LEN + 2;          /* epoch 57: fresh counters */
        CHECK(nodus_p2p_host_set_own_address(&N[SA].h, N[SA].ipstr, 1) == 0,
              "S29: A signs a record naming a port nobody listens on");
        CHECK(drive_ms(all_mask(), pred_held_current, &held, ASK_WAIT_MS),
              "S29: B holds the old record");
        g_ch_height[SB] = e0 + 7 * SVC_EPOCH_LEN;       /* a new epoch of B */
        CHECK(nodus_p2p_host_set_own_address(&N[SA].h, N[SA].ipstr, N[SA].port) == 0,
              "S29: A signs the newer record naming its listener");
        (void)clock_gettime(CLOCK_MONOTONIC, &t0);
        while (!pred_own_left(&o)) {                    /* ONLY A is polled */
            CHECK(ms_since(&t0) < ASK_WAIT_MS,
                  "S29: the newer record never left A (bound by the clock)");
            poll_alone(SA, 20);
        }
        nodus_p2p_reach_epoch_tick(&N[SA].h);           /* asks: the record is behind it */
        poll_alone(SA, SENT_MS);                        /* the request is written */
        /* ONE pass of B: it reads the record and the request together */
        (void)nodus_p2p_host_poll(&N[SB].h, 1);
        collect(&N[SB]);
        nodus_p2p_reach_stats(&N[SB].h, &bst);
        CHECK(cmt_p2p_addrbook_pending_verifications(N[SB].h.book) >= 1 &&
              bst.requests >= 1,
              "S29: in B's first pass the record is in verification AND the request "
              "is held (both arrived in one read; if this fails the case did not "
              "force the wait)");
        CHECK(cmt_p2p_addrbook_record(N[SB].h.book, N[SA].sid, &seq) != NULL &&
              seq < N[SA].h.own_seq,
              "S29: B still holds the OLD record at that moment");
        CHECK(drive_ms(all_mask(), pred_ans, &got, ASK_WAIT_MS),
              "S29: the request is answered");
        tick_for(SA, ASK_QUIET_MS);
        ev1 = find_ev(SA, NODUS_P2P_REACH_EV_ANSWER, -1, SB);
        CHECK(ev1 != NULL && ev1->code == 0 && ev1->port == N[SA].port,
              "S29: the first answer is 0 at the NEW port");
        CHECK(ev_count(SA, NODUS_P2P_REACH_EV_ANSWER, 1, 0, SB) == 0,
              "S29: nothing was dialed at the old port");
    }

    /* ── S30: the epoch question does not take the place of a mode-0 check.
     *         A's record has left, a mode-0 request is open and answered: the
     *         tick leaves the checker alone, the answer stays readable; after
     *         the embedder closes it the question in mode 1 goes out. A's own
     *         epoch equals B's here, so a mode-0 request that counted as the
     *         question of the epoch would keep it from ever being asked. ── */
    new_case();
    {
        const uint64_t e0 = (uint64_t)SVC_EPOCH_LEN * 50;
        own_t o = { SA, SB };
        ans_t one = { SA, SB, -1, 1, false };
        ans_t two = { SA, SB, -1, 2, true };
        nodus_reach_answer_t held_ans[8];
        bool readable = false;
        int n, k;

        g_height = e0 + 8 * SVC_EPOCH_LEN + 2;          /* epoch 58, B's as well */
        g_ch_height[SB] = e0 + 8 * SVC_EPOCH_LEN;
        CHECK(drive_ms(all_mask(), pred_own_left, &o, ASK_WAIT_MS),
              "S30: A's record has left");
        CHECK(nodus_p2p_reach_ask(&N[SA].h, N[SB].sid, NODUS_REACH_MODE_OBSERVED,
                                  N[SA].port, NULL) == 0, "S30: a mode-0 request");
        CHECK(drive_ms(all_mask(), pred_ans, &one, ASK_WAIT_MS),
              "S30: the mode-0 request is answered");
        tick_for(SA, ASK_QUIET_MS);
        CHECK(ev_count(SA, NODUS_P2P_REACH_EV_ANSWER, -1, 0, SB) == 1,
              "S30: the tick leaves a checker with an open mode-0 request alone");
        n = nodus_p2p_reach_answers(&N[SA].h, held_ans, 8);
        for (k = 0; k < n; k++) {
            if (strcmp(held_ans[k].checker, N[SB].sid) == 0 && held_ans[k].code == 0) {
                readable = true;
            }
        }
        CHECK(readable, "S30: the mode-0 answer is still there for the verdict");
        nodus_p2p_reach_ask_close(&N[SA].h, N[SB].sid);
        CHECK(drive_ms(all_mask(), pred_ans, &two, ASK_WAIT_MS),
              "S30: after the close the question of the epoch goes out in mode 1");
    }

    /* ── S31: a mode-0 request replaces a mode-1 request that is not answered
     *         (B is not polled, so it holds both): the checker drops the older
     *         one and no dial comes, so after the close the question of THAT
     *         epoch is asked again ── */
    new_case();
    {
        const uint64_t e0 = (uint64_t)SVC_EPOCH_LEN * 50;
        ans_t one = { SA, SB, -1, 1, false };
        ans_t two = { SA, SB, -1, 2, true };

        g_height = e0 + 9 * SVC_EPOCH_LEN + 2;          /* epoch 59, B's as well */
        g_ch_height[SB] = e0 + 9 * SVC_EPOCH_LEN;
        nodus_p2p_reach_epoch_tick(&N[SA].h);           /* the question: unanswered */
        poll_alone(SA, SENT_MS);
        CHECK(nodus_p2p_reach_ask(&N[SA].h, N[SB].sid, NODUS_REACH_MODE_OBSERVED,
                                  N[SA].port, NULL) == 0,
              "S31: a mode-0 request replaces it");
        poll_alone(SA, SENT_MS);
        CHECK(drive_ms(all_mask(), pred_ans, &one, ASK_WAIT_MS),
              "S31: the mode-0 request is answered");
        tick_for(SA, ASK_QUIET_MS);
        CHECK(ev_count(SA, NODUS_P2P_REACH_EV_ANSWER, -1, 0, SB) == 1,
              "S31: the tick leaves the open mode-0 request alone; the older "
              "request got no answer");
        nodus_p2p_reach_ask_close(&N[SA].h, N[SB].sid);
        CHECK(drive_ms(all_mask(), pred_ans, &two, ASK_WAIT_MS),
              "S31: after the close the question of that epoch is asked again");
        nodus_p2p_reach_ask_close(&N[SA].h, N[SB].sid);
    }

    /* ── S32: the check of a request that was replaced meanwhile ends well: it
     *         confirms nothing about the new request ── */
    new_case();
    {
        const uint64_t e0 = (uint64_t)SVC_EPOCH_LEN * 50;
        uint8_t rid2[NODUS_REACH_ID_LEN], b[NODUS_REACH_LEN_ANSWER];
        nodus_reach_answer_t of_b;
        pool_t under_way = { SA, 1, -1, -1 }, both = { SB, 1, 2, 1 };

        g_height = e0 + 10 * SVC_EPOCH_LEN + 2;         /* epoch 60 */
        spin(20);
        nodus_p2p_reach_test_silent_checker(&N[SB].h, true);
        CHECK(nodus_p2p_reach_ask(&N[SA].h, N[SB].sid, 0, N[SA].port, rid) == 0,
              "S32: the first request");
        CHECK(drive_ms(all_mask(), pred_pool, &under_way, ASK_WAIT_MS),
              "S32: its check is under way at A");
        CHECK(nodus_p2p_reach_ask(&N[SA].h, N[SB].sid, 0, N[SA].port, rid2) == 0,
              "S32: the second request replaces it");
        CHECK(drive_ms(all_mask(), pred_pool, &both, ASK_WAIT_MS),
              "S32: B holds both, one dial under way");
        CHECK(ev_count(SA, NODUS_P2P_REACH_EV_CHECK, -1, 0, SB) == 0,
              "S32: the first check has not ended yet");
        nodus_p2p_reach_test_silent_checker(&N[SB].h, false);
        memset(want, 0, sizeof(want));
        want[0].node = SA; want[0].kind = NODUS_P2P_REACH_EV_CHECK; want[0].code = 0;
        want[0].role = NODUS_P2P_REACH_ASKER; want[0].peer = SB; want[0].min = 1;
        want[1].node = -1;
        w2.quiet = false;
        CHECK(drive_ms(all_mask(), pred_wait2, &w2, ASK_WAIT_MS),
              "S32: the first check ends well");
        /* an answer to the NEW request, before its own check: A is told of an
         * address, and has not seen the checker there */
        ip16_of(&N[SA].ip, aip);
        CHECK(nodus_p2p_host_send(&N[SB].h, N[SA].sid, NODUS_REACH_CHANNEL, b,
                                  nodus_reach_enc_answer(b, rid2, 1, aip, N[SA].port)),
              "S32: a forged answer 1 to the new request");
        poll_alone(SB, SENT_MS);
        poll_alone(SA, SENT_MS);
        CHECK(answer_of(SA, SB, &of_b) && of_b.code == 1 && !of_b.confirmed,
              "S32: the late check of the old request confirmed nothing");
        want[0].kind = NODUS_P2P_REACH_EV_ANSWER; want[0].role = 0;
        CHECK(drive_ms(all_mask(), pred_wait2, &w2, ASK_WAIT_MS),
              "S32: the new request is answered 0");
        CHECK(answer_of(SA, SB, &of_b) && of_b.code == 0 && of_b.confirmed,
              "S32: and its own check confirmed it");
        ev = find_ev(SA, NODUS_P2P_REACH_EV_ANSWER, 0, SB);
        CHECK(ev != NULL && memcmp(ev->request_id, rid2, sizeof(rid2)) == 0 &&
              nodus_p2p_host_has_peer(&N[SA].h, N[SB].sid),
              "S32: one connection, the new id");
        nodus_p2p_reach_ask_close(&N[SA].h, N[SB].sid);
    }

    /* ── S33: one dial at a time for one member, whatever it renames ── */
    new_case();
    {
        const uint64_t e0 = (uint64_t)SVC_EPOCH_LEN * 50;
        pool_t under_way = { SB, 1, 1, 1 }, both = { SB, 1, 2, 1 };
        uint16_t mute_port = 0;
        const char *why;
        int mute;

        g_height = e0 + 11 * SVC_EPOCH_LEN + 2;         /* epoch 61 */
        g_is_member[SR] = true;
        spin(20);
        mute = mute_listener("127.0.0.77", &mute_port);
        CHECK(mute >= 0, "S33: a listener that never answers");
        g_rec_ip = "127.0.0.77";
        why = inject_record(SB, SR, mute_port, 100, chain);
        g_rec_ip = REC_IP;
        CHECK(why == NULL, why);
        CHECK(nodus_p2p_reach_ask(&N[SR].h, N[SB].sid, NODUS_REACH_MODE_RECORD, 0,
                                  NULL) == 0, "S33: ask");
        CHECK(drive_ms(all_mask(), pred_pool, &under_way, ASK_WAIT_MS),
              "S33: the first dial is under way");
        why = inject_record(SB, SR, closed_port, 101, chain);
        CHECK(why == NULL, why);
        CHECK(nodus_p2p_reach_ask(&N[SR].h, N[SB].sid, NODUS_REACH_MODE_RECORD, 0,
                                  rid) == 0, "S33: another address, asked again");
        CHECK(drive_ms(all_mask(), pred_pool, &both, ASK_WAIT_MS),
              "S33: B holds both requests, one dial");
        poll_but(-1, 400);
        CHECK(pred_pool(&both) &&
              ev_count(SR, NODUS_P2P_REACH_EV_ANSWER, -1, 0, SB) == 0,
              "S33: no second dial while the first is under way");
        memset(want, 0, sizeof(want));
        want[0].node = SR; want[0].kind = NODUS_P2P_REACH_EV_ANSWER; want[0].code = 1;
        want[0].peer = SB; want[0].min = 1;
        want[1].node = -1;
        w2.quiet = false;
        CHECK(drive_ms(all_mask(), pred_wait2, &w2, ASK_WAIT_MS),
              "S33: the first dial ended, the second was made (answer 1)");
        ev = find_ev(SR, NODUS_P2P_REACH_EV_ANSWER, 1, SB);
        CHECK(ev != NULL && memcmp(ev->request_id, rid, sizeof(rid)) == 0 &&
              ev->port == closed_port, "S33: it is the new request's, at the new address");
        (void)close(mute);
    }

    /* ── S34: three dials for one recorded address, also when another one came
     *         between them ── */
    new_case();
    {
        const uint64_t e0 = (uint64_t)SVC_EPOCH_LEN * 50;
        const char *why;

        g_height = e0 + 12 * SVC_EPOCH_LEN + 2;         /* epoch 62 */
        spin(20);
        why = inject_record(SB, SR, (uint16_t)(closed_port + 30), 110, chain);
        CHECK(why == NULL, why);
        CHECK(nodus_p2p_reach_ask(&N[SR].h, N[SB].sid, NODUS_REACH_MODE_RECORD, 0,
                                  NULL) == 0, "S34: ask");
        memset(want, 0, sizeof(want));
        want[0].node = SR; want[0].kind = NODUS_P2P_REACH_EV_ANSWER; want[0].code = 1;
        want[0].peer = SB;
        want[1].node = -1;
        for (i = 1; i <= 3; i++) {
            want[0].min = i;
            CHECK(drive_ms(all_mask(), pred_wait2, &w2, ASK_WAIT_MS),
                  "S34: three dials for the first address");
            if (i < 3) {
                g_height += SVC_EPOCH_LEN / 4;
            }
        }
        why = inject_record(SB, SR, (uint16_t)(closed_port + 31), 111, chain);
        CHECK(why == NULL, why);
        CHECK(nodus_p2p_reach_ask(&N[SR].h, N[SB].sid, NODUS_REACH_MODE_RECORD, 0,
                                  NULL) == 0, "S34: another address");
        want[0].min = 4;
        CHECK(drive_ms(all_mask(), pred_wait2, &w2, ASK_WAIT_MS),
              "S34: it is dialed");
        why = inject_record(SB, SR, (uint16_t)(closed_port + 30), 112, chain);
        CHECK(why == NULL, why);
        CHECK(nodus_p2p_reach_ask(&N[SR].h, N[SB].sid, NODUS_REACH_MODE_RECORD, 0,
                                  NULL) == 0, "S34: the first address again");
        want[0].code = 4;
        want[0].min = 1;
        CHECK(drive_ms(all_mask(), pred_wait2, &w2, ASK_WAIT_MS),
              "S34: refused, its three dials are used up");
        CHECK(ev_count(SR, NODUS_P2P_REACH_EV_ANSWER, 1, 0, SB) == 4,
              "S34: four dials in all");
    }

    /* ── S35: signed records are for members and checkers ── */
    new_case();
    {
        uint8_t fp[64];

        CHECK(qgp_sha3_512(N[SR].id.pk.bytes, NODUS_PK_BYTES, fp) == 0 &&
              cmt_p2p_addrbook_record(N[SB].h.book, N[SR].sid, NULL) != NULL,
              "S35: B holds the record");
        g_is_member[SR] = false;
        CHECK(nodus_p2p_reach_ask_record(&N[SR].h, N[SB].sid, fp) == 0, "S35: ask");
        memset(want, 0, sizeof(want));
        want[0].node = SR; want[0].kind = NODUS_P2P_REACH_EV_RECORD; want[0].code = -1;
        want[0].peer = SB; want[0].min = 1;
        want[1].node = -1;
        CHECK(drive_ms(all_mask(), pred_wait2, &w2, ASK_WAIT_MS), "S35: answered");
        ev = find_ev(SR, NODUS_P2P_REACH_EV_RECORD, -1, SB);
        CHECK(ev != NULL && !ev->found, "S35: a stranger is told: not found");
        g_is_member[SR] = true;
        poll_but(-1, 1100);                             /* B answers one a second */
        new_case();
        CHECK(nodus_p2p_reach_ask_record(&N[SR].h, N[SB].sid, fp) == 0,
              "S35: ask as a member");
        CHECK(drive_ms(all_mask(), pred_wait2, &w2, ASK_WAIT_MS), "S35: answered again");
        ev = find_ev(SR, NODUS_P2P_REACH_EV_RECORD, -1, SB);
        CHECK(ev != NULL && ev->found, "S35: a member gets it");
    }

    /* ── S37: the two halves together. A member that is AHEAD of a validator at
     *         an epoch's first block: its question comes after the validator
     *         has committed that block too, so the validator's dial begins and
     *         ends in the new epoch and is the evidence for a good bit ── */
    new_case();
    {
        const uint64_t e1 = (uint64_t)SVC_EPOCH_LEN * 80;       /* above every epoch
                                                                   asked so far */
        ans_t one = { SA, SB, 0, 1, true };
        ans_t two = { SA, SB, 0, 2, true };
        nodus_stpay_t *pay = nodus_stpay_new();
        const nodus_p2p_reach_check_t *c;
        uint64_t seq = 0;
        bool kept, good, before;

        CHECK(pay != NULL, "S37: an evidence table");
        g_own_height[SB] = e1 - 1;              /* B: the last block before it   */
        g_ch_height[SB] = e1 - 1;               /* and that is what it announced */
        g_own_height[SA] = e1 - 1;              /* A as well: the question of the
                                                 * old epoch is asked and answered */
        kept = drive_ms(all_mask(), pred_ans, &one, ASK_WAIT_MS);
        g_own_height[SA] = e1;                  /* A has the new epoch's first block */
        tick_for(SA, ASK_QUIET_MS);
        kept = kept && ev_count(SA, NODUS_P2P_REACH_EV_ANSWER, -1, 0, SB) == 1 && g_mc_n == 1;
        if (!kept) {
            nodus_stpay_free(pay);
        }
        CHECK(kept, "S37: nothing more is asked while B is in the epoch before");
        g_own_height[SB] = e1;                  /* B commits it 1 block later    */
        g_ch_height[SB] = e1;
        kept = drive_ms(all_mask(), pred_ans, &two, ASK_WAIT_MS) && mc_count(SA, 0, 0) == 2;
        c = kept ? mc_nth(SA, 1) : NULL;
        kept = c != NULL && c->dial_height == e1 && c->end_height == e1 &&
               nodus_stpay_note(pay, c->peer_id, (uint8_t)c->code, c->heights_known,
                                c->dial_height, c->end_height, c->record_seq, c->ip,
                                c->port, SVC_EPOCH_LEN);
        good = kept && cmt_p2p_addrbook_record(N[SB].h.book, N[SA].sid, &seq) != NULL &&
               nodus_stpay_bit(true, nodus_stpay_close(pay, N[SA].sid, e1, true, seq, NULL), true);
        before = nodus_stpay_bit(true, nodus_stpay_close(pay, N[SA].sid, e1 - SVC_EPOCH_LEN,
                                                         true, seq, NULL), true);
        nodus_stpay_free(pay);
        g_own_height[SA] = g_own_height[SB] = 0;
        CHECK(kept, "S37: then one dial, begun and ended in the new epoch");
        CHECK(good, "S37: it is the evidence for a good bit in that epoch");
        CHECK(!before, "S37: and for no other");
    }

    /* ── S38: a mode-0 request replaces a mode-1 request whose dial failed and
     *         was still to be repeated (B holds it for the height of the repeat):
     *         the repeat is gone, so the question of that epoch is asked again and
     *         finds the port that is open by then ── */
    new_case();
    {
        const uint64_t e2 = (uint64_t)SVC_EPOCH_LEN * 82;       /* above S37's   */
        ans_t failed = { SA, SB, 1, 1, true }, failed0 = { SA, SB, 1, 2, false };
        ans_t good = { SA, SB, 0, 1, true };

        g_height = e2 + 2;
        g_ch_height[SB] = e2;
        (void)nodus_net_close(N[SA].h.io.listen_fd);
        N[SA].h.io.listen_fd = NODUS_SOCK_INVALID;
        CHECK(drive_ms(all_mask(), pred_ans, &failed, ASK_WAIT_MS),
              "S38: the question of the epoch, the port is closed");
        /* the embedder can see that a dial is still to come, and for how long */
        CHECK(nodus_p2p_reach_record_pending(&N[SA].h), "S38: a repeat is to come");
        g_own_height[SA] = g_height + 2u * (SVC_EPOCH_LEN / 4u) + 1u;
        CHECK(!nodus_p2p_reach_record_pending(&N[SA].h),
              "S38: not for ever, by A's own height: B still says the old one");
        g_own_height[SA] = 0;
        CHECK(nodus_p2p_reach_record_pending(&N[SA].h), "S38: (put back)");
        CHECK(nodus_p2p_reach_ask(&N[SA].h, N[SB].sid, NODUS_REACH_MODE_OBSERVED,
                                  N[SA].port, NULL) == 0, "S38: a mode-0 request");
        CHECK(!nodus_p2p_reach_record_pending(&N[SA].h), "S38: it took that place");
        CHECK(drive_ms(all_mask(), pred_ans, &failed0, ASK_WAIT_MS),
              "S38: it is answered, closed as well");
        CHECK(nodus_p2p_io_listen(&N[SA].h.io, N[SA].ipstr, N[SA].port) == 0,
              "S38: the port is open again");
        tick_for(SA, ASK_QUIET_MS);
        CHECK(ev_count(SA, NODUS_P2P_REACH_EV_ANSWER, 0, 0, SB) == 0,
              "S38: nobody has dialled it yet");
        nodus_p2p_reach_ask_close(&N[SA].h, N[SB].sid);
        CHECK(drive_ms(all_mask(), pred_ans, &good, ASK_WAIT_MS),
              "S38: asked again in the same epoch, and dialled");
        CHECK(mc_count(SA, 0, 0) >= 1, "S38: the evidence of that epoch is a good dial");
        CHECK(!nodus_p2p_reach_record_pending(&N[SA].h), "S38: answered 0: no dial is to come");
        nodus_p2p_reach_ask_close(&N[SA].h, N[SB].sid);
    }

    /* ── S36: a request that has to wait got no NOTICE (last: B ends the
     *         connection) ── */
    new_case();
    {
        const uint64_t e0 = (uint64_t)SVC_EPOCH_LEN * 50;
        pool_t under_way = { SB, 1, 1, 1 }, both = { SB, 1, 2, 1 };
        uint8_t b[NODUS_REACH_LEN_READY];
        uint16_t mute_port = 0;
        inv_t gone;
        const char *why;
        int mute;

        g_height = e0 + 13 * SVC_EPOCH_LEN + 2;         /* epoch 63 */
        spin(20);
        mute = mute_listener("127.0.0.77", &mute_port);
        CHECK(mute >= 0, "S36: a listener that never answers");
        g_rec_ip = "127.0.0.77";
        why = inject_record(SB, SR, mute_port, 200, chain);
        g_rec_ip = REC_IP;
        CHECK(why == NULL, why);
        CHECK(nodus_p2p_reach_ask(&N[SR].h, N[SB].sid, NODUS_REACH_MODE_RECORD, 0,
                                  NULL) == 0, "S36: ask");
        CHECK(drive_ms(all_mask(), pred_pool, &under_way, ASK_WAIT_MS),
              "S36: the first dial is under way");
        why = inject_record(SB, SR, closed_port, 201, chain);
        CHECK(why == NULL, why);
        CHECK(nodus_p2p_reach_ask(&N[SR].h, N[SB].sid, NODUS_REACH_MODE_RECORD, 0,
                                  rid) == 0, "S36: another address, asked again");
        CHECK(drive_ms(all_mask(), pred_pool, &both, ASK_WAIT_MS),
              "S36: B holds both requests, one dial");
        poll_but(-1, 400);
        gone.a = SB;
        gone.b = SR;
        CHECK(!pred_gone(&gone), "S36: still connected");
        CHECK(nodus_p2p_host_send(&N[SR].h, N[SB].sid, NODUS_REACH_CHANNEL, b,
                                  nodus_reach_enc_id_only(b, NODUS_REACH_K_READY, rid)),
              "S36: SR says READY all the same");
        CHECK(drive_ms(all_mask(), pred_gone, &gone, ASK_WAIT_MS),
              "S36: a READY without a NOTICE ends the connection");
        CHECK(ev_count(SR, NODUS_P2P_REACH_EV_ANSWER, 1, 0, SB) == 0,
              "S36: and got no second dial");
        (void)close(mute);
    }

out:
    return rc;
}

int main(void)
{
    int rc = 0;
    static const uint8_t chain[32] = {
        0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a,
        0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a,
        0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a,
        0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a };
    char root[] = "/tmp/test_p2p_reach_XXXXXX";
    bool have_root = false;
    char persist[CMT_P2P_NETADDR_STR_MAX];
    uint8_t t1[NODUS_P2P_REACH_TOKEN_LEN], t2[NODUS_P2P_REACH_TOKEN_LEN];
    int fd_start, fd_linked, i;
    const int A = 0, B = 1, C = 2;
    inv_t inv;
    wait_t w;
    cmt_p2p_netaddr_t to;
    const char *why;

    fd_start = count_fds();
    CHECK(fd_start > 0, "count descriptors");
    CHECK(mkdtemp(root) != NULL, "mkdtemp");
    have_root = true;

    /* Setup: A, C idle; B dials A. All three on their own address. */
    CHECK(node_build(A, root, chain, "127.0.0.2", NULL) == 0, "host A");
    snprintf(persist, sizeof(persist), "%s@127.0.0.2:%u", N[A].sid, (unsigned)N[A].port);
    CHECK(node_build(B, root, chain, "127.0.0.3", persist) == 0, "host B");
    CHECK(node_build(C, root, chain, "127.0.0.4", NULL) == 0, "host C");
    CHECK(!N[A].h.cfg.allow_duplicate_ip && !N[B].h.cfg.allow_duplicate_ip &&
          !N[C].h.cfg.allow_duplicate_ip, "production filter: allow_duplicate_ip off");
    inv.a = A;
    inv.b = B;
    CHECK(drive((1u << A) | (1u << B) | (1u << C), pred_linked, &inv, NULL, NULL),
          "A and B connected");
    inv_take(&inv, A, B);
    CHECK(inv.a_peer != NULL && inv.b_peer != NULL, "both hold the other as a peer");
    CHECK(cmt_p2p_conn_set_has_ip(&N[A].h.t.conns, &N[B].ip) &&
          cmt_p2p_conn_set_has_ip(&N[B].h.t.conns, &N[A].ip),
          "each connection set holds the other's IP (the filter is live)");
    CHECK(filtered(A, B) && filtered(B, A),
          "an ordinary second connection from that IP is FILTERED");
    CHECK(quiet(&N[A]) && quiet(&N[B]) && quiet(&N[C]), "pools idle");
    fd_linked = count_fds();
    token_make(t1, 0x10);

    /* (a) A asks, B checks. */
    CHECK(nodus_p2p_reach_expect(&N[A].h, N[B].sid, &N[B].ip, t1, 0) == 0, "(a) window");
    to = addr_of(A);
    CHECK(nodus_p2p_reach_dial(&N[B].h, &to, t1) == 0, "(a) dial");
    memset(&w, 0, sizeof(w));
    w.a = A; w.b = B; w.na = 1; w.nb = 1; w.quiet_too = true;
    CHECK(drive((1u << A) | (1u << B) | (1u << C), pred_wait, &w, inv_watch, &inv),
          inv.why != NULL ? inv.why : "(a) the check did not finish");
    CHECK(w.seen_active_a && w.seen_active_b, "(a) both pools were seen in use");
    CHECK(N[A].nev == 1 && N[B].nev == 1 && N[C].nev == 0, "(a) one event each");
    CHECK(N[A].ev[0].role == NODUS_P2P_REACH_ASKER &&
          N[A].ev[0].code == NODUS_P2P_REACH_REACHED && !N[A].ev[0].timed_out &&
          strcmp(N[A].ev[0].peer_id, N[B].sid) == 0, "(a) asker: REACHED, B's key");
    CHECK(N[B].ev[0].role == NODUS_P2P_REACH_CHECKER &&
          N[B].ev[0].code == NODUS_P2P_REACH_REACHED && !N[B].ev[0].timed_out &&
          strcmp(N[B].ev[0].peer_id, N[A].sid) == 0, "(a) checker: REACHED, A's key");
    CHECK(count_fds() == fd_linked, "(a)(f) no descriptor left");
    why = ordinary_traffic(A, B);
    CHECK(why == NULL, why);
    CHECK(filtered(A, B) && filtered(B, A), "(a) the filter still refuses afterwards");
    reset_events();

    /* (b) the other order: B asks, A checks. */
    token_make(t2, 0x20);
    CHECK(nodus_p2p_reach_expect(&N[B].h, N[A].sid, &N[A].ip, t2, 0) == 0, "(b) window");
    to = addr_of(B);
    CHECK(nodus_p2p_reach_dial(&N[A].h, &to, t2) == 0, "(b) dial");
    memset(&w, 0, sizeof(w));
    w.a = A; w.b = B; w.na = 1; w.nb = 1; w.quiet_too = true;
    CHECK(drive((1u << A) | (1u << B) | (1u << C), pred_wait, &w, inv_watch, &inv),
          inv.why != NULL ? inv.why : "(b) the check did not finish");
    CHECK(w.seen_active_a && w.seen_active_b, "(b) both pools were seen in use");
    CHECK(N[A].ev[0].role == NODUS_P2P_REACH_CHECKER &&
          N[A].ev[0].code == NODUS_P2P_REACH_REACHED &&
          N[B].ev[0].role == NODUS_P2P_REACH_ASKER &&
          N[B].ev[0].code == NODUS_P2P_REACH_REACHED &&
          strcmp(N[B].ev[0].peer_id, N[A].sid) == 0, "(b) reached, asker saw A's key");
    CHECK(count_fds() == fd_linked, "(b)(f) no descriptor left");
    why = ordinary_traffic(A, B);
    CHECK(why == NULL, why);
    reset_events();

    /* (c) C's port answers where A was expected: the dial is pinned to A.
     * C's window fits B's key, IP and this token, so only the pin refuses. */
    CHECK(nodus_p2p_reach_expect(&N[C].h, N[B].sid, &N[B].ip, t1, WINDOW_NS) == 0,
          "(c) C's window");
    to = addr_of(C);
    memcpy(to.id, N[A].sid, sizeof(to.id));          /* pinned to A, at C's address */
    CHECK(nodus_p2p_reach_dial(&N[B].h, &to, t1) == 0, "(c) dial");
    memset(&w, 0, sizeof(w));
    w.a = B; w.b = C; w.na = 1; w.nb = 2; w.quiet_too = true;   /* C: failure, then window end */
    CHECK(drive((1u << A) | (1u << B) | (1u << C), pred_wait, &w, inv_watch, &inv),
          inv.why != NULL ? inv.why : "(c) did not settle");
    CHECK(N[B].nev == 1 && N[B].ev[0].role == NODUS_P2P_REACH_CHECKER &&
          N[B].ev[0].code == NODUS_P2P_REACH_OTHER_IDENTITY &&
          N[B].ev[0].transport_err == CMT_P2P_ERR_REJECTED_OTHER_KEY,
          "(c) the pinned dial was refused: authenticated as another key (code 2)");
    CHECK(N[C].nev == 2 && N[C].ev[0].code != NODUS_P2P_REACH_REACHED &&
          N[C].ev[1].code == NODUS_P2P_REACH_NO_CONNECTION && N[C].ev[1].timed_out,
          "(c) C never reached; its window ended unused");
    CHECK(count_fds() == fd_linked, "(c)(f) no descriptor left");
    reset_events();

    /* (d) no window on A: the dial is refused as today. */
    CHECK(quiet(&N[A]), "(d) A has no window");
    to = addr_of(A);
    CHECK(nodus_p2p_reach_dial(&N[B].h, &to, t1) == 0, "(d) dial");
    memset(&w, 0, sizeof(w));
    w.a = A; w.b = B; w.na = 0; w.nb = 1; w.quiet_too = true;
    CHECK(drive((1u << A) | (1u << B) | (1u << C), pred_wait, &w, inv_watch, &inv),
          inv.why != NULL ? inv.why : "(d) did not settle");
    CHECK(N[B].ev[0].role == NODUS_P2P_REACH_CHECKER &&
          N[B].ev[0].code == NODUS_P2P_REACH_NO_CONNECTION,
          "(d) the checker ended with no connection");
    CHECK(N[A].nev == 0, "(d) A's pool never saw the connection");
    CHECK(filtered(A, B), "(d) the transport's own answer for that IP is FILTERED");
    CHECK(count_fds() == fd_linked, "(d)(f) no descriptor left");
    reset_events();

    /* (e) the window is for C's key from B's IP; B comes with its own key
     * and the right token. */
    CHECK(nodus_p2p_reach_expect(&N[A].h, N[C].sid, &N[B].ip, t1, WINDOW_NS) == 0,
          "(e) window for C's key");
    to = addr_of(A);
    CHECK(nodus_p2p_reach_dial(&N[B].h, &to, t1) == 0, "(e) dial");
    memset(&w, 0, sizeof(w));
    w.a = A; w.b = B; w.na = 1; w.nb = 1;
    CHECK(drive((1u << A) | (1u << B) | (1u << C), pred_wait, &w, inv_watch, &inv),
          inv.why != NULL ? inv.why : "(e) did not settle");
    CHECK(N[A].ev[0].role == NODUS_P2P_REACH_ASKER &&
          N[A].ev[0].code == NODUS_P2P_REACH_OTHER_IDENTITY &&
          strcmp(N[A].ev[0].peer_id, N[B].sid) == 0,
          "(e) the asker closed the connection of the wrong key (B's)");
    CHECK(N[B].ev[0].code == NODUS_P2P_REACH_FAULT,
          "(e) the checker was not reached, though token and IP fit");
    {
        nodus_p2p_reach_stats_t st;

        nodus_p2p_reach_stats(&N[A].h, &st);
        CHECK(st.window_open, "(e) the window stays open until its end");
    }
    memset(&w, 0, sizeof(w));
    w.a = A; w.b = B; w.na = 2; w.nb = 1; w.quiet_too = true;     /* + the window's end */
    CHECK(drive((1u << A) | (1u << B) | (1u << C), pred_wait, &w, inv_watch, &inv),
          inv.why != NULL ? inv.why : "(e) the window did not end");
    CHECK(N[A].ev[1].code == NODUS_P2P_REACH_NO_CONNECTION && N[A].ev[1].timed_out,
          "(e) the window ended at its time");
    CHECK(count_fds() == fd_linked, "(e)(f) no descriptor left");
    reset_events();

    /* (g) a wrong token is refused, the window survives, the right one
     * then succeeds and closes it. */
    token_make(t2, 0x77);
    CHECK(nodus_p2p_reach_expect(&N[A].h, N[B].sid, &N[B].ip, t1, WINDOW_NS) == 0,
          "(g) window");
    to = addr_of(A);
    CHECK(nodus_p2p_reach_dial(&N[B].h, &to, t2) == 0, "(g) dial, wrong token");
    memset(&w, 0, sizeof(w));
    w.a = A; w.b = B; w.na = 1; w.nb = 1;
    CHECK(drive((1u << A) | (1u << B) | (1u << C), pred_wait, &w, inv_watch, &inv),
          inv.why != NULL ? inv.why : "(g) did not settle");
    CHECK(N[A].ev[0].role == NODUS_P2P_REACH_ASKER &&
          N[A].ev[0].code == NODUS_P2P_REACH_FAULT &&
          N[B].ev[0].code == NODUS_P2P_REACH_FAULT, "(g) the wrong token is refused");
    {
        nodus_p2p_reach_stats_t st;

        nodus_p2p_reach_stats(&N[A].h, &st);
        CHECK(st.window_open && st.entries == 0,
              "(g) the window survived the refused attempt, nothing in progress");
    }
    CHECK(nodus_p2p_reach_dial(&N[B].h, &to, t1) == 0, "(g) dial, right token");
    memset(&w, 0, sizeof(w));
    w.a = A; w.b = B; w.na = 2; w.nb = 2; w.quiet_too = true;
    CHECK(drive((1u << A) | (1u << B) | (1u << C), pred_wait, &w, inv_watch, &inv),
          inv.why != NULL ? inv.why : "(g) the second attempt did not finish");
    CHECK(N[A].ev[1].code == NODUS_P2P_REACH_REACHED &&
          N[B].ev[1].code == NODUS_P2P_REACH_REACHED,
          "(g) the right token succeeds on the same window");
    CHECK(count_fds() == fd_linked, "(g)(f) no descriptor left");
    reset_events();

    /* (i) both check each other at the same time: two connections of one IP in
     * each pool, one per direction; both succeed. */
    token_make(t2, 0x78);
    CHECK(nodus_p2p_reach_expect(&N[A].h, N[B].sid, &N[B].ip, t1, WINDOW_NS) == 0,
          "(i) A's window for B");
    CHECK(nodus_p2p_reach_expect(&N[B].h, N[A].sid, &N[A].ip, t2, WINDOW_NS) == 0,
          "(i) B's window for A");
    to = addr_of(A);
    CHECK(nodus_p2p_reach_dial(&N[B].h, &to, t1) == 0, "(i) B dials A");
    CHECK(nodus_p2p_reach_dial(&N[B].h, &to, t1) == 1,
          "(i) a second dial to that IP has no place");
    to = addr_of(B);
    CHECK(nodus_p2p_reach_dial(&N[A].h, &to, t2) == 0, "(i) A dials B");
    memset(&w, 0, sizeof(w));
    w.a = A; w.b = B; w.na = 2; w.nb = 2; w.quiet_too = true;
    CHECK(drive((1u << A) | (1u << B) | (1u << C), pred_wait, &w, inv_watch, &inv),
          inv.why != NULL ? inv.why : "(i) the two checks did not finish");
    CHECK(N[A].ev[0].code == NODUS_P2P_REACH_REACHED &&
          N[A].ev[1].code == NODUS_P2P_REACH_REACHED &&
          N[B].ev[0].code == NODUS_P2P_REACH_REACHED &&
          N[B].ev[1].code == NODUS_P2P_REACH_REACHED,
          "(i) both ports are reached");
    CHECK(count_fds() == fd_linked, "(i)(f) no descriptor left");
    reset_events();

    /* (h) a dial from another IP than the window's (C, window for B) is not
     * taken by the pool: it falls to the ordinary accept path, is never
     * REACHED, and leaves the window open and unused. The ordinary side
     * legitimately moves here (C is an ordinary inbound connection until its
     * NodeInfo fails), so no invariant watch; the counters must be back. */
    CHECK(nodus_p2p_reach_expect(&N[A].h, N[B].sid, &N[B].ip, t1, WINDOW_NS) == 0,
          "(h) window for B");
    to = addr_of(A);
    CHECK(nodus_p2p_reach_dial(&N[C].h, &to, t1) == 0, "(h) C dials");
    memset(&w, 0, sizeof(w));
    w.a = A; w.b = C; w.na = 0; w.nb = 1;
    CHECK(drive((1u << A) | (1u << B) | (1u << C), pred_wait, &w, NULL, NULL),
          "(h) C's attempt did not end");
    CHECK(N[C].ev[0].role == NODUS_P2P_REACH_CHECKER &&
          N[C].ev[0].code != NODUS_P2P_REACH_REACHED, "(h) C was not reached");
    CHECK(N[A].nev == 0, "(h) the pool took nothing and ended nothing");
    {
        nodus_p2p_reach_stats_t st;

        nodus_p2p_reach_stats(&N[A].h, &st);
        CHECK(st.window_open && st.entries == 0 && st.transport_slots == 0,
              "(h) the window is still open and unused");
    }
    memset(&w, 0, sizeof(w));
    w.a = A; w.b = C; w.na = 1; w.nb = 1; w.quiet_too = true;     /* the window's end */
    CHECK(drive((1u << A) | (1u << B) | (1u << C), pred_wait, &w, NULL, NULL),
          "(h) the window did not end");
    CHECK(inv_watch(&inv), "(h) A's ordinary side is back to the first connection only");
    CHECK(count_fds() == fd_linked, "(h)(f) no descriptor left");
    reset_events();

    /* (f) time-out: A is not polled, so the checker's handshake gets no
     * answer; its OWN time-out (1.5 s, before the transport's 3 s) ends it
     * while it is still in the handshake. */
    to = addr_of(A);
    CHECK(nodus_p2p_reach_dial(&N[B].h, &to, t1) == 0, "(f) dial, A silent");
    memset(&w, 0, sizeof(w));
    w.a = B; w.b = B; w.na = 1; w.nb = 1;
    CHECK(drive(1u << B, pred_wait, &w, NULL, NULL), "(f) the time-out did not come");
    CHECK(N[B].ev[0].role == NODUS_P2P_REACH_CHECKER &&
          N[B].ev[0].code == NODUS_P2P_REACH_NO_CONNECTION && N[B].ev[0].timed_out,
          "(f) the checker ended by its own time-out, no connection");
    {
        int pass;

        /* A wakes up and drains the dead connection from its backlog. */
        for (pass = 0; pass < 50; pass++) {
            (void)nodus_p2p_host_poll(&N[A].h, 1);
            collect(&N[A]);
        }
    }
    CHECK(quiet(&N[A]) && quiet(&N[B]), "(f) time-out: every place is free");
    CHECK(N[A].nev == 0, "(f) A's pool saw nothing of it");
    CHECK(count_fds() == fd_linked, "(f) time-out: no descriptor left");
    reset_events();

    /* (f) shutdown of all three hosts: descriptors are back to the start. */
    node_free(A);
    node_free(B);
    node_free(C);
    CHECK(count_fds() == fd_start, "(f) after freeing the hosts: no descriptor left");

    /* (f) shutdown in the middle of a check: E asks, F checks; both hosts
     * are freed while E has accepted and F is still in the handshake. */
    {
        const int E = 3, F = 4;

        CHECK(node_build(E, root, chain, "127.0.0.5", NULL) == 0, "host E");
        snprintf(persist, sizeof(persist), "%s@127.0.0.5:%u", N[E].sid,
                 (unsigned)N[E].port);
        CHECK(node_build(F, root, chain, "127.0.0.6", persist) == 0, "host F");
        inv.a = E;
        inv.b = F;
        CHECK(drive((1u << E) | (1u << F), pred_linked, &inv, NULL, NULL),
              "E and F connected");
        CHECK(nodus_p2p_reach_expect(&N[E].h, N[F].sid, &N[F].ip, t1, 0) == 0,
              "shutdown: window");
        to = addr_of(E);
        CHECK(nodus_p2p_reach_dial(&N[F].h, &to, t1) == 0, "shutdown: dial");
        {
            nodus_p2p_reach_stats_t se, sf;
            int pass;
            bool mid = false;

            for (pass = 0; pass < MAX_PASSES && !mid; pass++) {
                (void)nodus_p2p_host_poll(&N[E].h, 1);
                (void)nodus_p2p_host_poll(&N[F].h, 1);
                collect(&N[E]);
                collect(&N[F]);
                nodus_p2p_reach_stats(&N[E].h, &se);
                nodus_p2p_reach_stats(&N[F].h, &sf);
                mid = se.transport_slots > 0 && sf.entries > 0 &&
                      N[E].nev == 0 && N[F].nev == 0;
                if (N[E].nev > 0 || N[F].nev > 0) {
                    break;
                }
            }
            CHECK(mid, "shutdown: the check was caught in the middle");
        }
        node_free(E);
        node_free(F);
        CHECK(count_fds() == fd_start,
              "(f) shutdown in the middle of a check: no descriptor left");
    }

    /* the complete check over channel 0x74 */
    rc = run_service(root, chain);
    for (i = 0; i < NNODES; i++) {
        node_free(i);
    }
    CHECK(rc == 0, "the service cases passed");
    CHECK(count_fds() == fd_start, "after the service cases: no descriptor left");

    rmrf(root);
    CHECK(rmdir(root) == 0, "the temporary directory is removed");
    have_root = false;

out:
    for (i = 0; i < NNODES; i++) {
        node_free(i);
    }
    if (rc == 0) {
        QGP_LOG_INFO(LOG_TAG, "test_p2p_reach: all %d checks passed", g_checks);
    } else {
        QGP_LOG_ERROR(LOG_TAG, "test_p2p_reach: FAILED (%d checks passed "
                      "before the failure; %s left behind)", g_checks,
                      have_root ? root : "nothing");
    }
    return rc;
}
