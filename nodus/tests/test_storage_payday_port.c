/**
 * @file nodus/tests/test_storage_payday_port.c
 * @brief T16 of the light storage node plan (package 9): a positive bit only
 *        after an acknowledged dial in the same epoch.
 *
 * Plan docs/plans/approved/2026-12-23-light-storage-node.md 5.8 "When it
 * stops holding" (the bit table, "Evidence", "Restart of a validator", "When
 * validators themselves have trouble"), 6.3 (codes), 8, 10 row T16; operator
 * W17 ("a) Port kapaliyken odeme almaz") and W20 (only a validator that
 * really connected gives a positive bit); decision summary
 * docs/plans/decisions/2026-12-23-kurultay-61-*.
 *
 * ── WHAT IT PROVES (one case per line of the plan's two tables) ─────────
 *  The evidence (nodus_stpay_*, witness/nodus_witness_storage_reporter.c) and
 *  the bit (nodus_stpay_bit) are pure: no database, no clock, no socket. The
 *  heights are the test's own; every number is a block height, there is no
 *  wait of any kind in this program.
 *  A. The bit table, probe x evidence: probe not OK -> 0 whatever the
 *     evidence; probe OK and a successful dial -> 1; probe OK and only failed
 *     dials -> 0; probe OK and no dial result -> 0; probe OK and a record
 *     changed after the dial -> 0.
 *  B. Codes. 0 -> 1. 1, 2 and 5 (the codes a dial ends with, nodus_p2p_reach.h)
 *     -> 0 with the code kept for the log. 3, 4 and 6 are answers the reach
 *     service gives WITHOUT a dial and never hands over: no evidence -> 0; if a
 *     caller did hand them over they are failures, never a success.
 *  C. A failed dial and a later success -> 1; a success and a later failure
 *     -> 1 ("earlier or later failures do not matter").
 *  D. A connection from an earlier epoch that stays up while the port is
 *     closed: the connection is no evidence (there is no function in the
 *     module that takes one); the earlier epoch's dial result belongs to that
 *     epoch only: the closed epoch H has no evidence -> 0.
 *  E. A dial begun in H and finished in the next epoch counts for none: not
 *     for H, not for H + E. A dial begun in the epoch before and ended in H
 *     counts for none. The last block of the epoch (H + E - 1) and the first
 *     (H) count. Heights unknown, an end below the start, heights below the
 *     first epoch: for none.
 *  F. A validator that restarts within the epoch: the table is new and
 *     empty, the member is no longer shown as dialed (0) until it is dialed
 *     again, and that new dial counts. (That the member asks again after the
 *     validator's restart is the reach service's, by reading, not by a test:
 *     the restart ends the member's connection, nodus_p2p_reach_on_peer_gone
 *     clears the member's open request to that peer (memset of its `asks`
 *     entry), and nodus_p2p_reach_epoch_tick asks every connected checker
 *     whose entry is absent (`a == NULL`). test_p2p_reach S17 runs the
 *     epoch tick for the next epoch and an address change, not a reconnect.)
 *  G. A new record cancels the evidence of the running epoch (a dial to the
 *     old record: 0; a dial to the new one: 1; a result for an older record
 *     arriving late is ignored) and never that of an epoch already closed
 *     (the evidence of H, closed against the record of that moment, is not
 *     touched by a record of the next epoch).
 *  H. Pruning: the evidence of closed epochs is dropped; the table keeps the
 *     results of 1024 members in two epochs at once.
 *  I. All members ask at once, by calculation with the module's own numbers
 *     (NODUS_P2P_REACH_PLACES_MEMBER, _TIMEOUT_NS, _DIALS_PER_ADDR, _QUEUE_MAX)
 *     and the plan's block time of 4.7 s (the plan's epoch of 3384 s at E =
 *     720, 5.8): 1024 members, every dial failing after its full 5 s,
 *     1024 x 5 / 8 = 640 s per round; first dial of every member inside the
 *     epoch, third dial of the last member inside the epoch, queue and
 *     pool large enough. At E = 15 the same arithmetic shows what the plan
 *     says it does not: 1024 members do not fit an epoch of 70.5 s; the
 *     largest number that does is computed and the small number checked
 *     (the real run with a small number is test_p2p_reach S23).
 *  J. The settlement (nodus_storage_member_verdict, the function
 *     nodus_witness_v2_storage.c calls for every member from the committed
 *     bits, :1676-1688), called as test_storage_b2 calls it: 8 equal
 *     validators, 2 that cannot dial (their bit comes out 0 through
 *     nodus_stpay_bit) leave OK, 3 leave NOT OK; the plan's 7 live
 *     validators (16.0 / 15.0 / 15.0 / 14.1 / 14.0 / 12.0 / 3.1): none alone
 *     stops the pay, 5 of the 21 pairs do, and 9 of the 15 pairs when the
 *     member's owner owns the smallest validator.
 *  K. The reasons for the log line are fixed, non-empty and differ per state;
 *     the evidence keeps the address dialed and the record's number (for the
 *     log line of the closed epoch).
 *  L. The reporter's own close, through its test seam
 *     (nodus_witness_stprobe_test_bits: the functions the tick and
 *     report_submit run, on_member_check -> pay_close -> report_bits, over a
 *     witness runtime): eight members, one per line of the plan's table plus
 *     the cases of C to G, give exactly the bits the table says; the next
 *     epoch shows nobody as dialed; a restart (the runtime freed) loses the
 *     evidence and the member that is dialed again after it has bit 1; a record
 *     number held now below the evidence's cancels nothing, above it does.
 *     This is the case that fails when report_bits stops looking at the
 *     evidence. The same close with the dial not required gives the probe's
 *     results. Which of the two a program signs (NODUS_STPAY_REQUIRED, passed by
 *     report_submit) is not seen here but by test_light_storage.sh: steps 16 and
 *     17 with 1, step 20 with 0.
 *
 * ── PARAMETERS ──────────────────────────────────────────────────────────
 *  A to H and K at E = 720 and E = 15 (the functions take E as an argument,
 *  both run in one binary, whatever DNAC_EPOCH_LENGTH the build has). I at
 *  both. J is independent of E. L runs at the build's DNAC_EPOCH_LENGTH (the
 *  runtime's own epoch length): 720 in the production build, 15 in the
 *  short-epoch build. register_witness_test
 *  (NODUS_WITNESS_INTERNAL_API); no environment; no flags. Run with
 *  `ctest -R test_storage_payday_port` also in the short-epoch build
 *  (-DDNAC_EPOCH_LENGTH=15 ...), where it proves nothing more.
 *
 * ── WHAT IT LEAVES BEHIND ──────────────────────────────────────────────
 *  Nothing: no file, no socket, no thread.
 *
 * ── HOW IT CAN PASS FALSELY ─────────────────────────────────────────────
 *  - The case the plan names: the validator's own connection counted as a
 *    dial. This program has no connection to count; it proves the evidence
 *    logic and the reporter's close only. That the runtime feeds the evidence
 *    from nothing but the end of a dial is shown by where the one feed is
 *    (nodus_p2p_reach.c svc_checker_done -> member_check -> nodus_witness_
 *    stprobe_on_member_check) and by test_p2p_reach S1 / S10 / S12 / S23,
 *    which read the rows the reach service hands over. The tick itself (the
 *    transition at tip >= H + E and the signing) needs a live consensus lane
 *    (cmt_conr) and a running p2p host and is not run here: L runs the
 *    functions it calls (pay_close, report_bits), not the tick that calls
 *    them.
 *  - At E = 15 an epoch lasts about 70 s and shows no production time; I's
 *    production claim is made at E = 720 only.
 *  - The block time of I is the plan's, not a measurement.
 *  - J uses the pure verdict function with hand-made powers, not the
 *    snapshot of a live chain.
 *
 * ── SINGLE-LINE BREAKS (one at a time; each must still compile with -Werror
 *    and the named case must FAIL) ──────────────────────────────────────
 *  A, B, D    nodus_witness_storage_reporter.c nodus_stpay_bit: replace
 *              `return probe_ok && (!required || s == NODUS_STPAY_DIALED);`
 *              with `return probe_ok;` (the probe alone gives the bit: what a
 *              connection the member already holds would give) - or with
 *              `return probe_ok && (!required || s != NODUS_STPAY_FAILED);` (no
 *              dial counts as a dial). A, B, D, J and L fail. With `!required ||`
 *              deleted the release that only measures would already pay by the
 *              dial: "not required" in A and L fails.
 *              NODUS_STPAY_REQUIRED set to 1 in the header: A fails (the payment
 *              condition is a node release of its own).
 *  C           nodus_stpay_note: replace the line
 *              `else if (!en->ok) en->fail_code = code;` with
 *              `else { en->ok = false; en->fail_code = code; }` (a later
 *              failure undoes the success).
 *  E           nodus_stpay_note: delete `|| Hd != He` (a dial finished in the
 *              next epoch counts for the epoch it began in). E and L fail.
 *  F           A restart is the loss of the process's memory, so no one-line
 *              break "keeps" it. F fails if nodus_stpay_new returned a table
 *              that already holds an entry; L's restart case fails if
 *              nodus_witness_stprobe_free leaves the old table in place (delete
 *              its `w->stprobe = NULL;`: the next close reads freed memory,
 *              which the ASan build names).
 *  G           nodus_stpay_close: change `if (have_seq && cur_seq > en->seq)`
 *              to `if (0)` (a new record does not cancel; G, L fail), or in
 *              nodus_stpay_note change `record_seq > en->seq` to `0` (a dial
 *              to the new record does not replace the old evidence: G fails).
 *  H           nodus_stpay_drop_below: change `t->e[i].H >= H` to `1`.
 *  I           NODUS_P2P_REACH_PLACES_MEMBER to 4 in nodus_p2p_reach.h (a round
 *              of 1280 s is not over before the next repeat starts at 846 s).
 *  J           nodus_stpay_bit as in A (the validators that cannot dial then
 *              give a 1: the case "3 of 8: NOT OK" fails). The verdict
 *              function itself is not broken here.
 *  L           nodus_witness_storage_reporter.c report_bits: replace the loop
 *              line by `ok[i] = e->t[i].status == STP_OK;` (the signed bit is
 *              the probe alone again): L fails, and so does nothing else of the
 *              evidence cases - which is why L exists.
 *  K           nodus_stpay_reason: set the text of code 5 equal to the text of
 *              code 1 (r_f1 and r_f5 are not neighbours in a ring of
 *              comparisons; every-pair K fails), or the text of
 *              NODUS_STPAY_NONE equal to that of code 2.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "net/nodus_p2p_reach.h"
#include "dnac/dnac.h"
#include "witness/nodus_witness.h"
#include "witness/nodus_witness_storage_probe.h"
#include "witness/nodus_witness_storage_reporter.h"
#include "witness/nodus_witness_v2_storage.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static char g_ctx[96] = "(setup)";

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "CHECK failed at %s:%d: %s [%s]\n", __FILE__, \
                __LINE__, (msg), g_ctx); \
        return 1; \
    } \
    g_checks++; \
} while (0)

#define PEER_A "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
#define PEER_B "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

/* what a dial of the reach service ends with (nodus_p2p_reach.h) */
enum { C_REACHED = 0, C_NO_CONN = 1, C_OTHER_ID = 2, C_BUSY = 3,
       C_REFUSED = 4, C_FAULT = 5, C_NO_RECORD = 6 };

/* the address of the dials in these cases (the member's recorded address) */
static const uint8_t g_ip[16] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff,
                                  203, 0, 113, 7 };
#define G_PORT 4004
#define NOTE(t, peer, code, known, dial, end, seq, E) \
    nodus_stpay_note((t), (peer), (code), (known), (dial), (end), (seq), g_ip, \
                     G_PORT, (E))

static nodus_stpay_state_t state_of(const nodus_stpay_t *t, const char *peer,
                                    uint64_t H, uint64_t cur_seq,
                                    uint8_t *code) {
    nodus_stpay_info_t info;
    nodus_stpay_state_t s = nodus_stpay_close(t, peer, H, true, cur_seq, &info);
    if (code) *code = info.code;
    return s;
}

/* ── A, B, C, D, E, F, G, H, K at one E ───────────────────────────────── */

static int evidence_cases(uint64_t E) {
    const uint64_t H = 5 * E;              /* an epoch with an epoch before it */
    uint8_t code = 0xEE;
    nodus_stpay_t *t;

    snprintf(g_ctx, sizeof(g_ctx), "E=%llu A bit table", (unsigned long long)E);
    /* the table of 5.8, one line each */
    CHECK(!nodus_stpay_bit(false, NODUS_STPAY_NONE, true), "A: probe not OK, no dial: 0");
    CHECK(!nodus_stpay_bit(false, NODUS_STPAY_DIALED, true), "A: probe not OK, dial succeeded: 0");
    CHECK(!nodus_stpay_bit(false, NODUS_STPAY_FAILED, true), "A: probe not OK, dial failed: 0");
    CHECK(!nodus_stpay_bit(false, NODUS_STPAY_RECORD_CHANGED, true), "A: probe not OK, record changed: 0");
    CHECK(nodus_stpay_bit(true, NODUS_STPAY_DIALED, true), "A: probe OK, one dial succeeded: 1");
    CHECK(!nodus_stpay_bit(true, NODUS_STPAY_FAILED, true), "A: probe OK, only failed dials: 0");
    CHECK(!nodus_stpay_bit(true, NODUS_STPAY_NONE, true), "A: probe OK, never dialed: 0");
    CHECK(!nodus_stpay_bit(true, NODUS_STPAY_RECORD_CHANGED, true), "A: probe OK, record changed: 0");
    /* the release that only measures: the probe alone, whatever the dial says */
    for (int st = NODUS_STPAY_NONE; st <= NODUS_STPAY_RECORD_CHANGED; st++)
        CHECK(nodus_stpay_bit(true, (nodus_stpay_state_t)st, false) &&
              !nodus_stpay_bit(false, (nodus_stpay_state_t)st, false),
              "A: not required: the probe decides");
#if NODUS_STPAY_REQUIRED
    CHECK(0, "A: this tree must be built without the payment condition: it comes with a "
             "node release of its own, on the operator's word");
#endif
    CHECK(NODUS_STPAY_NONE == 0, "A: an unset evidence field is no dial");

    t = nodus_stpay_new();
    CHECK(t != NULL, "new");

    snprintf(g_ctx, sizeof(g_ctx), "E=%llu B codes", (unsigned long long)E);
    CHECK(state_of(t, PEER_A, H, 1, &code) == NODUS_STPAY_NONE && code == 0,
          "B: a member nobody dialed is NONE");
    CHECK(NOTE(t, PEER_A, C_REACHED, true, H + 1, H + 2, 1, E),
          "B: code 0 in the epoch is kept");
    CHECK(state_of(t, PEER_A, H, 1, &code) == NODUS_STPAY_DIALED, "B: code 0 -> dialed");
    CHECK(nodus_stpay_bit(true, state_of(t, PEER_A, H, 1, NULL), true), "B: code 0 -> bit 1");
    {
        nodus_stpay_info_t info;

        CHECK(nodus_stpay_close(t, PEER_A, H, true, 1, &info) == NODUS_STPAY_DIALED &&
              info.record_seq == 1 && info.port == G_PORT &&
              memcmp(info.ip, g_ip, sizeof(g_ip)) == 0,
              "B: the evidence keeps the address dialed and the record's number");
    }
    /* a second member, one code each */
    {
        static const uint8_t failing[] = { C_NO_CONN, C_OTHER_ID, C_FAULT,
                                           C_BUSY, C_REFUSED, C_NO_RECORD };
        for (unsigned i = 0; i < sizeof(failing); i++) {
            nodus_stpay_t *f = nodus_stpay_new();
            CHECK(f != NULL, "new");
            CHECK(NOTE(f, PEER_B, failing[i], true, H, H, 1, E),
                  "B: a failed dial is kept");
            CHECK(state_of(f, PEER_B, H, 1, &code) == NODUS_STPAY_FAILED &&
                  code == failing[i], "B: only failed dials -> failed, code kept");
            CHECK(!nodus_stpay_bit(true, NODUS_STPAY_FAILED, true), "B: failed -> bit 0");
            nodus_stpay_free(f);
        }
    }
    /* codes 3, 4, 6 never reach the evidence from the reach service: nothing
     * noted is NONE, bit 0 */
    CHECK(state_of(t, PEER_B, H, 1, &code) == NODUS_STPAY_NONE &&
          !nodus_stpay_bit(true, NODUS_STPAY_NONE, true),
          "B: busy / refused / no record leave no evidence: bit 0");

    snprintf(g_ctx, sizeof(g_ctx), "E=%llu C failure and success", (unsigned long long)E);
    CHECK(NOTE(t, PEER_B, C_NO_CONN, true, H + 3, H + 3, 7, E), "C: fail");
    CHECK(state_of(t, PEER_B, H, 7, &code) == NODUS_STPAY_FAILED && code == C_NO_CONN,
          "C: failed so far");
    CHECK(NOTE(t, PEER_B, C_REACHED, true, H + 4, H + 5, 7, E), "C: later success");
    CHECK(state_of(t, PEER_B, H, 7, NULL) == NODUS_STPAY_DIALED, "C: a later success -> 1");
    CHECK(NOTE(t, PEER_B, C_OTHER_ID, true, H + 6, H + 6, 7, E), "C: later failure");
    CHECK(state_of(t, PEER_B, H, 7, NULL) == NODUS_STPAY_DIALED,
          "C: a later failure does not undo it");
    nodus_stpay_free(t);

    snprintf(g_ctx, sizeof(g_ctx), "E=%llu D earlier epoch", (unsigned long long)E);
    t = nodus_stpay_new();
    CHECK(t != NULL, "new");
    /* the member dialed fine in the epoch before; its connection stays up; the
     * port is closed now and nobody dials successfully in H */
    CHECK(NOTE(t, PEER_A, C_REACHED, true, H - E + 2, H - E + 3, 1, E),
          "D: success in the earlier epoch");
    CHECK(state_of(t, PEER_A, H - E, 1, NULL) == NODUS_STPAY_DIALED,
          "D: it is the earlier epoch's evidence");
    CHECK(state_of(t, PEER_A, H, 1, NULL) == NODUS_STPAY_NONE &&
          !nodus_stpay_bit(true, state_of(t, PEER_A, H, 1, NULL), true),
          "D: the closed epoch H has none: bit 0");
    CHECK(NOTE(t, PEER_A, C_NO_CONN, true, H + 1, H + 1, 1, E),
          "D: the closed port: dials fail in H");
    CHECK(state_of(t, PEER_A, H, 1, NULL) == NODUS_STPAY_FAILED,
          "D: failed dials in H, the earlier success does not carry over");
    nodus_stpay_free(t);

    snprintf(g_ctx, sizeof(g_ctx), "E=%llu E epoch borders", (unsigned long long)E);
    t = nodus_stpay_new();
    CHECK(t != NULL, "new");
    CHECK(!NOTE(t, PEER_A, C_REACHED, true, H + E - 1, H + E, 1, E),
          "E: begun in H, finished in the next epoch: counts for none");
    CHECK(state_of(t, PEER_A, H, 1, NULL) == NODUS_STPAY_NONE, "E: not for H");
    CHECK(state_of(t, PEER_A, H + E, 1, NULL) == NODUS_STPAY_NONE, "E: not for H + E");
    CHECK(!NOTE(t, PEER_A, C_REACHED, true, H - 1, H, 1, E),
          "E: begun in the epoch before, ended in H: counts for none");
    CHECK(state_of(t, PEER_A, H, 1, NULL) == NODUS_STPAY_NONE, "E: not for H either");
    CHECK(state_of(t, PEER_A, H - E, 1, NULL) == NODUS_STPAY_NONE, "E: nor for H - E");
    CHECK(NOTE(t, PEER_A, C_REACHED, true, H, H, 1, E),
          "E: the first block of the epoch counts");
    CHECK(state_of(t, PEER_A, H, 1, NULL) == NODUS_STPAY_DIALED, "E: first block: dialed");
    CHECK(NOTE(t, PEER_B, C_REACHED, true, H + E - 1, H + E - 1, 1, E),
          "E: the last block of the epoch counts");
    CHECK(state_of(t, PEER_B, H, 1, NULL) == NODUS_STPAY_DIALED, "E: last block: dialed");
    CHECK(!NOTE(t, "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
                            C_REACHED, false, H, H, 1, E), "E: heights unknown: none");
    CHECK(!NOTE(t, PEER_A, C_REACHED, true, H + 5, H + 4, 1, E),
          "E: an end below the start: none");
    CHECK(!NOTE(t, PEER_A, C_REACHED, true, 1, 2, 1, E),
          "E: heights below the first epoch: none");
    CHECK(!NOTE(t, PEER_A, C_REACHED, true, H, H, 1, 0),
          "E: no epoch length: none");
    CHECK(!NOTE(NULL, PEER_A, C_REACHED, true, H, H, 1, E) &&
          !NOTE(t, NULL, C_REACHED, true, H, H, 1, E) &&
          !NOTE(t, "", C_REACHED, true, H, H, 1, E),
          "E: NULL and empty arguments: none");
    nodus_stpay_free(t);

    snprintf(g_ctx, sizeof(g_ctx), "E=%llu F restart", (unsigned long long)E);
    t = nodus_stpay_new();
    CHECK(t != NULL && NOTE(t, PEER_A, C_REACHED, true, H + 1, H + 1, 1, E),
          "F: dialed before the restart");
    CHECK(state_of(t, PEER_A, H, 1, NULL) == NODUS_STPAY_DIALED, "F: dialed");
    nodus_stpay_free(t);                   /* the process ends: memory is lost */
    t = nodus_stpay_new();                 /* the validator is up again        */
    CHECK(t != NULL, "new");
    CHECK(state_of(t, PEER_A, H, 1, NULL) == NODUS_STPAY_NONE &&
          !nodus_stpay_bit(true, NODUS_STPAY_NONE, true),
          "F: after the restart the member is not dialed: bit 0");
    CHECK(NOTE(t, PEER_A, C_REACHED, true, H + 2, H + 3, 1, E),
          "F: it asks again, is dialed again, and that counts");
    CHECK(state_of(t, PEER_A, H, 1, NULL) == NODUS_STPAY_DIALED, "F: dialed again");
    nodus_stpay_free(t);

    snprintf(g_ctx, sizeof(g_ctx), "E=%llu G new record", (unsigned long long)E);
    t = nodus_stpay_new();
    CHECK(t != NULL, "new");
    CHECK(NOTE(t, PEER_A, C_REACHED, true, H + 1, H + 1, 5, E),
          "G: success to record 5");
    CHECK(state_of(t, PEER_A, H, 5, NULL) == NODUS_STPAY_DIALED,
          "G: record unchanged: dialed");
    CHECK(state_of(t, PEER_A, H, 6, &code) == NODUS_STPAY_RECORD_CHANGED &&
          !nodus_stpay_bit(true, NODUS_STPAY_RECORD_CHANGED, true),
          "G: a new record 6 cancels the running epoch's evidence: bit 0");
    CHECK(NOTE(t, PEER_A, C_NO_CONN, true, H + 2, H + 2, 6, E),
          "G: a dial to the new record fails");
    CHECK(state_of(t, PEER_A, H, 6, NULL) == NODUS_STPAY_FAILED,
          "G: the old success does not carry to the new record");
    CHECK(NOTE(t, PEER_A, C_REACHED, true, H + 3, H + 3, 6, E),
          "G: a dial to the new record succeeds");
    CHECK(state_of(t, PEER_A, H, 6, NULL) == NODUS_STPAY_DIALED,
          "G: a dial to the new record counts: bit 1");
    CHECK(!NOTE(t, PEER_A, C_NO_CONN, true, H + 4, H + 4, 5, E),
          "G: a late result for the older record is ignored");
    CHECK(state_of(t, PEER_A, H, 6, NULL) == NODUS_STPAY_DIALED, "G: unchanged by it");
    /* a closed epoch is not touched by a record of the next one: H was closed
     * against record 6; record 7 comes in H + E with its own dial */
    CHECK(NOTE(t, PEER_A, C_REACHED, true, H + E + 1, H + E + 1, 7, E),
          "G: record 7, dialed in the next epoch");
    CHECK(state_of(t, PEER_A, H, 6, NULL) == NODUS_STPAY_DIALED,
          "G: the closed epoch's evidence stands (closed against record 6)");
    CHECK(state_of(t, PEER_A, H + E, 7, NULL) == NODUS_STPAY_DIALED,
          "G: and the next epoch has its own");
    CHECK(nodus_stpay_close(t, PEER_A, H, false, 0, NULL) == NODUS_STPAY_DIALED,
          "G: no record readable: the evidence stands, only a newer record cancels");

    /* the order of an honest restart (package 9, second step): the first dial
     * goes to the OLD record 5 (it names an address nobody listens on: failed),
     * the new record 6 arrives and is dialed in the same epoch: bit 1 */
    {
        nodus_stpay_t *r = nodus_stpay_new();

        CHECK(r != NULL, "new");
        CHECK(NOTE(r, PEER_A, C_NO_CONN, true, H + 1, H + 1, 5, E), "G: dial to record 5 fails");
        CHECK(state_of(r, PEER_A, H, 6, NULL) == NODUS_STPAY_RECORD_CHANGED,
              "G: record 6 is held now: the dial to 5 shows nothing");
        CHECK(NOTE(r, PEER_A, C_REACHED, true, H + 2, H + 3, 6, E), "G: dial to record 6");
        CHECK(state_of(r, PEER_A, H, 6, NULL) == NODUS_STPAY_DIALED &&
              nodus_stpay_bit(true, state_of(r, PEER_A, H, 6, NULL), true),
              "G: record 5 failed, record 6 dialed in the same epoch: bit 1");
        nodus_stpay_free(r);
    }

    snprintf(g_ctx, sizeof(g_ctx), "E=%llu H pruning", (unsigned long long)E);
    nodus_stpay_drop_below(t, H + E);
    CHECK(state_of(t, PEER_A, H, 6, NULL) == NODUS_STPAY_NONE,
          "H: the closed epoch's evidence is dropped");
    CHECK(state_of(t, PEER_A, H + E, 7, NULL) == NODUS_STPAY_DIALED,
          "H: the running epoch's stays");
    nodus_stpay_free(t);

    t = nodus_stpay_new();
    CHECK(t != NULL, "new");
    for (unsigned i = 0; i < 1024; i++) {
        char id[CMT_P2P_ID_CAP];
        snprintf(id, sizeof(id), "%064x", i + 1);
        CHECK(NOTE(t, id, C_REACHED, true, H + 1, H + 1, 1, E),
              "H: member of epoch H kept");
        CHECK(NOTE(t, id, C_REACHED, true, H + E + 1, H + E + 1, 1, E),
              "H: the same member in the next epoch kept");
    }
    for (unsigned i = 0; i < 1024; i++) {
        char id[CMT_P2P_ID_CAP];
        snprintf(id, sizeof(id), "%064x", i + 1);
        CHECK(state_of(t, id, H, 1, NULL) == NODUS_STPAY_DIALED &&
              state_of(t, id, H + E, 1, NULL) == NODUS_STPAY_DIALED,
              "H: 1024 members in two epochs, all kept");
    }
    nodus_stpay_free(t);
    nodus_stpay_drop_below(NULL, H);                 /* NULL-safe */
    nodus_stpay_free(NULL);

    snprintf(g_ctx, sizeof(g_ctx), "E=%llu K reasons", (unsigned long long)E);
    {
        const char *r_none = nodus_stpay_reason(NODUS_STPAY_NONE, 0);
        const char *r_f1 = nodus_stpay_reason(NODUS_STPAY_FAILED, C_NO_CONN);
        const char *r_f2 = nodus_stpay_reason(NODUS_STPAY_FAILED, C_OTHER_ID);
        const char *r_f5 = nodus_stpay_reason(NODUS_STPAY_FAILED, C_FAULT);
        const char *r_rc = nodus_stpay_reason(NODUS_STPAY_RECORD_CHANGED, 0);
        CHECK(r_none && r_f1 && r_f2 && r_f5 && r_rc &&
              r_none[0] && r_f1[0] && r_f2[0] && r_f5[0] && r_rc[0],
              "K: every reason is a non-empty string");
        {   /* every pair of the reasons of a bit 0 differs ("dialed back" is no
             * reason for a bit 0 and is not compared) */
            const char *rs[5];

            rs[0] = r_none; rs[1] = r_f1; rs[2] = r_f2; rs[3] = r_f5; rs[4] = r_rc;
            for (int a = 0; a < 5; a++)
                for (int b = a + 1; b < 5; b++)
                    CHECK(strcmp(rs[a], rs[b]) != 0, "K: every two reasons differ");
        }
    }
    return 0;
}

/* ── I: all members ask at once, by calculation ──────────────────────── */

/* the plan's block time (5.8: an epoch of 720 blocks is 3384 s) */
#define BLOCK_MS 4700ULL

static int queue_calc(uint64_t E, uint64_t members, bool must_fit) {
    const uint64_t dial_s = (uint64_t)(NODUS_P2P_REACH_TIMEOUT_NS / 1000000000LL);
    const uint64_t places = NODUS_P2P_REACH_PLACES_MEMBER;
    const uint64_t rep = E / 4;                    /* repeat_distance */
    const uint64_t epoch_s = E * BLOCK_MS / 1000;
    /* every dial fails after its full time-out: the worst case */
    const uint64_t round_s = ((members + places - 1) / places) * dial_s;
    /* round k starts at the earliest k x repeat blocks after the first */
    const uint64_t third_start_s = 2 * rep * BLOCK_MS / 1000;

    snprintf(g_ctx, sizeof(g_ctx), "I E=%llu members=%llu", (unsigned long long)E,
             (unsigned long long)members);
    CHECK(rep == (E == 720 ? 180 : E == 15 ? 3 : rep), "I: floor(E/4) = 180 at 720, 3 at 15");
    CHECK(NODUS_P2P_REACH_DIALS_PER_ADDR == 3 && NODUS_P2P_REACH_DIALS_PER_MEMBER == 6,
          "I: three dials for one recorded address, six for a member");
    CHECK(places < NODUS_P2P_REACH_POOL_MAX, "I: the member places fit the pool of 16");
    CHECK(members <= NODUS_P2P_REACH_QUEUE_MAX,
          "I: every member has a queue entry (1024 members + others)");
    if (must_fit) {
        CHECK(round_s < epoch_s, "I: the first dial of every member is inside the epoch");
        CHECK(third_start_s + round_s < epoch_s,
              "I: the third dial of the last member is inside the epoch too");
        CHECK(round_s <= third_start_s / 2 || E < 720,
              "I: a round is over before the next repeat starts (queue never grows)");
    } else {
        CHECK(round_s >= epoch_s,
              "I: this number does not fit the epoch (the calculation says so)");
    }
    printf("test_storage_payday_port: I E=%llu members=%llu: round %llu s, "
           "third round starts at %llu s, epoch %llu s\n", (unsigned long long)E,
           (unsigned long long)members, (unsigned long long)round_s,
           (unsigned long long)third_start_s, (unsigned long long)epoch_s);
    return 0;
}

/* ── J: the settlement ───────────────────────────────────────────────── */

#define NSEAT_MAX 8

/* `cannot[s]`: validator s cannot dial: its probe is OK but no dial result, so
 * the bit comes from nodus_stpay_bit (not typed in). member_owner_seat: the
 * seat whose owner is the member's owner (-1: none). */
static nodus_storage_verdict_t verdict_of(uint32_t n, const uint64_t *power,
                                          const bool *cannot, int member_owner_seat) {
    uint8_t owner[NSEAT_MAX][64], key[NSEAT_MAX][64], reported[NSEAT_MAX],
            bit[NSEAT_MAX], member_owner[64], member_fp[64];
    uint64_t total = 0;
    nodus_storage_verdict_t v = NODUS_STORAGE_NO_EVIDENCE;

    memset(owner, 0, sizeof(owner));
    memset(key, 0, sizeof(key));
    memset(member_owner, 0xA0, sizeof(member_owner));
    memset(member_fp, 0xB0, sizeof(member_fp));
    for (uint32_t s = 0; s < n; s++) {
        memset(owner[s], 0x10 + (int)s, 64);
        memset(key[s], 0x20 + (int)s, 64);
        if ((int)s == member_owner_seat) memcpy(owner[s], member_owner, 64);
        reported[s] = 1;
        bit[s] = nodus_stpay_bit(true, cannot[s] ? NODUS_STPAY_NONE
                                                 : NODUS_STPAY_DIALED, true) ? 1 : 0;
        total += power[s];
    }
    if (nodus_storage_member_verdict(n, power, (const uint8_t (*)[64])owner,
                                     (const uint8_t (*)[64])key, reported, bit,
                                     total, member_owner, member_fp, &v, NULL,
                                     NULL) != 0)
        return NODUS_STORAGE_NO_EVIDENCE;
    return v;
}

static int settlement_cases(void) {
    static const uint64_t eq[8] = { 1, 1, 1, 1, 1, 1, 1, 1 };
    bool cannot[8];

    snprintf(g_ctx, sizeof(g_ctx), "J 8 equal validators");
    memset(cannot, 0, sizeof(cannot));
    CHECK(verdict_of(8, eq, cannot, -1) == NODUS_STORAGE_OK, "J: none that cannot dial: OK");
    cannot[0] = true;
    CHECK(verdict_of(8, eq, cannot, -1) == NODUS_STORAGE_OK, "J: 1 of 8 cannot dial: OK");
    cannot[1] = true;
    CHECK(verdict_of(8, eq, cannot, -1) == NODUS_STORAGE_OK, "J: 2 of 8 cannot dial: OK (Y 6, 18 > 16)");
    cannot[2] = true;
    CHECK(verdict_of(8, eq, cannot, -1) == NODUS_STORAGE_NOT_OK,
          "J: 3 of 8 cannot dial: NOT OK (Y 5, 15 is not above 16)");

    {
        /* the plan's 7 validators in tenths of a million coins */
        static const uint64_t live[7] = { 160, 150, 150, 141, 140, 120, 31 };
        int pairs_not_ok = 0, pairs_total = 0, own_not_ok = 0, own_total = 0;

        snprintf(g_ctx, sizeof(g_ctx), "J 7 live validators");
        for (int a = 0; a < 7; a++) {
            memset(cannot, 0, sizeof(cannot));
            cannot[a] = true;
            CHECK(verdict_of(7, live, cannot, -1) == NODUS_STORAGE_OK,
                  "J: one validator that cannot dial never stops the pay");
            for (int b = a + 1; b < 7; b++) {
                memset(cannot, 0, sizeof(cannot));
                cannot[a] = cannot[b] = true;
                pairs_total++;
                if (verdict_of(7, live, cannot, -1) == NODUS_STORAGE_NOT_OK)
                    pairs_not_ok++;
                /* the member's owner also owns the smallest validator: that
                 * seat does not count for or against it */
                if (a != 6 && b != 6) {
                    own_total++;
                    if (verdict_of(7, live, cannot, 6) == NODUS_STORAGE_NOT_OK)
                        own_not_ok++;
                }
            }
        }
        CHECK(pairs_total == 21 && pairs_not_ok == 5,
              "J: two that cannot dial stop the pay in 5 of the 21 pairs (plan 5.8)");
        CHECK(own_total == 15 && own_not_ok == 9,
              "J: 9 of the 15 remaining pairs when the owner owns the smallest");
    }
    return 0;
}

/* ── L: the reporter's own close, through its test seam ───────────────── */

/* The seam (nodus_witness_stprobe_test_bits) runs the functions the tick and
 * report_submit run: on_member_check (the reach service's feed), pay_close and
 * report_bits, over a witness runtime that holds the evidence. The build's own
 * epoch length (DNAC_EPOCH_LENGTH), because on_member_check uses it. */
static int seam_cases(void) {
    static const char *const ids[8] = {
        "1000000000000000000000000000000000000000000000000000000000000001",
        "1000000000000000000000000000000000000000000000000000000000000002",
        "1000000000000000000000000000000000000000000000000000000000000003",
        "1000000000000000000000000000000000000000000000000000000000000004",
        "1000000000000000000000000000000000000000000000000000000000000005",
        "1000000000000000000000000000000000000000000000000000000000000006",
        "1000000000000000000000000000000000000000000000000000000000000007",
        "1000000000000000000000000000000000000000000000000000000000000008" };
    const uint64_t E = (uint64_t)DNAC_EPOCH_LENGTH;
    const uint64_t H = 5 * E;
    nodus_witness_t *w = calloc(1, sizeof(*w));
    bool probe[8], bits[8];
    uint64_t cur[8];

    snprintf(g_ctx, sizeof(g_ctx), "L seam E=%llu", (unsigned long long)E);
    CHECK(w != NULL, "L: witness");
    /* m0 probe OK + dial succeeded                         -> 1
     * m1 probe OK, nobody dialed it                         -> 0
     * m2 probe OK, only failed dials (code 1)               -> 0
     * m3 probe NOT OK, dial succeeded                       -> 0
     * m4 probe OK, dial succeeded, record changed since     -> 0
     * m5 probe OK, dial succeeded, record the same          -> 1
     * m6 probe OK, dial begun in H, ended in the next epoch -> 0
     * m7 probe OK, dial succeeded, no record readable now   -> 1 (only a newer
     *    record cancels) */
    for (int i = 0; i < 8; i++) { probe[i] = true; cur[i] = 10; }
    probe[3] = false;
    cur[4] = 11;
    cur[7] = 0;
    nodus_witness_stprobe_on_member_check(w, ids[0], C_REACHED, true, H + 1, H + 2, 10, g_ip, G_PORT);
    nodus_witness_stprobe_on_member_check(w, ids[2], C_NO_CONN, true, H + 1, H + 1, 10, g_ip, G_PORT);
    nodus_witness_stprobe_on_member_check(w, ids[3], C_REACHED, true, H + 1, H + 1, 10, g_ip, G_PORT);
    nodus_witness_stprobe_on_member_check(w, ids[4], C_REACHED, true, H + 1, H + 1, 10, g_ip, G_PORT);
    nodus_witness_stprobe_on_member_check(w, ids[5], C_REACHED, true, H + 1, H + 1, 10, g_ip, G_PORT);
    nodus_witness_stprobe_on_member_check(w, ids[6], C_REACHED, true, H + E - 1, H + E, 10, g_ip, G_PORT);
    nodus_witness_stprobe_on_member_check(w, ids[7], C_REACHED, true, H + 1, H + 1, 10, g_ip, G_PORT);
    CHECK(nodus_witness_stprobe_test_bits(w, H, 8, ids, probe, cur, true, bits) == 8,
          "L: the close ran");
    CHECK(bits[0] && !bits[1] && !bits[2] && !bits[3] && !bits[4] && bits[5] &&
          !bits[6] && bits[7],
          "L: the bits of the report: a good probe and a dial of this epoch, "
          "nothing else");
    CHECK(nodus_witness_stprobe_test_bits(w, H, 8, ids, probe, cur, false, bits) == 8,
          "L: the close of the release that only measures ran");
    for (int i = 0; i < 8; i++)
        CHECK(bits[i] == probe[i], "L: not required: the report carries the probe's result");
    /* the same members at the next epoch: nothing was dialed in it */
    CHECK(nodus_witness_stprobe_test_bits(w, H + E, 8, ids, probe, cur, true, bits) == 8,
          "L: the close of the next epoch ran");
    for (int i = 0; i < 8; i++)
        CHECK(!bits[i], "L: the dials of the earlier epoch give no bit in the next");
    /* a restart of the validator within the epoch loses the evidence */
    nodus_witness_stprobe_free(w);
    CHECK(nodus_witness_stprobe_test_bits(w, H, 8, ids, probe, cur, true, bits) == 8,
          "L: the close after the restart ran");
    for (int i = 0; i < 8; i++)
        CHECK(!bits[i], "L: after the restart nobody is shown as dialed");
    nodus_witness_stprobe_on_member_check(w, ids[1], C_REACHED, true, H + 3, H + 3, 10, g_ip, G_PORT);
    CHECK(nodus_witness_stprobe_test_bits(w, H, 8, ids, probe, cur, true, bits) == 8 &&
          bits[1] && !bits[0] && !bits[2],
          "L: asked and dialed again after the restart: that member's bit is 1");
    /* a record number that moves back (a restart of the member's address book is
     * not a new record) cancels nothing; a higher one does */
    cur[1] = 9;
    CHECK(nodus_witness_stprobe_test_bits(w, H, 8, ids, probe, cur, true, bits) == 8 &&
          bits[1], "L: a lower number held now cancels nothing");
    cur[1] = 11;
    CHECK(nodus_witness_stprobe_test_bits(w, H, 8, ids, probe, cur, true, bits) == 8 &&
          !bits[1], "L: a higher one cancels");
    nodus_witness_stprobe_free(w);
    CHECK(w->stprobe == NULL, "L: freed");
    free(w);
    return 0;
}

int main(void) {
    static const uint64_t Es[] = { 720, 15 };

    for (unsigned i = 0; i < sizeof(Es) / sizeof(Es[0]); i++)
        if (evidence_cases(Es[i]) != 0) return 1;
    if (seam_cases() != 0) return 1;
    if (queue_calc(720, 1024, true) != 0) return 1;
    if (queue_calc(15, 8, true) != 0) return 1;      /* a small number fits at 15 */
    if (queue_calc(15, 1024, false) != 0) return 1;  /* and 1024 do not           */
    if (settlement_cases() != 0) return 1;
    printf("test_storage_payday_port: %d checks passed\n", g_checks);
    return 0;
}
