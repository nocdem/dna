/**
 * @file nodus/tests/test_hf10_client_evidence.c
 * @brief HF-10 WP8, plan docs/plans/approved/2026-12-04-hf10.md §5.4 and
 *        row T-15 (provider part): what nodus-light's provider does with a
 *        reported evidence. The detector part of T-15 — each evidence goes
 *        to EVERY provider, the node's intake accepts what was sent, the
 *        K25-10 lock and the durable record are unchanged — is in
 *        nodus/tests/test_cmt_light_detector.c (rows 1, 2, bounds, lock).
 *
 * ── WHAT IT PROVES ──────────────────────────────────────────────────────
 *  R1  nodus_light_provider_evidence_reply_ok, the strict parser of the
 *      dnac_light_evidence reply "r" map ({"st": u64}): st 0, 1 and 2 are
 *      read; an unknown key is skipped; a missing "st", a duplicated "st",
 *      a text "st", a non-map and an empty input are refused.
 *  P1  report_evidence on a pinned provider whose client is NOT connected:
 *      a duplicate-vote evidence is only recorded (evidence_recorded 1,
 *      evidence_sent 0); a light-client-attack evidence is recorded, its
 *      send is skipped (nothing to send over) and the return value is still
 *      CMT_OK — a failed or impossible send changes no result, which is
 *      what keeps the lock and the durable record the client's; NULL is
 *      CMT_FAULT.
 *  P2  a light-client-attack evidence with an empty body is recorded and
 *      never sent.
 *
 * ── FLAGS vs ENVIRONMENT ────────────────────────────────────────────────
 * Default build; no flag, no environment, no network, no clock.
 *
 * ── WHAT IT LEAVES BEHIND ───────────────────────────────────────────────
 * Nothing.
 *
 * ── HOW IT CAN LIE ──────────────────────────────────────────────────────
 *  - The send itself — the request frame, the live pinned session, the
 *    node's reply and its st — is NOT driven here: it needs a connected
 *    session to a node holding an evidence pool. The node side of the same
 *    method is covered by test_cmt_evpool.c (section 8) and the detector side
 *    by test_cmt_light_detector.c; the live path is the harness's (plan row
 *    T-11, "a nodus-light attack scenario if the harness can stage one").
 *    This file therefore proves the parser and the "a send that cannot
 *    happen changes nothing" half only.
 *  - Written and compiled, NOT RUN by its author (the BUILDER rule).
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "client/nodus_light_provider.h"
#include "protocol/nodus_cbor.h"

#include "dnac/cmt_pb.h"
#include "dnac/cmt_tmhash.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, \
                (msg)); \
        return 1; \
    } \
} while (0)

static int g_checks = 0;
#define OK() do { g_checks++; } while (0)

static size_t reply_st(uint8_t *buf, size_t cap, uint64_t st) {
    cbor_encoder_t e;
    cbor_encoder_init(&e, buf, cap);
    cbor_encode_map(&e, 1);
    cbor_encode_cstr(&e, "st");
    cbor_encode_uint(&e, st);
    return cbor_encoder_len(&e);
}

static int test_reply_parser(void) {
    uint8_t  b[128];
    uint64_t st = 99;
    size_t   n;
    cbor_encoder_t e;

    for (uint64_t want = 0; want <= 2; want++) {
        n = reply_st(b, sizeof(b), want);
        st = 99;
        CHECK(n > 0 && nodus_light_provider_evidence_reply_ok(b, n, &st) &&
              st == want, "R1: st 0 / 1 / 2 are read");
    }
    /* an unknown key (with a map value) is skipped */
    cbor_encoder_init(&e, b, sizeof(b));
    cbor_encode_map(&e, 2);
    cbor_encode_cstr(&e, "zz");
    cbor_encode_map(&e, 1);
    cbor_encode_cstr(&e, "a");
    cbor_encode_uint(&e, 5);
    cbor_encode_cstr(&e, "st");
    cbor_encode_uint(&e, 2);
    n = cbor_encoder_len(&e);
    CHECK(n > 0 && nodus_light_provider_evidence_reply_ok(b, n, &st) && st == 2,
          "R1: an unknown key is skipped");
    /* no "st" */
    cbor_encoder_init(&e, b, sizeof(b));
    cbor_encode_map(&e, 1);
    cbor_encode_cstr(&e, "xx");
    cbor_encode_uint(&e, 1);
    n = cbor_encoder_len(&e);
    CHECK(n > 0 && !nodus_light_provider_evidence_reply_ok(b, n, &st),
          "R1: a reply without st is refused");
    /* a duplicated "st" */
    cbor_encoder_init(&e, b, sizeof(b));
    cbor_encode_map(&e, 2);
    cbor_encode_cstr(&e, "st"); cbor_encode_uint(&e, 0);
    cbor_encode_cstr(&e, "st"); cbor_encode_uint(&e, 1);
    n = cbor_encoder_len(&e);
    CHECK(n > 0 && !nodus_light_provider_evidence_reply_ok(b, n, &st),
          "R1: a duplicated st is refused");
    /* a text "st" */
    cbor_encoder_init(&e, b, sizeof(b));
    cbor_encode_map(&e, 1);
    cbor_encode_cstr(&e, "st");
    cbor_encode_cstr(&e, "0");
    n = cbor_encoder_len(&e);
    CHECK(n > 0 && !nodus_light_provider_evidence_reply_ok(b, n, &st),
          "R1: a text st is refused");
    /* not a map, and nothing */
    cbor_encoder_init(&e, b, sizeof(b));
    cbor_encode_uint(&e, 7);
    n = cbor_encoder_len(&e);
    CHECK(n > 0 && !nodus_light_provider_evidence_reply_ok(b, n, &st),
          "R1: a non-map is refused");
    CHECK(!nodus_light_provider_evidence_reply_ok(b, 0, &st) &&
          !nodus_light_provider_evidence_reply_ok(NULL, 0, &st),
          "R1: an empty input is refused");
    OK();
    return 0;
}

static int test_provider_no_session(void) {
    nodus_client_t        *c = calloc(1, sizeof(*c));
    nodus_light_provider_t p;
    cmt_light_provider_t   t;
    static const uint8_t   chain[] = "test-chain";
    nodus_key_t            pins[1];
    cmt_pb_evidence_t     *ev = calloc(1, sizeof(*ev));
    static const uint8_t   body[] = { 0x0a, 0x00 };

    CHECK(c != NULL && ev != NULL, "alloc");
    memset(pins, 0x11, sizeof(pins));
    c->config.pinned_server_fps = pins;
    c->config.pinned_server_fp_count = 1;
    CHECK(nodus_light_provider_init(&p, c, chain, sizeof(chain) - 1,
                                    CMT_BLOCK_PROTOCOL, &t) == CMT_OK,
          "a pinned provider");

    /* a duplicate-vote evidence: recorded, nothing to send */
    ev->has_duplicate_vote_evidence = true;
    CHECK(t.report_evidence(t.ctx, ev) == CMT_OK && p.evidence_recorded == 1 &&
          p.evidence_sent == 0, "P1: a duplicate-vote evidence is only recorded");

    /* a light-client-attack evidence, the client not connected */
    memset(ev, 0, sizeof(*ev));
    ev->has_light_client_attack_evidence = true;
    ev->light_client_attack_evidence.data = body;
    ev->light_client_attack_evidence.len = sizeof(body);
    CHECK(t.report_evidence(t.ctx, ev) == CMT_OK && p.evidence_recorded == 2 &&
          p.evidence_sent == 0 && p.evidence_acked == 0,
          "P1: an LCA evidence on a client with no session is recorded, not "
          "sent, and the result is CMT_OK");

    /* an empty body is never sent */
    ev->light_client_attack_evidence.len = 0;
    CHECK(t.report_evidence(t.ctx, ev) == CMT_OK && p.evidence_recorded == 3 &&
          p.evidence_sent == 0, "P2: an empty body is recorded, never sent");

    CHECK(t.report_evidence(t.ctx, NULL) == CMT_FAULT &&
          p.evidence_recorded == 3, "P1: NULL is CMT_FAULT");
    free(ev);
    free(c);
    OK();
    return 0;
}

int main(void) {
    if (test_reply_parser() || test_provider_no_session())
        return 1;
    printf("test_hf10_client_evidence: %d checks passed\n", g_checks);
    return 0;
}
