/**
 * @file nodus/tests/test_p2p_reach_wire.c
 * @brief The bytes of channel 0x74 (plan 6.3) and the asker's verdict
 *        (plan 5.8) — net/nodus_p2p_reach_wire.{h,c}. Pure: no sockets, no
 *        threads, nothing left behind.
 *
 * ── WHAT IT PROVES ─────────────────────────────────────────────────────
 *  (1) Each of the eight messages encodes to exactly its length in 6.3
 *      (36, 36, 17, 17, 37, 18..4113, 65, 66 / 4834), at the offsets of
 *      6.3, and decodes back to the same fields.
 *  (2) Anything else is refused: every length one byte short and one byte
 *      long, kind 0x00 and 0x09, a wrong tag, mode 2, a mode-1 port other
 *      than 0, a mode-0 port of 0, a code above 6, a `found` byte above 1,
 *      a `found` byte that disagrees with the length, DATA of 17 and 4114
 *      bytes, an empty buffer.
 *  (3) DATA carries 1..4096 bytes; the encoder refuses 0 and 4097.
 *  (4) DIALBACK is the 16-byte tag then the request id.
 *  (5) The verdict: 4 different eligible checkers that reached the same
 *      address and port, each confirmed by the asker's own listener, are
 *      REACHABLE; 3 are UNKNOWN; 4 unsuccessful dials (codes 1, 2) are
 *      UNREACHABLE; 4 against 4 is UNKNOWN; an unconfirmed "reached", a
 *      non-eligible checker, an answer for another address or port, and
 *      the codes 3, 4, 5, 6 count for nothing; one checker counts once and
 *      its last answer wins.
 *
 * ── HOW IT CAN PASS FALSELY ────────────────────────────────────────────
 * It checks the bytes against literals written here from the plan's table,
 * not against the plan's text by a tool; a misreading of 6.3 shared by the
 * code and this file would pass. Byte order (big-endian) is the code's own
 * choice (the plan says only u16 / u32) and is pinned here as that choice.
 *
 * ── SINGLE-LINE BREAKS (apply one, rebuild, the named check must FAIL) ─
 *  (1) nodus_p2p_reach_wire.c nodus_reach_decode, case ANSWER: change
 *      `n != NODUS_REACH_LEN_ANSWER` to `n < NODUS_REACH_LEN_ANSWER`.
 *  (2) the same file, case RECORD_ANSWER: delete the `(b[65] == 1) !=
 *      (n == ...)` operand of the condition.
 *  (5) nodus_reach_verdict: change `a[i].confirmed` to `true` (the
 *      unconfirmed "reached" then counts).
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stdio.h>
#include <string.h>

#include "net/nodus_p2p_reach_wire.h"

static int g_checks = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do {                                              \
    if (!(cond)) {                                                         \
        fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
        g_fail++;                                                          \
    } else {                                                               \
        g_checks++;                                                        \
    }                                                                      \
} while (0)

static const uint8_t TAG[16] = { 'N', 'D', 'S', '.', 'R', 'E', 'A', 'C',
                                 'H', '.', 'v', '1', 0, 0, 0, 0 };

static void fill(uint8_t *b, size_t n, uint8_t seed)
{
    size_t i;

    for (i = 0; i < n; i++) {
        b[i] = (uint8_t)(seed + 3 * i);
    }
}

/* Every length except `ok` must be refused for a message that starts with
 * `first` followed by pattern bytes. */
static void only_length(uint8_t kind, size_t ok, const char *name)
{
    static uint8_t buf[NODUS_REACH_MSG_MAX + 8];
    nodus_reach_msg_t m;
    size_t n;

    for (n = 1; n <= NODUS_REACH_MSG_MAX + 4; n++) {
        int rc;

        if (n == ok) {
            continue;
        }
        fill(buf, sizeof(buf), 0x30);
        buf[0] = kind;
        memcpy(buf + 1, TAG, 16);          /* a REQUEST would need it */
        rc = nodus_reach_decode(buf, n, &m);
        if (rc == 0) {
            fprintf(stderr, "%s of %zu bytes was accepted\n", name, n);
            g_fail++;
            return;
        }
    }
    g_checks++;
}

int main(void)
{
    uint8_t id[NODUS_REACH_ID_LEN], ip[NODUS_REACH_IP_LEN], fp[NODUS_REACH_FP_LEN];
    static uint8_t b[NODUS_REACH_MSG_MAX], rec[NODUS_REACH_RECORD_LEN], data[4100];
    nodus_reach_msg_t m;
    size_t n;

    fill(id, sizeof(id), 0x10);
    fill(ip, sizeof(ip), 0x50);
    fill(fp, sizeof(fp), 0x70);
    fill(rec, sizeof(rec), 0x90);
    fill(data, sizeof(data), 0xB0);

    /* (1) REQUEST */
    n = nodus_reach_enc_request(b, id, NODUS_REACH_MODE_OBSERVED, 4004);
    CHECK(n == 36 && b[0] == 0x01 && memcmp(b + 1, TAG, 16) == 0 &&
          memcmp(b + 17, id, 16) == 0 && b[33] == 0 && b[34] == 0x0F && b[35] == 0xA4,
          "REQUEST bytes: kind, tag16, id16, mode, port (BE)");
    CHECK(nodus_reach_decode(b, n, &m) == 0 && m.kind == 1 &&
          memcmp(m.id, id, 16) == 0 && m.mode == 0 && m.port == 4004,
          "REQUEST decodes (mode 0, port 4004)");
    n = nodus_reach_enc_request(b, id, NODUS_REACH_MODE_RECORD, 0);
    CHECK(n == 36 && nodus_reach_decode(b, n, &m) == 0 && m.mode == 1 && m.port == 0,
          "REQUEST mode 1 with port 0");
    /* (2) REQUEST refusals */
    b[34] = 0; b[35] = 7;                  /* mode 1 with port 7 */
    CHECK(nodus_reach_decode(b, 36, &m) != 0, "mode 1 with a port is refused");
    n = nodus_reach_enc_request(b, id, NODUS_REACH_MODE_OBSERVED, 0);
    CHECK(nodus_reach_decode(b, n, &m) != 0, "mode 0 with port 0 is refused");
    n = nodus_reach_enc_request(b, id, 2, 4004);
    CHECK(nodus_reach_decode(b, n, &m) != 0, "mode 2 is refused");
    n = nodus_reach_enc_request(b, id, 0, 4004);
    b[1] ^= 1;
    CHECK(nodus_reach_decode(b, n, &m) != 0, "a wrong tag is refused");
    b[1] ^= 1;
    b[16] = 1;                             /* the padding must be zero */
    CHECK(nodus_reach_decode(b, n, &m) != 0, "a tag with non-zero padding is refused");
    only_length(NODUS_REACH_K_REQUEST, 36, "REQUEST");

    /* ANSWER */
    n = nodus_reach_enc_answer(b, id, NODUS_REACH_CODE_BUSY, ip, 4004);
    CHECK(n == 36 && b[0] == 0x02 && memcmp(b + 1, id, 16) == 0 && b[17] == 3 &&
          memcmp(b + 18, ip, 16) == 0 && b[34] == 0x0F && b[35] == 0xA4,
          "ANSWER bytes: kind, id16, code, ip16, port");
    CHECK(nodus_reach_decode(b, n, &m) == 0 && m.code == 3 && m.port == 4004 &&
          memcmp(m.ip, ip, 16) == 0, "ANSWER decodes");
    b[17] = 7;
    CHECK(nodus_reach_decode(b, 36, &m) != 0, "an answer code above 6 is refused");
    only_length(NODUS_REACH_K_ANSWER, 36, "ANSWER");

    /* NOTICE, READY */
    n = nodus_reach_enc_id_only(b, NODUS_REACH_K_NOTICE, id);
    CHECK(n == 17 && b[0] == 3 && nodus_reach_decode(b, n, &m) == 0 &&
          m.kind == 3 && memcmp(m.id, id, 16) == 0, "NOTICE 17 bytes");
    only_length(NODUS_REACH_K_NOTICE, 17, "NOTICE");
    n = nodus_reach_enc_id_only(b, NODUS_REACH_K_READY, id);
    CHECK(n == 17 && b[0] == 4 && nodus_reach_decode(b, n, &m) == 0 && m.kind == 4,
          "READY 17 bytes");
    only_length(NODUS_REACH_K_READY, 17, "READY");

    /* DATA_REQUEST */
    n = nodus_reach_enc_data_request(b, id, 30000, ip);
    CHECK(n == 37 && b[0] == 5 && b[17] == 0 && b[18] == 0 && b[19] == 0x75 &&
          b[20] == 0x30 && memcmp(b + 21, ip, 16) == 0,
          "DATA_REQUEST bytes: kind, id16, nbytes u32 BE (30000), ip16");
    CHECK(nodus_reach_decode(b, n, &m) == 0 && m.nbytes == 30000 &&
          memcmp(m.ip, ip, 16) == 0, "DATA_REQUEST decodes");
    only_length(NODUS_REACH_K_DATA_REQUEST, 37, "DATA_REQUEST");

    /* (3) DATA 1..4096 */
    n = nodus_reach_enc_data(b, id, data, 1);
    CHECK(n == 18 && nodus_reach_decode(b, n, &m) == 0 && m.data_len == 1 &&
          m.data[0] == data[0], "DATA of 1 byte (18)");
    n = nodus_reach_enc_data(b, id, data, 4096);
    CHECK(n == 4113 && nodus_reach_decode(b, n, &m) == 0 && m.data_len == 4096 &&
          memcmp(m.data, data, 4096) == 0, "DATA of 4096 bytes (4113)");
    CHECK(nodus_reach_enc_data(b, id, data, 0) == 0 &&
          nodus_reach_enc_data(b, id, data, 4097) == 0,
          "the encoder refuses 0 and 4097 bytes");
    fill(b, sizeof(b), 0x20);
    b[0] = NODUS_REACH_K_DATA;
    CHECK(nodus_reach_decode(b, 17, &m) != 0 && nodus_reach_decode(b, 4114, &m) != 0,
          "DATA of 17 and 4114 bytes is refused");

    /* RECORD_REQUEST */
    n = nodus_reach_enc_record_request(b, fp);
    CHECK(n == 65 && b[0] == 7 && memcmp(b + 1, fp, 64) == 0 &&
          nodus_reach_decode(b, n, &m) == 0 && memcmp(m.fp, fp, 64) == 0,
          "RECORD_REQUEST 65 bytes");
    only_length(NODUS_REACH_K_RECORD_REQUEST, 65, "RECORD_REQUEST");

    /* RECORD_ANSWER */
    n = nodus_reach_enc_record_answer(b, fp, NULL);
    CHECK(n == 66 && b[0] == 8 && b[65] == 0 && nodus_reach_decode(b, n, &m) == 0 &&
          !m.found && m.rec == NULL, "RECORD_ANSWER not found (66)");
    n = nodus_reach_enc_record_answer(b, fp, rec);
    CHECK(n == 4834 && b[65] == 1 && memcmp(b + 66, rec, 4768) == 0 &&
          nodus_reach_decode(b, n, &m) == 0 && m.found &&
          memcmp(m.rec, rec, 4768) == 0, "RECORD_ANSWER found (4834)");
    b[65] = 0;
    CHECK(nodus_reach_decode(b, 4834, &m) != 0, "found 0 with a record is refused");
    n = nodus_reach_enc_record_answer(b, fp, NULL);
    b[65] = 1;
    CHECK(nodus_reach_decode(b, n, &m) != 0, "found 1 without a record is refused");
    b[65] = 2;
    CHECK(nodus_reach_decode(b, n, &m) != 0, "found 2 is refused");
    {
        uint8_t x[NODUS_REACH_MSG_MAX + 4];
        size_t k;
        int accepted = 0;

        for (k = 1; k <= sizeof(x); k++) {
            fill(x, sizeof(x), 0x41);
            x[0] = NODUS_REACH_K_RECORD_ANSWER;
            x[65] = 0;
            if (k != 66) {
                accepted += nodus_reach_decode(x, k, &m) == 0 ? 1 : 0;
            }
        }
        CHECK(accepted == 0, "RECORD_ANSWER with found 0 only at 66 bytes");
    }

    /* kinds and an empty buffer */
    b[0] = 0x00;
    CHECK(nodus_reach_decode(b, 36, &m) != 0, "kind 0x00 is refused");
    b[0] = 0x09;
    CHECK(nodus_reach_decode(b, 36, &m) != 0, "kind 0x09 is refused");
    CHECK(nodus_reach_decode(b, 0, &m) != 0 && nodus_reach_decode(NULL, 5, &m) != 0,
          "an empty buffer is refused");

    /* (4) DIALBACK */
    {
        uint8_t d[NODUS_REACH_DIALBACK_LEN];

        nodus_reach_dialback(d, id);
        CHECK(memcmp(d, TAG, 16) == 0 && memcmp(d + 16, id, 16) == 0,
              "DIALBACK = tag16 | request id");
    }

    /* (5) the verdict */
    {
        nodus_reach_answer_t a[10];
        int i;

        memset(a, 0, sizeof(a));
        for (i = 0; i < 10; i++) {
            a[i].eligible = true;
            a[i].confirmed = true;
            a[i].code = NODUS_REACH_CODE_REACHED;
            memcpy(a[i].ip, ip, 16);
            a[i].port = 4004;
            snprintf(a[i].checker, sizeof(a[i].checker), "checker%d", i);
        }
        CHECK(nodus_reach_verdict(a, 4, ip, 4004) == NODUS_REACH_VERDICT_REACHABLE,
              "4 confirmed reaches: reachable");
        CHECK(nodus_reach_verdict(a, 3, ip, 4004) == NODUS_REACH_VERDICT_UNKNOWN,
              "3 reaches: unknown");
        a[0].confirmed = false;
        CHECK(nodus_reach_verdict(a, 4, ip, 4004) == NODUS_REACH_VERDICT_UNKNOWN,
              "an unconfirmed reach counts for nothing");
        a[0].confirmed = true;
        a[1].eligible = false;
        CHECK(nodus_reach_verdict(a, 4, ip, 4004) == NODUS_REACH_VERDICT_UNKNOWN,
              "a non-eligible checker counts for nothing");
        a[1].eligible = true;
        CHECK(nodus_reach_verdict(a, 4, ip, 4005) == NODUS_REACH_VERDICT_UNKNOWN,
              "answers for another port count for nothing");
        snprintf(a[1].checker, sizeof(a[1].checker), "checker0");
        CHECK(nodus_reach_verdict(a, 4, ip, 4004) == NODUS_REACH_VERDICT_UNKNOWN,
              "one checker counts once");
        snprintf(a[1].checker, sizeof(a[1].checker), "checker1");
        for (i = 0; i < 4; i++) {
            a[i].code = i % 2 == 0 ? NODUS_REACH_CODE_NO_CONN : NODUS_REACH_CODE_OTHER_ID;
        }
        CHECK(nodus_reach_verdict(a, 4, ip, 4004) == NODUS_REACH_VERDICT_UNREACHABLE,
              "4 unsuccessful dials (codes 1 and 2): not reachable");
        for (i = 0; i < 4; i++) {
            a[i].code = NODUS_REACH_CODE_BUSY + (uint8_t)i;   /* 3, 4, 5, 6 */
        }
        CHECK(nodus_reach_verdict(a, 4, ip, 4004) == NODUS_REACH_VERDICT_UNKNOWN,
              "codes 3, 4, 5, 6 are no dial result");
        for (i = 0; i < 8; i++) {
            a[i].code = i < 4 ? NODUS_REACH_CODE_REACHED : NODUS_REACH_CODE_NO_CONN;
        }
        CHECK(nodus_reach_verdict(a, 8, ip, 4004) == NODUS_REACH_VERDICT_UNKNOWN,
              "4 against 4: unknown");
        /* the last answer of one checker wins */
        for (i = 0; i < 4; i++) {
            a[i].code = NODUS_REACH_CODE_NO_CONN;
        }
        a[4] = a[0];
        a[4].code = NODUS_REACH_CODE_REACHED;      /* checker0 again, later */
        CHECK(nodus_reach_verdict(a, 5, ip, 4004) == NODUS_REACH_VERDICT_UNKNOWN,
              "the last answer of a checker replaces its earlier one");
        CHECK(nodus_reach_verdict(NULL, 0, ip, 4004) == NODUS_REACH_VERDICT_UNKNOWN,
              "no answers: unknown");
    }

    if (g_fail != 0) {
        fprintf(stderr, "test_p2p_reach_wire: %d FAILED, %d passed\n", g_fail, g_checks);
        return 1;
    }
    printf("test_p2p_reach_wire: all %d checks passed\n", g_checks);
    return 0;
}
