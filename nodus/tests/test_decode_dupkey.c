/**
 * Nodus — duplicate-key refusal in the wire decoders (P0-A, 2026-09-28)
 *
 * What it proves:
 *   - nodus_t2_decode / nodus_t1_decode refuse (-1) a frame in which any
 *     map repeats a key: top level ("a"), "a" ("d", "name", t1 "id"),
 *     "r" (t1 "id"), and array-entry maps ("d" inside a posts entry; "posts"
 *     repeated in "r"). Before the fix every repeat re-ran an allocation over
 *     the previous one and leaked it — on the server this is pre-auth
 *     (nodus_server.c decodes before its auth gate).
 *   - A heap field reachable from two maps is written once per frame: "fps"
 *     in "a" + "ps" in "r" (both own pq_fps / pq_count) are refused in both
 *     orders. This replaces the old "ks" + "batch" case, whose keys are gone.
 *   - A map with more than NODUS_MAP_MAX_KEYS text keys is refused, so the
 *     duplicate check can never be outrun.
 *   - Well-formed frames from this tree's own encoders still decode
 *     (ch_posts, t1 ping / pong).
 *   The cases for the keys of the old DHT ("val", "vals", "batch", "ks",
 *   "counts") and for nodus_value_deserialize / nodus_value_create are gone
 *   with those decoders and with core/nodus_value.c: the decoder no longer
 *   reads those keys, so nothing is allocated for them. A repeated one is
 *   still refused, like any repeated key of a recorded map.
 *
 * Leak coverage: every refused frame is decoded and freed
 * DUPKEY_ITERATIONS times; under ASan/LSan any allocation the refusal
 * path forgets is reported at exit. Without a sanitizer build the loop
 * only proves the return codes — it cannot see a leak.
 *
 * Requires: a default standalone nodus build; no environment.
 * Leaves behind: nothing (no files, no sockets).
 * How it can lie: the leak half of each case is silent without ASan/LSan;
 * the return-code half is not.
 */

#include "protocol/nodus_tier1.h"
#include "protocol/nodus_tier2.h"
#include "protocol/nodus_cbor.h"
#include "core/nodus_map_keys.h"      /* NODUS_MAP_MAX_KEYS */
#include "crypto/nodus_sign.h"
#include "crypto/utils/qgp_log.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LOG_TAG "TEST_DUPKEY"

#define DUPKEY_ITERATIONS 64

static int passed = 0;
static int failed = 0;

#define CHECK(cond, name) do {                                          \
    if (cond) { passed++; }                                             \
    else { failed++; QGP_LOG_ERROR(LOG_TAG, "FAIL %s (%s:%d): %s",      \
                                   (name), __FILE__, __LINE__, #cond); } \
} while (0)

static uint8_t g_frame[65536];

/* ── Fixtures ────────────────────────────────────────────────────── */

static void frame_head(cbor_encoder_t *e, size_t top_count,
                       const char *y, const char *method) {
    cbor_encoder_init(e, g_frame, sizeof(g_frame));
    cbor_encode_map(e, top_count);
    cbor_encode_cstr(e, "t"); cbor_encode_uint(e, 7);
    cbor_encode_cstr(e, "y"); cbor_encode_cstr(e, y);
    cbor_encode_cstr(e, "q"); cbor_encode_cstr(e, method);
}

/* Decode a tier-2 frame DUPKEY_ITERATIONS times; every decode must return
 * `want`, and a refused frame must come back zeroed (heap fields NULL). */
static void t2_expect(const char *name, size_t len, int want) {
    int ok = 1;
    for (int i = 0; i < DUPKEY_ITERATIONS; i++) {
        nodus_tier2_msg_t msg;
        int rc = nodus_t2_decode(g_frame, len, &msg);
        if (rc != want) ok = 0;
        if (rc != 0 && (msg.data || msg.ch_posts ||
                        msg.ch_name || msg.pq_fps))
            ok = 0;
        nodus_t2_msg_free(&msg);
    }
    CHECK(ok, name);
}

static void t1_expect(const char *name, size_t len, int want) {
    int ok = 1;
    for (int i = 0; i < DUPKEY_ITERATIONS; i++) {
        nodus_tier1_msg_t msg;
        int rc = nodus_t1_decode(g_frame, len, &msg);
        if (rc != want) ok = 0;
    }
    CHECK(ok, name);
}

/* ── Tier 2: repeated keys ───────────────────────────────────────── */

static void test_t2_dup_d_in_args(void) {
    cbor_encoder_t e;
    frame_head(&e, 4, "q", "ch_post");
    cbor_encode_cstr(&e, "a");
    cbor_encode_map(&e, 2);
    cbor_encode_cstr(&e, "d"); cbor_encode_bstr(&e, (const uint8_t *)"aaaa", 4);
    cbor_encode_cstr(&e, "d"); cbor_encode_bstr(&e, (const uint8_t *)"bbbb", 4);
    t2_expect("t2: repeated \"d\" in \"a\"", cbor_encoder_len(&e), -1);
}

static void test_t2_dup_name_in_args(void) {
    cbor_encoder_t e;
    frame_head(&e, 4, "q", "ch_create");
    cbor_encode_cstr(&e, "a");
    cbor_encode_map(&e, 2);
    cbor_encode_cstr(&e, "name"); cbor_encode_cstr(&e, "one");
    cbor_encode_cstr(&e, "name"); cbor_encode_cstr(&e, "two");
    t2_expect("t2: repeated \"name\" in \"a\"", cbor_encoder_len(&e), -1);
}

static void test_t2_dup_top_level_a(void) {
    cbor_encoder_t e;
    frame_head(&e, 5, "q", "ch_post");
    for (int r = 0; r < 2; r++) {
        cbor_encode_cstr(&e, "a");
        cbor_encode_map(&e, 1);
        cbor_encode_cstr(&e, "d"); cbor_encode_bstr(&e, (const uint8_t *)"x", 1);
    }
    t2_expect("t2: repeated top-level \"a\"", cbor_encoder_len(&e), -1);
}

/* "fps" (args) and "ps" (results) both own pq_fps / pq_count: a frame that
 * carries both would let the second site write over the first one's
 * allocation (t2_pq_owned, nodus_tier2.c). Both orders are refused. */
static void test_t2_fps_and_ps(void) {
    nodus_key_t k;
    nodus_hash((const uint8_t *)"pq", 2, &k);

    for (int order = 0; order < 2; order++) {
        cbor_encoder_t e;
        frame_head(&e, 5, "r", "presence");
        for (int part = 0; part < 2; part++) {
            if ((part == 0) == (order == 0)) {
                cbor_encode_cstr(&e, "a");
                cbor_encode_map(&e, 1);
                cbor_encode_cstr(&e, "fps");
                cbor_encode_array(&e, 3);
                for (int j = 0; j < 3; j++)
                    cbor_encode_bstr(&e, k.bytes, NODUS_KEY_BYTES);
            } else {
                cbor_encode_cstr(&e, "r");
                cbor_encode_map(&e, 1);
                cbor_encode_cstr(&e, "ps");
                cbor_encode_array(&e, 1);
                cbor_encode_map(&e, 2);
                cbor_encode_cstr(&e, "fp");
                cbor_encode_bstr(&e, k.bytes, NODUS_KEY_BYTES);
                cbor_encode_cstr(&e, "pi"); cbor_encode_uint(&e, 1);
            }
        }
        t2_expect(order == 0 ? "t2: \"fps\" then \"ps\" (one owner per field)"
                             : "t2: \"ps\" then \"fps\" (one owner per field)",
                  cbor_encoder_len(&e), -1);
    }
}

static void test_t2_dup_d_in_post(void) {
    cbor_encoder_t e;
    frame_head(&e, 4, "r", "ch_posts");
    cbor_encode_cstr(&e, "r");
    cbor_encode_map(&e, 1);
    cbor_encode_cstr(&e, "posts");
    cbor_encode_array(&e, 1);
    cbor_encode_map(&e, 3);
    cbor_encode_cstr(&e, "ra"); cbor_encode_uint(&e, 1);
    cbor_encode_cstr(&e, "d"); cbor_encode_bstr(&e, (const uint8_t *)"one", 3);
    cbor_encode_cstr(&e, "d"); cbor_encode_bstr(&e, (const uint8_t *)"two", 3);
    t2_expect("t2: repeated \"d\" inside a posts entry",
              cbor_encoder_len(&e), -1);
}

static void test_t2_dup_posts(void) {
    cbor_encoder_t e;
    frame_head(&e, 4, "r", "ch_posts");
    cbor_encode_cstr(&e, "r");
    cbor_encode_map(&e, 2);
    for (int p = 0; p < 2; p++) {
        cbor_encode_cstr(&e, "posts");
        cbor_encode_array(&e, 1);
        cbor_encode_map(&e, 1);
        cbor_encode_cstr(&e, "d"); cbor_encode_bstr(&e, (const uint8_t *)"x", 1);
    }
    t2_expect("t2: repeated \"posts\" in \"r\"", cbor_encoder_len(&e), -1);
}

/* NODUS_MAP_MAX_KEYS distinct keys are accepted; one more is refused. */
static void test_t2_key_cap(void) {
    for (int extra = 0; extra < 2; extra++) {
        size_t n = NODUS_MAP_MAX_KEYS + (size_t)extra;
        cbor_encoder_t e;
        frame_head(&e, 4, "q", "unknown_method");
        cbor_encode_cstr(&e, "a");
        cbor_encode_map(&e, n);
        for (size_t j = 0; j < n; j++) {
            char name[16];
            snprintf(name, sizeof(name), "x%zu", j);
            cbor_encode_cstr(&e, name);
            cbor_encode_uint(&e, j);
        }
        t2_expect(extra == 0 ? "t2: NODUS_MAP_MAX_KEYS distinct keys accepted"
                             : "t2: NODUS_MAP_MAX_KEYS+1 keys refused",
                  cbor_encoder_len(&e), extra == 0 ? 0 : -1);
    }
}

/* ── Tier 2: honest frames still decode ──────────────────────────── */

static void test_t2_wellformed(void) {
    size_t len = 0;
    nodus_tier2_msg_t msg;

    static char body0[] = "first";
    static char body1[] = "second";
    nodus_channel_post_t posts[2];
    memset(posts, 0, sizeof(posts));
    posts[0].received_at = 1; posts[0].body = body0; posts[0].body_len = 5;
    posts[1].received_at = 2; posts[1].body = body1; posts[1].body_len = 6;
    int rc = nodus_t2_ch_posts(11, posts, 2, g_frame, sizeof(g_frame), &len);
    int drc = rc == 0 ? nodus_t2_decode(g_frame, len, &msg) : -1;
    CHECK(drc == 0 && msg.ch_post_count == 2 &&
          msg.ch_posts[1].body_len == 6 &&
          memcmp(msg.ch_posts[1].body, "second", 6) == 0,
          "t2: ch_posts round-trip");
    if (drc == 0) nodus_t2_msg_free(&msg);
}

/* ── Tier 1 ──────────────────────────────────────────────────────── */

static void test_t1_dup(void) {
    nodus_key_t k;
    nodus_hash((const uint8_t *)"t1", 2, &k);
    const char *where[2] = { "a", "r" };
    cbor_encoder_t e;
    for (int w = 0; w < 2; w++) {
        frame_head(&e, 4, w == 0 ? "q" : "r", w == 0 ? "ping" : "pong");
        cbor_encode_cstr(&e, where[w]);
        cbor_encode_map(&e, 2);
        cbor_encode_cstr(&e, "id"); cbor_encode_bstr(&e, k.bytes, NODUS_KEY_BYTES);
        cbor_encode_cstr(&e, "id"); cbor_encode_bstr(&e, k.bytes, NODUS_KEY_BYTES);
        t1_expect(w == 0 ? "t1: repeated \"id\" in \"a\""
                         : "t1: repeated \"id\" in \"r\"",
                  cbor_encoder_len(&e), -1);
    }

    frame_head(&e, 5, "q", "ping");
    for (int r = 0; r < 2; r++) {
        cbor_encode_cstr(&e, "a");
        cbor_encode_map(&e, 1);
        cbor_encode_cstr(&e, "id"); cbor_encode_bstr(&e, k.bytes, NODUS_KEY_BYTES);
    }
    t1_expect("t1: repeated top-level \"a\"", cbor_encoder_len(&e), -1);
}

static void test_t1_wellformed(void) {
    nodus_key_t k;
    size_t len = 0;
    nodus_tier1_msg_t msg;
    nodus_hash((const uint8_t *)"t1", 2, &k);

    int rc = nodus_t1_ping(3, &k, g_frame, sizeof(g_frame), &len);
    int drc = rc == 0 ? nodus_t1_decode(g_frame, len, &msg) : -1;
    CHECK(drc == 0 && msg.txn_id == 3 && nodus_key_cmp(&msg.node_id, &k) == 0,
          "t1: ping round-trip");

    rc = nodus_t1_pong(4, &k, g_frame, sizeof(g_frame), &len);
    drc = rc == 0 ? nodus_t1_decode(g_frame, len, &msg) : -1;
    CHECK(drc == 0 && msg.txn_id == 4 && nodus_key_cmp(&msg.node_id, &k) == 0,
          "t1: pong round-trip");
}

int main(void) {
    QGP_LOG_INFO(LOG_TAG, "=== Nodus decoder duplicate-key tests ===");

    test_t2_dup_d_in_args();
    test_t2_dup_name_in_args();
    test_t2_dup_top_level_a();
    test_t2_fps_and_ps();
    test_t2_dup_d_in_post();
    test_t2_dup_posts();
    test_t2_key_cap();
    test_t2_wellformed();

    test_t1_dup();
    test_t1_wellformed();

    QGP_LOG_INFO(LOG_TAG, "=== Results: %d passed, %d failed ===", passed, failed);
    return failed > 0 ? 1 : 0;
}
