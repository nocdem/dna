/**
 * Nodus — Tier 1 Protocol Tests
 *
 * The UDP messages between nodes: ping and pong round-trip; a frame of a
 * method that is no longer there (the former DHT's) decodes to its method name
 * only, so that the server drops it by name; what is no such frame is refused.
 * No flags, no environment, leaves nothing.
 */

#include "protocol/nodus_tier1.h"
#include "protocol/nodus_cbor.h"
#include "crypto/nodus_sign.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#define TEST(name) do { printf("  %-50s", name); } while(0)
#define PASS()     do { printf("PASS\n"); passed++; } while(0)
#define FAIL(msg)  do { printf("FAIL: %s\n", msg); failed++; } while(0)

static int passed = 0;
static int failed = 0;

static uint8_t msgbuf[1024];

static nodus_key_t make_key(uint8_t fill) {
    nodus_key_t k;
    memset(k.bytes, fill, NODUS_KEY_BYTES);
    return k;
}

static void test_ping_roundtrip(void) {
    TEST("ping encode/decode");
    nodus_key_t node_id = make_key(0x42);
    size_t len = 0;
    int rc = nodus_t1_ping(1, &node_id, msgbuf, sizeof(msgbuf), &len);
    if (rc != 0) { FAIL("encode"); return; }

    nodus_tier1_msg_t msg;
    rc = nodus_t1_decode(msgbuf, len, &msg);
    if (rc == 0 && msg.txn_id == 1 && msg.type == 'q' &&
        strcmp(msg.method, "ping") == 0 &&
        nodus_key_cmp(&msg.node_id, &node_id) == 0) {
        PASS();
    } else {
        FAIL("decode mismatch");
    }
}

static void test_pong_roundtrip(void) {
    TEST("pong encode/decode");
    nodus_key_t node_id = make_key(0xAA);
    size_t len = 0;
    int rc = nodus_t1_pong(99, &node_id, msgbuf, sizeof(msgbuf), &len);
    if (rc != 0) { FAIL("encode"); return; }

    nodus_tier1_msg_t msg;
    rc = nodus_t1_decode(msgbuf, len, &msg);
    if (rc == 0 && msg.txn_id == 99 && msg.type == 'r' &&
        strcmp(msg.method, "pong") == 0 &&
        nodus_key_cmp(&msg.node_id, &node_id) == 0) {
        PASS();
    } else {
        FAIL("decode mismatch");
    }
}

/* "sv", "fv", "fn", "sub", "unsub", "ntf": their fields are not read. */
static void test_removed_methods(void) {
    static const char *const gone[] = { "sv", "fv", "fn", "sub", "unsub", "ntf" };
    nodus_key_t key = make_key(0x55), none = make_key(0);
    TEST("a removed method decodes to its name only");
    for (size_t i = 0; i < sizeof(gone) / sizeof(gone[0]); i++) {
        cbor_encoder_t e;
        nodus_tier1_msg_t msg;
        cbor_encoder_init(&e, msgbuf, sizeof(msgbuf));
        cbor_encode_map(&e, 4);
        cbor_encode_cstr(&e, "t"); cbor_encode_uint(&e, 40);
        cbor_encode_cstr(&e, "y"); cbor_encode_cstr(&e, "q");
        cbor_encode_cstr(&e, "q"); cbor_encode_cstr(&e, gone[i]);
        cbor_encode_cstr(&e, "a"); cbor_encode_map(&e, 2);
        cbor_encode_cstr(&e, "k"); cbor_encode_bstr(&e, key.bytes, NODUS_KEY_BYTES);
        cbor_encode_cstr(&e, "val"); cbor_encode_bstr(&e, key.bytes, 7);
        if (nodus_t1_decode(msgbuf, cbor_encoder_len(&e), &msg) != 0 ||
            msg.txn_id != 40 || msg.type != 'q' ||
            strcmp(msg.method, gone[i]) != 0 ||
            nodus_key_cmp(&msg.node_id, &none) != 0) {
            FAIL(gone[i]);
            return;
        }
    }
    PASS();
}

static void test_refused(void) {
    TEST("a cut frame and bytes that are no frame are refused");
    nodus_key_t node_id = make_key(0x42);
    nodus_tier1_msg_t msg, zero;
    size_t len = 0;
    memset(&zero, 0, sizeof(zero));
    if (nodus_t1_ping(1, &node_id, msgbuf, sizeof(msgbuf), &len) != 0) {
        FAIL("encode"); return;
    }
    if (nodus_t1_decode(msgbuf, len - 1, &msg) != -1 ||
        memcmp(&msg, &zero, sizeof(msg)) != 0) { FAIL("a cut ping"); return; }
    if (nodus_t1_decode((const uint8_t *)"\x01", 1, &msg) != -1) {
        FAIL("a number"); return;
    }
    if (nodus_t1_decode(msgbuf, 0, &msg) != -1) { FAIL("nothing"); return; }
    PASS();
}

int main(void) {
    printf("=== Nodus Tier 1 Protocol Tests ===\n");

    test_ping_roundtrip();
    test_pong_roundtrip();
    test_removed_methods();
    test_refused();

    printf("\n=== Results: %d passed, %d failed ===\n", passed, failed);
    return failed > 0 ? 1 : 0;
}
