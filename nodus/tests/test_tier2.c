/**
 * Nodus — Tier 2 Protocol Tests
 *
 * Tests encode/decode roundtrips for Client-Nodus messages.
 */

#include "protocol/nodus_tier2.h"
#include "protocol/nodus_cbor.h"
#include "crypto/nodus_sign.h"
#include "crypto/nodus_identity.h"
#include "crypto/enc/qgp_mlkem.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#define TEST(name) do { printf("  %-50s", name); } while(0)
#define PASS()     do { printf("PASS\n"); passed++; } while(0)
#define FAIL(msg)  do { printf("FAIL: %s\n", msg); failed++; } while(0)

static int passed = 0;
static int failed = 0;

/* Large buffer for protocol messages (pubkeys are 2592 bytes) */
static uint8_t msgbuf[32768];

static nodus_identity_t test_id;

static void init_test_identity(void) {
    uint8_t seed[32];
    memset(seed, 0x77, sizeof(seed));
    nodus_identity_from_seed(seed, &test_id);
}

static void test_hello_roundtrip(void) {
    TEST("hello encode/decode");
    size_t len = 0;
    int rc = nodus_t2_hello(1, &test_id.pk, &test_id.node_id,
                             msgbuf, sizeof(msgbuf), &len);
    if (rc != 0) { FAIL("encode"); return; }

    nodus_tier2_msg_t msg;
    rc = nodus_t2_decode(msgbuf, len, &msg);
    if (rc == 0 && msg.txn_id == 1 && msg.type == 'q' &&
        strcmp(msg.method, "hello") == 0 &&
        memcmp(msg.pk.bytes, test_id.pk.bytes, NODUS_PK_BYTES) == 0 &&
        nodus_key_cmp(&msg.fp, &test_id.node_id) == 0) {
        PASS();
    } else {
        FAIL("decode mismatch");
    }
    nodus_t2_msg_free(&msg);
}

static void test_challenge_roundtrip(void) {
    TEST("challenge encode/decode");
    uint8_t nonce[NODUS_NONCE_LEN];
    memset(nonce, 0xAA, sizeof(nonce));

    size_t len = 0;
    nodus_t2_challenge(1, nonce, msgbuf, sizeof(msgbuf), &len);

    nodus_tier2_msg_t msg;
    nodus_t2_decode(msgbuf, len, &msg);
    if (msg.txn_id == 1 && msg.type == 'r' &&
        strcmp(msg.method, "challenge") == 0 &&
        memcmp(msg.nonce, nonce, NODUS_NONCE_LEN) == 0) {
        PASS();
    } else {
        FAIL("decode mismatch");
    }
    nodus_t2_msg_free(&msg);
}

static void test_auth_roundtrip(void) {
    TEST("auth encode/decode");
    /* Sign a nonce (C2: domain-tagged AUTH_CHALLENGE) */
    uint8_t nonce[NODUS_NONCE_LEN];
    memset(nonce, 0xBB, sizeof(nonce));
    nodus_sig_t sig;
    nodus_sign_auth_challenge(&sig, nonce, &test_id.sk);

    size_t len = 0;
    nodus_t2_auth(2, &sig, msgbuf, sizeof(msgbuf), &len);

    nodus_tier2_msg_t msg;
    nodus_t2_decode(msgbuf, len, &msg);
    if (msg.txn_id == 2 && strcmp(msg.method, "auth") == 0 &&
        memcmp(msg.sig.bytes, sig.bytes, NODUS_SIG_BYTES) == 0) {
        PASS();
    } else {
        FAIL("decode mismatch");
    }
    nodus_t2_msg_free(&msg);
}

static void test_auth_ok_roundtrip(void) {
    TEST("auth_ok encode/decode");
    uint8_t token[NODUS_SESSION_TOKEN_LEN];
    memset(token, 0xCC, sizeof(token));

    size_t len = 0;
    nodus_t2_auth_ok(2, token, msgbuf, sizeof(msgbuf), &len);

    nodus_tier2_msg_t msg;
    nodus_t2_decode(msgbuf, len, &msg);
    if (msg.txn_id == 2 && strcmp(msg.method, "auth_ok") == 0 &&
        msg.has_token &&
        memcmp(msg.token, token, NODUS_SESSION_TOKEN_LEN) == 0) {
        PASS();
    } else {
        FAIL("decode mismatch");
    }
    nodus_t2_msg_free(&msg);
}

/* ── Faz 1 KEM migration (docs/plans/decisions/2026-09-23-kem-mlkem-
 * migration.md) — N3/N6: optional mpk/mpk_sig/alg fields, and the
 * byte-identity requirement for legacy (no-mlkem) senders. The hand-built
 * reference maps below use the raw public CBOR encoder (nodus_cbor.h)
 * directly, reproducing exactly what nodus_t2_auth_ok_kyber()/
 * nodus_t2_key_init() emitted BEFORE this migration (mirrored from their
 * current source — enc_response_header/enc_query_header are file-static,
 * not exported, so this is the only way to pin the pre-migration shape). */

static void test_auth_ok_kyber_legacy_byte_identical(void) {
    TEST("auth_ok_kyber: no mlkem -> byte-identical to pre-Faz-1 4-key map");

    uint8_t token[NODUS_SESSION_TOKEN_LEN];
    memset(token, 0x33, sizeof(token));
    uint8_t kyber_pk[NODUS_KYBER_PK_BYTES];
    memset(kyber_pk, 0x44, sizeof(kyber_pk));
    nodus_sig_t kpk_sig;
    memset(&kpk_sig, 0x55, sizeof(kpk_sig));

    size_t len = 0;
    int rc = nodus_t2_auth_ok_kyber(9, token, kyber_pk, &test_id.pk, &kpk_sig,
                                     NULL, NULL, msgbuf, sizeof(msgbuf), &len);
    if (rc != 0) { FAIL("encode"); return; }

    static uint8_t refbuf[16384];
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, refbuf, sizeof(refbuf));
    cbor_encode_map(&enc, 4);
    cbor_encode_cstr(&enc, "t");  cbor_encode_uint(&enc, 9);
    cbor_encode_cstr(&enc, "y");  cbor_encode_cstr(&enc, "r");
    cbor_encode_cstr(&enc, "q");  cbor_encode_cstr(&enc, "auth_ok");
    cbor_encode_cstr(&enc, "r");
    cbor_encode_map(&enc, 4);
    cbor_encode_cstr(&enc, "tok");
    cbor_encode_bstr(&enc, token, NODUS_SESSION_TOKEN_LEN);
    cbor_encode_cstr(&enc, "kpk");
    cbor_encode_bstr(&enc, kyber_pk, NODUS_KYBER_PK_BYTES);
    cbor_encode_cstr(&enc, "spk");
    cbor_encode_bstr(&enc, test_id.pk.bytes, NODUS_PK_BYTES);
    cbor_encode_cstr(&enc, "kpk_sig");
    cbor_encode_bstr(&enc, kpk_sig.bytes, NODUS_SIG_BYTES);
    size_t reflen = cbor_encoder_len(&enc);

    if (reflen == len && memcmp(refbuf, msgbuf, len) == 0) {
        PASS();
    } else {
        FAIL("legacy auth_ok_kyber encoding changed shape/bytes");
    }
}

static void test_auth_ok_kyber_mlkem_roundtrip(void) {
    TEST("auth_ok_kyber: mpk/mpk_sig present -> decode roundtrip");

    uint8_t token[NODUS_SESSION_TOKEN_LEN];
    memset(token, 0x33, sizeof(token));
    uint8_t kyber_pk[NODUS_KYBER_PK_BYTES];
    memset(kyber_pk, 0x44, sizeof(kyber_pk));
    nodus_sig_t kpk_sig;
    memset(&kpk_sig, 0x55, sizeof(kpk_sig));
    uint8_t mlkem_pk[NODUS_MLKEM_PK_BYTES];
    memset(mlkem_pk, 0x66, sizeof(mlkem_pk));
    nodus_sig_t mpk_sig;
    memset(&mpk_sig, 0x77, sizeof(mpk_sig));

    size_t len = 0;
    int rc = nodus_t2_auth_ok_kyber(9, token, kyber_pk, &test_id.pk, &kpk_sig,
                                     mlkem_pk, &mpk_sig,
                                     msgbuf, sizeof(msgbuf), &len);
    if (rc != 0) { FAIL("encode"); return; }

    nodus_tier2_msg_t msg;
    rc = nodus_t2_decode(msgbuf, len, &msg);
    if (rc == 0 &&
        msg.has_kyber_pk && memcmp(msg.kyber_pk, kyber_pk, NODUS_KYBER_PK_BYTES) == 0 &&
        msg.has_kpk_sig && memcmp(msg.kpk_sig.bytes, kpk_sig.bytes, NODUS_SIG_BYTES) == 0 &&
        msg.has_mlkem_pk && memcmp(msg.mlkem_pk, mlkem_pk, NODUS_MLKEM_PK_BYTES) == 0 &&
        msg.has_mpk_sig && memcmp(msg.mpk_sig.bytes, mpk_sig.bytes, NODUS_SIG_BYTES) == 0) {
        PASS();
    } else {
        FAIL("decode mismatch");
    }
    nodus_t2_msg_free(&msg);
}

static void test_key_init_legacy_byte_identical(void) {
    TEST("key_init: alg=0 -> byte-identical to pre-Faz-1 2-key map");

    uint8_t ct[NODUS_KYBER_CT_BYTES];
    memset(ct, 0x88, sizeof(ct));
    uint8_t nc[NODUS_NONCE_LEN];
    memset(nc, 0x99, sizeof(nc));

    size_t len = 0;
    int rc = nodus_t2_key_init(11, ct, nc, 0, msgbuf, sizeof(msgbuf), &len);
    if (rc != 0) { FAIL("encode"); return; }

    static uint8_t refbuf[8192];
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, refbuf, sizeof(refbuf));
    cbor_encode_map(&enc, 4);
    cbor_encode_cstr(&enc, "t");  cbor_encode_uint(&enc, 11);
    cbor_encode_cstr(&enc, "y");  cbor_encode_cstr(&enc, "q");
    cbor_encode_cstr(&enc, "q");  cbor_encode_cstr(&enc, "key_init");
    cbor_encode_cstr(&enc, "a");
    cbor_encode_map(&enc, 2);
    cbor_encode_cstr(&enc, "ct");
    cbor_encode_bstr(&enc, ct, NODUS_KYBER_CT_BYTES);
    cbor_encode_cstr(&enc, "nc");
    cbor_encode_bstr(&enc, nc, NODUS_NONCE_LEN);
    size_t reflen = cbor_encoder_len(&enc);

    if (reflen == len && memcmp(refbuf, msgbuf, len) == 0) {
        PASS();
    } else {
        FAIL("legacy key_init encoding changed shape/bytes");
    }
}

static void test_key_init_mlkem_roundtrip(void) {
    TEST("key_init: alg=1 -> key_alg decodes as 1");

    uint8_t ct[NODUS_MLKEM_CT_BYTES];
    memset(ct, 0xAA, sizeof(ct));
    uint8_t nc[NODUS_NONCE_LEN];
    memset(nc, 0xBB, sizeof(nc));

    size_t len = 0;
    int rc = nodus_t2_key_init(12, ct, nc, 1, msgbuf, sizeof(msgbuf), &len);
    if (rc != 0) { FAIL("encode"); return; }

    nodus_tier2_msg_t msg;
    rc = nodus_t2_decode(msgbuf, len, &msg);
    if (rc == 0 && msg.has_kyber_ct && msg.key_alg == 1 &&
        memcmp(msg.kyber_ct, ct, NODUS_MLKEM_CT_BYTES) == 0 &&
        msg.has_key_nonce && memcmp(msg.key_nonce, nc, NODUS_NONCE_LEN) == 0) {
        PASS();
    } else {
        FAIL("decode mismatch");
    }
    nodus_t2_msg_free(&msg);
}

/* D6 (N1 delta 1): the decoder must not truncate an out-of-range "alg"
 * value into an accidental 1 — (uint8_t)257 == 1, which the FIRST version
 * of this handler would have accepted as ML-KEM. Hand-built via the raw
 * CBOR encoder because nodus_t2_key_init()'s public API takes alg as a
 * uint8_t and only ever emits the literal value 1, so it cannot produce
 * these wire bytes itself. */
static void test_key_init_alg_out_of_range_decodes_as_zero(void) {
    TEST("key_init: alg=257 and alg=2 both decode as key_alg=0");

    uint8_t ct[NODUS_KYBER_CT_BYTES];
    memset(ct, 0xBC, sizeof(ct));
    uint8_t nc[NODUS_NONCE_LEN];
    memset(nc, 0xCD, sizeof(nc));

    uint64_t bad_values[] = { 257, 2 };
    bool all_ok = true;
    for (size_t i = 0; i < sizeof(bad_values) / sizeof(bad_values[0]); i++) {
        cbor_encoder_t enc;
        cbor_encoder_init(&enc, msgbuf, sizeof(msgbuf));
        cbor_encode_map(&enc, 4);
        cbor_encode_cstr(&enc, "t");  cbor_encode_uint(&enc, 90);
        cbor_encode_cstr(&enc, "y");  cbor_encode_cstr(&enc, "q");
        cbor_encode_cstr(&enc, "q");  cbor_encode_cstr(&enc, "key_init");
        cbor_encode_cstr(&enc, "a");
        cbor_encode_map(&enc, 3);
        cbor_encode_cstr(&enc, "ct"); cbor_encode_bstr(&enc, ct, NODUS_KYBER_CT_BYTES);
        cbor_encode_cstr(&enc, "nc"); cbor_encode_bstr(&enc, nc, NODUS_NONCE_LEN);
        cbor_encode_cstr(&enc, "alg"); cbor_encode_uint(&enc, bad_values[i]);
        size_t len = cbor_encoder_len(&enc);

        nodus_tier2_msg_t msg;
        int rc = nodus_t2_decode(msgbuf, len, &msg);
        if (rc != 0 || msg.key_alg != 0)
            all_ok = false;
        nodus_t2_msg_free(&msg);
    }

    if (all_ok) PASS(); else FAIL("out-of-range alg value not clamped to 0");
}

static void test_circ_open_e2e_legacy_default_alg(void) {
    TEST("circ_open_e2e: alg=0 -> e2e_alg decodes as 0 (default)");

    nodus_key_t peer_fp;
    memset(peer_fp.bytes, 0xCC, NODUS_KEY_BYTES);
    uint8_t token[NODUS_SESSION_TOKEN_LEN];
    memset(token, 0xDD, sizeof(token));
    uint8_t ect[NODUS_KYBER_CT_BYTES];
    memset(ect, 0xEE, sizeof(ect));

    size_t len = 0;
    int rc = nodus_t2_circ_open_e2e(13, token, 7, &peer_fp, ect, 0,
                                     msgbuf, sizeof(msgbuf), &len);
    if (rc != 0) { FAIL("encode"); return; }

    nodus_tier2_msg_t msg;
    rc = nodus_t2_decode(msgbuf, len, &msg);
    if (rc == 0 && msg.has_e2e_ct && msg.e2e_alg == 0 &&
        memcmp(msg.e2e_ct, ect, NODUS_KYBER_CT_BYTES) == 0 &&
        msg.circ_cid == 7 && nodus_key_cmp(&msg.circ_peer_fp, &peer_fp) == 0) {
        PASS();
    } else {
        FAIL("decode mismatch");
    }
    nodus_t2_msg_free(&msg);
}

static void test_circ_open_e2e_mlkem_roundtrip(void) {
    TEST("circ_open_e2e: alg=1 -> e2e_alg decodes as 1");

    nodus_key_t peer_fp;
    memset(peer_fp.bytes, 0x11, NODUS_KEY_BYTES);
    uint8_t token[NODUS_SESSION_TOKEN_LEN];
    memset(token, 0x22, sizeof(token));
    uint8_t ect[NODUS_MLKEM_CT_BYTES];
    memset(ect, 0x33, sizeof(ect));

    size_t len = 0;
    int rc = nodus_t2_circ_open_e2e(14, token, 8, &peer_fp, ect, 1,
                                     msgbuf, sizeof(msgbuf), &len);
    if (rc != 0) { FAIL("encode"); return; }

    nodus_tier2_msg_t msg;
    rc = nodus_t2_decode(msgbuf, len, &msg);
    if (rc == 0 && msg.has_e2e_ct && msg.e2e_alg == 1 &&
        memcmp(msg.e2e_ct, ect, NODUS_MLKEM_CT_BYTES) == 0) {
        PASS();
    } else {
        FAIL("decode mismatch");
    }
    nodus_t2_msg_free(&msg);
}

static void test_ri_open_e2e_mlkem_roundtrip(void) {
    TEST("ri_open_e2e: alg=1 -> e2e_alg decodes as 1");

    nodus_key_t src_fp, dst_fp;
    memset(src_fp.bytes, 0x44, NODUS_KEY_BYTES);
    memset(dst_fp.bytes, 0x55, NODUS_KEY_BYTES);
    uint8_t ect[NODUS_MLKEM_CT_BYTES];
    memset(ect, 0x66, sizeof(ect));

    size_t len = 0;
    int rc = nodus_t2_ri_open_e2e(15, 9, &src_fp, &dst_fp, ect, 1,
                                   msgbuf, sizeof(msgbuf), &len);
    if (rc != 0) { FAIL("encode"); return; }

    nodus_tier2_msg_t msg;
    rc = nodus_t2_decode(msgbuf, len, &msg);
    if (rc == 0 && msg.has_e2e_ct && msg.e2e_alg == 1 &&
        memcmp(msg.e2e_ct, ect, NODUS_MLKEM_CT_BYTES) == 0 &&
        msg.ri_ups_cid == 9 &&
        nodus_key_cmp(&msg.ri_src_fp, &src_fp) == 0 &&
        nodus_key_cmp(&msg.ri_dst_fp, &dst_fp) == 0) {
        PASS();
    } else {
        FAIL("decode mismatch");
    }
    nodus_t2_msg_free(&msg);
}

static void test_circ_inbound_e2e_mlkem_roundtrip(void) {
    TEST("circ_inbound_e2e: alg=1 -> e2e_alg decodes as 1");

    nodus_key_t peer_fp;
    memset(peer_fp.bytes, 0x77, NODUS_KEY_BYTES);
    uint8_t ect[NODUS_MLKEM_CT_BYTES];
    memset(ect, 0x88, sizeof(ect));

    size_t len = 0;
    int rc = nodus_t2_circ_inbound_e2e(16, 10, &peer_fp, ect, 1,
                                        msgbuf, sizeof(msgbuf), &len);
    if (rc != 0) { FAIL("encode"); return; }

    nodus_tier2_msg_t msg;
    rc = nodus_t2_decode(msgbuf, len, &msg);
    if (rc == 0 && msg.has_e2e_ct && msg.e2e_alg == 1 &&
        memcmp(msg.e2e_ct, ect, NODUS_MLKEM_CT_BYTES) == 0 &&
        msg.circ_cid == 10 && nodus_key_cmp(&msg.circ_peer_fp, &peer_fp) == 0) {
        PASS();
    } else {
        FAIL("decode mismatch");
    }
    nodus_t2_msg_free(&msg);
}

static void test_error_roundtrip(void) {
    TEST("error encode/decode");
    size_t len = 0;
    nodus_t2_error(40, NODUS_ERR_NOT_FOUND, "key not found",
                    msgbuf, sizeof(msgbuf), &len);

    nodus_tier2_msg_t msg;
    nodus_t2_decode(msgbuf, len, &msg);
    if (msg.txn_id == 40 && msg.type == 'e' &&
        msg.error_code == NODUS_ERR_NOT_FOUND &&
        strcmp(msg.error_msg, "key not found") == 0) {
        PASS();
    } else {
        FAIL("decode mismatch");
    }
    nodus_t2_msg_free(&msg);
}

static void test_pong_roundtrip(void) {
    TEST("pong encode/decode");
    size_t len = 0;
    nodus_t2_pong(60, msgbuf, sizeof(msgbuf), &len);

    nodus_tier2_msg_t msg;
    nodus_t2_decode(msgbuf, len, &msg);
    if (msg.txn_id == 60 && msg.type == 'r' &&
        strcmp(msg.method, "pong") == 0) {
        PASS();
    } else {
        FAIL("decode mismatch");
    }
    nodus_t2_msg_free(&msg);
}

int main(void) {
    printf("=== Nodus Tier 2 Protocol Tests ===\n");
    init_test_identity();

    test_hello_roundtrip();
    test_challenge_roundtrip();
    test_auth_roundtrip();
    test_auth_ok_roundtrip();
    test_auth_ok_kyber_legacy_byte_identical();
    test_auth_ok_kyber_mlkem_roundtrip();
    test_key_init_legacy_byte_identical();
    test_key_init_mlkem_roundtrip();
    test_key_init_alg_out_of_range_decodes_as_zero();
    test_circ_open_e2e_legacy_default_alg();
    test_circ_open_e2e_mlkem_roundtrip();
    test_ri_open_e2e_mlkem_roundtrip();
    test_circ_inbound_e2e_mlkem_roundtrip();
    test_error_roundtrip();
    test_pong_roundtrip();

    printf("\n=== Results: %d passed, %d failed ===\n", passed, failed);
    nodus_identity_clear(&test_id);
    return failed > 0 ? 1 : 0;
}
