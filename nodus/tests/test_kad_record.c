/**
 * Nodus — DHT record core (src/kad/kad_record.c). Test T1 of
 * docs/plans/approved/2026-12-22-new-dht-kademlia.md.
 *
 * ── WHAT IT PROVES ──────────────────────────────────────────────────────
 *  1. Record key (C1), signed bytes (C2), record bytes R and digest (C4)
 *     equal vectors written below, for OWNED, OPEN, an empty body and a body
 *     of exactly 4 MiB; every Connect label of 7.3, and the key made from it,
 *     equals its vector.
 *  2. The signature (C3) is ML-DSA-87 over M with "nodus.dht.record.v1" and
 *     nothing else: a record signed by the module verifies with
 *     qgp_dsa87_verify_ctx called here on bytes this test puts together
 *     itself, and the reverse. An empty context, other contexts and today's
 *     untagged value layout are refused, each after a control that the same
 *     signature is good in its own form.
 *  3. Changing any single field makes a record not authentic, with the reason
 *     named; also when key and writer are recomputed after the change.
 *  4. The CBOR map of 7.5: its exact bytes; numbers over the full 64-bit
 *     range; a missing, repeated or unknown field, a wrong type, every length
 *     one off, numbers outside the table (also ones equal to an allowed value
 *     modulo 2^8 and 2^32), every truncation, and lengths far beyond the
 *     input do not decode.
 *  5. The lifetime rule (L8) at its borders for every kind and every name
 *     outcome; the chain name is asked only for an authentic, live OWNED
 *     record that has no end or ends beyond 30 days.
 *  6. The reader's check tells not authentic, not asked for and expired
 *     apart, in that precedence.
 *  7. The selection rule against an oracle over all pairs of 160 versions in
 *     both directions, its transitivity over all triples, and the same winner
 *     from every starting order tried.
 *  8. XOR distance and shared prefix length against hand-made cases.
 *  9. The code values of 7.5.
 * 10. A body of exactly 4 MiB is signed, encoded, decoded and verified. When
 *     memory runs out, or an argument is missing, the result is a fault and
 *     never "not authentic", and what was to be filled in is left zero.
 *
 * ── HOW THE VECTORS WERE MADE ───────────────────────────────────────────
 * With python3 hashlib.sha3_512 on inputs put together by hand from the
 * tables of section 7, never with the code under test:
 *   pk[i]  = (7 i + 3) mod 256, 2592 bytes;  sig[i] = (11 i + 5) mod 256,
 *   4627 bytes (patterns: hashing does not care whether they verify)
 *   fp     = H(pk)
 *   key    = H(01 || fp || label) or H(02 || label)
 *   M      = 01 || kind || key || label || fp || seq.to_bytes(8,'big') ||
 *            end.to_bytes(8,'big') || len(body).to_bytes(4,'big') || body
 *   R      = M || pk || sig
 *   A: OWNED, label H("profile"), seq 0x8000000000000001,
 *      end 0xfedcba9876543210, body "hello"
 *   B: OPEN, label 00 01 .. 3f, seq 7, end 0, empty body
 *   C: OWNED, label H("profile"), seq 1, end 0,
 *      body[i] = (31 i + (i >> 8)) mod 256, 4194304 bytes
 *   labels: the inputs are the literals of label_vectors() below.
 *
 * ── BUILD FLAGS / ENVIRONMENT ───────────────────────────────────────────
 * Linked with -Wl,--wrap=malloc (CMakeLists.txt). No clock, network or file is used.
 *
 * ── LEAVES BEHIND ───────────────────────────────────────────────────────
 * Nothing.
 *
 * ── HOW IT CAN PASS FALSELY ─────────────────────────────────────────────
 *  - If the table of section 7 was misread, vectors and code can share the
 *    misreading: both were written by one author. An independent reader has
 *    to compare the literals with 7.1 and 7.3.
 *  - The label cases prove the bytes of the table, not that Connect builds
 *    them: Connect's builders are not linked here.
 *  - Signing is randomised, so signature bytes differ per run; only accept
 *    and refuse are asserted.
 *  - KAD_FAULT is provoked by a failed allocation in the statically linked
 *    code only (the linker's --wrap=malloc); a failed hash is not provoked.
 */

#include "kad/kad_record.h"

#include "crypto/hash/qgp_sha3.h"
#include "crypto/sign/qgp_dilithium.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int checks = 0;
static int failed = 0;

#define CHECK(cond) do {                                              \
    checks++;                                                         \
    if (!(cond)) {                                                    \
        failed++;                                                     \
        printf("  FAIL %s:%d: %s\n", __func__, __LINE__, #cond);      \
    }                                                                 \
} while (0)

#define NOW 1800000000ull
#define DAY 86400ull

_Static_assert(KAD_SIGNED_FIXED_BYTES == 1 + 1 + 64 + 64 + 64 + 8 + 8 + 4,
               "M without body");
_Static_assert(KAD_RECORD_FIXED_BYTES == 214 + 2592 + 4627, "R without body");
_Static_assert(KAD_BODY_MAX == 4 * 1024 * 1024, "L5");
_Static_assert(KAD_LIFE_MAX_SEC == 30 * 86400, "L8");

/* ── allocation failure on demand (-Wl,--wrap=malloc) ────────────────── */

static bool fail_malloc = false;
void *__real_malloc(size_t n);
void *__wrap_malloc(size_t n);
void *__wrap_malloc(size_t n) {
    return fail_malloc ? NULL : __real_malloc(n);
}

/* ── helpers ─────────────────────────────────────────────────────────── */

static void *xmalloc(size_t n) {
    void *p = malloc(n ? n : 1);
    if (!p) {
        fprintf(stderr, "FATAL: out of memory\n");
        exit(1);
    }
    return p;
}

static bool hex_eq(const uint8_t *b, size_t n, const char *hex) {
    static const char d[] = "0123456789abcdef";
    if (strlen(hex) != 2 * n) return false;
    for (size_t i = 0; i < n; i++)
        if (hex[2 * i] != d[b[i] >> 4] || hex[2 * i + 1] != d[b[i] & 15])
            return false;
    return true;
}

static bool sha_eq(const uint8_t *b, size_t n, const char *hex) {
    uint8_t h[64];
    return qgp_sha3_512(b, n, h) == 0 && hex_eq(h, 64, hex);
}

static uint8_t *put(uint8_t *p, const void *src, size_t n) {
    if (n) memcpy(p, src, n);
    return p + n;
}

static uint8_t *put_be(uint8_t *p, uint64_t v, int n) {
    for (int i = n - 1; i >= 0; i--) *p++ = (uint8_t)(v >> (8 * i));
    return p;
}

/* M put together here, independent of the module. */
static size_t hand_m(const kad_record_t *r, uint8_t *out) {
    uint8_t *p = out;
    *p++ = r->version;
    *p++ = r->kind;
    p = put(p, r->key.bytes, 64);
    p = put(p, r->label, 64);
    p = put(p, r->writer.bytes, 64);
    p = put_be(p, r->seq, 8);
    p = put_be(p, r->end, 8);
    p = put_be(p, r->body_len, 4);
    p = put(p, r->body, r->body_len);
    return (size_t)(p - out);
}

static size_t hand_r(const kad_record_t *r, uint8_t *out) {
    uint8_t *p = out + hand_m(r, out);
    p = put(p, r->pk.bytes, 2592);
    p = put(p, r->sig.bytes, 4627);
    return (size_t)(p - out);
}

/* Two identities from fixed seeds. */
static nodus_pubkey_t pk1, pk2;
static nodus_seckey_t sk1, sk2;

static void make_ids(void) {
    uint8_t seed[32];
    memset(seed, 0x42, sizeof(seed));
    int rc = qgp_dsa87_keypair_derand(pk1.bytes, sk1.bytes, seed);
    memset(seed, 0x43, sizeof(seed));
    rc |= qgp_dsa87_keypair_derand(pk2.bytes, sk2.bytes, seed);
    if (rc != 0) {
        fprintf(stderr, "FATAL: key generation failed\n");
        exit(1);
    }
}

static const uint8_t BODY[] = "a record body";
#define BODY_LEN (sizeof(BODY) - 1)

/* A signed record of identity 1. */
static void make_rec(kad_record_t *r, uint8_t kind, uint64_t seq, uint64_t end) {
    memset(r, 0, sizeof(*r));
    r->kind = kind;
    memset(r->label, 0x5a, sizeof(r->label));
    r->pk = pk1;
    r->seq = seq;
    r->end = end;
    r->body = BODY;
    r->body_len = BODY_LEN;
    if (kad_record_sign(r, &sk1) != 0) {
        fprintf(stderr, "FATAL: signing failed\n");
        exit(1);
    }
}

/* writer and key recomputed after a field was changed */
static void rederive(kad_record_t *r) {
    CHECK(kad_writer_fp(&r->pk, &r->writer) == 0);
    CHECK(kad_key_derive(r->kind, &r->writer, r->label, &r->key) == 0);
}

static bool refused_as(const kad_record_t *r, uint8_t want) {
    uint8_t reason = 0xEE;
    return kad_record_authentic(r, &reason) == KAD_REFUSED && reason == want;
}

static bool is_authentic(const kad_record_t *r) {
    uint8_t reason = 0xEE;
    return kad_record_authentic(r, &reason) == KAD_OK &&
           reason == KAD_REASON_NONE;
}

/* ── 1. vectors ──────────────────────────────────────────────────────── */

#define HEX_FP \
    "a6185f9f14dad45980b0e244d238c1b5df33c4374e42b098c49aec6fc1c5361a" \
    "1aa70fe573710570fca3e761439718ff3ef600647c8e3eb73fe7f362c98a09d8"
#define HEX_PROFILE_LABEL \
    "3de28bdf0b819db3f38a69148f7a4a9167a93896d43d62460ab3cd3ed850a633" \
    "3464d030da759f005f4c6fa239dc58338a0fb0510fc656e6d605e58a72f24030"
#define HEX_PROFILE_KEY \
    "cfe843499e95e28682c328cdb3aa595724e50e6a608c475b6678da1439a302b8" \
    "1f9ee297bba047df020adfdc683f31fce56acdc02425450c8494024791cdf7d5"

static void pattern_rec(kad_record_t *r) {
    memset(r, 0, sizeof(*r));
    r->version = 1;
    for (int i = 0; i < 2592; i++) r->pk.bytes[i] = (uint8_t)(i * 7 + 3);
    for (int i = 0; i < 4627; i++) r->sig.bytes[i] = (uint8_t)(i * 11 + 5);
}

static void check_bytes(const kad_record_t *r, const char *hex_m,
                        const char *hex_sha_m, const char *hex_sha_r) {
    size_t m_len = 214 + r->body_len;
    size_t r_len = m_len + 2592 + 4627;
    uint8_t *buf = xmalloc(r_len);
    size_t n = 0;

    CHECK(kad_record_signed_bytes(r, buf, m_len, &n) == 0);
    CHECK(n == m_len);
    if (hex_m) CHECK(hex_eq(buf, n, hex_m));
    CHECK(sha_eq(buf, n, hex_sha_m));
    n = 777;
    CHECK(kad_record_signed_bytes(r, buf, m_len - 1, &n) == -1 && n == 777);

    CHECK(kad_record_bytes(r, buf, r_len, &n) == 0);
    CHECK(n == r_len);
    CHECK(sha_eq(buf, n, hex_sha_r));
    n = 777;
    CHECK(kad_record_bytes(r, buf, r_len - 1, &n) == -1 && n == 777);

    nodus_key_t dg;
    CHECK(kad_record_digest(r, &dg) == 0);
    CHECK(hex_eq(dg.bytes, 64, hex_sha_r));
    free(buf);
}

static void test_vectors(void) {
    kad_record_t *r = xmalloc(sizeof(*r));

    /* A: OWNED */
    pattern_rec(r);
    r->kind = KAD_KIND_OWNED;
    CHECK(qgp_sha3_512((const uint8_t *)"profile", 7, r->label) == 0);
    r->seq = 0x8000000000000001ull;
    r->end = 0xfedcba9876543210ull;
    r->body = (const uint8_t *)"hello";
    r->body_len = 5;
    rederive(r);
    CHECK(hex_eq(r->writer.bytes, 64, HEX_FP));
    CHECK(hex_eq(r->key.bytes, 64, HEX_PROFILE_KEY));
    check_bytes(r,
        "0101cfe843499e95e28682c328cdb3aa595724e50e6a608c475b6678da1439a3"
        "02b81f9ee297bba047df020adfdc683f31fce56acdc02425450c8494024791cd"
        "f7d53de28bdf0b819db3f38a69148f7a4a9167a93896d43d62460ab3cd3ed850"
        "a6333464d030da759f005f4c6fa239dc58338a0fb0510fc656e6d605e58a72f2"
        "4030a6185f9f14dad45980b0e244d238c1b5df33c4374e42b098c49aec6fc1c5"
        "361a1aa70fe573710570fca3e761439718ff3ef600647c8e3eb73fe7f362c98a"
        "09d88000000000000001fedcba98765432100000000568656c6c6f",
        "322bc6185eb884492c8049b110b7704d13ece959f44ea27580946fa06525d77a"
        "61282b3a735443dfd3c4859c8c993d7dae06f0ec85a3f0a3fa8b80d1a7cf5ea3",
        "257ddf3e1097c14ccb79388fcba0562d49815b8326844e8618053570c93b7b7b"
        "aa8121952566425f2570c8577d540ae0e99cfd3f426f3d59cb44dfd5a854fae6");

    /* B: OPEN, empty body */
    r->kind = KAD_KIND_OPEN;
    for (int i = 0; i < 64; i++) r->label[i] = (uint8_t)i;
    r->seq = 7;
    r->end = 0;
    r->body = NULL;
    r->body_len = 0;
    rederive(r);
    check_bytes(r,
        "0102ccb5fb2c53bb6087377b7aeee78c19798d3bef315626af62b130b3e12603"
        "77c56769de1218be113f40a8e92c16354568fe99ccca56cb871a4aea572b74d1"
        "588d000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d"
        "1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d"
        "3e3fa6185f9f14dad45980b0e244d238c1b5df33c4374e42b098c49aec6fc1c5"
        "361a1aa70fe573710570fca3e761439718ff3ef600647c8e3eb73fe7f362c98a"
        "09d80000000000000007000000000000000000000000",
        "81ad66adb086cf72cfd3d6d848397a1b81f238efe115a6039248b624292cac40"
        "c6163bd0f368475421bc952d646eb5316d6f89566ccad664b3f118eb28efc9b4",
        "3bb96d23563183887201f0701d09301afdc267abfa44b7c35fb6905c45321429"
        "9f53b9fd3b5779181bc50d6e32d6f1bdeb12fc6fe583b725beff83852cd15d1a");

    /* C: the largest body */
    uint8_t *big = xmalloc((size_t)KAD_BODY_MAX + 1);
    for (size_t i = 0; i <= KAD_BODY_MAX; i++)
        big[i] = (uint8_t)(i * 31 + (i >> 8));
    r->kind = KAD_KIND_OWNED;
    CHECK(qgp_sha3_512((const uint8_t *)"profile", 7, r->label) == 0);
    r->seq = 1;
    r->end = 0;
    r->body = big;
    r->body_len = KAD_BODY_MAX;
    rederive(r);
    check_bytes(r, NULL,
        "8aeffeb800e8c3009e9f5562c119d3c0453573e3741f587d11492ab29962d639"
        "4717fab9d10669a7c6c06906dce76982654e3290e0c62e591d6f7c60146a6b0f",
        "eb1e7595cf05def43790ab1261ab3743db8d0f86cf97219fd95eb174a0c7a54a"
        "a7bbc081c131736b1503abd364c600213d733f17feef035f0db3792953fd04b7");

    /* one byte more has no bytes at all, however large the buffer */
    r->body_len = (size_t)KAD_BODY_MAX + 1;
    size_t cap = (size_t)KAD_BODY_MAX + 1 + KAD_RECORD_FIXED_BYTES;
    uint8_t *buf = xmalloc(cap);
    size_t n = 777;
    nodus_key_t dg;
    CHECK(kad_record_signed_bytes(r, buf, cap, &n) == -1 && n == 777);
    CHECK(kad_record_bytes(r, buf, cap, &n) == -1 && n == 777);
    CHECK(kad_record_digest(r, &dg) == -1);
    /* a length without a body */
    r->body = NULL;
    r->body_len = 1;
    CHECK(kad_record_signed_bytes(r, buf, cap, &n) == -1 && n == 777);
    CHECK(kad_record_digest(r, &dg) == -1);
    free(buf);
    free(big);

    /* only the two kinds have a key; OPEN takes no owner, OWNED needs one */
    nodus_key_t k, fp;
    memset(&fp, 1, sizeof(fp));
    CHECK(kad_key_derive(0, &fp, r->label, &k) == -1);
    CHECK(kad_key_derive(3, &fp, r->label, &k) == -1);
    CHECK(kad_key_derive(255, &fp, r->label, &k) == -1);
    CHECK(kad_key_derive(KAD_KIND_OWNED, NULL, r->label, &k) == -1);
    CHECK(kad_key_derive(KAD_KIND_OPEN, NULL, r->label, &k) == 0);
    free(r);
}

/* Fingerprints and salt of the label cases, as Connect writes them. */
#define FP_S \
    "1112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f30" \
    "3132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f50"
#define FP_G \
    "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecf" \
    "d0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeef"
#define SALT \
    "e0dfdedddcdbdad9d8d7d6d5d4d3d2d1d0cfcecdcccbcac9c8c7c6c5c4c3c2c1"

static void label_case(const char *name, uint8_t kind, const void *in,
                       size_t in_len, const char *hex_label,
                       const char *hex_key) {
    uint8_t label[64];
    nodus_pubkey_t pk;
    nodus_key_t fp, key;
    int before = failed;

    for (int i = 0; i < 2592; i++) pk.bytes[i] = (uint8_t)(i * 7 + 3);
    CHECK(kad_writer_fp(&pk, &fp) == 0);
    CHECK(qgp_sha3_512(in, in_len, label) == 0);
    CHECK(hex_eq(label, 64, hex_label));
    CHECK(kad_key_derive(kind, &fp, label, &key) == 0);
    CHECK(hex_eq(key.bytes, 64, hex_key));
    if (failed != before) printf("    in label case \"%s\"\n", name);
}

static void group_case(const char *name, uint8_t kind, uint8_t purpose,
                       uint64_t x, const char *hex_label, const char *hex_key) {
    /* tag padded to 16 || purpose || group id || secret || x big-endian */
    uint8_t in[89];
    uint8_t *p = in;
    p = put(p, "NDS.GADDR.v1\0\0\0\0", 16);
    *p++ = purpose;
    for (int i = 0; i < 32; i++) *p++ = (uint8_t)(0x40 + i);
    for (int i = 0; i < 32; i++) *p++ = (uint8_t)(0x90 + i);
    p = put_be(p, x, 8);
    CHECK((size_t)(p - in) == sizeof(in));
    label_case(name, kind, in, sizeof(in), hex_label, hex_key);
}

#define STR_CASE(name, kind, s, l, k) \
    label_case(name, kind, s, sizeof(s) - 1, l, k)

static void label_vectors(void) {
    STR_CASE("profile", KAD_KIND_OWNED, "profile",
             HEX_PROFILE_LABEL, HEX_PROFILE_KEY);
    STR_CASE("contact list", KAD_KIND_OWNED, "contactlist",
        "fcf8992ea255f301bfe804db8a89e7e7d8cc0f49b2991e28471b8183e12e2fce"
        "9b8dfffeaad05b09f954d3d2d29f0f24d9f067c469c6a340dda906a699d632db",
        "79607f5fc2d71e3cc48ed9d449c44e55d3436e478726d42f67e9f49ba2dce159"
        "92c6365534639d32c0a2530ba7eebd30e0aff89a3326c819f73b72c9fe956a7a");
    STR_CASE("contact request box", KAD_KIND_OPEN, FP_S ":requests",
        "cd5300ff2c56d996bed340be19597b1cf3fbf4cdff2cf637378146970a19a696"
        "8abd74515624b183e0004980f1fcafc13ce3e29c3b70951e03fdabb4e2507cdc",
        "988b98381108c204d7c50d69c5684eab508a699e6be5a67812040fc668f22f4b"
        "5826bb396b8c1701b60c62612c30d7cff7092ac352fbabb966953b6bb95d0495");
    /* the two fingerprints ordered as strings: FP_S < FP_G */
    CHECK(strcmp(FP_S, FP_G) < 0);
    STR_CASE("salt agreement", KAD_KIND_OPEN,
             FP_S ":" FP_G ":salt_agreement",
        "6c156535a56824010be1ff1b6663d898ae58768b97a8c0258dbd8a689f227c7a"
        "444614c79d0a44f44906e22cd8166f1baab7771af099f5d0b9c994e836d74a15",
        "c4619ce5089dea4cff6f66b943ab7cc31e37d4bde423b125ec97f40992234213"
        "0b0dccc9e90f80548b96a9319cc220d34133a2340767d4c05cf1702a5d701f0a");
    STR_CASE("direct-message outbox", KAD_KIND_OWNED,
             "outbox:" FP_G ":20809:" SALT,
        "f0ce81aef33bedbc75b4714ba1ed3b968ef9903d4db6c0124e1875591af2f3a3"
        "c9ad84fbc22fd81e0df02ac25b4c6293a54a6ac0c7dbf3d8ac0187baa9cd9ac0",
        "d98ba99aa0045744b186db2d76d58144417253424f5625d45e3fd8c25cf4ac43"
        "450763c5bdf3377b924329469fad6778e6b1daef19eca99117dc94cfce60f694");
    STR_CASE("acknowledgement", KAD_KIND_OWNED, "ack:" FP_G ":" SALT,
        "a7a5a5956bb5c8194cc56bcbc70597dc76ddbd3eb3eeef49995cc71f3a7c3196"
        "e71898369893c6029246dc59b304069015a2a39dd117c13ee7d247b80bfcbdfb",
        "645c780298cb98c09b6d08d23bd7e223a6a297502b96b687c81ab8ab1bbd7dea"
        "68a415ac9acdeef59a3f8778d7c73a32f9c2dd3505bde5e40ef0cdfda031a9af");
    group_case("group head", KAD_KIND_OWNED, 1, 0,
        "a68d7a492f081fff33074117ea5452ec8b7647808e6d0541cf8dfdc1924834ed"
        "4b3840d53dc8acdad8307db2351b5c97d285c340751e4075422d0143474bd720",
        "e861f63327947cda2fe8e3ed3fb035e14000ff4833cb8215186079dd190ee789"
        "99887f2e90828822b6515ffffde776df63b77aae75e170187c775b4ed1e432f1");
    group_case("group key packet", KAD_KIND_OWNED, 2, 3,
        "0763680ba98c7a9650d8f3c72e4dddc76c1485211d3181345aff9c46e35b7842"
        "8175f7fd358c945020d324f5c6df18cd57190617d5e430e01feb6761fa24df31",
        "1d6c21993260b8ee1d363de7445a5f25a6a2e2367e66c9259b829bb202d236f3"
        "250e9af4043335249a553a86c362d9f14f1746c74ae0188ce81b79d66230223b");
    group_case("group record", KAD_KIND_OWNED, 3, 3,
        "3492e0ecd07219ee53b58bfcbbfeece85aef96afe3535eb0f7c6feacbec72eca"
        "8f6945cd1f937b9cf7d360666d42fd6e9818b5085126b09fce8f685aa67344eb",
        "bf0547439b13c7c94b76534f661cc7cda20c6eee4162a7f65c6665303e1a6049"
        "e631f2b5332378438f27dcf9e796d5e053f0552167a46bb1a35681c1e606818d");
    group_case("group bucket of a day", KAD_KIND_OPEN, 4, 20809,
        "f555ce0eaeb02d2b120415dfc29e7ecae0e0817c39fc79077f7ee9aec3c868b8"
        "b4212bb02a849af3b42bea83c97f7c27330aaf90e7f24d053ae95f30464ea29e",
        "955ed8ab8d3d0b0b47daa7c9097064470c1b055c67f6bd98ef6cb05488537ff5"
        "c14ccb356c29c29c5e6327e2093a751fd75f7f849c3189fcfe5cde9bd3d60755");
}

/* ── 2. the signature ────────────────────────────────────────────────── */

static void sign_other(const char *ctx, size_t ctx_len) {
    kad_record_t r;
    uint8_t m[300];
    size_t siglen = 0;

    make_rec(&r, KAD_KIND_OWNED, 5, NOW + DAY);
    size_t n = hand_m(&r, m);
    CHECK(qgp_dsa87_sign_ctx(r.sig.bytes, &siglen, m, n,
                             (const uint8_t *)ctx, ctx_len, sk1.bytes) == 0);
    /* control: a good signature, in its own form */
    CHECK(qgp_dsa87_verify_ctx(r.sig.bytes, siglen, m, n,
                               (const uint8_t *)ctx, ctx_len, pk1.bytes) == 0);
    CHECK(refused_as(&r, KAD_REASON_INVALID));
}

static void test_signature(void) {
    kad_record_t r;
    uint8_t m[300];
    size_t siglen = 0, n;

    CHECK(sizeof(KAD_SIGN_CTX) - 1 == 19 && KAD_SIGN_CTX_LEN == 19);

    /* signed by the module, verified here on hand-assembled bytes */
    for (uint8_t kind = 1; kind <= 2; kind++) {
        make_rec(&r, kind, 5, NOW + DAY);
        CHECK(r.version == 1);
        n = hand_m(&r, m);
        CHECK(n == 214 + BODY_LEN);
        CHECK(qgp_dsa87_verify_ctx(r.sig.bytes, 4627, m, n,
                                   (const uint8_t *)"nodus.dht.record.v1", 19,
                                   pk1.bytes) == 0);
        CHECK(is_authentic(&r));
        CHECK(kad_record_authentic(&r, NULL) == KAD_OK);
    }

    /* signed here on hand-assembled bytes, verified by the module */
    memset(&r.sig, 0, sizeof(r.sig));
    CHECK(refused_as(&r, KAD_REASON_INVALID));
    CHECK(qgp_dsa87_sign_ctx(r.sig.bytes, &siglen, m, n,
                             (const uint8_t *)"nodus.dht.record.v1", 19,
                             sk1.bytes) == 0);
    CHECK(siglen == 4627);
    CHECK(is_authentic(&r));

    /* empty body, and full-range numbers */
    r.body = NULL;
    r.body_len = 0;
    r.seq = UINT64_MAX;
    r.end = UINT64_MAX;
    CHECK(kad_record_sign(&r, &sk1) == 0);
    CHECK(is_authentic(&r));

    /* the same M without or with another context */
    sign_other(NULL, 0);
    sign_other("nodus.dht.record.v2", 19);
    sign_other("nodus.dht.record.v1", 20);          /* the NUL counted      */
    sign_other("nodus.dht.record.v", 18);
    sign_other("nodus.valbind.v1", 16);

    /* today's untagged value: key || data || type || ttl || value id || seq,
     * little-endian, empty context (src/core/nodus_value.c) */
    make_rec(&r, KAD_KIND_OWNED, 5, NOW + DAY);
    uint8_t *p = put(m, r.key.bytes, 64);
    p = put(p, r.body, r.body_len);
    *p++ = 1;
    p = put(p, "\x80\x3a\x09\x00", 4);
    p = put(p, "\x01\0\0\0\0\0\0\0", 8);
    p = put(p, "\x05\0\0\0\0\0\0\0", 8);
    n = (size_t)(p - m);
    CHECK(qgp_dsa87_sign(r.sig.bytes, &siglen, m, n, sk1.bytes) == 0);
    CHECK(qgp_dsa87_verify(r.sig.bytes, siglen, m, n, pk1.bytes) == 0);
    CHECK(refused_as(&r, KAD_REASON_INVALID));
    /* the context written into the message instead of passed beside it */
    p = put(m, "nodus.dht.record.v1", 19);
    n = 19 + hand_m(&r, p);
    CHECK(qgp_dsa87_sign(r.sig.bytes, &siglen, m, n, sk1.bytes) == 0);
    CHECK(refused_as(&r, KAD_REASON_INVALID));

    /* another identity's secret key */
    make_rec(&r, KAD_KIND_OWNED, 5, NOW + DAY);
    CHECK(kad_record_sign(&r, &sk2) == 0);
    CHECK(refused_as(&r, KAD_REASON_INVALID));

    /* what cannot be signed leaves no signature */
    static const nodus_sig_t zero;
    make_rec(&r, KAD_KIND_OWNED, 5, NOW + DAY);
    r.kind = 3;
    CHECK(kad_record_sign(&r, &sk1) == -1);
    CHECK(memcmp(&r.sig, &zero, sizeof(zero)) == 0);
    make_rec(&r, KAD_KIND_OWNED, 5, NOW + DAY);
    r.body_len = (size_t)KAD_BODY_MAX + 1;
    CHECK(kad_record_sign(&r, &sk1) == -1);
    CHECK(memcmp(&r.sig, &zero, sizeof(zero)) == 0);
}

/* ── 3. every single field ───────────────────────────────────────────── */

static void test_field_changes(void) {
    kad_record_t good, r;
    uint8_t body[BODY_LEN + 1];
    memcpy(body, BODY, sizeof(body));

    make_rec(&good, KAD_KIND_OWNED, 5, NOW + DAY);
    CHECK(is_authentic(&good));

#define CHANGED(stmt, want) do {                    \
        r = good;                                   \
        stmt;                                       \
        CHECK(refused_as(&r, want));                \
    } while (0)

    CHANGED(r.version = 0, KAD_REASON_INVALID);
    CHANGED(r.version = 2, KAD_REASON_INVALID);
    CHANGED(r.kind = 0, KAD_REASON_INVALID);
    CHANGED(r.kind = 3, KAD_REASON_INVALID);
    CHANGED(r.kind = 255, KAD_REASON_INVALID);
    CHANGED(r.kind = KAD_KIND_OPEN, KAD_REASON_KEY_MISMATCH);
    CHANGED(r.key.bytes[0] ^= 0x80, KAD_REASON_KEY_MISMATCH);
    CHANGED(r.key.bytes[63] ^= 1, KAD_REASON_KEY_MISMATCH);
    CHANGED(r.label[0] ^= 1, KAD_REASON_KEY_MISMATCH);
    CHANGED(r.label[63] ^= 1, KAD_REASON_KEY_MISMATCH);
    CHANGED(r.writer.bytes[0] ^= 1, KAD_REASON_INVALID);
    CHANGED(r.writer.bytes[63] ^= 1, KAD_REASON_INVALID);
    CHANGED(r.pk.bytes[0] ^= 1, KAD_REASON_INVALID);
    CHANGED(r.pk.bytes[2591] ^= 1, KAD_REASON_INVALID);
    CHANGED(r.pk = pk2, KAD_REASON_INVALID);
    CHANGED(r.seq++, KAD_REASON_INVALID);
    CHANGED(r.seq ^= 1ull << 63, KAD_REASON_INVALID);
    CHANGED(r.end--, KAD_REASON_INVALID);
    CHANGED(r.end = 0, KAD_REASON_INVALID);
    CHANGED(r.body_len--, KAD_REASON_INVALID);
    CHANGED(r.body_len++, KAD_REASON_INVALID);      /* the literal's NUL    */
    CHANGED(r.body_len = 0, KAD_REASON_INVALID);
    CHANGED(r.sig.bytes[0] ^= 1, KAD_REASON_INVALID);
    CHANGED(r.sig.bytes[2000] ^= 1, KAD_REASON_INVALID);
    CHANGED(r.sig.bytes[4626] ^= 1, KAD_REASON_INVALID);
    CHANGED(r.body_len = (size_t)KAD_BODY_MAX + 1, KAD_REASON_BODY_TOO_LARGE);
    CHANGED(r.body_len = SIZE_MAX, KAD_REASON_BODY_TOO_LARGE);
    for (size_t i = 0; i < BODY_LEN; i++) {
        body[i] ^= 0x20;
        CHANGED(r.body = body, KAD_REASON_INVALID);
        body[i] ^= 0x20;
    }
    r = good;
    r.body = body;                                  /* same bytes elsewhere */
    CHECK(is_authentic(&r));

    /* key and writer made to fit the change: the signature still refuses */
    CHANGED(r.kind = KAD_KIND_OPEN; rederive(&r), KAD_REASON_INVALID);
    CHANGED(r.label[5] ^= 1; rederive(&r), KAD_REASON_INVALID);
    CHANGED(r.pk = pk2; rederive(&r), KAD_REASON_INVALID);
#undef CHANGED

    /* a fault is not a verdict on the record */
    uint8_t reason = 0xEE;
    CHECK(kad_record_authentic(NULL, &reason) == KAD_FAULT &&
          reason == KAD_REASON_NONE);
    r = good;
    r.body = NULL;
    CHECK(kad_record_authentic(&r, &reason) == KAD_FAULT);
}

/* ── 4. the CBOR map ─────────────────────────────────────────────────── */

enum { F_V, F_KD, F_LB, F_PK, F_SEQ, F_END, F_D, F_SIG, F_COUNT };
static const char *const FIELD[F_COUNT] = {
    "v", "kd", "lb", "pk", "seq", "end", "d", "sig"
};

static void put_value(cbor_encoder_t *e, const kad_record_t *r, int f) {
    switch (f) {
    case F_V:   cbor_encode_uint(e, r->version); break;
    case F_KD:  cbor_encode_uint(e, r->kind); break;
    case F_LB:  cbor_encode_bstr(e, r->label, 64); break;
    case F_PK:  cbor_encode_bstr(e, r->pk.bytes, 2592); break;
    case F_SEQ: cbor_encode_uint(e, r->seq); break;
    case F_END: cbor_encode_uint(e, r->end); break;
    case F_D:   cbor_encode_bstr(e, r->body, r->body_len); break;
    default:    cbor_encode_bstr(e, r->sig.bytes, 4627); break;
    }
}

static void put_fields(cbor_encoder_t *e, const kad_record_t *r, int skip) {
    for (int f = 0; f < F_COUNT; f++) {
        if (f == skip) continue;
        cbor_encode_cstr(e, FIELD[f]);
        put_value(e, r, f);
    }
}

/* Must not decode; the output is wiped and the decoder stopped. */
static bool no_decode(const uint8_t *b, size_t n) {
    static const kad_record_t zero;
    static kad_record_t out;
    cbor_decoder_t d;
    memset(&out, 0xAA, sizeof(out));
    cbor_decoder_init(&d, b, n);
    if (kad_record_decode(&d, &out) != KAD_REFUSED || !d.error) return false;
    return out.version == 0 && out.kind == 0 && out.seq == 0 && out.end == 0 &&
           out.body == NULL && out.body_len == 0 &&
           memcmp(out.label, zero.label, 64) == 0 &&
           memcmp(&out.pk, &zero.pk, sizeof(zero.pk)) == 0 &&
           memcmp(&out.sig, &zero.sig, sizeof(zero.sig)) == 0 &&
           memcmp(&out.key, &zero.key, 64) == 0 &&
           memcmp(&out.writer, &zero.writer, 64) == 0;
}

static bool same_record(const kad_record_t *a, const kad_record_t *b) {
    return a->version == b->version && a->kind == b->kind &&
           a->seq == b->seq && a->end == b->end &&
           a->body_len == b->body_len &&
           (a->body_len == 0 || memcmp(a->body, b->body, a->body_len) == 0) &&
           memcmp(a->label, b->label, 64) == 0 &&
           memcmp(&a->pk, &b->pk, sizeof(a->pk)) == 0 &&
           memcmp(&a->sig, &b->sig, sizeof(a->sig)) == 0 &&
           memcmp(&a->key, &b->key, 64) == 0 &&
           memcmp(&a->writer, &b->writer, 64) == 0;
}

/* The map with field f replaced by hand-written value bytes. */
static size_t with_value(uint8_t *buf, size_t cap, const kad_record_t *r, int f,
                         const void *val, size_t val_len) {
    cbor_encoder_t e;
    cbor_encoder_init(&e, buf, cap);
    cbor_encode_map(&e, F_COUNT);
    put_fields(&e, r, f);
    cbor_encode_cstr(&e, FIELD[f]);
    CHECK(!e.error && e.pos + val_len <= cap);
    put(buf + e.pos, val, val_len);
    return e.pos + val_len;
}

static bool decodes(const uint8_t *b, size_t n, const kad_record_t *want) {
    kad_record_t out;
    cbor_decoder_t d;
    cbor_decoder_init(&d, b, n);
    return kad_record_decode(&d, &out) == KAD_OK && !d.error && d.pos == n &&
           same_record(&out, want);
}

static void test_cbor(void) {
    const size_t cap = 16384;
    uint8_t *buf = xmalloc(cap), *ref = xmalloc(cap);
    kad_record_t r, out;
    cbor_encoder_t e;
    cbor_decoder_t d;

    make_rec(&r, KAD_KIND_OWNED, 0x8000000000000001ull, 0xfffffffffffffffeull);

    /* exact bytes */
    uint8_t *p = ref;
    p = put(p, "\xa8\x61v\x01\x62kd\x01\x62lb\x58\x40", 13);
    p = put(p, r.label, 64);
    p = put(p, "\x62pk\x59\x0a\x20", 6);
    p = put(p, r.pk.bytes, 2592);
    p = put(p, "\x63seq\x1b", 5);
    p = put_be(p, r.seq, 8);
    p = put(p, "\x63" "end\x1b", 5);
    p = put_be(p, r.end, 8);
    p = put(p, "\x61" "d\x4d", 3);
    p = put(p, BODY, 13);
    p = put(p, "\x63sig\x59\x12\x13", 7);
    p = put(p, r.sig.bytes, 4627);
    size_t len = (size_t)(p - ref);

    cbor_encoder_init(&e, buf, cap);
    CHECK(kad_record_encode(&e, &r) == 0);
    CHECK(cbor_encoder_len(&e) == len && memcmp(buf, ref, len) == 0);
    cbor_encoder_init(&e, buf, len);
    CHECK(kad_record_encode(&e, &r) == 0);
    cbor_encoder_init(&e, buf, len - 1);
    CHECK(kad_record_encode(&e, &r) == -1 && e.error);

    /* back again; the body points into the input */
    CHECK(decodes(ref, len, &r));
    cbor_decoder_init(&d, ref, len);
    CHECK(kad_record_decode(&d, &out) == KAD_OK);
    CHECK(out.body > ref && out.body < ref + len);
    CHECK(is_authentic(&out));

    /* every truncation */
    int bad = 0;
    for (size_t i = 0; i < len; i++)
        if (!no_decode(ref, i)) bad++;
    CHECK(bad == 0);

    /* bytes after the map are left to the caller */
    ref[len] = 0xff;
    cbor_decoder_init(&d, ref, len + 1);
    CHECK(kad_record_decode(&d, &out) == KAD_OK && !d.error && d.pos == len);

    /* empty body and edge numbers */
    static const uint64_t NUM[] = { 0, 1, 23, 24, 255, 256, 65535, 65536,
        0xffffffffull, 0x100000000ull, 0x7fffffffffffffffull,
        0x8000000000000000ull, UINT64_MAX };
    for (size_t i = 0; i < sizeof(NUM) / sizeof(NUM[0]); i++) {
        kad_record_t v = r;
        v.kind = KAD_KIND_OPEN;
        v.seq = NUM[i];
        v.end = NUM[sizeof(NUM) / sizeof(NUM[0]) - 1 - i];
        v.body = NULL;
        v.body_len = 0;
        rederive(&v);
        cbor_encoder_init(&e, buf, cap);
        CHECK(kad_record_encode(&e, &v) == 0);
        CHECK(decodes(buf, cbor_encoder_len(&e), &v));
    }

    /* the fields in reverse order are the same record */
    cbor_encoder_init(&e, buf, cap);
    cbor_encode_map(&e, F_COUNT);
    for (int f = F_COUNT - 1; f >= 0; f--) {
        cbor_encode_cstr(&e, FIELD[f]);
        put_value(&e, &r, f);
    }
    CHECK(decodes(buf, cbor_encoder_len(&e), &r));

    for (int f = 0; f < F_COUNT; f++) {
        /* missing */
        cbor_encoder_init(&e, buf, cap);
        cbor_encode_map(&e, F_COUNT - 1);
        put_fields(&e, &r, f);
        CHECK(no_decode(buf, cbor_encoder_len(&e)));

        /* repeated, beside the full set */
        cbor_encoder_init(&e, buf, cap);
        cbor_encode_map(&e, F_COUNT + 1);
        put_fields(&e, &r, -1);
        cbor_encode_cstr(&e, FIELD[f]);
        put_value(&e, &r, f);
        CHECK(no_decode(buf, cbor_encoder_len(&e)));

        /* repeated in the place of another */
        cbor_encoder_init(&e, buf, cap);
        cbor_encode_map(&e, F_COUNT);
        put_fields(&e, &r, (f + 1) % F_COUNT);
        cbor_encode_cstr(&e, FIELD[f]);
        put_value(&e, &r, f);
        CHECK(no_decode(buf, cbor_encoder_len(&e)));

        /* an unknown field in its place */
        cbor_encoder_init(&e, buf, cap);
        cbor_encode_map(&e, F_COUNT);
        put_fields(&e, &r, f);
        cbor_encode_cstr(&e, "zz");
        put_value(&e, &r, f);
        CHECK(no_decode(buf, cbor_encoder_len(&e)));

        /* its name as a byte string */
        cbor_encoder_init(&e, buf, cap);
        cbor_encode_map(&e, F_COUNT);
        put_fields(&e, &r, f);
        cbor_encode_bstr(&e, (const uint8_t *)FIELD[f], strlen(FIELD[f]));
        put_value(&e, &r, f);
        CHECK(no_decode(buf, cbor_encoder_len(&e)));

        /* values of another type */
        static const struct { const char *b; size_t n; } WRONG[] = {
            { "\x61" "1", 2 }, { "\xf5", 1 }, { "\xf6", 1 }, { "\x80", 1 },
            { "\xa0", 1 }, { "\x20", 1 }, { "\xc0\x01", 2 }, { "\x5f", 1 },
        };
        for (size_t w = 0; w < sizeof(WRONG) / sizeof(WRONG[0]); w++)
            CHECK(no_decode(buf, with_value(buf, cap, &r, f,
                                            WRONG[w].b, WRONG[w].n)));
        bool number = f == F_V || f == F_KD || f == F_SEQ || f == F_END;
        CHECK(no_decode(buf, with_value(buf, cap, &r, f,
                                        number ? "\x41\x01" : "\x01",
                                        number ? 2 : 1)));
    }

    /* an unknown field beside the full set, and an empty name */
    cbor_encoder_init(&e, buf, cap);
    cbor_encode_map(&e, F_COUNT + 1);
    put_fields(&e, &r, -1);
    cbor_encode_cstr(&e, "k");
    cbor_encode_bstr(&e, r.key.bytes, 64);
    CHECK(no_decode(buf, cbor_encoder_len(&e)));
    cbor_encoder_init(&e, buf, cap);
    cbor_encode_map(&e, F_COUNT);
    put_fields(&e, &r, F_D);
    cbor_encode_cstr(&e, "");
    put_value(&e, &r, F_D);
    CHECK(no_decode(buf, cbor_encoder_len(&e)));

    /* fixed lengths one off */
    static const struct { int f; size_t n; } FIXED[] = {
        { F_LB, 64 }, { F_PK, 2592 }, { F_SIG, 4627 }
    };
    static const uint8_t filler[4628];
    for (int i = 0; i < 3; i++) {
        for (int delta = -1; delta <= 1; delta += 2) {
            cbor_encoder_init(&e, buf, cap);
            cbor_encode_map(&e, F_COUNT);
            put_fields(&e, &r, FIXED[i].f);
            cbor_encode_cstr(&e, FIELD[FIXED[i].f]);
            cbor_encode_bstr(&e, filler, FIXED[i].n + (size_t)delta);
            CHECK(no_decode(buf, cbor_encoder_len(&e)));
        }
        CHECK(no_decode(buf, with_value(buf, cap, &r, FIXED[i].f, "\x40", 1)));
    }

    /* version and kind outside the table, also modulo 2^8 and 2^32 */
    static const uint64_t BADNUM[] = { 0, 3, 255, 256, 257, 258, 65537,
        0x100000001ull, 0x100000002ull, UINT64_MAX };
    for (int f = F_V; f <= F_KD; f++) {
        for (size_t i = 0; i < sizeof(BADNUM) / sizeof(BADNUM[0]); i++) {
            cbor_encoder_init(&e, buf, cap);
            cbor_encode_map(&e, F_COUNT);
            put_fields(&e, &r, f);
            cbor_encode_cstr(&e, FIELD[f]);
            cbor_encode_uint(&e, BADNUM[i]);
            CHECK(no_decode(buf, cbor_encoder_len(&e)));
        }
    }
    CHECK(no_decode(buf, with_value(buf, cap, &r, F_V, "\x02", 1)));
    /* a longer form of an allowed number is that number */
    CHECK(decodes(buf, with_value(buf, cap, &r, F_V, "\x18\x01", 2), &r));

    /* lengths beyond the input: 14 (one more than is there), 2^32 + 13,
     * 2^64 - 1 */
    static const struct { const char *b; size_t n; } LONG[] = {
        { "\x4e" "a record body", 14 },
        { "\x5b\0\0\0\x01\0\0\0\x0d" "a record body", 22 },
        { "\x5b\xff\xff\xff\xff\xff\xff\xff\xff" "a record body", 22 },
    };
    for (int i = 0; i < 3; i++)
        CHECK(no_decode(buf, with_value(buf, cap, &r, F_D,
                                        LONG[i].b, LONG[i].n)));

    /* not a map at all */
    CHECK(no_decode(ref, 0));
    CHECK(no_decode((const uint8_t *)"\x01", 1));
    CHECK(no_decode((const uint8_t *)"\x88\x01\x01\x01\x01\x01\x01\x01\x01", 9));
    CHECK(no_decode((const uint8_t *)"\xa0", 1));
    CHECK(no_decode((const uint8_t *)"\xbf\xff", 2));
    CHECK(no_decode((const uint8_t *)"\xbb\xff\xff\xff\xff\xff\xff\xff\xff", 9));

    /* body at the limit and one byte over; the stated overhead is exact */
    size_t bcap = (size_t)KAD_BODY_MAX + 1 + KAD_RECORD_CBOR_OVERHEAD;
    uint8_t *big = xmalloc((size_t)KAD_BODY_MAX + 1), *bbuf = xmalloc(bcap);
    memset(big, 0x77, (size_t)KAD_BODY_MAX + 1);
    kad_record_t v = r;
    v.body = big;
    v.body_len = KAD_BODY_MAX;
    cbor_encoder_init(&e, bbuf, (size_t)KAD_BODY_MAX + KAD_RECORD_CBOR_OVERHEAD);
    CHECK(kad_record_encode(&e, &v) == 0);
    CHECK(cbor_encoder_len(&e) ==
          (size_t)KAD_BODY_MAX + KAD_RECORD_CBOR_OVERHEAD);
    CHECK(decodes(bbuf, cbor_encoder_len(&e), &v));
    v.body_len++;
    cbor_encoder_init(&e, bbuf, bcap);
    CHECK(kad_record_encode(&e, &v) == -1 && e.error);
    cbor_encoder_init(&e, bbuf, bcap);
    cbor_encode_map(&e, F_COUNT);
    put_fields(&e, &v, -1);
    CHECK(!e.error);
    CHECK(no_decode(bbuf, cbor_encoder_len(&e)));
    free(big);
    free(bbuf);

    /* a record outside the table is not written */
    v = r;
    v.version = 2;
    cbor_encoder_init(&e, buf, cap);
    CHECK(kad_record_encode(&e, &v) == -1 && cbor_encoder_len(&e) == 0);
    v = r;
    v.kind = 0;
    cbor_encoder_init(&e, buf, cap);
    CHECK(kad_record_encode(&e, &v) == -1 && cbor_encoder_len(&e) == 0);
    v = r;
    v.body = NULL;
    cbor_encoder_init(&e, buf, cap);
    CHECK(kad_record_encode(&e, &v) == -1 && cbor_encoder_len(&e) == 0);

    /* two in one array, as in "recs" */
    v = r;
    v.kind = KAD_KIND_OPEN;
    rederive(&v);
    uint8_t *two = xmalloc(2 * cap);
    cbor_encoder_init(&e, two, 2 * cap);
    cbor_encode_array(&e, 2);
    CHECK(kad_record_encode(&e, &r) == 0 && kad_record_encode(&e, &v) == 0);
    cbor_decoder_init(&d, two, cbor_encoder_len(&e));
    CHECK(cbor_decode_next(&d).type == CBOR_ITEM_ARRAY);
    CHECK(kad_record_decode(&d, &out) == KAD_OK && same_record(&out, &r));
    CHECK(kad_record_decode(&d, &out) == KAD_OK && same_record(&out, &v));
    CHECK(d.pos == d.len);
    free(two);
    free(ref);
    free(buf);
}

/* ── largest body, faults ────────────────────────────────────────────── */

static void test_limits_and_faults(void) {
    static const kad_record_t zero_rec;
    static const nodus_sig_t zero_sig;
    kad_record_t r, out;
    nodus_key_t digest, digest2;
    cbor_encoder_t e;
    cbor_decoder_t d;
    uint8_t reason;

    /* the largest body, through every function that copies it */
    uint8_t *big = xmalloc(KAD_BODY_MAX);
    for (size_t i = 0; i < KAD_BODY_MAX; i++)
        big[i] = (uint8_t)(i * 7 + (i >> 11));
    make_rec(&r, KAD_KIND_OWNED, 9, 0);
    r.body = big;
    r.body_len = KAD_BODY_MAX;
    CHECK(kad_record_sign(&r, &sk1) == 0);
    CHECK(is_authentic(&r));
    size_t cap = (size_t)KAD_BODY_MAX + KAD_RECORD_CBOR_OVERHEAD;
    uint8_t *buf = xmalloc(cap);
    cbor_encoder_init(&e, buf, cap);
    CHECK(kad_record_encode(&e, &r) == 0);
    cbor_decoder_init(&d, buf, cbor_encoder_len(&e));
    CHECK(kad_record_decode(&d, &out) == KAD_OK && is_authentic(&out));
    CHECK(kad_record_digest(&r, &digest) == 0 &&
          kad_record_digest(&out, &digest2) == 0 &&
          memcmp(&digest, &digest2, sizeof(digest)) == 0);
    big[KAD_BODY_MAX - 1] ^= 1;
    CHECK(refused_as(&r, KAD_REASON_INVALID));
    free(buf);
    free(big);

    /* no memory: a fault, never a verdict on the record */
    make_rec(&r, KAD_KIND_OWNED, 5, NOW + DAY);
    kad_request_t req = { .kind = r.kind, .key = r.key };
    reason = 0xEE;
    fail_malloc = true;
    kad_verdict_t v_auth = kad_record_authentic(&r, &reason);
    kad_verdict_t v_admit = kad_record_admit(&r, NOW, NULL);
    kad_read_t v_read = kad_record_check_read(&r, &req, NOW);
    int rc_digest = kad_record_digest(&r, &digest);
    out = r;
    int rc_sign = kad_record_sign(&out, &sk1);
    fail_malloc = false;
    CHECK(v_auth == KAD_FAULT && reason == KAD_REASON_NONE);
    CHECK(v_admit == KAD_FAULT);
    CHECK(v_read == KAD_READ_FAULT);
    CHECK(rc_digest == -1);
    CHECK(rc_sign == -1 && memcmp(&out.sig, &zero_sig, sizeof(zero_sig)) == 0);
    CHECK(is_authentic(&r));

    /* a missing argument: fault, the other argument marked as the header says */
    out = r;
    CHECK(kad_record_decode(NULL, &out) == KAD_FAULT);
    CHECK(memcmp(&out, &zero_rec, sizeof(out)) == 0);
    cbor_decoder_init(&d, BODY, BODY_LEN);
    CHECK(!d.error && kad_record_decode(&d, NULL) == KAD_FAULT && d.error);
    CHECK(kad_record_decode(NULL, NULL) == KAD_FAULT);
    CHECK(kad_record_check_read(NULL, &req, NOW) == KAD_READ_FAULT);
    CHECK(kad_record_check_read(&r, NULL, NOW) == KAD_READ_FAULT);
}

/* ── 5. lifetime and admission ───────────────────────────────────────── */

static bool life(uint8_t kind, uint64_t end, uint64_t now, kad_name_t name,
                 kad_verdict_t want, uint8_t want_reason) {
    uint8_t reason = 0xEE;
    return kad_life_check(kind, end, now, name, &reason) == want &&
           reason == want_reason;
}

static void test_lifetime(void) {
    static const kad_name_t NAMES[] = { KAD_NAME_NOT_ASKED, KAD_NAME_HAS,
                                        KAD_NAME_NONE, KAD_NAME_UNREADABLE };
    const uint64_t lim = NOW + 30 * DAY;

    CHECK(kad_end_is_live(0, NOW) && kad_end_is_live(0, UINT64_MAX));
    CHECK(!kad_end_is_live(NOW - 1, NOW));
    CHECK(!kad_end_is_live(NOW, NOW));
    CHECK(kad_end_is_live(NOW + 1, NOW));
    CHECK(kad_end_is_live(UINT64_MAX, UINT64_MAX - 1));
    CHECK(!kad_end_is_live(UINT64_MAX, UINT64_MAX));
    CHECK(!kad_end_is_live(1, 1ull << 63) && kad_end_is_live(1ull << 63, 1));

    /* what does not depend on the name */
    for (int i = 0; i < 4; i++) {
        for (uint8_t k = 1; k <= 2; k++) {
            CHECK(life(k, 1, NOW, NAMES[i], KAD_REFUSED, KAD_REASON_EXPIRED));
            CHECK(life(k, NOW, NOW, NAMES[i], KAD_REFUSED, KAD_REASON_EXPIRED));
            CHECK(life(k, NOW + 1, NOW, NAMES[i], KAD_OK, KAD_REASON_NONE));
            CHECK(life(k, lim, NOW, NAMES[i], KAD_OK, KAD_REASON_NONE));
        }
        CHECK(life(KAD_KIND_OPEN, lim + 1, NOW, NAMES[i],
                   KAD_REFUSED, KAD_REASON_LIFE_TOO_LONG));
        CHECK(life(KAD_KIND_OPEN, 0, NOW, NAMES[i],
                   KAD_REFUSED, KAD_REASON_LIFE_TOO_LONG));
        CHECK(life(KAD_KIND_OPEN, UINT64_MAX, NOW, NAMES[i],
                   KAD_REFUSED, KAD_REASON_LIFE_TOO_LONG));
        /* a clock near the end of the range does not wrap */
        CHECK(life(KAD_KIND_OPEN, UINT64_MAX, UINT64_MAX - 5, NAMES[i],
                   KAD_OK, KAD_REASON_NONE));
    }

    /* OWNED beyond the limit: the name decides */
    static const uint64_t ENDS[] = { 0, NOW + 30 * DAY + 1, 1ull << 63,
                                     UINT64_MAX };
    for (int i = 0; i < 4; i++) {
        uint64_t end = ENDS[i];
        CHECK(life(KAD_KIND_OWNED, end, NOW, KAD_NAME_NOT_ASKED,
                   KAD_ASK_NAME, KAD_REASON_NONE));
        CHECK(life(KAD_KIND_OWNED, end, NOW, KAD_NAME_HAS,
                   KAD_OK, KAD_REASON_NONE));
        CHECK(life(KAD_KIND_OWNED, end, NOW, KAD_NAME_NONE,
                   KAD_REFUSED, KAD_REASON_LIFE_TOO_LONG));
        CHECK(life(KAD_KIND_OWNED, end, NOW, KAD_NAME_UNREADABLE,
                   KAD_REFUSED, KAD_REASON_CHAIN_UNREADABLE));
    }
    CHECK(life(0, NOW + 1, NOW, KAD_NAME_HAS, KAD_FAULT, KAD_REASON_NONE));
    CHECK(life(3, NOW + 1, NOW, KAD_NAME_HAS, KAD_FAULT, KAD_REASON_NONE));
    CHECK(life(KAD_KIND_OWNED, NOW + 1, NOW, (kad_name_t)9,
               KAD_FAULT, KAD_REASON_NONE));
    CHECK(kad_life_check(KAD_KIND_OWNED, 1, NOW, KAD_NAME_NONE, NULL) ==
          KAD_REFUSED);
}

static bool admit(const kad_record_t *r, kad_verdict_t want, uint8_t want_reason) {
    uint8_t reason = 0xEE;
    return kad_record_admit(r, NOW, &reason) == want && reason == want_reason;
}

static void test_admission(void) {
    static const uint64_t ENDS[] = { 0, NOW - 1, NOW, NOW + 1, NOW + 30 * DAY,
                                     NOW + 30 * DAY + 1, UINT64_MAX };
    kad_record_t r;
    int asked = 0;

    for (uint8_t kind = 1; kind <= 2; kind++) {
        for (size_t i = 0; i < sizeof(ENDS) / sizeof(ENDS[0]); i++) {
            uint64_t end = ENDS[i];
            bool dead = end != 0 && end <= NOW;
            bool longer = end == 0 || end > NOW + 30 * DAY;
            make_rec(&r, kind, 1, end);
            if (dead)
                CHECK(admit(&r, KAD_REFUSED, KAD_REASON_EXPIRED));
            else if (!longer)
                CHECK(admit(&r, KAD_OK, KAD_REASON_NONE));
            else if (kind == KAD_KIND_OPEN)
                CHECK(admit(&r, KAD_REFUSED, KAD_REASON_LIFE_TOO_LONG));
            else {
                asked++;
                CHECK(admit(&r, KAD_ASK_NAME, KAD_REASON_NONE));
            }
            /* a forged one never gets as far as the name or the clock */
            r.sig.bytes[100] ^= 1;
            CHECK(admit(&r, KAD_REFUSED, KAD_REASON_INVALID));
            r.sig.bytes[100] ^= 1;
            r.key.bytes[0] ^= 1;
            CHECK(admit(&r, KAD_REFUSED, KAD_REASON_KEY_MISMATCH));
        }
    }
    CHECK(asked == 3);
    CHECK(kad_record_admit(NULL, NOW, NULL) == KAD_FAULT);
}

/* ── 6. the reader's check ───────────────────────────────────────────── */

static void test_read_check(void) {
    kad_record_t r, bad;
    kad_request_t q;
    nodus_key_t w, lower, higher;

    for (uint8_t kind = 1; kind <= 2; kind++) {
        make_rec(&r, kind, 1, NOW + DAY);
        memset(&q, 0, sizeof(q));
        q.kind = kind;
        q.key = r.key;
        w = r.writer;
        CHECK(kad_record_check_read(&r, &q, NOW) == KAD_READ_OK);
        /* a reader does not apply the admission rule */
        CHECK(kad_record_check_read(&r, &q, 0) == KAD_READ_OK);
        /* live until the second before its end */
        CHECK(kad_record_check_read(&r, &q, NOW + DAY - 1) == KAD_READ_OK);
        CHECK(kad_record_check_read(&r, &q, NOW + DAY) == KAD_READ_EXPIRED);

        /* only this writer */
        q.writer = &w;
        CHECK(kad_record_check_read(&r, &q, NOW) == KAD_READ_OK);
        w.bytes[63] ^= 1;
        CHECK(kad_record_check_read(&r, &q, NOW) == KAD_READ_NOT_ASKED_FOR);
        q.writer = NULL;

        /* after the cursor: strictly */
        lower = higher = r.writer;
        for (int i = 63; i >= 0 && lower.bytes[i]-- == 0; i--) {}
        for (int i = 63; i >= 0 && ++higher.bytes[i] == 0; i--) {}
        q.after = &lower;
        CHECK(kad_record_check_read(&r, &q, NOW) == KAD_READ_OK);
        q.after = &r.writer;
        CHECK(kad_record_check_read(&r, &q, NOW) == KAD_READ_NOT_ASKED_FOR);
        q.after = &higher;
        CHECK(kad_record_check_read(&r, &q, NOW) == KAD_READ_NOT_ASKED_FOR);
        q.after = NULL;

        /* another kind, another key (the writer's record of another label) */
        q.kind = (uint8_t)(3 - kind);
        CHECK(kad_record_check_read(&r, &q, NOW) == KAD_READ_NOT_ASKED_FOR);
        q.kind = kind;
        q.key.bytes[40] ^= 1;
        CHECK(kad_record_check_read(&r, &q, NOW) == KAD_READ_NOT_ASKED_FOR);

        /* precedence: not authentic, then not asked for, then expired */
        CHECK(kad_record_check_read(&r, &q, NOW + DAY) ==
              KAD_READ_NOT_ASKED_FOR);
        bad = r;
        bad.sig.bytes[0] ^= 1;
        CHECK(kad_record_check_read(&bad, &q, NOW + DAY) ==
              KAD_READ_NOT_AUTHENTIC);
        q.key = r.key;
        CHECK(kad_record_check_read(&bad, &q, NOW) == KAD_READ_NOT_AUTHENTIC);
        /* a record that only claims the key asked for */
        bad = r;
        bad.label[0] ^= 1;
        CHECK(kad_record_check_read(&bad, &q, NOW) == KAD_READ_NOT_AUTHENTIC);
    }

    /* another writer's good record under the same OPEN key */
    make_rec(&r, KAD_KIND_OPEN, 1, 0);
    q.kind = KAD_KIND_OPEN;
    q.key = r.key;
    w = r.writer;
    q.writer = &w;
    r.pk = pk2;
    CHECK(kad_record_sign(&r, &sk2) == 0);
    CHECK(kad_record_check_read(&r, &q, NOW) == KAD_READ_NOT_ASKED_FOR);
    q.writer = NULL;
    CHECK(kad_record_check_read(&r, &q, NOW) == KAD_READ_OK);

    CHECK(kad_record_check_read(NULL, &q, NOW) == KAD_READ_FAULT);
    CHECK(kad_record_check_read(&r, NULL, NOW) == KAD_READ_FAULT);
}

/* ── 7. the selection rule ───────────────────────────────────────────── */

static int sign_of(int v) { return (v > 0) - (v < 0); }

#define N_SEQ  5
#define N_END  4
#define N_BODY 4
#define N_SEL  (N_SEQ * N_END * N_BODY * 2)

static void test_selection(void) {
    static const uint64_t SEQ[N_SEQ] = { 0, 1, (1ull << 63) - 1, 1ull << 63,
                                         UINT64_MAX };
    /* ascending: no end is the latest */
    static const uint64_t END[N_END] = { 1, 1ull << 63, UINT64_MAX, 0 };
    static const char *const BODIES[N_BODY] = { "", "a", "b", "aa" };
    kad_record_t *r = xmalloc(N_SEL * sizeof(*r));
    int *seq_rank = xmalloc(N_SEL * sizeof(int));
    int *end_rank = xmalloc(N_SEL * sizeof(int));
    uint8_t **rb = xmalloc(N_SEL * sizeof(*rb));
    size_t *rl = xmalloc(N_SEL * sizeof(*rl));
    static signed char c[N_SEL][N_SEL];
    int n = 0;

    /* authenticity is not looked at here: the signatures are patterns */
    for (int s = 0; s < N_SEQ; s++)
    for (int e = 0; e < N_END; e++)
    for (int b = 0; b < N_BODY; b++)
    for (int g = 0; g < 2; g++) {
        kad_record_t *x = &r[n];
        pattern_rec(x);
        x->kind = KAD_KIND_OWNED;
        x->seq = SEQ[s];
        x->end = END[e];
        x->body = (const uint8_t *)BODIES[b];
        x->body_len = strlen(BODIES[b]);
        x->sig.bytes[4626] = g ? 0x80 : 0x7f;       /* signed char trap     */
        rederive(x);
        seq_rank[n] = s;
        end_rank[n] = e;
        rb[n] = xmalloc(214 + x->body_len + 2592 + 4627);
        rl[n] = hand_r(x, rb[n]);
        n++;
    }
    CHECK(n == N_SEL);

    int wrong = 0, asym = 0, ties = 0, vers = 0;
    for (int i = 0; i < n; i++) {
        for (int j = 0; j < n; j++) {
            c[i][j] = (signed char)sign_of(kad_record_cmp(&r[i], &r[j]));
            int v = sign_of(seq_rank[i] - seq_rank[j]);
            if (v == 0) v = sign_of(end_rank[i] - end_rank[j]);
            if (sign_of(kad_version_cmp(r[i].seq, r[i].end,
                                        r[j].seq, r[j].end)) != v)
                vers++;
            if (v == 0) {
                size_t m = rl[i] < rl[j] ? rl[i] : rl[j];
                v = sign_of(memcmp(rb[i], rb[j], m));
                if (v == 0) v = (rl[i] > rl[j]) - (rl[i] < rl[j]);
            }
            if (c[i][j] != v) wrong++;
            if ((c[i][j] == 0) != (i == j)) ties++;
        }
    }
    for (int i = 0; i < n; i++)
        for (int j = 0; j < n; j++)
            if (c[i][j] != -c[j][i]) asym++;
    CHECK(vers == 0);
    CHECK(wrong == 0);
    CHECK(ties == 0);
    CHECK(asym == 0);

    int intrans = 0;
    for (int i = 0; i < n; i++)
        for (int j = 0; j < n; j++) {
            if (c[i][j] <= 0) continue;
            for (int k = 0; k < n; k++)
                if (c[j][k] > 0 && c[i][k] <= 0) intrans++;
        }
    CHECK(intrans == 0);

    /* one winner whatever the order of arrival (strides coprime to N_SEL) */
    static const int STRIDE[] = { 1, 3, 7, 11, 77, N_SEL - 1 };
    int off = 0;
    for (int s = 0; s < 6; s++) {
        for (int start = 0; start < n; start++) {
            int best = start;
            for (int t = 1; t < n; t++) {
                int x = (start + t * STRIDE[s]) % n;
                if (kad_record_cmp(&r[x], &r[best]) > 0) best = x;
            }
            if (best != n - 1) off++;
        }
    }
    CHECK(off == 0);    /* seq 2^64-1, no end, longest body, greater sig    */

    /* the rule in words */
    kad_record_t a = r[0], b = r[0];
    a.seq = 2; a.end = 1;                           /* sequence before end  */
    b.seq = 1; b.end = 0;
    CHECK(kad_record_cmp(&a, &b) > 0);
    b.seq = 2;                                      /* no end is the latest */
    CHECK(kad_record_cmp(&a, &b) < 0);
    a.end = b.end = 9;
    a.body = (const uint8_t *)"b";                  /* the length is in R   */
    a.body_len = 1;                                 /* before the body      */
    b.body = (const uint8_t *)"aa";
    b.body_len = 2;
    CHECK(kad_record_cmp(&a, &b) < 0);
    b.body = (const uint8_t *)"\xff";
    b.body_len = 1;                                 /* bytes are unsigned   */
    CHECK(kad_record_cmp(&a, &b) < 0);

    /* two signatures over the same M */
    kad_record_t s1, s2;
    make_rec(&s1, KAD_KIND_OWNED, 5, 0);
    make_rec(&s2, KAD_KIND_OWNED, 5, 0);
    int o = sign_of(memcmp(s1.sig.bytes, s2.sig.bytes, 4627));
    CHECK(sign_of(kad_record_cmp(&s1, &s2)) == o);
    CHECK(sign_of(kad_record_cmp(&s2, &s1)) == -o);

    for (int i = 0; i < n; i++) free(rb[i]);
    free(rb);
    free(rl);
    free(seq_rank);
    free(end_rank);
    free(r);
}

/* ── 8. distance ─────────────────────────────────────────────────────── */

static void test_distance(void) {
    nodus_key_t t, a, b;

    memset(&t, 0, sizeof(t));
    memset(&a, 0, sizeof(a));
    memset(&b, 0, sizeof(b));
    CHECK(kad_distance_cmp(&t, &a, &b) == 0);
    CHECK(kad_shared_prefix_len(&a, &b) == 512);

    /* target 0: the distance is the id itself, most significant byte first */
    a.bytes[0] = 0x01;
    memset(b.bytes + 1, 0xff, 63);
    CHECK(kad_distance_cmp(&t, &a, &b) > 0 && kad_distance_cmp(&t, &b, &a) < 0);
    /* target 01 ff..: a = 01 00.. is at 00 ff.., b = 00 ff.. at 01 00.. */
    memset(&t, 0xff, sizeof(t));
    t.bytes[0] = 0x01;
    CHECK(kad_distance_cmp(&t, &a, &b) < 0 && kad_distance_cmp(&t, &b, &a) > 0);
    /* 0x80 against 0x7f: unsigned */
    memset(&t, 0, sizeof(t));
    memset(&a, 0, sizeof(a));
    memset(&b, 0, sizeof(b));
    a.bytes[0] = 0x80;
    b.bytes[0] = 0x7f;
    CHECK(kad_distance_cmp(&t, &a, &b) > 0);
    t.bytes[0] = 0xff;                              /* 7f against 80        */
    CHECK(kad_distance_cmp(&t, &a, &b) < 0);
    /* only the last bit differs */
    b = a;
    b.bytes[63] = 1;
    CHECK(kad_distance_cmp(&t, &a, &b) < 0);
    t.bytes[63] = 1;
    CHECK(kad_distance_cmp(&t, &a, &b) > 0);
    CHECK(kad_distance_cmp(&a, &a, &b) < 0);        /* itself is closest    */

    /* one differing bit at every position; what follows it does not count */
    int bad = 0;
    for (int i = 0; i < 512; i++) {
        for (int j = 0; j < 64; j++) a.bytes[j] = (uint8_t)(j * 37 + 11);
        b = a;
        b.bytes[i / 8] ^= (uint8_t)(0x80 >> (i % 8));
        if (kad_shared_prefix_len(&a, &b) != i) bad++;
        for (int j = i / 8 + 1; j < 64; j++) b.bytes[j] ^= 0xa5;
        if (kad_shared_prefix_len(&a, &b) != i) bad++;
        if (kad_shared_prefix_len(&b, &a) != i) bad++;
    }
    CHECK(bad == 0);
}

/* ── 9. codes ────────────────────────────────────────────────────────── */

static void test_codes(void) {
    CHECK(KAD_RECORD_VERSION == 1 && KAD_KIND_OWNED == 1 && KAD_KIND_OPEN == 2);
    CHECK(KAD_STORE_STORED == 1 && KAD_STORE_NEWER == 2 &&
          KAD_STORE_REFUSED == 3);
    CHECK(KAD_PUT_STORED == 1 && KAD_PUT_STALE == 2 &&
          KAD_PUT_NOT_STORED == 3 && KAD_PUT_REFUSED == 4);
    CHECK(KAD_GET_FOUND == 1 && KAD_GET_EMPTY == 2 && KAD_GET_UNAVAILABLE == 3);
    CHECK(KAD_OFFER_HAVE == 1 && KAD_OFFER_WANT == 2 &&
          KAD_OFFER_UNREADABLE == 3 && KAD_OFFER_NEWER == 4);
    CHECK(KAD_HOLDER_RECORDS == 1 && KAD_HOLDER_NOTHING == 2 &&
          KAD_HOLDER_UNREADABLE == 3);
    CHECK(KAD_REASON_INVALID == 1 && KAD_REASON_KEY_MISMATCH == 2 &&
          KAD_REASON_EXPIRED == 3 && KAD_REASON_LIFE_TOO_LONG == 4 &&
          KAD_REASON_BODY_TOO_LARGE == 5 && KAD_REASON_OWNER_FULL == 6 &&
          KAD_REASON_NODE_FULL == 7 && KAD_REASON_CHAIN_UNREADABLE == 8 &&
          KAD_REASON_BUSY == 9 && KAD_REASON_LOOKUP_CUT == 10);
}

static void run(const char *name, void (*fn)(void)) {
    int c0 = checks, f0 = failed;
    fn();
    printf("  %-44s %s (%d checks)\n", name, failed == f0 ? "PASS" : "FAIL",
           checks - c0);
}

int main(void) {
    printf("=== DHT record core ===\n");
    make_ids();
    run("key, signed bytes, record bytes, digest", test_vectors);
    run("Connect labels", label_vectors);
    run("signature and context", test_signature);
    run("every single-field change", test_field_changes);
    run("CBOR map", test_cbor);
    run("largest body, faults", test_limits_and_faults);
    run("lifetime rule", test_lifetime);
    run("admission", test_admission);
    run("reader's check", test_read_check);
    run("selection rule", test_selection);
    run("distance", test_distance);
    run("codes", test_codes);
    printf("\n%d checks, %d failed\n", checks, failed);
    return failed ? 1 : 0;
}
