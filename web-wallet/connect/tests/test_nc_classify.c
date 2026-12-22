/**
 * Nodus Connect thin core — pure classifier tests (package NC-2).
 *
 * What it proves (no network, no clock in any decision under test):
 *   L1-L9  The labels and keys of table K2 (plan 7.3 and its Errata, new
 *          DHT plan docs/plans/approved/2026-12-22-new-dht-kademlia.md)
 *          for profile, contact list, request box, salt agreement, outbox,
 *          acknowledgement, group head / key packet / record and group day
 *          bucket: the label the code builds equals SHA3-512 of the table's
 *          own string computed HERE with qgp_sha3_512, and equals the
 *          independent hex vectors of nodus/tests/test_kad_record.c
 *          (label_vectors, copied below); the key equals SHA3-512(kind ||
 *          [owner fingerprint] || label) computed here, not through
 *          kad_key_derive. Also: the salt label is the same whichever party
 *          asks; a malformed fingerprint or a missing salt gives no address.
 *   C1-C9  nc_classify_get maps every client answer to the documented
 *          outcome (design rev 5 §1.4 R0, plan 4.7 and 9.3): FOUND with a
 *          record -> FOUND (one row, the body copied); EMPTY -> EMPTY;
 *          UNAVAILABLE (busy / lookup cut / other) -> UNREADABLE with its
 *          reason; FOUND with no record left (every one expired by this
 *          clock) -> UNREADABLE(expired_here), never EMPTY and never found;
 *          COULD NOT with TIMEOUT / PROTOCOL_ERROR / -1 / a node error / an
 *          answer that did not decode -> UNREADABLE with the matching
 *          reason. The checks of a record's signature, key and expiry are
 *          the library's (kad_record_check_read, T1 in nodus/tests).
 *   S1-S7  nc_servers_parse: the valid list, list order kept, a pinned
 *          validator without address, an unknown kind skipped, and the
 *          refusals (format, version, duplicate pin, no endpoint, bad IP).
 *   R1-R5  nc_salt_choose: the native reconcile rule (dht_salt_agreement.c
 *          salt_agreement_verify) — equal, lower-hash wins, DHT only, local
 *          only (republish wanted), all-zero local = unset.
 *
 * What it requires: the native build of web-wallet/connect/tests (see
 * CMakeLists.txt); no environment, no port; no special compile flags.
 * What it leaves behind: nothing.
 * How it can lie: the classifier tests build the answer structs by hand, so
 * they prove the mapping, not that the library produces such a struct (the
 * fault-matrix test drives the same classifier through a real client and the
 * kad wire). The label tests pass falsely only if the hex vectors copied
 * from test_kad_record.c were copied wrongly AND the code under test were
 * wrong in the same way as the local SHA3-512 computation; a vector that
 * does not match the table's string would fail against the local hash.
 */

#include "nc_core.h"
#include "nc_group.h"
#include "kad/kad_record.h"
#include "crypto/nodus_identity.h"
#include "crypto/nodus_sign.h"
#include "crypto/hash/qgp_sha3.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int passed, failed;
#define CHECK(cond, name) do {                                        \
    if (cond) { passed++; printf("  PASS %s\n", name); }              \
    else { failed++; printf("  FAIL %s (%s:%d)\n", name, __FILE__, __LINE__); } \
} while (0)

static void to_hex(const uint8_t *b, size_t n, char *out) {
    static const char H[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) { out[2*i] = H[b[i] >> 4]; out[2*i+1] = H[b[i] & 15]; }
    out[2*n] = '\0';
}

static int hex_eq(const uint8_t *b, size_t n, const char *hex) {
    char h[2 * 64 + 1];
    if (n > 64 || strlen(hex) != 2 * n) return 0;
    to_hex(b, n, h);
    return strcmp(h, hex) == 0;
}

/* ── L1-L9: the labels of table K2 ──────────────────────────────────── */

/* Fingerprints and salt of the label cases, as nodus/tests/test_kad_record.c
 * defines them (FP_S < FP_G as strings). */
#define FP_S \
    "1112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f30" \
    "3132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f50"
#define FP_G \
    "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecf" \
    "d0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeef"
#define SALT_HEX \
    "e0dfdedddcdbdad9d8d7d6d5d4d3d2d1d0cfcecdcccbcac9c8c7c6c5c4c3c2c1"

static uint8_t g_salt[NC_SALT_LEN];
static char    g_owner_hex[NC_FP_HEX_LEN + 1];
static nodus_key_t g_owner;

/* One row of the table: `a` is what the code under test built; `str` (NULL
 * for a group row) is the table's own string, hashed here; the expected hex
 * label and key are the vectors of test_kad_record.c. */
static void label_case(const char *name, const nc_addr_t *a, uint8_t kind,
                       const char *str, const char *hex_label,
                       const char *hex_key) {
    uint8_t expect[64], pre[1 + 64 + 64], h[64];
    nodus_key_t key;
    size_t n = 0;
    int ok = a->kind == kind && hex_eq(a->label, 64, hex_label);
    if (str) {
        ok = ok && qgp_sha3_512((const uint8_t *)str, strlen(str), expect) == 0 &&
             memcmp(expect, a->label, 64) == 0;
    }
    pre[n++] = kind;
    if (kind == KAD_KIND_OWNED) { memcpy(pre + n, g_owner.bytes, 64); n += 64; }
    memcpy(pre + n, a->label, 64); n += 64;
    ok = ok && qgp_sha3_512(pre, n, h) == 0 && hex_eq(h, 64, hex_key);
    ok = ok && nc_addr_key(a, &key) == 0 && hex_eq(key.bytes, 64, hex_key);
    char msg[96];
    snprintf(msg, sizeof(msg), "L %s: label, key and kind equal the vectors", name);
    CHECK(ok, msg);
}

static void group_row(const char *name, uint8_t kind, uint8_t purpose, uint64_t x,
                      const char *hex_label, const char *hex_key) {
    uint8_t gid[32], sec[32], k[64];
    nc_addr_t a;
    for (int i = 0; i < 32; i++) { gid[i] = (uint8_t)(0x40 + i); sec[i] = (uint8_t)(0x90 + i); }
    int rc = nc_group_addr((nc_group_purpose_t)purpose, gid, sec, x, k, NULL);
    if (rc != NC_GROUP_OK) { CHECK(0, name); return; }
    rc = kind == KAD_KIND_OWNED ? nc_addr_group_owned(k, &g_owner, &a)
                                : nc_addr_group_bucket(k, NULL, &a);
    CHECK(rc == 0, name);
    label_case(name, &a, kind, NULL, hex_label, hex_key);
}

static void test_labels(void) {
    nodus_pubkey_t pk;
    for (int i = 0; i < 2592; i++) pk.bytes[i] = (uint8_t)(i * 7 + 3);
    CHECK(kad_writer_fp(&pk, &g_owner) == 0, "L0 the test owner's fingerprint");
    to_hex(g_owner.bytes, 64, g_owner_hex);
    for (size_t i = 0; i < NC_SALT_LEN; i++) {
        unsigned v;
        sscanf(SALT_HEX + 2 * i, "%2x", &v);
        g_salt[i] = (uint8_t)v;
    }
    nc_addr_t a;

    CHECK(nc_addr_profile(g_owner_hex, &a) == 0, "L1 profile address");
    label_case("profile", &a, KAD_KIND_OWNED, "profile",
        "3de28bdf0b819db3f38a69148f7a4a9167a93896d43d62460ab3cd3ed850a633"
        "3464d030da759f005f4c6fa239dc58338a0fb0510fc656e6d605e58a72f24030",
        "cfe843499e95e28682c328cdb3aa595724e50e6a608c475b6678da1439a302b8"
        "1f9ee297bba047df020adfdc683f31fce56acdc02425450c8494024791cdf7d5");

    CHECK(nc_addr_contactlist(g_owner_hex, &a) == 0, "L2 contact list address");
    label_case("contact list", &a, KAD_KIND_OWNED, "contactlist",
        "fcf8992ea255f301bfe804db8a89e7e7d8cc0f49b2991e28471b8183e12e2fce"
        "9b8dfffeaad05b09f954d3d2d29f0f24d9f067c469c6a340dda906a699d632db",
        "79607f5fc2d71e3cc48ed9d449c44e55d3436e478726d42f67e9f49ba2dce159"
        "92c6365534639d32c0a2530ba7eebd30e0aff89a3326c819f73b72c9fe956a7a");

    CHECK(nc_addr_requests(FP_S, NULL, &a) == 0, "L3 request box address");
    label_case("request box", &a, KAD_KIND_OPEN, FP_S ":requests",
        "cd5300ff2c56d996bed340be19597b1cf3fbf4cdff2cf637378146970a19a696"
        "8abd74515624b183e0004980f1fcafc13ce3e29c3b70951e03fdabb4e2507cdc",
        "988b98381108c204d7c50d69c5684eab508a699e6be5a67812040fc668f22f4b"
        "5826bb396b8c1701b60c62612c30d7cff7092ac352fbabb966953b6bb95d0495");

    CHECK(nc_addr_salt(FP_G, FP_S, NULL, &a) == 0, "L4 salt agreement address");
    label_case("salt agreement", &a, KAD_KIND_OPEN, FP_S ":" FP_G ":salt_agreement",
        "6c156535a56824010be1ff1b6663d898ae58768b97a8c0258dbd8a689f227c7a"
        "444614c79d0a44f44906e22cd8166f1baab7771af099f5d0b9c994e836d74a15",
        "c4619ce5089dea4cff6f66b943ab7cc31e37d4bde423b125ec97f40992234213"
        "0b0dccc9e90f80548b96a9319cc220d34133a2340767d4c05cf1702a5d701f0a");
    nc_addr_t b;
    CHECK(nc_addr_salt(FP_S, FP_G, NULL, &b) == 0 && memcmp(a.label, b.label, 64) == 0,
          "L4b the salt label is the same whichever party asks");

    CHECK(nc_addr_outbox(g_owner_hex, FP_G, 20809, g_salt, &a) == 0, "L5 outbox address");
    label_case("outbox", &a, KAD_KIND_OWNED, "outbox:" FP_G ":20809:" SALT_HEX,
        "f0ce81aef33bedbc75b4714ba1ed3b968ef9903d4db6c0124e1875591af2f3a3"
        "c9ad84fbc22fd81e0df02ac25b4c6293a54a6ac0c7dbf3d8ac0187baa9cd9ac0",
        "d98ba99aa0045744b186db2d76d58144417253424f5625d45e3fd8c25cf4ac43"
        "450763c5bdf3377b924329469fad6778e6b1daef19eca99117dc94cfce60f694");

    CHECK(nc_addr_ack(g_owner_hex, FP_G, g_salt, &a) == 0, "L6 acknowledgement address");
    label_case("acknowledgement", &a, KAD_KIND_OWNED, "ack:" FP_G ":" SALT_HEX,
        "a7a5a5956bb5c8194cc56bcbc70597dc76ddbd3eb3eeef49995cc71f3a7c3196"
        "e71898369893c6029246dc59b304069015a2a39dd117c13ee7d247b80bfcbdfb",
        "645c780298cb98c09b6d08d23bd7e223a6a297502b96b687c81ab8ab1bbd7dea"
        "68a415ac9acdeef59a3f8778d7c73a32f9c2dd3505bde5e40ef0cdfda031a9af");

    group_row("L7 group head", KAD_KIND_OWNED, 1, 0,
        "a68d7a492f081fff33074117ea5452ec8b7647808e6d0541cf8dfdc1924834ed"
        "4b3840d53dc8acdad8307db2351b5c97d285c340751e4075422d0143474bd720",
        "e861f63327947cda2fe8e3ed3fb035e14000ff4833cb8215186079dd190ee789"
        "99887f2e90828822b6515ffffde776df63b77aae75e170187c775b4ed1e432f1");
    group_row("L7 group key packet", KAD_KIND_OWNED, 2, 3,
        "0763680ba98c7a9650d8f3c72e4dddc76c1485211d3181345aff9c46e35b7842"
        "8175f7fd358c945020d324f5c6df18cd57190617d5e430e01feb6761fa24df31",
        "1d6c21993260b8ee1d363de7445a5f25a6a2e2367e66c9259b829bb202d236f3"
        "250e9af4043335249a553a86c362d9f14f1746c74ae0188ce81b79d66230223b");
    group_row("L7 group record", KAD_KIND_OWNED, 3, 3,
        "3492e0ecd07219ee53b58bfcbbfeece85aef96afe3535eb0f7c6feacbec72eca"
        "8f6945cd1f937b9cf7d360666d42fd6e9818b5085126b09fce8f685aa67344eb",
        "bf0547439b13c7c94b76534f661cc7cda20c6eee4162a7f65c6665303e1a6049"
        "e631f2b5332378438f27dcf9e796d5e053f0552167a46bb1a35681c1e606818d");
    group_row("L7 group day bucket", KAD_KIND_OPEN, 4, 20809,
        "f555ce0eaeb02d2b120415dfc29e7ecae0e0817c39fc79077f7ee9aec3c868b8"
        "b4212bb02a849af3b42bea83c97f7c27330aaf90e7f24d053ae95f30464ea29e",
        "955ed8ab8d3d0b0b47daa7c9097064470c1b055c67f6bd98ef6cb05488537ff5"
        "c14ccb356c29c29c5e6327e2093a751fd75f7f849c3189fcfe5cde9bd3d60755");

    /* L8: an address that cannot be built is refused, never half built */
    CHECK(nc_addr_profile("not-a-fingerprint", &a) != 0 &&
          nc_addr_outbox(g_owner_hex, FP_G, 1, NULL, &a) != 0 &&
          nc_addr_ack(g_owner_hex, FP_G, NULL, &a) != 0 &&
          nc_addr_requests("abcd", NULL, &a) != 0,
          "L8 malformed fingerprint or missing salt -> no address");
    /* L9: an OWNED address has no key without its owner */
    nc_addr_t own;
    CHECK(nc_addr_group_owned(a.label, &g_owner, &own) == 0 && own.has_who &&
          nc_addr_key(&own, &(nodus_key_t){0}) == 0,
          "L9 an OWNED address with its owner derives a key");
}

/* ── C1-C9: the classifier ──────────────────────────────────────────── */

static kad_record_t *rec_with(const uint8_t *body, size_t n, uint64_t seq,
                              uint64_t end) {
    kad_record_t *r = calloc(1, sizeof(*r));
    if (!r) return NULL;
    r->kind = KAD_KIND_OWNED;
    memset(r->writer.bytes, 0x77, 64);
    r->seq = seq;
    r->end = end;
    r->body = body;
    r->body_len = n;
    return r;
}

static void test_one(void) {
    static const uint8_t body[] = { 'd', 'a', 't', 'a' };
    nodus_dget_result_t res;
    nc_read_t r;

    memset(&res, 0, sizeof(res));
    res.outcome = NODUS_DGET_FOUND;
    res.usable = 5; res.asked = 8;
    res.recs = rec_with(body, sizeof(body), 9, 1234);
    res.count = 1;
    nc_classify_get(0, &res, &r);
    CHECK(r.outcome == NC_FOUND && r.value && r.value->data_len == 4 &&
          memcmp(r.value->data, "data", 4) == 0 && r.value->seq == 9 &&
          r.value->end == 1234 && r.usable == 5 && r.asked == 8,
          "C1 FOUND with a record -> FOUND, body, seq and end copied");
    free(res.recs); res.recs = NULL;
    nc_read_clear(&r);

    /* the row is its own allocation: the answer can be freed first */
    memset(&res, 0, sizeof(res));
    res.outcome = NODUS_DGET_FOUND;
    res.recs = rec_with(body, 0, 3, 0);
    res.count = 1;
    nc_classify_get(0, &res, &r);
    CHECK(r.outcome == NC_FOUND && r.value && r.value->data_len == 0 && r.value->end == 0,
          "C2 a withdrawn record (empty body, end 0) is FOUND with an empty body");
    free(res.recs);
    nc_read_clear(&r);

    memset(&res, 0, sizeof(res));
    res.outcome = NODUS_DGET_EMPTY;
    res.usable = 5;
    nc_classify_get(0, &res, &r);
    CHECK(r.outcome == NC_EMPTY && !r.value, "C3 EMPTY -> EMPTY");

    memset(&res, 0, sizeof(res));
    res.outcome = NODUS_DGET_UNAVAILABLE;
    res.reason = KAD_REASON_BUSY;
    nc_classify_get(0, &res, &r);
    CHECK(r.outcome == NC_UNREADABLE && r.why == NC_WHY_BUSY, "C4 UNAVAILABLE(busy) -> UNREADABLE(busy), never EMPTY");
    res.reason = KAD_REASON_LOOKUP_CUT;
    nc_classify_get(0, &res, &r);
    CHECK(r.outcome == NC_UNREADABLE && r.why == NC_WHY_LOOKUP_CUT, "C4b UNAVAILABLE(lookup cut) -> UNREADABLE(lookup_cut)");
    res.reason = 0;
    nc_classify_get(0, &res, &r);
    CHECK(r.outcome == NC_UNREADABLE && r.why == NC_WHY_UNAVAILABLE, "C4c UNAVAILABLE -> UNREADABLE(unavailable)");

    memset(&res, 0, sizeof(res));
    res.outcome = NODUS_DGET_FOUND;
    res.expired = 2;
    nc_classify_get(0, &res, &r);
    CHECK(r.outcome == NC_UNREADABLE && r.why == NC_WHY_EXPIRED_HERE && !r.value,
          "C5 FOUND with every record expired by this clock -> UNREADABLE(expired_here), neither EMPTY nor found");

    memset(&res, 0, sizeof(res));
    nc_classify_get(NODUS_ERR_TIMEOUT, &res, &r);
    CHECK(r.outcome == NC_UNREADABLE && r.why == NC_WHY_TIMEOUT, "C6 COULD NOT + TIMEOUT -> UNREADABLE(timeout)");
    nc_classify_get(NODUS_ERR_PROTOCOL_ERROR, &res, &r);
    CHECK(r.outcome == NC_UNREADABLE && r.why == NC_WHY_UNDECODABLE,
          "C7 PROTOCOL_ERROR (undecodable, F1) -> UNREADABLE, never EMPTY");
    nc_classify_get(0, &res, &r);
    CHECK(r.outcome == NC_UNREADABLE && r.why == NC_WHY_UNDECODABLE,
          "C7b COULD NOT with rc 0 (a record not authentic or not asked for) -> UNREADABLE(undecodable)");
    nc_classify_get(-1, NULL, &r);
    CHECK(r.outcome == NC_UNREADABLE && r.why == NC_WHY_NOT_CONNECTED, "C8 -1, no result -> UNREADABLE(not_connected)");
    nc_classify_get(NODUS_ERR_RATE_LIMITED, &res, &r);
    CHECK(r.outcome == NC_UNREADABLE && r.why == NC_WHY_NODE_ERROR, "C9 node error -> UNREADABLE(node_error)");
    res.node_error = NODUS_ERR_RATE_LIMITED;
    nc_classify_get(0, &res, &r);
    CHECK(r.outcome == NC_UNREADABLE && r.why == NC_WHY_NODE_ERROR, "C9b an error frame -> UNREADABLE(node_error)");
}

/* The old A1-A5 (nc_classify_all: a get_all answer counted as partial, with
 * wrong-owner / bad-signature counters) described reads that do not exist
 * on the new DHT: a record that is not authentic or not asked for makes the
 * whole answer COULD NOT in the library (nodus_dget_result_t, plan 4.7), and
 * an OPEN key is read to its end (plan 9.3a, test_nc_fault_matrix). They are
 * replaced by C5-C9 above and the fault-matrix cases. */

static const char *PIN_A =
    "03499d1fae35f9e9aaf60a1c3f18d8c7d1ffa49f2c65bd4b6a531bdf8ef92c21c90bf5e64f29fb0b9f689ac20e7dc9df418784c788ffc43c735c9b38253038e0";
static const char *PIN_B =
    "fd429639366cbc41d98db7603d51166ed5542d2d161cf69ff1ab6dbe80176197dca892177f95cdb4757073531588bf63c7d3b91f6f016e0035272068de74b35c";

static void test_servers(void) {
    char json[2048], why[128];
    nc_servers_t s;

    snprintf(json, sizeof(json),
             "{\"format\":\"nodus-connect-servers\",\"version\":1,\"entries\":["
             "{\"kind\":\"validator-checkpoint\",\"pin\":\"%s\",\"host\":\"10.0.0.2\",\"port\":443},"
             "{\"kind\":\"dht-node\",\"pin\":\"%s\",\"host\":\"10.0.0.9\",\"port\":443},"
             "{\"kind\":\"validator-checkpoint\",\"pin\":\"%s\"}]}", PIN_A, PIN_B, PIN_B);
    int rc = nc_servers_parse(json, &s, why, sizeof(why));
    CHECK(rc == 0 && s.n_endpoints == 1 && s.n_pins == 2 && s.skipped_kinds == 1 &&
          strcmp(s.endpoints[0].ip, "10.0.0.2") == 0 && s.endpoints[0].port == 443,
          "S1 valid list: endpoint, address-less pin, unknown kind skipped");

    snprintf(json, sizeof(json),
             "{\"format\":\"nodus-connect-servers\",\"version\":1,\"entries\":["
             "{\"kind\":\"validator-checkpoint\",\"pin\":\"%s\",\"host\":\"10.0.0.3\",\"port\":443},"
             "{\"kind\":\"validator-checkpoint\",\"pin\":\"%s\",\"host\":\"10.0.0.2\",\"port\":443}]}",
             PIN_A, PIN_B);
    rc = nc_servers_parse(json, &s, why, sizeof(why));
    CHECK(rc == 0 && s.n_endpoints == 2 && strcmp(s.endpoints[0].ip, "10.0.0.3") == 0,
          "S2 list order kept (D8)");

    CHECK(nc_servers_parse("{\"format\":\"x\",\"version\":1,\"entries\":[]}", &s, why, sizeof(why)) == -1,
          "S3 unknown format refused");
    CHECK(nc_servers_parse("{\"format\":\"nodus-connect-servers\",\"version\":2,\"entries\":[]}", &s, why, sizeof(why)) == -1,
          "S4 unknown version refused");
    snprintf(json, sizeof(json),
             "{\"format\":\"nodus-connect-servers\",\"version\":1,\"entries\":["
             "{\"kind\":\"validator-checkpoint\",\"pin\":\"%s\",\"host\":\"10.0.0.2\",\"port\":443},"
             "{\"kind\":\"validator-checkpoint\",\"pin\":\"%s\"}]}", PIN_A, PIN_A);
    CHECK(nc_servers_parse(json, &s, why, sizeof(why)) == -1, "S5 duplicate pin refused");
    snprintf(json, sizeof(json),
             "{\"format\":\"nodus-connect-servers\",\"version\":1,\"entries\":["
             "{\"kind\":\"validator-checkpoint\",\"pin\":\"%s\"}]}", PIN_A);
    CHECK(nc_servers_parse(json, &s, why, sizeof(why)) == -1, "S6 no endpoint = connects nowhere, refused");
    snprintf(json, sizeof(json),
             "{\"format\":\"nodus-connect-servers\",\"version\":1,\"entries\":["
             "{\"kind\":\"validator-checkpoint\",\"pin\":\"%s\",\"host\":\"10.0.0.256\",\"port\":443}]}", PIN_A);
    CHECK(nc_servers_parse(json, &s, why, sizeof(why)) == -1, "S7 invalid IPv4 refused");
}

static void test_salt_choice(void) {
    uint8_t a[NC_SALT_LEN], b[NC_SALT_LEN], c[NC_SALT_LEN], z[NC_SALT_LEN];
    memset(a, 0xaa, sizeof(a));
    memset(b, 0xbb, sizeof(b));
    memset(z, 0, sizeof(z));
    bool rep = false;
    uint8_t ha[64], hb[64];
    qgp_sha3_512(a, NC_SALT_LEN, ha);
    qgp_sha3_512(b, NC_SALT_LEN, hb);
    const uint8_t *lower = memcmp(ha, hb, 64) <= 0 ? a : b;

    CHECK(nc_salt_choose(a, a, c, &rep) == NC_SALT_KEEP_LOCAL && !rep &&
          memcmp(c, a, NC_SALT_LEN) == 0, "R1 equal -> keep, no republish");
    nc_salt_choice_t ch = nc_salt_choose(a, b, c, &rep);
    CHECK(rep && memcmp(c, lower, NC_SALT_LEN) == 0 &&
          ch == (lower == a ? NC_SALT_KEEP_LOCAL : NC_SALT_TAKE_DHT),
          "R2 differ -> lower SHA3-512 wins");
    CHECK(nc_salt_choose(NULL, b, c, &rep) == NC_SALT_TAKE_DHT && !rep &&
          memcmp(c, b, NC_SALT_LEN) == 0, "R3 DHT only -> take DHT");
    CHECK(nc_salt_choose(a, NULL, c, &rep) == NC_SALT_KEEP_LOCAL && rep,
          "R4 local only -> keep, republish wanted (web cannot)");
    CHECK(nc_salt_choose(z, NULL, c, &rep) == NC_SALT_NONE, "R5 all-zero local = unset");
}

/* K1-K12 (web 0.1.89): nc_plaintext_kind — the app receiver's classes
 * (messenger_transport.c :733-808, chat_screen.dart cards) with reactions
 * and delete notices now named, and nc_plaintext_is_chat agreeing with it. */
static int kind_of(const char *s) {
    return nc_plaintext_kind((const uint8_t *)s, strlen(s));
}
static void test_kinds(void) {
    const char *t64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    char react[256], bad_hex[256], short_t[256];
    snprintf(react, sizeof(react), "{\"target\":\"%s\",\"emoji\":\"x\",\"op\":\"add\"}", t64);
    snprintf(bad_hex, sizeof(bad_hex), "{\"target\":\"%.63sg\",\"emoji\":\"x\",\"op\":\"add\"}", t64);
    snprintf(short_t, sizeof(short_t), "{\"target\":\"%.63s\",\"emoji\":\"x\",\"op\":\"remove\"}", t64);
    CHECK(kind_of("hello") == NC_MSG_CHAT, "K1 plain text: chat");
    CHECK(kind_of(react) == NC_MSG_REACTION, "K2 reaction (64-hex target, op add): reaction");
    CHECK(kind_of(bad_hex) == NC_MSG_CHAT, "K3 target with a non-hex char: chat, as the app");
    CHECK(kind_of(short_t) == NC_MSG_CHAT, "K4 63-char target: chat");
    CHECK(kind_of("{\"type\":\"delete\",\"action\":0,\"hashes\":[]}") == NC_MSG_DELETE, "K5 delete notice: delete");
    CHECK(kind_of("{\"type\":\"call_signal\"}") == 0, "K6 call signal: other");
    CHECK(kind_of("{\"type\":\"group_invite\"}") == 0 && kind_of("{\"type\":\"groupinvite\"}") == 0, "K7 group invite: other");
    CHECK(kind_of("{\"type\":\"media_ref\"}") == 0 &&
          kind_of("{\"type\":\"image_attachment\"}") == 0, "K8 media card payloads: other");
    CHECK(kind_of("{\"type\":\"token_transfer\",\"amount\":\"1\"}") == NC_MSG_TRANSFER &&
          kind_of("{\"type\":7}") == NC_MSG_CHAT, "K13 token_transfer (string type): payment card");
    char r_del[320], r_call[320], r_inv[320], r_card[320];
    snprintf(r_del, sizeof(r_del), "{\"type\":\"delete\",\"target\":\"%s\",\"op\":\"add\",\"hashes\":[]}", t64);
    snprintf(r_call, sizeof(r_call), "{\"type\":\"call_signal\",\"target\":\"%s\",\"op\":\"add\"}", t64);
    snprintf(r_inv, sizeof(r_inv), "{\"type\":\"group_invite\",\"target\":\"%s\",\"op\":\"add\"}", t64);
    snprintf(r_card, sizeof(r_card), "{\"type\":\"token_transfer\",\"target\":\"%s\",\"op\":\"add\"}", t64);
    CHECK(kind_of(r_del) == NC_MSG_DELETE && kind_of(r_call) == 0 && kind_of(r_inv) == 0 &&
          kind_of(r_card) == NC_MSG_REACTION,
          "K14 reaction fields + a type: delete / call / invite win, a card stays a reaction (app order)");
    CHECK(kind_of("{\"type\":\"something\"}") == NC_MSG_CHAT, "K9 unknown JSON type: chat");
    CHECK(nc_plaintext_kind((const uint8_t *)"", 0) == -1 && nc_plaintext_kind(NULL, 3) == -1, "K10 empty / NULL: unknown");
    const uint8_t nul_cut[] = { 'h', 'i', 0, '{', '}' };
    CHECK(nc_plaintext_kind(nul_cut, sizeof(nul_cut)) == NC_MSG_CHAT, "K11 text read up to its first NUL");
    CHECK(nc_plaintext_is_chat((const uint8_t *)"hello", 5) == 1 &&
          nc_plaintext_is_chat((const uint8_t *)react, strlen(react)) == 0 &&
          nc_plaintext_is_chat((const uint8_t *)"{\"type\":\"delete\"}", 17) == 0 &&
          nc_plaintext_is_chat((const uint8_t *)"", 0) == -1, "K12 nc_plaintext_is_chat agrees with the kind");
}

int main(void) {
    printf("=== Nodus Connect: pure classifier tests ===\n");
    test_labels();
    test_one();
    test_servers();
    test_salt_choice();
    test_kinds();
    printf("=== Results: %d passed, %d failed ===\n", passed, failed);
    return failed ? 1 : 0;
}
