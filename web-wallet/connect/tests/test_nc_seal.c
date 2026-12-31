/**
 * Nodus Connect — the seal of contact requests and of the salt agreement
 * record: nc_hpke.c, nc_requests.c and nc_salt.c against an outside vector and
 * an independent oracle's vectors (plan docs/plans/approved/2026-12-23-contact-
 * request-privacy.md, section 8.2: T-1 to T-5, T-11).
 *
 * Built with -DNC_HPKE_TEST and AddressSanitizer + UBSan: the three sources
 * are compiled INTO this program (as test_nc_rules does), so the code under
 * test is instrumented and has the test-only entries (fixed KEM randomness,
 * the intermediate values, the failing step, associated data and sequence
 * number). The shipped objects (nc_core, the browser module) have none of them.
 * The three old codecs (contact request, salt agreement, KEM wrap) are linked
 * into this program only, for T-4 and T-5; the Connect build does not contain
 * them.
 *
 * Usage:   test_nc_seal            T-1, then (only if T-1 passed) T-2 to T-5
 *          test_nc_seal t1         T-1 alone
 * T-1 is the gate: the program stops after T-1 when it failed.
 *
 * Inputs (read at run time, both fixtures are read-only):
 *   web-wallet/test/fixtures/hpke_mlkem1024_a2.json   the outside vector A.2 of
 *       draft-ietf-hpke-pq-03 (ML-KEM-1024, HKDF-SHA384, AES-256-GCM)
 *   web-wallet/test/fixtures/connect_seal_kat.json    the oracle's vectors for
 *       our own formats (section 5)
 *
 * What it proves:
 *   T-1  from the 64-byte skRm of A.2: the key pair (pkRm), the decapsulation
 *        of `enc` (the shared secret), our key schedule (key, base_nonce), and
 *        all ten encryptions of the vector through the test entries of
 *        nc_hpke.c (associated data, sequence number) sealed and opened.
 *        NOT covered: the step from ikmR to skRm (its function is defined in
 *        the draft's unpinned base; Connect derives its keys another way);
 *        exporter_secret and the exports (single-shot has no exporter);
 *        encapsulation itself (the draft gives no randomness: the existing
 *        NIST vectors of messenger/tests/fixtures/mlkem cover it, and T-2
 *        compares encapsulations with fixed randomness); the first encryption
 *        carries associated data "Count-0", which single-shot never uses, so
 *        the single-shot path is compared in T-2.
 *   T-2  every fresh body of the oracle, built byte for byte with its fixed
 *        randomness through nc_request_test_seal_plain / nc_request_build /
 *        nc_salt_build, with every intermediate value of 5.4 (shared secret,
 *        key, nonce) compared; every body of the oracle opened and classed.
 *   T-3  refused: a body copied under another writer, the wrong recipient,
 *        a body sealed to a stand-in key and to a REAL round-3 key pair of
 *        kyber_r3_legacy.c, each single field changed, length +-1, every rule
 *        of 5.3 broken (sealed correctly, so it reaches the plaintext check);
 *        each paired with its unbroken twin, which opens in the same run.
 *        Agreement: a copied seal, swapped seals, a writer that is neither the
 *        reader nor the contact (refused before any decapsulation).
 *   T-4  the old formats (both lengths, request and acceptance, and a real
 *        body built with the old codec) are `old_format`, never opened.
 *   T-5  a new request body given to the old codec is refused; a new
 *        agreement body given to the old packet check is BAD_SIZE.
 *   T-11 (target test_nc_seal_nobind, -DNC_HPKE_TEST_NO_BIND: info = tag only)
 *        the negative control: the copied bodies now OPEN. It passes only if
 *        they do, which shows T-3 really checks the binding.
 *
 * How it can lie: oracle and code could share a wrong reading of section 5
 * (separate authors); a refused case could be refused for another reason than
 * intended (each is paired with its twin, and rule cases carry the step: they
 * must reach the plaintext check); the old codec in the tree stands for the
 * released one (git diff e1e896927 on those files must be empty); the real
 * round-3 key is generated here, not taken from a released app.
 * Leaves nothing behind. Parameters: default build + the flags above.
 */

#include "nc_core.h"
#include "nc_hpke.h"
#include "codec/salt_agreement_codec.h"
#include "dht/shared/dht_contact_request.h"
#include "codec/contact_request_codec.h"
#include "crypto/enc/kyber_r3_legacy.h"
#include "crypto/hash/qgp_sha3.h"

#include <json-c/json.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef NC_HPKE_TEST_NO_BIND
/* the control runs only T-11; the helpers of the other tests stay compiled */
#pragma GCC diagnostic ignored "-Wunused-function"
#endif

#ifndef SEAL_KAT
#error "SEAL_KAT (connect_seal_kat.json) is defined by tests/CMakeLists.txt"
#endif
#ifndef SEAL_A2
#error "SEAL_A2 (hpke_mlkem1024_a2.json) is defined by tests/CMakeLists.txt"
#endif

static int passed, failed;
#define CHECK(cond, name) do {                                        \
    if (cond) { passed++; printf("  PASS %s\n", name); }              \
    else { failed++; printf("  FAIL %s (%s:%d)\n", name, __FILE__, __LINE__); } \
} while (0)
#define CHECKF(cond, ...) do {                                        \
    char nm_[300]; snprintf(nm_, sizeof(nm_), __VA_ARGS__);           \
    CHECK(cond, nm_);                                                 \
} while (0)

/* ── JSON and hex ────────────────────────────────────────────────────── */

static json_object *J(json_object *o, const char *k) {
    json_object *v = NULL;
    return o && json_object_object_get_ex(o, k, &v) && !json_object_is_type(v, json_type_null) ? v : NULL;
}
static const char *S(json_object *o, const char *k) {
    json_object *v = J(o, k);
    return v && json_object_is_type(v, json_type_string) ? json_object_get_string(v) : NULL;
}
static int hexval(char c) {
    return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}
/* hex -> a malloc'd buffer; *n = length; NULL when absent or not hex */
static uint8_t *hexdup(const char *h, size_t *n) {
    if (!h) return NULL;
    size_t l = strlen(h);
    if (l % 2) return NULL;
    uint8_t *b = malloc(l / 2 + 1);
    if (!b) return NULL;
    for (size_t i = 0; i < l / 2; i++) {
        int a = hexval(h[2 * i]), c = hexval(h[2 * i + 1]);
        if (a < 0 || c < 0) { free(b); return NULL; }
        b[i] = (uint8_t)(a << 4 | c);
    }
    if (n) *n = l / 2;
    return b;
}
static uint8_t *Hx(json_object *o, const char *k, size_t *n) { return hexdup(S(o, k), n); }

static json_object *load(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) { printf("FATAL: cannot open %s\n", path); exit(1); }
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    char *buf = malloc((size_t)sz + 1);
    if (!buf || fread(buf, 1, (size_t)sz, f) != (size_t)sz) { printf("FATAL: read %s\n", path); exit(1); }
    buf[sz] = '\0';
    fclose(f);
    json_object *o = json_tokener_parse(buf);
    free(buf);
    if (!o) { printf("FATAL: %s is not JSON\n", path); exit(1); }
    return o;
}

/* ── T-1: the outside vector ─────────────────────────────────────────── */

static void test_t1(void) {
    printf("--- T-1 draft-ietf-hpke-pq-03 A.2 ---\n");
    json_object *root = load(SEAL_A2);
    json_object *su = J(root, "setup");
    size_t n_sk = 0, n_pk = 0, n_enc = 0, n_ss = 0, n_key = 0, n_nonce = 0, n_info = 0;
    uint8_t *skrm = Hx(su, "skRm", &n_sk), *pkrm = Hx(su, "pkRm", &n_pk), *enc = Hx(su, "enc", &n_enc),
            *ss = Hx(su, "shared_secret", &n_ss), *key = Hx(su, "key", &n_key),
            *nonce = Hx(su, "base_nonce", &n_nonce), *info = Hx(su, "info", &n_info);
    CHECK(skrm && n_sk == 64 && pkrm && n_pk == NC_HPKE_PK_LEN && enc && n_enc == NC_HPKE_ENC_LEN &&
          ss && n_ss == 32 && key && n_key == 32 && nonce && n_nonce == 12 && info && n_info > 0,
          "T-1a the vector's fields are present with their lengths");
    if (!(skrm && pkrm && enc && ss && key && nonce && info) || n_sk != 64) { failed++; goto out; }

    uint8_t pk[QGP_MLKEM1024_PUBLICKEYBYTES], sk[QGP_MLKEM1024_SECRETKEYBYTES];
    CHECK(qgp_mlkem1024_keypair_derand(pk, sk, skrm) == 0 && memcmp(pk, pkrm, n_pk) == 0,
          "T-1b the key pair from the 64-byte skRm gives pkRm");
    uint8_t ss2[32];
    CHECK(qgp_mlkem1024_decapsulate(ss2, enc, sk) == 0 && memcmp(ss2, ss, 32) == 0,
          "T-1c decapsulating enc gives the vector's shared secret");
    uint8_t k2[32], n2[12];
    CHECK(nc_hpke_test_schedule(ss, info, n_info, k2, n2) == 0 && memcmp(k2, key, 32) == 0 &&
          memcmp(n2, nonce, 12) == 0,
          "T-1d the key schedule gives the vector's key and base_nonce");

    json_object *encs = J(root, "encryptions");
    size_t ne = encs ? json_object_array_length(encs) : 0;
    CHECK(ne >= 1, "T-1e the vector has encryptions");
    for (size_t i = 0; i < ne; i++) {
        json_object *e = json_object_array_get_idx(encs, i);
        size_t npt = 0, naad = 0, nct = 0;
        uint8_t *pt = Hx(e, "pt", &npt), *aad = Hx(e, "aad", &naad), *ct = Hx(e, "ct", &nct);
        uint64_t seq = (uint64_t)json_object_get_int64(J(e, "sequence_number"));
        uint8_t *out_ct = malloc(npt + 16), *back = malloc(npt + 1);
        bool ok = pt && aad && ct && out_ct && back && nct == npt + 16 &&
                  nc_hpke_test_seal_aead(k2, n2, seq, aad, naad, pt, npt, out_ct) == 0 &&
                  memcmp(out_ct, ct, nct) == 0;
        CHECKF(ok, "T-1f encryption %zu (sequence %llu): our AES-256-GCM with the derived nonce equals the vector's ciphertext",
               i, (unsigned long long)seq);
        ok = pt && back && ct && nc_hpke_test_open_aead(k2, n2, seq, aad, naad, ct, nct, back) == NC_HPKE_OPENED &&
             memcmp(back, pt, npt) == 0;
        CHECKF(ok, "T-1g encryption %zu: opens to the vector's plaintext", i);
        if (ct && nct > 0) {
            ct[nct - 1] ^= 1;
            CHECKF(nc_hpke_test_open_aead(k2, n2, seq, aad, naad, ct, nct, back) == NC_HPKE_REFUSED,
                   "T-1h encryption %zu: a changed tag is REFUSED, not a local failure", i);
        }
        free(pt); free(aad); free(ct); free(out_ct); free(back);
    }
out:
    free(skrm); free(pkrm); free(enc); free(ss); free(key); free(nonce); free(info);
    json_object_put(root);
}

/* ── identities of the oracle ────────────────────────────────────────── */

typedef struct {
    char       name[8];
    uint8_t    fp[64];
    char       fp_hex[129];
    nodus_key_t key;
    nc_keys_t *keys;      /* fingerprint + ML-KEM pair only: all the code under test reads */
    nc_peer_t *peer;
} ident_t;

static ident_t g_id[8];
static int g_nid;

static const ident_t *ident(const char *name) {
    for (int i = 0; i < g_nid; i++) if (strcmp(g_id[i].name, name) == 0) return &g_id[i];
    printf("FATAL: identity %s\n", name ? name : "(null)");
    exit(1);
}

static void load_idents(json_object *kat) {
    json_object *ids = J(kat, "identities");
    for (size_t i = 0; ids && i < json_object_array_length(ids) && g_nid < 8; i++) {
        json_object *o = json_object_array_get_idx(ids, i);
        ident_t *d = &g_id[g_nid++];
        snprintf(d->name, sizeof(d->name), "%s", S(o, "name"));
        size_t n = 0, npk = 0, nsk = 0;
        uint8_t *fp = Hx(o, "fp", &n), *pk = Hx(o, "mlkem_pk", &npk), *sk = Hx(o, "mlkem_sk", &nsk);
        if (!fp || n != 64 || !pk || npk != 1568 || !sk || nsk != 3168) { printf("FATAL: identity fields\n"); exit(1); }
        memcpy(d->fp, fp, 64);
        for (int j = 0; j < 64; j++) snprintf(d->fp_hex + 2 * j, 3, "%02x", fp[j]);
        nc_fp_parse(d->fp_hex, &d->key);
        d->keys = calloc(1, sizeof(*d->keys));
        d->peer = calloc(1, sizeof(*d->peer));
        memcpy(d->keys->fp, d->fp_hex, 129);
        memcpy(d->keys->mlkem_pk, pk, 1568);
        memcpy(d->keys->mlkem_sk, sk, 3168);
        memcpy(d->peer->fp, d->fp_hex, 129);
        memcpy(d->peer->mlkem_pk, pk, 1568);
        d->peer->has_mlkem = true;
        free(fp); free(pk); free(sk);
    }
}

/* ── request cases ───────────────────────────────────────────────────── */

static const char *req_class(nc_req_open_t r) {
    switch (r) {
    case NC_REQ_OPEN_OK: return "opened";
    case NC_REQ_OPEN_WITHDRAWN: return "withdrawn";
    case NC_REQ_OPEN_OLD: return "old_format";
    case NC_REQ_OPEN_REFUSED: case NC_REQ_OPEN_BAD_RULE: return "bad_request";
    default: return "local";
    }
}

/* one body, opened as its `open` object says: the class, and for an opened
 * body its fields against expect.fields */
static const char *open_request_case(json_object *c, nc_request_t *out, nc_req_open_t *raw) {
    json_object *op = J(c, "open");
    const ident_t *rcp = ident(S(op, "recipient")), *wr = ident(S(op, "writer"));
    size_t n = 0;
    uint8_t *body = Hx(c, "body", &n);
    nc_req_open_t r = nc_request_open(rcp->keys, &wr->key, body ? body : (const uint8_t *)"", body ? n : 0, out);
    free(body);
    if (raw) *raw = r;
    return req_class(r);
}

static json_object *find_case(json_object *arr, const char *name) {
    for (size_t i = 0; i < json_object_array_length(arr); i++) {
        json_object *c = json_object_array_get_idx(arr, i);
        if (strcmp(S(c, "name"), name) == 0) return c;
    }
    return NULL;
}

static void check_fields(json_object *c, const nc_request_t *q) {
    json_object *f = J(J(c, "expect"), "fields");
    const char *name = S(c, "name");
    size_t ns = 0, na = 0, nn = 0;
    uint8_t *salt = Hx(f, "salt", &ns), *ans = Hx(f, "answers", &na), *note = Hx(f, "note", &nn);
    int kind = json_object_get_int(J(f, "kind"));
    bool ok = salt && ns == 32 && memcmp(q->salt, salt, 32) == 0 &&
              q->timestamp == (uint64_t)json_object_get_int64(J(f, "time")) &&
              q->is_acceptance == (kind == 2) && q->has_salt;
    CHECKF(ok, "T-2 %s: kind, time and salt read back", name);
    if (kind == 2) {
        CHECKF(ans && na == 32 && q->has_answers && memcmp(q->answers, ans, 32) == 0 &&
               strcmp(q->message, NC_CONTACT_ACCEPTED_MSG) == 0,
               "T-2 %s: the acceptance names the request it answers; the fixed text", name);
    } else {
        CHECKF(!q->has_answers && note && strlen(q->message) == nn && memcmp(q->message, note, nn) == 0,
               "T-2 %s: the note reads back byte for byte, no answered salt", name);
    }
    free(salt); free(ans); free(note);
}

/* A body of the oracle built again with its fixed randomness. */
static void rebuild_request(json_object *c) {
    json_object *b = J(c, "build");
    const char *name = S(c, "name");
    if (!b) return;
    const ident_t *snd = ident(S(b, "info_sender")), *rcp = ident(S(b, "recipient_key_of"));
    /* the recipient named in `info`; in one refused case it is not the person
     * whose key the body is sealed to */
    const ident_t *named = ident(S(b, "info_recipient"));
    size_t nm = 0, npl = 0, nbody = 0;
    uint8_t *m = Hx(b, "kem_randomness_m", &nm), *plain = Hx(b, "plaintext", &npl), *body = Hx(c, "body", &nbody);
    if (!m || nm != 32 || !plain || npl != NC_REQ_PLAIN_LEN || !body || nbody != NC_REQ_BODY_LEN) {
        CHECKF(0, "T-2 %s: the build fields are present", name);
        free(m); free(plain); free(body);
        return;
    }
    uint8_t *mine = NULL;
    nc_hpke_test_m = m; nc_hpke_test_m_left = 1;
    memset(&nc_hpke_test_trace, 0, sizeof(nc_hpke_test_trace));
    int rc = nc_request_test_seal_plain(snd->keys, named->fp_hex, rcp->keys->mlkem_pk, plain, &mine);
    nc_hpke_test_m_left = 0;
    CHECKF(rc == 0 && mine && memcmp(mine, body, NC_REQ_BODY_LEN) == 0,
           "T-2 %s: sealed again with the fixed randomness, the body is the oracle's byte for byte", name);
    size_t nss = 0, nk = 0, nn = 0;
    uint8_t *ss = Hx(b, "kem_shared_secret", &nss), *k = Hx(b, "key", &nk), *nonce = Hx(b, "nonce", &nn);
    CHECKF(ss && k && nonce && memcmp(nc_hpke_test_trace.ss, ss, 32) == 0 &&
           memcmp(nc_hpke_test_trace.key, k, 32) == 0 && memcmp(nc_hpke_test_trace.nonce, nonce, 12) == 0,
           "T-2 %s: shared secret, key and nonce equal the oracle's", name);
    free(ss); free(k); free(nonce); free(mine);

    /* the builder itself, for the valid cases (it refuses a plaintext that breaks a rule) */
    if (strcmp(S(c, "group"), "valid") == 0) {
        json_object *f = J(J(c, "expect"), "fields");
        size_t ns = 0, na = 0, nn2 = 0;
        uint8_t *salt = Hx(f, "salt", &ns), *ans = Hx(f, "answers", &na), *note = Hx(f, "note", &nn2);
        char note_s[256];
        memset(note_s, 0, sizeof(note_s));
        if (note && nn2 <= 255) memcpy(note_s, note, nn2);
        int kind = json_object_get_int(J(f, "kind"));
        uint8_t *built = NULL;
        size_t blen = 0;
        nc_hpke_test_m = m; nc_hpke_test_m_left = 1;
        rc = nc_request_build(snd->keys, rcp->fp_hex, rcp->keys->mlkem_pk, (uint8_t)kind,
                              nn2 ? note_s : NULL, salt, kind == 2 ? ans : NULL,
                              (uint64_t)json_object_get_int64(J(f, "time")), &built, &blen);
        nc_hpke_test_m_left = 0;
        CHECKF(rc == NC_OK && built && blen == NC_REQ_BODY_LEN && memcmp(built, body, NC_REQ_BODY_LEN) == 0,
               "T-2 %s: nc_request_build with the fixed randomness gives the oracle's body", name);
        free(built); free(salt); free(ans); free(note);
    }
    free(m); free(plain); free(body);
}

/* Every value between the shared secret and the key, against the oracle's
 * check values (plan 5.4 and 5.6: a request, an acceptance, both seals of an
 * agreement record). Fails when a label, a length or an order of the key
 * schedule changes, and names the step. */
static void test_schedule_steps(json_object *kat) {
    static const char *const SET[] = { "request", "acceptance", "agreement_writer_seal", "agreement_other_seal" };
    json_object *all = J(kat, "plan_check_values");
    printf("--- T-2: the steps of the key schedule ---\n");
    for (size_t i = 0; i < sizeof(SET) / sizeof(SET[0]); i++) {
        json_object *v = all ? J(all, SET[i]) : NULL;
        size_t nss = 0, ninfo = 0;
        uint8_t *ss = v ? Hx(v, "shared_secret", &nss) : NULL, *info = v ? Hx(v, "info", &ninfo) : NULL;
        uint8_t key[32], nonce[12];
        memset(&nc_hpke_test_trace, 0, sizeof(nc_hpke_test_trace));
        CHECKF(ss && nss == 32 && info && nc_hpke_test_schedule(ss, info, ninfo, key, nonce) == 0,
               "T-2 %s: the schedule runs on the oracle's secret and info", SET[i]);
        const nc_hpke_trace_t *t = &nc_hpke_test_trace;
        struct { const char *name; const uint8_t *got; size_t n; } step[] = {
            { "psk_id_hash", t->psk_id_hash, sizeof(t->psk_id_hash) },
            { "info_hash", t->info_hash, sizeof(t->info_hash) },
            { "context", t->ctx, sizeof(t->ctx) },
            { "secret", t->secret, sizeof(t->secret) },
            { "key", key, sizeof(key) },
            { "nonce", nonce, sizeof(nonce) },
        };
        for (size_t j = 0; j < sizeof(step) / sizeof(step[0]); j++) {
            size_t n = 0;
            uint8_t *want = v ? Hx(v, step[j].name, &n) : NULL;
            CHECKF(want && n == step[j].n && memcmp(want, step[j].got, n) == 0,
                   "T-2 %s: %s equals the oracle's", SET[i], step[j].name);
            free(want);
        }
        free(ss); free(info);
    }
}

static void test_requests_kat(json_object *kat) {
    printf("--- T-2 / T-3 / T-4: request bodies of the oracle ---\n");
    json_object *cases = J(kat, "request_cases");
    size_t n = json_object_array_length(cases);
    int opened = 0;
    for (size_t i = 0; i < n; i++) {
        json_object *c = json_object_array_get_idx(cases, i);
        const char *name = S(c, "name"), *want = S(J(c, "expect"), "result"), *step = S(J(c, "expect"), "step");
        nc_request_t q;
        memset(&q, 0, sizeof(q));
        nc_req_open_t raw;
        const char *got = open_request_case(c, &q, &raw);
        CHECKF(strcmp(got, want) == 0, "T-3 %s: %s (got %s)", name, want, got);
        if (strcmp(want, "bad_request") == 0 && step && strcmp(step, "plaintext") == 0)
            CHECKF(raw == NC_REQ_OPEN_BAD_RULE,
                   "T-3 %s: sealed correctly, so it reaches the plaintext check and breaks a rule there", name);
        if (strcmp(want, "bad_request") == 0 && step && strcmp(step, "plaintext") != 0)
            CHECKF(raw == NC_REQ_OPEN_REFUSED, "T-3 %s: refused before the plaintext check", name);
        if (strcmp(want, "opened") == 0) { check_fields(c, &q); opened++; }
        /* the twin, unbroken, opens in the same run */
        const char *twin = S(c, "twin");
        if (twin) {
            json_object *t = find_case(cases, twin);
            nc_request_t tq;
            memset(&tq, 0, sizeof(tq));
            const char *tg = t ? open_request_case(t, &tq, NULL) : "missing";
            CHECKF(t && (strcmp(tg, "opened") == 0 || strcmp(tg, "old_format") == 0),
                   "T-3 %s: its twin %s opens in the same run (%s)", name, twin, tg);
        }
        rebuild_request(c);
    }
    CHECK(opened >= 8, "T-2 the oracle's valid requests and acceptances were all opened");
}

/* ── agreement cases ─────────────────────────────────────────────────── */

static const char *salt_class(nc_salt_pkt_t r) {
    switch (r) {
    case NC_SALT_PKT_OK: return "opened";
    case NC_SALT_PKT_OLD: return "old_packet";
    case NC_SALT_PKT_BAD_SIZE: case NC_SALT_PKT_REFUSED: return "not_openable";
    default: return "local";
    }
}

static nc_salt_pkt_t open_agreement_case(json_object *c, uint8_t salt[32]) {
    json_object *op = J(c, "open");
    const ident_t *rd = ident(S(op, "reader")), *wr = ident(S(op, "writer")), *ct = ident(S(op, "contact"));
    size_t n = 0;
    uint8_t *body = Hx(c, "body", &n);
    nc_salt_pkt_t r = nc_salt_packet_check(rd->keys, ct->peer, &wr->key, body ? body : (const uint8_t *)"", body ? n : 0, salt);
    free(body);
    return r;
}

static void test_agreement_kat(json_object *kat) {
    printf("--- T-2 / T-3 / T-4: agreement bodies of the oracle ---\n");
    json_object *cases = J(kat, "agreement_cases");
    for (size_t i = 0; i < json_object_array_length(cases); i++) {
        json_object *c = json_object_array_get_idx(cases, i);
        const char *name = S(c, "name"), *want = S(J(c, "expect"), "result");
        uint8_t salt[32];
        nc_salt_pkt_t r = open_agreement_case(c, salt);
        CHECKF(strcmp(salt_class(r), want) == 0, "T-3 %s: %s (got %s)", name, want, salt_class(r));
        if (strcmp(want, "opened") == 0) {
            size_t ns = 0;
            uint8_t *exp = Hx(J(c, "expect"), "salt", &ns);
            CHECKF(exp && ns == 32 && memcmp(exp, salt, 32) == 0, "T-2 %s: the salt read back", name);
            free(exp);
        }
        const char *twin = S(c, "twin");
        if (twin) {
            json_object *t = find_case(cases, twin);
            uint8_t ts[32];
            /* the twin of a cut-short old packet is the old packet itself: it is
             * recognised, not opened. Every other twin must open. */
            nc_salt_pkt_t tr = t ? open_agreement_case(t, ts) : NC_SALT_PKT_LOCAL;
            bool old_twin = t && strcmp(S(J(t, "expect"), "result"), "old_packet") == 0;
            CHECKF(t && tr == (old_twin ? NC_SALT_PKT_OLD : NC_SALT_PKT_OK),
                   "T-3 %s: its twin %s is %s in the same run", name, twin, old_twin ? "recognised as an old packet" : "opened");
        }
        /* the builder, for a record the writer builds in the natural way */
        json_object *b = J(c, "build");
        if (b && strcmp(S(c, "group"), "valid") == 0) {
            json_object *seals = J(b, "seals");
            const ident_t *w = ident(S(b, "info_writer")), *o = ident(S(b, "info_other"));
            size_t nm1 = 0, nm2 = 0, nsl = 0, nbody = 0;
            uint8_t m[64];
            uint8_t *m1 = Hx(json_object_array_get_idx(seals, 0), "kem_randomness_m", &nm1);
            uint8_t *m2 = Hx(json_object_array_get_idx(seals, 1), "kem_randomness_m", &nm2);
            uint8_t *pl = Hx(json_object_array_get_idx(seals, 0), "plaintext", &nsl);
            uint8_t *body = Hx(c, "body", &nbody);
            if (m1 && m2 && pl && body && nm1 == 32 && nm2 == 32 && nsl == 32) {
                memcpy(m, m1, 32); memcpy(m + 32, m2, 32);
                uint8_t *built = NULL;
                size_t blen = 0;
                nc_hpke_test_m = m; nc_hpke_test_m_left = 2;
                int rc = nc_salt_build(w->keys, o->peer, pl, &built, &blen);
                nc_hpke_test_m_left = 0;
                CHECKF(rc == NC_OK && blen == NC_SALT_BODY_LEN && nbody == blen && memcmp(built, body, blen) == 0,
                       "T-2 %s: nc_salt_build with the fixed randomness gives the oracle's body byte for byte", name);
                free(built);
            } else CHECKF(0, "T-2 %s: build fields", name);
            free(m1); free(m2); free(pl); free(body);
        }
    }
}

/* ── real keys: round trips, the cases the oracle does not hold ──────── */

static const char *WORDS_A =
    "abandon abandon abandon abandon abandon abandon abandon abandon "
    "abandon abandon abandon abandon abandon abandon abandon abandon "
    "abandon abandon abandon abandon abandon abandon abandon art";
static const char *WORDS_B =
    "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo "
    "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote";
static const char *WORDS_X =
    "absurd amount doctor acoustic avoid letter advice cage "
    "absurd amount doctor acoustic avoid letter advice cage "
    "absurd amount doctor acoustic avoid letter advice comic";

static nc_peer_t *peer_of(const nc_keys_t *k) {
    nc_peer_t *p = calloc(1, sizeof(*p));
    memcpy(p->fp, k->fp, NC_FP_HEX_LEN + 1);
    memcpy(p->dsa_pk, k->id.pk.bytes, sizeof(p->dsa_pk));
    memcpy(p->mlkem_pk, k->mlkem_pk, sizeof(p->mlkem_pk));
    p->has_mlkem = true;
    return p;
}

static nodus_key_t key_of(const nc_keys_t *k) {
    nodus_key_t x;
    nc_fp_parse(k->fp, &x);
    return x;
}

static void test_real(void) {
    printf("--- T-3 / T-4 / T-5 with real keys ---\n");
    nc_keys_t *A = calloc(1, sizeof(*A)), *B = calloc(1, sizeof(*B)), *X = calloc(1, sizeof(*X));
    if (nc_keys_from_words(WORDS_A, A) || nc_keys_from_words(WORDS_B, B) || nc_keys_from_words(WORDS_X, X)) {
        printf("FATAL: keys\n");
        exit(1);
    }
    nodus_key_t ka = key_of(A), kx = key_of(X);
    uint8_t salt[32], ans[32];
    memset(salt, 0x5c, 32);
    memset(ans, 0x6d, 32);
    uint8_t *body = NULL, *acc = NULL;
    size_t len = 0, alen = 0;
    const uint64_t T = 1791500000ULL;

    CHECK(nc_request_build(A, B->fp, B->mlkem_pk, NC_REQ_KIND_REQUEST, "héllo", salt, NULL, T, &body, &len) == NC_OK &&
          len == NC_REQ_BODY_LEN, "R1 a request is built: 1,929 bytes");
    nc_request_t q;
    CHECK(nc_request_open(B, &ka, body, len, &q) == NC_REQ_OPEN_OK && !q.is_acceptance &&
          strcmp(q.message, "héllo") == 0 && q.timestamp == T && memcmp(q.salt, salt, 32) == 0 &&
          strcmp(q.sender_fp, A->fp) == 0,
          "R1b B opens it; the sender is the record's writer");
    CHECK(nc_request_open(B, &kx, body, len, &q) == NC_REQ_OPEN_REFUSED,
          "R2 the same body under another writer's entry does not open");
    CHECK(nc_request_open(X, &ka, body, len, &q) == NC_REQ_OPEN_REFUSED,
          "R3 another recipient's key does not open it");
    CHECK(nc_request_build(B, A->fp, A->mlkem_pk, NC_REQ_KIND_ACCEPT, NULL, salt, ans, T, &acc, &alen) == NC_OK,
          "R4 an acceptance is built");
    nodus_key_t kb = key_of(B);
    CHECK(nc_request_open(A, &kb, acc, alen, &q) == NC_REQ_OPEN_OK && q.is_acceptance && q.has_answers &&
          memcmp(q.answers, ans, 32) == 0 && strcmp(q.message, NC_CONTACT_ACCEPTED_MSG) == 0,
          "R4b A opens it: the fixed text and the answered salt");
    uint8_t *x = NULL; size_t xl = 0;
    uint8_t zero[32] = { 0 };
    CHECK(nc_request_build(A, B->fp, B->mlkem_pk, NC_REQ_KIND_REQUEST, "x", zero, NULL, T, &x, &xl) == NC_ERR_ARG && !x &&
          nc_request_build(A, B->fp, B->mlkem_pk, NC_REQ_KIND_ACCEPT, NULL, salt, zero, T, &x, &xl) == NC_ERR_ARG &&
          nc_request_build(A, B->fp, B->mlkem_pk, NC_REQ_KIND_ACCEPT, "note", salt, ans, T, &x, &xl) == NC_ERR_ARG &&
          nc_request_build(A, B->fp, B->mlkem_pk, NC_REQ_KIND_REQUEST, "x", salt, ans, T, &x, &xl) == NC_ERR_ARG &&
          nc_request_build(A, B->fp, B->mlkem_pk, NC_REQ_KIND_REQUEST, "x", salt, NULL, 0, &x, &xl) == NC_ERR_ARG &&
          nc_request_build(A, B->fp, B->mlkem_pk, NC_REQ_KIND_REQUEST, "\xff", salt, NULL, T, &x, &xl) == NC_ERR_ARG,
          "R5 refused at build: all-zero salt or answered salt, a note with an acceptance, answers with a request, time 0, a note that is not UTF-8");
    {
        char longnote[300];
        memset(longnote, 'a', sizeof(longnote) - 1);
        longnote[299] = '\0';
        CHECK(nc_request_build(A, B->fp, B->mlkem_pk, NC_REQ_KIND_REQUEST, longnote, salt, NULL, T, &x, &xl) == NC_ERR_ARG,
              "R5b a note over 255 bytes is refused");
        longnote[255] = '\0';
        CHECK(nc_request_build(A, B->fp, B->mlkem_pk, NC_REQ_KIND_REQUEST, longnote, salt, NULL, T, &x, &xl) == NC_OK &&
              xl == NC_REQ_BODY_LEN, "R5c a note of exactly 255 bytes is built");
        free(x);
    }

    /* a body sealed to a REAL round-3 key pair (kyber_r3_legacy.c) does not
     * open with the ML-KEM key of the same account */
    {
        uint8_t r3pk[KYBER_R3_PUBLICKEYBYTES], r3sk[KYBER_R3_SECRETKEYBYTES];
        uint8_t *r3 = NULL;
        size_t r3l = 0;
        int rc = kyber_r3_keypair(r3pk, r3sk);
        rc = rc == 0 ? nc_request_build(A, B->fp, r3pk, NC_REQ_KIND_REQUEST, "r3", salt, NULL, T, &r3, &r3l) : -9;
        CHECK(rc == NC_OK, "R6 a body is sealed to a real round-3 public key (it has the size of an ML-KEM key)");
        CHECK(rc == NC_OK && nc_request_open(B, &ka, r3, r3l, &q) == NC_REQ_OPEN_REFUSED,
              "R6b B's ML-KEM key does not open it: refused, not a local failure");
        free(r3);
    }

    /* the own key failing its hash check is a LOCAL failure, never "a bad request" */
    {
        nc_keys_t *bad = calloc(1, sizeof(*bad));
        memcpy(bad, B, sizeof(*bad));
        bad->mlkem_sk[3104 + 3] ^= 0x01;    /* the stored hash of the key (FIPS 203 7.3) */
        CHECK(nc_request_open(bad, &ka, body, len, &q) == NC_REQ_OPEN_LOCAL,
              "R7 a damaged own key: LOCAL failure, not a refusal of the body");
        free(bad);
    }

    /* old format: both lengths, first bytes DNAR; and a real body of the old codec */
    {
        uint8_t *old = calloc(1, NC_REQ_OLD_LEN_V2);
        old[0] = 0x44; old[1] = 0x4e; old[2] = 0x41; old[3] = 0x52;
        CHECK(nc_request_open(B, &ka, old, NC_REQ_OLD_LEN_V1, &q) == NC_REQ_OPEN_OLD &&
              nc_request_open(B, &ka, old, NC_REQ_OLD_LEN_V2, &q) == NC_REQ_OPEN_OLD &&
              nc_request_open(B, &ka, old, NC_REQ_OLD_LEN_V2 + 1, &q) == NC_REQ_OPEN_REFUSED,
              "T-4a the old lengths with DNAR are old_format; one byte more is not");
        free(old);

        dht_contact_request_t *req = calloc(1, sizeof(*req));
        uint8_t *pre = NULL, *ob = NULL;
        size_t pre_len = 0, ol = 0;
        req->magic = DHT_CONTACT_REQUEST_MAGIC;
        req->version = DHT_CONTACT_REQUEST_VERSION_SALT;
        req->timestamp = T;
        req->expiry = T + DHT_CONTACT_REQUEST_DEFAULT_TTL;
        memcpy(req->sender_fingerprint, A->fp, 128);
        memcpy(req->sender_dilithium_pubkey, A->id.pk.bytes, DHT_DILITHIUM5_PUBKEY_SIZE);
        memcpy(req->message, "old", 3);
        memcpy(req->dht_salt, salt, 32);
        req->has_dht_salt = true;
        size_t sl = DHT_DILITHIUM5_SIG_MAX_SIZE;
        bool ok = dht_contact_request_signing_preimage(req, &pre, &pre_len) == 0 &&
                  qgp_dsa87_sign(req->signature, &sl, pre, pre_len, A->id.sk.bytes) == 0;
        req->signature_len = sl;
        ok = ok && dht_serialize_contact_request(req, &ob, &ol) == 0;
        CHECK(ok && (ol == NC_REQ_OLD_LEN_V1 || ol == NC_REQ_OLD_LEN_V2),
              "T-4b a real request body is built with the old codec (linked into this test only)");
        CHECK(ok && nc_request_open(B, &ka, ob, ol, &q) == NC_REQ_OPEN_OLD,
              "T-4c ... and the new reader counts it as old_format and never opens it");
        /* T-5: a new body given to the old codec */
        dht_contact_request_t *chk = calloc(1, sizeof(*chk));
        CHECK(dht_deserialize_contact_request(body, len, chk) != 0,
              "T-5a a new request body is refused by the old codec (1,929 bytes: too short)");
        free(chk); free(pre); free(ob); free(req);
    }

    /* ── agreement ── */
    nc_peer_t *pa = peer_of(A), *pb = peer_of(B), *px = peer_of(X);
    uint8_t *rec_ab = NULL, *rec_xb = NULL;
    size_t l_ab = 0, l_xb = 0;
    uint8_t s_ab[32], s_x[32], got[32];
    memset(s_ab, 0x21, 32);
    memset(s_x, 0x42, 32);
    CHECK(nc_salt_build(A, pb, s_ab, &rec_ab, &l_ab) == NC_OK && l_ab == NC_SALT_BODY_LEN &&
          nc_salt_build(X, pb, s_x, &rec_xb, &l_xb) == NC_OK,
          "A1 A's record for the pair A, B and X's record for the pair X, B are built: 3,248 bytes");
    CHECK(nc_salt_packet_check(B, pa, &ka, rec_ab, l_ab, got) == NC_SALT_PKT_OK && memcmp(got, s_ab, 32) == 0 &&
          nc_salt_packet_check(A, pb, &ka, rec_ab, l_ab, got) == NC_SALT_PKT_OK && memcmp(got, s_ab, 32) == 0,
          "A1b both parties open the record of A and B: the writer by its own seal, the other by the second");
    /* the copy attack: B's seal copied out of A's record into X's record */
    {
        uint8_t *copy = malloc(l_xb);
        memcpy(copy, rec_xb, l_xb);
        memcpy(copy + NC_HPKE_TAG_BYTES + NC_SALT_SEAL_LEN, rec_ab + NC_HPKE_TAG_BYTES + NC_SALT_SEAL_LEN, NC_SALT_SEAL_LEN);
        nc_salt_pkt_t r = nc_salt_packet_check(B, px, &kx, copy, l_xb, got);
        CHECK(r == NC_SALT_PKT_REFUSED && memcmp(got, s_ab, 32) != 0,
              "A2 the seal for B copied out of the record of A and B into X's record is refused: no salt out");
        CHECK(nc_salt_packet_check(X, pb, &kx, rec_xb, l_xb, got) == NC_SALT_PKT_OK && memcmp(got, s_x, 32) == 0 &&
              nc_salt_packet_check(B, px, &kx, rec_xb, l_xb, got) == NC_SALT_PKT_OK && memcmp(got, s_x, 32) == 0,
              "A2b the genuine record of X opens for X and for B in the same run (so A2 is not a broken record)");
        free(copy);
    }
    /* a writer that is neither the reader nor the contact: refused before any decapsulation */
    nc_hpke_test_step = -1;
    CHECK(nc_salt_packet_check(B, pa, &kx, rec_ab, l_ab, got) == NC_SALT_PKT_REFUSED && nc_hpke_test_step == -1,
          "A3 a writer that is neither the reader nor the contact is refused before any decapsulation");
    {
        uint8_t *oldp = calloc(1, 8015);
        oldp[1] = 0x01;
        CHECK(nc_salt_packet_check(B, pa, &ka, oldp, 8013, got) == NC_SALT_PKT_OLD &&
              nc_salt_packet_check(B, pa, &ka, oldp, 3386, got) == NC_SALT_PKT_OLD &&
              nc_salt_packet_check(B, pa, &ka, oldp, 3385, got) == NC_SALT_PKT_BAD_SIZE,
              "A4 an old packet is recognised by its version bytes and its data size, never opened");
        free(oldp);
        nc_keys_t *bad = calloc(1, sizeof(*bad));
        memcpy(bad, B, sizeof(*bad));
        bad->mlkem_sk[3104 + 3] ^= 0x01;
        CHECK(nc_salt_packet_check(bad, pa, &ka, rec_ab, l_ab, got) == NC_SALT_PKT_LOCAL,
              "A5 a damaged own key: LOCAL, not a refusal");
        free(bad);
        nc_peer_t nokey = *pb;
        nokey.has_mlkem = false;
        uint8_t *none = NULL; size_t nl = 0;
        CHECK(nc_salt_build(A, &nokey, s_ab, &none, &nl) == NC_ERR_ARG && !none,
              "A6 nothing is built for a contact without an ML-KEM key");
    }
    /* T-5b: a new agreement body at the old packet check */
    /* The old check wants a round-3 secret key argument; Nodus Connect holds
     * none. A zero buffer stands in: the new body is refused by its size and
     * version before any key is read, which is what is checked (a refusal that
     * came from the zero key would be a false pass, so the size function is
     * checked first). */
    static const uint8_t no_r3_sk[KYBER_R3_SECRETKEYBYTES];
    CHECK(salt_agreement_packet_data_size_for_version((uint16_t)(rec_ab[0] << 8 | rec_ab[1])) == 0 &&
          salt_agreement_packet_decrypt_salt(rec_ab, l_ab, (const uint8_t *)ident("A")->fp, no_r3_sk, A->mlkem_sk, got) != 0,
          "T-5b a new agreement body is BAD_SIZE for the old packet check (its first two bytes are no version)");

    free(rec_ab); free(rec_xb); free(body); free(acc);
    free(pa); free(pb); free(px);
    nc_keys_wipe(A); nc_keys_wipe(B); nc_keys_wipe(X);
    free(A); free(B); free(X);
}

/* ── T-11: the negative control ──────────────────────────────────────── */

#ifdef NC_HPKE_TEST_NO_BIND
static void test_control(void) {
    printf("--- T-11 negative control: info = the tag only ---\n");
    nc_keys_t *A = calloc(1, sizeof(*A)), *B = calloc(1, sizeof(*B)), *X = calloc(1, sizeof(*X));
    if (nc_keys_from_words(WORDS_A, A) || nc_keys_from_words(WORDS_B, B) || nc_keys_from_words(WORDS_X, X)) {
        printf("FATAL: keys\n");
        exit(1);
    }
    nodus_key_t kx = key_of(X);
    uint8_t salt[32], got[32];
    memset(salt, 0x5c, 32);
    uint8_t *body = NULL;
    size_t len = 0;
    nc_request_t q;
    CHECK(nc_request_build(A, B->fp, B->mlkem_pk, NC_REQ_KIND_REQUEST, "hi", salt, NULL, 1791500000ULL, &body, &len) == NC_OK,
          "C1 a request is built");
    CHECK(nc_request_open(B, &kx, body, len, &q) == NC_REQ_OPEN_OK,
          "C2 WITHOUT the binding the body copied under another writer OPENS (this is what T-3 forbids)");
    nc_peer_t *pa = peer_of(A), *pb = peer_of(B), *px = peer_of(X);
    uint8_t *rec_ab = NULL, *rec_xb = NULL;
    size_t l_ab = 0, l_xb = 0;
    uint8_t s_ab[32], s_x[32];
    memset(s_ab, 0x21, 32);
    memset(s_x, 0x42, 32);
    CHECK(nc_salt_build(A, pb, s_ab, &rec_ab, &l_ab) == NC_OK && nc_salt_build(X, pb, s_x, &rec_xb, &l_xb) == NC_OK,
          "C3 the records are built");
    memcpy(rec_xb + NC_HPKE_TAG_BYTES + NC_SALT_SEAL_LEN, rec_ab + NC_HPKE_TAG_BYTES + NC_SALT_SEAL_LEN, NC_SALT_SEAL_LEN);
    CHECK(nc_salt_packet_check(B, px, &kx, rec_xb, l_xb, got) == NC_SALT_PKT_OK && memcmp(got, s_ab, 32) == 0,
          "C4 WITHOUT the binding the copied seal OPENS under X's record and gives the salt of A and B");
    (void)pa;
    free(rec_ab); free(rec_xb); free(body); free(pa); free(pb); free(px);
    nc_keys_wipe(A); nc_keys_wipe(B); nc_keys_wipe(X);
    free(A); free(B); free(X);
}
#endif

int main(int argc, char **argv) {
    printf("=== Nodus Connect: HPKE seal of requests and agreement records ===\n");
    bool t1_only = argc > 1 && strcmp(argv[1], "t1") == 0;
#ifdef NC_HPKE_TEST_NO_BIND
    (void)t1_only;
    test_control();
#else
    test_t1();
    if (failed) {
        printf("=== T-1 FAILED: nothing is built on nc_hpke until it passes (%d passed, %d failed) ===\n", passed, failed);
        return 1;
    }
    if (!t1_only) {
        json_object *kat = load(SEAL_KAT);
        load_idents(kat);
        test_schedule_steps(kat);
        test_requests_kat(kat);
        test_agreement_kat(kat);
        test_real();
        json_object_put(kat);
    }
#endif
    printf("=== Results: %d passed, %d failed ===\n", passed, failed);
    return failed ? 1 : 0;
}
