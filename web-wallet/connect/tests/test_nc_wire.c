/**
 * Nodus Connect thin core — wire bytes against the verbatim codecs
 * (package NC-2; design rev 5 §1.4 R2 / R5, §6.4 F3).
 *
 * What it proves (no network):
 *   K1  nc_keys_from_words gives a fingerprint = SHA3-512(ML-DSA pk) and is
 *       deterministic (same words twice -> same keys); different words ->
 *       different identity. SELF-CONSISTENT ONLY: this is not design D1 —
 *       D1 needs an expected fingerprint produced by the NATIVE app binary
 *       and stored in a file, which this package does not have.
 *   Q1  (replaced, plan 2026-12-23-contact-request-privacy T-6) A request
 *       built by nc_request_build is sealed to B: B opens it with the
 *       record's writer as the sender; note, salt and time are intact.
 *   Q2  An empty note gives the same constant length; time 0 is refused.
 *   Q3  The acceptance carries the fixed text "Contact request accepted", the
 *       salt and the salt of the request it answers; Q3b (D-1): a request
 *       whose note is that text stays a request (the kind byte decides).
 *   Q4  A message longer than 255 bytes or a malformed recipient is refused
 *       before any signing.
 *   O1  An outbox blob built by A for B (B's record has ML-KEM) uses alg 3
 *       (all-or-nothing, messages.c), deserialises with the codec, and B
 *       decrypts each message with dna_decrypt_message_raw_alg; the Seal's
 *       sender is A, the authorship check passes under A's key, and seq +
 *       the original timestamp are kept.
 *   O2  B's record without ML-KEM -> alg 2 (round-3), still decryptable.
 *   O3  The same Seal checked against another identity's key fails the
 *       authorship gate (nc_outbox_fetch_day would drop it).
 *   Q5  The writer is part of what is sealed: the same body read under another
 *       writer is refused; a changed bit is refused.
 *   S5  (replaced) nc_salt_build gives a 3,248-byte record under the tag
 *       NDS.CSAL.v3.
 *   S7  Both parties open it: the writer by its own seal, the other party by
 *       the second one.
 *   S8  The record A wrote for (A,Y) read by B as the record of (A,B): refused.
 *   S9-S11 A writer that is neither of the two, the reader named as the writer
 *       of its contact's record, and one byte short: refused / BAD_SIZE.
 *       (The byte-level cases are test_nc_seal.)
 *   L8  nc_contactlist_build, read the way dht_contactlist_fetch does with
 *       the codec + dna_api only: CLST v2 header, expiry = ts + 7 days,
 *       self-Seal opens with A's round-3 key, authorship A, entries and
 *       salts intact.
 *   L9  Its authorship under B's key fails.
 *   A1  The ACK value is the codec's 8-byte big-endian encoding.
 *
 * The requests built for Q1, Q2, Q3 and Q5 pass the builder's self-check
 * without a clock read (Q2b and Q4 are refused before any request exists).
 *
 * What it requires: the native build of web-wallet/connect/tests; no
 * environment, no port.
 * What it leaves behind: nothing.
 * How it can lie: the request and agreement formats are this core's own
 * (HPKE, section 5 of the plan); these cases prove the builder and the reader
 * agree with each other and refuse what they should; the oracle's vectors are
 * test_nc_seal. S7-S11 check the pure per-record function; the DHT replay
 * itself (a record re-published under another owner) is not modelled —
 * nc_salt_read feeds every value that passed the DHT owner check to the same
 * function, with the record's writer. Y is B's key set with another
 * fingerprint: only the fingerprint is read by the binding.
 */

#include "nc_core.h"
#include "nc_hpke.h"
#include "dht/shared/dht_contact_request.h"
#include "dht/shared/dht_offline_queue.h"
#include "dht/client/dht_contactlist.h"
#include "codec/contact_request_codec.h"
#include "codec/contactlist_codec.h"
#include "codec/offline_queue_codec.h"
#include "codec/salt_agreement_codec.h"
#include "dna_api.h"
#include "crypto/hash/qgp_sha3.h"
#include "crypto/utils/qgp_types.h"
#include "crypto/nodus_identity.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int passed, failed;
#define CHECK(cond, name) do {                                        \
    if (cond) { passed++; printf("  PASS %s\n", name); }              \
    else { failed++; printf("  FAIL %s (%s:%d)\n", name, __FILE__, __LINE__); } \
} while (0)

/* BIP39 reference vectors (24 words, valid checksums). */
static const char *WORDS_A =
    "abandon abandon abandon abandon abandon abandon abandon abandon "
    "abandon abandon abandon abandon abandon abandon abandon abandon "
    "abandon abandon abandon abandon abandon abandon abandon art";
static const char *WORDS_B =
    "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo "
    "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote";

static nc_keys_t *A, *B;
static nodus_identity_t *C;              /* an unrelated identity (random) */

static void peer_from(const nc_keys_t *k, bool with_mlkem, nc_peer_t *p) {
    memset(p, 0, sizeof(*p));
    memcpy(p->fp, k->fp, NC_FP_HEX_LEN);
    memcpy(p->dsa_pk, k->id.pk.bytes, sizeof(p->dsa_pk));
    memcpy(p->kyber_pk, k->kyber_pk, sizeof(p->kyber_pk));
    if (with_mlkem) {
        memcpy(p->mlkem_pk, k->mlkem_pk, sizeof(p->mlkem_pk));
        p->has_mlkem = true;
    }
}

static void test_keys(void) {
    char fp[NC_FP_HEX_LEN + 1];
    qgp_sha3_512_fingerprint(A->id.pk.bytes, QGP_DSA87_PUBLICKEYBYTES, fp);
    nc_keys_t *again = calloc(1, sizeof(*again));
    int rc = again ? nc_keys_from_words(WORDS_A, again) : -1;
    CHECK(strcmp(fp, A->fp) == 0 && rc == 0 &&
          memcmp(again->id.pk.bytes, A->id.pk.bytes, QGP_DSA87_PUBLICKEYBYTES) == 0 &&
          memcmp(again->kyber_pk, A->kyber_pk, NC_KYBER_PK_LEN) == 0 &&
          memcmp(again->mlkem_pk, A->mlkem_pk, QGP_MLKEM1024_PUBLICKEYBYTES) == 0 &&
          strcmp(A->fp, B->fp) != 0,
          "K1 fingerprint = SHA3-512(pk); deterministic; words differ -> identity differs");
    if (again) { nc_keys_wipe(again); free(again); }
}

/* Q1 to Q5 of the old format are replaced (plan 2026-12-23-contact-request-
 * privacy, T-6): the body is an HPKE seal of a constant plaintext, built
 * and read through nc_request_build / nc_request_open. The byte-level cases
 * (every field, every rule, the old formats) are test_nc_seal; here the
 * builder rules. */
static void test_requests(void) {
    uint8_t salt[NC_SALT_LEN], ans[NC_SALT_LEN];
    for (int i = 0; i < NC_SALT_LEN; i++) { salt[i] = (uint8_t)(i * 7 + 1); ans[i] = (uint8_t)(i * 5 + 3); }
    uint8_t *bytes = NULL;
    size_t len = 0;
    const uint64_t NOW = 1791500000u;
    nodus_key_t ka, kb;
    nc_fp_parse(A->fp, &ka);
    nc_fp_parse(B->fp, &kb);
    nc_request_t q;

    /* Q1: a request, with its note, salt and time; 1,929 bytes under the tag */
    int rc = nc_request_build(A, B->fp, B->mlkem_pk, NC_REQ_KIND_REQUEST, "hi there", salt, NULL, NOW, &bytes, &len);
    CHECK(rc == NC_OK && len == NC_REQ_BODY_LEN && memcmp(bytes, NC_HPKE_TAG_CREQ, NC_HPKE_TAG_BYTES) == 0 &&
          nc_request_open(B, &ka, bytes, len, &q) == NC_REQ_OPEN_OK && !q.is_acceptance &&
          q.timestamp == NOW && strcmp(q.sender_fp, A->fp) == 0 && q.has_salt &&
          memcmp(q.salt, salt, NC_SALT_LEN) == 0 && strcmp(q.message, "hi there") == 0 &&
          q.sender_name[0] == '\0' && !q.has_answers,
          "Q1 request: sealed to B, B opens it; sender = the record's writer, note, salt and time intact");
    free(bytes); bytes = NULL;

    /* Q2: an empty note; the length of the body does not change with it */
    rc = nc_request_build(A, B->fp, B->mlkem_pk, NC_REQ_KIND_REQUEST, NULL, salt, NULL, NOW, &bytes, &len);
    CHECK(rc == NC_OK && len == NC_REQ_BODY_LEN && nc_request_open(B, &ka, bytes, len, &q) == NC_REQ_OPEN_OK &&
          q.message[0] == '\0', "Q2 an empty note: the same constant length");
    free(bytes); bytes = NULL;
    CHECK(nc_request_build(A, B->fp, B->mlkem_pk, NC_REQ_KIND_REQUEST, NULL, salt, NULL, 0, &bytes, &len) == NC_ERR_ARG && !bytes,
          "Q2b no time given (0) -> refused, never a 0 stamp");

    /* Q3: the acceptance carries the fixed text and names the request it answers */
    rc = nc_request_build(B, A->fp, A->mlkem_pk, NC_REQ_KIND_ACCEPT, NULL, salt, ans, NOW, &bytes, &len);
    CHECK(rc == NC_OK && nc_request_open(A, &kb, bytes, len, &q) == NC_REQ_OPEN_OK && q.is_acceptance &&
          strcmp(q.message, NC_CONTACT_ACCEPTED_MSG) == 0 && memcmp(q.salt, salt, NC_SALT_LEN) == 0 &&
          q.has_answers && memcmp(q.answers, ans, NC_SALT_LEN) == 0 && strcmp(q.sender_fp, B->fp) == 0,
          "Q3 acceptance: the fixed text, the salt, and the salt of the request it answers");
    free(bytes); bytes = NULL;

    /* D-1: a request whose note is exactly the acceptance text stays a request */
    rc = nc_request_build(A, B->fp, B->mlkem_pk, NC_REQ_KIND_REQUEST, NC_CONTACT_ACCEPTED_MSG, salt, NULL, NOW, &bytes, &len);
    CHECK(rc == NC_OK && nc_request_open(B, &ka, bytes, len, &q) == NC_REQ_OPEN_OK && !q.is_acceptance &&
          !q.has_answers && strcmp(q.message, NC_CONTACT_ACCEPTED_MSG) == 0,
          "Q3b D-1: a request with the note \"Contact request accepted\" is a request (the kind decides)");
    free(bytes); bytes = NULL;

    char longmsg[300];
    memset(longmsg, 'x', sizeof(longmsg) - 1);
    longmsg[sizeof(longmsg) - 1] = '\0';
    CHECK(nc_request_build(A, B->fp, B->mlkem_pk, NC_REQ_KIND_REQUEST, longmsg, salt, NULL, NOW, &bytes, &len) == NC_ERR_ARG && !bytes &&
          nc_request_build(A, "not-a-fingerprint", B->mlkem_pk, NC_REQ_KIND_REQUEST, NULL, salt, NULL, NOW, &bytes, &len) == NC_ERR_ARG,
          "Q4 overlong note / bad recipient refused");

    /* Q5: the sender cannot be changed by the receiver of the bytes: the same
     * body read under another writer does not open */
    rc = nc_request_build(A, B->fp, B->mlkem_pk, NC_REQ_KIND_REQUEST, "preimage", salt, NULL, NOW, &bytes, &len);
    CHECK(rc == NC_OK && nc_request_open(B, &ka, bytes, len, &q) == NC_REQ_OPEN_OK &&
          nc_request_open(B, &kb, bytes, len, &q) == NC_REQ_OPEN_REFUSED,
          "Q5 the writer is part of what is sealed: the same body under another writer is refused");
    bytes[len - 1] ^= 0x01;
    CHECK(nc_request_open(B, &ka, bytes, len, &q) == NC_REQ_OPEN_REFUSED,
          "Q5b one changed bit of the tag is refused");
    free(bytes); bytes = NULL;
}

/* The agreement record (plan 4.8, 5.6): built by A for the pair A, B; both
 * parties open it; one built for another pair does not open under this one. */
static void test_salt_record(void) {
    nc_peer_t pa, pb, py;
    peer_from(A, true, &pa);
    peer_from(B, true, &pb);
    /* Y: a third party with an ML-KEM key (B's keys stand in for it; only its
     * fingerprint differs, which is what the seals name) */
    peer_from(B, true, &py);
    qgp_sha3_512_fingerprint(C->pk.bytes, QGP_DSA87_PUBLICKEYBYTES, py.fp);
    nodus_key_t ka, kb;
    nc_fp_parse(A->fp, &ka);
    nc_fp_parse(B->fp, &kb);

    uint8_t s_ab[NC_SALT_LEN], s_ay[NC_SALT_LEN], got[NC_SALT_LEN];
    memset(s_ab, 0x1B, sizeof(s_ab));
    memset(s_ay, 0x7E, sizeof(s_ay));
    uint8_t *rec_ab = NULL, *rec_ay = NULL;
    size_t l_ab = 0, l_ay = 0;
    int rc = nc_salt_build(A, &pb, s_ab, &rec_ab, &l_ab);
    int rc2 = nc_salt_build(A, &py, s_ay, &rec_ay, &l_ay);
    CHECK(rc == 0 && l_ab == NC_SALT_BODY_LEN && memcmp(rec_ab, NC_HPKE_TAG_CSAL, NC_HPKE_TAG_BYTES) == 0,
          "S5 agreement record: 3,248 bytes under the tag NDS.CSAL.v3");
    CHECK(nc_salt_packet_check(B, &pa, &ka, rec_ab, l_ab, got) == NC_SALT_PKT_OK && memcmp(got, s_ab, NC_SALT_LEN) == 0 &&
          nc_salt_packet_check(A, &pb, &ka, rec_ab, l_ab, got) == NC_SALT_PKT_OK && memcmp(got, s_ab, NC_SALT_LEN) == 0,
          "S7 both parties open the record: the writer by its own seal, the other party by the second");
    /* a record A wrote for the pair A, Y, replayed at the key of A, B: the
     * seals name Y; B's key does not even open the second one */
    CHECK(rc2 == 0 && nc_salt_packet_check(B, &pa, &ka, rec_ay, l_ay, got) == NC_SALT_PKT_REFUSED &&
          memcmp(got, (uint8_t[NC_SALT_LEN]){0}, NC_SALT_LEN) == 0,
          "S8 the record A wrote for (A,Y), read by B as the record of (A,B): refused, no salt out");
    /* a writer that is neither of the two */
    CHECK(nc_salt_packet_check(B, &pa, &(nodus_key_t){ 0 }, rec_ab, l_ab, got) == NC_SALT_PKT_REFUSED,
          "S9 a writer that is neither the reader nor the contact: refused");
    CHECK(nc_salt_packet_check(B, &pa, &kb, rec_ab, l_ab, got) == NC_SALT_PKT_REFUSED,
          "S10 the reader named as the writer of a record its contact wrote: refused (the seal names the writer)");
    CHECK(nc_salt_packet_check(B, &pa, &ka, rec_ab, l_ab - 1, got) == NC_SALT_PKT_BAD_SIZE,
          "S11 one byte short: not the new format");
    free(rec_ab);
    free(rec_ay);
}

static void test_contactlist_blob(void) {
    nc_contact_t items[2];
    memset(items, 0, sizeof(items));
    memcpy(items[0].fp, B->fp, NC_FP_HEX_LEN);
    items[0].has_salt = true;
    memset(items[0].salt, 0x3C, NC_SALT_LEN);
    qgp_sha3_512_fingerprint(C->pk.bytes, QGP_DSA87_PUBLICKEYBYTES, items[1].fp);
    uint8_t *blob = NULL;
    size_t len = 0;
    int rc = nc_contactlist_build(A, items, 2, 1727700000ULL, &blob, &len);

    /* The app's fetch path, step by step, with the codec + dna_api only. */
    uint64_t ts = 0, exp = 0;
    const uint8_t *enc = NULL;
    uint32_t enc_len = 0;
    int ok = rc == 0 && blob[4] == DHT_CONTACTLIST_VERSION &&
             dht_contactlist_blob_parse(blob, len, &ts, &exp, &enc, &enc_len) == 0 &&
             ts == 1727700000ULL && exp == ts + DHT_CONTACTLIST_DEFAULT_TTL;
    dna_context_t *ctx = dna_context_new();
    uint8_t *pt = NULL, *cl = NULL, *sig = NULL;
    size_t pt_len = 0, cl_len = 0, sig_len = 0;
    uint64_t seal_ts = 0;
    ok = ok && ctx &&
         dna_decrypt_message_raw(ctx, enc, enc_len, A->kyber_sk, &pt, &pt_len,
                                 &cl, &cl_len, &sig, &sig_len, &seal_ts) == DNA_OK &&
         cl_len == 64 &&
         dna_verify_seal_authorship(pt, pt_len, sig, sig_len, A->id.pk.bytes,
                                    QGP_DSA87_PUBLICKEYBYTES, cl, NULL) == DNA_OK;
    char **fps = NULL;
    uint8_t **salts = NULL;
    size_t n = 0;
    uint64_t json_ts = 0;
    char *json = ok ? calloc(1, pt_len + 1) : NULL;
    if (json) memcpy(json, pt, pt_len);
    ok = ok && json &&
         dht_contactlist_deserialize_from_json(json, &fps, &n, &salts, &json_ts) == 0 &&
         n == 2 && json_ts == 1727700000ULL &&
         strcmp(fps[0], B->fp) == 0 && salts[0] && salts[0][0] == 0x3C &&
         strcmp(fps[1], items[1].fp) == 0 && !salts[1];
    CHECK(ok, "L8 contact list: CLST v2 header, self-Seal decrypts with A's round-3 key, "
              "authorship A, JSON entries and salts intact");
    /* The same Seal is not authored by B. */
    CHECK(pt && cl && dna_verify_seal_authorship(pt, pt_len, sig, sig_len, B->id.pk.bytes,
                                                 QGP_DSA87_PUBLICKEYBYTES, cl, NULL) != DNA_OK,
          "L9 authorship under another identity's key fails");
    for (size_t i = 0; fps && i < n; i++) { free(fps[i]); if (salts) free(salts[i]); }
    free(fps); free(salts); free(json);
    free(pt); free(cl); free(sig);
    if (ctx) dna_context_free(ctx);
    free(blob);
}

static void test_ack_value(void) {
    uint8_t v[8];
    dht_ack_value_encode(0x0102030405060708ULL, v);
    CHECK(v[0] == 1 && v[7] == 8 && dht_ack_value_decode(v) == 0x0102030405060708ULL,
          "A1 ACK value = the codec's 8-byte big-endian encoding, round-trips");
}

static int open_seal(const nc_keys_t *rcpt, const uint8_t *ct, size_t ct_len,
                     const uint8_t *signer_pk, char *text, size_t text_cap,
                     uint64_t *ts, uint8_t claimed[64]) {
    dna_context_t *ctx = dna_context_new();
    uint8_t *pt = NULL, *cl = NULL, *sig = NULL;
    size_t pt_len = 0, cl_len = 0, sig_len = 0;
    int ok = ctx && dna_decrypt_message_raw_alg(ctx, ct, ct_len, rcpt->kyber_sk,
                                                rcpt->mlkem_sk, &pt, &pt_len,
                                                &cl, &cl_len, &sig, &sig_len,
                                                ts) == DNA_OK &&
             cl && cl_len == 64 && pt_len < text_cap;
    if (ok) {
        memcpy(text, pt, pt_len);
        text[pt_len] = '\0';
        memcpy(claimed, cl, 64);
        ok = dna_verify_seal_authorship(pt, pt_len, sig, sig_len, signer_pk,
                                        QGP_DSA87_PUBLICKEYBYTES, cl, NULL) == DNA_OK;
    }
    free(pt); free(cl); free(sig);
    if (ctx) dna_context_free(ctx);
    return ok ? 0 : -1;
}

static void test_outbox(void) {
    nc_peer_t pb;
    nc_outmsg_t msgs[2] = {
        { 7, 1700000000ULL, "first" },
        { 9, 1700000123ULL, "second message" },
    };
    uint8_t *blob = NULL;
    size_t blob_len = 0;
    uint8_t alg = 0;
    uint8_t a_fp[64];
    {
        nodus_key_t k;
        nc_fp_parse(A->fp, &k);
        memcpy(a_fp, k.bytes, 64);
    }

    peer_from(B, true, &pb);
    int rc = nc_outbox_build(A, &pb, msgs, 2, &blob, &blob_len, &alg);
    dht_offline_message_t *om = NULL;
    size_t n = 0;
    int ok = rc == 0 && alg == QGP_KEY_TYPE_MLKEM1024 &&
             dht_deserialize_messages(blob, blob_len, &om, &n) == 0 && n == 2;
    for (size_t i = 0; ok && i < n; i++) {
        char text[64];
        uint64_t ts = 0;
        uint8_t claimed[64];
        ok = open_seal(B, om[i].ciphertext, om[i].ciphertext_len, A->id.pk.bytes,
                       text, sizeof(text), &ts, claimed) == 0 &&
             strcmp(text, msgs[i].text) == 0 && ts == msgs[i].timestamp &&
             om[i].seq_num == msgs[i].seq &&
             memcmp(claimed, a_fp, 64) == 0 &&
             strcmp(om[i].sender, A->fp) == 0 && strcmp(om[i].recipient, B->fp) == 0;
    }
    CHECK(ok, "O1 ML-KEM blob: B decrypts, sender A, authorship, seq + timestamp kept");

    /* O3 on the same blob: authorship under C's key must fail. */
    if (om && n > 0) {
        char text[64];
        uint64_t ts = 0;
        uint8_t claimed[64];
        CHECK(open_seal(B, om[0].ciphertext, om[0].ciphertext_len, C->pk.bytes,
                        text, sizeof(text), &ts, claimed) != 0,
              "O3 authorship under another identity's key fails");
    }
    dht_offline_messages_free(om, n);
    free(blob); blob = NULL;

    peer_from(B, false, &pb);
    rc = nc_outbox_build(A, &pb, msgs, 1, &blob, &blob_len, &alg);
    om = NULL; n = 0;
    ok = rc == 0 && alg == QGP_KEY_TYPE_KEM1024 &&
         dht_deserialize_messages(blob, blob_len, &om, &n) == 0 && n == 1;
    if (ok) {
        char text[64];
        uint64_t ts = 0;
        uint8_t claimed[64];
        ok = open_seal(B, om[0].ciphertext, om[0].ciphertext_len, A->id.pk.bytes,
                       text, sizeof(text), &ts, claimed) == 0 &&
             strcmp(text, "first") == 0;
    }
    CHECK(ok, "O2 peer without ML-KEM -> round-3 (alg 2), decryptable");
    dht_offline_messages_free(om, n);
    free(blob);
}

int main(void) {
    printf("=== Nodus Connect: wire bytes vs the verbatim codecs ===\n");
    A = calloc(1, sizeof(*A));
    B = calloc(1, sizeof(*B));
    C = calloc(1, sizeof(*C));
    if (!A || !B || !C || nc_keys_from_words(WORDS_A, A) != 0 ||
        nc_keys_from_words(WORDS_B, B) != 0 || nodus_identity_generate(C) != 0) {
        printf("FATAL: key derivation\n");
        return 1;
    }
    test_keys();
    test_requests();
    test_outbox();
    test_salt_record();
    test_contactlist_blob();
    test_ack_value();
    nc_keys_wipe(A); nc_keys_wipe(B); nodus_identity_clear(C);
    free(A); free(B); free(C);
    printf("=== Results: %d passed, %d failed ===\n", passed, failed);
    return failed ? 1 : 0;
}
