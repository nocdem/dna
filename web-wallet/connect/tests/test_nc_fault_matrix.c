/**
 * Nodus Connect thin core — the three-outcome read and the signed store
 * against a fake node, on the new DHT (package P6b of
 * docs/plans/approved/2026-12-22-new-dht-kademlia.md: 4.6, 4.7, 4.10, 7.3,
 * 7.5, 9.3a, T10; before it, design rev 5 §1.4 R0 / R1, §2.1, §6.4 F1,
 * thin-core decision S3 + Q1).
 *
 * The REAL nodus client (compiled from the same sources as the wasm build)
 * talks to a fake node: the secret-connection responder of
 * nodus/tests/nodus_test_session.h (the client only connects to a node it has
 * pinned), plus a frame handler that decodes the client's "dput" and "dget"
 * requests with the library's own wire module and answers them with the
 * library's own encoders (kad_client_wire). The fake keeps a small table of
 * records so a store and the read that follows see each other; scripted
 * answers (STALE, NOT STORED, REFUSED with a reason) override it per case.
 * Every record the fake receives is checked with kad_record_authentic, so a
 * record Connect built that the node code would refuse fails here too.
 *
 * What it proves (parameters: default build, no flag; the clock is the
 * context's `now`, never a real one):
 *   F1  the node never answers                  -> UNREADABLE(timeout)
 *   F2  EMPTY                                   -> EMPTY
 *   F3  UNAVAILABLE (busy / lookup cut / other) -> UNREADABLE with its reason,
 *       never EMPTY
 *   F4  every record expired by this device's clock (a clock one hour fast)
 *       -> UNREADABLE(expired_here), not EMPTY and not found; with a second
 *       record that has not expired, that one is returned and the expired one
 *       is left out alone
 *   F5  an answer that does not decode / a record signed by another key than
 *       the one asked for / an error frame -> UNREADABLE
 *   F6  a good own profile                      -> FOUND, record verified, seq
 *       and end of the record returned
 *   W1  a profile update after every UNREADABLE answer: status "wait" and the
 *       node received ZERO stores (an unreadable read never leads to a write)
 *   W2  EMPTY for a restored identity: "wait", zero stores (Q1)
 *   W3  EMPTY for a fresh identity: one store; OWNED, the label of table K2
 *       ("profile", hashed here), end = now + 30 days - 1 hour without a
 *       chain name and "no end" with one; the record is authentic; the stored
 *       sequence number is the clock
 *   W4  FOUND: one store, version = read version + 1, unedited fields kept,
 *       sequence number = max(clock, read seq + 1)
 *   W5  two stores of one key in the same second get different, rising
 *       sequence numbers (4.10)
 *   W6  STALE: the store is answered STALE with a huge newer number; the
 *       identity reads the key again, applies the change to THAT version and
 *       signs above ITS number (never the number in the answer); two stores
 *       and one read in between; the second store carries the newer
 *       version's fields; W6d: when the read after STALE does not show the
 *       newer version either, nothing is signed on the older one: FAILED, one
 *       store (the caller tries again later)
 *   W7  NOT STORED (owner full, node full, chain unreadable, busy, lookup
 *       cut), REFUSED (invalid, key mismatch, expired, life too long, body
 *       too large) and COULD NOT (no answer to the store) come back as
 *       FAILED with their counts and reasons; none is turned into STORED
 *   W8  a fetched own profile with a lower sequence number than the device
 *       has seen -> UNREADABLE(stale_copy), and the update waits with zero
 *       stores
 *   W9  the fetched record has "no end" and the call has no chain name: wait,
 *       zero stores (a replacement never ends before the one it replaces)
 *   L1  contact list: after an unreadable read, wait, zero stores
 *   L2  EMPTY + restored identity: wait, zero stores
 *   L3  EMPTY + fresh: one store, label "contactlist", the list reads back
 *   L4  FOUND: the list written is the UNION of the fetched list and the
 *       device's contacts; the fetched entry keeps its place and salt
 *   L5  FOUND already holding every entry: unchanged, zero stores
 *   L6  a list sealed by another identity under the own key -> UNREADABLE
 *       (bad_record), zero stores
 *   L7  STALE: another device's newer list appears after the first store;
 *       read again, union applied to THAT list, one more store signed above
 *       its number; the list held afterwards has both devices' entries
 *   L8  a list read with "no end" and no chain name: wait; with the name:
 *       written again with no end
 *   L9  renewal (plan L10): with the page's renewal flag and nothing new the
 *       union is stored again with a new end; without it, nothing is stored;
 *       L9c: the same with no contact on the device
 *   L10-L13  (decision 2026-12-31-connect-mlkem-only.md) a list on the network
 *       whose Seal says method 2: FOUND with no items and old_format, seq and
 *       end of the record; add with one contact stores method 3 above its
 *       number and reads back with exactly that contact; the same contact the
 *       old list held is still written (not UNCHANGED); nothing given and no
 *       renewal: refused, zero stores; renewal with nothing given: an empty
 *       list in the new format; a list with method 7 or 0, or a method 3 list
 *       with a damaged byte: UNREADABLE(bad_record), add waits, zero stores
 *   W10 kyber_pubkey is written as zero bytes (first record, and a later one
 *       over a record that carried a real old key) and the record verifies
 *   O4  a person with no ML-KEM key: NC_ERR_NO_KEY, zero stores
 *   O5  a received bucket entry whose Seal says method 2 is dropped and
 *       counted (the unchanged bucket gives its message)
 *   R1  request: one OPEN store under the box label "<recipient>:requests",
 *       end = now + 7 days
 *   R2  the request box is read from the cursor until "more" is false: three
 *       pages -> all entries, three page requests; R2f: twenty pages (more than
 *       the 8 the old reader stopped at) are read to their end; a page that
 *       cannot be read in the middle -> UNREADABLE with the entries of the
 *       pages read; a box longer than NC_READ_MAX_PAGES pages ->
 *       UNREADABLE(too_large) with the entries read so far (many strangers'
 *       entries cannot hide the ones already read)
 *   R3  withdrawal: an empty body with the SAME end as the entry withdrawn,
 *       a sequence number above it; nothing there -> success, zero stores;
 *       an unreadable box -> NC_ERR_UNREADABLE, zero stores
 *   S1  salt: after a timeout wait, zero stores; EMPTY restored: wait; EMPTY
 *       with no local salt: nothing to write; EMPTY fresh with a local salt:
 *       one OPEN store, ending now + 30 days - 1 hour, a 3,248-byte record
 *       (authentic as a DHT record); the read asks for the two parties' entries only
 *       ("only this writer" for me and for the peer, one frame)
 *   O1  outbox and acknowledgement: one OWNED store each with the label of
 *       table K2 (hashed here); outbox ends in 7 days, acknowledgement in
 *       30 days - 1 hour
 *   O2  a day bucket the peer wrote is read at the label of table K2; a body
 *       that is not a bucket is UNREADABLE-or-FOUND-with-nothing, never EMPTY
 *       (the repeat read with the bucket's hash, "unchanged", needs a real
 *       encrypted bucket: covered by test_nc_wire and the browser tests)
 *   O3  a blind store answered STALE is repeated with an end no earlier than
 *       the version it replaces
 *   G1  group day bucket: the own entry read, united with the device's items,
 *       stored; the same items again -> unchanged, zero stores; an item of
 *       another day -> refused before any read
 *   G2  STALE: another device of this identity added a message meanwhile: the
 *       second store holds ITS message too, above its number, ending no
 *       earlier; G3: the read after STALE shows no newer version: FAILED, one
 *       store; G4: an own entry that does not decode is not overwritten
 *   T12 the copy attack on the salt agreement record (plan
 *       docs/plans/approved/2026-12-23-contact-request-privacy.md, 4.8 and
 *       T-12), three identities: A, B (the one that runs the check, the
 *       context's own identity) and X, a contact of B. Step by step, each step
 *       checked by itself so that a failure names the step that did not happen:
 *         1  A and B have an agreement record (A's entry, A's salt S_AB);
 *            B opens it, X cannot;
 *         2  X writes his own record for the pair X and B: his own seal wraps
 *            S_X, the seal for B is B's seal copied byte for byte out of the
 *            record of A and B (the record's signature is X's); X's genuine
 *            record opens for B and for X in the same run (the guard against a
 *            false pass), and X opens his own seal in the changed record;
 *         3  the hash order holds: SHA3-512(S_AB) < SHA3-512(S_X), so the rule
 *            "the lower hash wins" would take the copied salt over B's own salt
 *            for X (S_X) if B opened it; both salts are chosen here and the
 *            order is checked explicitly;
 *         4  B runs the normal salt check for contact X through nc_salt_sync,
 *            the call the browser module's nc_salt_reconcile makes;
 *         5  X reads what B stored and opens it.
 *       T12b is the second form: X removes his record, B's read of the pair is
 *       EMPTY and B publishes the salt it holds for X.
 *       Two expectations on one set-up (ca_setup, ca_publish_*, ca_run_b, the
 *       observations in ca_obs_t, nothing rewritten): ca_expect_attack_works
 *       (B opens the copied seal, takes S_AB, writes it for X; X holds the salt
 *       of A and B, in both forms) and ca_expect_refused_form1 / ca_expect_form2
 *       (B refuses the copied seal, keeps S_X for X, writes nothing taken from
 *       another pair; in form 2 it publishes S_X and X holds S_X). The normal
 *       build runs the refusal; the negative control T-11
 *       (test_nc_fault_matrix_nobind: -DNC_HPKE_TEST_NO_BIND, info = the tag
 *       only) runs the attack expectation and passes only if the attack works
 *       again. On the unrepaired code (the old packet format) the attack
 *       expectation passed: 115 passed, 0 failed, "X HOLDS THE SALT OF A AND B"
 *       (that run is kept as evidence; the old format is gone from this file).
 *       The line "T12 RESULT: ..." says which world ran.
 *
 * What T12 needs: the default build, no environment. What it leaves behind:
 * nothing (records live in the fake's table; keys are wiped).
 * How T12 can pass falsely: (a) the salts may not be chosen so that the hash
 * order holds (checked as T12-3, the case is then not the attack); (b) B may
 * take S_AB from another source than the copied wrap (S_AB is known to B only
 * through A's record; B's own salt for X is S_X, so a taken S_AB can come only
 * from X's record); (c) X may open B's record with a key he should not have
 * (X's keys are his own; B's record is opened by nc_salt_packet_check with
 * X's secret keys only); (d) the records of A and X are put into the fake's
 * table signed by their writers (make_rec) and B's store is checked with
 * kad_record_authentic, but the fake applies no other node rule to them.
 * The case does not claim that a real node holds the records of A and B; the
 * node's rule that only the two parties write the pair's key is not modelled
 * (the attack uses X's own key, the pair X and B, which X may write).
 *
 * Old behaviour this file used to assert, and what stands in its place (plan
 * 4.2 K2, 4.7, 7.3; none of it is merely deleted):
 *   - "stranger's row shadows the owner's / foreign count" (R1, P1-P3): a key
 *     now holds one writer's records and the fingerprint is part of an OWNED
 *     key, so another writer's row cannot occupy it; F5 keeps the case that a
 *     record not signed by the owner is never FOUND.
 *   - "KEY_OWNED = taken" (profile, contact list, group head): the status
 *     "taken" does not exist any more (plan 4.2); a store ends as W7 / W6.
 *   - "name verify (<name>:lookup)": the row has no label in table K2; the
 *     claimed name is shown as a claim only (the plan's 7.3 row list).
 *   - bad signature / wrong owner of a tier-2 value: the library checks the
 *     signature and the key itself (kad_record_authentic, kad_read_*); the
 *     case that remains reachable from the page is F5.
 *   - the old get_all page bound of 8 pages: now R2d (a box that never ends).
 *
 * What it requires: the native build of web-wallet/connect/tests; no
 * environment. Ports: the fake listens on 127.0.0.1:0 (kernel-chosen). A case
 * in which the fake gives no answer (F1, W1a, L1, S1a: reads; W7h: the store)
 * waits the library's own bound, NODUS_DGET_TIMEOUT_MS (35 s) for a read and
 * NODUS_DPUT_TIMEOUT_MS (25 s) for a store — about 3 minutes in all; the bound
 * is the library's, not set or shortened here, and every other case is
 * answered at once.
 * What it leaves behind: nothing (fake thread joined, client closed).
 *
 * How it can lie:
 *   - The fake's answers are scripted: F3-F5 prove the client-side
 *     classification only, not that a node sends such answers.
 *   - "Zero stores" is counted at the fake: a store the client failed to send
 *     would also count zero — W3/W4, L3/L4, S1 and R1 show the same code
 *     paths do send.
 *   - The table is the fake's, written to behave as the node's selection rule
 *     (higher seq wins, else STALE); a node that behaves differently is not
 *     covered. Replication to several nodes is not simulated: "stored by"
 *     counts are the script's.
 *   - Reads of one key through several nodes (the quorum of 5) are the
 *     library's and tested in nodus/tests/test_kad_client.c; here a get is
 *     one frame answered once.
 *   - L3/L4 read the store back with the same C that wrote it: they prove the
 *     core agrees with the codecs it compiles, not that the frozen app reads
 *     the list.
 */

#include "nc_core.h"
#include "nc_memory.h"
#include "nc_hpke.h"
#include "nc_group_net.h"
#include "codec/salt_agreement_codec.h"
#include "codec/contactlist_codec.h"
#include "codec/offline_queue_codec.h"
#include "dht/shared/dht_offline_queue.h"
#include "transport/nodus_tcp.h"
#include "protocol/nodus_cbor.h"
#include "kad/kad_record.h"
#include "kad/kad_client_wire.h"
#include "crypto/nodus_sign.h"
#include "crypto/nodus_identity.h"
#include "crypto/hash/qgp_sha3.h"
#include "nodus_test_session.h"

#include <json-c/json.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int passed, failed;
#define CHECK(cond, name) do {                                        \
    if (cond) { passed++; printf("  PASS %s\n", name); }              \
    else { failed++; printf("  FAIL %s (%s:%d)\n", name, __FILE__, __LINE__); } \
} while (0)
/* CHECK with a printf-style name */
#define CHECKF(cond, ...) do {                                        \
    char nm_[300]; snprintf(nm_, sizeof(nm_), __VA_ARGS__);           \
    CHECK(cond, nm_);                                                 \
} while (0)

static const char *WORDS =
    "abandon abandon abandon abandon abandon abandon abandon abandon "
    "abandon abandon abandon abandon abandon abandon abandon abandon "
    "abandon abandon abandon abandon abandon abandon abandon art";
static const char *WORDS_PEER =
    "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo "
    "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote";

/* Two linker wraps (CMakeLists.txt, --wrap): the random source fails while
 * g_no_random is set; the g_sign_fail_at-th record signature from now fails
 * (0 = never). Off, both pass through. */
static bool g_no_random;
static int g_sign_fail_at;
int __real_qgp_randombytes(uint8_t *buf, size_t len);
int __wrap_qgp_randombytes(uint8_t *buf, size_t len);
int __wrap_qgp_randombytes(uint8_t *buf, size_t len) {
    return g_no_random ? -1 : __real_qgp_randombytes(buf, len);
}
int __real_kad_record_sign(kad_record_t *rec, const nodus_seckey_t *sk);
int __wrap_kad_record_sign(kad_record_t *rec, const nodus_seckey_t *sk);
int __wrap_kad_record_sign(kad_record_t *rec, const nodus_seckey_t *sk) {
    if (g_sign_fail_at > 0 && --g_sign_fail_at == 0) return -1;
    return __real_kad_record_sign(rec, sk);
}

#define NOW 1791500000ULL
#define DAY 86400ULL

/* ── the fake node ───────────────────────────────────────────────────── */

typedef enum {
    G_TIMEOUT = 0, /* no answer                                              */
    G_TABLE,       /* answer from the table (EMPTY when nothing is there)    */
    G_BUSY, G_CUT, G_UNAVAIL,          /* UNAVAILABLE with a reason          */
    G_JUNK,        /* a frame that does not decode                           */
    G_ERROR,       /* an error frame                                         */
    G_FAIL_PAGE2   /* the table, but the second page is UNAVAILABLE          */
} gmode_t;

#define TABLE_MAX 320
#define SCRIPT_MAX 8
#define HIST_MAX 16

typedef struct { kad_record_t r; uint8_t *body; } trec_t;

typedef struct {
    nodus_tcp_t     *tcp;
    nodus_inter_session_module_t *mod;
    nodus_identity_t node;
    _Atomic int      gmode;
    _Atomic bool     stop;
    pthread_t        tid;
    uint8_t         *buf;
    pthread_mutex_t  mu;
    /* the table */
    trec_t           table[TABLE_MAX];
    int              ntable;
    size_t           page_recs;          /* records per answer page          */
    /* scripted store answers, consumed in order; none left = the table rule */
    kad_cw_put_ans_t script[SCRIPT_MAX];
    int              nscript, script_at;
    /* what came in */
    int              puts, gets, get_frames;
    trec_t           hist[HIST_MAX];     /* every record received, in order  */
    int              nhist;
    bool             had_writer_filter[KAD_CW_MAX_GETS];
    nodus_key_t      saw_writer[KAD_CW_MAX_GETS];
    size_t           last_get_n;
    int              pages_asked;
    int              not_authentic;
    /* a record the fake installs in its table right after the n-th store of a
     * case arrived (another device that wrote meanwhile: W6, L7) */
    bool             has_install;
    int              install_after;
    trec_t           install;
    _Atomic int      encode_failed;      /* a scripted frame that did not encode */
} fake_t;

#define FAKE_BUF (4 * 1024 * 1024)
static fake_t g_fake;
static nc_keys_t *g_keys, *g_peer_keys;
static nodus_identity_t *g_stranger;

static void trec_free(trec_t *t) {
    free(t->body);
    memset(t, 0, sizeof(*t));
}

static int trec_copy(trec_t *dst, const kad_record_t *src) {
    memset(dst, 0, sizeof(*dst));
    dst->r = *src;
    dst->body = malloc(src->body_len ? src->body_len : 1);
    if (!dst->body) return -1;
    if (src->body_len) memcpy(dst->body, src->body, src->body_len);
    dst->r.body = dst->body;
    return 0;
}

static void fake_reset_counts(void) {
    pthread_mutex_lock(&g_fake.mu);
    g_fake.puts = g_fake.gets = g_fake.get_frames = 0;
    for (int i = 0; i < g_fake.nhist; i++) trec_free(&g_fake.hist[i]);
    g_fake.nhist = 0;
    g_fake.pages_asked = 0;
    g_fake.not_authentic = 0;
    g_fake.nscript = g_fake.script_at = 0;
    if (g_fake.has_install) trec_free(&g_fake.install);
    g_fake.has_install = false;
    pthread_mutex_unlock(&g_fake.mu);
}

static void table_clear(void) {
    pthread_mutex_lock(&g_fake.mu);
    for (int i = 0; i < g_fake.ntable; i++) trec_free(&g_fake.table[i]);
    g_fake.ntable = 0;
    g_fake.page_recs = 1000;
    pthread_mutex_unlock(&g_fake.mu);
}

/* table order: by key, then writer */
static int trec_cmp(const trec_t *a, const trec_t *b) {
    int c = memcmp(a->r.key.bytes, b->r.key.bytes, NODUS_KEY_BYTES);
    return c ? c : memcmp(a->r.writer.bytes, b->r.writer.bytes, NODUS_KEY_BYTES);
}

/* caller holds mu; replaces the record of the same (key, writer) */
static void table_put(const kad_record_t *r) {
    trec_t t;
    if (trec_copy(&t, r) != 0) return;
    for (int i = 0; i < g_fake.ntable; i++) {
        if (trec_cmp(&g_fake.table[i], &t) == 0) {
            trec_free(&g_fake.table[i]);
            g_fake.table[i] = t;
            return;
        }
    }
    if (g_fake.ntable == TABLE_MAX) { trec_free(&t); return; }
    int at = g_fake.ntable;
    while (at > 0 && trec_cmp(&g_fake.table[at - 1], &t) > 0) {
        g_fake.table[at] = g_fake.table[at - 1];
        at--;
    }
    g_fake.table[at] = t;
    g_fake.ntable++;
}

static const trec_t *table_find(const nodus_key_t *key, const nodus_key_t *writer) {
    for (int i = 0; i < g_fake.ntable; i++)
        if (memcmp(g_fake.table[i].r.key.bytes, key->bytes, NODUS_KEY_BYTES) == 0 &&
            (!writer || memcmp(g_fake.table[i].r.writer.bytes, writer->bytes, NODUS_KEY_BYTES) == 0))
            return &g_fake.table[i];
    return NULL;
}

/* A signed record by `id` (kind, label from a string) for the table. */
static int label_str(const char *s, uint8_t label[64]) {
    return qgp_sha3_512((const uint8_t *)s, strlen(s), label);
}

static int make_rec(kad_record_t *r, const nodus_identity_t *id, uint8_t kind,
                    const uint8_t label[64], const uint8_t *body, size_t n,
                    uint64_t seq, uint64_t end) {
    memset(r, 0, sizeof(*r));
    r->kind = kind;
    memcpy(r->label, label, 64);
    r->pk = id->pk;
    r->seq = seq;
    r->end = end;
    r->body = body;
    r->body_len = n;
    return kad_record_sign(r, &id->sk);
}

static void table_add(const nodus_identity_t *id, uint8_t kind, const char *label,
                      const uint8_t *body, size_t n, uint64_t seq, uint64_t end) {
    uint8_t l[64];
    kad_record_t r;
    if (label_str(label, l) != 0 || make_rec(&r, id, kind, l, body, n, seq, end) != 0) {
        printf("FATAL: table record\n");
        exit(1);
    }
    pthread_mutex_lock(&g_fake.mu);
    table_put(&r);
    pthread_mutex_unlock(&g_fake.mu);
}

/* A frame that did not encode is the TEST's defect (a combination the wire
 * rules forbid), never an answer: it is counted and fails the run, not
 * dropped into a client timeout. */
static void send_frame(nodus_tcp_conn_t *conn, size_t len, int rc) {
    if (rc != 0) { atomic_fetch_add(&g_fake.encode_failed, 1); return; }
    if (len > 0) nodus_tcp_send(conn, g_fake.buf, len);
}

static void answer_put(nodus_tcp_conn_t *conn, const kad_cw_put_req_t *req) {
    size_t len = 0;
    kad_cw_put_ans_t a;
    memset(&a, 0, sizeof(a));
    a.txn = req->head.txn;
    uint8_t why = 0;
    if (kad_record_authentic(&req->rec, &why) != KAD_OK) g_fake.not_authentic++;
    bool scripted = g_fake.script_at < g_fake.nscript;
    if (scripted) {
        a = g_fake.script[g_fake.script_at++];
        a.txn = req->head.txn;
        if (a.code == 0) return;           /* scripted: the node never answers this store */
    } else {
        /* the node's own rule: a record that does not beat the one held is
         * STALE (higher seq, then later end, then greater bytes) */
        const trec_t *held = table_find(&req->rec.key, &req->rec.writer);
        if (held && kad_record_cmp(&held->r, &req->rec) >= 0) {
            a.code = KAD_PUT_STALE; a.ack = 0; a.asked = 3;
            a.has_seq = true; a.newer_seq = held->r.seq;
        } else {
            a.code = KAD_PUT_STORED; a.ack = 3; a.asked = 3;
            table_put(&req->rec);
        }
    }
    if (a.code == KAD_PUT_STORED && scripted) table_put(&req->rec);
    int rc = kad_cw_put_ans_encode(&a, g_fake.buf, FAKE_BUF, &len);
    send_frame(conn, len, rc);
    /* another device wrote meanwhile: its record appears after this store */
    if (g_fake.has_install && g_fake.puts == g_fake.install_after) {
        table_put(&g_fake.install.r);
        trec_free(&g_fake.install);
        g_fake.has_install = false;
    }
}

static void answer_get(nodus_tcp_conn_t *conn, const kad_cw_get_req_t *req) {
    int mode = atomic_load(&g_fake.gmode);
    g_fake.last_get_n = req->n;
    g_fake.get_frames++;
    for (size_t i = 0; i < req->n; i++) {
        const kad_cw_get_t *g = &req->gets[i];
        g_fake.gets++;
        g_fake.had_writer_filter[i] = g->has_writer;
        if (g->has_writer) g_fake.saw_writer[i] = g->writer;
        if (g->has_after) g_fake.pages_asked++;
        size_t len = 0;
        int rc = -1;
        switch (mode) {
        case G_TIMEOUT:
            return;
        case G_BUSY: case G_CUT: case G_UNAVAIL:
            rc = kad_cw_get_ans_encode(req->head.txn, (uint8_t)i, KAD_GET_UNAVAILABLE, 0, 8,
                                       mode == G_BUSY ? KAD_REASON_BUSY :
                                       mode == G_CUT ? KAD_REASON_LOOKUP_CUT : 0,
                                       NULL, 0, false, NULL, g_fake.buf, FAKE_BUF, &len);
            break;
        case G_JUNK: {
            /* an answer to this very request whose body has an unknown field:
             * the member "ok" renamed */
            static const uint8_t ok_key[3] = { 0x62, 'o', 'k' };
            rc = kad_cw_get_ans_encode(req->head.txn, (uint8_t)i, KAD_GET_EMPTY, 5, 8, 0,
                                       NULL, 0, false, NULL, g_fake.buf, FAKE_BUF, &len);
            uint8_t *at = NULL;
            for (size_t b = 0; rc == 0 && b + 3 <= len && !at; b++)
                if (memcmp(g_fake.buf + b, ok_key, 3) == 0) at = g_fake.buf + b;
            if (at) at[2] = 'q'; else rc = -1;
            break;
        }
        case G_ERROR:
            rc = kad_cw_error_encode(req->head.txn, NODUS_ERR_UNAVAILABLE, "unavailable",
                                     g_fake.buf, FAKE_BUF, &len);
            break;
        default: {                        /* G_TABLE and G_FAIL_PAGE2 */
            if (mode == G_FAIL_PAGE2 && g->has_after) {
                rc = kad_cw_get_ans_encode(req->head.txn, (uint8_t)i, KAD_GET_UNAVAILABLE, 0, 8,
                                           KAD_REASON_BUSY, NULL, 0, false, NULL,
                                           g_fake.buf, FAKE_BUF, &len);
                break;
            }
            static kad_record_t sel[TABLE_MAX];   /* the fake's thread only, under mu */
            size_t n = 0;
            bool more = false;
            for (int t = 0; t < g_fake.ntable; t++) {
                const kad_record_t *r = &g_fake.table[t].r;
                if (memcmp(r->key.bytes, g->key.bytes, NODUS_KEY_BYTES) != 0) continue;
                if (g->has_writer && memcmp(r->writer.bytes, g->writer.bytes, NODUS_KEY_BYTES) != 0) continue;
                if (g->has_after && memcmp(r->writer.bytes, g->after.bytes, NODUS_KEY_BYTES) <= 0) continue;
                if (n == g_fake.page_recs) { more = true; break; }
                sel[n++] = *r;
            }
            if (n == 0)
                rc = kad_cw_get_ans_encode(req->head.txn, (uint8_t)i, KAD_GET_EMPTY, 5, 8, 0,
                                           NULL, 0, false, NULL, g_fake.buf, FAKE_BUF, &len);
            else
                rc = kad_cw_get_ans_encode(req->head.txn, (uint8_t)i, KAD_GET_FOUND, 5, 8, 0,
                                           sel, n, more, more ? &sel[n - 1].writer : NULL,
                                           g_fake.buf, FAKE_BUF, &len);
            break;
        }
        }
        send_frame(conn, len, rc);
    }
}

static void on_frame(nodus_tcp_conn_t *conn, const uint8_t *payload, size_t len, void *ctx) {
    (void)ctx;
    kad_cw_peek_t pk;
    if (kad_cw_peek(payload, len, &pk) != KAD_OK || pk.type != 'q') return;
    pthread_mutex_lock(&g_fake.mu);
    if (pk.is_put) {
        kad_cw_put_req_t *req = calloc(1, sizeof(*req));
        if (req && kad_cw_put_req_decode(payload, len, req) == KAD_OK) {
            g_fake.puts++;
            if (g_fake.nhist < HIST_MAX && trec_copy(&g_fake.hist[g_fake.nhist], &req->rec) == 0)
                g_fake.nhist++;
            answer_put(conn, req);
        }
        free(req);
    } else if (pk.is_get) {
        kad_cw_get_req_t *req = calloc(1, sizeof(*req));
        if (req && kad_cw_get_req_decode(payload, len, req) == KAD_OK) answer_get(conn, req);
        free(req);
    }
    pthread_mutex_unlock(&g_fake.mu);
}

static void *fake_thread(void *arg) {
    (void)arg;
    while (!atomic_load(&g_fake.stop)) nodus_tcp_poll(g_fake.tcp, 10);
    return NULL;
}

static int fake_start(void) {
    memset(&g_fake, 0, sizeof(g_fake));
    pthread_mutex_init(&g_fake.mu, NULL);
    g_fake.page_recs = 1000;
    g_fake.tcp = calloc(1, sizeof(nodus_tcp_t));
    g_fake.buf = malloc(FAKE_BUF);
    if (!g_fake.tcp || !g_fake.buf || nodus_identity_generate(&g_fake.node) != 0 ||
        nodus_tcp_init(g_fake.tcp, -1) != 0)
        return -1;
    g_fake.tcp->on_frame = on_frame;
    if (!(g_fake.mod = nts_attach(g_fake.tcp, &g_fake.node)) ||
        nodus_tcp_listen(g_fake.tcp, "127.0.0.1", 0) != 0)
        return -1;
    return pthread_create(&g_fake.tid, NULL, fake_thread, NULL) == 0 ? 0 : -1;
}

static void fake_stop(void) {
    atomic_store(&g_fake.stop, true);
    pthread_join(g_fake.tid, NULL);
    table_clear();
    fake_reset_counts();
    nodus_tcp_close(g_fake.tcp);
    nodus_inter_session_free(g_fake.mod);
    nodus_identity_clear(&g_fake.node);
    free(g_fake.tcp);
    free(g_fake.buf);
    pthread_mutex_destroy(&g_fake.mu);
}

/* ── helpers ─────────────────────────────────────────────────────────── */

/* A fixed byte pattern standing in for the round-3 key an older version wrote
 * into a profile's kyber_pubkey field. It is only bytes: no round-3 code is
 * linked here, and the field is signed as bytes whatever they are. */
static void old_key_pattern(uint8_t *out, size_t n) {
    for (size_t i = 0; i < n; i++) out[i] = (uint8_t)(i * 31 + 7);
}

/* A valid own profile record, bio `bio`, version `version`. `old_key`: the
 * kyber_pubkey field carries the fixed pattern (a record of an older version);
 * else it is zero, as the module writes it. */
static char *profile_json_k(const char *bio, uint32_t version, bool old_key) {
    dna_unified_identity_t *id = dna_identity_create();
    if (!id) return NULL;
    memcpy(id->fingerprint, g_keys->fp, NC_FP_HEX_LEN);
    memcpy(id->dilithium_pubkey, g_keys->id.pk.bytes, sizeof(id->dilithium_pubkey));
    if (old_key) old_key_pattern(id->kyber_pubkey, sizeof(id->kyber_pubkey));
    snprintf(id->bio, sizeof(id->bio), "%s", bio);
    id->version = version;
    id->timestamp = 1700000000ULL;
    char *u = dna_identity_to_json_unsigned(id);
    size_t sl = sizeof(id->signature);
    char *json = NULL;
    if (u && qgp_dsa87_sign(id->signature, &sl, (const uint8_t *)u, strlen(u),
                            g_keys->id.sk.bytes) == 0)
        json = dna_identity_to_json(id);
    free(u);
    dna_identity_free(id);
    return json;
}

static char *profile_json(const char *bio, uint32_t version) {
    return profile_json_k(bio, version, false);
}

static void table_profile(const char *bio, uint32_t version, uint64_t seq, uint64_t end) {
    char *j = profile_json(bio, version);
    table_add(&g_keys->id, KAD_KIND_OWNED, "profile", (const uint8_t *)j, strlen(j), seq, end);
    free(j);
}

/* The same, the record of an older version (the old key in kyber_pubkey). */
static void table_profile_old_key(const char *bio, uint32_t version, uint64_t seq, uint64_t end) {
    char *j = profile_json_k(bio, version, true);
    table_add(&g_keys->id, KAD_KIND_OWNED, "profile", (const uint8_t *)j, strlen(j), seq, end);
    free(j);
}

/* the i-th record the fake received, or NULL */
static const kad_record_t *got(int i) {
    return i >= 0 && i < g_fake.nhist ? &g_fake.hist[i].r : NULL;
}

static bool bytes_zero(const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++) if (p[i]) return false;
    return true;
}

/* The profile body of record `r` parses and its kyber_pubkey is all zero. */
static bool kyber_field_zero(const kad_record_t *r) {
    char *body = r ? strndup((const char *)r->body, r->body_len) : NULL;
    dna_unified_identity_t *id = NULL;
    bool ok = body && dna_identity_from_json(body, &id) == 0 && id &&
              bytes_zero(id->kyber_pubkey, sizeof(id->kyber_pubkey));
    dna_identity_free(id);
    free(body);
    return ok;
}

static bool label_is(const kad_record_t *r, const char *s) {
    uint8_t l[64];
    return r && label_str(s, l) == 0 && memcmp(l, r->label, 64) == 0;
}

static bool authentic(const kad_record_t *r) {
    uint8_t why;
    return r && kad_record_authentic(r, &why) == KAD_OK;
}

static int puts_now(void) {
    pthread_mutex_lock(&g_fake.mu);
    int n = g_fake.puts;
    pthread_mutex_unlock(&g_fake.mu);
    return n;
}

/* A request body from `from` (only its fingerprint is read) sealed to `to`. */
static int build_req(const nc_keys_t *from, const nc_keys_t *to, const char *note,
                     uint8_t **bytes, size_t *len) {
    uint8_t salt[NC_SALT_LEN];
    memset(salt, 0x5c, sizeof(salt));
    return nc_request_build(from, to->fp, to->mlkem_pk, NC_REQ_KIND_REQUEST, note, salt, NULL, NOW, bytes, len);
}

/* The device's memory of the numbers it signed (nc_seqmem_t); every case
 * starts with none, so a case's expected number depends on that case only. */
static nc_seqmem_t g_seqmem;

static void begin(gmode_t mode) {
    table_clear();
    fake_reset_counts();
    memset(&g_seqmem, 0, sizeof(g_seqmem));
    atomic_store(&g_fake.gmode, mode);
}

/* The fake installs `r` (another device's record) right after the n-th store
 * of this case arrives. */
static void install_after_put(int n, const kad_record_t *r) {
    pthread_mutex_lock(&g_fake.mu);
    if (trec_copy(&g_fake.install, r) == 0) { g_fake.has_install = true; g_fake.install_after = n; }
    pthread_mutex_unlock(&g_fake.mu);
}

static void script_put(uint8_t code, uint8_t ack, uint8_t asked, uint8_t reason,
                       bool has_seq, uint64_t newer) {
    pthread_mutex_lock(&g_fake.mu);
    kad_cw_put_ans_t *a = &g_fake.script[g_fake.nscript++];
    memset(a, 0, sizeof(*a));
    a->code = code; a->ack = ack; a->asked = asked; a->reason = reason;
    a->has_seq = has_seq; a->newer_seq = newer;
    pthread_mutex_unlock(&g_fake.mu);
}

/* ── reads (F) ───────────────────────────────────────────────────────── */

static void read_case(const nc_ctx_t *ctx, gmode_t mode, nc_outcome_t want,
                      nc_why_t why, const char *name) {
    begin(mode);
    nc_read_t raw;
    dna_unified_identity_t *id = NULL;
    nc_profile_read(ctx, g_keys->fp, &raw, &id, NULL);
    CHECK(raw.outcome == want && (want != NC_UNREADABLE || raw.why == why) &&
          (want == NC_FOUND) == (id != NULL), name);
    dna_identity_free(id);
    nc_read_clear(&raw);
}

static void test_reads(nc_ctx_t *ctx) {
    read_case(ctx, G_TIMEOUT, NC_UNREADABLE, NC_WHY_TIMEOUT, "F1 timeout -> UNREADABLE(timeout)");
    read_case(ctx, G_TABLE, NC_EMPTY, NC_WHY_NONE, "F2 EMPTY -> EMPTY");
    read_case(ctx, G_BUSY, NC_UNREADABLE, NC_WHY_BUSY, "F3 UNAVAILABLE(busy) -> UNREADABLE(busy), never EMPTY");
    read_case(ctx, G_CUT, NC_UNREADABLE, NC_WHY_LOOKUP_CUT, "F3 UNAVAILABLE(lookup cut) -> UNREADABLE(lookup_cut)");
    read_case(ctx, G_UNAVAIL, NC_UNREADABLE, NC_WHY_UNAVAILABLE, "F3 UNAVAILABLE -> UNREADABLE(unavailable)");
    read_case(ctx, G_JUNK, NC_UNREADABLE, NC_WHY_UNDECODABLE, "F5 an answer that does not decode -> UNREADABLE");
    read_case(ctx, G_ERROR, NC_UNREADABLE, NC_WHY_NODE_ERROR, "F5 an error frame -> UNREADABLE(node_error)");

    /* F6 a good own profile; seq and end come back */
    begin(G_TABLE);
    table_profile("from-dht", 5, 7, NOW + DAY);
    nc_read_t raw;
    dna_unified_identity_t *id = NULL;
    nc_profile_read(ctx, g_keys->fp, &raw, &id, NULL);
    CHECK(raw.outcome == NC_FOUND && id && strcmp(id->bio, "from-dht") == 0 && id->version == 5 &&
          raw.value && raw.value->seq == 7 && raw.value->end == NOW + DAY,
          "F6 good own profile -> FOUND, record verified, seq and end of the record");
    dna_identity_free(id);
    nc_read_clear(&raw);

    /* F5b a record signed by another key under the own key is not usable as a
     * whole (the library: not asked for) */
    begin(G_TABLE);
    {
        uint8_t l[64];
        kad_record_t r;
        nodus_key_t own;
        nc_fp_parse(g_keys->fp, &own);
        label_str("profile", l);
        make_rec(&r, g_stranger, KAD_KIND_OWNED, l, (const uint8_t *)"{}", 2, 5, NOW + DAY);
        /* the fake serves it under the OWN key: key and writer as the stranger's
         * record has them differ from what was asked for */
        kad_key_derive(KAD_KIND_OWNED, &own, l, &r.key);
        pthread_mutex_lock(&g_fake.mu);
        table_put(&r);
        pthread_mutex_unlock(&g_fake.mu);
    }
    dna_unified_identity_t *id2 = NULL;
    nc_profile_read(ctx, g_keys->fp, &raw, &id2, NULL);
    CHECK(raw.outcome == NC_UNREADABLE && !id2,
          "F5 a record that is not the owner's under the owner's key -> UNREADABLE, never FOUND");
    nc_read_clear(&raw);

    /* F4 a clock one hour fast: the record ended 30 minutes ago by it */
    begin(G_TABLE);
    table_profile("soon-gone", 3, 4, NOW + 1800);
    nc_ctx_t fast = *ctx;
    fast.now = NOW + 3600;
    nc_profile_read(&fast, g_keys->fp, &raw, &id2, NULL);
    CHECK(raw.outcome == NC_UNREADABLE && raw.why == NC_WHY_EXPIRED_HERE && !id2,
          "F4 every record expired by this clock (clock 1 h fast) -> UNREADABLE(expired_here), not EMPTY");
    nc_read_clear(&raw);

    /* F4b an OPEN key: the expired entry is left out alone, the other stays */
    begin(G_TABLE);
    {
        nc_addr_t a;
        nc_addr_requests(g_keys->fp, NULL, &a);
        char lab[NC_FP_HEX_LEN + 16];
        snprintf(lab, sizeof(lab), "%s:requests", g_keys->fp);
        table_add(g_stranger, KAD_KIND_OPEN, lab, (const uint8_t *)"old", 3, 1, NOW + 1800);
        table_add(&g_peer_keys->id, KAD_KIND_OPEN, lab, (const uint8_t *)"new", 3, 1, NOW + DAY);
    }
    typedef struct { size_t n; int old_seen; int new_seen; } cnt_t;
    cnt_t cnt = { 0, 0, 0 };
    int count_fn(void *u, const nc_row_t *rows, size_t n);
    nc_open_t op;
    nc_addr_t ra;
    nc_addr_requests(g_keys->fp, NULL, &ra);
    nc_read_open(&fast, &ra, count_fn, &cnt, NULL, &op);
    CHECK(op.outcome == NC_FOUND && cnt.new_seen == 1 && cnt.old_seen == 0 && op.expired == 1,
          "F4b OPEN key, clock 1 h fast: the expired entry is left out alone, the other is returned");
}

int count_fn(void *u, const nc_row_t *rows, size_t n) {
    typedef struct { size_t n; int old_seen; int new_seen; } cnt_t;
    cnt_t *c = u;
    for (size_t i = 0; i < n; i++) {
        c->n++;
        if (rows[i].data_len == 3 && memcmp(rows[i].data, "old", 3) == 0) c->old_seen++;
        if (rows[i].data_len == 3 && memcmp(rows[i].data, "new", 3) == 0) c->new_seen++;
    }
    return 0;
}

/* ── the own profile (W) ─────────────────────────────────────────────── */

static void write_gate_case(nc_ctx_t *ctx, gmode_t mode, bool fresh, const char *name) {
    begin(mode);
    ctx->fresh = fresh;
    nc_profile_result_t r;
    int rc = nc_profile_publish(ctx, "{\"bio\":\"edited\"}", &r);
    CHECK(rc == NC_OK && r.status == NC_PROFILE_WAIT && puts_now() == 0, name);
}

static void test_profile_writes(nc_ctx_t *ctx) {
    ctx->named = false;
    write_gate_case(ctx, G_TIMEOUT, true, "W1a timeout: wait, zero stores (even fresh)");
    write_gate_case(ctx, G_BUSY, true, "W1b UNAVAILABLE: wait, zero stores");
    write_gate_case(ctx, G_JUNK, true, "W1c undecodable: wait, zero stores");
    write_gate_case(ctx, G_ERROR, true, "W1d error frame: wait, zero stores");
    write_gate_case(ctx, G_TABLE, false, "W2 EMPTY, restored identity: wait, zero stores (Q1)");

    uint8_t plabel[64];
    label_str("profile", plabel);

    /* W3 EMPTY, fresh, no chain name */
    {
        begin(G_TABLE);
        ctx->fresh = true;
        nc_profile_result_t r;
        int rc = nc_profile_publish(ctx, "{\"bio\":\"hello\",\"wallets\":{\"eth\":\"0xabc\"}}", &r);
        const kad_record_t *s = got(0);
        CHECK(rc == NC_OK && r.status == NC_PROFILE_PUBLISHED && r.created && puts_now() == 1 &&
              s && s->kind == KAD_KIND_OWNED && label_is(s, "profile") && authentic(s) &&
              s->end == NOW + NC_LIFE_LIMIT_SEC && s->seq == NOW && r.put.outcome == NODUS_DPUT_STORED &&
              r.put.stored_by == 3 && r.put.asked == 3,
              "W3 EMPTY, fresh, no name: one OWNED store, label profile, end = now + 30 d - 1 h, seq = clock");
        CHECK(NC_LIFE_LIMIT_SEC == 30u * 86400u - 3600u, "W3b the limit minus 1 hour is 2 588 400 s");
    }
    /* W3c the same with a chain name: no end */
    {
        begin(G_TABLE);
        ctx->fresh = true;
        ctx->named = true;
        nc_profile_result_t r;
        int rc = nc_profile_publish(ctx, "{\"bio\":\"hello\"}", &r);
        const kad_record_t *s = got(0);
        CHECK(rc == NC_OK && r.status == NC_PROFILE_PUBLISHED && s && s->end == 0 && authentic(s),
              "W3c with a chain name: end is 0 (no end)");
        ctx->named = false;
    }
    /* W4 FOUND */
    {
        begin(G_TABLE);
        table_profile("from-dht", 5, NOW + 500, NOW + 10 * DAY);   /* a number above the clock */
        ctx->fresh = false;
        nc_profile_result_t r;
        int rc = nc_profile_publish(ctx, "{\"location\":\"Istanbul\"}", &r);
        const kad_record_t *s = got(0);
        CHECK(rc == NC_OK && r.status == NC_PROFILE_PUBLISHED && !r.created && r.version == 6 &&
              puts_now() == 1 && s && s->seq == NOW + 501 && authentic(s) &&
              s->end == NOW + NC_LIFE_LIMIT_SEC,
              "W4 FOUND: one store, version + 1, seq = max(clock, read seq + 1), end 30 d - 1 h");
        dna_unified_identity_t *back = NULL;
        char *body = s ? strndup((const char *)s->body, s->body_len) : NULL;
        CHECK(body && dna_identity_from_json(body, &back) == 0 && back &&
              strcmp(back->bio, "from-dht") == 0,
              "W4b the unedited field (bio from the node) is kept");
        dna_identity_free(back);
        free(body);
    }
    /* W5 two stores in one second */
    {
        begin(G_TABLE);
        table_profile("a", 1, 1, NOW + 10 * DAY);
        ctx->fresh = false;
        nc_profile_result_t r1, r2;
        nc_profile_publish(ctx, "{\"bio\":\"one\"}", &r1);
        nc_profile_publish(ctx, "{\"bio\":\"two\"}", &r2);
        const kad_record_t *a = got(0), *b = got(1);
        CHECK(a && b && b->seq > a->seq && a->seq == NOW && b->seq == NOW + 1 && puts_now() == 2,
              "W5 two stores of one key in the same second get different, rising numbers");
    }
    /* W6 STALE */
    {
        begin(G_TABLE);
        table_profile("base", 5, 100, NOW + 10 * DAY);
        /* the first store is answered STALE, with a number far above anything real */
        script_put(KAD_PUT_STALE, 0, 3, 0, true, 0xFFFFFFFFFFFFFF00ULL);
        ctx->fresh = false;
        /* another device wrote meanwhile: its newer version (seq above the
         * clock, version 9) appears in the node's table right after the first
         * store arrived */
        char *j = profile_json("from-other-device", 9);
        {
            uint8_t l[64];
            kad_record_t r;
            label_str("profile", l);
            make_rec(&r, &g_keys->id, KAD_KIND_OWNED, l, (const uint8_t *)j, strlen(j),
                     NOW + 700, NOW + 10 * DAY);
            install_after_put(1, &r);
        }
        free(j);
        nc_profile_result_t r;
        int rc = nc_profile_publish(ctx, "{\"location\":\"Ankara\"}", &r);
        const kad_record_t *a = got(0), *b = got(1);
        CHECK(rc == NC_OK && r.status == NC_PROFILE_PUBLISHED && puts_now() == 2 && r.put.retried &&
              a && b && a->seq == NOW,
              "W6 STALE: the flow ran once more from a fresh read: two stores, the second reported as retried");
        CHECK(b && b->seq == NOW + 701 && b->seq < 0xFFFFFFFFFFFFFF00ULL && authentic(b),
              "W6b the second store is signed above the record read again (its seq + 1); the number in the STALE answer is never used");
        char *body = b ? strndup((const char *)b->body, b->body_len) : NULL;
        dna_unified_identity_t *back = NULL;
        CHECK(body && dna_identity_from_json(body, &back) == 0 && back &&
              strcmp(back->bio, "from-other-device") == 0 && back->version == 10 && r.version == 10 &&
              strstr(body, "Ankara") != NULL,
              "W6c the change was applied to THAT version: its fields kept (bio), version + 1, the edit made");
        dna_identity_free(back);
        free(body);
    }
    /* W6d STALE, and the version that beat ours cannot be found */
    {
        begin(G_TABLE);
        table_profile("older", 5, 100, NOW + 10 * DAY);
        script_put(KAD_PUT_STALE, 0, 3, 0, true, NOW + 700);
        nc_profile_result_t r;
        int rc = nc_profile_publish(ctx, "{\"location\":\"Ankara\"}", &r);
        CHECK(rc == NC_OK && r.status == NC_PROFILE_FAILED && r.put.outcome == NODUS_DPUT_STALE && puts_now() == 1,
              "W6d STALE and the read shows only the older version: nothing is signed on it, FAILED, one store");
    }
    /* W7 NOT STORED / REFUSED with reasons */
    {
        struct { uint8_t code, ack, reason; const char *name; } cases[] = {
            { KAD_PUT_NOT_STORED, 0, KAD_REASON_NODE_FULL,  "W7a NOT STORED (node full)" },
            { KAD_PUT_NOT_STORED, 0, KAD_REASON_OWNER_FULL, "W7b NOT STORED (owner full)" },
            { KAD_PUT_REFUSED,    0, KAD_REASON_LIFE_TOO_LONG, "W7c REFUSED (life too long)" },
            { KAD_PUT_REFUSED,    0, KAD_REASON_INVALID,    "W7d REFUSED (invalid)" },
            { KAD_PUT_NOT_STORED, 0, KAD_REASON_CHAIN_UNREADABLE, "W7e NOT STORED (chain unreadable)" },
            { KAD_PUT_NOT_STORED, 0, KAD_REASON_BUSY,       "W7f NOT STORED (busy)" },
            { KAD_PUT_NOT_STORED, 0, KAD_REASON_LOOKUP_CUT, "W7g NOT STORED (lookup cut)" },
            { KAD_PUT_REFUSED,    0, KAD_REASON_KEY_MISMATCH, "W7i REFUSED (key mismatch)" },
            { KAD_PUT_REFUSED,    0, KAD_REASON_EXPIRED,    "W7j REFUSED (expired)" },
            { KAD_PUT_REFUSED,    0, KAD_REASON_BODY_TOO_LARGE, "W7k REFUSED (body too large)" },
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            begin(G_TABLE);
            ctx->fresh = true;
            script_put(cases[i].code, cases[i].ack, 3, cases[i].reason, false, 0);
            nc_profile_result_t r;
            int rc = nc_profile_publish(ctx, "{\"bio\":\"x\"}", &r);
            char nm[96];
            snprintf(nm, sizeof(nm), "%s: FAILED with its outcome, reason and counts", cases[i].name);
            CHECK(rc == NC_OK && r.status == NC_PROFILE_FAILED &&
                  (int)r.put.outcome == (int)(cases[i].code == KAD_PUT_REFUSED ? NODUS_DPUT_REFUSED
                                                                              : NODUS_DPUT_NOT_STORED) &&
                  r.put.reason == cases[i].reason && r.put.stored_by == 0 && r.put.asked == 3 &&
                  puts_now() == 1, nm);
        }
        /* W7h COULD NOT: the node never answers the store (the library's own wait) */
        begin(G_TABLE);
        ctx->fresh = true;
        script_put(0, 0, 0, 0, false, 0);
        nc_profile_result_t r;
        int rc = nc_profile_publish(ctx, "{\"bio\":\"x\"}", &r);
        CHECK(rc == NC_OK && r.status == NC_PROFILE_FAILED && r.put.outcome == NODUS_DPUT_COULD_NOT &&
              puts_now() == 1,
              "W7h COULD NOT (no answer to the store): FAILED, never stored");
    }
    /* W8 the device has seen a newer own profile */
    {
        begin(G_TABLE);
        table_profile("old-copy", 5, 10, NOW + 10 * DAY);
        ctx->fresh = false;
        ctx->profile_floor = 11;
        nc_read_t raw;
        nc_profile_read(ctx, g_keys->fp, &raw, NULL, NULL);
        CHECK(raw.outcome == NC_UNREADABLE && raw.why == NC_WHY_STALE_COPY,
              "W8 a fetched own profile with a lower number than the device has seen -> UNREADABLE(stale_copy)");
        nc_read_clear(&raw);
        nc_profile_result_t r;
        int rc = nc_profile_publish(ctx, "{\"bio\":\"y\"}", &r);
        CHECK(rc == NC_OK && r.status == NC_PROFILE_WAIT && puts_now() == 0,
              "W8b ... and the update waits with zero stores (never written over the newer one)");
        ctx->profile_floor = 0;
    }
    /* W9 the fetched record has "no end", this call has no name */
    {
        begin(G_TABLE);
        table_profile("named", 5, 10, 0);
        ctx->fresh = false;
        ctx->named = false;
        nc_profile_result_t r;
        int rc = nc_profile_publish(ctx, "{\"bio\":\"z\"}", &r);
        CHECK(rc == NC_OK && r.status == NC_PROFILE_WAIT && puts_now() == 0,
              "W9 the record read has no end and no chain name is given: wait, zero stores");
        ctx->named = true;
        rc = nc_profile_publish(ctx, "{\"bio\":\"z\"}", &r);
        const kad_record_t *s = got(0);
        CHECK(rc == NC_OK && r.status == NC_PROFILE_PUBLISHED && s && s->end == 0,
              "W9b with the chain name the replacement is written, again with no end");
        ctx->named = false;
    }
    /* W10 no round-3 key is published: kyber_pubkey is written as zero bytes,
     * in the first record and in a later one, and the record still verifies
     * (nc_profile_check is the check 0.1.184 to 0.1.186 and the older apps make:
     * the JSON is written again, always with that field, and the signature is
     * checked over it).
     * How it could pass falsely: a zero field is also what a record without a
     * key looks like, so W10c first shows that the record the later write
     * replaces really carries bytes there. */
    {
        begin(G_TABLE);
        ctx->fresh = true;
        nc_profile_result_t r;
        int rc = nc_profile_publish(ctx, "{\"bio\":\"first\"}", &r);
        const kad_record_t *s = got(0);
        CHECK(rc == NC_OK && r.status == NC_PROFILE_PUBLISHED && s && kyber_field_zero(s) &&
              nc_profile_check(g_keys->fp, s->body, s->body_len, NULL, NULL) == 0,
              "W10a the first record has zero kyber_pubkey bytes and verifies");

        char *carries = profile_json_k("x", 1, true);
        dna_unified_identity_t *old = NULL;
        CHECK(carries && dna_identity_from_json(carries, &old) == 0 && old &&
              !bytes_zero(old->kyber_pubkey, sizeof(old->kyber_pubkey)) &&
              nc_profile_check(g_keys->fp, (const uint8_t *)carries, strlen(carries), NULL, NULL) == 0,
              "W10c a record of an older version carries real bytes there and verifies (the control for W10b)");
        dna_identity_free(old);
        free(carries);

        begin(G_TABLE);
        table_profile_old_key("older-version", 5, NOW + 500, NOW + 10 * DAY);
        ctx->fresh = false;
        rc = nc_profile_publish(ctx, "{\"location\":\"Izmir\"}", &r);
        s = got(0);
        CHECK(rc == NC_OK && r.status == NC_PROFILE_PUBLISHED && !r.created && s && kyber_field_zero(s) &&
              nc_profile_check(g_keys->fp, s->body, s->body_len, NULL, NULL) == 0,
              "W10b a later write over a record that carried a real old key writes zero bytes and verifies");
    }
}

/* ── the contact list (L) ────────────────────────────────────────────── */

static const char *FP_X =
    "aa11111111111111111111111111111111111111111111111111111111111111"
    "1111111111111111111111111111111111111111111111111111111111111111";
static const char *FP_Y =
    "bb22222222222222222222222222222222222222222222222222222222222222"
    "2222222222222222222222222222222222222222222222222222222222222222";
static const char *FP_Z =
    "cc33333333333333333333333333333333333333333333333333333333333333"
    "3333333333333333333333333333333333333333333333333333333333333333";

static void table_list(const nc_keys_t *keys, const nc_contact_t *items, size_t n,
                       uint64_t seq, uint64_t end) {
    uint8_t *blob = NULL;
    size_t len = 0;
    if (nc_contactlist_build(keys, items, n, NOW, &blob, &len) != NC_OK) {
        printf("FATAL: list build\n");
        exit(1);
    }
    table_add(&keys->id, KAD_KIND_OWNED, "contactlist", blob, len, seq, end);
    free(blob);
}

/* A list as it stands on the network, with the Seal changed after it was
 * built: byte 9 of the Seal (its method) set to `method`, and with `damage`
 * one byte of the encrypted part flipped. The record around it is signed by the
 * owner as usual, so it passes every check of the read primitive.
 * method 2 stands for a list an older version wrote with round-3 Kyber: the
 * module never opens it, so only the header byte matters and no round-3 code
 * is needed here. */
static void table_list_variant(const nc_keys_t *keys, const nc_contact_t *items, size_t n,
                               uint64_t seq, uint64_t end, uint8_t method, bool damage) {
    uint8_t *blob = NULL;
    size_t len = 0;
    const uint8_t *enc = NULL;
    uint32_t enc_len = 0;
    if (nc_contactlist_build(keys, items, n, NOW, &blob, &len) != NC_OK ||
        dht_contactlist_blob_parse(blob, len, NULL, NULL, &enc, &enc_len) != 0 || enc_len < 1700) {
        printf("FATAL: list variant build\n");
        exit(1);
    }
    ((uint8_t *)enc)[9] = method;
    /* header 20 + one recipient entry 1608 + nonce 12: the next byte is the
     * first of the AES-GCM ciphertext, so the tag no longer matches */
    if (damage) ((uint8_t *)enc)[20 + 1608 + 12 + 1] ^= 0x01;
    table_add(&keys->id, KAD_KIND_OWNED, "contactlist", blob, len, seq, end);
    free(blob);
}

/* The method byte (byte 9) of the Seal inside a stored list body, 0 if the
 * body is not a list blob. */
static uint8_t list_body_method(const kad_record_t *r) {
    const uint8_t *enc = NULL;
    uint32_t enc_len = 0;
    if (!r || dht_contactlist_blob_parse(r->body, r->body_len, NULL, NULL, &enc, &enc_len) != 0 ||
        enc_len < 20)
        return 0;
    return enc[9];
}

static nc_contact_t contact(const char *fp, int salt_byte) {
    nc_contact_t c;
    memset(&c, 0, sizeof(c));
    memcpy(c.fp, fp, NC_FP_HEX_LEN);
    if (salt_byte) { c.has_salt = true; memset(c.salt, salt_byte, NC_SALT_LEN); }
    return c;
}

static void test_contact_list(nc_ctx_t *ctx) {
    nc_contact_t add[2] = { contact(FP_Y, 0x22), contact(FP_Z, 0) };
    nc_list_result_t r;
    ctx->named = false;

    /* L1 after an unreadable read */
    {
        gmode_t modes[3] = { G_TIMEOUT, G_BUSY, G_JUNK };
        int all = 1;
        for (int i = 0; i < 3; i++) {
            begin(modes[i]);
            ctx->fresh = true;
            all = all && nc_contactlist_add(ctx, add, 2, &r) == NC_OK &&
                  r.status == NC_LIST_WAIT && puts_now() == 0;
        }
        CHECK(all, "L1 contact list after timeout / unavailable / undecodable: wait, zero stores (even fresh)");
    }
    begin(G_TABLE);
    ctx->fresh = false;
    CHECK(nc_contactlist_add(ctx, add, 2, &r) == NC_OK && r.status == NC_LIST_WAIT && puts_now() == 0,
          "L2 EMPTY, restored identity: wait, zero stores (Q1)");
    /* L3 EMPTY fresh */
    begin(G_TABLE);
    ctx->fresh = true;
    int rc = nc_contactlist_add(ctx, add, 2, &r);
    const kad_record_t *s = got(0);
    CHECK(rc == NC_OK && r.status == NC_LIST_PUBLISHED && r.created && puts_now() == 1 && s &&
          s->kind == KAD_KIND_OWNED && label_is(s, "contactlist") && authentic(s) &&
          s->end == NOW + NC_LIFE_LIMIT_SEC && s->seq == NOW,
          "L3 EMPTY, fresh: one OWNED store, label contactlist, end 30 d - 1 h");
    nc_contactlist_t back;
    nc_contactlist_read(ctx, &back);
    CHECK(back.read.outcome == NC_FOUND && back.count == 2 && strcmp(back.items[0].fp, FP_Y) == 0 &&
          back.items[0].has_salt && back.items[0].salt[0] == 0x22 && strcmp(back.items[1].fp, FP_Z) == 0 &&
          back.seq == NOW,
          "L3b the stored list reads back as the own list (CLST blob, self-Seal, authorship)");
    nc_contactlist_clear(&back);

    /* L4 FOUND: the union of the fetched list and the device's contacts */
    {
        begin(G_TABLE);
        nc_contact_t held[2] = { contact(FP_X, 0x11), contact(FP_Y, 0x99) };
        table_list(g_keys, held, 2, 50, NOW + 10 * DAY);
        ctx->fresh = false;
        nc_contact_t dev[2] = { contact(FP_Y, 0x22), contact(FP_Z, 0x33) };
        rc = nc_contactlist_add(ctx, dev, 2, &r);
        s = got(0);
        nc_contactlist_t u;
        memset(&u, 0, sizeof(u));
        int ok = 0;
        if (s) {
            /* serve the written record back and read it */
            nc_contactlist_read(ctx, &u);
            ok = u.read.outcome == NC_FOUND && u.count == 3 && strcmp(u.items[0].fp, FP_X) == 0 &&
                 strcmp(u.items[1].fp, FP_Y) == 0 && u.items[1].salt[0] == 0x99 &&
                 strcmp(u.items[2].fp, FP_Z) == 0;
        }
        CHECK(rc == NC_OK && r.status == NC_LIST_PUBLISHED && r.salt_kept == 1 && r.count_before == 2 &&
              r.count_after == 3 && s && s->seq == NOW && ok,
              "L4 FOUND: the list written is the union; the fetched entries keep place and salt (a different salt counted, not written)");
        nc_contactlist_clear(&u);
    }
    /* L5 unchanged */
    {
        begin(G_TABLE);
        nc_contact_t held[2] = { contact(FP_X, 0x11), contact(FP_Y, 0x22) };
        table_list(g_keys, held, 2, 50, NOW + 10 * DAY);
        nc_contact_t dev[1] = { contact(FP_Y, 0x22) };
        CHECK(nc_contactlist_add(ctx, dev, 1, &r) == NC_OK && r.status == NC_LIST_UNCHANGED && puts_now() == 0,
              "L5 the fetched list already holds every entry: unchanged, zero stores");
    }
    /* L6 a list sealed by another identity under the own key */
    {
        begin(G_TABLE);
        nc_contact_t held[1] = { contact(FP_X, 0x11) };
        uint8_t *blob = NULL;
        size_t len = 0;
        nc_contactlist_build(g_peer_keys, held, 1, NOW, &blob, &len);
        table_add(&g_keys->id, KAD_KIND_OWNED, "contactlist", blob, len, 5, NOW + DAY);
        free(blob);
        nc_contact_t dev[1] = { contact(FP_Z, 0) };
        nc_contactlist_t l;
        nc_contactlist_read(ctx, &l);
        CHECK(l.read.outcome == NC_UNREADABLE && l.read.why == NC_WHY_BAD_RECORD,
              "L6 a list sealed by another identity -> UNREADABLE(bad_record)");
        nc_contactlist_clear(&l);
        CHECK(nc_contactlist_add(ctx, dev, 1, &r) == NC_OK && r.status == NC_LIST_WAIT && puts_now() == 0,
              "L6b ... and nothing is written");
    }
    /* L7 STALE: read again, union on the newer list, one more store */
    {
        begin(G_TABLE);
        nc_contact_t held[1] = { contact(FP_X, 0x11) };
        table_list(g_keys, held, 1, 50, NOW + 10 * DAY);
        script_put(KAD_PUT_STALE, 0, 3, 0, true, 0xFFFFFFFFFFFFFF00ULL);
        /* another device added Y meanwhile: its list (seq above the clock)
         * appears right after the first store arrived */
        {
            nc_contact_t newer[2] = { contact(FP_X, 0x11), contact(FP_Y, 0x22) };
            uint8_t *blob = NULL;
            size_t blen = 0;
            uint8_t l[64];
            kad_record_t nr;
            nc_contactlist_build(g_keys, newer, 2, NOW, &blob, &blen);
            label_str("contactlist", l);
            make_rec(&nr, &g_keys->id, KAD_KIND_OWNED, l, blob, blen, NOW + 700, NOW + 10 * DAY);
            install_after_put(1, &nr);
            free(blob);
        }
        nc_contact_t dev[1] = { contact(FP_Z, 0) };
        rc = nc_contactlist_add(ctx, dev, 1, &r);
        const kad_record_t *a = got(0), *b = got(1);
        CHECK(rc == NC_OK && r.status == NC_LIST_PUBLISHED && puts_now() == 2 && r.put.retried && a && b &&
              a->seq == NOW && b->seq == NOW + 701 && authentic(b),
              "L7 STALE: the flow ran once more from a fresh read; the second store is signed above the record read again, never the number in the answer");
        nc_contactlist_t u;
        nc_contactlist_read(ctx, &u);
        CHECK(u.read.outcome == NC_FOUND && u.count == 3 && strcmp(u.items[0].fp, FP_X) == 0 &&
              strcmp(u.items[1].fp, FP_Y) == 0 && strcmp(u.items[2].fp, FP_Z) == 0,
              "L7b the list now held is the newer list plus the device's contact (the other device's entry is not lost)");
        nc_contactlist_clear(&u);
    }
    /* L9 renewal (L10 of the plan): the page says less than 10 days remain; the
     * union is stored again although it holds nothing new, with a new end */
    {
        begin(G_TABLE);
        nc_contact_t held[1] = { contact(FP_X, 0x11) };
        table_list(g_keys, held, 1, 50, NOW + 5 * DAY);
        nc_contact_t dev[1] = { contact(FP_X, 0x11) };
        CHECK(nc_contactlist_add(ctx, dev, 1, &r) == NC_OK && r.status == NC_LIST_UNCHANGED && puts_now() == 0,
              "L9a without the renewal flag nothing new is nothing stored");
        nc_ctx_t renew = *ctx;
        renew.renew_list = true;
        rc = nc_contactlist_add(&renew, dev, 1, &r);
        s = got(0);
        CHECK(rc == NC_OK && r.status == NC_LIST_PUBLISHED && puts_now() == 1 && s && authentic(s) &&
              s->end == NOW + NC_LIFE_LIMIT_SEC && s->seq == NOW,
              "L9b with the renewal flag the list is stored again with a new end (30 d - 1 h) and a number above the old one");
        begin(G_TABLE);
        table_list(g_keys, held, 1, 50, NOW + 5 * DAY);
        rc = nc_contactlist_add(&renew, NULL, 0, &r);
        s = got(0);
        nc_contactlist_t u;
        nc_contactlist_read(ctx, &u);
        CHECK(rc == NC_OK && r.status == NC_LIST_PUBLISHED && s && s->end == NOW + NC_LIFE_LIMIT_SEC &&
              u.read.outcome == NC_FOUND && u.count == 1 && strcmp(u.items[0].fp, FP_X) == 0,
              "L9c a device with no contact renews the list too, with the entries it holds");
        nc_contactlist_clear(&u);
        CHECK(nc_contactlist_add(ctx, NULL, 0, &r) == NC_OK && r.status == NC_LIST_REFUSED,
              "L9d without the renewal flag an empty addition is refused");
    }
    /* L8 a list with "no end" is not replaced without a name */
    {
        begin(G_TABLE);
        nc_contact_t held[1] = { contact(FP_X, 0x11) };
        table_list(g_keys, held, 1, 50, 0);
        nc_contact_t dev[1] = { contact(FP_Z, 0) };
        ctx->named = false;
        CHECK(nc_contactlist_add(ctx, dev, 1, &r) == NC_OK && r.status == NC_LIST_WAIT && puts_now() == 0,
              "L8 the list read has no end and no chain name is given: wait, zero stores");
        ctx->named = true;
        rc = nc_contactlist_add(ctx, dev, 1, &r);
        s = got(0);
        CHECK(rc == NC_OK && r.status == NC_LIST_PUBLISHED && s && s->end == 0,
              "L8b with the name the list is written again with no end");
        ctx->named = false;
    }

    /* L10 to L13: the list on the network was written with method 2 (round-3
     * Kyber) by an older version (decision 2026-12-31-connect-mlkem-only.md).
     * It is recognised and never opened; the contacts of the device are written
     * again in the new format (method 3), numbered above the record read.
     * How these could pass falsely: the old list here is a method 3 list whose
     * Seal byte 9 was set to 2 (no round-3 code is linked, so a real method 2
     * Seal cannot be made); the module never opens a method 2 Seal, so the
     * other bytes do not matter, but a test that only looked at "FOUND, no
     * items" would also pass for an empty list: L10 therefore holds an entry in
     * it (FP_X) and checks that it does not come out, and L12 shows that a
     * damaged list WITH a valid method byte is not taken for an old one. */
    {
        begin(G_TABLE);
        nc_contact_t held[1] = { contact(FP_X, 0x11) };
        table_list_variant(g_keys, held, 1, NOW + 700, NOW + 10 * DAY, 2, false);
        ctx->fresh = false;
        nc_contactlist_t l;
        nc_contactlist_read(ctx, &l);
        CHECK(l.read.outcome == NC_FOUND && l.old_format && l.count == 0 && l.invalid == 0 &&
              l.seq == NOW + 700 && l.end == NOW + 10 * DAY,
              "L10 a list whose Seal says method 2 is FOUND with no items and old_format set; seq and end are the record's");
        nc_contactlist_clear(&l);

        /* L10b one contact on the device: the list is written in the new format */
        nc_contact_t dev[1] = { contact(FP_Z, 0x33) };
        rc = nc_contactlist_add(ctx, dev, 1, &r);
        s = got(0);
        CHECK(rc == NC_OK && r.status == NC_LIST_PUBLISHED && puts_now() == 1 && s && authentic(s) &&
              label_is(s, "contactlist") && s->seq == NOW + 701 && list_body_method(s) == 3 &&
              r.count_before == 0 && r.count_after == 1,
              "L10b add with one contact over an old list: one store, method 3, numbered above the record read");
        nc_contactlist_read(ctx, &l);
        CHECK(l.read.outcome == NC_FOUND && !l.old_format && l.count == 1 &&
              strcmp(l.items[0].fp, FP_Z) == 0 && l.items[0].has_salt && l.items[0].salt[0] == 0x33,
              "L10c the list now held opens with the own ML-KEM key and holds exactly the contact given (the old list was not opened)");
        nc_contactlist_clear(&l);
    }
    /* L10d the same list, the contact already known on the device is the only
     * one given: written all the same (the old list counts as a change) */
    {
        begin(G_TABLE);
        nc_contact_t held[1] = { contact(FP_X, 0x11) };
        table_list_variant(g_keys, held, 1, 50, NOW + 10 * DAY, 2, false);
        nc_contact_t dev[1] = { contact(FP_X, 0x11) };
        rc = nc_contactlist_add(ctx, dev, 1, &r);
        s = got(0);
        CHECK(rc == NC_OK && r.status == NC_LIST_PUBLISHED && puts_now() == 1 && s &&
              list_body_method(s) == 3 && s->seq == NOW,
              "L10d the contact given is the one the old list held: still written (not UNCHANGED), method 3");
    }
    /* L11 nothing given and no renewal: nothing is written */
    {
        begin(G_TABLE);
        nc_contact_t held[1] = { contact(FP_X, 0x11) };
        table_list_variant(g_keys, held, 1, 50, NOW + 10 * DAY, 2, false);
        CHECK(nc_contactlist_add(ctx, NULL, 0, &r) == NC_OK && r.status == NC_LIST_REFUSED && puts_now() == 0,
              "L11 an old list and no contact given, no renewal: refused, zero stores");
    }
    /* L12 a list that is NOT recognised as old stays unreadable and is never
     * overwritten: another method byte, and a damaged list with method 3 */
    {
        const struct { uint8_t method; bool damage; const char *name; } cases[] = {
            { 7, false, "L12a a Seal with method 7 -> UNREADABLE(bad_record), add waits, zero stores" },
            { 3, true,  "L12b a method 3 list with one damaged byte -> UNREADABLE(bad_record), add waits, zero stores" },
            { 0, false, "L12c a Seal with method 0 -> UNREADABLE(bad_record), add waits, zero stores" },
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            begin(G_TABLE);
            nc_contact_t held[1] = { contact(FP_X, 0x11) };
            table_list_variant(g_keys, held, 1, 50, NOW + 10 * DAY, cases[i].method, cases[i].damage);
            nc_contactlist_t l;
            nc_contactlist_read(ctx, &l);
            bool unreadable = l.read.outcome == NC_UNREADABLE && l.read.why == NC_WHY_BAD_RECORD && !l.old_format;
            nc_contactlist_clear(&l);
            nc_contact_t dev[1] = { contact(FP_Z, 0) };
            CHECK(unreadable && nc_contactlist_add(ctx, dev, 1, &r) == NC_OK &&
                  r.status == NC_LIST_WAIT && puts_now() == 0, cases[i].name);
        }
    }
    /* L13 renewal with an old list and nothing given: the empty list is written
     * in the new format (the device has no contact to offer) */
    {
        begin(G_TABLE);
        nc_contact_t held[1] = { contact(FP_X, 0x11) };
        table_list_variant(g_keys, held, 1, 50, NOW + 5 * DAY, 2, false);
        nc_ctx_t renew = *ctx;
        renew.renew_list = true;
        rc = nc_contactlist_add(&renew, NULL, 0, &r);
        s = got(0);
        CHECK(rc == NC_OK && r.status == NC_LIST_PUBLISHED && s && list_body_method(s) == 3 && r.count_after == 0,
              "L13 renewal over an old list with no contact on the device: a new-format list with no entries is written");
    }
}

/* ── requests (R) ────────────────────────────────────────────────────── */

static int key_cmp(const void *a, const void *b) {
    return memcmp(((const nodus_key_t *)a)->bytes, ((const nodus_key_t *)b)->bytes, NODUS_KEY_BYTES);
}

/* A request box of 71 writers, one entry per page, read in steps (9.3a,
 * "continues such a read from the returned cursor until more is false").
 *
 * What it proves: the first step (NC_READ_MAX_PAGES = 64 pages) ends as it
 * always did (UNREADABLE, too_large) AND names the writer of its last page;
 * the second step, started after that writer, reads the 7 entries behind it
 * and reaches the end; the two steps together hold every entry exactly once
 * (64 + 7 = 71 rows, 64 + 7 pages asked) and the one real request sorts
 * LAST of the 71 writers, so it lies behind page 64 and only the second
 * step can find it. It also pins the edges of a step: a continuing step that
 * reads no page names the writer it was given, a cancel does too, a
 * continuing step whose first answer is EMPTY is the end of the key (not an
 * error, not "more"), and a read from the beginning of an empty box is EMPTY.
 *
 * How it could pass falsely: the real request is chosen as the writer that
 * sorts last among freshly generated keys (so its place is not left to
 * chance), but the placement rests on the fake node ordering a key's entries
 * by writer bytes, as the real store does (kad_store.c); a fake that
 * ignored `after` would make the second step re-read page one and the row
 * counts would catch it, a node that ignored the cancel flag would not be
 * caught here (the flag is the client's). The invalid-writer argument of
 * the browser export is not reachable from this native test (nc_wasm.c is
 * the module's own build), so the refusal of anything but "" or 128 lowercase
 * hex characters is checked only where that module runs. */
static void test_requests_in_steps(nc_ctx_t *ctx) {
    enum { ALL = 71 };
    char own_box[NC_FP_HEX_LEN + 16];
    snprintf(own_box, sizeof(own_box), "%s:requests", g_keys->fp);
    begin(G_TABLE);
    g_fake.page_recs = 1;
    nodus_identity_t *ids = calloc(ALL, sizeof(*ids));
    nodus_key_t keys[ALL], sorted[ALL];
    if (!ids) { printf("FATAL: ids\n"); exit(1); }
    int hi = 0;
    for (int i = 0; i < ALL; i++) {
        if (nodus_identity_generate(&ids[i]) != 0 || nc_fp_parse(ids[i].fingerprint, &keys[i]) != 0) {
            printf("FATAL: generated identity\n");
            exit(1);
        }
        if (memcmp(keys[i].bytes, keys[hi].bytes, NODUS_KEY_BYTES) > 0) hi = i;
    }
    memcpy(sorted, keys, sizeof(sorted));
    qsort(sorted, ALL, sizeof(sorted[0]), key_cmp);
    /* the real sender: the writer that sorts last */
    nc_keys_t *real = calloc(1, sizeof(*real));
    if (!real) { printf("FATAL: keys\n"); exit(1); }
    real->id = ids[hi];
    memcpy(real->fp, ids[hi].fingerprint, NC_FP_HEX_LEN);
    uint8_t *bytes = NULL;
    size_t blen = 0;
    CHECK(build_req(real, g_keys, "behind64", &bytes, &blen) == NC_OK,
          "R2g the request behind page 64 is built");
    for (int i = 0; i < ALL; i++) {
        if (i == hi) table_add(&ids[i], KAD_KIND_OPEN, own_box, bytes, blen, 1, NOW + 7 * DAY);
        else table_add(&ids[i], KAD_KIND_OPEN, own_box, (const uint8_t *)"junk", 4, 1, NOW + 7 * DAY);
    }
    free(bytes);

    nc_requests_t rq;
    CHECK(nc_requests_fetch_from(ctx, NULL, &rq) == NC_OK && rq.read.outcome == NC_UNREADABLE &&
          rq.read.why == NC_WHY_TOO_LARGE && rq.read.pages == NC_READ_MAX_PAGES &&
          rq.read.rows == NC_READ_MAX_PAGES && rq.count == 0 && rq.bad_request == NC_READ_MAX_PAGES,
          "R2h step one ends as before: UNREADABLE(too_large), 64 pages, 64 entries, the real request not among them");
    CHECK(rq.read.more && rq.read.has_next &&
          memcmp(rq.read.next.bytes, sorted[NC_READ_MAX_PAGES - 1].bytes, NODUS_KEY_BYTES) == 0,
          "R2i step one names the writer of its 64th page (the 64th writer in order)");
    nodus_key_t cont = rq.read.next;
    size_t rows_one = rq.read.rows;
    nc_requests_clear(&rq);

    fake_reset_counts();
    CHECK(nc_requests_fetch_from(ctx, &cont, &rq) == NC_OK && rq.read.outcome == NC_FOUND &&
          !rq.read.more && !rq.read.has_next && rq.read.pages == ALL - NC_READ_MAX_PAGES &&
          rq.read.rows == ALL - NC_READ_MAX_PAGES && rq.count == 1 && rq.bad_request == ALL - NC_READ_MAX_PAGES - 1 &&
          strcmp(rq.items[0].message, "behind64") == 0 && strcmp(rq.items[0].sender_fp, real->fp) == 0,
          "R2j step two, from there, reads the 7 entries behind page 64, reaches the end, and finds the request");
    CHECK(rows_one + rq.read.rows == ALL, "R2k the two steps hold every entry exactly once (64 + 7 = 71)");
    nc_requests_clear(&rq);
    pthread_mutex_lock(&g_fake.mu);
    CHECK(g_fake.gets == ALL - NC_READ_MAX_PAGES && g_fake.pages_asked == ALL - NC_READ_MAX_PAGES,
          "R2l step two asked 7 pages, every one with the cursor (page one was not read again)");
    pthread_mutex_unlock(&g_fake.mu);

    /* a cancel before the first page: nothing read, the given place is named */
    volatile int stop = 1;
    nc_ctx_t cancelled = *ctx;
    cancelled.cancel = &stop;
    CHECK(nc_requests_fetch_from(&cancelled, &cont, &rq) == NC_OK && rq.read.outcome == NC_UNREADABLE &&
          rq.read.why == NC_WHY_CANCELLED && rq.read.pages == 0 && rq.read.rows == 0 && rq.read.more &&
          rq.read.has_next && memcmp(rq.read.next.bytes, cont.bytes, NODUS_KEY_BYTES) == 0,
          "R2m a cancel before the first page: UNREADABLE(cancelled), the writer it was given is named");
    nc_requests_clear(&rq);
    CHECK(nc_requests_fetch_from(&cancelled, NULL, &rq) == NC_OK && rq.read.more && !rq.read.has_next &&
          rq.read.why == NC_WHY_CANCELLED,
          "R2n a cancel of a step from the beginning: more is set and no place is named (the next step starts at the beginning)");
    nc_requests_clear(&rq);

    /* a continuing step whose first answer is EMPTY: after the last writer */
    CHECK(nc_requests_fetch_from(ctx, &sorted[ALL - 1], &rq) == NC_OK && rq.read.outcome == NC_EMPTY &&
          !rq.read.more && !rq.read.has_next && rq.read.rows == 0 && rq.count == 0,
          "R2o a continuing step with an EMPTY first answer is the end of the key: EMPTY, more not set");
    nc_requests_clear(&rq);

    /* a box with nothing in it, read from the beginning */
    begin(G_TABLE);
    CHECK(nc_requests_fetch_from(ctx, NULL, &rq) == NC_OK && rq.read.outcome == NC_EMPTY && !rq.read.more,
          "R2p an empty box read from the beginning: EMPTY, the end was reached");
    nc_requests_clear(&rq);

    for (int i = 0; i < ALL; i++) nodus_identity_clear(&ids[i]);
    nc_keys_wipe(real);
    free(real);
    free(ids);
}

/* The verified view of `k` a profile read would give: with its ML-KEM key or
 * without (has_mlkem false). */
static nc_peer_t *peer_with_key(const nc_keys_t *k, bool with_mlkem) {
    nc_peer_t *p = calloc(1, sizeof(*p));
    if (!p) { printf("FATAL: peer\n"); exit(1); }
    memcpy(p->fp, k->fp, NC_FP_HEX_LEN + 1);
    memcpy(p->dsa_pk, k->id.pk.bytes, sizeof(p->dsa_pk));
    if (with_mlkem) {
        memcpy(p->mlkem_pk, k->mlkem_pk, sizeof(p->mlkem_pk));
        p->has_mlkem = true;
    }
    return p;
}

/* mlkem_mode: 0 no ML-KEM key in the profile, 1 the account's key, 2 a key
 * that fails the FIPS 203 modulus check (all 0xff: every coefficient >= q) */
static void table_peer_profile(const nc_keys_t *k, int mlkem_mode) {
    dna_unified_identity_t *id = dna_identity_create();
    if (!id) { printf("FATAL: identity\n"); exit(1); }
    memcpy(id->fingerprint, k->fp, NC_FP_HEX_LEN);
    memcpy(id->dilithium_pubkey, k->id.pk.bytes, sizeof(id->dilithium_pubkey));
    snprintf(id->bio, sizeof(id->bio), "peer");
    id->version = 1;
    id->timestamp = 1700000000ULL;
    char *u = dna_identity_to_json_unsigned(id);
    size_t sl = sizeof(id->signature);
    /* the ML-KEM key sits outside the signed part (keyserver_profiles.c) */
    bool signed_ok = u && qgp_dsa87_sign(id->signature, &sl, (const uint8_t *)u, strlen(u), k->id.sk.bytes) == 0;
    if (mlkem_mode) {
        id->has_mlkem_pubkey = true;
        if (mlkem_mode == 1) memcpy(id->mlkem_pubkey, k->mlkem_pk, sizeof(id->mlkem_pubkey));
        else memset(id->mlkem_pubkey, 0xff, sizeof(id->mlkem_pubkey));
    }
    char *json = signed_ok ? dna_identity_to_json(id) : NULL;
    if (!json) { printf("FATAL: peer profile\n"); exit(1); }
    table_add(&k->id, KAD_KIND_OWNED, "profile", (const uint8_t *)json, strlen(json), 1, NOW + 10 * DAY);
    free(json);
    free(u);
    dna_identity_free(id);
}

/* T-7: what a request call says, for every outcome of the key lookup and of
 * the store (plan 4.2, 4.4). `held`: the recipient's verified view with the key. */
static void test_request_statuses(nc_ctx_t *ctx, nc_req_result_t *rr, const nc_peer_t *held) {
    uint8_t salt[NC_SALT_LEN], ans[NC_SALT_LEN], zero[NC_SALT_LEN] = { 0 };
    memset(salt, 0x5c, sizeof(salt));
    memset(ans, 0x6d, sizeof(ans));
    const char *peer = g_peer_keys->fp;

    /* the profile is EMPTY, has no ML-KEM key, or a key that fails its check:
     * no_key, nothing written, and the read outcome stays apart */
    begin(G_TABLE);
    CHECK(nc_request_send(ctx, peer, "x", salt, NULL, rr) == NC_OK && rr->status == NC_REQ_NO_KEY &&
          rr->looked_up && rr->key_outcome == NC_EMPTY && puts_now() == 0,
          "T7a the recipient's profile is EMPTY: no_key (read outcome EMPTY), nothing written");
    begin(G_TABLE);
    table_peer_profile(g_peer_keys, 0);
    CHECK(nc_request_send(ctx, peer, "x", salt, NULL, rr) == NC_OK && rr->status == NC_REQ_NO_KEY &&
          rr->looked_up && rr->key_outcome == NC_FOUND && puts_now() == 0,
          "T7b a profile without an ML-KEM key: no_key (read outcome FOUND), nothing written");
    begin(G_TABLE);
    table_peer_profile(g_peer_keys, 2);
    CHECK(nc_request_send(ctx, peer, "x", salt, NULL, rr) == NC_OK && rr->status == NC_REQ_NO_KEY &&
          rr->key_outcome == NC_FOUND && puts_now() == 0,
          "T7c a profile whose ML-KEM key fails the FIPS 203 check: no_key, nothing written");
    /* an unreadable profile: busy and the other reasons are told apart, never "no account" */
    struct { gmode_t mode; nc_req_status_t want; const char *name; } un[] = {
        { G_BUSY,   NC_REQ_BUSY,       "T7d the profile read is UNAVAILABLE(busy): busy" },
        { G_CUT,    NC_REQ_UNREADABLE, "T7e the profile read is UNAVAILABLE(lookup cut): unreadable" },
        { G_UNAVAIL, NC_REQ_UNREADABLE, "T7f the profile read is UNAVAILABLE: unreadable" },
        { G_JUNK,   NC_REQ_UNREADABLE, "T7g the answer does not decode: unreadable" },
    };
    for (size_t i = 0; i < sizeof(un) / sizeof(un[0]); i++) {
        begin(un[i].mode);
        CHECK(nc_request_send(ctx, peer, "x", salt, NULL, rr) == NC_OK && rr->status == un[i].want &&
              rr->key_outcome == NC_UNREADABLE && puts_now() == 0, un[i].name);
    }
    /* a key found: looked up in this call, kept for the caller, stored once */
    begin(G_TABLE);
    table_peer_profile(g_peer_keys, 1);
    CHECK(nc_request_send(ctx, peer, "x", salt, NULL, rr) == NC_OK && rr->status == NC_REQ_SENT &&
          rr->looked_up && rr->peer_valid && rr->peer.has_mlkem && strcmp(rr->peer.fp, peer) == 0 &&
          puts_now() == 1,
          "T7h a profile with a key: read once, the key is handed back for the caller's memory, one store");
    /* a held key of ANOTHER person is not used */
    {
        nc_peer_t *other = peer_with_key(g_keys, true);
        begin(G_TABLE);
        table_peer_profile(g_peer_keys, 1);
        CHECK(nc_request_send(ctx, peer, "x", salt, other, rr) == NC_OK && rr->status == NC_REQ_SENT &&
              rr->looked_up, "T7i a held key that belongs to another fingerprint is not used: the profile is read");
        free(other);
    }

    /* the module's memory of verified profiles (nc_peers_t, the one nc_wasm.c
     * holds): 64 more people push the recipient out, and the next request reads
     * the profile again */
    {
        nc_peers_t *mem = calloc(1, sizeof(*mem));
        nc_peer_t *who = calloc(1, sizeof(*who));
        if (!mem || !who) { printf("FATAL: peers\n"); exit(1); }
        nc_peers_store(mem, held);
        *who = *held;
        for (int i = 0; i < NC_PEERS_MAX - 1; i++) {
            snprintf(who->fp, sizeof(who->fp), "%0128x", i + 1);
            nc_peers_store(mem, who);
        }
        nc_peers_store(mem, held);           /* already held: no place more */
        CHECK(mem->n == NC_PEERS_MAX && mem->next == 0 && nc_peers_find(mem, peer) != NULL,
              "T7x1 64 people are held, the recipient among them");
        begin(G_TABLE);
        table_peer_profile(g_peer_keys, 1);
        CHECK(nc_request_send(ctx, peer, "x", salt, nc_peers_find(mem, peer), rr) == NC_OK &&
              rr->status == NC_REQ_SENT && !rr->looked_up, "T7x2 a held key is used: the profile is not read");
        snprintf(who->fp, sizeof(who->fp), "%0128x", NC_PEERS_MAX);
        nc_peers_store(mem, who);            /* the 65th person */
        CHECK(mem->n == NC_PEERS_MAX && nc_peers_find(mem, peer) == NULL && nc_peers_find(mem, who->fp) != NULL,
              "T7x3 the 65th person pushes out the oldest place: the recipient is not held any more");
        begin(G_TABLE);
        table_peer_profile(g_peer_keys, 1);
        CHECK(nc_request_send(ctx, peer, "x", salt, nc_peers_find(mem, peer), rr) == NC_OK &&
              rr->status == NC_REQ_SENT && rr->looked_up && rr->peer_valid && puts_now() == 1,
              "T7x4 a key pushed out of the memory of 64 is read again, and the request is sent");
        nc_peers_store(mem, &rr->peer);
        CHECK(nc_peers_find(mem, peer) != NULL, "T7x5 and it is held again");
        free(who);
        free(mem);
    }

    /* store outcomes */
    struct { uint8_t code, reason; nc_req_status_t want; const char *name; } st[] = {
        { KAD_PUT_NOT_STORED, KAD_REASON_BUSY,          NC_REQ_BUSY,          "T7j NOT STORED (busy): busy" },
        { KAD_PUT_REFUSED,    KAD_REASON_LIFE_TOO_LONG, NC_REQ_CLOCK,         "T7k REFUSED (end too far ahead): clock" },
        { KAD_PUT_NOT_STORED, KAD_REASON_NODE_FULL,     NC_REQ_NOT_CONFIRMED, "T7l NOT STORED (node full): not_confirmed" },
        { KAD_PUT_REFUSED,    KAD_REASON_INVALID,       NC_REQ_NOT_CONFIRMED, "T7m REFUSED (invalid): not_confirmed" },
    };
    for (size_t i = 0; i < sizeof(st) / sizeof(st[0]); i++) {
        begin(G_TABLE);
        script_put(st[i].code, 0, 3, st[i].reason, false, 0);
        CHECK(nc_request_send(ctx, peer, "x", salt, held, rr) == NC_OK && rr->status == st[i].want &&
              puts_now() == 1, st[i].name);
    }
    {
        volatile int stop = 1;
        nc_ctx_t cancelled = *ctx;
        cancelled.cancel = &stop;
        begin(G_TABLE);
        CHECK(nc_request_send(&cancelled, peer, "x", salt, held, rr) == NC_OK && rr->status == NC_REQ_NOT_SENT &&
              puts_now() == 0, "T7n nothing left this device (the cancel flag): not_sent, zero stores");
    }
    begin(G_TABLE);
    script_put(0, 0, 0, 0, false, 0);        /* the node never answers the store (the library's own wait) */
    CHECK(nc_request_send(ctx, peer, "x", salt, held, rr) == NC_OK && rr->status == NC_REQ_NOT_CONFIRMED &&
          puts_now() == 1, "T7o no answer to the store: not_confirmed, never sent");

    /* the store answers STALE, the newer entry is read, and the second store
     * cannot be made on this device: the first one did leave it */
    begin(G_TABLE);
    {
        char box[NC_FP_HEX_LEN + 16];
        snprintf(box, sizeof(box), "%s:requests", peer);
        table_add(&g_keys->id, KAD_KIND_OPEN, box, (const uint8_t *)"older", 5, NOW + 500, NOW + 7 * DAY);
        g_sign_fail_at = 2;
        CHECK(nc_request_send(ctx, peer, "x", salt, held, rr) == NC_OK && rr->status == NC_REQ_NOT_CONFIRMED &&
              rr->put.retried && rr->put.outcome == NODUS_DPUT_COULD_NOT && puts_now() == 1 && g_sign_fail_at == 0,
              "T7o2 STALE, then a local failure before the second store: not_confirmed, never not_sent");
        g_sign_fail_at = 0;
    }
    /* memory was lost in this call (nc_memory.h): what was built may be short,
     * so nothing is stored; the next call starts anew */
    begin(G_TABLE);
    {
        nc_ctx_t lost = *ctx;
        lost.mem_failures = nc_memory_failures();
        nc_memory_failed();
        CHECK(nc_request_send(&lost, peer, "x", salt, held, rr) == NC_OK && rr->status == NC_REQ_NOT_SENT &&
              puts_now() == 0, "T7y1 memory was lost since the call began: not_sent, zero stores");
        lost.mem_failures = nc_memory_failures();
        CHECK(nc_request_send(&lost, peer, "x", salt, held, rr) == NC_OK && rr->status == NC_REQ_SENT &&
              puts_now() == 1, "T7y2 the next call stores");
        ctx->mem_failures = nc_memory_failures();
    }
    /* no randomness: nothing is sealed, nothing leaves the device */
    begin(G_TABLE);
    g_no_random = true;
    CHECK(nc_request_send(ctx, peer, "x", salt, held, rr) == NC_OK && rr->status == NC_REQ_NOT_SENT &&
          !rr->store_tried && puts_now() == 0, "T7o3 the random source fails: not_sent, zero stores");
    g_no_random = false;

    /* bad input is refused before anything is read or written */
    begin(G_TABLE);
    char longnote[300];
    memset(longnote, 'a', sizeof(longnote) - 1);
    longnote[299] = '\0';
    CHECK(nc_request_send(ctx, peer, "x", zero, NULL, rr) == NC_ERR_ARG &&
          nc_request_send(ctx, peer, longnote, salt, NULL, rr) == NC_ERR_ARG &&
          nc_request_send(ctx, peer, "\xff", salt, NULL, rr) == NC_ERR_ARG &&
          nc_request_send(ctx, "not-a-fingerprint", "x", salt, NULL, rr) == NC_ERR_ARG &&
          nc_request_accept(ctx, peer, salt, zero, NULL, rr) == NC_ERR_ARG &&
          nc_request_accept(ctx, peer, zero, ans, NULL, rr) == NC_ERR_ARG &&
          puts_now() == 0 && g_fake.gets == 0,
          "T7p all-zero salt, a note over 255 bytes or not UTF-8, a bad fingerprint, an acceptance without its answered salt: refused, nothing read or written");

    /* the acceptance: stored once, opened by the requester, names the request answered */
    begin(G_TABLE);
    CHECK(nc_request_accept(ctx, peer, salt, ans, held, rr) == NC_OK && rr->status == NC_REQ_SENT && puts_now() == 1,
          "T7q an acceptance: one store");
    {
        const kad_record_t *s = got(0);
        nc_request_t q;
        nodus_key_t me;
        nc_fp_parse(g_keys->fp, &me);
        CHECK(s && nc_request_open(g_peer_keys, &me, s->body, s->body_len, &q) == NC_REQ_OPEN_OK && q.is_acceptance &&
              q.has_answers && memcmp(q.answers, ans, NC_SALT_LEN) == 0 && memcmp(q.salt, salt, NC_SALT_LEN) == 0,
              "T7r the requester opens it: the salt of the pair and the salt of the request answered");
    }

    /* reading: an acceptance with its answered salt, an old-format entry with its
     * writer, and a local failure that is neither a bad request nor "no requests" */
    {
        char own_box[NC_FP_HEX_LEN + 16];
        snprintf(own_box, sizeof(own_box), "%s:requests", g_keys->fp);
        begin(G_TABLE);
        nc_keys_t *sk = calloc(1, sizeof(*sk));
        memcpy(sk->fp, g_stranger->fingerprint, NC_FP_HEX_LEN);
        uint8_t *a = NULL, *r = NULL;
        size_t al = 0, rl = 0;
        CHECK(nc_request_build(sk, g_keys->fp, g_keys->mlkem_pk, NC_REQ_KIND_ACCEPT, NULL, salt, ans, NOW, &a, &al) == NC_OK &&
              build_req(g_peer_keys, g_keys, "hello", &r, &rl) == NC_OK, "T7s bodies for the own box are built");
        table_add(g_stranger, KAD_KIND_OPEN, own_box, a, al, 1, NOW + 7 * DAY);
        table_add(&g_peer_keys->id, KAD_KIND_OPEN, own_box, r, rl, 1, NOW + 7 * DAY);
        nodus_identity_t *old_id = calloc(1, sizeof(*old_id));
        nodus_identity_generate(old_id);
        uint8_t *old = calloc(1, NC_REQ_OLD_LEN_V2);
        old[0] = 0x44; old[1] = 0x4e; old[2] = 0x41; old[3] = 0x52;
        table_add(old_id, KAD_KIND_OPEN, own_box, old, NC_REQ_OLD_LEN_V2, 1, NOW + 7 * DAY);
        nc_requests_t rq;
        bool two = false;
        CHECK(nc_requests_fetch(ctx, &rq) == NC_OK && rq.read.outcome == NC_FOUND && rq.count == 2 &&
              rq.bad_request == 0 && rq.old_format == 1 && rq.n_old_senders == 1 &&
              strcmp(rq.old_senders[0].fp, old_id->fingerprint) == 0,
              "T7t the box read: a request, an acceptance, one old-format entry counted with its writer, nothing bad");
        for (size_t i = 0; i < rq.count; i++) {
            const nc_request_t *q = &rq.items[i];
            if (q->is_acceptance && strcmp(q->sender_fp, g_stranger->fingerprint) == 0)
                two = q->has_answers && memcmp(q->answers, ans, NC_SALT_LEN) == 0 &&
                      strcmp(q->message, NC_CONTACT_ACCEPTED_MSG) == 0 && q->expiry == NOW + 7 * DAY;
        }
        CHECK(two, "T7u the acceptance reads back with the salt it answers, the fixed text and the record's end time as its expiry");
        nc_requests_clear(&rq);

        /* a damaged own key: the whole call ends with an error, not "no requests", not "bad" */
        nc_keys_t *bad = calloc(1, sizeof(*bad));
        memcpy(bad, g_keys, sizeof(*bad));
        bad->mlkem_sk[3104 + 3] ^= 0x01;
        nc_ctx_t bctx = *ctx;
        bctx.keys = bad;
        CHECK(nc_requests_fetch(&bctx, &rq) == NC_ERR_INTERNAL && rq.count == 0,
              "T7v a local failure while reading (the own key fails its hash check) is an error, never 'no requests' or a bad request");
        nc_requests_clear(&rq);
        /* every old-format writer of a step is named, also past 256: the page
         * decides which of them it knows (plan 4.7) */
        enum { OLD_N = 270 };
        begin(G_TABLE);
        g_fake.page_recs = 20;
        for (int i = 0; i < OLD_N; i++) {
            nodus_identity_generate(old_id);
            table_add(old_id, KAD_KIND_OPEN, own_box, old, NC_REQ_OLD_LEN_V2, 1, NOW + 7 * DAY);
        }
        CHECK(nc_requests_fetch(ctx, &rq) == NC_OK && rq.read.outcome == NC_FOUND && !rq.read.more &&
              rq.old_format == OLD_N && rq.n_old_senders == OLD_N,
              "T7w 270 old-format entries: 270 writers handed to the page");
        nc_requests_clear(&rq);
        free(bad); free(sk); free(a); free(r); free(old); free(old_id);
    }
}

static void test_requests(nc_ctx_t *ctx) {
    nodus_key_t peer_fp;
    nc_fp_parse(g_peer_keys->fp, &peer_fp);
    char box[NC_FP_HEX_LEN + 16];
    snprintf(box, sizeof(box), "%s:requests", g_peer_keys->fp);

    /* R1 send, with the recipient's key held (no profile read) */
    begin(G_TABLE);
    nc_put_t put;
    nc_req_result_t *rr = calloc(1, sizeof(*rr));
    nc_peer_t *held = peer_with_key(g_peer_keys, true);
    uint8_t salt[NC_SALT_LEN];
    memset(salt, 0x5c, sizeof(salt));
    int rc = nc_request_send(ctx, g_peer_keys->fp, "hello", salt, held, rr);
    put = rr->put;
    const kad_record_t *s = got(0);
    CHECK(rc == 0 && rr->status == NC_REQ_SENT && puts_now() == 1 && g_fake.gets == 0 && s &&
          s->kind == KAD_KIND_OPEN && label_is(s, box) &&
          authentic(s) && s->end == NOW + 7 * DAY && put.outcome == NODUS_DPUT_STORED,
          "R1 request: one OPEN store under the box label \"<recipient>:requests\", end = now + 7 days; a held key means no read");
    /* the stored body is the sealed request: the recipient opens it, with the
     * record's writer, and nobody else does */
    {
        nc_request_t q;
        nodus_key_t me;
        nc_fp_parse(g_keys->fp, &me);
        CHECK(s && s->body_len == NC_REQ_BODY_LEN &&
              nc_request_open(g_peer_keys, &me, s->body, s->body_len, &q) == NC_REQ_OPEN_OK &&
              strcmp(q.message, "hello") == 0 && memcmp(q.salt, salt, NC_SALT_LEN) == 0 &&
              nc_request_open(g_keys, &me, s->body, s->body_len, &q) == NC_REQ_OPEN_REFUSED,
              "R1b the stored body is 1,929 bytes: the recipient opens it (note and salt), the sender's own key does not");
    }
    test_request_statuses(ctx, rr, held);

    /* R2 the own box, read from the cursor to its end */
    begin(G_TABLE);
    g_fake.page_recs = 2;
    {
        char own_box[NC_FP_HEX_LEN + 16];
        snprintf(own_box, sizeof(own_box), "%s:requests", g_keys->fp);
        /* five writers: the peer sent one real request (signed, for this
         * box); four generated writers left bodies that are not requests */
        for (int i = 0; i < 5; i++) {
            nodus_identity_t *id = calloc(1, sizeof(*id));
            nodus_identity_generate(id);
            if (i == 0) {
                uint8_t *bytes = NULL;
                size_t blen = 0;
                build_req(g_peer_keys, g_keys, "page", &bytes, &blen);
                table_add(&g_peer_keys->id, KAD_KIND_OPEN, own_box, bytes, blen, 1, NOW + 7 * DAY);
                free(bytes);
            } else {
                table_add(id, KAD_KIND_OPEN, own_box, (const uint8_t *)"junk", 4, 1, NOW + 7 * DAY);
            }
            nodus_identity_clear(id);
            free(id);
        }
    }
    nc_requests_t rq;
    CHECK(nc_requests_fetch(ctx, &rq) == NC_OK && rq.read.outcome == NC_FOUND && rq.read.pages == 3 &&
          rq.read.rows == 5 && rq.count == 1 && rq.bad_request == 4,
          "R2 the request box is read from the cursor until more is false: three pages, five entries, one request, four dropped");
    nc_requests_clear(&rq);
    pthread_mutex_lock(&g_fake.mu);
    int asked = g_fake.pages_asked;
    pthread_mutex_unlock(&g_fake.mu);
    CHECK(asked == 2, "R2b pages two and three were asked with the cursor");

    atomic_store(&g_fake.gmode, G_FAIL_PAGE2);
    CHECK(nc_requests_fetch(ctx, &rq) == NC_OK && rq.read.outcome == NC_UNREADABLE && rq.read.rows == 2 &&
          rq.count + rq.bad_request == 2,
          "R2c a page that cannot be read in the middle -> UNREADABLE (never a shorter box), with the entries of the page read");
    {
        /* the table is this box only, in writer order; page one held its first
         * two entries, so the place to go on is the second one's writer */
        pthread_mutex_lock(&g_fake.mu);
        nodus_key_t second = g_fake.table[1].r.writer;
        pthread_mutex_unlock(&g_fake.mu);
        CHECK(rq.read.more && rq.read.has_next && memcmp(rq.read.next.bytes, second.bytes, NODUS_KEY_BYTES) == 0,
              "R2c2 the page that failed in the middle: more is set and next is the last writer of the page that WAS read");
        /* a continuing step whose very first page cannot be read read nothing:
         * the place it was given is the place it names again */
        nodus_key_t given = second;
        nc_requests_t again;
        CHECK(nc_requests_fetch_from(ctx, &given, &again) == NC_OK && again.read.outcome == NC_UNREADABLE &&
              again.read.rows == 0 && again.read.more && again.read.has_next &&
              memcmp(again.read.next.bytes, given.bytes, NODUS_KEY_BYTES) == 0,
              "R2c3 a continuing step that reads no page names the writer it was given");
        nc_requests_clear(&again);
    }
    nc_requests_clear(&rq);

    /* twenty pages, the request on the page its writer's place gives it */
    begin(G_TABLE);
    g_fake.page_recs = 1;
    {
        char own_box[NC_FP_HEX_LEN + 16];
        snprintf(own_box, sizeof(own_box), "%s:requests", g_keys->fp);
        uint8_t *bytes = NULL;
        size_t blen = 0;
        build_req(g_peer_keys, g_keys, "far", &bytes, &blen);
        table_add(&g_peer_keys->id, KAD_KIND_OPEN, own_box, bytes, blen, 1, NOW + 7 * DAY);
        free(bytes);
        nodus_identity_t *id = calloc(1, sizeof(*id));
        for (int i = 0; i < 19; i++) {
            nodus_identity_generate(id);
            table_add(id, KAD_KIND_OPEN, own_box, (const uint8_t *)"junk", 4, 1, NOW + 7 * DAY);
        }
        nodus_identity_clear(id);
        free(id);
    }
    CHECK(nc_requests_fetch(ctx, &rq) == NC_OK && rq.read.outcome == NC_FOUND && rq.read.pages == 20 &&
          rq.read.rows == 20 && rq.count == 1 && strcmp(rq.items[0].message, "far") == 0,
          "R2f a key of twenty pages is read to its end");
    nc_requests_clear(&rq);

    /* a box with more pages than the bound: 70 writers, one entry per page */
    begin(G_TABLE);
    g_fake.page_recs = 1;
    {
        char own_box[NC_FP_HEX_LEN + 16];
        snprintf(own_box, sizeof(own_box), "%s:requests", g_keys->fp);
        /* one real request among them */
        uint8_t *bytes = NULL;
        size_t blen = 0;
        build_req(g_peer_keys, g_keys, "among", &bytes, &blen);
        table_add(&g_peer_keys->id, KAD_KIND_OPEN, own_box, bytes, blen, 1, NOW + 7 * DAY);
        free(bytes);
        nodus_identity_t *id = calloc(1, sizeof(*id));
        for (int i = 0; i < 70; i++) {
            nodus_identity_generate(id);
            table_add(id, KAD_KIND_OPEN, own_box, (const uint8_t *)"junk", 4, 1, NOW + 7 * DAY);
        }
        nodus_identity_clear(id);
        free(id);
    }
    CHECK(nc_requests_fetch(ctx, &rq) == NC_OK && rq.read.outcome == NC_UNREADABLE &&
          rq.read.why == NC_WHY_TOO_LARGE && rq.count + rq.bad_request == NC_READ_MAX_PAGES,
          "R2d a box longer than the bound -> UNREADABLE(too_large), with every entry read so far");
    nc_requests_clear(&rq);
    pthread_mutex_lock(&g_fake.mu);
    CHECK(g_fake.gets == NC_READ_MAX_PAGES, "R2e exactly NC_READ_MAX_PAGES page requests were made");
    pthread_mutex_unlock(&g_fake.mu);

    test_requests_in_steps(ctx);

    /* R3 withdrawal */
    begin(G_TABLE);
    table_add(&g_keys->id, KAD_KIND_OPEN, box, (const uint8_t *)"mine", 4, 7, NOW + 3 * DAY);
    rc = nc_request_cancel(ctx, g_peer_keys->fp, rr);
    put = rr->put;
    s = got(0);
    CHECK(rc == 0 && rr->status == NC_REQ_SENT && puts_now() == 1 && s && s->body_len == 0 &&
          s->end == NOW + 3 * DAY && s->seq > 7 && authentic(s) && label_is(s, box),
          "R3 withdrawal: an empty body with the SAME end time as the entry, a number above it");
    begin(G_TABLE);
    CHECK(nc_request_cancel(ctx, g_peer_keys->fp, rr) == 0 && rr->status == NC_REQ_SENT && rr->nothing &&
          puts_now() == 0,
          "R3b nothing there: success, zero stores");
    /* the entry read was not the newest: the first store is answered STALE */
    begin(G_TABLE);
    table_add(&g_keys->id, KAD_KIND_OPEN, box, (const uint8_t *)"mine", 4, 7, NOW + 3 * DAY);
    script_put(KAD_PUT_STALE, 0, 8, 0, true, 999999999999ULL);
    rc = nc_request_cancel(ctx, g_peer_keys->fp, rr);
    put = rr->put;
    s = got(1);
    CHECK(rc == 0 && rr->status == NC_REQ_SENT && puts_now() == 2 && put.outcome == NODUS_DPUT_STORED &&
          put.retried && s && s->body_len == 0 && s->end == NOW + 3 * DAY &&
          s->seq < 999999999999ULL && authentic(s),
          "R3d STALE: read again and withdrawn once more; the number in the answer is not used");
    begin(G_BUSY);
    CHECK(nc_request_cancel(ctx, g_peer_keys->fp, rr) == 0 && rr->status == NC_REQ_UNREADABLE && puts_now() == 0,
          "R3c the box cannot be read: status unreadable, zero stores");

    /* R4 the own entry in the other box (nc_request_own_read) */
    begin(G_TABLE);
    {
        nc_req_own_t own;
        CHECK(nc_request_own_read(ctx, g_peer_keys->fp, &own) == NC_OK && own.read.outcome == NC_EMPTY &&
              !own.present && !own.old_format, "R4a no entry: nothing present, not old");
        nc_req_own_clear(&own);
        uint8_t *old = calloc(1, NC_REQ_OLD_LEN_V1);
        old[0] = 0x44; old[1] = 0x4e; old[2] = 0x41; old[3] = 0x52;
        table_add(&g_keys->id, KAD_KIND_OPEN, box, old, NC_REQ_OLD_LEN_V1, 1, NOW + 3 * DAY);
        CHECK(nc_request_own_read(ctx, g_peer_keys->fp, &own) == NC_OK && own.present && own.old_format,
              "R4b an old-format entry of the own account in that box is reported as old");
        nc_req_own_clear(&own);
        uint8_t *cur = NULL;
        size_t cl = 0;
        build_req(g_keys, g_peer_keys, "now", &cur, &cl);
        table_add(&g_keys->id, KAD_KIND_OPEN, box, cur, cl, 2, NOW + 3 * DAY);
        CHECK(nc_request_own_read(ctx, g_peer_keys->fp, &own) == NC_OK && own.present && !own.old_format,
              "R4c a current entry is present and not old");
        nc_req_own_clear(&own);
        begin(G_BUSY);
        CHECK(nc_request_own_read(ctx, g_peer_keys->fp, &own) == NC_OK && own.read.outcome == NC_UNREADABLE &&
              !own.present, "R4d an unreadable box says so, never 'nothing there'");
        nc_req_own_clear(&own);
        free(old);
        free(cur);
    }
    free(held);
    free(rr);
}

/* ── salt, outbox, acknowledgement (S, O) ────────────────────────────── */

static void test_salt_outbox(nc_ctx_t *ctx) {
    nc_peer_t *peer = peer_with_key(g_peer_keys, true);   /* with the signing key: O5 checks authorship */
    uint8_t local[NC_SALT_LEN];
    memset(local, 0x77, sizeof(local));
    nc_salt_sync_t s;

    begin(G_TIMEOUT);
    ctx->fresh = true;
    CHECK(nc_salt_sync(ctx, peer, local, &s) == NC_OK && s.status == NC_SALT_SYNC_WAIT && puts_now() == 0,
          "S1a salt after a timeout: wait, zero stores");
    nc_salt_sync_clear(&s);
    begin(G_TABLE);
    ctx->fresh = false;
    CHECK(nc_salt_sync(ctx, peer, local, &s) == NC_OK && s.status == NC_SALT_SYNC_WAIT && puts_now() == 0,
          "S1b EMPTY + a local salt, restored identity: wait, zero stores");
    nc_salt_sync_clear(&s);
    ctx->fresh = true;
    CHECK(nc_salt_sync(ctx, peer, NULL, &s) == NC_OK && s.status == NC_SALT_SYNC_NOTHING_TO_WRITE &&
          puts_now() == 0, "S1c EMPTY and no local salt: nothing to write");
    nc_salt_sync_clear(&s);
    begin(G_TABLE);
    int rc = nc_salt_sync(ctx, peer, local, &s);
    const kad_record_t *r = got(0);
    char lab[2 * NC_FP_HEX_LEN + 24];
    const char *lo = strcmp(g_keys->fp, peer->fp) <= 0 ? g_keys->fp : peer->fp;
    const char *hi = lo == g_keys->fp ? peer->fp : g_keys->fp;
    snprintf(lab, sizeof(lab), "%s:%s:salt_agreement", lo, hi);
    CHECK(rc == NC_OK && s.status == NC_SALT_SYNC_PUBLISHED && puts_now() == 1 && r &&
          r->kind == KAD_KIND_OPEN && label_is(r, lab) && authentic(r) && r->end == NOW + NC_LIFE_LIMIT_SEC,
          "S1d EMPTY + a local salt, fresh: one OPEN store under the pair label, ends 30 d - 1 h");
    pthread_mutex_lock(&g_fake.mu);
    bool two = g_fake.get_frames == 1 && g_fake.last_get_n == 2 && g_fake.had_writer_filter[0] &&
               g_fake.had_writer_filter[1];
    nodus_key_t me, pe;
    nc_fp_parse(g_keys->fp, &me);
    nc_fp_parse(peer->fp, &pe);
    two = two && memcmp(g_fake.saw_writer[0].bytes, me.bytes, 64) == 0 &&
          memcmp(g_fake.saw_writer[1].bytes, pe.bytes, 64) == 0;
    pthread_mutex_unlock(&g_fake.mu);
    CHECK(two, "S1e the read asked for the two parties' entries only, 'only this writer' for me and the peer, in one frame");
    nc_salt_sync_clear(&s);

    /* O1 outbox and acknowledgement */
    begin(G_TABLE);
    nc_outmsg_t m = { .seq = 1, .timestamp = NOW - 5, .text = "hi" };
    nc_put_t put;
    rc = nc_outbox_publish(ctx, peer, local, 20809, &m, 1, NULL, &put);
    r = got(0);
    char ob[NC_FP_HEX_LEN + 128];
    char sh[2 * NC_SALT_LEN + 1];
    for (size_t i = 0; i < NC_SALT_LEN; i++) snprintf(sh + 2 * i, 3, "%02x", local[i]);
    snprintf(ob, sizeof(ob), "outbox:%s:20809:%s", peer->fp, sh);
    CHECK(rc == 0 && r && r->kind == KAD_KIND_OWNED && label_is(r, ob) && authentic(r) &&
          r->end == NOW + 7 * DAY,
          "O1a outbox: one OWNED store, label outbox:<recipient>:<day>:<salt>, ends in 7 days");
    begin(G_TABLE);
    rc = nc_ack_publish(ctx, peer->fp, local, NOW - 3, &put);
    r = got(0);
    snprintf(ob, sizeof(ob), "ack:%s:%s", peer->fp, sh);
    CHECK(rc == 0 && r && r->kind == KAD_KIND_OWNED && label_is(r, ob) && authentic(r) &&
          r->end == NOW + NC_LIFE_LIMIT_SEC && r->body_len == 8,
          "O1b acknowledgement: one OWNED store, label ack:<sender>:<salt>, ends in 30 d - 1 h, 8-byte value");

    /* O2 a day bucket the peer wrote under its own key is read at the label of
     * table K2; a body that is not a bucket is never EMPTY */
    begin(G_TABLE);
    {
        char s2[NC_FP_HEX_LEN + 128];
        snprintf(s2, sizeof(s2), "outbox:%s:20809:%s", g_keys->fp, sh);
        table_add(&g_peer_keys->id, KAD_KIND_OWNED, s2, (const uint8_t *)"not-a-bucket", 12, 1, NOW + DAY);
    }
    nc_inbox_t in;
    CHECK(nc_outbox_fetch_day(ctx, peer, local, 20809, NULL, &in) == NC_OK && in.read.outcome != NC_EMPTY,
          "O2a a day bucket under the peer's key is read (a bucket that does not decode is not EMPTY)");
    nc_inbox_clear(&in);

    /* O3 another device of this identity, its clock an hour ahead, wrote the
     * same bucket: ours is answered STALE and repeated */
    begin(G_TABLE);
    snprintf(ob, sizeof(ob), "outbox:%s:20809:%s", peer->fp, sh);
    table_add(&g_keys->id, KAD_KIND_OWNED, ob, (const uint8_t *)"theirs", 6, NOW + 3600, NOW + 3600 + 7 * DAY);
    rc = nc_outbox_publish(ctx, peer, local, 20809, &m, 1, NULL, &put);
    r = got(1);
    CHECK(rc == 0 && puts_now() == 2 && put.retried && r && r->seq == NOW + 3601 && r->end == NOW + 3600 + 7 * DAY &&
          put.end == r->end,
          "O3 the repeated store ends no earlier than the version it replaces");

    /* O4 a person whose verified profile has no ML-KEM key: nothing is built,
     * nothing is sent (no round-3 path). Control: the same call with the key
     * stores (O1a), so the refusal is the missing key and not the set-up. */
    {
        begin(G_TABLE);
        nc_peer_t *nokey = peer_with_key(g_peer_keys, false);
        nc_put_t p4;
        memset(&p4, 0, sizeof(p4));
        rc = nc_outbox_publish(ctx, nokey, local, 20809, &m, 1, NULL, &p4);
        CHECK(rc == NC_ERR_NO_KEY && puts_now() == 0 && got(0) == NULL,
              "O4 a person without an ML-KEM key: NC_ERR_NO_KEY, zero stores");
        free(nokey);
    }

    /* O5 a received entry whose Seal says method 2 is dropped and counted.
     * The bucket is the peer's own and valid in every other way: built by the
     * peer for this identity with method 3, then byte 9 of the Seal set to 2
     * (no round-3 code is linked, so a real method 2 Seal cannot be made; it is
     * refused before any key is tried, so the other bytes do not matter).
     * Control: the unchanged bucket gives one message, so "dropped" is the
     * method byte and not the set-up. */
    {
        nc_peer_t *me = peer_with_key(g_keys, true);
        nc_outmsg_t pm = { .seq = 3, .timestamp = NOW - 60, .text = "from the peer" };
        uint8_t *ob_blob = NULL, *ob_blob2 = NULL;
        size_t ob_len = 0, ob_len2 = 0;
        dht_offline_message_t *om = NULL;
        size_t on = 0;
        char s5[NC_FP_HEX_LEN + 128];
        snprintf(s5, sizeof(s5), "outbox:%s:20809:%s", g_keys->fp, sh);
        bool built = nc_outbox_build(g_peer_keys, me, &pm, 1, &ob_blob, &ob_len, NULL) == NC_OK &&
                     dht_deserialize_messages(ob_blob, ob_len, &om, &on) == 0 && on == 1 &&
                     om[0].ciphertext_len > 20;
        nc_inbox_t i5;
        memset(&i5, 0, sizeof(i5));
        begin(G_TABLE);
        if (built) table_add(&g_peer_keys->id, KAD_KIND_OWNED, s5, ob_blob, ob_len, 1, NOW + DAY);
        CHECK(built && nc_outbox_fetch_day(ctx, peer, local, 20809, NULL, &i5) == NC_OK &&
              i5.read.outcome == NC_FOUND && i5.count == 1 && i5.dropped == 0,
              "O5a control: the unchanged bucket gives its message");
        nc_inbox_clear(&i5);
        begin(G_TABLE);
        if (built) {
            om[0].ciphertext[9] = 2;
            if (dht_serialize_messages(om, on, &ob_blob2, &ob_len2) == 0)
                table_add(&g_peer_keys->id, KAD_KIND_OWNED, s5, ob_blob2, ob_len2, 1, NOW + DAY);
        }
        CHECK(built && ob_blob2 && nc_outbox_fetch_day(ctx, peer, local, 20809, NULL, &i5) == NC_OK &&
              i5.read.outcome == NC_FOUND && i5.count == 0 && i5.dropped == 1 && i5.other == 0,
              "O5b a message whose Seal says method 2 is dropped and counted, like any entry that does not open");
        nc_inbox_clear(&i5);
        dht_offline_messages_free(om, on);
        free(ob_blob);
        free(ob_blob2);
        free(me);
    }
    free(peer);
}

/* ── the copy attack on the salt agreement record (T12, plan 4.8) ────── */

/* A third identity, a contact of B. A valid 24-word phrase of the wallet's
 * fixtures. */
static const char *WORDS_X =
    "absurd amount doctor acoustic avoid letter advice cage "
    "absurd amount doctor acoustic avoid letter advice cage "
    "absurd amount doctor acoustic avoid letter advice comic";

typedef struct {
    nc_keys_t   *a, *b, *x;          /* b is the context's own identity       */
    nc_peer_t   *pa, *pb, *px;       /* the verified-profile view of each     */
    uint8_t      s_ab[NC_SALT_LEN];  /* the salt of A and B                   */
    uint8_t      s_x[NC_SALT_LEN];   /* the salt X offered B (B's own for X)  */
    char         lab_ab[2 * NC_FP_HEX_LEN + 24];
    char         lab_xb[2 * NC_FP_HEX_LEN + 24];
    nodus_key_t  key_b;              /* B as a writer                         */
    nodus_key_t  key_x;              /* X as a writer                         */
    uint8_t     *rec_ab;             /* A's packet for the pair A, B          */
    size_t       rec_ab_len;
    uint8_t     *rec_xb;             /* X's packet for the pair X, B (the copy) */
    size_t       rec_xb_len;
} ca_t;

/* what one run of B's salt check left behind, for any expectation to read */
typedef struct {
    int            rc;
    nc_salt_sync_t sync;
    int            puts;             /* stores the fake received              */
    bool           wrote;            /* B's record is there                   */
    bool           w_label_xb, w_writer_b, w_authentic;
    nc_salt_pkt_t  x_open;           /* X opens what B wrote                  */
    uint8_t        x_salt[NC_SALT_LEN];
    nc_salt_pkt_t  copy_open;        /* B opens the copied seal in X's record */
    uint8_t        copy_salt[NC_SALT_LEN];
} ca_obs_t;

static nc_peer_t *peer_of(const nc_keys_t *k) {
    nc_peer_t *p = calloc(1, sizeof(*p));
    if (!p) { printf("FATAL: peer\n"); exit(1); }
    memcpy(p->fp, k->fp, NC_FP_HEX_LEN + 1);
    memcpy(p->dsa_pk, k->id.pk.bytes, sizeof(p->dsa_pk));
    memcpy(p->mlkem_pk, k->mlkem_pk, sizeof(p->mlkem_pk));
    p->has_mlkem = true;
    return p;
}

static void pair_label(char *out, size_t n, const char *fp1, const char *fp2) {
    const char *lo = strcmp(fp1, fp2) <= 0 ? fp1 : fp2;
    const char *hi = lo == fp1 ? fp2 : fp1;
    snprintf(out, n, "%s:%s:salt_agreement", lo, hi);
}

static bool hash_lower(const uint8_t *a, const uint8_t *b) {
    uint8_t ha[64], hb[64];
    qgp_sha3_512(a, NC_SALT_LEN, ha);
    qgp_sha3_512(b, NC_SALT_LEN, hb);
    return memcmp(ha, hb, 64) < 0;
}

/* identities, salts (hash order of step 3 chosen and checked), labels */
static void ca_setup(ca_t *c) {
    memset(c, 0, sizeof(*c));
    c->a = g_peer_keys;
    c->b = g_keys;
    c->x = calloc(1, sizeof(*c->x));
    if (!c->x || nc_keys_from_words(WORDS_X, c->x) != 0) { printf("FATAL: X identity\n"); exit(1); }
    c->pa = peer_of(c->a);
    c->pb = peer_of(c->b);
    c->px = peer_of(c->x);
    nc_fp_parse(c->b->fp, &c->key_b);
    nc_fp_parse(c->x->fp, &c->key_x);
    pair_label(c->lab_ab, sizeof(c->lab_ab), c->a->fp, c->b->fp);
    pair_label(c->lab_xb, sizeof(c->lab_xb), c->x->fp, c->b->fp);

    /* S_AB is fixed; S_X is the first fill byte whose hash is HIGHER than the
     * hash of S_AB, so that the lower hash, the copied salt, wins (step 3) */
    memset(c->s_ab, 0xa1, sizeof(c->s_ab));
    for (int b = 0x30; b <= 0xff; b++) {
        memset(c->s_x, b, sizeof(c->s_x));
        if (hash_lower(c->s_ab, c->s_x)) break;
    }
    CHECK(strcmp(c->lab_ab, c->lab_xb) != 0 && memcmp(c->s_ab, c->s_x, NC_SALT_LEN) != 0 &&
          hash_lower(c->s_ab, c->s_x),
          "T12-3 the hash order holds: SHA3-512(S_AB) < SHA3-512(S_X), so the copied salt wins over B's own salt for X");
}

/* Step 1: the record of A and B as A writes it (the new format, built by the
 * function the module uses). */
static void ca_publish_ab(ca_t *c) {
    c->rec_ab = NULL;
    c->rec_ab_len = 0;
    int rc = nc_salt_build(c->a, c->pb, c->s_ab, &c->rec_ab, &c->rec_ab_len);
    CHECK(rc == NC_OK && c->rec_ab && c->rec_ab_len == NC_SALT_BODY_LEN,
          "T12-1a A builds the record of the pair A, B (3,248 bytes)");
    if (rc != NC_OK || !c->rec_ab) exit(1);
    table_add(&c->a->id, KAD_KIND_OPEN, c->lab_ab, c->rec_ab, c->rec_ab_len, 1, NOW + NC_LIFE_LIMIT_SEC);

    uint8_t got_salt[NC_SALT_LEN];
    nodus_key_t ka;
    nc_fp_parse(c->a->fp, &ka);
    CHECK(nc_salt_packet_check(c->b, c->pa, &ka, c->rec_ab, c->rec_ab_len, got_salt) == NC_SALT_PKT_OK &&
          memcmp(got_salt, c->s_ab, NC_SALT_LEN) == 0,
          "T12-1b B opens the record of A and B: it gives S_AB");
    CHECK(nc_salt_packet_check(c->x, c->pa, &ka, c->rec_ab, c->rec_ab_len, got_salt) != NC_SALT_PKT_OK,
          "T12-1c X cannot open the record of A and B himself (its seals name A and B)");
    memset(got_salt, 0, sizeof(got_salt));
}

/* Step 2: X's record for the pair X, B: his own record for S_X, with the seal
 * for B (the second) replaced by the seal for B of the record of A and B
 * (A is the writer there, so B's seal is its second one too). Stored under
 * X's key; the record's own signature is X's. */
static void ca_publish_copy(ca_t *c) {
    c->rec_xb = NULL;
    c->rec_xb_len = 0;
    int rc = nc_salt_build(c->x, c->pb, c->s_x, &c->rec_xb, &c->rec_xb_len);
    CHECK(rc == NC_OK && c->rec_xb && c->rec_xb_len == NC_SALT_BODY_LEN,
          "T12-2a X builds his record of the pair X, B for S_X (3,248 bytes)");
    if (rc != NC_OK || !c->rec_xb) exit(1);

    /* the false-pass guard: X's genuine record opens, for B and for X, in this run */
    uint8_t s_b[NC_SALT_LEN], s_x[NC_SALT_LEN];
    nc_salt_pkt_t gb = nc_salt_packet_check(c->b, c->px, &c->key_x, c->rec_xb, c->rec_xb_len, s_b);
    nc_salt_pkt_t gx = nc_salt_packet_check(c->x, c->pb, &c->key_x, c->rec_xb, c->rec_xb_len, s_x);
    CHECK(gb == NC_SALT_PKT_OK && memcmp(s_b, c->s_x, NC_SALT_LEN) == 0 &&
          gx == NC_SALT_PKT_OK && memcmp(s_x, c->s_x, NC_SALT_LEN) == 0,
          "T12-2b X's genuine record opens for B and for X in the same run: S_X (so a refusal below is not a broken record)");

    /* the copy: the seal for B out of the record of A and B */
    memcpy(c->rec_xb + NC_HPKE_TAG_BYTES + NC_SALT_SEAL_LEN,
           c->rec_ab + NC_HPKE_TAG_BYTES + NC_SALT_SEAL_LEN, NC_SALT_SEAL_LEN);
    table_add(&c->x->id, KAD_KIND_OPEN, c->lab_xb, c->rec_xb, c->rec_xb_len, 1, NOW + NC_LIFE_LIMIT_SEC);
    nc_salt_pkt_t rx = nc_salt_packet_check(c->x, c->pb, &c->key_x, c->rec_xb, c->rec_xb_len, s_x);
    CHECK(rx == NC_SALT_PKT_OK && memcmp(s_x, c->s_x, NC_SALT_LEN) == 0,
          "T12-2c X's own seal in the changed record still opens for X: S_X");
    CHECK(memcmp(c->rec_xb + NC_HPKE_TAG_BYTES + NC_SALT_SEAL_LEN,
                 c->rec_ab + NC_HPKE_TAG_BYTES + NC_SALT_SEAL_LEN, NC_SALT_SEAL_LEN) == 0,
          "T12-2d the seal for B in X's record is B's seal of the record of A and B, byte for byte");
    memset(s_b, 0, sizeof(s_b));
    memset(s_x, 0, sizeof(s_x));
}

/* Steps 4 and 5: B runs the normal salt check for contact X with `local` as
 * the salt it holds for X (what nc_salt_reconcile passes), through
 * nc_salt_sync, as the browser module does (fresh set as first_begin(1)
 * sets it); X then reads what B stored and opens it. */
static void ca_run_b(nc_ctx_t *ctx, ca_t *c, const uint8_t local[NC_SALT_LEN], ca_obs_t *o) {
    memset(o, 0, sizeof(*o));
    o->x_open = NC_SALT_PKT_BAD_SIZE;
    pthread_mutex_lock(&g_fake.mu);   /* counters of this run only; the table stays */
    for (int i = 0; i < g_fake.nhist; i++) trec_free(&g_fake.hist[i]);
    g_fake.nhist = 0;
    g_fake.puts = g_fake.gets = g_fake.get_frames = 0;
    pthread_mutex_unlock(&g_fake.mu);

    ctx->fresh = true;
    o->rc = nc_salt_sync(ctx, c->px, local, &o->sync);
    o->puts = puts_now();
    const kad_record_t *w = got(0);
    if (w) {
        o->wrote = true;
        o->w_label_xb = label_is(w, c->lab_xb);
        o->w_writer_b = memcmp(w->writer.bytes, c->key_b.bytes, NODUS_KEY_BYTES) == 0;
        o->w_authentic = authentic(w);
        o->x_open = nc_salt_packet_check(c->x, c->pb, &c->key_b, w->body, w->body_len, o->x_salt);
    }
    /* step 2's seal for B, as B itself reads it in X's record */
    o->copy_open = nc_salt_packet_check(c->b, c->px, &c->key_x, c->rec_xb, c->rec_xb_len, o->copy_salt);
}

/* The expectation of the unrepaired code (and of the negative control T-11,
 * which removes the binding from the repaired code): the attack works at every
 * step. The repaired code is checked by ca_expect_refused on the same
 * observations (copy_open, choice, chosen, puts, wrote, x_open, x_salt). */
static void ca_expect_attack_works(const ca_t *c, const ca_obs_t *o, const char *form) {
    char nm[160];
    snprintf(nm, sizeof(nm), "T12-3b %s: B opens the copied seal in X's record: S_AB, the salt of A and B", form);
    CHECK(o->copy_open == NC_SALT_PKT_OK && memcmp(o->copy_salt, c->s_ab, NC_SALT_LEN) == 0, nm);
    snprintf(nm, sizeof(nm), "T12-4a %s: B's check reads X's record and finds S_AB in it", form);
    CHECK(o->rc == NC_OK && o->sync.read.read.outcome == NC_FOUND && o->sync.read.found &&
          memcmp(o->sync.read.salt, c->s_ab, NC_SALT_LEN) == 0 && o->sync.read.wrong_pair == 0,
          nm);
    snprintf(nm, sizeof(nm), "T12-4b %s: B takes the copied salt and keeps it for X", form);
    CHECK(o->sync.choice == NC_SALT_TAKE_DHT && memcmp(o->sync.chosen, c->s_ab, NC_SALT_LEN) == 0 &&
          o->sync.status == NC_SALT_SYNC_PUBLISHED, nm);
    snprintf(nm, sizeof(nm), "T12-4c %s: B writes its record for the pair X, B (one store, own key, authentic)", form);
    CHECK(o->puts == 1 && o->wrote && o->w_label_xb && o->w_writer_b && o->w_authentic, nm);
    snprintf(nm, sizeof(nm), "T12-5 %s: X opens B's record and holds S_AB, the salt of A and B", form);
    CHECK(o->x_open == NC_SALT_PKT_OK && memcmp(o->x_salt, c->s_ab, NC_SALT_LEN) == 0, nm);
}

/* The expectation of the repaired code, form 1 (X keeps his record): B refuses
 * the copied seal, takes nothing, keeps its own salt for X (the check says
 * WAIT: the caller keeps what it holds) and writes nothing. */
static void ca_expect_refused_form1(const ca_t *c, const ca_obs_t *o) {
    CHECK(o->copy_open == NC_SALT_PKT_REFUSED && memcmp(o->copy_salt, (uint8_t[NC_SALT_LEN]){ 0 }, NC_SALT_LEN) == 0,
          "T12-3b form 1: B refuses the copied seal in X's record, no salt out");
    CHECK(o->rc == NC_OK && o->sync.read.read.outcome == NC_FOUND && !o->sync.read.found &&
          o->sync.read.wrong_pair == 1 && o->sync.read.authenticated == 0,
          "T12-4a form 1: B's check reads X's record: one entry, it did not open for this pair, nothing taken");
    CHECK(o->sync.status == NC_SALT_SYNC_WAIT && o->sync.choice == NC_SALT_NONE &&
          memcmp(o->sync.chosen, (uint8_t[NC_SALT_LEN]){ 0 }, NC_SALT_LEN) == 0,
          "T12-4b form 1: B waits and keeps its salt S_X for X (nothing chosen from another pair)");
    CHECK(o->puts == 0 && !o->wrote && o->x_open != NC_SALT_PKT_OK && memcmp(o->x_salt, c->s_ab, NC_SALT_LEN) != 0,
          "T12-5 form 1: B wrote nothing, so X holds nothing of the salt of A and B");
}

/* form 2 (X removed his record): B's read is EMPTY and it publishes the salt
 * it holds for X: `held` is S_X in the repaired code and S_AB where the attack
 * works; X opens it and it is never S_AB in the repaired code. */
static void ca_expect_form2(const ca_t *c, const ca_obs_t *o, bool attack) {
    const uint8_t *want = attack ? c->s_ab : c->s_x;
    CHECK(o->rc == NC_OK && o->sync.read.read.outcome == NC_EMPTY,
          "T12b-1 form 2: X's record is gone, B's read of the pair X, B is EMPTY");
    CHECK(o->sync.status == NC_SALT_SYNC_PUBLISHED && memcmp(o->sync.chosen, want, NC_SALT_LEN) == 0 &&
          o->puts == 1 && o->wrote && o->w_label_xb && o->w_writer_b && o->w_authentic,
          attack ? "T12b-2 form 2: B's empty read publishes the salt it holds for X, which is the taken one"
                 : "T12b-2 form 2: B's empty read publishes its own salt S_X for X");
    CHECK(o->x_open == NC_SALT_PKT_OK && memcmp(o->x_salt, want, NC_SALT_LEN) == 0 &&
          (attack || memcmp(o->x_salt, c->s_ab, NC_SALT_LEN) != 0),
          attack ? "T12b-3 form 2: X opens B's record and holds S_AB, the salt of A and B"
                 : "T12b-3 form 2: X opens B's record: S_X, never the salt of A and B");
}

static void ca_free(ca_t *c) {
    free(c->rec_ab);
    free(c->rec_xb);
    free(c->pa); free(c->pb); free(c->px);
    nc_keys_wipe(c->x);
    free(c->x);
}

static void test_salt_copy_attack(nc_ctx_t *ctx) {
    ca_t *c = calloc(1, sizeof(*c));
    ca_obs_t *o = calloc(1, sizeof(*o));
    if (!c || !o) { printf("FATAL: T12 memory\n"); exit(1); }
    int failed_before = failed;

    /* first form: X keeps his record */
    begin(G_TABLE);
    ca_setup(c);
    ca_publish_ab(c);
    ca_publish_copy(c);
    ca_run_b(ctx, c, c->s_x, o);
    /* the same set-up serves both worlds: the attack works (the unrepaired
     * code, and the negative control T-11 that removes the binding), or B
     * refuses (the repaired code) */
#ifdef NC_HPKE_TEST_NO_BIND
    const bool attack = true;
#else
    const bool attack = false;
#endif
    if (attack) ca_expect_attack_works(c, o, "form 1");
    else ca_expect_refused_form1(c, o);
    bool form1_ok = failed == failed_before &&
                    (attack ? (o->x_open == NC_SALT_PKT_OK && memcmp(o->x_salt, c->s_ab, NC_SALT_LEN) == 0)
                            : (!o->wrote && o->x_open != NC_SALT_PKT_OK));
    /* what B holds for X after the check: the chosen salt, or on WAIT the salt
     * the caller kept (S_X) */
    uint8_t held_by_b[NC_SALT_LEN];
    memcpy(held_by_b, o->sync.status == NC_SALT_SYNC_WAIT ? c->s_x : o->sync.chosen, NC_SALT_LEN);
    nc_salt_sync_clear(&o->sync);

    /* second form: X removes his record (the table holds only the record of A
     * and B), its read of the pair X, B is EMPTY and B publishes the salt it
     * holds for X */
    begin(G_TABLE);
    table_add(&c->a->id, KAD_KIND_OPEN, c->lab_ab, c->rec_ab, c->rec_ab_len, 1, NOW + NC_LIFE_LIMIT_SEC);
    ca_run_b(ctx, c, held_by_b, o);
    ca_expect_form2(c, o, attack);
    bool form2_ok = o->x_open == NC_SALT_PKT_OK &&
                    memcmp(o->x_salt, attack ? c->s_ab : c->s_x, NC_SALT_LEN) == 0;
    nc_salt_sync_clear(&o->sync);

    if (attack) {
        if (form1_ok && form2_ok && failed == failed_before)
            printf("  T12 RESULT: X HOLDS THE SALT OF A AND B, in both forms "
                   "(X's record kept; X's record removed)\n");
        else
            printf("  T12 RESULT: the attack did NOT end with X holding the salt of A and B; "
                   "the FAIL lines above name the step that did not happen\n");
    } else {
        if (form1_ok && form2_ok && failed == failed_before)
            printf("  T12 RESULT: B refuses the copied seal, keeps S_X for X and writes nothing taken "
                   "from another pair, in both forms\n");
        else
            printf("  T12 RESULT: the repair did NOT hold in at least one form; "
                   "the FAIL lines above name the step\n");
    }

    memset(held_by_b, 0, sizeof(held_by_b));
    ca_free(c);
    free(c);
    free(o);
}

/* ── the decision table of the agreement record (T-13, plan 4.8, E6) ─── */

/* One row of the table, with and without a salt of this device:
 *   one entry unreadable                          -> WAIT, no write
 *   at least one opens                            -> choose as before, write only on a difference
 *   none opens, one entry neither old nor openable -> WAIT, no write
 *   none opens, only old packets, a salt here     -> treated as no record: the own salt is
 *                                                    written in the new format
 *   the same without a salt here                  -> WAIT
 *   a contact without an ML-KEM key, a write needed -> WAIT
 * and the convergence of two different salts on both sides. The contact is A
 * (the context's identity is B). It cannot show the old reader's result for a
 * new record: that is test_nc_seal T-5b (the old codec is linked there only). */
static void test_salt_table(nc_ctx_t *ctx) {
    nc_peer_t *pa = peer_with_key(g_peer_keys, true);
    nc_peer_t *pa_nokey = peer_with_key(g_peer_keys, false);
    nc_peer_t *pb = peer_with_key(g_keys, true);
    char lab[2 * NC_FP_HEX_LEN + 24];
    pair_label(lab, sizeof(lab), g_keys->fp, g_peer_keys->fp);
    uint8_t L[NC_SALT_LEN], D[NC_SALT_LEN];
    memset(L, 0x77, sizeof(L));
    memset(D, 0x21, sizeof(D));
    const uint8_t *lower = hash_lower(L, D) ? L : D;      /* the salt the choice settles on */
    uint8_t *rec_d = NULL, *old = calloc(1, NC_SALT_OLD_DATA_V1 + 100);
    size_t rec_d_len = 0;
    if (!old || nc_salt_build(g_peer_keys, pb, D, &rec_d, &rec_d_len) != NC_OK) {
        printf("FATAL: T13 records\n");
        exit(1);
    }
    old[1] = 0x01;                 /* version 1, the data size of an old packet and more */
    nc_salt_sync_t s;
    const uint8_t *locals[2] = { NULL, L };
    for (int k = 0; k < 2; k++) {
        const uint8_t *loc = locals[k];
        const char *w = loc ? "with a local salt" : "without a local salt";
        ctx->fresh = true;

        begin(G_BUSY);
        CHECKF(nc_salt_sync(ctx, pa, loc, &s) == NC_OK && s.status == NC_SALT_SYNC_WAIT && puts_now() == 0,
               "T13a an entry that cannot be read, %s: WAIT, no write", w);
        nc_salt_sync_clear(&s);

        begin(G_TABLE);
        table_add(&g_peer_keys->id, KAD_KIND_OPEN, lab, rec_d, rec_d_len, 1, NOW + NC_LIFE_LIMIT_SEC);
        CHECKF(nc_salt_sync(ctx, pa, loc, &s) == NC_OK && s.read.found && memcmp(s.read.salt, D, NC_SALT_LEN) == 0 &&
               memcmp(s.chosen, loc ? lower : D, NC_SALT_LEN) == 0 &&
               s.status == (loc ? NC_SALT_SYNC_PUBLISHED : NC_SALT_SYNC_NOTHING_TO_WRITE) &&
               puts_now() == (loc ? 1 : 0),
               "T13b the contact's record opens, %s: the lower hash is chosen; a write only on a difference from what is held", w);
        nc_salt_sync_clear(&s);

        begin(G_TABLE);
        table_add(&g_peer_keys->id, KAD_KIND_OPEN, lab, (const uint8_t *)"junk", 4, 1, NOW + NC_LIFE_LIMIT_SEC);
        CHECKF(nc_salt_sync(ctx, pa, loc, &s) == NC_OK && s.status == NC_SALT_SYNC_WAIT && puts_now() == 0 &&
               s.read.wrong_pair == 1,
               "T13c an entry that is neither old nor openable, %s: WAIT, no write", w);
        nc_salt_sync_clear(&s);

        begin(G_TABLE);
        table_add(&g_peer_keys->id, KAD_KIND_OPEN, lab, old, NC_SALT_OLD_DATA_V1 + 100, 1, NOW + NC_LIFE_LIMIT_SEC);
        int rc = nc_salt_sync(ctx, pa, loc, &s);
        const kad_record_t *r = got(0);
        if (loc) {
            CHECKF(rc == NC_OK && s.read.old_only && s.read.old_packets == 1 && s.status == NC_SALT_SYNC_PUBLISHED &&
                   puts_now() == 1 && r && r->body_len == NC_SALT_BODY_LEN &&
                   memcmp(r->body, NC_HPKE_TAG_CSAL, NC_HPKE_TAG_BYTES) == 0 &&
                   memcmp(s.chosen, L, NC_SALT_LEN) == 0,
                   "T13d only an old packet, %s: treated like no record, the own salt is written in the new format", w);
        } else {
            CHECKF(rc == NC_OK && s.read.old_only && s.status == NC_SALT_SYNC_WAIT && puts_now() == 0,
                   "T13d only an old packet, %s: WAIT, nothing to write and the next round asks again", w);
        }
        nc_salt_sync_clear(&s);

        /* the contact's old packet and an own entry that is junk: not "only old packets" */
        begin(G_TABLE);
        table_add(&g_peer_keys->id, KAD_KIND_OPEN, lab, old, NC_SALT_OLD_DATA_V1 + 100, 1, NOW + NC_LIFE_LIMIT_SEC);
        table_add(&g_keys->id, KAD_KIND_OPEN, lab, (const uint8_t *)"junk", 4, 1, NOW + NC_LIFE_LIMIT_SEC);
        CHECKF(nc_salt_sync(ctx, pa, loc, &s) == NC_OK && !s.read.old_only && s.status == NC_SALT_SYNC_WAIT &&
               puts_now() == 0, "T13e an old packet next to an entry that does not open, %s: WAIT, no write", w);
        nc_salt_sync_clear(&s);

        /* a withdrawn entry (empty body) only */
        begin(G_TABLE);
        table_add(&g_peer_keys->id, KAD_KIND_OPEN, lab, (const uint8_t *)"", 0, 1, NOW + NC_LIFE_LIMIT_SEC);
        CHECKF(nc_salt_sync(ctx, pa, loc, &s) == NC_OK && s.status == NC_SALT_SYNC_WAIT && puts_now() == 0,
               "T13f only a withdrawn entry, %s: nothing usable: WAIT, no write", w);
        nc_salt_sync_clear(&s);

        /* a contact without an ML-KEM key: a needed write waits */
        begin(G_TABLE);
        table_add(&g_peer_keys->id, KAD_KIND_OPEN, lab, rec_d, rec_d_len, 1, NOW + NC_LIFE_LIMIT_SEC);
        CHECKF(nc_salt_sync(ctx, pa_nokey, loc, &s) == NC_OK && puts_now() == 0 &&
               (loc ? s.status == NC_SALT_SYNC_WAIT : s.status == NC_SALT_SYNC_NOTHING_TO_WRITE),
               "T13g a contact without an ML-KEM key, %s: a write that is needed waits (WAIT), a read needs no key", w);
        nc_salt_sync_clear(&s);
    }
    /* the restored identity keeps its gate: an old packet and a salt here, not fresh: WAIT */
    begin(G_TABLE);
    table_add(&g_peer_keys->id, KAD_KIND_OPEN, lab, old, NC_SALT_OLD_DATA_V1 + 100, 1, NOW + NC_LIFE_LIMIT_SEC);
    ctx->fresh = false;
    CHECK(nc_salt_sync(ctx, pa, L, &s) == NC_OK && s.status == NC_SALT_SYNC_WAIT && puts_now() == 0,
          "T13h only an old packet, a salt here, a restored identity: WAIT (Q1 forbids creating the record)");
    nc_salt_sync_clear(&s);
    ctx->fresh = true;

    /* two different salts end on the same one on both sides */
    {
        begin(G_TABLE);
        nc_ctx_t actx = *ctx;
        actx.keys = g_peer_keys;
        nc_salt_sync_t sb, sa, sb2;
        bool ok = nc_salt_sync(ctx, pa, L, &sb) == NC_OK;           /* B: EMPTY, publishes L */
        nc_peer_t *pb2 = peer_with_key(g_keys, true);
        ok = ok && nc_salt_sync(&actx, pb2, D, &sa) == NC_OK;        /* A: reads B's L, holds D */
        ok = ok && nc_salt_sync(ctx, pa, L, &sb2) == NC_OK;          /* B again: reads A's record */
        CHECK(ok && memcmp(sa.chosen, lower, NC_SALT_LEN) == 0 && memcmp(sb2.chosen, lower, NC_SALT_LEN) == 0,
              "T13i two different salts end on the same one (the lower hash) on both sides");
        nc_salt_sync_clear(&sb);
        nc_salt_sync_clear(&sa);
        nc_salt_sync_clear(&sb2);
        free(pb2);
    }
    free(rec_d); free(old); free(pa); free(pa_nokey); free(pb);
}

/* ── the own group day bucket (G) ────────────────────────────────────── */

typedef struct { uint8_t *p; size_t n; uint8_t id[NC_GROUP_MSG_ID_LEN]; } item_t;

static const uint8_t GID[NC_GROUP_ID_LEN] = { 0x51 }, GKEY[NC_GROUP_KEY_LEN] = { 0x52 };

static item_t group_item(uint64_t ts_ms, const char *text) {
    item_t it = { 0 };
    if (nc_group_msg_seal(GKEY, GID, 1, g_keys->id.node_id.bytes, ts_ms, (const uint8_t *)text,
                          strlen(text), g_keys->id.pk.bytes, g_keys->id.sk.bytes, it.id, &it.p, &it.n) != NC_GROUP_OK) {
        printf("FATAL: group item\n");
        exit(1);
    }
    return it;
}

/* the ids of a stored bucket are exactly want[0..n), in order */
static bool bucket_holds(const kad_record_t *r, uint32_t day, const item_t *const *want, size_t n) {
    nc_group_msg_t *it = NULL;
    size_t c = 0;
    bool ok = r && nc_group_bucket_decode(r->body, r->body_len, GID, 1, day, &it, &c) == NC_GROUP_OK && c == n;
    for (size_t i = 0; ok && i < n; i++) ok = memcmp(it[i].message_id, want[i]->id, NC_GROUP_MSG_ID_LEN) == 0;
    free(it);
    return ok;
}

static void test_group_bucket(nc_ctx_t *ctx) {
    const uint64_t ms = NOW * 1000u;
    uint32_t day = 0;
    nc_group_day(ms, &day);
    uint8_t label[KAD_LABEL_BYTES];
    memset(label, 0x5a, sizeof(label));
    nc_addr_t addr;
    nc_addr_group_bucket(label, &g_keys->id.node_id, &addr);
    item_t a = group_item(ms, "from this device"), b = group_item(ms + 1, "from the other device"),
           old = group_item(ms - DAY * 1000u, "yesterday");
    nc_bucket_result_t *r = calloc(1, sizeof(*r));
    const item_t *one[1] = { &a }, *both[2] = { &b, &a };

    begin(G_TABLE);
    int rc = nc_group_bucket_add(ctx, &addr, GID, 1, day, a.p, a.n, r);
    const kad_record_t *s = got(0);
    CHECK(rc == NC_OK && r->status == NC_BUCKET_PUBLISHED && r->count == 1 && puts_now() == 1 && authentic(s) &&
          s->kind == KAD_KIND_OPEN && s->end == NOW + 7 * DAY && bucket_holds(s, day, one, 1),
          "G1 an empty day: one OPEN store with the item, ends in 7 days");
    rc = nc_group_bucket_add(ctx, &addr, GID, 1, day, a.p, a.n, r);
    CHECK(rc == NC_OK && r->status == NC_BUCKET_UNCHANGED && r->count == 1 && puts_now() == 1,
          "G1b the same item again: unchanged, no store");
    begin(G_BUSY);
    CHECK(nc_group_bucket_add(ctx, &addr, GID, 1, day, a.p, a.n, r) == NC_OK && r->status == NC_BUCKET_WAIT &&
          puts_now() == 0, "G1c the own entry cannot be read: wait, zero stores");
    begin(G_TABLE);
    CHECK(nc_group_bucket_add(ctx, &addr, GID, 1, day, old.p, old.n, r) == NC_ERR_ARG && puts_now() == 0 &&
          g_fake.gets == 0, "G1d an item of another day: refused, nothing read or stored");

    /* the other device's bucket { b }: numbered and ending an hour later */
    const uint8_t *bp[1] = { b.p };
    size_t bn[1] = { b.n }, bl = 0;
    uint8_t *bucket = NULL;
    kad_record_t theirs;
    nc_group_bucket_encode(bp, bn, 1, &bucket, &bl);
    make_rec(&theirs, &g_keys->id, KAD_KIND_OPEN, label, bucket, bl, NOW + 3600, NOW + 3600 + 7 * DAY);
    begin(G_TABLE);
    script_put(KAD_PUT_STALE, 0, 8, 0, true, 0xFFFFFFFFFFFFFF00ULL);
    install_after_put(1, &theirs);
    rc = nc_group_bucket_add(ctx, &addr, GID, 1, day, a.p, a.n, r);
    s = got(1);
    CHECK(rc == NC_OK && r->status == NC_BUCKET_PUBLISHED && puts_now() == 2 && r->put.retried && authentic(s) &&
          r->count == 2 && bucket_holds(s, day, both, 2),
          "G2 STALE: the second store holds the other device's message and this one's");
    CHECK(s && s->seq == NOW + 3601 && s->end == NOW + 3600 + 7 * DAY,
          "G2b ... above that version's number, ending no earlier than it");

    begin(G_TABLE);
    script_put(KAD_PUT_STALE, 0, 8, 0, true, NOW + 3600);
    rc = nc_group_bucket_add(ctx, &addr, GID, 1, day, a.p, a.n, r);
    CHECK(rc == NC_OK && r->status == NC_BUCKET_FAILED && r->count == 0 && puts_now() == 1,
          "G3 STALE and the newer version cannot be found: FAILED, one store");
    begin(G_TABLE);
    make_rec(&theirs, &g_keys->id, KAD_KIND_OPEN, label, bucket, bl, 5, NOW + DAY);
    pthread_mutex_lock(&g_fake.mu);
    table_put(&theirs);
    pthread_mutex_unlock(&g_fake.mu);
    script_put(KAD_PUT_STALE, 0, 8, 0, true, NOW + 3600);
    rc = nc_group_bucket_add(ctx, &addr, GID, 1, day, a.p, a.n, r);
    CHECK(rc == NC_OK && r->status == NC_BUCKET_FAILED && r->put.outcome == NODUS_DPUT_STALE && puts_now() == 1,
          "G3b the same with an older version still visible: nothing is signed on it");

    begin(G_TABLE);
    make_rec(&theirs, &g_keys->id, KAD_KIND_OPEN, label, (const uint8_t *)"junk", 4, 5, NOW + DAY);
    pthread_mutex_lock(&g_fake.mu);
    table_put(&theirs);
    pthread_mutex_unlock(&g_fake.mu);
    CHECK(nc_group_bucket_add(ctx, &addr, GID, 1, day, a.p, a.n, r) == NC_OK && r->status == NC_BUCKET_REFUSED &&
          puts_now() == 0, "G4 an own entry that does not decode is not overwritten");
    free(bucket);
    free(a.p); free(b.p); free(old.p);
    free(r);
}

/* ── main ────────────────────────────────────────────────────────────── */

int main(void) {
    printf("=== Nodus Connect: read and signed store against a fake node on the new DHT ===\n");
    g_keys = calloc(1, sizeof(*g_keys));
    g_peer_keys = calloc(1, sizeof(*g_peer_keys));
    g_stranger = calloc(1, sizeof(*g_stranger));
    if (!g_keys || !g_peer_keys || !g_stranger || nc_keys_from_words(WORDS, g_keys) != 0 ||
        nc_keys_from_words(WORDS_PEER, g_peer_keys) != 0 || nodus_identity_generate(g_stranger) != 0) {
        printf("FATAL: identities\n");
        return 1;
    }
    if (fake_start() != 0) { printf("FATAL: fake node\n"); return 1; }

    nodus_client_t *c = calloc(1, sizeof(*c));
    nodus_client_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.servers[0].ip, sizeof(cfg.servers[0].ip), "127.0.0.1");
    cfg.servers[0].port = g_fake.tcp->port;
    cfg.server_count = 1;
    cfg.connect_timeout_ms = 3000;
    cfg.request_timeout_ms = 1500;
    nts_trust(&cfg, &g_fake.node);
    if (!c || nodus_client_init(c, &cfg, &g_keys->id) != 0 ||
        nodus_client_connect(c) != 0 || !nodus_client_is_ready(c)) {
        printf("FATAL: client did not connect to the fake node\n");
        return 1;
    }
    static int cancel_flag;
    nc_ctx_t ctx = { .client = c, .keys = g_keys, .fresh = false, .cancel = &cancel_flag,
                     .now = NOW, .seqmem = &g_seqmem };

    test_reads(&ctx);
    test_profile_writes(&ctx);
    test_contact_list(&ctx);
    test_requests(&ctx);
    test_salt_outbox(&ctx);
    test_salt_copy_attack(&ctx);
    test_salt_table(&ctx);
    test_group_bucket(&ctx);
    CHECK(atomic_load(&g_fake.encode_failed) == 0,
          "Z1 every scripted answer encoded (a combination the wire rules forbid would be a defect of this test)");

    nodus_client_close(c);
    free(c);
    fake_stop();
    nc_keys_wipe(g_keys);
    nc_keys_wipe(g_peer_keys);
    nodus_identity_clear(g_stranger);
    free(g_keys);
    free(g_peer_keys);
    free(g_stranger);
    printf("=== Results: %d passed, %d failed ===\n", passed, failed);
    return failed ? 1 : 0;
}
