/**
 * Nodus — DHT record store (src/kad/kad_store.c). Test T2 of
 * docs/plans/approved/2026-12-22-new-dht-kademlia.md.
 *
 * ── WHAT IT PROVES ──────────────────────────────────────────────────────
 *  1. The defaults equal the plan's numbers (L6: 1 000 records, 16 MiB;
 *     L7: 100 000 records, 524 288 000 bytes; the charge 8 243 + body; 63 604
 *     records at the byte ceiling), and so do the times (L14, L14a), the page
 *     (L16) and the offer size (L17). The offset of L14 equals a vector made
 *     with python3 hashlib and a formula computed here from the plan's text.
 *  2. Put: every outcome (stored, held, a preferred version held with that
 *     version returned, refused with each reason, fault). Two competing
 *     versions in either order leave the one the selection rule prefers.
 *     Sequence numbers and end times above 2^63 order as unsigned (L22). A
 *     body of exactly 4 MiB is stored and read back; one byte more is
 *     refused. An OPEN entry beyond 30 days is refused whoever wrote it, and
 *     both borders of 30 days are tested.
 *  3. The chain name is asked only for an authentic OWNED record that has no
 *     end or ends beyond 30 days, and then once: the function is called and
 *     counted. A bad signature, a short-lived record, an OPEN entry and an
 *     expired record cause no call. The three outcomes of the question stay
 *     apart: has a name, has none, cannot be read now.
 *  4. Room (L6, L7), with small limits given to the open function: both
 *     borders of the record count and of the byte count, for the owner and
 *     for the node; growth only (a replacement that does not grow is
 *     admitted on a full node and for an owner at its limit, a growing one is
 *     refused); the owner's reason wins when both limits are exceeded; the
 *     room of an ended row counts until the sweep removes it and is free
 *     after it; an ended row is replaced in place by a live record.
 *  5. Reads: an ended row is absent from get, page, cursor, byte count, size
 *     of the next entry, offers, times and iteration from its end second on,
 *     the sweep never having run. Pages of an OPEN key against a model: every
 *     border of a byte budget, with cursors, "only this writer", ended
 *     neighbours and one entry larger than the budget alone; paging with
 *     real cursors returns the union exactly once in writer order.
 *  6. The two times: set at admission, the republish time moved by a
 *     duplicate and by mark_published, the maintenance time moved by nothing
 *     but own_maintenance_finished (not by a duplicate, a replacement, an
 *     offer or a mark); the due iterations; read of the times.
 *  7. Iteration in the order of (kind, key, writer), in the due lists with the
 *     longest waiting record first, in bounded steps, while
 *     records are removed, replaced and added ahead of and behind the cursor,
 *     and the entry at the cursor removed.
 *  8. Offers: the entries of a key without bodies; HAVE, NEWER, WANT.
 *  9. Hand-off removal deletes only the exact version offered, also when the
 *     record was replaced meanwhile.
 * 10. The sweep in bounded steps, earliest first, at the end second.
 * 11. The file: records, times and accounting survive closing and opening;
 *     another node id, another version and a file that is not a database are
 *     refused. A table dropped under the open store, a write lock held by
 *     another connection and a missing store give the "could not" outcome of
 *     every function, never "nothing", "stored" or "refused".
 * 12. A mixed sequence of 400 puts, hand-off removals, sweeps and clock steps:
 *     after every step the counters of the store equal the count made from
 *     the rows by a second connection with the plan's charge formula.
 *
 * ── HOW EXPECTED VALUES WERE MADE ───────────────────────────────────────
 * Sizes and charges come from the plan's formulas written out here (R =
 * 214 + 2592 + 4627 + body; charge = body + 2592 + 4627 + 1024), the
 * accounting from SQL over the rows through a second connection, pages and
 * iteration from a model kept in this file (a sorted array walked with the
 * rules of 4.7), the offsets from SHA3-512 over hand-assembled bytes and from
 * two vectors made with python3:
 *   node id = bytes 0..63, key = bytes 255 down to 192  -> ce329cabac8cf072
 *   (34); node id = bytes 0..63, key = 64 times 0x07    -> 186e3a2b234bd62b
 *   (347); the first 8 bytes of SHA3-512(node id || key) read as a big-endian
 *   number, mod 600.
 * The winner of two versions with the same numbers is taken from
 * kad_record_cmp, which T1 tests; the cases with different numbers name the
 * winner by hand.
 *
 * ── BUILD FLAGS / ENVIRONMENT ───────────────────────────────────────────
 * No special flags (-Wall -Wextra). Needs the SQLite library the store uses
 * and a writable /tmp. No network; no clock is read (time is a number in this
 * file). Signing a 4 MiB record and some 150 other records takes seconds.
 *
 * ── LEAVES BEHIND ───────────────────────────────────────────────────────
 * One directory /tmp/test_kad_store_XXXXXX with the test's database files; at
 * the end the test removes the files it made, by their literal names inside
 * that directory (after checking the directory's name), and the directory. A
 * run that is killed leaves the directory.
 *
 * ── HOW IT CAN PASS FALSELY ─────────────────────────────────────────────
 *  - The model for pages and iteration was written by the author of the
 *    module; a misreading of 4.7 shared by both passes. An independent
 *    reader has to compare the model's rules with 4.7 "Reading" and 4.8.
 *  - The check that a record from a client and from another node is refused
 *    alike rests on there being one admission function; the test calls it
 *    twice with the same input and compares, it does not (and cannot) call
 *    another path.
 *  - A fault is provoked by dropping a table and by a lock held elsewhere; a
 *    disk that fails halfway through a page is not provoked.
 *  - The test cannot show what a power loss leaves behind; the header of
 *    kad_store.h states it from SQLite's WAL rules.
 *  - Signatures are random; only the outcomes are asserted, never signature
 *    bytes. Pages, iteration and counters are not checked while two threads
 *    use the store: the store has none.
 */

#include "kad/kad_store.h"

#include "crypto/hash/qgp_sha3.h"
#include "crypto/sign/qgp_dilithium.h"

#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

static int checks = 0, failed = 0;

#define CHECK(cond) do {                                              \
    checks++;                                                         \
    if (!(cond)) {                                                    \
        failed++;                                                     \
        printf("  FAIL %s:%d: %s\n", __func__, __LINE__, #cond);      \
    }                                                                 \
} while (0)

#define NOW 1800000000ull
#define DAY 86400ull
#define LIFE KAD_LIFE_MAX_SEC            /* 30 days */
#define N_ID 8
#define R_FIXED (214u + 2592u + 4627u)   /* R without the body (C4) */

/* ── helpers ─────────────────────────────────────────────────────────── */

static void *xmalloc(size_t n) {
    void *p = malloc(n ? n : 1);
    if (!p) {
        fprintf(stderr, "FATAL: out of memory\n");
        exit(1);
    }
    return p;
}

static nodus_pubkey_t pks[N_ID];
static nodus_seckey_t sks[N_ID];
static nodus_key_t    fps[N_ID];         /* writer fingerprints */
static nodus_key_t    NODE;              /* this node's id */

static void make_ids(void) {
    for (int i = 0; i < 64; i++)
        NODE.bytes[i] = (uint8_t)i;
    for (int i = 0; i < N_ID; i++) {
        uint8_t seed[32];
        memset(seed, 0x60 + i, sizeof(seed));
        if (qgp_dsa87_keypair_derand(pks[i].bytes, sks[i].bytes, seed) != 0 ||
            kad_writer_fp(&pks[i], &fps[i]) != 0) {
            fprintf(stderr, "FATAL: key generation failed\n");
            exit(1);
        }
    }
}

/* A signed record with its own body. */
typedef struct {
    kad_record_t r;
    uint8_t     *body;
    size_t       blen;
} trec_t;

static uint8_t body_byte(uint8_t fill, size_t i) {
    return (uint8_t)(fill + 31 * i + (i >> 8));
}

static void mk(trec_t *t, int id, uint8_t kind, uint8_t lab, uint64_t seq,
               uint64_t end, size_t blen, uint8_t fill) {
    memset(t, 0, sizeof(*t));
    t->body = xmalloc(blen);
    t->blen = blen;
    for (size_t i = 0; i < blen; i++)
        t->body[i] = body_byte(fill, i);
    t->r.kind = kind;
    memset(t->r.label, lab, KAD_LABEL_BYTES);
    t->r.pk = pks[id];
    t->r.seq = seq;
    t->r.end = end;
    t->r.body = blen ? t->body : NULL;
    t->r.body_len = blen;
    if (kad_record_sign(&t->r, &sks[id]) != 0) {
        fprintf(stderr, "FATAL: signing failed\n");
        exit(1);
    }
}

static void tfree(trec_t *t) {
    free(t->body);
    memset(t, 0, sizeof(*t));
}

static uint64_t chg(size_t blen) {       /* L6 charge, written out */
    return (uint64_t)blen + 2592 + 4627 + 1024;
}

static kad_store_limits_t lim_big(void) {
    kad_store_limits_t l = { 1ull << 30, 1ull << 40, 1ull << 30, 1ull << 40 };
    return l;
}

static kad_store_limits_t lim_of(uint64_t orec, uint64_t obytes,
                                 uint64_t nrec, uint64_t nbytes) {
    kad_store_limits_t l = lim_big();
    l.owner_records = orec;
    l.owner_bytes = obytes;
    l.node_records = nrec;
    l.node_bytes = nbytes;
    return l;
}

/* ── temporary directory ─────────────────────────────────────────────── */

static char tdir[64];
static int  ndb = 0;
static char dbpath[128];

static void tmp_make(void) {
    snprintf(tdir, sizeof(tdir), "/tmp/test_kad_store_XXXXXX");
    if (!mkdtemp(tdir)) {
        perror("mkdtemp");
        exit(1);
    }
}

static void next_path(void) {
    ndb++;
    snprintf(dbpath, sizeof(dbpath), "%s/t%d.db", tdir, ndb);
}

static void tmp_remove(void) {
    if (strncmp(tdir, "/tmp/test_kad_store_", 20) != 0 ||
        strstr(tdir, "..") != NULL) {
        fprintf(stderr, "not removing an unexpected directory: %s\n", tdir);
        return;
    }
    static const char *const suffix[] = { "", "-wal", "-shm" };
    char p[160];
    for (int i = 1; i <= ndb; i++)
        for (int j = 0; j < 3; j++) {
            snprintf(p, sizeof(p), "%s/t%d.db%s", tdir, i, suffix[j]);
            (void)unlink(p);
        }
    snprintf(p, sizeof(p), "%s/garbage.db", tdir);
    (void)unlink(p);
    (void)rmdir(tdir);
}

static kad_store_t *fresh(const kad_store_limits_t *lim) {
    next_path();
    kad_store_t *s = kad_store_open(dbpath, &NODE, lim);
    if (!s) {
        fprintf(stderr, "FATAL: cannot open %s\n", dbpath);
        exit(1);
    }
    return s;
}

static sqlite3 *side_open(void) {
    sqlite3 *db = NULL;
    if (sqlite3_open_v2(dbpath, &db, SQLITE_OPEN_READWRITE, NULL) != SQLITE_OK) {
        fprintf(stderr, "FATAL: side connection to %s\n", dbpath);
        exit(1);
    }
    return db;
}

/* ── put and read helpers ────────────────────────────────────────────── */

typedef struct {
    int         calls;
    kad_name_t  answer;
    nodus_key_t last;
} name_ctx_t;

static kad_name_t name_fn(void *ctx, const nodus_key_t *w) {
    name_ctx_t *c = ctx;
    c->calls++;
    c->last = *w;
    return c->answer;
}

/* Put with a chain that says "has a name" (counted). */
static kad_putres_t put_named(kad_store_t *s, const trec_t *t, uint64_t now,
                              name_ctx_t *nc, kad_put_out_t *out) {
    return kad_store_put(s, &t->r, now, nc ? name_fn : NULL, nc, out);
}

/* Put without a name function; the result only. */
static kad_putres_t put1(kad_store_t *s, const trec_t *t, uint64_t now) {
    kad_put_out_t out;
    kad_putres_t r = kad_store_put(s, &t->r, now, NULL, NULL, &out);
    CHECK(out.result == r);
    kad_put_out_free(&out);
    return r;
}

/* Put with name answer HAS; the result only. */
static kad_putres_t put_has(kad_store_t *s, const trec_t *t, uint64_t now) {
    name_ctx_t nc = { 0, KAD_NAME_HAS, { { 0 } } };
    kad_put_out_t out;
    kad_putres_t r = put_named(s, t, now, &nc, &out);
    CHECK(out.result == r);
    kad_put_out_free(&out);
    return r;
}

/* Put that must be refused for `reason`. */
static bool refused_as(kad_store_t *s, const kad_record_t *r, uint64_t now,
                       name_ctx_t *nc, uint8_t reason) {
    kad_put_out_t out;
    kad_putres_t res = kad_store_put(s, r, now, nc ? name_fn : NULL, nc, &out);
    bool ok = res == KAD_PUTRES_REFUSED && out.result == res &&
              out.reason == reason && out.newer.buf == NULL;
    kad_put_out_free(&out);
    return ok;
}

static bool stats_are(kad_store_t *s, uint64_t n, uint64_t bytes) {
    kad_store_stats_t st;
    return kad_store_stats(s, &st) == 0 && st.records == n && st.bytes == bytes;
}

static bool owner_is(kad_store_t *s, int id, uint64_t n, uint64_t bytes) {
    kad_store_stats_t st;
    return kad_store_owner_stats(s, &fps[id], &st) == 0 && st.records == n &&
           st.bytes == bytes;
}

/* Is the held OWNED record of t's key exactly t? */
static bool held_is(kad_store_t *s, const trec_t *t, uint64_t now) {
    kad_store_rec_t out;
    int rc = kad_store_get_owned(s, &t->r.key, now, &out);
    bool ok = rc == KAD_HOLDER_RECORDS && kad_record_cmp(&out.rec, &t->r) == 0 &&
              out.rec.kind == t->r.kind &&
              out.rec.body_len == t->blen &&
              (t->blen == 0 || memcmp(out.rec.body, t->body, t->blen) == 0) &&
              memcmp(out.rec.key.bytes, t->r.key.bytes, 64) == 0 &&
              memcmp(out.rec.writer.bytes, t->r.writer.bytes, 64) == 0;
    kad_store_rec_free(&out);
    return ok;
}

static bool nothing_held(kad_store_t *s, const nodus_key_t *key, uint64_t now) {
    kad_store_rec_t out;
    int rc = kad_store_get_owned(s, key, now, &out);
    return rc == KAD_HOLDER_NOTHING && out.buf == NULL && out.rec.body_len == 0;
}

static nodus_key_t digest_of(const trec_t *t) {
    nodus_key_t d;
    if (kad_record_digest(&t->r, &d) != 0) {
        fprintf(stderr, "FATAL: digest failed\n");
        exit(1);
    }
    return d;
}

static uint32_t exp_off(const nodus_key_t *key) {   /* L14, written out */
    uint8_t in[128], h[64];
    memcpy(in, NODE.bytes, 64);
    memcpy(in + 64, key->bytes, 64);
    if (qgp_sha3_512(in, sizeof(in), h) != 0) {
        fprintf(stderr, "FATAL: hash failed\n");
        exit(1);
    }
    uint64_t v = 0;
    for (int i = 0; i < 8; i++)
        v = (v << 8) | h[i];
    return (uint32_t)(v % 600);
}

/* Counters against the rows, through a second connection. */
static void acct_check(kad_store_t *s, sqlite3 *side) {
    sqlite3_stmt *q = NULL;
    uint64_t n = 0, bytes = 0;
    int rc = sqlite3_prepare_v2(side,
        "SELECT COUNT(*), COALESCE(SUM(length(body) + 2592 + 4627 + 1024), 0)"
        " FROM records", -1, &q, NULL);
    CHECK(rc == SQLITE_OK);
    if (rc == SQLITE_OK) {
        rc = sqlite3_step(q);
        CHECK(rc == SQLITE_ROW);        /* no row would look like "empty" */
        if (rc == SQLITE_ROW) {
            n = (uint64_t)sqlite3_column_int64(q, 0);
            bytes = (uint64_t)sqlite3_column_int64(q, 1);
        }
    }
    sqlite3_finalize(q);
    CHECK(stats_are(s, n, bytes));

    for (int id = 0; id < N_ID; id++) {
        q = NULL;
        n = bytes = 0;
        rc = sqlite3_prepare_v2(side,
            "SELECT COUNT(*), COALESCE(SUM(length(body) + 2592 + 4627 + 1024),"
            " 0) FROM records WHERE writer = ?", -1, &q, NULL);
        CHECK(rc == SQLITE_OK);
        if (rc == SQLITE_OK) {
            sqlite3_bind_blob(q, 1, fps[id].bytes, 64, SQLITE_STATIC);
            rc = sqlite3_step(q);
            CHECK(rc == SQLITE_ROW);
            if (rc == SQLITE_ROW) {
                n = (uint64_t)sqlite3_column_int64(q, 0);
                bytes = (uint64_t)sqlite3_column_int64(q, 1);
            }
        }
        sqlite3_finalize(q);
        CHECK(owner_is(s, id, n, bytes));
    }
}

/* ── 1. defaults, offsets ────────────────────────────────────────────── */

static void test_defaults(void) {
    kad_store_limits_t l;
    memset(&l, 0xff, sizeof(l));
    kad_store_limits_default(&l);
    CHECK(l.owner_records == 1000);
    CHECK(l.owner_bytes == 16777216ull);               /* 16 MiB (L6) */
    CHECK(l.node_records == 100000);
    CHECK(l.node_bytes == 524288000ull);               /* 500 MB (L7) */
    CHECK(KAD_STORE_DEFAULT_OWNER_RECORDS == 1000);
    CHECK(KAD_STORE_DEFAULT_OWNER_BYTES == 16777216ull);
    CHECK(KAD_STORE_DEFAULT_NODE_RECORDS == 100000);
    CHECK(KAD_STORE_DEFAULT_NODE_BYTES == 524288000ull);

    CHECK(KAD_STORE_CHARGE(0) == 8243);
    CHECK(KAD_STORE_CHARGE(100) == 8343);
    CHECK(KAD_STORE_CHARGE(KAD_BODY_MAX) == 4194304ull + 8243ull);
    CHECK(524288000ull / 8243ull == 63604ull);         /* the plan's figure */
    CHECK(KAD_STORE_REPUBLISH_SEC == 3600);
    CHECK(KAD_STORE_MAINTAIN_SEC == 86400);
    CHECK(KAD_STORE_OFFSET_MOD == 600);
    CHECK(KAD_STORE_PAGE_BYTES == 2097152);
    CHECK(KAD_STORE_OFFER_MAX == 64);
}

static void test_offset(void) {
    nodus_key_t node, k1, k2;
    for (int i = 0; i < 64; i++) {
        node.bytes[i] = (uint8_t)i;
        k1.bytes[i] = (uint8_t)(255 - i);
    }
    memset(k2.bytes, 0x07, 64);
    uint32_t off = 999;
    CHECK(kad_store_offset(&node, &k1, &off) == 0 && off == 34);
    CHECK(kad_store_offset(&node, &k2, &off) == 0 && off == 347);

    for (int n = 0; n < 40; n++) {
        nodus_key_t k;
        for (int i = 0; i < 64; i++)
            k.bytes[i] = (uint8_t)(n * 37 + i * 11);
        uint8_t in[128], h[64];
        memcpy(in, NODE.bytes, 64);
        memcpy(in + 64, k.bytes, 64);
        CHECK(qgp_sha3_512(in, 128, h) == 0);
        uint64_t v = 0;
        for (int i = 0; i < 8; i++)
            v = (v << 8) | h[i];
        CHECK(kad_store_offset(&NODE, &k, &off) == 0 && off == v % 600 &&
              off < 600);
    }
    CHECK(kad_store_offset(NULL, &k1, &off) == -1);
    CHECK(kad_store_offset(&node, NULL, &off) == -1);
    CHECK(kad_store_offset(&node, &k1, NULL) == -1);
}

/* ── 11a. open, close, faults of the handle ──────────────────────────── */

static void test_open_close(void) {
    CHECK(kad_store_open(NULL, &NODE, NULL) == NULL);
    next_path();
    CHECK(kad_store_open(dbpath, NULL, NULL) == NULL);

    /* not a database */
    char gp[160];
    snprintf(gp, sizeof(gp), "%s/garbage.db", tdir);
    FILE *f = fopen(gp, "wb");
    CHECK(f != NULL);
    if (f) {
        for (int i = 0; i < 300; i++)
            fputs("this is not a database ", f);
        fclose(f);
        CHECK(kad_store_open(gp, &NODE, NULL) == NULL);
    }

    /* another version */
    next_path();
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(dbpath, &db) == SQLITE_OK);
    CHECK(sqlite3_exec(db, "CREATE TABLE x (a); PRAGMA user_version=7", NULL,
                       NULL, NULL) == SQLITE_OK);
    sqlite3_close(db);
    CHECK(kad_store_open(dbpath, &NODE, NULL) == NULL);

    /* new file, closed, opened again; another node id refused */
    kad_store_t *s = fresh(NULL);
    trec_t a;
    mk(&a, 0, KAD_KIND_OWNED, 1, 1, NOW + 100, 5, 'a');
    CHECK(put1(s, &a, NOW) == KAD_PUTRES_STORED);
    kad_store_close(s);
    nodus_key_t other = NODE;
    other.bytes[0] ^= 1;
    CHECK(kad_store_open(dbpath, &other, NULL) == NULL);
    s = kad_store_open(dbpath, &NODE, NULL);
    CHECK(s != NULL);
    if (s) {
        CHECK(held_is(s, &a, NOW));
        kad_store_close(s);
    }
    kad_store_close(NULL);

    /* a missing store: every function answers "could not" */
    kad_put_out_t out;
    kad_store_rec_t rec;
    kad_store_page_t pg;
    kad_store_times_t tm;
    kad_store_stats_t st;
    kad_store_entry_t ent[2];
    size_t n = 5, removed = 5;
    bool more = true;
    CHECK(kad_store_put(NULL, &a.r, NOW, NULL, NULL, &out) == KAD_PUTRES_FAULT &&
          out.result == KAD_PUTRES_FAULT);
    CHECK(kad_store_put(NULL, &a.r, NOW, NULL, NULL, NULL) == KAD_PUTRES_FAULT);
    CHECK(kad_store_get_owned(NULL, &a.r.key, NOW, &rec) ==
          KAD_HOLDER_UNREADABLE);
    CHECK(kad_store_get_page(NULL, &a.r.key, NULL, NULL, 100, NOW, &pg) ==
          KAD_HOLDER_UNREADABLE);
    CHECK(kad_store_times(NULL, 1, &a.r.key, &a.r.writer, NOW, &tm) == -1);
    CHECK(kad_store_mark_published(NULL, 1, &a.r.key, &a.r.writer, &a.r.key,
                                   NOW) == -1);
    CHECK(kad_store_own_maintenance_finished(NULL, 1, &a.r.key, &a.r.writer,
                                             &a.r.key, NOW) == -1);
    CHECK(kad_store_iter(NULL, KAD_ITER_ALL, NOW, NULL, ent, 2, &n, &more) == -1
          && n == 0 && !more);
    CHECK(kad_store_key_entries(NULL, 1, &a.r.key, NULL, NOW, ent, 2, &n,
                                &more) == -1);
    CHECK(kad_store_offer_answer(NULL, 1, &a.r.key, &a.r.writer, 1, 1,
                                 &a.r.key, NOW) == KAD_OFFER_UNREADABLE);
    CHECK(kad_store_remove_if(NULL, 1, &a.r.key, &a.r.writer, &a.r.key) == -1);
    CHECK(kad_store_sweep(NULL, NOW, 1, &removed, &more) == -1 && removed == 0);
    CHECK(kad_store_stats(NULL, &st) == -1);
    CHECK(kad_store_owner_stats(NULL, &a.r.writer, &st) == -1);
    tfree(&a);
}

/* ── 2/3. put: outcomes, order, refusals, names ──────────────────────── */

/* Two versions in both orders in fresh stores; the rule's winner is held. */
static void order_case(const trec_t *x, const trec_t *y, const trec_t *want) {
    kad_store_limits_t lim = lim_big();
    const trec_t *winner = kad_record_cmp(&x->r, &y->r) > 0 ? x : y;
    if (want) CHECK(winner == want);
    for (int order = 0; order < 2; order++) {
        const trec_t *first = order ? y : x;
        const trec_t *second = order ? x : y;
        kad_store_t *s = fresh(&lim);
        CHECK(put_has(s, first, NOW) == KAD_PUTRES_STORED);
        kad_putres_t r = put_has(s, second, NOW);
        CHECK(r == (second == winner ? KAD_PUTRES_STORED : KAD_PUTRES_NEWER));
        CHECK(held_is(s, winner, NOW));
        CHECK(stats_are(s, 1, chg(winner->blen)));
        kad_store_close(s);
    }
}

static void test_put_outcomes(void) {
    kad_store_limits_t lim = lim_big();
    kad_store_t *s = fresh(&lim);
    trec_t a, b, c;
    mk(&a, 0, KAD_KIND_OWNED, 1, 5, NOW + 1000, 10, 'a');
    mk(&b, 0, KAD_KIND_OWNED, 1, 4, NOW + 1000, 10, 'b');
    mk(&c, 0, KAD_KIND_OWNED, 1, 6, NOW + 1000, 20, 'c');
    name_ctx_t nc = { 0, KAD_NAME_HAS, { { 0 } } };
    kad_put_out_t out;
    kad_store_times_t tm;

    CHECK(put_named(s, &a, NOW, &nc, &out) == KAD_PUTRES_STORED);
    CHECK(out.reason == 0 && out.newer.buf == NULL && nc.calls == 0);
    kad_put_out_free(&out);
    CHECK(stats_are(s, 1, chg(10)) && owner_is(s, 0, 1, chg(10)));
    CHECK(held_is(s, &a, NOW));
    CHECK(kad_store_times(s, 1, &a.r.key, &a.r.writer, NOW, &tm) == 1 &&
          tm.published == NOW && tm.maintained == NOW);

    /* the same version again: held, republish time moves, maintenance does not */
    CHECK(put_named(s, &a, NOW + 10, &nc, &out) == KAD_PUTRES_HELD);
    kad_put_out_free(&out);
    CHECK(kad_store_times(s, 1, &a.r.key, &a.r.writer, NOW + 10, &tm) == 1 &&
          tm.published == NOW + 10 && tm.maintained == NOW);
    CHECK(stats_are(s, 1, chg(10)));

    /* a lower number: the held version is returned, nothing changes */
    CHECK(put_named(s, &b, NOW + 20, &nc, &out) == KAD_PUTRES_NEWER);
    CHECK(out.result == KAD_PUTRES_NEWER && out.newer.buf != NULL &&
          kad_record_cmp(&out.newer.rec, &a.r) == 0 &&
          out.newer.rec.body_len == 10 &&
          memcmp(out.newer.rec.body, a.body, 10) == 0);
    kad_put_out_free(&out);
    CHECK(out.newer.buf == NULL);
    CHECK(held_is(s, &a, NOW + 20));
    CHECK(stats_are(s, 1, chg(10)));
    CHECK(kad_store_times(s, 1, &a.r.key, &a.r.writer, NOW + 20, &tm) == 1 &&
          tm.published == NOW + 10);

    /* a higher number replaces; the room is that of the new body */
    CHECK(put_named(s, &c, NOW + 30, &nc, &out) == KAD_PUTRES_STORED);
    kad_put_out_free(&out);
    CHECK(held_is(s, &c, NOW + 30));
    CHECK(stats_are(s, 1, chg(20)) && owner_is(s, 0, 1, chg(20)));
    CHECK(nc.calls == 0);

    /* a record that is not a record */
    kad_put_out_free(&out);
    CHECK(kad_store_put(s, NULL, NOW, NULL, NULL, &out) == KAD_PUTRES_FAULT);
    CHECK(kad_store_put(s, &a.r, (uint64_t)INT64_MAX + 1, NULL, NULL, &out) ==
          KAD_PUTRES_FAULT);
    kad_store_close(s);
    tfree(&a);
    tfree(&b);
    tfree(&c);

    /* two versions, either order */
    trec_t x, y;
    mk(&x, 1, KAD_KIND_OWNED, 2, 5, NOW + 1000, 8, 'x');
    mk(&y, 1, KAD_KIND_OWNED, 2, 6, NOW + 1000, 8, 'y');
    order_case(&x, &y, &y);                      /* higher number */
    tfree(&x);
    tfree(&y);
    mk(&x, 1, KAD_KIND_OWNED, 2, 5, NOW + 1000, 8, 'x');
    mk(&y, 1, KAD_KIND_OWNED, 2, 5, NOW + 2000, 8, 'x');
    order_case(&x, &y, &y);                      /* same number, later end */
    tfree(&x);
    tfree(&y);
    mk(&x, 1, KAD_KIND_OWNED, 2, 5, NOW + 1000, 8, 'x');
    mk(&y, 1, KAD_KIND_OWNED, 2, 5, 0, 8, 'x');
    order_case(&x, &y, &y);                      /* no end is the latest */
    tfree(&x);
    tfree(&y);
    mk(&x, 1, KAD_KIND_OWNED, 2, 5, NOW + 1000, 8, 'x');
    mk(&y, 1, KAD_KIND_OWNED, 2, 5, NOW + 1000, 8, 'x');
    order_case(&x, &y, NULL);                    /* same fields, two signatures */
    tfree(&x);
    tfree(&y);
    mk(&x, 1, KAD_KIND_OWNED, 2, 5, NOW + 1000, 8, 'x');
    mk(&y, 1, KAD_KIND_OWNED, 2, 5, NOW + 1000, 9, 'q');
    order_case(&x, &y, NULL);                    /* same numbers, other bodies */
    tfree(&x);
    tfree(&y);
}

static void test_big_numbers(void) {
    kad_store_limits_t lim = lim_big();
    kad_store_t *s = fresh(&lim);
    const uint64_t seqs[] = { (1ull << 63) - 1, 1ull << 63, ~0ull };
    trec_t t[3];
    for (int i = 0; i < 3; i++)
        mk(&t[i], 0, KAD_KIND_OWNED, 3, seqs[i], NOW + 100, 4, 's');
    CHECK(put1(s, &t[0], NOW) == KAD_PUTRES_STORED);
    CHECK(put1(s, &t[1], NOW) == KAD_PUTRES_STORED);     /* 2^63 beats 2^63-1 */
    CHECK(put1(s, &t[0], NOW) == KAD_PUTRES_NEWER);
    CHECK(put1(s, &t[2], NOW) == KAD_PUTRES_STORED);     /* 2^64-1 */
    CHECK(put1(s, &t[1], NOW) == KAD_PUTRES_NEWER);
    CHECK(held_is(s, &t[2], NOW));
    for (int i = 0; i < 3; i++)
        tfree(&t[i]);

    /* end times, same number: longer wins, "no end" is the latest. The named
     * writer may sign any of them. */
    const uint64_t ends[] = { NOW + 1000, (1ull << 63) - 1, 1ull << 63, ~0ull,
                              0 };
    trec_t e[5];
    for (int i = 0; i < 5; i++)
        mk(&e[i], 1, KAD_KIND_OWNED, 4, 9, ends[i], 4, 'e');
    for (int i = 0; i < 5; i++)
        CHECK(put_has(s, &e[i], NOW) == KAD_PUTRES_STORED);
    for (int i = 0; i < 4; i++)
        CHECK(put_has(s, &e[i], NOW) == KAD_PUTRES_NEWER);
    CHECK(held_is(s, &e[4], NOW));
    CHECK(stats_are(s, 2, 2 * chg(4)));
    for (int i = 0; i < 5; i++)
        tfree(&e[i]);
    kad_store_close(s);
}

static void test_body_sizes(void) {
    kad_store_limits_t lim = lim_big();
    kad_store_t *s = fresh(&lim);
    trec_t big, empty;
    mk(&big, 0, KAD_KIND_OWNED, 5, 1, NOW + 100, KAD_BODY_MAX, 'B');
    mk(&empty, 0, KAD_KIND_OWNED, 6, 1, NOW + 100, 0, 0);
    CHECK(put1(s, &big, NOW) == KAD_PUTRES_STORED);
    CHECK(held_is(s, &big, NOW));
    CHECK(put1(s, &empty, NOW) == KAD_PUTRES_STORED);
    CHECK(held_is(s, &empty, NOW));
    CHECK(stats_are(s, 2, chg(KAD_BODY_MAX) + chg(0)));
    CHECK(stats_are(s, 2, 4194304ull + 8243ull + 8243ull));

    /* one byte above L5 */
    uint8_t *huge = xmalloc((size_t)KAD_BODY_MAX + 1);
    memset(huge, 0, (size_t)KAD_BODY_MAX + 1);
    kad_record_t over = big.r;
    over.body = huge;
    over.body_len = (size_t)KAD_BODY_MAX + 1;
    CHECK(refused_as(s, &over, NOW, NULL, KAD_REASON_BODY_TOO_LARGE));
    CHECK(stats_are(s, 2, chg(KAD_BODY_MAX) + chg(0)));
    free(huge);
    tfree(&big);
    tfree(&empty);
    kad_store_close(s);
}

static void test_refusals_and_names(void) {
    kad_store_limits_t lim = lim_big();
    kad_store_t *s = fresh(&lim);
    name_ctx_t nc = { 0, KAD_NAME_HAS, { { 0 } } };
    trec_t t;
    kad_record_t bad;
    kad_put_out_t out;

    /* no chain read for a record that cannot be admitted anyway */
    mk(&t, 0, KAD_KIND_OWNED, 1, 1, 0, 6, 'a');          /* no end: would ask */
    bad = t.r;
    bad.sig.bytes[10] ^= 1;
    CHECK(refused_as(s, &bad, NOW, &nc, KAD_REASON_INVALID));
    bad = t.r;
    bad.key.bytes[0] ^= 1;
    CHECK(refused_as(s, &bad, NOW, &nc, KAD_REASON_KEY_MISMATCH));
    bad = t.r;
    bad.writer.bytes[0] ^= 1;
    CHECK(refused_as(s, &bad, NOW, &nc, KAD_REASON_INVALID));
    CHECK(nc.calls == 0);
    CHECK(stats_are(s, 0, 0));
    tfree(&t);

    /* ended records: the end second itself is already over */
    mk(&t, 0, KAD_KIND_OWNED, 2, 1, NOW, 6, 'a');
    CHECK(refused_as(s, &t.r, NOW, &nc, KAD_REASON_EXPIRED));
    tfree(&t);
    mk(&t, 0, KAD_KIND_OWNED, 2, 1, NOW - 1, 6, 'a');
    CHECK(refused_as(s, &t.r, NOW, &nc, KAD_REASON_EXPIRED));
    tfree(&t);
    mk(&t, 0, KAD_KIND_OWNED, 2, 1, NOW + 1, 6, 'a');    /* one second left */
    CHECK(put_named(s, &t, NOW, &nc, &out) == KAD_PUTRES_STORED);
    kad_put_out_free(&out);
    CHECK(nc.calls == 0);
    tfree(&t);

    /* an OPEN entry: 30 days at most, for a named writer too */
    mk(&t, 0, KAD_KIND_OPEN, 3, 1, NOW + LIFE, 6, 'a');
    CHECK(put_has(s, &t, NOW) == KAD_PUTRES_STORED);     /* the border itself */
    tfree(&t);
    mk(&t, 0, KAD_KIND_OPEN, 4, 1, NOW + LIFE + 1, 6, 'a');
    CHECK(refused_as(s, &t.r, NOW, &nc, KAD_REASON_LIFE_TOO_LONG));
    tfree(&t);
    mk(&t, 0, KAD_KIND_OPEN, 5, 1, 0, 6, 'a');
    CHECK(refused_as(s, &t.r, NOW, &nc, KAD_REASON_LIFE_TOO_LONG));
    tfree(&t);
    CHECK(nc.calls == 0);                                /* never asked */

    /* an OWNED record at 30 days is stored without a question; one second
     * more asks, once, for this writer */
    mk(&t, 0, KAD_KIND_OWNED, 6, 1, NOW + LIFE, 6, 'a');
    CHECK(put_has(s, &t, NOW) == KAD_PUTRES_STORED);
    tfree(&t);
    CHECK(stats_are(s, 3, 3 * chg(6)));
    mk(&t, 0, KAD_KIND_OWNED, 7, 1, NOW + LIFE, 6, 'a');
    nc.calls = 0;
    CHECK(put_named(s, &t, NOW, &nc, &out) == KAD_PUTRES_STORED && nc.calls == 0);
    kad_put_out_free(&out);
    tfree(&t);

    mk(&t, 0, KAD_KIND_OWNED, 8, 1, NOW + LIFE + 1, 6, 'a');
    nc.calls = 0;
    CHECK(put_named(s, &t, NOW, &nc, &out) == KAD_PUTRES_STORED);
    CHECK(nc.calls == 1 && memcmp(nc.last.bytes, fps[0].bytes, 64) == 0);
    kad_put_out_free(&out);
    tfree(&t);
    const uint64_t n_stored = 5;
    CHECK(stats_are(s, n_stored, n_stored * chg(6)));

    /* the three outcomes of the question, no end and beyond 30 days */
    const uint64_t ends[2] = { 0, NOW + LIFE + 1 };
    for (int e = 0; e < 2; e++) {
        mk(&t, 1, KAD_KIND_OWNED, (uint8_t)(10 + e), 1, ends[e], 6, 'a');
        nc.calls = 0;
        nc.answer = KAD_NAME_NONE;
        CHECK(refused_as(s, &t.r, NOW, &nc, KAD_REASON_LIFE_TOO_LONG));
        CHECK(nc.calls == 1 && memcmp(nc.last.bytes, fps[1].bytes, 64) == 0);
        nc.calls = 0;
        nc.answer = KAD_NAME_UNREADABLE;
        CHECK(refused_as(s, &t.r, NOW, &nc, KAD_REASON_CHAIN_UNREADABLE));
        CHECK(nc.calls == 1);
        CHECK(refused_as(s, &t.r, NOW, NULL, KAD_REASON_CHAIN_UNREADABLE));
        nc.calls = 0;
        nc.answer = KAD_NAME_NOT_ASKED;                  /* not an answer */
        CHECK(kad_store_put(s, &t.r, NOW, name_fn, &nc, &out) ==
              KAD_PUTRES_FAULT && out.result == KAD_PUTRES_FAULT);
        const uint64_t held = n_stored + (uint64_t)e;    /* + the last round's */
        CHECK(stats_are(s, held, held * chg(6)));
        CHECK(nothing_held(s, &t.r.key, NOW));
        nc.calls = 0;
        nc.answer = KAD_NAME_HAS;                        /* asked again later */
        CHECK(put_named(s, &t, NOW, &nc, &out) == KAD_PUTRES_STORED);
        CHECK(nc.calls == 1);
        kad_put_out_free(&out);
        CHECK(held_is(s, &t, NOW));
        tfree(&t);
    }
    CHECK(stats_are(s, n_stored + 2, (n_stored + 2) * chg(6)));

    /* the same refusal every time: one admission path for client and node */
    mk(&t, 2, KAD_KIND_OPEN, 3, 1, NOW + LIFE + 5, 6, 'a');
    for (int i = 0; i < 3; i++)
        CHECK(refused_as(s, &t.r, NOW, &nc, KAD_REASON_LIFE_TOO_LONG));
    tfree(&t);
    kad_store_close(s);
}

/* ── 4. room ─────────────────────────────────────────────────────────── */

static void test_room_owner_records(void) {
    kad_store_limits_t lim = lim_of(3, 1ull << 40, 1ull << 30, 1ull << 40);
    kad_store_t *s = fresh(&lim);
    trec_t t[5], r;
    for (int i = 0; i < 4; i++)
        mk(&t[i], 0, KAD_KIND_OWNED, (uint8_t)(1 + i), 1, NOW + 100, 7, 'a');
    for (int i = 0; i < 3; i++)
        CHECK(put1(s, &t[i], NOW) == KAD_PUTRES_STORED);
    CHECK(refused_as(s, &t[3].r, NOW, NULL, KAD_REASON_OWNER_FULL));
    CHECK(stats_are(s, 3, 3 * chg(7)));
    /* another owner is not affected */
    mk(&t[4], 1, KAD_KIND_OWNED, 1, 1, NOW + 100, 7, 'a');
    CHECK(put1(s, &t[4], NOW) == KAD_PUTRES_STORED);
    /* a replacement at the limit */
    mk(&r, 0, KAD_KIND_OWNED, 1, 2, NOW + 100, 7, 'r');
    CHECK(put1(s, &r, NOW) == KAD_PUTRES_STORED);
    CHECK(stats_are(s, 4, 4 * chg(7)) && owner_is(s, 0, 3, 3 * chg(7)));
    tfree(&r);
    for (int i = 0; i < 5; i++)
        tfree(&t[i]);
    kad_store_close(s);
}

static void test_room_owner_bytes(void) {
    /* three records of 100 bytes cost 3 * 8 343 = 25 029 */
    for (int pass = 0; pass < 2; pass++) {
        uint64_t cap = 3 * chg(100) - (pass ? 1 : 0);
        kad_store_limits_t lim = lim_of(1000, cap, 1ull << 30, 1ull << 40);
        kad_store_t *s = fresh(&lim);
        trec_t t[3];
        for (int i = 0; i < 3; i++)
            mk(&t[i], 0, KAD_KIND_OWNED, (uint8_t)(1 + i), 1, NOW + 100, 100,
               'a');
        CHECK(put1(s, &t[0], NOW) == KAD_PUTRES_STORED);
        CHECK(put1(s, &t[1], NOW) == KAD_PUTRES_STORED);
        if (pass == 0) {
            CHECK(put1(s, &t[2], NOW) == KAD_PUTRES_STORED);   /* exactly full */
            CHECK(owner_is(s, 0, 3, cap));

            /* growth only */
            trec_t g, same, small, grow2;
            mk(&g, 0, KAD_KIND_OWNED, 1, 2, NOW + 100, 101, 'g');
            CHECK(refused_as(s, &g.r, NOW, NULL, KAD_REASON_OWNER_FULL));
            mk(&same, 0, KAD_KIND_OWNED, 1, 2, NOW + 100, 100, 's');
            CHECK(put1(s, &same, NOW) == KAD_PUTRES_STORED);   /* no growth */
            mk(&small, 0, KAD_KIND_OWNED, 1, 3, NOW + 100, 99, 's');
            CHECK(put1(s, &small, NOW) == KAD_PUTRES_STORED);  /* smaller */
            CHECK(owner_is(s, 0, 3, cap - 1));
            mk(&grow2, 0, KAD_KIND_OWNED, 1, 4, NOW + 100, 100, 'g');
            CHECK(put1(s, &grow2, NOW) == KAD_PUTRES_STORED);  /* +1: border */
            CHECK(owner_is(s, 0, 3, cap));
            tfree(&g);
            tfree(&same);
            tfree(&small);
            tfree(&grow2);
        } else {
            CHECK(refused_as(s, &t[2].r, NOW, NULL, KAD_REASON_OWNER_FULL));
            CHECK(owner_is(s, 0, 2, 2 * chg(100)));
        }
        for (int i = 0; i < 3; i++)
            tfree(&t[i]);
        kad_store_close(s);
    }
}

static void test_room_node(void) {
    /* record count of the node: 3 */
    kad_store_limits_t lim = lim_of(1ull << 30, 1ull << 40, 3, 1ull << 40);
    kad_store_t *s = fresh(&lim);
    trec_t t[4], r, g;
    for (int i = 0; i < 4; i++)
        mk(&t[i], i, KAD_KIND_OWNED, 1, 1, NOW + 100, 50, 'a');
    for (int i = 0; i < 3; i++)
        CHECK(put1(s, &t[i], NOW) == KAD_PUTRES_STORED);
    CHECK(refused_as(s, &t[3].r, NOW, NULL, KAD_REASON_NODE_FULL));
    CHECK(stats_are(s, 3, 3 * chg(50)));
    mk(&r, 0, KAD_KIND_OWNED, 1, 2, NOW + 100, 50, 'r');      /* no growth */
    CHECK(put1(s, &r, NOW) == KAD_PUTRES_STORED);
    mk(&g, 0, KAD_KIND_OWNED, 1, 3, NOW + 100, 5000, 'g');   /* growth, count ok */
    CHECK(put1(s, &g, NOW) == KAD_PUTRES_STORED);             /* bytes are big */
    CHECK(stats_are(s, 3, 2 * chg(50) + chg(5000)));
    tfree(&r);
    tfree(&g);
    for (int i = 0; i < 4; i++)
        tfree(&t[i]);
    kad_store_close(s);

    /* bytes of the node: 2 records of 100 bytes = 16 686 */
    for (int pass = 0; pass < 2; pass++) {
        uint64_t cap = 2 * chg(100) - (pass ? 1 : 0);
        lim = lim_of(1ull << 30, 1ull << 40, 1ull << 30, cap);
        s = fresh(&lim);
        trec_t u[3], big, same;
        for (int i = 0; i < 3; i++)
            mk(&u[i], i, KAD_KIND_OWNED, 1, 1, NOW + 100, 100, 'a');
        CHECK(put1(s, &u[0], NOW) == KAD_PUTRES_STORED);
        if (pass == 0) {
            CHECK(put1(s, &u[1], NOW) == KAD_PUTRES_STORED);    /* exactly full */
            CHECK(stats_are(s, 2, cap));
            CHECK(refused_as(s, &u[2].r, NOW, NULL, KAD_REASON_NODE_FULL));
            mk(&big, 0, KAD_KIND_OWNED, 1, 2, NOW + 100, 101, 'b');
            CHECK(refused_as(s, &big.r, NOW, NULL, KAD_REASON_NODE_FULL));
            mk(&same, 0, KAD_KIND_OWNED, 1, 2, NOW + 100, 100, 'b');
            CHECK(put1(s, &same, NOW) == KAD_PUTRES_STORED);    /* full node */
            tfree(&big);
            tfree(&same);
        } else {
            CHECK(refused_as(s, &u[1].r, NOW, NULL, KAD_REASON_NODE_FULL));
            CHECK(stats_are(s, 1, chg(100)));
        }
        for (int i = 0; i < 3; i++)
            tfree(&u[i]);
        kad_store_close(s);
    }
}

static void test_room_precedence_and_zero(void) {
    /* owner and node both over: the owner's reason */
    kad_store_limits_t lim = lim_of(1, 1ull << 40, 1, 1ull << 40);
    kad_store_t *s = fresh(&lim);
    trec_t a, b, c;
    mk(&a, 0, KAD_KIND_OWNED, 1, 1, NOW + 100, 5, 'a');
    mk(&b, 0, KAD_KIND_OWNED, 2, 1, NOW + 100, 5, 'a');
    mk(&c, 1, KAD_KIND_OWNED, 1, 1, NOW + 100, 5, 'a');
    CHECK(put1(s, &a, NOW) == KAD_PUTRES_STORED);
    CHECK(refused_as(s, &b.r, NOW, NULL, KAD_REASON_OWNER_FULL));
    CHECK(refused_as(s, &c.r, NOW, NULL, KAD_REASON_NODE_FULL));
    kad_store_close(s);

    lim = lim_of(0, 0, 0, 0);
    s = fresh(&lim);
    CHECK(refused_as(s, &a.r, NOW, NULL, KAD_REASON_OWNER_FULL));
    CHECK(stats_are(s, 0, 0));
    kad_store_close(s);
    tfree(&a);
    tfree(&b);
    tfree(&c);
}

static void test_room_ended_rows(void) {
    kad_store_limits_t lim = lim_of(1ull << 30, 1ull << 40, 2, 1ull << 40);
    kad_store_t *s = fresh(&lim);
    trec_t a, b, c;
    mk(&a, 0, KAD_KIND_OWNED, 1, 1, NOW + 10, 30, 'a');
    mk(&b, 1, KAD_KIND_OWNED, 1, 1, NOW + 1000, 30, 'b');
    mk(&c, 2, KAD_KIND_OWNED, 1, 1, NOW + 1000, 30, 'c');
    CHECK(put1(s, &a, NOW) == KAD_PUTRES_STORED);
    CHECK(put1(s, &b, NOW) == KAD_PUTRES_STORED);
    CHECK(refused_as(s, &c.r, NOW, NULL, KAD_REASON_NODE_FULL));

    /* a's end second has come; it is gone for readers, the room is not free */
    CHECK(nothing_held(s, &a.r.key, NOW + 10));
    CHECK(refused_as(s, &c.r, NOW + 10, NULL, KAD_REASON_NODE_FULL));
    CHECK(stats_are(s, 2, 2 * chg(30)));
    size_t removed = 9;
    bool more = true;
    CHECK(kad_store_sweep(s, NOW + 10, 10, &removed, &more) == 0 &&
          removed == 1 && !more);
    CHECK(stats_are(s, 1, chg(30)) && owner_is(s, 0, 0, 0));
    CHECK(put1(s, &c, NOW + 10) == KAD_PUTRES_STORED);
    CHECK(stats_are(s, 2, 2 * chg(30)));
    kad_store_close(s);
    tfree(&a);
    tfree(&b);
    tfree(&c);

    /* a live record replaces an ended row in place, whatever the old number,
     * and counts as a new admission for the maintenance time */
    lim = lim_big();
    s = fresh(&lim);
    trec_t old, nw;
    mk(&old, 0, KAD_KIND_OWNED, 1, 9, NOW + 10, 30, 'o');
    mk(&nw, 0, KAD_KIND_OWNED, 1, 1, NOW + 100, 40, 'n');
    CHECK(put1(s, &old, NOW) == KAD_PUTRES_STORED);
    CHECK(put1(s, &nw, NOW + 20) == KAD_PUTRES_STORED);
    CHECK(held_is(s, &nw, NOW + 20));
    CHECK(stats_are(s, 1, chg(40)) && owner_is(s, 0, 1, chg(40)));
    kad_store_times_t tm;
    CHECK(kad_store_times(s, 1, &nw.r.key, &nw.r.writer, NOW + 20, &tm) == 1 &&
          tm.published == NOW + 20 && tm.maintained == NOW + 20);
    kad_store_close(s);
    tfree(&old);
    tfree(&nw);

    /* replacing an ended row is still growth only */
    lim = lim_of(1ull << 30, 1ull << 40, 1ull << 30, chg(30));
    s = fresh(&lim);
    mk(&old, 0, KAD_KIND_OWNED, 1, 9, NOW + 10, 30, 'o');
    mk(&nw, 0, KAD_KIND_OWNED, 1, 1, NOW + 100, 31, 'n');
    CHECK(put1(s, &old, NOW) == KAD_PUTRES_STORED);
    CHECK(refused_as(s, &nw.r, NOW + 20, NULL, KAD_REASON_NODE_FULL));
    CHECK(stats_are(s, 1, chg(30)));
    kad_store_close(s);
    tfree(&old);
    tfree(&nw);
}

/* ── 5. get ──────────────────────────────────────────────────────────── */

static void test_get_owned(void) {
    kad_store_limits_t lim = lim_big();
    kad_store_t *s = fresh(&lim);
    trec_t a, o;
    mk(&a, 0, KAD_KIND_OWNED, 1, 1, NOW + 10, 12, 'a');
    mk(&o, 0, KAD_KIND_OPEN, 2, 1, NOW + 10, 12, 'o');
    CHECK(put1(s, &a, NOW) == KAD_PUTRES_STORED);
    CHECK(put1(s, &o, NOW) == KAD_PUTRES_STORED);
    CHECK(held_is(s, &a, NOW));
    CHECK(held_is(s, &a, NOW + 9));
    CHECK(nothing_held(s, &a.r.key, NOW + 10));            /* the end second */
    CHECK(nothing_held(s, &a.r.key, NOW + 11));
    CHECK(stats_are(s, 2, 2 * chg(12)));                   /* never swept */
    nodus_key_t none = a.r.key;
    none.bytes[5] ^= 0xff;
    CHECK(nothing_held(s, &none, NOW));
    CHECK(nothing_held(s, &o.r.key, NOW));                 /* an OPEN key */
    kad_store_rec_t rec;
    CHECK(kad_store_get_owned(s, NULL, NOW, &rec) == KAD_HOLDER_UNREADABLE);
    CHECK(kad_store_get_owned(s, &a.r.key, NOW, NULL) == KAD_HOLDER_UNREADABLE);
    tfree(&a);
    tfree(&o);
    kad_store_close(s);
}

/* The model of a page: six entries of one OPEN key. */
#define NP 6
static trec_t       pe[NP];
static size_t       pb[NP]   = { 4000, 100, 5000, 100, 4000, 3000 };
static uint64_t     pend[NP] = { NOW + 1000, NOW + 500, NOW + 1000, NOW + 50,
                                 NOW + 1000, NOW + 1000 };
static int          porder[NP];           /* indexes in writer order */

typedef struct {
    int      idx[NP];
    int      n;
    bool     more;
    uint64_t next;
} exp_page_t;

static void model_page(const nodus_key_t *after, const nodus_key_t *only,
                       uint64_t budget, uint64_t now, exp_page_t *e) {
    memset(e, 0, sizeof(*e));
    uint64_t used = 0;
    for (int k = 0; k < NP; k++) {
        int i = porder[k];
        if (pend[i] != 0 && pend[i] <= now) continue;          /* ended */
        if (after && memcmp(fps[i].bytes, after->bytes, 64) <= 0) continue;
        if (only && memcmp(fps[i].bytes, only->bytes, 64) != 0) continue;
        uint64_t size = R_FIXED + pb[i];
        if (e->n > 0 && used + size > budget) {
            e->more = true;
            e->next = size;
            break;
        }
        e->idx[e->n++] = i;
        used += size;
    }
}

static void compare_page(kad_store_t *s, const nodus_key_t *key,
                         const nodus_key_t *after, const nodus_key_t *only,
                         uint64_t budget, uint64_t now) {
    exp_page_t e;
    model_page(after, only, budget, now, &e);
    kad_store_page_t pg;
    int rc = kad_store_get_page(s, key, only, after, budget, now, &pg);
    if (e.n == 0) {
        CHECK(rc == KAD_HOLDER_NOTHING && pg.n == 0 && pg.recs == NULL &&
              !pg.more);
    } else {
        CHECK(rc == KAD_HOLDER_RECORDS && pg.n == (size_t)e.n);
        for (int i = 0; i < e.n && (size_t)i < pg.n; i++) {
            int x = e.idx[i];
            CHECK(memcmp(pg.recs[i].rec.writer.bytes, fps[x].bytes, 64) == 0);
            CHECK(pg.recs[i].rec.body_len == pb[x]);
            CHECK(pg.recs[i].rec.kind == KAD_KIND_OPEN);
            CHECK(kad_record_cmp(&pg.recs[i].rec, &pe[x].r) == 0);
        }
        CHECK(pg.more == e.more && pg.next_size == e.next);
        if (pg.more)                              /* a page with "more" is full */
            CHECK(e.next > 0 && pg.n > 0);
    }
    kad_store_page_free(&pg);
}

static int cmp_idx_by_fp(const void *a, const void *b) {
    return memcmp(fps[*(const int *)a].bytes, fps[*(const int *)b].bytes, 64);
}

static void test_pages(void) {
    kad_store_limits_t lim = lim_big();
    kad_store_t *s = fresh(&lim);
    for (int i = 0; i < NP; i++) {
        mk(&pe[i], i, KAD_KIND_OPEN, 7, 1, pend[i], pb[i], (uint8_t)(i + 1));
        porder[i] = i;
    }
    qsort(porder, NP, sizeof(int), cmp_idx_by_fp);
    for (int i = 0; i < NP; i++)
        CHECK(put1(s, &pe[i], NOW) == KAD_PUTRES_STORED);
    const nodus_key_t *key = &pe[0].r.key;
    for (int i = 1; i < NP; i++)                         /* one key, many writers */
        CHECK(memcmp(pe[i].r.key.bytes, key->bytes, 64) == 0);

    nodus_key_t zero, ones, unknown;
    memset(zero.bytes, 0, 64);
    memset(ones.bytes, 0xff, 64);
    memset(unknown.bytes, 0x5a, 64);
    const nodus_key_t *afters[NP + 3];
    const nodus_key_t *onlys[NP + 2];
    int na = 0, no = 0;
    afters[na++] = NULL;
    onlys[no++] = NULL;
    for (int i = 0; i < NP; i++) {
        afters[na++] = &fps[i];
        onlys[no++] = &fps[i];
    }
    afters[na++] = &zero;
    afters[na++] = &ones;
    onlys[no++] = &unknown;
    const uint64_t nows[] = { NOW, NOW + 49, NOW + 50, NOW + 500, NOW + 999,
                              NOW + 1000 };
    const uint64_t budgets[] = { 1, 7000, 7533, 11433, 12433, 15433, 22866,
                                 30000, 40000, 2097152 };
    for (size_t t = 0; t < sizeof(nows) / sizeof(nows[0]); t++)
        for (size_t b = 0; b < sizeof(budgets) / sizeof(budgets[0]); b++)
            for (int a = 0; a < na; a++)
                for (int o = 0; o < no; o++)
                    compare_page(s, key, afters[a], onlys[o], budgets[b],
                                 nows[t]);

    /* paging with real cursors: the union once, in writer order, every page
     * with "more" full, every cursor moves forward */
    const uint64_t pbud[] = { 1, 12000, 20000, 2097152 };
    for (size_t b = 0; b < sizeof(pbud) / sizeof(pbud[0]); b++) {
        for (int step = 0; step < 2; step++) {
            uint64_t now = step ? NOW + 60 : NOW;       /* entry 3 has ended */
            nodus_key_t cursor;
            bool have_cursor = false;
            int seen[NP + 1], nseen = 0;
            bool more = true;
            int guard = 0;
            while (more && guard++ < 20) {
                kad_store_page_t pg;
                int rc = kad_store_get_page(s, key, NULL,
                                            have_cursor ? &cursor : NULL,
                                            pbud[b], now, &pg);
                if (rc != KAD_HOLDER_RECORDS) {
                    CHECK(!have_cursor || rc == KAD_HOLDER_NOTHING);
                    kad_store_page_free(&pg);
                    break;
                }
                uint64_t bytes = 0;
                for (size_t i = 0; i < pg.n; i++) {
                    bytes += R_FIXED + pg.recs[i].rec.body_len;
                    if (have_cursor)
                        CHECK(memcmp(pg.recs[i].rec.writer.bytes, cursor.bytes,
                                     64) > 0);
                    if (nseen < NP) {
                        for (int x = 0; x < NP; x++)
                            if (memcmp(fps[x].bytes,
                                       pg.recs[i].rec.writer.bytes, 64) == 0)
                                seen[nseen++] = x;
                    }
                }
                CHECK(pg.n == 1 || bytes <= pbud[b]);
                if (pg.more)
                    CHECK(bytes + pg.next_size > pbud[b]);
                cursor = pg.recs[pg.n - 1].rec.writer;
                have_cursor = true;
                more = pg.more;
                kad_store_page_free(&pg);
            }
            exp_page_t all;
            model_page(NULL, NULL, ~0ull, now, &all);
            CHECK(nseen == all.n);
            for (int i = 0; i < nseen && i < all.n; i++)
                CHECK(seen[i] == all.idx[i]);
            CHECK(!more);
        }
    }

    /* not a page of an OWNED key, an unknown key, bad arguments */
    kad_store_page_t pg;
    CHECK(kad_store_get_page(s, &unknown, NULL, NULL, 1000, NOW, &pg) ==
          KAD_HOLDER_NOTHING);
    CHECK(kad_store_get_page(s, key, NULL, NULL, 0, NOW, &pg) ==
          KAD_HOLDER_UNREADABLE && pg.recs == NULL);
    CHECK(kad_store_get_page(s, NULL, NULL, NULL, 10, NOW, &pg) ==
          KAD_HOLDER_UNREADABLE);
    CHECK(kad_store_get_page(s, key, NULL, NULL, 10, NOW, NULL) ==
          KAD_HOLDER_UNREADABLE);
    kad_store_page_free(NULL);

    for (int i = 0; i < NP; i++)
        tfree(&pe[i]);
    kad_store_close(s);

    trec_t ow;
    s = fresh(&lim);
    mk(&ow, 0, KAD_KIND_OWNED, 7, 1, NOW + 100, 5, 'w');
    CHECK(put1(s, &ow, NOW) == KAD_PUTRES_STORED);
    CHECK(kad_store_get_page(s, &ow.r.key, NULL, NULL, 100000, NOW, &pg) ==
          KAD_HOLDER_NOTHING);                         /* OWNED is not a page */
    tfree(&ow);
    kad_store_close(s);
}

/* ── 6. the two times ────────────────────────────────────────────────── */

static void test_times(void) {
    kad_store_limits_t lim = lim_big();
    kad_store_t *s = fresh(&lim);
    trec_t a, b;
    mk(&a, 0, KAD_KIND_OWNED, 1, 1, 0, 10, 'a');       /* no end: a named writer */
    mk(&b, 0, KAD_KIND_OWNED, 1, 2, 0, 10, 'b');
    nodus_key_t da = digest_of(&a), db = digest_of(&b);
    uint32_t off = exp_off(&a.r.key);
    kad_store_times_t tm;
    CHECK(put_has(s, &a, NOW) == KAD_PUTRES_STORED);
    CHECK(kad_store_times(s, 1, &a.r.key, &a.r.writer, NOW, &tm) == 1);
    CHECK(tm.published == NOW && tm.maintained == NOW && tm.offset == off);
    CHECK(tm.republish_at == NOW + 3600 + off);
    CHECK(tm.maintain_at == NOW + 86400 + off);

    /* a duplicate moves the republish time only */
    CHECK(put_has(s, &a, NOW + 100) == KAD_PUTRES_HELD);
    CHECK(kad_store_times(s, 1, &a.r.key, &a.r.writer, NOW + 100, &tm) == 1);
    CHECK(tm.published == NOW + 100 && tm.maintained == NOW);

    /* a mark for another version does nothing; for this one moves published */
    CHECK(kad_store_mark_published(s, 1, &a.r.key, &a.r.writer, &db,
                                   NOW + 150) == 0);
    CHECK(kad_store_times(s, 1, &a.r.key, &a.r.writer, NOW + 150, &tm) == 1 &&
          tm.published == NOW + 100);
    CHECK(kad_store_mark_published(s, 1, &a.r.key, &a.r.writer, &da,
                                   NOW + 200) == 1);
    CHECK(kad_store_times(s, 1, &a.r.key, &a.r.writer, NOW + 200, &tm) == 1);
    CHECK(tm.published == NOW + 200 && tm.maintained == NOW);

    /* offers read only */
    CHECK(kad_store_offer_answer(s, 1, &a.r.key, &a.r.writer, 1, 0, &da,
                                 NOW + 250) == KAD_OFFER_HAVE);
    CHECK(kad_store_times(s, 1, &a.r.key, &a.r.writer, NOW + 250, &tm) == 1 &&
          tm.published == NOW + 200 && tm.maintained == NOW);

    /* a replacement: published moves, maintenance does not */
    CHECK(put_has(s, &b, NOW + 300) == KAD_PUTRES_STORED);
    CHECK(kad_store_times(s, 1, &a.r.key, &a.r.writer, NOW + 300, &tm) == 1);
    CHECK(tm.published == NOW + 300 && tm.maintained == NOW);

    /* the old version no longer counts; the node's own finished run does */
    CHECK(kad_store_own_maintenance_finished(s, 1, &a.r.key, &a.r.writer, &da,
                                             NOW + 400) == 0);
    CHECK(kad_store_own_maintenance_finished(s, 1, &a.r.key, &a.r.writer, &db,
                                             NOW + 400) == 1);
    CHECK(kad_store_times(s, 1, &a.r.key, &a.r.writer, NOW + 400, &tm) == 1);
    CHECK(tm.published == NOW + 300 && tm.maintained == NOW + 400);
    CHECK(tm.maintain_at == NOW + 400 + 86400 + off);
    /* a duplicate after that leaves it */
    CHECK(put_has(s, &b, NOW + 500) == KAD_PUTRES_HELD);
    CHECK(kad_store_times(s, 1, &a.r.key, &a.r.writer, NOW + 500, &tm) == 1);
    CHECK(tm.published == NOW + 500 && tm.maintained == NOW + 400);

    /* nothing held, wrong arguments */
    nodus_key_t none = a.r.key;
    none.bytes[0] ^= 1;
    CHECK(kad_store_times(s, 1, &none, &a.r.writer, NOW, &tm) == 0);
    CHECK(kad_store_mark_published(s, 1, &none, &a.r.writer, &da, NOW) == 0);
    CHECK(kad_store_times(s, 7, &a.r.key, &a.r.writer, NOW, &tm) == -1);
    CHECK(kad_store_mark_published(s, 1, &a.r.key, &a.r.writer, &db,
                                   (uint64_t)INT64_MAX + 1) == -1);
    CHECK(kad_store_own_maintenance_finished(s, 1, &a.r.key, &a.r.writer, NULL,
                                             NOW) == -1);
    tfree(&a);
    tfree(&b);

    /* an ended record has no times, cannot be marked */
    trec_t e;
    mk(&e, 1, KAD_KIND_OWNED, 2, 1, NOW + 60, 10, 'e');
    nodus_key_t de = digest_of(&e);
    CHECK(put1(s, &e, NOW) == KAD_PUTRES_STORED);
    CHECK(kad_store_times(s, 1, &e.r.key, &e.r.writer, NOW + 59, &tm) == 1);
    CHECK(kad_store_times(s, 1, &e.r.key, &e.r.writer, NOW + 60, &tm) == 0);
    CHECK(kad_store_mark_published(s, 1, &e.r.key, &e.r.writer, &de,
                                   NOW + 60) == 0);
    CHECK(kad_store_own_maintenance_finished(s, 1, &e.r.key, &e.r.writer, &de,
                                             NOW + 60) == 0);
    CHECK(kad_store_mark_published(s, 1, &e.r.key, &e.r.writer, &de,
                                   NOW + 59) == 1);
    tfree(&e);
    kad_store_close(s);
}

/* ── 7. iteration ────────────────────────────────────────────────────── */

typedef struct {
    uint8_t     kind;
    nodus_key_t key, writer;
    uint64_t    seq, end;
    nodus_key_t digest;
    uint64_t    size;
    uint64_t    due;            /* 0 but in the due lists */
} mentry_t;

static mentry_t mentry_of(const trec_t *t) {
    mentry_t m;
    memset(&m, 0, sizeof(m));
    m.kind = t->r.kind;
    m.key = t->r.key;
    m.writer = t->r.writer;
    m.seq = t->r.seq;
    m.end = t->r.end;
    m.digest = digest_of(t);
    m.size = R_FIXED + t->blen;
    return m;
}

static int pos_cmp(uint8_t ka, const nodus_key_t *ya, const nodus_key_t *wa,
                   uint8_t kb, const nodus_key_t *yb, const nodus_key_t *wb) {
    if (ka != kb) return ka < kb ? -1 : 1;
    int c = memcmp(ya->bytes, yb->bytes, 64);
    if (c != 0) return c;
    return memcmp(wa->bytes, wb->bytes, 64);
}

static int mentry_cmp(const void *a, const void *b) {
    const mentry_t *x = a, *y = b;
    if (x->due != y->due) return x->due < y->due ? -1 : 1;
    return pos_cmp(x->kind, &x->key, &x->writer, y->kind, &y->key, &y->writer);
}

static bool entry_is(const kad_store_entry_t *e, const mentry_t *m) {
    return e->kind == m->kind && memcmp(e->key.bytes, m->key.bytes, 64) == 0 &&
           memcmp(e->writer.bytes, m->writer.bytes, 64) == 0 &&
           e->seq == m->seq && e->end == m->end &&
           memcmp(e->digest.bytes, m->digest.bytes, 64) == 0 &&
           e->size == m->size && e->due == m->due;
}

#define MMAX 32
static mentry_t model[MMAX];
static int      mn;

static void model_sort(void) {
    qsort(model, (size_t)mn, sizeof(model[0]), mentry_cmp);
}

/* One step against the model: the first `max` entries after the cursor. */
static bool iter_step(kad_store_t *s, uint64_t now, kad_iter_t which,
                      const mentry_t *list, int ln,
                      kad_store_pos_t *cursor, bool *have_cursor, size_t max,
                      int *total_seen) {
    kad_store_entry_t out[8];
    size_t n = 99;
    bool more = false;
    int rc = kad_store_iter(s, which, now, *have_cursor ? cursor : NULL, out,
                            max, &n, &more);
    CHECK(rc == 0);
    int first = 0;
    if (*have_cursor) {
        mentry_t at;
        memset(&at, 0, sizeof(at));
        at.due = cursor->due;
        at.kind = cursor->kind;
        at.key = cursor->key;
        at.writer = cursor->writer;
        while (first < ln && mentry_cmp(&list[first], &at) <= 0)
            first++;
    }
    int want = ln - first;
    if ((size_t)want > max) want = (int)max;
    CHECK(n == (size_t)want);
    for (int i = 0; i < want && (size_t)i < n; i++)
        CHECK(entry_is(&out[i], &list[first + i]));
    CHECK(more == (ln - first > want));
    if (n > 0) {
        cursor->due = out[n - 1].due;
        cursor->kind = out[n - 1].kind;
        cursor->key = out[n - 1].key;
        cursor->writer = out[n - 1].writer;
        *have_cursor = true;
    }
    *total_seen += (int)n;
    return more;
}

static void test_iter_changes(void) {
    kad_store_limits_t lim = lim_big();
    kad_store_t *s = fresh(&lim);
    trec_t t[12];
    int pid[12];
    uint8_t pkind[12], plab[12];
    mn = 0;
    int k = 0;
    for (int id = 0; id < 4; id++)
        for (int lab = 1; lab <= 2; lab++, k++) {
            pid[k] = id; pkind[k] = KAD_KIND_OWNED; plab[k] = (uint8_t)lab;
            mk(&t[k], id, KAD_KIND_OWNED, (uint8_t)lab, 1, NOW + 5000,
               (size_t)(20 + k), (uint8_t)k);
        }
    for (int id = 0; id < 4; id++, k++) {
        pid[k] = id; pkind[k] = KAD_KIND_OPEN; plab[k] = 9;
        mk(&t[k], id, KAD_KIND_OPEN, 9, 1, NOW + 5000, (size_t)(20 + k),
           (uint8_t)k);
    }
    for (int i = 0; i < 12; i++) {
        CHECK(put1(s, &t[i], NOW) == KAD_PUTRES_STORED);
        model[mn++] = mentry_of(&t[i]);
    }
    model_sort();

    /* in steps of 5, nothing changing: the whole list */
    {
        kad_store_pos_t cur = { 0 };
        bool have = false;
        int seen = 0;
        while (iter_step(s, NOW, KAD_ITER_ALL, model, mn, &cur, &have, 5, &seen))
            ;
        CHECK(seen == 12);
    }

    /* in steps of 3 while records change */
    kad_store_pos_t cur = { 0 };
    bool have = false;
    int seen = 0;
    bool more = iter_step(s, NOW, KAD_ITER_ALL, model, mn, &cur, &have, 3, &seen);
    CHECK(more && seen == 3);

    /* ahead of the cursor: remove one, replace one; add one ahead and one
     * behind; remove the entry at the cursor itself */
    int ia = -1, ib = -1;
    for (int i = 0; i < mn && ib < 0; i++)
        if (pos_cmp(model[i].kind, &model[i].key, &model[i].writer, cur.kind,
                    &cur.key, &cur.writer) > 0) {
            if (ia < 0) ia = i; else ib = i;
        }
    CHECK(ia >= 0 && ib >= 0);
    if (ia >= 0 && ib >= 0) {
        CHECK(kad_store_remove_if(s, model[ia].kind, &model[ia].key,
                                  &model[ia].writer, &model[ia].digest) == 1);
        /* the replacement: find the record of model[ib] */
        int tk = -1;
        for (int i = 0; i < 12; i++)
            if (t[i].r.kind == model[ib].kind &&
                memcmp(t[i].r.key.bytes, model[ib].key.bytes, 64) == 0 &&
                memcmp(t[i].r.writer.bytes, model[ib].writer.bytes, 64) == 0)
                tk = i;
        CHECK(tk >= 0);
        if (tk >= 0) {
            trec_t r;
            mk(&r, pid[tk], pkind[tk], plab[tk], 2, NOW + 6000, 77, 'r');
            CHECK(put1(s, &r, NOW) == KAD_PUTRES_STORED);
            model[ib] = mentry_of(&r);
            tfree(&r);
        }
        /* drop the removed one from the model (swap with the last, resort) */
        model[ia] = model[--mn];
        model_sort();

        /* a new record ahead and one behind the cursor: labels are searched
         * so that their (kind, key, writer) falls on the wanted side */
        for (int side = 0; side < 2; side++) {
            trec_t add;
            bool found = false;
            for (int lab = 20; lab < 250 && !found; lab++) {
                nodus_key_t key;
                uint8_t label[KAD_LABEL_BYTES];
                memset(label, lab, sizeof(label));
                CHECK(kad_key_derive(KAD_KIND_OWNED, &fps[4], label, &key) == 0);
                int c = pos_cmp(KAD_KIND_OWNED, &key, &fps[4], cur.kind,
                                &cur.key, &cur.writer);
                if ((side == 0 && c > 0) || (side == 1 && c < 0)) {
                    mk(&add, 4, KAD_KIND_OWNED, (uint8_t)lab, 1, NOW + 5000, 33,
                       'n');
                    found = true;
                }
            }
            CHECK(found);
            if (found) {
                CHECK(put1(s, &add, NOW) == KAD_PUTRES_STORED);
                model[mn++] = mentry_of(&add);
                tfree(&add);
            }
        }
        model_sort();
    }

    /* the entry at the cursor goes after the next step too: do the next step,
     * then remove what it returned last, then go on */
    more = iter_step(s, NOW, KAD_ITER_ALL, model, mn, &cur, &have, 3, &seen);
    int guard = 0;
    bool removed_cursor = false;
    while (more && guard++ < 10) {
        if (!removed_cursor) {
            int at = -1;
            for (int i = 0; i < mn; i++)
                if (pos_cmp(model[i].kind, &model[i].key, &model[i].writer,
                            cur.kind, &cur.key, &cur.writer) == 0)
                    at = i;
            CHECK(at >= 0);
            if (at >= 0) {
                CHECK(kad_store_remove_if(s, model[at].kind, &model[at].key,
                                          &model[at].writer,
                                          &model[at].digest) == 1);
                model[at] = model[--mn];     /* the cursor itself stays */
                model_sort();
            }
            removed_cursor = true;
        }
        more = iter_step(s, NOW, KAD_ITER_ALL, model, mn, &cur, &have, 3, &seen);
    }
    CHECK(!more);

    /* 12 at first, one removed ahead, two added, the one at the cursor
     * removed: 12 again, and a fresh walk returns exactly the model */
    CHECK(mn == 12);
    kad_store_pos_t c2 = { 0 };
    bool h2 = false;
    int s2 = 0;
    int g2 = 0;
    bool m2;
    do {
        m2 = iter_step(s, NOW, KAD_ITER_ALL, model, mn, &c2, &h2, 8, &s2);
    } while (m2 && g2++ < 10);
    CHECK(s2 == mn && !m2);
    for (int i = 0; i < 12; i++)
        tfree(&t[i]);
    kad_store_close(s);
}

static void test_iter_due(void) {
    kad_store_limits_t lim = lim_big();
    kad_store_t *s = fresh(&lim);
    trec_t t[4], e;
    uint32_t off[4];
    uint64_t pub[4], mnt[4];
    mn = 0;
    for (int i = 0; i < 4; i++) {
        mk(&t[i], i, KAD_KIND_OWNED, 1, 1, 0, 10, 'a');
        CHECK(put_has(s, &t[i], NOW) == KAD_PUTRES_STORED);
        off[i] = exp_off(&t[i].r.key);
        pub[i] = mnt[i] = NOW;
    }
    mk(&e, 5, KAD_KIND_OWNED, 1, 1, NOW + 100, 10, 'e');
    CHECK(put1(s, &e, NOW) == KAD_PUTRES_STORED);

    /* due lists computed from the plan's formula */
    uint32_t maxoff = 0, minoff = 600;
    for (int i = 0; i < 4; i++) {
        if (off[i] > maxoff) maxoff = off[i];
        if (off[i] < minoff) minoff = off[i];
    }
    const uint64_t probes[] = { NOW + 3599, NOW + 3600 + minoff,
                                NOW + 3600 + maxoff,
                                NOW + 3600 + maxoff + 1, NOW + 86400 - 1,
                                NOW + 86400 + minoff,
                                NOW + 86400 + maxoff };
    for (int which = 1; which <= 2; which++)
        for (size_t p = 0; p < sizeof(probes) / sizeof(probes[0]); p++) {
            uint64_t now = probes[p];
            mn = 0;
            for (int i = 0; i < 4; i++) {
                uint64_t due = which == 1 ? pub[i] + 3600 + off[i]
                                          : mnt[i] + 86400 + off[i];
                if (due <= now) {
                    model[mn] = mentry_of(&t[i]);
                    model[mn++].due = due;
                }
            }
            model_sort();
            kad_store_pos_t cur = { 0 };
            bool have = false;
            int seen = 0;
            bool more;
            int guard = 0;
            do {
                more = iter_step(s, now, which == 1 ? KAD_ITER_REPUBLISH
                                                    : KAD_ITER_MAINTAIN,
                                 model, mn, &cur, &have, 2, &seen);
            } while (more && guard++ < 10);
            CHECK(seen == mn);
        }

    /* the republish time moves with a mark, the maintenance time with nothing
     * but the own finished run; each list follows its own time */
    nodus_key_t d0 = digest_of(&t[0]);
    CHECK(kad_store_mark_published(s, 1, &t[0].r.key, &t[0].r.writer, &d0,
                                   NOW + 86000) == 1);
    pub[0] = NOW + 86000;
    uint64_t now = NOW + 86400 + maxoff;
    for (int which = 1; which <= 2; which++) {
        mn = 0;
        for (int i = 0; i < 4; i++) {
            uint64_t due = which == 1 ? pub[i] + 3600 + off[i]
                                      : mnt[i] + 86400 + off[i];
            if (due <= now) {
                model[mn] = mentry_of(&t[i]);
                model[mn++].due = due;
            }
        }
        model_sort();
        /* the mark moved the republish time of record 0 out of its list; its
         * maintenance time did not move */
        CHECK(mn == (which == 1 ? 3 : 4));
        kad_store_pos_t cur = { 0 };
        bool have = false;
        int seen = 0;
        int guard = 0;
        bool more;
        do {
            more = iter_step(s, now, which == 1 ? KAD_ITER_REPUBLISH
                                                : KAD_ITER_MAINTAIN,
                             model, mn, &cur, &have, 8, &seen);
        } while (more && guard++ < 10);
        CHECK(seen == mn);
    }
    nodus_key_t d1 = digest_of(&t[1]);
    CHECK(kad_store_own_maintenance_finished(s, 1, &t[1].r.key, &t[1].r.writer,
                                             &d1, NOW + 86000) == 1);
    mnt[1] = NOW + 86000;
    mn = 0;
    for (int i = 0; i < 4; i++)
        if (mnt[i] + 86400 + off[i] <= now) {
            model[mn] = mentry_of(&t[i]);
            model[mn++].due = mnt[i] + 86400 + off[i];
        }
    model_sort();
    {
        kad_store_pos_t cur = { 0 };
        bool have = false;
        int seen = 0;
        int guard = 0;
        bool more;
        do {
            more = iter_step(s, now, KAD_ITER_MAINTAIN, model, mn, &cur, &have,
                             8, &seen);
        } while (more && guard++ < 10);
        CHECK(seen == mn && mn == 3);
    }

    /* the ended record is in no list: five rows, four live from NOW + 100;
     * record 1's own finished run took it out of the maintenance list */
    {
        kad_store_entry_t out[8];
        size_t n = 0;
        bool more = true;
        CHECK(kad_store_iter(s, KAD_ITER_ALL, NOW + 99, NULL, out, 8, &n,
                             &more) == 0 && n == 5 && !more);
        CHECK(kad_store_iter(s, KAD_ITER_ALL, NOW + 100, NULL, out, 8, &n,
                             &more) == 0 && n == 4 && !more);
        CHECK(kad_store_iter(s, KAD_ITER_REPUBLISH, NOW + 100000, NULL, out, 8,
                             &n, &more) == 0 && n == 4);
        CHECK(kad_store_iter(s, KAD_ITER_MAINTAIN, NOW + 100000, NULL, out, 8,
                             &n, &more) == 0 && n == 3);
        CHECK(kad_store_iter(s, KAD_ITER_ALL, NOW, NULL, out, 0, &n, &more) ==
              -1);
        CHECK(kad_store_iter(s, (kad_iter_t)9, NOW, NULL, out, 1, &n, &more) ==
              -1);
        kad_store_pos_t bad = { 0, 9, { { 0 } }, { { 0 } } };
        CHECK(kad_store_iter(s, KAD_ITER_ALL, NOW, &bad, out, 1, &n, &more) ==
              -1);
    }
    for (int i = 0; i < 4; i++)
        tfree(&t[i]);
    tfree(&e);
    kad_store_close(s);

    /* six rows of one OPEN key have one offset and so fall due in the same
     * second: a step may end inside that second. The last one is marked
     * later than the others and comes last whatever its writer is. */
    s = fresh(&lim);
    trec_t o[6];
    mn = 0;
    for (int i = 0; i < 6; i++) {
        mk(&o[i], i, KAD_KIND_OPEN, 3, 1, NOW + 9000, 10, 'o');
        CHECK(put1(s, &o[i], NOW) == KAD_PUTRES_STORED);
        model[mn] = mentry_of(&o[i]);
        model[mn++].due = NOW + 3600 + exp_off(&o[i].r.key);
    }
    model_sort();
    mentry_t late = model[0];               /* the first of the second */
    CHECK(kad_store_mark_published(s, late.kind, &late.key, &late.writer,
                                   &late.digest, NOW + 1) == 1);
    model[0].due++;
    model_sort();
    CHECK(memcmp(model[5].writer.bytes, late.writer.bytes, 64) == 0);
    for (size_t step = 1; step <= 6; step++) {
        kad_store_pos_t cur = { 0 };
        bool have = false;
        int seen = 0, guard = 0;
        while (iter_step(s, NOW + 5000, KAD_ITER_REPUBLISH, model, mn, &cur,
                         &have, step, &seen) && guard++ < 10)
            ;
        CHECK(seen == 6);
    }
    for (int i = 0; i < 6; i++)
        tfree(&o[i]);
    kad_store_close(s);
}

/* ── 8. offers ───────────────────────────────────────────────────────── */

static void test_offers(void) {
    kad_store_limits_t lim = lim_big();
    kad_store_t *s = fresh(&lim);
    trec_t t[3];
    mentry_t m[3];
    for (int i = 0; i < 3; i++) {
        mk(&t[i], i, KAD_KIND_OPEN, 4, 5, NOW + 100 * (uint64_t)(i + 1),
           (size_t)(10 * (i + 1)), (uint8_t)i);
        CHECK(put1(s, &t[i], NOW) == KAD_PUTRES_STORED);
        m[i] = mentry_of(&t[i]);
    }
    int ord[3] = { 0, 1, 2 };
    qsort(ord, 3, sizeof(int), cmp_idx_by_fp);
    const nodus_key_t *key = &t[0].r.key;

    kad_store_entry_t out[3];
    size_t n = 0;
    bool more = true;
    CHECK(kad_store_key_entries(s, KAD_KIND_OPEN, key, NULL, NOW, out, 3, &n,
                                &more) == 0 && n == 3 && !more);
    for (int i = 0; i < 3 && (size_t)i < n; i++)
        CHECK(entry_is(&out[i], &m[ord[i]]));
    CHECK(kad_store_key_entries(s, KAD_KIND_OPEN, key, NULL, NOW, out, 2, &n,
                                &more) == 0 && n == 2 && more);
    nodus_key_t after = out[1].writer;           /* a copy: out is rewritten */
    CHECK(kad_store_key_entries(s, KAD_KIND_OPEN, key, &after, NOW, out,
                                2, &n, &more) == 0 && n == 1 && !more &&
          entry_is(&out[0], &m[ord[2]]));
    /* an ended entry is not offered */
    CHECK(kad_store_key_entries(s, KAD_KIND_OPEN, key, NULL, NOW + 100, out, 3,
                                &n, &more) == 0 && n == 2 && !more);
    CHECK(kad_store_key_entries(s, KAD_KIND_OWNED, key, NULL, NOW, out, 3, &n,
                                &more) == 0 && n == 0);
    CHECK(kad_store_key_entries(s, KAD_KIND_OPEN, key, NULL, NOW, out, 0, &n,
                                &more) == -1);

    /* answers */
    nodus_key_t d0 = m[0].digest;
    nodus_key_t other = d0;
    other.bytes[3] ^= 1;
    const nodus_key_t *w = &t[0].r.writer;
    CHECK(kad_store_offer_answer(s, KAD_KIND_OPEN, key, w, 5, t[0].r.end, &d0,
                                 NOW) == KAD_OFFER_HAVE);
    CHECK(kad_store_offer_answer(s, KAD_KIND_OPEN, key, w, 4, t[0].r.end,
                                 &other, NOW) == KAD_OFFER_NEWER);   /* lower */
    CHECK(kad_store_offer_answer(s, KAD_KIND_OPEN, key, w, 5, t[0].r.end + 1,
                                 &other, NOW) == KAD_OFFER_WANT);    /* later end */
    CHECK(kad_store_offer_answer(s, KAD_KIND_OPEN, key, w, 5, t[0].r.end - 1,
                                 &other, NOW) == KAD_OFFER_NEWER);   /* earlier */
    CHECK(kad_store_offer_answer(s, KAD_KIND_OPEN, key, w, 5, t[0].r.end,
                                 &other, NOW) == KAD_OFFER_WANT);    /* digest */
    CHECK(kad_store_offer_answer(s, KAD_KIND_OPEN, key, w, 6, t[0].r.end,
                                 &other, NOW) == KAD_OFFER_WANT);    /* higher */
    CHECK(kad_store_offer_answer(s, KAD_KIND_OPEN, key, w, 5, 0, &other, NOW) ==
          KAD_OFFER_WANT);                                  /* no end: later */
    nodus_key_t nothing = *key;
    nothing.bytes[1] ^= 1;
    CHECK(kad_store_offer_answer(s, KAD_KIND_OPEN, &nothing, w, 5, 5, &d0,
                                 NOW) == KAD_OFFER_WANT);
    CHECK(kad_store_offer_answer(s, KAD_KIND_OWNED, key, w, 5, 5, &d0, NOW) ==
          KAD_OFFER_WANT);
    /* the held version ended: want it again (nothing held) */
    CHECK(kad_store_offer_answer(s, KAD_KIND_OPEN, key, w, 5, t[0].r.end, &d0,
                                 NOW + 100) == KAD_OFFER_WANT);
    CHECK(kad_store_offer_answer(s, 7, key, w, 5, 5, &d0, NOW) ==
          KAD_OFFER_UNREADABLE);
    for (int i = 0; i < 3; i++)
        tfree(&t[i]);
    kad_store_close(s);
}

/* ── 9. hand-off removal ─────────────────────────────────────────────── */

static void test_remove_if(void) {
    kad_store_limits_t lim = lim_big();
    kad_store_t *s = fresh(&lim);
    trec_t a, b;
    mk(&a, 0, KAD_KIND_OWNED, 1, 1, NOW + 100, 11, 'a');
    mk(&b, 0, KAD_KIND_OWNED, 1, 2, NOW + 100, 22, 'b');
    nodus_key_t da = digest_of(&a), db = digest_of(&b);
    CHECK(put1(s, &a, NOW) == KAD_PUTRES_STORED);
    CHECK(put1(s, &b, NOW) == KAD_PUTRES_STORED);       /* replaced meanwhile */
    CHECK(kad_store_remove_if(s, 1, &a.r.key, &a.r.writer, &da) == 0);
    CHECK(held_is(s, &b, NOW) && stats_are(s, 1, chg(22)));
    CHECK(kad_store_remove_if(s, 1, &a.r.key, &a.r.writer, &db) == 1);
    CHECK(nothing_held(s, &a.r.key, NOW));
    CHECK(stats_are(s, 0, 0) && owner_is(s, 0, 0, 0));
    CHECK(kad_store_remove_if(s, 1, &a.r.key, &a.r.writer, &db) == 0);
    CHECK(kad_store_remove_if(s, 7, &a.r.key, &a.r.writer, &db) == -1);
    CHECK(kad_store_remove_if(s, 1, &a.r.key, &a.r.writer, NULL) == -1);

    /* the same record stored again can be removed again */
    CHECK(put1(s, &a, NOW) == KAD_PUTRES_STORED);
    CHECK(kad_store_remove_if(s, 1, &a.r.key, &a.r.writer, &da) == 1);
    CHECK(stats_are(s, 0, 0));
    /* another writer's row of an OPEN key is untouched */
    trec_t o0, o1;
    mk(&o0, 0, KAD_KIND_OPEN, 3, 1, NOW + 100, 5, 'x');
    mk(&o1, 1, KAD_KIND_OPEN, 3, 1, NOW + 100, 5, 'y');
    nodus_key_t d0 = digest_of(&o0);
    CHECK(put1(s, &o0, NOW) == KAD_PUTRES_STORED);
    CHECK(put1(s, &o1, NOW) == KAD_PUTRES_STORED);
    CHECK(kad_store_remove_if(s, 2, &o1.r.key, &o0.r.writer, &d0) == 1);
    CHECK(stats_are(s, 1, chg(5)) && owner_is(s, 1, 1, chg(5)) &&
          owner_is(s, 0, 0, 0));
    tfree(&a);
    tfree(&b);
    tfree(&o0);
    tfree(&o1);
    kad_store_close(s);
}

/* ── 10. sweep ───────────────────────────────────────────────────────── */

static void test_sweep(void) {
    kad_store_limits_t lim = lim_big();
    kad_store_t *s = fresh(&lim);
    trec_t t[5];
    const uint64_t ends[5] = { NOW + 10, NOW + 10, NOW + 20, NOW + 30, 0 };
    for (int i = 0; i < 5; i++) {
        mk(&t[i], i, KAD_KIND_OWNED, 1, 1, ends[i], 10, 'a');
        CHECK(put_has(s, &t[i], NOW) == KAD_PUTRES_STORED);
    }
    size_t removed = 77;
    bool more = true;
    CHECK(kad_store_sweep(s, NOW + 9, 10, &removed, &more) == 0 &&
          removed == 0 && !more);
    CHECK(stats_are(s, 5, 5 * chg(10)));
    CHECK(kad_store_sweep(s, NOW + 10, 1, &removed, &more) == 0 && removed == 1 &&
          more);
    CHECK(stats_are(s, 4, 4 * chg(10)));
    CHECK(kad_store_sweep(s, NOW + 10, 1, &removed, &more) == 0 && removed == 1 &&
          !more);
    CHECK(stats_are(s, 3, 3 * chg(10)));
    CHECK(kad_store_sweep(s, NOW + 10, 1, &removed, &more) == 0 && removed == 0 &&
          !more);
    /* earliest first: at NOW+30 with a step of one, the NOW+20 row goes first */
    CHECK(kad_store_sweep(s, NOW + 30, 1, &removed, &more) == 0 && removed == 1 &&
          more);
    CHECK(held_is(s, &t[3], NOW + 29) && nothing_held(s, &t[2].r.key, NOW));
    CHECK(kad_store_sweep(s, NOW + 30, 5, &removed, &more) == 0 && removed == 1 &&
          !more);
    CHECK(stats_are(s, 1, chg(10)));                    /* the "no end" row */
    CHECK(kad_store_sweep(s, NOW + 100 * DAY, 5, &removed, &more) == 0 &&
          removed == 0);
    CHECK(held_is(s, &t[4], NOW + 100 * DAY));
    CHECK(kad_store_sweep(s, NOW, 0, &removed, &more) == -1);
    CHECK(kad_store_sweep(s, NOW, 1, NULL, &more) == -1);
    for (int i = 0; i < 5; i++)
        tfree(&t[i]);
    kad_store_close(s);
}

/* ── 11. the file ────────────────────────────────────────────────────── */

static void test_reopen_and_faults(void) {
    kad_store_limits_t lim = lim_big();
    kad_store_t *s = fresh(&lim);
    trec_t a, o, g;
    mk(&a, 0, KAD_KIND_OWNED, 1, 3, 0, 15, 'a');
    mk(&o, 1, KAD_KIND_OPEN, 2, 4, NOW + 500, 25, 'o');
    CHECK(put_has(s, &a, NOW) == KAD_PUTRES_STORED);
    CHECK(put1(s, &o, NOW + 5) == KAD_PUTRES_STORED);
    nodus_key_t da = digest_of(&a);
    CHECK(kad_store_mark_published(s, 1, &a.r.key, &a.r.writer, &da,
                                   NOW + 77) == 1);
    CHECK(kad_store_own_maintenance_finished(s, 1, &a.r.key, &a.r.writer, &da,
                                             NOW + 88) == 1);
    kad_store_close(s);

    /* reopened: records, times and accounting are there */
    s = kad_store_open(dbpath, &NODE, &lim);
    CHECK(s != NULL);
    if (!s) {
        tfree(&a);
        tfree(&o);
        return;
    }
    kad_store_times_t tm;
    CHECK(held_is(s, &a, NOW + 100));
    CHECK(kad_store_times(s, 1, &a.r.key, &a.r.writer, NOW + 100, &tm) == 1 &&
          tm.published == NOW + 77 && tm.maintained == NOW + 88 &&
          tm.offset == exp_off(&a.r.key));
    CHECK(kad_store_times(s, 2, &o.r.key, &o.r.writer, NOW + 100, &tm) == 1 &&
          tm.published == NOW + 5 && tm.maintained == NOW + 5);
    CHECK(stats_are(s, 2, chg(15) + chg(25)) && owner_is(s, 0, 1, chg(15)) &&
          owner_is(s, 1, 1, chg(25)));

    /* a table dropped under the open store: every function says "could not" */
    sqlite3 *side = side_open();
    CHECK(sqlite3_exec(side, "DROP TABLE records", NULL, NULL, NULL) ==
          SQLITE_OK);
    kad_put_out_t out;
    kad_store_rec_t rec;
    kad_store_page_t pg;
    kad_store_entry_t ent[2];
    size_t n = 4, removed = 4;
    bool more = true;
    mk(&g, 2, KAD_KIND_OWNED, 5, 1, NOW + 100, 3, 'g');
    CHECK(kad_store_put(s, &g.r, NOW, NULL, NULL, &out) == KAD_PUTRES_FAULT &&
          out.result == KAD_PUTRES_FAULT && out.reason == 0 &&
          out.newer.buf == NULL);
    CHECK(kad_store_get_owned(s, &a.r.key, NOW, &rec) == KAD_HOLDER_UNREADABLE &&
          rec.buf == NULL);
    CHECK(kad_store_get_page(s, &o.r.key, NULL, NULL, 1000, NOW, &pg) ==
          KAD_HOLDER_UNREADABLE && pg.recs == NULL && pg.n == 0);
    CHECK(kad_store_times(s, 1, &a.r.key, &a.r.writer, NOW, &tm) == -1);
    CHECK(kad_store_mark_published(s, 1, &a.r.key, &a.r.writer, &da, NOW) == -1);
    CHECK(kad_store_own_maintenance_finished(s, 1, &a.r.key, &a.r.writer, &da,
                                             NOW) == -1);
    CHECK(kad_store_iter(s, KAD_ITER_ALL, NOW, NULL, ent, 2, &n, &more) == -1 &&
          n == 0 && !more);
    CHECK(kad_store_key_entries(s, 2, &o.r.key, NULL, NOW, ent, 2, &n, &more) ==
          -1);
    CHECK(kad_store_offer_answer(s, 1, &a.r.key, &a.r.writer, 3, 0, &da, NOW) ==
          KAD_OFFER_UNREADABLE);
    CHECK(kad_store_remove_if(s, 1, &a.r.key, &a.r.writer, &da) == -1);
    CHECK(kad_store_sweep(s, NOW, 5, &removed, &more) == -1 && removed == 0);
    sqlite3_close(side);
    kad_store_close(s);
    tfree(&g);

    /* a write lock held by another connection: the put is a fault and changes
     * nothing, reads still answer, and when the lock is gone the put works */
    s = fresh(&lim);
    side = side_open();
    mk(&g, 2, KAD_KIND_OWNED, 5, 1, NOW + 100, 3, 'g');
    CHECK(put_has(s, &a, NOW) == KAD_PUTRES_STORED);
    CHECK(sqlite3_exec(side, "BEGIN IMMEDIATE", NULL, NULL, NULL) == SQLITE_OK);
    CHECK(kad_store_put(s, &g.r, NOW, NULL, NULL, &out) == KAD_PUTRES_FAULT &&
          out.result == KAD_PUTRES_FAULT);
    CHECK(held_is(s, &a, NOW));                         /* readable meanwhile */
    CHECK(nothing_held(s, &g.r.key, NOW));              /* not "stored" */
    CHECK(kad_store_remove_if(s, 1, &a.r.key, &a.r.writer, &da) == -1);
    CHECK(stats_are(s, 1, chg(15)));
    CHECK(sqlite3_exec(side, "ROLLBACK", NULL, NULL, NULL) == SQLITE_OK);
    CHECK(put1(s, &g, NOW) == KAD_PUTRES_STORED);
    CHECK(stats_are(s, 2, chg(15) + chg(3)));
    sqlite3_close(side);
    kad_store_close(s);
    tfree(&g);
    tfree(&a);
    tfree(&o);
}

/* ── 12. a mixed sequence with the counters checked after every step ─── */

#define POOL 33
static trec_t pool[POOL];

static uint32_t lcg_state = 12345;
static uint32_t lcg(void) {
    lcg_state = lcg_state * 1664525u + 1013904223u;
    return lcg_state >> 8;
}

static void test_mixed(void) {
    int k = 0;
    for (int id = 0; id < 3; id++)
        for (int lab = 1; lab <= 3; lab++)
            for (int v = 0; v < 3; v++, k++)
                mk(&pool[k], id, KAD_KIND_OWNED, (uint8_t)lab,
                   (uint64_t)(1 + v), NOW + 500 + 1000 * (uint64_t)v,
                   (size_t)(20 + 90 * v + 7 * lab), (uint8_t)k);
    for (int id = 0; id < 3; id++)
        for (int v = 0; v < 2; v++, k++)
            mk(&pool[k], id, KAD_KIND_OPEN, 9, (uint64_t)(1 + v),
               NOW + 700 + 900 * (uint64_t)v, (size_t)(40 + 60 * v),
               (uint8_t)(100 + k));
    CHECK(k == POOL);
    int pool_n = k;

    /* limits that bind: the node holds at most 9 records and 70 000 bytes, an
     * owner 4 records and 40 000 bytes */
    kad_store_limits_t lim = lim_of(4, 40000, 9, 70000);
    kad_store_t *s = fresh(&lim);
    sqlite3 *side = side_open();
    uint64_t now = NOW;
    int stored = 0, held = 0, newer = 0, refused = 0, removed_n = 0, swept = 0;
    int refused_full = 0;
    for (int step = 0; step < 400; step++) {
        uint32_t r = lcg();
        uint32_t op = r % 20;
        if (op < 14) {                                   /* put */
            const trec_t *t = &pool[(r >> 8) % (uint32_t)pool_n];
            kad_put_out_t out;
            kad_putres_t res = kad_store_put(s, &t->r, now, NULL, NULL, &out);
            CHECK(res == KAD_PUTRES_STORED || res == KAD_PUTRES_HELD ||
                  res == KAD_PUTRES_NEWER || res == KAD_PUTRES_REFUSED);
            CHECK(out.result == res);
            if (res == KAD_PUTRES_STORED) stored++;
            if (res == KAD_PUTRES_HELD) held++;
            if (res == KAD_PUTRES_NEWER) newer++;
            if (res == KAD_PUTRES_REFUSED) {
                refused++;
                CHECK(out.reason == KAD_REASON_EXPIRED ||
                      out.reason == KAD_REASON_OWNER_FULL ||
                      out.reason == KAD_REASON_NODE_FULL);
                if (out.reason != KAD_REASON_EXPIRED) refused_full++;
            }
            kad_put_out_free(&out);
        } else if (op < 16) {                            /* hand-off removal */
            const trec_t *t = &pool[(r >> 8) % (uint32_t)pool_n];
            nodus_key_t d = digest_of(t);
            int rc = kad_store_remove_if(s, t->r.kind, &t->r.key, &t->r.writer,
                                         &d);
            CHECK(rc == 0 || rc == 1);
            removed_n += rc == 1;
        } else if (op < 18) {                            /* sweep */
            size_t rem = 0;
            bool more = false;
            CHECK(kad_store_sweep(s, now, 1 + (r >> 8) % 3, &rem, &more) == 0);
            swept += (int)rem;
        } else {                                         /* time moves */
            now += (r >> 8) % 300;
        }
        acct_check(s, side);

        kad_store_stats_t st;
        CHECK(kad_store_stats(s, &st) == 0);
        CHECK(st.records <= lim.node_records && st.bytes <= lim.node_bytes);
        for (int id = 0; id < 3; id++) {
            CHECK(kad_store_owner_stats(s, &fps[id], &st) == 0);
            CHECK(st.records <= lim.owner_records &&
                  st.bytes <= lim.owner_bytes);
        }
    }
    /* the run did every kind of thing it is meant to do */
    CHECK(stored > 0 && held > 0 && newer > 0 && refused > 0);
    CHECK(removed_n > 0 && swept > 0 && refused_full > 0);
    printf("  mixed: stored %d held %d newer %d refused %d (full %d) "
           "handed-off %d swept %d\n", stored, held, newer, refused,
           refused_full, removed_n, swept);
    sqlite3_close(side);
    kad_store_close(s);
    for (int i = 0; i < pool_n; i++)
        tfree(&pool[i]);
}

int main(void) {
    make_ids();
    tmp_make();

    printf("test_kad_store\n");
    test_defaults();
    test_offset();
    test_open_close();
    test_put_outcomes();
    test_big_numbers();
    test_body_sizes();
    test_refusals_and_names();
    test_room_owner_records();
    test_room_owner_bytes();
    test_room_node();
    test_room_precedence_and_zero();
    test_room_ended_rows();
    test_get_owned();
    test_pages();
    test_times();
    test_iter_changes();
    test_iter_due();
    test_offers();
    test_remove_if();
    test_sweep();
    test_reopen_and_faults();
    test_mixed();

    tmp_remove();
    printf("%d checks, %d failed\n", checks, failed);
    return failed ? 1 : 0;
}
