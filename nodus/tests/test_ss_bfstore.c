/**
 * @file nodus/tests/test_ss_bfstore.c
 * @brief State sync, the store-dependent half of plan row T-BF
 *        (docs/plans/approved/2026-12-10-statesync.md section 6, line 937 and
 *        the revision-1 item B-5): what test_ss_backfill.c says it cannot
 *        cover ("HOW IT CAN LIE" item 5) because it needs the CometBFT stores.
 *
 * ── WHAT IT PROVES ─────────────────────────────────────────────────────
 *  A. EVIDENCE BELOW S AFTER A RESTORE. The stores of a restored node hold the
 *     backfilled light blocks of heights 1..S (header, canonical commit and a
 *     full validator set per height, written by nodus_cmt_ss_backfill_put, the
 *     function the joiner's emit row calls) and the block store state says the
 *     tip is S. The node's real evidence binding (nodus_cmt_evbind_*, the one
 *     the block executor calls) is asked about block S+1 carrying
 *       - a duplicate-vote item at height 5 < S, and
 *       - a light-client-attack item (lunatic: conflicting height 8, common
 *         height 6, both < S) whose verification loads headers, commits and
 *         validator sets of heights below S,
 *     and answers CMT_OK for both: no FAULT, no REJECT. NEGATIVE CONTROL: the
 *     same two questions after the backfilled header rows of the evidence
 *     heights are deleted are NOT answered CMT_OK (the loader finds no header
 *     at a height every node holds), so the CMT_OK above is the backfill's
 *     doing and not a pool that accepts anything.
 *  B. THE EVIDENCE BODY CACHE ACROSS A RESTART (B-5). A committed
 *     duplicate-vote hash at height 5 whose block is in NO block store:
 *       1. the restore's on_evidence record (the joiner side) verifies the
 *          body against the rooted row, writes the pair key and the body into
 *          v2_evidence_body_cache;
 *       2. the database is closed and opened again (the restart);
 *       3. the producer's evidence host (nodus_ss_evhost_*), scanning that
 *          database while the evidence is unexpired, answers the body FROM THE
 *          CACHE, byte-identical to the original;
 *       4. a FRESH database (the next joiner) takes that served body through
 *          its own on_evidence and ends with the same pair key and the body in
 *          its own cache.
 *     NEGATIVE CONTROL: with the cache row deleted the host answers -1
 *     (unavailable), the producer's fail-closed answer.
 *
 * ── FLAGS vs ENVIRONMENT ───────────────────────────────────────────────
 *  Compile flags: none of its own (NODUS_WITNESS_INTERNAL_API for the
 *  witness header). No environment. Real ML-DSA-87 keys are derived from
 *  fixed seeds (test_cmt_lca_fixture.h); signatures are randomised and no
 *  byte of one is asserted.
 *
 * ── WHAT IT LEAVES BEHIND ──────────────────────────────────────────────
 *  /tmp/test_ss_bfstore_<pid>_*.db files, removed on exit.
 *
 * ── HOW IT CAN FALSELY PASS OR SKIP ────────────────────────────────────
 *  - The chain is the fixed-pattern light-block fixture of test_cmt_evpool.c,
 *    written straight through nodus_cmt_ss_backfill_put: it proves the pool
 *    reads what that function writes, not the wire walk that feeds it
 *    (test_ss_backfill.c) and not a whole joiner (the harness RUN scenarios).
 *  - The tables are created by hand with the production column shapes; the
 *    witness is a zero-initialised struct holding only the database handle
 *    that on_evidence uses.
 *  - Part A's negative control asserts "not CMT_OK", not a particular code;
 *    the code is printed.
 *  - The cache half does not run the producer's stream encoder (test_ss_worker.c
 *    does, with the same cache branch); it stops at the evidence host's answer.
 *
 * Copyright (c) 2026 nocdem - SPDX-License-Identifier: Apache-2.0
 */

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#pragma GCC diagnostic ignored "-Wunused-variable"
#include "test_cmt_lca_fixture.h"
#pragma GCC diagnostic pop

#include "dnac/cmt_evpool.h"
#include "witness/nodus_witness.h"
#include "witness/nodus_witness_cmt_host.h"
#include "witness/nodus_witness_cmt_store.h"
#include "witness/nodus_witness_ss_restore.h"
#include "witness/nodus_witness_ss_unit.h"
#include "witness/nodus_witness_ss_worker.h"

#include <sqlite3.h>
#include <unistd.h>

static int g_bad;
#define CHECK(c, ...) do { if (!(c)) { g_bad++; \
    fprintf(stderr, "T-SSBFSTORE FAIL line %d: ", __LINE__); \
    fprintf(stderr, __VA_ARGS__); fprintf(stderr, "\n"); } } while (0)

#define CHAIN_LEN 12
#define T0 1700000000
#define EV_H 5

static tl_block_t *g_chain;     /* g_chain[h - 1] is height h */

/* ── the evidence fixtures (the shapes of test_cmt_evpool.c) ──────────── */

static int mk_vote(cmt_vote_t *v, int key, int64_t h, uint8_t hash_seed,
                   int64_t ts)
{
    uint8_t sb[CMT_VOTE_SIGN_BYTES_MAX];
    size_t  n, sl;

    cmt_pb_vote_init(v);
    v->type   = (int32_t)CMT_PB_MSG_TYPE_PRECOMMIT;
    v->height = h;
    v->round  = 0;
    cmt_pb_block_id_init(&v->block_id);
    tl_pat(v->block_id.hash, 64, hash_seed);
    v->block_id.hash_len = 64u;
    v->block_id.part_set_header.total = 7u;
    tl_pat(v->block_id.part_set_header.hash, 64, 0x55);
    v->block_id.part_set_header.hash_len = 64u;
    v->timestamp.seconds = ts;
    memcpy(v->validator_address, tl_addr[key], CMT_ADDRESS_SIZE);
    v->validator_address_len = CMT_ADDRESS_SIZE;
    v->validator_index       = 0;
    if (cmt_vote_sign_bytes((const uint8_t *)"test", 4, v, sb, sizeof(sb), &n)
        != CMT_OK || qgp_dsa87_sign(v->signature, &sl, sb, n, tl_sk[key]) != 0)
        return 1;
    v->signature_len = sl;
    return 0;
}

static int mk_dve(cmt_pb_evidence_t *ev, int key, int64_t h)
{
    cmt_vote_t                    a, b;
    cmt_duplicate_vote_evidence_t d;
    cmt_time_t                    t;

    if (mk_vote(&a, key, h, 0x10, T0) != 0 || mk_vote(&b, key, h, 0x90, T0))
        return 1;
    t.seconds = T0 + h;
    t.nanos   = 0;
    if (cmt_new_duplicate_vote_evidence(&a, &b, t, &g_chain[h - 1].vals.vs, &d)
        != CMT_OK) return 1;
    return cmt_evidence_to_proto(&d, ev) == CMT_OK ? 0 : 1;
}

static int mk_lca(cmt_pb_evidence_t *ev, uint8_t **raw, const tl_block_t *conf,
                  int64_t common, size_t nbyz, int64_t total, int64_t ts)
{
    cmt_lca_evidence_t l;
    int                idx[TL_NKEYS];
    size_t             i, len;

    for (i = 0; i < nbyz; i++) {
        idx[i] = tl_key_of_address(conf->vals.vs.validators[i].address,
                                   conf->vals.vs.validators[i].address_len);
        if (idx[i] < 0) return 1;
    }
    if (tl_lca(&l, conf, common, idx, nbyz, 1, total, ts) != 0 ||
        cmt_lca_bytes(&l, raw, &len) != CMT_OK) return 1;
    cmt_lca_release(&l);
    tl_wrap(ev, *raw, len);
    return 0;
}

/* ── the database ─────────────────────────────────────────────────────── */

static const char *const DDL[] = {
    "CREATE TABLE cmt_blockstore (key BLOB PRIMARY KEY, value BLOB NOT NULL)",
    "CREATE TABLE cmt_state (key BLOB PRIMARY KEY, value BLOB NOT NULL)",
    "CREATE TABLE v2_evidence_committed (hash BLOB NOT NULL PRIMARY KEY CHECK("
    "typeof(hash)='blob' AND length(hash)=64), height INTEGER NOT NULL CHECK("
    "typeof(height)='integer' AND height >= 0)) WITHOUT ROWID",
    "CREATE TABLE v2_evidence_pending (height INTEGER NOT NULL, hash BLOB NOT "
    "NULL, bytes BLOB NOT NULL, PRIMARY KEY (height, hash)) WITHOUT ROWID",
    "CREATE TABLE v2_evidence_dupkey (height INTEGER NOT NULL, semkey BLOB NOT "
    "NULL, PRIMARY KEY (height, semkey)) WITHOUT ROWID",
    "CREATE TABLE v2_evidence_body_cache (hash BLOB NOT NULL PRIMARY KEY CHECK("
    "typeof(hash)='blob' AND length(hash)=64), height INTEGER NOT NULL CHECK("
    "typeof(height)='integer' AND height >= 0), bytes BLOB NOT NULL CHECK("
    "typeof(bytes)='blob')) WITHOUT ROWID",
};

static sqlite3 *open_db(const char *path, int create)
{
    sqlite3 *db = NULL;

    if (sqlite3_open(path, &db) != SQLITE_OK) return NULL;
    if (create) {
        for (size_t i = 0; i < sizeof(DDL) / sizeof(DDL[0]); i++)
            if (sqlite3_exec(db, DDL[i], NULL, NULL, NULL) != SQLITE_OK) {
                fprintf(stderr, "DDL %zu: %s\n", i, sqlite3_errmsg(db));
                sqlite3_close(db);
                return NULL;
            }
    }
    return db;
}

static int exec_ok(sqlite3 *db, const char *sql)
{
    return sqlite3_exec(db, sql, NULL, NULL, NULL) == SQLITE_OK;
}

static int active_always(void *ctx, bool *a)
{
    (void)ctx;
    *a = true;
    return CMT_OK;
}

/* the stores of a restored node: backfilled rows 1..S and the tip at S */
static int fill_stores(sqlite3 *db)
{
    nodus_cmt_store_t          st;
    cmt_pb_block_store_state_t bss;
    int                        ok = 0;
    int64_t                    h;

    if (nodus_cmt_store_init(&st, db, false) != CMT_OK) return -1;
    if (!exec_ok(db, "BEGIN IMMEDIATE")) goto out;
    for (h = 1; h <= CHAIN_LEN; h++) {
        tl_block_t     *b = &g_chain[h - 1];
        cmt_block_id_t  bid = b->commit.c.block_id;

        if (nodus_cmt_ss_backfill_put(&st, h, &bid, &b->header, &b->commit.c,
                                      &b->vals.vs) != CMT_OK) goto out;
    }
    memset(&bss, 0, sizeof(bss));
    bss.base   = CHAIN_LEN;
    bss.height = CHAIN_LEN;
    if (nodus_cmt_bs_save_block_store_state(&st, &bss) != CMT_OK) goto out;
    if (!exec_ok(db, "COMMIT")) goto out;
    ok = 1;
out:
    nodus_cmt_store_release(&st);
    return ok ? 0 : -1;
}

/* ── A. evidence below S validates after a restore ────────────────────── */

static int check_block(sqlite3 *db, const cmt_pb_evidence_t *evl, size_t n,
                       int *rc_out)
{
    nodus_cmt_store_t  st;
    nodus_cmt_evbind_t eb;
    const nodus_cmt_evpool_if_t *ifc;

    if (nodus_cmt_store_init(&st, db, false) != CMT_OK) return -1;
    memset(&eb, 0, sizeof(eb));
    if (nodus_cmt_evbind_init(&eb, &st, (const uint8_t *)"test", 4, 50,
                              active_always, NULL) != CMT_OK) {
        nodus_cmt_store_release(&st);
        return -1;
    }
    ifc = nodus_cmt_evbind_if(&eb);
    *rc_out = ifc->check_evidence(ifc->ctx, evl, n);
    nodus_cmt_evbind_release(&eb);
    nodus_cmt_store_release(&st);
    return 0;
}

static void part_a(const char *path)
{
    static tl_block_t lun;
    cmt_pb_evidence_t dve, lca;
    uint8_t          *raw = NULL;
    sqlite3          *db = open_db(path, 1);
    int               rc = -99;

    CHECK(db != NULL, "database A");
    if (!db) return;
    CHECK(fill_stores(db) == 0, "the backfilled stores of heights 1..S");
    CHECK(mk_dve(&dve, 1, EV_H) == 0, "a duplicate-vote item at height %d",
          EV_H);
    CHECK(tl_block(&lun, "test", 8, 0, 0, 5, 1, 5, T0 + 8, 0x10, 0x99) == 0,
          "the conflicting light block at height 8");
    CHECK(mk_lca(&lca, &raw, &lun, 6, 5, 5, T0 + 6) == 0,
          "a lunatic light-client-attack item (common 6, conflicting 8)");

    CHECK(check_block(db, &dve, 1, &rc) == 0 && rc == CMT_OK,
          "block S+1 carrying a duplicate-vote item below S validates after "
          "the restore: rc %d (CMT_OK %d, CMT_FAULT %d)", rc, CMT_OK,
          CMT_FAULT);
    rc = -99;
    CHECK(check_block(db, &lca, 1, &rc) == 0 && rc == CMT_OK,
          "block S+1 carrying a light-client-attack item below S validates "
          "after the restore: rc %d", rc);

    /* negative control: no header row at the evidence heights */
    CHECK(exec_ok(db, "DELETE FROM v2_evidence_pending"),
          "forget the pending copies (the pool stored the items it accepted)");
    CHECK(exec_ok(db, "DELETE FROM cmt_blockstore WHERE CAST(key AS TEXT) IN "
                      "('H:5', 'H:6', 'H:8')"),
          "delete the backfilled header rows of heights 5, 6 and 8");
    rc = CMT_OK;
    CHECK(check_block(db, &dve, 1, &rc) == 0 && rc != CMT_OK,
          "control: the duplicate-vote item is NOT accepted without its "
          "header row (rc %d)", rc);
    printf("T-SSBFSTORE control: duplicate vote without header -> rc %d\n", rc);
    rc = CMT_OK;
    CHECK(check_block(db, &lca, 1, &rc) == 0 && rc != CMT_OK,
          "control: the light-client-attack item is NOT accepted without its "
          "header rows (rc %d)", rc);
    printf("T-SSBFSTORE control: attack without headers -> rc %d\n", rc);
    free(raw);
    sqlite3_close(db);
}

/* ── B. the body cache across a restart ───────────────────────────────── */

static int row_count(sqlite3 *db, const char *sql)
{
    sqlite3_stmt *st = NULL;
    int n = -1;

    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK &&
        sqlite3_step(st) == SQLITE_ROW)
        n = sqlite3_column_int(st, 0);
    if (st) sqlite3_finalize(st);
    return n;
}

static int plant_committed(sqlite3 *db, const uint8_t hash[64], int64_t h)
{
    sqlite3_stmt *st = NULL;
    int rc;

    if (sqlite3_prepare_v2(db, "INSERT INTO v2_evidence_committed (hash, "
                           "height) VALUES (?1, ?2)", -1, &st, NULL)
        != SQLITE_OK) return -1;
    sqlite3_bind_blob(st, 1, hash, 64, SQLITE_STATIC);
    sqlite3_bind_int64(st, 2, h);
    rc = sqlite3_step(st);
    sqlite3_finalize(st);
    return rc == SQLITE_DONE ? 0 : -1;
}

static int semkey_of(sqlite3 *db, uint8_t *out, size_t cap, size_t *len)
{
    sqlite3_stmt *st = NULL;
    int ok = -1;

    if (sqlite3_prepare_v2(db, "SELECT semkey FROM v2_evidence_dupkey", -1, &st,
                           NULL) == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW) {
        int n = sqlite3_column_bytes(st, 0);
        if (n > 0 && (size_t)n <= cap) {
            memcpy(out, sqlite3_column_blob(st, 0), (size_t)n);
            *len = (size_t)n;
            ok = 0;
        }
    }
    if (st) sqlite3_finalize(st);
    return ok;
}

static int cached_body_is(sqlite3 *db, const uint8_t hash[64],
                          const uint8_t *body, size_t len)
{
    sqlite3_stmt *st = NULL;
    int same = 0;

    if (sqlite3_prepare_v2(db, "SELECT bytes FROM v2_evidence_body_cache "
                           "WHERE hash = ?1", -1, &st, NULL) != SQLITE_OK)
        return 0;
    sqlite3_bind_blob(st, 1, hash, 64, SQLITE_STATIC);
    if (sqlite3_step(st) == SQLITE_ROW &&
        (size_t)sqlite3_column_bytes(st, 0) == len)
        same = memcmp(sqlite3_column_blob(st, 0), body, len) == 0;
    sqlite3_finalize(st);
    return same;
}

static void part_b(const char *path1, const char *path2)
{
    static const nodus_cmt_host_limits_t LIMITS = { 8, 1u << 20, 4 };
    const uint64_t   S = CHAIN_LEN;
    cmt_pb_evidence_t ev;
    uint8_t          body[1u << 16], hash[64];
    uint8_t          key1[CMT_EVPOOL_DUPKEY_MAX], key2[CMT_EVPOOL_DUPKEY_MAX];
    size_t           blen = 0, k1 = 0, k2 = 0;
    nodus_witness_t *w = calloc(1, sizeof(*w));
    nodus_ss_restore_ctx_t c;
    nss_dec_host_t   h;
    sqlite3         *db;

    CHECK(w != NULL, "witness");
    CHECK(mk_dve(&ev, 2, EV_H) == 0, "the evidence item");
    CHECK(cmt_pb_evidence_marshal(&ev, body, sizeof(body), &blen) == CMT_OK &&
          cmt_evidence_item_hash(&ev, hash) == CMT_OK, "body and hash");
    if (!w) return;

    /* 1. the restoring node takes the record */
    db = open_db(path1, 1);
    CHECK(db && plant_committed(db, hash, EV_H) == 0, "committed row");
    if (!db) { free(w); return; }
    w->db = db;
    nodus_ss_restore_ctx_init(&c, w, S, 1);
    h = nodus_ss_restore_dec_host(&c);
    CHECK(h.on_evidence(h.ud, hash, body, blen) == 0 && c.evidence_error == 0 &&
          c.n_evidence == 1, "the restore accepts the evidence record");
    CHECK(row_count(db, "SELECT COUNT(*) FROM v2_evidence_dupkey") == 1,
          "the pair key is recorded");
    CHECK(cached_body_is(db, hash, body, blen), "the body is in the cache");
    CHECK(semkey_of(db, key1, sizeof(key1), &k1) == 0, "pair key read");

    /* 2. the restart */
    sqlite3_close(db);
    w->db = NULL;
    db = open_db(path1, 0);
    CHECK(db != NULL, "reopen after the restart");
    if (!db) { free(w); return; }

    /* 3. the producer's evidence host: no block holds the item, the cache
     *    does (the item is unexpired: height 5 >= min_evidence_height 1) */
    {
        nodus_ss_evhost_t *eh = nodus_ss_evhost_new(db, S, 1, &LIMITS);
        nss_enc_host_t     eng;
        uint8_t           *got = NULL;
        size_t             glen = 0;
        int                r;

        CHECK(eh != NULL, "evidence host over the restarted database");
        if (eh) {
            eng = nodus_ss_evhost_enc_host(eh);
            r = eng.evidence_body(eng.ud, hash, EV_H, &got, &glen);
            CHECK(r == 1 && glen == blen && got && memcmp(got, body, blen) == 0,
                  "the body is served from the cache, byte-identical (rc %d)", r);

            /* 4. a fresh joiner takes the served body */
            {
                sqlite3 *db2 = open_db(path2, 1);
                nodus_witness_t *w2 = calloc(1, sizeof(*w2));
                nodus_ss_restore_ctx_t c2;
                nss_dec_host_t h2;

                CHECK(db2 && w2 && plant_committed(db2, hash, EV_H) == 0,
                      "the joiner's committed row");
                if (db2 && w2 && got) {
                    w2->db = db2;
                    nodus_ss_restore_ctx_init(&c2, w2, S, 1);
                    h2 = nodus_ss_restore_dec_host(&c2);
                    CHECK(h2.on_evidence(h2.ud, hash, got, glen) == 0 &&
                          c2.evidence_error == 0 && c2.n_evidence == 1,
                          "a fresh joiner restores the served body");
                    CHECK(semkey_of(db2, key2, sizeof(key2), &k2) == 0 &&
                          k1 == k2 && memcmp(key1, key2, k1) == 0,
                          "and records the same pair key");
                    CHECK(cached_body_is(db2, hash, body, blen),
                          "and holds the body in its own cache");
                }
                if (db2) sqlite3_close(db2);
                free(w2);
            }
            free(got);

            /* control: no cache row, no block: unavailable */
            CHECK(exec_ok(db, "DELETE FROM v2_evidence_body_cache"),
                  "empty the cache");
            got = NULL;
            r = eng.evidence_body(eng.ud, hash, EV_H, &got, &glen);
            CHECK(r == -1, "control: no block and no cache row -> unavailable "
                  "(rc %d)", r);
            free(got);
            nodus_ss_evhost_free(eh);
        }
    }
    sqlite3_close(db);
    free(w);
}

int main(void)
{
    char p1[128], p2[128], p3[128];
    int  h;

    if (tl_init() != 0) return 1;
    g_chain = calloc(CHAIN_LEN, sizeof(tl_block_t));
    if (!g_chain) return 1;
    for (h = 1; h <= CHAIN_LEN; h++)
        if (tl_block(&g_chain[h - 1], "test", h, 0, 0, 5, 1, 5, T0 + h, 0x10,
                     0x14) != 0) return 1;
    snprintf(p1, sizeof(p1), "/tmp/test_ss_bfstore_%d_a.db", (int)getpid());
    snprintf(p2, sizeof(p2), "/tmp/test_ss_bfstore_%d_b.db", (int)getpid());
    snprintf(p3, sizeof(p3), "/tmp/test_ss_bfstore_%d_c.db", (int)getpid());
    unlink(p1); unlink(p2); unlink(p3);

    part_a(p1);
    part_b(p2, p3);

    unlink(p1); unlink(p2); unlink(p3);
    free(g_chain);
    tl_free();
    if (g_bad) {
        fprintf(stderr, "test_ss_bfstore: %d FAILED\n", g_bad);
        return 1;
    }
    printf("test_ss_bfstore: PASS\n");
    return 0;
}
