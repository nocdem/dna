/**
 * @file nodus/tests/test_utxo_owner_index.c
 * @brief BUGS.md Z-36 — the owner read indexes of utxo_set
 *        (idx_utxo_owner_tok, idx_utxo_owner_amt; nodus_witness_v2_schema.c).
 *
 * ── WHAT IT PROVES ──────────────────────────────────────────────────────
 *  On a REAL derived version-3 chain opened through the production open path
 *  (v2_genesis_fixture.h), with one owner's coins planted in two tokens, a
 *  second owner's coins and a non-CORE row of the first owner:
 *  I1 schema. Both indexes exist after the production open with exactly this
 *     build's stored text; dropped, they are re-created by the at-open
 *     function (nodus_witness_db_s20_reseed) and by a reopen through
 *     nodus_witness_create_chain_db.
 *  I2 plans. The statement each production reader really runs is CAPTURED
 *     (sqlite3_trace_v2) from one real call — the dnac_balance sum
 *     (nodus_witness_utxo_balance_by_owner) and the two dnac_utxo listings
 *     (nodus_witness_utxo_by_owner, _by_owner_token) — and its EXPLAIN QUERY
 *     PLAN: the balance sum is a SEARCH USING COVERING INDEX
 *     idx_utxo_owner_tok, the listing without a token a SEARCH USING INDEX
 *     idx_utxo_owner_amt, the token listing a SEARCH USING INDEX
 *     idx_utxo_owner_tok, and none of the three has a TEMP B-TREE (no sort).
 *     Control: with both indexes dropped every one of them sorts.
 *  I3 answers. Each production answer equals an oracle statement written in
 *     this file that runs NOT INDEXED (a full scan and a sort): per token
 *     total / spendable / coin count, and the listings' nullifier order and
 *     amounts (ties on amount ordered by nullifier). The same answers come
 *     back with the indexes dropped: an index changes the plan, never the
 *     rows or their order. The two "sp" listings (2026-11-26,
 *     nodus_witness_utxo_spendable_by_owner, with and without a token) are
 *     read the same way — served by idx_utxo_owner_amt / _tok without a
 *     sort, equal to their oracle — and keep no coin with unlock_block >=
 *     the spend height: their page of 100 holds no locked coin where the
 *     plain listing's does, and the spendable counts are literal (400 of
 *     600; 200 per token); spend height 0 is refused.
 *  I4 growth. Counted by the progress handler (every VM instruction of one
 *     whole production call): the listing with LIMIT 100 costs the same at
 *     100 and at 20 000 coins of the owner — the difference is below
 *     (20 000 - 100) / 10, the rule of test_supply_totals T-17c — while the
 *     control without the indexes grows by at least one instruction per
 *     extra coin. The balance sum must read every coin (it is a total), so
 *     it stays linear; the check is that it costs fewer instructions with
 *     the covering index than without it at 20 000 coins. Wall-clock times
 *     are PRINTED for the record, never asserted.
 *
 * ── FLAGS ───────────────────────────────────────────────────────────────
 *  Compiled by register_witness_test (NODUS_WITNESS_INTERNAL_API); no fault
 *  injection, no -DDNAC_EPOCH_LENGTH, no environment.
 *
 * ── LEAVES BEHIND ───────────────────────────────────────────────────────
 *  The directory /tmp/v2x_ownidx_XXXXXX, removed by v2x_chain_close (a crash
 *  leaves it). Every planted row is deleted at the end and the supply check
 *  passes again.
 *
 * ── HOW IT CAN FALSELY PASS OR SKIP ─────────────────────────────────────
 *  - The plan wording is the linked SQLite's; a library change that renames
 *    it fails the test (a false fail, not a false pass). The statements are
 *    captured from the real calls, never retyped.
 *  - The oracles share the WHERE and ORDER BY meaning with production but
 *    are written here with NOT INDEXED; a wrong literal shared by both
 *    (owner, domain 1) would pass — the planted decoy owner and the
 *    non-CORE row must be excluded by both, and the expected coin counts
 *    are also asserted as literal numbers.
 *  - VM instruction counts do not count B-tree page descents (O(log n)).
 *  - The planted rows are written by SQL, not by an engine writer; the
 *    engine writers' index maintenance is exercised by every block test,
 *    which now opens databases with these indexes.
 *  Skips nothing.
 */

#include "witness/nodus_witness.h"
#include "witness/nodus_witness_db.h"
#include "witness/nodus_witness_v2_apply.h"
#include "witness/nodus_witness_v2_schema.h"
#include "nodus/nodus.h"

#include "v2_genesis_fixture.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sqlite3.h>

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, \
                (msg)); \
        return 1; \
    } \
    g_checks++; \
} while (0)

static int g_checks = 0;

/* the owner under test and the decoy: 128 lowercase hex characters each */
static char OWNER[129];
static char DECOY[129];

#define TOK_IDX_SQL \
    "CREATE INDEX idx_utxo_owner_tok ON utxo_set(owner, domain_id, " \
    "token_id, amount DESC, nullifier, unlock_block)"
#define AMT_IDX_SQL \
    "CREATE INDEX idx_utxo_owner_amt ON utxo_set(owner, domain_id, " \
    "amount DESC, nullifier)"

/* the planted second token: 63 zero bytes || 0x77 */
static const uint8_t TOKEN_T[64] = { [63] = 0x77 };
static const uint8_t TOKEN_NATIVE[64] = { 0 };

/* the height the spendable split is judged at; planted unlock_block is
 * either 0 or LOCKED */
#define SPEND_H  1000u
#define LOCKED   5000

static int run_sql(sqlite3 *db, const char *sql) {
    char *err = NULL;
    if (sqlite3_exec(db, sql, NULL, NULL, &err) != SQLITE_OK) {
        fprintf(stderr, "SQL failed: %s\n  %s\n", err ? err : "?", sql);
        sqlite3_free(err);
        return -1;
    }
    return 0;
}

static sqlite3_int64 q1(sqlite3 *db, const char *sql) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return -1;
    sqlite3_int64 v = -1;
    if (sqlite3_step(st) == SQLITE_ROW) v = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    return v;
}

/* 1 = the index `name` exists with exactly the stored text `want`,
 * 0 = absent or another text, -1 = fault */
static int idx_exact(sqlite3 *db, const char *name, const char *want) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, "SELECT sql FROM sqlite_master WHERE "
                           "type='index' AND name=?1", -1, &st, NULL)
        != SQLITE_OK)
        return -1;
    sqlite3_bind_text(st, 1, name, -1, SQLITE_STATIC);
    int rc = sqlite3_step(st), out;
    if (rc == SQLITE_DONE) {
        out = 0;
    } else if (rc != SQLITE_ROW) {
        out = -1;
    } else {
        const char *s = (const char *)sqlite3_column_text(st, 0);
        out = (s && strcmp(s, want) == 0) ? 1 : 0;
    }
    sqlite3_finalize(st);
    return out;
}

static int both_idx_exact(sqlite3 *db) {
    return idx_exact(db, "idx_utxo_owner_tok", TOK_IDX_SQL) == 1 &&
           idx_exact(db, "idx_utxo_owner_amt", AMT_IDX_SQL) == 1;
}

static int drop_both(sqlite3 *db) {
    return run_sql(db, "DROP INDEX idx_utxo_owner_tok;"
                       "DROP INDEX idx_utxo_owner_amt");
}

/* Plant coins [first, last] of `owner` in CORE (domain 1). Token: even i
 * native, odd i TOKEN_T. amount = (i % 37) + 1 (ties on purpose),
 * unlock_block = LOCKED for i % 3 == 0, else 0. nullifier = 64 ASCII
 * digits of i (distinct per call range). */
static int plant(sqlite3 *db, const char *owner, int first, int last,
                 int domain) {
    char sql[1200];
    int n = snprintf(sql, sizeof(sql),
        "WITH RECURSIVE c(i) AS (SELECT %d UNION ALL SELECT i + 1 FROM c "
        "WHERE i < %d) INSERT INTO utxo_set (nullifier, owner, amount, "
        "token_id, tx_hash, output_index, block_height, created_at, "
        "unlock_block, domain_id) SELECT CAST(printf('%%064d', i) AS BLOB), "
        "'%s', (i %% 37) + 1, CASE WHEN i %% 2 = 0 THEN zeroblob(64) ELSE "
        "CAST(zeroblob(63) || x'77' AS BLOB) END, zeroblob(64), 0, 0, 0, "
        "CASE WHEN i %% 3 = 0 THEN %d ELSE 0 END, %d FROM c",
        first, last, owner, LOCKED, domain);
    if (n <= 0 || (size_t)n >= sizeof(sql)) return -1;
    return run_sql(db, sql);
}

/* ── statement capture ───────────────────────────────────────────────── */

typedef struct {
    char sql[1024];
    int  hits;          /* statements reading utxo_set by owner */
} trace_t;

static int trace_cb(unsigned mask, void *ctx, void *p, void *x) {
    (void)x;
    if (mask != SQLITE_TRACE_STMT) return 0;
    trace_t *t = (trace_t *)ctx;
    const char *s = sqlite3_sql((sqlite3_stmt *)p);
    if (s && strstr(s, "FROM utxo_set WHERE owner")) {
        snprintf(t->sql, sizeof(t->sql), "%s", s);
        t->hits++;
    }
    return 0;
}

enum { R_BAL = 0, R_LIST = 1, R_LIST_TOK = 2, R_SPEND = 3, R_SPEND_TOK = 4 };
#define N_READERS 5

static nodus_witness_balance_entry_t g_bal[NODUS_DNAC_BALANCE_MAX_TOKENS];
static nodus_witness_utxo_entry_t    g_list[100];

/* one real production call of reader `r`; its result in g_bal / g_list,
 * *count = entries; 0 / -1 */
static int call_reader(nodus_witness_t *w, int r, int *count) {
    *count = -1;
    switch (r) {
    case R_BAL:
        return nodus_witness_utxo_balance_by_owner(
                   w, OWNER, SPEND_H, g_bal,
                   (int)NODUS_DNAC_BALANCE_MAX_TOKENS, count);
    case R_LIST:
        return nodus_witness_utxo_by_owner(w, OWNER, g_list, 100, count);
    case R_LIST_TOK:
        return nodus_witness_utxo_by_owner_token(w, OWNER, TOKEN_T, g_list,
                                                 100, count);
    case R_SPEND:
        return nodus_witness_utxo_spendable_by_owner(w, OWNER, NULL, SPEND_H,
                                                     g_list, 100, count);
    default:
        return nodus_witness_utxo_spendable_by_owner(w, OWNER, TOKEN_T,
                                                     SPEND_H, g_list, 100,
                                                     count);
    }
}

static int capture(nodus_witness_t *w, int r, trace_t *t) {
    memset(t, 0, sizeof(*t));
    if (sqlite3_trace_v2(w->db, SQLITE_TRACE_STMT, trace_cb, t) != SQLITE_OK)
        return -1;
    int count = 0;
    int rc = call_reader(w, r, &count);
    sqlite3_trace_v2(w->db, 0, NULL, NULL);
    return (rc == 0 && t->hits == 1) ? 0 : -1;
}

/* every `detail` line of EXPLAIN QUERY PLAN <sql>, newline-joined */
static int plan_text(sqlite3 *db, const char *sql, char *out, size_t cap) {
    char eqp[1200];
    int n = snprintf(eqp, sizeof(eqp), "EXPLAIN QUERY PLAN %s", sql);
    if (n <= 0 || (size_t)n >= sizeof(eqp)) return -1;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, eqp, -1, &st, NULL) != SQLITE_OK) return -1;
    size_t len = 0;
    int rc;
    out[0] = 0;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        const char *d = (const char *)sqlite3_column_text(st, 3);
        int k = snprintf(out + len, cap - len, "%s\n", d ? d : "");
        if (k < 0 || (size_t)k >= cap - len) { sqlite3_finalize(st); return -1; }
        len += (size_t)k;
    }
    sqlite3_finalize(st);
    return rc == SQLITE_DONE ? 0 : -1;
}

/* ── oracles (NOT INDEXED: a full scan and a sort) ───────────────────── */

static int oracle_balance(sqlite3 *db, nodus_witness_balance_entry_t *o,
                          int cap, int *count) {
    sqlite3_stmt *st = NULL;
    *count = 0;
    if (sqlite3_prepare_v2(db,
            "SELECT token_id, SUM(amount), "
            "SUM(CASE WHEN unlock_block < ?2 THEN amount ELSE 0 END), "
            "COUNT(*) FROM utxo_set NOT INDEXED "
            "WHERE owner = ?1 AND domain_id = 1 "
            "GROUP BY token_id ORDER BY token_id", -1, &st, NULL)
        != SQLITE_OK)
        return -1;
    sqlite3_bind_text(st, 1, OWNER, -1, SQLITE_STATIC);
    sqlite3_bind_int64(st, 2, (sqlite3_int64)SPEND_H);
    int rc, n = 0;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW && n < cap) {
        if (sqlite3_column_bytes(st, 0) != 64) { n = -1; break; }
        memcpy(o[n].token_id, sqlite3_column_blob(st, 0), 64);
        o[n].total     = (uint64_t)sqlite3_column_int64(st, 1);
        o[n].spendable = (uint64_t)sqlite3_column_int64(st, 2);
        o[n].coins     = (uint64_t)sqlite3_column_int64(st, 3);
        n++;
    }
    sqlite3_finalize(st);
    if (n < 0 || rc != SQLITE_DONE) return -1;
    *count = n;
    return 0;
}

/* the listing oracle: nullifiers + amounts in answer order. `spendable`:
 * only coins with 0 <= unlock_block < SPEND_H (the "sp" listing). */
static int oracle_list(sqlite3 *db, const uint8_t *tok, int spendable,
                       nodus_witness_utxo_entry_t *o, int cap, int *count) {
    sqlite3_stmt *st = NULL;
    *count = 0;
    char q[512];
    int qn = snprintf(q, sizeof(q),
        "SELECT nullifier, amount FROM utxo_set NOT INDEXED "
        "WHERE owner = ?1 AND domain_id = 1%s%s "
        "ORDER BY amount DESC, nullifier ASC LIMIT ?2",
        tok ? " AND token_id = ?3" : "",
        spendable ? " AND unlock_block >= 0 AND unlock_block < ?4" : "");
    if (qn <= 0 || (size_t)qn >= sizeof(q)) return -1;
    if (sqlite3_prepare_v2(db, q, -1, &st, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_text(st, 1, OWNER, -1, SQLITE_STATIC);
    sqlite3_bind_int(st, 2, cap);
    if (tok) sqlite3_bind_blob(st, 3, tok, 64, SQLITE_STATIC);
    if (spendable) sqlite3_bind_int64(st, 4, (sqlite3_int64)SPEND_H);
    int rc, n = 0;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW && n < cap) {
        if (sqlite3_column_bytes(st, 0) != NODUS_T3_NULLIFIER_LEN) {
            n = -1;
            break;
        }
        memcpy(o[n].nullifier, sqlite3_column_blob(st, 0),
               NODUS_T3_NULLIFIER_LEN);
        o[n].amount = (uint64_t)sqlite3_column_int64(st, 1);
        n++;
    }
    sqlite3_finalize(st);
    if (n < 0 || rc != SQLITE_DONE) return -1;
    *count = n;
    return 0;
}

/* 1 = reader r's production answer equals its oracle */
static int answer_matches(nodus_witness_t *w, int r) {
    int n = -1, m = -1;
    if (call_reader(w, r, &n) != 0) return 0;
    if (r == R_BAL) {
        static nodus_witness_balance_entry_t o[NODUS_DNAC_BALANCE_MAX_TOKENS];
        if (oracle_balance(w->db, o, (int)NODUS_DNAC_BALANCE_MAX_TOKENS,
                           &m) != 0 || m != n)
            return 0;
        for (int i = 0; i < n; i++)
            if (memcmp(o[i].token_id, g_bal[i].token_id, 64) != 0 ||
                o[i].total != g_bal[i].total ||
                o[i].spendable != g_bal[i].spendable ||
                o[i].coins != g_bal[i].coins)
                return 0;
        return 1;
    }
    static nodus_witness_utxo_entry_t o[100];
    const int tokd = (r == R_LIST_TOK || r == R_SPEND_TOK);
    const int spend = (r == R_SPEND || r == R_SPEND_TOK);
    if (oracle_list(w->db, tokd ? TOKEN_T : NULL, spend, o, 100, &m) != 0
        || m != n)
        return 0;
    for (int i = 0; i < n; i++)
        if (memcmp(o[i].nullifier, g_list[i].nullifier,
                   NODUS_T3_NULLIFIER_LEN) != 0 ||
            o[i].amount != g_list[i].amount ||
            strcmp(g_list[i].owner, OWNER) != 0 ||
            (tokd && memcmp(g_list[i].token_id, TOKEN_T, 64) != 0) ||
            (spend && g_list[i].unlock_block >= SPEND_H))
            return 0;
    return 1;
}

/* ── growth counters ─────────────────────────────────────────────────── */

static int ops_cb(void *p) { (*(uint64_t *)p)++; return 0; }

static int reader_ops(nodus_witness_t *w, int r, uint64_t *ops,
                      double *ms) {
    struct timespec a, b;
    int count = 0;
    *ops = 0;
    sqlite3_progress_handler(w->db, 1, ops_cb, ops);
    clock_gettime(CLOCK_MONOTONIC, &a);
    int rc = call_reader(w, r, &count);
    clock_gettime(CLOCK_MONOTONIC, &b);
    sqlite3_progress_handler(w->db, 0, NULL, NULL);
    *ms = (double)(b.tv_sec - a.tv_sec) * 1e3 +
          (double)(b.tv_nsec - a.tv_nsec) / 1e6;
    return rc;
}

static int reopen(v2x_chain_t *c) {
    sqlite3_close(c->w->db);
    c->w->db = NULL;
    memset(c->w, 0, sizeof(*c->w));
    c->w->cached_committee_epoch_start = UINT64_MAX;
    snprintf(c->w->data_path, sizeof(c->w->data_path), "%s", c->dir);
    return nodus_witness_create_chain_db(c->w, c->chain32);
}

/* ── I1 schema ───────────────────────────────────────────────────────── */

static int test_schema(v2x_chain_t *c) {
    CHECK(both_idx_exact(c->w->db) == 1,
          "I1: both indexes exist after the production open, exact text");
    CHECK(drop_both(c->w->db) == 0 &&
          idx_exact(c->w->db, "idx_utxo_owner_tok", TOK_IDX_SQL) == 0 &&
          idx_exact(c->w->db, "idx_utxo_owner_amt", AMT_IDX_SQL) == 0,
          "I1: dropped, both are absent");
    CHECK(nodus_witness_db_s20_reseed(c->w) == 0 && both_idx_exact(c->w->db),
          "I1: the at-open function re-creates both");
    CHECK(drop_both(c->w->db) == 0 && reopen(c) == 0 &&
          both_idx_exact(c->w->db),
          "I1: a reopen through the production open path re-creates both");
    return 0;
}

/* ── I2 plans + I3 answers ───────────────────────────────────────────── */

static int test_plans_answers(v2x_chain_t *c) {
    sqlite3 *db = c->w->db;
    trace_t t;
    char plan[N_READERS][2048], ctl[2048];
    static const char *const want[N_READERS] = {
        "SEARCH utxo_set USING COVERING INDEX idx_utxo_owner_tok",
        "SEARCH utxo_set USING INDEX idx_utxo_owner_amt",
        "SEARCH utxo_set USING INDEX idx_utxo_owner_tok",
        "SEARCH utxo_set USING INDEX idx_utxo_owner_amt",
        "SEARCH utxo_set USING INDEX idx_utxo_owner_tok"
    };
    char sql[N_READERS][1024];

    /* 600 coins of OWNER (300 per token), 50 of the decoy, and 10 non-CORE
     * coins of OWNER that no reader may count */
    CHECK(plant(db, OWNER, 1, 600, 1) == 0 &&
          plant(db, DECOY, 601, 650, 1) == 0 &&
          plant(db, OWNER, 651, 660, 7) == 0, "I2: plant the coins");

    for (int r = 0; r < N_READERS; r++) {
        CHECK(capture(c->w, r, &t) == 0,
              "I2: one real call ran exactly one owner statement");
        snprintf(sql[r], sizeof(sql[r]), "%s", t.sql);
        CHECK(plan_text(db, sql[r], plan[r], sizeof(plan[r])) == 0,
              "I2: the captured statement has a plan");
        if (!strstr(plan[r], want[r]) || strstr(plan[r], "TEMP B-TREE"))
            fprintf(stderr, "plan %d:\n%s\n%s\n", r, sql[r], plan[r]);
        CHECK(strstr(plan[r], want[r]) != NULL,
              "I2: the statement is served by its owner index");
        CHECK(strstr(plan[r], "TEMP B-TREE") == NULL,
              "I2: no temporary sort");
        CHECK(answer_matches(c->w, r) == 1,
              "I3: the production answer equals the NOT INDEXED oracle");
    }

    /* literal expectations, independent of the oracle */
    int n = -1;
    CHECK(call_reader(c->w, R_BAL, &n) == 0 && n == 2 &&
          memcmp(g_bal[0].token_id, TOKEN_NATIVE, 64) == 0 &&
          memcmp(g_bal[1].token_id, TOKEN_T, 64) == 0 &&
          g_bal[0].coins == 300 && g_bal[1].coins == 300,
          "I3: two tokens, 300 CORE coins each (decoy and non-CORE excluded)");
    CHECK(call_reader(c->w, R_LIST, &n) == 0 && n == 100 &&
          g_list[0].amount == 37 && g_list[99].amount <= g_list[0].amount,
          "I3: the listing keeps the 100 largest coins, largest first");
    /* the "sp" listing: i % 3 == 0 coins are LOCKED (unlock 5000 >= SPEND_H
     * 1000), so of OWNER's 300 native coins 200 are spendable; the page of
     * 100 holds none of the locked ones, which the plain listing does */
    int locked_in_plain = 0;
    CHECK(call_reader(c->w, R_LIST, &n) == 0, "I3: the plain listing again");
    for (int i = 0; i < n; i++)
        if (g_list[i].unlock_block >= SPEND_H) locked_in_plain++;
    CHECK(locked_in_plain > 0,
          "I3: the plain listing's page holds locked coins (the control)");
    CHECK(call_reader(c->w, R_SPEND, &n) == 0 && n == 100,
          "I3: the spendable listing fills its page with 100 coins");
    int locked_in_sp = 0;
    for (int i = 0; i < n; i++)
        if (g_list[i].unlock_block >= SPEND_H) locked_in_sp++;
    CHECK(locked_in_sp == 0, "I3: the spendable listing holds no locked coin");
    {
        static nodus_witness_utxo_entry_t big[400];
        int all = -1;
        CHECK(nodus_witness_utxo_spendable_by_owner(c->w, OWNER, NULL,
                                                    SPEND_H, big, 400,
                                                    &all) == 0 && all == 400,
              "I3: 400 spendable CORE coins of OWNER over both tokens");
        CHECK(nodus_witness_utxo_spendable_by_owner(c->w, OWNER, TOKEN_T,
                                                    SPEND_H, big, 400,
                                                    &all) == 0 && all == 200,
              "I3: 200 of them are TOKEN_T coins");
        CHECK(nodus_witness_utxo_spendable_by_owner(c->w, OWNER, NULL,
                                                    LOCKED + 1u, big, 400,
                                                    &all) == 0 && all == 400 &&
              nodus_witness_utxo_spendable_by_owner(c->w, OWNER, NULL, 0u,
                                                    big, 400, &all) == -1,
              "I3: at a height past the lock every coin is listed (400 cap); "
              "spend height 0 is refused");
    }

    /* control: without the indexes every reader sorts, same answers */
    CHECK(drop_both(db) == 0, "I2: drop both indexes (control)");
    for (int r = 0; r < N_READERS; r++) {
        CHECK(plan_text(db, sql[r], ctl, sizeof(ctl)) == 0 &&
              strstr(ctl, "TEMP B-TREE") != NULL,
              "I2: control — without the indexes the statement sorts");
        CHECK(answer_matches(c->w, r) == 1,
              "I3: control — the same answer without the indexes");
    }
    CHECK(nodus_witness_db_s20_reseed(c->w) == 0 && both_idx_exact(db),
          "I2: the at-open function makes them again");

    return 0;
}

/* ── I4 growth ───────────────────────────────────────────────────────── */

#define G0 100000

static int test_growth(v2x_chain_t *c) {
    sqlite3 *db = c->w->db;
    uint64_t l_small = 0, l_big = 0, l_big_ctl = 0, l_small_ctl = 0;
    uint64_t b_big = 0, b_big_ctl = 0;
    double ms[6];
    char del[300];

    snprintf(del, sizeof(del), "DELETE FROM utxo_set WHERE owner = '%s'",
             OWNER);
    CHECK(run_sql(db, del) == 0, "I4: start without coins of the owner");

    /* nullifiers 100001.. — clear of the decoy coins left by I2 */
    CHECK(plant(db, OWNER, G0 + 1, G0 + 100, 1) == 0, "I4: 100 coins");
    CHECK(reader_ops(c->w, R_LIST, &l_small, &ms[0]) == 0,
          "I4: listing at 100 coins");
    CHECK(plant(db, OWNER, G0 + 101, G0 + 20000, 1) == 0,
          "I4: 20 000 coins");
    CHECK(reader_ops(c->w, R_LIST, &l_big, &ms[1]) == 0 &&
          reader_ops(c->w, R_BAL, &b_big, &ms[2]) == 0,
          "I4: listing and balance at 20 000 coins");

    uint64_t diff = l_big > l_small ? l_big - l_small : l_small - l_big;
    printf("  listing ops: %llu at 100, %llu at 20000 (with indexes)\n",
           (unsigned long long)l_small, (unsigned long long)l_big);
    CHECK(diff < (20000u - 100u) / 10u,
          "I4: the LIMITed listing does not grow with the coin count");

    CHECK(drop_both(db) == 0, "I4: drop both indexes (control)");
    CHECK(reader_ops(c->w, R_LIST, &l_big_ctl, &ms[3]) == 0 &&
          reader_ops(c->w, R_BAL, &b_big_ctl, &ms[4]) == 0,
          "I4: control at 20 000 coins");
    CHECK(run_sql(db, del) == 0 &&
          plant(db, OWNER, G0 + 1, G0 + 100, 1) == 0 &&
          reader_ops(c->w, R_LIST, &l_small_ctl, &ms[5]) == 0,
          "I4: control at 100 coins");
    printf("  listing ops without indexes: %llu at 100, %llu at 20000\n",
           (unsigned long long)l_small_ctl, (unsigned long long)l_big_ctl);
    printf("  balance ops at 20000: %llu with, %llu without\n",
           (unsigned long long)b_big, (unsigned long long)b_big_ctl);
    printf("  ms at 20000: listing %.2f with / %.2f without, "
           "balance %.2f with / %.2f without\n", ms[1], ms[3], ms[2], ms[4]);
    CHECK(l_big_ctl >= l_small_ctl + (20000u - 100u),
          "I4: control — without the indexes the listing grows per coin");
    CHECK(b_big < b_big_ctl,
          "I4: the covering index makes the balance sum cheaper");

    CHECK(nodus_witness_db_s20_reseed(c->w) == 0 && both_idx_exact(db),
          "I4: indexes back");
    CHECK(run_sql(db, del) == 0, "I4: cleanup");
    return 0;
}

int main(void) {
    for (int i = 0; i < 128; i++) {
        OWNER[i] = "0123456789abcdef"[(i * 7 + 3) % 16];
        DECOY[i] = "0123456789abcdef"[(i * 5 + 1) % 16];
    }
    OWNER[128] = DECOY[128] = 0;

    v2x_chain_t c;
    if (v2x_chain_open(&c, "ownidx", 0x5C) != 0) {
        fprintf(stderr, "test_utxo_owner_index: chain fixture failed\n");
        return 1;
    }
    int rc = test_schema(&c);
    if (!rc) rc = test_plans_answers(&c);
    if (!rc) rc = test_growth(&c);
    if (!rc) {
        char del[400];
        snprintf(del, sizeof(del), "DELETE FROM utxo_set WHERE owner IN "
                 "('%s', '%s')", OWNER, DECOY);
        if (run_sql(c.w->db, del) != 0 ||
            q1(c.w->db, "SELECT COUNT(*) FROM utxo_set") != 0 ||
            nodus_witness_v2_supply_check(c.w) != 0) {
            fprintf(stderr, "test_utxo_owner_index: cleanup check failed\n");
            rc = 1;
        } else {
            g_checks++;
        }
    }
    v2x_chain_close(&c);
    if (rc) {
        fprintf(stderr, "test_utxo_owner_index: FAILED\n");
        return 1;
    }
    printf("test_utxo_owner_index: %d checks passed\n", g_checks);
    return 0;
}
