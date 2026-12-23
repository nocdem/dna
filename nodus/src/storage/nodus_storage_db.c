/**
 * @file nodus_storage_db.c
 * @brief storage.db of the light storage node — contract in
 *        nodus_storage_db.h.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "storage/nodus_storage_db.h"
#include "storage/nodus_fs.h"

#include "crypto/utils/qgp_log.h"

#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LOG_TAG "NODUS_SDB"

struct nodus_sdb {
    sqlite3      *db;
    int           in_tx;
    sqlite3_stmt *st_hash_at;     /* cached for the segment build's loop   */
};

/* ── the schema ─────────────────────────────────────────────────────────── */

static const char *const SCHEMA_SQL[] = {
    "CREATE TABLE meta(key TEXT PRIMARY KEY, value BLOB NOT NULL)",
    "CREATE TABLE block_hash(height INTEGER PRIMARY KEY, hash BLOB NOT NULL)",
    "CREATE TABLE segments(k INTEGER PRIMARY KEY, root BLOB NOT NULL, "
        "published_height INTEGER NOT NULL)",
    "CREATE TABLE chain_config(pos INTEGER PRIMARY KEY, "
        "param_id INTEGER NOT NULL, new_value INTEGER NOT NULL, "
        "effective_block INTEGER NOT NULL, commit_block INTEGER NOT NULL, "
        "proposal_nonce INTEGER NOT NULL)",
    "CREATE TABLE set_headers(epoch_start INTEGER PRIMARY KEY, "
        "set_hash BLOB NOT NULL)",
    "CREATE TABLE set_members(epoch_start INTEGER NOT NULL, "
        "pos INTEGER NOT NULL, fp BLOB NOT NULL, "
        "fail_streak INTEGER NOT NULL, grace_until INTEGER NOT NULL, "
        "PRIMARY KEY(epoch_start, pos))",
    "CREATE TABLE registry(fp BLOB PRIMARY KEY, state INTEGER NOT NULL, "
        "node_fp BLOB, payee_fp BLOB, bond INTEGER, status INTEGER, "
        "registered_height INTEGER, exit_height INTEGER, "
        "fail_streak INTEGER, grace_until INTEGER)",
    "CREATE TABLE member_keys(fp BLOB PRIMARY KEY, pk BLOB NOT NULL)",
    "CREATE TABLE files(k INTEGER PRIMARY KEY, root BLOB NOT NULL)",
    "CREATE TABLE proven(id INTEGER PRIMARY KEY, h INTEGER NOT NULL, "
        "header_height INTEGER NOT NULL, app_hash BLOB NOT NULL, "
        "epoch_length INTEGER NOT NULL, r_registry BLOB NOT NULL, "
        "r_sets BLOB NOT NULL, r_segments BLOB NOT NULL, "
        "r_chaincfg BLOB NOT NULL, r_stmem BLOB NOT NULL)"
};

const char *nodus_sdb_rc_name(nodus_sdb_rc_t rc) {
    switch (rc) {
    case NODUS_SDB_OK:              return "OK";
    case NODUS_SDB_CREATED:         return "CREATED";
    case NODUS_SDB_NONE:            return "NONE";
    case NODUS_SDB_ERR_ARG:         return "ERR_ARG";
    case NODUS_SDB_ERR_NOMEM:       return "ERR_NOMEM";
    case NODUS_SDB_ERR_DAMAGED:     return "ERR_DAMAGED";
    case NODUS_SDB_ERR_OTHER_CHAIN: return "ERR_OTHER_CHAIN";
    case NODUS_SDB_ERR_SCHEMA:      return "ERR_SCHEMA";
    case NODUS_SDB_ERR_IO:          return "ERR_IO";
    case NODUS_SDB_ERR_CONFLICT:    return "ERR_CONFLICT";
    }
    return "?";
}

/* A SQLite result as one of the kinds the header keeps apart. SQLITE_ERROR
 * is what a missing table or column answers: the file is not the schema this
 * program wrote. SQLITE_CONSTRAINT is the caller's data (a doubled key). */
static nodus_sdb_rc_t classify(int rc) {
    switch (rc & 0xff) {
    case SQLITE_OK:
    case SQLITE_DONE:
    case SQLITE_ROW:
        return NODUS_SDB_OK;
    case SQLITE_NOTADB:
    case SQLITE_CORRUPT:
    case SQLITE_ERROR:
    case SQLITE_MISMATCH:
        return NODUS_SDB_ERR_DAMAGED;
    case SQLITE_CONSTRAINT:
        return NODUS_SDB_ERR_ARG;
    case SQLITE_NOMEM:
        return NODUS_SDB_ERR_NOMEM;
    default:
        return NODUS_SDB_ERR_IO;
    }
}

static nodus_sdb_rc_t fail(const nodus_sdb_t *s, const char *what, int rc) {
    QGP_LOG_WARN(LOG_TAG, "%s: sqlite %d (%s)", what, rc,
                 s && s->db ? sqlite3_errmsg(s->db) : "no handle");
    return classify(rc);
}

static int exec(nodus_sdb_t *s, const char *sql) {
    return sqlite3_exec(s->db, sql, NULL, NULL, NULL);
}

/* u64 <-> the SQLite INTEGER with the same 64 bits. */
static sqlite3_int64 i64(uint64_t v) { return (sqlite3_int64)v; }

static int bind_blob(sqlite3_stmt *st, int i, const void *p, int n) {
    return sqlite3_bind_blob(st, i, p, n, SQLITE_TRANSIENT);
}

/* The column as exactly `n` bytes into `out`; 0 when it is a blob of that
 * length, -1 otherwise (the shape check every loader applies). */
static int col_blob(sqlite3_stmt *st, int i, void *out, size_t n) {
    if (sqlite3_column_type(st, i) != SQLITE_BLOB ||
        (size_t)sqlite3_column_bytes(st, i) != n)
        return -1;
    if (n) memcpy(out, sqlite3_column_blob(st, i), n);
    return 0;
}

/* A numeric column: it must be a SQLite INTEGER (a TEXT or REAL value in a
 * numeric column is a file this program did not write, never a number) and,
 * where the chain bounds it, inside [lo, hi]. 0 / -1. */
static int col_int(sqlite3_stmt *st, int i, int64_t lo, int64_t hi, int64_t *out) {
    int64_t v;
    if (sqlite3_column_type(st, i) != SQLITE_INTEGER) return -1;
    v = (int64_t)sqlite3_column_int64(st, i);
    if (v < lo || v > hi) return -1;
    *out = v;
    return 0;
}

/* A u64 the chain defines: stored with the same 64 bits, so every INTEGER is
 * in range; only the type is checked. */
static int col_u64(sqlite3_stmt *st, int i, uint64_t *out) {
    int64_t v;
    if (col_int(st, i, INT64_MIN, INT64_MAX, &v) != 0) return -1;
    *out = (uint64_t)v;
    return 0;
}

/* What each table can hold, for the loaders (a table with more rows is not
 * one this program wrote):
 *  segments / files  one per payday segment, one a day at 4.7 s a block and
 *                    17 280 blocks: 2^22 is eleven thousand years
 *  chain_config      33 bytes a row, 17 rows live (plan 5.2 step 4), no
 *                    chain bound: 2^20
 *  sets              at most NODUS_SA_MAX_SETS frozen sets (nodus_storage_
 *                    assign.h), each of at most DNA_V2_STORAGE_SET_LIMIT_GEN6
 *                    members (ledger_roots_v2.h)
 *  registry          the keys asked in one proof: at most 128
 *                    (EVM_TRIE_PROOF_MAX_KEYS, evm_trie_proof.h:53)
 *  member_keys       merged across epochs and never dropped (put_keys), so
 *                    every node that was ever a member: 2^20 (a key is
 *                    2.6 KB: the bound is 2.7 GB of rows, far above 3 sets
 *                    of 1024) */
#define SDB_MAX_SEGMENTS   ((size_t)1 << 22)
#define SDB_MAX_FILES      SDB_MAX_SEGMENTS
#define SDB_MAX_CC         ((size_t)1 << 20)
#define SDB_MAX_SETS       ((size_t)NODUS_SA_MAX_SETS)
#define SDB_MAX_MEMBERS    ((size_t)DNA_V2_STORAGE_SET_LIMIT_GEN6)
#define SDB_MAX_REGISTRY   ((size_t)128)
#define SDB_MAX_KEYS       ((size_t)1 << 20)

/* Grow an array for one more element: `*cap * 2` and the byte size are
 * checked before realloc. 0 / -1 (nothing changed). */
static int grow(void **a, size_t *cap, size_t first, size_t elem) {
    size_t nc;
    void *g;
    if (*cap > SIZE_MAX / 2 / elem) return -1;
    nc = *cap ? *cap * 2 : first;
    g = realloc(*a, nc * elem);
    if (!g) return -1;
    *a = g;
    *cap = nc;
    return 0;
}

/* ── transactions ───────────────────────────────────────────────────────── */

nodus_sdb_rc_t nodus_sdb_begin(nodus_sdb_t *s) {
    if (!s) return NODUS_SDB_ERR_ARG;
    if (s->in_tx) return NODUS_SDB_ERR_ARG;
    int rc = exec(s, "BEGIN IMMEDIATE");
    if (rc != SQLITE_OK) return fail(s, "begin", rc);
    s->in_tx = 1;
    return NODUS_SDB_OK;
}

nodus_sdb_rc_t nodus_sdb_commit(nodus_sdb_t *s) {
    if (!s || !s->in_tx) return NODUS_SDB_ERR_ARG;
    int rc = exec(s, "COMMIT");
    if (rc != SQLITE_OK) {
        nodus_sdb_rc_t r = fail(s, "commit", rc);
        nodus_sdb_rollback(s);
        return r;
    }
    s->in_tx = 0;
    return NODUS_SDB_OK;
}

void nodus_sdb_rollback(nodus_sdb_t *s) {
    if (!s || !s->in_tx) return;
    (void)exec(s, "ROLLBACK");
    s->in_tx = 0;
}

/* The call's own transaction when the caller has none open. */
typedef struct { nodus_sdb_t *s; int own; } txn_t;

static nodus_sdb_rc_t txn_open(txn_t *t, nodus_sdb_t *s) {
    t->s = s;
    t->own = 0;
    if (!s) return NODUS_SDB_ERR_ARG;
    if (s->in_tx) return NODUS_SDB_OK;
    nodus_sdb_rc_t r = nodus_sdb_begin(s);
    if (r == NODUS_SDB_OK) t->own = 1;
    return r;
}

static nodus_sdb_rc_t txn_close(txn_t *t, nodus_sdb_rc_t r) {
    if (!t->own) return r;
    if (r == NODUS_SDB_OK || r == NODUS_SDB_NONE) {
        nodus_sdb_rc_t c = nodus_sdb_commit(t->s);
        return c == NODUS_SDB_OK ? r : c;
    }
    nodus_sdb_rollback(t->s);
    return r;
}

/* ── open / close ───────────────────────────────────────────────────────── */

static nodus_sdb_rc_t create_schema(nodus_sdb_t *s,
                                    const uint8_t chain_id[NODUS_SDB_CHAIN_ID_LEN]) {
    sqlite3_stmt *st = NULL;
    uint8_t schema[4] = { 0, 0, 0, (uint8_t)NODUS_SDB_SCHEMA };
    int rc = exec(s, "BEGIN IMMEDIATE");
    if (rc != SQLITE_OK) return fail(s, "create: begin", rc);
    for (size_t i = 0; i < sizeof(SCHEMA_SQL) / sizeof(SCHEMA_SQL[0]); i++) {
        rc = exec(s, SCHEMA_SQL[i]);
        if (rc != SQLITE_OK) goto err;
    }
    rc = sqlite3_prepare_v2(s->db, "INSERT INTO meta(key, value) "
                            "VALUES('schema', ?1), ('chain', ?2)", -1, &st,
                            NULL);
    if (rc != SQLITE_OK) goto err;
    bind_blob(st, 1, schema, sizeof(schema));
    bind_blob(st, 2, chain_id, NODUS_SDB_CHAIN_ID_LEN);
    rc = sqlite3_step(st);
    sqlite3_finalize(st);
    st = NULL;
    if (rc != SQLITE_DONE) goto err;
    rc = exec(s, "COMMIT");
    if (rc != SQLITE_OK) goto err;
    return NODUS_SDB_OK;
err: {
        nodus_sdb_rc_t r = fail(s, "create schema", rc);
        if (st) sqlite3_finalize(st);
        (void)exec(s, "ROLLBACK");
        return r;
    }
}

/* The columns of every table of SCHEMA_SQL, in order. A table that is
 * missing, or has other columns, is not one this program wrote. */
static const struct { const char *table, *cols; } TABLE_COLS[] = {
    { "meta",        "key,value" },
    { "block_hash",  "height,hash" },
    { "segments",    "k,root,published_height" },
    { "chain_config","pos,param_id,new_value,effective_block,commit_block,proposal_nonce" },
    { "set_headers", "epoch_start,set_hash" },
    { "set_members", "epoch_start,pos,fp,fail_streak,grace_until" },
    { "registry",    "fp,state,node_fp,payee_fp,bond,status,registered_height,"
                     "exit_height,fail_streak,grace_until" },
    { "member_keys", "fp,pk" },
    { "files",       "k,root" },
    { "proven",      "id,h,header_height,app_hash,epoch_length,r_registry,r_sets,"
                     "r_segments,r_chaincfg,r_stmem" },
};

static nodus_sdb_rc_t check_tables(nodus_sdb_t *s) {
    for (size_t t = 0; t < sizeof(TABLE_COLS) / sizeof(TABLE_COLS[0]); t++) {
        char sql[128], want[256];
        sqlite3_stmt *st = NULL;
        int rc;
        size_t off = 0;
        snprintf(sql, sizeof(sql),
                 "SELECT name FROM pragma_table_info('%s') ORDER BY cid",
                 TABLE_COLS[t].table);
        rc = sqlite3_prepare_v2(s->db, sql, -1, &st, NULL);
        if (rc != SQLITE_OK) return fail(s, "table shape", rc);
        want[0] = '\0';
        for (;;) {
            const unsigned char *nm;
            size_t nl;
            rc = sqlite3_step(st);
            if (rc == SQLITE_DONE) break;
            if (rc != SQLITE_ROW) {
                nodus_sdb_rc_t r = fail(s, "table shape", rc);
                sqlite3_finalize(st);
                return r;
            }
            nm = sqlite3_column_text(st, 0);
            nl = nm ? strlen((const char *)nm) : 0;
            if (off + nl + 2 >= sizeof(want)) { off = sizeof(want); break; }
            if (off) want[off++] = ',';
            memcpy(want + off, nm, nl);
            off += nl;
            want[off] = '\0';
        }
        sqlite3_finalize(st);
        if (off >= sizeof(want) || strcmp(want, TABLE_COLS[t].cols) != 0) {
            QGP_LOG_WARN(LOG_TAG, "table %s has the columns '%s', not the ones "
                         "this program wrote", TABLE_COLS[t].table, want);
            return NODUS_SDB_ERR_DAMAGED;           /* missing: no columns */
        }
    }
    return NODUS_SDB_OK;
}

/* An existing file: structure check, then schema number and chain id. */
static nodus_sdb_rc_t check_existing(nodus_sdb_t *s,
                                     const uint8_t chain_id[NODUS_SDB_CHAIN_ID_LEN]) {
    sqlite3_stmt *st = NULL;
    int rc = sqlite3_prepare_v2(s->db, "PRAGMA quick_check(1)", -1, &st, NULL);
    if (rc != SQLITE_OK) return fail(s, "quick_check", rc);
    rc = sqlite3_step(st);
    if (rc != SQLITE_ROW) {
        sqlite3_finalize(st);
        return fail(s, "quick_check", rc);
    }
    const unsigned char *t = sqlite3_column_text(st, 0);
    int ok = t && strcmp((const char *)t, "ok") == 0;
    sqlite3_finalize(st);
    if (!ok) {
        QGP_LOG_WARN(LOG_TAG, "storage.db: quick_check does not say ok");
        return NODUS_SDB_ERR_DAMAGED;
    }

    uint8_t schema[4];
    uint8_t chain[NODUS_SDB_CHAIN_ID_LEN];
    rc = sqlite3_prepare_v2(s->db, "SELECT value FROM meta WHERE key='schema'",
                            -1, &st, NULL);
    if (rc != SQLITE_OK) return fail(s, "meta schema", rc);
    rc = sqlite3_step(st);
    if (rc != SQLITE_ROW) {
        sqlite3_finalize(st);
        return rc == SQLITE_DONE ? NODUS_SDB_ERR_DAMAGED
                                 : fail(s, "meta schema", rc);
    }
    if (col_blob(st, 0, schema, sizeof(schema)) != 0) {
        sqlite3_finalize(st);
        return NODUS_SDB_ERR_DAMAGED;
    }
    sqlite3_finalize(st);
    if (schema[0] || schema[1] || schema[2] || schema[3] != NODUS_SDB_SCHEMA)
        return NODUS_SDB_ERR_SCHEMA;

    rc = sqlite3_prepare_v2(s->db, "SELECT value FROM meta WHERE key='chain'",
                            -1, &st, NULL);
    if (rc != SQLITE_OK) return fail(s, "meta chain", rc);
    rc = sqlite3_step(st);
    if (rc != SQLITE_ROW) {
        sqlite3_finalize(st);
        return rc == SQLITE_DONE ? NODUS_SDB_ERR_DAMAGED
                                 : fail(s, "meta chain", rc);
    }
    if (col_blob(st, 0, chain, sizeof(chain)) != 0) {
        sqlite3_finalize(st);
        return NODUS_SDB_ERR_DAMAGED;
    }
    sqlite3_finalize(st);
    if (memcmp(chain, chain_id, sizeof(chain)) != 0)
        return NODUS_SDB_ERR_OTHER_CHAIN;
    return check_tables(s);
}

nodus_sdb_rc_t nodus_sdb_open(const char *path,
                              const uint8_t chain_id[NODUS_SDB_CHAIN_ID_LEN],
                              nodus_sdb_t **out) {
    if (!path || !chain_id || !out) return NODUS_SDB_ERR_ARG;
    *out = NULL;
    nodus_sdb_t *s = calloc(1, sizeof(*s));
    if (!s) return NODUS_SDB_ERR_NOMEM;
    int rc = sqlite3_open_v2(path, &s->db,
                             SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL);
    if (rc != SQLITE_OK) {
        nodus_sdb_rc_t r = fail(s, "open", rc);
        if (r == NODUS_SDB_ERR_DAMAGED) r = NODUS_SDB_ERR_IO;  /* no file read yet */
        sqlite3_close(s->db);
        free(s);
        return r;
    }
    sqlite3_busy_timeout(s->db, 0);
    rc = exec(s, "PRAGMA synchronous=FULL");
    nodus_sdb_rc_t r = rc == SQLITE_OK ? NODUS_SDB_OK : fail(s, "pragma", rc);

    /* No tables at all: no file, or an empty one — a new database. */
    int fresh = 0;
    if (r == NODUS_SDB_OK) {
        sqlite3_stmt *st = NULL;
        rc = sqlite3_prepare_v2(s->db, "SELECT count(*) FROM sqlite_master",
                                -1, &st, NULL);
        if (rc == SQLITE_OK) rc = sqlite3_step(st);
        if (rc == SQLITE_ROW) fresh = sqlite3_column_int64(st, 0) == 0;
        else r = fail(s, "sqlite_master", rc);
        if (st) sqlite3_finalize(st);
    }
    if (r == NODUS_SDB_OK) {
        if (fresh) {
            r = create_schema(s, chain_id);
            if (r == NODUS_SDB_OK) r = NODUS_SDB_CREATED;
        } else {
            r = check_existing(s, chain_id);
        }
    }
    if (r != NODUS_SDB_OK && r != NODUS_SDB_CREATED) {
        sqlite3_close(s->db);
        free(s);
        return r;
    }
    *out = s;
    return r;
}

void nodus_sdb_close(nodus_sdb_t *s) {
    if (!s) return;
    if (s->in_tx) nodus_sdb_rollback(s);
    if (s->st_hash_at) sqlite3_finalize(s->st_hash_at);
    if (s->db) sqlite3_close(s->db);
    free(s);
}

int nodus_sdb_delete(const char *path) {
    char j[1024];
    if (!path) return -1;
    if (nodus_fs_unlink_if_exists(path) != 0) return -1;
    if (snprintf(j, sizeof(j), "%s-journal", path) >= (int)sizeof(j)) return -1;
    return nodus_fs_unlink_if_exists(j);
}

/* ── small statement helpers ────────────────────────────────────────────── */

static nodus_sdb_rc_t prep(nodus_sdb_t *s, const char *sql, sqlite3_stmt **st) {
    int rc = sqlite3_prepare_v2(s->db, sql, -1, st, NULL);
    return rc == SQLITE_OK ? NODUS_SDB_OK : fail(s, sql, rc);
}

/* ── proven ─────────────────────────────────────────────────────────────── */

nodus_sdb_rc_t nodus_sdb_put_proven(nodus_sdb_t *s, const nodus_sdb_proven_t *p) {
    if (!s || !p) return NODUS_SDB_ERR_ARG;
    txn_t t;
    nodus_sdb_rc_t r = txn_open(&t, s);
    if (r != NODUS_SDB_OK) return r;
    sqlite3_stmt *st = NULL;
    r = prep(s, "INSERT OR REPLACE INTO proven(id, h, header_height, app_hash, "
             "epoch_length, r_registry, r_sets, r_segments, r_chaincfg, "
             "r_stmem) VALUES(1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)", &st);
    if (r == NODUS_SDB_OK) {
        sqlite3_bind_int64(st, 1, i64(p->h));
        sqlite3_bind_int64(st, 2, i64(p->header_height));
        bind_blob(st, 3, p->app_hash, 64);
        sqlite3_bind_int64(st, 4, i64(p->epoch_length));
        bind_blob(st, 5, p->roots.registry, 64);
        bind_blob(st, 6, p->roots.sets, 64);
        bind_blob(st, 7, p->roots.segments, 64);
        bind_blob(st, 8, p->roots.chaincfg, 64);
        bind_blob(st, 9, p->roots.stmem, 64);
        int rc = sqlite3_step(st);
        if (rc != SQLITE_DONE) r = fail(s, "put proven", rc);
        sqlite3_finalize(st);
    }
    return txn_close(&t, r);
}

nodus_sdb_rc_t nodus_sdb_get_proven(nodus_sdb_t *s, nodus_sdb_proven_t *p) {
    if (!s || !p) return NODUS_SDB_ERR_ARG;
    sqlite3_stmt *st = NULL;
    nodus_sdb_rc_t r = prep(s, "SELECT h, header_height, app_hash, "
                            "epoch_length, r_registry, r_sets, r_segments, "
                            "r_chaincfg, r_stmem FROM proven WHERE id=1", &st);
    if (r != NODUS_SDB_OK) return r;
    int rc = sqlite3_step(st);
    if (rc == SQLITE_DONE) {
        sqlite3_finalize(st);
        return NODUS_SDB_NONE;
    }
    if (rc != SQLITE_ROW) {
        r = fail(s, "get proven", rc);
        sqlite3_finalize(st);
        return r;
    }
    if (col_u64(st, 0, &p->h) || col_u64(st, 1, &p->header_height) ||
        col_u64(st, 3, &p->epoch_length) ||
        col_blob(st, 2, p->app_hash, 64) || col_blob(st, 4, p->roots.registry, 64) ||
        col_blob(st, 5, p->roots.sets, 64) ||
        col_blob(st, 6, p->roots.segments, 64) ||
        col_blob(st, 7, p->roots.chaincfg, 64) ||
        col_blob(st, 8, p->roots.stmem, 64))
        r = NODUS_SDB_ERR_DAMAGED;
    sqlite3_finalize(st);
    return r;
}

/* ── segments ───────────────────────────────────────────────────────────── */

nodus_sdb_rc_t nodus_sdb_put_segments(nodus_sdb_t *s, const nodus_sa_segment_t *seg,
                                      size_t n) {
    if (!s || (n && !seg) || n > SDB_MAX_SEGMENTS) return NODUS_SDB_ERR_ARG;
    txn_t t;
    nodus_sdb_rc_t r = txn_open(&t, s);
    if (r != NODUS_SDB_OK) return r;
    int rc = exec(s, "DELETE FROM segments");
    if (rc != SQLITE_OK) r = fail(s, "clear segments", rc);
    sqlite3_stmt *st = NULL;
    if (r == NODUS_SDB_OK)
        r = prep(s, "INSERT INTO segments(k, root, published_height) "
                 "VALUES(?1, ?2, ?3)", &st);
    for (size_t i = 0; r == NODUS_SDB_OK && i < n; i++) {
        sqlite3_reset(st);
        sqlite3_bind_int64(st, 1, i64(seg[i].k));
        bind_blob(st, 2, seg[i].root, 64);
        sqlite3_bind_int64(st, 3, i64(seg[i].published_height));
        rc = sqlite3_step(st);
        if (rc != SQLITE_DONE) r = fail(s, "put segment", rc);
    }
    if (st) sqlite3_finalize(st);
    return txn_close(&t, r);
}

nodus_sdb_rc_t nodus_sdb_get_segments(nodus_sdb_t *s, nodus_sa_segment_t **out,
                                      size_t *n_out) {
    if (!s || !out || !n_out) return NODUS_SDB_ERR_ARG;
    *out = NULL;
    *n_out = 0;
    sqlite3_stmt *st = NULL;
    nodus_sdb_rc_t r = prep(s, "SELECT k, root, published_height FROM segments "
                            "ORDER BY k", &st);
    if (r != NODUS_SDB_OK) return r;
    nodus_sa_segment_t *a = NULL;
    size_t n = 0, cap = 0;
    for (;;) {
        int rc = sqlite3_step(st);
        if (rc == SQLITE_DONE) break;
        if (rc != SQLITE_ROW) { r = fail(s, "get segments", rc); break; }
        if (n >= SDB_MAX_SEGMENTS) { r = NODUS_SDB_ERR_DAMAGED; break; }
        if (n == cap && grow((void **)&a, &cap, 64, sizeof(*a)) != 0) {
            r = NODUS_SDB_ERR_NOMEM;
            break;
        }
        if (col_u64(st, 0, &a[n].k) != 0 || col_u64(st, 2, &a[n].published_height) != 0 ||
            col_blob(st, 1, a[n].root, 64) != 0) { r = NODUS_SDB_ERR_DAMAGED; break; }
        n++;
    }
    sqlite3_finalize(st);
    if (r != NODUS_SDB_OK) { free(a); return r; }
    *out = a;
    *n_out = n;
    return NODUS_SDB_OK;
}

/* ── chain config ───────────────────────────────────────────────────────── */

nodus_sdb_rc_t nodus_sdb_put_chain_config(nodus_sdb_t *s, const nodus_sa_cc_t *cc,
                                          size_t n) {
    if (!s || (n && !cc) || n > SDB_MAX_CC) return NODUS_SDB_ERR_ARG;
    txn_t t;
    nodus_sdb_rc_t r = txn_open(&t, s);
    if (r != NODUS_SDB_OK) return r;
    int rc = exec(s, "DELETE FROM chain_config");
    if (rc != SQLITE_OK) r = fail(s, "clear chain_config", rc);
    sqlite3_stmt *st = NULL;
    if (r == NODUS_SDB_OK)
        r = prep(s, "INSERT INTO chain_config(pos, param_id, new_value, "
                 "effective_block, commit_block, proposal_nonce) "
                 "VALUES(?1, ?2, ?3, ?4, ?5, ?6)", &st);
    for (size_t i = 0; r == NODUS_SDB_OK && i < n; i++) {
        sqlite3_reset(st);
        sqlite3_bind_int64(st, 1, (sqlite3_int64)i);
        sqlite3_bind_int64(st, 2, (sqlite3_int64)cc[i].param_id);
        sqlite3_bind_int64(st, 3, i64(cc[i].new_value));
        sqlite3_bind_int64(st, 4, i64(cc[i].effective_block));
        sqlite3_bind_int64(st, 5, i64(cc[i].commit_block));
        sqlite3_bind_int64(st, 6, i64(cc[i].proposal_nonce));
        rc = sqlite3_step(st);
        if (rc != SQLITE_DONE) r = fail(s, "put chain_config", rc);
    }
    if (st) sqlite3_finalize(st);
    return txn_close(&t, r);
}

nodus_sdb_rc_t nodus_sdb_get_chain_config(nodus_sdb_t *s, nodus_sa_cc_t **out,
                                          size_t *n_out) {
    if (!s || !out || !n_out) return NODUS_SDB_ERR_ARG;
    *out = NULL;
    *n_out = 0;
    sqlite3_stmt *st = NULL;
    nodus_sdb_rc_t r = prep(s, "SELECT param_id, new_value, effective_block, "
                            "commit_block, proposal_nonce, pos FROM chain_config "
                            "ORDER BY pos", &st);
    if (r != NODUS_SDB_OK) return r;
    nodus_sa_cc_t *a = NULL;
    size_t n = 0, cap = 0;
    for (;;) {
        int rc = sqlite3_step(st);
        int64_t pid, pos;
        if (rc == SQLITE_DONE) break;
        if (rc != SQLITE_ROW) { r = fail(s, "get chain_config", rc); break; }
        if (n >= SDB_MAX_CC) { r = NODUS_SDB_ERR_DAMAGED; break; }
        /* the positions are the list's order: 0, 1, 2 … without a gap */
        if (col_int(st, 5, 0, INT64_MAX, &pos) != 0 || (uint64_t)pos != n ||
            col_int(st, 0, 0, 255, &pid) != 0) { r = NODUS_SDB_ERR_DAMAGED; break; }
        if (n == cap && grow((void **)&a, &cap, 32, sizeof(*a)) != 0) {
            r = NODUS_SDB_ERR_NOMEM;
            break;
        }
        a[n].param_id = (uint8_t)pid;
        if (col_u64(st, 1, &a[n].new_value) != 0 ||
            col_u64(st, 2, &a[n].effective_block) != 0 ||
            col_u64(st, 3, &a[n].commit_block) != 0 ||
            col_u64(st, 4, &a[n].proposal_nonce) != 0) { r = NODUS_SDB_ERR_DAMAGED; break; }
        n++;
    }
    sqlite3_finalize(st);
    if (r != NODUS_SDB_OK) { free(a); return r; }
    *out = a;
    *n_out = n;
    return NODUS_SDB_OK;
}

/* ── sets ───────────────────────────────────────────────────────────────── */

void nodus_sdb_sets_free(nodus_sa_set_t *sets, size_t n) {
    if (!sets) return;
    for (size_t i = 0; i < n; i++) {
        free(sets[i].fp);
        free(sets[i].fail_streak);
        free(sets[i].grace_until);
    }
    free(sets);
}

nodus_sdb_rc_t nodus_sdb_put_sets(nodus_sdb_t *s, const nodus_sa_set_t *sets,
                                  size_t n) {
    if (!s || (n && !sets) || n > SDB_MAX_SETS) return NODUS_SDB_ERR_ARG;
    for (size_t i = 0; i < n; i++)
        if (sets[i].n > SDB_MAX_MEMBERS ||
            (sets[i].n && (!sets[i].fp || !sets[i].fail_streak ||
                           !sets[i].grace_until)))
            return NODUS_SDB_ERR_ARG;
    txn_t t;
    nodus_sdb_rc_t r = txn_open(&t, s);
    if (r != NODUS_SDB_OK) return r;
    int rc = exec(s, "DELETE FROM set_members");
    if (rc == SQLITE_OK) rc = exec(s, "DELETE FROM set_headers");
    if (rc != SQLITE_OK) r = fail(s, "clear sets", rc);
    sqlite3_stmt *sh = NULL, *sm = NULL;
    if (r == NODUS_SDB_OK)
        r = prep(s, "INSERT INTO set_headers(epoch_start, set_hash) "
                 "VALUES(?1, ?2)", &sh);
    if (r == NODUS_SDB_OK)
        r = prep(s, "INSERT INTO set_members(epoch_start, pos, fp, "
                 "fail_streak, grace_until) VALUES(?1, ?2, ?3, ?4, ?5)", &sm);
    for (size_t i = 0; r == NODUS_SDB_OK && i < n; i++) {
        sqlite3_reset(sh);
        sqlite3_bind_int64(sh, 1, i64(sets[i].epoch_start));
        bind_blob(sh, 2, sets[i].set_hash, 64);
        rc = sqlite3_step(sh);
        if (rc != SQLITE_DONE) { r = fail(s, "put set header", rc); break; }
        for (size_t j = 0; j < sets[i].n; j++) {
            sqlite3_reset(sm);
            sqlite3_bind_int64(sm, 1, i64(sets[i].epoch_start));
            sqlite3_bind_int64(sm, 2, (sqlite3_int64)j);
            bind_blob(sm, 3, sets[i].fp[j], 64);
            sqlite3_bind_int64(sm, 4, (sqlite3_int64)sets[i].fail_streak[j]);
            sqlite3_bind_int64(sm, 5, i64(sets[i].grace_until[j]));
            rc = sqlite3_step(sm);
            if (rc != SQLITE_DONE) { r = fail(s, "put set member", rc); break; }
        }
    }
    if (sh) sqlite3_finalize(sh);
    if (sm) sqlite3_finalize(sm);
    return txn_close(&t, r);
}

nodus_sdb_rc_t nodus_sdb_get_sets(nodus_sdb_t *s, nodus_sa_set_t **out,
                                  size_t *n_out) {
    if (!s || !out || !n_out) return NODUS_SDB_ERR_ARG;
    *out = NULL;
    *n_out = 0;
    sqlite3_stmt *sh = NULL, *sc = NULL, *sm = NULL;
    nodus_sdb_rc_t r = prep(s, "SELECT epoch_start, set_hash FROM set_headers "
                            "ORDER BY epoch_start", &sh);
    if (r == NODUS_SDB_OK)
        r = prep(s, "SELECT count(*) FROM set_members WHERE epoch_start=?1", &sc);
    if (r == NODUS_SDB_OK)
        r = prep(s, "SELECT pos, fp, fail_streak, grace_until FROM "
                 "set_members WHERE epoch_start=?1 ORDER BY pos", &sm);
    nodus_sa_set_t *a = NULL;
    size_t n = 0, cap = 0;
    while (r == NODUS_SDB_OK) {
        int rc = sqlite3_step(sh);
        if (rc == SQLITE_DONE) break;
        if (rc != SQLITE_ROW) { r = fail(s, "get set headers", rc); break; }
        if (n >= SDB_MAX_SETS) { r = NODUS_SDB_ERR_DAMAGED; break; }
        if (n == cap && grow((void **)&a, &cap, 4, sizeof(*a)) != 0) {
            r = NODUS_SDB_ERR_NOMEM;
            break;
        }
        nodus_sa_set_t *e = &a[n];
        memset(e, 0, sizeof(*e));
        n++;                       /* counted at once: freed on any error */
        if (col_u64(sh, 0, &e->epoch_start) != 0 ||
            col_blob(sh, 1, e->set_hash, 64) != 0) { r = NODUS_SDB_ERR_DAMAGED; break; }

        sqlite3_reset(sc);
        sqlite3_bind_int64(sc, 1, i64(e->epoch_start));
        rc = sqlite3_step(sc);
        if (rc != SQLITE_ROW) { r = fail(s, "count set members", rc); break; }
        int64_t cnt;
        if (col_int(sc, 0, 0, (int64_t)SDB_MAX_MEMBERS, &cnt) != 0) {
            r = NODUS_SDB_ERR_DAMAGED;
            break;
        }
        if (cnt == 0) continue;
        e->fp = calloc((size_t)cnt, 64);
        e->fail_streak = calloc((size_t)cnt, sizeof(uint32_t));
        e->grace_until = calloc((size_t)cnt, sizeof(uint64_t));
        if (!e->fp || !e->fail_streak || !e->grace_until) { r = NODUS_SDB_ERR_NOMEM; break; }

        sqlite3_reset(sm);
        sqlite3_bind_int64(sm, 1, i64(e->epoch_start));
        for (int64_t j = 0; j < cnt; j++) {
            int64_t pos, fs;
            rc = sqlite3_step(sm);
            if (rc != SQLITE_ROW) { r = rc == SQLITE_DONE ? NODUS_SDB_ERR_DAMAGED
                                                          : fail(s, "get members", rc); break; }
            /* positions of one epoch: 0, 1, 2 … without a gap */
            if (col_int(sm, 0, 0, INT64_MAX, &pos) != 0 || pos != j ||
                col_int(sm, 2, 0, 0xffffffffLL, &fs) != 0 ||
                col_blob(sm, 1, e->fp[j], 64) != 0 ||
                col_u64(sm, 3, &e->grace_until[j]) != 0) { r = NODUS_SDB_ERR_DAMAGED; break; }
            e->fail_streak[j] = (uint32_t)fs;
            e->n++;
        }
        if (r != NODUS_SDB_OK) break;
    }
    if (sh) sqlite3_finalize(sh);
    if (sc) sqlite3_finalize(sc);
    if (sm) sqlite3_finalize(sm);
    if (r != NODUS_SDB_OK) { nodus_sdb_sets_free(a, n); return r; }
    *out = a;
    *n_out = n;
    return NODUS_SDB_OK;
}

/* ── registry ───────────────────────────────────────────────────────────── */

nodus_sdb_rc_t nodus_sdb_put_registry(nodus_sdb_t *s, const nodus_sa_reg_t *reg,
                                      size_t n) {
    if (!s || (n && !reg) || n > SDB_MAX_REGISTRY) return NODUS_SDB_ERR_ARG;
    for (size_t i = 0; i < n; i++)
        if (reg[i].state != NODUS_SA_REG_NOT_REGISTERED &&
            reg[i].state != NODUS_SA_REG_PROVEN &&
            reg[i].state != NODUS_SA_REG_UNKNOWN)
            return NODUS_SDB_ERR_ARG;
    txn_t t;
    nodus_sdb_rc_t r = txn_open(&t, s);
    if (r != NODUS_SDB_OK) return r;
    int rc = exec(s, "DELETE FROM registry");
    if (rc != SQLITE_OK) r = fail(s, "clear registry", rc);
    sqlite3_stmt *st = NULL;
    if (r == NODUS_SDB_OK)
        r = prep(s, "INSERT INTO registry(fp, state, node_fp, payee_fp, bond, "
                 "status, registered_height, exit_height, fail_streak, "
                 "grace_until) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                 &st);
    for (size_t i = 0; r == NODUS_SDB_OK && i < n; i++) {
        const dna_v2_storage_node_row_t *w = &reg[i].row;
        sqlite3_reset(st);
        sqlite3_clear_bindings(st);
        bind_blob(st, 1, reg[i].fp, 64);
        sqlite3_bind_int64(st, 2, (sqlite3_int64)reg[i].state);
        if (reg[i].state == NODUS_SA_REG_PROVEN) {
            bind_blob(st, 3, w->node_fp, 64);
            bind_blob(st, 4, w->payee_fp, 64);
            sqlite3_bind_int64(st, 5, i64(w->bond));
            sqlite3_bind_int64(st, 6, (sqlite3_int64)w->status);
            sqlite3_bind_int64(st, 7, i64(w->registered_height));
            sqlite3_bind_int64(st, 8, i64(w->exit_height));
            sqlite3_bind_int64(st, 9, (sqlite3_int64)w->fail_streak);
            sqlite3_bind_int64(st, 10, i64(w->grace_until));
        }
        rc = sqlite3_step(st);
        if (rc != SQLITE_DONE) r = fail(s, "put registry", rc);
    }
    if (st) sqlite3_finalize(st);
    return txn_close(&t, r);
}

nodus_sdb_rc_t nodus_sdb_get_registry(nodus_sdb_t *s, nodus_sa_reg_t **out,
                                      size_t *n_out) {
    if (!s || !out || !n_out) return NODUS_SDB_ERR_ARG;
    *out = NULL;
    *n_out = 0;
    sqlite3_stmt *st = NULL;
    nodus_sdb_rc_t r = prep(s, "SELECT fp, state, node_fp, payee_fp, bond, "
                            "status, registered_height, exit_height, "
                            "fail_streak, grace_until FROM registry ORDER BY fp",
                            &st);
    if (r != NODUS_SDB_OK) return r;
    nodus_sa_reg_t *a = NULL;
    size_t n = 0, cap = 0;
    for (;;) {
        int rc = sqlite3_step(st);
        if (rc == SQLITE_DONE) break;
        if (rc != SQLITE_ROW) { r = fail(s, "get registry", rc); break; }
        int64_t state;
        if (n >= SDB_MAX_REGISTRY) { r = NODUS_SDB_ERR_DAMAGED; break; }
        if (col_int(st, 1, 0, 255, &state) != 0 ||
            (state != NODUS_SA_REG_NOT_REGISTERED && state != NODUS_SA_REG_PROVEN &&
             state != NODUS_SA_REG_UNKNOWN)) { r = NODUS_SDB_ERR_DAMAGED; break; }
        if (n == cap && grow((void **)&a, &cap, 32, sizeof(*a)) != 0) {
            r = NODUS_SDB_ERR_NOMEM;
            break;
        }
        nodus_sa_reg_t *e = &a[n];
        memset(e, 0, sizeof(*e));
        if (col_blob(st, 0, e->fp, 64) != 0) { r = NODUS_SDB_ERR_DAMAGED; break; }
        e->state = (nodus_sa_reg_state_t)state;
        if (state == NODUS_SA_REG_PROVEN) {
            int64_t stt, fs;
            if (col_blob(st, 2, e->row.node_fp, 64) != 0 ||
                col_blob(st, 3, e->row.payee_fp, 64) != 0 ||
                col_int(st, 5, 0, 255, &stt) != 0 ||
                col_int(st, 8, 0, 0xffffffffLL, &fs) != 0 ||
                col_u64(st, 4, &e->row.bond) != 0 ||
                col_u64(st, 6, &e->row.registered_height) != 0 ||
                col_u64(st, 7, &e->row.exit_height) != 0 ||
                col_u64(st, 9, &e->row.grace_until) != 0) {
                r = NODUS_SDB_ERR_DAMAGED;
                break;
            }
            e->row.status = (uint8_t)stt;
            e->row.fail_streak = (uint32_t)fs;
        }
        n++;
    }
    sqlite3_finalize(st);
    if (r != NODUS_SDB_OK) { free(a); return r; }
    *out = a;
    *n_out = n;
    return NODUS_SDB_OK;
}

/* ── member keys ────────────────────────────────────────────────────────── */

nodus_sdb_rc_t nodus_sdb_put_keys(nodus_sdb_t *s, const nodus_sa_key_t *keys,
                                  size_t n) {
    if (!s || (n && !keys)) return NODUS_SDB_ERR_ARG;
    txn_t t;
    nodus_sdb_rc_t r = txn_open(&t, s);
    if (r != NODUS_SDB_OK) return r;
    sqlite3_stmt *st = NULL;
    r = prep(s, "INSERT OR REPLACE INTO member_keys(fp, pk) VALUES(?1, ?2)", &st);
    for (size_t i = 0; r == NODUS_SDB_OK && i < n; i++) {
        sqlite3_reset(st);
        bind_blob(st, 1, keys[i].fp, 64);
        bind_blob(st, 2, keys[i].pk, DNAC_PUBKEY_SIZE);
        int rc = sqlite3_step(st);
        if (rc != SQLITE_DONE) r = fail(s, "put key", rc);
    }
    if (st) sqlite3_finalize(st);
    return txn_close(&t, r);
}

nodus_sdb_rc_t nodus_sdb_get_keys(nodus_sdb_t *s, nodus_sa_key_t **out,
                                  size_t *n_out) {
    if (!s || !out || !n_out) return NODUS_SDB_ERR_ARG;
    *out = NULL;
    *n_out = 0;
    sqlite3_stmt *st = NULL;
    nodus_sdb_rc_t r = prep(s, "SELECT fp, pk FROM member_keys ORDER BY fp", &st);
    if (r != NODUS_SDB_OK) return r;
    nodus_sa_key_t *a = NULL;
    size_t n = 0, cap = 0;
    for (;;) {
        int rc = sqlite3_step(st);
        if (rc == SQLITE_DONE) break;
        if (rc != SQLITE_ROW) { r = fail(s, "get keys", rc); break; }
        if (n >= SDB_MAX_KEYS) { r = NODUS_SDB_ERR_DAMAGED; break; }
        if (n == cap && grow((void **)&a, &cap, 64, sizeof(*a)) != 0) {
            r = NODUS_SDB_ERR_NOMEM;
            break;
        }
        if (col_blob(st, 0, a[n].fp, 64) != 0 ||
            col_blob(st, 1, a[n].pk, DNAC_PUBKEY_SIZE) != 0) {
            r = NODUS_SDB_ERR_DAMAGED;
            break;
        }
        n++;
    }
    sqlite3_finalize(st);
    if (r != NODUS_SDB_OK) { free(a); return r; }
    *out = a;
    *n_out = n;
    return NODUS_SDB_OK;
}

/* ── a whole context ────────────────────────────────────────────────────── */

nodus_sdb_rc_t nodus_sdb_store_context(nodus_sdb_t *s, const nodus_sa_ctx_t *c) {
    if (!s || !c) return NODUS_SDB_ERR_ARG;
    txn_t t;
    nodus_sdb_rc_t r = txn_open(&t, s);
    if (r != NODUS_SDB_OK) return r;

    nodus_sdb_proven_t p;
    memset(&p, 0, sizeof(p));
    p.h = c->h;
    p.header_height = c->h + 1;
    memcpy(p.app_hash, c->app_hash, 64);
    p.epoch_length = c->epoch_length;
    p.roots = c->roots;

    nodus_sa_set_t sets[2];
    size_t ns = 0;
    if (c->have_set_prev) sets[ns++] = c->set_prev;   /* H - E < H: ascending */
    if (c->have_set_h)    sets[ns++] = c->set_h;

    r = nodus_sdb_put_proven(s, &p);
    if (r == NODUS_SDB_OK) r = nodus_sdb_put_segments(s, c->seg, c->n_seg);
    if (r == NODUS_SDB_OK) r = nodus_sdb_put_chain_config(s, c->cc, c->n_cc);
    if (r == NODUS_SDB_OK) r = nodus_sdb_put_sets(s, sets, ns);
    if (r == NODUS_SDB_OK) r = nodus_sdb_put_keys(s, c->keys, c->n_keys);
    if (r == NODUS_SDB_OK) r = nodus_sdb_put_registry(s, c->reg, c->n_reg);
    return txn_close(&t, r);
}

/* ── files this program completed ───────────────────────────────────────── */

nodus_sdb_rc_t nodus_sdb_put_file(nodus_sdb_t *s, uint64_t k,
                                  const uint8_t root[64]) {
    if (!s || !root || k == 0) return NODUS_SDB_ERR_ARG;
    txn_t t;
    nodus_sdb_rc_t r = txn_open(&t, s);
    if (r != NODUS_SDB_OK) return r;
    sqlite3_stmt *st = NULL;
    r = prep(s, "INSERT OR REPLACE INTO files(k, root) VALUES(?1, ?2)", &st);
    if (r == NODUS_SDB_OK) {
        sqlite3_bind_int64(st, 1, i64(k));
        bind_blob(st, 2, root, 64);
        int rc = sqlite3_step(st);
        if (rc != SQLITE_DONE) r = fail(s, "put file", rc);
        sqlite3_finalize(st);
    }
    return txn_close(&t, r);
}

nodus_sdb_rc_t nodus_sdb_get_file(nodus_sdb_t *s, uint64_t k, uint8_t root[64]) {
    if (!s || !root) return NODUS_SDB_ERR_ARG;
    sqlite3_stmt *st = NULL;
    nodus_sdb_rc_t r = prep(s, "SELECT root FROM files WHERE k=?1", &st);
    if (r != NODUS_SDB_OK) return r;
    sqlite3_bind_int64(st, 1, i64(k));
    int rc = sqlite3_step(st);
    if (rc == SQLITE_DONE) r = NODUS_SDB_NONE;
    else if (rc != SQLITE_ROW) r = fail(s, "get file", rc);
    else if (col_blob(st, 0, root, 64) != 0) r = NODUS_SDB_ERR_DAMAGED;
    sqlite3_finalize(st);
    return r;
}

nodus_sdb_rc_t nodus_sdb_del_file(nodus_sdb_t *s, uint64_t k) {
    if (!s) return NODUS_SDB_ERR_ARG;
    txn_t t;
    nodus_sdb_rc_t r = txn_open(&t, s);
    if (r != NODUS_SDB_OK) return r;
    sqlite3_stmt *st = NULL;
    r = prep(s, "DELETE FROM files WHERE k=?1", &st);
    if (r == NODUS_SDB_OK) {
        sqlite3_bind_int64(st, 1, i64(k));
        int rc = sqlite3_step(st);
        if (rc != SQLITE_DONE) r = fail(s, "del file", rc);
        sqlite3_finalize(st);
    }
    return txn_close(&t, r);
}

nodus_sdb_rc_t nodus_sdb_list_files(nodus_sdb_t *s, uint64_t **ks,
                                    uint8_t (**roots)[64], size_t *n_out) {
    if (!s || !ks || !roots || !n_out) return NODUS_SDB_ERR_ARG;
    *ks = NULL;
    *roots = NULL;
    *n_out = 0;
    sqlite3_stmt *st = NULL;
    nodus_sdb_rc_t r = prep(s, "SELECT k, root FROM files ORDER BY k", &st);
    if (r != NODUS_SDB_OK) return r;
    uint64_t *a = NULL;
    uint8_t (*b)[64] = NULL;
    size_t n = 0, cap = 0;
    for (;;) {
        int rc = sqlite3_step(st);
        if (rc == SQLITE_DONE) break;
        if (rc != SQLITE_ROW) { r = fail(s, "list files", rc); break; }
        if (n >= SDB_MAX_FILES) { r = NODUS_SDB_ERR_DAMAGED; break; }
        if (n == cap) {
            size_t cap_b = cap;
            if (grow((void **)&a, &cap, 16, sizeof(*a)) != 0 ||
                grow((void **)&b, &cap_b, 16, sizeof(*b)) != 0) {
                r = NODUS_SDB_ERR_NOMEM;
                break;
            }
        }
        if (col_u64(st, 0, &a[n]) != 0 || col_blob(st, 1, b[n], 64) != 0) {
            r = NODUS_SDB_ERR_DAMAGED;
            break;
        }
        n++;
    }
    sqlite3_finalize(st);
    if (r != NODUS_SDB_OK) { free(a); free(b); return r; }
    *ks = a;
    *roots = b;
    *n_out = n;
    return NODUS_SDB_OK;
}

/* ── block hashes ───────────────────────────────────────────────────────── */

nodus_sdb_rc_t nodus_sdb_put_hashes(nodus_sdb_t *s, uint64_t first,
                                    const uint8_t (*hashes)[64], size_t n) {
    if (!s || (n && !hashes)) return NODUS_SDB_ERR_ARG;
    if (n && first > UINT64_MAX - (uint64_t)n) return NODUS_SDB_ERR_ARG;
    txn_t t;
    nodus_sdb_rc_t r = txn_open(&t, s);
    if (r != NODUS_SDB_OK) return r;
    /* all of this call or none of it, also inside the caller's transaction */
    int rc0 = exec(s, "SAVEPOINT sdb_hashes");
    if (rc0 != SQLITE_OK) {
        r = fail(s, "savepoint", rc0);
        return txn_close(&t, r);
    }
    sqlite3_stmt *ins = NULL, *sel = NULL;
    r = prep(s, "INSERT OR IGNORE INTO block_hash(height, hash) VALUES(?1, ?2)", &ins);
    if (r == NODUS_SDB_OK)
        r = prep(s, "SELECT hash FROM block_hash WHERE height=?1", &sel);
    for (size_t i = 0; r == NODUS_SDB_OK && i < n; i++) {
        sqlite3_reset(ins);
        sqlite3_bind_int64(ins, 1, i64(first + i));
        bind_blob(ins, 2, hashes[i], 64);
        int rc = sqlite3_step(ins);
        if (rc != SQLITE_DONE) { r = fail(s, "put hash", rc); break; }
        if (sqlite3_changes(s->db) == 1) continue;
        /* the height was stored before: it must be the same hash */
        uint8_t have[64];
        sqlite3_reset(sel);
        sqlite3_bind_int64(sel, 1, i64(first + i));
        rc = sqlite3_step(sel);
        if (rc != SQLITE_ROW) { r = fail(s, "check hash", rc); break; }
        if (col_blob(sel, 0, have, 64) != 0) { r = NODUS_SDB_ERR_DAMAGED; break; }
        if (memcmp(have, hashes[i], 64) != 0) {
            QGP_LOG_WARN(LOG_TAG, "block hash at %llu differs from the stored one",
                         (unsigned long long)(first + i));
            r = NODUS_SDB_ERR_CONFLICT;
        }
    }
    if (ins) sqlite3_finalize(ins);
    if (sel) sqlite3_finalize(sel);
    if (r == NODUS_SDB_OK) {
        rc0 = exec(s, "RELEASE sdb_hashes");
        if (rc0 != SQLITE_OK) r = fail(s, "release", rc0);
    } else {
        (void)exec(s, "ROLLBACK TO sdb_hashes");
        (void)exec(s, "RELEASE sdb_hashes");
    }
    return txn_close(&t, r);
}

nodus_sdb_rc_t nodus_sdb_hash_at(nodus_sdb_t *s, uint64_t h, uint8_t out[64]) {
    if (!s || !out) return NODUS_SDB_ERR_ARG;
    if (!s->st_hash_at) {
        nodus_sdb_rc_t r = prep(s, "SELECT hash FROM block_hash WHERE height=?1",
                                &s->st_hash_at);
        if (r != NODUS_SDB_OK) return r;
    }
    sqlite3_reset(s->st_hash_at);
    sqlite3_bind_int64(s->st_hash_at, 1, i64(h));
    int rc = sqlite3_step(s->st_hash_at);
    nodus_sdb_rc_t r = NODUS_SDB_OK;
    if (rc == SQLITE_DONE) r = NODUS_SDB_NONE;
    else if (rc != SQLITE_ROW) r = fail(s, "hash_at", rc);
    else if (col_blob(s->st_hash_at, 0, out, 64) != 0) r = NODUS_SDB_ERR_DAMAGED;
    sqlite3_reset(s->st_hash_at);
    return r;
}

nodus_sdb_rc_t nodus_sdb_prune_hashes_below(nodus_sdb_t *s, uint64_t h) {
    if (!s) return NODUS_SDB_ERR_ARG;
    txn_t t;
    nodus_sdb_rc_t r = txn_open(&t, s);
    if (r != NODUS_SDB_OK) return r;
    sqlite3_stmt *st = NULL;
    r = prep(s, "DELETE FROM block_hash WHERE height < ?1", &st);
    if (r == NODUS_SDB_OK) {
        sqlite3_bind_int64(st, 1, i64(h));
        int rc = sqlite3_step(st);
        if (rc != SQLITE_DONE) r = fail(s, "prune hashes", rc);
        sqlite3_finalize(st);
    }
    return txn_close(&t, r);
}

/* 0 found, 1 absent, -1 fault — the contract of the segment build's source. */
static int sdb_hash_at_src(void *ctx, uint64_t h, uint8_t out[64]) {
    switch (nodus_sdb_hash_at((nodus_sdb_t *)ctx, h, out)) {
    case NODUS_SDB_OK:   return 0;
    case NODUS_SDB_NONE: return 1;
    default:             return -1;
    }
}

nodus_seg_hash_src_t nodus_sdb_hash_src(nodus_sdb_t *s) {
    nodus_seg_hash_src_t src;
    src.ctx = s;
    src.hash_at = sdb_hash_at_src;   /* a NULL db answers -1 every time */
    return src;
}
