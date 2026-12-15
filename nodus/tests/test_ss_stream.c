/**
 * @file nodus/tests/test_ss_stream.c
 * @brief State sync SS-1 / SS-4 codec, plan rows T-Z1 (byte identity), T-ATT
 *        (K24 item 3 attendance capture) and the decoder half of T-NEG
 *        (docs/plans/approved/2026-12-10-statesync.md §5.1.2, §5.1.5, §5.4.2,
 *        §6).
 *
 * ── WHAT IT PROVES ─────────────────────────────────────────────────────
 *  Two chains are derived from one seed (the T-RES fixture, included from
 *  test_ss_residual.c with SS_FIXTURE_LIB: seven real-key validators, the
 *  generation ladder to generation 8, real signature attendance in every
 *  block) and both are driven to the same epoch boundary S = 4E.
 *   T-ATT  after the boundary block (the digest, THEN the capture, THEN the
 *          reset) v2_attendance_prereset holds the pre-reset rows: its
 *          boundary_height is S, its digest equals the committed
 *          v2_attendance_epoch(S - E) row, at least one signed_count is
 *          non-zero (a capture placed after the reset would read all zeros)
 *          and the live v2_attendance rows equal it with signed_count reset
 *          and last_signed_height untouched.
 *   T-Z1   the snapshot stream of one chain, read twice through two FRESH
 *          read-only connections, is byte-identical; the stream of the twin
 *          chain is byte-identical too; the AD-3 chunk hashes, metadata and
 *          snapshot hash of the two streams agree.
 *   ROUND TRIP  the stream decoded into a schema-only database reproduces,
 *          table by table, exactly the streamed columns of every class A /
 *          A* table (D-columns excluded, v2_attendance from its pre-reset
 *          copy); the AD-7 records reach the host callback in hash order
 *          (a duplicate-vote item streamed, a light-client-attack item
 *          skipped by the host); an AD-9 record (a planted published segment
 *          whose rooted root the test computes) is verified by the decoder
 *          and a record with one flipped id is refused.
 *   T-NEG (decoder) each refusal is asserted by its REASON CODE: bad tag,
 *          column count, table order, unknown table, type byte, NULL where
 *          forbidden, length (exact bound and a declared 2^32-1 over a tiny
 *          payload), primary-key order, (no PENDING column is left: a zero
 *          host cap decodes), per-table row bound, whole-stream bound, a missing table, a
 *          half row at the end. The decoder's working memory is allocated in
 *          nss_dec_new, before any wire byte: the oversized-length case is
 *          refused from the 4 length bytes alone (the test feeds only the
 *          bytes up to the length and expects the refusal there).
 *
 * ── FLAGS vs ENVIRONMENT ───────────────────────────────────────────────
 *  Compile flags: NODUS_EVM_ENABLED (target registered only then);
 *  DNAC_EPOCH_LENGTH read from the build (720 production, 15 short epoch).
 *  No environment variable, no fault injection.
 *
 * ── WHAT IT LEAVES BEHIND ──────────────────────────────────────────────
 *  /tmp/test_ss_residual_* directories, removed on exit; a failed run
 *  leaves them.
 *
 * ── HOW IT CAN FALSELY PASS OR SKIP ────────────────────────────────────
 *  - "Twin chains agree" proves identity only for the state this fixture
 *    reaches: no light-client-attack evidence, no unspent pre-restore row
 *    (that is T-Z1's restored-vs-replaying half, in test_ss_roundtrip.c).
 *  - The round trip compares the streamed columns only; whether the
 *    restored node's roots equal the chain's is test_ss_roundtrip.c.
 *  - Tables empty in this fixture (pool notes, EVM rows) are covered by
 *    the grammar tests only; their length bounds are the writers' (catalog),
 *    pinned by test_ss_catalog.
 *  - The AD-7 / AD-9 rows are planted by SQL on the read chain after the
 *    twin comparison; they prove the codec, not the chain.
 *
 * Copyright (c) 2026 nocdem — SPDX-License-Identifier: Apache-2.0
 */

#define SS_FIXTURE_LIB 1
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#pragma GCC diagnostic ignored "-Wunused-variable"
#include "test_ss_residual.c"
#pragma GCC diagnostic pop

#include "witness/nodus_witness_ss_catalog.h"
#include "witness/nodus_witness_ss_stream.h"
#include "witness/nodus_witness_ss_producer.h"
#include "witness/nodus_witness_ss_tables.h"
#include <sys/stat.h>

static int g_bad;
#define CHECK(c, ...) do { if (!(c)) { g_bad++; \
    fprintf(stderr, "T-STREAM FAIL line %d: ", __LINE__); \
    fprintf(stderr, __VA_ARGS__); fprintf(stderr, "\n"); } } while (0)

/* ── a growable byte buffer as the stream sink ─────────────────────────── */
typedef struct { uint8_t *p; size_t n, cap; } buf_t;

static int buf_sink(void *ud, const uint8_t *p, size_t n) {
    buf_t *b = ud;
    if (b->n + n > b->cap) {
        size_t nc = b->cap ? b->cap : 4096;
        while (nc < b->n + n) nc *= 2;
        uint8_t *np = realloc(b->p, nc);
        if (!np) return -1;
        b->p = np; b->cap = nc;
    }
    memcpy(b->p + b->n, p, n);
    b->n += n;
    return 0;
}

/* ── DDL watch: counts statements that CREATE a node-local state sync table.
 * The boundary capture must find the tables created at database open and
 * never run DDL itself (plan §5.1.5; dispatch: no DDL in a boundary). ─── */
static int g_ss_ddl_seen;
static int ss_ddl_trace(unsigned t, void *c, void *p, void *x) {
    (void)t; (void)c; (void)p;
    const char *sql = x;
    if (sql && strstr(sql, "CREATE") &&
        (strstr(sql, "v2_attendance_prereset") ||
         strstr(sql, "v2_evidence_body_cache")))
        g_ss_ddl_seen++;
    return 0;
}

/* ── a fresh read-only connection on a fixture's database ────────────────── */
static sqlite3 *ro_open(fixture_t *fx) {
    const char *path = sqlite3_db_filename(fx->w->db, "main");
    sqlite3 *db = NULL;
    if (!path || sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL)
        != SQLITE_OK) {
        if (db) sqlite3_close(db);
        return NULL;
    }
    sqlite3_busy_timeout(db, 5000);
    return db;
}

/* evidence host: hashes whose first byte is 0xA0.. are duplicate-vote items
 * (body = "DV" ‖ hash[0..7]), 0xB0.. a light-client-attack item (skipped) */
static int ev_body(void *ud, const uint8_t hash[64], int64_t height,
                   uint8_t **body, size_t *len) {
    (void)ud; (void)height;
    if ((hash[0] & 0xF0) == 0xB0) return 0;
    uint8_t *b = malloc(10);
    if (!b) return -1;
    memcpy(b, "DV", 2); memcpy(b + 2, hash, 8);
    *body = b; *len = 10;
    return 1;
}

typedef struct { size_t bytes; uint8_t first_hash[64]; int seen0; } chunk_probe_t;
static int chunk_cb(void *ud, uint32_t index, const uint8_t *data, size_t len,
                    const uint8_t hash[64]) {
    chunk_probe_t *p = ud;
    (void)data;
    p->bytes += len;
    if (index == 0) { memcpy(p->first_hash, hash, 64); p->seen0 = 1; }
    return 0;
}

static int stream_of(sqlite3 *db, const nss_enc_params_t *p, buf_t *out) {
    nss_enc_host_t h = { NULL, ev_body };
    if (sqlite3_exec(db, "BEGIN", NULL, NULL, NULL) != SQLITE_OK) return -1;
    int rc = nodus_ss_encode(db, p, &h, buf_sink, out);
    sqlite3_exec(db, "COMMIT", NULL, NULL, NULL);
    return rc;
}

/* one unsigned integer from a read-only connection */
static int qdb_u64(sqlite3 *db, const char *sql, uint64_t *out) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return -1;
    int rc = sqlite3_step(st) == SQLITE_ROW ? 0 : -1;
    if (rc == 0) *out = (uint64_t)sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    return rc;
}

/* ── attendance helpers ───────────────────────────────────────────────── */
static int att_digest(sqlite3 *db, const char *table, uint64_t epoch_start,
                      uint8_t out[64], int *nrows, int *nonzero) {
    char sql[160];
    snprintf(sql, sizeof(sql), "SELECT voter_id, signed_count, "
             "last_signed_height FROM %s ORDER BY voter_id ASC", table);
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return -1;
    dna_v2_attendance_row_t rows[64];
    size_t n = 0;
    int nz = 0;
    while (sqlite3_step(st) == SQLITE_ROW && n < 64) {
        memcpy(rows[n].voter_id, sqlite3_column_blob(st, 0), 32);
        rows[n].signed_count = (uint64_t)sqlite3_column_int64(st, 1);
        rows[n].last_signed_height = (uint64_t)sqlite3_column_int64(st, 2);
        if (rows[n].signed_count) nz++;
        n++;
    }
    sqlite3_finalize(st);
    if (nrows) *nrows = (int)n;
    if (nonzero) *nonzero = nz;
    return dna_v2_attendance_digest(epoch_start, rows, n, out);
}

/* ── table comparison (the streamed columns only) ───────────────────────── */
static int cmp_tables(sqlite3 *a, const char *ta, sqlite3 *b, const char *tb,
                      const nodus_ss_table_t *t, uint64_t *rows) {
    char cols[600] = "";
    size_t o = 0, nc = 0, k = 0;
    for (size_t i = 0; i < t->ncols; i++) {
        if (!nodus_ss_role_is_streamed(t->cols[i].role)) continue;
        o += (size_t)snprintf(cols + o, sizeof(cols) - o, "%s%s",
                              nc ? "," : "", t->cols[i].name);
        nc++;
    }
    char ord[200] = "";
    o = 0;
    for (k = 1; k <= nc; k++)
        o += (size_t)snprintf(ord + o, sizeof(ord) - o, "%s%zu", k > 1 ? "," : "", k);
    char qa[900], qb[900];
    snprintf(qa, sizeof(qa), "SELECT %s FROM %s ORDER BY %s", cols, ta, ord);
    snprintf(qb, sizeof(qb), "SELECT %s FROM %s ORDER BY %s", cols, tb, ord);
    sqlite3_stmt *sa = NULL, *sb = NULL;
    if (sqlite3_prepare_v2(a, qa, -1, &sa, NULL) != SQLITE_OK ||
        sqlite3_prepare_v2(b, qb, -1, &sb, NULL) != SQLITE_OK) {
        fprintf(stderr, "cmp_tables %s: %s / %s\n", t->name,
                sqlite3_errmsg(a), sqlite3_errmsg(b));
        sqlite3_finalize(sa); sqlite3_finalize(sb);
        return -1;
    }
    int bad = 0;
    uint64_t n = 0;
    for (;;) {
        int ra = sqlite3_step(sa), rb = sqlite3_step(sb);
        if (ra != rb) { bad = 1; break; }
        if (ra != SQLITE_ROW) break;
        n++;
        for (size_t c = 0; c < nc && !bad; c++) {
            int ta_ = sqlite3_column_type(sa, (int)c);
            int tb_ = sqlite3_column_type(sb, (int)c);
            if (ta_ != tb_) { bad = 1; break; }
            if (ta_ == SQLITE_INTEGER) {
                if (sqlite3_column_int64(sa, (int)c) !=
                    sqlite3_column_int64(sb, (int)c)) bad = 1;
            } else if (ta_ == SQLITE_BLOB || ta_ == SQLITE_TEXT) {
                int la = sqlite3_column_bytes(sa, (int)c);
                int lb = sqlite3_column_bytes(sb, (int)c);
                const void *pa = ta_ == SQLITE_BLOB
                    ? sqlite3_column_blob(sa, (int)c)
                    : (const void *)sqlite3_column_text(sa, (int)c);
                const void *pb = ta_ == SQLITE_BLOB
                    ? sqlite3_column_blob(sb, (int)c)
                    : (const void *)sqlite3_column_text(sb, (int)c);
                if (la != lb || (la && memcmp(pa, pb, (size_t)la) != 0))
                    bad = 1;
            }
        }
        if (bad) break;
    }
    sqlite3_finalize(sa); sqlite3_finalize(sb);
    if (rows) *rows = n;
    return bad ? 1 : 0;
}

/* ── a schema-only restore database (what the restorer creates) ───────── */
static int fresh_schema(fixture_t *R, const char *tag) {
    if (fx_dir(R, tag) != 0) return -1;
    nodus_witness_t *w = R->w;
    w->cached_committee_epoch_start = UINT64_MAX;
    if (nodus_witness_create_chain_db(w, R->chain16) != 0) return -1;
    w->v2_successor = 1;
    if (nodus_witness_db_migrate_v2s20(w) != 0) return -1;
    if (nodus_chain_config_db_migrate(w) != 0) return -1;
    if (nodus_witness_db_migrate_v2s22(w) != 0) return -1;
    return 0;
}

/* ── the scan of a stream: table header / row offsets ──────────────────── */
typedef struct {
    size_t   hdr, first_row, end;
    uint32_t index, ncols;
    size_t   nrows;
    size_t   row_off[3];
} tscan_t;

static int scan_stream(const uint8_t *s, size_t n, tscan_t *t, size_t cap,
                       size_t *nt) {
    size_t off = 0, k = 0;
    while (off < n) {
        if (s[off] != 'N' || off + 24 > n) return -1;
        if (k >= cap) return -1;
        tscan_t *x = &t[k++];
        memset(x, 0, sizeof(*x));
        x->hdr = off;
        x->index = ((uint32_t)s[off + 16] << 24) | ((uint32_t)s[off + 17] << 16) |
                   ((uint32_t)s[off + 18] << 8) | s[off + 19];
        x->ncols = ((uint32_t)s[off + 20] << 24) | ((uint32_t)s[off + 21] << 16) |
                   ((uint32_t)s[off + 22] << 8) | s[off + 23];
        off += 24;
        x->first_row = off;
        if (x->index == NSS_SS_INDEX_AD9) { x->end = n; off = n; break; }
        while (off < n && s[off] != 'N') {
            if (x->nrows < 3) x->row_off[x->nrows] = off;
            for (uint32_t c = 0; c < x->ncols; c++) {
                if (off + 5 > n) return -1;
                uint32_t len = ((uint32_t)s[off + 1] << 24) |
                               ((uint32_t)s[off + 2] << 16) |
                               ((uint32_t)s[off + 3] << 8) | s[off + 4];
                off += 5 + len;
            }
            x->nrows++;
        }
        x->end = off;
    }
    *nt = k;
    return 0;
}

static int decode_all(fixture_t *R, const uint8_t *s, size_t n,
                      const nss_dec_limits_t *lim, const nss_dec_host_t *h,
                      size_t first_slice, int *finish_rc) {
    int err = 0;
    nss_dec_t *d = nss_dec_new(R->w->db, lim, h, &err);
    if (!d) return err ? err : NSS_DEC_LOCAL;
    int rc = 0;
    size_t off = 0;
    size_t slice = first_slice ? first_slice : 4093;
    while (off < n && rc == 0) {
        size_t take = n - off < slice ? n - off : slice;
        rc = nss_dec_feed(d, s + off, take);
        off += take;
        slice = 4093;
    }
    if (rc == 0) { *finish_rc = nss_dec_finish(d); rc = *finish_rc; }
    nss_dec_free(d);
    return rc;
}

static nss_dec_limits_t LIM = { 1ULL << 30, 1ULL << 20, 4096, 1u << 16 };

/* NEG: mutate a copy, decode into a fresh schema DB, expect `want` */
static void neg(const uint8_t *s, size_t n, const char *name, int want,
                void (*mut)(uint8_t *, const tscan_t *, size_t, size_t *),
                const tscan_t *ts, size_t nts, const nss_dec_limits_t *lim) {
    uint8_t *c = malloc(n + 8);
    size_t cn = n;
    memcpy(c, s, n);
    if (mut) mut(c, ts, nts, &cn);
    fixture_t R;
    if (fresh_schema(&R, "neg") != 0) {
        CHECK(0, "%s: schema-only database", name);
        free(c);
        return;
    }
    int fin = 0;
    int rc = decode_all(&R, c, cn, lim ? lim : &LIM, NULL, 7, &fin);
    CHECK(rc == want, "%s: refused with %s (%d), expected %s (%d)", name,
          nss_dec_err_name(rc), rc, nss_dec_err_name(want), want);
    if (rc == want)
        printf("T-NEG ok: %-34s -> %s\n", name, nss_dec_err_name(rc));
    fx_close(&R);
    free(c);
}

/* the first table with >= 2 rows whose first streamed column is a BLOB */
static const tscan_t *pick2(const tscan_t *ts, size_t nts, const uint8_t *s,
                            uint32_t *index_out) {
    for (size_t i = 0; i < nts; i++) {
        if (ts[i].index >= nss_stream_table_count() || ts[i].nrows < 2)
            continue;
        if (s[ts[i].first_row] != NSS_TYPE_BLOB) continue;
        *index_out = ts[i].index;
        return &ts[i];
    }
    return NULL;
}

static const tscan_t *g_pick;
static uint32_t g_pick_index;

static void m_tag(uint8_t *c, const tscan_t *ts, size_t n, size_t *cn) {
    (void)n; (void)cn; c[ts[0].hdr + 3] ^= 1;
}
static void m_ncols(uint8_t *c, const tscan_t *ts, size_t n, size_t *cn) {
    (void)n; (void)cn; c[ts[0].hdr + 23] += 1;
}
static void m_order(uint8_t *c, const tscan_t *ts, size_t n, size_t *cn) {
    (void)n; (void)cn; c[ts[1].hdr + 19] = c[ts[0].hdr + 19];   /* 1 -> 0 */
}
static void m_unknown(uint8_t *c, const tscan_t *ts, size_t n, size_t *cn) {
    (void)n; (void)cn;
    c[ts[0].hdr + 16] = 0; c[ts[0].hdr + 17] = 0;
    c[ts[0].hdr + 18] = 0x12; c[ts[0].hdr + 19] = 0x34;
}
static void m_type(uint8_t *c, const tscan_t *ts, size_t n, size_t *cn) {
    (void)ts; (void)n; (void)cn; c[g_pick->first_row] = NSS_TYPE_TEXT;
}
static void m_null(uint8_t *c, const tscan_t *ts, size_t n, size_t *cn) {
    (void)ts; (void)n; (void)cn; c[g_pick->first_row] = NSS_TYPE_NULL;
}
static void m_len(uint8_t *c, const tscan_t *ts, size_t n, size_t *cn) {
    (void)ts; (void)n; (void)cn;
    size_t o = g_pick->first_row + 1;           /* the length of column 0 */
    c[o + 3] ^= 1;                              /* 64 -> 65 or similar    */
}
static void m_huge(uint8_t *c, const tscan_t *ts, size_t n, size_t *cn) {
    (void)ts; (void)n; (void)cn;
    size_t o = g_pick->first_row + 1;
    c[o] = c[o + 1] = c[o + 2] = c[o + 3] = 0xFF;      /* 2^32 - 1 */
    *cn = o + 4;                                       /* a tiny payload */
}
static void m_swap(uint8_t *c, const tscan_t *ts, size_t n, size_t *cn) {
    (void)ts; (void)n; (void)cn;
    size_t r0 = g_pick->row_off[0], r1 = g_pick->row_off[1];
    size_t r2 = g_pick->nrows > 2 ? g_pick->row_off[2] : g_pick->end;
    size_t l0 = r1 - r0, l1 = r2 - r1;
    uint8_t *tmp = malloc(l0 + l1);
    memcpy(tmp, c + r0, l0);
    memcpy(tmp + l0, c + r1, l1);
    memcpy(c + r0, tmp + l0, l1);
    memcpy(c + r0 + l1, tmp, l0);
    free(tmp);
}
static void m_cut_table(uint8_t *c, const tscan_t *ts, size_t n, size_t *cn) {
    (void)c; (void)n; *cn = ts[5].hdr;
}
static void m_cut_row(uint8_t *c, const tscan_t *ts, size_t n, size_t *cn) {
    (void)c; (void)n; *cn = g_pick->first_row + 3;
}

/* ── AD-7 / AD-9 host collectors ─────────────────────────────────────── */
typedef struct { int n_ev, n_seg; uint8_t last_hash[64]; int ev_sorted;
                 uint64_t seg_k; } coll_t;
static int on_ev(void *ud, const uint8_t h[64], const uint8_t *b, size_t l) {
    coll_t *c = ud;
    if (c->n_ev && memcmp(c->last_hash, h, 64) >= 0) c->ev_sorted = 0;
    memcpy(c->last_hash, h, 64);
    if (l != 10 || memcmp(b, "DV", 2) != 0 || memcmp(b + 2, h, 8) != 0)
        return -1;
    c->n_ev++;
    return 0;
}
static int on_seg(void *ud, uint64_t k, const uint8_t *ids, size_t n) {
    coll_t *c = ud;
    (void)ids; (void)n;
    c->n_seg++; c->seg_k = k;
    return 0;
}

/* test_ss_roundtrip.c includes this file as a helper library
 * (SS_STREAM_LIB): the stream sink, read-only connections, the schema-only
 * restore database and the stream scanner. */
#ifndef SS_STREAM_LIB
int main(void) {
    fixture_t A, A2;
    uint64_t divh = 0;

    if (E_LEN < 8 || keys_make() != 0) { fprintf(stderr, "setup\n"); return 1; }
    g_aroot = calloc(LAST_H + 2, 64);
    if (!g_aroot) return 1;
    const uint64_t S = 4 * E_LEN;
    uint64_t iv = 0;

    printf("T-STREAM: E = %llu, S = %llu\n", (unsigned long long)E_LEN,
           (unsigned long long)S);
    if (fx_open(&A, "za") != 0 || fx_open(&A2, "zb") != 0) {
        fprintf(stderr, "T-STREAM FAIL: twin chains did not open\n");
        return 1;
    }
    if (nodus_witness_v2_payout_interval(A.w, &iv) != 0 || iv == 0) return 1;
    const uint64_t PAY = iv * E_LEN;
    /* the node-local tables exist right after open, before any block; no
     * statement that creates them runs while the chain is driven through
     * every boundary up to S */
    {
        uint64_t n_tab = 0;
        CHECK(qdb_u64(A.w->db, "SELECT COUNT(*) FROM sqlite_master WHERE "
                      "type = 'table' AND name IN ('v2_attendance_prereset', "
                      "'v2_evidence_body_cache')", &n_tab) == 0 && n_tab == 2,
              "both node-local tables exist at database open (got %llu)",
              (unsigned long long)n_tab);
        sqlite3_trace_v2(A.w->db, SQLITE_TRACE_STMT, ss_ddl_trace, NULL);
    }
    if (run(&A, NULL, H_MUT, S, PAY, &divh) != 0 ||
        run(&A2, NULL, H_MUT, S, PAY, &divh) != 0) {
        fprintf(stderr, "T-STREAM FAIL: the chains did not reach S\n");
        return 1;
    }
    sqlite3_trace_v2(A.w->db, 0, NULL, NULL);
    CHECK(g_ss_ddl_seen == 0,
          "no CREATE of a node-local state sync table ran while the chain "
          "was driven to S (saw %d) - the DDL belongs to database open",
          g_ss_ddl_seen);

    /* ── T-ATT ───────────────────────────────────────────────────────── */
    {
        sqlite3 *db = ro_open(&A);
        uint8_t want[64], got[64], dig[64];
        int n_pre = 0, nz_pre = 0, n_live = 0, nz_live = 0;
        CHECK(db != NULL, "read-only connection");
        sqlite3_stmt *st = NULL;
        int have = 0;
        if (sqlite3_prepare_v2(db, "SELECT digest FROM v2_attendance_epoch "
                               "WHERE epoch_start = ?1", -1, &st, NULL)
            == SQLITE_OK) {
            sqlite3_bind_int64(st, 1, (sqlite3_int64)(S - E_LEN));
            if (sqlite3_step(st) == SQLITE_ROW &&
                sqlite3_column_bytes(st, 0) == 64) {
                memcpy(want, sqlite3_column_blob(st, 0), 64);
                have = 1;
            }
        }
        sqlite3_finalize(st);
        CHECK(have, "the committed v2_attendance_epoch(S - E) row exists");
        CHECK(att_digest(db, "v2_attendance_prereset", S - E_LEN, got,
                         &n_pre, &nz_pre) == 0, "prereset digest");
        CHECK(have && memcmp(got, want, 64) == 0,
              "digest of the captured rows == committed epoch digest");
        CHECK(n_pre > 0 && nz_pre > 0,
              "captured rows exist and carry non-zero counts (%d rows, %d "
              "non-zero) - a capture after the reset would be all zeros",
              n_pre, nz_pre);
        uint64_t bh = 0;
        CHECK(qdb_u64(db, "SELECT COUNT(*) FROM v2_attendance_prereset WHERE "
                        "boundary_height <> " "0", &bh) == 0 && bh == (uint64_t)n_pre,
              "every captured row has a boundary height");
        CHECK(qdb_u64(db, "SELECT MIN(boundary_height) FROM "
                        "v2_attendance_prereset", &bh) == 0 && bh == S,
              "boundary_height is S (got %llu)", (unsigned long long)bh);
        CHECK(att_digest(db, "v2_attendance", S - E_LEN, dig, &n_live,
                         &nz_live) == 0, "live digest");
        CHECK(n_live == n_pre && nz_live == 0,
              "the live table has the same rows, every signed_count reset "
              "(%d rows, %d non-zero)", n_live, nz_live);
        uint64_t diff = 1;
        CHECK(qdb_u64(db, "SELECT COUNT(*) FROM v2_attendance a JOIN "
                        "v2_attendance_prereset p ON a.voter_id = p.voter_id "
                        "WHERE a.last_signed_height <> p.last_signed_height",
                    &diff) == 0 && diff == 0,
              "last_signed_height is untouched by the reset");
        sqlite3_close(db);
    }

    /* ── T-Z1: two fresh connections, then the twin chain ───────────── */
    nss_enc_params_t P = { 0 };
    buf_t s1 = { 0 }, s2 = { 0 }, s3 = { 0 };
    {
        sqlite3 *d1 = ro_open(&A), *d2 = ro_open(&A), *d3 = ro_open(&A2);
        CHECK(d1 && d2 && d3, "three read-only connections");
        CHECK(stream_of(d1, &P, &s1) == 0, "encode 1");
        CHECK(stream_of(d2, &P, &s2) == 0, "encode 2");
        CHECK(stream_of(d3, &P, &s3) == 0, "encode twin");
        CHECK(s1.n > 0 && s1.n == s2.n && memcmp(s1.p, s2.p, s1.n) == 0,
              "two fresh connections give identical bytes (%zu)", s1.n);
        CHECK(s1.n == s3.n && memcmp(s1.p, s3.p, s1.n) == 0,
              "the twin chain gives identical bytes (%zu vs %zu)", s1.n, s3.n);
        sqlite3_close(d1); sqlite3_close(d2); sqlite3_close(d3);
        printf("T-Z1: stream %zu bytes, %zu streamed tables\n", s1.n,
               nss_stream_table_count());
    }
    CHECK(s1.p != NULL, "stream exists");
    if (!s1.p) return 1;
    {   /* AD-3: the chunker over the two streams (chunk size 8192) */
        uint8_t hs[2][64];
        uint32_t cnt[2];
        for (int k = 0; k < 2; k++) {
            buf_t *s = k ? &s3 : &s1;
            chunk_probe_t pr = { 0 };
            nss_chunker_t *c = nss_chunker_new(8192, chunk_cb, &pr);
            CHECK(c != NULL, "chunker");
            if (!c) continue;
            CHECK(nss_chunker_write(c, s->p, s->n) == 0 &&
                  nss_chunker_finish(c) == 0, "chunking");
            cnt[k] = nss_chunker_count(c);
            CHECK(cnt[k] == (uint32_t)((s->n + 8191) / 8192),
                  "chunk count %u for %zu bytes", cnt[k], s->n);
            CHECK(nss_chunker_snapshot_hash(c, hs[k]) == 0, "snapshot hash");
            uint8_t *m = NULL; size_t ml = 0, bytes_seen = pr.bytes;
            CHECK(nss_chunker_metadata(c, &m, &ml) == 0 &&
                  ml == 4 + 64 * (size_t)cnt[k] &&
                  m[0] == 0 && m[1] == 0 &&
                  (((uint32_t)m[2] << 8) | m[3]) == (cnt[k] & 0xFFFF),
                  "metadata = u32 count || 64 * n hashes");
            free(m);
            CHECK(bytes_seen == s->n, "chunks cover the stream exactly");
            uint8_t first[64];
            CHECK(qgp_sha3_512(s->p, s->n < 8192 ? s->n : 8192, first) == 0 &&
                  memcmp(first, pr.first_hash, 64) == 0,
                  "chunk 0 hash = SHA3-512 of its bytes");
            nss_chunker_free(c);
        }
        CHECK(memcmp(hs[0], hs[1], 64) == 0,
              "snapshot hash of the twin streams is identical");
    }

    {   /* the file layer: produce, list, load, prune */
        char dir[160];
        snprintf(dir, sizeof(dir), "%s/snapshots", A.dir);
        nss_enc_host_t eh = { NULL, ev_body };
        nodus_ss_snap_info_t info;
        const char *dbp = sqlite3_db_filename(A.w->db, "main");
        CHECK(nodus_ss_produce(dbp, dir, S, 8192, &P, &eh, &info) == 0,
              "produce");
        CHECK(info.chunks == (uint32_t)((s1.n + 8191) / 8192) &&
              info.metadata_len == 4 + 64 * (size_t)info.chunks,
              "chunk count / metadata of the produced snapshot");
        /* the bytes in the files are the stream of the same state */
        size_t off = 0;
        int same = 1;
        for (uint32_t i = 0; i < info.chunks && same; i++) {
            uint8_t *d = NULL; size_t l = 0;
            same = nodus_ss_load_chunk(dir, S, i, &d, &l) == 0 &&
                   off + l <= s1.n && memcmp(d, s1.p + off, l) == 0;
            off += l;
            free(d);
        }
        CHECK(same && off == s1.n, "the chunk files concatenate to the stream");
        nodus_ss_snap_info_t lst[4];
        CHECK(nodus_ss_list(dir, lst, 4) == 1 && lst[0].S == S &&
              lst[0].chunks == info.chunks &&
              memcmp(lst[0].hash, info.hash, 64) == 0, "list");
        free(lst[0].metadata);
        uint8_t *dd = NULL; size_t dl = 0;
        CHECK(nodus_ss_load_chunk(dir, S, info.chunks + 5, &dd, &dl) == 1 &&
              nodus_ss_load_chunk(dir, S + 1, 0, &dd, &dl) == 1,
              "a missing chunk / snapshot answers 'missing'");
        /* an unfinished directory (no meta) is never listed, then pruned */
        char ud[220];
        snprintf(ud, sizeof(ud), "%s/%llu", dir, (unsigned long long)S + 7);
        CHECK(mkdir(ud, 0700) == 0, "unfinished dir");
        CHECK(nodus_ss_list(dir, lst, 4) == 1, "unfinished not listed");
        free(lst[0].metadata);
        CHECK(nodus_ss_prune(dir, 1) == 0 && access(ud, F_OK) != 0 &&
              nodus_ss_list(dir, lst, 4) == 1, "prune keeps the finished one");
        free(lst[0].metadata);
        CHECK(nodus_ss_prune(dir, 0) == 0 && nodus_ss_list(dir, lst, 4) == 0,
              "keep 0 deletes it");
        free(info.metadata);
    }

    /* ── scan, round trip, section tests ─────────────────────────────── */
    tscan_t ts[160];
    size_t nts = 0;
    CHECK(scan_stream(s1.p, s1.n, ts, 160, &nts) == 0, "scan");
    CHECK(nts == nss_stream_table_count() + 2, "table sections %zu", nts);

    {
        fixture_t R;
        CHECK(fresh_schema(&R, "rt") == 0, "schema-only database");
        int fin = 0;
        int rc = decode_all(&R, s1.p, s1.n, &LIM, NULL, 0, &fin);
        CHECK(rc == 0, "decode: %s", nss_dec_err_name(rc));
        sqlite3 *ra = ro_open(&A);
        size_t bad_tables = 0;
        for (size_t i = 0; i < nss_stream_table_count(); i++) {
            const nodus_ss_table_t *t =
                nodus_ss_catalog_find(nss_stream_table_name(i));
            const char *src = strcmp(t->name, "v2_attendance") == 0
                                  ? "v2_attendance_prereset" : t->name;
            uint64_t rows = 0;
            int c = cmp_tables(ra, src, R.w->db, t->name, t, &rows);
            if (c != 0) {
                bad_tables++;
                CHECK(0, "table %s: restored rows differ (%d)", t->name, c);
            }
        }
        CHECK(bad_tables == 0, "%zu table(s) differ", bad_tables);
        sqlite3_close(ra);
        fx_close(&R);
    }

    /* the negative decoder cases */
    g_pick = pick2(ts, nts, s1.p, &g_pick_index);
    CHECK(g_pick != NULL, "a streamed table with >= 2 rows and a BLOB first "
                          "column exists in this fixture");
    neg(s1.p, s1.n, "bad tag", NSS_DEC_BAD_TAG, m_tag, ts, nts, NULL);
    neg(s1.p, s1.n, "column count", NSS_DEC_BAD_COLUMN_COUNT, m_ncols, ts, nts,
        NULL);
    neg(s1.p, s1.n, "table order (repeat)", NSS_DEC_BAD_ORDER, m_order, ts,
        nts, NULL);
    neg(s1.p, s1.n, "unknown table index", NSS_DEC_UNKNOWN_TABLE, m_unknown,
        ts, nts, NULL);
    neg(s1.p, s1.n, "missing table (cut)", NSS_DEC_MISSING_TABLE, m_cut_table,
        ts, nts, NULL);
    if (g_pick) {
        neg(s1.p, s1.n, "type byte differs from the catalog", NSS_DEC_BAD_TYPE,
            m_type, ts, nts, NULL);
        neg(s1.p, s1.n, "NULL where forbidden", NSS_DEC_BAD_NULL, m_null, ts,
            nts, NULL);
        neg(s1.p, s1.n, "length off by one (exact column)", NSS_DEC_BAD_LENGTH,
            m_len, ts, nts, NULL);
        neg(s1.p, s1.n, "declared length 2^32-1, tiny payload",
            NSS_DEC_BAD_LENGTH, m_huge, ts, nts, NULL);
        neg(s1.p, s1.n, "primary key out of order", NSS_DEC_BAD_ORDER_PK,
            m_swap, ts, nts, NULL);
        neg(s1.p, s1.n, "half row at the end", NSS_DEC_TRAILING, m_cut_row,
            ts, nts, NULL);
        nss_dec_limits_t lr = LIM;
        lr.max_rows_per_table = 1;
        neg(s1.p, s1.n, "row bound", NSS_DEC_ROW_BOUND, NULL, ts, nts, &lr);
    }
    {
        nss_dec_limits_t lp = LIM;
        lp.pending_len_cap = 0;
        /* no catalog column is PENDING any more (every bound is its
         * writer's): a zero host cap decodes the whole stream. The old
         * negative (NSS_DEC_LENGTH_PENDING with no cap) has no column left
         * to fire on; test_ss_catalog pins the empty pending set. */
        neg(s1.p, s1.n, "no PENDING column, cap 0 decodes", 0, NULL, ts, nts,
            &lp);
        nss_dec_limits_t ls = LIM;
        ls.max_stream_bytes = s1.n / 2;
        neg(s1.p, s1.n, "stream byte bound", NSS_DEC_STREAM_BOUND, NULL, ts,
            nts, &ls);
    }

    /* ── AD-7 (planted) and AD-9 (planted) ───────────────────────────── */
    {
        sqlite3 *rw = A.w->db;
        const uint64_t P_BLK = DNA_V2_SEGMENT_BLOCKS;
        /* three committed evidence items: two duplicate-vote, one attack */
        const uint8_t first[3] = { 0xA1, 0xB2, 0xA3 };
        for (int i = 0; i < 3; i++) {
            uint8_t h[64];
            memset(h, 0, 64);
            h[0] = first[i]; h[1] = (uint8_t)i;
            sqlite3_stmt *st = NULL;
            CHECK(sqlite3_prepare_v2(rw, "INSERT INTO v2_evidence_committed "
                  "(hash, height) VALUES (?1, ?2)", -1, &st, NULL) == SQLITE_OK,
                  "prepare evidence");
            sqlite3_bind_blob(st, 1, h, 64, SQLITE_TRANSIENT);
            sqlite3_bind_int64(st, 2, (sqlite3_int64)(S - 3 + i));
            CHECK(sqlite3_step(st) == SQLITE_DONE, "plant evidence: %s",
                  sqlite3_errmsg(rw));
            sqlite3_finalize(st);
        }
        /* segment 1: ids of every height 1..P_BLK, row in v2_storage_segments
         * with the root the decoder must recompute */
        uint8_t (*ids)[64] = malloc((size_t)P_BLK * 64);
        for (uint64_t h = 1; h <= P_BLK; h++) {
            uint8_t seed[16];
            memset(seed, 0, 16);
            memcpy(seed, "SSID", 4);
            for (int b = 0; b < 8; b++) seed[8 + b] = (uint8_t)(h >> (8 * (7 - b)));
            qgp_sha3_512(seed, 16, ids[h - 1]);
        }
        uint8_t root[64];
        CHECK(dna_v2_segment_root(1, (const uint8_t (*)[64])ids, root) == 0,
              "segment root");
        for (uint64_t h = 1; h <= P_BLK; h++) {
            sqlite3_stmt *st = NULL;
            const char *sql = h <= S
                ? "UPDATE v2_blocks SET block_id = ?2 WHERE global_height = ?1"
                : "INSERT INTO v2_blocks (global_height, block_id, "
                  "prev_block_id, epoch, tx_root, domain_updates_root, "
                  "domains_root, global_root, vset_hash, tx_count) "
                  "SELECT ?1, ?2, prev_block_id, epoch, tx_root, "
                  "domain_updates_root, domains_root, global_root, vset_hash, "
                  "tx_count FROM v2_blocks WHERE global_height = "
                  "(SELECT MAX(global_height) FROM v2_blocks)";
            if (sqlite3_prepare_v2(rw, sql, -1, &st, NULL) != SQLITE_OK) {
                CHECK(0, "plant ids prepare: %s", sqlite3_errmsg(rw));
                break;
            }
            sqlite3_bind_int64(st, 1, (sqlite3_int64)h);
            sqlite3_bind_blob(st, 2, ids[h - 1], 64, SQLITE_TRANSIENT);
            if (sqlite3_step(st) != SQLITE_DONE) {
                CHECK(0, "plant ids h=%llu: %s", (unsigned long long)h,
                      sqlite3_errmsg(rw));
                sqlite3_finalize(st);
                break;
            }
            sqlite3_finalize(st);
        }
        {
            sqlite3_stmt *st = NULL;
            CHECK(sqlite3_prepare_v2(rw, "INSERT INTO v2_storage_segments "
                  "(k, root, published_height) VALUES (1, ?1, ?2)", -1, &st,
                  NULL) == SQLITE_OK, "prepare segment");
            sqlite3_bind_blob(st, 1, root, 64, SQLITE_TRANSIENT);
            sqlite3_bind_int64(st, 2, (sqlite3_int64)S);
            CHECK(sqlite3_step(st) == SQLITE_DONE, "plant segment: %s",
                  sqlite3_errmsg(rw));
            sqlite3_finalize(st);
        }

        sqlite3 *db = ro_open(&A);
        buf_t sp = { 0 };
        CHECK(stream_of(db, &P, &sp) == 0, "encode with the planted rows");
        sqlite3_close(db);
        tscan_t t2[160];
        size_t n2 = 0;
        CHECK(scan_stream(sp.p, sp.n, t2, 160, &n2) == 0, "scan 2");
        CHECK(n2 >= 2 && t2[n2 - 2].index == NSS_SS_INDEX_AD7 &&
              t2[n2 - 2].nrows == 2, "AD-7 section carries the 2 duplicate-"
              "vote items, not the attack item (%zu rows)",
              n2 >= 2 ? t2[n2 - 2].nrows : 0);

        fixture_t R;
        CHECK(fresh_schema(&R, "ad") == 0, "schema-only database");
        coll_t col = { 0, 0, { 0 }, 1, 0 };
        nss_dec_host_t h = { &col, on_ev, on_seg };
        int fin = 0;
        int rc = decode_all(&R, sp.p, sp.n, &LIM, &h, 0, &fin);
        CHECK(rc == 0, "decode with sections: %s", nss_dec_err_name(rc));
        CHECK(col.n_ev == 2 && col.ev_sorted, "AD-7: %d records, sorted %d",
              col.n_ev, col.ev_sorted);
        CHECK(col.n_seg == 1 && col.seg_k == 1, "AD-9: %d record(s), k %llu",
              col.n_seg, (unsigned long long)col.seg_k);
        fx_close(&R);

        /* an id flipped inside the AD-9 record -> BAD_SECTION */
        {
            uint8_t *c = malloc(sp.n);
            memcpy(c, sp.p, sp.n);
            c[t2[n2 - 1].first_row + 8 + 64 * 5 + 3] ^= 0x40;
            fixture_t R2;
            CHECK(fresh_schema(&R2, "ad2") == 0, "schema-only database");
            coll_t c2 = { 0, 0, { 0 }, 1, 0 };
            nss_dec_host_t h2 = { &c2, on_ev, on_seg };
            rc = decode_all(&R2, c, sp.n, &LIM, &h2, 0, &fin);
            CHECK(rc == NSS_DEC_BAD_SECTION, "flipped segment id: %s",
                  nss_dec_err_name(rc));
            if (rc == NSS_DEC_BAD_SECTION)
                printf("T-NEG ok: %-34s -> %s\n", "AD-9 id flipped",
                       nss_dec_err_name(rc));
            fx_close(&R2);
            free(c);
        }
        free(sp.p);
        free(ids);
    }

    free(s1.p); free(s2.p); free(s3.p);
    fx_close(&A); fx_close(&A2);
    free(g_env_reg);
    for (int i = 0; i < N_VAL; i++) free(g_env_rep[i]);
    free(g_aroot);
    if (g_bad || g_failed) {
        fprintf(stderr, "T-STREAM FAIL: %d check(s) failed\n", g_bad + g_failed);
        return 1;
    }
    printf("T-STREAM PASS\n");
    return 0;
}
#endif /* SS_STREAM_LIB */
