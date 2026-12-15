/**
 * @file nodus/tools/ss0_measure.c
 * @brief State sync SS-0 measurement tool (plan docs/plans/approved/
 *        2026-12-10-statesync.md §5.0 items 1-8; bars written before
 *        measuring: docs/plans/2026-12-11-statesync-ss0-thresholds.md).
 *
 *   ss0_measure <copy-of-witness.db> <scratch-dir> [--json out.json]
 *
 * NOT consensus code and not part of the node: a measurement harness that
 * calls the product's own state sync functions on a DISPOSABLE COPY of a
 * live witness database and prints what they cost.
 *
 * WHAT IT TOUCHES
 *   - The input copy is opened SQLITE_OPEN_READONLY for every measurement.
 *     The single exception: when the copy lacks the two node-local state
 *     sync tables (v2_attendance_prereset, v2_evidence_body_cache - a copy
 *     of a node that predates them), they are created ONCE on the copy
 *     with the product's own idempotent DDL
 *     (nodus_witness_db_ss_node_tables_ensure) before anything else runs.
 *     That is the only write; no table the catalog streams is changed by
 *     it except that the (empty) pre-reset attendance table comes into
 *     existence. The witness open path (migrations, reseeds) is never run.
 *   - Every output (snapshot chunks, the restore database) goes under
 *     <scratch-dir>/snap and <scratch-dir>/restore, which must not exist.
 *
 * WHAT IT MEASURES (each with wall time)
 *   1 snapshot production      nodus_ss_produce_pinned, pinned as the
 *                              producer worker does (run_job)
 *   2 restore                  nss_dec_* over the real chunk files, then
 *                              nodus_ss_restore_finish
 *   3 commit/header/set bytes  cmt_light_block_encode of the pieces
 *   4 validator-set changes    validator_set_snapshots rows AND the
 *                              header validators_hash chain
 *   5 evidence window          nodus_ss_evhost_new (the producer's scan)
 *                              and a full block decode loop over the window
 *   6 light block build        nodus_witness_light_block_build
 *   7 typeof() per column      one aggregate query per streamed table
 *   8 longest BLOB/TEXT value  same query (bytes: length(CAST(c AS BLOB)))
 *
 * KNOWN LIMITS (printed again at run time where they apply)
 *   - A snapshot is a pure function of the state its read transaction sees:
 *     the copy's tip T. S (the last boundary at or below T) is only the
 *     label. The restore can reach NSR_OK only when T == S AND the copy
 *     holds the pre-reset attendance rows of S, which a node running a
 *     release without the boundary capture never wrote.
 *   - pending_len_cap is ONE uint32 for every PENDING column (the decoder's
 *     interface), so the largest per-column maximum of item 8 is passed; the
 *     per-column table is printed next to it.
 *   - nodus_ss_restore_finish reports only the step it reached, not a time
 *     per step: the per-phase time is decode vs finish.
 *
 * Copyright (c) 2026 nocdem - SPDX-License-Identifier: Apache-2.0
 */

#include "witness/nodus_witness.h"
#include "witness/nodus_witness_db.h"
#include "witness/nodus_witness_v2_schema.h"
#include "witness/nodus_witness_cmt_store.h"
#include "witness/nodus_witness_cmt_host.h"
#include "witness/nodus_witness_handlers.h"
#include "witness/nodus_witness_ss_catalog.h"
#include "witness/nodus_witness_ss_stream.h"
#include "witness/nodus_witness_ss_producer.h"
#include "witness/nodus_witness_ss_restore.h"
#include "witness/nodus_witness_ss_tables.h"
#include "witness/nodus_witness_ss_worker.h"
#include "nodus/nodus.h"
#include "nodus/nodus_chain_config.h"

#include "dnac/dnac.h"
#include "dnac/cmt_pb.h"
#include "dnac/cmt_light_block.h"
#include "dnac/cmt_validator_set.h"
#include "dnac/vset_wire.h"

#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <sqlite3.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* ── tiny helpers ──────────────────────────────────────────────────────── */

static double now_s(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

typedef struct { char *p; size_t n, cap; } sb_t;

static void sb_add(sb_t *b, const char *fmt, ...) {
    va_list ap;
    for (;;) {
        va_start(ap, fmt);
        int w = vsnprintf(b->p ? b->p + b->n : NULL, b->p ? b->cap - b->n : 0,
                          fmt, ap);
        va_end(ap);
        if (w < 0) return;
        if (b->p && b->n + (size_t)w < b->cap) { b->n += (size_t)w; return; }
        size_t nc = b->cap ? b->cap * 2 : 4096;
        while (nc < b->n + (size_t)w + 1) nc *= 2;
        char *np = realloc(b->p, nc);
        if (!np) return;
        b->p = np;
        b->cap = nc;
    }
}

static sb_t J;          /* the JSON document, built next to the text output */

static void hex_of(const uint8_t *p, size_t n, char *out) {
    for (size_t i = 0; i < n; i++) snprintf(out + 2 * i, 3, "%02x", p[i]);
}

static int cmp_sz(const void *a, const void *b) {
    size_t x = *(const size_t *)a, y = *(const size_t *)b;
    return x < y ? -1 : x > y;
}

typedef struct { size_t n, min, med, max; } stat3_t;

static stat3_t stat_of(size_t *v, size_t n) {
    stat3_t s = { n, 0, 0, 0 };
    if (!n) return s;
    qsort(v, n, sizeof(*v), cmp_sz);
    s.min = v[0];
    s.med = v[n / 2];
    s.max = v[n - 1];
    return s;
}

static void say_stat(const char *name, stat3_t s, int last) {
    printf("    %-22s n=%zu min=%zu median=%zu max=%zu bytes\n", name, s.n,
           s.min, s.med, s.max);
    sb_add(&J, "\"%s\":{\"n\":%zu,\"min\":%zu,\"median\":%zu,\"max\":%zu}%s",
           name, s.n, s.min, s.med, s.max, last ? "" : ",");
}

static sqlite3 *ro_open(const char *path) {
    sqlite3 *db = NULL;
    if (sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) != SQLITE_OK) {
        fprintf(stderr, "open %s: %s\n", path, db ? sqlite3_errmsg(db) : "?");
        if (db) sqlite3_close(db);
        return NULL;
    }
    sqlite3_busy_timeout(db, 5000);
    return db;
}

/* one integer; -1 when the query fails or returns no row / NULL */
static int64_t q_i64(sqlite3 *db, const char *sql) {
    sqlite3_stmt *st = NULL;
    int64_t v = -1;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return -1;
    if (sqlite3_step(st) == SQLITE_ROW &&
        sqlite3_column_type(st, 0) != SQLITE_NULL)
        v = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    return v;
}

static bool table_exists(sqlite3 *db, const char *name) {
    sqlite3_stmt *st = NULL;
    bool ok = false;
    if (sqlite3_prepare_v2(db, "SELECT 1 FROM sqlite_master WHERE "
                           "type = 'table' AND name = ?1", -1, &st, NULL)
        != SQLITE_OK) return false;
    sqlite3_bind_text(st, 1, name, -1, SQLITE_STATIC);
    ok = sqlite3_step(st) == SQLITE_ROW;
    sqlite3_finalize(st);
    return ok;
}

/* block decode storage, sized as the producer's evidence scan sizes it
 * (nodus_witness_ss_worker.c scan_store_alloc), with the largest limits
 * the CometBFT port knows: node_derive_env_bound is static in the node, so
 * the bounds below are an UPPER bound of any production limit (an
 * undersized limit would only show as a WARN "block ... could not be
 * read"). max_evidence is the node's own default (NODE_DEFAULT_MAX_EVIDENCE,
 * nodus_witness_cmt_node.c). */
static nodus_cmt_host_limits_t host_limits(void) {
    nodus_cmt_host_limits_t l;
    l.tx_arena_cap = (size_t)CMT_MAX_BLOCK_SIZE_BYTES;
    l.max_txs = l.tx_arena_cap / 73u;     /* 73 = an envelope's framing min */
    l.max_evidence = 8;
    return l;
}

typedef struct {
    nodus_cmt_block_decode_t dec;
    cmt_pb_arena_t           arena;
    uint8_t                 *buf;
    size_t                   buf_cap;
} scan_t;

static void scan_free(scan_t *s) {
    free(s->dec.txs); free(s->dec.pb_evidence); free(s->dec.evidence);
    free(s->dec.pb_sigs); free(s->dec.sigs); free(s->arena.buf); free(s->buf);
    memset(s, 0, sizeof(*s));
}

static int scan_alloc(scan_t *s, const nodus_cmt_host_limits_t *lim) {
    memset(s, 0, sizeof(*s));
    s->dec.txs = calloc(lim->max_txs, sizeof(cmt_pb_bytes_t));
    s->dec.txs_cap = lim->max_txs;
    s->dec.pb_evidence = calloc(lim->max_evidence, sizeof(cmt_pb_evidence_t));
    s->dec.pb_evidence_cap = lim->max_evidence;
    s->dec.evidence = calloc(lim->max_evidence, sizeof(cmt_pb_evidence_t));
    s->dec.evidence_cap = lim->max_evidence;
    s->dec.pb_sigs = calloc(CMT_VALSET_MAX, sizeof(cmt_commit_sig_t));
    s->dec.pb_sigs_cap = CMT_VALSET_MAX;
    s->dec.sigs = calloc(CMT_VALSET_MAX, sizeof(cmt_commit_sig_t));
    s->dec.sigs_cap = CMT_VALSET_MAX;
    s->arena.buf = malloc(lim->tx_arena_cap);
    s->arena.cap = lim->tx_arena_cap;
    s->dec.arena = &s->arena;
    s->buf = malloc(lim->tx_arena_cap);
    s->buf_cap = lim->tx_arena_cap;
    if (!s->dec.txs || !s->dec.pb_evidence || !s->dec.evidence ||
        !s->dec.pb_sigs || !s->dec.sigs || !s->arena.buf || !s->buf) {
        scan_free(s);
        return -1;
    }
    return 0;
}

/* ══ items 7 + 8: one aggregate query per streamed table ═══════════════ */

typedef struct {
    char     table[64], col[64];
    nodus_ss_storage_t storage;
    bool     nullable;
    nodus_ss_len_kind_t len_kind;
    uint32_t len;
    int64_t  n[5];              /* null, integer, blob, text, real            */
    int64_t  maxlen, minlen;    /* bytes; -1 = no value / not a length column */
    int64_t  outside;           /* rows outside the catalog class rule        */
    bool     len_breaks;        /* a value above / below its EXACT / MAX bound */
} colres_t;

typedef struct {
    char     name[64];
    bool     absent;
    int64_t  rows;
    int64_t  decoded;           /* filled by item 2                           */
} tabres_t;

static const char *src_table_of(const nodus_ss_table_t *t) {
    /* the encoder reads the pre-reset copy of the attendance table
     * (nodus_witness_ss_stream.c:130) */
    return strcmp(t->name, "v2_attendance") == 0 ? "v2_attendance_prereset"
                                                 : t->name;
}

static const char *st_name(nodus_ss_storage_t s) {
    return s == NSS_ST_INTEGER ? "integer" : s == NSS_ST_BLOB ? "blob" :
           s == NSS_ST_TEXT ? "text" : "none";
}

static const char *lk_name(nodus_ss_len_kind_t k) {
    return k == NSS_LEN_EXACT ? "EXACT" : k == NSS_LEN_MAX ? "MAX" :
           k == NSS_LEN_PENDING ? "PENDING" : "-";
}

static int items_7_8(sqlite3 *db, colres_t **cols_out, size_t *ncols_out,
                     tabres_t **tabs_out, size_t *ntabs_out,
                     uint32_t *pending_cap, uint64_t max_rows) {
    size_t nt = nss_stream_table_count();
    size_t cap = 0, nc = 0;
    colres_t *cols = NULL;
    tabres_t *tabs = calloc(nt ? nt : 1, sizeof(*tabs));
    int bad_tables = 0;
    *pending_cap = 0;
    if (!tabs) return -1;
    for (size_t i = 0; i < nt; i++) {
        const nodus_ss_table_t *t = nodus_ss_catalog_find(nss_stream_table_name(i));
        if (!t) { fprintf(stderr, "catalog lost table %zu\n", i); return -1; }
        const char *src = src_table_of(t);
        snprintf(tabs[i].name, sizeof(tabs[i].name), "%s", t->name);
        double t0 = now_s();
        sb_t q = { 0 };
        size_t first = nc, k = 0;
        sb_add(&q, "SELECT count(*)");
        for (size_t j = 0; j < t->ncols; j++) {
            const nodus_ss_col_t *c = &t->cols[j];
            if (!nodus_ss_role_is_streamed(c->role)) continue;
            const char *n = c->name;
            sb_add(&q, ",sum(typeof(\"%s\")='null'),sum(typeof(\"%s\")='integer'),"
                   "sum(typeof(\"%s\")='blob'),sum(typeof(\"%s\")='text'),"
                   "sum(typeof(\"%s\")='real')", n, n, n, n, n);
            if (c->storage == NSS_ST_BLOB || c->storage == NSS_ST_TEXT)
                sb_add(&q, ",max(length(CAST(\"%s\" AS BLOB))),"
                       "min(length(CAST(\"%s\" AS BLOB)))", n, n);
            else
                sb_add(&q, ",NULL,NULL");
            if (nc == cap) {
                cap = cap ? cap * 2 : 64;
                colres_t *g = realloc(cols, cap * sizeof(*g));
                if (!g) { free(q.p); return -1; }
                cols = g;
            }
            colres_t *r = &cols[nc++];
            memset(r, 0, sizeof(*r));
            snprintf(r->table, sizeof(r->table), "%s", t->name);
            snprintf(r->col, sizeof(r->col), "%s", c->name);
            r->storage = c->storage; r->nullable = c->nullable;
            r->len_kind = c->len_kind; r->len = c->len;
            r->maxlen = r->minlen = -1;
            k++;
        }
        sb_add(&q, " FROM \"%s\"", src);
        sqlite3_stmt *st = NULL;
        if (!table_exists(db, src) ||
            sqlite3_prepare_v2(db, q.p, -1, &st, NULL) != SQLITE_OK) {
            tabs[i].absent = true;
            bad_tables++;
            fprintf(stderr, "    table %s ABSENT or unreadable (%s)\n", src,
                    sqlite3_errmsg(db));
            nc = first;             /* no rows for its columns */
            free(q.p);
            continue;
        }
        free(q.p);
        if (sqlite3_step(st) != SQLITE_ROW) {
            sqlite3_finalize(st);
            return -1;
        }
        tabs[i].rows = sqlite3_column_int64(st, 0);
        for (size_t x = 0; x < k; x++) {
            colres_t *r = &cols[first + x];
            int base = 1 + (int)x * 7;
            for (int z = 0; z < 5; z++)
                r->n[z] = sqlite3_column_int64(st, base + z);
            if (sqlite3_column_type(st, base + 5) != SQLITE_NULL) {
                r->maxlen = sqlite3_column_int64(st, base + 5);
                r->minlen = sqlite3_column_int64(st, base + 6);
            }
            int ok_idx = r->storage == NSS_ST_INTEGER ? 1 :
                         r->storage == NSS_ST_BLOB ? 2 : 3;
            int64_t allowed = r->n[ok_idx] + (r->nullable ? r->n[0] : 0);
            r->outside = tabs[i].rows - allowed;
            if ((r->len_kind == NSS_LEN_MAX && r->maxlen > (int64_t)r->len) ||
                (r->len_kind == NSS_LEN_EXACT && r->maxlen >= 0 &&
                 (r->maxlen != (int64_t)r->len || r->minlen != (int64_t)r->len)))
                r->len_breaks = true;
            if (r->len_kind == NSS_LEN_PENDING && r->maxlen > 0 &&
                (uint64_t)r->maxlen > *pending_cap) {
                if (r->maxlen > (int64_t)UINT32_MAX) { sqlite3_finalize(st); return -1; }
                *pending_cap = (uint32_t)r->maxlen;
            }
        }
        sqlite3_finalize(st);
        printf("    %-34s rows=%-12" PRId64 " %6.1f s%s\n", t->name,
               tabs[i].rows, now_s() - t0,
               (uint64_t)tabs[i].rows > max_rows ? "  OVER max_rows_per_table" : "");
        fflush(stdout);
    }
    *cols_out = cols; *ncols_out = nc; *tabs_out = tabs; *ntabs_out = nt;
    return bad_tables ? 1 : 0;
}

/* ══ main ═════════════════════════════════════════════════════════════════ */

static int fail(const char *m) { fprintf(stderr, "ss0_measure: %s\n", m); return 1; }

int main(int argc, char **argv) {
    const char *dbp = NULL, *scratch = NULL, *jsonp = NULL;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--json") == 0 && i + 1 < argc) jsonp = argv[++i];
        else if (!dbp) dbp = argv[i];
        else if (!scratch) scratch = argv[i];
        else return fail("usage: ss0_measure <copy-of-witness.db> "
                         "<scratch-dir> [--json out.json]");
    }
    if (!dbp || !scratch)
        return fail("usage: ss0_measure <copy-of-witness.db> <scratch-dir> "
                    "[--json out.json]");

    const uint64_t E = (uint64_t)DNAC_EPOCH_LENGTH;
    const int64_t N = DNAC_HF10_MAX_AGE_BLOCKS;
    char snap_dir[700], rest_dir[700];
    snprintf(snap_dir, sizeof(snap_dir), "%s/snap", scratch);
    snprintf(rest_dir, sizeof(rest_dir), "%s/restore", scratch);

    /* the input must not live under the scratch directory, and the two
     * output directories must not exist (create_chain_db archives every
     * other witness_*.db it finds in its directory) */
    {
        char rin[PATH_MAX], rsc[PATH_MAX];
        if (!realpath(dbp, rin)) return fail("input database not found");
        (void)mkdir(scratch, 0700);
        if (!realpath(scratch, rsc)) return fail("scratch directory");
        size_t l = strlen(rsc);
        if (strncmp(rin, rsc, l) == 0 && (rin[l] == '/' || rin[l] == 0))
            return fail("the input copy lives inside the scratch directory");
        struct stat sb;
        if (stat(snap_dir, &sb) == 0 || stat(rest_dir, &sb) == 0)
            return fail("<scratch>/snap or <scratch>/restore already exists");
    }

    sb_add(&J, "{");
    printf("ss0_measure: E=%" PRIu64 " (DNAC_EPOCH_LENGTH), N=%" PRId64
           " (DNAC_HF10_MAX_AGE_BLOCKS)\n", E, N);

    /* ── the node-local tables (the only write on the copy) ───────────── */
    {
        sqlite3 *p = ro_open(dbp);
        if (!p) return 1;
        bool need = !table_exists(p, "v2_attendance_prereset") ||
                    !table_exists(p, "v2_evidence_body_cache");
        sqlite3_close(p);
        if (need) {
            sqlite3 *rw = NULL;
            if (sqlite3_open_v2(dbp, &rw, SQLITE_OPEN_READWRITE, NULL)
                != SQLITE_OK) return fail("cannot open the copy read-write "
                                          "to create the node-local tables");
            sqlite3_busy_timeout(rw, 5000);
            nodus_witness_t *w = calloc(1, sizeof(*w));   /* multi-MB: heap */
            if (!w) return fail("alloc");
            w->db = rw;
            int rc = nodus_witness_db_ss_node_tables_ensure(w);
            sqlite3_close(rw);
            free(w);
            if (rc != 0) return fail("node-local table DDL refused");
            printf("NOTE: the copy lacked v2_attendance_prereset / "
                   "v2_evidence_body_cache: created EMPTY on the scratch "
                   "copy (the node that made it predates the boundary "
                   "capture)\n");
            sb_add(&J, "\"node_local_tables_created\":true,");
        } else {
            sb_add(&J, "\"node_local_tables_created\":false,");
        }
    }

    sqlite3 *ro = ro_open(dbp);
    if (!ro) return 1;
    const int64_t T = q_i64(ro, "SELECT MAX(global_height) FROM v2_blocks");
    if (T < 0) return fail("v2_blocks is empty or unreadable");
    const uint64_t S = (uint64_t)T - (uint64_t)T % E;
    if (S == 0) return fail("no epoch boundary at or below the tip");
    const int64_t lo_ev = (int64_t)S - N > 0 ? (int64_t)S - N : 0;
    uint8_t root_s[64];
    bool have_root = false;
    {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(ro, "SELECT global_root FROM v2_blocks WHERE "
                               "global_height = ?1", -1, &st, NULL) == SQLITE_OK) {
            sqlite3_bind_int64(st, 1, (sqlite3_int64)S);
            if (sqlite3_step(st) == SQLITE_ROW &&
                sqlite3_column_bytes(st, 0) == 64) {
                memcpy(root_s, sqlite3_column_blob(st, 0), 64);
                have_root = true;
            }
            sqlite3_finalize(st);
        }
    }
    const int64_t n_pre = q_i64(ro, "SELECT COUNT(*) FROM v2_attendance_prereset");
    const int64_t pre_bh = q_i64(ro, "SELECT MAX(boundary_height) FROM v2_attendance_prereset");
    char rhex[129] = "";
    if (have_root) hex_of(root_s, 64, rhex);
    printf("tip T=%" PRId64 "  boundary S=%" PRIu64 "  state at boundary: %s\n"
           "v2_attendance_prereset rows=%" PRId64 " boundary_height=%" PRId64
           "  trusted root passed to the restore = v2_blocks.global_root(S) = %s\n",
           T, S, (uint64_t)T == S ? "YES" : "NO (T != S)", n_pre, pre_bh,
           have_root ? rhex : "ABSENT");
    if ((uint64_t)T != S)
        printf("LIMIT: the stream is the state at T=%" PRId64 ", labelled S=%"
               PRIu64 "; the restore's composed root cannot equal the root at S\n",
               T, S);
    if (n_pre <= 0)
        printf("LIMIT: no pre-reset attendance rows: restore step b "
               "(attendance digest) is expected to refuse\n");
    sb_add(&J, "\"tip\":%" PRId64 ",\"S\":%" PRIu64 ",\"E\":%" PRIu64
           ",\"N\":%" PRId64 ",\"state_at_boundary\":%s,"
           "\"prereset_rows\":%" PRId64 ",\"prereset_boundary_height\":%" PRId64
           ",\"trusted_root\":\"%s\",", T, S, E, N,
           (uint64_t)T == S ? "true" : "false", n_pre, pre_bh, rhex);

    /* ══ items 7 + 8 (before the restore, which needs the caps) ═════════ */
    printf("\n[7/8] storage class and length of every streamed column\n");
    colres_t *cols = NULL;
    tabres_t *tabs = NULL;
    size_t ncols = 0, ntabs = 0;
    uint32_t pending_cap = 0;
    double t78 = now_s();
    int r78 = items_7_8(ro, &cols, &ncols, &tabs, &ntabs, &pending_cap,
                        1ULL << 26);
    if (r78 < 0) return fail("items 7/8 query failed");
    t78 = now_s() - t78;
    int64_t outside_total = 0;
    for (size_t i = 0; i < ncols; i++) outside_total += cols[i].outside;
    printf("  table, column, storage, len-kind/len | null int blob text real | "
           "maxlen minlen | rows outside rule\n");
    sb_add(&J, "\"items_7_8\":{\"seconds\":%.3f,\"columns\":[", t78);
    for (size_t i = 0; i < ncols; i++) {
        colres_t *c = &cols[i];
        printf("  %s.%s %s %s/%u | %" PRId64 " %" PRId64 " %" PRId64 " %" PRId64
               " %" PRId64 " | %" PRId64 " %" PRId64 " | %" PRId64 "%s%s\n",
               c->table, c->col, st_name(c->storage), lk_name(c->len_kind),
               c->len_kind == NSS_LEN_PENDING ? 0u : c->len, c->n[0], c->n[1],
               c->n[2], c->n[3], c->n[4], c->maxlen, c->minlen, c->outside,
               c->len_breaks ? "  LENGTH BREAKS BOUND" : "",
               c->len_kind == NSS_LEN_PENDING ? "  (PENDING: max feeds the cap)" : "");
        sb_add(&J, "%s{\"table\":\"%s\",\"column\":\"%s\",\"storage\":\"%s\","
               "\"nullable\":%s,\"len_kind\":\"%s\",\"len\":%u,"
               "\"null\":%" PRId64 ",\"integer\":%" PRId64 ",\"blob\":%" PRId64
               ",\"text\":%" PRId64 ",\"real\":%" PRId64 ",\"max_len\":%" PRId64
               ",\"min_len\":%" PRId64 ",\"outside_rule\":%" PRId64
               ",\"len_breaks_bound\":%s}", i ? "," : "", c->table, c->col,
               st_name(c->storage), c->nullable ? "true" : "false",
               lk_name(c->len_kind),
               c->len_kind == NSS_LEN_PENDING ? 0u : c->len, c->n[0], c->n[1],
               c->n[2], c->n[3], c->n[4], c->maxlen, c->minlen, c->outside,
               c->len_breaks ? "true" : "false");
    }
    sb_add(&J, "],\"tables\":[");
    for (size_t i = 0; i < ntabs; i++) {
        sb_add(&J, "%s{\"table\":\"%s\",\"rows\":%" PRId64 ",\"absent\":%s}",
               i ? "," : "", tabs[i].name, tabs[i].rows,
               tabs[i].absent ? "true" : "false");
    }
    sb_add(&J, "],\"rows_outside_rule_total\":%" PRId64 "},", outside_total);
    printf("  rows outside the catalog class rule (all columns): %" PRId64
           "   absent tables: %s   [%.1f s]\n", outside_total,
           r78 > 0 ? "YES" : "none", t78);
    /* the single cap the decoder takes */
    uint32_t cap_used = pending_cap ? pending_cap : 1;
    printf("  pending_len_cap used for item 2 (measurement run only; the "
           "production default stays 0): %u = the largest per-column maximum "
           "over the PENDING columns above (the decoder takes ONE cap for all "
           "of them)\n", cap_used);
    sb_add(&J, "\"pending_len_cap_used\":%u,", cap_used);

    /* ══ item 1: snapshot production ════════════════════════════════════ */
    printf("\n[1] snapshot production at S=%" PRIu64 "\n", S);
    nodus_cmt_host_limits_t lim = host_limits();
    nodus_ss_snap_info_t info;
    memset(&info, 0, sizeof(info));
    int64_t n_evid = q_i64(ro, "SELECT COUNT(*) FROM v2_evidence_committed "
                               "WHERE height >= 0");
    int64_t n_evid_win = -1;
    {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(ro, "SELECT COUNT(*) FROM v2_evidence_committed "
                               "WHERE height >= ?1", -1, &st, NULL) == SQLITE_OK) {
            sqlite3_bind_int64(st, 1, lo_ev);
            if (sqlite3_step(st) == SQLITE_ROW) n_evid_win = sqlite3_column_int64(st, 0);
            sqlite3_finalize(st);
        }
    }
    int prod_rc = -1;
    double t_ev = 0, t_prod = 0, t_total = 0;
    uint64_t stream_bytes = 0;
    char shex[129] = "";
    {
        sqlite3 *pdb = ro_open(dbp);
        if (!pdb) return 1;
        double t0 = now_s();
        /* pinned as the worker's run_job: BEGIN, then a first read */
        if (sqlite3_exec(pdb, "BEGIN", NULL, NULL, NULL) != SQLITE_OK ||
            q_i64(pdb, "SELECT MAX(global_height) FROM v2_blocks") != T)
            return fail("could not pin a read transaction at the tip");
        nss_enc_params_t p = { lo_ev };
        double te = now_s();
        nodus_ss_evhost_t *eh = nodus_ss_evhost_new(pdb, S, lo_ev, &lim);
        t_ev = now_s() - te;
        if (eh) {
            nss_enc_host_t host = nodus_ss_evhost_enc_host(eh);
            double tp = now_s();
            prod_rc = nodus_ss_produce_pinned(pdb, snap_dir, S,
                                              NSS_CHUNK_SIZE_DEFAULT, &p,
                                              &host, &info);
            t_prod = now_s() - tp;
            nodus_ss_evhost_free(eh);
        }
        sqlite3_exec(pdb, "COMMIT", NULL, NULL, NULL);
        sqlite3_close(pdb);
        t_total = now_s() - t0;
        if (prod_rc == 0) {
            hex_of(info.hash, 64, shex);
            for (uint32_t i = 0; i < info.chunks; i++) {
                char fp[800];
                struct stat sb;
                snprintf(fp, sizeof(fp), "%s/%" PRIu64 "/chunk.%u", snap_dir, S, i);
                if (stat(fp, &sb) == 0) stream_bytes += (uint64_t)sb.st_size;
            }
        }
    }
    printf("  result %s: stream %" PRIu64 " bytes in %u chunk(s) of %u, hash %s\n"
           "  evidence host (producer scan) %.3f s; encode+chunk+write %.3f s; "
           "total %.3f s  (bar: < 1 epoch ~ 3360 s)  committed evidence in window: %"
           PRId64 " (all heights %" PRId64 ")\n",
           prod_rc == 0 ? "OK" : "FAILED", stream_bytes, info.chunks,
           (unsigned)NSS_CHUNK_SIZE_DEFAULT, prod_rc == 0 ? shex : "-", t_ev,
           t_prod, t_total, n_evid_win, n_evid);
    sb_add(&J, "\"item1\":{\"ok\":%s,\"stream_bytes\":%" PRIu64
           ",\"chunks\":%u,\"snapshot_hash\":\"%s\",\"evhost_seconds\":%.3f,"
           "\"produce_seconds\":%.3f,\"total_seconds\":%.3f,"
           "\"evidence_in_window\":%" PRId64 "},",
           prod_rc == 0 ? "true" : "false", stream_bytes, info.chunks, shex,
           t_ev, t_prod, t_total, n_evid_win);

    /* ══ item 2: restore ════════════════════════════════════════════════ */
    printf("\n[2] restore of the stream into a fresh database\n");
    int dec_rc = -999, fin_rc = -999, rest_rc = -999, class_rc = -999;
    double t_dec = 0, t_fin = 0, t_cls = 0;
    nodus_ss_restore_report_t rep;
    memset(&rep, 0, sizeof(rep));
    uint64_t n_ev_rest = 0, n_seg_rest = 0;
    if (prod_rc == 0) {
        nodus_witness_t *w = calloc(1, sizeof(*w));        /* multi-MB: heap */
        uint8_t chain16[16];
        memset(chain16, 0x5D, sizeof(chain16));
        if (!w) return fail("alloc");
        w->cached_committee_epoch_start = UINT64_MAX;
        if (mkdir(rest_dir, 0700) != 0) return fail("cannot create <scratch>/restore");
        snprintf(w->data_path, sizeof(w->data_path), "%s", rest_dir);
        /* the schema-only restore database, as the roundtrip test builds it
         * (test_ss_stream.c fresh_schema) */
        if (nodus_witness_create_chain_db(w, chain16) != 0) return fail("create_chain_db");
        w->v2_successor = 1;
        if (nodus_witness_db_migrate_v2s20(w) != 0 ||
            nodus_chain_config_db_migrate(w) != 0 ||
            nodus_witness_db_migrate_v2s22(w) != 0)
            return fail("schema-only restore database migrations");

        nodus_ss_restore_ctx_t ctx;
        nodus_ss_restore_ctx_init(&ctx, w, S, lo_ev);
        nss_dec_host_t dh = nodus_ss_restore_dec_host(&ctx);
        nss_dec_limits_t dl = { 1ULL << 36, 1ULL << 26, cap_used, 1u << 20 };
        printf("  decoder limits (production values, nodus_witness_ss_wire.c): "
               "max_stream_bytes=2^36 max_rows_per_table=2^26 "
               "max_evidence_len=2^20 pending_len_cap=%u (measurement only)\n",
               dl.pending_len_cap);
        int derr = 0;
        nss_dec_t *d = nss_dec_new(w->db, &dl, &dh, &derr);
        double t0 = now_s();
        dec_rc = d ? 0 : derr;
        for (uint32_t i = 0; d && dec_rc == 0 && i < info.chunks; i++) {
            uint8_t *data = NULL;
            size_t len = 0;
            int lr = nodus_ss_load_chunk(snap_dir, S, i, &data, &len);
            if (lr != 0) { dec_rc = -1; break; }
            dec_rc = nss_dec_feed(d, data, len);
            free(data);
        }
        if (d && dec_rc == 0) { fin_rc = nss_dec_finish(d); dec_rc = fin_rc; }
        t_dec = now_s() - t0;
        printf("  decode: %s (%d, %s) in %.3f s\n", dec_rc == 0 ? "OK" : "REFUSED",
               dec_rc, nss_dec_err_name(dec_rc), t_dec);
        if (d) {
            for (size_t i = 0; i < ntabs; i++)
                tabs[i].decoded = (int64_t)nss_dec_rows(d, tabs[i].name);
        }
        if (dec_rc == 0) {
            t0 = now_s();
            rest_rc = nodus_ss_restore_finish(&ctx, root_s, &rep);
            t_fin = now_s() - t0;
            n_ev_rest = ctx.n_evidence;
            n_seg_rest = ctx.n_segments;
            printf("  restore_finish: %s (%d) step %d generation %d in %.3f s; "
                   "detail: %s\n", nsr_err_name(rest_rc), rest_rc, rep.step,
                   rep.generation, t_fin, rep.detail);
            t0 = now_s();
            char det[160] = "";
            class_rc = nodus_ss_restore_storage_check(w, det, sizeof(det));
            t_cls = now_s() - t0;
            printf("  storage_check (step h alone): %s (%d) %s in %.3f s\n",
                   nsr_err_name(class_rc), class_rc, det, t_cls);
        }
        printf("  total restore time (decode + finish): %.3f s; AD-7 records %"
               PRIu64 ", AD-9 records %" PRIu64 "\n", t_dec + t_fin, n_ev_rest,
               n_seg_rest);
        nss_dec_free(d);
        w->v2_runtime_table = NULL;
        w->v2_runtime_table_n = 0;
        if (w->db) sqlite3_close(w->db);
        free(w);
    } else {
        printf("  skipped: no snapshot was produced\n");
    }
    sb_add(&J, "\"item2\":{\"decode_rc\":%d,\"decode_name\":\"%s\","
           "\"decode_seconds\":%.3f,\"finish_rc\":%d,\"finish_name\":\"%s\","
           "\"finish_step\":%d,\"finish_seconds\":%.3f,\"detail\":\"%s\","
           "\"storage_check_rc\":%d,\"storage_check_seconds\":%.3f,"
           "\"ad7_records\":%" PRIu64 ",\"ad9_records\":%" PRIu64 ","
           "\"total_seconds\":%.3f,\"limits\":{\"max_stream_bytes\":%llu,"
           "\"max_rows_per_table\":%llu,\"max_evidence_len\":%u,"
           "\"pending_len_cap\":%u},\"decoded_rows\":[",
           dec_rc, nss_dec_err_name(dec_rc), t_dec, rest_rc,
           rest_rc == -999 ? "not run" : nsr_err_name(rest_rc), rep.step, t_fin,
           rep.detail, class_rc, t_cls, n_ev_rest, n_seg_rest, t_dec + t_fin,
           1ULL << 36, 1ULL << 26, 1u << 20, cap_used);
    for (size_t i = 0; i < ntabs; i++)
        sb_add(&J, "%s{\"table\":\"%s\",\"source_rows\":%" PRId64
               ",\"decoded_rows\":%" PRId64 "}", i ? "," : "", tabs[i].name,
               tabs[i].rows, tabs[i].decoded);
    sb_add(&J, "]},");

    /* ══ stores for items 3 - 6 ═════════════════════════════════════════ */
    sqlite3 *an = ro_open(dbp);
    nodus_cmt_store_t store;
    memset(&store, 0, sizeof(store));
    if (!an || nodus_cmt_store_init(&store, an, false) != CMT_OK)
        return fail("block store init on the copy");
    const int64_t bs_base = nodus_cmt_bs_base(&store);
    const int64_t bs_h = nodus_cmt_bs_height(&store);
    printf("\nblock store: base %" PRId64 " height %" PRId64 "\n", bs_base, bs_h);
    sb_add(&J, "\"block_store\":{\"base\":%" PRId64 ",\"height\":%" PRId64 "},",
           bs_base, bs_h);

    /* ══ item 3: bytes per height ═══════════════════════════════════════ */
    printf("\n[3] canonical commit + header + validator set bytes per height "
           "(proto-encoded light block pieces; each includes its own wrapper)\n");
    {
        size_t cap_s = 0, n_s = 0, skipped = 0;
        size_t *hdr = NULL, *com = NULL, *vs = NULL, *tot = NULL, *nv = NULL;
        int64_t first = bs_base > 1 ? bs_base : 1;
        cmt_commit_sig_t *sigs = calloc(CMT_VALSET_MAX, sizeof(*sigs));
        cmt_validator_t *vals = calloc(CMT_VALSET_MAX, sizeof(*vals));
        nodus_cmt_block_meta_t *meta = calloc(1, sizeof(*meta));
        if (!sigs || !vals || !meta) return fail("alloc");
        double t0 = now_s();
        for (int64_t h = first; h < bs_h; h++) {
            bool sampled = (h % 1000 == 0) || h >= bs_h - 100;
            if (!sampled) continue;
            bool found = false;
            cmt_commit_t commit;
            cmt_validator_set_t set;
            memset(&commit, 0, sizeof(commit));
            if (nodus_cmt_bs_load_block_meta(&store, h, meta, &found) != CMT_OK ||
                !found) { skipped++; continue; }
            if (nodus_cmt_bs_load_block_commit(&store, h, sigs, CMT_VALSET_MAX,
                                               &commit, &found) != CMT_OK ||
                !found) { skipped++; continue; }
            if (cmt_validator_set_init(&set, vals, CMT_VALSET_MAX) != CMT_OK ||
                nodus_cmt_ss_load_validators(&store, h, &set) != CMT_OK) {
                skipped++;
                continue;
            }
            cmt_signed_header_t sh_h = { &meta->header, NULL };
            cmt_signed_header_t sh_c = { NULL, &commit };
            cmt_signed_header_t sh_a = { &meta->header, &commit };
            cmt_light_block_t lb_h = { &sh_h, NULL }, lb_c = { &sh_c, NULL };
            cmt_light_block_t lb_v = { NULL, &set }, lb_a = { &sh_a, &set };
            uint8_t *b[4] = { 0 };
            size_t l[4] = { 0 };
            int ok = cmt_light_block_encode(&lb_h, &b[0], &l[0]) == CMT_OK &&
                     cmt_light_block_encode(&lb_c, &b[1], &l[1]) == CMT_OK &&
                     cmt_light_block_encode(&lb_v, &b[2], &l[2]) == CMT_OK &&
                     cmt_light_block_encode(&lb_a, &b[3], &l[3]) == CMT_OK;
            for (int z = 0; z < 4; z++) free(b[z]);
            if (!ok) { skipped++; continue; }
            if (n_s == cap_s) {
                cap_s = cap_s ? cap_s * 2 : 256;
                hdr = realloc(hdr, cap_s * sizeof(size_t));
                com = realloc(com, cap_s * sizeof(size_t));
                vs = realloc(vs, cap_s * sizeof(size_t));
                tot = realloc(tot, cap_s * sizeof(size_t));
                nv = realloc(nv, cap_s * sizeof(size_t));
                if (!hdr || !com || !vs || !tot || !nv) return fail("alloc");
            }
            hdr[n_s] = l[0]; com[n_s] = l[1]; vs[n_s] = l[2]; tot[n_s] = l[3];
            nv[n_s] = set.validators_len;
            n_s++;
        }
        printf("  sampled %zu heights (every 1000th in [%" PRId64 ", %" PRId64
               ") and the last 100 below the tip), skipped %zu (pruned or "
               "unreadable; the tip itself has only a seen commit and is not "
               "sampled) in %.2f s\n", n_s, first, bs_h, skipped, now_s() - t0);
        sb_add(&J, "\"item3\":{\"sampled\":%zu,\"skipped\":%zu,", n_s, skipped);
        say_stat("header", stat_of(hdr, n_s), 0);
        say_stat("commit", stat_of(com, n_s), 0);
        say_stat("validator_set", stat_of(vs, n_s), 0);
        say_stat("light_block_total", stat_of(tot, n_s), 0);
        say_stat("validators", stat_of(nv, n_s), 1);
        sb_add(&J, "},");
        free(hdr); free(com); free(vs); free(tot); free(nv);
        free(sigs); free(vals); free(meta);
    }

    /* ══ item 4: validator-set changes ══════════════════════════════════ */
    printf("\n[4] validator-set change heights\n");
    {
        sqlite3_stmt *st = NULL;
        int64_t rows = 0, memb = 0, data = 0, gaps = 0;
        int64_t prev_epoch = -1;
        uint8_t *prev_blob = NULL;
        size_t prev_len = 0;
        dna_vset_snapshot_t *prev = NULL;
        int64_t not_k2_snap = 0;
        sb_add(&J, "\"item4\":{\"snapshot_changes\":[");
        printf("  (a) validator_set_snapshots: membership change = the ordered "
               "voter_id list differs; data change = any byte after the "
               "78-byte header differs (stake / bond / commission too)\n");
        if (sqlite3_prepare_v2(ro, "SELECT epoch_start, snapshot_blob, "
                               "created_at_height FROM validator_set_snapshots "
                               "ORDER BY epoch_start", -1, &st, NULL) != SQLITE_OK)
            return fail("validator_set_snapshots unreadable");
        int listed = 0;
        while (sqlite3_step(st) == SQLITE_ROW) {
            int64_t ep = sqlite3_column_int64(st, 0);
            const uint8_t *blob = sqlite3_column_blob(st, 1);
            size_t bl = (size_t)sqlite3_column_bytes(st, 1);
            int64_t cah = sqlite3_column_int64(st, 2);
            dna_vset_snapshot_t *cur = NULL;
            rows++;
            if (prev_epoch >= 0 && (uint64_t)(ep - prev_epoch) != E) gaps++;
            if (dna_vset_decode_ex(blob, bl, 2, &cur) != 0) {
                fprintf(stderr, "  epoch %" PRId64 ": snapshot does not decode\n", ep);
                continue;
            }
            if (prev) {
                bool m = cur->active_count != prev->active_count;
                for (size_t i = 0; !m && i < cur->active_count; i++)
                    m = memcmp(cur->entries[i].voter_id, prev->entries[i].voter_id,
                               sizeof(cur->entries[i].voter_id)) != 0;
                bool dchg = bl != prev_len || bl < DNA_VSET_HDR_LEN ||
                            memcmp(blob + DNA_VSET_HDR_LEN,
                                   prev_blob + DNA_VSET_HDR_LEN,
                                   bl - DNA_VSET_HDR_LEN) != 0;
                if (dchg) data++;
                if (m) {
                    if (cah % (int64_t)E != 2) not_k2_snap++;
                    if (listed < 200)
                        printf("    membership change: epoch_start %" PRId64
                               " created_at_height %" PRId64 " (mod E = %" PRId64
                               ")\n", ep, cah, cah % (int64_t)E);
                    sb_add(&J, "%s{\"epoch_start\":%" PRId64
                           ",\"created_at_height\":%" PRId64 "}",
                           memb ? "," : "", ep, cah);
                    listed++;
                    memb++;
                }
            }
            dna_vset_free(&prev);
            free(prev_blob);
            prev = cur;
            prev_blob = malloc(bl ? bl : 1);
            if (prev_blob) memcpy(prev_blob, blob, bl);
            prev_len = bl;
            prev_epoch = ep;
        }
        sqlite3_finalize(st);
        dna_vset_free(&prev);
        free(prev_blob);
        printf("  rows %" PRId64 ", epoch_start gaps %" PRId64 " (a gap means a "
               "row is not retained), membership changes %" PRId64 ", data "
               "changes %" PRId64 ", membership changes with created_at_height "
               "mod E != 2: %" PRId64 "\n", rows, gaps, memb, data, not_k2_snap);
        sb_add(&J, "],\"rows\":%" PRId64 ",\"epoch_gaps\":%" PRId64
               ",\"membership_changes\":%" PRId64 ",\"data_changes\":%" PRId64
               ",\"membership_changes_not_k_e_plus_2\":%" PRId64 ",", rows, gaps,
               memb, data, not_k2_snap);

        /* (b) the header chain: validators_hash differs from the previous
         * height's header - independent of the snapshots table */
        printf("  (b) block headers: heights whose validators_hash differs "
               "from the previous height (retained range [%" PRId64 ", %" PRId64
               "])\n", bs_base, bs_h);
        nodus_cmt_block_meta_t *m = calloc(1, sizeof(*m));
        uint8_t ph[CMT_PB_HASH_MAX];
        size_t phl = 0;
        int64_t scanned = 0, missing = 0, chg = 0, per_epoch_max = 0, cur_ep_n = 0;
        int64_t cur_ep = -1, not_k2 = 0, resid[16];
        memset(resid, 0, sizeof(resid));
        if (!m) return fail("alloc");
        double t0 = now_s();
        sb_add(&J, "\"header_changes\":[");
        for (int64_t h = bs_base > 1 ? bs_base : 1; h <= bs_h; h++) {
            bool found = false;
            if (nodus_cmt_bs_load_block_meta(&store, h, m, &found) != CMT_OK ||
                !found) { missing++; phl = 0; continue; }
            scanned++;
            if (phl && (m->header.validators_hash_len != phl ||
                        memcmp(m->header.validators_hash, ph, phl) != 0)) {
                int64_t ep = h / (int64_t)E;
                if (ep != cur_ep) { cur_ep = ep; cur_ep_n = 0; }
                cur_ep_n++;
                if (cur_ep_n > per_epoch_max) per_epoch_max = cur_ep_n;
                if (h % (int64_t)E != 2) not_k2++;
                if (h % (int64_t)E < 16) resid[h % (int64_t)E]++;
                if (chg < 200)
                    printf("    change at height %" PRId64 " (mod E = %" PRId64 ")\n",
                           h, h % (int64_t)E);
                sb_add(&J, "%s%" PRId64, chg ? "," : "", h);
                chg++;
            }
            phl = m->header.validators_hash_len;
            if (phl > sizeof(ph)) phl = 0;
            else memcpy(ph, m->header.validators_hash, phl);
        }
        free(m);
        printf("  headers read %" PRId64 " (missing %" PRId64 ") in %.2f s; "
               "changes %" PRId64 ", max per epoch %" PRId64 " (hard bound 1), "
               "changes with height mod E != 2: %" PRId64 " (residues 0..15 "
               "counted in the JSON)\n", scanned, missing, now_s() - t0, chg,
               per_epoch_max, not_k2);
        sb_add(&J, "],\"headers_scanned\":%" PRId64 ",\"headers_missing\":%"
               PRId64 ",\"header_changes_total\":%" PRId64
               ",\"header_changes_max_per_epoch\":%" PRId64
               ",\"header_changes_not_k_e_plus_2\":%" PRId64
               ",\"header_change_residues_0_15\":[", scanned, missing, chg,
               per_epoch_max, not_k2);
        for (int z = 0; z < 16; z++) sb_add(&J, "%s%" PRId64, z ? "," : "", resid[z]);
        sb_add(&J, "]},");
    }

    /* ══ item 5: the evidence window ════════════════════════════════════ */
    printf("\n[5] evidence window (N=%" PRId64 ", heights (%" PRId64 ", %"
           PRIu64 "])\n", N, lo_ev, S);
    {
        scan_t sc;
        if (scan_alloc(&sc, &lim) != 0) return fail("alloc");
        int64_t found_n = 0, miss_n = 0, fail_n = 0;
        int64_t first = lo_ev + 1 > 1 ? lo_ev + 1 : 1;
        double t0 = now_s();
        for (int64_t b = first; b <= (int64_t)S; b++) {
            cmt_block_t *blk = calloc(1, sizeof(*blk));
            bool found = false;
            if (!blk) return fail("alloc");
            int lr = nodus_cmt_bs_load_block(&store, b, sc.buf, sc.buf_cap,
                                             &sc.dec, blk, &found);
            if (lr != CMT_OK) fail_n++;
            else if (found) found_n++;
            else miss_n++;
            free(blk);
        }
        double t_scan = now_s() - t0;
        scan_free(&sc);
        printf("  (a) the producer's own scan inside item 1 (evidence host): "
               "%.3f s for %" PRId64 " committed evidence item(s) in the window"
               " - it reads blocks only while an item is unresolved, so with "
               "no item it reads none\n  (b) a FULL decode of every block of "
               "the window (the worst case): %.3f s, blocks found %" PRId64
               ", missing %" PRId64 ", failed to decode %" PRId64
               " (store base %" PRId64 ")\n", t_ev, n_evid_win, t_scan, found_n,
               miss_n, fail_n, bs_base);
        printf("  limits used for the decode: max_txs=%zu tx_arena_cap=%zu "
               "max_evidence=%zu (upper bounds, see host_limits())\n",
               lim.max_txs, lim.tx_arena_cap, lim.max_evidence);
        sb_add(&J, "\"item5\":{\"producer_scan_seconds\":%.3f,"
               "\"committed_in_window\":%" PRId64 ",\"full_scan_seconds\":%.3f,"
               "\"blocks_found\":%" PRId64 ",\"blocks_missing\":%" PRId64
               ",\"blocks_failed\":%" PRId64 "},", t_ev, n_evid_win, t_scan,
               found_n, miss_n, fail_n);
    }
    nodus_cmt_store_release(&store);
    sqlite3_close(an);

    /* ══ item 6: one light block on a separate read-only connection ═════ */
    printf("\n[6] AD-5 light block build (nodus_witness_light_block_build)\n");
    {
        sqlite3 *lb = ro_open(dbp);
        nodus_cmt_store_t ls;
        memset(&ls, 0, sizeof(ls));
        if (!lb || nodus_cmt_store_init(&ls, lb, false) != CMT_OK)
            return fail("block store init (item 6)");
        int64_t h = (int64_t)S < bs_h - 1 ? (int64_t)S : bs_h - 1;
        if (h < bs_base) h = bs_base;
        uint8_t tok[NODUS_SESSION_TOKEN_LEN];
        uint8_t req[512];
        size_t rl = 0;
        double ms[5] = { 0 };
        size_t frame_len = 0;
        int ec = 0, rc = 0;
        memset(tok, 0, sizeof(tok));
        if (nodus_dnac_light_block_request_encode(7, tok, (uint64_t)h, req,
                                                  sizeof(req), &rl) != 0)
            return fail("light block request encode");
        for (int i = 0; i < 5; i++) {
            uint8_t *frame = NULL;
            char emsg[128] = "";
            double t0 = now_s();
            rc = nodus_witness_light_block_build(&ls, req, rl, 7, &frame,
                                                 &frame_len, &ec, emsg,
                                                 sizeof(emsg));
            ms[i] = (now_s() - t0) * 1000.0;
            free(frame);
            if (rc != 0) { printf("  build refused: %d %s\n", ec, emsg); break; }
        }
        double sorted[5];
        memcpy(sorted, ms, sizeof(sorted));
        for (int a = 0; a < 5; a++)
            for (int b = a + 1; b < 5; b++)
                if (sorted[b] < sorted[a]) { double x = sorted[a]; sorted[a] = sorted[b]; sorted[b] = x; }
        printf("  height %" PRId64 " (below the tip %" PRId64 "): rc %d, frame %zu "
               "bytes; five builds %.2f %.2f %.2f %.2f %.2f ms, median %.2f ms "
               "(bar: <= 200 ms; the validator count is in item 3)\n", h, bs_h,
               rc, frame_len, ms[0], ms[1], ms[2], ms[3], ms[4], sorted[2]);
        sb_add(&J, "\"item6\":{\"height\":%" PRId64 ",\"rc\":%d,\"frame_bytes\":%zu,"
               "\"ms\":[%.3f,%.3f,%.3f,%.3f,%.3f],\"median_ms\":%.3f}",
               h, rc, frame_len, ms[0], ms[1], ms[2], ms[3], ms[4], sorted[2]);
        nodus_cmt_store_release(&ls);
        sqlite3_close(lb);
    }
    sb_add(&J, "}");
    sqlite3_close(ro);
    free(info.metadata);
    free(cols);
    free(tabs);

    if (jsonp) {
        FILE *f = fopen(jsonp, "w");
        if (!f || fwrite(J.p, 1, J.n, f) != J.n || fclose(f) != 0)
            return fail("cannot write the JSON file");
        printf("\nJSON written to %s\n", jsonp);
    }
    free(J.p);
    return 0;
}
