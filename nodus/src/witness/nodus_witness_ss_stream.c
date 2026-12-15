/**
 * @file nodus_witness_ss_stream.c
 * @brief State sync: the canonical snapshot stream — encoder, chunker,
 *        streaming decoder. Contract and grammar: nodus_witness_ss_stream.h;
 *        plan docs/plans/approved/2026-12-10-statesync.md §5.1.2, §5.4.2.
 */

#include "witness/nodus_witness_ss_stream.h"
#include "witness/nodus_witness_ss_catalog.h"
#include "witness/nodus_witness_ss_fault.h"

#include "crypto/hash/qgp_sha3.h"
#include "crypto/utils/qgp_log.h"
#include "dnac/dnac.h"
#include "dnac/ledger_roots_v2.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#define LOG_TAG "W_SS_STREAM"

/* "NODUS.SNAP.v1" + 3 zero bytes (AD-2; the tag scan found no other user) */
const uint8_t NSS_STREAM_TAG[NSS_TAG_LEN] = {
    'N', 'O', 'D', 'U', 'S', '.', 'S', 'N', 'A', 'P', '.', 'v', '1', 0, 0, 0
};

#define PK_MAX 8                  /* primary key columns of one table      */
#define COL_MAX 32                /* columns of one streamed table         */

/* ── shared helpers ─────────────────────────────────────────────────── */

static void be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}
static void be64(uint8_t *p, uint64_t v) {
    be32(p, (uint32_t)(v >> 32)); be32(p + 4, (uint32_t)v);
}
static uint32_t rd32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
static uint64_t rd64(const uint8_t *p) {
    return ((uint64_t)rd32(p) << 32) | rd32(p + 4);
}

/* the streamed (class A / A*) catalog tables, catalog order */
static size_t stream_tables(const nodus_ss_table_t **out, size_t cap) {
    size_t n = 0;
    for (size_t i = 0; i < nodus_ss_catalog_table_count(); i++) {
        const nodus_ss_table_t *t = nodus_ss_catalog_table_at(i);
        if (t->cls != NSS_CLASS_A && t->cls != NSS_CLASS_ASTAR) continue;
        if (out && n < cap) out[n] = t;
        n++;
    }
    return n;
}

size_t nss_stream_table_count(void) { return stream_tables(NULL, 0); }

const char *nss_stream_table_name(size_t i) {
    const nodus_ss_table_t *t[128];
    size_t n = stream_tables(t, 128);
    return i < n ? t[i]->name : NULL;
}

/* the streamed columns of a catalog table, catalog order */
static size_t streamed_cols(const nodus_ss_table_t *t,
                            const nodus_ss_col_t **out, size_t cap) {
    size_t n = 0;
    for (size_t i = 0; i < t->ncols; i++) {
        if (!nodus_ss_role_is_streamed(t->cols[i].role)) continue;
        if (n < cap) out[n] = &t->cols[i];
        n++;
    }
    return n;
}

/* The primary-key columns of `table` as indexes into `cols` (pk order). A
 * table without a primary key orders by every streamed column. -1 when a pk
 * column is not streamed (the order could not be checked by a decoder). */
static int pk_positions(sqlite3 *db, const char *table,
                        const nodus_ss_col_t **cols, size_t ncols,
                        int pos[PK_MAX], size_t *npk) {
    char sql[160];
    snprintf(sql, sizeof(sql), "PRAGMA table_info(%s)", table);
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return -1;
    int pkidx[PK_MAX];
    int pkname_cnt = 0;
    int ok = 0;
    for (int i = 0; i < PK_MAX; i++) pkidx[i] = -1;
    int saw_col = 0, not_streamed_pk = 0;
    while (sqlite3_step(st) == SQLITE_ROW) {
        saw_col = 1;
        const char *name = (const char *)sqlite3_column_text(st, 1);
        int pk = sqlite3_column_int(st, 5);
        if (pk <= 0) continue;
        if (pk > PK_MAX || !name) { sqlite3_finalize(st); return -1; }
        int at = -1;
        for (size_t c = 0; c < ncols; c++)
            if (strcmp(cols[c]->name, name) == 0) at = (int)c;
        /* a pk column the stream does not carry (a local locator such as
         * v2_manifests.manifest_seq): the table is ordered by every
         * streamed column instead */
        if (at < 0) { not_streamed_pk = 1; continue; }
        pkidx[pk - 1] = at;
        if (pk > pkname_cnt) pkname_cnt = pk;
    }
    sqlite3_finalize(st);
    if (!saw_col) return -1;
    if (pkname_cnt == 0 || not_streamed_pk) {
        size_t k = ncols < PK_MAX ? ncols : PK_MAX;
        for (size_t i = 0; i < k; i++) pos[i] = (int)i;
        *npk = k;
        return ncols <= PK_MAX ? 0 : -1;
    }
    for (int i = 0; i < pkname_cnt; i++) {
        if (pkidx[i] < 0) return -1;
        pos[i] = pkidx[i];
        ok++;
    }
    *npk = (size_t)ok;
    return 0;
}

/* the table the encoder reads: v2_attendance streams its PRE-RESET copy */
static const char *source_of(const nodus_ss_table_t *t) {
    return strcmp(t->name, "v2_attendance") == 0 ? "v2_attendance_prereset"
                                                 : t->name;
}

static uint32_t col_bound(const nodus_ss_col_t *c, uint32_t pending_cap) {
    if (c->storage == NSS_ST_INTEGER) return 8;
    if (c->len_kind == NSS_LEN_EXACT || c->len_kind == NSS_LEN_MAX)
        return c->len;
    return pending_cap;      /* PENDING: the host's cap, 0 = refused */
}

/* ══ encoder ═══════════════════════════════════════════════════════════ */

typedef struct {
    nss_sink_fn sink;
    void       *ud;
} enc_t;

static int put(enc_t *e, const void *p, size_t n) {
    return n == 0 ? 0 : e->sink(e->ud, (const uint8_t *)p, n);
}

static int put_header(enc_t *e, uint32_t index, uint32_t ncols) {
    uint8_t h[NSS_TAG_LEN + 8];
    memcpy(h, NSS_STREAM_TAG, NSS_TAG_LEN);
    be32(h + NSS_TAG_LEN, index);
    be32(h + NSS_TAG_LEN + 4, ncols);
    return put(e, h, sizeof(h));
}

static int put_value(enc_t *e, uint8_t type, const void *p, size_t n) {
    uint8_t h[5];
    h[0] = type;
    be32(h + 1, (uint32_t)n);
    if (put(e, h, 5) != 0) return -1;
    return put(e, p, n);
}

static int encode_table(sqlite3 *db, const nodus_ss_table_t *t,
                        uint32_t index, enc_t *e) {
    const nodus_ss_col_t *cols[COL_MAX];
    size_t nc = streamed_cols(t, cols, COL_MAX);
    if (nc == 0 || nc > COL_MAX) {
        QGP_LOG_ERROR(LOG_TAG, "%s: %zu streamed columns", t->name, nc);
        return -1;
    }
    int pk[PK_MAX];
    size_t npk = 0;
    const char *src = source_of(t);
    /* the pk of the source table; the prereset copy has the same columns */
    int pr = pk_positions(db, src, cols, nc, pk, &npk);
    if (pr != 0) {
        QGP_LOG_ERROR(LOG_TAG, "%s: primary key not in the streamed columns "
                      "(%d)", t->name, pr);
        return -1;
    }
    char sql[1024];
    size_t o = (size_t)snprintf(sql, sizeof(sql), "SELECT ");
    for (size_t i = 0; i < nc; i++)
        o += (size_t)snprintf(sql + o, sizeof(sql) - o, "%s%s", i ? "," : "",
                              cols[i]->name);
    o += (size_t)snprintf(sql + o, sizeof(sql) - o, " FROM %s ORDER BY ", src);
    for (size_t i = 0; i < npk; i++)
        o += (size_t)snprintf(sql + o, sizeof(sql) - o, "%s%s", i ? "," : "",
                              cols[pk[i]]->name);
    if (o >= sizeof(sql)) return -1;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) {
        QGP_LOG_ERROR(LOG_TAG, "%s: prepare failed: %s", t->name,
                      sqlite3_errmsg(db));
        return -1;
    }
    int ret = -1;
    if (put_header(e, index, (uint32_t)nc) != 0) goto done;
    int rc;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        for (size_t i = 0; i < nc; i++) {
            int ty = sqlite3_column_type(st, (int)i);
            const nodus_ss_col_t *c = cols[i];
            if (ty == SQLITE_NULL) {
                if (!c->nullable) {
                    QGP_LOG_ERROR(LOG_TAG, "%s.%s: NULL where the catalog "
                                  "forbids it", t->name, c->name);
                    goto done;
                }
                if (put_value(e, NSS_TYPE_NULL, NULL, 0) != 0) goto done;
            } else if (ty == SQLITE_INTEGER) {
                if (c->storage != NSS_ST_INTEGER) goto badclass;
                uint8_t b[8];
                be64(b, (uint64_t)sqlite3_column_int64(st, (int)i));
                if (put_value(e, NSS_TYPE_INTEGER, b, 8) != 0) goto done;
            } else if (ty == SQLITE_BLOB || ty == SQLITE_TEXT) {
                uint8_t want = ty == SQLITE_BLOB ? NSS_ST_BLOB : NSS_ST_TEXT;
                if ((int)c->storage != (int)want) goto badclass;
                const void *p = ty == SQLITE_BLOB
                    ? sqlite3_column_blob(st, (int)i)
                    : (const void *)sqlite3_column_text(st, (int)i);
                int n = sqlite3_column_bytes(st, (int)i);
                if (n < 0) goto done;
                if (c->len_kind == NSS_LEN_EXACT && (uint32_t)n != c->len)
                    goto badlen;
                if (c->len_kind == NSS_LEN_MAX && (uint32_t)n > c->len)
                    goto badlen;
                if (put_value(e, ty == SQLITE_BLOB ? NSS_TYPE_BLOB
                                                   : NSS_TYPE_TEXT,
                              p, (size_t)n) != 0) goto done;
            } else {
                goto badclass;           /* REAL */
            }
            continue;
        badclass:
            QGP_LOG_ERROR(LOG_TAG, "%s.%s: stored class %d differs from the "
                          "catalog (streaming it would be refused by a "
                          "restorer)", t->name, c->name, ty);
            goto done;
        badlen:
            QGP_LOG_ERROR(LOG_TAG, "%s.%s: length breaks the catalog bound",
                          t->name, c->name);
            goto done;
        }
    }
    ret = rc == SQLITE_DONE ? 0 : -1;
done:
    sqlite3_finalize(st);
    return ret;
}

static int encode_ad7(sqlite3 *db, const nss_enc_params_t *p,
                      const nss_enc_host_t *host, enc_t *e) {
    if (put_header(e, NSS_SS_INDEX_AD7, 2) != 0) return -1;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db,
            "SELECT hash, height FROM v2_evidence_committed "
            "WHERE height >= ?1 ORDER BY hash ASC", -1, &st, NULL)
        != SQLITE_OK) return -1;
    sqlite3_bind_int64(st, 1, p->min_evidence_height);
    int ret = -1, rc;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        const uint8_t *h = sqlite3_column_blob(st, 0);
        if (!h || sqlite3_column_bytes(st, 0) != NSS_HASH_LEN) goto done;
        int64_t ht = sqlite3_column_int64(st, 1);
        if (!host || !host->evidence_body) goto done;
        uint8_t *body = NULL;
        size_t blen = 0;
        int g = host->evidence_body(host->ud, h, ht, &body, &blen);
        if (g < 0) { free(body); goto done; }
        if (g == 0) { free(body); continue; }       /* not duplicate-vote */
        int w = put_value(e, NSS_TYPE_BLOB, h, NSS_HASH_LEN) ||
                put_value(e, NSS_TYPE_BLOB, body, blen);
        free(body);
        if (w) goto done;
    }
    ret = rc == SQLITE_DONE ? 0 : -1;
done:
    sqlite3_finalize(st);
    return ret;
}

static int encode_ad9(sqlite3 *db, enc_t *e) {
    if (put_header(e, NSS_SS_INDEX_AD9, 0) != 0) return -1;
    const uint64_t P = DNA_V2_SEGMENT_BLOCKS;
    sqlite3_stmt *ks = NULL, *ids = NULL;
    if (sqlite3_prepare_v2(db, "SELECT k FROM v2_storage_segments "
                               "ORDER BY k ASC", -1, &ks, NULL) != SQLITE_OK ||
        sqlite3_prepare_v2(db,
            "SELECT global_height, block_id FROM v2_blocks "
            "WHERE global_height >= ?1 AND global_height <= ?2 "
            "ORDER BY global_height ASC", -1, &ids, NULL) != SQLITE_OK) {
        sqlite3_finalize(ks); sqlite3_finalize(ids);
        return -1;
    }
    uint8_t *rec = malloc(8 + (size_t)P * NSS_HASH_LEN);
    int ret = -1, rc;
    if (!rec) goto done;
    while ((rc = sqlite3_step(ks)) == SQLITE_ROW) {
        int64_t k = sqlite3_column_int64(ks, 0);
        if (k < 1) goto done;
        uint64_t lo = ((uint64_t)k - 1) * P + 1, hi = (uint64_t)k * P;
        be64(rec, (uint64_t)k);
        sqlite3_reset(ids);
        sqlite3_bind_int64(ids, 1, (sqlite3_int64)lo);
        sqlite3_bind_int64(ids, 2, (sqlite3_int64)hi);
        uint64_t want = lo;
        int r2;
        while ((r2 = sqlite3_step(ids)) == SQLITE_ROW) {
            const uint8_t *b = sqlite3_column_blob(ids, 1);
            if ((uint64_t)sqlite3_column_int64(ids, 0) != want ||
                !b || sqlite3_column_bytes(ids, 1) != NSS_HASH_LEN) {
                QGP_LOG_ERROR(LOG_TAG, "segment %lld: block id of height "
                              "%llu missing or malformed",
                              (long long)k, (unsigned long long)want);
                goto done;
            }
            memcpy(rec + 8 + (size_t)(want - lo) * NSS_HASH_LEN, b,
                   NSS_HASH_LEN);
            want++;
        }
        if (r2 != SQLITE_DONE || want != hi + 1) {
            QGP_LOG_ERROR(LOG_TAG, "segment %lld: ids %llu..%llu not all "
                          "present", (long long)k, (unsigned long long)lo,
                          (unsigned long long)hi);
            goto done;
        }
        if (put(e, rec, 8 + (size_t)P * NSS_HASH_LEN) != 0) goto done;
    }
    ret = rc == SQLITE_DONE ? 0 : -1;
done:
    free(rec);
    sqlite3_finalize(ks);
    sqlite3_finalize(ids);
    return ret;
}

int nodus_ss_encode(sqlite3 *db, const nss_enc_params_t *p,
                    const nss_enc_host_t *host, nss_sink_fn sink, void *ud) {
    if (!db || !p || !sink) return -1;
    enc_t e = { sink, ud };
    const nodus_ss_table_t *tabs[128];
    size_t n = stream_tables(tabs, 128);
    if (n == 0 || n > 128) return -1;
    for (size_t i = 0; i < n; i++)
        if (encode_table(db, tabs[i], (uint32_t)i, &e) != 0) return -1;
    if (encode_ad7(db, p, host, &e) != 0) return -1;
    return encode_ad9(db, &e);
}

int nodus_ss_encode_ad7(sqlite3 *db, const nss_enc_params_t *p,
                        const nss_enc_host_t *host, nss_sink_fn sink,
                        void *ud) {
    if (!db || !p || !sink) return -1;
    enc_t e = { sink, ud };
    return encode_ad7(db, p, host, &e);
}

int nodus_ss_encode_ad9(sqlite3 *db, nss_sink_fn sink, void *ud) {
    if (!db || !sink) return -1;
    enc_t e = { sink, ud };
    return encode_ad9(db, &e);
}

/* ══ chunker ═══════════════════════════════════════════════════════════ */

struct nss_chunker {
    size_t       size;
    nss_chunk_fn fn;
    void        *ud;
    uint8_t     *buf;
    size_t       fill;
    uint32_t     count;
    uint8_t     *hashes;           /* count * 64                           */
    size_t       hcap;             /* hashes capacity in entries           */
};

nss_chunker_t *nss_chunker_new(size_t chunk_size, nss_chunk_fn fn, void *ud) {
    if (chunk_size == 0 || !fn) return NULL;
    nss_chunker_t *c = calloc(1, sizeof(*c));
    if (!c) return NULL;
    c->buf = malloc(chunk_size);
    if (!c->buf) { free(c); return NULL; }
    c->size = chunk_size; c->fn = fn; c->ud = ud;
    return c;
}

static int chunk_emit(nss_chunker_t *c) {
    uint8_t h[NSS_HASH_LEN];
    if (qgp_sha3_512(c->buf, c->fill, h) != 0) return -1;
    if (c->count >= c->hcap) {
        size_t nc = c->hcap ? c->hcap * 2 : 64;
        uint8_t *nh = realloc(c->hashes, nc * NSS_HASH_LEN);
        if (!nh) return -1;
        c->hashes = nh; c->hcap = nc;
    }
    memcpy(c->hashes + (size_t)c->count * NSS_HASH_LEN, h, NSS_HASH_LEN);
    int r = c->fn(c->ud, c->count, c->buf, c->fill, h);
    c->count++;
    c->fill = 0;
    return r;
}

int nss_chunker_write(void *chunker, const uint8_t *p, size_t n) {
    nss_chunker_t *c = chunker;
    while (n > 0) {
        size_t room = c->size - c->fill;
        size_t take = n < room ? n : room;
        memcpy(c->buf + c->fill, p, take);
        c->fill += take; p += take; n -= take;
        if (c->fill == c->size && chunk_emit(c) != 0) return -1;
    }
    return 0;
}

int nss_chunker_finish(nss_chunker_t *c) {
    return c->fill > 0 ? chunk_emit(c) : 0;
}

uint32_t nss_chunker_count(const nss_chunker_t *c) { return c->count; }

int nss_chunker_metadata(const nss_chunker_t *c, uint8_t **meta, size_t *len) {
    size_t n = 4 + (size_t)c->count * NSS_HASH_LEN;
    uint8_t *m = malloc(n);
    if (!m) return -1;
    be32(m, c->count);
    if (c->count) memcpy(m + 4, c->hashes, (size_t)c->count * NSS_HASH_LEN);
    *meta = m; *len = n;
    return 0;
}

int nss_chunker_snapshot_hash(const nss_chunker_t *c,
                              uint8_t hash[NSS_HASH_LEN]) {
    uint8_t *m; size_t n;
    if (nss_chunker_metadata(c, &m, &n) != 0) return -1;
    int r = qgp_sha3_512(m, n, hash);
    free(m);
    return r;
}

void nss_chunker_free(nss_chunker_t *c) {
    if (!c) return;
    free(c->buf); free(c->hashes); free(c);
}

/* ══ decoder ═══════════════════════════════════════════════════════════ */

const char *nss_dec_err_name(int e) {
    switch (e) {
    case NSS_DEC_OK: return "ok";
    case NSS_DEC_LOCAL: return "local";
    case NSS_DEC_BAD_TAG: return "bad_tag";
    case NSS_DEC_BAD_ORDER: return "bad_order";
    case NSS_DEC_UNKNOWN_TABLE: return "unknown_table";
    case NSS_DEC_BAD_COLUMN_COUNT: return "bad_column_count";
    case NSS_DEC_BAD_TYPE: return "bad_type";
    case NSS_DEC_BAD_NULL: return "bad_null";
    case NSS_DEC_BAD_LENGTH: return "bad_length";
    case NSS_DEC_LENGTH_PENDING: return "length_pending";
    case NSS_DEC_BAD_ORDER_PK: return "bad_order_pk";
    case NSS_DEC_ROW_BOUND: return "row_bound";
    case NSS_DEC_STREAM_BOUND: return "stream_bound";
    case NSS_DEC_CONSTRAINT: return "constraint";
    case NSS_DEC_MISSING_TABLE: return "missing_table";
    case NSS_DEC_TRAILING: return "trailing";
    case NSS_DEC_BAD_SECTION: return "bad_section";
    case NSS_DEC_NO_FILLER: return "no_filler";
    default: return "?";
    }
}

typedef enum {
    ST_ITEM = 0,        /* next byte: 'N' (header), a type byte or an AD-9 record */
    ST_HDR,             /* the rest of a 24-byte header                       */
    ST_COLTYPE,         /* the type byte of column > 0 in a row               */
    ST_LEN,             /* 4 length bytes                                     */
    ST_VAL,             /* the value bytes                                    */
    ST_REC              /* an AD-9 record                                     */
} dec_state_t;

typedef enum { SEC_NONE = 0, SEC_TABLE, SEC_AD7, SEC_AD9, SEC_DONE } dec_sec_t;

typedef struct {
    uint8_t  type;             /* NSS_TYPE_*                                  */
    uint32_t len;
    uint8_t *buf;              /* capacity col_bound                          */
} pkval_t;

struct nss_dec {
    sqlite3        *db;
    nss_dec_limits_t lim;
    nss_dec_host_t  host;
    const nodus_ss_table_t *tabs[128];
    size_t          ntabs;
    size_t          next_table;        /* the table index expected next     */
    dec_sec_t       sec;
    dec_state_t     st;
    int             dead;
    uint64_t        total;
    bool            saw_ad7, saw_ad9;
    uint64_t        rows_total[128];

    /* the current table */
    const nodus_ss_table_t *cur;
    const nodus_ss_col_t   *cols[COL_MAX];
    size_t          nc;
    int             pk[PK_MAX];
    size_t          npk;
    sqlite3_stmt   *ins;
    uint64_t        rows;
    bool            have_prev;
    pkval_t         prev[PK_MAX], curv[PK_MAX];
    uint32_t        bound[COL_MAX];

    /* the row in progress */
    size_t          col;
    uint8_t         ctype;
    uint32_t        clen;
    uint32_t        cgot;
    uint8_t         lenbuf[4];
    uint8_t         hdr[NSS_TAG_LEN + 8];
    size_t          hdrgot;
    uint8_t        *valbuf;
    size_t          valcap;

    /* AD-7 */
    uint8_t         ad7_prev[NSS_HASH_LEN];
    bool            ad7_have_prev;
    uint8_t         ad7_hash[NSS_HASH_LEN];
    uint32_t        ad7_bound[2];
    /* AD-9 */
    uint8_t        *rec;
    size_t          reclen, recgot;
    uint64_t        ad9_prev_k;
    sqlite3_stmt   *seg_root;
};

static void cur_table_close(nss_dec_t *d) {
    if (d->ins) { sqlite3_finalize(d->ins); d->ins = NULL; }
    for (int i = 0; i < PK_MAX; i++) {
        free(d->prev[i].buf); d->prev[i].buf = NULL;
        free(d->curv[i].buf); d->curv[i].buf = NULL;
    }
    d->cur = NULL;
}

void nss_dec_free(nss_dec_t *d) {
    if (!d) return;
    cur_table_close(d);
    if (d->seg_root) sqlite3_finalize(d->seg_root);
    free(d->valbuf);
    free(d->rec);
    free(d);
}

uint64_t nss_dec_rows(const nss_dec_t *d, const char *table) {
    for (size_t i = 0; i < d->ntabs; i++)
        if (strcmp(d->tabs[i]->name, table) == 0) return d->rows_total[i];
    return 0;
}

/* canonical value of a column the stream never carries (plan §5.1.2: the
 * restorer writes the catalog's canonical value; §5.4.3 a). Only columns the
 * catalog marks CONST / DCOL / OPEN / DERIVED are ever filled. DERIVED ones
 * (validator_set_snapshots.active_count, v2_domain_heads fields,
 * v2_manifests locators) get a neutral placeholder here and are rewritten by
 * the rebuild steps of the restore. Returns a SQL literal. */
static const char *filler_literal(const nodus_ss_table_t *t, const char *col,
                                  const char *decl_type) {
    static const struct { const char *t, *c, *lit; } K[] = {
        { "utxo_set", "domain_id", "1" },
        { "v2_claims_spent", "target_domain_id", "1" },
        { "validator_stats", "key", "'active_count'" },
        { "supply_tracking", "id", "1" },
        { "v2_evm_reserve", "id", "1" },
        { "evm_meta", "id", "1" },
    };
    for (size_t i = 0; i < sizeof(K) / sizeof(K[0]); i++)
        if (strcmp(K[i].t, t->name) == 0 && strcmp(K[i].c, col) == 0)
            return K[i].lit;
    if (decl_type && strncasecmp(decl_type, "BLOB", 4) == 0) return "x''";
    if (decl_type && strncasecmp(decl_type, "TEXT", 4) == 0) return "''";
    return "0";
}

/* Build the INSERT of table `t` and the order metadata. */
static int table_open(nss_dec_t *d, const nodus_ss_table_t *t) {
    d->nc = streamed_cols(t, d->cols, COL_MAX);
    if (d->nc == 0 || d->nc > COL_MAX) return NSS_DEC_LOCAL;
    int pr = pk_positions(d->db, t->name, d->cols, d->nc, d->pk, &d->npk);
    if (pr != 0) return NSS_DEC_NO_FILLER;
    for (size_t i = 0; i < d->nc; i++)
        d->bound[i] = col_bound(d->cols[i], d->lim.pending_len_cap);

    /* columns of the table that the stream does not carry */
    char sql[2048];
    size_t o = (size_t)snprintf(sql, sizeof(sql), "INSERT INTO %s (", t->name);
    for (size_t i = 0; i < d->nc; i++)
        o += (size_t)snprintf(sql + o, sizeof(sql) - o, "%s%s", i ? "," : "",
                              d->cols[i]->name);
    char tail[1024];
    size_t to = 0;
    for (size_t i = 0; i < d->nc; i++)
        to += (size_t)snprintf(tail + to, sizeof(tail) - to, "%s?%zu",
                               i ? "," : "", i + 1);

    char q[96];
    snprintf(q, sizeof(q), "PRAGMA table_info(%s)", t->name);
    sqlite3_stmt *pi = NULL;
    if (sqlite3_prepare_v2(d->db, q, -1, &pi, NULL) != SQLITE_OK)
        return NSS_DEC_LOCAL;
    while (sqlite3_step(pi) == SQLITE_ROW) {
        const char *name = (const char *)sqlite3_column_text(pi, 1);
        const char *dtype = (const char *)sqlite3_column_text(pi, 2);
        int notnull = sqlite3_column_int(pi, 3);
        int hasdef = sqlite3_column_type(pi, 4) != SQLITE_NULL;
        int pk = sqlite3_column_int(pi, 5);
        int streamed = 0;
        for (size_t c = 0; c < d->nc; c++)
            if (name && strcmp(d->cols[c]->name, name) == 0) streamed = 1;
        if (streamed || !name) continue;
        const nodus_ss_col_t *cc = nodus_ss_catalog_find_col(t, name);
        if (!cc) { sqlite3_finalize(pi); return NSS_DEC_NO_FILLER; }
        if (!notnull && !pk) continue;        /* NULL is its canonical value */
        if (hasdef) continue;
        if (cc->role != NSS_ROLE_CONST && cc->role != NSS_ROLE_DCOL &&
            cc->role != NSS_ROLE_OPEN && cc->role != NSS_ROLE_DERIVED) {
            sqlite3_finalize(pi);
            return NSS_DEC_NO_FILLER;
        }
        o += (size_t)snprintf(sql + o, sizeof(sql) - o, ",%s", name);
        to += (size_t)snprintf(tail + to, sizeof(tail) - to, ",%s",
                               filler_literal(t, name, dtype));
    }
    sqlite3_finalize(pi);
    o += (size_t)snprintf(sql + o, sizeof(sql) - o, ") VALUES (%s)", tail);
    if (o >= sizeof(sql) || to >= sizeof(tail)) return NSS_DEC_LOCAL;
    if (sqlite3_prepare_v2(d->db, sql, -1, &d->ins, NULL) != SQLITE_OK) {
        QGP_LOG_ERROR(LOG_TAG, "%s: insert prepare failed: %s", t->name,
                      sqlite3_errmsg(d->db));
        return NSS_DEC_LOCAL;
    }
    for (size_t i = 0; i < d->npk; i++) {
        uint32_t b = d->bound[d->pk[i]];
        d->prev[i].buf = malloc(b ? b : 1);
        d->curv[i].buf = malloc(b ? b : 1);
        if (!d->prev[i].buf || !d->curv[i].buf) return NSS_DEC_LOCAL;
    }
    d->cur = t;
    d->rows = 0;
    d->have_prev = false;
    d->col = 0;
    return 0;
}

nss_dec_t *nss_dec_new(sqlite3 *db, const nss_dec_limits_t *lim,
                       const nss_dec_host_t *host, int *err) {
    int dummy;
    if (!err) err = &dummy;
    *err = NSS_DEC_LOCAL;
    if (!db || !lim || lim->max_stream_bytes == 0 ||
        lim->max_rows_per_table == 0 || lim->max_evidence_len == 0) {
        *err = NSS_DEC_BAD_ORDER;
        return NULL;
    }
    nss_dec_t *d = calloc(1, sizeof(*d));
    if (!d) return NULL;
    d->db = db;
    d->lim = *lim;
    if (host) d->host = *host;
    d->ntabs = stream_tables(d->tabs, 128);
    if (d->ntabs == 0 || d->ntabs > 128) { free(d); return NULL; }

    /* fixed working memory, before any wire byte: the largest value the
     * catalog (or the host's pending cap) permits */
    size_t maxv = lim->max_evidence_len > NSS_HASH_LEN
                      ? lim->max_evidence_len : NSS_HASH_LEN;
    for (size_t i = 0; i < d->ntabs; i++) {
        const nodus_ss_col_t *cs[COL_MAX];
        size_t n = streamed_cols(d->tabs[i], cs, COL_MAX);
        for (size_t c = 0; c < n; c++) {
            uint32_t b = col_bound(cs[c], lim->pending_len_cap);
            if (b > maxv) maxv = b;
        }
    }
    d->valcap = maxv;
    d->valbuf = malloc(maxv ? maxv : 1);
    d->reclen = 8 + (size_t)DNA_V2_SEGMENT_BLOCKS * NSS_HASH_LEN;
    d->rec = malloc(d->reclen);
    if (!d->valbuf || !d->rec) { nss_dec_free(d); return NULL; }
    d->ad7_bound[0] = NSS_HASH_LEN;
    d->ad7_bound[1] = lim->max_evidence_len;
    if (sqlite3_prepare_v2(db, "SELECT root FROM v2_storage_segments WHERE "
                               "k = ?1", -1, &d->seg_root, NULL) != SQLITE_OK) {
        nss_dec_free(d);
        return NULL;
    }
    /* The schema migration seeds a few rows of its own (validator_stats'
     * active_count, ...); the stream is the whole content of every streamed
     * table, so the decoder starts from empty tables. */
    if (sqlite3_exec(db, "SAVEPOINT ssdec_init", NULL, NULL, NULL)
        != SQLITE_OK) { nss_dec_free(d); return NULL; }
    for (size_t i = 0; i < d->ntabs; i++) {
        char sql[96];
        snprintf(sql, sizeof(sql), "DELETE FROM %s", d->tabs[i]->name);
        if (sqlite3_exec(db, sql, NULL, NULL, NULL) != SQLITE_OK) {
            sqlite3_exec(db, "ROLLBACK TO ssdec_init; RELEASE ssdec_init",
                         NULL, NULL, NULL);
            nss_dec_free(d);
            return NULL;
        }
    }
    if (sqlite3_exec(db, "RELEASE ssdec_init", NULL, NULL, NULL)
        != SQLITE_OK) { nss_dec_free(d); return NULL; }
    *err = 0;
    return d;
}

static int fail(nss_dec_t *d, int e) { d->dead = 1; return e; }

static int cmp_pkval(const pkval_t *a, const pkval_t *b) {
    if (a->type != b->type) return a->type < b->type ? -1 : 1;
    if (a->type == NSS_TYPE_NULL) return 0;
    if (a->type == NSS_TYPE_INTEGER) {
        int64_t x = (int64_t)rd64(a->buf), y = (int64_t)rd64(b->buf);
        return x < y ? -1 : x > y ? 1 : 0;
    }
    uint32_t m = a->len < b->len ? a->len : b->len;
    int c = m ? memcmp(a->buf, b->buf, m) : 0;
    if (c) return c < 0 ? -1 : 1;
    return a->len < b->len ? -1 : a->len > b->len ? 1 : 0;
}

/* the value of column d->col is complete in valbuf (len d->clen) */
static int col_done(nss_dec_t *d) {
    if (d->sec == SEC_AD7) {
        if (d->col == 0) {
            memcpy(d->ad7_hash, d->valbuf, NSS_HASH_LEN);
        } else {
            if (d->ad7_have_prev &&
                memcmp(d->ad7_hash, d->ad7_prev, NSS_HASH_LEN) <= 0)
                return NSS_DEC_BAD_ORDER_PK;
            memcpy(d->ad7_prev, d->ad7_hash, NSS_HASH_LEN);
            d->ad7_have_prev = true;
            if (d->host.on_evidence &&
                d->host.on_evidence(d->host.ud, d->ad7_hash, d->valbuf,
                                    d->clen) != 0)
                return NSS_DEC_BAD_SECTION;
        }
        return 0;
    }
    /* a catalog table: bind (SQLite copies: TRANSIENT) */
    int pi = (int)d->col + 1;
    int rc = SQLITE_OK;
    switch (d->ctype) {
    case NSS_TYPE_NULL:    rc = sqlite3_bind_null(d->ins, pi); break;
    case NSS_TYPE_INTEGER: rc = sqlite3_bind_int64(d->ins, pi,
                                  (sqlite3_int64)rd64(d->valbuf)); break;
    case NSS_TYPE_BLOB:    rc = sqlite3_bind_blob(d->ins, pi, d->valbuf,
                                  (int)d->clen, SQLITE_TRANSIENT); break;
    case NSS_TYPE_TEXT:    rc = sqlite3_bind_text(d->ins, pi,
                                  (const char *)d->valbuf, (int)d->clen,
                                  SQLITE_TRANSIENT); break;
    }
    if (rc != SQLITE_OK) return NSS_DEC_LOCAL;
    for (size_t i = 0; i < d->npk; i++) {
        if ((size_t)d->pk[i] != d->col) continue;
        d->curv[i].type = d->ctype;
        d->curv[i].len = d->clen;
        if (d->clen) memcpy(d->curv[i].buf, d->valbuf, d->clen);
    }
    return 0;
}

static int row_done(nss_dec_t *d) {
    if (d->sec == SEC_AD7) {
        d->rows++;
        return d->rows > d->lim.max_rows_per_table ? NSS_DEC_ROW_BOUND : 0;
    }
    if (d->have_prev) {
        /* strictly ascending over the pk tuple */
        int c = 0;
        for (size_t i = 0; i < d->npk && c == 0; i++)
            c = cmp_pkval(&d->curv[i], &d->prev[i]);
        if (c <= 0) return NSS_DEC_BAD_ORDER_PK;
    }
    for (size_t i = 0; i < d->npk; i++) {
        d->prev[i].type = d->curv[i].type;
        d->prev[i].len = d->curv[i].len;
        if (d->curv[i].len) memcpy(d->prev[i].buf, d->curv[i].buf,
                                   d->curv[i].len);
    }
    d->have_prev = true;
    d->rows++;
    if (d->rows > d->lim.max_rows_per_table) return NSS_DEC_ROW_BOUND;
    int rc = sqlite3_step(d->ins);
    sqlite3_reset(d->ins);
    if (rc == SQLITE_DONE) return 0;
    int ext = sqlite3_extended_errcode(d->db);
    if ((ext & 0xff) == SQLITE_CONSTRAINT) {
        QGP_LOG_ERROR(LOG_TAG, "%s: row refused by the schema: %s",
                      d->cur ? d->cur->name : "?", sqlite3_errmsg(d->db));
        return NSS_DEC_CONSTRAINT;
    }
    QGP_LOG_ERROR(LOG_TAG, "%s: insert failed: %s",
                  d->cur ? d->cur->name : "?", sqlite3_errmsg(d->db));
    return NSS_DEC_LOCAL;
}

static void end_section_table(nss_dec_t *d) {
    if (d->sec == SEC_TABLE && d->cur) {
        for (size_t i = 0; i < d->ntabs; i++)
            if (d->tabs[i] == d->cur) d->rows_total[i] = d->rows;
        cur_table_close(d);
    }
}

static int header_done(nss_dec_t *d) {
    if (memcmp(d->hdr, NSS_STREAM_TAG, NSS_TAG_LEN) != 0) return NSS_DEC_BAD_TAG;
    uint32_t index = rd32(d->hdr + NSS_TAG_LEN);
    uint32_t ncols = rd32(d->hdr + NSS_TAG_LEN + 4);
    end_section_table(d);
    if (index == NSS_SS_INDEX_AD7) {
        if (d->next_table != d->ntabs) return NSS_DEC_MISSING_TABLE;
        if (d->saw_ad7) return NSS_DEC_BAD_ORDER;
        if (ncols != 2) return NSS_DEC_BAD_COLUMN_COUNT;
        d->sec = SEC_AD7; d->saw_ad7 = true; d->rows = 0;
        d->ad7_have_prev = false;
        return 0;
    }
    if (index == NSS_SS_INDEX_AD9) {
        if (!d->saw_ad7) return NSS_DEC_MISSING_TABLE;
        if (d->saw_ad9) return NSS_DEC_BAD_ORDER;
        if (ncols != 0) return NSS_DEC_BAD_COLUMN_COUNT;
        d->sec = SEC_AD9; d->saw_ad9 = true; d->ad9_prev_k = 0;
        return 0;
    }
    if (d->saw_ad7) return NSS_DEC_BAD_ORDER;
    if (index >= d->ntabs) return NSS_DEC_UNKNOWN_TABLE;
    if (index < d->next_table) return NSS_DEC_BAD_ORDER;
    if (index > d->next_table) return NSS_DEC_MISSING_TABLE;
    const nodus_ss_table_t *t = d->tabs[index];
    const nodus_ss_col_t *cs[COL_MAX];
    if (ncols != streamed_cols(t, cs, COL_MAX)) return NSS_DEC_BAD_COLUMN_COUNT;
    int r = table_open(d, t);
    if (r != 0) return r;
    d->sec = SEC_TABLE;
    d->next_table++;
    return 0;
}

/* a column's type byte arrived; validate it against the catalog / section */
static int coltype_check(nss_dec_t *d, uint8_t ty) {
    if (ty > NSS_TYPE_TEXT) return NSS_DEC_BAD_TYPE;
    d->ctype = ty;
    d->lenbuf[0] = 0;
    d->cgot = 0;
    if (d->sec == SEC_AD7) {
        if (ty != NSS_TYPE_BLOB) return NSS_DEC_BAD_TYPE;
        return 0;
    }
    const nodus_ss_col_t *c = d->cols[d->col];
    if (ty == NSS_TYPE_NULL) return c->nullable ? 0 : NSS_DEC_BAD_NULL;
    if (ty == NSS_TYPE_INTEGER) return c->storage == NSS_ST_INTEGER
                                           ? 0 : NSS_DEC_BAD_TYPE;
    if (ty == NSS_TYPE_BLOB) return c->storage == NSS_ST_BLOB
                                        ? 0 : NSS_DEC_BAD_TYPE;
    return c->storage == NSS_ST_TEXT ? 0 : NSS_DEC_BAD_TYPE;
}

static int len_check(nss_dec_t *d, uint32_t len) {
    if (d->sec == SEC_AD7) {
        if (d->col == 0) return len == NSS_HASH_LEN ? 0 : NSS_DEC_BAD_LENGTH;
        return (len > 0 && len <= d->lim.max_evidence_len)
                   ? 0 : NSS_DEC_BAD_LENGTH;
    }
    const nodus_ss_col_t *c = d->cols[d->col];
    if (d->ctype == NSS_TYPE_NULL) return len == 0 ? 0 : NSS_DEC_BAD_LENGTH;
    if (d->ctype == NSS_TYPE_INTEGER) return len == 8 ? 0 : NSS_DEC_BAD_LENGTH;
    if (c->len_kind == NSS_LEN_PENDING && d->lim.pending_len_cap == 0)
        return NSS_DEC_LENGTH_PENDING;
    if (c->len_kind == NSS_LEN_EXACT) return len == c->len
                                                 ? 0 : NSS_DEC_BAD_LENGTH;
    return len <= d->bound[d->col] ? 0 : NSS_DEC_BAD_LENGTH;
}

static size_t sec_ncols(const nss_dec_t *d) {
    return d->sec == SEC_AD7 ? 2 : d->nc;
}

static int consume(nss_dec_t *d, const uint8_t *p, size_t n) {
    size_t i = 0;
    while (i < n) {
        switch (d->st) {
        case ST_ITEM: {
            uint8_t b = p[i];
            if (b == NSS_STREAM_TAG[0]) {
                d->hdr[0] = b; d->hdrgot = 1; d->st = ST_HDR; i++;
            } else if (d->sec == SEC_AD9) {
                d->recgot = 0; d->st = ST_REC;              /* no i++ */
            } else if ((d->sec == SEC_TABLE || d->sec == SEC_AD7) &&
                       b <= NSS_TYPE_TEXT) {
                if (d->sec == SEC_TABLE &&
                    d->rows >= d->lim.max_rows_per_table)
                    return NSS_DEC_ROW_BOUND;
                d->col = 0;
                int r = coltype_check(d, b);
                if (r) return r;
                d->st = ST_LEN; d->cgot = 0; i++;
            } else {
                return NSS_DEC_BAD_TAG;
            }
            break;
        }
        case ST_HDR: {
            size_t need = sizeof(d->hdr) - d->hdrgot;
            size_t take = n - i < need ? n - i : need;
            memcpy(d->hdr + d->hdrgot, p + i, take);
            d->hdrgot += take; i += take;
            if (d->hdrgot == sizeof(d->hdr)) {
                int r = header_done(d);
                if (r) return r;
                d->st = ST_ITEM;
            }
            break;
        }
        case ST_COLTYPE: {
            int r = coltype_check(d, p[i]);
            if (r) return r;
            d->st = ST_LEN; d->cgot = 0; i++;
            break;
        }
        case ST_LEN: {
            while (d->cgot < 4 && i < n) d->lenbuf[d->cgot++] = p[i++];
            if (d->cgot < 4) break;
            d->clen = rd32(d->lenbuf);
            int r = len_check(d, d->clen);
            if (r) return r;
            d->cgot = 0;
            if (d->clen == 0) goto value_complete;
            d->st = ST_VAL;
            break;
        }
        case ST_VAL: {
            size_t need = d->clen - d->cgot;
            size_t take = n - i < need ? n - i : need;
            memcpy(d->valbuf + d->cgot, p + i, take);
            d->cgot += (uint32_t)take; i += take;
            if (d->cgot < d->clen) break;
            goto value_complete;
        }
        case ST_REC: {
            size_t need = d->reclen - d->recgot;
            size_t take = n - i < need ? n - i : need;
            memcpy(d->rec + d->recgot, p + i, take);
            d->recgot += take; i += take;
            if (d->recgot < d->reclen) break;
            uint64_t k = rd64(d->rec);
            if (k == 0 || k <= d->ad9_prev_k || (k >> 56) != 0)
                return NSS_DEC_BAD_ORDER_PK;
            d->ad9_prev_k = k;
            sqlite3_reset(d->seg_root);
            sqlite3_bind_int64(d->seg_root, 1, (sqlite3_int64)k);
            int sr = sqlite3_step(d->seg_root);
            if (sr != SQLITE_ROW) {
                sqlite3_reset(d->seg_root);
                return sr == SQLITE_DONE ? NSS_DEC_BAD_SECTION : NSS_DEC_LOCAL;
            }
            uint8_t want[NSS_HASH_LEN];
            if (sqlite3_column_bytes(d->seg_root, 0) != NSS_HASH_LEN) {
                sqlite3_reset(d->seg_root);
                return NSS_DEC_BAD_SECTION;
            }
            memcpy(want, sqlite3_column_blob(d->seg_root, 0), NSS_HASH_LEN);
            sqlite3_reset(d->seg_root);
            uint8_t got[NSS_HASH_LEN];
            if (dna_v2_segment_root(k, (const uint8_t (*)[NSS_HASH_LEN])
                                       (d->rec + 8), got) != 0)
                return NSS_DEC_LOCAL;
            if (memcmp(got, want, NSS_HASH_LEN) != 0)
                return NSS_DEC_BAD_SECTION;
            if (d->host.on_segment &&
                d->host.on_segment(d->host.ud, k, d->rec + 8,
                                   DNA_V2_SEGMENT_BLOCKS) != 0)
                return NSS_DEC_BAD_SECTION;
            d->st = ST_ITEM;
            break;
        }
        }
        continue;
    value_complete: {
            int r = col_done(d);
            if (r) return r;
            d->col++;
            if (d->col == sec_ncols(d)) {
                r = row_done(d);
                if (r) return r;
                d->st = ST_ITEM;
            } else {
                d->st = ST_COLTYPE;
            }
        }
    }
    return 0;
}

int nss_dec_feed(nss_dec_t *d, const uint8_t *p, size_t n) {
    if (!d || d->dead) return NSS_DEC_LOCAL;
    if (n == 0) return 0;
    if (d->total + n < d->total || d->total + n > d->lim.max_stream_bytes)
        return fail(d, NSS_DEC_STREAM_BOUND);
    char *err = NULL;
    if (sqlite3_exec(d->db, "SAVEPOINT ssdec", NULL, NULL, &err)
        != SQLITE_OK) {
        sqlite3_free(err);
        return fail(d, NSS_DEC_LOCAL);
    }
    d->total += n;
    int r = consume(d, p, n);
    NSS_FAULT_POINT("restore.chunk_apply");     /* rows of this chunk written,
                                                 * savepoint still open */
    if (r == 0) {
        if (sqlite3_exec(d->db, "RELEASE ssdec", NULL, NULL, NULL)
            != SQLITE_OK) return fail(d, NSS_DEC_LOCAL);
        return 0;
    }
    sqlite3_exec(d->db, "ROLLBACK TO ssdec; RELEASE ssdec", NULL, NULL, NULL);
    return fail(d, r);
}

int nss_dec_finish(nss_dec_t *d) {
    if (!d || d->dead) return NSS_DEC_LOCAL;
    if (d->st != ST_ITEM) return fail(d, NSS_DEC_TRAILING);
    end_section_table(d);
    if (d->next_table != d->ntabs || !d->saw_ad7 || !d->saw_ad9)
        return fail(d, NSS_DEC_MISSING_TABLE);
    d->sec = SEC_DONE;
    return 0;
}
