/**
 * Nodus — DHT record store
 *
 * Contracts, the schema's meaning, transactions and what a crash leaves
 * behind: kad_store.h.
 */

#include "kad/kad_store.h"

#include "crypto/hash/qgp_sha3.h"
#include "crypto/utils/qgp_log.h"

#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "crypto/utils/qgp_safe_string.h"   /* unsafe-string poison guard */

#define LOG_TAG "KAD_STORE"

#define SCHEMA_VERSION 1            /* PRAGMA user_version=1 below */

/* The SQL below writes the kinds as numbers. */
_Static_assert(KAD_KIND_OWNED == 1 && KAD_KIND_OPEN == 2,
               "kind numbers are written into the SQL text");
_Static_assert(KAD_STORE_CHARGE(0) == 8243,
               "L6: 2592 + 4627 + 1024 bytes for a row without a body");

/* ── Schema ──────────────────────────────────────────────────────── */

/* The counters are kept by triggers, in the statement that changes the row:
 * a row and its counters cannot disagree. Nothing ever changes the kind, key
 * or writer of a row, so the update trigger watches the charge only.
 * The long columns come last: what stands behind a body is reached only
 * through all pages of that body. The two due indexes answer "what is due"
 * without looking at the rows that are not. */
static const char SCHEMA_SQL[] =
    "CREATE TABLE records ("
    " kind INTEGER NOT NULL,"
    " rkey BLOB NOT NULL,"
    " writer BLOB NOT NULL,"
    " seq BLOB NOT NULL,"          /* 8 bytes big-endian (L22) */
    " end_time BLOB NOT NULL,"     /* 8 bytes big-endian, 0 = no end */
    " digest BLOB NOT NULL,"       /* SHA3-512(R) (C4) */
    " charge INTEGER NOT NULL,"
    " roff INTEGER NOT NULL,"      /* L14 offset, 0 to 599 */
    " t_pub INTEGER NOT NULL,"     /* republish time */
    " t_maint INTEGER NOT NULL,"   /* maintenance time */
    " label BLOB NOT NULL,"
    " pk BLOB NOT NULL,"
    " sig BLOB NOT NULL,"
    " body BLOB NOT NULL,"
    " PRIMARY KEY (kind, rkey, writer));"
    "CREATE INDEX idx_records_end ON records (end_time);"
    "CREATE INDEX idx_records_pub ON records"
    " (t_pub + roff, kind, rkey, writer);"
    "CREATE INDEX idx_records_maint ON records"
    " (t_maint + roff, kind, rkey, writer);"
    "CREATE TABLE totals ("
    " id INTEGER PRIMARY KEY CHECK (id = 1),"
    " n INTEGER NOT NULL, bytes INTEGER NOT NULL);"
    "INSERT INTO totals (id, n, bytes) VALUES (1, 0, 0);"
    "CREATE TABLE owners ("
    " owner BLOB PRIMARY KEY, n INTEGER NOT NULL, bytes INTEGER NOT NULL)"
    " WITHOUT ROWID;"
    "CREATE TABLE meta (k TEXT PRIMARY KEY, v BLOB NOT NULL) WITHOUT ROWID;"
    "CREATE TRIGGER trg_records_ins AFTER INSERT ON records BEGIN"
    " INSERT OR IGNORE INTO owners (owner, n, bytes) VALUES (NEW.writer, 0, 0);"
    " UPDATE owners SET n = n + 1, bytes = bytes + NEW.charge"
    "  WHERE owner = NEW.writer;"
    " UPDATE totals SET n = n + 1, bytes = bytes + NEW.charge WHERE id = 1;"
    "END;"
    "CREATE TRIGGER trg_records_del AFTER DELETE ON records BEGIN"
    " UPDATE owners SET n = n - 1, bytes = bytes - OLD.charge"
    "  WHERE owner = OLD.writer;"
    " DELETE FROM owners WHERE owner = OLD.writer AND n = 0;"
    " UPDATE totals SET n = n - 1, bytes = bytes - OLD.charge WHERE id = 1;"
    "END;"
    "CREATE TRIGGER trg_records_upd AFTER UPDATE OF charge ON records BEGIN"
    " UPDATE owners SET bytes = bytes + NEW.charge - OLD.charge"
    "  WHERE owner = NEW.writer;"
    " UPDATE totals SET bytes = bytes + NEW.charge - OLD.charge WHERE id = 1;"
    "END;";

#define REC_COLS "kind,rkey,writer,label,pk,seq,end_time,body,sig"
#define ENTRY_COLS "kind,rkey,writer,seq,end_time,digest,length(body)"

/* One predicate for "has not ended", the SQL twin of kad_end_is_live: two
 * parameters, the 8 zero bytes and the 8 big-endian bytes of now. */
#define LIVE_SQL "(end_time = ? OR end_time > ?)"

struct kad_store {
    sqlite3           *db;
    kad_store_limits_t lim;
    nodus_key_t        node_id;
};

/* ── Small helpers ───────────────────────────────────────────────── */

static const uint8_t EMPTY_BLOB[1] = { 0 };
static const uint8_t ZERO8[8] = { 0 };

static void be64(uint8_t out[8], uint64_t v) {
    for (int i = 0; i < 8; i++)
        out[i] = (uint8_t)(v >> (8 * (7 - i)));
}

static uint64_t rd64(const uint8_t b[8]) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++)
        v = (v << 8) | b[i];
    return v;
}

static void log_db(sqlite3 *db, const char *what) {
    QGP_LOG_ERROR(LOG_TAG, "%s: %s", what, sqlite3_errmsg(db));
}

static int exec_sql(sqlite3 *db, const char *sql) {
    char *err = NULL;
    if (sqlite3_exec(db, sql, NULL, NULL, &err) != SQLITE_OK) {
        QGP_LOG_ERROR(LOG_TAG, "%s: %s", sql, err ? err : "unknown");
        sqlite3_free(err);
        return -1;
    }
    return 0;
}

/** Binds parameters one after the other; the first failure sticks. */
typedef struct {
    sqlite3_stmt *s;
    int           i;
    int           err;
} bind_t;

static void b_blob(bind_t *b, const void *p, size_t n) {   /* p outlives step */
    if (b->err) return;
    if (sqlite3_bind_blob(b->s, ++b->i, n ? p : EMPTY_BLOB, (int)n,
                          SQLITE_STATIC) != SQLITE_OK)
        b->err = 1;
}

static void b_int(bind_t *b, int64_t v) {
    if (b->err) return;
    if (sqlite3_bind_int64(b->s, ++b->i, v) != SQLITE_OK)
        b->err = 1;
}

static void b_be(bind_t *b, uint64_t v) {                    /* copied */
    uint8_t x[8];
    be64(x, v);
    if (b->err) return;
    if (sqlite3_bind_blob(b->s, ++b->i, x, 8, SQLITE_TRANSIENT) != SQLITE_OK)
        b->err = 1;
}

static void b_key(bind_t *b, const nodus_key_t *k) {
    b_blob(b, k->bytes, NODUS_KEY_BYTES);
}

static void b_live(bind_t *b, uint64_t now) {
    b_blob(b, ZERO8, 8);
    b_be(b, now);
}

/** Prepare; a bind_t is started on success. NULL on failure. */
static sqlite3_stmt *prep(kad_store_t *st, const char *sql, bind_t *b) {
    sqlite3_stmt *s = NULL;
    if (sqlite3_prepare_v2(st->db, sql, -1, &s, NULL) != SQLITE_OK) {
        log_db(st->db, "prepare");
        sqlite3_finalize(s);
        return NULL;
    }
    b->s = s;
    b->i = 0;
    b->err = 0;
    return s;
}

/** Run a statement that returns no row; finalizes it. 0 / -1. */
static int run(kad_store_t *st, sqlite3_stmt *s, const bind_t *b) {
    int rc = -1;
    if (!b->err) {
        if (sqlite3_step(s) == SQLITE_DONE)
            rc = 0;
        else
            log_db(st->db, "step");
    }
    sqlite3_finalize(s);
    return rc;
}

static bool col_is(sqlite3_stmt *s, int c, size_t n) {
    return sqlite3_column_type(s, c) == SQLITE_BLOB &&
           (size_t)sqlite3_column_bytes(s, c) == n;
}

static int col_key(sqlite3_stmt *s, int c, nodus_key_t *out) {
    if (!col_is(s, c, NODUS_KEY_BYTES)) return -1;
    memcpy(out->bytes, sqlite3_column_blob(s, c), NODUS_KEY_BYTES);
    return 0;
}

static int col_be(sqlite3_stmt *s, int c, uint64_t *out) {
    if (!col_is(s, c, 8)) return -1;
    *out = rd64(sqlite3_column_blob(s, c));
    return 0;
}

static bool kind_ok(uint8_t kind) {
    return kind == KAD_KIND_OWNED || kind == KAD_KIND_OPEN;
}

static bool step_cap_ok(size_t max) {
    return max >= 1 && (uint64_t)max < (uint64_t)INT64_MAX;
}

/* ── Records out of rows ─────────────────────────────────────────── */

void kad_store_rec_free(kad_store_rec_t *r) {
    if (!r) return;
    free(r->buf);
    memset(r, 0, sizeof(*r));
}

void kad_put_out_free(kad_put_out_t *out) {
    if (!out) return;
    kad_store_rec_free(&out->newer);
    memset(out, 0, sizeof(*out));
}

void kad_store_page_free(kad_store_page_t *page) {
    if (!page) return;
    for (size_t i = 0; i < page->n; i++)
        kad_store_rec_free(&page->recs[i]);
    free(page->recs);
    memset(page, 0, sizeof(*page));
}

/** Columns REC_COLS starting at c. 0 / -1 (a row that is not a record). */
static int rec_from_row(sqlite3_stmt *s, int c, kad_store_rec_t *out) {
    memset(out, 0, sizeof(*out));
    kad_record_t *r = &out->rec;

    int kind = sqlite3_column_int(s, c);
    if (!kind_ok((uint8_t)kind) || kind != (int)(uint8_t)kind) return -1;
    r->version = KAD_RECORD_VERSION;
    r->kind = (uint8_t)kind;

    if (col_key(s, c + 1, &r->key) != 0 ||
        col_key(s, c + 2, &r->writer) != 0 ||
        !col_is(s, c + 3, KAD_LABEL_BYTES) ||
        !col_is(s, c + 4, NODUS_PK_BYTES) ||
        col_be(s, c + 5, &r->seq) != 0 ||
        col_be(s, c + 6, &r->end) != 0 ||
        sqlite3_column_type(s, c + 7) != SQLITE_BLOB ||
        !col_is(s, c + 8, NODUS_SIG_BYTES))
        goto bad;
    memcpy(r->label, sqlite3_column_blob(s, c + 3), KAD_LABEL_BYTES);
    memcpy(r->pk.bytes, sqlite3_column_blob(s, c + 4), NODUS_PK_BYTES);
    memcpy(r->sig.bytes, sqlite3_column_blob(s, c + 8), NODUS_SIG_BYTES);

    int n = sqlite3_column_bytes(s, c + 7);
    if (n < 0 || (size_t)n > KAD_BODY_MAX) goto bad;
    if (n > 0) {
        out->buf = malloc((size_t)n);
        if (!out->buf) goto bad;
        memcpy(out->buf, sqlite3_column_blob(s, c + 7), (size_t)n);
        r->body = out->buf;
    }
    r->body_len = (size_t)n;
    return 0;

bad:
    free(out->buf);
    memset(out, 0, sizeof(*out));
    return -1;
}

/** Columns ENTRY_COLS starting at c. e->due is left 0. 0 / -1. */
static int entry_from_row(sqlite3_stmt *s, int c, kad_store_entry_t *e) {
    memset(e, 0, sizeof(*e));
    int kind = sqlite3_column_int(s, c);
    int64_t blen = sqlite3_column_int64(s, c + 6);
    if (!kind_ok((uint8_t)kind) || kind != (int)(uint8_t)kind ||
        col_key(s, c + 1, &e->key) != 0 ||
        col_key(s, c + 2, &e->writer) != 0 ||
        col_be(s, c + 3, &e->seq) != 0 ||
        col_be(s, c + 4, &e->end) != 0 ||
        col_key(s, c + 5, &e->digest) != 0 ||
        blen < 0 || (uint64_t)blen > KAD_BODY_MAX) {
        memset(e, 0, sizeof(*e));
        return -1;
    }
    e->kind = (uint8_t)kind;
    e->size = KAD_RECORD_FIXED_BYTES + (uint64_t)blen;
    return 0;
}

/* ── Open and close ──────────────────────────────────────────────── */

void kad_store_limits_default(kad_store_limits_t *out) {
    if (!out) return;
    out->owner_records = KAD_STORE_DEFAULT_OWNER_RECORDS;
    out->owner_bytes   = KAD_STORE_DEFAULT_OWNER_BYTES;
    out->node_records  = KAD_STORE_DEFAULT_NODE_RECORDS;
    out->node_bytes    = KAD_STORE_DEFAULT_NODE_BYTES;
}

static int user_version(sqlite3 *db, int *out) {
    sqlite3_stmt *s = NULL;
    int rc = -1;
    if (sqlite3_prepare_v2(db, "PRAGMA user_version", -1, &s, NULL) ==
            SQLITE_OK && sqlite3_step(s) == SQLITE_ROW) {
        *out = sqlite3_column_int(s, 0);
        rc = 0;
    } else {
        log_db(db, "user_version");
    }
    sqlite3_finalize(s);
    return rc;
}

/** The file's node id: 1 = same as ours, 0 = another, -1 = fault. */
static int meta_node_id_same(kad_store_t *st) {
    bind_t b;
    sqlite3_stmt *s = prep(st, "SELECT v FROM meta WHERE k = 'node_id'", &b);
    if (!s) return -1;
    int rc = -1;
    if (sqlite3_step(s) == SQLITE_ROW && col_is(s, 0, NODUS_KEY_BYTES))
        rc = memcmp(sqlite3_column_blob(s, 0), st->node_id.bytes,
                    NODUS_KEY_BYTES) == 0 ? 1 : 0;
    sqlite3_finalize(s);
    return rc;
}

static int create_schema(kad_store_t *st) {
    if (exec_sql(st->db, "BEGIN IMMEDIATE") != 0) return -1;
    bind_t b;
    sqlite3_stmt *s = NULL;
    if (exec_sql(st->db, SCHEMA_SQL) != 0) goto fail;
    s = prep(st, "INSERT INTO meta (k, v) VALUES ('node_id', ?)", &b);
    if (!s) goto fail;
    b_key(&b, &st->node_id);
    if (run(st, s, &b) != 0) goto fail;
    if (exec_sql(st->db, "PRAGMA user_version=1") != 0) goto fail;
    if (exec_sql(st->db, "COMMIT") != 0) goto fail;
    return 0;
fail:
    sqlite3_exec(st->db, "ROLLBACK", NULL, NULL, NULL);
    return -1;
}

kad_store_t *kad_store_open(const char *path, const nodus_key_t *node_id,
                            const kad_store_limits_t *limits) {
    if (!path || !node_id) return NULL;
    kad_store_t *st = calloc(1, sizeof(*st));
    if (!st) return NULL;
    st->node_id = *node_id;
    if (limits)
        st->lim = *limits;
    else
        kad_store_limits_default(&st->lim);

    if (sqlite3_open_v2(path, &st->db,
                        SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE |
                        SQLITE_OPEN_NOMUTEX, NULL) != SQLITE_OK) {
        if (st->db) log_db(st->db, "open");
        goto fail;
    }
    if (exec_sql(st->db, "PRAGMA journal_mode=WAL") != 0 ||
        exec_sql(st->db, "PRAGMA synchronous=NORMAL") != 0)
        goto fail;

    int ver = -1;
    if (user_version(st->db, &ver) != 0) goto fail;
    if (ver == 0) {
        if (create_schema(st) != 0) goto fail;
    } else if (ver == SCHEMA_VERSION) {
        if (meta_node_id_same(st) != 1) {
            QGP_LOG_ERROR(LOG_TAG, "%s was made for another node id: this "
                          "node's identity has changed. Delete the file to "
                          "begin with an empty one; the network fills it again",
                          path);
            goto fail;
        }
    } else {
        QGP_LOG_ERROR(LOG_TAG, "dht.db has version %d, expected %d", ver,
                      SCHEMA_VERSION);
        goto fail;
    }
    return st;

fail:
    if (st->db) sqlite3_close(st->db);
    free(st);
    return NULL;
}

void kad_store_close(kad_store_t *st) {
    if (!st) return;
    if (st->db) sqlite3_close(st->db);
    free(st);
}

/* ── Offset (L14) ────────────────────────────────────────────────── */

int kad_store_offset(const nodus_key_t *node_id, const nodus_key_t *key,
                     uint32_t *out) {
    if (!node_id || !key || !out) return -1;
    uint8_t in[2 * NODUS_KEY_BYTES], h[NODUS_KEY_BYTES];
    memcpy(in, node_id->bytes, NODUS_KEY_BYTES);
    memcpy(in + NODUS_KEY_BYTES, key->bytes, NODUS_KEY_BYTES);
    if (qgp_sha3_512(in, sizeof(in), h) != 0) return -1;
    *out = (uint32_t)(rd64(h) % KAD_STORE_OFFSET_MOD);
    return 0;
}

/* ── Rows ────────────────────────────────────────────────────────── */

typedef struct {
    bool        exists;
    uint64_t    seq;
    uint64_t    end;
    uint64_t    charge;
    nodus_key_t digest;
} row_meta_t;

/** What the row of (kind, key, writer) says about itself, no body. 0 / -1. */
static int load_meta(kad_store_t *st, uint8_t kind, const nodus_key_t *key,
                     const nodus_key_t *writer, row_meta_t *m) {
    memset(m, 0, sizeof(*m));
    bind_t b;
    sqlite3_stmt *s = prep(st,
        "SELECT seq,end_time,digest,charge FROM records"
        " WHERE kind = ? AND rkey = ? AND writer = ?", &b);
    if (!s) return -1;
    b_int(&b, kind);
    b_key(&b, key);
    b_key(&b, writer);
    int rc = -1;
    if (b.err) goto done;
    int step = sqlite3_step(s);
    if (step == SQLITE_DONE) {
        rc = 0;
    } else if (step == SQLITE_ROW) {
        int64_t charge = sqlite3_column_int64(s, 3);
        if (col_be(s, 0, &m->seq) == 0 && col_be(s, 1, &m->end) == 0 &&
            col_key(s, 2, &m->digest) == 0 && charge >= 0) {
            m->charge = (uint64_t)charge;
            m->exists = true;
            rc = 0;
        }
    } else {
        log_db(st->db, "load row");
    }
done:
    sqlite3_finalize(s);
    if (rc != 0) memset(m, 0, sizeof(*m));
    return rc;
}

/** The whole stored row. 1 = found, 0 = none, -1 = fault. Ended or not. */
static int load_full(kad_store_t *st, uint8_t kind, const nodus_key_t *key,
                     const nodus_key_t *writer, kad_store_rec_t *out) {
    memset(out, 0, sizeof(*out));
    bind_t b;
    sqlite3_stmt *s = prep(st,
        "SELECT " REC_COLS " FROM records"
        " WHERE kind = ? AND rkey = ? AND writer = ?", &b);
    if (!s) return -1;
    b_int(&b, kind);
    b_key(&b, key);
    b_key(&b, writer);
    int rc = -1;
    if (b.err) goto done;
    int step = sqlite3_step(s);
    if (step == SQLITE_DONE)
        rc = 0;
    else if (step == SQLITE_ROW)
        rc = rec_from_row(s, 0, out) == 0 ? 1 : -1;
    else
        log_db(st->db, "load record");
done:
    sqlite3_finalize(s);
    return rc;
}

/** Records and bytes now counted: of one owner (NULL = the node). 0 / -1. */
static int read_counts(kad_store_t *st, const nodus_key_t *owner,
                       uint64_t *n, uint64_t *bytes) {
    bind_t b;
    sqlite3_stmt *s = prep(st, owner
        ? "SELECT n,bytes FROM owners WHERE owner = ?"
        : "SELECT n,bytes FROM totals WHERE id = 1", &b);
    if (!s) return -1;
    if (owner) b_key(&b, owner);
    int rc = -1;
    if (b.err) goto done;
    int step = sqlite3_step(s);
    if (step == SQLITE_DONE && owner) {           /* an owner with no row */
        *n = 0;
        *bytes = 0;
        rc = 0;
    } else if (step == SQLITE_ROW) {
        int64_t cn = sqlite3_column_int64(s, 0);
        int64_t cb = sqlite3_column_int64(s, 1);
        if (cn >= 0 && cb >= 0) {
            *n = (uint64_t)cn;
            *bytes = (uint64_t)cb;
            rc = 0;
        }
    } else {
        log_db(st->db, "read counters");
    }
done:
    sqlite3_finalize(s);
    return rc;
}

/** "Would `add` more on top of `used` pass `cap`?" — overflow-safe. */
static bool over_cap(uint64_t used, uint64_t add, uint64_t cap) {
    return add > cap || used > cap - add;
}

/**
 * The room rules L6 and L7, growth only. new_row: a row comes into being;
 * otherwise old_charge is the charge of the row replaced. Returns 0 (room),
 * a KAD_REASON_* (refused) or -1 (fault).
 */
static int room_check(kad_store_t *st, const nodus_key_t *owner, bool new_row,
                      uint64_t old_charge, uint64_t new_charge) {
    uint64_t growth;
    if (new_row)
        growth = new_charge;
    else if (new_charge > old_charge)
        growth = new_charge - old_charge;
    else
        return 0;                       /* a replacement that does not grow */

    uint64_t on, ob, tn, tb;
    if (read_counts(st, owner, &on, &ob) != 0 ||
        read_counts(st, NULL, &tn, &tb) != 0)
        return -1;
    if (new_row && on >= st->lim.owner_records) return KAD_REASON_OWNER_FULL;
    if (over_cap(ob, growth, st->lim.owner_bytes)) return KAD_REASON_OWNER_FULL;
    if (new_row && tn >= st->lim.node_records) return KAD_REASON_NODE_FULL;
    if (over_cap(tb, growth, st->lim.node_bytes)) return KAD_REASON_NODE_FULL;
    return 0;
}

/* ── Put ─────────────────────────────────────────────────────────── */

static int write_row(kad_store_t *st, const kad_record_t *rec,
                     const nodus_key_t *digest, uint32_t off, uint64_t charge,
                     uint64_t now, bool replace, bool reset_maintenance) {
    bind_t b;
    sqlite3_stmt *s;
    if (replace) {
        s = prep(st,
            "UPDATE records SET label = ?, pk = ?, seq = ?, end_time = ?,"
            " body = ?, sig = ?, digest = ?, charge = ?, roff = ?, t_pub = ?,"
            " t_maint = CASE WHEN ? = 1 THEN ? ELSE t_maint END"
            " WHERE kind = ? AND rkey = ? AND writer = ?", &b);
        if (!s) return -1;
        b_blob(&b, rec->label, KAD_LABEL_BYTES);
        b_blob(&b, rec->pk.bytes, NODUS_PK_BYTES);
        b_be(&b, rec->seq);
        b_be(&b, rec->end);
        b_blob(&b, rec->body, rec->body_len);
        b_blob(&b, rec->sig.bytes, NODUS_SIG_BYTES);
        b_key(&b, digest);
        b_int(&b, (int64_t)charge);
        b_int(&b, off);
        b_int(&b, (int64_t)now);
        b_int(&b, reset_maintenance ? 1 : 0);
        b_int(&b, (int64_t)now);
        b_int(&b, rec->kind);
        b_key(&b, &rec->key);
        b_key(&b, &rec->writer);
    } else {
        s = prep(st,
            "INSERT INTO records (kind, rkey, writer, label, pk, seq,"
            " end_time, body, sig, digest, charge, roff, t_pub, t_maint)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", &b);
        if (!s) return -1;
        b_int(&b, rec->kind);
        b_key(&b, &rec->key);
        b_key(&b, &rec->writer);
        b_blob(&b, rec->label, KAD_LABEL_BYTES);
        b_blob(&b, rec->pk.bytes, NODUS_PK_BYTES);
        b_be(&b, rec->seq);
        b_be(&b, rec->end);
        b_blob(&b, rec->body, rec->body_len);
        b_blob(&b, rec->sig.bytes, NODUS_SIG_BYTES);
        b_key(&b, digest);
        b_int(&b, (int64_t)charge);
        b_int(&b, off);
        b_int(&b, (int64_t)now);
        b_int(&b, (int64_t)now);
    }
    if (run(st, s, &b) != 0) return -1;
    return sqlite3_changes(st->db) == 1 ? 0 : -1;
}

static int touch_published(kad_store_t *st, const kad_record_t *rec,
                           uint64_t now) {
    bind_t b;
    sqlite3_stmt *s = prep(st,
        "UPDATE records SET t_pub = ? WHERE kind = ? AND rkey = ?"
        " AND writer = ?", &b);
    if (!s) return -1;
    b_int(&b, (int64_t)now);
    b_int(&b, rec->kind);
    b_key(&b, &rec->key);
    b_key(&b, &rec->writer);
    if (run(st, s, &b) != 0) return -1;
    return sqlite3_changes(st->db) == 1 ? 0 : -1;
}

/** Inside the transaction. Sets out->result (and reason, newer); -1 = fault. */
static int put_locked(kad_store_t *st, const kad_record_t *rec, uint64_t now,
                      const nodus_key_t *digest, uint32_t off,
                      kad_put_out_t *out) {
    row_meta_t m;
    if (load_meta(st, rec->kind, &rec->key, &rec->writer, &m) != 0) return -1;

    bool replace = m.exists;
    bool reset_maintenance = !m.exists;     /* a row comes into being */
    if (m.exists && kad_end_is_live(m.end, now)) {
        if (memcmp(m.digest.bytes, digest->bytes, NODUS_KEY_BYTES) == 0) {
            if (touch_published(st, rec, now) != 0) return -1;
            out->result = KAD_PUTRES_HELD;
            return 0;
        }
        int c = kad_version_cmp(rec->seq, rec->end, m.seq, m.end);
        if (c <= 0) {
            kad_store_rec_t held;
            if (load_full(st, rec->kind, &rec->key, &rec->writer, &held) != 1)
                return -1;
            if (c == 0)
                c = kad_record_cmp(rec, &held.rec);
            if (c <= 0) {
                if (c == 0) {           /* same R but another digest column */
                    kad_store_rec_free(&held);
                    return -1;
                }
                out->newer = held;
                out->result = KAD_PUTRES_NEWER;
                return 0;
            }
            kad_store_rec_free(&held);
        }
    } else if (m.exists) {
        reset_maintenance = true;           /* an ended row: a new admission */
    }

    uint64_t charge = KAD_STORE_CHARGE(rec->body_len);
    int room = room_check(st, &rec->writer, !m.exists, m.charge, charge);
    if (room < 0) return -1;
    if (room > 0) {
        out->result = KAD_PUTRES_REFUSED;
        out->reason = (uint8_t)room;
        return 0;
    }
    if (write_row(st, rec, digest, off, charge, now, replace,
                  reset_maintenance) != 0)
        return -1;
    out->result = KAD_PUTRES_STORED;
    return 0;
}

kad_putres_t kad_store_put(kad_store_t *st, const kad_record_t *rec,
                           uint64_t now, kad_store_name_fn name_fn,
                           void *name_ctx, kad_put_out_t *out) {
    if (!out) return KAD_PUTRES_FAULT;
    memset(out, 0, sizeof(*out));
    out->result = KAD_PUTRES_FAULT;
    if (!st || !rec || now > (uint64_t)INT64_MAX) return KAD_PUTRES_FAULT;

    /* Authentic, then the lifetime rule, the name only when asked for. */
    uint8_t reason = KAD_REASON_NONE;
    kad_verdict_t v = kad_record_admit(rec, now, &reason);
    if (v == KAD_ASK_NAME) {
        kad_name_t nm = name_fn ? name_fn(name_ctx, &rec->writer)
                                : KAD_NAME_UNREADABLE;
        v = kad_life_check(rec->kind, rec->end, now, nm, &reason);
    }
    if (v == KAD_REFUSED) {
        out->result = KAD_PUTRES_REFUSED;
        out->reason = reason;
        return KAD_PUTRES_REFUSED;
    }
    if (v != KAD_OK) return KAD_PUTRES_FAULT;

    nodus_key_t digest;
    uint32_t off;
    if (kad_record_digest(rec, &digest) != 0 ||
        kad_store_offset(&st->node_id, &rec->key, &off) != 0)
        return KAD_PUTRES_FAULT;

    if (exec_sql(st->db, "BEGIN IMMEDIATE") != 0) return KAD_PUTRES_FAULT;
    if (put_locked(st, rec, now, &digest, off, out) != 0 ||
        exec_sql(st->db, "COMMIT") != 0) {
        sqlite3_exec(st->db, "ROLLBACK", NULL, NULL, NULL);
        kad_put_out_free(out);
        out->result = KAD_PUTRES_FAULT;
        return KAD_PUTRES_FAULT;
    }
    return out->result;
}

/* ── Get ─────────────────────────────────────────────────────────── */

int kad_store_get_owned(kad_store_t *st, const nodus_key_t *key, uint64_t now,
                        kad_store_rec_t *out) {
    if (!out) return KAD_HOLDER_UNREADABLE;
    memset(out, 0, sizeof(*out));
    if (!st || !key) return KAD_HOLDER_UNREADABLE;

    bind_t b;
    sqlite3_stmt *s = prep(st,
        "SELECT " REC_COLS " FROM records WHERE kind = 1 AND rkey = ? AND "
        LIVE_SQL " ORDER BY writer LIMIT 1", &b);
    if (!s) return KAD_HOLDER_UNREADABLE;
    b_key(&b, key);
    b_live(&b, now);
    int rc = KAD_HOLDER_UNREADABLE;
    if (b.err) goto done;
    int step = sqlite3_step(s);
    if (step == SQLITE_DONE) {
        rc = KAD_HOLDER_NOTHING;
    } else if (step == SQLITE_ROW) {
        if (rec_from_row(s, 0, out) == 0)
            rc = KAD_HOLDER_RECORDS;
    } else {
        log_db(st->db, "get");
    }
done:
    sqlite3_finalize(s);
    return rc;
}

int kad_store_get_page(kad_store_t *st, const nodus_key_t *key,
                       const nodus_key_t *only_writer,
                       const nodus_key_t *after, uint64_t budget,
                       uint64_t now, kad_store_page_t *page) {
    if (!page) return KAD_HOLDER_UNREADABLE;
    memset(page, 0, sizeof(*page));
    if (!st || !key || budget == 0) return KAD_HOLDER_UNREADABLE;

    /* Both passes see one state of the file. */
    if (exec_sql(st->db, "BEGIN") != 0) return KAD_HOLDER_UNREADABLE;

    /* Pass 1: which writers fit. Sizes only, no body is read. */
    char sql[400];
    snprintf(sql, sizeof(sql),
             "SELECT writer, length(body) FROM records"
             " WHERE kind = 2 AND rkey = ? AND " LIVE_SQL "%s%s"
             " ORDER BY writer",
             after ? " AND writer > ?" : "",
             only_writer ? " AND writer = ?" : "");
    bind_t b;
    nodus_key_t *writers = NULL;
    size_t n = 0, cap = 0;
    uint64_t used = 0;
    bool more = false;
    uint64_t next_size = 0;
    int rc = KAD_HOLDER_UNREADABLE;
    sqlite3_stmt *s = prep(st, sql, &b);
    if (!s) goto done;
    b_key(&b, key);
    b_live(&b, now);
    if (after) b_key(&b, after);
    if (only_writer) b_key(&b, only_writer);
    if (b.err) goto done;

    int step;
    while ((step = sqlite3_step(s)) == SQLITE_ROW) {
        int64_t blen = sqlite3_column_int64(s, 1);
        if (blen < 0 || (uint64_t)blen > KAD_BODY_MAX ||
            !col_is(s, 0, NODUS_KEY_BYTES))
            goto done;
        uint64_t size = KAD_RECORD_FIXED_BYTES + (uint64_t)blen;
        if (n > 0 && used + size > budget) {    /* the page is full */
            more = true;
            next_size = size;
            break;
        }
        if (n == cap) {
            size_t ncap = cap ? cap * 2 : 16;
            nodus_key_t *nw = realloc(writers, ncap * sizeof(*writers));
            if (!nw) goto done;
            writers = nw;
            cap = ncap;
        }
        memcpy(writers[n].bytes, sqlite3_column_blob(s, 0), NODUS_KEY_BYTES);
        n++;
        used += size;
    }
    if (step != SQLITE_ROW && step != SQLITE_DONE) {
        log_db(st->db, "page");
        goto done;
    }
    sqlite3_finalize(s);
    s = NULL;

    if (n == 0) {
        rc = KAD_HOLDER_NOTHING;
        goto done;
    }

    /* Pass 2: the bodies of the chosen entries. */
    page->recs = calloc(n, sizeof(*page->recs));
    if (!page->recs) goto done;
    for (size_t i = 0; i < n; i++) {
        if (load_full(st, KAD_KIND_OPEN, key, &writers[i],
                      &page->recs[i]) != 1)
            goto done;
        page->n = i + 1;
    }
    page->more = more;
    page->next_size = more ? next_size : 0;
    rc = KAD_HOLDER_RECORDS;

done:
    sqlite3_finalize(s);
    free(writers);
    if (exec_sql(st->db, "COMMIT") != 0) {
        sqlite3_exec(st->db, "ROLLBACK", NULL, NULL, NULL);
        rc = KAD_HOLDER_UNREADABLE;
    }
    if (rc != KAD_HOLDER_RECORDS) kad_store_page_free(page);
    return rc;
}

/* ── The two times ───────────────────────────────────────────────── */

int kad_store_times(kad_store_t *st, uint8_t kind, const nodus_key_t *key,
                    const nodus_key_t *writer, uint64_t now,
                    kad_store_times_t *out) {
    if (!out) return -1;
    memset(out, 0, sizeof(*out));
    if (!st || !key || !writer || !kind_ok(kind)) return -1;

    bind_t b;
    sqlite3_stmt *s = prep(st,
        "SELECT t_pub,t_maint,roff,end_time FROM records"
        " WHERE kind = ? AND rkey = ? AND writer = ?", &b);
    if (!s) return -1;
    b_int(&b, kind);
    b_key(&b, key);
    b_key(&b, writer);
    int rc = -1;
    if (b.err) goto done;
    int step = sqlite3_step(s);
    if (step == SQLITE_DONE) {
        rc = 0;
    } else if (step == SQLITE_ROW) {
        int64_t tp = sqlite3_column_int64(s, 0);
        int64_t tm = sqlite3_column_int64(s, 1);
        int64_t of = sqlite3_column_int64(s, 2);
        uint64_t end;
        if (tp >= 0 && tm >= 0 && of >= 0 && of < KAD_STORE_OFFSET_MOD &&
            col_be(s, 3, &end) == 0) {
            if (kad_end_is_live(end, now)) {
                out->published = (uint64_t)tp;
                out->maintained = (uint64_t)tm;
                out->offset = (uint32_t)of;
                out->republish_at = out->published + KAD_STORE_REPUBLISH_SEC +
                                    out->offset;
                out->maintain_at = out->maintained + KAD_STORE_MAINTAIN_SEC +
                                   out->offset;
                rc = 1;
            } else {
                rc = 0;
            }
        }
    } else {
        log_db(st->db, "times");
    }
done:
    sqlite3_finalize(s);
    return rc;
}

/** Set one time column of the live row with this digest. 1 / 0 / -1. */
static int set_time(kad_store_t *st, const char *column, uint8_t kind,
                    const nodus_key_t *key, const nodus_key_t *writer,
                    const nodus_key_t *digest, uint64_t now) {
    if (!st || !key || !writer || !digest || !kind_ok(kind) ||
        now > (uint64_t)INT64_MAX)
        return -1;
    char sql[256];
    snprintf(sql, sizeof(sql),
             "UPDATE records SET %s = ? WHERE kind = ? AND rkey = ?"
             " AND writer = ? AND digest = ? AND " LIVE_SQL, column);
    bind_t b;
    sqlite3_stmt *s = prep(st, sql, &b);
    if (!s) return -1;
    b_int(&b, (int64_t)now);
    b_int(&b, kind);
    b_key(&b, key);
    b_key(&b, writer);
    b_key(&b, digest);
    b_live(&b, now);
    if (run(st, s, &b) != 0) return -1;
    return sqlite3_changes(st->db) == 1 ? 1 : 0;
}

int kad_store_mark_published(kad_store_t *st, uint8_t kind,
                             const nodus_key_t *key, const nodus_key_t *writer,
                             const nodus_key_t *digest, uint64_t now) {
    return set_time(st, "t_pub", kind, key, writer, digest, now);
}

int kad_store_own_maintenance_finished(kad_store_t *st, uint8_t kind,
                                       const nodus_key_t *key,
                                       const nodus_key_t *writer,
                                       const nodus_key_t *digest,
                                       uint64_t now) {
    return set_time(st, "t_maint", kind, key, writer, digest, now);
}

/* ── Iteration, offers ───────────────────────────────────────────── */

/** Step a prepared entry query that was given LIMIT max + 1. The column after
 *  ENTRY_COLS is a time with its offset; `period` more is when it falls due
 *  (0: the entries have no due time). Finalizes. */
static int collect_entries(kad_store_t *st, sqlite3_stmt *s, const bind_t *b,
                           uint32_t period, kad_store_entry_t *out,
                           size_t max, size_t *n_out, bool *more_out) {
    size_t n = 0;
    bool more = false;
    int rc = -1;
    if (b->err) goto done;
    int step;
    while ((step = sqlite3_step(s)) == SQLITE_ROW) {
        if (n == max) {
            more = true;
            break;
        }
        if (entry_from_row(s, 0, &out[n]) != 0) goto done;
        if (period != 0) {
            int64_t t = sqlite3_column_int64(s, 7);
            if (t < 0) goto done;
            out[n].due = (uint64_t)t + period;
        }
        n++;
    }
    if (step != SQLITE_ROW && step != SQLITE_DONE) {
        log_db(st->db, "entries");
        goto done;
    }
    rc = 0;
done:
    sqlite3_finalize(s);
    if (rc == 0) {
        *n_out = n;
        *more_out = more;
    } else {
        memset(out, 0, max * sizeof(*out));
        *n_out = 0;
        *more_out = false;
    }
    return rc;
}

int kad_store_iter(kad_store_t *st, kad_iter_t which, uint64_t now,
                   const kad_store_pos_t *after, kad_store_entry_t *out,
                   size_t max, size_t *n_out, bool *more_out) {
    if (!n_out || !more_out) return -1;
    *n_out = 0;
    *more_out = false;
    if (!st || !out || !step_cap_ok(max) || now > (uint64_t)INT64_MAX ||
        (after && !kind_ok(after->kind)))
        return -1;

    const char *time_col, *index;
    uint32_t period;
    if (which == KAD_ITER_ALL) {
        time_col = index = NULL;
        period = 0;
    } else if (which == KAD_ITER_REPUBLISH) {
        time_col = "t_pub + roff";
        index = "idx_records_pub";
        period = KAD_STORE_REPUBLISH_SEC;
    } else if (which == KAD_ITER_MAINTAIN) {
        time_col = "t_maint + roff";
        index = "idx_records_maint";
        period = KAD_STORE_MAINTAIN_SEC;
    } else {
        return -1;
    }
    if (after && after->due > (uint64_t)INT64_MAX) return -1;

    /* The due lists start at the cursor's second in the index; what stands
     * before the cursor within that second is stepped over. */
    char sql[512];
    if (period == 0)
        snprintf(sql, sizeof(sql),
                 "SELECT " ENTRY_COLS " FROM records WHERE " LIVE_SQL "%s"
                 " ORDER BY kind, rkey, writer LIMIT ?",
                 after ? " AND (kind, rkey, writer) > (?, ?, ?)" : "");
    else
        snprintf(sql, sizeof(sql),
                 "SELECT " ENTRY_COLS ", %s FROM records INDEXED BY %s"
                 " WHERE " LIVE_SQL " AND %s <= ?%s%s%s%s"
                 " ORDER BY %s, kind, rkey, writer LIMIT ?",
                 time_col, index, time_col,
                 after ? " AND " : "", after ? time_col : "",
                 after ? " >= ? AND (" : "",
                 after ? (which == KAD_ITER_REPUBLISH
                     ? "t_pub + roff > ? OR (kind, rkey, writer) > (?, ?, ?))"
                     : "t_maint + roff > ? OR (kind, rkey, writer) > (?, ?, ?))")
                       : "",
                 time_col);
    bind_t b;
    sqlite3_stmt *s = prep(st, sql, &b);
    if (!s) return -1;
    b_live(&b, now);
    if (period != 0) b_int(&b, (int64_t)now - period);
    if (after) {
        if (period != 0) {
            b_int(&b, (int64_t)after->due - period);
            b_int(&b, (int64_t)after->due - period);
        }
        b_int(&b, after->kind);
        b_key(&b, &after->key);
        b_key(&b, &after->writer);
    }
    b_int(&b, (int64_t)max + 1);
    return collect_entries(st, s, &b, period, out, max, n_out, more_out);
}

int kad_store_key_entries(kad_store_t *st, uint8_t kind,
                          const nodus_key_t *key,
                          const nodus_key_t *after_writer, uint64_t now,
                          kad_store_entry_t *out, size_t max,
                          size_t *n_out, bool *more_out) {
    if (!n_out || !more_out) return -1;
    *n_out = 0;
    *more_out = false;
    if (!st || !key || !out || !kind_ok(kind) || !step_cap_ok(max)) return -1;

    char sql[300];
    snprintf(sql, sizeof(sql),
             "SELECT " ENTRY_COLS " FROM records WHERE kind = ? AND rkey = ?"
             " AND " LIVE_SQL "%s ORDER BY writer LIMIT ?",
             after_writer ? " AND writer > ?" : "");
    bind_t b;
    sqlite3_stmt *s = prep(st, sql, &b);
    if (!s) return -1;
    b_int(&b, kind);
    b_key(&b, key);
    b_live(&b, now);
    if (after_writer) b_key(&b, after_writer);
    b_int(&b, (int64_t)max + 1);
    return collect_entries(st, s, &b, 0, out, max, n_out, more_out);
}

int kad_store_offer_answer(kad_store_t *st, uint8_t kind,
                           const nodus_key_t *key, const nodus_key_t *writer,
                           uint64_t seq, uint64_t end,
                           const nodus_key_t *digest, uint64_t now) {
    if (!st || !key || !writer || !digest || !kind_ok(kind))
        return KAD_OFFER_UNREADABLE;
    row_meta_t m;
    if (load_meta(st, kind, key, writer, &m) != 0) return KAD_OFFER_UNREADABLE;
    if (!m.exists || !kad_end_is_live(m.end, now)) return KAD_OFFER_WANT;
    if (memcmp(m.digest.bytes, digest->bytes, NODUS_KEY_BYTES) == 0)
        return KAD_OFFER_HAVE;
    if (kad_version_cmp(m.seq, m.end, seq, end) > 0) return KAD_OFFER_NEWER;
    return KAD_OFFER_WANT;
}

/* ── Removal ─────────────────────────────────────────────────────── */

int kad_store_remove_if(kad_store_t *st, uint8_t kind, const nodus_key_t *key,
                        const nodus_key_t *writer, const nodus_key_t *digest) {
    if (!st || !key || !writer || !digest || !kind_ok(kind)) return -1;
    bind_t b;
    sqlite3_stmt *s = prep(st,
        "DELETE FROM records WHERE kind = ? AND rkey = ? AND writer = ?"
        " AND digest = ?", &b);
    if (!s) return -1;
    b_int(&b, kind);
    b_key(&b, key);
    b_key(&b, writer);
    b_key(&b, digest);
    if (run(st, s, &b) != 0) return -1;
    return sqlite3_changes(st->db) == 1 ? 1 : 0;
}

int kad_store_sweep(kad_store_t *st, uint64_t now, size_t max,
                    size_t *removed, bool *more) {
    if (!removed || !more) return -1;
    *removed = 0;
    *more = false;
    if (!st || !step_cap_ok(max) || now > (uint64_t)INT64_MAX) return -1;

    bind_t b;
    sqlite3_stmt *s = prep(st,
        "DELETE FROM records WHERE rowid IN (SELECT rowid FROM records"
        " WHERE end_time > ? AND end_time <= ?"
        " ORDER BY end_time, kind, rkey, writer LIMIT ?)", &b);
    if (!s) return -1;
    b_blob(&b, ZERO8, 8);
    b_be(&b, now);
    b_int(&b, (int64_t)max);
    if (run(st, s, &b) != 0) return -1;
    int gone = sqlite3_changes(st->db);
    if (gone < 0) return -1;

    s = prep(st,
        "SELECT 1 FROM records WHERE end_time > ? AND end_time <= ? LIMIT 1",
        &b);
    if (!s) return -1;
    b_blob(&b, ZERO8, 8);
    b_be(&b, now);
    int step = b.err ? SQLITE_ERROR : sqlite3_step(s);
    sqlite3_finalize(s);
    if (step != SQLITE_ROW && step != SQLITE_DONE) return -1;
    *removed = (size_t)gone;
    *more = step == SQLITE_ROW;
    return 0;
}

/* ── Counters ────────────────────────────────────────────────────── */

int kad_store_stats(kad_store_t *st, kad_store_stats_t *out) {
    if (!out) return -1;
    memset(out, 0, sizeof(*out));
    if (!st) return -1;
    return read_counts(st, NULL, &out->records, &out->bytes);
}

int kad_store_owner_stats(kad_store_t *st, const nodus_key_t *owner,
                          kad_store_stats_t *out) {
    if (!out) return -1;
    memset(out, 0, sizeof(*out));
    if (!st || !owner) return -1;
    return read_counts(st, owner, &out->records, &out->bytes);
}
