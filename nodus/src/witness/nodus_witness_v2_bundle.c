/**
 * @file nodus/src/witness/nodus_witness_v2_bundle.c
 * @brief Ledger V2 O15E Faz D — canonical successor genesis bundle.
 *
 * Contract, layout and the integrity model are in the header. This file
 * is a CONTAINER codec: it serializes already-canonical committed row
 * bytes in PRIMARY-KEY order. It computes NO consensus value. A joiner
 * does not replay the carried rows (Z-07): it derives its own with the
 * producer's seeder and compares the two serializations byte for byte;
 * the pin and the app_hash check bind the document and the root.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "witness/nodus_witness_v2_bundle.h"
#include "witness/nodus_witness_domreg.h"
#include "witness/nodus_witness_vset.h"
#include "witness/nodus_witness_v2_apply.h"
#include "witness/nodus_witness_v2_epoch.h"
#include "witness/nodus_witness_v2_claims.h"
#include "witness/nodus_witness_v2_gen.h"
#include "witness/nodus_witness_v2_schema.h"
#include "witness/nodus_witness_cmt_store.h"

#include "dnac/vset_wire.h"

#include <sqlite3.h>
#include <stdlib.h>
#include <string.h>

#include "crypto/utils/qgp_log.h"

#define LOG_TAG "W_V2BUNDLE"

/* The genesis-time base tables carried, in a FIXED order (both sides
 * agree on it). Each is serialized in PRIMARY-KEY / deterministic order.
 * Snapshots (validator_set_snapshots) are NOT carried — the joiner
 * rebuilds them from the transferred validators via
 * nodus_witness_vset_commit_genesis, byte-identically (the seam's own
 * bootstrap all-zero-seed branch). */
typedef struct { const char *name; const char *order_by; } bundle_table_t;
static const bundle_table_t BUNDLE_TABLES[] = {
    /* ORDER BY columns are the tables' actual PRIMARY KEYs (verified
     * against the DDL: nodus_witness.c validators/delegations/
     * supply_tracking, nodus_witness_chain_config.c). A wrong name
     * would fail the prepare and abort the derivation.
     *
     * Root-layout round (K2, 2026-09-25): `epoch_state` is no longer
     * carried — the table is dropped from the schema — so the bundle is
     * FIVE tables and its magic moved to "NDS.GBUNDLE.v4"
     * (nodus_witness_v2_bundle.h). W-A appends `v2_treasury` below: SIX
     * tables, "NDS.GBUNDLE.v5". */
    { "validators",            "pubkey_hash ASC" },
    { "delegations",           "delegator_hash ASC, validator_hash ASC" },
    { "chain_config_history",  "param_id ASC, effective_block ASC" },
    { "supply_tracking",       "id ASC" },
    /* O15J L1-F1 (HIGH) — validator_stats was MISSING. The producer
     * carried six base tables then (five since the root-layout round);
     * this table carried one fewer, and
     * validator_stats reaches NO committed root, so a joiner's genesis
     * matched its pin byte-for-byte while its `active_count` stayed at
     * the create_chain_db seed of 0 (nodus_witness.c:285) instead of the
     * producer's value. The divergence was SILENT until the first
     * RETIRING graduation, where v2ep_active_count_dec refuses a counter
     * that cannot absorb a decrement (nodus_witness_v2_epoch.c:253-263)
     * — a -2 fault, i.e. a deterministic halt on that node only.
     * `key` IS the primary key (nodus_witness.c:233-236). */
    { "validator_stats",       "key ASC" },
    /* Final pre-testnet wipe, W-A (Fable F1, HIGH): the keyless treasury
     * pools are seeded by the DERIVATION (gen_seed_state) and are a leg
     * of the SYSTEM payload root the manifest commits. Until Z-07 a
     * joiner never ran the derivation and needed this table to reproduce
     * the pin; since Z-07 it derives the pools itself and the carried
     * table is only compared. `pool_id` IS the primary key
     * (nodus_witness.c v2_treasury). SIX tables; magic "NDS.GBUNDLE.v5". */
    { "v2_treasury",           "pool_id ASC" },
};
#define BUNDLE_N_TABLES (sizeof(BUNDLE_TABLES) / sizeof(BUNDLE_TABLES[0]))

/* ── a growable byte sink ────────────────────────────────────────────── */
typedef struct { uint8_t *buf; size_t len, cap; int err; } sink_t;

static void sink_put(sink_t *s, const void *p, size_t n) {
    if (s->err) return;
    if (s->len + n > s->cap) {
        size_t nc = s->cap ? s->cap * 2 : 4096;
        while (nc < s->len + n) nc *= 2;
        uint8_t *nb = realloc(s->buf, nc);
        if (!nb) { s->err = 1; return; }
        s->buf = nb; s->cap = nc;
    }
    memcpy(s->buf + s->len, p, n);
    s->len += n;
}
static void sink_u16(sink_t *s, uint16_t v) {
    uint8_t b[2] = { (uint8_t)(v >> 8), (uint8_t)v };
    sink_put(s, b, 2);
}
static void sink_u32(sink_t *s, uint32_t v) {
    uint8_t b[4] = { (uint8_t)(v >> 24), (uint8_t)(v >> 16),
                     (uint8_t)(v >> 8), (uint8_t)v };
    sink_put(s, b, 4);
}
static void sink_i64(sink_t *s, int64_t v) {
    uint64_t u = (uint64_t)v;
    uint8_t b[8];
    for (int i = 0; i < 8; i++) b[i] = (uint8_t)(u >> (56 - 8 * i));
    sink_put(s, b, 8);
}

/* ── a bounds-checked reader ─────────────────────────────────────────── */
typedef struct { const uint8_t *p; size_t len, off; int err; } rdr_t;

static void rd_take(rdr_t *r, void *out, size_t n) {
    if (r->err || r->off + n > r->len) { r->err = 1; return; }
    if (out) memcpy(out, r->p + r->off, n);
    r->off += n;
}
static uint16_t rd_u16(rdr_t *r) {
    uint8_t b[2]; rd_take(r, b, 2);
    return r->err ? 0 : (uint16_t)((b[0] << 8) | b[1]);
}
static uint32_t rd_u32(rdr_t *r) {
    uint8_t b[4]; rd_take(r, b, 4);
    return r->err ? 0 : ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) |
                        ((uint32_t)b[2] << 8) | b[3];
}

/* ── table (de)serialization ─────────────────────────────────────────── */

static int table_ncols(sqlite3 *db, const char *name, uint16_t *out) {
    char sql[128];
    snprintf(sql, sizeof(sql), "SELECT * FROM %s LIMIT 0", name);
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return -1;
    int n = sqlite3_column_count(st);
    sqlite3_finalize(st);
    if (n < 1 || n > 4096) return -1;
    *out = (uint16_t)n;
    return 0;
}

static int table_rowcount(sqlite3 *db, const char *name, uint32_t *out) {
    char sql[128];
    snprintf(sql, sizeof(sql), "SELECT COUNT(*) FROM %s", name);
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return -1;
    int rc = sqlite3_step(st);
    uint32_t c = (rc == SQLITE_ROW) ? (uint32_t)sqlite3_column_int64(st, 0) : 0;
    sqlite3_finalize(st);
    if (rc != SQLITE_ROW) return -1;
    *out = c;
    return 0;
}

static int serialize_table(sqlite3 *db, const bundle_table_t *t, sink_t *s) {
    uint16_t ncols = 0;
    uint32_t nrows = 0;
    if (table_ncols(db, t->name, &ncols) != 0) return -1;
    if (table_rowcount(db, t->name, &nrows) != 0) return -1;

    size_t nl = strlen(t->name);
    if (nl == 0 || nl > 0xFFFF) return -1;
    sink_u16(s, (uint16_t)nl);
    sink_put(s, t->name, nl);
    sink_u32(s, nrows);
    sink_u16(s, ncols);

    char sql[256];
    snprintf(sql, sizeof(sql), "SELECT * FROM %s ORDER BY %s",
             t->name, t->order_by);
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return -1;

    uint32_t emitted = 0;
    int rc;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        if (sqlite3_column_count(st) != (int)ncols) { rc = SQLITE_ERROR; break; }
        for (int c = 0; c < (int)ncols; c++) {
            int ty = sqlite3_column_type(st, c);
            switch (ty) {
            case SQLITE_NULL:
                { uint8_t m = 0; sink_put(s, &m, 1); }
                break;
            case SQLITE_INTEGER:
                { uint8_t m = 1; sink_put(s, &m, 1);
                  sink_i64(s, sqlite3_column_int64(st, c)); }
                break;
            case SQLITE_TEXT: {
                uint8_t m = 2; sink_put(s, &m, 1);
                const void *p = sqlite3_column_text(st, c);
                int len = sqlite3_column_bytes(st, c);
                sink_u32(s, (uint32_t)len);
                sink_put(s, p, (size_t)len);
                break;
            }
            case SQLITE_BLOB: {
                uint8_t m = 3; sink_put(s, &m, 1);
                const void *p = sqlite3_column_blob(st, c);
                int len = sqlite3_column_bytes(st, c);
                sink_u32(s, (uint32_t)len);
                if (len > 0) sink_put(s, p, (size_t)len);
                break;
            }
            default:                       /* SQLITE_FLOAT: not in these */
                rc = SQLITE_ERROR;
                break;
            }
            if (s->err || rc == SQLITE_ERROR) break;
        }
        if (s->err || rc == SQLITE_ERROR) break;
        emitted++;
    }
    sqlite3_finalize(st);
    if (s->err) return -1;
    if (rc != SQLITE_DONE && rc != SQLITE_ROW) return -1;
    if (emitted != nrows) return -1;       /* mid-scan truncation       */
    return 0;
}

/* Walk one carried table WITHOUT writing it (Z-07): the frame has to be
 * walked to find the document at its tail, and the table must be the one
 * the fixed layout puts at this position. The rows themselves are never
 * planted — the joiner derives its own and compares the two serialized
 * sections byte for byte (nodus_witness_v2_bundle_apply). */
static int skip_table(rdr_t *r, const char *want_name) {
    uint16_t nl = rd_u16(r);
    if (r->err || nl == 0 || nl > 128) return -1;
    char name[129];
    rd_take(r, name, nl);
    if (r->err) return -1;
    name[nl] = '\0';
    if (strcmp(name, want_name) != 0) return -1;

    uint32_t nrows = rd_u32(r);
    uint16_t ncols = rd_u16(r);
    if (r->err || ncols == 0 || ncols > 4096) return -1;

    for (uint32_t row = 0; row < nrows; row++) {
        for (uint16_t c = 0; c < ncols; c++) {
            uint8_t ty = 0;
            rd_take(r, &ty, 1);
            if (r->err) return -1;
            switch (ty) {
            case 0: break;
            case 1: rd_take(r, NULL, 8); break;
            case 2:
            case 3: {
                uint32_t len = rd_u32(r);
                if (r->err || len > r->len - r->off) return -1;
                rd_take(r, NULL, len);
                break;
            }
            default: return -1;
            }
            if (r->err) return -1;
        }
    }
    return 0;
}

/* ── the version-3 genesis document (D-24 rev 4 (2)) ──────────────────── */

/* Raw "genesisDoc" bytes from `cmt_state`, or -1 when the row is absent —
 * absence is not a fault, it is what every version-2 chain looks like
 * (the row was never written, D-19 rev 6 is v3-only). Mirrors gen.c's own
 * static gen_v3_load_doc byte for byte (that one is not exported; this
 * file is outside its whitelist package, so the read is repeated rather
 * than shared). */
static int load_genesis_doc(nodus_witness_t *w, uint8_t **out, size_t *out_len) {
    if (!w || !w->db || !out || !out_len) return -1;
    *out = NULL;
    *out_len = 0;
    nodus_cmt_store_t s;
    if (nodus_cmt_store_init(&s, w->db, false) != CMT_OK) return -1;
    const uint8_t *val = NULL;
    size_t vlen = 0;
    int rc = -1;
    if (nodus_cmt_store_get(&s, /*state_table=*/true,
                            NODUS_V2_GEN_GENESIS_DOC_KEY, &val, &vlen)
        == CMT_OK && val && vlen > 0) {
        uint8_t *copy = malloc(vlen);
        if (copy) {
            memcpy(copy, val, vlen);
            *out = copy;
            *out_len = vlen;
            rc = 0;
        }
    }
    nodus_cmt_store_release(&s);
    return rc;
}

/* ── build + persist ─────────────────────────────────────────────────── */

/* v2_genesis_bundle singleton (id CHECK = 1); created lazily here so no
 * schema-version bump is needed — additive, S11-and-up only, and only a
 * successor derivation ever writes it. */
static int ensure_bundle_table(sqlite3 *db) {
    return sqlite3_exec(db,
        "CREATE TABLE IF NOT EXISTS v2_genesis_bundle ("
        "  id INTEGER PRIMARY KEY CHECK(id = 1),"
        "  bundle BLOB NOT NULL)",
        NULL, NULL, NULL) == SQLITE_OK ? 0 : -1;
}

/* Serialize the committed genesis-time state of `w` into one canonical
 * frame (magic ‖ manifest ‖ the six tables ‖ the stored document). The ONE
 * serializer: persist stores its output, and a joiner's apply compares its
 * own output with the frame it received (Z-07). Caller frees *out. */
static int bundle_build(nodus_witness_t *w, uint8_t **out, size_t *out_len) {
    if (!w || !w->db || !out || !out_len) return -1;
    *out = NULL;
    *out_len = 0;

    /* the committed genesis manifest bytes (v2_manifests, committed
     * height 0, lowest seq — the authoritative genesis manifest). */
    uint8_t *manifest = NULL;
    size_t mlen = 0;
    {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(w->db,
                "SELECT manifest FROM v2_manifests "
                "WHERE committed_height = 0 ORDER BY manifest_seq ASC "
                "LIMIT 1",
                -1, &st, NULL) != SQLITE_OK)
            return -1;
        if (sqlite3_step(st) == SQLITE_ROW) {
            int l = sqlite3_column_bytes(st, 0);
            if (l > 0) {
                manifest = malloc((size_t)l);
                if (manifest) {
                    memcpy(manifest, sqlite3_column_blob(st, 0), (size_t)l);
                    mlen = (size_t)l;
                }
            }
        }
        sqlite3_finalize(st);
    }
    if (!manifest || mlen == 0) { free(manifest); return -1; }

    sink_t s = {0};
    sink_put(&s, NODUS_V2_GBUNDLE_MAGIC, NODUS_V2_GBUNDLE_MAGIC_LEN);
    sink_u32(&s, (uint32_t)mlen);
    sink_put(&s, manifest, mlen);
    free(manifest);
    sink_u32(&s, (uint32_t)BUNDLE_N_TABLES);
    for (size_t i = 0; i < BUNDLE_N_TABLES; i++) {
        if (serialize_table(w->db, &BUNDLE_TABLES[i], &s) != 0) {
            free(s.buf);
            return -1;
        }
    }

    /* R3 W3 (D-24 rev 4 (2) / D-17 rev 10 (9)): a bundle carries the
     * genesis DOCUMENT, unconditionally — there is no version-2 shape
     * for this format any more (the header's layout comment). A chain
     * with no stored "genesisDoc" row (a version-2 chain, D-19 rev 6 is
     * v3-only; or a version-3 chain not yet migrated to S14) CANNOT be
     * bundled: refusing here is D-17 rev 10 (9)'s closure of the old
     * lane applied to this file — a chain that cannot serve a correct
     * bundle must not claim to serve one. */
    {
        uint8_t *doc = NULL;
        size_t doc_len = 0;
        if (load_genesis_doc(w, &doc, &doc_len) != 0) {
            QGP_LOG_ERROR(LOG_TAG, "%s", "no genesis document — this "
                          "chain cannot be bundled (the version-2 lane "
                          "is closed, D-17 rev 10 (9))");
            free(s.buf);
            return -1;
        }
        sink_u32(&s, (uint32_t)doc_len);
        sink_put(&s, doc, doc_len);
        free(doc);
    }
    if (s.err) { free(s.buf); return -1; }
    *out = s.buf;
    *out_len = s.len;
    return 0;
}

/* Store `buf` as the singleton bundle row. Idempotent: a matching row is
 * success; a differing row is a fault (two derivations of the same
 * genesis must serialize identically). */
static int bundle_store(nodus_witness_t *w, const uint8_t *buf, size_t len) {
    if (!w || !w->db || !buf || len == 0) return -1;
    if (ensure_bundle_table(w->db) != 0) return -1;
    {
        uint8_t *existing = NULL;
        size_t elen = 0;
        int grc = nodus_witness_v2_bundle_get(w, &existing, &elen);
        if (grc == 0) {
            int same = (elen == len && memcmp(existing, buf, len) == 0);
            free(existing);
            return same ? 0 : -1;
        }
        if (grc < 0) return -1;
    }

    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "INSERT INTO v2_genesis_bundle (id, bundle) VALUES (1, ?1)",
            -1, &st, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_blob(st, 1, buf, (int)len, SQLITE_STATIC);
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE) return -1;
    QGP_LOG_INFO(LOG_TAG, "genesis bundle persisted (%zu bytes)", len);
    return 0;
}

int nodus_witness_v2_bundle_persist(nodus_witness_t *w) {
    if (!w || !w->db) return -1;
    if (ensure_bundle_table(w->db) != 0) return -1;
    uint8_t *buf = NULL;
    size_t len = 0;
    if (bundle_build(w, &buf, &len) != 0) return -1;
    int rc = bundle_store(w, buf, len);
    free(buf);
    return rc;
}

int nodus_witness_v2_bundle_get(nodus_witness_t *w,
                                uint8_t **out, size_t *len) {
    if (out) *out = NULL;
    if (len) *len = 0;
    if (!w || !w->db || !out || !len) return -1;
    /* No table at all (legacy DB) is "no bundle", not a fault. */
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "SELECT bundle FROM v2_genesis_bundle WHERE id = 1",
            -1, &st, NULL) != SQLITE_OK)
        return 1;
    int rc = sqlite3_step(st);
    if (rc != SQLITE_ROW) { sqlite3_finalize(st); return 1; }
    int l = sqlite3_column_bytes(st, 0);
    if (l <= 0) { sqlite3_finalize(st); return -1; }
    uint8_t *b = malloc((size_t)l);
    if (!b) { sqlite3_finalize(st); return -1; }
    memcpy(b, sqlite3_column_blob(st, 0), (size_t)l);
    sqlite3_finalize(st);
    *out = b;
    *len = (size_t)l;
    return 0;
}

/* ── apply on a fresh joiner ─────────────────────────────────────────── */

int nodus_witness_v2_bundle_apply(nodus_witness_t *w2,
                                  const uint8_t *bytes, size_t len,
                                  const uint8_t pin[32]) {
    if (!w2 || !w2->db || !bytes || !pin) return -1;

    rdr_t r = { bytes, len, 0, 0 };
    uint8_t magic[NODUS_V2_GBUNDLE_MAGIC_LEN];
    rd_take(&r, magic, NODUS_V2_GBUNDLE_MAGIC_LEN);
    if (r.err) return -1;
    if (memcmp(magic, NODUS_V2_GBUNDLE_MAGIC, NODUS_V2_GBUNDLE_MAGIC_LEN)
        != 0) {
        /* R3 W3: an old-binary bundle is refused BY ITS MAGIC, never by
         * a short read further into the frame — the version-1 layout
         * has no doc_len/document tail at all, so reading this frame as
         * a version-4 one would fail confusingly deep inside the table
         * loop instead of here, at the one place that actually knows
         * why. */
        if (memcmp(magic, NODUS_V2_GBUNDLE_MAGIC_V1_RETIRED,
                   NODUS_V2_GBUNDLE_MAGIC_LEN) == 0)
            QGP_LOG_ERROR(LOG_TAG, "%s", "version-1 bundle format, refused");
        /* Root-layout round (K2): a v3 bundle carries SIX tables
         * including `epoch_state`, a table this build no longer has —
         * refused BY ITS MAGIC, for the same reason as v1 above. */
        else if (memcmp(magic, NODUS_V2_GBUNDLE_MAGIC_V3_RETIRED,
                        NODUS_V2_GBUNDLE_MAGIC_LEN) == 0)
            QGP_LOG_ERROR(LOG_TAG, "%s", "version-3 bundle format, refused");
        /* W-A: a v4 bundle carries FIVE tables and no `v2_treasury` —
         * its chain's document is version 3, which this build refuses —
         * refused BY ITS MAGIC, for the same reason as v1/v3 above. */
        else if (memcmp(magic, NODUS_V2_GBUNDLE_MAGIC_V4_RETIRED,
                        NODUS_V2_GBUNDLE_MAGIC_LEN) == 0)
            QGP_LOG_ERROR(LOG_TAG, "%s", "version-4 bundle format, refused");
        return -1;
    }
    uint32_t mlen = rd_u32(&r);
    if (r.err || mlen == 0 || r.off + mlen > r.len) return -1;
    r.off += mlen;          /* the carried manifest: compared at the end */

    /* Z-07 (HF-11 P1): NOTHING carried is planted. The frame is walked
     * to its document tail (the six tables are skipped, not written);
     * everything the joiner's ledger holds is DERIVED from the document
     * below by the producer's own seeder and then compared, byte for
     * byte, with what was carried. */
    uint8_t *doc = NULL;
    uint32_t doc_len = 0;
    {
        uint32_t ntab = rd_u32(&r);
        int bad = (r.err || ntab != BUNDLE_N_TABLES);
        for (uint32_t i = 0; !bad && i < ntab; i++)
            if (skip_table(&r, BUNDLE_TABLES[i].name) != 0) bad = 1;
        /* R3 W3: the document tail is MANDATORY — there is no
         * version-2 shape for this format any more. */
        if (!bad) {
            doc_len = rd_u32(&r);
            if (r.err || doc_len == 0 || r.off + doc_len > r.len) {
                bad = 1;
            } else {
                doc = malloc(doc_len);
                if (!doc) { bad = 1; }
                else memcpy(doc, r.p + r.off, doc_len);
                r.off += doc_len;
            }
        }
        if (!bad && r.off != r.len) bad = 1;   /* trailing bytes reject  */
        if (bad || r.err) {
            free(doc);
            return -1;
        }
    }

    /* THE PIN IS CHECKED FIRST, BEFORE ANY DATABASE WRITE (migration,
     * seeding, vset, domreg, genesis_cmt, document store). A rejected
     * pin therefore leaves the scratch database exactly as it was
     * handed in; every LATER refusal leaves a partly derived scratch
     * that the caller discards (nodus_witness_v2_bundle.h).
     * nodus_witness_v2_genesis_cmt takes NO pin parameter — it does not
     * know what identity it is being asked to produce — so the check
     * cannot live inside it and must live here, before it is called:
     * decode the CARRIED bytes and recompute their own hash — the same
     * self-consistency check the canonical-strict reader performs
     * (check 4 of nodus_witness_v2_gen_stored_doc's doc comment) — and
     * compare against `pin`. genesis_cmt is NOT IDEMPOTENT and REFUSES a
     * second application once a manifest is committed, so calling it on
     * a pin that will turn out wrong would strand a correct retry on the
     * same handle; checking first avoids ever calling it on a rejected
     * pin. */
    {
        nodus_v2_gen_config_t *precheck = calloc(1, sizeof(*precheck));
        nodus_v2_gen_alloc_t  *pre_allocs = NULL;
        int pin_ok = 0;
        if (precheck &&
            nodus_witness_v2_gen_v3_decode(doc, doc_len, precheck,
                                           &pre_allocs) == 0) {
            uint8_t recomputed[NODUS_V2_GEN_CHAIN_ID_LEN];
            pin_ok = (nodus_witness_v2_gen_chain_id(precheck, recomputed)
                      == 0) &&
                     (memcmp(recomputed, pin,
                             NODUS_V2_GEN_CHAIN_ID_LEN) == 0);
        }
        free(pre_allocs);
        free(precheck);
        if (!pin_ok) { free(doc); return -1; }
    }

    /* Z-07 (HF-11 P1): DERIVE the ledger from the pin-checked document
     * with the producer's own seeder — nodus_witness_v2_gen_seed_from_doc
     * is the ONE function derive_v3 runs too, so the two cannot disagree:
     * the schema ladder (S16 or later is what the CORE state_init gate
     * needs, nodus_witness_v2_pools.c), the chain-config table, the
     * SYSTEM seed (validators, validator_stats, supply_tracking,
     * chain_config_history, the treasury pools, the genesis outputs), the
     * authority snapshots, the registry and the genesis manifest. The
     * genesis outputs were re-derived from the carried document before
     * (general multisig, design F4.1) and still are — inside the seeder.
     * Each step manages its own transaction; a failure leaves the
     * scratch DB for the caller to discard. */
    uint8_t mbytes[NODUS_V2_GEN_MANIFEST_MAX];
    size_t  mlen_local = 0;
    uint8_t vsh[DNA_VSET_HASH_LEN];
    uint32_t birth = 0;   /* the generation the carried document is born at */
    {
        nodus_v2_gen_config_t *gc = calloc(1, sizeof(*gc));
        nodus_v2_gen_alloc_t  *ga = NULL;
        int ok = gc &&
                 nodus_witness_v2_gen_v3_decode(doc, doc_len, gc, &ga) == 0 &&
                 nodus_witness_v2_gen_seed_from_doc(w2, gc, mbytes,
                                                    sizeof(mbytes),
                                                    &mlen_local, vsh) == 0;
        if (ok) birth = nodus_witness_v2_gen_birth_generation(gc);
        free(ga);
        free(gc);
        if (!ok) {
            QGP_LOG_ERROR(LOG_TAG, "%s", "the carried document's genesis "
                          "state could not be derived");
            free(doc);
            return -1;
        }
    }

    uint8_t global_root[64];
    if (nodus_witness_v2_genesis_cmt_gen(w2, birth, vsh, mbytes, mlen_local,
                                         global_root) != 0) {
        free(doc);
        return -1;
    }

    /* The producer stores the COMPLETED document after its genesis apply
     * (derive_v3 step 9); the joiner stores the carried one at the same
     * point. */
    {
        nodus_cmt_store_t s;
        if (nodus_cmt_store_init(&s, w2->db, false) != CMT_OK) {
            free(doc);
            return -1;
        }
        int srv = nodus_cmt_store_set(&s, /*state_table=*/true,
                                      NODUS_V2_GEN_GENESIS_DOC_KEY,
                                      doc, doc_len);
        nodus_cmt_store_release(&s);
        if (srv != CMT_OK) { free(doc); return -1; }
    }

    /* THE PIN BINDS THE DOCUMENT; THIS BINDS THE LEDGER TOO. The
     * canonical-strict reader proves the stored document's chain_id
     * hashes to the document itself — it does NOT prove the DERIVED
     * ledger is the one that document claims. Require BOTH: chain_id ==
     * pin, and app_hash == the root genesis_cmt just ACTUALLY computed
     * from the derived tables. */
    {
        nodus_v2_gen_config_t *cfg = calloc(1, sizeof(*cfg));
        nodus_v2_gen_alloc_t  *allocs = NULL;
        int ok = 0;
        if (cfg && nodus_witness_v2_gen_stored_doc(w2, cfg, &allocs) == 0) {
            ok = (memcmp(cfg->chain_id, pin, NODUS_V2_GEN_CHAIN_ID_LEN) == 0)
                 && (memcmp(cfg->app_hash, global_root, 64) == 0);
        }
        free(allocs);
        free(cfg);
        free(doc);
        if (!ok) return -1;
    }

    /* Z-07 (C): the six tables and the manifest the app_hash does NOT
     * bind (validator_stats, chain_config_history.created_at_unix, the
     * supply_tracking provenance columns, an extra delegations row, ...)
     * are bound HERE. Serialize what the joiner DERIVED with the
     * producer's own serializer and require byte equality with the frame
     * that was carried. A sender whose bundle differs from the honest
     * derivation in ANY byte is refused, and nothing is persisted, so
     * the joiner never re-serves rows it did not derive. */
    uint8_t *local = NULL;
    size_t   llen = 0;
    if (bundle_build(w2, &local, &llen) != 0) return -1;
    if (llen != len || memcmp(local, bytes, len) != 0) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "the carried bundle differs from the "
                      "genesis derived from its own document — refused");
        free(local);
        return -1;
    }

    /* The joiner persists its OWN bundle — byte-equal to the received one
     * (checked above) — so it too can serve. */
    int src = bundle_store(w2, local, llen);
    free(local);
    if (src != 0) return -1;

    QGP_LOG_INFO(LOG_TAG, "%s", "successor genesis adopted from bundle "
                 "(pin re-derivation matched)");
    return 0;
}
