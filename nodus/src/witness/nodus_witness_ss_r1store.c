/**
 * @file nodus_witness_ss_r1store.c
 * @brief State sync SS-R retention: the node-local table of retained
 *        change-height light blocks, the R1 rows over a database and the
 *        loop's retention tick. See the header.
 *
 * Copyright (c) 2026 nocdem - SPDX-License-Identifier: Apache-2.0
 */

#include "witness/nodus_witness_ss_r1store.h"

#include <stdlib.h>
#include <string.h>

#include "crypto/utils/qgp_log.h"

#include "dnac/dnac.h"
#include "witness/nodus_witness_cmt_store.h"
#include "witness/nodus_witness_db.h"
#include "witness/nodus_witness_read_svc.h"

#define LOG_TAG "WITNESS-SS-R1STORE"

static const char SQL_ENSURE[] =
    "CREATE TABLE IF NOT EXISTS cmt_ss_r1 ("
    " height INTEGER PRIMARY KEY, lb BLOB NOT NULL)";

int nss_r1store_ensure(sqlite3 *db)
{
    char *err = NULL;

    if (db == NULL) {
        return -1;
    }
    if (sqlite3_exec(db, SQL_ENSURE, NULL, NULL, &err) != SQLITE_OK) {
        QGP_LOG_ERROR(LOG_TAG, "ensure failed: %s", err ? err : "?");
        sqlite3_free(err);
        return -1;
    }
    return 0;
}

int nss_r1store_put(sqlite3 *db, int64_t height, const uint8_t *lb, size_t len)
{
    sqlite3_stmt *st = NULL;
    int           rc;

    if (db == NULL || (lb == NULL && len != 0u)) {
        return -1;
    }
    if (sqlite3_prepare_v2(db, "INSERT OR REPLACE INTO cmt_ss_r1 "
                           "(height, lb) VALUES (?1, ?2)", -1, &st,
                           NULL) != SQLITE_OK) {
        return -1;
    }
    sqlite3_bind_int64(st, 1, height);
    sqlite3_bind_blob(st, 2, lb != NULL ? lb : (const uint8_t *)"", (int)len,
                      SQLITE_STATIC);
    rc = sqlite3_step(st);
    sqlite3_finalize(st);
    return rc == SQLITE_DONE ? 0 : -1;
}

int nss_r1store_get(sqlite3 *db, int64_t height, uint8_t **lb, size_t *len,
                    bool *found)
{
    sqlite3_stmt *st = NULL;
    int           rc;

    if (db == NULL || lb == NULL || len == NULL || found == NULL) {
        return -1;
    }
    *lb = NULL;
    *len = 0;
    *found = false;
    if (sqlite3_prepare_v2(db, "SELECT lb FROM cmt_ss_r1 WHERE height = ?1",
                           -1, &st, NULL) != SQLITE_OK) {
        return 0;                          /* no table: nothing retained  */
    }
    sqlite3_bind_int64(st, 1, height);
    rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        int n = sqlite3_column_bytes(st, 0);
        const void *p = sqlite3_column_blob(st, 0);

        *lb = (uint8_t *)malloc(n > 0 ? (size_t)n : 1u);
        if (*lb == NULL) {
            sqlite3_finalize(st);
            return -1;
        }
        if (n > 0) {
            memcpy(*lb, p, (size_t)n);
        }
        *len = (size_t)n;
        *found = true;
        rc = SQLITE_DONE;
    }
    sqlite3_finalize(st);
    return rc == SQLITE_DONE ? 0 : -1;
}

int nss_r1store_floor(sqlite3 *db, int64_t height, int64_t *at, uint8_t **lb,
                      size_t *len, bool *found)
{
    sqlite3_stmt *st = NULL;
    int           rc;

    if (db == NULL || at == NULL || lb == NULL || len == NULL ||
        found == NULL) {
        return -1;
    }
    *lb = NULL;
    *len = 0;
    *found = false;
    *at = 0;
    if (sqlite3_prepare_v2(db, "SELECT height, lb FROM cmt_ss_r1 "
                           "WHERE height >= 1 AND height <= ?1 "
                           "ORDER BY height DESC LIMIT 1", -1, &st,
                           NULL) != SQLITE_OK) {
        return 0;
    }
    sqlite3_bind_int64(st, 1, height);
    rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        int n = sqlite3_column_bytes(st, 1);
        const void *p = sqlite3_column_blob(st, 1);

        *lb = (uint8_t *)malloc(n > 0 ? (size_t)n : 1u);
        if (*lb == NULL) {
            sqlite3_finalize(st);
            return -1;
        }
        if (n > 0) {
            memcpy(*lb, p, (size_t)n);
        }
        *len = (size_t)n;
        *at = sqlite3_column_int64(st, 0);
        *found = true;
        rc = SQLITE_DONE;
    }
    sqlite3_finalize(st);
    return rc == SQLITE_DONE ? 0 : -1;
}

int64_t nss_r1store_next(sqlite3 *db, int64_t from)
{
    sqlite3_stmt *st = NULL;
    int64_t       out = 0;

    if (db == NULL) {
        return 0;
    }
    if (from < 1) {
        from = 1;
    }
    if (sqlite3_prepare_v2(db, "SELECT height FROM cmt_ss_r1 "
                           "WHERE height >= ?1 ORDER BY height LIMIT 1", -1,
                           &st, NULL) != SQLITE_OK) {
        return 0;
    }
    sqlite3_bind_int64(st, 1, from);
    if (sqlite3_step(st) == SQLITE_ROW) {
        out = sqlite3_column_int64(st, 0);
    }
    sqlite3_finalize(st);
    return out;
}

int64_t nss_r1store_count(sqlite3 *db)
{
    sqlite3_stmt *st = NULL;
    int64_t       out = -1;

    if (db == NULL ||
        sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM cmt_ss_r1 "
                           "WHERE height >= 1", -1, &st, NULL) != SQLITE_OK) {
        return -1;
    }
    if (sqlite3_step(st) == SQLITE_ROW) {
        out = sqlite3_column_int64(st, 0);
    }
    sqlite3_finalize(st);
    return out;
}

int nss_r1store_scan_get(sqlite3 *db, int64_t *w)
{
    uint8_t *b = NULL;
    size_t   n = 0;
    bool     found = false;
    uint64_t v = 0;
    size_t   i;

    if (w == NULL) {
        return -1;
    }
    *w = 0;
    if (nss_r1store_get(db, NSS_R1_ROW_SCAN, &b, &n, &found) != 0) {
        return -1;
    }
    if (found && n == 8u) {
        for (i = 0; i < 8u; i++) {
            v = (v << 8) | b[i];
        }
        *w = (int64_t)v;
    }
    free(b);
    return 0;
}

int nss_r1store_scan_put(sqlite3 *db, int64_t w)
{
    uint8_t b[8];
    int     i;

    for (i = 0; i < 8; i++) {
        b[i] = (uint8_t)(((uint64_t)w >> (56 - 8 * i)) & 0xFFu);
    }
    return nss_r1store_put(db, NSS_R1_ROW_SCAN, b, sizeof(b));
}

int nss_r1store_put_row(void *ctx, const cmt_light_block_t *lb)
{
    nss_r1store_ctx_t *c = (nss_r1store_ctx_t *)ctx;
    uint8_t           *bytes = NULL;
    size_t             len = 0;
    int                rc;

    if (c == NULL || lb == NULL || lb->signed_header == NULL ||
        lb->signed_header->header == NULL) {
        return CMT_FAULT;
    }
    if (cmt_light_block_encode(lb, &bytes, &len) != CMT_OK) {
        return CMT_FAULT;
    }
    rc = nss_r1store_put(c->db, lb->signed_header->header->height, bytes, len);
    free(bytes);
    return rc == 0 ? CMT_OK : CMT_FAULT;
}

int nss_r1store_floor_row(void *ctx, int64_t height,
                          cmt_light_block_buf_t *out, bool *found)
{
    nss_r1store_ctx_t *c = (nss_r1store_ctx_t *)ctx;
    uint8_t           *bytes = NULL;
    size_t             len = 0;
    int64_t            at = 0;
    bool               f = false;
    int                rc;

    if (c == NULL || out == NULL || found == NULL) {
        return CMT_FAULT;
    }
    *found = false;
    if (nss_r1store_floor(c->db, height, &at, &bytes, &len, &f) != 0) {
        return CMT_FAULT;
    }
    if (!f) {
        return CMT_OK;
    }
    rc = cmt_light_block_decode(bytes, len, c->block_protocol, out);
    free(bytes);
    if (rc != CMT_OK) {
        return CMT_FAULT;
    }
    *found = true;
    return CMT_OK;
}

int64_t nss_r1store_copy(sqlite3 *src, sqlite3 *dst)
{
    sqlite3_stmt *st = NULL;
    int64_t       n = 0;
    int           rc;

    if (src == NULL || dst == NULL ||
        sqlite3_prepare_v2(src, "SELECT height, lb FROM cmt_ss_r1 "
                           "WHERE height >= 1 ORDER BY height", -1, &st,
                           NULL) != SQLITE_OK) {
        return -1;
    }
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        if (nss_r1store_put(dst, sqlite3_column_int64(st, 0),
                            (const uint8_t *)sqlite3_column_blob(st, 1),
                            (size_t)sqlite3_column_bytes(st, 1)) != 0) {
            sqlite3_finalize(st);
            return -1;
        }
        n++;
    }
    sqlite3_finalize(st);
    return rc == SQLITE_DONE ? n : -1;
}

int nss_r1store_note_gap(sqlite3 *db, int64_t wm, int64_t base,
                         bool *cleared)
{
    sqlite3_stmt *st = NULL;
    int           rc;

    if (cleared != NULL) {
        *cleared = false;
    }
    if (db == NULL) {
        return -1;
    }
    if (!(wm > 0 && wm + 1 < base)) {
        return 0;
    }
    if (sqlite3_prepare_v2(db, "DELETE FROM cmt_ss_r1 WHERE height = ?1", -1,
                           &st, NULL) != SQLITE_OK) {
        return -1;
    }
    sqlite3_bind_int64(st, 1, NSS_R1_ROW_FILL);
    rc = sqlite3_step(st);
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE) {
        return -1;
    }
    /* a fill that is RUNNING has no marker to delete and keeps its older
     * target: the gap row tells its last batch not to write the marker
     * (nss_fill_drain); a fill that starts later clears it */
    if (nss_r1store_put(db, NSS_R1_ROW_GAP, (const uint8_t *)"\1", 1) != 0) {
        return -1;
    }
    QGP_LOG_WARN(LOG_TAG, "heights %lld..%lld were never examined and are "
                 "below the block-store base: the one-time fill is cleared "
                 "to run again", (long long)(wm + 1), (long long)(base - 1));
    if (cleared != NULL) {
        *cleared = true;
    }
    return 0;
}

bool nss_r1store_gap_pending(sqlite3 *db)
{
    uint8_t *b = NULL;
    size_t   n = 0;
    bool     found = false;

    if (nss_r1store_get(db, NSS_R1_ROW_GAP, &b, &n, &found) != 0) {
        return false;
    }
    free(b);
    return found;
}

int nss_r1store_gap_clear(sqlite3 *db)
{
    sqlite3_stmt *st = NULL;
    int           rc;

    if (db == NULL) {
        return -1;
    }
    if (sqlite3_prepare_v2(db, "DELETE FROM cmt_ss_r1 WHERE height = ?1", -1,
                           &st, NULL) != SQLITE_OK) {
        return -1;
    }
    sqlite3_bind_int64(st, 1, NSS_R1_ROW_GAP);
    rc = sqlite3_step(st);
    sqlite3_finalize(st);
    return rc == SQLITE_DONE ? 0 : -1;
}

int64_t nss_r1store_prune_evidence_cache(sqlite3 *db, int64_t tip)
{
    sqlite3_stmt *st = NULL;
    int64_t       floor_h = tip - (int64_t)DNAC_HF10_MAX_AGE_BLOCKS;
    int64_t       n;

    if (db == NULL) {
        return -1;
    }
    if (floor_h <= 0) {
        return 0;
    }
    if (sqlite3_prepare_v2(db, "DELETE FROM v2_evidence_body_cache "
                           "WHERE height < ?1", -1, &st, NULL) != SQLITE_OK) {
        return -1;
    }
    sqlite3_bind_int64(st, 1, floor_h);
    if (sqlite3_step(st) != SQLITE_DONE) {
        sqlite3_finalize(st);
        return -1;
    }
    sqlite3_finalize(st);
    n = (int64_t)sqlite3_changes(db);
    return n;
}

/* ══ the retention tick ═══════════════════════════════════════════════ */

static bool same_vals_hash(const cmt_header_t *a, const cmt_header_t *b)
{
    return a->validators_hash_len == b->validators_hash_len &&
           memcmp(a->validators_hash, b->validators_hash,
                  a->validators_hash_len) == 0;
}

/* keep the block of height h: built from the CometBFT stores and put. */
static int retain_height(nodus_cmt_store_t *st, sqlite3 *db, int64_t h,
                         int64_t tip)
{
    uint8_t *bytes = NULL;
    size_t   len = 0;
    int      b = nodus_ss_light_block_bytes(st, h, tip, &bytes, &len);
    int      rc = 0;

    if (b < 0) {
        return -1;
    }
    if (b == 1) {
        rc = nss_r1store_put(db, h, bytes, len);
    }
    free(bytes);
    return rc;
}

int nodus_witness_ss_r1_retain_tick(nodus_witness_t *w)
{
    nodus_cmt_store_t        st;
    nodus_cmt_block_meta_t  *meta = NULL, *prev = NULL;
    uint64_t                 tip_u = 0;
    int64_t                  wm = 0, base, tip, first, last, h;
    bool                     found = false, have_prev = false, store_ok = false;
    bool                     in_txn = false;
    int                      ret = -1;

    /* Not gated on state_sync_serve / state_sync_join: plan 4.3 item 3 has
     * EVERY node keep the change-height pairs it still holds, so that a
     * later serve/join (or an archive-less network) finds them. */
    if (w == NULL || w->db == NULL) {
        return 0;
    }
    if (sqlite3_get_autocommit(w->db) == 0) {
        return 0;                       /* never inside an open transaction */
    }
    if (w->ss_r1_db_seen != (const void *)w->db) {
        if (nss_r1store_ensure(w->db) != 0) {
            return -1;
        }
        w->ss_r1_db_seen = w->db;
    }
    if (nodus_witness_block_height_checked(w, &tip_u) != 0) {
        return 0;
    }
    if (nss_r1store_scan_get(w->db, &wm) != 0) {
        return -1;
    }
    if ((int64_t)tip_u - 1 < wm + (int64_t)NSS_R1_SCAN_MIN) {
        return 0;                       /* not enough new heights yet       */
    }

    if (nodus_cmt_store_init(&st, w->db, false) != CMT_OK) {
        return -1;
    }
    store_ok = true;
    meta = (nodus_cmt_block_meta_t *)calloc(1, sizeof(*meta));
    prev = (nodus_cmt_block_meta_t *)calloc(1, sizeof(*prev));
    if (meta == NULL || prev == NULL) {
        goto out;
    }
    base = nodus_cmt_bs_base(&st);
    tip  = nodus_cmt_bs_height(&st);
    if (base < 1 || tip < 2) {
        ret = 0;
        goto out;
    }
    first = wm + 1;
    if (first < base) {
        first = base;                   /* below the base: not recoverable
                                         * here; see the gap rule below    */
    }
    last = tip - 1;
    if (last > first + (int64_t)NSS_R1_SCAN_BUDGET - 1) {
        last = first + (int64_t)NSS_R1_SCAN_BUDGET - 1;
    }
    if (last < first) {
        ret = 0;
        goto out;
    }

    if (sqlite3_exec(w->db, "BEGIN IMMEDIATE", NULL, NULL, NULL) != SQLITE_OK) {
        goto out;
    }
    in_txn = true;

    /* a gap after the first scan: heights [wm + 1, base - 1] were never
     * examined and are gone from the stores; clearing the fill marker in
     * THIS transaction makes the one-time fill walk again from the genesis
     * anchor to the new base (nss_r1store_note_gap) */
    if (nss_r1store_note_gap(w->db, wm, base, NULL) != 0) {
        goto out;
    }

    /* the block before `first`, for the first comparison (held unless
     * `first` is the base) */
    if (first > base) {
        if (nodus_cmt_bs_load_block_meta(&st, first - 1, prev, &found) !=
            CMT_OK) {
            goto out;
        }
        have_prev = found;
    }
    /* the initial height, the first time (held on a node that never pruned
     * it; a pruned node's commit of it is gone: the fill supplies it) */
    if (wm == 0 && base <= (int64_t)w->v2_initial_height &&
        retain_height(&st, w->db, (int64_t)w->v2_initial_height, tip) != 0) {
        goto out;
    }
    for (h = first; h <= last; h++) {
        if (nodus_cmt_bs_load_block_meta(&st, h, meta, &found) != CMT_OK) {
            goto out;
        }
        if (!found) {
            have_prev = false;
            continue;
        }
        if (have_prev && !same_vals_hash(&prev->header, &meta->header)) {
            /* a change height: h is c, h-1 is c-1 */
            if (retain_height(&st, w->db, h - 1, tip) != 0 ||
                retain_height(&st, w->db, h, tip) != 0) {
                goto out;
            }
        }
        memcpy(prev, meta, sizeof(*prev));
        have_prev = true;
    }
    if (nss_r1store_scan_put(w->db, last) != 0 ||
        sqlite3_exec(w->db, "COMMIT", NULL, NULL, NULL) != SQLITE_OK) {
        goto out;
    }
    in_txn = false;
    ret = 0;
    /* node-local housekeeping of the restored node's evidence-body cache,
     * outside any transaction of ours; a fault is logged and retried at the
     * next working tick, it does not undo the scan */
    if (nss_r1store_prune_evidence_cache(w->db, (int64_t)tip_u) < 0) {
        QGP_LOG_WARN(LOG_TAG, "%s", "pruning v2_evidence_body_cache failed; "
                     "retried at the next tick");
    }
out:
    if (in_txn) {
        sqlite3_exec(w->db, "ROLLBACK", NULL, NULL, NULL);
    }
    free(meta);
    free(prev);
    if (store_ok) {
        nodus_cmt_store_release(&st);
    }
    if (ret != 0) {
        QGP_LOG_WARN(LOG_TAG, "%s", "the retention tick failed; retried at "
                     "the next tick");
    }
    return ret;
}
