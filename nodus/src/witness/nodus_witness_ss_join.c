/**
 * @file nodus_witness_ss_join.c
 * @brief State sync: the backfill store writes for the joiner. Contract:
 *        nodus_witness_ss_join.h.
 */

#include "witness/nodus_witness_ss_join.h"
#include "witness/nodus_witness_ss_fault.h"
#include "witness/nodus_witness_ss_unit.h"

#include "crypto/utils/qgp_log.h"

#include <sqlite3.h>
#include <string.h>

#define LOG_TAG "W_SS_JOIN"

int nodus_ss_bf_store_open(nodus_ss_bf_store_t *s, nodus_witness_t *R,
                           const uint8_t anchor_app_hash[64]) {
    if (!s || !R || !R->db || !anchor_app_hash) return -1;
    memset(s, 0, sizeof(*s));
    s->R = R;
    if (nodus_cmt_store_init(&s->store, R->db, false) != CMT_OK) return -1;
    s->store_ok = true;
    memcpy(s->app_hash_after, anchor_app_hash, 64);
    return 0;
}

int nodus_ss_bf_store_emit(void *ctx, const nodus_ss_bf_row_t *row) {
    nodus_ss_bf_store_t *s = ctx;
    if (!s || !s->store_ok || !row || !row->header || !row->commit ||
        !row->set) return CMT_FAULT;
    if (!s->txn_open) {
        if (sqlite3_exec(s->R->db, "BEGIN IMMEDIATE", NULL, NULL, NULL)
            != SQLITE_OK) return CMT_FAULT;
        s->txn_open = true;
        s->in_batch = 0;
    }
    cmt_block_id_t bid = row->commit->block_id;      /* hash + part set */
    if (nodus_cmt_ss_backfill_put(&s->store, row->height, &bid, row->header,
                                  row->commit, row->set) != CMT_OK) {
        QGP_LOG_ERROR(LOG_TAG, "backfill row %lld: the stores refused it",
                      (long long)row->height);
        return CMT_FAULT;
    }
    if (nodus_ss_unit_put_v2_block(s->R, row->height,
                                   s->initial_height > 0 &&
                                   row->height == s->initial_height,
                                   row->header,
                                   s->app_hash_after) != 0) {
        QGP_LOG_ERROR(LOG_TAG, "backfill row %lld: the v2_blocks row was not "
                      "written", (long long)row->height);
        return CMT_FAULT;
    }
    /* the next (lower) height's global_root = the AppHash of this header */
    if (row->header->app_hash_len != 64) return CMT_FAULT;
    memcpy(s->app_hash_after, row->header->app_hash, 64);
    s->rows++;
    NSS_FAULT_POINT("backfill.row");       /* row written, batch not committed */
    if (++s->in_batch >= NSS_BF_BATCH) {
        if (sqlite3_exec(s->R->db, "COMMIT", NULL, NULL, NULL) != SQLITE_OK)
            return CMT_FAULT;
        s->txn_open = false;
    }
    return CMT_OK;
}

int nodus_ss_bf_store_rooted_id(void *ctx, int64_t height, uint8_t out[64],
                                bool *found) {
    nodus_ss_bf_store_t *s = ctx;
    if (!s || !found) return CMT_FAULT;
    *found = false;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(s->R->db, "SELECT block_id FROM v2_blocks WHERE "
                           "global_height = ?1", -1, &st, NULL) != SQLITE_OK)
        return CMT_FAULT;
    sqlite3_bind_int64(st, 1, height);
    int rc = sqlite3_step(st);
    if (rc == SQLITE_ROW && sqlite3_column_bytes(st, 0) == 64) {
        memcpy(out, sqlite3_column_blob(st, 0), 64);
        *found = true;
    }
    sqlite3_finalize(st);
    return (rc == SQLITE_ROW || rc == SQLITE_DONE) ? CMT_OK : CMT_FAULT;
}

int nodus_ss_bf_store_close(nodus_ss_bf_store_t *s, bool ok) {
    if (!s) return -1;
    int ret = 0;
    if (s->txn_open) {
        if (sqlite3_exec(s->R->db, ok ? "COMMIT" : "ROLLBACK", NULL, NULL,
                         NULL) != SQLITE_OK) ret = -1;
        s->txn_open = false;
    }
    if (s->store_ok) {
        nodus_cmt_store_release(&s->store);
        s->store_ok = false;
    }
    return ret;
}
