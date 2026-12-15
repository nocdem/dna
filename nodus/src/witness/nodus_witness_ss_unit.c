/**
 * @file nodus_witness_ss_unit.c
 * @brief State sync SS-4: the restore's durable unit and its adoption.
 *        Contract: nodus_witness_ss_unit.h; plan docs/plans/approved/
 *        2026-12-10-statesync.md §5.4 items 4, 5, 7, DV-5, DV-10.
 */

#include "witness/nodus_witness_ss_unit.h"
#include "witness/nodus_witness_ss_fault.h"
#include "witness/nodus_witness_ss_tables.h"
#include "witness/nodus_witness_v2_gen.h"

#include "crypto/utils/qgp_log.h"
#include "dnac/dnac.h"

#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define LOG_TAG "W_SS_UNIT"

#define SEEN_COMMIT_SCRATCH (4u * 1024u * 1024u)

#ifdef QGP_FAULT_INJECT
/* the named crash points of nodus_witness_ss_fault.h (test builds only) */
static char     g_fault_name[48];
static unsigned g_fault_nth;
static unsigned g_fault_hits;

void nss_fault_arm(const char *name, unsigned nth)
{
    g_fault_hits = 0;
    g_fault_nth = nth;
    if (name == NULL) {
        g_fault_name[0] = '\0';
        return;
    }
    snprintf(g_fault_name, sizeof(g_fault_name), "%s", name);
}

/* NODUS_FAULT_SS_POINT=<name>[:<nth>] arms one point for a whole process
 * (the stagef scenario test_ss_join.sh sets it on ONE start of the joining
 * node); read once, at the first point reached, and only while nothing was
 * armed by nss_fault_arm (the unit tests arm explicitly). */
static void fault_arm_from_env(void)
{
    static int checked;
    const char *e;
    const char *colon;
    char name[sizeof(g_fault_name)];
    unsigned long nth = 1;
    size_t len;

    if (checked) return;
    checked = 1;
    if (g_fault_name[0] != '\0') return;
    e = getenv("NODUS_FAULT_SS_POINT");
    if (e == NULL || e[0] == '\0') return;
    colon = strchr(e, ':');
    len = colon ? (size_t)(colon - e) : strlen(e);
    if (len == 0 || len >= sizeof(name)) return;
    memcpy(name, e, len);
    name[len] = '\0';
    if (colon) {
        char *end = NULL;
        nth = strtoul(colon + 1, &end, 10);
        if (end == colon + 1 || *end != '\0' || nth == 0 || nth > 1000u) return;
    }
    nss_fault_arm(name, (unsigned)nth);
}

void nss_fault_point(const char *name)
{
    fault_arm_from_env();
    if (g_fault_name[0] == '\0' || strcmp(name, g_fault_name) != 0) return;
    if (++g_fault_hits == g_fault_nth) {
        /* test diagnostic, unbuffered, before the process ends: the harness
         * cannot read the exit status of a node it did not fork */
        fprintf(stderr, "QGP_FAULT_INJECT: state sync crash point %s hit %u, "
                "exit %d\n", name, g_fault_hits, NSS_FAULT_EXIT);
        _exit(NSS_FAULT_EXIT);
    }
}
#endif /* QGP_FAULT_INJECT */

static int exec(sqlite3 *db, const char *sql) {
    char *err = NULL;
    if (sqlite3_exec(db, sql, NULL, NULL, &err) != SQLITE_OK) {
        QGP_LOG_ERROR(LOG_TAG, "SQL failed: %s", err ? err : "?");
        sqlite3_free(err);
        return -1;
    }
    return 0;
}

int nodus_ss_unit_put_v2_block(nodus_witness_t *R, int64_t height,
                               bool first_block,
                               const cmt_header_t *header,
                               const uint8_t app_hash_after[64]) {
    if (!R || !R->db || !header || !app_hash_after || height < 1) return -1;
    uint8_t id[CMT_TMHASH_SIZE];
    if (cmt_header_hash(header, id) != CMT_OK) {
        QGP_LOG_ERROR(LOG_TAG, "header %lld: its hash cannot be computed",
                      (long long)height);
        return -1;
    }
    /* The chain's first block carries the reference's empty LastBlockID
     * (CometBFT v0.38.27 state/validation.go:56 compares it with the genesis
     * state's empty LastBlockID at InitialHeight); the normal commit path
     * stores that as 64 zero bytes (nodus_witness_v2_apply.c, the first
     * Comet block). Every other height carries a 64-byte LastBlockID. */
    static const uint8_t zero64[64] = { 0 };
    const bool empty_prev = first_block && header->last_block_id.hash_len == 0;
    if ((!empty_prev && header->last_block_id.hash_len != 64) ||
        header->validators_hash_len != 64) {
        QGP_LOG_ERROR(LOG_TAG, "header %lld: LastBlockID / ValidatorsHash "
                      "are %zu / %zu bytes, not 64", (long long)height,
                      header->last_block_id.hash_len,
                      header->validators_hash_len);
        return -1;
    }
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(R->db,
            "INSERT OR REPLACE INTO v2_blocks (global_height, block_id, "
            "prev_block_id, epoch, tx_root, domain_updates_root, "
            "domains_root, global_root, vset_hash, tx_count) VALUES "
            "(?1, ?2, ?3, ?4, zeroblob(64), zeroblob(64), zeroblob(64), "
            "?5, ?6, 0)", -1, &st, NULL) != SQLITE_OK) return -1;
    sqlite3_bind_int64(st, 1, height);
    sqlite3_bind_blob(st, 2, id, 64, SQLITE_STATIC);
    sqlite3_bind_blob(st, 3, empty_prev ? zero64 : header->last_block_id.hash,
                      64, SQLITE_STATIC);
    sqlite3_bind_int64(st, 4, (sqlite3_int64)((uint64_t)height /
                                              DNAC_EPOCH_LENGTH));
    sqlite3_bind_blob(st, 5, app_hash_after, 64, SQLITE_STATIC);
    sqlite3_bind_blob(st, 6, header->validators_hash, 64, SQLITE_STATIC);
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    return rc == SQLITE_DONE ? 0 : -1;
}

static int fault_at(const nodus_ss_unit_in_t *in, nss_unit_fail_t at) {
    return in->fail_at == at;
}

int nodus_ss_unit_write(nodus_witness_t *R, const nodus_ss_unit_in_t *in) {
    if (!R || !R->db || !in || !in->state || !in->seen_commit ||
        !in->header_s || !in->block_id_s || !in->live_db_path || in->S == 0)
        return -1;
    int ret = -1, attached = 0, txn = 0;
    uint8_t *scratch = malloc(SEEN_COMMIT_SCRATCH);
    nodus_cmt_store_t store;
    int store_ok = 0;
    if (!scratch) return -1;

    {
        /* the live database is only read */
        char *sql = sqlite3_mprintf("ATTACH DATABASE %Q AS live",
                                    in->live_db_path);
        if (!sql) goto out;
        int rc = sqlite3_exec(R->db, sql, NULL, NULL, NULL);
        sqlite3_free(sql);
        if (rc != SQLITE_OK) goto out;
        attached = 1;
    }
    if (exec(R->db, "BEGIN IMMEDIATE") != 0) goto out;
    txn = 1;

    /* the genesis document and the bundle, from the verified live database */
    if (exec(R->db,
            "INSERT OR REPLACE INTO main.cmt_state (key, value) SELECT key, "
            "value FROM live.cmt_state WHERE key = CAST('genesisDoc' AS BLOB)")
        != 0)
        goto out;
    {
        sqlite3_stmt *st = NULL;
        int have = 0;
        if (sqlite3_prepare_v2(R->db, "SELECT COUNT(*) FROM main.cmt_state "
                "WHERE key = CAST('genesisDoc' AS BLOB)", -1, &st, NULL)
            != SQLITE_OK)
            goto out;
        if (sqlite3_step(st) == SQLITE_ROW) have = sqlite3_column_int(st, 0);
        sqlite3_finalize(st);
        if (have != 1) {
            QGP_LOG_ERROR(LOG_TAG, "%s", "the live database holds no genesis "
                          "document to copy");
            goto out;
        }
    }
    if (exec(R->db, "CREATE TABLE IF NOT EXISTS main.v2_genesis_bundle ("
                    "  id INTEGER PRIMARY KEY CHECK(id = 1),"
                    "  bundle BLOB NOT NULL)") != 0) goto out;
    if (exec(R->db, "INSERT OR REPLACE INTO main.v2_genesis_bundle (id, "
                    "bundle) SELECT id, bundle FROM live.v2_genesis_bundle")
        != 0) goto out;
    if (fault_at(in, NSS_UNIT_FAIL_AFTER_GENESIS)) goto out;

    if (nodus_cmt_store_init(&store, R->db, false) != CMT_OK) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "the CometBFT store could not be opened");
        goto out;
    }
    store_ok = 1;
    if (nodus_cmt_ss_bootstrap(&store, in->state) != CMT_OK) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "bootstrap of the state at S refused");
        goto out;
    }
    if (fault_at(in, NSS_UNIT_FAIL_AFTER_BOOTSTRAP)) goto out;
    if (nodus_cmt_bs_save_seen_commit(&store, (int64_t)in->S, in->seen_commit,
                                      scratch, SEEN_COMMIT_SCRATCH) != CMT_OK) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "the seen commit of S was not saved");
        goto out;
    }
    if (fault_at(in, NSS_UNIT_FAIL_AFTER_SEEN_COMMIT)) goto out;
    if (nodus_cmt_ss_set_offline_state_sync_height(&store, (int64_t)in->S)
        != CMT_OK) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "the offline height was not written");
        goto out;
    }
    if (fault_at(in, NSS_UNIT_FAIL_AFTER_OFFLINE)) goto out;
    if (nodus_ss_origin_write(R->db, in->S, in->snapshot_hash, in->app_hash)
        != 0) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "the origin record was not written");
        goto out;
    }
    if (nodus_ss_unit_put_v2_block(R, (int64_t)in->S, false, in->header_s,
                                   in->app_hash) != 0) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "the v2_blocks tip row was not written");
        goto out;
    }
    if (fault_at(in, NSS_UNIT_FAIL_AFTER_ORIGIN)) goto out;
    if (fault_at(in, NSS_UNIT_FAIL_BEFORE_COMMIT)) goto out;
    NSS_FAULT_POINT("unit.before_commit");
    if (exec(R->db, "COMMIT") != 0) goto out;
    txn = 0;
    NSS_FAULT_POINT("unit.after_commit");
    ret = 0;
out:
    if (txn) exec(R->db, "ROLLBACK");
    if (store_ok) nodus_cmt_store_release(&store);
    if (attached) exec(R->db, "DETACH DATABASE live");
    free(scratch);
    return ret;
}

/* ── adoption ─────────────────────────────────────────────────────────── */

static void unlink_sidecars(const char *path) {
    char p[1100];
    snprintf(p, sizeof(p), "%s-wal", path);
    (void)unlink(p);
    snprintf(p, sizeof(p), "%s-shm", path);
    (void)unlink(p);
}

int nodus_ss_restore_discard(const char *restore_path) {
    if (!restore_path) return -1;
    unlink_sidecars(restore_path);
    if (unlink(restore_path) != 0 && access(restore_path, F_OK) == 0)
        return -1;
    return 0;
}

int nodus_ss_unit_adopt(const char *restore_path, const char *live_path) {
    if (!restore_path || !live_path) return -1;
    /* the restore database must be a complete file with no pending WAL:
     * checkpoint and close it first */
    sqlite3 *db = NULL;
    if (sqlite3_open_v2(restore_path, &db, SQLITE_OPEN_READWRITE, NULL)
        != SQLITE_OK) {
        if (db) sqlite3_close(db);
        return -1;
    }
    int rc = sqlite3_exec(db, "PRAGMA wal_checkpoint(TRUNCATE)", NULL, NULL,
                          NULL);
    sqlite3_close(db);
    if (rc != SQLITE_OK) return -1;
    unlink_sidecars(restore_path);
    unlink_sidecars(live_path);           /* the genesis-only db's sidecars */
    NSS_FAULT_POINT("adopt.before_rename");
    if (rename(restore_path, live_path) != 0) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "the rename that adopts the restored "
                      "database failed");
        return -1;
    }
    NSS_FAULT_POINT("adopt.after_rename");
    return 0;
}
