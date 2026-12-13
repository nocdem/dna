/**
 * @file test_ss_retention.c
 * State sync SS-R retention fixes (plan docs/plans/approved/2026-12-10-
 * statesync.md section 4.3 item 3 and section 3.2 row v2_evidence_body_cache;
 * nodus_witness_ss_r1store.h).
 *
 * ── WHAT IT PROVES ─────────────────────────────────────────────────────
 *  F1  the retention tick is not gated on state_sync_serve / state_sync_join:
 *      on a witness with BOTH off, a tick over a database creates cmt_ss_r1
 *      (and records the handle it ensured it on); before the fix it returned
 *      at once and created nothing.
 *  F2  nss_r1store_note_gap, the gap rule of the tick: with the watermark at
 *      50, base 52 (heights 51 unexamined and gone) the fill marker row is
 *      deleted and the retained blocks and the watermark row are untouched;
 *      base 51 (no gap), a base at or below the watermark and the very first
 *      scan (watermark 0, base 100) leave the marker in place. A database
 *      with no marker is not an error. A gap also writes the gap row
 *      (NSS_R1_ROW_GAP, nss_r1store_gap_pending): no gap writes none; the
 *      row is not a retained block (count unchanged) and nss_r1store_gap_clear
 *      removes it. (The drain's reading of it: test_ss_fill.c.)
 *  F3  nss_r1store_prune_evidence_cache deletes exactly the
 *      v2_evidence_body_cache rows whose height is below
 *      tip - DNAC_HF10_MAX_AGE_BLOCKS (the producer's window) and keeps the
 *      boundary row and everything above; a tip inside the first window
 *      deletes nothing; a database without the table is a fault (-1).
 * ── NOT COVERED ────────────────────────────────────────────────────────
 *  The scan loop of the tick over a real CometBFT block store (the Genesis
 *  Protocol scenario test_ss_join.sh and test_ss_serve.c run it); the
 *  fill's own re-arm after the marker is cleared (needs peers: harness).
 * ── FLAGS / ENVIRONMENT ────────────────────────────────────────────────
 *  A default build; no environment; no network. Epoch length from the build
 *  (720 production, 15 short epoch): the window is read from the macro.
 * ── LEAVES BEHIND ──────────────────────────────────────────────────────
 *  test_ss_retention.XXXXXX files, removed.
 * ── HOW IT CAN LIE ─────────────────────────────────────────────────────
 *  The cache table here is created with the same columns as
 *  nodus_witness_v2_schema.c (not through the witness's open path); F1 uses
 *  a zero-initialised witness whose chain tables do not exist, so it shows
 *  the table creation, not a scan.
 *
 * Copyright (c) 2026 nocdem - SPDX-License-Identifier: Apache-2.0
 */

#include <sqlite3.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "dnac/dnac.h"
#include "witness/nodus_witness.h"
#include "witness/nodus_witness_ss_fill.h"
#include "witness/nodus_witness_ss_r1store.h"

static int g_bad;
#define CHECK(c, ...) do { if (!(c)) { g_bad++; \
    fprintf(stderr, "T-SSRET FAIL line %d: ", __LINE__); \
    fprintf(stderr, __VA_ARGS__); fprintf(stderr, "\n"); } } while (0)

static int has_table(sqlite3 *db, const char *name)
{
    sqlite3_stmt *st = NULL;
    int           r = 0;

    if (sqlite3_prepare_v2(db, "SELECT 1 FROM sqlite_master WHERE type = "
                           "'table' AND name = ?1", -1, &st, NULL) != SQLITE_OK)
        return 0;
    sqlite3_bind_text(st, 1, name, -1, SQLITE_STATIC);
    r = sqlite3_step(st) == SQLITE_ROW;
    sqlite3_finalize(st);
    return r;
}

static void t_tick_ungated(const char *path)
{
    sqlite3 *db = NULL;
    nodus_witness_t *w = calloc(1, sizeof(*w));

    CHECK(w != NULL, "alloc");
    if (!w) return;
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "open");
    w->db = db;
    w->config.state_sync_serve = false;
    w->config.state_sync_join = false;
    CHECK(!has_table(db, "cmt_ss_r1"), "no table before the tick");
    (void)nodus_witness_ss_r1_retain_tick(w);
    CHECK(has_table(db, "cmt_ss_r1"), "F1: the tick created cmt_ss_r1 with "
          "both state sync settings off");
    CHECK(w->ss_r1_db_seen == (const void *)db, "F1: the handle is recorded");
    sqlite3_close(db);
    free(w);
}

static void t_gap(const char *path)
{
    sqlite3 *db = NULL;
    bool cleared = true;
    static const uint8_t blk[3] = { 1, 2, 3 };
    uint8_t one = 1;

    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "open");
    CHECK(nss_r1store_ensure(db) == 0, "ensure");
    CHECK(nss_r1store_put(db, 9, blk, sizeof(blk)) == 0, "a retained block");
    CHECK(nss_r1store_scan_put(db, 50) == 0, "watermark 50");

    /* every no-gap case keeps the marker */
    CHECK(nss_r1store_put(db, NSS_R1_ROW_FILL, &one, 1) == 0, "marker");
    CHECK(nss_r1store_note_gap(db, 0, 100, &cleared) == 0 && !cleared &&
          nss_fill_marker(db), "F2: the first scan (watermark 0) is no gap");
    CHECK(nss_r1store_note_gap(db, 50, 51, &cleared) == 0 && !cleared &&
          nss_fill_marker(db), "F2: base = wm + 1 is no gap");
    CHECK(nss_r1store_note_gap(db, 50, 40, &cleared) == 0 && !cleared &&
          nss_fill_marker(db), "F2: a base below the watermark is no gap");
    CHECK(nss_r1store_note_gap(db, 50, 50, NULL) == 0 && nss_fill_marker(db),
          "F2: NULL cleared accepted, no gap");
    CHECK(!nss_r1store_gap_pending(db), "F2: no gap row after no-gap cases");

    /* a gap: heights 51 is below the base 52 and was never examined */
    CHECK(nss_r1store_note_gap(db, 50, 52, &cleared) == 0 && cleared,
          "F2: wm 50, base 52 is a gap");
    CHECK(!nss_fill_marker(db), "F2: the fill marker is cleared");
    CHECK(nss_r1store_gap_pending(db), "F2: the gap row is written (a running "
          "fill's last batch reads it)");
    CHECK(nss_r1store_count(db) == 1 && nss_r1store_next(db, 1) == 9,
          "F2: the retained block survives");
    {
        int64_t wm = 0;
        CHECK(nss_r1store_scan_get(db, &wm) == 0 && wm == 50,
              "F2: the watermark row survives");
    }
    /* no marker present: still not an error */
    CHECK(nss_r1store_note_gap(db, 50, 99, &cleared) == 0 && cleared &&
          !nss_fill_marker(db), "F2: a gap with no marker is not an error");
    CHECK(nss_r1store_count(db) == 1, "F2: meta rows are not retained blocks");
    CHECK(nss_r1store_gap_clear(db) == 0 && !nss_r1store_gap_pending(db),
          "F2: the gap row is cleared when a fill starts");
    sqlite3_close(db);
}

static int cache_count(sqlite3 *db)
{
    sqlite3_stmt *st = NULL;
    int n = -1;

    if (sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM v2_evidence_body_cache",
                           -1, &st, NULL) != SQLITE_OK) return -1;
    if (sqlite3_step(st) == SQLITE_ROW) n = sqlite3_column_int(st, 0);
    sqlite3_finalize(st);
    return n;
}

static int cache_has(sqlite3 *db, int64_t height)
{
    sqlite3_stmt *st = NULL;
    int r = 0;

    if (sqlite3_prepare_v2(db, "SELECT 1 FROM v2_evidence_body_cache "
                           "WHERE height = ?1", -1, &st, NULL) != SQLITE_OK)
        return 0;
    sqlite3_bind_int64(st, 1, height);
    r = sqlite3_step(st) == SQLITE_ROW;
    sqlite3_finalize(st);
    return r;
}

static int cache_put(sqlite3 *db, uint8_t tag, int64_t height)
{
    sqlite3_stmt *st = NULL;
    uint8_t hash[64];
    int rc;

    memset(hash, tag, sizeof(hash));
    if (sqlite3_prepare_v2(db, "INSERT INTO v2_evidence_body_cache "
                           "(hash, height, bytes) VALUES (?1, ?2, x'00')", -1,
                           &st, NULL) != SQLITE_OK) return -1;
    sqlite3_bind_blob(st, 1, hash, 64, SQLITE_STATIC);
    sqlite3_bind_int64(st, 2, height);
    rc = sqlite3_step(st);
    sqlite3_finalize(st);
    return rc == SQLITE_DONE ? 0 : -1;
}

static void t_prune(const char *path)
{
    sqlite3 *db = NULL;
    const int64_t N = (int64_t)DNAC_HF10_MAX_AGE_BLOCKS;
    const int64_t tip = N + 1000;         /* floor = 1000 */

    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "open");
    CHECK(nss_r1store_prune_evidence_cache(db, tip) == -1,
          "F3: no table is a fault");
    CHECK(sqlite3_exec(db, "CREATE TABLE v2_evidence_body_cache ("
          " hash BLOB NOT NULL PRIMARY KEY, height INTEGER NOT NULL,"
          " bytes BLOB NOT NULL) WITHOUT ROWID", NULL, NULL, NULL) ==
          SQLITE_OK, "create the cache table");
    CHECK(cache_put(db, 1, 0) == 0 && cache_put(db, 2, 999) == 0 &&
          cache_put(db, 3, 1000) == 0 && cache_put(db, 4, 1001) == 0 &&
          cache_put(db, 5, tip) == 0, "plant five rows");

    /* a tip inside the first window: nothing is old enough */
    CHECK(nss_r1store_prune_evidence_cache(db, N) == 0 &&
          cache_count(db) == 5, "F3: tip = N deletes nothing");
    CHECK(nss_r1store_prune_evidence_cache(db, 10) == 0 &&
          cache_count(db) == 5, "F3: a small tip deletes nothing");

    CHECK(nss_r1store_prune_evidence_cache(db, tip) == 2,
          "F3: two rows (heights 0 and 999) are below the window floor");
    CHECK(cache_count(db) == 3 && !cache_has(db, 0) && !cache_has(db, 999) &&
          cache_has(db, 1000) && cache_has(db, 1001) && cache_has(db, tip),
          "F3: the boundary row (floor 1000) and the newer rows are kept");
    CHECK(nss_r1store_prune_evidence_cache(db, tip) == 0 &&
          cache_count(db) == 3, "F3: a second prune deletes nothing");
    sqlite3_close(db);
}

int main(void)
{
    char p1[] = "test_ss_retention.XXXXXX";
    char p2[] = "test_ss_retention.XXXXXX";
    char p3[] = "test_ss_retention.XXXXXX";
    int fd;

    if ((fd = mkstemp(p1)) < 0) return 1;
    close(fd);
    if ((fd = mkstemp(p2)) < 0) return 1;
    close(fd);
    if ((fd = mkstemp(p3)) < 0) return 1;
    close(fd);

    t_tick_ungated(p1);
    t_gap(p2);
    t_prune(p3);

    (void)unlink(p1);
    (void)unlink(p2);
    (void)unlink(p3);
    if (g_bad) {
        fprintf(stderr, "test_ss_retention: %d FAILED\n", g_bad);
        return 1;
    }
    printf("test_ss_retention: PASS\n");
    return 0;
}
