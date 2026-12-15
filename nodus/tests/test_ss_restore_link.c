/**
 * @file test_ss_restore_link.c
 * State sync SS-4 AD-9 backfill linkage (plan docs/plans/approved/2026-12-10-
 * statesync.md section 5.4.4: "prev_block_id = id of h - 1"; the decoder host
 * nodus_ss_restore_dec_host, on_segment).
 *
 * ── WHAT IT PROVES ─────────────────────────────────────────────────────
 *  Segments of 4 ids (the host takes the segment length from the call) are
 *  handed over as the decoder does, ascending k:
 *   · segment 1: height 1 links to 64 zero bytes (the chain's first height),
 *     heights 2..4 to the id of the height before;
 *   · segment 2: its FIRST row (height 5) links to the id of height 4, the
 *     last id of segment 1 (before the fix it was 64 zero bytes);
 *     heights 6..8 to the id before;
 *   · the rows' block ids are the stream's ids; n_segments counts two;
 *   · a segment that is not the direct successor of the previous one (k = 4
 *     after k = 2), k = 0, and a first segment with k = 2 are refused (-1)
 *     and write no row: there is no id for the height before them.
 * ── NOT COVERED ────────────────────────────────────────────────────────
 *  The decoder's ordering and root checks (test_ss_stream.c); a full restore.
 * ── FLAGS / ENVIRONMENT ────────────────────────────────────────────────
 *  NODUS_EVM_ENABLED (the restore code is built with it); no environment.
 * ── LEAVES BEHIND ──────────────────────────────────────────────────────
 *  Nothing: an in-memory database.
 * ── HOW IT CAN LIE ─────────────────────────────────────────────────────
 *  The v2_blocks table here has the production columns but is created by
 *  hand; the zero-initialised witness carries only the database handle that
 *  on_segment uses.
 *
 * Copyright (c) 2026 nocdem - SPDX-License-Identifier: Apache-2.0
 */

#include <sqlite3.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "witness/nodus_witness.h"
#include "witness/nodus_witness_ss_restore.h"

static int g_bad;
#define CHECK(c, ...) do { if (!(c)) { g_bad++; \
    fprintf(stderr, "T-SSLINK FAIL line %d: ", __LINE__); \
    fprintf(stderr, __VA_ARGS__); fprintf(stderr, "\n"); } } while (0)

#define N 4u

static void make_ids(uint8_t *ids, uint8_t base)
{
    for (unsigned i = 0; i < N; i++)
        memset(ids + i * 64, (int)(base + i), 64);
}

/* the prev_block_id and block_id of height h; 0 when the row is absent */
static int row(sqlite3 *db, int64_t h, uint8_t id[64], uint8_t prev[64])
{
    sqlite3_stmt *st = NULL;
    int ok = 0;

    if (sqlite3_prepare_v2(db, "SELECT block_id, prev_block_id FROM v2_blocks "
                           "WHERE global_height = ?1", -1, &st, NULL) !=
        SQLITE_OK) return 0;
    sqlite3_bind_int64(st, 1, h);
    if (sqlite3_step(st) == SQLITE_ROW &&
        sqlite3_column_bytes(st, 0) == 64 && sqlite3_column_bytes(st, 1) == 64) {
        memcpy(id, sqlite3_column_blob(st, 0), 64);
        memcpy(prev, sqlite3_column_blob(st, 1), 64);
        ok = 1;
    }
    sqlite3_finalize(st);
    return ok;
}

static int64_t row_count(sqlite3 *db)
{
    sqlite3_stmt *st = NULL;
    int64_t n = -1;

    if (sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM v2_blocks", -1, &st,
                           NULL) != SQLITE_OK) return -1;
    if (sqlite3_step(st) == SQLITE_ROW) n = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    return n;
}

static sqlite3 *new_db(void)
{
    sqlite3 *db = NULL;

    if (sqlite3_open(":memory:", &db) != SQLITE_OK) return NULL;
    if (sqlite3_exec(db, "CREATE TABLE v2_blocks ("
          "global_height INTEGER PRIMARY KEY, block_id BLOB NOT NULL UNIQUE,"
          "prev_block_id BLOB NOT NULL, epoch INTEGER NOT NULL,"
          "tx_root BLOB NOT NULL, domain_updates_root BLOB NOT NULL,"
          "domains_root BLOB NOT NULL, global_root BLOB NOT NULL,"
          "vset_hash BLOB NOT NULL, tx_count INTEGER NOT NULL, qc BLOB)",
          NULL, NULL, NULL) != SQLITE_OK) {
        sqlite3_close(db);
        return NULL;
    }
    return db;
}

int main(void)
{
    static const uint8_t zero64[64] = { 0 };
    uint8_t s1[N * 64], s2[N * 64], s4[N * 64];
    uint8_t id[64], prev[64];
    nodus_witness_t *w = calloc(1, sizeof(*w));
    nodus_ss_restore_ctx_t c;
    nss_dec_host_t h;
    sqlite3 *db = new_db();

    if (!w || !db) return 1;
    make_ids(s1, 0x10);
    make_ids(s2, 0x20);
    make_ids(s4, 0x40);
    w->db = db;

    nodus_ss_restore_ctx_init(&c, w, 100, 0);
    h = nodus_ss_restore_dec_host(&c);
    CHECK(h.on_segment(h.ud, 1, s1, N) == 0, "segment 1 accepted");
    CHECK(h.on_segment(h.ud, 2, s2, N) == 0, "segment 2 accepted");
    CHECK(c.n_segments == 2, "two segments counted");
    CHECK(row_count(db) == 8, "eight rows");

    CHECK(row(db, 1, id, prev) && memcmp(prev, zero64, 64) == 0 &&
          memcmp(id, s1, 64) == 0, "height 1: zero linkage");
    CHECK(row(db, 2, id, prev) && memcmp(prev, s1, 64) == 0 &&
          memcmp(id, s1 + 64, 64) == 0, "height 2 links to height 1");
    CHECK(row(db, 4, id, prev) && memcmp(prev, s1 + 2 * 64, 64) == 0,
          "height 4 links to height 3");
    CHECK(row(db, 5, id, prev) && memcmp(id, s2, 64) == 0 &&
          memcmp(prev, s1 + 3 * 64, 64) == 0 &&
          memcmp(prev, zero64, 64) != 0,
          "F4: the first row of segment 2 (height 5) links to the id of "
          "height 4, not to zero");
    CHECK(row(db, 6, id, prev) && memcmp(prev, s2, 64) == 0,
          "height 6 links to height 5");
    CHECK(row(db, 8, id, prev) && memcmp(prev, s2 + 2 * 64, 64) == 0,
          "height 8 links to height 7");

    /* not the direct successor: refused, nothing written */
    CHECK(h.on_segment(h.ud, 4, s4, N) != 0, "k = 4 after k = 2 is refused");
    CHECK(h.on_segment(h.ud, 0, s4, N) != 0, "k = 0 is refused");
    CHECK(row_count(db) == 8 && c.n_segments == 2,
          "a refused segment wrote no row and was not counted");

    /* a stream that does not start at segment 1 */
    nodus_ss_restore_ctx_init(&c, w, 100, 0);
    h = nodus_ss_restore_dec_host(&c);
    CHECK(sqlite3_exec(db, "DELETE FROM v2_blocks", NULL, NULL, NULL) ==
          SQLITE_OK, "clear");
    CHECK(h.on_segment(h.ud, 2, s2, N) != 0,
          "a first segment with k = 2 is refused");
    CHECK(row_count(db) == 0, "and wrote no row");

    sqlite3_close(db);
    free(w);
    if (g_bad) {
        fprintf(stderr, "test_ss_restore_link: %d FAILED\n", g_bad);
        return 1;
    }
    printf("test_ss_restore_link: PASS\n");
    return 0;
}
