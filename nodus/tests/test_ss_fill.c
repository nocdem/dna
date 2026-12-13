/**
 * @file test_ss_fill.c
 * State sync SS-R: the loop's side of the one-time fill (nodus_witness_ss_fill.h;
 * plan docs/plans/approved/2026-12-10-statesync.md section 4.3 item 3): the
 * verified change pairs of an R1 walk written into `cmt_ss_r1` in bounded
 * batches, the marker last.
 *
 * ── WHAT IT PROVES ─────────────────────────────────────────────────────
 *  · a walk over the fixture chain (REAL ML-DSA-87 signatures, three set
 *    changes, E = 4) leaves the anchor and both blocks of each pair in the
 *    in-memory store; nss_fill_drain writes them into a database in batches
 *    of 3 (3, 6, then 7 rows): the marker is ABSENT after every batch but
 *    the last and PRESENT after it, in the same transaction as the last row;
 *  · the retained rows are the ones the walk verified (floor lookups give
 *    the pair blocks; the heights are 1, 9, 10, 17, 18, 25, 26);
 *  · IDEMPOTENT: a second full drain (a restart before the marker) leaves
 *    the same seven rows and the marker; a drain with no table yet creates
 *    it;
 *  · GAP DURING A FILL: with the gap row present (what the retention tick
 *    writes in its own transaction when it finds watermark + 1 < base while
 *    the fill is running), batches before the last are unaffected, and the
 *    LAST batch keeps all seven rows, writes NO marker and reports `gapped`;
 *    after the gap row is cleared (a new fill starting) the same drain writes
 *    the marker. Falsely passing: only if nss_fill_drain ignored the gap row
 *    AND nss_fill_marker were unreadable; the marker check after the clean
 *    drain rules that out;
 *  · a transaction already open on the database is never joined (-1, nothing
 *    written) - the loop's drain must not nest inside the consensus loop's
 *    own transaction;
 *  · without the marker the fill is due (nss_fill_marker false); a database
 *    with no table is not marked.
 * ── NOT COVERED ────────────────────────────────────────────────────────
 *  The worker thread and the tick's due-checks need a live witness with
 *  peers: they are exercised by the Genesis Protocol scenario, not here.
 * ── FLAGS / ENVIRONMENT ────────────────────────────────────────────────
 *  A default build; no environment; no network. About 7 s (signing).
 * ── LEAVES BEHIND ──────────────────────────────────────────────────────
 *  test_ss_fill.XXXXXX database files, removed.
 * ── HOW IT CAN LIE ─────────────────────────────────────────────────────
 *  Epoch length 4 stands for 720; the table writer is the production one but
 *  the sqlite connection is a plain file, not the witness's.
 */

#define SS_R1_LIB 1
#include "test_ss_r1.c"

#include "witness/nodus_witness_ss_fill.h"
#include "witness/nodus_witness_ss_r1store.h"

#include <sqlite3.h>
#include <unistd.h>

static void r1_lib_keep(void)
{
    (void)t_walk_three_changes; (void)t_anchor_refused;
    (void)t_forged_set_at_change; (void)t_one_third_forgery;
    (void)t_omitted_pair; (void)t_answer_rules; (void)t_recency;
    (void)t_no_expiry; (void)t_detect_ok; (void)t_detect_attack;
    (void)t_detect_silent_conflict; (void)t_detect_old_target;
    (void)t_detect_pruned_before_fill; (void)t_detect_budget;
    (void)t_detect_bound_to_verified;
}

static int t_fill(void)
{
    static rig_t g;
    nss_r1_config_t cfg = base_cfg();
    char path[] = "test_ss_fill.XXXXXX";
    sqlite3 *db = NULL;
    size_t cursor = 0;
    bool done = true, gapped = true;
    uint8_t *lb = NULL;
    size_t len = 0;
    int64_t at = 0;
    bool found = false;
    int fd, ret = 1;

    memset(&g, 0, sizeof(g));
    g.m.n = 1;
    peer_init(&g.m.p[0], &g_real);
    hold_all(&g.m.p[0]);
    fd = mkstemp(path);
    if (fd < 0) return 1;
    close(fd);
    if (sqlite3_open(path, &db) != SQLITE_OK) goto out;
    if (rig_start(&g, &cfg, true) != 0 || primary_walk(&g, NH) != 0) goto out;
    T(nss_r1_mem_count(g.mem) == 7u, "the walk left seven pairs in memory");

    T(!nss_fill_marker(db), "no table: not marked");
    /* batches of three: 3, 6, 7 rows; the marker only with the last row */
    T(nss_fill_drain(db, g.mem, &cursor, 3, CMT_BLOCK_PROTOCOL, &done,
                     &gapped) == 0 &&
      !done && cursor == 3 && nss_r1store_count(db) == 3, "batch 1: 3 rows");
    T(!nss_fill_marker(db), "no marker after batch 1");
    T(nss_fill_drain(db, g.mem, &cursor, 3, CMT_BLOCK_PROTOCOL, &done,
                     &gapped) == 0 &&
      !done && cursor == 6 && nss_r1store_count(db) == 6, "batch 2: 6 rows");
    T(!nss_fill_marker(db), "no marker after batch 2");
    T(nss_fill_drain(db, g.mem, &cursor, 3, CMT_BLOCK_PROTOCOL, &done,
                     &gapped) == 0 &&
      done && !gapped && cursor == 7 && nss_r1store_count(db) == 7, "batch 3: 7 rows");
    T(nss_fill_marker(db), "the marker with the last row");

    /* the rows are the verified blocks at the walk's heights */
    T(nss_r1store_next(db, 1) == 1 && nss_r1store_next(db, 2) == 9 &&
      nss_r1store_next(db, 11) == 17 && nss_r1store_next(db, 19) == 25 &&
      nss_r1store_next(db, 27) == 0, "the retained heights are 1, 9, 10, 17, "
      "18, 25, 26");
    T(nss_r1store_floor(db, 20, &at, &lb, &len, &found) == 0 && found &&
      at == 18 && len > 0, "floor(20) is the pair block 18");
    free(lb);
    lb = NULL;

    /* idempotent: a restart before the marker writes the same rows again */
    cursor = 0;
    T(nss_fill_drain(db, g.mem, &cursor, 100, CMT_BLOCK_PROTOCOL, &done,
                     &gapped) == 0 &&
      done && nss_r1store_count(db) == 7 && nss_fill_marker(db),
      "a second full drain: the same seven rows, the marker");

    /* a gap found by the retention tick while the fill ran (no marker to
     * delete: note_gap writes the gap row): the last batch writes the rows
     * and NOT the marker, and reports the gap */
    T(nss_r1store_gap_clear(db) == 0, "clear");
    T(sqlite3_exec(db, "DELETE FROM cmt_ss_r1 WHERE height >= 1 OR "
                   "height = -1", NULL, NULL, NULL) == SQLITE_OK &&
      nss_r1store_count(db) == 0 && !nss_fill_marker(db),
      "a fresh fill: no rows, no marker");
    T(nss_r1store_note_gap(db, 50, 52, NULL) == 0 &&
      nss_r1store_gap_pending(db), "the tick records a gap (wm 50, base 52)");
    cursor = 0;
    T(nss_fill_drain(db, g.mem, &cursor, 3, CMT_BLOCK_PROTOCOL, &done,
                     &gapped) == 0 && !done && !gapped && cursor == 3,
      "a non-last batch is unaffected by the gap row");
    T(nss_fill_drain(db, g.mem, &cursor, 100, CMT_BLOCK_PROTOCOL, &done,
                     &gapped) == 0 && done && gapped && cursor == 7 &&
      nss_r1store_count(db) == 7 && !nss_fill_marker(db),
      "the last batch with a gap: seven rows kept, NO marker, gapped");
    /* the fill starts again (clears the gap row) and finishes: the marker */
    T(nss_r1store_gap_clear(db) == 0 && !nss_r1store_gap_pending(db),
      "the new fill clears the gap row");
    cursor = 0;
    T(nss_fill_drain(db, g.mem, &cursor, 100, CMT_BLOCK_PROTOCOL, &done,
                     &gapped) == 0 && done && !gapped && nss_fill_marker(db),
      "without a gap the same drain writes the marker");

    /* a transaction already open is never joined */
    cursor = 0;
    T(sqlite3_exec(db, "BEGIN", NULL, NULL, NULL) == SQLITE_OK, "begin");
    T(nss_fill_drain(db, g.mem, &cursor, 3, CMT_BLOCK_PROTOCOL, &done,
                     &gapped) == -1 &&
      cursor == 0, "refused inside an open transaction, nothing advanced");
    T(sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL) == SQLITE_OK, "rollback");
    ret = 0;
out:
    rig_stop(&g);
    if (db) sqlite3_close(db);
    (void)unlink(path);
    return ret;
}

int main(void)
{
    int rc = 1;

    r1_lib_keep();
    if (r1_fixture_up() != 0) goto out;
    if (t_fill() != 0) goto out;
    printf("test_ss_fill: PASS (%d checks, epoch length %u)\n", g_checks, EPOCH);
    rc = 0;
out:
    r1_fixture_down();
    return rc;
}
