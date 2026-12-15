/**
 * @file nodus/tests/test_ss_worker.c
 * @brief State sync SS-1 producer trigger and worker thread (plan
 *        docs/plans/approved/2026-12-10-statesync.md §5.1 items 3, 4, 6, 7,
 *        §6 T-Z1 for the worker path).
 *
 * ── WHAT IT PROVES ─────────────────────────────────────────────────────
 *  One chain (the T-RES fixture, included from test_ss_residual.c with
 *  SS_FIXTURE_LIB: seven real-key validators, generation 8) is driven to the
 *  epoch boundary S = 4E.
 *   SCHEDULE  the pure rule of item 3: not a boundary / below 3E / off the
 *             interval / interval 0 are never due; a boundary on the interval
 *             is.
 *   OFF       with `snapshot_interval_epochs` 0 nodus_ss_worker_new returns
 *             NULL (nothing created) and the block-saved entry answers
 *             NSW_OFF without opening a connection or writing a file.
 *   NOT DUE   a worker with interval 3 refuses S = 4E (4 % 3 != 0).
 *   HOOK      the block-saved entry at tip S hands a pinned connection to
 *             the worker, which writes `<dir>/<S>/meta` and the chunks; the
 *             snapshot hash equals the hash of nodus_ss_produce over the same
 *             state, and the list shows it.
 *   PINNED    a connection pinned at S while the live chain applies block
 *             S + 1 still produces the SAME snapshot hash (a deferred BEGIN
 *             opened on the worker would see S + 1): the stream is the state
 *             at S, not the state at the time the worker runs.
 *   NOT PINNED the entry skips (NSW_NOT_PINNED) when the pinned state is not
 *             S (tip S + 1 after one more block is "not due" first; the
 *             pinned guard itself is hit with a tampered captured row count).
 *   CHUNK CAP a snapshot of more than CMT_SS_DEFAULT_MAX_SNAPSHOT_CHUNKS
 *             chunks (1-byte chunks over the same state) is not produced: -1,
 *             no snapshot info, no meta file, the partial directory removed
 *             (a joiner would stop the advertising peer).
 *   KEEP      keep = 1 leaves only the newest finished snapshot.
 *   EVIDENCE  a committed evidence hash that is in no block and no cache makes
 *             the production FAIL (counts.failed, no meta file): a stream is
 *             never shipped with a silent hole. The same hash with a row in
 *             v2_evidence_body_cache is produced and its body is in the
 *             chunks (the restored node's producer path, plan §5.1.6).
 *
 * ── FLAGS vs ENVIRONMENT ───────────────────────────────────────────────
 *  Compile flags: NODUS_EVM_ENABLED (target registered only then);
 *  DNAC_EPOCH_LENGTH read from the build (720 production, 15 short epoch).
 *  No environment variable, no fault injection.
 *
 * ── WHAT IT LEAVES BEHIND ──────────────────────────────────────────────
 *  /tmp/test_ss_residual_* chain directories and /tmp/test_ss_worker_*
 *  snapshot directories, removed on a clean exit; a failed run leaves them.
 *
 * ── HOW IT CAN FALSELY PASS OR SKIP ────────────────────────────────────
 *  - The worker path is compared with nodus_ss_produce on the same state, so
 *    a bug shared by both (the encoder) is not caught here; the encoder is
 *    test_ss_stream.c.
 *  - PINNED proves the pin only while the fixture database is in WAL mode (a
 *    reader beside the writer); the test asserts the journal mode first.
 *  - The evidence rows are planted by SQL on the live chain (as
 *    test_ss_stream.c does); no real duplicate-vote block exists in this
 *    fixture, so the block-scan branch of the evidence host is covered only
 *    by its negative (no body anywhere) and by the cache branch.
 *
 * Copyright (c) 2026 nocdem — SPDX-License-Identifier: Apache-2.0
 */

#define SS_FIXTURE_LIB 1
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#pragma GCC diagnostic ignored "-Wunused-variable"
#include "test_ss_residual.c"
#pragma GCC diagnostic pop

#include "dnac/cmt_ss_messages.h"
#include "witness/nodus_witness_ss_producer.h"
#include "witness/nodus_witness_ss_stream.h"
#include "witness/nodus_witness_ss_worker.h"
#include <sys/stat.h>

static int g_bad;
#define CHECK(c, ...) do { if (!(c)) { g_bad++; \
    fprintf(stderr, "T-SSWORKER FAIL line %d: ", __LINE__); \
    fprintf(stderr, __VA_ARGS__); fprintf(stderr, "\n"); } } while (0)

#define CHUNK 65536u

static const nodus_cmt_host_limits_t LIMITS = { 8, 1u << 20, 4 };

static int qdb(sqlite3 *db, const char *sql, uint64_t *out) {
    sqlite3_stmt *st = NULL;
    int ok = -1;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK &&
        sqlite3_step(st) == SQLITE_ROW) {
        *out = (uint64_t)sqlite3_column_int64(st, 0);
        ok = 0;
    }
    if (st) sqlite3_finalize(st);
    return ok;
}

static void rm_tree(const char *d) {
    char cmd[700];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", d);
    if (system(cmd) != 0) { /* a leftover directory is reported by ls */ }
}

/* open a read-only connection and pin it at the current committed state */
static sqlite3 *pin(fixture_t *fx) {
    const char *path = sqlite3_db_filename(fx->w->db, "main");
    sqlite3 *db = NULL;
    if (!path || sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL)
        != SQLITE_OK) {
        if (db) sqlite3_close(db);
        return NULL;
    }
    sqlite3_busy_timeout(db, 5000);
    uint64_t tip = 0;
    if (sqlite3_exec(db, "BEGIN", NULL, NULL, NULL) != SQLITE_OK ||
        qdb(db, "SELECT COALESCE(MAX(global_height), 0) FROM v2_blocks",
            &tip) != 0) {
        sqlite3_close(db);
        return NULL;
    }
    return db;
}

static int plant_evidence(sqlite3 *rw, uint8_t first, int64_t height) {
    uint8_t h[64];
    memset(h, 0, 64);
    h[0] = first;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(rw, "INSERT INTO v2_evidence_committed (hash, "
                           "height) VALUES (?1, ?2)", -1, &st, NULL)
        != SQLITE_OK) return -1;
    sqlite3_bind_blob(st, 1, h, 64, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 2, height);
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    return rc == SQLITE_DONE ? 0 : -1;
}

static int has_meta(const char *dir, uint64_t S) {
    char p[800];
    snprintf(p, sizeof(p), "%s/%llu/meta", dir, (unsigned long long)S);
    return access(p, F_OK) == 0;
}

int main(void) {
    fixture_t A;
    uint64_t divh = 0, iv = 0;
    if (E_LEN < 8 || keys_make() != 0) { fprintf(stderr, "setup\n"); return 1; }
    g_aroot = calloc(LAST_H + 2, 64);
    if (!g_aroot) return 1;
    const uint64_t S = 4 * E_LEN;

    /* ── SCHEDULE: the pure rule ──────────────────────────────────────── */
    CHECK(!nodus_ss_schedule_due(S, E_LEN, 0), "interval 0 is never due");
    CHECK(!nodus_ss_schedule_due(S + 1, E_LEN, 1), "not a boundary");
    CHECK(!nodus_ss_schedule_due(2 * E_LEN, E_LEN, 1), "below 3E");
    CHECK(!nodus_ss_schedule_due(0, E_LEN, 1), "height 0");
    CHECK(nodus_ss_schedule_due(3 * E_LEN, E_LEN, 1), "3E, every epoch");
    CHECK(nodus_ss_schedule_due(S, E_LEN, 2) && !nodus_ss_schedule_due(S, E_LEN, 3),
          "4E is on interval 2, not on interval 3");
    CHECK(nodus_ss_schedule_due(6 * E_LEN, E_LEN, 3), "6E is on interval 3");

    if (fx_open(&A, "ssw") != 0) { fprintf(stderr, "fixture\n"); return 1; }
    if (nodus_witness_v2_payout_interval(A.w, &iv) != 0 || iv == 0) return 1;
    if (run(&A, NULL, H_MUT, S, iv * E_LEN, &divh) != 0) {
        fprintf(stderr, "T-SSWORKER FAIL: the chain did not reach S\n");
        return 1;
    }
    {
        char jm[32] = { 0 };
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(A.w->db, "PRAGMA journal_mode", -1, &st, NULL)
            == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW)
            snprintf(jm, sizeof(jm), "%s", (const char *)sqlite3_column_text(st, 0));
        if (st) sqlite3_finalize(st);
        CHECK(strcmp(jm, "wal") == 0, "the fixture database is in WAL mode "
              "(got '%s'): a reader beside the writer needs it", jm);
    }
    const char *dbpath = sqlite3_db_filename(A.w->db, "main");
    char dir[640], dir2[640], dir3[640];
    snprintf(dir, sizeof(dir), "/tmp/test_ss_worker_a_%d", (int)getpid());
    snprintf(dir2, sizeof(dir2), "/tmp/test_ss_worker_b_%d", (int)getpid());
    snprintf(dir3, sizeof(dir3), "/tmp/test_ss_worker_c_%d", (int)getpid());
    rm_tree(dir); rm_tree(dir2); rm_tree(dir3);

    /* ── OFF ───────────────────────────────────────────────────────────── */
    A.w->config.snapshot_interval_epochs = 0;
    A.w->ss_worker = NULL;
    CHECK(nodus_ss_worker_new(A.w, &LIMITS) == NULL,
          "interval 0 creates no worker");
    CHECK(nodus_ss_worker_after_block(A.w) == NSW_OFF,
          "no worker: the entry answers NSW_OFF");
    CHECK(access(dir, F_OK) != 0, "nothing was written while off");

    /* ── NOT DUE ───────────────────────────────────────────────────────── */
    {
        nodus_ss_worker_t *w3 = nodus_ss_worker_new_ex(dbpath, dir, 3, 1,
                                                       CHUNK, &LIMITS);
        CHECK(w3 != NULL, "worker interval 3");
        A.w->ss_worker = w3;
        int r = nodus_ss_worker_after_block(A.w);
        CHECK(r == NSW_NOT_DUE, "S = 4E on interval 3 is not due (got %s)",
              nsw_result_name(r));
        A.w->ss_worker = NULL;
        nodus_ss_worker_free(w3);
    }

    /* ── reference: the snapshot hash of the state at S, produced directly */
    nodus_ss_snap_info_t ref;
    memset(&ref, 0, sizeof(ref));
    nss_enc_params_t P = { 0 };
    CHECK(nodus_ss_produce(dbpath, dir2, S, CHUNK, &P, NULL, &ref) == 0,
          "reference production");
    CHECK(ref.chunks > 0, "reference has chunks");

    /* ── CHUNK CAP (F5): a snapshot above CMT_SS_DEFAULT_MAX_SNAPSHOT_CHUNKS
     * is not produced: 1-byte chunks make the stream of this state far more
     * than 4096 chunks; nothing is advertised and the partial directory is
     * removed, as for any unfinished production */
    {
        char dirc[640];
        nodus_ss_snap_info_t over;
        memset(&over, 0, sizeof(over));
        snprintf(dirc, sizeof(dirc), "/tmp/test_ss_worker_d_%d", (int)getpid());
        rm_tree(dirc);
        CHECK(nodus_ss_produce(dbpath, dirc, S, 1, &P, NULL, &over) != 0,
              "F5: a snapshot of more than %u chunks is not produced",
              (unsigned)CMT_SS_DEFAULT_MAX_SNAPSHOT_CHUNKS);
        CHECK(over.metadata == NULL && over.chunks == 0,
              "F5: no snapshot info is filled");
        CHECK(!has_meta(dirc, S), "F5: no meta file");
        {
            char sd[800];
            snprintf(sd, sizeof(sd), "%s/%llu", dirc, (unsigned long long)S);
            CHECK(access(sd, F_OK) != 0,
                  "F5: the partial directory is removed");
        }
        rm_tree(dirc);
    }

    /* ── HOOK: the worker path ─────────────────────────────────────────── */
    nodus_ss_worker_t *wk = nodus_ss_worker_new_ex(dbpath, dir, 1, 1, CHUNK,
                                                   &LIMITS);
    CHECK(wk != NULL, "worker interval 1");
    A.w->ss_worker = wk;
    int r = nodus_ss_worker_after_block(A.w);
    CHECK(r == NSW_SUBMITTED, "tip S on the interval is submitted (got %s)",
          nsw_result_name(r));
    nodus_ss_worker_wait_idle(wk);
    {
        unsigned ok = 0, bad = 0, busy = 0;
        nodus_ss_worker_counts(wk, &ok, &bad, &busy);
        CHECK(ok == 1 && bad == 0, "one snapshot produced, none failed (%u/%u)",
              ok, bad);
        nodus_ss_snap_info_t li[4];
        int n = nodus_ss_list(dir, li, 4);
        CHECK(n == 1 && li[0].S == S && li[0].chunks == ref.chunks &&
              memcmp(li[0].hash, ref.hash, 64) == 0,
              "the worker's snapshot hash equals the direct production at S "
              "(%d listed)", n);
        for (int i = 0; i < n; i++) free(li[i].metadata);
    }

    /* ── NOT PINNED: the captured rows no longer match v2_attendance ───── */
    {
        CHECK(sqlite3_exec(A.w->db, "CREATE TEMP TABLE ssw_save AS SELECT * "
              "FROM v2_attendance_prereset WHERE voter_id = (SELECT "
              "MIN(voter_id) FROM v2_attendance_prereset)", NULL, NULL, NULL)
              == SQLITE_OK, "save one captured row");
        CHECK(sqlite3_exec(A.w->db, "DELETE FROM v2_attendance_prereset "
              "WHERE voter_id IN (SELECT voter_id FROM temp.ssw_save)", NULL,
              NULL, NULL) == SQLITE_OK, "tamper the capture");
        unsigned skipped_before = 0, skipped_after = 0, ok_after = 0;
        nodus_ss_worker_counts(wk, NULL, NULL, &skipped_before);
        int nr = nodus_ss_worker_after_block(A.w);
        CHECK(nr == NSW_NOT_PINNED, "captured rows != v2_attendance rows: "
              "the entry skips (got %s)", nsw_result_name(nr));
        nodus_ss_worker_counts(wk, &ok_after, NULL, &skipped_after);
        CHECK(ok_after == 1 && skipped_after == skipped_before,
              "no second job was handed to the worker");
        CHECK(sqlite3_exec(A.w->db, "INSERT INTO v2_attendance_prereset SELECT "
              "* FROM temp.ssw_save", NULL, NULL, NULL) == SQLITE_OK &&
              sqlite3_exec(A.w->db, "DROP TABLE temp.ssw_save", NULL, NULL,
                           NULL) == SQLITE_OK, "restore the capture");
    }

    /* ── PINNED: block S+1 applied while a connection pinned at S waits ── */
    {
        sqlite3 *pd = pin(&A);
        CHECK(pd != NULL, "pinned connection at S");
        CHECK(block_ok(&A, S + 1) == 0, "block S + 1 applied on the live chain");
        uint64_t tip = 0;
        CHECK(qdb(A.w->db, "SELECT MAX(global_height) FROM v2_blocks", &tip) == 0 &&
              tip == S + 1, "the live tip moved to S + 1");
        nodus_ss_worker_t *wp = nodus_ss_worker_new_ex(dbpath, dir3, 1, 1,
                                                       CHUNK, &LIMITS);
        CHECK(wp != NULL, "pin worker");
        int sr = nodus_ss_worker_submit_pinned(wp, pd, S);
        CHECK(sr == NSW_SUBMITTED, "submit pinned (got %s)", nsw_result_name(sr));
        nodus_ss_worker_wait_idle(wp);
        nodus_ss_snap_info_t li[2];
        int n = nodus_ss_list(dir3, li, 2);
        CHECK(n == 1 && li[0].S == S && memcmp(li[0].hash, ref.hash, 64) == 0,
              "a connection pinned at S yields the snapshot of S although "
              "block S + 1 committed first (%d listed)", n);
        for (int i = 0; i < n; i++) free(li[i].metadata);
        nodus_ss_worker_free(wp);

        /* the entry at tip S + 1 is not due */
        CHECK(nodus_ss_worker_after_block(A.w) == NSW_NOT_DUE,
              "tip S + 1 is not a snapshot height");
    }

    /* ── KEEP: a second finished directory, then keep = 1 ─────────────── */
    {
        /* a second finished snapshot directory (a lower height label) next
         * to the worker's snapshot of S, then the worker's own prune rule */
        nodus_ss_snap_info_t one;
        memset(&one, 0, sizeof(one));
        CHECK(nodus_ss_produce(dbpath, dir, S - 1, CHUNK, &P, NULL, &one) == 0,
              "a second snapshot directory");
        free(one.metadata);
        CHECK(has_meta(dir, S) && has_meta(dir, S - 1), "two finished");
        CHECK(nodus_ss_prune(dir, 1) == 0, "prune keep 1");
        CHECK(has_meta(dir, S) && !has_meta(dir, S - 1),
              "keep 1: the newest finished snapshot stays, the older goes");
    }

    /* ── EVIDENCE ──────────────────────────────────────────────────────── */
    {
        char dirE[640];
        snprintf(dirE, sizeof(dirE), "/tmp/test_ss_worker_e_%d", (int)getpid());
        rm_tree(dirE);
        CHECK(plant_evidence(A.w->db, 0xA7, (int64_t)S - 2) == 0, "plant row");
        nodus_ss_worker_t *we = nodus_ss_worker_new_ex(dbpath, dirE, 1, 1,
                                                       CHUNK, &LIMITS);
        CHECK(we != NULL, "evidence worker");
        sqlite3 *pd = pin(&A);
        CHECK(pd && nodus_ss_worker_submit_pinned(we, pd, S) == NSW_SUBMITTED,
              "submit with an unexplained committed evidence hash");
        nodus_ss_worker_wait_idle(we);
        unsigned ok = 9, bad = 0;
        nodus_ss_worker_counts(we, &ok, &bad, NULL);
        CHECK(ok == 0 && bad == 1 && !has_meta(dirE, S),
              "a committed hash in no block and no cache fails the "
              "production, no meta file (%u ok, %u failed)", ok, bad);

        /* the same hash with a cached body: produced, body in the chunks */
        static const uint8_t BODY[] = "DV-body-from-cache-0123456789";
        uint8_t h[64];
        memset(h, 0, 64);
        h[0] = 0xA7;
        sqlite3_stmt *st = NULL;
        CHECK(sqlite3_prepare_v2(A.w->db, "INSERT INTO v2_evidence_body_cache "
              "(hash, height, bytes) VALUES (?1, ?2, ?3)", -1, &st, NULL)
              == SQLITE_OK, "prepare cache row");
        sqlite3_bind_blob(st, 1, h, 64, SQLITE_STATIC);
        sqlite3_bind_int64(st, 2, (sqlite3_int64)S - 2);
        sqlite3_bind_blob(st, 3, BODY, sizeof(BODY) - 1, SQLITE_STATIC);
        CHECK(sqlite3_step(st) == SQLITE_DONE, "insert cache row");
        sqlite3_finalize(st);
        pd = pin(&A);
        CHECK(pd && nodus_ss_worker_submit_pinned(we, pd, S) == NSW_SUBMITTED,
              "submit with the cached body");
        nodus_ss_worker_wait_idle(we);
        nodus_ss_worker_counts(we, &ok, &bad, NULL);
        CHECK(ok == 1 && bad == 1 && has_meta(dirE, S),
              "the cached body makes the production succeed (%u ok, %u "
              "failed)", ok, bad);
        int found = 0;
        for (unsigned i = 0; ; i++) {
            uint8_t *d = NULL; size_t l = 0;
            int lr = nodus_ss_load_chunk(dirE, S, i, &d, &l);
            if (lr != 0) break;
            for (size_t k = 0; l >= sizeof(BODY) - 1 && k + sizeof(BODY) - 1 <= l; k++)
                if (memcmp(d + k, BODY, sizeof(BODY) - 1) == 0) { found = 1; break; }
            free(d);
            if (found) break;
        }
        CHECK(found, "the cached evidence body is in the streamed chunks");
        nodus_ss_worker_free(we);
        rm_tree(dirE);
    }

    A.w->ss_worker = NULL;
    nodus_ss_worker_free(wk);
    free(ref.metadata);
    fx_close(&A);
    rm_tree(dir); rm_tree(dir2); rm_tree(dir3);
    free(g_aroot);
    if (g_bad) { fprintf(stderr, "T-SSWORKER: %d failure(s)\n", g_bad); return 1; }
    printf("T-SSWORKER: PASS (E = %llu, S = %llu)\n", (unsigned long long)E_LEN,
           (unsigned long long)S);
    return 0;
}
