/**
 * @file nodus/tests/test_ss_roundtrip.c
 * @brief State sync SS-4, plan row T-RT (docs/plans/approved/2026-12-10-
 *        statesync.md §6, design acceptance 2026-09-11 §225-228) and the
 *        restored-vs-replaying half of T-Z1, plus the restore half of T-NEG.
 *
 * ── WHAT IT PROVES ─────────────────────────────────────────────────────
 *  A chain (the T-RES fixture: seven real-key validators, the generation
 *  ladder to generation 8, real attendance, a storage-node registration,
 *  a settlement and a delayed segment publication ahead) is driven to the
 *  epoch boundary S = 22 E. Its snapshot stream is decoded into a
 *  SCHEMA-ONLY database and made a ledger by nodus_ss_restore_finish
 *  (derived columns, attendance digest + reset, consensus keys, the
 *  distribution state, running totals, the PO-1 storage-assignment family,
 *  the three keyed tries and their gates, every head's root recomputed,
 *  the composed GLOBAL root against the original's committed root). Then
 *   - the restored database is made the chain's continuation: the CometBFT
 *     state rows and the block rows [1, S] are copied from the original
 *     (a labelled stand-in: in a node they come from the light-verified
 *     headers and the durable unit, plan §5.4 items 4-5);
 *   - the SAME blocks S+1 .. 28 E are applied to the original and to the
 *     restored database with run(): the GLOBAL root and every item's result
 *     code are equal after EVERY block, across the next boundaries, a
 *     registration whose spend reads the restored coin, the delayed
 *     publication (26 E), the reports and the settlement with a credit
 *     (28 E);
 *   - T-Z1, restored vs replaying: at the boundary 24 E the original (which
 *     replayed from block 1) and the restored database produce
 *     byte-identical snapshot streams;
 *   - table 6 of dnac_storage_rows (light storage node plan, T4): after the
 *     continuation the restored database answers the 24 E block hashes of
 *     segment 1 byte-identical to the original, the rows up to S being the
 *     copied stand-in and those above S its own; with one row removed it
 *     answers NOT_FOUND. Break: in sr_hashes (nodus_witness_handlers.c)
 *     return 0 instead of 2 for a missing height;
 *   - T-NEG, restore half: a forged leaf value (a utxo amount), a forged
 *     pre-reset attendance count and a wrong trusted AppHash each end in
 *     their own reason code (never a silent adoption).
 *
 * ── FLAGS vs ENVIRONMENT ───────────────────────────────────────────────
 *  Compile flags: NODUS_EVM_ENABLED; DNAC_EPOCH_LENGTH read from the build
 *  (720 / 15). No environment. Cost at E = 720: about 28 E = 20 000 blocks
 *  on the original plus 6 E on the restored chain, minutes.
 *
 * ── WHAT IT LEAVES BEHIND ──────────────────────────────────────────────
 *  /tmp/test_ss_residual_* directories, removed on exit.
 *
 * ── HOW IT CAN FALSELY PASS OR SKIP ────────────────────────────────────
 *  - The restored chain's v2_blocks rows and CometBFT state are copied from
 *    the original: the test proves the ledger state and its continuation,
 *    not the header-derived rows (test_ss_blocks.c) or the durable unit.
 *  - EVM flat state, pool notes and nullifiers are EMPTY here (and refused
 *    when not): the restore of a chain holding them is not covered.
 *  - Evidence bodies: none are committed in this fixture (the evidence
 *    callback is covered by the codec test with a planted row, not with a
 *    real signed pair).
 *  - The three negatives each change one byte; a forgery elsewhere in the
 *    stream is caught by the same two checks (head root, global root) only
 *    for columns they cover (T-RES shows the residual columns are not read).
 *
 * Copyright (c) 2026 nocdem — SPDX-License-Identifier: Apache-2.0
 */

#define SS_STREAM_LIB 1
#include "test_ss_stream.c"

#include "witness/nodus_witness_ss_restore.h"
#include "witness/nodus_witness_handlers.h"   /* dnac_storage_rows, table 6 */

static int rt_bad;
#define RCHECK(c, ...) do { if (!(c)) { rt_bad++; \
    fprintf(stderr, "T-RT FAIL line %d: ", __LINE__); \
    fprintf(stderr, __VA_ARGS__); fprintf(stderr, "\n"); } } while (0)

/* decode `s` into a fresh schema-only database and run the restore; the
 * fixture R stays open for the caller. */
static int restore_from(const uint8_t *s, size_t n, uint64_t S,
                        const uint8_t trusted[64], fixture_t *R,
                        const char *tag, int *dec_rc,
                        nodus_ss_restore_report_t *rep) {
    if (fresh_schema(R, tag) != 0) return -100;
    nodus_ss_restore_ctx_t ctx;
    nodus_ss_restore_ctx_init(&ctx, R->w, S, 0);
    nss_dec_host_t h = nodus_ss_restore_dec_host(&ctx);
    int fin = 0;
    *dec_rc = decode_all(R, s, n, &LIM, &h, 0, &fin);
    if (*dec_rc != 0) return -101;
    return nodus_ss_restore_finish(&ctx, trusted, rep);
}

/* the byte offset of column `col` of the row starting at `row` */
static size_t col_off(const uint8_t *s, size_t row, size_t col) {
    size_t o = row;
    for (size_t c = 0; c < col; c++) {
        uint32_t len = ((uint32_t)s[o + 1] << 24) | ((uint32_t)s[o + 2] << 16) |
                       ((uint32_t)s[o + 3] << 8) | s[o + 4];
        o += 5 + len;
    }
    return o;
}

static const tscan_t *find_table(const tscan_t *ts, size_t n, const char *name) {
    for (size_t i = 0; i < n; i++)
        if (ts[i].index < nss_stream_table_count() &&
            strcmp(nss_stream_table_name(ts[i].index), name) == 0)
            return &ts[i];
    return NULL;
}

/* the original's database as the source of the continuation's state */
static int adopt_continuation(fixture_t *R, fixture_t *A, uint64_t S) {
    const char *path = sqlite3_db_filename(A->w->db, "main");
    char sql[600];
    if (!path) return -1;
    snprintf(sql, sizeof(sql), "ATTACH DATABASE '%s' AS src", path);
    if (sqlite3_exec(R->w->db, sql, NULL, NULL, NULL) != SQLITE_OK) return -1;
    int rc = 0;
    snprintf(sql, sizeof(sql),
        "BEGIN IMMEDIATE;"
        "DELETE FROM main.v2_blocks;"
        "INSERT INTO main.v2_blocks SELECT * FROM src.v2_blocks "
        "  WHERE global_height <= %llu;"
        "DELETE FROM main.cmt_state;"
        "INSERT INTO main.cmt_state SELECT * FROM src.cmt_state;"
        /* the backfilled headers / commits of the evidence window (plan
         * §5.3.4): the committee-seed reader loads the BlockMeta of a past
         * block (nodus_witness_committee.c v2_seed_block_id) */
        /* the fixture's host saves block h only when the store already
         * holds h - 1 (a node's SaveBlock takes any height into an EMPTY
         * store, blockstore base 0): the store's state row is copied so
         * that the host accepts S + 1 */
        "INSERT OR REPLACE INTO main.cmt_blockstore SELECT * FROM "
        "  src.cmt_blockstore WHERE key = CAST('blockStore' AS BLOB);"
        "INSERT OR REPLACE INTO main.cmt_blockstore SELECT * FROM "
        "  src.cmt_blockstore WHERE hex(substr(key, 1, 2)) IN ('483A', '433A')"
        "  AND CAST(substr(key, 3) AS INTEGER) <= %llu;"
        "COMMIT;", (unsigned long long)S, (unsigned long long)S);
    char *err = NULL;
    if (sqlite3_exec(R->w->db, sql, NULL, NULL, &err) != SQLITE_OK) {
        fprintf(stderr, "adopt: %s\n", err ? err : "?");
        sqlite3_free(err);
        rc = -1;
    }
    sqlite3_exec(R->w->db, "DETACH DATABASE src", NULL, NULL, NULL);
    /* the node derives its chain id from the stored genesis document at
     * open; the committee-seed reader compares BlockMeta chain ids with it */
    uint8_t c32[32];
    if (rc == 0 && nodus_witness_v2_chain_id(R->w, c32) != 0) rc = -1;
    /* the seed reader reads the cached copy: install it the way the
     * post-open gate does (the same 32 bytes the original runs under) */
    if (rc == 0) {
        memcpy(R->w->v2_chain32, A->w->v2_chain32, 32);
        R->w->v2_chain32_valid = A->w->v2_chain32_valid;
        if (memcmp(c32, A->w->v2_chain32, 32) != 0) {
            fprintf(stderr, "adopt: chain id derived from the copied "
                    "document differs from the original's\n");
            rc = -1;
        }
    }
    return rc;
}

/* test_ss_unit.c includes this file as a library (SS_RT_LIB): restore_from,
 * adopt_continuation, col_off, find_table. */
#ifndef SS_RT_LIB
int main(void) {
    fixture_t A, R;
    uint64_t divh = 0, iv = 0;

    if (E_LEN < 8 || keys_make() != 0) { fprintf(stderr, "setup\n"); return 1; }
    g_aroot = calloc(LAST_H + 2, 64);
    if (!g_aroot) return 1;
    const uint64_t S = 22 * E_LEN, S2 = 24 * E_LEN;
    printf("T-RT: E = %llu, S = %llu\n", (unsigned long long)E_LEN,
           (unsigned long long)S);
    if (fx_open(&A, "rt") != 0) { fprintf(stderr, "open\n"); return 1; }
    if (nodus_witness_v2_payout_interval(A.w, &iv) != 0 || iv == 0) return 1;
    const uint64_t PAY = iv * E_LEN;
    printf("T-RT: payout interval %llu epochs (payday at block %llu)\n",
           (unsigned long long)iv, (unsigned long long)PAY);
    if (run(&A, NULL, H_MUT, S, PAY, &divh) != 0) {
        fprintf(stderr, "T-RT FAIL: the original did not reach S\n");
        return 1;
    }
    uint8_t root_s[64];
    if (nodus_witness_v2_committed_global_root(A.w, root_s) != 0) return 1;

    buf_t st = { 0 };
    {
        sqlite3 *d = ro_open(&A);
        nss_enc_params_t P = { 0 };
        RCHECK(d != NULL && stream_of(d, &P, &st) == 0, "encode at S");
        if (d) sqlite3_close(d);
    }
    printf("T-RT: stream %zu bytes\n", st.n);
    RCHECK(st.n > 0, "stream exists");
    if (!st.n) return 1;

    /* ── the restore ─────────────────────────────────────────────────── */
    nodus_ss_restore_report_t rep;
    int drc = 0;
    int rc = restore_from(st.p, st.n, S, root_s, &R, "rr", &drc, &rep);
    RCHECK(rc == NSR_OK, "restore: %s (decode %s, step %d, generation %d): %s",
           nsr_err_name(rc), nss_dec_err_name(drc), rep.step, rep.generation,
           rep.detail);
    if (rc != NSR_OK) {
        fprintf(stderr, "T-RT FAIL: %d check(s)\n", rt_bad);
        return 1;
    }
    printf("T-RT: restore OK at generation %d\n", rep.generation);

    /* the restored roots equal the original's, leg by leg */
    {
        static uint8_t fa[NODUS_V2_TRIE_LEGS_G8][64], sa[NODUS_V2_TRIE_LEGS_G8][64];
        static uint8_t fb[NODUS_V2_TRIE_LEGS_G8][64], sb[NODUS_V2_TRIE_LEGS_G8][64];
        RCHECK(rebuilt_roots(&A, fa, sa) == 0 && rebuilt_roots(&R, fb, sb) == 0,
               "legs 1..15 stored and rebuilt");
        for (int leg = 0; leg < NODUS_V2_TRIE_LEGS_G8; leg++) {
            RCHECK(memcmp(sa[leg], sb[leg], 64) == 0,
                   "leg %d: stored root differs", leg + 1);
            RCHECK(memcmp(fa[leg], fb[leg], 64) == 0,
                   "leg %d: rebuilt root differs", leg + 1);
        }
    }
    /* T-ATT on the restored node: the pre-reset rows are kept at S */
    {
        uint64_t b = 0;
        RCHECK(q_u64(R.w, "SELECT MIN(boundary_height) FROM "
                          "v2_attendance_prereset", &b) == 0 && b == S,
               "the restored node holds the pre-reset rows of S");
        RCHECK(q_u64(R.w, "SELECT COUNT(*) FROM v2_attendance WHERE "
                          "signed_count > 0", &b) == 0 && b == 0,
               "the restored live counters are reset");
    }
    RCHECK(core_invariant(R.w) == 0, "the CORE invariant holds on the restore");

    /* ── T-NEG, restore half ─────────────────────────────────────────── */
    {
        tscan_t ts[160];
        size_t nts = 0;
        RCHECK(scan_stream(st.p, st.n, ts, 160, &nts) == 0, "scan");

        const tscan_t *u = find_table(ts, nts, "utxo_set");
        RCHECK(u && u->nrows > 0, "utxo_set has rows to forge");
        if (u && u->nrows > 0) {
            uint8_t *c = malloc(st.n);
            memcpy(c, st.p, st.n);
            /* column 2 = amount (nullifier, owner, amount ...) : INTEGER */
            size_t o = col_off(c, u->first_row, 2);
            c[o + 5 + 7] ^= 0x01;
            fixture_t F;
            nodus_ss_restore_report_t r2;
            int d2 = 0;
            int r = restore_from(c, st.n, S, root_s, &F, "f1", &d2, &r2);
            RCHECK(r == NSR_HEAD_ROOT || r == NSR_GLOBAL_ROOT,
                   "forged utxo amount: %s (decode %s)", nsr_err_name(r),
                   nss_dec_err_name(d2));
            printf("T-NEG ok: forged utxo amount -> %s (%s)\n",
                   nsr_err_name(r), r2.detail);
            fx_close(&F);
            free(c);
        }
        const tscan_t *at = find_table(ts, nts, "v2_attendance");
        RCHECK(at && at->nrows > 0, "attendance rows to forge");
        if (at && at->nrows > 0) {
            uint8_t *c = malloc(st.n);
            memcpy(c, st.p, st.n);
            size_t o = col_off(c, at->first_row, 1);   /* signed_count */
            c[o + 5 + 7] ^= 0x01;
            fixture_t F;
            nodus_ss_restore_report_t r2;
            int d2 = 0;
            int r = restore_from(c, st.n, S, root_s, &F, "f2", &d2, &r2);
            RCHECK(r == NSR_ATTENDANCE, "forged pre-reset attendance: %s",
                   nsr_err_name(r));
            printf("T-NEG ok: forged pre-reset attendance -> %s\n",
                   nsr_err_name(r));
            fx_close(&F);
            free(c);
        }
        {
            uint8_t wrong[64];
            memcpy(wrong, root_s, 64);
            wrong[5] ^= 0x10;
            fixture_t F;
            nodus_ss_restore_report_t r2;
            int d2 = 0;
            int r = restore_from(st.p, st.n, S, wrong, &F, "f3", &d2, &r2);
            RCHECK(r == NSR_GLOBAL_ROOT, "wrong trusted AppHash: %s",
                   nsr_err_name(r));
            printf("T-NEG ok: wrong trusted AppHash -> %s\n", nsr_err_name(r));
            fx_close(&F);
        }
        {   /* S not a boundary / below 3E */
            fixture_t F;
            nodus_ss_restore_report_t r2;
            int d2 = 0;
            int r = restore_from(st.p, st.n, S + 1, root_s, &F, "f4", &d2, &r2);
            RCHECK(r == NSR_BAD_INPUT, "S not a boundary: %s", nsr_err_name(r));
            printf("T-NEG ok: S not a boundary -> %s\n", nsr_err_name(r));
            fx_close(&F);
        }
    }

    /* ── the continuation ────────────────────────────────────────────── */
    RCHECK(adopt_continuation(&R, &A, S) == 0, "continuation state adopted");
    {
        uint64_t d0 = 0;
        int cr = run(&A, &R, S, S2, PAY, &d0);
        RCHECK(cr == 0, "blocks S+1..24E: the restored chain %s from the "
               "original at block %llu", cr ? "diverged" : "agrees",
               (unsigned long long)d0);
        if (cr != 0) {
            uint64_t hb = 0, vb = 0, cs = 0;
            (void)q_u64(R.w, "SELECT COUNT(*) FROM cmt_blockstore WHERE key = "
                        "CAST('H:16559' AS BLOB)", &hb);
            (void)q_u64(R.w, "SELECT COUNT(*) FROM v2_blocks WHERE "
                        "global_height = 16559", &vb);
            (void)q_u64(R.w, "SELECT MAX(global_height) FROM v2_blocks", &cs);
            fprintf(stderr, "T-RT diag: R has H:16559 %llu, v2_blocks(16559) "
                    "%llu, v2_blocks max %llu, chain32 valid %d\n",
                    (unsigned long long)hb, (unsigned long long)vb,
                    (unsigned long long)cs, (int)R.w->v2_chain32_valid);
        }
        if (cr == 0) {
            /* T-Z1: restored vs replaying, both at the boundary 24 E */
            buf_t sa = { 0 }, sr = { 0 };
            sqlite3 *da = ro_open(&A), *dr = ro_open(&R);
            nss_enc_params_t P = { 0 };
            RCHECK(da && dr && stream_of(da, &P, &sa) == 0 &&
                   stream_of(dr, &P, &sr) == 0, "encode both at 24E");
            RCHECK(sa.n > 0 && sa.n == sr.n && memcmp(sa.p, sr.p, sa.n) == 0,
                   "restored and replaying producers: identical stream bytes "
                   "at 24E (%zu vs %zu)", sa.n, sr.n);
            if (sa.n && sa.n == sr.n && memcmp(sa.p, sr.p, sa.n) == 0)
                printf("T-Z1 ok: restored vs replaying stream identical at "
                       "24E (%zu bytes)\n", sa.n);
            if (da) sqlite3_close(da);
            if (dr) sqlite3_close(dr);
            free(sa.p); free(sr.p);
            uint64_t d1 = 0;
            cr = run(&A, &R, S2, LAST_H, PAY, &d1);
            RCHECK(cr == 0, "blocks 24E..28E (registration, publication, "
                   "settlement): the restored chain %s at block %llu",
                   cr ? "diverged" : "agrees", (unsigned long long)d1);
        }
        RCHECK(g_ev.spend_ok && g_ev.reports_ok && g_ev.publication &&
               g_ev.settlement,
               "events on the continuation: spend %d reports %d publication "
               "%d settlement %d", g_ev.spend_ok, g_ev.reports_ok,
               g_ev.publication, g_ev.settlement);
    }

    /* ── dnac_storage_rows, table 6, on the restored database (light storage
     *    plan docs/plans/approved/2026-12-23-light-storage-node.md, T4): the
     *    block hashes of the published segment 1 (heights 1 … 24 E) are the
     *    same answer as from the original; with one row gone, below S or above
     *    it, the restored node says NOT_FOUND instead of a short list ─────── */
    if (!rt_bad) {
        nodus_storage_rows_req_t q;
        uint8_t *fa = NULL, *fr = NULL;
        size_t la = 0, lr = 0;
        int ec = 0;
        char em[96];
        memset(&q, 0, sizeof(q));
        q.t = 6;
        q.k = 1;
        RCHECK(nodus_storage_rows_build(A.w, &q, true, 7, &fa, &la, &ec, em, sizeof(em)) == 0,
               "table 6 on the original (%d)", ec);
        RCHECK(nodus_storage_rows_build(R.w, &q, true, 7, &fr, &lr, &ec, em, sizeof(em)) == 0,
               "table 6 on the restored database (%d)", ec);
        RCHECK(fa && fr && la == lr && la > (size_t)DNA_V2_SEGMENT_BLOCKS * 64u &&
               memcmp(fa, fr, la) == 0, "table 6: the restored node's answer is the "
               "original's (%zu vs %zu bytes)", la, lr);
        free(fa);
        free(fr);
        const uint64_t gone[2] = { S + 1, S / 2 };
        for (int i = 0; i < 2; i++) {
            char sql[96];
            fr = NULL;
            ec = 0;
            snprintf(sql, sizeof(sql), "DELETE FROM v2_blocks WHERE global_height = %llu",
                     (unsigned long long)gone[i]);
            RCHECK(sqlite3_exec(R.w->db, "SAVEPOINT t6", NULL, NULL, NULL) == SQLITE_OK &&
                   sqlite3_exec(R.w->db, sql, NULL, NULL, NULL) == SQLITE_OK &&
                   sqlite3_changes(R.w->db) == 1, "one block row removed");
            RCHECK(nodus_storage_rows_build(R.w, &q, true, 7, &fr, &lr, &ec, em,
                                            sizeof(em)) == -1 && !fr &&
                   ec == NODUS_ERR_NOT_FOUND, "a missing block: NOT_FOUND (%d)", ec);
            RCHECK(sqlite3_exec(R.w->db, "ROLLBACK TO t6", NULL, NULL, NULL) == SQLITE_OK &&
                   sqlite3_exec(R.w->db, "RELEASE t6", NULL, NULL, NULL) == SQLITE_OK,
                   "the row is back");
        }
        if (!rt_bad) printf("T4 ok: table 6 on the restored database\n");
    }

    free(st.p);
    fx_close(&A);
    fx_close(&R);
    free(g_env_reg);
    for (int i = 0; i < N_VAL; i++) free(g_env_rep[i]);
    free(g_aroot);
    if (rt_bad || g_bad || g_failed) {
        fprintf(stderr, "T-RT FAIL: %d problem(s)\n", rt_bad + g_bad + g_failed);
        return 1;
    }
    printf("T-RT PASS\n");
    return 0;
}
#endif /* SS_RT_LIB */
