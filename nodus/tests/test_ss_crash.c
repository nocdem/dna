/**
 * @file nodus/tests/test_ss_crash.c
 * @brief State sync SS-5, plan row T-CR (docs/plans/approved/2026-12-10-
 *        statesync.md section 5.5 and section 6): the process is killed at
 *        named points of the restore and adoption path; every restart ends
 *        with the old (genesis-only) database or the complete restored one,
 *        never a mix, and never needs a manual deletion.
 *
 * ── COMPILE FLAG ───────────────────────────────────────────────────────
 *  REQUIRES -DQGP_FAULT_INJECT=ON (cmake option, Debug builds only; the
 *  target is registered only then, nodus/CMakeLists.txt). The named points
 *  are NSS_FAULT_POINT()s of nodus_witness_ss_fault.h compiled into the
 *  library only under that flag. Also NODUS_EVM_ENABLED, and
 *  DNAC_EPOCH_LENGTH from the build (E >= 8); production E = 720 takes
 *  minutes (the chain of test_ss_unit.c to S = 4 E is built once).
 *  The environment is not read.
 *
 * ── WHAT IT PROVES ─────────────────────────────────────────────────────
 *  The fixture of test_ss_unit.c (included as a library, SS_UNIT_CRASH_HOOK):
 *  a chain driven to S = 4 E, its snapshot stream, a VERIFIED restore
 *  database R (no unit row yet) and the genesis-only live database L. Each
 *  case copies R and L to its own files (VACUUM INTO), forks a child that
 *  arms ONE point and runs the real production function over the copies,
 *  and the parent asserts that the child ended with exit status
 *  NSS_FAULT_EXIT (77 - a point that was never reached cannot pass), then
 *  opens the files with fresh connections (a killed process leaves its
 *  journal; the open rolls it back):
 *   - restore.chunk_apply (hit 1 and 3), restore.rebuild (hit 1..4: after
 *     pools, evm, storage assignment, keyed tries), backfill.row (inside a
 *     batch; and, when S allows 513 rows, after the first batch committed):
 *     the restore file holds no unit row; the live file is the old
 *     genesis-only state (no origin record, no offline height, no seen
 *     commit, no v2_blocks row of S) with the same row totals as before and
 *     passes integrity_check; the scratch left behind is removed by
 *     nodus_witness_v2_scratch_clear, the call every next attempt makes
 *     first (nss_jrun_open_restore, nodus_witness_v2_join_derive);
 *     the backfill rows written before the kill are exactly the committed
 *     batches (backfill_low consistent);
 *   - unit.before_commit: the unit is rolled back (restore file: no unit
 *     row); unit.after_commit: the restore file holds the COMPLETE unit and
 *     the live file is still the old state (nothing is adopted until the
 *     rename);
 *   - adopt.before_rename: restore file complete, live file old;
 *     adopt.after_rename: the restore path is gone and the live path holds
 *     the COMPLETE restored state (origin record S, offline height S, seen
 *     commit of S, v2_blocks(S), at least the restored tables' rows),
 *     integrity_check ok;
 *   - between adoption and S+1, TWICE (DV-10): two separate processes each
 *     open the adopted live file, read offline height S and block-store
 *     height 0 with the store readers the node start uses, and are killed
 *     (test.restart); the file's contents are unchanged by either;
 *   - a stale restore file of an OLDER attempt with a DIFFERENT S (origin
 *     record S - E, offline height S - E, a stray -wal) is removed by the
 *     next attempt's first step (scratch_clear), and the new attempt then
 *     adopts with origin S, never the stale S.
 *
 * ── WHAT IT LEAVES BEHIND ──────────────────────────────────────────────
 *  /tmp/test_ss_crash_* and the fixtures' /tmp/test_ss_residual_* are
 *  removed on exit (rm -rf of the paths this test made).
 *
 * ── HOW IT CAN FALSELY PASS OR SKIP ────────────────────────────────────
 *  - A point not reached: the child would exit 0, not 77: asserted.
 *  - The kill lands on named points between steps of the production
 *    functions; a kill inside sqlite's own page writes is not simulated
 *    (that is sqlite's journal guarantee, relied on, not tested).
 *  - The restart is the STORE-LEVEL one (offline height, store height): the
 *    start's own DV-10 branch (nodus_witness_cmt_node.c: keep the key while
 *    the block store is empty) is NOT run here. test_cmt_node.c does run
 *    nodus_cmt_node_init (t_start_and_release and others) over a derived
 *    chain, but only over chains whose blocks were replayed, never over a
 *    restored database (state at S, empty block store, offline height S), and
 *    its fixture (gfx_* / bx_*) is static inside that file with its own main:
 *    reusing it needs a library guard in test_cmt_node.c, which is outside
 *    this package's whitelist, and then a restored database to run it on.
 *    The node-level restart between adoption and S + 1 (twice) is the
 *    stagef scenario test_ss_join.sh RUN D (crash points adopt.after_rename
 *    and start.offline_kept, armed by NODUS_FAULT_SS_POINT).
 *  - The copies come from VACUUM INTO: the files' journal mode is the
 *    default, not the WAL mode of a live node; a WAL node's recovery is
 *    sqlite's.
 *  - Disk full during the backfill is not simulated (MISSING COVERAGE).
 *  - The case with 513 backfill rows needs S >= 516 (E = 720); at E = 15 it
 *    is NOT run and says so.
 *
 * Copyright (c) 2026 nocdem - SPDX-License-Identifier: Apache-2.0
 */

#ifndef QGP_FAULT_INJECT
#error "test_ss_crash.c needs -DQGP_FAULT_INJECT=ON (the named crash points)"
#endif

#define SS_UNIT_CRASH_HOOK ss_crash_run
#include "test_ss_unit.c"

#include "witness/nodus_witness_ss_fault.h"
#include "witness/nodus_witness_v2_gen.h"

#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>

static int c_bad;
#define CCHECK(c, ...) do { if (!(c)) { c_bad++; \
    fprintf(stderr, "T-CR FAIL line %d: ", __LINE__); \
    fprintf(stderr, __VA_ARGS__); fprintf(stderr, "\n"); } } while (0)

static char g_base[200];

/* ══ helpers ══════════════════════════════════════════════════════════ */

/* a bare witness over an existing database file: the unit, the adoption and
 * the backfill store use nothing of it but `db` */
static nodus_witness_t *open_bare(const char *path)
{
    nodus_witness_t *w = calloc(1, sizeof(*w));       /* multi-MB: heap */

    if (!w) return NULL;
    w->cached_committee_epoch_start = UINT64_MAX;
    if (sqlite3_open_v2(path, &w->db, SQLITE_OPEN_READWRITE, NULL) !=
            SQLITE_OK) {
        if (w->db) sqlite3_close(w->db);
        free(w);
        return NULL;
    }
    sqlite3_busy_timeout(w->db, 5000);
    return w;
}

static void close_bare(nodus_witness_t *w)
{
    if (!w) return;
    if (w->db) sqlite3_close(w->db);
    free(w);
}

static int vacuum_into(sqlite3 *src, const char *dst)
{
    char sql[600];

    (void)unlink(dst);
    snprintf(sql, sizeof(sql), "VACUUM INTO '%s'", dst);
    return sqlite3_exec(src, sql, NULL, NULL, NULL) == SQLITE_OK ? 0 : -1;
}

static int integrity_ok(sqlite3 *db)
{
    sqlite3_stmt *st = NULL;
    int ok = 0;

    if (sqlite3_prepare_v2(db, "PRAGMA integrity_check", -1, &st, NULL) !=
            SQLITE_OK) return 0;
    if (sqlite3_step(st) == SQLITE_ROW) {
        const char *t = (const char *)sqlite3_column_text(st, 0);
        ok = t != NULL && strcmp(t, "ok") == 0;
    }
    sqlite3_finalize(st);
    return ok;
}

/* every table's row count, summed: a cheap "same content" signature */
static long long row_total(sqlite3 *db)
{
    sqlite3_stmt *st = NULL;
    long long total = 0;
    char names[200][80];
    int n = 0;

    if (sqlite3_prepare_v2(db, "SELECT name FROM sqlite_master WHERE "
            "type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name", -1,
            &st, NULL) != SQLITE_OK) return -1;
    while (sqlite3_step(st) == SQLITE_ROW && n < 200)
        snprintf(names[n++], sizeof(names[0]), "%s",
                 (const char *)sqlite3_column_text(st, 0));
    sqlite3_finalize(st);
    for (int i = 0; i < n; i++) {
        char sql[200];
        int c;

        snprintf(sql, sizeof(sql), "SELECT COUNT(*) FROM \"%s\"", names[i]);
        c = count_sql(db, sql);
        if (c < 0) return -1;
        total += c;
    }
    return total;
}

static int64_t store_offline(sqlite3 *db)
{
    nodus_cmt_store_t s;
    int64_t h = -2;

    if (nodus_cmt_store_init(&s, db, false) != CMT_OK) return -3;
    if (nodus_cmt_ss_get_offline_state_sync_height(&s, &h) != CMT_OK) h = -2;
    nodus_cmt_store_release(&s);
    return h;
}

static int64_t store_height(sqlite3 *db)
{
    nodus_cmt_store_t s;
    int64_t h;

    if (nodus_cmt_store_init(&s, db, false) != CMT_OK) return -3;
    h = nodus_cmt_bs_height(&s);
    nodus_cmt_store_release(&s);
    return h;
}

static int64_t store_backfill_low(sqlite3 *db)
{
    nodus_cmt_store_t s;
    int64_t low = -2;

    if (nodus_cmt_store_init(&s, db, false) != CMT_OK) return -3;
    if (nodus_cmt_ss_backfill_low(&s, &low) != CMT_OK) low = -2;
    nodus_cmt_store_release(&s);
    return low;
}

static int sc_rows(sqlite3 *db)
{
    return count_sql(db, "SELECT COUNT(*) FROM cmt_blockstore WHERE "
                         "hex(substr(key,1,3)) = '53433A'");
}

static int h_rows(sqlite3 *db)
{
    return count_sql(db, "SELECT COUNT(*) FROM cmt_blockstore WHERE "
                         "hex(substr(key,1,2)) = '483A'");
}

static int blocks_at(sqlite3 *db, uint64_t h)
{
    char sql[160];

    snprintf(sql, sizeof(sql), "SELECT COUNT(*) FROM v2_blocks WHERE "
             "global_height = %llu", (unsigned long long)h);
    return count_sql(db, sql);
}

/* the whole unit of S is in `db` */
static bool unit_complete(sqlite3 *db, uint64_t S)
{
    uint64_t os = 0;

    return count_key(db, "cmt_state", "genesisDoc") == 1 &&
           nodus_ss_origin_read(db, &os, NULL, NULL) == 0 && os == S &&
           count_key(db, "cmt_state", "offlineStateSyncHeightKey") == 1 &&
           store_offline(db) == (int64_t)S && sc_rows(db) == 1 &&
           blocks_at(db, S) == 1;
}

enum { LS_OLD = 0, LS_COMPLETE, LS_MIXED, LS_ERR };

/* the live path: the old genesis-only state (genesis document, none of the
 * unit), or the complete restored state, or neither */
static int live_state(const char *path, uint64_t S, long long old_total)
{
    sqlite3 *db = NULL;
    int ret = LS_ERR;

    if (sqlite3_open_v2(path, &db, SQLITE_OPEN_READWRITE, NULL) != SQLITE_OK)
        goto out;
    sqlite3_busy_timeout(db, 5000);
    if (!integrity_ok(db)) { ret = LS_MIXED; goto out; }
    if (count_key(db, "cmt_state", "genesisDoc") == 1 &&
        count_key(db, "cmt_state", NSS_ORIGIN_KEY) == 0 &&
        count_key(db, "cmt_state", "offlineStateSyncHeightKey") == 0 &&
        sc_rows(db) == 0 && blocks_at(db, S) == 0 && h_rows(db) == 0 &&
        row_total(db) == old_total) {
        ret = LS_OLD;
    } else if (unit_complete(db, S) && row_total(db) > old_total) {
        ret = LS_COMPLETE;
    } else {
        ret = LS_MIXED;
    }
out:
    if (db) sqlite3_close(db);
    return ret;
}

typedef struct {
    const ss_unit_crash_ctx_t *cx;
    char dir[260];
    char restore[300], live[300];
    unsigned rows;                       /* backfill: rows to emit          */
    nodus_cmt_block_meta_t *metas;       /* backfill: the rows' BlockMetas of
                                          * heights S, S-1, ... loaded by the
                                          * PARENT before the fork (the child
                                          * never uses the original's database
                                          * connection)                       */
} cc_t;

/* load the BlockMetas of heights S, S-1, .. S-rows+1 from the original's
 * store, in the parent; NULL on any failure */
static nodus_cmt_block_meta_t *load_metas(const ss_unit_crash_ctx_t *cx,
                                          unsigned rows)
{
    nodus_cmt_block_meta_t *a = calloc(rows ? rows : 1u, sizeof(*a));

    if (!a) return NULL;
    for (unsigned k = 0; k < rows; k++) {
        bool found = false;
        if (nodus_cmt_bs_load_block_meta((nodus_cmt_store_t *)cx->sa,
                (int64_t)cx->S - (int64_t)k, &a[k], &found) != CMT_OK ||
            !found) {
            free(a);
            return NULL;
        }
    }
    return a;
}

static int prep_case(const ss_unit_crash_ctx_t *cx, const char *name, cc_t *c)
{
    memset(c, 0, sizeof(*c));
    c->cx = cx;
    snprintf(c->dir, sizeof(c->dir), "%s/%s", g_base, name);
    if (mkdir(c->dir, 0700) != 0) return -1;
    snprintf(c->restore, sizeof(c->restore), "%s/restore.db", c->dir);
    snprintf(c->live, sizeof(c->live), "%s/live.db", c->dir);
    if (vacuum_into(cx->R->w->db, c->restore) != 0 ||
        vacuum_into(cx->L->w->db, c->live) != 0) return -1;
    return 0;
}

/* fork; the child arms `point` (NULL = none) and runs `fn`; returns the
 * child's exit status (NSS_FAULT_EXIT when the point was reached) */
static int run_child(int (*fn)(const cc_t *), const cc_t *c,
                     const char *point, unsigned nth)
{
    pid_t pid;
    int status = 0;

    fflush(NULL);
    pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        int r;
        nss_fault_arm(point, nth);
        r = fn(c);
        _exit(r == 0 ? 0 : 3);
    }
    if (waitpid(pid, &status, 0) != pid) return -2;
    return WIFEXITED(status) ? WEXITSTATUS(status) : 100 + WTERMSIG(status);
}

/* ══ the children (each opens its OWN connections) ═════════════════════ */

static int child_restore(const cc_t *c)
{
    const ss_unit_crash_ctx_t *cx = c->cx;
    fixture_t Rc;
    nodus_ss_restore_ctx_t ctx;
    nss_dec_host_t h;
    nodus_ss_restore_report_t rep;
    char path[320];
    FILE *f;
    int fin = 0, rc;

    if (fresh_schema(&Rc, "crch") != 0) return 1;
    snprintf(path, sizeof(path), "%s/fixture_dir", c->dir);
    f = fopen(path, "w");
    if (!f) return 1;
    fputs(Rc.dir, f);
    fclose(f);
    nodus_ss_restore_ctx_init(&ctx, Rc.w, cx->S, 0);
    h = nodus_ss_restore_dec_host(&ctx);
    rc = decode_all(&Rc, cx->stream, cx->stream_len, &LIM, &h, 0, &fin);
    if (rc != 0) return 2;
    return nodus_ss_restore_finish(&ctx, cx->root_s, &rep) == NSR_OK ? 0 : 3;
}

static int child_backfill(const cc_t *c)
{
    const ss_unit_crash_ctx_t *cx = c->cx;
    nodus_witness_t *R = open_bare(c->restore);
    nodus_ss_bf_store_t bs;
    int ret = 1;

    if (!R || !c->metas) return 1;
    if (nodus_ss_bf_store_open(&bs, R, cx->in->app_hash) != 0) return 1;
    for (unsigned k = 0; k < c->rows; k++) {
        const int64_t h = (int64_t)cx->S - (int64_t)k;
        const nodus_cmt_block_meta_t *m = &c->metas[k];
        cmt_header_t hd;
        cmt_commit_t cm;
        nodus_ss_bf_row_t row;

        /* the fixture's stored headers carry no LastBlockID / AppHash: a
         * real header has both at 64 bytes (test_ss_unit.c does the same) */
        hd = m->header;
        hd.last_block_id.hash_len = 64;
        memset(hd.last_block_id.hash, 0x22, 64);
        hd.app_hash_len = 64;
        memset(hd.app_hash, 0x33, 64);
        memset(&cm, 0, sizeof(cm));
        cm.height = h;
        cm.block_id = m->block_id;
        if (cmt_header_hash(&hd, cm.block_id.hash) != CMT_OK) goto out;
        cm.block_id.hash_len = 64;
        cm.signatures = (cmt_commit_sig_t *)cx->absent_sig;
        cm.signatures_cap = 1;
        cm.signatures_len = 1;
        memset(&row, 0, sizeof(row));
        row.height = h;
        row.header = &hd;
        row.commit = &cm;
        row.set = &cx->state->validators;
        memcpy(row.block_hash, cm.block_id.hash, 64);
        row.priorities_unbound = true;
        if (nodus_ss_bf_store_emit(&bs, &row) != CMT_OK) goto out;
    }
    ret = 0;
out:
    /* the armed point ends the process before this; reached only when the
     * point was not hit */
    (void)nodus_ss_bf_store_close(&bs, false);
    close_bare(R);
    return ret;
}

static int child_unit_adopt(const cc_t *c)
{
    nodus_witness_t *R = open_bare(c->restore);
    nodus_ss_unit_in_t in;

    if (!R) return 1;
    in = *c->cx->in;
    in.live_db_path = c->live;
    in.fail_at = NSS_UNIT_FAIL_NONE;
    if (nodus_ss_unit_write(R, &in) != 0) { close_bare(R); return 2; }
    close_bare(R);
    return nodus_ss_unit_adopt(c->restore, c->live) == 0 ? 0 : 3;
}

/* a restart of the adopted node, at the store level (see HOW IT CAN LIE) */
static int child_restart(const cc_t *c)
{
    sqlite3 *db = NULL;
    int64_t off, bh;

    if (sqlite3_open_v2(c->live, &db, SQLITE_OPEN_READWRITE, NULL) != SQLITE_OK)
        return 1;
    sqlite3_busy_timeout(db, 5000);
    off = store_offline(db);
    bh = store_height(db);
    sqlite3_close(db);
    if (off != (int64_t)c->cx->S || bh != 0) return 5;
    nss_fault_point("test.restart");     /* killed before block S+1 */
    return 0;
}

/* ══ the checks ═══════════════════════════════════════════════════════ */

static void read_fixture_dir(const cc_t *c, char *out, size_t cap)
{
    char path[320];
    FILE *f;

    out[0] = '\0';
    snprintf(path, sizeof(path), "%s/fixture_dir", c->dir);
    f = fopen(path, "r");
    if (!f) return;
    if (!fgets(out, (int)cap, f)) out[0] = '\0';
    fclose(f);
}

/* the restore-database crash points: the live path is the old state, the
 * killed attempt's scratch is removed by the call the next attempt makes */
static void check_restore_kill(const ss_unit_crash_ctx_t *cx, const char *what,
                               int rc, const cc_t *c, long long old_total)
{
    char fx[200];
    struct stat sb;

    CCHECK(rc == NSS_FAULT_EXIT, "%s: the child ended with %d, not the "
           "sentinel %d (the point was not reached)", what, rc,
           NSS_FAULT_EXIT);
    CCHECK(live_state(c->live, cx->S, old_total) == LS_OLD,
           "%s: the live database is not the old state", what);
    read_fixture_dir(c, fx, sizeof(fx));
    CCHECK(fx[0] != '\0' && stat(fx, &sb) == 0, "%s: the killed attempt's "
           "scratch directory exists", what);
    if (fx[0]) {
        nodus_witness_v2_scratch_clear(fx);
        CCHECK(stat(fx, &sb) != 0, "%s: the next attempt's first step "
               "removes the scratch directory", what);
    }
    if (rc == NSS_FAULT_EXIT)
        printf("T-CR ok: %-34s -> live old, scratch cleared\n", what);
}

static int ss_crash_run(const ss_unit_crash_ctx_t *cx)
{
    const uint64_t S = cx->S;
    long long old_total;
    cc_t c;
    char what[96];
    int rc;

    snprintf(g_base, sizeof(g_base), "/tmp/test_ss_crash_XXXXXX");
    if (!mkdtemp(g_base)) return 1;
    printf("T-CR: E = %llu, S = %llu, base %s\n", (unsigned long long)E_LEN,
           (unsigned long long)S, g_base);
    old_total = row_total(cx->L->w->db);
    CCHECK(old_total > 0, "the live database has rows");
    CCHECK(unit_absent(cx->R->w->db, S), "R holds no unit row at the start");

    /* ── chunk apply ─────────────────────────────────────────────────── */
    {
        static const unsigned hits[] = { 1, 3 };
        for (size_t i = 0; i < sizeof(hits) / sizeof(hits[0]); i++) {
            snprintf(what, sizeof(what), "chunk apply, hit %u", hits[i]);
            char nm[32];
            snprintf(nm, sizeof(nm), "chunk%u", hits[i]);
            if (prep_case(cx, nm, &c) != 0) { CCHECK(0, "%s: prep", what); continue; }
            rc = run_child(child_restore, &c, "restore.chunk_apply", hits[i]);
            check_restore_kill(cx, what, rc, &c, old_total);
        }
    }

    /* ── rebuild steps ───────────────────────────────────────────────── */
    for (unsigned hit = 1; hit <= 4; hit++) {
        char nm[32];
        snprintf(what, sizeof(what), "rebuild, step %u", hit);
        snprintf(nm, sizeof(nm), "rebuild%u", hit);
        if (prep_case(cx, nm, &c) != 0) { CCHECK(0, "%s: prep", what); continue; }
        rc = run_child(child_restore, &c, "restore.rebuild", hit);
        check_restore_kill(cx, what, rc, &c, old_total);
    }

    /* ── backfill ────────────────────────────────────────────────────── */
    {
        sqlite3 *db = NULL;

        if (prep_case(cx, "backfill1", &c) != 0) { CCHECK(0, "prep"); }
        else {
            c.rows = 4;
            c.metas = load_metas(cx, c.rows);
            CCHECK(c.metas != NULL, "the BlockMetas load from the original");
            rc = run_child(child_backfill, &c, "backfill.row", 2);
            CCHECK(rc == NSS_FAULT_EXIT, "backfill inside a batch: child "
                   "ended with %d", rc);
            CCHECK(live_state(c.live, S, old_total) == LS_OLD, "backfill: "
                   "the live database is the old state");
            CCHECK(sqlite3_open_v2(c.restore, &db, SQLITE_OPEN_READWRITE,
                                   NULL) == SQLITE_OK, "open the restore file");
            if (db) {
                CCHECK(integrity_ok(db), "integrity after the kill");
                CCHECK(unit_absent(db, S), "no unit row");
                CCHECK(h_rows(db) == 0 && store_backfill_low(db) == 0,
                       "a kill inside the first batch leaves no backfill "
                       "row (rolled back whole): H rows %d, low %lld",
                       h_rows(db), (long long)store_backfill_low(db));
                sqlite3_close(db);
            }
            if (rc == NSS_FAULT_EXIT)
                printf("T-CR ok: %-34s -> batch rolled back, live old\n",
                       "backfill, inside a batch");
            free(c.metas);           /* loaded by the parent for the child */
            c.metas = NULL;
        }
        if ((long long)S >= (long long)NSS_BF_BATCH + 4) {
            if (prep_case(cx, "backfill2", &c) != 0) { CCHECK(0, "prep"); }
            else {
                c.rows = NSS_BF_BATCH + 4;
                c.metas = load_metas(cx, c.rows);
                CCHECK(c.metas != NULL, "the BlockMetas load from the original");
                rc = run_child(child_backfill, &c, "backfill.row",
                               NSS_BF_BATCH + 2);
                CCHECK(rc == NSS_FAULT_EXIT, "backfill after a batch: child "
                       "ended with %d", rc);
                CCHECK(live_state(c.live, S, old_total) == LS_OLD, "backfill: "
                       "the live database is the old state");
                db = NULL;
                CCHECK(sqlite3_open_v2(c.restore, &db, SQLITE_OPEN_READWRITE,
                                       NULL) == SQLITE_OK, "open");
                if (db) {
                    CCHECK(integrity_ok(db), "integrity after the kill");
                    CCHECK(h_rows(db) == (int)NSS_BF_BATCH &&
                           store_backfill_low(db) ==
                               (int64_t)S - (int64_t)NSS_BF_BATCH + 1,
                           "exactly the committed batch survives: %d H "
                           "rows, backfill_low %lld", h_rows(db),
                           (long long)store_backfill_low(db));
                    sqlite3_close(db);
                }
                if (rc == NSS_FAULT_EXIT)
                    printf("T-CR ok: %-34s -> committed batch kept\n",
                           "backfill, after a batch");
                free(c.metas);
                c.metas = NULL;
            }
        } else {
            printf("T-CR NOTE: the backfill case after a committed batch "
                   "needs S >= %u (S = %llu): NOT RUN at this epoch length "
                   "- MISSING COVERAGE\n", NSS_BF_BATCH + 4,
                   (unsigned long long)S);
        }
    }

    /* ── the unit and the adoption ───────────────────────────────────── */
    {
        static const struct { const char *point; const char *nm; } pts[] = {
            { "unit.before_commit",  "unit_before_commit" },
            { "unit.after_commit",   "unit_after_commit"  },
            { "adopt.before_rename", "adopt_before"       },
            { "adopt.after_rename",  "adopt_after"        },
        };
        cc_t adopted;
        bool have_adopted = false;

        for (size_t i = 0; i < sizeof(pts) / sizeof(pts[0]); i++) {
            sqlite3 *db = NULL;
            int ls;

            if (prep_case(cx, pts[i].nm, &c) != 0) {
                CCHECK(0, "%s: prep", pts[i].point);
                continue;
            }
            rc = run_child(child_unit_adopt, &c, pts[i].point, 1);
            CCHECK(rc == NSS_FAULT_EXIT, "%s: the child ended with %d, not "
                   "the sentinel (the point was not reached)", pts[i].point,
                   rc);
            ls = live_state(c.live, S, old_total);
            if (i == 3) {                     /* adopt.after_rename */
                CCHECK(ls == LS_COMPLETE, "%s: the live path is not the "
                       "complete restored state (state %d)", pts[i].point, ls);
                CCHECK(access(c.restore, F_OK) != 0, "%s: the restore path "
                       "is gone", pts[i].point);
                if (ls == LS_COMPLETE) {
                    adopted = c;
                    have_adopted = true;
                }
            } else {
                CCHECK(ls == LS_OLD, "%s: the live path is not the old "
                       "state (state %d)", pts[i].point, ls);
                CCHECK(sqlite3_open_v2(c.restore, &db, SQLITE_OPEN_READWRITE,
                                       NULL) == SQLITE_OK, "%s: open the "
                       "restore file", pts[i].point);
                if (db) {
                    if (i == 0)
                        CCHECK(unit_absent(db, S), "%s: the unit was rolled "
                               "back", pts[i].point);
                    else
                        CCHECK(unit_complete(db, S) && integrity_ok(db),
                               "%s: the restore file holds the complete "
                               "unit", pts[i].point);
                    sqlite3_close(db);
                }
            }
            if (rc == NSS_FAULT_EXIT)
                printf("T-CR ok: %-34s -> %s\n", pts[i].point,
                       i == 3 ? "live = complete restored state"
                              : "live = old state");
        }

        /* ── between adoption and S+1, twice ────────────────────────── */
        if (have_adopted) {
            long long before = -1, after = -1;
            sqlite3 *db = NULL;

            if (sqlite3_open_v2(adopted.live, &db, SQLITE_OPEN_READWRITE,
                                NULL) == SQLITE_OK) {
                before = row_total(db);
                sqlite3_close(db);
            }
            for (int k = 1; k <= 2; k++) {
                rc = run_child(child_restart, &adopted, "test.restart", 1);
                CCHECK(rc == NSS_FAULT_EXIT, "restart %d: the child ended "
                       "with %d (5 = offline height or store height wrong)",
                       k, rc);
                CCHECK(live_state(adopted.live, S, old_total) == LS_COMPLETE,
                       "restart %d: the live path is not the complete "
                       "restored state", k);
            }
            if (sqlite3_open_v2(adopted.live, &db, SQLITE_OPEN_READWRITE,
                                NULL) == SQLITE_OK) {
                after = row_total(db);
                sqlite3_close(db);
            }
            CCHECK(before > 0 && before == after, "two kills before S+1 "
                   "change nothing in the file (%lld rows before, %lld "
                   "after)", before, after);
            printf("T-CR ok: %-34s -> offline height S kept, file "
                   "unchanged\n", "two kills between adopt and S+1");
        }
    }

    /* ── a stale restore file of an older attempt, a different S ─────── */
    {
        char sdir[300], dir[330], file[360], wal[380], live[340];
        sqlite3 *db = NULL;
        uint8_t z[64];
        nodus_witness_t *R2;
        nodus_ss_unit_in_t in;
        FILE *f;
        struct stat sb;

        memset(z, 0x44, sizeof(z));
        snprintf(sdir, sizeof(sdir), "%s/stale", g_base);
        (void)mkdir(sdir, 0700);
        snprintf(dir, sizeof(dir), "%s/.v2join.restore", sdir);
        snprintf(file, sizeof(file), "%s/witness_ab.db", dir);
        snprintf(wal, sizeof(wal), "%s-wal", file);
        snprintf(live, sizeof(live), "%s/live.db", sdir);

        /* the older attempt's file: a restore database holding a unit of
         * S - E (origin record and offline height) and a stray sidecar */
        (void)mkdir(dir, 0700);
        CCHECK(vacuum_into(cx->R->w->db, file) == 0, "the stale file");
        if (sqlite3_open_v2(file, &db, SQLITE_OPEN_READWRITE, NULL) ==
                SQLITE_OK) {
            nodus_cmt_store_t ss;
            CCHECK(nodus_ss_origin_write(db, S - E_LEN, z, z) == 0, "stale "
                   "origin");
            CCHECK(nodus_cmt_store_init(&ss, db, false) == CMT_OK &&
                   nodus_cmt_ss_set_offline_state_sync_height(&ss,
                       (int64_t)(S - E_LEN)) == CMT_OK, "stale offline height");
            nodus_cmt_store_release(&ss);
            sqlite3_close(db);
        }
        f = fopen(wal, "w");
        if (f) { fputs("stray", f); fclose(f); }
        /* the next attempt's first step (nss_jrun_open_restore) */
        nodus_witness_v2_scratch_clear(dir);
        CCHECK(stat(dir, &sb) != 0, "the stale restore directory is removed "
               "with its file and sidecar");

        /* the new attempt, S, into the SAME path */
        (void)mkdir(dir, 0700);
        CCHECK(vacuum_into(cx->R->w->db, file) == 0, "the new restore file");
        CCHECK(vacuum_into(cx->L->w->db, live) == 0, "the live copy");
        R2 = open_bare(file);
        CCHECK(R2 != NULL, "open the new restore file");
        if (R2) {
            in = *cx->in;
            in.live_db_path = live;
            in.fail_at = NSS_UNIT_FAIL_NONE;
            CCHECK(nodus_ss_unit_write(R2, &in) == 0, "the new unit");
            close_bare(R2);
            CCHECK(nodus_ss_unit_adopt(file, live) == 0, "adopt");
            CCHECK(live_state(live, S, old_total) == LS_COMPLETE,
                   "the new attempt adopts the complete state of S (origin "
                   "S and offline height S, none of the stale S - E)");
        }
        printf("T-CR ok: %-34s -> removed, new attempt adopts S\n",
               "stale restore file, other S");
    }

    printf("T-CR NOTE: the node start's own DV-10 branch "
           "(nodus_witness_cmt_node.c) is not run here (stagef test_ss_join.sh "
           "RUN D runs it); MISSING COVERAGE - disk full during the backfill "
           "is not simulated\n");
    {
        char cmd[260];
        snprintf(cmd, sizeof(cmd), "rm -rf '%s'", g_base);
        if (system(cmd) != 0) { /* best effort */ }
    }
    if (c_bad) {
        fprintf(stderr, "T-CR FAIL: %d problem(s)\n", c_bad);
        return 1;
    }
    printf("T-CR PASS\n");
    return 0;
}
