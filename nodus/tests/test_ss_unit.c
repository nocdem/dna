/**
 * @file nodus/tests/test_ss_unit.c
 * @brief State sync SS-4: the durable unit, the backfill store rows and
 *        their prune, the adoption rename and the snapshot-origin preflight
 *        (plan docs/plans/approved/2026-12-10-statesync.md §5.3.4, §5.4
 *        items 4-6, DV-5, DV-10, DV-13; plan row T-CR, crash half) and the
 *        offline-height rule of the hand-off.
 *
 * ── WHAT IT PROVES ─────────────────────────────────────────────────────
 *  A chain (the T-RES fixture) is driven to the boundary S = 4 E and
 *  restored into a schema-only database R (as test_ss_roundtrip.c). With
 *  the consensus state, the seen commit and the header of S taken from the
 *  original's CometBFT store (the stand-in for the light provider):
 *   - FAULT CASES: the durable unit aborted at each of its six named points
 *     (after the genesis copy, the bootstrap, the seen commit, the offline
 *     height, the origin record, before COMMIT) leaves R EXACTLY as the
 *     restore returned it - none of the genesis document row, the origin
 *     record, the offline height, the seen commit or the v2_blocks tip
 *     exists afterwards, and the handle is out of any transaction;
 *   - the clean unit writes all of them: the genesis document (equal to the
 *     original's), the bundle, the state at S (loadable, last block height
 *     S), the seen commit of S, the offline height S, the origin record (S,
 *     snapshot hash, trusted AppHash) and a v2_blocks tip row whose
 *     global_root is the trusted AppHash and whose block_id is the header
 *     hash;
 *   - BACKFILL: the verified rows of S-2 .. S written below the (empty)
 *     block-store base load back unchanged (header, commit, a FULL
 *     validator-set row), `backfill_low` is S-2, a prune with unexpired
 *     evidence changes nothing, a prune with every height expired deletes
 *     the rows and moves `backfill_low` past them;
 *   - FIRST BLOCK: the v2_blocks row of the chain's initial height, whose
 *     header carries the reference's empty LastBlockID, is written with a
 *     prev_block_id of 64 zero bytes (as the normal commit path); the same
 *     empty LastBlockID at any other height, and a LastBlockID of a length
 *     other than 0 or 64, are refused;
 *   - ADOPTION: the restore database is renamed over the live path; the
 *     live database opened afterwards holds the origin record; a stale
 *     restore file is discarded;
 *   - HAND-OFF (store half): the offline height is read back as S by the
 *     store reader the node start uses, and survives the backfill prune;
 *     the reactor's own use of it is test_cmt_ss_handoff.c.
 *
 * ── FLAGS vs ENVIRONMENT ───────────────────────────────────────────────
 *  Compile flags: NODUS_EVM_ENABLED; DNAC_EPOCH_LENGTH from the build. No
 *  environment, no fault-injection build flag (the fault points are an
 *  input field of the unit).
 *
 * ── WHAT IT LEAVES BEHIND ──────────────────────────────────────────────
 *  /tmp/test_ss_residual_* directories, removed on exit.
 *
 * ── HOW IT CAN FALSELY PASS OR SKIP ────────────────────────────────────
 *  - The state, commit and header come from the original's store, not from
 *    a light client; the unit's own checks are what is tested.
 *  - A rename that fails midway is not simulated: rename(2) is atomic by
 *    POSIX; the test proves the paths and the sidecar handling only.
 *  - Preflight is run for its check 5 only; other issues of a half-built
 *    database are not asserted either way.
 *
 * Copyright (c) 2026 nocdem - SPDX-License-Identifier: Apache-2.0
 */

#define SS_RT_LIB 1
#include "test_ss_roundtrip.c"

#include "witness/nodus_witness_ss_unit.h"
#include "witness/nodus_witness_ss_join.h"
#include "witness/nodus_witness_v2_preflight.h"
#include "dnac/cmt_bsync_reactor.h"

static int u_bad;
#define UCHECK(c, ...) do { if (!(c)) { u_bad++; \
    fprintf(stderr, "T-UNIT FAIL line %d: ", __LINE__); \
    fprintf(stderr, __VA_ARGS__); fprintf(stderr, "\n"); } } while (0)

static int count_key(sqlite3 *db, const char *table, const char *key) {
    char sql[160];
    snprintf(sql, sizeof(sql), "SELECT COUNT(*) FROM %s WHERE key = ?1", table);
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return -1;
    sqlite3_bind_blob(st, 1, key, (int)strlen(key), SQLITE_STATIC);
    int n = sqlite3_step(st) == SQLITE_ROW ? sqlite3_column_int(st, 0) : -1;
    sqlite3_finalize(st);
    return n;
}

static int count_sql(sqlite3 *db, const char *sql) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return -1;
    int n = sqlite3_step(st) == SQLITE_ROW ? sqlite3_column_int(st, 0) : -1;
    sqlite3_finalize(st);
    return n;
}

#ifdef SS_UNIT_CRASH_HOOK
/* test_ss_crash.c (T-CR, -DQGP_FAULT_INJECT=ON) includes this file as a
 * library and defines SS_UNIT_CRASH_HOOK as its entry function: main stops
 * after the fault cases (R holds the verified restore and no unit row yet,
 * L is the genesis-only live database) and hands the fixtures over. The
 * hook closes everything and returns the exit status. */
typedef struct {
    fixture_t *A, *R, *L;                /* original, restored, live        */
    const nodus_ss_unit_in_t *in;        /* the unit's input (state, commit) */
    const nodus_cmt_store_t *sa;         /* the original's store (read)      */
    const cmt_state_t *state;            /* the state at S                   */
    const char *restore_path, *live_path;
    uint64_t S;
    const uint8_t *stream;               /* the snapshot stream of S         */
    size_t stream_len;
    const uint8_t *root_s;               /* trusted AppHash (64 bytes)       */
    const cmt_commit_sig_t *absent_sig;  /* the stand-in commit signature    */
} ss_unit_crash_ctx_t;
static int SS_UNIT_CRASH_HOOK(const ss_unit_crash_ctx_t *cx);
#endif

/* nothing of the unit exists in R */
static int unit_absent(sqlite3 *db, uint64_t S) {
    char sql[200];
    snprintf(sql, sizeof(sql), "SELECT COUNT(*) FROM v2_blocks WHERE "
             "global_height = %llu", (unsigned long long)S);
    return count_key(db, "cmt_state", "genesisDoc") == 0 &&
           count_key(db, "cmt_state", NSS_ORIGIN_KEY) == 0 &&
           count_key(db, "cmt_state", "offlineStateSyncHeightKey") == 0 &&
           count_key(db, "cmt_blockstore", "SC:") >= 0 &&
           count_sql(db, "SELECT COUNT(*) FROM cmt_blockstore WHERE "
                         "hex(substr(key,1,3)) = '53433A'") == 0 &&
           count_sql(db, sql) == 0 && sqlite3_get_autocommit(db);
}

int main(void) {
    fixture_t A, R, L;
    uint64_t divh = 0, iv = 0;
    if (E_LEN < 8 || keys_make() != 0) { fprintf(stderr, "setup\n"); return 1; }
    g_aroot = calloc(LAST_H + 2, 64);
    if (!g_aroot) return 1;
    const uint64_t S = 4 * E_LEN;
    printf("T-UNIT: E = %llu, S = %llu\n", (unsigned long long)E_LEN,
           (unsigned long long)S);
    if (fx_open(&A, "ua") != 0) { fprintf(stderr, "open\n"); return 1; }
    if (nodus_witness_v2_payout_interval(A.w, &iv) != 0 || iv == 0) return 1;
    if (run(&A, NULL, H_MUT, S, iv * E_LEN, &divh) != 0) {
        fprintf(stderr, "T-UNIT FAIL: the original did not reach S\n");
        return 1;
    }
    uint8_t root_s[64];
    if (nodus_witness_v2_committed_global_root(A.w, root_s) != 0) return 1;

    /* the restore (decoder + verifier), as in test_ss_roundtrip.c */
    buf_t st = { 0 };
    {
        sqlite3 *d = ro_open(&A);
        nss_enc_params_t P = { 0 };
        UCHECK(d && stream_of(d, &P, &st) == 0, "encode");
        if (d) sqlite3_close(d);
    }
    nodus_ss_restore_report_t rep;
    int drc = 0;
    int rc = restore_from(st.p, st.n, S, root_s, &R, "ur", &drc, &rep);
    UCHECK(rc == NSR_OK, "restore: %s (%s)", nsr_err_name(rc), rep.detail);
    if (rc != NSR_OK) return 1;
    const char *r_path = sqlite3_db_filename(R.w->db, "main");
    char restore_path[512];
    snprintf(restore_path, sizeof(restore_path), "%s", r_path);

    /* the stand-in for the light provider: state, commit, header of S from
     * the original's CometBFT store */
    cmt_state_storage_t *sst = calloc(1, sizeof(*sst));
    cmt_state_t state;
    nodus_cmt_store_t sa;
    nodus_cmt_block_meta_t *meta = calloc(1, sizeof(*meta));
    cmt_commit_sig_t *sigs = calloc(CMT_VALSET_MAX, sizeof(*sigs));
    cmt_commit_t seen;
    bool found = false;
    UCHECK(sst && meta && sigs, "allocations");
    UCHECK(cmt_state_init(&state, sst) == CMT_OK, "state init");
    UCHECK(nodus_cmt_store_init(&sa, A.w->db, false) == CMT_OK, "store A");
    int lrc = nodus_cmt_ss_load(&sa, &state);
    UCHECK(lrc == CMT_OK, "state of the original: rc %d", lrc);
    if (lrc == CMT_OK && cmt_state_is_empty(&state)) {
        /* The fixture's host persists no state row. The unit's own
         * transactional behaviour is what this test checks, so the state at
         * S is the genesis state of the stored document advanced to S (a
         * labelled stand-in for the light provider's State(S)). */
        nodus_v2_gen_config_t *gcfg = calloc(1, sizeof(*gcfg));
        nodus_v2_gen_alloc_t *gal = NULL;
        cmt_genesis_doc_t *doc = calloc(1, sizeof(*doc));
        cmt_genesis_validator_t *gv =
            calloc(NODUS_V2_GEN_MAX_VALIDATORS, sizeof(*gv));
        cmt_valset_scratch_t *vsc = calloc(1, sizeof(*vsc));
        UCHECK(gcfg && doc && gv && vsc, "allocations");
        UCHECK(nodus_witness_v2_gen_stored_doc(A.w, gcfg, &gal) == 0 &&
               nodus_witness_v2_gen_to_cmt_doc(gcfg, doc, gv,
                   NODUS_V2_GEN_MAX_VALIDATORS) == 0,
               "the stored genesis document");
        UCHECK(nodus_cmt_ss_load_from_db_or_genesis_doc(&sa, doc, NULL, NULL,
                                                        vsc, &state) == CMT_OK,
               "the genesis state");
        /* a stored set always has its proposer (the genesis state's is
         * chosen lazily): choose it the way a block's finalisation does */
        UCHECK(cmt_validator_set_increment_proposer_priority(
                   &state.validators, 1) == CMT_OK &&
               cmt_validator_set_increment_proposer_priority(
                   &state.next_validators, 1) == CMT_OK, "proposers");
        free(gal); free(gcfg); free(doc); free(gv); free(vsc);
        /* a state after block S has last_validators (the set that signed
         * S); the genesis state has none */
        {
            cmt_validator_t *dst = state.last_validators.validators;
            size_t cap = state.last_validators.validators_cap;
            state.last_validators = state.validators;
            state.last_validators.validators = dst;
            state.last_validators.validators_cap = cap;
            if (dst && cap >= state.validators.validators_len)
                memcpy(dst, state.validators.validators,
                       state.validators.validators_len * sizeof(*dst));
        }
    }
    UCHECK(nodus_cmt_bs_load_block_meta(&sa, (int64_t)S, meta, &found) ==
           CMT_OK && found, "header S in the original's store");
    /* the fixture's host stores a stand-in seen commit that does not
     * convert; the unit is given a commit of S with the header's block id
     * and no signatures (what is tested is where the unit puts it) */
    memset(&seen, 0, sizeof(seen));
    seen.height = (int64_t)S;
    seen.round = 0;
    seen.block_id = meta->block_id;
    static cmt_commit_sig_t absent_sig;
    absent_sig.block_id_flag = CMT_PB_BLOCK_ID_FLAG_ABSENT;
    absent_sig.timestamp = CMT_TIME_ZERO;
    seen.signatures = &absent_sig;
    seen.signatures_cap = 1;
    seen.signatures_len = 1;
    printf("T-UNIT: state at height %lld\n", (long long)state.last_block_height);
    if (state.last_block_height != (int64_t)S) {
        /* make the state the one the light provider would hand over */
        state.last_block_height = (int64_t)S;
        state.last_block_id = meta->block_id;
        state.last_block_time = meta->header.time;
    }

    /* the live (genesis-only) database the pinned join verified */
    UCHECK(fresh_schema(&L, "ul") == 0, "live database");
    UCHECK(sqlite3_exec(L.w->db,
        "CREATE TABLE IF NOT EXISTS v2_genesis_bundle (id INTEGER PRIMARY KEY "
        "CHECK(id = 1), bundle BLOB NOT NULL);"
        "INSERT OR REPLACE INTO v2_genesis_bundle VALUES (1, x'0102030405');",
        NULL, NULL, NULL) == SQLITE_OK, "bundle row");
    {
        const char *ap = sqlite3_db_filename(A.w->db, "main");
        char sql[700];
        snprintf(sql, sizeof(sql), "ATTACH DATABASE '%s' AS a;"
                 "INSERT OR REPLACE INTO main.cmt_state SELECT * FROM a.cmt_state "
                 "WHERE key = CAST('genesisDoc' AS BLOB); DETACH DATABASE a;",
                 ap);
        UCHECK(sqlite3_exec(L.w->db, sql, NULL, NULL, NULL) == SQLITE_OK,
               "genesis document into the live database");
    }
    char live_path[512];
    snprintf(live_path, sizeof(live_path), "%s",
             sqlite3_db_filename(L.w->db, "main"));

    uint8_t shash[64];
    memset(shash, 0x5A, sizeof(shash));
    nodus_ss_unit_in_t in;
    memset(&in, 0, sizeof(in));
    in.S = S;
    memcpy(in.snapshot_hash, shash, 64);
    memcpy(in.app_hash, root_s, 64);
    in.state = &state;
    in.seen_commit = &seen;
    /* the fixture's stored header S carries no LastBlockID (its host does
     * not link blocks); the unit needs a 64-byte one for prev_block_id */
    static cmt_header_t hdr_s;
    hdr_s = meta->header;
    hdr_s.last_block_id.hash_len = 64;
    memset(hdr_s.last_block_id.hash, 0x11, 64);
    in.header_s = &hdr_s;
    in.block_id_s = &meta->block_id;
    in.live_db_path = live_path;

    /* ── fault cases ─────────────────────────────────────────────────── */
    UCHECK(unit_absent(R.w->db, S), "R starts without any unit row");
    static const char *const names[] = {
        "after the genesis copy", "after the bootstrap", "after the seen "
        "commit", "after the offline height", "after the origin record",
        "before COMMIT"
    };
    for (int f = NSS_UNIT_FAIL_AFTER_GENESIS; f <= NSS_UNIT_FAIL_BEFORE_COMMIT;
         f++) {
        in.fail_at = (nss_unit_fail_t)f;
        int r = nodus_ss_unit_write(R.w, &in);
        UCHECK(r == -1, "fault %s: write returned %d", names[f - 1], r);
        UCHECK(unit_absent(R.w->db, S), "fault %s: R holds a unit row or is "
               "inside a transaction", names[f - 1]);
        if (r == -1 && unit_absent(R.w->db, S))
            printf("T-CR ok: the unit aborted %-26s -> nothing written\n",
                   names[f - 1]);
    }

#ifdef SS_UNIT_CRASH_HOOK
    {
        ss_unit_crash_ctx_t cx;
        int hrc;

        cx.A = &A; cx.R = &R; cx.L = &L;
        in.fail_at = NSS_UNIT_FAIL_NONE;
        cx.in = &in; cx.sa = &sa; cx.state = &state;
        cx.restore_path = restore_path; cx.live_path = live_path;
        cx.S = S;
        cx.stream = st.p; cx.stream_len = st.n;
        cx.root_s = root_s;
        cx.absent_sig = &absent_sig;
        hrc = SS_UNIT_CRASH_HOOK(&cx);
        free(st.p);
        free(sst); free(meta); free(sigs);
        nodus_cmt_store_release(&sa);
        fx_close(&A);
        fx_close(&R);
        fx_close(&L);
        free(g_env_reg);
        for (int i = 0; i < N_VAL; i++) free(g_env_rep[i]);
        free(g_aroot);
        return (hrc != 0 || u_bad || rt_bad || g_bad || g_failed) ? 1 : 0;
    }
#endif

    /* ── the clean unit ──────────────────────────────────────────────── */
    in.fail_at = NSS_UNIT_FAIL_NONE;
    int wr = nodus_ss_unit_write(R.w, &in);
    UCHECK(wr == 0, "the clean unit returned %d", wr);
    if (wr == 0) {
        nodus_cmt_store_t sr;
        UCHECK(nodus_cmt_store_init(&sr, R.w->db, false) == CMT_OK, "store R");
        UCHECK(count_key(R.w->db, "cmt_state", "genesisDoc") == 1,
               "genesis document row");
        UCHECK(count_sql(R.w->db, "SELECT COUNT(*) FROM v2_genesis_bundle") == 1,
               "bundle row");
        int64_t off = -1;
        UCHECK(nodus_cmt_ss_get_offline_state_sync_height(&sr, &off) == CMT_OK
               && off == (int64_t)S, "offline height %lld", (long long)off);
        uint64_t os = 0;
        uint8_t oh[64], oa[64];
        UCHECK(nodus_ss_origin_read(R.w->db, &os, oh, oa) == 0 && os == S &&
               memcmp(oh, shash, 64) == 0 && memcmp(oa, root_s, 64) == 0,
               "origin record");
        cmt_state_storage_t *st2 = calloc(1, sizeof(*st2));
        cmt_state_t s2;
        int ir = st2 ? cmt_state_init(&s2, st2) : -9;
        int lr2 = ir == CMT_OK ? nodus_cmt_ss_load(&sr, &s2) : -9;
        UCHECK(lr2 == CMT_OK && s2.last_block_height == (int64_t)S,
               "state at S loads back from R (init %d, load %d, height %lld)",
               ir, lr2, (long long)s2.last_block_height);
        found = false;
        cmt_commit_sig_t *sg2 = calloc(CMT_VALSET_MAX, sizeof(*sg2));
        cmt_commit_t sc2;
        UCHECK(sg2 && nodus_cmt_bs_load_seen_commit(&sr, (int64_t)S, sg2,
               CMT_VALSET_MAX, &sc2, &found) == CMT_OK && found,
               "seen commit of S loads back from R");
        uint8_t row[64], bid[64];
        sqlite3_stmt *q = NULL;
        int have = 0;
        if (sqlite3_prepare_v2(R.w->db, "SELECT global_root, block_id FROM "
                "v2_blocks WHERE global_height = ?1", -1, &q, NULL) == SQLITE_OK) {
            sqlite3_bind_int64(q, 1, (sqlite3_int64)S);
            if (sqlite3_step(q) == SQLITE_ROW) {
                memcpy(row, sqlite3_column_blob(q, 0), 64);
                memcpy(bid, sqlite3_column_blob(q, 1), 64);
                have = 1;
            }
        }
        if (q) sqlite3_finalize(q);
        uint8_t hh[CMT_TMHASH_SIZE];
        UCHECK(have && cmt_header_hash(&hdr_s, hh) == CMT_OK &&
               memcmp(row, root_s, 64) == 0 && memcmp(bid, hh, 64) == 0,
               "v2_blocks tip: global_root = trusted AppHash, block_id = "
               "header hash");

        /* the snapshot-origin branch of preflight check 5 */
        {
            nodus_v2_preflight_report_t pf;
            memset(&pf, 0, sizeof(pf));
            int prc = nodus_witness_v2_preflight(R.w, &pf);
            int mismatch = 0;
            for (size_t i = 0; prc == 0 && i < pf.n_issues; i++)
                if (pf.issues[i] == NODUS_V2_PF_GENESIS_APP_HASH_MISMATCH)
                    mismatch = 1;
            UCHECK(prc == 0 && !mismatch, "preflight check 5 on the restored "
                   "database (rc %d, mismatch %d)", prc, mismatch);
            /* negative control: a tampered record is a mismatch */
            uint8_t bad[64];
            memcpy(bad, root_s, 64);
            bad[3] ^= 1;
            UCHECK(nodus_ss_origin_write(R.w->db, S, shash, bad) == 0,
                   "tamper the record");
            memset(&pf, 0, sizeof(pf));
            prc = nodus_witness_v2_preflight(R.w, &pf);
            mismatch = 0;
            for (size_t i = 0; prc == 0 && i < pf.n_issues; i++)
                if (pf.issues[i] == NODUS_V2_PF_GENESIS_APP_HASH_MISMATCH)
                    mismatch = 1;
            UCHECK(prc == 0 && mismatch, "a record that disagrees with "
                   "v2_blocks(S) is issue GENESIS_APP_HASH_MISMATCH");
            UCHECK(nodus_ss_origin_write(R.w->db, S, shash, root_s) == 0,
                   "restore the record");
        }

        /* ── backfill rows below the base ───────────────────────────── */
        cmt_validator_set_t *vs = NULL;
        cmt_validator_set_t vset;
        (void)vs;
        {
            const int64_t lo = (int64_t)S - 2;
            UCHECK(sqlite3_exec(R.w->db, "BEGIN IMMEDIATE", NULL, NULL, NULL)
                   == SQLITE_OK, "begin");
            for (int64_t h = (int64_t)S; h >= lo; h--) {
                nodus_cmt_block_meta_t *m = calloc(1, sizeof(*m));
                cmt_commit_sig_t *sg = calloc(CMT_VALSET_MAX, sizeof(*sg));
                cmt_commit_t cm;
                bool f1 = false, f2 = false;
                cmt_validator_set_t vso;
                UCHECK(m && sg && nodus_cmt_bs_load_block_meta(&sa, h, m, &f1)
                       == CMT_OK && f1, "load meta %lld", (long long)h);
                /* the fixture stores no convertible commit or validator
                 * row: a commit of the height with the stored block id and
                 * no signatures, and the state's validator set, stand in
                 * for what the backfill verifier emits */
                memset(&cm, 0, sizeof(cm));
                cm.height = h;
                cm.block_id = m->block_id;
                cm.signatures = &absent_sig;
                cm.signatures_cap = 1;
                cm.signatures_len = 1;
                f2 = true;
                (void)vso; (void)sg;
                UCHECK(nodus_cmt_ss_backfill_put(&sr, h, &m->block_id,
                       &m->header, &cm, &state.validators) == CMT_OK,
                       "backfill_put %lld", (long long)h);
                free(m); free(sg);
            }
            UCHECK(sqlite3_exec(R.w->db, "COMMIT", NULL, NULL, NULL) ==
                   SQLITE_OK, "commit backfill");
            int64_t low = -1;
            UCHECK(nodus_cmt_ss_backfill_low(&sr, &low) == CMT_OK &&
                   low == lo, "backfill_low = %lld (expected %lld)",
                   (long long)low, (long long)lo);
            nodus_cmt_block_meta_t *m2 = calloc(1, sizeof(*m2));
            bool f3 = false;
            UCHECK(nodus_cmt_bs_load_block_meta(&sr, lo, m2, &f3) == CMT_OK &&
                   f3, "the backfilled BlockMeta loads");
            nodus_cmt_block_meta_t *m3 = calloc(1, sizeof(*m3));
            bool f4 = false;
            UCHECK(nodus_cmt_bs_load_block_meta(&sa, lo, m3, &f4) == CMT_OK &&
                   f4 && m2->block_id.hash_len == m3->block_id.hash_len &&
                   memcmp(m2->block_id.hash, m3->block_id.hash, 64) == 0 &&
                   m2->header.height == m3->header.height,
                   "BlockMeta equals the original's");
            cmt_state_storage_t *st4 = calloc(1, sizeof(*st4));
            cmt_state_t s4;
            int i4 = st4 ? cmt_state_init(&s4, st4) : -9;
            cmt_validator_t *arr4 = calloc(CMT_VALSET_MAX, sizeof(*arr4));
            s4.validators.validators = arr4;      /* explicit storage */
            s4.validators.validators_cap = CMT_VALSET_MAX;
            int l4 = (i4 == CMT_OK && arr4) ? nodus_cmt_ss_load_validators(
                         &sr, lo, &s4.validators) : -9;
            free(arr4);
            UCHECK(l4 == CMT_OK && s4.validators.validators_len ==
                       state.validators.validators_len,
                   "a backfilled validator set loads from a FULL row (init "
                   "%d, load %d, %zu of %zu members)", i4, l4,
                   s4.validators.validators_len,
                   state.validators.validators_len);
            free(st4);
            free(m2); free(m3);

            /* the SS-3 walk's emit_row, as the joiner wires it
             * (nodus_witness_ss_join.h): one more row below `lo`, written
             * through nodus_ss_bf_store_emit - BlockMeta, commit, validator
             * set, the v2_blocks row with global_root = the AppHash handed
             * to the store, and the next app hash taken from the header */
            {
                const int64_t h = lo - 1;
                nodus_ss_bf_store_t bs;
                nodus_cmt_block_meta_t *mb = calloc(1, sizeof(*mb));
                bool fb = false;
                cmt_commit_t cmb;
                uint8_t anchor[64];
                memset(anchor, 0x5A, 64);
                UCHECK(mb && nodus_cmt_bs_load_block_meta(&sa, h, mb, &fb) ==
                       CMT_OK && fb, "load the original's meta %lld",
                       (long long)h);
                memset(&cmb, 0, sizeof(cmb));
                cmb.height = h;
                /* the fixture's stored headers carry no LastBlockID and no
                 * AppHash (genesis-state blocks, as hdr_s above patches):
                 * a header of a real chain has both at 64 bytes, and
                 * put_v2_block / emit_row require them. Patch a copy and
                 * give the commit the id of the PATCHED header. */
                static cmt_header_t hd;
                hd = mb->header;
                hd.last_block_id.hash_len = 64;
                memset(hd.last_block_id.hash, 0x22, 64);
                hd.app_hash_len = 64;
                memset(hd.app_hash, 0x33, 64);
                cmb.block_id = mb->block_id;
                UCHECK(cmt_header_hash(&hd, cmb.block_id.hash) == CMT_OK,
                       "hash of the patched header");
                cmb.block_id.hash_len = 64;
                cmb.signatures = &absent_sig;
                cmb.signatures_cap = 1;
                cmb.signatures_len = 1;
                UCHECK(nodus_ss_bf_store_open(&bs, R.w, anchor) == 0,
                       "open the backfill store on R");
                nodus_ss_bf_row_t row;
                memset(&row, 0, sizeof(row));
                row.height = h;
                row.header = &hd;
                row.commit = &cmb;
                row.set = &state.validators;
                memcpy(row.block_hash, cmb.block_id.hash, 64);
                row.priorities_unbound = true;
                uint8_t rid[64];
                bool rf = true;
                UCHECK(nodus_ss_bf_store_rooted_id(&bs, h, rid, &rf) == CMT_OK
                       && !rf, "no rooted id for a height with no v2_blocks row");
                UCHECK(nodus_ss_bf_store_emit(&bs, &row) == CMT_OK,
                       "emit_row writes the row");
                UCHECK(nodus_ss_bf_store_close(&bs, true) == 0, "commit");
                int64_t low2 = -1;
                UCHECK(nodus_cmt_ss_backfill_low(&sr, &low2) == CMT_OK &&
                       low2 == h, "backfill_low follows the emitted row "
                       "(%lld)", (long long)low2);
                uint8_t grow[64], gid[64], hh[CMT_TMHASH_SIZE];
                int got = 0;
                sqlite3_stmt *q = NULL;
                if (sqlite3_prepare_v2(R.w->db, "SELECT global_root, block_id "
                        "FROM v2_blocks WHERE global_height = ?1", -1, &q,
                        NULL) == SQLITE_OK) {
                    sqlite3_bind_int64(q, 1, h);
                    if (sqlite3_step(q) == SQLITE_ROW) {
                        memcpy(grow, sqlite3_column_blob(q, 0), 64);
                        memcpy(gid, sqlite3_column_blob(q, 1), 64);
                        got = 1;
                    }
                }
                if (q) sqlite3_finalize(q);
                UCHECK(got && cmt_header_hash(&hd, hh) == CMT_OK &&
                       memcmp(grow, anchor, 64) == 0 &&
                       memcmp(gid, hh, 64) == 0,
                       "v2_blocks(h): global_root = the AppHash handed to "
                       "the store, block_id = the header hash");
                UCHECK(bs.rows == 1 && hd.app_hash_len == 64 &&
                       memcmp(bs.app_hash_after, hd.app_hash, 64) == 0,
                       "the next row's app hash is this header's AppHash");
                nodus_ss_bf_store_t bs2;
                UCHECK(nodus_ss_bf_store_open(&bs2, R.w, anchor) == 0, "reopen");
                UCHECK(nodus_ss_bf_store_rooted_id(&bs2, h, rid, &rf) == CMT_OK
                       && rf && memcmp(rid, hh, 64) == 0,
                       "rooted_block_id answers from the v2_blocks row");
                (void)nodus_ss_bf_store_close(&bs2, true);
                free(mb);
            }

            /* the chain's first block (deus E=720 join, 2026-12-13: the
             * backfill reached height 1 and put_v2_block refused its empty
             * LastBlockID, so the join fell back to block sync). Height 1
             * with first_block: prev_block_id = 64 zero bytes, as the normal
             * commit path writes it; the same empty LastBlockID at a height
             * that is not the first block, or without first_block, is
             * refused. Written to a fresh database so no fixture row moves. */
            {
                fixture_t F;
                static cmt_header_t h1;
                uint8_t ah[64], pb[64], z[64];
                memset(ah, 0x44, 64);
                memset(z, 0, 64);
                UCHECK(fresh_schema(&F, "ufb") == 0, "first-block database");
                h1 = hdr_s;
                h1.height = 1;
                h1.last_block_id.hash_len = 0;
                memset(h1.last_block_id.hash, 0, sizeof(h1.last_block_id.hash));
                h1.validators_hash_len = 64;
                UCHECK(nodus_ss_unit_put_v2_block(F.w, 1, true, &h1, ah) == 0,
                       "first block: empty LastBlockID accepted");
                int got1 = 0;
                sqlite3_stmt *q1 = NULL;
                if (sqlite3_prepare_v2(F.w->db, "SELECT prev_block_id FROM "
                        "v2_blocks WHERE global_height = 1", -1, &q1, NULL)
                    == SQLITE_OK && sqlite3_step(q1) == SQLITE_ROW &&
                    sqlite3_column_bytes(q1, 0) == 64) {
                    memcpy(pb, sqlite3_column_blob(q1, 0), 64);
                    got1 = 1;
                }
                if (q1) sqlite3_finalize(q1);
                UCHECK(got1 && memcmp(pb, z, 64) == 0,
                       "first block: prev_block_id is 64 zero bytes");
                h1.height = 2;
                UCHECK(nodus_ss_unit_put_v2_block(F.w, 2, false, &h1, ah) == -1,
                       "empty LastBlockID at a height that is not the first "
                       "block is refused");
                UCHECK(count_sql(F.w->db, "SELECT COUNT(*) FROM v2_blocks "
                       "WHERE global_height = 2") == 0,
                       "the refused height wrote no row");
                h1.last_block_id.hash_len = 32;
                UCHECK(nodus_ss_unit_put_v2_block(F.w, 1, true, &h1, ah) == -1,
                       "a LastBlockID that is neither empty nor 64 bytes is "
                       "refused even on the first block");
                fx_close(&F);
            }

            /* prune: unexpired evidence deletes nothing (the emitted row
             * above lowered backfill_low to lo - 1) */
            UCHECK(nodus_cmt_ss_backfill_prune(&sr, &state) == CMT_OK &&
                   nodus_cmt_ss_backfill_low(&sr, &low) == CMT_OK &&
                   low == lo - 1, "prune with unexpired evidence keeps the rows");
            /* everything expired: rows go, backfill_low moves past them */
            cmt_state_storage_t *st3 = calloc(1, sizeof(*st3));
            cmt_state_t late;
            UCHECK(st3 && cmt_state_init(&late, st3) == CMT_OK &&
                   cmt_state_copy(&state, &late) == CMT_OK, "state copy");
            late.last_block_height = (int64_t)S + 1000000;
            late.last_block_time.seconds += 100000000;
            late.consensus_params.evidence.max_age_num_blocks = 10;
            late.consensus_params.evidence.max_age_duration_ns = 1000;
            UCHECK(sqlite3_exec(R.w->db, "BEGIN IMMEDIATE", NULL, NULL, NULL)
                   == SQLITE_OK, "begin");
            UCHECK(nodus_cmt_ss_backfill_prune(&sr, &late) == CMT_OK,
                   "prune with every height expired");
            UCHECK(sqlite3_exec(R.w->db, "COMMIT", NULL, NULL, NULL) ==
                   SQLITE_OK, "commit prune");
            UCHECK(nodus_cmt_ss_backfill_low(&sr, &low) == CMT_OK &&
                   low > (int64_t)S, "backfill_low moved past the rows (%lld)",
                   (long long)low);
            nodus_cmt_block_meta_t *m4 = calloc(1, sizeof(*m4));
            bool f5 = true;
            UCHECK(nodus_cmt_bs_load_block_meta(&sr, lo, m4, &f5) == CMT_OK &&
                   !f5, "the expired BlockMeta row is gone");
            free(m4);
            free(st3);
        }

        /* ── hand-off: the reactor starts at S + 1 ─────────────────── */
        {
            int64_t off2 = -1;
            UCHECK(nodus_cmt_ss_get_offline_state_sync_height(&sr, &off2) ==
                   CMT_OK && off2 == (int64_t)S,
                   "the offline height survives the prune");
        }
        nodus_cmt_store_release(&sr);
        free(st2); free(sg2);
    }

    /* ── adoption ────────────────────────────────────────────────────── */
    {
        sqlite3_close(R.w->db);
        R.w->db = NULL;
        sqlite3_close(L.w->db);
        L.w->db = NULL;
        UCHECK(nodus_ss_unit_adopt(restore_path, live_path) == 0, "adopt");
        UCHECK(access(restore_path, F_OK) != 0, "the restore file is gone");
        sqlite3 *db = NULL;
        UCHECK(sqlite3_open_v2(live_path, &db, SQLITE_OPEN_READONLY, NULL) ==
               SQLITE_OK, "open the live path");
        uint64_t os = 0;
        UCHECK(db && nodus_ss_origin_read(db, &os, NULL, NULL) == 0 && os == S,
               "the adopted database carries the origin record");
        if (db) sqlite3_close(db);
        char stale[560];
        snprintf(stale, sizeof(stale), "%s.stale", live_path);
        FILE *f = fopen(stale, "w");
        if (f) { fputs("x", f); fclose(f); }
        UCHECK(nodus_ss_restore_discard(stale) == 0 &&
               access(stale, F_OK) != 0, "a stale restore file is discarded");
    }

    free(st.p);
    free(sst); free(meta); free(sigs);
    nodus_cmt_store_release(&sa);
    fx_close(&A);
    fx_close(&R);
    fx_close(&L);
    free(g_env_reg);
    for (int i = 0; i < N_VAL; i++) free(g_env_rep[i]);
    free(g_aroot);
    if (u_bad || rt_bad || g_bad || g_failed) {
        fprintf(stderr, "T-UNIT FAIL: %d problem(s)\n",
                u_bad + rt_bad + g_bad + g_failed);
        return 1;
    }
    printf("T-UNIT PASS\n");
    return 0;
}
