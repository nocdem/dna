/**
 * @file nodus/tests/test_gov_phases.c
 * @brief HF-11 — the engine phases and the responder gate that test_gov_vote.c
 *        does not drive (independent verifier's gap list, orchestrator
 *        decision 2026-12-09): the generation-8 edge phase_6b_gen8_edge, the
 *        tally phase phase_6d_gov_tally on a real S22 chain, the 0x71
 *        responder's transition gate (cc_appr_rules_chain_config), the
 *        lagging-binary stop phase_gov_unknown_stop, and the S21 -> S22
 *        migration at open.
 *
 * Governing records: docs/plans/approved/2026-12-09-hf11.md §2.4 (the edge),
 * §2.5 steps 4, 5, 8 (tally, transition gate, lagging stop) and the operator
 * answers of 2026-12-08 (Q-1 window, Q-12 transition 241 920, Q-9 B);
 * docs/plans/decisions/2026-09-26-hard-fork-lagging-node.md (G6 b).
 *
 * ── WHAT IT PROVES ──────────────────────────────────────────────────────
 *  E. S22 migration: a database at S21 holding rows in its tables (chain
 *     config history, a token, the second capture gate set to 1) is migrated
 *     to S22; every pre-existing table has the same row count and the same
 *     order-independent digest of its rows afterwards, the two governance
 *     tables and the third gate (0) exist and are empty, the shape check
 *     holds, and a second run changes nothing.
 *  C. THE ENGINE ON A SEEDED CHAIN (production runtimes; E = 15 and E = 720
 *     alike: the ladder of params 9 / 14 / 18 / 22 / 24 sits at blocks 3-13,
 *     the param-26 row at A7 = 18, the param-27 row at A8 = 21, so the edges
 *     are blocks 17 and 20, neither an epoch boundary at E = 15):
 *     a. phase_6b_gen8_edge — block A8-1 commits: the registry moves 7 -> 8,
 *        the third gate reads 1, legs 14 / 15 have a root row and equal their
 *        recompute, both dirty tables are empty; block A8 commits and the
 *        edge does not repeat. A node FAULT, database byte-identical, for a
 *        row value that is not D8, for a schema that is not S22 exactly
 *        (user_version 21 after the generation-7 edge), and for a registry
 *        not at generation 7 (no param-26 row: it is still 6).
 *     b. phase_6d_gov_tally end to end (ONLY in a build whose voting window
 *        is short — -DDNAC_GOV_WINDOW_BLOCKS=45 — because the chain must
 *        reach T = proposal height + window; at the production window this
 *        section prints SKIPPED): proposals planted for the tally block with
 *        the votes of every seat of the governing committee — a settings
 *        proposal that passes, a settings proposal voted down (REJECTED), a
 *        passing vote whose effective height is below the grace floor
 *        (FAILED, no history row), and TWO chain-rule proposals of one
 *        single-use id (param 23) ending at the same T: the lower proposal
 *        key passes and writes its history row, the higher one FAILS on the
 *        row written earlier in the SAME phase (exactly one param-23 row).
 *        Every history row carries commit_block = T and the proposal's
 *        value / effective height; a proposal that ends one block later
 *        stays OPEN; legs 14 / 15 equal their recompute and both dirty
 *        tables are empty afterwards.
 *     c. setting 28 defined by a row (storage-offline package 5, plan docs/
 *        plans/approved/2026-12-25-storage-offline.md §5.6): the fact "a
 *        row of 28 with a value in [3, 72] has effective_block <= h" on a
 *        real database (t_fact28, every build) and the whole count at A - 1
 *        (undefined: 2/3, single use), A and A + 1 (defined: yes > no, value
 *        judged, no single use) and with a first row of 2 / 73 or no row
 *        (t_tally28, window-45 build only, SKIPPED elsewhere — see the
 *        comment above t_fact28 for what each case proves and how it can
 *        pass falsely).
 *     d. phase_gov_unknown_stop — a committed history row of a parameter id
 *        this build does not know (29; 28 + 1) with effective = h + 1 makes
 *        block h a node FAULT naming "UPDATE REQUIRED", database
 *        byte-identical; a row with effective = h + 2 does not; a row of id
 *        28 (the storage-offline setting, KNOWN to this build) never stops
 *        it. Compiled with -DDNAC_TEST_KNOWS_ID_29 (test_gov_phases_id29)
 *        the SAME h + 1 row of id 29 does not stop the block (any other
 *        refusal of that block is its own and must not name UPDATE
 *        REQUIRED).
 *  R. The 0x71 responder gate through nodus_witness_cc_appr_answer on a real
 *     version-3 fixture whose SYSTEM / CORE registry was switched to
 *     generation 8: an id above the generation's highest id (27 — so 28,
 *     which this build knows, and 29) is refused with the transition text;
 *     a defined id (5) is signed while the param-27
 *     activation row exists and refused without one (fail closed); an
 *     effective height above h + 241 920 (the bound B) is refused; below
 *     generation 8 (registry at 1) the same id 5 is signed and ids 29 and
 *     28 (value 1, outside [3, 72]) are refused by the scalar rule, NOT by
 *     the transition text. Package 5: id 28 with the IN-RANGE value 24 is
 *     refused at generation 8 (transition text) and at generation 1 (the
 *     stateful rule: the responder never fills the fact "28 is defined"),
 *     with and without a committed row of 28 in effect.
 *
 * ── FLAGS vs ENVIRONMENT ────────────────────────────────────────────────
 *  Compile flags: NODUS_EVM_ENABLED (the target exists only there),
 *  DNAC_EPOCH_LENGTH (15 / 720: read from the build), DNAC_GOV_WINDOW_BLOCKS
 *  (45 in the short-epoch harness build — section b runs only then),
 *  DNAC_TEST_KNOWS_ID_29 (TEST-ONLY, target test_gov_phases_id29 with the
 *  chain-config object compiled in: section d's id-29 half). No environment
 *  variable is read.
 *
 * ── WHAT IT LEAVES BEHIND ───────────────────────────────────────────────
 *  /tmp/test_gov_phases_* directories, removed on exit (a failed CHECK
 *  leaves one).
 *
 * ── HOW IT CAN FALSELY PASS OR SKIP ─────────────────────────────────────
 *  - Section b is SKIPPED at the production window (printed): the full
 *    17 280-block run is not made here; the window-45 build runs it.
 *  - NOT driven: the tally phase's node FAULT when the re-judge answers -2
 *    (state unreadable) — no input makes the re-judge fail without a
 *    block-level read failing first; the function's -2 for a closed database
 *    and every -1 verdict are test_gov_vote.c's. Reported as a gap.
 *  - NOT driven: the responder's refusal at A + 241 920 and later — the
 *    candidate height would have to exceed 241 920 on a chain whose
 *    committee snapshot exists there; the pure rule at that edge is
 *    test_gov_vote.c section E, the responder's use of it is shown with the
 *    bound B (an effective height above h + 241 920) and the missing
 *    activation row.
 *  - Section d's id-29 half, its id-28 half and its h + 2 control accept ANY other outcome of
 *    the block (a raw history row planted between blocks changes the SYSTEM
 *    root without declaring SYSTEM touched, which phase 8 may refuse); they
 *    prove only "the stop did not fire", not that the block commits.
 *  - The proposals and votes of section b are written straight into the S22
 *    tables between blocks (no GOV_PROPOSE / GOV_VOTE items): the hooks that
 *    create them are test_gov_vote.c's.
 *  - The schema fault of section a changes PRAGMA user_version only; it
 *    proves the edge reads the version, not that a real S21 database would
 *    be refused for its missing tables.
 *  - Nothing here was RUN by its author (BUILDER: compile only).
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#define NODUS_WITNESS_INTERNAL_API 1

#include "witness/nodus_witness.h"
#include "witness/nodus_witness_db.h"
#include "witness/nodus_witness_committee.h"
#include "witness/nodus_witness_domreg.h"
#include "witness/nodus_witness_runtime.h"
#include "witness/nodus_witness_rt_native.h"
#include "witness/nodus_witness_v2_apply.h"
#include "witness/nodus_witness_v2_claims.h"
#include "witness/nodus_witness_v2_env.h"
#include "witness/nodus_witness_v2_epoch.h"
#include "witness/nodus_witness_v2_gen.h"
#include "witness/nodus_witness_v2_produce.h"
#include "witness/nodus_witness_v2_schema.h"
#include "witness/nodus_witness_v2_trie.h"
#include "witness/nodus_witness_emission.h"
#include "server/nodus_server.h"
#include "nodus/nodus_chain_config.h"
#include "nodus/nodus_client_gov.h"      /* nodus_cc_call_encode */
#include "protocol/nodus_tier3.h"

#include "dnac/dnac.h"
#include "dnac/cmt_pb.h"
#include "dnac/env_wire.h"
#include "dnac/env_preflight.h"
#include "dnac/ledger_ids.h"
#include "crypto/hash/qgp_sha3.h"
#include "crypto/sign/qgp_dilithium.h"

#include "v2_genesis_fixture.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sqlite3.h>
#include <unistd.h>

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "CHECK failed at %s:%d: %s\n", \
                __FILE__, __LINE__, (msg)); \
        printf("CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
        fflush(stdout); \
        return 1; \
    } \
    g_checks++; \
} while (0)

static int g_checks = 0;

#define E_LEN   ((uint64_t)DNAC_EPOCH_LENGTH)
#define W_LEN   ((uint64_t)DNAC_GOV_WINDOW_BLOCKS)

/* the ladder of test_hf9_edge.c / test_hf10_activation.c (params 9 / 14 / 18
 * / 22 / 24 at these blocks; HA = 13 fits below the first boundary at E = 15
 * as well); the param-26 row at A7 and the param-27 row at A8 are placed so
 * that neither edge block (A7 - 1 = 17, A8 - 1 = 20) is an epoch boundary
 * at E = 15 (block 15) or E = 720 */
#define H9 3u
#define HE 5u
#define HS 8u
#define H5 11u
#define HA 13u
#define A7 18u
#define A8 21u

/* ══ the real-chain fixture (test_hf10_activation.c's, extended) ═══════ */

typedef struct {
    nodus_witness_t *w;
    char             dir[128];
    uint8_t          chain16[16];
    uint8_t          chain32[DNA_CHAIN_ID_LEN];
} fixture_t;

static int run_sql(sqlite3 *db, const char *sql) {
    char *err = NULL;
    if (sqlite3_exec(db, sql, NULL, NULL, &err) != SQLITE_OK) {
        fprintf(stderr, "SQL failed: %s\n  %s\n", err ? err : "?", sql);
        sqlite3_free(err);
        return -1;
    }
    return 0;
}

static long long q1(sqlite3 *db, const char *sql) {
    sqlite3_stmt *st = NULL;
    long long v = -1;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return -1;
    if (sqlite3_step(st) == SQLITE_ROW) v = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    return v;
}

static void fx_close(fixture_t *fx) {
    if (!fx->w) return;
    fx->w->v2_runtime_table = NULL;
    fx->w->v2_runtime_table_n = 0;
    if (fx->w->db) sqlite3_close(fx->w->db);
    free(fx->w);
    fx->w = NULL;
    char cmd[200];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", fx->dir);
    if (system(cmd) != 0) { /* best effort */ }
}

static int cc_row(nodus_witness_t *w, unsigned param, uint64_t value,
                  uint64_t effective, uint64_t nonce) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "INSERT INTO chain_config_history (param_id, new_value, "
            "effective_block, commit_block, tx_hash, proposal_nonce, "
            "created_at_unix) VALUES (?1, ?2, ?3, 0, zeroblob(64), ?4, 0)",
            -1, &st, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_int64(st, 1, (sqlite3_int64)param);
    sqlite3_bind_int64(st, 2, (sqlite3_int64)value);
    sqlite3_bind_int64(st, 3, (sqlite3_int64)effective);
    sqlite3_bind_int64(st, 4, (sqlite3_int64)nonce);
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    w->chain_config_cache_warm = false;
    return rc == SQLITE_DONE ? 0 : -1;
}

/* `v26` / `v27`: the param-26 / param-27 row values (0 = no row) */
static int fx_open(fixture_t *fx, const char *tag, uint64_t v26,
                   uint64_t v27) {
    memset(fx, 0, sizeof(*fx));
    fx->w = calloc(1, sizeof(*fx->w));      /* multi-MB — ALWAYS heap */
    if (!fx->w) return -1;
    snprintf(fx->dir, sizeof(fx->dir), "/tmp/test_gov_phases_%s_XXXXXX", tag);
    if (!mkdtemp(fx->dir)) { free(fx->w); fx->w = NULL; return -1; }
    snprintf(fx->w->data_path, sizeof(fx->w->data_path), "%s", fx->dir);
    memset(fx->chain16, 0x5E, sizeof(fx->chain16));
    if (v2x_seed_prepare(fx->w, fx->chain16, 0) != 0) return -1;
    {
        uint32_t ver = 0;
        if (nodus_witness_db_migrate_v2s20(fx->w) != 0 ||
            nodus_witness_db_schema_version(fx->w, &ver) != 0 ||
            ver != NODUS_V2_SCHEMA_VERSION_S20)
            return -1;
    }
    if (cc_row(fx->w, DNAC_CFG_HF2_ACTIVE, DNAC_CFG_HF2_ACTIVE_ON, 1, 11) ||
        cc_row(fx->w, DNAC_CFG_RULESET_GEN2,
               (uint64_t)DNAC_CFG_RULESET_GEN2_D2, H9, 12) ||
        cc_row(fx->w, DNAC_CFG_EVM_ACTIVE,
               (uint64_t)DNAC_CFG_EVM_ACTIVE_D, HE, 14) ||
        cc_row(fx->w, DNAC_CFG_RULESET_GEN_ROLES,
               (uint64_t)DNAC_CFG_RULESET_GEN_ROLES_D, HS, 13) ||
        cc_row(fx->w, DNAC_CFG_RULESET_GEN_ROOTS,
               (uint64_t)DNAC_CFG_RULESET_GEN_ROOTS_D, H5, 15) ||
        cc_row(fx->w, DNAC_CFG_RULESET_GEN_TRIE,
               (uint64_t)DNAC_CFG_RULESET_GEN_TRIE_D, HA, 16))
        return -1;
    if (v26 && cc_row(fx->w, DNAC_CFG_RULESET_GEN_SLASH, v26, A7, 17))
        return -1;
    if (v27 && cc_row(fx->w, DNAC_CFG_RULESET_GEN_GOV, v27, A8, 18))
        return -1;
    if (v2x_seed_genesis(fx->w, fx->chain16, 0, NULL, 0, NULL) != 0)
        return -1;
    {   /* the production reopen climbs the chain to the live rung S22 */
        uint32_t ver = 0;
        if (nodus_witness_db_migrate_v2s22(fx->w) != 0 ||
            nodus_witness_db_schema_version(fx->w, &ver) != 0 ||
            ver != NODUS_V2_SCHEMA_VERSION_S22)
            return -1;
    }
    return nodus_witness_v2_chain_id(fx->w, fx->chain32);
}

typedef struct {
    nodus_v2_block_t b;
    uint8_t          addrs[16][32];
    int32_t          flags[16];
} blk_t;

/* One block at `h` with a COMMIT vote from every ACTIVE validator. */
static int build_block(fixture_t *fx, blk_t *bx, uint64_t h) {
    size_t n = 0;
    memset(bx, 0, sizeof(*bx));
    bx->b.global_height = h;
    bx->b.epoch = nodus_v2_epoch_for_height(h);
    if (h > 1) {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(fx->w->db,
                "SELECT pubkey FROM validators WHERE status = 0 "
                "ORDER BY pubkey ASC", -1, &st, NULL) != SQLITE_OK)
            return -1;
        while (sqlite3_step(st) == SQLITE_ROW) {
            uint8_t full[64];
            const void *pk = sqlite3_column_blob(st, 0);
            if (n >= 16 || !pk ||
                sqlite3_column_bytes(st, 0) != DNAC_PUBKEY_SIZE ||
                qgp_sha3_512(pk, DNAC_PUBKEY_SIZE, full) != 0) {
                sqlite3_finalize(st);
                return -1;
            }
            memcpy(bx->addrs[n], full, 32);
            bx->flags[n] = CMT_PB_BLOCK_ID_FLAG_COMMIT;
            n++;
        }
        sqlite3_finalize(st);
        if (n) {
            bx->b.cmt.votes_address = (const uint8_t (*)[32])bx->addrs;
            bx->b.cmt.votes_block_id_flag = bx->flags;
            bx->b.cmt.votes_len = n;
        }
    }
    return 0;
}

static int apply_blk(fixture_t *fx, uint64_t h) {
    blk_t *bx = calloc(1, sizeof(*bx));
    int rc = -1;
    if (!bx) return -1;
    if (build_block(fx, bx, h) == 0 && v2x_cmt_apply_ok(fx->w, &bx->b) == 0)
        rc = 0;
    free(bx);
    return rc;
}

/* the fault form: the block is a node FAULT naming `why`, database
 * byte-identical (v2x_cmt_fault_why) */
static int fault_blk(fixture_t *fx, uint64_t h, const char *why) {
    blk_t *bx = calloc(1, sizeof(*bx));
    int rc = -1;
    if (!bx) return -1;
    if (build_block(fx, bx, h) == 0)
        rc = v2x_cmt_fault_why(fx->w, &bx->b, V2X_FAULT, why);
    free(bx);
    return rc;
}

/* blocks `from` .. `to` inclusive */
static int apply_range(fixture_t *fx, uint64_t from, uint64_t to) {
    for (uint64_t h = from; h <= to; h++) {
        if (apply_blk(fx, h) != 0) {
            fprintf(stderr, "block %llu failed\n", (unsigned long long)h);
            return -1;
        }
    }
    return 0;
}

static int leg_matches(nodus_witness_t *w, int leg) {
    uint8_t stored[64], inc[64], full[64];
    if (nodus_witness_v2_trie_leg_root(w, leg, stored) != 0) return 0;
    if (nodus_witness_v2_trie_build_leg(w, leg, inc, full) != 0) return 0;
    return memcmp(stored, inc, 64) == 0 && memcmp(inc, full, 64) == 0;
}

static int gen_of(nodus_witness_t *w) {
    uint32_t g = 0;
    if (nodus_witness_v2_key_generation(w, &g) != 0) return -1;
    return (int)g;
}

static int g8_gate(nodus_witness_t *w) {
    int cap = -1;
    if (nodus_witness_db_s22_trie_capture(w, &cap) != 0) return -1;
    return cap;
}

/* ══ E. the S22 migration preserves rows ═══════════════════════════════ */

/* Per table: the row count and the XOR of SHA3-512 over every row's
 * serialized columns (type tag, length, bytes) — an order-independent
 * digest, so a WITHOUT ROWID table and a rowid table are read alike. */
typedef struct {
    char     name[64];
    long long rows;
    uint8_t  x[64];
} tdig_t;

#define MAX_TABLES 128

static int table_digests(sqlite3 *db, tdig_t *out, size_t *n_out) {
    sqlite3_stmt *ls = NULL;
    size_t n = 0;
    if (sqlite3_prepare_v2(db, "SELECT name FROM sqlite_master WHERE type = "
            "'table' AND name NOT LIKE 'sqlite_%' ORDER BY name", -1, &ls,
            NULL) != SQLITE_OK)
        return -1;
    while (sqlite3_step(ls) == SQLITE_ROW && n < MAX_TABLES) {
        snprintf(out[n].name, sizeof(out[n].name), "%s",
                 (const char *)sqlite3_column_text(ls, 0));
        out[n].rows = 0;
        memset(out[n].x, 0, 64);
        n++;
    }
    sqlite3_finalize(ls);
    for (size_t i = 0; i < n; i++) {
        char sql[160];
        sqlite3_stmt *st = NULL;
        snprintf(sql, sizeof(sql), "SELECT * FROM \"%s\"", out[i].name);
        if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK)
            return -1;
        const int nc = sqlite3_column_count(st);
        while (sqlite3_step(st) == SQLITE_ROW) {
            uint8_t buf[16384];
            size_t off = 0;
            uint8_t d[64];
            for (int c = 0; c < nc; c++) {
                const int t = sqlite3_column_type(st, c);
                const int len = sqlite3_column_bytes(st, c);
                const void *p = t == SQLITE_BLOB ? sqlite3_column_blob(st, c)
                                                 : (const void *)sqlite3_column_text(st, c);
                int64_t iv = t == SQLITE_INTEGER ? sqlite3_column_int64(st, c) : 0;
                if (off + 16u + (size_t)len > sizeof(buf)) {
                    /* a long value: hash it on its own and fold the digest */
                    uint8_t ld[64];
                    if (len > 0 && qgp_sha3_512(p, (size_t)len, ld) != 0)
                        { sqlite3_finalize(st); return -1; }
                    memcpy(buf + off, &t, 4); off += 4;
                    memcpy(buf + off, ld, 8); off += 8;
                    continue;
                }
                memcpy(buf + off, &t, 4); off += 4;
                memcpy(buf + off, &len, 4); off += 4;
                memcpy(buf + off, &iv, 8); off += 8;
                if (len > 0 && p) { memcpy(buf + off, p, (size_t)len); off += (size_t)len; }
            }
            if (qgp_sha3_512(buf, off, d) != 0) { sqlite3_finalize(st); return -1; }
            for (int k = 0; k < 64; k++) out[i].x[k] ^= d[k];
            out[i].rows++;
        }
        sqlite3_finalize(st);
    }
    *n_out = n;
    return 0;
}

static int t_migration(void) {
    nodus_witness_t *w = calloc(1, sizeof(*w));
    char dir[64];
    tdig_t *before = calloc(MAX_TABLES, sizeof(*before));
    tdig_t *after = calloc(MAX_TABLES, sizeof(*after));
    size_t nb = 0, na = 0;
    uint32_t ver = 0;
    int gate = -1, rc = 1;
    uint8_t chain_id[16];
    if (!w || !before || !after) goto out;
    snprintf(dir, sizeof(dir), "/tmp/test_gov_phases_mig_XXXXXX");
    if (!mkdtemp(dir)) goto out;
    snprintf(w->data_path, sizeof(w->data_path), "%s", dir);
    memset(chain_id, 0xC9, sizeof(chain_id));
    if (nodus_witness_create_chain_db(w, chain_id) != 0 ||
        nodus_chain_config_db_migrate(w) != 0 ||
        nodus_witness_db_migrate_v2s21(w) != 0 ||
        nodus_witness_db_schema_version(w, &ver) != 0 ||
        ver != NODUS_V2_SCHEMA_VERSION_S21) {
        fprintf(stderr, "CHECK: the fixture reaches S21 (got %u)\n", ver);
        goto out;
    }
    /* rows in S21 tables */
    if (cc_row(w, DNAC_CFG_HF2_ACTIVE, DNAC_CFG_HF2_ACTIVE_ON, 1, 1) ||
        cc_row(w, DNAC_CFG_GAS_PRICE_RAW_PER_UNIT, 9, 500, 2) ||
        cc_row(w, DNAC_CFG_RULESET_GEN_SLASH,
               (uint64_t)DNAC_CFG_RULESET_GEN_SLASH_D, 900, 3) ||
        run_sql(w->db,
            "INSERT INTO tokens (token_id, name, symbol, decimals, supply, "
            "creator_fp, flags, block_height, timestamp) VALUES "
            "(CAST(zeroblob(63)||x'a1' AS BLOB), 'tokone', 'T1', 8, 1000, "
            "'fp1', 1, 7, 99)") ||
        run_sql(w->db, "UPDATE v2_trie_state_g7 SET capture = 1 WHERE id = 1"))
        goto out;
    if (table_digests(w->db, before, &nb) != 0 || nb == 0) goto out;
    {   /* the control: the digest sees a change (a false-pass guard) */
        tdig_t *probe = calloc(MAX_TABLES, sizeof(*probe));
        size_t np = 0;
        int sees = 0;
        if (probe && run_sql(w->db, "UPDATE tokens SET supply = 1001") == 0 &&
            table_digests(w->db, probe, &np) == 0) {
            for (size_t i = 0; i < np && i < nb; i++)
                if (strcmp(probe[i].name, "tokens") == 0 &&
                    memcmp(probe[i].x, before[i].x, 64) != 0) sees = 1;
        }
        free(probe);
        if (!sees || run_sql(w->db, "UPDATE tokens SET supply = 1000"))
            { fprintf(stderr, "CHECK: the table digest sees a changed row\n"); goto out; }
        if (table_digests(w->db, before, &nb) != 0) goto out;
    }
    if (nodus_witness_db_migrate_v2s22(w) != 0 ||
        nodus_witness_db_schema_version(w, &ver) != 0 ||
        ver != NODUS_V2_SCHEMA_VERSION_S22) {
        fprintf(stderr, "CHECK: the S22 rung runs\n");
        goto out;
    }
    if (table_digests(w->db, after, &na) != 0) goto out;
    for (size_t i = 0; i < nb; i++) {
        size_t j;
        for (j = 0; j < na; j++)
            if (strcmp(before[i].name, after[j].name) == 0) break;
        if (j == na) {
            fprintf(stderr, "CHECK: table %s vanished in the migration\n",
                    before[i].name);
            goto out;
        }
        if (before[i].rows != after[j].rows ||
            memcmp(before[i].x, after[j].x, 64) != 0) {
            fprintf(stderr, "CHECK: table %s changed in the migration "
                    "(rows %lld -> %lld)\n", before[i].name, before[i].rows,
                    after[j].rows);
            goto out;
        }
    }
    if (q1(w->db, "SELECT COUNT(*) FROM chain_config_history") != 3 ||
        q1(w->db, "SELECT COUNT(*) FROM tokens") != 1 ||
        q1(w->db, "SELECT capture FROM v2_trie_state_g7") != 1) {
        fprintf(stderr, "CHECK: the seeded rows are still there\n");
        goto out;
    }
    if (q1(w->db, "SELECT COUNT(*) FROM v2_gov_proposals") != 0 ||
        q1(w->db, "SELECT COUNT(*) FROM v2_gov_votes") != 0 ||
        nodus_witness_db_s22_trie_capture(w, &gate) != 0 || gate != 0 ||
        nodus_witness_db_s22_shape_ok(w) != 1) {
        fprintf(stderr, "CHECK: the governance tables are empty, the third "
                "gate 0, the S22 shape holds\n");
        goto out;
    }
    /* a second run changes nothing */
    {
        tdig_t *again = calloc(MAX_TABLES, sizeof(*again));
        size_t ng = 0;
        int same = 0;
        if (again && nodus_witness_db_migrate_v2s22(w) == 0 &&
            table_digests(w->db, again, &ng) == 0 && ng == na) {
            same = 1;
            for (size_t i = 0; i < na; i++)
                if (strcmp(again[i].name, after[i].name) != 0 ||
                    again[i].rows != after[i].rows ||
                    memcmp(again[i].x, after[i].x, 64) != 0) same = 0;
        }
        free(again);
        if (!same) { fprintf(stderr, "CHECK: the rung is idempotent\n"); goto out; }
    }
    g_checks += 8;
    printf("  E. S21 -> S22 migration: every pre-existing table byte-for-byte "
           "preserved, idempotent  OK\n");
    rc = 0;
out:
    if (w && w->db) sqlite3_close(w->db);
    free(w);
    free(before);
    free(after);
    {
        char cmd[128];
        snprintf(cmd, sizeof(cmd), "rm -rf '%s'", dir);
        if (system(cmd) != 0) { /* best effort */ }
    }
    return rc;
}

/* ══ C.a the generation-8 edge ═════════════════════════════════════════ */

static int t_edge(void) {
    fixture_t fx;
    CHECK(fx_open(&fx, "edge", (uint64_t)DNAC_CFG_RULESET_GEN_SLASH_D,
                  (uint64_t)DNAC_CFG_RULESET_GEN_GOV_D) == 0,
          "seeded chain with the param-26 and param-27 rows");
    if (apply_range(&fx, 1, A8 - 2u) != 0) {
        fx_close(&fx);
        CHECK(0, "blocks 1 .. A8-2 commit (both earlier edges)");
    }
    CHECK(gen_of(fx.w) == (int)NODUS_RT_GEN_SLASH, "registry generation 7");
    CHECK(g8_gate(fx.w) == 0, "the third gate reads 0 before the edge");
    CHECK(q1(fx.w->db, "SELECT COUNT(*) FROM v2_trie_roots WHERE leg >= 14")
          == 0, "no leg-14/15 root before the edge");
    if (apply_blk(&fx, A8 - 1u) != 0) {
        fx_close(&fx);
        CHECK(0, "block A8-1 (the edge) commits");
    }
    CHECK(gen_of(fx.w) == (int)NODUS_RT_GEN_GOV, "registry generation 8");
    {
        const nodus_domain_runtime_t *s = NULL, *c = NULL;
        CHECK(nodus_witness_v2_runtime_for(fx.w, DNA_DOMAIN_SYSTEM, 1, &s)
              == 0 && s == nodus_runtime_for_generation(NODUS_RT_GEN_GOV,
                                                        DNA_DOMAIN_SYSTEM) &&
              nodus_witness_v2_runtime_for(fx.w, DNA_DOMAIN_CORE, 1, &c)
              == 0 && c == nodus_runtime_for_generation(NODUS_RT_GEN_GOV,
                                                        DNA_DOMAIN_CORE),
              "SYSTEM and CORE resolve to the generation-8 runtimes");
    }
    CHECK(g8_gate(fx.w) == 1, "the third gate reads 1");
    CHECK(q1(fx.w->db, "SELECT COUNT(*) FROM v2_trie_roots WHERE leg IN "
                       "(14, 15)") == 2, "a root row for legs 14 and 15");
    for (int leg = 1; leg <= 15; leg++)
        CHECK(leg_matches(fx.w, leg), "every leg equals its recompute");
    CHECK(q1(fx.w->db, "SELECT COUNT(*) FROM v2_trie_dirty") == 0 &&
          q1(fx.w->db, "SELECT COUNT(*) FROM v2_trie_dirty2") == 0,
          "both dirty tables empty");
    CHECK(nodus_witness_db_s22_shape_ok(fx.w) == 1, "the S22 shape holds");
    CHECK(apply_blk(&fx, A8) == 0, "block A8 commits under generation 8");
    CHECK(gen_of(fx.w) == (int)NODUS_RT_GEN_GOV && g8_gate(fx.w) == 1,
          "still generation 8, gate 1 (the edge ran once)");
    fx_close(&fx);

    /* the FAULT branches (database byte-identical) */
    CHECK(fx_open(&fx, "edge_v", (uint64_t)DNAC_CFG_RULESET_GEN_SLASH_D,
                  (uint64_t)DNAC_CFG_RULESET_GEN_GOV_D + 1u) == 0,
          "fixture with a param-27 value that is not D8");
    if (apply_range(&fx, 1, A8 - 2u) != 0) { fx_close(&fx); CHECK(0, "ramp"); }
    CHECK(fault_blk(&fx, A8 - 1u, "generation-8 vote D8") == 0,
          "a param-27 row that is not D8 is a node FAULT");
    fx_close(&fx);

    CHECK(fx_open(&fx, "edge_s", (uint64_t)DNAC_CFG_RULESET_GEN_SLASH_D,
                  (uint64_t)DNAC_CFG_RULESET_GEN_GOV_D) == 0,
          "fixture for the schema fault");
    if (apply_range(&fx, 1, A8 - 2u) != 0) { fx_close(&fx); CHECK(0, "ramp"); }
    CHECK(run_sql(fx.w->db, "PRAGMA user_version = 21") == 0,
          "the database reads schema 21");
    CHECK(fault_blk(&fx, A8 - 1u, "needs schema S22 exactly") == 0,
          "a schema that is not S22 is a node FAULT");
    fx_close(&fx);

    CHECK(fx_open(&fx, "edge_r", 0, (uint64_t)DNAC_CFG_RULESET_GEN_GOV_D) == 0,
          "fixture with no param-26 row (the registry stays at 6)");
    if (apply_range(&fx, 1, A8 - 2u) != 0) { fx_close(&fx); CHECK(0, "ramp"); }
    CHECK(gen_of(fx.w) == (int)NODUS_RT_GEN_TRIE, "the registry is at 6");
    CHECK(fault_blk(&fx, A8 - 1u, "registry is not generation") == 0,
          "a registry not at generation 7 is a node FAULT");
    fx_close(&fx);
    printf("  C.a generation-8 edge: success moves 7 -> 8; value, schema and "
           "registry FAULTs  OK\n");
    return 0;
}

/* ══ C.b the tally phase end to end (short-window builds only) ═════════ */

static void pk12(uint8_t k[12], uint32_t pid, uint64_t eff) {
    k[0] = (uint8_t)(pid >> 24); k[1] = (uint8_t)(pid >> 16);
    k[2] = (uint8_t)(pid >> 8);  k[3] = (uint8_t)pid;
    for (int i = 0; i < 8; i++) k[4 + i] = (uint8_t)(eff >> (56 - 8 * i));
}

static int plant_prop(fixture_t *fx, uint32_t pid, uint64_t eff, uint64_t nv,
                      uint64_t ph, uint8_t who) {
    uint8_t k[12], pr[64], tx[64];
    pk12(k, pid, eff);
    memset(pr, who, 64);
    memset(tx, (uint8_t)(0x80 + who), 64);
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(fx->w->db,
            "INSERT INTO v2_gov_proposals (pkey, new_value, proposal_height, "
            "nonce, proposer, tx_hash, status) VALUES (?1, ?2, ?3, 9, ?4, "
            "?5, 2)", -1, &st, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_blob(st, 1, k, 12, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 2, (sqlite3_int64)nv);
    sqlite3_bind_int64(st, 3, (sqlite3_int64)ph);
    sqlite3_bind_blob(st, 4, pr, 64, SQLITE_TRANSIENT);
    sqlite3_bind_blob(st, 5, tx, 64, SQLITE_TRANSIENT);
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    return rc == SQLITE_DONE ? 0 : -1;
}

static int plant_vote(fixture_t *fx, uint32_t pid, uint64_t eff,
                      const uint8_t voter[64], int opt) {
    uint8_t k[76];
    pk12(k, pid, eff);
    memcpy(k + 12, voter, 64);
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(fx->w->db,
            "INSERT INTO v2_gov_votes (pkey, opt, vote_height) VALUES "
            "(?1, ?2, 30)", -1, &st, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_blob(st, 1, k, 76, SQLITE_TRANSIENT);
    sqlite3_bind_int(st, 2, opt);
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    return rc == SQLITE_DONE ? 0 : -1;
}

static long long prop_status(fixture_t *fx, uint32_t pid, uint64_t eff) {
    char sql[160];
    uint8_t k[12];
    pk12(k, pid, eff);
    snprintf(sql, sizeof(sql), "SELECT status FROM v2_gov_proposals WHERE "
             "hex(pkey) = '%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X'",
             k[0], k[1], k[2], k[3], k[4], k[5], k[6], k[7], k[8], k[9],
             k[10], k[11]);
    return q1(fx->w->db, sql);
}

static uint64_t skip_boundary_pair(uint64_t e) {
    /* param 23's rule (c): effective - 1 is not an epoch boundary */
    while (e != 0 && ((e - 1u) % E_LEN) == 0 && (e - 1u) != 0) e++;
    return e;
}

static int t_tally(void) {
    if (W_LEN > 200u || E_LEN > 30u) {
        printf("  C.b tally phase: SKIPPED — the voting window is %llu blocks "
               "(E = %llu): the window-45 short-epoch build runs it; NOT a "
               "pass\n", (unsigned long long)W_LEN,
               (unsigned long long)E_LEN);
        return 0;
    }
    fixture_t fx;
    const uint64_t T = 22u + W_LEN;             /* the tally block           */
    const uint64_t PH = T - W_LEN;              /* the proposals' height     */
    nodus_committee_member_t *mem = NULL;
    int ncm = 0;
    CHECK(T % E_LEN != 0 && (T - 1u) % E_LEN != 0,
          "the tally block is no epoch boundary (layout)");
    CHECK(fx_open(&fx, "tally", (uint64_t)DNAC_CFG_RULESET_GEN_SLASH_D,
                  (uint64_t)DNAC_CFG_RULESET_GEN_GOV_D) == 0,
          "seeded chain");
    if (apply_range(&fx, 1, T - 1u) != 0) {
        fx_close(&fx);
        CHECK(0, "blocks 1 .. T-1 commit (through the edge and the boundaries)");
    }
    CHECK(gen_of(fx.w) == (int)NODUS_RT_GEN_GOV, "generation 8 before T");
    if (nodus_committee_get_for_block_alloc(fx.w, T - 1u, &mem, &ncm) != 0 ||
        !mem || ncm < 1) {
        fx_close(&fx);
        CHECK(0, "the committee governing block T is readable");
    }
    uint8_t (*fps)[64] = calloc((size_t)ncm, sizeof(*fps));
    if (!fps) { free(mem); fx_close(&fx); CHECK(0, "alloc"); }
    for (int i = 0; i < ncm; i++)
        if (qgp_sha3_512(mem[i].pubkey, DNAC_PUBKEY_SIZE, fps[i]) != 0) {
            free(fps); free(mem); fx_close(&fx);
            CHECK(0, "seat fingerprint");
        }

    const uint64_t floor5 = T + 1u + nodus_chain_config_grace_for_param(5);
    const uint64_t floor4 = T + 1u +
        nodus_chain_config_grace_for_param((uint8_t)DNAC_CFG_TARGET_ACTIVE_COUNT);
    const uint64_t floor23 = T + 1u +
        nodus_chain_config_grace_for_param((uint8_t)DNAC_CFG_MLDSA_ACTIVE);
    const uint64_t effA = floor5 + 7u;                  /* passes            */
    const uint64_t eff4 = floor4 + 3u;                  /* voted down        */
    const uint64_t effF = T;                            /* below the floor   */
    const uint64_t e1 = skip_boundary_pair(floor23 + 3u);
    const uint64_t e2 = skip_boundary_pair(e1 + 20u);
    const uint64_t mld = (uint64_t)DNAC_CFG_MLDSA_ACTIVE_D;
    struct { uint32_t pid; uint64_t eff, nv; int opt; } P[] = {
        { 5u,  effA, 7u,   (int)DNAC_GOV_OPT_YES },
        { 4u,  eff4, 9u,   (int)DNAC_GOV_OPT_NO  },
        { 5u,  effF, 3u,   (int)DNAC_GOV_OPT_YES },
        { 23u, e1,   mld,  (int)DNAC_GOV_OPT_YES },
        { 23u, e2,   mld,  (int)DNAC_GOV_OPT_YES },
    };
    /* planted RIGHT BEFORE the tally block: a raw rooted-leg change between
     * two idle blocks would be refused by phase 8's untouched-domain guard;
     * the tally declares SYSTEM touched */
    for (size_t i = 0; i < sizeof(P) / sizeof(P[0]); i++) {
        if (plant_prop(&fx, P[i].pid, P[i].eff, P[i].nv, PH, (uint8_t)(i + 1)) != 0)
            { free(fps); free(mem); fx_close(&fx); CHECK(0, "plant proposal"); }
        for (int s = 0; s < ncm; s++)
            if (plant_vote(&fx, P[i].pid, P[i].eff, fps[s], P[i].opt) != 0)
                { free(fps); free(mem); fx_close(&fx); CHECK(0, "plant vote"); }
    }
    /* one that ends one block later: stays OPEN */
    if (plant_prop(&fx, 6u, floor5 + 40u, 5u, PH + 1u, 9) != 0)
        { free(fps); free(mem); fx_close(&fx); CHECK(0, "plant later proposal"); }
    free(fps);
    free(mem);

    if (apply_blk(&fx, T) != 0) { fx_close(&fx); CHECK(0, "the tally block commits"); }
    CHECK(prop_status(&fx, 5u, effA) == (long long)DNAC_GOV_STATUS_PASSED,
          "the passing settings proposal is PASSED");
    CHECK(prop_status(&fx, 4u, eff4) == (long long)DNAC_GOV_STATUS_REJECTED,
          "the voted-down proposal is REJECTED");
    CHECK(prop_status(&fx, 5u, effF) == (long long)DNAC_GOV_STATUS_FAILED,
          "a pass below the grace floor is FAILED");
    CHECK(prop_status(&fx, 23u, e1) == (long long)DNAC_GOV_STATUS_PASSED,
          "the lower proposal key of the single-use id passes");
    CHECK(prop_status(&fx, 23u, e2) == (long long)DNAC_GOV_STATUS_FAILED,
          "the higher one FAILS on the row written earlier in the same phase");
    CHECK(prop_status(&fx, 6u, floor5 + 40u) == (long long)DNAC_GOV_STATUS_OPEN,
          "a proposal that ends one block later stays OPEN");
    {
        char sql[200];
        snprintf(sql, sizeof(sql), "SELECT COUNT(*) FROM chain_config_history "
                 "WHERE param_id = 5 AND effective_block = %llu AND "
                 "new_value = 7 AND commit_block = %llu",
                 (unsigned long long)effA, (unsigned long long)T);
        CHECK(q1(fx.w->db, sql) == 1, "the PASSED proposal's history row");
        snprintf(sql, sizeof(sql), "SELECT COUNT(*) FROM chain_config_history "
                 "WHERE param_id = 23 AND commit_block = %llu AND "
                 "effective_block = %llu", (unsigned long long)T,
                 (unsigned long long)e1);
        CHECK(q1(fx.w->db, sql) == 1, "the param-23 row of the lower key");
    }
    CHECK(q1(fx.w->db, "SELECT COUNT(*) FROM chain_config_history WHERE "
                       "param_id = 23") == 1,
          "exactly ONE param-23 row (single use within the phase)");
    CHECK(q1(fx.w->db, "SELECT COUNT(*) FROM chain_config_history WHERE "
                       "param_id = 4 AND new_value = 9") == 0,
          "no history row for the REJECTED proposal");
    CHECK(q1(fx.w->db, "SELECT COUNT(*) FROM chain_config_history WHERE "
                       "param_id = 5 AND new_value = 3") == 0,
          "no history row for the FAILED proposal");
    CHECK(q1(fx.w->db, "SELECT COUNT(*) FROM v2_trie_dirty") == 0 &&
          q1(fx.w->db, "SELECT COUNT(*) FROM v2_trie_dirty2") == 0,
          "both dirty tables empty after the tally block");
    CHECK(leg_matches(fx.w, 14) && leg_matches(fx.w, 15) &&
          leg_matches(fx.w, 13), "legs 13 / 14 / 15 equal their recompute");
    CHECK(apply_blk(&fx, T + 1u) == 0, "the next block commits");
    fx_close(&fx);
    printf("  C.b tally phase: PASSED / REJECTED / FAILED, key order and "
           "single use in one phase  OK\n");
    return 0;
}

/* ══ C.c setting 28 defined by a row (storage-offline, package 5) ══════
 *
 * Plan docs/plans/approved/2026-12-25-storage-offline.md §5.6, build
 * conditions docs/plans/2026-12-25-storage-offline-build-conditions.md §3
 * "Package 5". Every expected value is written from them:
 *   "28 is defined at h" = a committed row of 28 with a value in [3, 72]
 *   has effective_block <= h, h the height of the block that is judged
 *   (the tally block T for a count), never h + 1.
 *   Not defined: chain-rule class (yes >= 2/3), single use (any row of 28
 *   fails a passed proposal), the value is not looked at.
 *   Defined: settings class (yes > no), the value is judged [3, 72], a row
 *   does not fail a further proposal.
 *
 * WHAT IT PROVES
 *  - t_fact28 (every build): the reader on a real S22 database at A - 1 and
 *    A, rows of 2 and 73 never define it, the latest row at or below h
 *    decides (rows planted as a fixture, in an order a chain could not
 *    reach, only to show the value test of the SAME read the storage rule
 *    uses).
 *  - t_tally28 (ONLY the window-45 short-epoch build; at the production
 *    window it prints SKIPPED — NOT a pass): the whole count on a real
 *    chain, one chain per case. The proposals and votes are planted right
 *    before the tally block T (as t_tally), the committee's every seat
 *    votes; a row of 28 is planted with effective A:
 *      A = T + 1 (count height A - 1, 28 still undefined): a unanimous
 *        proposal FAILS on single use, a 4-of-7-style split (yes > no,
 *        below 2/3) is REJECTED by the chain-rule class;
 *      A = T (count height A, defined): the same split PASSES (settings),
 *        a value of 2 and of 73 FAIL, 3 and 72 PASS, two proposals pass
 *        although a row exists, a unanimous no is REJECTED;
 *      A = T - 1 (count height A + 1): the same as A = T;
 *      a first row of 2 or of 73 (planted effective T - 3): 28 stays
 *        undefined and used up: unanimous FAILS (single use), the split is
 *        REJECTED;
 *      no row: the first proposal PASSES without its value being looked at
 *        (a value of 2), a second one of the same phase FAILS on the row
 *        written earlier in the phase, a split is REJECTED.
 *    Each case also counts the history rows of 28 and requires a row for
 *    exactly the PASSED proposals, written with commit_block = T.
 * HOW IT CAN PASS FALSELY
 *  - The planted votes and proposals are the table's rows, not the result
 *    of GOV_PROPOSE / GOV_VOTE items: the admission height is
 *    test_gov_vote.c's (hook with the ctx fact) and the harness's.
 *  - The split needs a committee where a proper subset has yes > no and
 *    below 2/3; the test requires one (a layout CHECK), and requires every
 *    case's PASSED / FAILED / REJECTED to differ between A = T + 1 and
 *    A = T for the SAME planted split.
 *  - A skip at the production window is printed, never a pass. */

static int vote_split(const nodus_committee_member_t *mem, int n,
                      unsigned *mask_out) {
    if (n < 3 || n > 20) return -1;
    uint64_t total = 0;
    for (int i = 0; i < n; i++) total += mem[i].power;
    for (unsigned m = 1; m < (1u << n) - 1u; m++) {
        uint64_t yes = 0;
        for (int i = 0; i < n; i++)
            if (m & (1u << i)) yes += mem[i].power;
        const uint64_t no = total - yes;
        if (yes > no && 3u * yes < 2u * total) {   /* settings yes, chain no */
            *mask_out = m;
            return 0;
        }
    }
    return -1;
}

typedef struct {
    uint64_t foff;      /* effective = floor + foff                      */
    uint64_t nv;        /* proposed value                                */
    int      kind;      /* 0 all yes, 1 split yes > no below 2/3, 2 all no */
    long long want;     /* the status the tally block must write         */
} p28_t;

static int t_fact28(void) {
    fixture_t fx;
    uint8_t d = 7;
    CHECK(fx_open(&fx, "f28", (uint64_t)DNAC_CFG_RULESET_GEN_SLASH_D,
                  (uint64_t)DNAC_CFG_RULESET_GEN_GOV_D) == 0, "seeded chain");
    CHECK(nodus_chain_config_storage_limit_defined(fx.w, 1000, &d) == 0 &&
          d == 0, "no row: undefined");
    /* a fixture order a chain could not reach: only the value test and
     * "latest row at or below h" of the one read are shown */
    CHECK(cc_row(fx.w, 28, 2, 100, 40) == 0, "row of 2");
    CHECK(cc_row(fx.w, 28, 73, 200, 41) == 0, "row of 73");
    CHECK(cc_row(fx.w, 28, 24, 300, 42) == 0, "row of 24");
    CHECK(cc_row(fx.w, 28, 3, 400, 43) == 0, "row of 3");
    const struct { uint64_t h; uint8_t want; } T[] = {
        {  99, 0 }, { 100, 0 }, { 199, 0 }, { 200, 0 }, { 299, 0 },
        { 300, 1 }, { 301, 1 }, { 399, 1 }, { 400, 1 }, { 5000, 1 },
    };
    for (size_t i = 0; i < sizeof(T) / sizeof(T[0]); i++) {
        d = 7;
        CHECK(nodus_chain_config_storage_limit_defined(fx.w, T[i].h, &d) == 0,
              "the fact is readable");
        CHECK(d == T[i].want, "the fact at the height");
    }
    CHECK(nodus_chain_config_storage_limit_defined(NULL, 300, &d) == -1,
          "a handle that cannot answer is a fault");
    fx_close(&fx);
    printf("  C.c fact 'setting 28 defined at h': A-1 / A, rows of 2 / 73 "
           "never define it  OK\n");
    return 0;
}

/* One chain, one tally block T. row_v = 0: no row of 28. Otherwise the row
 * (value row_v, effective T + row_delta) is planted before T. */
static int run28(const char *tag, uint64_t row_v, int64_t row_delta,
                 const p28_t *P, size_t np, long long want_rows) {
    fixture_t fx;
    const uint64_t T = 22u + W_LEN;
    const uint64_t PH = T - W_LEN;
    nodus_committee_member_t *mem = NULL;
    int ncm = 0;
    CHECK(T % E_LEN != 0 && (T - 1u) % E_LEN != 0,
          "the tally block is no epoch boundary (layout)");
    CHECK(fx_open(&fx, tag, (uint64_t)DNAC_CFG_RULESET_GEN_SLASH_D,
                  (uint64_t)DNAC_CFG_RULESET_GEN_GOV_D) == 0, "seeded chain");
    if (apply_range(&fx, 1, T - 1u) != 0) {
        fx_close(&fx);
        CHECK(0, "blocks 1 .. T-1 commit");
    }
    CHECK(gen_of(fx.w) == (int)NODUS_RT_GEN_GOV, "generation 8 before T");
    if (nodus_committee_get_for_block_alloc(fx.w, T - 1u, &mem, &ncm) != 0 ||
        !mem || ncm < 1) {
        fx_close(&fx);
        CHECK(0, "the committee governing block T is readable");
    }
    uint8_t (*fps)[64] = calloc((size_t)ncm, sizeof(*fps));
    if (!fps) { free(mem); fx_close(&fx); CHECK(0, "alloc"); }
    for (int i = 0; i < ncm; i++)
        if (qgp_sha3_512(mem[i].pubkey, DNAC_PUBKEY_SIZE, fps[i]) != 0) {
            free(fps); free(mem); fx_close(&fx);
            CHECK(0, "seat fingerprint");
        }
    unsigned mask = 0;
    if (vote_split(mem, ncm, &mask) != 0) {
        free(fps); free(mem); fx_close(&fx);
        CHECK(0, "the committee has a split with yes > no and yes < 2/3");
    }
    const uint64_t floor_h = T + 1u + nodus_chain_config_grace_for_param(28);
    if (row_v != 0) {
        const uint64_t A = (uint64_t)((int64_t)T + row_delta);
        if (cc_row(fx.w, 28, row_v, A, 50) != 0) {
            free(fps); free(mem); fx_close(&fx);
            CHECK(0, "plant the row of 28");
        }
    }
    for (size_t i = 0; i < np; i++) {
        const uint64_t eff = floor_h + P[i].foff;
        if (plant_prop(&fx, 28u, eff, P[i].nv, PH, (uint8_t)(i + 1)) != 0) {
            free(fps); free(mem); fx_close(&fx);
            CHECK(0, "plant proposal");
        }
        for (int s = 0; s < ncm; s++) {
            int opt;
            if (P[i].kind == 0)      opt = (int)DNAC_GOV_OPT_YES;
            else if (P[i].kind == 2) opt = (int)DNAC_GOV_OPT_NO;
            else opt = (mask & (1u << s)) ? (int)DNAC_GOV_OPT_YES
                                          : (int)DNAC_GOV_OPT_NO;
            if (plant_vote(&fx, 28u, eff, fps[s], opt) != 0) {
                free(fps); free(mem); fx_close(&fx);
                CHECK(0, "plant vote");
            }
        }
    }
    free(fps);
    free(mem);
    if (apply_blk(&fx, T) != 0) {
        fx_close(&fx);
        CHECK(0, "the tally block commits");
    }
    for (size_t i = 0; i < np; i++) {
        const uint64_t eff = floor_h + P[i].foff;
        char msg[160], sql[220];
        snprintf(msg, sizeof(msg), "%s: proposal %zu (value %llu, kind %d) "
                 "status", tag, i, (unsigned long long)P[i].nv, P[i].kind);
        if (prop_status(&fx, 28u, eff) != P[i].want) {
            fprintf(stderr, "%s: got %lld want %lld\n", msg,
                    prop_status(&fx, 28u, eff), P[i].want);
            fx_close(&fx);
            CHECK(0, msg);
        }
        snprintf(sql, sizeof(sql), "SELECT COUNT(*) FROM chain_config_history "
                 "WHERE param_id = 28 AND effective_block = %llu AND "
                 "new_value = %llu AND commit_block = %llu",
                 (unsigned long long)eff, (unsigned long long)P[i].nv,
                 (unsigned long long)T);
        const long long hr = q1(fx.w->db, sql);
        const long long want_hr =
            P[i].want == (long long)DNAC_GOV_STATUS_PASSED ? 1 : 0;
        if (hr != want_hr) {
            fx_close(&fx);
            CHECK(0, "a history row exists for exactly the PASSED proposals");
        }
    }
    if (q1(fx.w->db, "SELECT COUNT(*) FROM chain_config_history WHERE "
                     "param_id = 28") != want_rows) {
        fprintf(stderr, "%s: rows of 28 = %lld, want %lld\n", tag,
                q1(fx.w->db, "SELECT COUNT(*) FROM chain_config_history "
                             "WHERE param_id = 28"), want_rows);
        fx_close(&fx);
        CHECK(0, "the number of rows of 28 after the tally block");
    }
    CHECK(q1(fx.w->db, "SELECT COUNT(*) FROM v2_trie_dirty") == 0 &&
          q1(fx.w->db, "SELECT COUNT(*) FROM v2_trie_dirty2") == 0,
          "both dirty tables empty after the tally block");
    CHECK(leg_matches(fx.w, 14) && leg_matches(fx.w, 15) &&
          leg_matches(fx.w, 13), "legs 13 / 14 / 15 equal their recompute");
    CHECK(apply_blk(&fx, T + 1u) == 0, "the next block commits");
    fx_close(&fx);
    return 0;
}

static int t_tally28(void) {
    if (W_LEN > 200u || E_LEN > 30u) {
        printf("  C.c tally of setting 28: SKIPPED — the voting window is "
               "%llu blocks (E = %llu): the window-45 short-epoch build runs "
               "it; NOT a pass\n", (unsigned long long)W_LEN,
               (unsigned long long)E_LEN);
        return 0;
    }
    const long long PA = (long long)DNAC_GOV_STATUS_PASSED;
    const long long RE = (long long)DNAC_GOV_STATUS_REJECTED;
    const long long FA = (long long)DNAC_GOV_STATUS_FAILED;

    /* count height A - 1: the row is effective at T + 1 */
    {
        const p28_t P[] = {
            {  3, 24, 0, FA },    /* unanimous: single use fails it        */
            {  7, 24, 1, RE },    /* yes > no, below 2/3: chain-rule class */
        };
        if (run28("c28a1", 24, +1, P, 2, 1) != 0) return 1;
    }
    /* count height A: the row is effective at T */
    {
        const p28_t P[] = {
            {  3, 24, 1, PA },    /* the SAME split now passes (settings)  */
            {  7,  2, 0, FA },    /* value 2: refused at the re-judge      */
            { 11, 73, 0, FA },    /* value 73                              */
            { 15, 72, 1, PA },    /* a second pass although a row exists   */
            { 19, 24, 2, RE },    /* unanimous no                          */
            { 23,  3, 0, PA },    /* the lower bound of the range          */
        };
        if (run28("c28a", 24, 0, P, 6, 4) != 0) return 1;
    }
    /* count height A + 1 */
    {
        const p28_t P[] = {
            {  3, 24, 1, PA },
            {  7,  2, 0, FA },
        };
        if (run28("c28a2", 24, -1, P, 2, 2) != 0) return 1;
    }
    /* a first row outside [3, 72]: 28 stays undefined and used up */
    {
        static const uint64_t FIRST[] = { 2, 73 };
        for (size_t i = 0; i < 2; i++) {
            const p28_t P[] = {
                {  3, 24, 0, FA },
                {  7, 24, 1, RE },
            };
            if (run28(i == 0 ? "c28f2" : "c28f73", FIRST[i], -3, P, 2, 1) != 0)
                return 1;
        }
    }
    /* no row: the first vote is judged without its value, single use holds
     * inside the phase */
    {
        const p28_t P[] = {
            {  3,  2, 0, PA },    /* value 2 passes: it is not looked at   */
            {  7, 24, 0, FA },    /* the row written earlier in the phase  */
            { 11, 24, 1, RE },
        };
        if (run28("c28n", 0, 0, P, 3, 1) != 0) return 1;
    }
    printf("  C.c tally of setting 28: A - 1 undefined (2/3, single use), "
           "A and A + 1 defined (yes > no, value judged), first row of 2 / 73 "
           "stays undefined  OK\n");
    return 0;
}

/* ══ C.d the lagging-binary stop ═══════════════════════════════════════ */

#ifdef DNAC_TEST_KNOWS_ID_29
#define KNOWS29 1
#else
#define KNOWS29 0
#endif

static int t_unknown_stop(void) {
    fixture_t fx;
    const uint64_t h = A8 + 3u;                 /* a block under generation 8 */
    CHECK(fx_open(&fx, "stop", (uint64_t)DNAC_CFG_RULESET_GEN_SLASH_D,
                  (uint64_t)DNAC_CFG_RULESET_GEN_GOV_D) == 0, "seeded chain");
    if (apply_range(&fx, 1, h - 1u) != 0) { fx_close(&fx); CHECK(0, "ramp"); }
    CHECK(gen_of(fx.w) == (int)NODUS_RT_GEN_GOV, "generation 8");
    CHECK(cc_row(fx.w, 29, 1, h + 1u, 21) == 0, "a param-29 row due at h + 1");
    if (!KNOWS29) {
        CHECK(fault_blk(&fx, h, "UPDATE REQUIRED") == 0,
              "an unknown id due at h + 1 makes block h a node FAULT");
    } else {
        blk_t *bx = calloc(1, sizeof(*bx));
        CHECK(bx != NULL && build_block(&fx, bx, h) == 0, "build");
        (void)v2x_cmt_apply(fx.w, &bx->b);
        /* the id is known to this build: any refusal is not the stop */
        const int stopped = strstr(bx->b.out_reason, "UPDATE REQUIRED") != NULL;
        free(bx);
        CHECK(!stopped, "a KNOWN id due at h + 1 does not trigger the stop");
    }
    fx_close(&fx);

    /* id 28 (the storage-offline setting) is KNOWN to this build, ordinary
     * or id-29: a row of it due at h + 1 never triggers the stop */
    CHECK(fx_open(&fx, "stop28", (uint64_t)DNAC_CFG_RULESET_GEN_SLASH_D,
                  (uint64_t)DNAC_CFG_RULESET_GEN_GOV_D) == 0, "seeded chain");
    if (apply_range(&fx, 1, h - 1u) != 0) { fx_close(&fx); CHECK(0, "ramp"); }
    CHECK(cc_row(fx.w, 28, 24, h + 1u, 23) == 0, "a param-28 row due at h + 1");
    {
        blk_t *bx = calloc(1, sizeof(*bx));
        CHECK(bx != NULL && build_block(&fx, bx, h) == 0, "build");
        (void)v2x_cmt_apply(fx.w, &bx->b);
        const int stopped = strstr(bx->b.out_reason, "UPDATE REQUIRED") != NULL;
        free(bx);
        CHECK(!stopped, "a row of the KNOWN id 28 due at h + 1 does not stop "
                        "block h");
    }
    fx_close(&fx);

    /* the control: the row one block further out does not stop block h */
    CHECK(fx_open(&fx, "stop2", (uint64_t)DNAC_CFG_RULESET_GEN_SLASH_D,
                  (uint64_t)DNAC_CFG_RULESET_GEN_GOV_D) == 0, "seeded chain");
    if (apply_range(&fx, 1, h - 1u) != 0) { fx_close(&fx); CHECK(0, "ramp"); }
    CHECK(cc_row(fx.w, 29, 1, h + 2u, 22) == 0, "a param-29 row due at h + 2");
    {
        blk_t *bx = calloc(1, sizeof(*bx));
        CHECK(bx != NULL && build_block(&fx, bx, h) == 0, "build");
        (void)v2x_cmt_apply(fx.w, &bx->b);
        const int stopped = strstr(bx->b.out_reason, "UPDATE REQUIRED") != NULL;
        free(bx);
        CHECK(!stopped, "a row due at h + 2 does not stop block h");
    }
    fx_close(&fx);
    printf("  C.d lagging-binary stop (%s build): unknown id due at h+1 "
           "stops, h+2 and a known id do not  OK\n",
           KNOWS29 ? "id-29" : "ordinary");
    return 0;
}

/* ══ R. the 0x71 responder gate ════════════════════════════════════════ */

#define N_KEYS ((int)DNAC_COMMITTEE_SIZE)
#define GEN_TIME_MS 1767225600000ULL

typedef struct {
    uint8_t pk[QGP_DSA87_PUBLICKEYBYTES];
    uint8_t sk[QGP_DSA87_SECRETKEYBYTES];
    uint8_t voter[32];
} keyset_t;

static keyset_t g_ks[N_KEYS + 1];

static int make_keys(void) {
    for (int i = 0; i < N_KEYS + 1; i++) {
        uint8_t seed[32], full[64];
        memset(seed, (uint8_t)(0x40 + i), sizeof(seed));
        if (qgp_dsa87_keypair_derand(g_ks[i].pk, g_ks[i].sk, seed) != 0)
            return -1;
        if (qgp_sha3_512(g_ks[i].pk, QGP_DSA87_PUBLICKEYBYTES, full) != 0)
            return -1;
        memcpy(g_ks[i].voter, full, 32);
    }
    return 0;
}

typedef struct {
    nodus_v2_gen_config_t *cfg;
    nodus_v2_gen_alloc_t  *allocs;
} cfgbox_t;

static void cfg_free(cfgbox_t *b) {
    if (b) { free(b->cfg); free(b->allocs); memset(b, 0, sizeof(*b)); }
}

/* test_cc_appr.c's cfg_make_v3_real, retyped (this tree's per-file fixture
 * convention) */
static int cfg_make_v3_real(cfgbox_t *b) {
    nodus_v2_gen_config_t *c;
    memset(b, 0, sizeof(*b));
    b->cfg    = calloc(1, sizeof(*b->cfg));
    b->allocs = calloc(1, sizeof(*b->allocs));
    if (!b->cfg || !b->allocs) { cfg_free(b); return -1; }
    c = b->cfg;
    c->config_version        = NODUS_V2_GEN_CONFIG_VERSION_V3;
    c->total_supply_raw      = DNAC_DEFAULT_TOTAL_SUPPLY;
    c->epoch_length          = (uint64_t)DNAC_EPOCH_LENGTH;
    c->blocks_per_year       = (uint64_t)DNAC_BLOCKS_PER_YEAR;
    c->decimal_unit          = (uint64_t)DNAC_DECIMAL_UNIT;
    c->inflation_start_block = 0ULL;
    c->claim_start_height    = 0;
    c->claim_end_height      = UINT64_MAX;
    c->n_validators          = (uint16_t)N_KEYS;
    for (uint16_t k = 0; k < (uint16_t)N_KEYS; k++) {
        nodus_v2_gen_validator_t *v = &c->validators[k];
        memcpy(v->pubkey, g_ks[k].pk, DNAC_PUBKEY_SIZE);
        for (size_t bb = 0; bb < DNAC_PUBKEY_SIZE; bb++)
            v->unstake_destination_pubkey[bb] = (uint8_t)(v->pubkey[bb] ^ 0x5A);
        {
            static const char hexd[] = "0123456789abcdef";
            uint8_t d[64];
            qgp_sha3_512(v->unstake_destination_pubkey, DNAC_PUBKEY_SIZE, d);
            for (int i = 0; i < 64; i++) {
                v->unstake_destination_fp[2 * i]     = (uint8_t)hexd[d[i] >> 4];
                v->unstake_destination_fp[2 * i + 1] = (uint8_t)hexd[d[i] & 0x0F];
            }
            v->unstake_destination_fp[128] = 0;
        }
        memset(v->unstake_destination_pubkey, 0, DNAC_PUBKEY_SIZE);
        v->self_stake     = DNAC_SELF_STAKE_AMOUNT;
        v->commission_bps = (uint16_t)(100 * (k + 1));
    }
    memset(b->allocs[0].source_id, 0, sizeof(b->allocs[0].source_id));
    b->allocs[0].source_id[0] = 0x30;
    qgp_sha3_512(g_ks[0].pk, DNAC_PUBKEY_SIZE, b->allocs[0].dest_binding);
    b->allocs[0].amount = 93000000000000000ULL;
    c->n_allocs = 1;
    c->allocs   = b->allocs;
    if (nodus_witness_v2_gen_v3_defaults(c) != 0) { cfg_free(b); return -1; }
    c->reward_pool_initial = 0;
    c->genesis_time_ms = GEN_TIME_MS;
    c->initial_height  = 1;
    if (nodus_witness_v2_gen_v3_fill_comet_rows(c) != 0) { cfg_free(b); return -1; }
    return 0;
}

typedef struct {
    nodus_witness_t *w;
    nodus_server_t  *srv;
    nodus_witness_host_t host;
    cfgbox_t         box;
    char             dir[128];
    uint8_t          chain32[32];
} gfx_t;

static int gfx_open(gfx_t *g, const char *tag) {
    char path[600];
    memset(g, 0, sizeof(*g));
    if (cfg_make_v3_real(&g->box) != 0) return -1;
    if (nodus_witness_v2_gen_v3_validate(g->box.cfg) != 0) return -1;
    snprintf(g->dir, sizeof(g->dir), "/tmp/test_gov_phases_r_%s_XXXXXX", tag);
    if (!mkdtemp(g->dir)) return -1;
    if (nodus_witness_v2_gen_derive_v3(g->dir, g->box.cfg, g->chain32) != 0)
        return -1;
    {
        char hex[33];
        for (int i = 0; i < 16; i++) snprintf(hex + 2 * i, 3, "%02x", g->chain32[i]);
        hex[32] = '\0';
        snprintf(path, sizeof(path), "%s/witness_%s.db", g->dir, hex);
    }
    g->w   = calloc(1, sizeof(*g->w));
    g->srv = calloc(1, sizeof(*g->srv));
    if (!g->w || !g->srv) return -1;
    if (sqlite3_open_v2(path, &g->w->db, SQLITE_OPEN_READWRITE, NULL) != SQLITE_OK)
        return -1;
    snprintf(g->w->data_path, sizeof(g->w->data_path), "%s", g->dir);
    g->w->cached_committee_epoch_start = UINT64_MAX;
    g->w->v2_successor     = true;
    g->w->v2_ingress_armed = true;
    memcpy(g->w->v2_chain32, g->chain32, 32);
    memcpy(g->srv->identity.pk.bytes, g_ks[0].pk, NODUS_PK_BYTES);
    memcpy(g->srv->identity.sk.bytes, g_ks[0].sk, QGP_DSA87_SECRETKEYBYTES);
    memcpy(g->srv->identity.node_id.bytes, g_ks[0].voter, 32);
    nodus_server_witness_host(g->srv, &g->host);
    g->w->host = &g->host;
    memcpy(g->w->my_id, g_ks[0].voter, 32);
    return 0;
}

static void gfx_close(gfx_t *g) {
    if (g->w) {
        if (g->w->db) sqlite3_close(g->w->db);
        free(g->w);
        g->w = NULL;
    }
    free(g->srv); g->srv = NULL;
    cfg_free(&g->box);
    {
        char cmd[300];
        snprintf(cmd, sizeof(cmd), "rm -rf '%s'", g->dir);
        if (system(cmd) != 0) { /* best effort */ }
    }
}

static void bind_identity(gfx_t *g, int k) {
    memcpy(g->srv->identity.pk.bytes, g_ks[k].pk, NODUS_PK_BYTES);
    memcpy(g->srv->identity.sk.bytes, g_ks[k].sk, QGP_DSA87_SECRETKEYBYTES);
    memcpy(g->srv->identity.node_id.bytes, g_ks[k].voter, 32);
    memcpy(g->w->my_id, g_ks[k].voter, 32);
}

#define CC_CALL_LEN 41u

typedef struct {
    uint8_t *bytes;
    size_t   len;
    dna_env_leg_in_t  leg;
    dna_env_in_t      env_in;
    dna_env_leg_ctx_t lctx;
    uint8_t call[CC_CALL_LEN];
    uint8_t *auth;
} pre_env_t;

static void pre_env_free(pre_env_t *e) {
    if (!e) return;
    free(e->bytes);
    free(e->auth);
    memset(e, 0, sizeof(*e));
}

/* test_cc_appr.c's pre_env_build, kind 2, ONE approval slot */
static int pre_env_build(nodus_witness_t *w, uint64_t tip, uint8_t param_id,
                         uint64_t new_value, uint64_t effective,
                         uint64_t valid_before, pre_env_t *out,
                         dna_env_preflight_t *pf) {
    dna_domain_manifest_t sys_man;
    memset(out, 0, sizeof(*out));
    if (nodus_witness_domreg_get(w, DNA_DOMAIN_SYSTEM, NULL, &sys_man, NULL) != 0)
        return -1;
    nodus_cc_call_encode(out->call, param_id, new_value, effective, 1u,
                         tip > 0 ? tip : 1u, valid_before);
    size_t auth_len = 1 + NODUS_RT_AUTH_SIGNER_LEN + 2 +
                      (size_t)1 * NODUS_RT_AUTH_APPROVAL_LEN;
    out->auth = calloc(1, auth_len);
    if (!out->auth) return -1;
    out->leg.hdr.domain_id            = DNA_DOMAIN_SYSTEM;
    out->leg.hdr.runtime_op           = DNA_SYSRULE_CHAIN_CONFIG;
    out->leg.hdr.ruleset_version      = sys_man.ruleset_version;
    out->leg.hdr.access_mode          = DNA_ENV_ACCESS_INVOKE;
    out->leg.hdr.auth_kind            = NODUS_RT_AUTHKIND_DSA87_CC_V1;
    out->leg.hdr.call_len             = CC_CALL_LEN;
    out->leg.hdr.auth_len             = (uint32_t)auth_len;
    out->leg.hdr.res_max_effects      = 4;
    out->leg.hdr.res_max_effect_bytes = 4096;
    out->leg.call_data = out->call;
    out->leg.auth_data = out->auth;
    out->env_in.expiry_height       = 0;
    out->env_in.fee_amount          = 0;
    out->env_in.res_max_total_units = 200000;
    out->env_in.leg_count           = 1;
    out->env_in.legs                = &out->leg;
    if (dna_env_encoded_size(&out->leg, 1, &out->len) != 0) return -1;
    out->bytes = malloc(out->len);
    if (!out->bytes) return -1;
    out->lctx.domain_id       = DNA_DOMAIN_SYSTEM;
    out->lctx.ruleset_version = sys_man.ruleset_version;
    memcpy(out->lctx.ruleset_hash, sys_man.ruleset_hash, 64);
    size_t used = 0;
    if (dna_env_encode(&out->env_in, out->bytes, out->len, &used) != 0 ||
        used != out->len)
        return -1;
    if (dna_env_preflight(out->bytes, out->len, w->v2_chain32, tip + 1,
                          &out->lctx, 1, pf) != DNA_ENV_PF_OK)
        return -1;
    return 0;
}

/* One ask through the responder. `gen8`: switch the registry 1 -> 8 first;
 * `act`: the param-27 activation row (effective = tip). Returns 0 and sets
 * *signed_out (1 signed / 0 refused) and the refusal text in `reason`. */
/* storage-offline rule (plan §5.6): when non-zero, gate_ask first plants a
 * committed row of param 28 with this value, effective at height 1 (so it is
 * IN EFFECT at every height the ask judges: "after A"). The responder never
 * reads it — the committee-approved path refuses 28 whether or not setting
 * 28 is defined. */
static uint64_t g_gate_row28 = 0;

static int gate_ask(const char *tag, int gen8, int act, uint8_t param,
                    uint64_t value, uint64_t eff_delta, int *signed_out,
                    char *reason, size_t reason_cap) {
    gfx_t g;
    dna_env_preflight_t pf1;
    pre_env_t env;
    uint64_t tip = 0;
    int rc = -1;
    memset(&env, 0, sizeof(env));
    const char *step = "fixture open";
    if (gfx_open(&g, tag) != 0) { fprintf(stderr, "gate_ask %s: %s failed\n", tag, step); return -1; }
    step = "tip read";
    if (nodus_witness_v2_tip_height(g.w, &tip) != 0) goto out;
    if (g_gate_row28 != 0) {
        step = "row of setting 28";
        if (cc_row(g.w, 28, g_gate_row28, 1, 77) != 0) goto out;
    }
    if (gen8) {
        step = "registry switch 1 -> 8";
        if (run_sql(g.w->db, "BEGIN IMMEDIATE") != 0 ||
            nodus_witness_domreg_generation_switch(g.w, 1u, NODUS_RT_GEN_GOV)
                != 0 ||
            run_sql(g.w->db, "COMMIT") != 0)
            goto out;
        if (act) {
            sqlite3_stmt *st = NULL;
            step = "activation row";
            if (sqlite3_prepare_v2(g.w->db,
                    "INSERT INTO chain_config_history (param_id, new_value, "
                    "effective_block, commit_block, tx_hash, proposal_nonce, "
                    "created_at_unix) VALUES (27, ?1, ?2, 1, zeroblob(64), "
                    "73, 0)", -1, &st, NULL) != SQLITE_OK)
                goto out;
            sqlite3_bind_int64(st, 1, (sqlite3_int64)DNAC_CFG_RULESET_GEN_GOV_D);
            /* A(HF-11) = tip + 1: the gate fails closed on an activation
             * height of 0 (nodus_cc_transition_rules), and a fixture tip can
             * be 0 */
            sqlite3_bind_int64(st, 2, (sqlite3_int64)(tip + 1u));
            if (sqlite3_step(st) != SQLITE_DONE) { sqlite3_finalize(st); goto out; }
            sqlite3_finalize(st);
            g.w->chain_config_cache_warm = false;
        }
    }
    {
        const uint64_t eff = tip + 1u + eff_delta;
        step = "pass-1 envelope build";
        if (pre_env_build(g.w, tip, param, value, eff, eff + 100000u, &env,
                          &pf1) != 0)
            goto out;
        uint8_t *p = env.auth;
        p[0] = 1;
        memcpy(p + 1, g_ks[0].pk, DNAC_PUBKEY_SIZE);
        size_t sl = 0;
        step = "submitter signature";
        if (qgp_dsa87_sign(p + 1 + DNAC_PUBKEY_SIZE, &sl, pf1.auth_digest[0],
                           64, g_ks[0].sk) != 0)
            goto out;
        p += 1 + NODUS_RT_AUTH_SIGNER_LEN;
        p[0] = 0;
        p[1] = 1;
    }
    bind_identity(&g, 1);
    {
        nodus_t3_cc_appr_rsp_t rsp;
        nodus_t3_cc_appr_req_t req;
        memset(&rsp, 0, sizeof(rsp));
        req.e = env.bytes;
        req.e_len = env.len;
        int arc = nodus_witness_cc_appr_answer(g.w, g_ks[0].voter, true, &req,
                                               &rsp);
        step = "responder answer";
        if (arc != 0 && arc != 1) {
            fprintf(stderr, "gate_ask %s: the responder answered %d (dropped "
                    "or bad arguments), reason '%s'\n", tag, arc, rsp.reason);
            goto out;
        }
        *signed_out = arc == 1 && rsp.ok;
        snprintf(reason, reason_cap, "%s", rsp.reason);
        fprintf(stderr, "gate_ask %s: tip %llu, answer %d, signed %d, "
                "reason '%s'\n", tag, (unsigned long long)tip, arc,
                *signed_out, rsp.reason);
        rc = 0;
    }
out:
    if (rc != 0)
        fprintf(stderr, "gate_ask %s: step '%s' failed\n", tag, step);
    pre_env_free(&env);
    gfx_close(&g);
    return rc;
}

static int t_responder_gate(void) {
    char why[256];
    int sg = -1;
    const uint64_t B = (uint64_t)DNAC_GOV_MAX_AHEAD_BLOCKS;
    CHECK(make_keys() == 0, "committee keys");

    /* below generation 8 nothing is gated: id 5 signs, id 29 (unknown) is
     * refused by the scalar rule — NOT by the transition text; id 28 (known,
     * value 1 outside its range [3, 72]) is refused by the scalar rule too */
    CHECK(gate_ask("g1_5", 0, 0, 5, 121, 200000, &sg, why, sizeof(why)) == 0 &&
          sg == 1, "generation 1: the id-5 proposal is signed (unchanged)");
    CHECK(gate_ask("g1_29", 0, 0, 29, 1, 200000, &sg, why, sizeof(why)) == 0 &&
          sg == 0 && strstr(why, "HF-11 transition") == NULL,
          "generation 1: id 29 is refused, and not by the transition gate");
    CHECK(gate_ask("g1_28", 0, 0, 28, 1, 200000, &sg, why, sizeof(why)) == 0 &&
          sg == 0 && strstr(why, "HF-11 transition") == NULL,
          "generation 1: id 28 with value 1 is refused by the scalar range, "
          "not by the transition gate");
    /* generation 8 with the activation row */
    CHECK(gate_ask("g8_5", 1, 1, 5, 121, 200000, &sg, why, sizeof(why)) == 0 &&
          sg == 1, "generation 8 + activation row: id 5 is signed");
    CHECK(gate_ask("g8_28", 1, 1, 28, 1, 200000, &sg, why, sizeof(why)) == 0 &&
          sg == 0 && strstr(why, "HF-11 transition") != NULL,
          "generation 8: id 28, which this build knows but the generation "
          "does not define (highest 27), is refused by the transition gate");
    CHECK(gate_ask("g8_29", 1, 1, 29, 1, 200000, &sg, why, sizeof(why)) == 0 &&
          sg == 0 && strstr(why, "HF-11 transition") != NULL,
          "generation 8: an id above the generation's highest (29) is "
          "refused by the transition gate");
    CHECK(gate_ask("g8_noact", 1, 0, 5, 121, 200000, &sg, why, sizeof(why))
              == 0 && sg == 0 && strstr(why, "HF-11 transition") != NULL,
          "generation 8 without the activation row: fail closed");
    CHECK(gate_ask("g8_far", 1, 1, 5, 121, B + 1u, &sg, why, sizeof(why)) == 0 &&
          sg == 0 && strstr(why, "HF-11 transition") != NULL,
          "generation 8: an effective height above h + B is refused");
    CHECK(gate_ask("g1_far", 0, 0, 5, 121, B + 1u, &sg, why, sizeof(why)) == 0 &&
          sg == 1, "generation 1: the same far effective height is signed "
                   "(the bound B starts at generation 8)");
    /* storage-offline rule (plan §5.6): the committee-approved path refuses
     * 28 with an IN-RANGE value (24, which the scalar rule accepts) both
     * before and after a row of 28 is in effect. Generation 8: by the
     * transition gate; generation 1, where the gate is off: by the stateful
     * rule ("stateful rules rejected"), which the responder fills WITHOUT
     * the fact "28 is defined". The control above (id 5 signs at generation
     * 1 and 8) shows the refusals come from id 28. */
    for (int row = 0; row <= 1; row++) {
        g_gate_row28 = row ? 24u : 0u;
        CHECK(gate_ask(row ? "g1_28rowv" : "g1_28v", 0, 0, 28, 24, 200000,
                       &sg, why, sizeof(why)) == 0 && sg == 0 &&
              strstr(why, "HF-11 transition") == NULL &&
              strstr(why, "stateful rules rejected") != NULL,
              "generation 1: id 28 with value 24 is refused by the stateful "
              "rule, with or without a row of 28");
        CHECK(gate_ask(row ? "g8_28rowv" : "g8_28v", 1, 1, 28, 24, 200000,
                       &sg, why, sizeof(why)) == 0 && sg == 0 &&
              strstr(why, "HF-11 transition") != NULL,
              "generation 8: id 28 with value 24 is refused by the "
              "transition gate, with or without a row of 28");
    }
    g_gate_row28 = 0;
    printf("  R. 0x71 responder gate: id above the generation's highest, "
           "missing activation, bound B; below generation 8 unchanged  OK\n");
    return 0;
}

int main(void) {
    printf("test_gov_phases (epoch length %u, window %u%s)\n",
           (unsigned)E_LEN, (unsigned)W_LEN,
           KNOWS29 ? ", id-29 build" : "");
    if (t_migration() != 0) return 1;
    if (t_edge() != 0) return 1;
    if (t_tally() != 0) return 1;
    if (t_fact28() != 0) return 1;
    if (t_tally28() != 0) return 1;
    if (t_unknown_stop() != 0) return 1;
    if (t_responder_gate() != 0) return 1;
    printf("ALL PASSED (%d checks)\n", g_checks);
    return 0;
}
