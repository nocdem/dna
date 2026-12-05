/**
 * @file nodus/tests/test_v2_slash_chain.c
 * @brief HF-10 WP3 (plan docs/plans/approved/2026-12-04-hf10.md §6.3, §6.6,
 *        §15 row T-3, the rows test_v2_slash.c cannot reach): step 1d of the
 *        epoch boundary over REAL boundary state on a generation-6 chain —
 *        the cut inside the real boundary, the snapshot built for the next
 *        epoch, the supply equation, and the case where every member is
 *        slashed.
 *
 * ── WHAT IT PROVES ──────────────────────────────────────────────────────
 *  The seeded version-3 chain climbs the HF-9 ladder to generation 6 (the
 *  test_hf9_edge fixture: params 9 / 14 / 18 / 22 / 24 planted, edges in
 *  blocks 3 .. A-1), is driven with full-committee COMMIT votes to block
 *  E - 1, and the FIRST boundary E is then run by hand inside a
 *  transaction with the generation handed in (nodus_witness_v2_epoch_
 *  boundary_apply_gen: generation 7 has no compiled registry entry before
 *  HF-10 WP4 / WP7), then rolled back:
 *   S1. A slash record due at E for genesis validator 0 (power share 1/8):
 *       the real boundary cuts 38.5 % of its self-stake (the amount is
 *       recomputed here with this test's own 128-bit arithmetic), moves it
 *       to the reward pool, sets AUTO_RETIRED and takes active_count down
 *       once; the snapshot the boundary freezes for epoch 2E has six
 *       entries and not the offender, the snapshot of epoch E (frozen at
 *       genesis) still has seven and the offender among them (R18); the
 *       supply equation balances (nodus_witness_v2_supply_check); the
 *       boundary result reports one cut and CORE touched input > 0.
 *   S2. A record due at E for EVERY validator: the next snapshot would be
 *       empty, the boundary returns -2 (the block fails on every node, R23).
 *   S3. The same record under the PRODUCTION entry (generation read from
 *       the registry = 6): nothing is cut, the record stays status 1, the
 *       result reports no cut — the gate on a chain that exists today.
 *  Every case ends in ROLLBACK and asserts the state came back.
 *
 * ── FLAGS / ENVIRONMENT ─────────────────────────────────────────────────
 *  register_witness_test; EVM builds only (the ladder reaches the EVM
 *  generation). The epoch length is the compiled DNAC_EPOCH_LENGTH (default
 *  720; the short-epoch run is the whole-build flag -DDNAC_EPOCH_LENGTH=15,
 *  where the ladder's A is 13 and the first boundary 15 = A + 2).
 *
 * ── LEAVES BEHIND ───────────────────────────────────────────────────────
 *  /tmp/test_v2_slash_chain_XXXXXX, removed on exit (a crash leaves one).
 *
 * ── HOW IT CAN FALSELY PASS OR SKIP ─────────────────────────────────────
 *  - The record is planted by SQL (the table is exercised by test_v2_slash
 *    through the real writer); the boundary reads it as it reads a real one.
 *  - Generation 7's roots (SYS v8, the L11 / L12 trie legs of this chain)
 *    are not exercised: the chain's registry is generation 6 and the second
 *    capture gate is 0, so the planted rows capture no trie key.
 *  - NOT covered here (needs a seeded committee with a non-ACTIVE row or a
 *    chain with 128 + 128 graduation candidates): the offender that is not
 *    an entry of snapshot(X) graduating at X with the REMAINING bond, the
 *    256-candidate scan bound hit exactly, and a 100 % cut graduating a
 *    zero-amount bond coin. They are listed in the WP3 report.
 */

#include "witness/nodus_witness.h"
#include "witness/nodus_witness_db.h"
#include "witness/nodus_witness_v2_apply.h"
#include "witness/nodus_witness_v2_claims.h"
#include "witness/nodus_witness_v2_epoch.h"
#include "witness/nodus_witness_v2_schema.h"
#include "witness/nodus_witness_v2_slash.h"
#include "witness/nodus_witness_runtime.h"
#include "witness/nodus_witness_validator.h"
#include "dnac/dnac.h"
#include "dnac/cmt_pb.h"
#include "crypto/hash/qgp_sha3.h"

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
        return 1; \
    } \
    g_checks++; \
} while (0)

static int g_checks = 0;

#define E_LEN ((uint64_t)DNAC_EPOCH_LENGTH)
#define S32   ((uint64_t)1 << 32)

/* the ladder of test_hf9_edge.c (params 9 / 14 / 18 / 22 / 24 at these
 * blocks); A = 14 above E = 16, 13 at the short-epoch setting */
#define H9 3u
#define HE 5u
#define HS 8u
#define H5 11u
#define HA (E_LEN > 16u ? 14u : 13u)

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

static int fx_open(fixture_t *fx) {
    memset(fx, 0, sizeof(*fx));
    fx->w = calloc(1, sizeof(*fx->w));      /* multi-MB — ALWAYS heap */
    if (!fx->w) return -1;
    snprintf(fx->dir, sizeof(fx->dir), "/tmp/test_v2_slash_chain_XXXXXX");
    if (!mkdtemp(fx->dir)) { free(fx->w); fx->w = NULL; return -1; }
    snprintf(fx->w->data_path, sizeof(fx->w->data_path), "%s", fx->dir);
    memset(fx->chain16, 0x5D, sizeof(fx->chain16));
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
    if (v2x_seed_genesis(fx->w, fx->chain16, 0, NULL, 0, NULL) != 0)
        return -1;
    return nodus_witness_v2_chain_id(fx->w, fx->chain32);
}

/* One block at `h` with a COMMIT vote from every ACTIVE validator (the
 * test_v2_epoch fx_block shape: without it Rule N would retire the set). */
static int apply_voted(fixture_t *fx, uint64_t h) {
    nodus_v2_block_t b;
    uint8_t  addrs[16][32];
    int32_t  flags[16];
    size_t   n = 0;
    memset(&b, 0, sizeof(b));
    b.global_height = h;
    b.epoch = nodus_v2_epoch_for_height(h);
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
            memcpy(addrs[n], full, 32);
            flags[n] = CMT_PB_BLOCK_ID_FLAG_COMMIT;
            n++;
        }
        sqlite3_finalize(st);
        if (n) {
            b.cmt.votes_address = (const uint8_t (*)[32])addrs;
            b.cmt.votes_block_id_flag = flags;
            b.cmt.votes_len = n;
        }
    }
    return v2x_cmt_apply_ok(fx->w, &b);
}

typedef struct {
    uint8_t  vid[64];
    uint8_t  pk[DNAC_PUBKEY_SIZE];
    uint64_t stake;
} val_t;

static int load_vals(fixture_t *fx, val_t *out, size_t cap, size_t *n_out) {
    sqlite3_stmt *st = NULL;
    size_t n = 0;
    if (sqlite3_prepare_v2(fx->w->db,
            "SELECT pubkey_hash, pubkey, self_stake FROM validators "
            "ORDER BY pubkey_hash ASC", -1, &st, NULL) != SQLITE_OK)
        return -1;
    while (sqlite3_step(st) == SQLITE_ROW) {
        if (n >= cap || sqlite3_column_bytes(st, 0) != 64 ||
            sqlite3_column_bytes(st, 1) != DNAC_PUBKEY_SIZE) {
            sqlite3_finalize(st);
            return -1;
        }
        memcpy(out[n].vid, sqlite3_column_blob(st, 0), 64);
        memcpy(out[n].pk, sqlite3_column_blob(st, 1), DNAC_PUBKEY_SIZE);
        out[n].stake = (uint64_t)sqlite3_column_int64(st, 2);
        n++;
    }
    sqlite3_finalize(st);
    *n_out = n;
    return 0;
}

static int plant(fixture_t *fx, const uint8_t vid[64], uint64_t x,
                 uint64_t q) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(fx->w->db,
            "INSERT INTO v2_slash_record (validator_id, kind, "
            "infraction_height, evidence_block, cut_boundary, q, status, "
            "cut_source, cut_amount) VALUES (?1, 1, 1, 2, ?2, ?3, 1, 0, 0)",
            -1, &st, NULL) != SQLITE_OK) return -1;
    sqlite3_bind_blob(st, 1, vid, 64, SQLITE_STATIC);
    sqlite3_bind_int64(st, 2, (sqlite3_int64)x);
    sqlite3_bind_int64(st, 3, (sqlite3_int64)q);
    int ok = sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return ok ? 0 : -1;
}

static int snap_has_key(const dna_vset_snapshot_t *s, const uint8_t *pk) {
    for (size_t i = 0; i < (size_t)s->active_count; i++)
        if (memcmp(s->entries[i].pubkey, pk, DNAC_PUBKEY_SIZE) == 0) return 1;
    return 0;
}

static int test_boundary(void) {
    fixture_t fx;
    CHECK(E_LEN > HA + 1u, "the ladder fits below the first boundary");
    CHECK(fx_open(&fx) == 0, "seeded generation-6 ladder chain");
    for (uint64_t h = 1; h < E_LEN; h++) {
        if (apply_voted(&fx, h) != 0) {
            fprintf(stderr, "block %llu failed\n", (unsigned long long)h);
            fx_close(&fx);
            CHECK(0, "blocks 1 .. E-1 commit");
        }
    }
    uint32_t gen = 0;
    CHECK(nodus_witness_v2_key_generation(fx.w, &gen) == 0 &&
          gen == NODUS_RT_GEN_TRIE, "the chain is at generation 6");

    val_t v[16];
    size_t nv = 0;
    CHECK(load_vals(&fx, v, 16, &nv) == 0 && nv >= 2, "validators read");
    int active0 = (int)q1(fx.w->db, "SELECT value FROM validator_stats "
                                    "WHERE key = 'active_count'");
    dna_vset_snapshot_t *snap_e = NULL;
    CHECK(nodus_witness_v2_epoch_authority_for_epoch(fx.w, E_LEN, &snap_e,
                                                      NULL, NULL) == 0 &&
          snap_e && snap_e->active_count == nv && snap_has_key(snap_e, v[0].pk),
          "snapshot(E) frozen at genesis holds every validator");
    dna_vset_free(&snap_e);

    /* S1: one offender, the real boundary at generation 7 */
    nodus_v2_epoch_result_t ep;
    CHECK(run_sql(fx.w->db, "BEGIN IMMEDIATE") == 0, "S1: begin");
    CHECK(plant(&fx, v[0].vid, E_LEN, S32 / 8) == 0, "S1: record");
    int rc = nodus_witness_v2_epoch_boundary_apply_gen(
        fx.w, E_LEN, fx.chain32, NODUS_RT_GEN_SLASH, NULL, NULL, &ep);
    if (rc != 0) {
        (void)run_sql(fx.w->db, "ROLLBACK");
        fx_close(&fx);
        CHECK(0, "S1: the boundary at generation 7 applies");
    }
    {
        const uint64_t B = v[0].stake;
        const uint64_t cut = B / 100 +
            (uint64_t)(((unsigned __int128)B * (3ull << 29)) >> 32);
        CHECK(ep.fired && ep.n_slash_cuts == 1 && ep.slash_cut_total == cut,
              "S1: one cut of 1 % + 37.5 % (this test's own arithmetic)");
        char s[200];
        char hex[129];
        for (int i = 0; i < 64; i++)
            snprintf(hex + 2 * i, 3, "%02x", v[0].vid[i]);
        snprintf(s, sizeof(s), "SELECT self_stake FROM validators WHERE "
                 "pubkey_hash = x'%s'", hex);
        CHECK((uint64_t)q1(fx.w->db, s) == B - cut, "S1: self-stake cut");
        snprintf(s, sizeof(s), "SELECT status FROM validators WHERE "
                 "pubkey_hash = x'%s'", hex);
        CHECK(q1(fx.w->db, s) == (long long)DNAC_VALIDATOR_AUTO_RETIRED,
              "S1: AUTO_RETIRED");
        CHECK((int)q1(fx.w->db, "SELECT value FROM validator_stats WHERE "
                      "key = 'active_count'") == active0 - 1,
              "S1: active_count - 1 once");
        CHECK(q1(fx.w->db, "SELECT status FROM v2_slash_record") == 2 &&
              q1(fx.w->db, "SELECT cut_amount FROM v2_slash_record") ==
                  (long long)cut, "S1: the record is cut");
        CHECK(nodus_witness_v2_supply_check(fx.w) == 0,
              "S1: the supply equation balances after the cut");
    }
    {
        dna_vset_snapshot_t *s2 = NULL, *s1 = NULL;
        CHECK(nodus_witness_v2_epoch_authority_for_epoch(fx.w, 2 * E_LEN,
                  &s2, NULL, NULL) == 0 && s2, "S1: snapshot(2E) frozen");
        CHECK(s2->active_count == nv - 1 && !snap_has_key(s2, v[0].pk),
              "S1: the next set excludes the offender");
        dna_vset_free(&s2);
        CHECK(nodus_witness_v2_epoch_authority_for_epoch(fx.w, E_LEN, &s1,
                  NULL, NULL) == 0 && s1 && snap_has_key(s1, v[0].pk),
              "S1: snapshot(E) still holds the offender (R18)");
        dna_vset_free(&s1);
    }
    CHECK(run_sql(fx.w->db, "ROLLBACK") == 0, "S1: rollback");
    CHECK(q1(fx.w->db, "SELECT COUNT(*) FROM v2_slash_record") == 0 &&
          (int)q1(fx.w->db, "SELECT value FROM validator_stats WHERE key = "
                  "'active_count'") == active0, "S1: state restored");

    /* S2: every member slashed -> an empty next set -> the block fails */
    CHECK(run_sql(fx.w->db, "BEGIN IMMEDIATE") == 0, "S2: begin");
    for (size_t i = 0; i < nv; i++)
        CHECK(plant(&fx, v[i].vid, E_LEN, S32 / 8) == 0, "S2: record");
    rc = nodus_witness_v2_epoch_boundary_apply_gen(
        fx.w, E_LEN, fx.chain32, NODUS_RT_GEN_SLASH, NULL, NULL, &ep);
    CHECK(rc == -2, "S2: all members slashed: the boundary fails (R23)");
    CHECK(run_sql(fx.w->db, "ROLLBACK") == 0, "S2: rollback");

    /* S3: the production entry on this generation-6 chain cuts nothing */
    CHECK(run_sql(fx.w->db, "BEGIN IMMEDIATE") == 0, "S3: begin");
    CHECK(plant(&fx, v[0].vid, E_LEN, S32 / 8) == 0, "S3: record");
    rc = nodus_witness_v2_epoch_boundary_apply(fx.w, E_LEN, fx.chain32, NULL,
                                               NULL, &ep);
    CHECK(rc == 0 && ep.fired && ep.n_slash_cuts == 0 &&
          ep.slash_cut_total == 0, "S3: generation 6: no slash step");
    CHECK(q1(fx.w->db, "SELECT status FROM v2_slash_record") == 1 &&
          q1(fx.w->db, "SELECT cut_amount FROM v2_slash_record") == 0,
          "S3: the due record is untouched");
    CHECK(run_sql(fx.w->db, "ROLLBACK") == 0, "S3: rollback");
    fx_close(&fx);
    return 0;
}

int main(void) {
    int rc = test_boundary();
    if (rc) {
        fprintf(stderr, "test_v2_slash_chain: FAILED\n");
        return 1;
    }
    printf("test_v2_slash_chain: %d checks passed\n", g_checks);
    return 0;
}
