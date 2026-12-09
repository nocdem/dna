/**
 * @file nodus/tests/test_hf10_trie_legs.c
 * @brief HF-10 WP1 (plan docs/plans/approved/2026-12-04-hf10.md §4.3, §7.2,
 *        §7.4, §15 rows T-5 (module part), T-16 (module part)): schema S21,
 *        the five generation-7 trie legs L9 .. L13, the second capture gate,
 *        the two-column dirty table, the generation-aware flush, the edge's
 *        trie part, the validator running totals, "NDS.SYS.v8".
 *
 * ── WHAT IT PROVES ──────────────────────────────────────────────────────
 *  A. S21 MIGRATION. A database holding validators / roles / delegations at
 *     S20 climbs to S21 with the six new tables, 18 + 3 triggers and the
 *     second gate row at 0; the validator running totals are seeded from the
 *     existing rows; a second run is a no-op; each staged failure of the
 *     rung (V2S21MIG_FAIL_*) leaves the version at 20 and none of the S21
 *     objects, and the rung then runs for real. The S20 objects stay
 *     (24 trie triggers).
 *  B. SCHEMA SHAPE. A dropped generation-7 trigger, an altered one, a
 *     recreated gate table with a value outside {0, 1} are each noticed by
 *     nodus_witness_db_s21_shape_ok (0) / the capture reader (-1) and the
 *     open-time re-check (nodus_witness_db_s20_reseed) refuses them without
 *     recreating the trigger.
 *  C. INERT UNDER GENERATION 6 (plan §4.3, the "Fable §1" regression). With
 *     the old capture flag at 1 and the second gate at 0 (the state of every
 *     generation-6 chain on an upgraded node) a write to each of the six
 *     source tables leaves v2_trie_dirty2 empty and v2_trie_dirty without a
 *     key of a leg above 8; the writes of a leg 1-8 table are still
 *     captured as before.
 *  D. TRIGGERS + FLUSH, legs 9-13. After the edge (second gate 1): inserts,
 *     updates (non-key and key columns) and deletes on validators,
 *     v2_validator_roles, delegations, v2_evidence_committed and
 *     chain_config_history put exactly the OLD / NEW keys in v2_trie_dirty
 *     (legs 9, 12; a roles-only write dirties the L9 key) or v2_trie_dirty2
 *     (legs 10, 13, as two typed columns), the flush to 13 writes the roots,
 *     empties both tables, and every leg root equals this test's OWN
 *     recomputation from SELECTs (own key bytes: validator_id 64 raw;
 *     delegator_hash ‖ validator_hash 128 raw; evidence hash 64 raw;
 *     param_id u8 ‖ effective_block BE8; own leaf values) AND the
 *     build-from-rows root. A key written and restored in one block leaves
 *     the root as it was; a rolled-back block restores the roots, the dirty
 *     tables and the whole node table byte for byte.
 *  E. FLUSH CEILING AND GUARDS. flush_ex(8) leaves leg 9-13 keys pending and
 *     flush_ex(13) drains them; any other ceiling and a call outside a
 *     transaction are -1. A pending key of a leg 9-13 makes its root read -1
 *     — also when the key sits in the dirty table the leg does not use
 *     (F-89, red team A note) — and the flush refuses such a key. A roles
 *     row without its validators row (and the reverse) is -1 at the flush,
 *     never a delete. Per-leg key limits: a 65-byte key of leg 4 / 9, a
 *     63-byte half of leg 10 and an out-of-range param_id of leg 13 are -1
 *     (legs 1-8 refuse > 64 exactly as before).
 *  F. THE EDGE'S TRIE PART (plan §4.2 steps 4-5). Outside a transaction,
 *     with the gate already 1, with a dirty row of a leg 9-13 present, with
 *     a dropped generation-7 trigger and with an unbuildable leg it is -1
 *     and changes nothing. In the good case legs 9-13 are built (incremental
 *     == full == the oracle), the roots rows written, the gate is 1, and the
 *     LEG 1-8 DIRTY KEYS WRITTEN EARLIER IN THE BLOCK ARE STILL THERE (no
 *     dirty_clear: Sol row 3 regression) and are applied by the next flush.
 *  G. GENERATION-6 BYTE IDENTITY. Twin databases, one stopped at S20 and one
 *     at S21, receive the same writes to the eight HF-9 tables with the old
 *     capture flag at 1: the eight v2_trie_roots rows, the whole node table
 *     and the dirty count are identical, and the S21 twin has no dirty row of
 *     a leg above 8. (Identity against the PREVIOUS BINARY rests on the
 *     existing HF-9 tests: test_hf9_trie_legs, test_hf9_edge, test_hf9_kat.)
 *  H. RUNNING TOTALS (P-16). v2_validator_totals equals SUM(self_stake) /
 *     SUM(total_delegated) after inserts, updates (of those columns and of
 *     another one), a delete; a tampered total is repaired by the open-time
 *     re-seed, a dropped totals trigger is recreated by it.
 *  I. L11 (layout: operator "a", answers item 8). The EMPTY leg is the
 *     empty root; the trigger captures a record's key; a record row builds
 *     and flushes, and its trie value equals SHA3-512(0x00 ‖ this test's own
 *     123-byte "NDS.SLASHREC.v1" preimage); the incremental and the full
 *     root agree; a cut_source outside 0..2 written behind the schema's
 *     back is refused (-1) at the build. J6 pins the leaf hash itself.
 *  J. dna_v2_system_root_v8 / dna_v2_evcommit_leaf_hash: equal to this
 *     test's own preimage ("NDS.SYS.v8" zero-padded to 16 ‖ fourteen 64-byte
 *     legs; "NDS.EVCOMMIT.v1" ‖ hash ‖ height BE8), differ from v7 over the
 *     same twelve legs, order-sensitive, NULL arguments refused.
 *  K. dirty_count: v2_trie_dirty only on an S20 database, both tables on S21.
 *  L. THE GENERATION GATES (HF-10 continuation). nodus_witness_v2_trie_gate_
 *     check / _flush_for_generation at generation 5, 6 and NODUS_RT_GEN_SLASH
 *     (7): below S21 only generation 7 is refused; with the second gate 0 the
 *     generations <= 6 agree and 7 is -1; after the edge only 7 agrees (the
 *     first gate 1, the 42 triggers and a gate row are required too). The
 *     8-pre flush is generation-aware and the gate must AGREE: generation 6
 *     with the gate 1 and generation 7 with the gate 0 are -1 and flush
 *     nothing, A-1 (edge, then 8-pre judged on generation 7) flushes legs
 *     1-13 in one flush. THE CHOICE (recorded in the report): the ceiling
 *     follows the generation as the plan says, the gate is an assertion.
 *     The engine path cannot run at generation 7 before HF-10 WP7 adds the
 *     compiled descriptors; here the generation is the function's argument.
 *  M. nodus_rt_system_state_root: generation 6 -> SYS v7, generation >= 7 ->
 *     SYS v8 (a synthetic runtime of that generation), v8 moves with a
 *     validator write, a pending key is -1.
 *  N. The proof composition sequences: legs 7-13 of "NDS.SYS.v8" at the
 *     plan's positions (L9 0, L10 1, L11 12, L12 13, L13 2, L7 3, L8 6)
 *     build, verify only in their generation's verifier, break on a changed
 *     leg; legs 9-13 do not exist below generation 7; the generation-6 chain
 *     (sys_v8 = 0) is the 12-leg "NDS.SYS.v7" one. Legs 5 and 6 (STOR v3 ->
 *     SYS, five steps) are built with cp_build, the function the service
 *     calls, and verified with the matching verifier, with a tampered
 *     SYSTEM step and a tampered STOR step as negatives; the built service
 *     path itself cannot run at generation 7 before WP4 / WP7. Legs 1-4
 *     (CORE steps, identical in both tables) are the unchanged
 *     generation-6 ones (test_hf9_kat) and are not re-proved here. A client or a service that cannot read 14-leg steps is
 *     WP8's (nodus.h NODUS_DNAC_STATE_PROOF_MAX_LEGS 12).
 *
 * ── FLAGS / ENVIRONMENT ─────────────────────────────────────────────────
 *  register_witness_test (NODUS_WITNESS_INTERNAL_API); only where
 *  NODUS_EVM_ENABLED (the tries are EVM-only). No compile flag, no
 *  environment, no fault injection. Constants: the build's (the cases do
 *  not depend on DNAC_EPOCH_LENGTH).
 *
 * ── LEAVES BEHIND ───────────────────────────────────────────────────────
 *  /tmp/test_hf10_trie_XXXXXX directories, removed on exit (a crash leaves
 *  one).
 *
 * ── HOW IT CAN FALSELY PASS OR SKIP ─────────────────────────────────────
 *  - The oracle shares the strict v2 validator reader and
 *    nodus_validator_v2_leaf_encode with the code under test (the 5389-byte
 *    body is theirs); the delegation body, the evidence leaf, the chain-
 *    config record and every key are encoded here independently. It proves
 *    "incremental = full rebuild of the rows = this test's reading of the
 *    plan", NOT the plan's byte choices: those need T-4's independent oracle
 *    (HF-10 WP7, author != the C author); every vector here is
 *    self-consistent only.
 *  - D drives SQL statements of the writers' shapes (plan §3.1), not the
 *    engine's own writers (STAKE, DELEGATE, the epoch boundary, the vote
 *    path): "a writer not exercised" is the T-5 false-pass column — the
 *    engine-level A-1 .. A blocks, the replay from genesis and the real
 *    phase 8-pre / 13-bis wiring need HF-10 WP7 (the generation 7 name) and
 *    are NOT covered here. Every writer of the four tables (grep, 2026-12-04):
 *    validators: nodus_witness_v2_migrate.c:759, v2_epoch.c:252 / 1512 /
 *    1658, vset.c:755 / 789, rt_native.c:8486 / 9287 / 9309 / 8581,
 *    validator.c:163 / 253 / 794; v2_validator_roles: rt_native.c:8531 /
 *    8630, v2_migrate.c:787, validator.c:830; delegations: v2_migrate.c:832
 *    / 839, v2_epoch.c:689, rt_native.c:9328 / 9349 / 9365 / 9516 / 9540 /
 *    9561, delegation.c:63 / 190 / 498; chain_config_history: rt_native.c:
 *    9264, v2_gen.c:1244. No writer uses INSERT OR REPLACE on these tables.
 *  - A passes vacuously if a staged failure were not reached; the control
 *    (the rung then succeeds) brackets it.
 *  - G proves identity of the S20 / S21 pair on this build; a trigger that
 *    behaved differently only on a shape of write not in the list is not
 *    covered.
 */

#include "witness/nodus_witness.h"
#include "witness/nodus_witness_db.h"
#include "witness/nodus_witness_v2_schema.h"
#include "witness/nodus_witness_v2_trie.h"
#include "witness/nodus_witness_validator.h"
#include "witness/nodus_witness_delegation.h"
#include "witness/nodus_witness_roots_v2.h"
#include "witness/nodus_witness_runtime.h"
#include "witness/nodus_witness_v2_claims.h"

#include "evm/trie/evm_trie.h"
#include "evm/trie/evm_trie_full.h"

#include "dnac/dnac.h"
#include "dnac/ledger_roots_v2.h"
#include "dnac/domain_wire.h"
#include "dnac/ledger_ids.h"
#include "crypto/hash/qgp_sha3.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sqlite3.h>

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, \
                (msg)); \
        return 1; \
    } \
    g_checks++; \
} while (0)

static int g_checks = 0;

/* ── fixture ───────────────────────────────────────────────────────── */

typedef struct {
    nodus_witness_t *w;
    char             dir[128];
} fx_t;

static int run_sql(sqlite3 *db, const char *sql) {
    char *err = NULL;
    if (sqlite3_exec(db, sql, NULL, NULL, &err) != SQLITE_OK) {
        fprintf(stderr, "SQL failed: %s\n  %s\n", err ? err : "?", sql);
        sqlite3_free(err);
        return -1;
    }
    return 0;
}

static sqlite3_int64 q1(sqlite3 *db, const char *sql) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return -1;
    sqlite3_int64 v = -1;
    if (sqlite3_step(st) == SQLITE_ROW) v = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    return v;
}

static void rmrf(const char *dir) {
    char cmd[300];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", dir);
    if (system(cmd) != 0) { /* best effort */ }
}

/* `to_s21` = 0: a database at S20 (the HF-9 fixtures' rung); 1: climbed to S21 */
static int fx_open(fx_t *fx, int to_s21) {
    memset(fx, 0, sizeof(*fx));
    fx->w = calloc(1, sizeof(*fx->w));          /* multi-MB — heap */
    if (!fx->w) return -1;
    snprintf(fx->dir, sizeof(fx->dir), "/tmp/test_hf10_trie_XXXXXX");
    if (!mkdtemp(fx->dir)) { free(fx->w); fx->w = NULL; return -1; }
    snprintf(fx->w->data_path, sizeof(fx->w->data_path), "%s", fx->dir);
    uint8_t id16[16];
    memset(id16, 0x3A, sizeof(id16));
    if (nodus_witness_create_chain_db(fx->w, id16) != 0) return -1;
    if (nodus_witness_db_migrate_v2s20(fx->w) != 0) return -1;
    if (to_s21 && nodus_witness_db_migrate_v2s21(fx->w) != 0) return -1;
    return 0;
}

static void fx_close(fx_t *fx) {
    if (!fx->w) return;
    if (fx->w->db) sqlite3_close(fx->w->db);
    free(fx->w);
    fx->w = NULL;
    rmrf(fx->dir);
}

static int begin(fx_t *fx)    { return run_sql(fx->w->db, "BEGIN IMMEDIATE"); }
static int commit(fx_t *fx)   { return run_sql(fx->w->db, "COMMIT"); }
static int rollback(fx_t *fx) { return run_sql(fx->w->db, "ROLLBACK"); }

/* ── row writers (statement shapes of plan §3.1) ───────────────────── */

static void fill64(uint8_t *o, int b) { memset(o, b, 64); }

/* validators row with pubkey_hash = validator_id = 64 x `fill`; the consensus
 * pubkey is 2592 x `fill` */
static int val_sql(sqlite3 *db, int fill, long long stake, long long deleg) {
    sqlite3_stmt *st = NULL;
    uint8_t vid[64];
    static uint8_t pk[DNAC_PUBKEY_SIZE];
    char fp[129];
    fill64(vid, fill);
    memset(pk, fill, sizeof(pk));
    memset(fp, 'a', 128);
    fp[128] = '\0';
    if (sqlite3_prepare_v2(db,
            "INSERT INTO validators (pubkey_hash, pubkey, self_stake, "
            "total_delegated, external_delegated, commission_bps, "
            "pending_commission_bps, pending_effective_block, status, "
            "active_since_block, unstake_commit_block, "
            "unstake_destination_fp, unstake_destination_pubkey, "
            "last_validator_update_block, consecutive_missed_epochs) VALUES "
            "(?1, ?2, ?3, ?4, 0, 500, 0, 0, 1, 1, 0, ?5, x'', 0, 0)", -1, &st,
            NULL) != SQLITE_OK) return -1;
    int ok = sqlite3_bind_blob(st, 1, vid, 64, SQLITE_STATIC) == SQLITE_OK &&
             sqlite3_bind_blob(st, 2, pk, sizeof(pk), SQLITE_STATIC)
                 == SQLITE_OK &&
             sqlite3_bind_int64(st, 3, stake) == SQLITE_OK &&
             sqlite3_bind_int64(st, 4, deleg) == SQLITE_OK &&
             sqlite3_bind_text(st, 5, fp, -1, SQLITE_STATIC) == SQLITE_OK &&
             sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return ok ? 0 : -1;
}

static int roles_sql(sqlite3 *db, int fill) {
    sqlite3_stmt *st = NULL;
    uint8_t vid[64], own[64];
    fill64(vid, fill);
    fill64(own, fill ^ 0x5A);
    if (sqlite3_prepare_v2(db,
            "INSERT INTO v2_validator_roles (validator_id, owner_fp, "
            "pending_consensus_pubkey, consensus_key_effective_epoch) "
            "VALUES (?1, ?2, zeroblob(2592), 0)", -1, &st, NULL) != SQLITE_OK)
        return -1;
    int ok = sqlite3_bind_blob(st, 1, vid, 64, SQLITE_STATIC) == SQLITE_OK &&
             sqlite3_bind_blob(st, 2, own, 64, SQLITE_STATIC) == SQLITE_OK &&
             sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return ok ? 0 : -1;
}

static int deleg_sql(sqlite3 *db, int dfill, int vfill, long long amount,
                     long long at) {
    sqlite3_stmt *st = NULL;
    uint8_t d[64], v[64];
    fill64(d, dfill);
    fill64(v, vfill);
    if (sqlite3_prepare_v2(db,
            "INSERT INTO delegations (delegator_hash, validator_hash, "
            "delegator_pubkey, validator_pubkey, amount, "
            "delegated_at_block) VALUES (?1, ?2, x'', x'', ?3, ?4)", -1, &st,
            NULL) != SQLITE_OK) return -1;
    int ok = sqlite3_bind_blob(st, 1, d, 64, SQLITE_STATIC) == SQLITE_OK &&
             sqlite3_bind_blob(st, 2, v, 64, SQLITE_STATIC) == SQLITE_OK &&
             sqlite3_bind_int64(st, 3, amount) == SQLITE_OK &&
             sqlite3_bind_int64(st, 4, at) == SQLITE_OK &&
             sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return ok ? 0 : -1;
}

static int evc_sql(sqlite3 *db, int fill, long long height) {
    sqlite3_stmt *st = NULL;
    uint8_t h[64];
    fill64(h, fill);
    if (sqlite3_prepare_v2(db,
            "INSERT INTO v2_evidence_committed (hash, height) VALUES (?1, "
            "?2)", -1, &st, NULL) != SQLITE_OK) return -1;
    int ok = sqlite3_bind_blob(st, 1, h, 64, SQLITE_STATIC) == SQLITE_OK &&
             sqlite3_bind_int64(st, 2, height) == SQLITE_OK &&
             sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return ok ? 0 : -1;
}

static int slash_sql(sqlite3 *db, int fill) {
    sqlite3_stmt *st = NULL;
    uint8_t v[64];
    fill64(v, fill);
    if (sqlite3_prepare_v2(db,
            "INSERT INTO v2_slash_record (validator_id, kind, "
            "infraction_height, evidence_block, cut_boundary, q, status, "
            "cut_source, cut_amount) VALUES (?1, 1, 5, 6, 720, 1000, 1, 1, 0)",
            -1, &st, NULL) != SQLITE_OK) return -1;
    int ok = sqlite3_bind_blob(st, 1, v, 64, SQLITE_STATIC) == SQLITE_OK &&
             sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return ok ? 0 : -1;
}

static int cc_sql(sqlite3 *db, int pid, long long nv, long long eff,
                  long long cb, long long nonce) {
    char sql[400];
    snprintf(sql, sizeof(sql),
        "INSERT INTO chain_config_history (param_id, new_value, "
        "effective_block, commit_block, tx_hash, proposal_nonce, "
        "created_at_unix) VALUES (%d, %lld, %lld, %lld, zeroblob(32), %lld, "
        "0)", pid, nv, eff, cb, nonce);
    return run_sql(db, sql);
}

/* HF-9 table writers for the twin test (G) */
static int utxo_sql(sqlite3 *db, int nb, long long amount) {
    char sql[512];
    snprintf(sql, sizeof(sql),
        "INSERT INTO utxo_set (nullifier, owner, amount, token_id, "
        "tx_hash, output_index, block_height, created_at, unlock_block, "
        "domain_id) VALUES (CAST(zeroblob(63)||x'%02x' AS BLOB), 'own%d', "
        "%lld, zeroblob(64), CAST(zeroblob(63)||x'%02x' AS BLOB), 1, 5, 0, "
        "0, 1)", nb, nb, amount, nb);
    return run_sql(db, sql);
}

static int token_sql(sqlite3 *db, int nb) {
    char sql[512];
    snprintf(sql, sizeof(sql),
        "INSERT INTO tokens (token_id, name, symbol, decimals, supply, "
        "creator_fp, flags, block_height, timestamp) VALUES (CAST("
        "zeroblob(63)||x'%02x' AS BLOB), 'tok%d', 'T%d', 8, 1000, "
        "'fp%d', 1, 7, 99)", nb, nb, nb, nb);
    return run_sql(db, sql);
}

static int name_sql(sqlite3 *db, const char *name, int owner_nb) {
    char sql[400];
    snprintf(sql, sizeof(sql),
        "INSERT INTO v2_names (name, owner, registered_height) VALUES "
        "(CAST('%s' AS BLOB), CAST(zeroblob(63)||x'%02x' AS BLOB), 11)",
        name, owner_nb);
    return run_sql(db, sql);
}

static int seg_sql(sqlite3 *db, int k) {
    char sql[300];
    snprintf(sql, sizeof(sql),
        "INSERT INTO v2_storage_segments (k, root, published_height) "
        "VALUES (%d, CAST(zeroblob(63)||x'%02x' AS BLOB), %d)", k, k, 100 + k);
    return run_sql(db, sql);
}

static int vset_sql(sqlite3 *db, int epoch) {
    char sql[400];
    snprintf(sql, sizeof(sql),
        "INSERT INTO validator_set_snapshots (epoch_start, active_count, "
        "snapshot_hash, snapshot_blob, created_at_height) VALUES (%d, 1, "
        "CAST(zeroblob(63)||x'%02x' AS BLOB), x'00', 1)", epoch, epoch & 255);
    return run_sql(db, sql);
}

static int att_sql(sqlite3 *db, int epoch) {
    char sql[300];
    snprintf(sql, sizeof(sql),
        "INSERT INTO v2_attendance_epoch (epoch_start, digest) VALUES "
        "(%d, CAST(zeroblob(63)||x'%02x' AS BLOB))", epoch, (epoch + 1) & 255);
    return run_sql(db, sql);
}

/* ── the oracle (own keys, own leaf values, root by the full rebuild) ── */

typedef struct {
    uint8_t key[128];
    size_t  klen;
    uint8_t val[64];
} okv_t;

typedef struct {
    okv_t  *a;
    size_t  n;
    int     fail;
} okl_t;

static void be64(uint64_t v, uint8_t *o) {
    for (int i = 7; i >= 0; i--) { o[i] = (uint8_t)v; v >>= 8; }
}

static okv_t *okl_new(okl_t *l) {
    okv_t *na = realloc(l->a, (l->n + 1) * sizeof(*na));
    if (!na) { l->fail = 1; return NULL; }
    l->a = na;
    okv_t *e = &l->a[l->n++];
    memset(e, 0, sizeof(*e));
    return e;
}

/* SHA3-512(0x00 ‖ SHA3-512(tag ‖ body)) */
static int outer_leaf(uint8_t tag, const uint8_t *body, size_t bl,
                      uint8_t out[64]) {
    uint8_t *pre = malloc(1 + bl);
    if (!pre) return -1;
    pre[0] = tag;
    memcpy(pre + 1, body, bl);
    uint8_t o[65];
    o[0] = 0x00;
    int rc = qgp_sha3_512(pre, 1 + bl, o + 1);
    free(pre);
    if (rc != 0) return -1;
    return qgp_sha3_512(o, sizeof(o), out);
}

static int oracle_val_visit(const nodus_v2_validator_row_t *row, void *ud) {
    okl_t *l = (okl_t *)ud;
    okv_t *e = okl_new(l);
    if (!e) return -1;
    uint8_t body[NODUS_V2_VALIDATOR_LEAF_BODY_LEN];
    if (nodus_validator_v2_leaf_encode(row, body) != 0) return -1;
    if (outer_leaf(0x02, body, sizeof(body), e->val) != 0) return -1;
    memcpy(e->key, row->validator_id, 64);
    e->klen = 64;
    return 0;
}

/* @return 0 with the root of `leg` (9, 10, 12, 13) recomputed from the rows */
static int oracle_root(sqlite3 *db, nodus_witness_t *w, int leg,
                       uint8_t out[64]) {
    okl_t l;
    memset(&l, 0, sizeof(l));
    int rc = 0;
    if (leg == 9) {
        rc = nodus_validator_v2_scan(w, oracle_val_visit, &l);
    } else if (leg == 10) {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(db,
                "SELECT delegator_hash, validator_hash, amount, "
                "delegated_at_block FROM delegations", -1, &st, NULL)
            != SQLITE_OK) return -1;
        while (sqlite3_step(st) == SQLITE_ROW) {
            okv_t *e = okl_new(&l);
            if (!e) { rc = -1; break; }
            uint8_t body[144];
            memcpy(body, sqlite3_column_blob(st, 0), 64);
            memcpy(body + 64, sqlite3_column_blob(st, 1), 64);
            be64((uint64_t)sqlite3_column_int64(st, 2), body + 128);
            be64((uint64_t)sqlite3_column_int64(st, 3), body + 136);
            if (outer_leaf(0x03, body, sizeof(body), e->val) != 0) rc = -1;
            memcpy(e->key, body, 128);          /* delegator ‖ validator */
            e->klen = 128;
        }
        sqlite3_finalize(st);
    } else if (leg == 12) {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(db, "SELECT hash, height FROM "
                "v2_evidence_committed", -1, &st, NULL) != SQLITE_OK)
            return -1;
        while (sqlite3_step(st) == SQLITE_ROW) {
            okv_t *e = okl_new(&l);
            if (!e) { rc = -1; break; }
            uint8_t pre[16 + 64 + 8], o[65];
            memset(pre, 0, 16);
            memcpy(pre, "NDS.EVCOMMIT.v1", 15);
            memcpy(pre + 16, sqlite3_column_blob(st, 0), 64);
            be64((uint64_t)sqlite3_column_int64(st, 1), pre + 80);
            o[0] = 0x00;
            if (qgp_sha3_512(pre, sizeof(pre), o + 1) != 0 ||
                qgp_sha3_512(o, sizeof(o), e->val) != 0) rc = -1;
            memcpy(e->key, pre + 16, 64);
            e->klen = 64;
        }
        sqlite3_finalize(st);
    } else if (leg == 13) {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(db,
                "SELECT param_id, new_value, effective_block, commit_block, "
                "proposal_nonce FROM chain_config_history", -1, &st, NULL)
            != SQLITE_OK) return -1;
        while (sqlite3_step(st) == SQLITE_ROW) {
            okv_t *e = okl_new(&l);
            if (!e) { rc = -1; break; }
            uint8_t raw[33], o[34];
            raw[0] = (uint8_t)sqlite3_column_int(st, 0);
            for (int i = 0; i < 4; i++)
                be64((uint64_t)sqlite3_column_int64(st, 1 + i), raw + 1 + 8 * i);
            o[0] = 0x00;
            memcpy(o + 1, raw, 33);
            if (qgp_sha3_512(o, sizeof(o), e->val) != 0) rc = -1;
            e->key[0] = raw[0];
            memcpy(e->key + 1, raw + 9, 8);      /* effective_block BE8 */
            e->klen = 9;
        }
        sqlite3_finalize(st);
    } else {
        rc = -1;
    }
    if (rc != 0 || l.fail) { free(l.a); return -1; }
    if (l.n == 0) {
        free(l.a);
        return evm_trie_empty_root(out) == 0 ? 0 : -1;
    }
    evm_trie_full_kv *fk = malloc(l.n * sizeof(*fk));
    if (!fk) { free(l.a); return -1; }
    for (size_t i = 0; i < l.n; i++) {
        fk[i].key = l.a[i].key;
        fk[i].key_len = l.a[i].klen;
        fk[i].val = l.a[i].val;
        fk[i].val_len = 64;
    }
    int r = evm_trie_full_root(fk, l.n, 1, EVM_TRIE_FULL_SHA3_512, out);
    free(fk);
    free(l.a);
    return r == 0 ? 0 : -1;
}

/* every leg 9, 10, 12, 13: stored root == the oracle == the build-from-rows
 * root (incremental == full); leg 11 is the empty root (case I) */
static int verify_legs(fx_t *fx, const char *what) {
    static const int legs[4] = { 9, 10, 12, 13 };
    uint8_t empty[64];
    if (evm_trie_empty_root(empty) != 0) return 1;
    for (int i = 0; i < 4; i++) {
        uint8_t stored[64], orc[64], inc[64], full[64];
        if (nodus_witness_v2_trie_leg_root(fx->w, legs[i], stored) != 0 ||
            oracle_root(fx->w->db, fx->w, legs[i], orc) != 0 ||
            nodus_witness_v2_trie_build_leg(fx->w, legs[i], inc, full) != 0 ||
            memcmp(stored, orc, 64) != 0 || memcmp(inc, full, 64) != 0 ||
            memcmp(inc, orc, 64) != 0) {
            fprintf(stderr, "verify_legs(%s): leg %d disagrees\n", what,
                    legs[i]);
            return 1;
        }
    }
    uint8_t l11[64];
    if (nodus_witness_v2_trie_leg_root(fx->w, 11, l11) != 0 ||
        memcmp(l11, empty, 64) != 0) {
        fprintf(stderr, "verify_legs(%s): leg 11 is not the empty root\n",
                what);
        return 1;
    }
    return 0;
}

static int dirty_has_blob(sqlite3 *db, const char *table, int leg,
                          const uint8_t *k1, size_t l1, const uint8_t *k2,
                          size_t l2) {
    char sql[160];
    snprintf(sql, sizeof(sql), k2
        ? "SELECT COUNT(*) FROM %s WHERE leg = ?1 AND k1 = ?2 AND k2 = ?3"
        : "SELECT COUNT(*) FROM %s WHERE leg = ?1 AND key = ?2", table);
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return -1;
    int ok = sqlite3_bind_int(st, 1, leg) == SQLITE_OK &&
             sqlite3_bind_blob(st, 2, k1, (int)l1, SQLITE_STATIC) == SQLITE_OK &&
             (!k2 || sqlite3_bind_blob(st, 3, k2, (int)l2, SQLITE_STATIC)
                         == SQLITE_OK);
    int v = -1;
    if (ok && sqlite3_step(st) == SQLITE_ROW) v = sqlite3_column_int(st, 0);
    sqlite3_finalize(st);
    return v;
}

/* the whole node table, digest and body of every row, as one blob digest */
static int nodes_digest(sqlite3 *db, uint8_t out[64]) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, "SELECT digest, rlp FROM v2_trie_nodes ORDER "
                               "BY digest", -1, &st, NULL) != SQLITE_OK)
        return -1;
    size_t cap = 4096, n = 0;
    uint8_t *buf = malloc(cap);
    if (!buf) { sqlite3_finalize(st); return -1; }
    int rc;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        int bl = sqlite3_column_bytes(st, 1);
        size_t need = n + 64 + 4 + (size_t)bl;
        if (need > cap) {
            while (cap < need) cap *= 2;
            uint8_t *nb = realloc(buf, cap);
            if (!nb) { free(buf); sqlite3_finalize(st); return -1; }
            buf = nb;
        }
        memcpy(buf + n, sqlite3_column_blob(st, 0), 64); n += 64;
        buf[n++] = (uint8_t)(bl >> 24); buf[n++] = (uint8_t)(bl >> 16);
        buf[n++] = (uint8_t)(bl >> 8);  buf[n++] = (uint8_t)bl;
        memcpy(buf + n, sqlite3_column_blob(st, 1), (size_t)bl); n += (size_t)bl;
    }
    sqlite3_finalize(st);
    int r = rc == SQLITE_DONE && qgp_sha3_512(buf, n, out) == 0 ? 0 : -1;
    free(buf);
    return r;
}

static int roots_digest(sqlite3 *db, uint8_t out[64]) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, "SELECT leg, root FROM v2_trie_roots ORDER BY "
                               "leg", -1, &st, NULL) != SQLITE_OK) return -1;
    uint8_t buf[16 * 72];
    size_t n = 0;
    int rc;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        if (n + 72 > sizeof(buf) || sqlite3_column_bytes(st, 1) != 64) {
            sqlite3_finalize(st);
            return -1;
        }
        be64((uint64_t)sqlite3_column_int64(st, 0), buf + n); n += 8;
        memcpy(buf + n, sqlite3_column_blob(st, 1), 64); n += 64;
    }
    sqlite3_finalize(st);
    return rc == SQLITE_DONE && qgp_sha3_512(buf, n, out) == 0 ? 0 : -1;
}

/* the edge as the engine will call it: inside a block transaction */
static int run_edge(fx_t *fx) {
    if (begin(fx) != 0) return -1;
    int rc = nodus_witness_v2_trie_g7_edge(fx->w);
    if (rc != 0) { (void)rollback(fx); return -1; }
    return commit(fx);
}

/* a flush-to-13 block: apply `writes` rows, flush, commit */
static int flush13_commit(fx_t *fx) {
    if (nodus_witness_v2_trie_flush_ex(fx->w, 13) != 0) {
        (void)rollback(fx);
        return -1;
    }
    return commit(fx);
}

/* ── A: the S21 migration ─────────────────────────────────────────── */

/* what the migration rung executed, counted from the SQLite statement trace */
typedef struct {
    int begin, commit, rollback;   /* BEGIN IMMEDIATE / COMMIT / ROLLBACK     */
    int uv_read;                   /* PRAGMA user_version (a read)            */
    int uv_set;                    /* PRAGMA user_version = 21                */
    int create_slash;              /* CREATE TABLE ... v2_slash_record        */
    int gate_insert;               /* INSERT INTO v2_trie_state_g7            */
    int trig_probe;                /* the shape check's sqlite_master probe   */
} mig_trace_t;

static int mig_trace_cb(unsigned t, void *ctx, void *p, void *x) {
    (void)p;
    mig_trace_t *m = (mig_trace_t *)ctx;
    const char *sql = (const char *)x;
    if (t != SQLITE_TRACE_STMT || !sql) return 0;
    if (strncmp(sql, "BEGIN IMMEDIATE", 15) == 0) m->begin++;
    else if (strncmp(sql, "COMMIT", 6) == 0) m->commit++;
    else if (strncmp(sql, "ROLLBACK", 8) == 0) m->rollback++;
    else if (strcmp(sql, "PRAGMA user_version") == 0) m->uv_read++;
    else if (strstr(sql, "PRAGMA user_version = 21")) m->uv_set++;
    if (strstr(sql, "CREATE TABLE IF NOT EXISTS v2_slash_record"))
        m->create_slash++;
    if (strstr(sql, "INSERT INTO v2_trie_state_g7")) m->gate_insert++;
    if (strstr(sql, "type='trigger' AND name=")) m->trig_probe++;
    return 0;
}

static int test_migration(void) {
    fx_t fx;
    CHECK(fx_open(&fx, 0) == 0, "A0: S20 fixture");
    sqlite3 *db = fx.w->db;
    uint32_t ver = 0;
    CHECK(nodus_witness_db_schema_version(fx.w, &ver) == 0 &&
          ver == NODUS_V2_SCHEMA_VERSION_S20, "A0: at S20");
    CHECK(q1(db, "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND "
                 "name IN ('v2_slash_record', 'v2_evidence_committed', "
                 "'v2_evidence_pending', 'v2_trie_state_g7', "
                 "'v2_trie_dirty2', 'v2_validator_totals')") == 0,
          "A0: no S21 table at S20");
    /* rows written BEFORE the rung: the totals are seeded from them */
    CHECK(val_sql(db, 0x11, 1000, 30) == 0 && roles_sql(db, 0x11) == 0 &&
          val_sql(db, 0x12, 2000, 70) == 0 && roles_sql(db, 0x12) == 0 &&
          deleg_sql(db, 0x21, 0x11, 30, 4) == 0, "A0: rows at S20");

    /* every staged failure leaves S20 untouched */
    static const nodus_v2s21_mig_fail_t stages[] = {
        V2S21MIG_FAIL_AFTER_BEGIN, V2S21MIG_FAIL_AFTER_REVALIDATE,
        V2S21MIG_FAIL_AFTER_TABLES, V2S21MIG_FAIL_AFTER_VERIFY,
        V2S21MIG_FAIL_BEFORE_COMMIT
    };
    for (size_t i = 0; i < sizeof(stages) / sizeof(stages[0]); i++) {
        /* every stage must really be REACHED: the statements the rung ran
         * are traced and each stage has its own marker (a rung that refused
         * every nonzero fault option before its DDL would still return -1
         * and leave S20 untouched, so the return value alone proves
         * nothing) */
        mig_trace_t tr;
        memset(&tr, 0, sizeof(tr));
        sqlite3_trace_v2(db, SQLITE_TRACE_STMT, mig_trace_cb, &tr);
        int mrc = nodus_witness_db_migrate_v2s21_ex(fx.w, stages[i]);
        sqlite3_trace_v2(db, 0, NULL, NULL);
        CHECK(mrc == -1, "A1: a staged failure is -1");
        CHECK(tr.begin == 1 && tr.rollback == 1 && tr.commit == 0,
              "A1: one BEGIN IMMEDIATE, one ROLLBACK, no COMMIT");
        switch (stages[i]) {
        case V2S21MIG_FAIL_AFTER_BEGIN:
            CHECK(tr.uv_read == 1 && tr.create_slash == 0,
                  "A1: AFTER_BEGIN: only the pre-BEGIN version read, no DDL");
            break;
        case V2S21MIG_FAIL_AFTER_REVALIDATE:
            CHECK(tr.uv_read == 2 && tr.create_slash == 0,
                  "A1: AFTER_REVALIDATE: the in-transaction version re-read "
                  "ran, no DDL");
            break;
        case V2S21MIG_FAIL_AFTER_TABLES:
            CHECK(tr.uv_read == 2 && tr.create_slash == 1 &&
                  tr.gate_insert == 1 && tr.trig_probe == 0 &&
                  tr.uv_set == 0,
                  "A1: AFTER_TABLES: the DDL and the gate row ran, the "
                  "shape verification did not");
            break;
        case V2S21MIG_FAIL_AFTER_VERIFY:
            CHECK(tr.create_slash == 1 && tr.gate_insert == 1 &&
                  tr.trig_probe > 0 && tr.uv_set == 0,
                  "A1: AFTER_VERIFY: the shape verification ran, the "
                  "version was not written");
            break;
        case V2S21MIG_FAIL_BEFORE_COMMIT:
            CHECK(tr.create_slash == 1 && tr.trig_probe > 0 &&
                  tr.uv_set == 1,
                  "A1: BEFORE_COMMIT: the version was written, then rolled "
                  "back");
            break;
        default:
            CHECK(0, "A1: unknown stage");
        }
        CHECK(nodus_witness_db_schema_version(fx.w, &ver) == 0 &&
              ver == NODUS_V2_SCHEMA_VERSION_S20, "A1: still S20");
        CHECK(q1(db, "SELECT COUNT(*) FROM sqlite_master WHERE name IN "
                     "('v2_slash_record', 'v2_trie_state_g7', "
                     "'v2_validator_totals', 'v2_trie_dirty2') OR "
                     "name LIKE 'v2_valtot_%'") == 0,
              "A1: no S21 object left behind");
        CHECK(q1(db, "SELECT COUNT(*) FROM sqlite_master WHERE type='trigger' "
                     "AND name LIKE 'v2_trie_l%'") == 24,
              "A1: exactly the 24 S20 triggers");
    }
    /* control: the rung runs for real */
    CHECK(nodus_witness_db_migrate_v2s21(fx.w) == 0, "A2: 20 -> 21");
    CHECK(nodus_witness_db_schema_version(fx.w, &ver) == 0 &&
          ver == NODUS_V2_SCHEMA_VERSION_S21, "A2: at S21");
    CHECK(q1(db, "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND "
                 "name IN ('v2_slash_record', 'v2_evidence_committed', "
                 "'v2_evidence_pending', 'v2_trie_state_g7', "
                 "'v2_trie_dirty2', 'v2_validator_totals', "
                 "'v2_evidence_dupkey')") == 7,
          "A2: the seven S21 tables");
    CHECK(q1(db, "SELECT COUNT(*) FROM sqlite_master WHERE type='trigger' "
                 "AND name LIKE 'v2_trie_l%'") == 42,
          "A2: 24 + 18 trie triggers");
    CHECK(q1(db, "SELECT COUNT(*) FROM sqlite_master WHERE type='trigger' "
                 "AND name LIKE 'v2_valtot_%'") == 3, "A2: 3 totals triggers");
    int cap = -1;
    CHECK(nodus_witness_db_s21_trie_capture(fx.w, &cap) == 0 && cap == 0,
          "A2: the second gate is 0");
    CHECK(nodus_witness_db_s20_trie_capture(fx.w, &cap) == 0 && cap == 0,
          "A2: the first gate is still 0");
    CHECK(nodus_witness_db_s21_shape_ok(fx.w) == 1 &&
          nodus_witness_db_s20_trie_shape_ok(fx.w) == 1, "A2: both shapes ok");
    CHECK(q1(db, "SELECT self_stake_total FROM v2_validator_totals") == 3000 &&
          q1(db, "SELECT delegated_total FROM v2_validator_totals") == 100,
          "A2: the totals are seeded from the rows");
    CHECK(nodus_witness_db_migrate_v2s21(fx.w) == 0,
          "A3: a second run of the S21 rung is a no-op");
    CHECK(nodus_witness_db_migrate_v2s20(fx.w) == -1 &&
          nodus_witness_db_schema_version(fx.w, &ver) == 0 &&
          ver == NODUS_V2_SCHEMA_VERSION_S21,
          "A3: the S20 rung over an S21 database fails closed (a lower rung "
          "never runs over a newer schema), nothing moves");
    CHECK(nodus_witness_db_s20_reseed(fx.w) == 0, "A3: the open-time check");
    fx_close(&fx);

    /* an unknown version above 21 fails closed in the S21 rung */
    CHECK(fx_open(&fx, 0) == 0 && run_sql(fx.w->db, "PRAGMA user_version = 22")
          == 0, "A4: S20 fixture set to 22");
    CHECK(nodus_witness_db_migrate_v2s21(fx.w) == -1 &&
          nodus_witness_db_schema_version(fx.w, &ver) == 0 && ver == 22 &&
          q1(fx.w->db, "SELECT COUNT(*) FROM sqlite_master WHERE name = "
                       "'v2_trie_state_g7'") == 0,
          "A4: version 22 fails closed, no object created");
    fx_close(&fx);
    return 0;
}

/* ── B: schema shape ──────────────────────────────────────────────── */

static int test_shape(void) {
    fx_t fx;
    CHECK(fx_open(&fx, 1) == 0, "B0: S21 fixture");
    sqlite3 *db = fx.w->db;
    CHECK(nodus_witness_db_s21_shape_ok(fx.w) == 1, "B0: shape ok");

    CHECK(run_sql(db, "DROP TRIGGER v2_trie_l10_upd") == 0, "B1: drop one");
    CHECK(nodus_witness_db_s21_shape_ok(fx.w) == 0, "B1: noticed");
    CHECK(nodus_witness_db_s20_reseed(fx.w) == -1,
          "B1: the open-time check refuses it");
    CHECK(q1(db, "SELECT COUNT(*) FROM sqlite_master WHERE type='trigger' "
                 "AND name = 'v2_trie_l10_upd'") == 0,
          "B1: it was not silently recreated");
    CHECK(run_sql(db, "CREATE TRIGGER v2_trie_l10_upd AFTER UPDATE ON "
                      "delegations BEGIN SELECT 1; END") == 0,
          "B2: an altered trigger of the same name");
    CHECK(nodus_witness_db_s21_shape_ok(fx.w) == 0, "B2: noticed");
    CHECK(run_sql(db, "DROP TRIGGER v2_trie_l10_upd") == 0, "B2: drop it");
    /* restore from this build's own SQL: a fresh S21 fixture's text */
    {
        fx_t ref;
        CHECK(fx_open(&ref, 1) == 0, "B3: reference fixture");
        sqlite3_stmt *st = NULL;
        CHECK(sqlite3_prepare_v2(ref.w->db, "SELECT sql FROM sqlite_master "
              "WHERE type='trigger' AND name='v2_trie_l10_upd'", -1, &st,
              NULL) == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW,
              "B3: the stored SQL");
        char *sql = strdup((const char *)sqlite3_column_text(st, 0));
        sqlite3_finalize(st);
        fx_close(&ref);
        CHECK(sql && run_sql(db, sql) == 0, "B3: recreated");
        free(sql);
    }
    CHECK(nodus_witness_db_s21_shape_ok(fx.w) == 1 &&
          nodus_witness_db_s20_reseed(fx.w) == 0, "B3: restored, accepted");

    /* the second gate: a missing row, a value outside {0, 1} */
    int cap = -1;
    CHECK(run_sql(db, "DELETE FROM v2_trie_state_g7") == 0 &&
          nodus_witness_db_s21_trie_capture(fx.w, &cap) == -1,
          "B4: a missing gate row is -1, never a default");
    CHECK(run_sql(db, "INSERT INTO v2_trie_state_g7 VALUES (1, 0)") == 0 &&
          nodus_witness_db_s21_trie_capture(fx.w, &cap) == 0 && cap == 0,
          "B4: restored");
    CHECK(run_sql(db, "DROP TABLE v2_trie_state_g7; CREATE TABLE "
                      "v2_trie_state_g7(id INTEGER PRIMARY KEY, capture "
                      "INTEGER); INSERT INTO v2_trie_state_g7 VALUES (1, 7)")
          == 0 && nodus_witness_db_s21_trie_capture(fx.w, &cap) == -1,
          "B5: a gate value outside {0, 1} is -1");
    CHECK(nodus_witness_db_s21_shape_ok(fx.w) == 0 &&
          nodus_witness_db_s20_reseed(fx.w) == -1,
          "B5: a gate table without its CHECK is a shape drift");
    fx_close(&fx);
    return 0;
}

/* ── C: inert under generation 6 ──────────────────────────────────── */

static int test_inert_gen6(void) {
    fx_t fx;
    CHECK(fx_open(&fx, 1) == 0, "C0: S21 fixture");
    sqlite3 *db = fx.w->db;
    /* the old flag 1 (the generation-6 state), the second gate 0 */
    CHECK(begin(&fx) == 0 && nodus_witness_v2_trie_set_capture(fx.w, 1) == 0 &&
          commit(&fx) == 0, "C0: old flag 1");
    int cap = -1;
    CHECK(nodus_witness_db_s21_trie_capture(fx.w, &cap) == 0 && cap == 0,
          "C0: second gate 0");
    CHECK(begin(&fx) == 0, "C1: block");
    CHECK(utxo_sql(db, 1, 100) == 0, "C1: a leg 1 write");
    CHECK(val_sql(db, 0x11, 1000, 0) == 0 && roles_sql(db, 0x11) == 0 &&
          deleg_sql(db, 0x21, 0x11, 5, 1) == 0 &&
          evc_sql(db, 0x31, 9) == 0 && slash_sql(db, 0x11) == 0 &&
          cc_sql(db, 5, 1, 50, 40, 1) == 0, "C1: a write to each source table");
    CHECK(run_sql(db, "UPDATE validators SET self_stake = 5; UPDATE "
                      "delegations SET amount = 6; DELETE FROM "
                      "v2_evidence_committed; DELETE FROM chain_config_history")
          == 0, "C1: updates and deletes");
    CHECK(q1(db, "SELECT COUNT(*) FROM v2_trie_dirty WHERE leg = 1") == 1,
          "C1: the leg 1 write IS captured (generation-6 behaviour)");
    CHECK(q1(db, "SELECT COUNT(*) FROM v2_trie_dirty WHERE leg > 8") == 0,
          "C1: no key of a leg above 8 in v2_trie_dirty");
    CHECK(q1(db, "SELECT COUNT(*) FROM v2_trie_dirty2") == 0,
          "C1: v2_trie_dirty2 is empty");
    /* the generation-6 flush drains the block and 13-bis would pass */
    int64_t pending = -1;
    CHECK(nodus_witness_v2_trie_dirty_count(fx.w, &pending) == 0 &&
          pending == 1, "C1: the dirty count is the one leg 1 key");
    CHECK(rollback(&fx) == 0, "C1: rollback");
    fx_close(&fx);
    return 0;
}

/* ── D: triggers + flush, legs 9 .. 13 ────────────────────────────── */

static int test_triggers_flush(void) {
    fx_t fx;
    CHECK(fx_open(&fx, 1) == 0, "D0: S21 fixture");
    sqlite3 *db = fx.w->db;
    uint8_t empty[64];
    CHECK(evm_trie_empty_root(empty) == 0, "D0: empty root");
    CHECK(run_edge(&fx) == 0, "D0: the edge on empty tables");
    int cap = -1;
    CHECK(nodus_witness_db_s21_trie_capture(fx.w, &cap) == 0 && cap == 1,
          "D0: the second gate is 1");
    for (int leg = 9; leg <= 13; leg++) {
        uint8_t r[64];
        CHECK(nodus_witness_v2_trie_leg_root(fx.w, leg, r) == 0 &&
              memcmp(r, empty, 64) == 0, "D0: every new leg starts empty");
    }

    /* D1: the first population */
    CHECK(begin(&fx) == 0, "D1: block");
    CHECK(val_sql(db, 0x11, 1000, 30) == 0 && roles_sql(db, 0x11) == 0 &&
          val_sql(db, 0x12, 2000, 70) == 0 && roles_sql(db, 0x12) == 0 &&
          deleg_sql(db, 0x21, 0x11, 10, 4) == 0 &&
          deleg_sql(db, 0x22, 0x11, 20, 5) == 0 &&
          deleg_sql(db, 0x21, 0x12, 70, 6) == 0 &&
          evc_sql(db, 0x31, 9) == 0 && evc_sql(db, 0x32, 10) == 0 &&
          cc_sql(db, 5, 111, 50, 40, 1) == 0 &&
          cc_sql(db, 5, 222, 60, 41, 2) == 0 &&
          cc_sql(db, 26, 333, 70, 42, 3) == 0, "D1: rows");
    {
        uint8_t v[64], d1[64], d2[64], v2[64];
        fill64(v, 0x11); fill64(v2, 0x12); fill64(d1, 0x21); fill64(d2, 0x22);
        CHECK(dirty_has_blob(db, "v2_trie_dirty", 9, v, 64, NULL, 0) == 1 &&
              dirty_has_blob(db, "v2_trie_dirty", 9, v2, 64, NULL, 0) == 1,
              "D1: the L9 keys (validators and roles collapse)");
        CHECK(q1(db, "SELECT COUNT(*) FROM v2_trie_dirty WHERE leg = 9") == 2,
              "D1: exactly two L9 keys");
        CHECK(dirty_has_blob(db, "v2_trie_dirty2", 10, d1, 64, v, 64) == 1 &&
              dirty_has_blob(db, "v2_trie_dirty2", 10, d2, 64, v, 64) == 1 &&
              dirty_has_blob(db, "v2_trie_dirty2", 10, d1, 64, v2, 64) == 1 &&
              q1(db, "SELECT COUNT(*) FROM v2_trie_dirty2 WHERE leg = 10")
                  == 3, "D1: the three L10 keys as two typed columns");
        CHECK(q1(db, "SELECT COUNT(*) FROM v2_trie_dirty2 WHERE leg = 13 AND "
                     "typeof(k1) = 'integer' AND typeof(k2) = 'integer'") == 3,
              "D1: the L13 keys are two INTEGERs");
        CHECK(q1(db, "SELECT COUNT(*) FROM v2_trie_dirty WHERE leg = 12") == 2,
              "D1: the two L12 keys");
    }
    CHECK(flush13_commit(&fx) == 0, "D1: flush to 13");
    CHECK(q1(db, "SELECT COUNT(*) FROM v2_trie_dirty") == 0 &&
          q1(db, "SELECT COUNT(*) FROM v2_trie_dirty2") == 0,
          "D1: both dirty tables are empty");
    CHECK(verify_legs(&fx, "D1") == 0, "D1: roots = oracle = rebuild");
    uint8_t r9_d1[64];
    CHECK(nodus_witness_v2_trie_leg_root(fx.w, 9, r9_d1) == 0 &&
          memcmp(r9_d1, empty, 64) != 0, "D1: control, leg 9 moved");

    /* D2: updates (non-key and key columns) and deletes */
    CHECK(begin(&fx) == 0, "D2: block");
    CHECK(run_sql(db, "UPDATE validators SET self_stake = 1500 WHERE "
                      "self_stake = 1000") == 0, "D2: non-key update");
    CHECK(run_sql(db, "UPDATE delegations SET amount = 15 WHERE amount = 10")
          == 0 &&
          run_sql(db, "DELETE FROM delegations WHERE amount = 20") == 0 &&
          run_sql(db, "DELETE FROM v2_evidence_committed WHERE height = 10")
          == 0 &&
          run_sql(db, "UPDATE chain_config_history SET new_value = 999 WHERE "
                      "param_id = 5 AND effective_block = 50") == 0 &&
          run_sql(db, "UPDATE chain_config_history SET effective_block = 99 "
                      "WHERE param_id = 26") == 0,
          "D2: updates and deletes, incl. a key-column update");
    CHECK(q1(db, "SELECT COUNT(*) FROM v2_trie_dirty2 WHERE leg = 13 AND "
                 "k1 = 26") == 2,
          "D2: a key-column update dirties OLD and NEW (26, 70) and (26, 99)");
    CHECK(flush13_commit(&fx) == 0 && verify_legs(&fx, "D2") == 0,
          "D2: flush, roots = oracle = rebuild");

    /* D3: a roles-only write dirties the L9 key */
    CHECK(begin(&fx) == 0, "D3: block");
    CHECK(run_sql(db, "UPDATE v2_validator_roles SET "
                      "consensus_key_effective_epoch = 0 WHERE "
                      "validator_id = (SELECT pubkey_hash FROM validators "
                      "ORDER BY pubkey_hash LIMIT 1)") == 0, "D3: roles write");
    CHECK(q1(db, "SELECT COUNT(*) FROM v2_trie_dirty WHERE leg = 9") == 1,
          "D3: the roles trigger dirtied exactly the L9 key");
    CHECK(flush13_commit(&fx) == 0 && verify_legs(&fx, "D3") == 0,
          "D3: unchanged row, unchanged roots");

    /* D4: a key written and restored in one block leaves the root */
    uint8_t before[64], after[64];
    CHECK(nodus_witness_v2_trie_leg_root(fx.w, 12, before) == 0, "D4: before");
    CHECK(begin(&fx) == 0 && evc_sql(db, 0x77, 123) == 0 &&
          run_sql(db, "DELETE FROM v2_evidence_committed WHERE height = 123")
          == 0 && flush13_commit(&fx) == 0, "D4: written and restored");
    CHECK(nodus_witness_v2_trie_leg_root(fx.w, 12, after) == 0 &&
          memcmp(before, after, 64) == 0, "D4: the root is as it was");

    /* D5: a rolled-back block restores roots, dirty rows and the node table */
    uint8_t nd0[64], nd1[64], rd0[64], rd1[64], r9a[64], r9b[64];
    CHECK(nodes_digest(db, nd0) == 0 && roots_digest(db, rd0) == 0 &&
          nodus_witness_v2_trie_leg_root(fx.w, 9, r9a) == 0, "D5: dumps");
    CHECK(begin(&fx) == 0 && val_sql(db, 0x13, 3000, 0) == 0 &&
          roles_sql(db, 0x13) == 0 &&
          nodus_witness_v2_trie_flush_ex(fx.w, 13) == 0, "D5: block + flush");
    CHECK(nodus_witness_v2_trie_leg_root(fx.w, 9, r9b) == 0 &&
          memcmp(r9a, r9b, 64) != 0, "D5: control, the flush moved leg 9");
    CHECK(rollback(&fx) == 0, "D5: rollback");
    CHECK(nodes_digest(db, nd1) == 0 && roots_digest(db, rd1) == 0 &&
          memcmp(nd0, nd1, 64) == 0 && memcmp(rd0, rd1, 64) == 0,
          "D5: the node table and the roots are byte-identical");
    CHECK(q1(db, "SELECT COUNT(*) FROM v2_trie_dirty") == 0 &&
          q1(db, "SELECT COUNT(*) FROM v2_trie_dirty2") == 0,
          "D5: no dirty row survived");
    CHECK(verify_legs(&fx, "D5") == 0, "D5: still consistent");

    /* D6: delete everything, back to the empty roots */
    CHECK(begin(&fx) == 0, "D6: block");
    CHECK(run_sql(db, "DELETE FROM validators; DELETE FROM "
                      "v2_validator_roles; DELETE FROM delegations; DELETE "
                      "FROM v2_evidence_committed; DELETE FROM "
                      "chain_config_history") == 0, "D6: delete all");
    CHECK(flush13_commit(&fx) == 0 && verify_legs(&fx, "D6") == 0, "D6: ok");
    for (int leg = 9; leg <= 13; leg++) {
        uint8_t r[64];
        CHECK(nodus_witness_v2_trie_leg_root(fx.w, leg, r) == 0 &&
              memcmp(r, empty, 64) == 0, "D6: back to the empty root");
    }
    fx_close(&fx);
    return 0;
}

/* ── E: ceiling, guards, orphans, per-leg limits ──────────────────── */

static int test_ceiling_guards(void) {
    fx_t fx;
    CHECK(fx_open(&fx, 1) == 0, "E0: S21 fixture");
    sqlite3 *db = fx.w->db;
    CHECK(run_edge(&fx) == 0, "E0: edge");
    uint8_t root[64];

    /* the ceiling */
    CHECK(begin(&fx) == 0 && val_sql(db, 0x11, 1, 1) == 0 &&
          roles_sql(db, 0x11) == 0 && evc_sql(db, 0x31, 1) == 0 &&
          deleg_sql(db, 0x21, 0x11, 3, 1) == 0, "E1: block");
    CHECK(nodus_witness_v2_trie_flush_ex(fx.w, 8) == 0, "E1: flush to 8");
    CHECK(q1(db, "SELECT COUNT(*) FROM v2_trie_dirty WHERE leg > 8") == 2 &&
          q1(db, "SELECT COUNT(*) FROM v2_trie_dirty2 WHERE leg > 8") == 1,
          "E1: the keys of legs 9-13 are still pending");
    CHECK(nodus_witness_v2_trie_leg_root(fx.w, 9, root) == -1 &&
          nodus_witness_v2_trie_leg_root(fx.w, 10, root) == -1 &&
          nodus_witness_v2_trie_leg_root(fx.w, 12, root) == -1,
          "E1: a root read with a key of the leg pending is -1");
    {
        int64_t n = -1;
        CHECK(nodus_witness_v2_trie_dirty_count(fx.w, &n) == 0 && n == 3,
              "E1: the 13-bis count sees both tables");
    }
    CHECK(nodus_witness_v2_trie_flush_ex(fx.w, 9) == -1 &&
          nodus_witness_v2_trie_flush_ex(fx.w, 0) == -1 &&
          nodus_witness_v2_trie_flush_ex(fx.w, 14) == -1,
          "E1: a ceiling other than 8 and 13 is -1");
    CHECK(nodus_witness_v2_trie_flush_ex(fx.w, 13) == 0 &&
          q1(db, "SELECT COUNT(*) FROM v2_trie_dirty") == 0 &&
          q1(db, "SELECT COUNT(*) FROM v2_trie_dirty2") == 0,
          "E1: the flush to 13 drains both tables");
    CHECK(commit(&fx) == 0 &&
          nodus_witness_v2_trie_flush_ex(fx.w, 13) == -1 &&
          nodus_witness_v2_trie_flush(fx.w) == -1,
          "E1: a flush outside a transaction is -1");
    CHECK(verify_legs(&fx, "E1") == 0, "E1: consistent");

    /* a key in the table the leg does not use */
    {
        uint8_t k[64], k1[64], k2[64];
        fill64(k, 0x44); fill64(k1, 0x45); fill64(k2, 0x46);
        CHECK(begin(&fx) == 0, "E2: block");
        sqlite3_stmt *st = NULL;
        CHECK(sqlite3_prepare_v2(db, "INSERT INTO v2_trie_dirty2 (leg, k1, "
              "k2) VALUES (9, ?1, ?2)", -1, &st, NULL) == SQLITE_OK &&
              sqlite3_bind_blob(st, 1, k1, 64, SQLITE_STATIC) == SQLITE_OK &&
              sqlite3_bind_blob(st, 2, k2, 64, SQLITE_STATIC) == SQLITE_OK &&
              sqlite3_step(st) == SQLITE_DONE, "E2: a leg 9 key in dirty2");
        sqlite3_finalize(st);
        CHECK(nodus_witness_v2_trie_leg_root(fx.w, 9, root) == -1,
              "E2: a leg-9 key in the OTHER dirty table blocks the root read");
        CHECK(nodus_witness_v2_trie_flush_ex(fx.w, 13) == -1,
              "E2: and the flush refuses it (wrong table)");
        CHECK(rollback(&fx) == 0, "E2: rollback");
        CHECK(begin(&fx) == 0, "E3: block");
        st = NULL;
        CHECK(sqlite3_prepare_v2(db, "INSERT INTO v2_trie_dirty (leg, key) "
              "VALUES (10, ?1)", -1, &st, NULL) == SQLITE_OK &&
              sqlite3_bind_blob(st, 1, k, 64, SQLITE_STATIC) == SQLITE_OK &&
              sqlite3_step(st) == SQLITE_DONE, "E3: a leg 10 key in dirty");
        sqlite3_finalize(st);
        CHECK(nodus_witness_v2_trie_leg_root(fx.w, 10, root) == -1 &&
              nodus_witness_v2_trie_flush_ex(fx.w, 13) == -1,
              "E3: a leg-10 key in v2_trie_dirty: root read and flush -1");
        CHECK(rollback(&fx) == 0, "E3: rollback");
    }

    /* orphans: never a delete */
    CHECK(begin(&fx) == 0 && roles_sql(db, 0x61) == 0, "E4: roles only");
    CHECK(nodus_witness_v2_trie_flush_ex(fx.w, 13) == -1,
          "E4: a roles row without its validators row is -1");
    CHECK(rollback(&fx) == 0, "E4: rollback");
    CHECK(begin(&fx) == 0 && val_sql(db, 0x62, 1, 0) == 0, "E5: validators only");
    CHECK(nodus_witness_v2_trie_flush_ex(fx.w, 13) == -1,
          "E5: a validators row without its roles row is -1");
    CHECK(rollback(&fx) == 0, "E5: rollback");

    /* per-leg key limits */
    {
        uint8_t big[65];
        memset(big, 0x55, sizeof(big));
        CHECK(begin(&fx) == 0, "E6: block");
        sqlite3_stmt *st = NULL;
        /* legs 1-8 keep their > 64 refusal: leg 4 needs a roots row */
        CHECK(nodus_witness_v2_trie_build_all(fx.w) == 0,
              "E6: legs 1-8 roots exist");
        CHECK(sqlite3_prepare_v2(db, "INSERT INTO v2_trie_dirty (leg, key) "
              "VALUES (4, ?1)", -1, &st, NULL) == SQLITE_OK &&
              sqlite3_bind_blob(st, 1, big, 65, SQLITE_STATIC) == SQLITE_OK &&
              sqlite3_step(st) == SQLITE_DONE, "E6: a 65-byte leg 4 key");
        sqlite3_finalize(st);
        CHECK(nodus_witness_v2_trie_flush_ex(fx.w, 8) == -1 &&
              nodus_witness_v2_trie_flush(fx.w) == -1,
              "E6: legs 1-8: a key over 64 bytes is -1, as before");
        CHECK(rollback(&fx) == 0, "E6: rollback");
        CHECK(begin(&fx) == 0, "E7: block");
        st = NULL;
        CHECK(sqlite3_prepare_v2(db, "INSERT INTO v2_trie_dirty (leg, key) "
              "VALUES (9, ?1)", -1, &st, NULL) == SQLITE_OK &&
              sqlite3_bind_blob(st, 1, big, 65, SQLITE_STATIC) == SQLITE_OK &&
              sqlite3_step(st) == SQLITE_DONE, "E7: a 65-byte leg 9 key");
        sqlite3_finalize(st);
        CHECK(nodus_witness_v2_trie_flush_ex(fx.w, 13) == -1,
              "E7: leg 9 is exactly 64 bytes");
        CHECK(rollback(&fx) == 0, "E7: rollback");
        CHECK(begin(&fx) == 0, "E8: block");
        st = NULL;
        CHECK(sqlite3_prepare_v2(db, "INSERT INTO v2_trie_dirty2 (leg, k1, "
              "k2) VALUES (10, ?1, ?2)", -1, &st, NULL) == SQLITE_OK &&
              sqlite3_bind_blob(st, 1, big, 63, SQLITE_STATIC) == SQLITE_OK &&
              sqlite3_bind_blob(st, 2, big, 64, SQLITE_STATIC) == SQLITE_OK &&
              sqlite3_step(st) == SQLITE_DONE, "E8: a 63-byte half");
        sqlite3_finalize(st);
        CHECK(nodus_witness_v2_trie_flush_ex(fx.w, 13) == -1,
              "E8: leg 10 is two 64-byte halves");
        CHECK(rollback(&fx) == 0, "E8: rollback");
        CHECK(begin(&fx) == 0 && run_sql(db, "INSERT INTO v2_trie_dirty2 "
              "(leg, k1, k2) VALUES (13, 300, 1)") == 0, "E9: param 300");
        CHECK(nodus_witness_v2_trie_flush_ex(fx.w, 13) == -1,
              "E9: an L13 param_id above 255 is -1");
        CHECK(rollback(&fx) == 0, "E9: rollback");
    }
    fx_close(&fx);
    return 0;
}

/* ── F: the edge's trie part ──────────────────────────────────────── */

static int test_edge(void) {
    fx_t fx;
    CHECK(fx_open(&fx, 1) == 0, "F0: S21 fixture");
    sqlite3 *db = fx.w->db;
    int cap = -1;

    CHECK(nodus_witness_v2_trie_g7_edge(fx.w) == -1,
          "F1: outside a transaction is -1");
    CHECK(nodus_witness_v2_trie_set_capture_g7(fx.w, 1) == -1,
          "F1: the gate setter refuses outside a transaction");
    CHECK(begin(&fx) == 0 &&
          nodus_witness_v2_trie_set_capture_g7(fx.w, 2) == -1 &&
          nodus_witness_v2_trie_set_capture_g7(fx.w, -1) == -1,
          "F1: the gate setter refuses a value outside {0, 1}");
    CHECK(rollback(&fx) == 0, "F1: rollback");

    /* populated tables, the L1-L8 flag on, a leg 1 write earlier in the block */
    CHECK(begin(&fx) == 0 && nodus_witness_v2_trie_set_capture(fx.w, 1) == 0 &&
          commit(&fx) == 0, "F2: old flag 1");
    CHECK(begin(&fx) == 0 && nodus_witness_v2_trie_build_all(fx.w) == 0 &&
          commit(&fx) == 0, "F2: legs 1-8 built");
    CHECK(begin(&fx) == 0, "F2: block A-1");
    CHECK(val_sql(db, 0x11, 1000, 10) == 0 && roles_sql(db, 0x11) == 0 &&
          val_sql(db, 0x12, 2000, 0) == 0 && roles_sql(db, 0x12) == 0 &&
          deleg_sql(db, 0x21, 0x11, 10, 4) == 0 && evc_sql(db, 0x31, 9) == 0 &&
          cc_sql(db, 5, 1, 50, 40, 1) == 0 && cc_sql(db, 26, 2, 700, 40, 2) == 0,
          "F2: rows of all five tables (the second gate is 0: no capture)");
    CHECK(utxo_sql(db, 7, 321) == 0 &&
          q1(db, "SELECT COUNT(*) FROM v2_trie_dirty WHERE leg = 1") == 1,
          "F2: a leg 1 key captured earlier in the block");
    CHECK(q1(db, "SELECT COUNT(*) FROM v2_trie_dirty WHERE leg > 8") == 0 &&
          q1(db, "SELECT COUNT(*) FROM v2_trie_dirty2") == 0,
          "F2: legs 9-13 captured nothing before the edge");

    /* A refused edge, run inside the test's own savepoint. Atomicity is the
     * CALLER's rollback (comment of nodus_witness_v2_trie_g7_edge): the state
     * is read BEFORE the savepoint, right after the refusal (`rows_during`
     * = the root rows the refused edge left, the gate still 0) and AFTER the
     * rollback, which must restore the node table, the roots and the gate
     * exactly. */
    uint8_t nd_before[64];
    CHECK(nodes_digest(db, nd_before) == 0, "F3: node table dump");
    CHECK(run_sql(db, "SAVEPOINT s1") == 0, "F3: savepoint");
    CHECK(run_sql(db, "INSERT INTO v2_trie_dirty (leg, key) VALUES (9, "
                      "zeroblob(64))") == 0, "F3: a dirty row of leg 9");
    CHECK(nodus_witness_v2_trie_g7_edge(fx.w) == -1,
          "F3: a dirty row of a leg 9-13 refuses the edge");
    CHECK(q1(db, "SELECT COUNT(*) FROM v2_trie_roots WHERE leg > 8") == 5 &&
          nodus_witness_db_s21_trie_capture(fx.w, &cap) == 0 && cap == 0,
          "F3: DURING the refusal the build's five root rows are written (the "
          "dirty-row assertion is step 3) and the gate is still 0 - only the "
          "caller's rollback makes the edge atomic");
    CHECK(run_sql(db, "ROLLBACK TO s1") == 0 && run_sql(db, "RELEASE s1") == 0,
          "F3: back");
    {
        uint8_t nd_after[64];
        CHECK(nodus_witness_db_s21_trie_capture(fx.w, &cap) == 0 && cap == 0 &&
              q1(db, "SELECT COUNT(*) FROM v2_trie_roots WHERE leg > 8") == 0 &&
              q1(db, "SELECT COUNT(*) FROM v2_trie_dirty WHERE leg > 8") == 0 &&
              nodes_digest(db, nd_after) == 0 &&
              memcmp(nd_before, nd_after, 64) == 0,
              "F3: AFTER the rollback: no root row of legs 9-13, no dirty "
              "row, the gate 0, the node table byte-identical");
    }
    CHECK(run_sql(db, "SAVEPOINT s2") == 0 &&
          run_sql(db, "DROP TRIGGER v2_trie_l13_ins") == 0, "F4: drop a trigger");
    CHECK(nodus_witness_v2_trie_g7_edge(fx.w) == -1,
          "F4: a dropped generation-7 trigger refuses the edge");
    CHECK(q1(db, "SELECT COUNT(*) FROM v2_trie_roots WHERE leg > 8") == 0 &&
          nodus_witness_db_s21_trie_capture(fx.w, &cap) == 0 && cap == 0,
          "F4: refused at step 1: nothing written, gate 0");
    CHECK(run_sql(db, "ROLLBACK TO s2") == 0 && run_sql(db, "RELEASE s2") == 0,
          "F4: back");
    CHECK(run_sql(db, "SAVEPOINT s2b") == 0 &&
          run_sql(db, "DROP TRIGGER v2_trie_l4_upd") == 0,
          "F4b: drop an S20 trigger");
    CHECK(nodus_witness_v2_trie_g7_edge(fx.w) == -1,
          "F4b: the edge verifies all 42 triggers, the S20 ones too");
    CHECK(q1(db, "SELECT COUNT(*) FROM v2_trie_roots WHERE leg > 8") == 0 &&
          nodus_witness_db_s21_trie_capture(fx.w, &cap) == 0 && cap == 0,
          "F4b: refused at step 1: nothing written, gate 0");
    CHECK(run_sql(db, "ROLLBACK TO s2b") == 0 &&
          run_sql(db, "RELEASE s2b") == 0, "F4b: back");
    CHECK(run_sql(db, "SAVEPOINT s3") == 0 && slash_sql(db, 0x11) == 0 &&
          run_sql(db, "UPDATE v2_slash_record SET cut_source = 3") == 0,
          "F5: a slash record row the L11 reader refuses (cut_source 3 does "
          "not fit its one-byte field, answers item 8)");
    CHECK(nodus_witness_v2_trie_g7_edge(fx.w) == -1,
          "F5: an unbuildable leg refuses the edge");
    CHECK(q1(db, "SELECT COUNT(*) FROM v2_trie_roots WHERE leg > 8") == 0 &&
          nodus_witness_db_s21_trie_capture(fx.w, &cap) == 0 && cap == 0,
          "F5: refused inside the build, no root row written (the roots are "
          "written only after all five legs agree), gate 0");
    CHECK(run_sql(db, "ROLLBACK TO s3") == 0 && run_sql(db, "RELEASE s3") == 0,
          "F5: back");
    CHECK(nodus_witness_db_s21_trie_capture(fx.w, &cap) == 0 && cap == 0 &&
          q1(db, "SELECT COUNT(*) FROM v2_trie_roots WHERE leg > 8") == 0,
          "F5: no root row, the gate 0");

    /* the good case */
    CHECK(nodus_witness_v2_trie_g7_edge(fx.w) == 0, "F6: the edge");
    CHECK(nodus_witness_db_s21_trie_capture(fx.w, &cap) == 0 && cap == 1,
          "F6: the gate is 1");
    CHECK(q1(db, "SELECT COUNT(*) FROM v2_trie_dirty WHERE leg = 1") == 1,
          "F6: the leg 1 key of this block is STILL there (no dirty_clear)");
    CHECK(q1(db, "SELECT COUNT(*) FROM v2_trie_roots WHERE leg > 8") == 5,
          "F6: five new root rows");
    CHECK(nodus_witness_v2_trie_g7_edge(fx.w) == -1,
          "F6: a second edge in the same state is -1 (the gate is 1)");
    /* writes after the edge, in the same block, are captured for all legs */
    CHECK(val_sql(db, 0x13, 5, 0) == 0 && roles_sql(db, 0x13) == 0,
          "F7: a write after the edge");
    CHECK(q1(db, "SELECT COUNT(*) FROM v2_trie_dirty WHERE leg = 9") == 1,
          "F7: captured (gate 1)");
    CHECK(nodus_witness_v2_trie_flush_ex(fx.w, 13) == 0 && commit(&fx) == 0,
          "F7: 8-pre of A-1 flushes legs 1-13");
    CHECK(q1(db, "SELECT COUNT(*) FROM v2_trie_dirty") == 0, "F7: drained");
    CHECK(verify_legs(&fx, "F7") == 0, "F7: legs 9-13 = oracle = rebuild");
    {
        uint8_t stored[64], inc[64], full[64];
        CHECK(nodus_witness_v2_trie_leg_root(fx.w, 1, stored) == 0 &&
              nodus_witness_v2_trie_build_leg(fx.w, 1, inc, full) == 0 &&
              memcmp(stored, inc, 64) == 0 && memcmp(inc, full, 64) == 0,
              "F7: the leg 1 key was applied by that flush");
    }
    fx_close(&fx);
    return 0;
}

/* ── G: generation-6 byte identity (twin databases) ───────────────── */

static int twin_writes(fx_t *fx) {
    sqlite3 *db = fx->w->db;
    return begin(fx) == 0 && nodus_witness_v2_trie_set_capture(fx->w, 1) == 0 &&
           commit(fx) == 0 &&
           begin(fx) == 0 && nodus_witness_v2_trie_build_all(fx->w) == 0 &&
           commit(fx) == 0 &&
           begin(fx) == 0 && utxo_sql(db, 1, 100) == 0 &&
           utxo_sql(db, 2, 200) == 0 && token_sql(db, 3) == 0 &&
           name_sql(db, "alice", 4) == 0 && seg_sql(db, 1) == 0 &&
           seg_sql(db, 2) == 0 && vset_sql(db, 720) == 0 &&
           att_sql(db, 720) == 0 && nodus_witness_v2_trie_flush(fx->w) == 0 &&
           commit(fx) == 0 ? 0 : -1;
}

static int test_gen6_identity(void) {
    fx_t a, b;
    CHECK(fx_open(&a, 0) == 0 && fx_open(&b, 1) == 0, "G0: twins S20 / S21");
    CHECK(twin_writes(&a) == 0 && twin_writes(&b) == 0, "G1: same writes");
    uint8_t ra[64], rb[64], na[64], nb[64];
    CHECK(roots_digest(a.w->db, ra) == 0 && roots_digest(b.w->db, rb) == 0 &&
          memcmp(ra, rb, 64) == 0,
          "G1: the eight v2_trie_roots rows are identical");
    CHECK(q1(a.w->db, "SELECT COUNT(*) FROM v2_trie_roots") == 8 &&
          q1(b.w->db, "SELECT COUNT(*) FROM v2_trie_roots") == 8,
          "G1: exactly eight root rows on both (legs 9-13 are not built)");
    CHECK(nodes_digest(a.w->db, na) == 0 && nodes_digest(b.w->db, nb) == 0 &&
          memcmp(na, nb, 64) == 0, "G1: the node tables are identical");
    int64_t da = -1, db_ = -1;
    CHECK(nodus_witness_v2_trie_dirty_count(a.w, &da) == 0 &&
          nodus_witness_v2_trie_dirty_count(b.w, &db_) == 0 && da == 0 &&
          db_ == 0, "G1: the dirty counts are 0 on both");
    CHECK(q1(b.w->db, "SELECT COUNT(*) FROM v2_trie_dirty2") == 0 &&
          q1(b.w->db, "SELECT COUNT(*) FROM v2_trie_dirty WHERE leg > 8") == 0,
          "G1: the S21 twin captured nothing for legs 9-13");
    for (int leg = 1; leg <= 8; leg++) {
        uint8_t xa[64], xb[64];
        CHECK(nodus_witness_v2_trie_leg_root(a.w, leg, xa) == 0 &&
              nodus_witness_v2_trie_leg_root(b.w, leg, xb) == 0 &&
              memcmp(xa, xb, 64) == 0, "G1: each leg root read is identical");
    }
    /* writes of the HF-10 tables on the S21 twin under the old flag: no effect
     * on legs 1-8 and no capture */
    CHECK(begin(&b) == 0 && val_sql(b.w->db, 0x11, 1, 1) == 0 &&
          roles_sql(b.w->db, 0x11) == 0 && cc_sql(b.w->db, 1, 1, 1, 1, 1) == 0 &&
          nodus_witness_v2_trie_flush(b.w) == 0 && commit(&b) == 0,
          "G2: HF-10 table writes under generation 6");
    CHECK(roots_digest(b.w->db, rb) == 0 && memcmp(ra, rb, 64) == 0 &&
          nodes_digest(b.w->db, nb) == 0 && memcmp(na, nb, 64) == 0,
          "G2: the eight roots and the node table did not move");
    fx_close(&a);
    fx_close(&b);
    return 0;
}

/* ── H: the validator running totals ──────────────────────────────── */

static int totals_match(sqlite3 *db) {
    return q1(db, "SELECT self_stake_total = (SELECT COALESCE(SUM(self_stake),"
                  "0) FROM validators) AND delegated_total = (SELECT "
                  "COALESCE(SUM(total_delegated),0) FROM validators) FROM "
                  "v2_validator_totals WHERE id = 1") == 1;
}

static int test_totals(void) {
    fx_t fx;
    CHECK(fx_open(&fx, 1) == 0, "H0: S21 fixture");
    sqlite3 *db = fx.w->db;
    CHECK(totals_match(db) && q1(db, "SELECT self_stake_total FROM "
          "v2_validator_totals") == 0, "H0: empty = zero");
    CHECK(val_sql(db, 0x11, 1000, 30) == 0 && val_sql(db, 0x12, 2000, 70) == 0,
          "H1: inserts");
    CHECK(totals_match(db) &&
          q1(db, "SELECT self_stake_total FROM v2_validator_totals") == 3000 &&
          q1(db, "SELECT delegated_total FROM v2_validator_totals") == 100,
          "H1: totals follow the inserts");
    CHECK(run_sql(db, "UPDATE validators SET self_stake = 500 WHERE "
                      "self_stake = 1000") == 0 && totals_match(db) &&
          q1(db, "SELECT self_stake_total FROM v2_validator_totals") == 2500,
          "H2: an UPDATE of self_stake");
    CHECK(run_sql(db, "UPDATE validators SET total_delegated = 5 WHERE "
                      "total_delegated = 70") == 0 && totals_match(db) &&
          q1(db, "SELECT delegated_total FROM v2_validator_totals") == 35,
          "H3: an UPDATE of total_delegated");
    CHECK(run_sql(db, "UPDATE validators SET commission_bps = 600") == 0 &&
          totals_match(db), "H4: an UPDATE of another column changes nothing");
    CHECK(run_sql(db, "DELETE FROM validators WHERE self_stake = 500") == 0 &&
          totals_match(db) &&
          q1(db, "SELECT self_stake_total FROM v2_validator_totals") == 2000,
          "H5: a DELETE");
    /* tampered total: repaired by the open-time check */
    CHECK(run_sql(db, "UPDATE v2_validator_totals SET self_stake_total = 1") ==
          0 && !totals_match(db), "H6: tampered");
    CHECK(nodus_witness_db_s20_reseed(fx.w) == 0 && totals_match(db),
          "H6: the open-time re-seed repairs it");
    /* a dropped totals trigger is recreated (the S20 supply-trigger policy) */
    CHECK(run_sql(db, "DROP TRIGGER v2_valtot_upd") == 0 &&
          nodus_witness_db_s20_reseed(fx.w) == 0 &&
          q1(db, "SELECT COUNT(*) FROM sqlite_master WHERE type='trigger' AND "
                 "name = 'v2_valtot_upd'") == 1 &&
          nodus_witness_db_s21_shape_ok(fx.w) == 1,
          "H7: a dropped totals trigger is recreated at open");
    CHECK(run_sql(db, "UPDATE validators SET self_stake = 9") == 0 &&
          totals_match(db), "H7: and it works");
    fx_close(&fx);
    return 0;
}

/* ── I: L11, the slash-record leg ─────────────────────────────────── */

/* This test's own preimage of the record slash_sql writes: kind 1,
 * infraction 5, evidence block 6, cut boundary 720, q 1000, status 1,
 * cut_source 1, cut_amount 0. */
static int own_slashrec_value(const uint8_t vid[64], uint8_t out[64]) {
    uint8_t pre[16 + 64 + 1 + 32 + 1 + 1 + 8], inner[64], outer[65];
    size_t o = 0;
    memset(pre, 0, 16);
    memcpy(pre, "NDS.SLASHREC.v1", 15);                 o = 16;
    memcpy(pre + o, vid, 64);                           o += 64;
    pre[o++] = 1;
    be64(5, pre + o);    o += 8;
    be64(6, pre + o);    o += 8;
    be64(720, pre + o);  o += 8;
    be64(1000, pre + o); o += 8;
    pre[o++] = 1;
    pre[o++] = 1;
    be64(0, pre + o);    o += 8;
    if (o != 123 || o != sizeof(pre)) return -1;
    if (qgp_sha3_512(pre, sizeof(pre), inner) != 0) return -1;
    outer[0] = 0x00;
    memcpy(outer + 1, inner, 64);
    return qgp_sha3_512(outer, sizeof(outer), out);
}

static int test_l11_leg(void) {
    fx_t fx;
    CHECK(fx_open(&fx, 1) == 0, "I0: S21 fixture");
    sqlite3 *db = fx.w->db;
    uint8_t inc[64], full[64], empty[64];
    CHECK(evm_trie_empty_root(empty) == 0 &&
          nodus_witness_v2_trie_build_leg(fx.w, 11, inc, full) == 0 &&
          memcmp(inc, empty, 64) == 0 && memcmp(full, empty, 64) == 0,
          "I1: the empty L11 is the trie's empty root");
    CHECK(run_edge(&fx) == 0, "I1: edge on empty tables");
    CHECK(begin(&fx) == 0 && slash_sql(db, 0x11) == 0, "I2: block");
    uint8_t v[64];
    fill64(v, 0x11);
    CHECK(dirty_has_blob(db, "v2_trie_dirty", 11, v, 64, NULL, 0) == 1,
          "I2: the trigger captures the record's key (validator_id)");
    CHECK(nodus_witness_v2_trie_build_leg(fx.w, 11, inc, full) == 0 &&
          memcmp(inc, full, 64) == 0 && memcmp(inc, empty, 64) != 0,
          "I3: a record row builds; incremental = full, not empty");
    uint8_t val[64], key_root[64];
    CHECK(own_slashrec_value(v, val) == 0, "I3: own preimage");
    {
        /* a one-entry secured trie of (validator_id, own value) must equal
         * the leg (secured = the key is hashed with SHA3-512 first) */
        evm_trie_full_kv one = { v, 64, val, 64 };
        CHECK(evm_trie_full_root(&one, 1, 1, EVM_TRIE_FULL_SHA3_512,
                                 key_root) == 0 &&
              memcmp(key_root, full, 64) == 0,
              "I3: the leg equals a secured trie of (validator_id, "
              "SHA3-512(0x00 ‖ own 123-byte record))");
    }
    CHECK(nodus_witness_v2_trie_flush_ex(fx.w, 13) == 0,
          "I4: the flush applies the record");
    CHECK(rollback(&fx) == 0, "I4: rollback");
    CHECK(q1(db, "SELECT COUNT(*) FROM v2_slash_record") == 0, "I4: gone");
    /* a cut_source the one-byte field cannot hold, written behind the
     * schema's back (CHECK is >= 0 only): the build refuses it */
    CHECK(begin(&fx) == 0 && slash_sql(db, 0x12) == 0 &&
          run_sql(db, "UPDATE v2_slash_record SET cut_source = 3") == 0,
          "I5: cut_source 3");
    CHECK(nodus_witness_v2_trie_build_leg(fx.w, 11, inc, full) == -1,
          "I5: refused at the build");
    CHECK(rollback(&fx) == 0, "I5: rollback");
    fx_close(&fx);
    return 0;
}

/* ── J: SYS v8 composition and the evidence leaf ──────────────────── */

static int test_sys_v8(void) {
    uint8_t leg[14][64];
    for (int i = 0; i < 14; i++) memset(leg[i], 0xC0 + i, 64);
    uint8_t got[64], want[64], v7[64], swapped[64];
    uint8_t pre[16 + 14 * 64];
    memset(pre, 0, 16);
    memcpy(pre, "NDS.SYS.v8", 10);
    for (int i = 0; i < 14; i++) memcpy(pre + 16 + 64 * i, leg[i], 64);
    CHECK(qgp_sha3_512(pre, sizeof(pre), want) == 0, "J1: own preimage");
    CHECK(dna_v2_system_root_v8(leg[0], leg[1], leg[2], leg[3], leg[4],
          leg[5], leg[6], leg[7], leg[8], leg[9], leg[10], leg[11], leg[12],
          leg[13], got) == 0 && memcmp(got, want, 64) == 0,
          "J1: 'NDS.SYS.v8' zero-padded to 16 ‖ fourteen legs");
    CHECK(dna_v2_system_root_v7(leg[0], leg[1], leg[2], leg[3], leg[4],
          leg[5], leg[6], leg[7], leg[8], leg[9], leg[10], leg[11], v7) == 0 &&
          memcmp(v7, got, 64) != 0, "J2: differs from v7 over the same 12 legs");
    CHECK(dna_v2_system_root_v8(leg[0], leg[1], leg[2], leg[3], leg[4],
          leg[5], leg[6], leg[7], leg[8], leg[9], leg[10], leg[11], leg[13],
          leg[12], swapped) == 0 && memcmp(swapped, got, 64) != 0,
          "J3: the L11 / L12 positions are not interchangeable");
    CHECK(dna_v2_system_root_v8(NULL, leg[1], leg[2], leg[3], leg[4], leg[5],
          leg[6], leg[7], leg[8], leg[9], leg[10], leg[11], leg[12], leg[13],
          got) == -1 && dna_v2_system_root_v8(leg[0], leg[1], leg[2], leg[3],
          leg[4], leg[5], leg[6], leg[7], leg[8], leg[9], leg[10], leg[11],
          leg[12], NULL, got) == -1, "J4: a NULL leg is refused");

    uint8_t h[64], out[64], pre2[16 + 64 + 8];
    memset(h, 0x5E, 64);
    memset(pre2, 0, 16);
    memcpy(pre2, "NDS.EVCOMMIT.v1", 15);
    memcpy(pre2 + 16, h, 64);
    be64(0x0102030405060708ULL, pre2 + 80);
    CHECK(qgp_sha3_512(pre2, sizeof(pre2), want) == 0 &&
          dna_v2_evcommit_leaf_hash(h, 0x0102030405060708ULL, out) == 0 &&
          memcmp(out, want, 64) == 0, "J5: the evidence leaf preimage");
    CHECK(dna_v2_evcommit_leaf_hash(NULL, 1, out) == -1 &&
          dna_v2_evcommit_leaf_hash(h, 1, NULL) == -1, "J5: NULL refused");

    /* J6: the slash-record leaf (operator "a", answers item 8) */
    uint8_t vid[64], pre3[123];
    memset(vid, 0x7A, 64);
    memset(pre3, 0, 16);
    memcpy(pre3, "NDS.SLASHREC.v1", 15);
    memcpy(pre3 + 16, vid, 64);
    pre3[80] = 2;
    be64(0x1111111111111111ULL, pre3 + 81);
    be64(0x2222222222222222ULL, pre3 + 89);
    be64(0x3333333333333333ULL, pre3 + 97);
    be64(0x4444444444444444ULL, pre3 + 105);
    pre3[113] = 2;
    pre3[114] = 2;
    be64(0x5555555555555555ULL, pre3 + 115);
    CHECK(qgp_sha3_512(pre3, sizeof(pre3), want) == 0 &&
          dna_v2_slashrec_leaf_hash(vid, 2, 0x1111111111111111ULL,
              0x2222222222222222ULL, 0x3333333333333333ULL,
              0x4444444444444444ULL, 2, 2, 0x5555555555555555ULL, out) == 0 &&
          memcmp(out, want, 64) == 0,
          "J6: 'NDS.SLASHREC.v1' ‖ vid ‖ kind(1) ‖ 4×BE8 ‖ status(1) ‖ "
          "cut_source(1) ‖ cut_amount BE8 — 123 bytes");
    CHECK(dna_v2_slashrec_leaf_hash(vid, 3, 1, 1, 1, 1, 1, 0, 0, out) == -1 &&
          dna_v2_slashrec_leaf_hash(vid, 1, 1, 1, 1, 1, 3, 0, 0, out) == -1 &&
          dna_v2_slashrec_leaf_hash(vid, 1, 1, 1, 1, 1, 1, 3, 0, out) == -1 &&
          dna_v2_slashrec_leaf_hash(NULL, 1, 1, 1, 1, 1, 1, 0, 0, out) == -1 &&
          dna_v2_slashrec_leaf_hash(vid, 1, 1, 1, 1, 1, 1, 0, 0, NULL) == -1,
          "J6: kind / status / cut_source out of set, NULL refused");
    return 0;
}

/* ── L: the generation-7 gate consistency and the flush ceiling ────── */

static int test_gate_generation(void) {
    const uint32_t G6 = NODUS_RT_GEN_TRIE, G7 = NODUS_RT_GEN_SLASH;
    CHECK(G6 == 6 && G7 == 7 && NODUS_RT_GEN_SLASH_BASE == G6,
          "L0: the SLASH generation is 7, built on the trie generation (P-1)");
    fx_t a, fx;
    /* a database below S21: no second gate, generation 7 impossible */
    CHECK(fx_open(&a, 0) == 0, "L1: S20 fixture");
    CHECK(nodus_witness_v2_trie_gate_check(a.w, G6) == 0 &&
          nodus_witness_v2_trie_gate_check(a.w, 5) == 0 &&
          nodus_witness_v2_trie_gate_check(a.w, G7) == -1,
          "L1: below S21, generation 7 is -1, the others are fine");
    fx_close(&a);

    CHECK(fx_open(&fx, 1) == 0, "L2: S21 fixture");
    sqlite3 *db = fx.w->db;
    CHECK(nodus_witness_v2_trie_gate_check(fx.w, 5) == 0 &&
          nodus_witness_v2_trie_gate_check(fx.w, G6) == 0 &&
          nodus_witness_v2_trie_gate_check(fx.w, G7) == -1,
          "L2: gate 0: generations <= 6 agree, generation 7 does not");
    /* the generation-6 ceiling at gate 0 */
    CHECK(begin(&fx) == 0 && nodus_witness_v2_trie_set_capture(fx.w, 1) == 0 &&
          utxo_sql(db, 1, 5) == 0 && nodus_witness_v2_trie_build_all(fx.w) == 0,
          "L3: old flag 1, a leg 1 write");
    CHECK(nodus_witness_v2_trie_flush_for_generation(fx.w, G7) == -1 &&
          q1(db, "SELECT COUNT(*) FROM v2_trie_dirty WHERE leg = 1") == 1,
          "L3: a generation-7 flush with the gate 0 is -1 and flushes nothing");
    CHECK(commit(&fx) == 0, "L3: commit");
    CHECK(begin(&fx) == 0 && utxo_sql(db, 2, 6) == 0 &&
          nodus_witness_v2_trie_flush_for_generation(fx.w, G6) == 0 &&
          q1(db, "SELECT COUNT(*) FROM v2_trie_dirty") == 0 &&
          commit(&fx) == 0, "L3: at generation 6 the flush is the 8-leg one");

    /* the edge: block A-1 sets the gate; 8-pre then judges generation 7 */
    CHECK(begin(&fx) == 0 && utxo_sql(db, 3, 7) == 0 &&
          val_sql(db, 0x11, 1, 0) == 0 && roles_sql(db, 0x11) == 0,
          "L4: block A-1");
    CHECK(nodus_witness_v2_trie_g7_edge(fx.w) == 0, "L4: edge");
    CHECK(val_sql(db, 0x12, 2, 0) == 0 && roles_sql(db, 0x12) == 0,
          "L4: a write after the edge");
    CHECK(nodus_witness_v2_trie_flush_for_generation(fx.w, G6) == -1 &&
          q1(db, "SELECT COUNT(*) FROM v2_trie_dirty WHERE leg = 1") == 1 &&
          q1(db, "SELECT COUNT(*) FROM v2_trie_dirty WHERE leg = 9") == 1,
          "L4: the registry still at 6 with the gate 1 is -1 (the edge "
          "switched one and not the other), nothing flushed");
    CHECK(nodus_witness_v2_trie_flush_for_generation(fx.w, G7) == 0 &&
          q1(db, "SELECT COUNT(*) FROM v2_trie_dirty") == 0,
          "L4: A-1 at generation 7 flushes legs 1-13 in one flush");
    CHECK(commit(&fx) == 0 && verify_legs(&fx, "L4") == 0,
          "L4: legs 9-13 = oracle");
    CHECK(nodus_witness_v2_trie_gate_check(fx.w, G7) == 0 &&
          nodus_witness_v2_trie_gate_check(fx.w, G6) == -1,
          "L5: the block-start check: gate 1 agrees with 7 only");
    CHECK(begin(&fx) == 0 && nodus_witness_v2_trie_set_capture(fx.w, 0) == 0 &&
          commit(&fx) == 0 &&
          nodus_witness_v2_trie_gate_check(fx.w, G7) == -1,
          "L5: generation 7 with the first gate 0 is -1");
    CHECK(begin(&fx) == 0 && nodus_witness_v2_trie_set_capture(fx.w, 1) == 0 &&
          commit(&fx) == 0 && run_sql(db, "DROP TRIGGER v2_trie_l12_del") == 0 &&
          nodus_witness_v2_trie_gate_check(fx.w, G7) == -1,
          "L5: generation 7 with one of the 42 triggers missing is -1");
    CHECK(run_sql(db, "DELETE FROM v2_trie_state_g7") == 0 &&
          nodus_witness_v2_trie_gate_check(fx.w, G6) == -1 &&
          nodus_witness_v2_trie_gate_check(fx.w, G7) == -1,
          "L5: a missing gate row is -1 at every generation");
    fx_close(&fx);
    return 0;
}

/* ── M: nodus_rt_system_state_root selects SYS v8 from generation 7 ── */

static int test_rt_dispatch(void) {
    fx_t fx;
    CHECK(fx_open(&fx, 1) == 0, "M0: S21 fixture");
    CHECK(begin(&fx) == 0 && nodus_witness_v2_trie_set_capture(fx.w, 1) == 0 &&
          nodus_witness_v2_trie_build_all(fx.w) == 0 && commit(&fx) == 0,
          "M0: legs 1-8");
    CHECK(run_edge(&fx) == 0, "M0: legs 9-13");
    nodus_domain_runtime_t *rt = calloc(1, sizeof(*rt));
    CHECK(rt != NULL, "M0: runtime");
    uint8_t v7[64], v8[64], r6[64], r7[64], r5[64];
    rt->domain_id = DNA_DOMAIN_SYSTEM;
    CHECK(nodus_witness_system_root_v7(fx.w, v7) == 0 &&
          nodus_witness_system_root_v8(fx.w, v8) == 0 &&
          memcmp(v7, v8, 64) != 0, "M1: both compositions read, and differ");
    rt->generation = NODUS_RT_GEN_TRIE;
    CHECK(nodus_rt_system_state_root(rt, fx.w, r6) == 0 &&
          memcmp(r6, v7, 64) == 0, "M2: generation 6 composes SYS v7");
    rt->generation = NODUS_RT_GEN_SLASH;
    CHECK(nodus_rt_system_state_root(rt, fx.w, r7) == 0 &&
          memcmp(r7, v8, 64) == 0, "M3: generation 7 composes SYS v8");
    /* HF-11: generation 8 composes "NDS.SYS.v9" (legs 14-15 appended). This
     * S21 fixture has no L14 / L15 root rows (the HF-11 edge never ran), so
     * the v9 read is refused: -1 proves the dispatch left v8 (test_gov_vote
     * section K pins v9 itself) */
    rt->generation = NODUS_RT_GEN_GOV;
    CHECK(nodus_rt_system_state_root(rt, fx.w, r5) == -1,
          "M3: generation 8 selects SYS v9, not v8 (legs 14-15 unbuilt)");
    /* the v8 root follows L9-L13: a validator write moves it */
    CHECK(begin(&fx) == 0 && val_sql(fx.w->db, 0x11, 1, 0) == 0 &&
          roles_sql(fx.w->db, 0x11) == 0 && flush13_commit(&fx) == 0,
          "M4: a validator written");
    uint8_t v8b[64], v7b[64];
    CHECK(nodus_witness_system_root_v8(fx.w, v8b) == 0 &&
          memcmp(v8, v8b, 64) != 0, "M4: v8 moved");
    CHECK(nodus_witness_system_root_v7(fx.w, v7b) == 0, "M4: v7 still reads");
    /* a pending key: never a stale root */
    CHECK(begin(&fx) == 0 && evc_sql(fx.w->db, 0x31, 3) == 0 &&
          nodus_witness_system_root_v8(fx.w, v8b) == -1, "M5: pending key");
    CHECK(rollback(&fx) == 0, "M5: rollback");
    free(rt);
    fx_close(&fx);
    return 0;
}

/* ── N: the proof composition sequences of generation 7 ─────────────── */

static int test_proof_v8(void) {
    uint8_t sys[14][64], core[7][64], stor[4][64];
    for (int i = 0; i < 14; i++) memset(sys[i], 0x40 + i, 64);
    for (int i = 0; i < 7; i++) memset(core[i], 0x10 + i, 64);
    for (int i = 0; i < 4; i++) memset(stor[i], 0x20 + i, 64);
    /* the plan's positions (§7.3), written here independently */
    static const int pos8[14] = { 0, 0, 0, 0, 0, 0, 0, 3, 6, 0, 1, 12, 13, 2 };
    /* index = leg; legs 7..13 are the SYSTEM-only ones */
    uint8_t root8[64], root7[64];
    /* legs 5 / 6: the SYSTEM storage leg (position 8) IS the STOR v3 root of
     * the four storage legs, in both compositions */
    CHECK(dna_v2_storage_root_v3(stor[0], stor[1], stor[2], stor[3], sys[8])
          == 0, "N0: the STOR v3 root sits at SYSTEM position 8");
    CHECK(dna_v2_system_root_v8(sys[0], sys[1], sys[2], sys[3], sys[4],
          sys[5], sys[6], sys[7], sys[8], sys[9], sys[10], sys[11], sys[12],
          sys[13], root8) == 0 &&
          dna_v2_system_root_v7(sys[0], sys[1], sys[2], sys[3], sys[4],
          sys[5], sys[6], sys[7], sys[8], sys[9], sys[10], sys[11], root7) == 0,
          "N0: the two SYSTEM roots");
    dna_v2_domain_head_t head;
    memset(&head, 0, sizeof(head));
    head.domain_id = DNA_DOMAIN_SYSTEM;
    head.domain_height = 5;
    head.last_updated_global_height = 5;
    head.ruleset_version = 13;
    head.status = (uint8_t)DNA_DOMST_ACTIVE;
    uint8_t luh[1][64];
    memset(luh[0], 0x77, 64);

    for (int v8 = 0; v8 <= 1; v8++) {
        memcpy(head.domain_state_root, v8 ? root8 : root7, 64);
        dna_v2_proof_legs_t in;
        memset(&in, 0, sizeof(in));
        in.core = (const uint8_t (*)[64])core;
        in.stor = (const uint8_t (*)[64])stor;
        in.sys = (const uint8_t (*)[64])sys;
        in.heads = &head;
        in.luh = (const uint8_t (*)[64])luh;
        in.n_heads = 1;
        memset(in.replay, 0x88, 64);
        in.sys_v8 = v8;
        uint8_t dr[64], want_app[64];
        CHECK(dna_v2_domains_root_v2(&head, (const uint8_t (*)[64])luh, 1, dr)
              == 0 && dna_v2_global_root_v2(dr, in.replay, want_app) == 0,
              "N1: the expected AppHash, from the public functions");
        const int top = v8 ? 13 : 8;
        /* legs 5 / 6 start in the STOR composition (positions 0 / 3, 4
         * legs, 5 steps) and enter SYSTEM at position 8 in step 1; the
         * other legs start in SYSTEM (4 steps) */
        for (int leg = 5; leg <= top; leg++) {
            dna_v2_proof_step_t *st = calloc(DNA_V2_PROOF_STEPS_MAX,
                                             sizeof(*st));
            CHECK(st != NULL, "N2: alloc");
            size_t ns = 0;
            uint8_t lr[64], app[64];
            const int stor_leg = leg == 5 || leg == 6;
            const int sidx = stor_leg ? 1 : 0;       /* the SYSTEM step */
            const int spos = stor_leg ? (leg == 5 ? 0 : 3) : 0;
            int pos = stor_leg ? 8 : (v8 ? pos8[leg] : (leg == 7 ? 3 : 6));
            const uint8_t *want_lr = stor_leg ? stor[spos] : sys[pos];
            CHECK(dna_v2_state_proof_cp_build(leg, &in, st, &ns, lr, app) == 0 &&
                  ns == (stor_leg ? 5u : 4u) && memcmp(lr, want_lr, 64) == 0 &&
                  memcmp(app, want_app, 64) == 0 &&
                  st[sidx].n_legs == (v8 ? 14u : 12u) &&
                  st[sidx].i == (uint64_t)pos &&
                  (!stor_leg || (st[0].n_legs == 4u &&
                                 st[0].i == (uint64_t)spos)),
                  "N2: the chain starts at the plan's position and ends at "
                  "the AppHash");
            CHECK((v8 ? dna_v2_state_proof_cp_verify_v8(leg, lr, st, ns, app)
                      : dna_v2_state_proof_cp_verify(leg, lr, st, ns, app))
                      == 0, "N2: verifies in its own generation");
            CHECK((v8 ? dna_v2_state_proof_cp_verify(leg, lr, st, ns, app)
                      : dna_v2_state_proof_cp_verify_v8(leg, lr, st, ns, app))
                      != 0, "N2: and in the other one it does not");
            st[sidx].legs[pos][0] ^= 1;
            CHECK((v8 ? dna_v2_state_proof_cp_verify_v8(leg, lr, st, ns, app)
                      : dna_v2_state_proof_cp_verify(leg, lr, st, ns, app))
                      != 0, "N2: a changed leg breaks it");
            st[sidx].legs[pos][0] ^= 1;              /* restore */
            CHECK((v8 ? dna_v2_state_proof_cp_verify_v8(leg, lr, st, ns, app)
                      : dna_v2_state_proof_cp_verify(leg, lr, st, ns, app))
                      == 0, "N2: restored, it verifies again (the negative "
                      "above was the tamper, nothing else)");
            if (stor_leg) {
                /* the STOR -> SYS step: a changed sibling of the STOR
                 * composition changes its root, which then no longer sits at
                 * SYS position 8 */
                const int sib = spos == 0 ? 1 : 0;
                st[0].legs[sib][0] ^= 1;
                CHECK((v8 ? dna_v2_state_proof_cp_verify_v8(leg, lr, st, ns,
                                                            app)
                          : dna_v2_state_proof_cp_verify(leg, lr, st, ns, app))
                          != 0, "N2: a tampered STOR step breaks the STOR -> "
                          "SYS chain");
            }
            free(st);
        }
        if (!v8) {
            dna_v2_proof_step_t *st = calloc(DNA_V2_PROOF_STEPS_MAX,
                                             sizeof(*st));
            size_t ns = 0;
            CHECK(st && dna_v2_state_proof_cp_build(9, &in, st, &ns, NULL,
                                                    NULL) == -1,
                  "N3: legs 9-13 do not exist below generation 7");
            free(st);
        }
    }
    {
        dna_v2_proof_legs_t in;
        dna_v2_proof_step_t *st = calloc(DNA_V2_PROOF_STEPS_MAX, sizeof(*st));
        size_t ns = 0;
        memset(&in, 0, sizeof(in));
        in.core = (const uint8_t (*)[64])core;
        in.stor = (const uint8_t (*)[64])stor;
        in.sys = (const uint8_t (*)[64])sys;
        in.heads = &head;
        in.luh = (const uint8_t (*)[64])luh;
        in.n_heads = 1;
        in.sys_v8 = 1;
        CHECK(st && dna_v2_state_proof_cp_build(14, &in, st, &ns, NULL, NULL)
                  == -1 && dna_v2_state_proof_cp_build(0, &in, st, &ns, NULL,
                  NULL) == -1, "N4: leg 14 and leg 0 are refused");
        free(st);
    }
    return 0;
}

/* ── K: dirty_count by schema rung ────────────────────────────────── */

static int test_dirty_count(void) {
    fx_t a, b;
    CHECK(fx_open(&a, 0) == 0 && fx_open(&b, 1) == 0, "K0: S20 and S21");
    int64_t n = -1;
    CHECK(begin(&a) == 0 && run_sql(a.w->db, "INSERT INTO v2_trie_dirty "
          "(leg, key) VALUES (1, zeroblob(64))") == 0 &&
          nodus_witness_v2_trie_dirty_count(a.w, &n) == 0 && n == 1,
          "K1: S20: v2_trie_dirty only (no v2_trie_dirty2 exists)");
    CHECK(rollback(&a) == 0, "K1: rollback");
    CHECK(begin(&b) == 0 && run_sql(b.w->db, "INSERT INTO v2_trie_dirty "
          "(leg, key) VALUES (1, zeroblob(64)); INSERT INTO v2_trie_dirty2 "
          "(leg, k1, k2) VALUES (13, 1, 2)") == 0 &&
          nodus_witness_v2_trie_dirty_count(b.w, &n) == 0 && n == 2,
          "K2: S21: both tables");
    CHECK(rollback(&b) == 0, "K2: rollback");
    fx_close(&a);
    fx_close(&b);
    return 0;
}

int main(void) {
    int rc = 0;
    rc |= test_migration();
    rc |= rc ? 0 : test_shape();
    rc |= rc ? 0 : test_inert_gen6();
    rc |= rc ? 0 : test_triggers_flush();
    rc |= rc ? 0 : test_ceiling_guards();
    rc |= rc ? 0 : test_edge();
    rc |= rc ? 0 : test_gen6_identity();
    rc |= rc ? 0 : test_totals();
    rc |= rc ? 0 : test_l11_leg();
    rc |= rc ? 0 : test_sys_v8();
    rc |= rc ? 0 : test_dirty_count();
    rc |= rc ? 0 : test_gate_generation();
    rc |= rc ? 0 : test_rt_dispatch();
    rc |= rc ? 0 : test_proof_v8();
    if (rc) {
        fprintf(stderr, "test_hf10_trie_legs: FAILED (%d checks passed before "
                "the failure)\n", g_checks);
        return 1;
    }
    printf("test_hf10_trie_legs: %d checks passed\n", g_checks);
    return 0;
}
