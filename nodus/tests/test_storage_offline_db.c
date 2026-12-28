/**
 * @file nodus/tests/test_storage_offline_db.c
 * @brief Storage-offline rule (chain setting 28 STORAGE_FAIL_LIMIT), package
 *        4 — tests C and D of the plan (§8.1) on a REAL database, through
 *        the production step nodus_witness_storage_boundary_apply (the
 *        settlement and the placement it runs), not a re-composition of the
 *        pure functions (those are test_storage_offline.c parts B and C).
 *
 * Governing text: docs/plans/approved/2026-12-25-storage-offline.md §1.2,
 * §1.3, §5.4, §8.1 tests C and D; docs/plans/2026-12-25-storage-offline-
 * build-conditions.md §1 (L = 24 beside the listed values) and §2 (THE
 * TABLE — every expected value below is written from it: the counters by
 * the class of each case in `ex_counter`, the shares by floor(budget x w /
 * W) over the members the table puts in W, never read off the code).
 *
 * ── THE FIXTURE ─────────────────────────────────────────────────────────
 *  A chain BORN at generation 8 (v2_genesis_fixture.h v2x_born_cfg_make,
 *  the fixture of test_genesis_born / _t5c): generation 6 is in force from
 *  the first block, so the settlement reads the rule (the generations up
 *  to 5, test_storage_b2's fixture, always follow the old rule and could
 *  not show the new one). Seven validators of equal power sit in the
 *  snapshots; the test copies snapshot(E) to the epochs it settles. Storage
 *  members (registry rows), eight published segments and the rows of
 *  setting 28 are PLANTED; reports (v2_storage_reports) are planted with
 *  the bits the case needs, as test_storage_b2 plants owners. The boundary
 *  step runs for consecutive boundaries E, 2E, 3E, ... inside its own
 *  transaction, exactly the call the engine makes at a block (test_storage_
 *  b2 section G calls it the same way); no block is applied. The counters
 *  (the registry's live fail_streak) and the grace_until of the frozen set
 *  are re-planted before each settlement so each epoch's inputs are the
 *  table's row, not what the chain happened to compute.
 *
 * ── WHAT IT PROVES ──────────────────────────────────────────────────────
 *  C  SETTLEMENT, L = 4 and L = 24, seven members (P, Q: no grace; G1, G2,
 *     G3: in grace; U: no grace; S: SKIPPED, holds nothing), counters from
 *     3 to below L (3 at L = 4, 10 at L = 24) and at or above L, on three
 *     consecutive epochs settled at 3E, 4E and 5E:
 *       epoch 1 (all seven seats report): in grace and OK -> its exact
 *         share floor(budget x w / W) and counter 0; in grace and NOT OK ->
 *         the others' shares EQUAL, unit for unit, the model of the same
 *         epoch without that member (run once without G2 and once without
 *         G3), a counter of 0 stays 0 and a counter above 0 goes on; the
 *         skipped member with the presence bit steps to L + 11 (from
 *         L + 10: the epoch that brings it there does not reset it); pool
 *         1 is debited by exactly the sum of the shares and the pool pays
 *         a share ABOVE 0 (required);
 *       epoch 2 (only four seats report, the verdicts of P, G1 and S have
 *         NO EVIDENCE because one reporting seat is excluded for each by
 *         its owner): counters unchanged, P (no grace) stays in W with its
 *         weight and G1 (grace) is not in W, so U's share is floor(budget x
 *         w_U / (w_P + w_Q + w_U)) and differs from the one a W without P
 *         or with G1 would give (required); the skipped member waits at
 *         L + 11;
 *       epoch 3 (every member that holds files in grace and failing; the
 *         skipped member S parked at L + 11 with a bit of 0 and evidence):
 *         W = 0, pool 1 UNCHANGED, every counter by the table, S WAITS at
 *         L + 11 (the counter does not return by itself);
 *       epoch 4 (the same, S now with the presence bit): pool 1 unchanged,
 *         S returns to 0.
 *     Each settlement is required to have settled (sb.settled, F1 met) and
 *     to have read the NEW rule (rule at H paid_in_grace). Boundaries run
 *     E, 2E, ... 6E (consecutive, as the engine runs them).
 *  D  THE HEIGHT, L = 4 and L = 24, a row of 28 effective at A with
 *     A mod E = 2 (A = 2E + 2) and A mod E = E - 1 (A = 3E - 1): five
 *     members with counters 0, 2, 3, 13, 14 before A (so three are skipped
 *     by the old rule in set(2E); the test requires it). B1 = 3E. The
 *     epochs settled at B1 (H = E) and B1 + E (H = 2E) follow the OLD rule
 *     (counters 0 -> 0 with its share, 2 -> 3 -> 4, 3 -> 4 -> 5, 13 -> 14
 *     -> 0 (the old return), 14 -> 0 -> 0, written from the old rule's text
 *     and read back); the placement at B1 and at B1 + E follows the NEW
 *     rule: the holders of every segment equal the production selector
 *     over the counters frozen in the set and the limit L (so at L = 24 the
 *     members the old rule skipped hold files again, at L = 4 only those
 *     below 4); the K9 grace is set for exactly the members that got older
 *     files (n_new counted from the assignment rows before and after the
 *     boundary, grace_until = B1 + n_new x E), the members that only lost
 *     files have none, and the set contains a skipped member that gets it
 *     (required). The rule is read at A - 1 (old) and at A (new).
 *
 *  E  A LATER VOTE on setting 28 (package 5, plan §5.6) under a member
 *     parked at the old L + 11: a lowering (24 -> 8), a raise by less than
 *     12 (4 -> 10, 4 -> 15) and a raise by 12 or more (4 -> 16, 4 -> 24),
 *     each with the two epochs (H = E, 2E) that are still settled by the
 *     old limit; see the comment above run_e for what each proves and how
 *     it can pass falsely.
 *
 * ── FLAGS / ENVIRONMENT ─────────────────────────────────────────────────
 *  register_witness_test (NODUS_WITNESS_INTERNAL_API), EVM build only (the
 *  keyed tries and generation 8 exist only there); no environment, no
 *  fault injection. Runs at the build's DNAC_EPOCH_LENGTH (every height is
 *  derived from it; the boundaries used are 5E at most, below the first
 *  publication at 26E for E = 720, so no block row is needed). Exit 77 =
 *  this build's constants have no D7 / D8 literal (the version-7 document
 *  cannot be built): a skip, reported, never a pass. Four to six chains are
 *  derived (about a second each).
 *
 * ── WHAT IT LEAVES BEHIND ───────────────────────────────────────────────
 *  /tmp/v2x_<tag>_XXXXXX per chain, removed at the end of each case (left
 *  behind when a CHECK aborts).
 *
 * ── HOW IT CAN PASS FALSELY ─────────────────────────────────────────────
 *  - The boundary step is called directly, not through a block, so the
 *    leg roots, the engine's transaction and the report CheckTx path are
 *    not exercised here (the harness and test_storage_b2 do that); the
 *    reports are planted rows, which the settlement reads as the exec
 *    wrote them. A change that only breaks the exec's admission is not seen.
 *  - Segments, registry rows and the two inputs re-planted before each
 *    settlement (live counters, the frozen set's grace_until) are state
 *    the chain could have reached, not state it did reach in this run.
 *  - The holders model of D uses the production selector
 *    dna_v2_segment_holders_hrw (pinned to the independent oracle by
 *    test_hf9_kat); a wrong selector is that test's to catch.
 *  - A pool of 0 or a weight of 0 pays nothing in both worlds: the test
 *    requires budget > 0 and the shares it names to be > 0, and requires
 *    each member's hold to be > 0 where the case needs files.
 *  - The held counts are read from v2_storage_member_epoch (derived by the
 *    freeze) as INPUT of the model; a wrong held count moves the model and
 *    the settlement alike. They are asserted > 0 / == 0 where the case
 *    depends on it.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#define _DEFAULT_SOURCE   /* mkdtemp (the fixture) */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sqlite3.h>

#include "v2_genesis_fixture.h"

#include "witness/nodus_witness_roots_v2.h"
#include "witness/nodus_witness_runtime.h"
#include "witness/nodus_witness_v2_gen.h"
#include "witness/nodus_witness_v2_storage.h"
#include "storage/nodus_storage_pure.h"

#include "dnac/dnac.h"
#include "dnac/ledger_roots_v2.h"
#include "dnac/vset_wire.h"

static int g_checks = 0;

/* a failed CHECK ends the function that holds it (a later step would run on
 * a state the case did not reach) */
#define CHECK(cond, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        fprintf(stderr, "CHECK failed at %s:%d: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fputc('\n', stderr); \
        return 1; \
    } \
} while (0)

#define E_LEN    ((uint64_t)DNAC_EPOCH_LENGTH)
#define P_LEN    ((uint64_t)DNA_V2_SEGMENT_BLOCKS)
#define N_SEGS   8u
#define NM       7              /* members of C                           */
#define POOL1    10000000000000000ULL     /* 10^16 raw                    */

/* ── members ─────────────────────────────────────────────────────────── */

enum { MP = 0, MQ, MG1, MG2, MG3, MU, MS };   /* C's cast                 */
static const char *const MNAME[NM] = { "P", "Q", "G1", "G2", "G3", "U", "S" };

static uint8_t g_pk[NM][DNAC_PUBKEY_SIZE];
static uint8_t g_fp[NM][64];

static int members_init(void) {
    for (unsigned i = 0; i < NM; i++) {
        for (size_t j = 0; j < DNAC_PUBKEY_SIZE; j++)
            g_pk[i][j] = (uint8_t)(i * 41u + j * 13u + 9u);
        g_pk[i][0] = (uint8_t)(0x30 + i);
        if (qgp_sha3_512(g_pk[i], DNAC_PUBKEY_SIZE, g_fp[i]) != 0) return -1;
    }
    return 0;
}

static int member_of(const uint8_t fp[64]) {
    for (int i = 0; i < NM; i++)
        if (memcmp(g_fp[i], fp, 64) == 0) return i;
    return -1;
}

/* ── the chain ───────────────────────────────────────────────────────── */

typedef struct {
    v2x_chain_t c;
    nodus_witness_t *w;
    uint8_t chain32[DNA_CHAIN_ID_LEN];
    uint8_t owner[DNA_MAX_ACTIVE_VALIDATORS][64];   /* owner of seat s    */
    uint32_t n_seat;
} fx_t;

static int sqlx(nodus_witness_t *w, const char *sql) {
    char *err = NULL;
    if (sqlite3_exec(w->db, sql, NULL, NULL, &err) != SQLITE_OK) {
        fprintf(stderr, "SQL failed: %s [%s]\n", err ? err : "?", sql);
        sqlite3_free(err);
        return -1;
    }
    return 0;
}

static int64_t q1(nodus_witness_t *w, const char *sql) {
    sqlite3_stmt *st = NULL;
    int64_t v = -1;
    if (sqlite3_prepare_v2(w->db, sql, -1, &st, NULL) == SQLITE_OK &&
        sqlite3_step(st) == SQLITE_ROW)
        v = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    return v;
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

/* snapshot(H) as a copy of snapshot(E) with the epoch changed (the engine
 * writes one per epoch from the validators; this test applies no block). */
static int snap_ensure(nodus_witness_t *w, uint64_t H) {
    dna_vset_snapshot_t *s = NULL;
    int rc = nodus_witness_vset_get(w, H, &s, NULL);
    if (rc == 0) { dna_vset_free(&s); return 0; }
    if (rc != 1) return -1;
    if (nodus_witness_vset_get(w, E_LEN, &s, NULL) != 0 || !s ||
        s->selection_ruleset != DNA_VSET_RULESET_TOPN_V2)
        { dna_vset_free(&s); return -1; }
    s->epoch = H;
    const size_t cap = dna_vset_encoded_len_ex(s, DNA_VSET_RULESET_TOPN_V2);
    uint8_t *buf = cap ? malloc(cap) : NULL;
    uint8_t hash[DNA_VSET_HASH_LEN];
    size_t len = 0;
    int ret = -1;
    if (buf &&
        dna_vset_encode_ex(s, DNA_VSET_RULESET_TOPN_V2, buf, cap, &len) == 0 &&
        dna_vset_hash_ex(s, DNA_VSET_RULESET_TOPN_V2, hash) == 0 &&
        nodus_witness_vset_insert(w, H, buf, len, hash, H) == 0)
        ret = 0;
    free(buf);
    dna_vset_free(&s);
    return ret;
}

static int fx_open(fx_t *f, const char *tag) {
    memset(f, 0, sizeof(*f));
    v2x_cfgbox_t box;
    if (v2x_born_cfg_make(&box, 0x00, NODUS_RT_GEN_GOV, NULL, 0) != 0)
        return 77;                         /* no D7 / D8 literal: a skip  */
    if (v2x_chain_open_cfg(&f->c, tag, &box) != 0) {
        v2x_cfg_free(&box);
        return -1;
    }
    f->w = f->c.w;
    if (nodus_witness_v2_chain_id(f->w, f->chain32) != 0) return -1;
    dna_vset_snapshot_t *s = NULL;
    if (nodus_witness_vset_get(f->w, E_LEN, &s, NULL) != 0 || !s ||
        s->selection_ruleset != DNA_VSET_RULESET_TOPN_V2 ||
        s->active_count < 5 || s->active_count > DNA_MAX_ACTIVE_VALIDATORS) {
        dna_vset_free(&s);
        return -1;
    }
    f->n_seat = s->active_count;
    for (uint32_t i = 0; i < f->n_seat; i++)
        memcpy(f->owner[i], s->entries[i].owner_fp, 64);
    dna_vset_free(&s);
    /* pool 1 funds the storage reward */
    {
        char sql[128];
        snprintf(sql, sizeof(sql), "UPDATE v2_treasury SET balance = %llu "
                 "WHERE pool_id = 1", (unsigned long long)POOL1);
        if (sqlx(f->w, sql) != 0 || sqlite3_changes(f->w->db) != 1) return -1;
    }
    return 0;
}

static void fx_close(fx_t *f) { v2x_chain_close(&f->c); }

/* ── plants ──────────────────────────────────────────────────────────── */

static int reg_put(nodus_witness_t *w, int m, const uint8_t payee[64],
                   uint32_t counter) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "INSERT INTO v2_storage_nodes (node_fp, node_pk, payee_fp, "
            "bond, status, registered_height, exit_height, fail_streak, "
            "grace_until) VALUES (?1, ?2, ?3, 1000, 1, 1, 0, ?4, 0)", -1,
            &st, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_blob(st, 1, g_fp[m], 64, SQLITE_STATIC);
    sqlite3_bind_blob(st, 2, g_pk[m], DNAC_PUBKEY_SIZE, SQLITE_STATIC);
    sqlite3_bind_blob(st, 3, payee, 64, SQLITE_STATIC);
    sqlite3_bind_int64(st, 4, (sqlite3_int64)counter);
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    return rc == SQLITE_DONE ? 0 : -1;
}

static int counter_put(nodus_witness_t *w, int m, uint32_t counter) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db, "UPDATE v2_storage_nodes SET fail_streak = "
                           "?1 WHERE node_fp = ?2", -1, &st, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_int64(st, 1, (sqlite3_int64)counter);
    sqlite3_bind_blob(st, 2, g_fp[m], 64, SQLITE_STATIC);
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    return rc == SQLITE_DONE && sqlite3_changes(w->db) == 1 ? 0 : -1;
}

static int counter_get(nodus_witness_t *w, int m, uint32_t *out) {
    dna_v2_storage_node_row_t row;
    if (nodus_witness_storage_registry_get(w, g_fp[m], &row) != 0) return -1;
    *out = row.fail_streak;
    return 0;
}

static int grace_registry(nodus_witness_t *w, int m, uint64_t *out) {
    dna_v2_storage_node_row_t row;
    if (nodus_witness_storage_registry_get(w, g_fp[m], &row) != 0) return -1;
    *out = row.grace_until;
    return 0;
}

/* grace_until of member m in the FROZEN set(H) (what the settlement reads) */
static int set_grace_put(nodus_witness_t *w, uint64_t H, int m, uint64_t g) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db, "UPDATE v2_storage_set_members SET "
                           "grace_until = ?1 WHERE epoch_start = ?2 AND "
                           "node_fp = ?3", -1, &st, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_int64(st, 1, (sqlite3_int64)g);
    sqlite3_bind_int64(st, 2, (sqlite3_int64)H);
    sqlite3_bind_blob(st, 3, g_fp[m], 64, SQLITE_STATIC);
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    return rc == SQLITE_DONE && sqlite3_changes(w->db) == 1 ? 0 : -1;
}

static int seg_root(unsigned k, uint8_t out[64]) {
    uint8_t pre[16] = "so-db-seg......";
    pre[13] = (uint8_t)k;
    return qgp_sha3_512(pre, sizeof(pre), out);
}

static int seg_put(nodus_witness_t *w, unsigned k) {
    uint8_t r[64];
    sqlite3_stmt *st = NULL;
    if (seg_root(k, r) != 0 ||
        sqlite3_prepare_v2(w->db, "INSERT INTO v2_storage_segments (k, root, "
                           "published_height) VALUES (?1, ?2, 1)", -1, &st,
                           NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_int(st, 1, (int)k);
    sqlite3_bind_blob(st, 2, r, 64, SQLITE_STATIC);
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    return rc == SQLITE_DONE ? 0 : -1;
}

/* the reports of epoch H: the seats in `seats`, every one with the bitmap
 * whose bit of member m is bit_of[m] (bit i = member i of the set, fp ASC) */
static int reports_put(nodus_witness_t *w, uint64_t H, const int *seats,
                       size_t ns, const int *bit_of) {
    nodus_storage_set_t *set = calloc(1, sizeof(*set));
    int ret = -1;
    if (!set || nodus_witness_storage_set_get(w, H, set) != 0 ||
        set->count == 0 || set->count > 8 * 16)
        goto done;
    uint8_t bm[16];
    memset(bm, 0, sizeof(bm));
    for (uint32_t i = 0; i < set->count; i++) {
        const int m = member_of(set->fps[i]);
        if (m < 0) goto done;
        if (bit_of[m]) bm[i / 8u] |= (uint8_t)(1u << (i % 8u));
    }
    const size_t bl = (set->count + 7u) / 8u;
    for (size_t s = 0; s < ns; s++) {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(w->db, "INSERT INTO v2_storage_reports "
                "(epoch_start, seat, set_hash, bitmap) VALUES (?1, ?2, ?3, "
                "?4)", -1, &st, NULL) != SQLITE_OK)
            goto done;
        sqlite3_bind_int64(st, 1, (sqlite3_int64)H);
        sqlite3_bind_int(st, 2, seats[s]);
        sqlite3_bind_blob(st, 3, set->set_hash, 64, SQLITE_STATIC);
        sqlite3_bind_blob(st, 4, bm, (int)bl, SQLITE_STATIC);
        int rc = sqlite3_step(st);
        sqlite3_finalize(st);
        if (rc != SQLITE_DONE) goto done;
    }
    ret = 0;
done:
    free(set);
    return ret;
}

/* P x held_union(m, H) — the member's weight in epoch (H, H + E] */
static int weight_of(nodus_witness_t *w, uint64_t H, int m, uint64_t *out) {
    sqlite3_stmt *st = NULL;
    int ret = -1;
    if (sqlite3_prepare_v2(w->db, "SELECT held_union FROM "
                           "v2_storage_member_epoch WHERE epoch_start = ?1 "
                           "AND node_fp = ?2", -1, &st, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_int64(st, 1, (sqlite3_int64)H);
    sqlite3_bind_blob(st, 2, g_fp[m], 64, SQLITE_STATIC);
    if (sqlite3_step(st) == SQLITE_ROW) {
        *out = (uint64_t)sqlite3_column_int64(st, 0) * P_LEN;
        ret = 0;
    }
    sqlite3_finalize(st);
    return ret;
}

static int grace_in_set(nodus_witness_t *w, uint64_t H, int m, uint64_t *out) {
    sqlite3_stmt *st = NULL;
    int ret = -1;
    if (sqlite3_prepare_v2(w->db, "SELECT grace_until FROM "
                           "v2_storage_set_members WHERE epoch_start = ?1 "
                           "AND node_fp = ?2", -1, &st, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_int64(st, 1, (sqlite3_int64)H);
    sqlite3_bind_blob(st, 2, g_fp[m], 64, SQLITE_STATIC);
    if (sqlite3_step(st) == SQLITE_ROW) {
        *out = (uint64_t)sqlite3_column_int64(st, 0);
        ret = 0;
    }
    sqlite3_finalize(st);
    return ret;
}

static int pool1_get(nodus_witness_t *w, uint64_t *out) {
    int64_t v = q1(w, "SELECT balance FROM v2_treasury WHERE pool_id = 1");
    if (v < 0) return -1;
    *out = (uint64_t)v;
    return 0;
}

static int accrual_get(nodus_witness_t *w, const uint8_t owner[64],
                       uint64_t *out) {
    sqlite3_stmt *st = NULL;
    *out = 0;
    if (sqlite3_prepare_v2(w->db, "SELECT amount FROM v2_reward_accrual "
                           "WHERE owner_fp = ?1", -1, &st, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_blob(st, 1, owner, 64, SQLITE_STATIC);
    int rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) *out = (uint64_t)sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    return rc == SQLITE_ROW || rc == SQLITE_DONE ? 0 : -1;
}

/* the boundary step, as the engine calls it: inside its own transaction */
static int bapply(fx_t *f, uint64_t B, nodus_storage_boundary_t *sb) {
    if (sqlx(f->w, "BEGIN IMMEDIATE") != 0) return -1;
    int rc = nodus_witness_storage_boundary_apply(f->w, B, f->chain32, sb);
    if (rc != 0) {
        (void)sqlx(f->w, "ROLLBACK");
        fprintf(stderr, "boundary_apply(%llu) returned %d\n",
                (unsigned long long)B, rc);
        return -1;
    }
    return sqlx(f->w, "COMMIT");
}

/* ── the table, written from the build conditions §2 (one class a case) ─ */

enum { VNE = 0, VOK = 1, VNOK = 2 };           /* the verdict             */

typedef struct {
    uint64_t w;          /* P x held_union in the epoch (0 = holds nothing) */
    int      grace;      /* H < grace_until                                 */
    int      v;          /* VNE / VOK / VNOK                                */
    uint32_t old;        /* the live counter                                */
} mem_t;

/* the counter after one settled epoch, NEW rule at L */
static uint32_t ex_counter(uint32_t L, const mem_t *m) {
    const uint32_t park = L + 11u;
    const uint32_t step = m->old <= L + 10u ? m->old + 1u : park;
    const int hold = m->w > 0;
    if (m->v == VNE) return m->old;                       /* no evidence  */
    if (hold) {
        if (m->v == VOK) return 0u;                       /* paid, reset  */
        if (m->grace && m->old == 0u) return 0u;          /* stays 0      */
        return step;                                      /* STEP         */
    }
    if (m->old < L) return m->old;                        /* nothing here */
    if (m->v == VOK) return m->old <= L + 10u ? m->old + 1u : 0u; /* seen */
    return step;                                          /* not seen     */
}

/* W and the shares of one epoch under the NEW rule: a member not in grace
 * is in W whatever its verdict; a member in grace only when OK; only an OK
 * member in W with weight is paid floor(budget x w / W). */
static void ex_pay(const mem_t *m, size_t n, uint64_t pool, uint64_t *W,
                   uint64_t *share, uint64_t *budget) {
    *W = 0;
    *budget = pool >> NODUS_V2_GEN_REWARD_DIVISOR_LOG2;
    for (size_t i = 0; i < n; i++) {
        share[i] = 0;
        if (m[i].w > 0 && (!m[i].grace || m[i].v == VOK)) *W += m[i].w;
    }
    for (size_t i = 0; i < n; i++)
        if (*W > 0 && m[i].v == VOK && m[i].w > 0 &&
            (!m[i].grace || m[i].v == VOK))
            share[i] = (uint64_t)(((unsigned __int128)*budget * m[i].w) / *W);
}

/* ── C: the settlement ───────────────────────────────────────────────── */

/* One settled epoch: re-plant the live counters and the frozen set's
 * grace, plant the reports, run the boundary, compare with the table.
 * `omit` = a member index whose row is dropped from the "same epoch
 * without that member" run, or -1. @return 0 / 1. */
typedef struct {
    uint32_t     L;
    uint64_t     H;                 /* the epoch settled at H + 2E        */
    const uint32_t *old;            /* live counters before the step      */
    const int   *grace;             /* in grace at H                      */
    const int   *verdict;           /* the verdict the planted bits give  */
    const int   *seats;             /* reporting seats                    */
    size_t       n_seats;
    const int   *bit;               /* the bit of each member, per seat   */
    int          expect_pay;        /* a share above 0 is required        */
} epoch_t;

static int settle_epoch(fx_t *f, const epoch_t *e, const char *label,
                        uint32_t out_counter[NM], uint64_t *pool_before_out,
                        uint64_t *pool_after_out) {
    nodus_witness_t *w = f->w;
    nodus_storage_rule_t rule;
    const uint64_t B = e->H + 2 * E_LEN;
    CHECK(nodus_witness_storage_epoch_rule(w, e->H, &rule) == 0 &&
          rule.paid_in_grace == 1 && rule.fail_limit == e->L,
          "%s: the rule at H = %llu is the NEW rule at L = %u", label,
          (unsigned long long)e->H, (unsigned)e->L);
    for (int m = 0; m < NM; m++) {
        CHECK(counter_put(w, m, e->old[m]) == 0, "%s: plant counter", label);
        CHECK(set_grace_put(w, e->H, m, e->grace[m] ? 10 * E_LEN : 0) == 0,
              "%s: plant grace of the frozen set", label);
    }
    CHECK(reports_put(w, e->H, e->seats, e->n_seats, e->bit) == 0,
          "%s: plant reports", label);

    /* the inputs of the model, read before the step */
    mem_t mem[NM];
    uint64_t pay_before[NM], pool_before = 0;
    for (int m = 0; m < NM; m++) {
        mem[m].w = 0;
        CHECK(weight_of(w, e->H, m, &mem[m].w) == 0,
              "%s: member_epoch row of %s at H", label, MNAME[m]);
        mem[m].grace = e->grace[m];
        mem[m].v = e->verdict[m];
        mem[m].old = e->old[m];
        dna_v2_storage_node_row_t row;
        CHECK(nodus_witness_storage_registry_get(w, g_fp[m], &row) == 0 &&
              accrual_get(w, row.payee_fp, &pay_before[m]) == 0,
              "%s: payee accrual before", label);
    }
    CHECK(pool1_get(w, &pool_before) == 0, "%s: pool 1", label);

    nodus_storage_boundary_t sb;
    CHECK(bapply(f, B, &sb) == 0, "%s: the boundary step at %llu", label,
          (unsigned long long)B);
    CHECK(sb.active == 1 && sb.settled == 1,
          "%s: the epoch SETTLED (F1 met, the settlement ran)", label);

    uint64_t pool_after = 0;
    CHECK(pool1_get(w, &pool_after) == 0, "%s: pool 1 after", label);
    uint64_t W = 0, share[NM], budget = 0;
    ex_pay(mem, NM, pool_before, &W, share, &budget);
    uint64_t sum = 0;
    for (int m = 0; m < NM; m++) sum += share[m];
    CHECK(pool_before - pool_after == sum && sb.accrued == sum,
          "%s: pool 1 debited by exactly the sum of the shares (%llu)", label,
          (unsigned long long)sum);
    if (e->expect_pay)
        CHECK(budget > 0 && sum > 0, "%s: the pool pays a share above 0 "
              "(budget %llu, sum %llu)", label, (unsigned long long)budget,
              (unsigned long long)sum);
    for (int m = 0; m < NM; m++) {
        dna_v2_storage_node_row_t row;
        uint64_t after = 0;
        CHECK(nodus_witness_storage_registry_get(w, g_fp[m], &row) == 0 &&
              accrual_get(w, row.payee_fp, &after) == 0, "%s: accrual", label);
        CHECK(after - pay_before[m] == share[m],
              "%s: %s is credited its exact share %llu (got %llu)", label,
              MNAME[m], (unsigned long long)share[m],
              (unsigned long long)(after - pay_before[m]));
        uint32_t c = 0;
        CHECK(counter_get(w, m, &c) == 0, "%s: counter", label);
        const uint32_t want = ex_counter(e->L, &mem[m]);
        CHECK(c == want, "%s: %s counter %u -> %u (table says %u)", label,
              MNAME[m], (unsigned)e->old[m], (unsigned)c, (unsigned)want);
        out_counter[m] = c;
    }
    *pool_before_out = pool_before;
    *pool_after_out = pool_after;
    return 0;
}

static int run_c(uint32_t L) {
    fx_t f;
    int rc = fx_open(&f, "soC");
    if (rc != 0) return rc;
    nodus_witness_t *w = f.w;
    char lab[64];
    const uint32_t lowc = L == 4 ? 3u : 10u;       /* from 3 to below L   */
    fprintf(stderr, "test_storage_offline_db C: L = %u, E = %llu, lowc = %u\n",
            (unsigned)L, (unsigned long long)E_LEN, (unsigned)lowc);
    CHECK(E_LEN >= 8, "no epoch boundary among heights 1..7");
    CHECK(lowc >= 3 && lowc < L, "a counter from 3 to below L");

    /* the rule: setting 28 = L from block 1 */
    CHECK(cc_row(w, DNAC_CFG_STORAGE_FAIL_LIMIT, L, 1, 9000) == 0, "row 28");
    /* members: P, G1, S are excluded-by-owner for the no-evidence epoch (the
     * owner of seat 1, 2, 3 is their payee); the rest are their own payee */
    const uint8_t *payee[NM];
    for (int m = 0; m < NM; m++) payee[m] = g_fp[m];
    payee[MP] = f.owner[1];
    payee[MG1] = f.owner[2];
    payee[MS] = f.owner[3];
    for (int m = 0; m < NM; m++)
        CHECK(reg_put(w, m, payee[m], m == MS ? L + 10u : 0u) == 0,
              "register %s", MNAME[m]);
    for (unsigned k = 1; k <= N_SEGS; k++) CHECK(seg_put(w, k) == 0, "seg");
    for (uint64_t k = 2; k <= 4; k++)
        CHECK(snap_ensure(w, k * E_LEN) == 0, "snapshot(%llu E)",
              (unsigned long long)k);
    {
        uint64_t pw[DNA_MAX_ACTIVE_VALIDATORS];
        dna_vset_snapshot_t *s = NULL;
        CHECK(nodus_witness_vset_get(w, 2 * E_LEN, &s, NULL) == 0 && s &&
              nodus_witness_vset_powers(w, s, pw) == 0, "powers");
        for (uint32_t i = 1; i < s->active_count; i++)
            CHECK(pw[i] == pw[0] && pw[i] > 0, "equal seat powers");
        dna_vset_free(&s);
    }
    nodus_storage_boundary_t sb;
    CHECK(bapply(&f, E_LEN, &sb) == 0 && bapply(&f, 2 * E_LEN, &sb) == 0,
          "boundaries E and 2E (the first freezes)");
    for (uint64_t H = E_LEN; H <= 2 * E_LEN; H += E_LEN)
        for (int m = 0; m < NM; m++) {
            uint64_t wt = 1;
            CHECK(weight_of(w, H, m, &wt) == 0, "member_epoch(H)");
            if (m == MS)
                CHECK(wt == 0, "S (skipped) holds nothing at %llu",
                      (unsigned long long)H);
            else
                CHECK(wt > 0, "%s holds files at %llu (the case needs it)",
                      MNAME[m], (unsigned long long)H);
        }

    uint32_t cnt[NM];
    uint64_t pool_b = 0, pool_a = 0;
    static const int all_seats[7] = { 0, 1, 2, 3, 4, 5, 6 };
    static const int four_seats[4] = { 1, 2, 3, 4 };
    CHECK(f.n_seat == 7, "seven seats");

    /* ── epoch 1: H = E, settled at 3E ─────────────────────────────────── */
    {
        const uint32_t old[NM] = { lowc, lowc, L, 0, lowc, lowc, L + 10u };
        const int grace[NM]   = { 0, 0, 1, 1, 1, 0, 0 };
        const int verdict[NM] = { VOK, VNOK, VOK, VNOK, VNOK, VOK, VOK };
        const int bit[NM]     = { 1, 0, 1, 0, 0, 1, 1 };
        epoch_t e = { L, E_LEN, old, grace, verdict, all_seats, 7, bit, 1 };
        snprintf(lab, sizeof(lab), "L%u epoch 1", (unsigned)L);
        if (settle_epoch(&f, &e, lab, cnt, &pool_b, &pool_a) != 0) return 1;
        /* the literal anchors of the table */
        CHECK(cnt[MP] == 0 && cnt[MG1] == 0, "in grace and OK: counter 0");
        CHECK(cnt[MQ] == lowc + 1 && cnt[MG3] == lowc + 1,
              "NOT OK: a counter above 0 steps (also in grace)");
        CHECK(cnt[MG2] == 0, "in grace, NOT OK, counter 0: stays 0");
        CHECK(cnt[MS] == L + 11u, "skipped, presence OK at L + 10: L + 11");
        /* in grace and failed: the others' shares equal the same epoch
         * WITHOUT that member, unit for unit */
        for (int omit = MG2; omit <= MG3; omit++) {
            mem_t full[NM], cut[NM];
            size_t nc = 0;
            for (int m = 0; m < NM; m++) {
                full[m].w = 0;
                CHECK(weight_of(w, E_LEN, m, &full[m].w) == 0, "w");
                full[m].grace = grace[m];
                full[m].v = verdict[m];
                full[m].old = old[m];
                if (m != omit) cut[nc++] = full[m];
            }
            CHECK(full[omit].w > 0, "the omitted member holds files");
            uint64_t W1, s1[NM], b1, W2, s2[NM], b2;
            ex_pay(full, NM, pool_b, &W1, s1, &b1);
            ex_pay(cut, nc, pool_b, &W2, s2, &b2);
            CHECK(W1 == W2 && b1 == b2, "W does not see the failed member");
            size_t j = 0;
            for (int m = 0; m < NM; m++) {
                if (m == omit) continue;
                CHECK(s1[m] == s2[j], "share of %s equals the epoch without "
                      "%s", MNAME[m], MNAME[omit]);
                j++;
            }
        }
        /* the model discriminates: counting a failed member's weight in W
         * (the old rule's whole-grace weight, or "always counted") would
         * move P's share */
        {
            uint64_t wp = 0, wg2 = 0, W = 0, share[NM], b = 0;
            mem_t mm[NM];
            for (int m = 0; m < NM; m++) {
                mm[m].w = 0;
                CHECK(weight_of(w, E_LEN, m, &mm[m].w) == 0, "w");
                mm[m].grace = grace[m];
                mm[m].v = verdict[m];
                mm[m].old = old[m];
            }
            ex_pay(mm, NM, pool_b, &W, share, &b);
            wp = mm[MP].w;
            wg2 = mm[MG2].w;
            CHECK(share[MP] > 0 && share[MG1] > 0 && wg2 > 0 &&
                  (uint64_t)(((unsigned __int128)b * wp) / (W + wg2)) !=
                  share[MP],
                  "the test discriminates: P's share moves if G2's weight "
                  "were in W");
        }
    }

    /* ── epoch 2: H = 2E, settled at 4E — no evidence ─────────────────── */
    {
        const uint32_t old[NM] = { lowc, lowc, lowc, 0, lowc, lowc, L + 11u };
        const int grace[NM]   = { 0, 0, 1, 1, 1, 0, 0 };
        const int verdict[NM] = { VNE, VNOK, VNE, VNOK, VNOK, VOK, VNE };
        const int bit[NM]     = { 1, 0, 1, 0, 0, 1, 1 };
        epoch_t e = { L, 2 * E_LEN, old, grace, verdict, four_seats, 4, bit,
                      1 };
        snprintf(lab, sizeof(lab), "L%u epoch 2", (unsigned)L);
        if (settle_epoch(&f, &e, lab, cnt, &pool_b, &pool_a) != 0) return 1;
        CHECK(cnt[MP] == lowc && cnt[MG1] == lowc && cnt[MS] == L + 11u,
              "no evidence: P, G1 and S counters unchanged (S waits at L + 11)");
        CHECK(cnt[MQ] == lowc + 1, "Q (no grace, NOT OK): STEP");
        CHECK(cnt[MG2] == 0 && cnt[MG3] == lowc + 1, "G2 stays 0, G3 steps");
        mem_t mm[NM];
        for (int m = 0; m < NM; m++) {
            mm[m].w = 0;
            CHECK(weight_of(w, 2 * E_LEN, m, &mm[m].w) == 0, "w");
            mm[m].grace = grace[m];
            mm[m].v = verdict[m];
            mm[m].old = old[m];
        }
        const uint64_t b = pool_b >> NODUS_V2_GEN_REWARD_DIVISOR_LOG2;
        const uint64_t wP = mm[MP].w, wQ = mm[MQ].w, wU = mm[MU].w;
        const uint64_t wG1 = mm[MG1].w;
        const uint64_t u_exact =
            (uint64_t)(((unsigned __int128)b * wU) / (wP + wQ + wU));
        CHECK(pool_b - pool_a == u_exact && u_exact > 0,
              "U (OK) is paid floor(budget x w_U / (w_P + w_Q + w_U)): P "
              "(no evidence, no grace) stays in W");
        CHECK((uint64_t)(((unsigned __int128)b * wU) / (wQ + wU)) != u_exact &&
              (uint64_t)(((unsigned __int128)b * wU) /
                         (wP + wQ + wU + wG1)) != u_exact,
              "the test discriminates: W without P, or with G1, moves U's "
              "share");
    }

    /* epoch 3 (H = 3E, settled at 5E) and epoch 4 (H = 4E, settled at 6E):
     * every member that holds files is in grace and fails; the skipped
     * member S, parked at L + 11, is first NOT seen (epoch 3: a seat bit of
     * 0, with evidence: it WAITS at L + 11) and then seen (epoch 4: the
     * presence bit, it returns to 0). A rule that returned a parked member
     * after a fixed wait, whatever the bit, would not pass epoch 3. */
    for (int ep = 3; ep <= 4; ep++) {
        const int seen = ep == 4;
        const uint32_t old[NM] = { 0, lowc, 0, lowc, 0, L + 3u, L + 11u };
        const int grace[NM]   = { 1, 1, 1, 1, 1, 1, 0 };
        const int verdict[NM] = { VNOK, VNOK, VNOK, VNOK, VNOK, VNOK,
                                  seen ? VOK : VNOK };
        const int bit[NM]     = { 0, 0, 0, 0, 0, 0, seen };
        if (ep == 3)
            for (int m = 0; m < NM; m++) {
                uint64_t wt = 1;
                CHECK(weight_of(w, 3 * E_LEN, m, &wt) == 0 &&
                      (m == MS ? wt == 0 : wt > 0),
                      "%s %s files at H = 3E (the case needs it)", MNAME[m],
                      m == MS ? "holds no" : "holds");
            }
        epoch_t e = { L, (uint64_t)ep * E_LEN, old, grace, verdict, all_seats,
                      7, bit, 0 };
        snprintf(lab, sizeof(lab), "L%u epoch %d", (unsigned)L, ep);
        if (settle_epoch(&f, &e, lab, cnt, &pool_b, &pool_a) != 0) return 1;
        CHECK(pool_b == pool_a && pool_b > 0,
              "epoch %d: every member in grace and failed: W = 0, pool 1 "
              "UNCHANGED", ep);
        if (ep == 3) {
            CHECK(cnt[MP] == 0 && cnt[MG1] == 0 && cnt[MG3] == 0,
                  "in grace, NOT OK, counter 0: stays 0");
            CHECK(cnt[MQ] == lowc + 1 && cnt[MG2] == lowc + 1 &&
                  cnt[MU] == L + 4u,
                  "in grace, NOT OK, counter above 0: STEP");
            CHECK(cnt[MS] == L + 11u,
                  "skipped, parked at L + 11 and NOT seen (evidence, bit 0): "
                  "it WAITS at L + 11, the counter does not return by itself");
        } else {
            CHECK(cnt[MS] == 0,
                  "skipped, parked at L + 11 and seen (the presence bit): 0");
        }
    }
    fx_close(&f);
    return 0;
}

/* ── D: the height ───────────────────────────────────────────────────── */

#define ND 5            /* members of D: counters 0, 2, 3, 13, 14          */

/* the OLD rule's counter, written from its text (K5 + K5a, grace and
 * no-evidence gates): the limit 3, the return at 15 */
static uint32_t ex_old_counter(uint32_t old, int hold, int ok) {
    if (hold && ok) return 0u;
    if (old >= 3u) return old >= 14u ? 0u : old + 1u;
    if (!hold) return old;
    return old + 1u;
}

/* current assignment rows: for each segment the member indices (bitmask) */
static int assign_masks(nodus_witness_t *w, uint32_t mask[N_SEGS + 1]) {
    sqlite3_stmt *st = NULL;
    memset(mask, 0, sizeof(uint32_t) * (N_SEGS + 1));
    if (sqlite3_prepare_v2(w->db, "SELECT k, node_fp FROM v2_storage_assign "
                           "WHERE to_h IS NULL", -1, &st, NULL) != SQLITE_OK)
        return -1;
    int rc, bad = 0;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        const int k = sqlite3_column_int(st, 0);
        const int m = sqlite3_column_bytes(st, 1) == 64
                          ? member_of(sqlite3_column_blob(st, 1)) : -1;
        if (k < 1 || k > (int)N_SEGS || m < 0 || m >= ND) { bad = 1; break; }
        mask[k] |= 1u << m;
    }
    sqlite3_finalize(st);
    return bad || rc != SQLITE_DONE ? -1 : 0;
}

/* the holders of every segment over the set frozen at B with the limit L:
 * the production selector over the counters the set carries. What this test
 * decides is WHICH limit the boundary used (L is the case's literal), not the
 * selector: that one is recomputed independently in test_storage_hrw.c and in
 * test_storage_offline.c, part F. */
static int model_masks(nodus_witness_t *w, uint64_t B, uint32_t L,
                       uint32_t R, uint32_t mask[N_SEGS + 1]) {
    nodus_storage_set_t *set = calloc(1, sizeof(*set));
    int ret = -1;
    memset(mask, 0, sizeof(uint32_t) * (N_SEGS + 1));
    if (!set || nodus_witness_storage_set_get(w, B, set) != 0) goto done;
    for (unsigned k = 1; k <= N_SEGS; k++) {
        uint8_t root[64], a[64];
        size_t idx[DNA_V2_STORAGE_HOLDERS_CAP], nh = 0;
        if (seg_root(k, root) != 0 ||
            dna_v2_segment_assign_key(root, a) != 0 ||
            dna_v2_segment_holders_hrw(a, (const uint8_t (*)[64])set->fps,
                                       set->fail_streak, set->count, L, R, idx,
                                       &nh) != 0)
            goto done;
        for (size_t i = 0; i < nh; i++) {
            const int m = member_of(set->fps[idx[i]]);
            if (m < 0 || m >= ND) goto done;
            mask[k] |= 1u << m;
        }
    }
    ret = 0;
done:
    free(set);
    return ret;
}

static int count_segs(const uint32_t mask[N_SEGS + 1], int m) {
    int n = 0;
    for (unsigned k = 1; k <= N_SEGS; k++) n += (mask[k] >> m) & 1u;
    return n;
}

static int run_d(uint32_t L, int near_boundary) {
    fx_t f;
    int rc = fx_open(&f, "soD");
    if (rc != 0) return rc;
    nodus_witness_t *w = f.w;
    const uint64_t A = near_boundary ? 3 * E_LEN - 1 : 2 * E_LEN + 2;
    const uint64_t B1 = 3 * E_LEN;
    char lab[80];
    snprintf(lab, sizeof(lab), "D L=%u A mod E = %llu", (unsigned)L,
             (unsigned long long)(A % E_LEN));
    fprintf(stderr, "test_storage_offline_db %s (A = %llu, B1 = %llu)\n", lab,
            (unsigned long long)A, (unsigned long long)B1);
    CHECK(E_LEN >= 8 && A % E_LEN == (near_boundary ? E_LEN - 1 : 2) &&
          A > 2 * E_LEN && A <= B1, "%s: A is %s after 2E and up to B1", lab,
          near_boundary ? "E - 1 mod E" : "2 mod E");

    static const uint32_t before_a[ND] = { 0, 2, 3, 13, 14 };
    for (int m = 0; m < ND; m++)
        CHECK(reg_put(w, m, g_fp[m], before_a[m]) == 0, "register M%d", m);
    for (unsigned k = 1; k <= N_SEGS; k++) CHECK(seg_put(w, k) == 0, "seg");
    CHECK(snap_ensure(w, 2 * E_LEN) == 0, "snapshot(2E)");
    CHECK(cc_row(w, DNAC_CFG_STORAGE_FAIL_LIMIT, L, A, 9001) == 0, "row 28");

    nodus_storage_rule_t r_before, r_at, r_h1, r_h2;
    CHECK(nodus_witness_storage_epoch_rule(w, A - 1, &r_before) == 0 &&
          r_before.paid_in_grace == 0 && r_before.fail_limit == 3,
          "the rule at A - 1 is the OLD rule");
    CHECK(nodus_witness_storage_epoch_rule(w, A, &r_at) == 0 &&
          r_at.paid_in_grace == 1 && r_at.fail_limit == L,
          "the rule at A is the NEW rule at L = %u", (unsigned)L);
    CHECK(nodus_witness_storage_epoch_rule(w, E_LEN, &r_h1) == 0 &&
          r_h1.paid_in_grace == 0 &&
          nodus_witness_storage_epoch_rule(w, 2 * E_LEN, &r_h2) == 0 &&
          r_h2.paid_in_grace == 0,
          "the epochs settled at B1 (H = E) and B1 + E (H = 2E) are the OLD "
          "rule");

    nodus_storage_boundary_t sb;
    CHECK(bapply(&f, E_LEN, &sb) == 0 && bapply(&f, 2 * E_LEN, &sb) == 0,
          "boundaries E and 2E");

    /* before A: three members are skipped by the old rule (counters 3, 13,
     * 14 >= 3) and the two below 3 hold every segment (2 eligible < R) */
    {
        nodus_storage_set_t *s2 = calloc(1, sizeof(*s2));
        CHECK(s2 && nodus_witness_storage_set_get(w, 2 * E_LEN, s2) == 0 &&
              s2->count == ND, "set(2E) holds the five members");
        int skipped = 0;
        for (uint32_t i = 0; i < s2->count; i++) {
            const int m = member_of(s2->fps[i]);
            CHECK(m >= 0 && s2->fail_streak[i] == before_a[m],
                  "frozen counter of M%d", m);
            if (s2->fail_streak[i] >= 3) skipped++;
        }
        free(s2);
        CHECK(skipped == 3, "the set contains skipped members (the test "
              "requires one; here three)");
    }
    uint32_t before[N_SEGS + 1];
    CHECK(assign_masks(w, before) == 0, "assignment rows before B1");
    for (unsigned k = 1; k <= N_SEGS; k++)
        CHECK(before[k] == 0x3u, "segment %u is held by M0 and M1 only (the "
              "old rule skips M2, M3, M4)", k);
    for (int m = 0; m < ND; m++) {
        uint64_t wt = 0;
        CHECK(weight_of(w, E_LEN, m, &wt) == 0 &&
              (m < 2 ? wt > 0 : wt == 0), "hold of M%d at H = E", m);
        CHECK(weight_of(w, 2 * E_LEN, m, &wt) == 0 &&
              (m < 2 ? wt > 0 : wt == 0), "hold of M%d at H = 2E", m);
    }

    /* ── B1: settle H = E by the OLD rule, place by the NEW one ───────── */
    uint32_t R = 0;
    CHECK(nodus_witness_storage_copies_at(w, B1, &R) == 0 && R >= 4,
          "copies R");
    static const int all_seats[7] = { 0, 1, 2, 3, 4, 5, 6 };
    const int bit[NM] = { 1, 0, 0, 0, 0, 0, 0 };   /* M0 OK, the rest not */
    CHECK(f.n_seat == 7 &&
          reports_put(w, E_LEN, all_seats, 7, bit) == 0 &&
          reports_put(w, 2 * E_LEN, all_seats, 7, bit) == 0,
          "plant the reports of H = E and H = 2E");
    uint64_t pool0 = 0, pool1 = 0, pool2 = 0, w0 = 0, w1 = 0, acc0 = 0,
             acc0b = 0;
    CHECK(pool1_get(w, &pool0) == 0 && weight_of(w, E_LEN, 0, &w0) == 0 &&
          weight_of(w, E_LEN, 1, &w1) == 0 && accrual_get(w, g_fp[0], &acc0) == 0,
          "inputs of the epoch settled at B1");
    CHECK(bapply(&f, B1, &sb) == 0 && sb.settled == 1,
          "the boundary step at B1 settled epoch H = E");
    CHECK(pool1_get(w, &pool1) == 0 && accrual_get(w, g_fp[0], &acc0b) == 0,
          "after B1");
    {
        const uint64_t budget = pool0 >> NODUS_V2_GEN_REWARD_DIVISOR_LOG2;
        const uint64_t share =
            (uint64_t)(((unsigned __int128)budget * w0) / (w0 + w1));
        CHECK(share > 0 && acc0b - acc0 == share && pool0 - pool1 == share,
              "B1 (old rule): M0, OK, is paid floor(budget x w / (w0 + w1)) "
              "= %llu, nobody else", (unsigned long long)share);
    }
    {
        /* the old rule at H = E: 0 OK -> 0; 2 NOT OK -> 3; 3 (skipped, hold
         * 0) -> 4; 13 -> 14; 14 -> 0 (the return) */
        static const uint32_t want[ND] = { 0, 3, 4, 14, 0 };
        for (int m = 0; m < ND; m++) {
            uint32_t c = 0;
            CHECK(counter_get(w, m, &c) == 0 &&
                  c == ex_old_counter(before_a[m], m < 2, m == 0) &&
                  c == want[m], "M%d after B1: %u -> %u (old rule says %u)", m,
                  (unsigned)before_a[m], (unsigned)c, (unsigned)want[m]);
        }
    }
    /* the placement at B1: the production selector over the counters frozen
     * in set(B1) and the limit of the rule at B1 (the NEW one) */
    uint32_t model[N_SEGS + 1], after[N_SEGS + 1];
    CHECK(model_masks(w, B1, L, R, model) == 0 &&
          assign_masks(w, after) == 0, "placement at B1");
    for (unsigned k = 1; k <= N_SEGS; k++)
        CHECK(after[k] == model[k], "segment %u: holders at B1 equal the "
              "selector over set(B1) at L = %u", k, (unsigned)L);
    {
        /* L = 24: M2 (4) and M3 (14) are placed again; L = 4: neither is,
         * M1 (3) and M4 (0 after its return) are */
        const int m2 = count_segs(after, 2), m3 = count_segs(after, 3);
        const int m4 = count_segs(after, 4);
        if (L == 24)
            CHECK(m2 > 0 && m3 > 0 && m4 > 0,
                  "L = 24: the members the old rule skipped hold files at "
                  "B1 (M2 %d, M3 %d, M4 %d)", m2, m3, m4);
        else {
            CHECK(m2 == 0 && m3 == 0 && m4 > 0,
                  "L = 4: counters 4 and 14 stay skipped, M4 (0) returns "
                  "(M2 %d, M3 %d, M4 %d)", m2, m3, m4);
            /* literal, without the selector: three members are eligible
             * (M0 at 0, M1 at 3, M4 at 0), fewer than the copies R, so each
             * holds every one of the eight segments. M1 (counter 3) is the
             * member that tells limit 4 from the old limit 3 */
            CHECK(count_segs(after, 0) == (int)N_SEGS &&
                  count_segs(after, 1) == (int)N_SEGS &&
                  count_segs(after, 4) == (int)N_SEGS,
                  "L = 4 at B1: M0, M1 (counter 3) and M4 hold all %u "
                  "segments", N_SEGS);
        }
    }
    /* grace: exactly the members that got older files */
    int saw_skipped_with_grace = 0;
    for (int m = 0; m < ND; m++) {
        int n_new = 0;
        for (unsigned k = 1; k <= N_SEGS; k++)
            if (((after[k] >> m) & 1u) && !((before[k] >> m) & 1u)) n_new++;
        uint64_t g_reg = 99, g_set = 99;
        CHECK(grace_registry(w, m, &g_reg) == 0 &&
              grace_in_set(w, B1, m, &g_set) == 0, "grace of M%d", m);
        const uint64_t want = n_new > 0 ? B1 + (uint64_t)n_new * E_LEN : 0;
        CHECK(g_reg == want && g_set == want,
              "M%d: %d older file(s) newly held -> grace_until %llu (got "
              "registry %llu, set %llu)", m, n_new, (unsigned long long)want,
              (unsigned long long)g_reg, (unsigned long long)g_set);
        if (m < 2)
            CHECK(n_new == 0 && g_reg == 0, "M%d only loses files: no grace", m);
        if (n_new > 0 && before_a[m] >= 3) saw_skipped_with_grace = 1;
    }
    CHECK(saw_skipped_with_grace,
          "a member the old rule skipped got older files and its grace (the "
          "test requires one)");

    /* ── B1 + E: settle H = 2E by the OLD rule, place by the NEW one ───── */
    uint64_t pool_c = 0, w0b = 0, w1b = 0, acc_c0 = 0, acc_c1 = 0;
    CHECK(pool1_get(w, &pool2) == 0 && weight_of(w, 2 * E_LEN, 0, &w0b) == 0 &&
          weight_of(w, 2 * E_LEN, 1, &w1b) == 0 &&
          accrual_get(w, g_fp[0], &acc_c0) == 0, "inputs at B1 + E");
    CHECK(bapply(&f, B1 + E_LEN, &sb) == 0 && sb.settled == 1,
          "the boundary step at B1 + E settled epoch H = 2E");
    CHECK(pool1_get(w, &pool_c) == 0 && accrual_get(w, g_fp[0], &acc_c1) == 0,
          "after B1 + E");
    {
        const uint64_t budget = pool2 >> NODUS_V2_GEN_REWARD_DIVISOR_LOG2;
        const uint64_t share =
            (uint64_t)(((unsigned __int128)budget * w0b) / (w0b + w1b));
        CHECK(share > 0 && acc_c1 - acc_c0 == share && pool2 - pool_c == share,
              "B1 + E (old rule): M0 is paid %llu", (unsigned long long)share);
        static const uint32_t want[ND] = { 0, 4, 5, 0, 0 };
        for (int m = 0; m < ND; m++) {
            uint32_t c = 0;
            CHECK(counter_get(w, m, &c) == 0 && c == want[m],
                  "M%d after B1 + E: counter %u (old rule says %u)", m,
                  (unsigned)c, (unsigned)want[m]);
        }
    }
    CHECK(model_masks(w, B1 + E_LEN, L, R, model) == 0 &&
          assign_masks(w, after) == 0, "placement at B1 + E");
    for (unsigned k = 1; k <= N_SEGS; k++)
        CHECK(after[k] == model[k], "segment %u: holders at B1 + E equal the "
              "selector over set(B1 + E) at L = %u", k, (unsigned)L);
    if (L == 4)     /* counters [0, 4, 5, 0, 0]: M1 (4) and M2 (5) skipped */
        CHECK(count_segs(after, 0) == (int)N_SEGS &&
              count_segs(after, 3) == (int)N_SEGS &&
              count_segs(after, 4) == (int)N_SEGS &&
              count_segs(after, 1) == 0 && count_segs(after, 2) == 0,
              "L = 4 at B1 + E: M0, M3, M4 hold all %u segments, M1 (4) and "
              "M2 (5) are skipped", N_SEGS);
    fx_close(&f);
    return 0;
}

/* ── E: a LATER vote on setting 28 under a parked member ──────────────── */

/* WHAT IT PROVES (package 5, plan §5.6 "Meaning of stored counters after a
 * re-vote", build conditions §3 "Package 5"; expected values written from
 * those texts and from the table of §2, not read off the code):
 *  A chain born at generation 8 carries two rows of setting 28: L_old
 *  effective from block 1 and L_new effective at A2 = 2E + 2 (so the epochs
 *  H = E and H = 2E, settled at B1 = 3E and B1 + E, are STILL settled by the
 *  old limit, the epochs H >= 3E by the new one). The skipped member S holds
 *  nothing and waits at the old L + 11 (counter L_old + 11), the six others
 *  hold files, are seen and are paid. Each epoch is settled through the
 *  production boundary step; settle_epoch checks every counter and every
 *  share against the table and that the rule read at H is the one this case
 *  names. Beside it the literal anchors of the plan:
 *   - a LOWERING (24 -> 8): after the two old epochs S still waits at 35;
 *     the first epoch under the new limit brings it DOWN to the new L + 11
 *     (19) and it WAITS there (19 again) until an epoch in which it is seen
 *     sets it to 0;
 *   - a RAISE BY LESS THAN 12 (4 -> 10, 4 -> 15, the edge 11): S is still at
 *     or above the new limit, so it is not placed; it COUNTS ON, one per
 *     epoch, to the new L + 11 and waits there, then returns when seen;
 *   - a RAISE BY 12 OR MORE (4 -> 16, the edge 12, and 4 -> 24): the counter
 *     L_old + 11 lies BELOW the new limit, so at B1 = 3E, the first boundary
 *     the new rule places at, S is PLACED ONCE WITHOUT HAVING BEEN SEEN: it
 *     holds files (selector over set(B1)), its grace_until is
 *     B1 + n_new x E; in the first epoch it holds files (settled by the new
 *     limit) its counter, above 0, steps by 1 (in grace, NOT OK) — the
 *     "dead computers get files once more" side effect the khan was told.
 *  Flags: the build's DNAC_EPOCH_LENGTH only (boundaries up to 17E at most,
 *  below the first publication at 26E). Exit 77 = no D7 / D8 literal here.
 * HOW IT CAN PASS FALSELY: the boundary step is called directly (not
 * through a block), reports, counters and the frozen set's grace are
 * planted per epoch (state the chain could have reached, not state it
 * reached in this run); the placement of S in the raise-by-12 cases depends
 * on the selector putting at least one of eight segments on S (required by
 * a CHECK; a layout without one would fail, not pass); a model that kept
 * the OLD limit for S would not pass the epochs under the new limit (the
 * counters differ), and one that applied the NEW limit early would not pass
 * H = E and H = 2E (the rule read at H is checked first). */
static int s_assign_rows(nodus_witness_t *w, int m, int *n) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db, "SELECT COUNT(*) FROM v2_storage_assign "
                           "WHERE to_h IS NULL AND node_fp = ?1", -1, &st,
                           NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_blob(st, 1, g_fp[m], 64, SQLITE_STATIC);
    int ret = -1;
    if (sqlite3_step(st) == SQLITE_ROW) {
        *n = sqlite3_column_int(st, 0);
        ret = 0;
    }
    sqlite3_finalize(st);
    return ret;
}

static int run_e(uint32_t Lo, uint32_t Ln) {
    fx_t f;
    int rc = fx_open(&f, "soE");
    if (rc != 0) return rc;
    nodus_witness_t *w = f.w;
    const int lower = Ln < Lo;
    const int placed = Ln >= Lo + 12u;               /* raise by 12 or more */
    const int below12 = Ln > Lo && !placed;          /* raise by less than 12 */
    const uint32_t unseen = lower ? 2u : below12 ? (Ln - Lo) + 1u : 0u;
    const uint32_t n_total = placed ? 3u : 2u + unseen + 1u;
    const uint64_t A2 = 2 * E_LEN + 2;
    const uint64_t B1 = 3 * E_LEN;
    char lab[96];
    snprintf(lab, sizeof(lab), "E %u -> %u", (unsigned)Lo, (unsigned)Ln);
    fprintf(stderr, "test_storage_offline_db %s (%s, %u epochs, E = %llu)\n",
            lab, lower ? "lowering" : placed ? "raise by 12 or more"
                                             : "raise by less than 12",
            (unsigned)n_total, (unsigned long long)E_LEN);
    CHECK(E_LEN >= 8 && Ln != Lo && Lo >= 3 && Ln >= 3 && Lo <= 72 && Ln <= 72,
          "%s: two different limits in [3, 72]", lab);
    CHECK(n_total + 2 <= 20, "%s: the boundaries stay below the first "
          "publication", lab);

    CHECK(cc_row(w, DNAC_CFG_STORAGE_FAIL_LIMIT, Lo, 1, 9000) == 0 &&
          cc_row(w, DNAC_CFG_STORAGE_FAIL_LIMIT, Ln, A2, 9001) == 0,
          "%s: the two rows of 28", lab);
    for (int m = 0; m < NM; m++)
        CHECK(reg_put(w, m, g_fp[m], m == MS ? Lo + 11u : 0u) == 0,
              "%s: register %s", lab, MNAME[m]);
    for (unsigned k = 1; k <= N_SEGS; k++) CHECK(seg_put(w, k) == 0, "seg");
    for (uint64_t k = 2; k <= (uint64_t)n_total + 2u; k++)
        CHECK(snap_ensure(w, k * E_LEN) == 0, "%s: snapshot(%llu E)", lab,
              (unsigned long long)k);
    {
        uint64_t pw[DNA_MAX_ACTIVE_VALIDATORS];
        dna_vset_snapshot_t *s = NULL;
        CHECK(nodus_witness_vset_get(w, 2 * E_LEN, &s, NULL) == 0 && s &&
              nodus_witness_vset_powers(w, s, pw) == 0, "powers");
        for (uint32_t i = 1; i < s->active_count; i++)
            CHECK(pw[i] == pw[0] && pw[i] > 0, "equal seat powers");
        dna_vset_free(&s);
    }
    CHECK(f.n_seat == 7, "seven seats");
    {
        nodus_storage_rule_t r_old, r_new;
        CHECK(nodus_witness_storage_epoch_rule(w, A2 - 1, &r_old) == 0 &&
              r_old.fail_limit == Lo && r_old.paid_in_grace == 1 &&
              nodus_witness_storage_epoch_rule(w, A2, &r_new) == 0 &&
              r_new.fail_limit == Ln && r_new.paid_in_grace == 1,
              "%s: the rule at A2 - 1 is L_old, at A2 it is L_new", lab);
    }
    nodus_storage_boundary_t sb;
    CHECK(bapply(&f, E_LEN, &sb) == 0 && bapply(&f, 2 * E_LEN, &sb) == 0,
          "%s: boundaries E and 2E (the first freezes)", lab);
    for (uint64_t H = E_LEN; H <= 2 * E_LEN; H += E_LEN)
        for (int m = 0; m < NM; m++) {
            uint64_t wt = 1;
            CHECK(weight_of(w, H, m, &wt) == 0 &&
                  (m == MS ? wt == 0 : wt > 0),
                  "%s: %s %s files at %llu (the case needs it)", lab, MNAME[m],
                  m == MS ? "holds no" : "holds", (unsigned long long)H);
        }

    static const int all_seats[7] = { 0, 1, 2, 3, 4, 5, 6 };
    uint32_t cnt[NM], sc = Lo + 11u;     /* S waits at the OLD L + 11       */
    uint64_t pool_b = 0, pool_a = 0;
    for (uint32_t k = 1; k <= n_total; k++) {
        const uint64_t H = (uint64_t)k * E_LEN;
        const int seen = !placed && k == n_total;     /* the last epoch      */
        const uint32_t L = k <= 2 ? Lo : Ln;
        uint32_t old[NM] = { 0, 0, 0, 0, 0, 0, sc };
        int grace[NM] = { 0, 0, 0, 0, 0, 0, 0 };
        int verdict[NM] = { VOK, VOK, VOK, VOK, VOK, VOK, seen ? VOK : VNOK };
        int bit[NM] = { 1, 1, 1, 1, 1, 1, seen ? 1 : 0 };
        if (placed && k == 3) grace[MS] = 1;          /* placed at B1: in grace */
        char el[256];
        snprintf(el, sizeof(el), "%s epoch %u (H = %uE, L = %u)", lab,
                 (unsigned)k, (unsigned)k, (unsigned)L);
        epoch_t e = { L, H, old, grace, verdict, all_seats, 7, bit, 1 };
        if (settle_epoch(&f, &e, el, cnt, &pool_b, &pool_a) != 0) return 1;
        sc = cnt[MS];
        for (int m = 0; m < MS; m++)
            CHECK(cnt[m] == 0, "%s: %s (held, seen) is at 0", el, MNAME[m]);

        /* the literal anchors, from the plan */
        uint64_t wS = 1;
        CHECK(weight_of(w, H, MS, &wS) == 0, "%s: weight of S", el);
        if (!placed)
            CHECK(wS == 0, "%s: S holds nothing (its counter is at or above "
                  "the limit)", el);
        if (k <= 2) {
            CHECK(sc == Lo + 11u, "%s: still settled by the OLD limit, S "
                  "waits at the old L + 11 = %u (got %u)", el,
                  (unsigned)(Lo + 11u), (unsigned)sc);
        } else if (placed) {
            CHECK(wS > 0, "%s: S holds files (placed without being seen)", el);
            CHECK(sc == Lo + 12u, "%s: placed S, in grace and NOT OK, a "
                  "counter above 0 steps by 1: %u (got %u)", el,
                  (unsigned)(Lo + 12u), (unsigned)sc);
        } else if (seen) {
            CHECK(sc == 0, "%s: S seen at the new L + 11: back to 0 (got %u)",
                  el, (unsigned)sc);
        } else if (lower) {
            CHECK(sc == Ln + 11u, "%s: S comes down to the NEW L + 11 = %u "
                  "and waits there (got %u)", el, (unsigned)(Ln + 11u),
                  (unsigned)sc);
        } else {
            const uint32_t walk = Lo + 11u + (k - 2u);
            const uint32_t want = walk < Ln + 11u ? walk : Ln + 11u;
            CHECK(sc == want, "%s: S counts on to the new L + 11 = %u: "
                  "%u (got %u)", el, (unsigned)(Ln + 11u), (unsigned)want,
                  (unsigned)sc);
        }

        /* the placement at B1 (the boundary step of epoch 1 ran it) */
        if (k == 1) {
            int n_rows = -1;
            uint64_t g_reg = 99, g_set = 99;
            CHECK(s_assign_rows(w, MS, &n_rows) == 0 &&
                  grace_registry(w, MS, &g_reg) == 0 &&
                  grace_in_set(w, B1, MS, &g_set) == 0, "%s: S rows", lab);
            if (placed) {
                CHECK(n_rows > 0, "%s: S, at %u < new limit %u, is PLACED "
                      "at B1 without having been seen (it holds %d "
                      "segment(s); the test requires one)", lab,
                      (unsigned)(Lo + 11u), (unsigned)Ln, n_rows);
                const uint64_t want = B1 + (uint64_t)n_rows * E_LEN;
                CHECK(g_reg == want && g_set == want,
                      "%s: S got %d older file(s): grace_until %llu (got "
                      "registry %llu, set %llu)", lab, n_rows,
                      (unsigned long long)want, (unsigned long long)g_reg,
                      (unsigned long long)g_set);
            } else {
                CHECK(n_rows == 0 && g_reg == 0 && g_set == 0,
                      "%s: S is not placed at B1 (counter %u >= new limit "
                      "%u): no files, no grace", lab, (unsigned)(Lo + 11u),
                      (unsigned)Ln);
            }
        }
    }
    fx_close(&f);
    return 0;
}

int main(void) {
    if (members_init() != 0) {
        fprintf(stderr, "members_init failed\n");
        return 1;
    }
    struct { const char *name; int (*fn)(uint32_t); uint32_t L; } c_cases[] = {
        { "C L=4",  run_c, 4 }, { "C L=24", run_c, 24 },
    };
    for (size_t i = 0; i < sizeof(c_cases) / sizeof(c_cases[0]); i++) {
        int rc = c_cases[i].fn(c_cases[i].L);
        if (rc == 77) {
            fprintf(stderr, "SKIPPED: this build cannot build a version-7 "
                    "document (D7 / D8 literals exist only for "
                    "DNAC_EPOCH_LENGTH 720 / 15 / 30) - NO COVERAGE\n");
            return 77;
        }
        fprintf(stderr, "%-10s %s\n", c_cases[i].name, rc == 0 ? "ok" : "FAIL");
        if (rc != 0) return 1;
    }
    static const uint32_t ls[2] = { 4, 24 };
    for (int li = 0; li < 2; li++)
        for (int nb = 0; nb < 2; nb++) {
            int rc = run_d(ls[li], nb);
            if (rc == 77) return 77;
            fprintf(stderr, "D L=%u A mod E %s %s\n", (unsigned)ls[li],
                    nb ? "E-1" : "2", rc == 0 ? "ok" : "FAIL");
            if (rc != 0) return 1;
        }
    /* E: a later vote on 28 under a member parked at the old L + 11: a
     * lowering, a raise by less than 12 (6 and the edge 11), a raise by 12
     * or more (the edge 12 and 20) */
    static const uint32_t e_cases[5][2] = {
        { 24, 8 }, { 4, 10 }, { 4, 15 }, { 4, 16 }, { 4, 24 },
    };
    for (int ci = 0; ci < 5; ci++) {
        int rc = run_e(e_cases[ci][0], e_cases[ci][1]);
        if (rc == 77) return 77;
        fprintf(stderr, "E %u -> %u %s\n", (unsigned)e_cases[ci][0],
                (unsigned)e_cases[ci][1], rc == 0 ? "ok" : "FAIL");
        if (rc != 0) return 1;
    }
    printf("test_storage_offline_db: %d checks passed\n", g_checks);
    return 0;
}
