/**
 * @file nodus/tests/test_genesis_t5c.c
 * @brief Mainnet genesis plan row T-5c (docs/plans/approved/2026-12-11-
 *        mainnet-genesis.md §7, "helper vs state-sync sequence on the same
 *        rows -> identical trie roots and gates", §2.9, D7): the genesis
 *        trie helper against the state-sync restore's trie step, run on the
 *        SAME genesis rows.
 *
 *   HELPER   nodus_witness_v2_trie_build_for_generation(w, gen)
 *            (nodus_witness_v2_trie.c:1968) — what a chain born at
 *            generation `gen` runs in its derivation (nodus_witness_v2_gen.c
 *            :4034).
 *   RESTORE  nodus_ss_restore_build_tries(w, gen)
 *            (nodus_witness_ss_restore.c) — the step-5 sequence of
 *            nodus_ss_restore_finish, extracted into one exported function
 *            so this test calls the production code, not a copy.
 *
 * ── HOW THE TWO DATABASES GET THE SAME ROWS ─────────────────────────────
 * A chain born at generation 8 is derived twice from the SAME version-7
 * document (the fixture of test_genesis_born.c, now
 * v2_genesis_fixture.h v2x_born_cfg_make; determinism of the twin
 * derivations is test_genesis_born.c §1). Each database then has its trie
 * state RESET to the state both functions require and a genesis / restore
 * leaves behind them: all three capture gates 0, v2_trie_nodes,
 * v2_trie_roots, v2_trie_dirty and v2_trie_dirty2 empty — every leg table,
 * the registry and everything else untouched. The reset uses the exported
 * gate setters (value 0 is legal: nodus_witness_v2_trie.c:985-1001 and the
 * two like them) and DELETE on the four trie tables. A is then built by the
 * HELPER, B by RESTORE, each inside BEGIN IMMEDIATE ... COMMIT.
 * Before either runs the test asserts the two databases byte-equal (the
 * fixture's whole-database digest) and the reset state (gates 0, no root,
 * no node, no dirty key), so a vacuous start cannot pass.
 *
 * ── WHAT IT PROVES ──────────────────────────────────────────────────────
 * For every overlap generation, on the same rows:
 *   (1) both calls return 0;
 *   (2) the SET of legs holding a root is equal and is exactly the
 *       generation's legs (8 at 6, 13 at 7, 15 at 8 — constants of this
 *       file, not read back from the data), asserted BEFORE any value is
 *       compared; likewise the three gate values, each equal to the
 *       generation's expectation (1 / gen >= 7 / gen >= 8);
 *   (3) zero dirty keys in both dirty tables on both databases;
 *   (4) every leg root is byte-equal between A and B; the node store row
 *       count and the whole-database digest are equal too;
 *   (5) at generation 8 the A roots also equal the roots the derivation
 *       itself stored before the reset (the reference snapshot), and every
 *       committed root equals a full rebuild from its rows
 *       (nodus_witness_v2_trie_build_leg, incremental == full);
 *   (6) negative control: one delegation row removed before the helper runs
 *       changes at least one leg root against the reference while the leg
 *       set stays equal, so the comparison above does read the values.
 *
 * ── WHICH GENERATIONS OVERLAP (from source) ─────────────────────────────
 *   HELPER accepts gen >= NODUS_RT_GEN_TRIE (6): nodus_witness_v2_trie.c:
 *   1972-1977; the g7 edge from 7 (:2009), the g8 edge from 8 (:2011).
 *   RESTORE: nodus_ss_restore_finish refuses gen < NODUS_RT_GEN_SLASH (7)
 *   (nodus_witness_ss_restore.c:642, "below 7: not a snapshot generation");
 *   the step (:603-610) runs the g7 edge always and the g8 edge from
 *   NODUS_RT_GEN_GOV (8).
 *   Overlap = {7, 8} (NODUS_RT_GEN_MAX is 8 in an EVM build). Generation 6
 *   is the helper's alone and is not compared.
 *   A chain can only be BORN at 8 (nodus_witness_v2_gen.c:608-631, the
 *   birth-7 refusal is test_genesis_born.c mut_birth7), so generation 7 is
 *   run as the 7-PATH on the generation-8 database: both functions are
 *   called with gen = 7 on rows of the S22 schema. It proves the two
 *   functions' generation-7 branches agree (legs 1-13, gates 1/1/0, the
 *   S22 objects present but their gate 0); it is NOT a chain born at 7.
 *
 * ── WHERE THE TWO PATHS LEGITIMATELY DIFFER (not weakened) ──────────────
 *   - The HELPER refuses a database that is not in the pre-trie state: the
 *     shape of every leg's objects (:1979-1988), the first gate 0 (:1991-
 *     1996), zero dirty keys after the build (:1999-2005) and again at the
 *     end (:2014-2020). RESTORE has none of these checks of its own: the
 *     edges it calls check their gates (g7_edge / g8_edge each require
 *     their own gate 0 and the earlier gates 1), and nothing else. On rows
 *     in the pre-trie state both pass; the test establishes that state
 *     itself (the reset) and does not feed either function a state the
 *     other would refuse.
 *   - The HELPER refuses gen < 6 itself; RESTORE's caller refuses gen < 7.
 *   - Their refusal paths differ in kind (the helper logs, restore sets
 *     rep->detail NSR_TRIE in nodus_ss_restore_finish); refusals are not
 *     compared here.
 *   - The restore runs on a database streamed from a peer, whose rows were
 *     written by the stream, not by a derivation; the two paths' trie
 *     inputs are the same leg tables, the comparison here is on identical
 *     rows by construction.
 *
 * COMPILE FLAGS: none beyond the target's (NODUS_EVM_ENABLED required: the
 * target is not registered without it). ENVIRONMENT: none. LEAVES BEHIND:
 * directories under /tmp (v2x_*), removed by v2x_chain_close. EXIT 77
 * (SKIP) when this build's constants have no D7 / D8 literal (dnac.h): a
 * skip is missing coverage, never a pass.
 *
 * HOW IT CAN FALSELY PASS OR SKIP
 *   - Both databases come from one document: a defect that depends on
 *     rows a derivation never writes (a streamed table, genesis UTXOs,
 *     delegations of another shape) is not reached.
 *   - A shared defect of both functions (the same edge call wrong in both)
 *     is invisible to the A-vs-B comparison; (5) guards it for generation
 *     8 against the derivation's own roots and a full rebuild, (6) shows
 *     the roots are sensitive to the rows. The 7-PATH has no reference
 *     beyond the full-rebuild check.
 *   - The reset empties the trie tables by DELETE, not by never having
 *     built them; a function that kept hidden state outside those tables
 *     would not be seen.
 *   - Skipped (exit 77) in a build whose economic constants have no D7 / D8
 *     literal; it is not registered in a build without NODUS_EVM_ENABLED.
 *   - The stderr lines "DIFFERS" printed during the negative control are
 *     expected; the verdict is the CHECK lines.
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

#include "witness/nodus_witness_runtime.h"
#include "witness/nodus_witness_ss_restore.h"
#include "witness/nodus_witness_v2_schema.h"
#include "witness/nodus_witness_v2_trie.h"

static int g_fail = 0;
static int g_checks = 0;
#define CHECK(cond, msg) do {                                            \
    g_checks++;                                                          \
    if (!(cond)) {                                                       \
        fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__,         \
                __LINE__, (msg));                                        \
        g_fail = 1;                                                      \
    } } while (0)
#define OK() do { if (g_fail) return 1; } while (0)

#define BORN NODUS_RT_GEN_GOV                   /* the only birth: 8      */
#define MAXLEG NODUS_V2_TRIE_LEGS_G8            /* 15                     */

/* the legs a keyed-trie generation has: constants of this file */
static int expected_legs(uint32_t gen) {
    return gen >= NODUS_RT_GEN_GOV   ? NODUS_V2_TRIE_LEGS_G8
         : gen >= NODUS_RT_GEN_SLASH ? NODUS_V2_TRIE_LEGS_G7
                                     : NODUS_V2_TRIE_LEGS;
}

/* ── one observation of a database's trie state ─────────────────────── */

typedef struct {
    int      present[MAXLEG + 1];     /* v2_trie_roots holds this leg      */
    uint8_t  root[MAXLEG + 1][64];
    int      n_legs;
    int      gate[3];                 /* the first / second / third gate   */
    int64_t  dirty;                   /* both dirty tables                 */
    int64_t  nodes;                   /* rows of v2_trie_nodes             */
    uint8_t  digest[64];              /* whole-database digest             */
} snap_t;

static int q1(sqlite3 *db, const char *sql, int64_t *out) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return -1;
    int rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) *out = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    return rc == SQLITE_ROW ? 0 : -1;
}

/* The leg set and the roots, straight from the table (the functions' own
 * product), not through nodus_witness_v2_trie_leg_root: a leg a generation
 * does not have must read as ABSENT, not as a fault. 0 / -1. */
static int take(nodus_witness_t *w, snap_t *s) {
    memset(s, 0, sizeof(*s));
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db, "SELECT leg, root FROM v2_trie_roots "
                           "ORDER BY leg", -1, &st, NULL) != SQLITE_OK)
        return -1;
    int rc, bad = 0;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        int leg = sqlite3_column_int(st, 0);
        if (leg < 1 || leg > MAXLEG || s->present[leg] ||
            sqlite3_column_bytes(st, 1) != 64) { bad = 1; break; }
        s->present[leg] = 1;
        memcpy(s->root[leg], sqlite3_column_blob(st, 1), 64);
        s->n_legs++;
    }
    sqlite3_finalize(st);
    if (bad || rc != SQLITE_DONE) return -1;
    if (nodus_witness_db_s20_trie_capture(w, &s->gate[0]) != 0 ||
        nodus_witness_db_s21_trie_capture(w, &s->gate[1]) != 0 ||
        nodus_witness_db_s22_trie_capture(w, &s->gate[2]) != 0)
        return -1;
    if (nodus_witness_v2_trie_dirty_count(w, &s->dirty) != 0) return -1;
    if (q1(w->db, "SELECT COUNT(*) FROM v2_trie_nodes", &s->nodes) != 0)
        return -1;
    return v2x_db_digest(w, s->digest);
}

/* 1 when the two observations hold the same legs and the same gates (the
 * SETS, before any value is looked at) */
static int sets_equal(const snap_t *a, const snap_t *b) {
    if (a->n_legs != b->n_legs) return 0;
    for (int l = 1; l <= MAXLEG; l++)
        if (a->present[l] != b->present[l]) return 0;
    for (int g = 0; g < 3; g++)
        if (a->gate[g] != b->gate[g]) return 0;
    return 1;
}

/* the number of legs whose root differs (both observations have the leg) */
static int roots_differ(const snap_t *a, const snap_t *b, const char *what,
                        int verbose) {
    int n = 0;
    for (int l = 1; l <= MAXLEG; l++)
        if (a->present[l] && b->present[l] &&
            memcmp(a->root[l], b->root[l], 64) != 0) {
            if (verbose)
                fprintf(stderr, "  %s: leg %d root DIFFERS\n", what, l);
            n++;
        }
    return n;
}

/* ── driving the two functions ───────────────────────────────────────── */

static int tx_exec(nodus_witness_t *w, const char *sql) {
    return sqlite3_exec(w->db, sql, NULL, NULL, NULL) == SQLITE_OK ? 0 : -1;
}

/* The pre-trie state: all three gates 0, the four trie tables empty. */
static int reset_pre_trie(nodus_witness_t *w) {
    if (tx_exec(w, "BEGIN IMMEDIATE") != 0) return -1;
    if (nodus_witness_v2_trie_set_capture_g8(w, 0) != 0 ||
        nodus_witness_v2_trie_set_capture_g7(w, 0) != 0 ||
        nodus_witness_v2_trie_set_capture(w, 0) != 0 ||
        tx_exec(w, "DELETE FROM v2_trie_nodes") != 0 ||
        tx_exec(w, "DELETE FROM v2_trie_roots") != 0 ||
        tx_exec(w, "DELETE FROM v2_trie_dirty") != 0 ||
        tx_exec(w, "DELETE FROM v2_trie_dirty2") != 0) {
        (void)tx_exec(w, "ROLLBACK");
        return -1;
    }
    return tx_exec(w, "COMMIT");
}

typedef int (*trie_fn)(nodus_witness_t *w, uint32_t gen);

static int run_in_txn(nodus_witness_t *w, trie_fn fn, uint32_t gen) {
    if (tx_exec(w, "BEGIN IMMEDIATE") != 0) return -1;
    if (fn(w, gen) != 0) {
        (void)tx_exec(w, "ROLLBACK");
        return -1;
    }
    return tx_exec(w, "COMMIT");
}

/* the pre-trie state, asserted: nothing built, every gate 0 */
static int check_pre_trie(const snap_t *s) {
    CHECK(s->n_legs == 0 && s->nodes == 0 && s->dirty == 0,
          "pre-trie: no root, no node, no dirty key");
    CHECK(s->gate[0] == 0 && s->gate[1] == 0 && s->gate[2] == 0,
          "pre-trie: all three capture gates read 0");
    return g_fail ? 1 : 0;
}

/* every committed root of `gen`'s legs == a full rebuild from its rows */
static int check_full_rebuild(nodus_witness_t *w, uint32_t gen) {
    for (int leg = 1; leg <= expected_legs(gen); leg++) {
        uint8_t committed[64], inc[64], full[64];
        CHECK(nodus_witness_v2_trie_leg_root(w, leg, committed) == 0 &&
              nodus_witness_v2_trie_build_leg(w, leg, inc, full) == 0 &&
              memcmp(inc, full, 64) == 0 &&
              memcmp(committed, full, 64) == 0,
              "the committed leg root == a full rebuild from its rows");
    }
    return g_fail ? 1 : 0;
}

/* ── one overlap generation ──────────────────────────────────────────── */

static int overlap_case(nodus_witness_t *a, nodus_witness_t *b, uint32_t gen,
                        const snap_t *ref /* the derivation's, gen 8 only */) {
    printf("  generation %u: the helper on A, the restore step on B, the "
           "same rows\n", (unsigned)gen);
    snap_t sa, sb;
    CHECK(reset_pre_trie(a) == 0 && reset_pre_trie(b) == 0,
          "both databases reset to the pre-trie state");
    OK();
    CHECK(take(a, &sa) == 0 && take(b, &sb) == 0, "observe the reset state");
    OK();
    CHECK(check_pre_trie(&sa) == 0 && check_pre_trie(&sb) == 0,
          "the reset state holds on both");
    CHECK(memcmp(sa.digest, sb.digest, 64) == 0,
          "same starting rows: whole-database digest equal before either "
          "function runs");
    OK();

    CHECK(run_in_txn(a, nodus_witness_v2_trie_build_for_generation, gen) == 0,
          "HELPER returns 0 and commits");
    CHECK(run_in_txn(b, nodus_ss_restore_build_tries, gen) == 0,
          "RESTORE step returns 0 and commits");
    OK();
    CHECK(take(a, &sa) == 0 && take(b, &sb) == 0, "observe the results");
    OK();

    /* (2) the sets first: the generation's legs and gates, then A == B */
    const int want_legs = expected_legs(gen);
    CHECK(sa.n_legs == want_legs && sb.n_legs == want_legs,
          "each database holds exactly the generation's legs");
    for (int l = 1; l <= MAXLEG; l++) {
        CHECK(sa.present[l] == (l <= want_legs) &&
              sb.present[l] == (l <= want_legs),
              "leg present iff it belongs to the generation");
    }
    CHECK(sa.gate[0] == 1 && sb.gate[0] == 1,
          "first gate 1 on both");
    CHECK(sa.gate[1] == (gen >= NODUS_RT_GEN_SLASH ? 1 : 0) &&
          sb.gate[1] == sa.gate[1], "second gate as the generation says");
    CHECK(sa.gate[2] == (gen >= NODUS_RT_GEN_GOV ? 1 : 0) &&
          sb.gate[2] == sa.gate[2], "third gate as the generation says");
    CHECK(sets_equal(&sa, &sb), "leg set and gate set equal, A vs B");
    OK();

    /* (3) zero dirty keys */
    CHECK(sa.dirty == 0 && sb.dirty == 0, "zero dirty keys on both");

    /* (4) the values */
    CHECK(roots_differ(&sa, &sb, "helper vs restore", 1) == 0,
          "every leg root equal, A vs B");
    CHECK(sa.nodes == sb.nodes && sa.nodes > 0,
          "the node store holds the same, non-empty set");
    CHECK(memcmp(sa.digest, sb.digest, 64) == 0,
          "whole-database digest equal after both ran");
    OK();

    /* (5) against the derivation's own roots (generation 8) and a rebuild */
    if (ref && gen == BORN) {
        CHECK(sets_equal(&sa, ref), "leg set and gates equal the "
              "derivation's own");
        CHECK(roots_differ(&sa, ref, "helper vs derivation", 1) == 0 &&
              roots_differ(&sb, ref, "restore vs derivation", 1) == 0,
              "every leg root equals the one the derivation stored");
    }
    CHECK(check_full_rebuild(a, gen) == 0 && check_full_rebuild(b, gen) == 0,
          "every committed root equals a full rebuild, on both");
    return g_fail ? 1 : 0;
}

/* ── main ────────────────────────────────────────────────────────────── */

static int open_born(v2x_chain_t *c, const char *tag) {
    v2x_cfgbox_t box;
    if (v2x_born_cfg_make(&box, 0x00, BORN, NULL, 0) != 0) return -1;
    if (v2x_chain_open_cfg(c, tag, &box) != 0) {
        v2x_cfg_free(&box);
        return -1;
    }
    return 0;
}

int main(void) {
    printf("=== mainnet genesis T-5c: the trie helper vs the state-sync "
           "restore step ===\n");
    {   /* a build whose constants have no D7 / D8 literal cannot fill a
         * version-7 document: SKIP loudly, never pass */
        v2x_cfgbox_t probe;
        if (v2x_born_cfg_make(&probe, 0x00, BORN, NULL, 0) != 0) {
            fprintf(stderr, "SKIPPED: this build cannot build a version-7 "
                    "document (D7 / D8 literals exist only for "
                    "DNAC_EPOCH_LENGTH 720 / 15 / 30 and "
                    "DNAC_GOV_WINDOW_BLOCKS 17280 / 45) — NO COVERAGE\n");
            return 77;
        }
        v2x_cfg_free(&probe);
    }

    v2x_chain_t A, B, C;
    memset(&A, 0, sizeof(A));
    memset(&B, 0, sizeof(B));
    memset(&C, 0, sizeof(C));
    CHECK(open_born(&A, "t5cA") == 0 && open_born(&B, "t5cB") == 0 &&
          open_born(&C, "t5cC") == 0, "three derivations of one document");
    if (g_fail) goto out;

    /* the derivation's own trie state, taken BEFORE any reset, from A and B
     * (twin derivations) and from C (the negative control's reference) */
    snap_t ref, refb, refc;
    CHECK(take(A.w, &ref) == 0 && take(B.w, &refb) == 0 &&
          take(C.w, &refc) == 0, "the derivations' trie state");
    if (g_fail) goto out;
    CHECK(ref.n_legs == NODUS_V2_TRIE_LEGS_G8 &&
          ref.gate[0] == 1 && ref.gate[1] == 1 && ref.gate[2] == 1 &&
          ref.dirty == 0, "the derivation built 15 legs, three gates 1, "
          "no dirty key (reference is not vacuous)");
    CHECK(sets_equal(&ref, &refb) && roots_differ(&ref, &refb, "A/B", 1) == 0
          && sets_equal(&ref, &refc) && roots_differ(&ref, &refc, "A/C", 1)
          == 0, "the twin derivations hold equal tries");
    if (g_fail) goto out;

    printf("T-5c overlap generations {8, 7} (7 is the 7-PATH on the "
           "generation-8 database; see the header)\n");
    if (overlap_case(A.w, B.w, BORN, &ref) != 0) goto out;
    if (overlap_case(A.w, B.w, NODUS_RT_GEN_SLASH, NULL) != 0) goto out;

    /* (6) negative control: the same helper on C with ONE owner's
     * delegation rows removed first. Its roots must differ from the
     * reference in at least one leg, the leg set must not. */
    printf("  negative control: a delegation removed before the helper\n");
    {
        snap_t sc;
        CHECK(reset_pre_trie(C.w) == 0, "C reset");
        CHECK(tx_exec(C.w, "DELETE FROM delegations WHERE delegator_hash = "
                      "(SELECT MIN(delegator_hash) FROM delegations)") == 0 &&
              sqlite3_changes(C.w->db) > 0, "a delegation row removed");
        CHECK(run_in_txn(C.w, nodus_witness_v2_trie_build_for_generation,
                         BORN) == 0, "the helper still builds");
        CHECK(take(C.w, &sc) == 0, "observe C");
        if (g_fail) goto out;
        CHECK(sets_equal(&sc, &ref), "the leg set and gates are unchanged");
        fprintf(stderr, "  (the DIFFERS lines below are the negative "
                "control's expected result)\n");
        CHECK(roots_differ(&sc, &ref, "negative control", 1) > 0,
              "the changed row changes at least one leg root: the "
              "comparison reads values");
    }
out:
    v2x_chain_close(&A);
    v2x_chain_close(&B);
    v2x_chain_close(&C);
    if (g_fail) return 1;
    printf("\nALL T-5c TESTS PASSED (%d checks)\n", g_checks);
    return 0;
}
