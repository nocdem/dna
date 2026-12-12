/**
 * @file nodus/tests/test_genesis_t5b.c
 * @brief Mainnet genesis plan row T-5b (docs/plans/approved/2026-12-11-
 *        mainnet-genesis.md §7): a DIFFERENTIAL between
 *
 *   G1  a generation-1 genesis (the seeded version-3 genesis of
 *       v2_genesis_fixture.h, TIER B) climbed through EVERY edge to
 *       generation 8 by the engine's production block lane (the votes are
 *       the switch rows the existing activation tests plant, at their
 *       effective heights), and
 *   B8  a chain BORN at generation 8 from a version-7 document
 *       (nodus_witness_v2_gen_derive_v3, the path test_genesis_born uses),
 *
 * for the SAME seven validator keys (both documents come from
 * v2x_cfg_make(salt 0)), the same blocks applied to both, compared table by
 * table at the same height. The point (plan §7, "what it proves"): the
 * late-born state is a state the generation-8 code accepts, i.e. it differs
 * from the state generation-1 + the edges leaves behind ONLY where the
 * difference is history.
 *
 * ── THE RULE (plan: "unlisted difference = failure, not a waiver") ──────
 * Every table of both databases is compared. A table carries one of the
 * dispositions in RULES[] below; a table that is not named there is
 * compared row for row and must be EQUAL. A named table is either
 *   MASK    equal except the named columns, each of which is listed with the
 *           reason and ASSERTED on both sides (a masked column is never
 *           skipped silently: its two values are printed and, where the
 *           reason fixes them, checked);
 *   COUNT   only the row counts (the fixture's synthetic Comet block store);
 *   CUSTOM  a handler (chain_config_history, the snapshots, the registry,
 *           the manifests, the balance copy, the history tables, the trie
 *           roots), whose expected differences are asserted value by value;
 *   DERIVED content-addressed rows covered by another table's check.
 * Validator ids are compared THROUGH the pubkey -> id mapping: the two
 * documents have different chain ids, so the ids (plan D5) differ; every
 * blob cell that holds an id (a whole cell or a run inside a larger blob)
 * is rewritten to a token naming the validator's INDEX before comparing, so
 * an id-keyed row compares as the same row on both chains.
 * The expected-difference list below was DERIVED FROM SOURCE, NOT OBSERVED:
 * the author of this file could not run it. Its first run is the inventory;
 * an unlisted difference it prints is a finding (a late-born defect or a
 * list gap) to be traced to a source line, never to be added to the list
 * to turn the run green.
 *
 * ── WHAT IT PROVES, per table ───────────────────────────────────────────
 * See RULES[] and the handlers; each `EXPECTED:` comment names the writer
 * of the G1 value and the reason it is history (or a TIER B fixture
 * artefact — those are labelled FIXTURE, they are not late-born
 * differences). Also: both chains end at generation 8 with the same registry
 * tuples, the three capture gates read 1, no dirty trie key, every leg root
 * equals its own full rebuild, and the stored leg roots of the two chains
 * agree exactly for the legs whose rows are byte-equal (the legs that carry
 * ids, snapshots or chain-config rows differ and are listed).
 *
 * ── HOW IT DRIVES THE CHAINS ────────────────────────────────────────────
 * Reused mechanisms (not copied logic): the ladder rows and the seeded
 * pre-genesis planting of nodus/tests/test_gov_phases.c fx_open (itself
 * test_hf10_activation.c / test_hf9_edge.c: rows planted BEFORE the engine
 * genesis because a raw SYSTEM-leg change after it dies at phase 8's
 * untouched-domain guard); the voted empty block of test_genesis_born.c
 * apply_empty_block; the version-7 box of test_genesis_born.c born_box;
 * v2x_cmt_apply_ok (THE HOST). The ladder also plants ids 8, 17 and 23
 * (the existing ladders omit them; B8 carries all eleven switch rows).
 *
 * ── HOW IT CAN FALSELY PASS OR SKIP ─────────────────────────────────────
 *  - The votes are PLANTED rows, not signed envelopes (the fixture's
 *    committee keys are synthetic byte patterns): the rows' tx_hash,
 *    commit_block and proposal_nonce are the fixture's, not a real vote's.
 *    The differential therefore proves the STATE shape, not the vote path
 *    (test_cmt_hf9/10/11.sh drive that).
 *  - G1 is the TIER B genesis, not the ceremony's: its default manifest
 *    commits no claim distribution and its supply row is created from the
 *    bonds (v2_genesis_fixture.h banner, "HOW IT CAN LIE"). Those
 *    differences are listed as FIXTURE.
 *  - Compare height = LAST_H = 23 on both chains. At the production epoch
 *    length (E = 720) NO epoch boundary is crossed: nothing a boundary
 *    writes (a rotated snapshot, a payout, an accrual, a copy(E)) is
 *    compared. At E = 15 the boundary at block 15 is crossed on both
 *    chains (inside G1's climb). The second epoch's distribution (which
 *    reads copy(0), see v2_balance_copy below) is crossed at neither.
 *  - The masked columns are asserted only where the reason fixes their
 *    value; where it does not, the values are printed and a defect there
 *    would not fail the run.
 *  - NODUS_EVM_ENABLED is required (generations 3-8 exist only there); the
 *    target is not registered without it. Exit 77 (SKIP) when this build's
 *    D7 / D8 literals are absent (DNAC_EPOCH_LENGTH other than 720 / 15 /
 *    30, DNAC_GOV_WINDOW_BLOCKS other than 17280 / 45): missing coverage,
 *    never a pass.
 *
 * COMPILE FLAGS: none beyond the target's. ENVIRONMENT: none. LEAVES
 * BEHIND: directories under /tmp, removed (a failed run leaves them).
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#define _DEFAULT_SOURCE   /* mkdtemp */
#define NODUS_WITNESS_INTERNAL_API 1

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sqlite3.h>

#include "v2_genesis_fixture.h"

#include "witness/nodus_witness_cmt_store.h"
#include "witness/nodus_witness_domreg.h"
#include "witness/nodus_witness_roots_v2.h"
#include "witness/nodus_witness_rt_evm.h"
#include "witness/nodus_witness_runtime.h"
#include "witness/nodus_witness_v2_econ.h"
#include "witness/nodus_witness_v2_gen.h"
#include "witness/nodus_witness_v2_schema.h"
#include "witness/nodus_witness_v2_trie.h"
#include "witness/nodus_witness_validator.h"
#include "witness/nodus_witness_vset.h"
#include "nodus/nodus_chain_config.h"

#include "dnac/dnac.h"
#include "dnac/cmt_pb.h"
#include "dnac/domain_wire.h"
#include "dnac/manifest_wire.h"
#include "dnac/valbind_wire.h"
#include "dnac/vset_wire.h"

/* ── the accumulating check (test_genesis_born.c CHECK) ───────────────── */

static int g_fail = 0;
static int g_checks = 0;
#define CHECK(cond, msg) do {                                            \
    g_checks++;                                                          \
    if (!(cond)) {                                                       \
        fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__,         \
                __LINE__, (msg));                                        \
        g_fail = 1;                                                      \
    } } while (0)

#define BORN NODUS_RT_GEN_GOV                   /* birth generation 8     */
#define E_LEN ((uint64_t)DNAC_EPOCH_LENGTH)
/* the bond (param 19, the document's compiled default - no governed value
 * is named) and the self-delegation that makes it 10M */
#define BOND_RAW  ((uint64_t)DNAC_HF6_STAKE_MIN_DEFAULT)
#define DELEG_RAW ((uint64_t)DNAC_SELF_STAKE_AMOUNT - BOND_RAW)

/* the ladder of test_gov_phases.c (params 9 / 14 / 18 / 22 / 24 / 26 / 27)
 * with the three flag switches (8, 17, 23) the existing ladders omit; every
 * edge block (A - 1) is below the first epoch boundary at E = 15 except the
 * one that is the boundary itself is avoided: A7 - 1 = 17 and A8 - 1 = 20
 * are not epoch boundaries (E = 15 -> 15, E = 720) */
#define H_HF2  1u        /* id 7  */
#define H_HF3  2u        /* id 8  */
#define H9     3u        /* id 9   generation 2 */
#define H_DLG  4u        /* id 17 */
#define HE     5u        /* id 14  generation 3 (EVM) */
#define H_MLD  6u        /* id 23 */
#define HS     8u        /* id 18  generation 4 (roles migration) */
#define H5     11u       /* id 22  generation 5 */
#define HA     13u       /* id 24  generation 6 (keyed tries) */
#define A7     18u       /* id 26  generation 7 */
#define A8     21u       /* id 27  generation 8 */
/* both chains apply blocks 1 .. LAST_H and are compared there */
#define LAST_H (A8 + 2u)

/* ── small helpers ───────────────────────────────────────────────────── */

static void say(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
}

static int64_t qi(sqlite3 *db, const char *sql) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return -999;
    int64_t v = (sqlite3_step(st) == SQLITE_ROW)
                    ? sqlite3_column_int64(st, 0) : -999;
    sqlite3_finalize(st);
    return v;
}

/* one INTEGER column of the row keyed by one 64-byte blob; -999 absent */
static int64_t qi_blob(sqlite3 *db, const char *sql, const uint8_t key[64]) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return -999;
    sqlite3_bind_blob(st, 1, key, 64, SQLITE_STATIC);
    int64_t v = (sqlite3_step(st) == SQLITE_ROW)
                    ? sqlite3_column_int64(st, 0) : -999;
    sqlite3_finalize(st);
    return v;
}

static int is_zero(const uint8_t *p, size_t n) {
    uint8_t a = 0;
    for (size_t i = 0; i < n; i++) a |= p[i];
    return a == 0;
}

static void rm_rf(const char *dir) {
    char cmd[300];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", dir);
    if (system(cmd) != 0) { /* best effort */ }
}

/* ── the two chains ──────────────────────────────────────────────────── */

typedef struct {
    int      n;
    uint8_t  id[NODUS_V2_GEN_MAX_VALIDATORS][64];  /* by validator index  */
} idmap_t;

typedef struct {
    nodus_witness_t *w;
    sqlite3         *db;
    uint8_t          chain32[32];
    idmap_t          ids;
    const char      *tag;
} side_t;

static side_t SA;                     /* G1: generation 1 + the edges     */
static side_t SB;                     /* B8: born at generation 8         */
static v2x_chain_t g_b8;              /* owns SB's database               */
static const nodus_v2_gen_config_t *g_cfg;   /* the validators' document  */

/* the compiled Foundation owner, which the generation-4 migration gives
 * every genesis validator (nodus_witness_v2_migrate.h, "owner_fp"; apply.c
 * phase_6b_gen4_edge K8 / D2): the version-7 document names it too, so the
 * roles, the delegation keys and the balance-copy owners are inputs that
 * agree instead of a difference of fixture inputs */
static const uint8_t FOUNDATION[] = DNAC_HF6_FOUNDATION_OWNER;
_Static_assert(sizeof(FOUNDATION) == 64, "the Foundation owner is 64 bytes");

/* the version-7 document box: test_genesis_born.c born_box with every
 * validator's owner = the compiled Foundation owner */
static int t5b_born_box(v2x_cfgbox_t *b, uint8_t salt) {
    if (v2x_cfg_make(b, salt) != 0) return -1;
    nodus_v2_gen_config_t *c = b->cfg;
    c->config_version   = NODUS_V2_GEN_CONFIG_VERSION_V7;
    c->birth_generation = BORN;
    for (uint16_t k = 0; k < c->n_validators; k++)
        memcpy(c->validators[k].owner, FOUNDATION, 64);
    c->consensus_params.evidence.max_age_num_blocks =
        (int64_t)DNAC_HF10_MAX_AGE_BLOCKS;
    c->consensus_params.evidence.max_age_duration_ns =
        (int64_t)DNAC_HF10_MAX_AGE_DURATION_NS;
    c->param_row_count = 0;
    if (nodus_witness_v2_gen_v7_fill_closure(c) != 0 ||
        nodus_witness_v2_gen_v3_fill_comet_rows(c) != 0 ||
        nodus_witness_v2_gen_v3_validate(c) != 0) {
        v2x_cfg_free(b);
        return -1;
    }
    return 0;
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

/* the planted ladder: the row of each switch id, its effective height and
 * the proposal_nonce the fixture gives it (test_gov_phases.c fx_open's 11
 * .. 18, and 19 .. 21 for the three added flags) */
typedef struct { uint8_t id; uint64_t value; uint64_t eff; uint64_t nonce; }
    ladder_t;
static const ladder_t LADDER[11] = {
    { DNAC_CFG_HF2_ACTIVE,            DNAC_CFG_HF2_ACTIVE_ON,           H_HF2, 11 },
    { DNAC_CFG_HF3_ACTIVE,            DNAC_CFG_HF3_ACTIVE_ON,           H_HF3, 19 },
    { DNAC_CFG_RULESET_GEN2,          DNAC_CFG_RULESET_GEN2_D2,         H9,    12 },
    { DNAC_CFG_DELEGATE_NAME_REQUIRED, DNAC_CFG_DELEGATE_NAME_REQUIRED_ON,
                                                                        H_DLG, 20 },
    { DNAC_CFG_EVM_ACTIVE,            DNAC_CFG_EVM_ACTIVE_D,            HE,    14 },
    { DNAC_CFG_MLDSA_ACTIVE,          DNAC_CFG_MLDSA_ACTIVE_D,          H_MLD, 21 },
    { DNAC_CFG_RULESET_GEN_ROLES,     DNAC_CFG_RULESET_GEN_ROLES_D,     HS,    13 },
    { DNAC_CFG_RULESET_GEN_ROOTS,     DNAC_CFG_RULESET_GEN_ROOTS_D,     H5,    15 },
    { DNAC_CFG_RULESET_GEN_TRIE,      DNAC_CFG_RULESET_GEN_TRIE_D,      HA,    16 },
    { DNAC_CFG_RULESET_GEN_SLASH,     DNAC_CFG_RULESET_GEN_SLASH_D,     A7,    17 },
    { DNAC_CFG_RULESET_GEN_GOV,       DNAC_CFG_RULESET_GEN_GOV_D,       A8,    18 },
};

/* G1: the seeded version-3 genesis with the whole ladder planted BEFORE the
 * engine genesis (test_gov_phases.c fx_open), then the production reopen
 * climbs it to the live rung S22 */
static char g_g1_dir[128];

static int g1_open(void) {
    memset(&SA, 0, sizeof(SA));
    SA.tag = "G1";
    SA.w = calloc(1, sizeof(*SA.w));          /* multi-MB - ALWAYS heap */
    if (!SA.w) return -1;
    snprintf(g_g1_dir, sizeof(g_g1_dir), "/tmp/test_genesis_t5b_g1_XXXXXX");
    if (!mkdtemp(g_g1_dir)) return -1;
    snprintf(SA.w->data_path, sizeof(SA.w->data_path), "%s", g_g1_dir);
    uint8_t chain16[16];
    memset(chain16, 0x5E, sizeof(chain16));
    if (v2x_seed_prepare(SA.w, chain16, 0) != 0) return -1;
    {
        uint32_t ver = 0;
        if (nodus_witness_db_migrate_v2s20(SA.w) != 0 ||
            nodus_witness_db_schema_version(SA.w, &ver) != 0 ||
            ver != NODUS_V2_SCHEMA_VERSION_S20)
            return -1;
    }
    for (size_t i = 0; i < sizeof(LADDER) / sizeof(LADDER[0]); i++)
        if (cc_row(SA.w, LADDER[i].id, LADDER[i].value, LADDER[i].eff,
                   LADDER[i].nonce) != 0)
            return -1;
    if (v2x_seed_genesis(SA.w, chain16, 0, NULL, 0, NULL) != 0) return -1;
    {
        uint32_t ver = 0;
        if (nodus_witness_db_migrate_v2s22(SA.w) != 0 ||
            nodus_witness_db_schema_version(SA.w, &ver) != 0 ||
            ver != NODUS_V2_SCHEMA_VERSION_S22)
            return -1;
    }
    if (nodus_witness_v2_chain_id(SA.w, SA.chain32) != 0) return -1;
    SA.db = SA.w->db;
    return 0;
}

static void g1_close(void) {
    if (SA.w) {
        SA.w->v2_runtime_table = NULL;
        SA.w->v2_runtime_table_n = 0;
        if (SA.w->db) sqlite3_close(SA.w->db);
        free(SA.w);
        SA.w = NULL;
    }
    if (g_g1_dir[0]) rm_rf(g_g1_dir);
}

static int b8_open(void) {
    memset(&SB, 0, sizeof(SB));
    SB.tag = "B8";
    v2x_cfgbox_t box;
    if (t5b_born_box(&box, 0x00) != 0) return -1;
    if (v2x_chain_open_cfg(&g_b8, "t5b_b8", &box) != 0) {
        v2x_cfg_free(&box);
        return -1;
    }
    SB.w = g_b8.w;
    SB.db = SB.w->db;
    memcpy(SB.chain32, g_b8.chain32, 32);
    g_cfg = g_b8.box.cfg;
    return 0;
}

/* ── the blocks: test_genesis_born.c apply_empty_block, both chains ──── */

static int apply_voted(nodus_witness_t *w, uint64_t h) {
    nodus_v2_block_t b;
    uint8_t addrs[NODUS_V2_GEN_MAX_VALIDATORS][32];
    int32_t flags[NODUS_V2_GEN_MAX_VALIDATORS];
    memset(&b, 0, sizeof(b));
    b.global_height = h;
    b.epoch = nodus_v2_epoch_for_height(h);
    if (h > 1) {
        /* the full committee's COMMIT vote, every block above the initial
         * height (the engine's attendance credit; test_v2_epoch.c
         * fx_block) */
        sqlite3_stmt *st = NULL;
        size_t n = 0;
        if (sqlite3_prepare_v2(w->db, "SELECT pubkey FROM validators "
                               "WHERE status = ?1", -1, &st, NULL)
            != SQLITE_OK)
            return -1;
        sqlite3_bind_int(st, 1, (int)DNAC_VALIDATOR_ACTIVE);
        while (sqlite3_step(st) == SQLITE_ROW) {
            uint8_t dg[64];
            if (n >= NODUS_V2_GEN_MAX_VALIDATORS ||
                sqlite3_column_bytes(st, 0) != (int)DNAC_PUBKEY_SIZE ||
                qgp_sha3_512(sqlite3_column_blob(st, 0), DNAC_PUBKEY_SIZE,
                             dg) != 0) {
                sqlite3_finalize(st);
                return -1;
            }
            memcpy(addrs[n], dg, 32);
            flags[n] = CMT_PB_BLOCK_ID_FLAG_COMMIT;
            n++;
        }
        sqlite3_finalize(st);
        if (n > 0) {
            b.cmt.votes_address = (const uint8_t (*)[32])addrs;
            b.cmt.votes_block_id_flag = flags;
            b.cmt.votes_len = n;
        }
    }
    int rc = v2x_cmt_apply_ok(w, &b);
    if (rc != 0)
        fprintf(stderr, "block %llu: not applied (%s)\n",
                (unsigned long long)h, b.out_reason);
    return rc == 0 ? 0 : -1;
}

static int gen_of(nodus_witness_t *w) {
    uint32_t g = 0;
    if (nodus_witness_v2_key_generation(w, &g) != 0) return -1;
    return (int)g;
}

/* ── the pubkey -> id mapping ────────────────────────────────────────── */

static int idmap_build(side_t *s) {
    s->ids.n = (int)g_cfg->n_validators;
    for (int k = 0; k < s->ids.n; k++)
        if (dna_validator_id_migrated(s->ids.id[k], s->chain32,
                                      g_cfg->validators[k].pubkey) != 0)
            return -1;
    return 0;
}

/* each validator row on `s` is keyed by the id the formula gives for THIS
 * chain's id (plan D5 for B8; the generation-4 migration for G1) and holds
 * the document's key */
static void check_idmap(const side_t *s) {
    for (int k = 0; k < s->ids.n; k++) {
        sqlite3_stmt *st = NULL;
        CHECK(sqlite3_prepare_v2(s->db, "SELECT pubkey FROM validators "
              "WHERE pubkey_hash = ?1", -1, &st, NULL) == SQLITE_OK,
              "prepare");
        sqlite3_bind_blob(st, 1, s->ids.id[k], 64, SQLITE_STATIC);
        CHECK(sqlite3_step(st) == SQLITE_ROW &&
              sqlite3_column_bytes(st, 0) == (int)DNAC_PUBKEY_SIZE &&
              memcmp(sqlite3_column_blob(st, 0), g_cfg->validators[k].pubkey,
                     DNAC_PUBKEY_SIZE) == 0,
              "the validator row keyed by dna_validator_id_migrated(this "
              "chain's id, pubkey) holds the document's key");
        sqlite3_finalize(st);
    }
    CHECK(qi(s->db, "SELECT COUNT(*) FROM validators") == s->ids.n,
          "no validator row outside the mapping");
}

/* ── row tables, with ids rewritten to tokens ────────────────────────── */

#define TOKEN_TAG "T5B.VALIDATOR.ID.TOKEN"
static void id_token(uint8_t out[64], int k) {
    memset(out, 0, 64);
    memcpy(out, TOKEN_TAG, sizeof(TOKEN_TAG) - 1);
    out[63] = (uint8_t)k;
}
static int is_token(const uint8_t *p, int *k) {
    if (memcmp(p, TOKEN_TAG, sizeof(TOKEN_TAG) - 1) != 0) return 0;
    for (size_t i = sizeof(TOKEN_TAG) - 1; i < 63; i++)
        if (p[i] != 0) return 0;
    if (k) *k = p[63];
    return 1;
}

typedef struct {
    int       ty;            /* SQLITE_INTEGER / _TEXT / _BLOB / _NULL    */
    int64_t   iv;
    size_t    n;
    uint8_t  *p;             /* TEXT / BLOB bytes (ids already tokens)    */
} cell_t;
typedef struct { cell_t *c; } row_t;
#define MAXC 40
typedef struct {
    char     name[64];
    int      ncol;
    char     col[MAXC][48];
    int      pk[MAXC];
    size_t   nr, cap;
    row_t   *r;
    int      owns;          /* 0 = a shallow view of another table's rows */
} tbl_t;

static void tbl_free(tbl_t *t) {
    if (t->owns) {
        for (size_t i = 0; i < t->nr; i++) {
            for (int c = 0; c < t->ncol; c++) free(t->r[i].c[c].p);
            free(t->r[i].c);
        }
    }
    free(t->r);
    memset(t, 0, sizeof(*t));
}

static int tbl_load(sqlite3 *db, const char *name, const idmap_t *m,
                    tbl_t *t) {
    memset(t, 0, sizeof(*t));
    t->owns = 1;
    snprintf(t->name, sizeof(t->name), "%s", name);
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, "SELECT name, pk FROM pragma_table_info(?1) "
                           "ORDER BY cid", -1, &st, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_text(st, 1, name, -1, SQLITE_TRANSIENT);
    while (sqlite3_step(st) == SQLITE_ROW && t->ncol < MAXC) {
        snprintf(t->col[t->ncol], sizeof(t->col[0]), "%s",
                 (const char *)sqlite3_column_text(st, 0));
        t->pk[t->ncol] = sqlite3_column_int(st, 1);
        t->ncol++;
    }
    sqlite3_finalize(st);
    if (t->ncol == 0) return -1;

    char sql[160];
    snprintf(sql, sizeof(sql), "SELECT * FROM \"%s\"", name);
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return -1;
    int rc;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        if (t->nr == t->cap) {
            size_t nc = t->cap ? t->cap * 2 : 16;
            row_t *nr = realloc(t->r, nc * sizeof(*nr));
            if (!nr) { sqlite3_finalize(st); return -1; }
            t->r = nr;
            t->cap = nc;
        }
        row_t *row = &t->r[t->nr];
        row->c = calloc((size_t)t->ncol, sizeof(cell_t));
        if (!row->c) { sqlite3_finalize(st); return -1; }
        t->nr++;
        for (int c = 0; c < t->ncol; c++) {
            cell_t *ce = &row->c[c];
            ce->ty = sqlite3_column_type(st, c);
            if (ce->ty == SQLITE_INTEGER) {
                ce->iv = sqlite3_column_int64(st, c);
            } else if (ce->ty == SQLITE_TEXT || ce->ty == SQLITE_BLOB) {
                const void *p = ce->ty == SQLITE_BLOB
                    ? sqlite3_column_blob(st, c)
                    : (const void *)sqlite3_column_text(st, c);
                size_t n = (size_t)sqlite3_column_bytes(st, c);
                ce->n = n;
                ce->p = malloc(n ? n : 1);
                if (!ce->p) { sqlite3_finalize(st); return -1; }
                if (n) memcpy(ce->p, p, n);
                if (ce->ty == SQLITE_BLOB && n >= 64)
                    for (size_t i = 0; i + 64 <= n; i++)
                        for (int k = 0; k < m->n; k++)
                            if (ce->p[i] == m->id[k][0] &&
                                memcmp(ce->p + i, m->id[k], 64) == 0) {
                                id_token(ce->p + i, k);
                                i += 63;
                                break;
                            }
            }
        }
    }
    sqlite3_finalize(st);
    return rc == SQLITE_DONE ? 0 : -1;
}

static int tbl_col(const tbl_t *t, const char *name) {
    for (int c = 0; c < t->ncol; c++)
        if (strcmp(t->col[c], name) == 0) return c;
    return -1;
}

/* a shallow view of the rows whose integer column `col` (== / !=) v */
static int tbl_filter_int(const tbl_t *t, const char *col, int64_t v,
                          int want_eq, tbl_t *out) {
    int ci = tbl_col(t, col);
    memset(out, 0, sizeof(*out));
    if (ci < 0) return -1;
    *out = *t;
    out->owns = 0;
    out->r = calloc(t->nr ? t->nr : 1, sizeof(row_t));
    out->nr = 0;
    out->cap = t->nr;
    if (!out->r) return -1;
    for (size_t i = 0; i < t->nr; i++) {
        int eq = t->r[i].c[ci].ty == SQLITE_INTEGER &&
                 t->r[i].c[ci].iv == v;
        if (eq == want_eq) out->r[out->nr++] = t->r[i];
    }
    return 0;
}

static void fmt_cell(const cell_t *c, char *out, size_t cap) {
    if (c->ty == SQLITE_NULL) { snprintf(out, cap, "NULL"); return; }
    if (c->ty == SQLITE_INTEGER) {
        snprintf(out, cap, "%lld", (long long)c->iv);
        return;
    }
    if (c->ty == SQLITE_TEXT) {
        snprintf(out, cap, "'%.40s'%s", (const char *)c->p,
                 c->n > 40 ? "..." : "");
        return;
    }
    int k = 0;
    if (c->n == 64 && is_token(c->p, &k)) {
        snprintf(out, cap, "VID[%d]", k);
        return;
    }
    size_t show = c->n < 8 ? c->n : 8;
    size_t off = (size_t)snprintf(out, cap, "blob(%zu):", c->n);
    for (size_t i = 0; i < show && off + 3 < cap; i++)
        off += (size_t)snprintf(out + off, cap - off, "%02x", c->p[i]);
    if (c->n > show && off + 4 < cap) snprintf(out + off, cap - off, "..");
}

static void print_row(const tbl_t *t, const row_t *r, const char *prefix,
                      const int *mask) {
    char b[96];
    printf("      %s", prefix);
    for (int c = 0; c < t->ncol; c++) {
        if (mask && mask[c]) continue;
        fmt_cell(&r->c[c], b, sizeof(b));
        printf(" %s=%s", t->col[c], b);
    }
    printf("\n");
}

/* row serialization for the multiset comparison */
typedef struct { uint8_t *p; size_t n; const row_t *r; } ser_t;

static int ser_build(const tbl_t *t, const int *mask, ser_t **out) {
    ser_t *s = calloc(t->nr ? t->nr : 1, sizeof(*s));
    if (!s) return -1;
    for (size_t i = 0; i < t->nr; i++) {
        size_t need = 0;
        for (int c = 0; c < t->ncol; c++)
            need += 1 + (mask && mask[c] ? 0 : 8 + t->r[i].c[c].n);
        s[i].p = malloc(need ? need : 1);
        if (!s[i].p) return -1;
        s[i].r = &t->r[i];
        size_t o = 0;
        for (int c = 0; c < t->ncol; c++) {
            const cell_t *ce = &t->r[i].c[c];
            s[i].p[o++] = (uint8_t)ce->ty;
            if (mask && mask[c]) continue;
            uint64_t v = ce->ty == SQLITE_INTEGER ? (uint64_t)ce->iv
                                                  : (uint64_t)ce->n;
            for (int b = 0; b < 8; b++) s[i].p[o++] = (uint8_t)(v >> (8 * b));
            if (ce->n) { memcpy(s[i].p + o, ce->p, ce->n); o += ce->n; }
        }
        s[i].n = o;
    }
    *out = s;
    return 0;
}
static int ser_cmp(const void *a, const void *b) {
    const ser_t *x = a, *y = b;
    size_t m = x->n < y->n ? x->n : y->n;
    int c = memcmp(x->p, y->p, m);
    if (c) return c;
    return x->n < y->n ? -1 : (x->n > y->n);
}
static void ser_free(ser_t *s, size_t n) {
    if (!s) return;
    for (size_t i = 0; i < n; i++) free(s[i].p);
    free(s);
}

/* The two tables as multisets of rows (masked columns blanked). Prints
 * every row present on one side only. @return the number of such rows. */
static int tbl_diff(const char *label, const tbl_t *a, const tbl_t *b,
                    const int *mask) {
    ser_t *sa = NULL, *sb = NULL;
    int unmatched = 0;
    if (a->ncol != b->ncol) {
        printf("    %s: DIFFERENT COLUMN COUNT %d vs %d\n", label, a->ncol,
               b->ncol);
        return 1000000;
    }
    for (int c = 0; c < a->ncol; c++)
        if (strcmp(a->col[c], b->col[c]) != 0) {
            printf("    %s: DIFFERENT COLUMN %d: %s vs %s\n", label, c,
                   a->col[c], b->col[c]);
            return 1000000;
        }
    if (ser_build(a, mask, &sa) != 0 || ser_build(b, mask, &sb) != 0) {
        ser_free(sa, a->nr);
        ser_free(sb, b->nr);
        return 1000000;
    }
    qsort(sa, a->nr, sizeof(*sa), ser_cmp);
    qsort(sb, b->nr, sizeof(*sb), ser_cmp);
    size_t i = 0, j = 0;
    int shown = 0;
    while (i < a->nr || j < b->nr) {
        int c = i >= a->nr ? 1 : (j >= b->nr ? -1 : ser_cmp(&sa[i], &sb[j]));
        if (c == 0) { i++; j++; continue; }
        unmatched++;
        if (shown++ < 12) {
            if (c < 0) print_row(a, sa[i].r, "G1 only:", mask);
            else       print_row(b, sb[j].r, "B8 only:", mask);
        }
        if (c < 0) i++; else j++;
    }
    if (unmatched > 12)
        printf("      ... %d rows differ in all\n", unmatched);
    ser_free(sa, a->nr);
    ser_free(sb, b->nr);
    (void)label;
    return unmatched;
}

/* ── the table rules ─────────────────────────────────────────────────── */

typedef enum { P_EQUAL, P_MASK, P_COUNT, P_CUSTOM, P_DERIVED } pol_t;
typedef struct {
    const char *table;
    pol_t       pol;
    const char *mask;                 /* comma list of masked columns     */
    const char *why;                  /* the reason, with the source      */
    void      (*post)(void);          /* assertions on the listed values  */
} rule_t;

static void post_delegations(void);
static void post_supply(void);
static void post_blocks(void);
static void post_heads(void);
static void post_updates(void);
static void post_root_history(void);
static void post_dist(void);
static void post_cc(void);
static void post_snapshots(void);
static void post_registry(void);
static void post_manifests(void);
static void post_balance_copy(void);
static void post_trie_roots(void);
static void post_assign_state(void);

static const rule_t RULES[] = {
    { "chain_config_history", P_CUSTOM, NULL,
      "history: the switch rows' effective heights, tx_hash and nonce; "
      "B8-only governed rows (compiled defaults)", post_cc },
    { "delegations", P_MASK, "delegated_at_block",
      "G1: the migration's H = the first height under generation 4 "
      "(nodus_witness_v2_migrate.h: 'delegated_at_block = h_next'); B8: the "
      "document's initial height (nodus_witness_v2_gen.c gen_seed_"
      "validators_v7 first_height)", post_delegations },
    { "validator_set_snapshots", P_CUSTOM, NULL,
      "G1's epochs 0 and E are the generation-1 genesis snapshots "
      "(ruleset 1, nodus_witness_vset.c commit_genesis_at: 'HF-6 slice 5d'); "
      "B8's are ruleset 2", post_snapshots },
    { "domain_registry", P_CUSTOM, NULL,
      "manifests' payload roots (genesis_state_root) and activation epoch: "
      "history of the registry's life", post_registry },
    { "v2_manifests", P_CUSTOM, NULL,
      "G1 holds one global manifest per registry change; the genesis one "
      "carries no distribution (FIXTURE)", post_manifests },
    { "v2_dist_state", P_CUSTOM, NULL,
      "FIXTURE: TIER B commits no claim distribution (v2_genesis_fixture.h "
      "v2x_seed_manifest); the ceremony's derivation does", post_dist },
    { "supply_tracking", P_MASK, "genesis_supply,current_supply,last_tx_hash",
      "FIXTURE: TIER B creates the supply row from the bonds (v2x_seed_rows "
      "'supply_tracking. Absent: created with genesis_supply = the "
      "equation's right-hand side'); last_tx_hash = the document's "
      "source_commit (nodus_witness_v2_gen.c:95)", post_supply },
    { "v2_blocks", P_MASK, "block_id,prev_block_id,domain_updates_root,"
      "domains_root,global_root,vset_hash",
      "every block hash commits the roots (state, validators) and the "
      "chain-id-bound fixture block store; the heights, epochs and tx "
      "counts are compared (the header / qc columns no longer exist: "
      "nodus_witness_v2_schema.c:1571-1575 drops them at S14)", post_blocks },
    { "v2_storage_assign_state", P_CUSTOM, NULL,
      "the generation-6 storage edge's one-use state row: G1 only (the edge "
      "runs on G1); a born chain writes it at its first freeze",
      post_assign_state },
    { "v2_domain_heads", P_MASK, "head,domain_height,last_updated_global,"
      "last_upd_hash",
      "head history: G1's heads moved with every edge DomainUpdate; B8's "
      "are the activation heads (nodus_witness_v2_apply.c head_activate: "
      "domain_height 0)", post_heads },
    { "v2_domain_updates", P_CUSTOM, NULL,
      "head history: every G1 edge block wrote a DomainUpdate; B8 has "
      "none", post_updates },
    { "v2_root_history", P_CUSTOM, NULL,
      "head history: one G1 row per DomainUpdate; B8 has the activation "
      "rows only", post_root_history },
    { "v2_balance_copy", P_CUSTOM, NULL,
      "copy(0): G1's is the generation-1 genesis copy re-keyed by the "
      "migration (amounts untouched: one 10M kind-0 row per validator); "
      "B8's is the generation-8 writer's (bond kind 0 + self-delegation "
      "kind 1)", post_balance_copy },
    { "v2_trie_roots", P_CUSTOM, NULL,
      "the legs whose rows differ (7, 9, 10, 13)", post_trie_roots },
    { "v2_trie_nodes", P_DERIVED, NULL,
      "content-addressed nodes of the legs; their legs are compared "
      "through v2_trie_roots and each chain's full rebuild", NULL },
    { "cmt_blockstore", P_COUNT, NULL,
      "FIXTURE: the host's synthetic Comet block store (v2x_cmt_store_"
      "block), keyed by block hashes bound to the chain id", NULL },
    { "cmt_state", P_COUNT, NULL,
      "the Comet host state and the stored genesis document (two different "
      "documents by construction: version 3 vs version 7)", NULL },
};

static const rule_t *rule_for(const char *name) {
    for (size_t i = 0; i < sizeof(RULES) / sizeof(RULES[0]); i++)
        if (strcmp(RULES[i].table, name) == 0) return &RULES[i];
    if (strncmp(name, "cmt_", 4) == 0) {
        static const rule_t cmt = { "cmt_*", P_COUNT, NULL,
            "the Comet host's own tables", NULL };
        return &cmt;
    }
    return NULL;
}

static int mask_parse(const tbl_t *t, const char *list, int *mask) {
    memset(mask, 0, sizeof(int) * MAXC);
    if (!list) return 0;
    char buf[256];
    snprintf(buf, sizeof(buf), "%s", list);
    for (char *tok = strtok(buf, ","); tok; tok = strtok(NULL, ",")) {
        int c = tbl_col(t, tok);
        if (c < 0) return -1;
        mask[c] = 1;
    }
    return 0;
}

/* print the masked columns of the first rows of both sides */
static void show_masked(const tbl_t *a, const tbl_t *b, const int *mask) {
    int inv[MAXC];
    for (int c = 0; c < a->ncol; c++) inv[c] = !mask[c];
    for (size_t i = 0; i < a->nr && i < 3; i++)
        print_row(a, &a->r[i], "G1 masked:", inv);
    for (size_t i = 0; i < b->nr && i < 3; i++)
        print_row(b, &b->r[i], "B8 masked:", inv);
}

static int table_exists(sqlite3 *db, const char *name) {
    sqlite3_stmt *st = NULL;
    int ok = 0;
    if (sqlite3_prepare_v2(db, "SELECT 1 FROM sqlite_master WHERE "
                           "type='table' AND name=?1", -1, &st, NULL)
        != SQLITE_OK)
        return 0;
    sqlite3_bind_text(st, 1, name, -1, SQLITE_TRANSIENT);
    ok = sqlite3_step(st) == SQLITE_ROW;
    sqlite3_finalize(st);
    return ok;
}

static void compare_table(const char *name) {
    const rule_t *r = rule_for(name);
    const pol_t pol = r ? r->pol : P_EQUAL;
    const int in_a = table_exists(SA.db, name);
    const int in_b = table_exists(SB.db, name);
    if (!in_a && in_b && strcmp(name, "v2_genesis_bundle") == 0) {
        /* EXPECTED, listed: the late-born derivation's own product. The
         * table is created lazily by nodus_witness_v2_bundle.c
         * ensure_bundle_table (:297-:305, "only a successor derivation ever
         * writes it") and written once by the derivation's step 12
         * (nodus_witness_v2_gen.c:4653 nodus_witness_v2_bundle_persist).
         * A generation-1 genesis (TIER B here; the ceremony's version-3
         * derivation on a live chain) never runs that call, and the
         * generation-4..8 edges never touch the table: G1 would not have it
         * live either. No reader of generation-8 consensus state reads it:
         * its consumers are the joiner path (nodus_witness_p2p.c:1533). */
        printf("  %-28s B8 ONLY   (the late-born derivation's genesis "
               "bundle: nodus_witness_v2_gen.c:4653; a joiner-serving frame, "
               "no consensus reader)\n", name);
        CHECK(qi(SB.db, "SELECT COUNT(*) FROM v2_genesis_bundle WHERE id = 1")
              == 1 && qi(SB.db, "SELECT COUNT(*) FROM v2_genesis_bundle") == 1,
              "B8: exactly the one genesis bundle row (id = 1)");
        return;
    }
    if (!in_a || !in_b) {
        printf("  %-28s TABLE ONLY ON %s\n", name, in_a ? "G1" : "B8");
        CHECK(0, "a table present on one chain only");
        return;
    }
    if (pol == P_DERIVED) {
        printf("  %-28s DERIVED   (%s)\n", name, r->why);
        return;
    }
    if (pol == P_COUNT) {
        char sql[96];
        snprintf(sql, sizeof(sql), "SELECT COUNT(*) FROM \"%s\"", name);
        int64_t na = qi(SA.db, sql), nb = qi(SB.db, sql);
        printf("  %-28s COUNT     G1=%lld B8=%lld (%s)\n", name,
               (long long)na, (long long)nb, r->why);
        CHECK(na == nb, "row counts of a COUNT-only table agree");
        return;
    }
    if (pol == P_CUSTOM) {
        printf("  %-28s CUSTOM    (%s)\n", name, r->why);
        r->post();
        return;
    }
    tbl_t a, b;
    if (tbl_load(SA.db, name, &SA.ids, &a) != 0 ||
        tbl_load(SB.db, name, &SB.ids, &b) != 0) {
        CHECK(0, "a table loads");
        return;
    }
    int mask[MAXC];
    if (mask_parse(&a, r ? r->mask : NULL, mask) != 0) {
        CHECK(0, "a masked column exists");
        tbl_free(&a);
        tbl_free(&b);
        return;
    }
    int un = tbl_diff(name, &a, &b, mask);
    if (pol == P_MASK) {
        printf("  %-28s MASK(%s) rows G1=%zu B8=%zu  reason: %s\n", name,
               r->mask, a.nr, b.nr, r->why);
        show_masked(&a, &b, mask);
    } else {
        printf("  %-28s %s rows G1=%zu B8=%zu\n", name,
               un == 0 ? "EQUAL    " : "DIFFERS  ", a.nr, b.nr);
    }
    CHECK(un == 0, "an UNLISTED difference (see the rows printed above)");
    tbl_free(&a);
    tbl_free(&b);
    if (pol == P_MASK && r->post) r->post();
}

/* ── the handlers ────────────────────────────────────────────────────── */

/* delegations.delegated_at_block: G1 = HS, B8 = 1, for every validator */
static void post_delegations(void) {
    for (int k = 0; k < SA.ids.n; k++) {
        CHECK(qi_blob(SA.db, "SELECT delegated_at_block FROM delegations "
                      "WHERE validator_hash = ?1", SA.ids.id[k])
              == (int64_t)HS,
              "G1: the migration wrote delegated_at_block = H of "
              "generation 4 (the param-18 row's effective height)");
        CHECK(qi_blob(SB.db, "SELECT delegated_at_block FROM delegations "
                      "WHERE validator_hash = ?1", SB.ids.id[k]) == 1,
              "B8: delegated_at_block = the document's initial height");
    }
}

/* supply_tracking: the three masked columns, asserted */
static void post_supply(void) {
    CHECK(qi(SA.db, "SELECT genesis_supply FROM supply_tracking") ==
          (int64_t)((uint64_t)SA.ids.n * DNAC_SELF_STAKE_AMOUNT),
          "G1 (FIXTURE): genesis_supply = the seven bonds (no allocation)");
    CHECK(qi(SB.db, "SELECT genesis_supply FROM supply_tracking") ==
          (int64_t)g_cfg->total_supply_raw,
          "B8: genesis_supply = the document's total supply");
    CHECK(qi(SA.db, "SELECT genesis_supply = current_supply FROM "
                    "supply_tracking") == 1 &&
          qi(SB.db, "SELECT genesis_supply = current_supply FROM "
                    "supply_tracking") == 1,
          "no mint, no burn: current_supply == genesis_supply on both");
}

/* v2_blocks: the unmasked columns (height, epoch, tx_root, tx_count) are
 * compared by the generic engine; both chains hold blocks 1 .. LAST_H */
static void post_blocks(void) {
    CHECK(qi(SA.db, "SELECT COUNT(*) FROM v2_blocks") == (int64_t)LAST_H &&
          qi(SB.db, "SELECT COUNT(*) FROM v2_blocks") == (int64_t)LAST_H,
          "both chains hold exactly blocks 1 .. LAST_H");
}

/* v2_domain_heads: B8's heads are the activation heads */
static void post_heads(void) {
    CHECK(qi(SB.db, "SELECT COUNT(*) FROM v2_domain_heads WHERE "
                    "domain_height != 0") == 0,
          "B8: every head is an activation head (domain_height 0, "
          "head_activate)");
    CHECK(qi(SB.db, "SELECT COUNT(DISTINCT last_updated_global) FROM "
                    "v2_domain_heads") == 1,
          "B8: the three heads were activated in one block (genesis)");
    CHECK(qi(SA.db, "SELECT COUNT(*) FROM v2_domain_heads WHERE "
                    "domain_height > 0") >= 2,
          "G1: SYSTEM and CORE heads carry the edge DomainUpdates");
}

static void post_updates(void) {
    int64_t na = qi(SA.db, "SELECT COUNT(*) FROM v2_domain_updates");
    int64_t nb = qi(SB.db, "SELECT COUNT(*) FROM v2_domain_updates");
    printf("      v2_domain_updates rows: G1=%lld B8=%lld\n", (long long)na,
           (long long)nb);
    CHECK(nb == 0, "B8: no block touched a domain (empty blocks)");
    CHECK(na > 0, "G1: the edge blocks wrote DomainUpdates");
}

/* v2_root_history: the domain_height-0 (activation) rows agree on the
 * columns the rule fixes; the later rows exist on G1 only */
static void post_root_history(void) {
    tbl_t a, b, a0, b0;
    if (tbl_load(SA.db, "v2_root_history", &SA.ids, &a) != 0 ||
        tbl_load(SB.db, "v2_root_history", &SB.ids, &b) != 0) {
        CHECK(0, "v2_root_history loads");
        return;
    }
    printf("      v2_root_history rows: G1=%zu B8=%zu\n", a.nr, b.nr);
    CHECK(b.nr == 3, "B8: exactly the three activation rows");
    CHECK(tbl_filter_int(&a, "domain_height", 0, 1, &a0) == 0 &&
          tbl_filter_int(&b, "domain_height", 0, 1, &b0) == 0, "filter");
    int mask[MAXC];
    CHECK(mask_parse(&a, "global_height,state_root,ruleset_version,"
                     "ruleset_hash", mask) == 0, "mask");
    int un = tbl_diff("v2_root_history(activation)", &a0, &b0, mask);
    printf("      activation rows compared on (domain_id, domain_height, "
           "upd_hash); masked: global_height (activation height), "
           "state_root, ruleset_version, ruleset_hash (the ruleset the "
           "domain was ACTIVATED at: G1 generation 1 / 3, B8 generation "
           "8)\n");
    show_masked(&a0, &b0, mask);
    CHECK(un == 0, "an UNLISTED difference in the activation rows");
    CHECK(a0.nr == 3, "G1: three domains activated");
    tbl_free(&a0);
    tbl_free(&b0);
    tbl_free(&a);
    tbl_free(&b);
}

static void post_dist(void) {
    int64_t na = qi(SA.db, "SELECT COUNT(*) FROM v2_dist_state");
    int64_t nb = qi(SB.db, "SELECT COUNT(*) FROM v2_dist_state");
    printf("      v2_dist_state rows: G1=%lld B8=%lld\n", (long long)na,
           (long long)nb);
    CHECK(na == 0, "G1 (FIXTURE): no distribution committed");
    CHECK(nb == 1, "B8: the ceremony's claim distribution");
}

/* v2_storage_assign_state: the generation-6 storage edge's state row.
 * G1: written ONCE by nodus_witness_storage_gen6_transition at the end of
 *     block HA-1 (nodus_witness_v2_storage.c:2443; the row is written by
 *     st_basis_store :2590 with copies = R0 = DNAC_STORAGE_COPIES_DEFAULT,
 *     boundary = H2 = the last boundary below the edge = 0, xfer = 0 when no
 *     frozen set(H2) exists). B8: no edge ever ran, so no row.
 * The reader (st_assign_boundary, nodus_witness_v2_storage.c:2113-2132)
 * accepts "no state" exactly at the FIRST generation-6 freeze - "legitimate
 * only as the very first freeze (no set(B - E) exists)" - and writes the
 * row there with st_basis_store(rewrite = !present) (:2353). The first
 * boundary is B = E: `B > E` is false, so a born chain takes the no-state
 * branch cleanly (pr = 1), with copies_old = R and an empty basis, which is
 * G1's state (copies = R, basis empty: v2_storage_assign_basis EQUAL). The
 * test's last block is below E, so the first freeze has not happened on
 * either chain: the only difference is the not-yet-written row. */
static void post_assign_state(void) {
    int64_t na = qi(SA.db, "SELECT COUNT(*) FROM v2_storage_assign_state");
    int64_t nb = qi(SB.db, "SELECT COUNT(*) FROM v2_storage_assign_state");
    printf("      v2_storage_assign_state rows: G1=%lld B8=%lld (G1: the "
           "generation-6 edge's row; B8: written at its first freeze, "
           "nodus_witness_v2_storage.c:2113-2132 / :2353)\n",
           (long long)na, (long long)nb);
    CHECK((uint64_t)LAST_H < E_LEN,
          "the compare height is below the first epoch boundary: neither "
          "chain has frozen a storage set");
    CHECK(na == 1 && nb == 0,
          "EXPECTED: the storage state row exists on G1 only");
    CHECK(qi(SA.db, "SELECT COUNT(*) FROM v2_storage_assign_state WHERE "
                    "id = 1 AND copies = 4 AND boundary = 0 AND xfer = 0")
          == 1 && DNAC_STORAGE_COPIES_DEFAULT == 4,
          "EXPECTED: G1's row is the edge's (copies = the default 4, "
          "boundary = H2 = 0, xfer = 0: no frozen set(H2) at the edge)");
    CHECK(qi(SA.db, "SELECT COUNT(*) FROM v2_storage_sets") == 0 &&
          qi(SB.db, "SELECT COUNT(*) FROM v2_storage_sets") == 0 &&
          qi(SA.db, "SELECT COUNT(*) FROM v2_storage_assign_basis") == 0 &&
          qi(SB.db, "SELECT COUNT(*) FROM v2_storage_assign_basis") == 0,
          "no frozen set and an empty basis on both chains: the no-state "
          "branch of the first freeze reads exactly what G1's row says");
}

/* ── chain_config_history ────────────────────────────────────────────── */

typedef struct {
    int64_t param, value, eff, commit, nonce, created;
    uint8_t tx[64];
    int     txlen;
} ccrow_t;
#define CC_MAX 64

static int cc_load(sqlite3 *db, ccrow_t *out, size_t *n) {
    sqlite3_stmt *st = NULL;
    *n = 0;
    if (sqlite3_prepare_v2(db, "SELECT param_id, new_value, effective_block, "
                           "commit_block, proposal_nonce, created_at_unix, "
                           "tx_hash FROM chain_config_history ORDER BY "
                           "param_id, effective_block", -1, &st, NULL)
        != SQLITE_OK)
        return -1;
    while (sqlite3_step(st) == SQLITE_ROW && *n < CC_MAX) {
        ccrow_t *r = &out[(*n)++];
        memset(r, 0, sizeof(*r));
        r->param   = sqlite3_column_int64(st, 0);
        r->value   = sqlite3_column_int64(st, 1);
        r->eff     = sqlite3_column_int64(st, 2);
        r->commit  = sqlite3_column_int64(st, 3);
        r->nonce   = sqlite3_column_int64(st, 4);
        r->created = sqlite3_column_int64(st, 5);
        r->txlen   = sqlite3_column_bytes(st, 6);
        if (r->txlen == 64) memcpy(r->tx, sqlite3_column_blob(st, 6), 64);
    }
    sqlite3_finalize(st);
    return 0;
}

static const ccrow_t *cc_find(const ccrow_t *rows, size_t n, int64_t param) {
    const ccrow_t *f = NULL;
    for (size_t i = 0; i < n; i++)
        if (rows[i].param == param) {
            if (f) return NULL;                 /* two rows for one id    */
            f = &rows[i];
        }
    return f;
}

typedef struct { uint8_t id; uint64_t def; } gov_t;
static const gov_t GOVERNED[10] = {
    { DNAC_CFG_TARGET_ACTIVE_COUNT, DNAC_TARGET_ACTIVE_DEFAULT },
    { DNAC_CFG_NAME_PRICE_3P,       DNAC_NAME_PRICE_3P_DEFAULT },
    { DNAC_CFG_NAME_PRICE_4P,       DNAC_NAME_PRICE_4P_DEFAULT },
    { DNAC_CFG_NAME_PRICE_5P,       DNAC_NAME_PRICE_5P_DEFAULT },
    { DNAC_CFG_NAME_PRICE_6P,       DNAC_NAME_PRICE_6P_DEFAULT },
    { DNAC_CFG_EVM_BLOCK_GAS_LIMIT, DNAC_EVM_BLOCK_GAS_LIMIT_DEFAULT },
    { DNAC_CFG_STAKE_MIN,           DNAC_HF6_STAKE_MIN_DEFAULT },
    { DNAC_CFG_POWER_CAP_BPS,       DNAC_HF6_POWER_CAP_BPS_DEFAULT },
    { DNAC_CFG_STORAGE_BOND,        DNAC_HF6_STORAGE_BOND_DEFAULT },
    { DNAC_CFG_STORAGE_COPIES,      DNAC_STORAGE_COPIES_DEFAULT },
};

static void post_cc(void) {
    ccrow_t a[CC_MAX], b[CC_MAX];
    size_t na = 0, nb = 0;
    CHECK(cc_load(SA.db, a, &na) == 0 && cc_load(SB.db, b, &nb) == 0,
          "load chain_config_history");
    printf("      rows: G1=%zu (5 economic + 11 planted switch rows)  B8=%zu "
           "(5 + 11 switch + 10 governed)\n", na, nb);
    CHECK(na == 5 + 11, "G1: five economic rows + eleven switch rows");
    CHECK(nb == 5 + 11 + 10, "B8: five economic + eleven switch + ten "
                             "governed rows");

    /* the source_commit each chain's economic rows bind (tx_hash) */
    uint8_t src_a[64], src_b[64];
    {
        v2x_cfgbox_t box;
        CHECK(v2x_cfg_make(&box, 0) == 0 &&
              nodus_witness_v2_gen_v3_source_commit(box.cfg, src_a) == 0,
              "G1's document source_commit");
        v2x_cfg_free(&box);
        CHECK(nodus_witness_v2_gen_v3_source_commit(g_cfg, src_b) == 0,
              "B8's document source_commit");
    }

    /* (a) the five economic rows: EQUAL except tx_hash (each chain's own
     * document's source_commit — two different documents) */
    static const int64_t ECON[5] = { NODUS_CC_ECON_BLOCKS_PER_YEAR,
        NODUS_CC_ECON_DECIMAL_UNIT, NODUS_CC_ECON_EPOCH_LENGTH,
        DNAC_CFG_GAS_PRICE_RAW_PER_UNIT, DNAC_CFG_TOKEN_CREATE_FEE_RAW };
    for (int i = 0; i < 5; i++) {
        const ccrow_t *ra = cc_find(a, na, ECON[i]);
        const ccrow_t *rb = cc_find(b, nb, ECON[i]);
        CHECK(ra && rb, "an economic row on both chains");
        if (!ra || !rb) continue;
        CHECK(ra->value == rb->value && ra->eff == rb->eff &&
              ra->eff == (int64_t)NODUS_CC_ECON_EFFECTIVE_BLOCK &&
              ra->commit == rb->commit && ra->nonce == rb->nonce &&
              ra->created == rb->created,
              "economic row: value, effective height, commit block, nonce "
              "and created_at are EQUAL");
        CHECK(ra->txlen == 64 && memcmp(ra->tx, src_a, 64) == 0 &&
              rb->txlen == 64 && memcmp(rb->tx, src_b, 64) == 0,
              "EXPECTED: tx_hash = each chain's own document's "
              "source_commit (nodus_witness_v2_gen.c:95, :110)");
    }

    /* (b) the eleven switch rows: the SAME value; the effective height,
     * tx_hash and nonce are history. G1 rows are the fixture's planted
     * stand-ins for the votes (tx_hash zero, nonce the fixture's, commit
     * block 0); B8 rows are the derivation's (D3: effective 0, tx_hash =
     * source_commit, nonce 0). */
    for (size_t i = 0; i < sizeof(LADDER) / sizeof(LADDER[0]); i++) {
        const ccrow_t *ra = cc_find(a, na, LADDER[i].id);
        const ccrow_t *rb = cc_find(b, nb, LADDER[i].id);
        CHECK(ra && rb, "a switch row on both chains");
        if (!ra || !rb) continue;
        CHECK(ra->value == rb->value &&
              (uint64_t)ra->value == LADDER[i].value,
              "switch row: the SAME value on both chains (the compiled "
              "literal)");
        CHECK((uint64_t)ra->eff == LADDER[i].eff &&
              rb->eff == (int64_t)NODUS_CC_ECON_EFFECTIVE_BLOCK,
              "EXPECTED: effective height = the edge's A on G1, 0 on B8 "
              "(D3)");
        CHECK(ra->commit == 0 && rb->commit == 0 && ra->created == 0 &&
              rb->created == 0, "commit_block and created_at both 0");
        CHECK(ra->nonce == (int64_t)LADDER[i].nonce && rb->nonce == 0,
              "EXPECTED: proposal_nonce = the fixture's on G1, 0 on B8");
        CHECK(is_zero(ra->tx, 64) && rb->txlen == 64 &&
              memcmp(rb->tx, src_b, 64) == 0,
              "EXPECTED: tx_hash = zero (planted) on G1, the document's "
              "source_commit on B8");
    }

    /* (c) the ten governed rows: B8 only, effective 0, the compiled default
     * every G1 reader falls back to */
    for (size_t i = 0; i < sizeof(GOVERNED) / sizeof(GOVERNED[0]); i++) {
        const ccrow_t *ra = cc_find(a, na, GOVERNED[i].id);
        const ccrow_t *rb = cc_find(b, nb, GOVERNED[i].id);
        CHECK(!ra, "G1 has no governed row (its readers use the compiled "
                   "default)");
        CHECK(rb && rb->eff == (int64_t)NODUS_CC_ECON_EFFECTIVE_BLOCK &&
              (uint64_t)rb->value == GOVERNED[i].def && rb->commit == 0 &&
              rb->nonce == 0 && rb->txlen == 64 &&
              memcmp(rb->tx, src_b, 64) == 0,
              "EXPECTED: B8's governed row = the compiled default at "
              "effective 0 (D3)");
    }

    /* (d) every row of both chains is one of the three kinds above */
    for (size_t i = 0; i < na; i++) {
        int known = 0;
        for (int e = 0; e < 5; e++) known |= a[i].param == ECON[e];
        for (size_t l = 0; l < 11; l++) known |= a[i].param == LADDER[l].id;
        CHECK(known, "UNLISTED chain_config_history row on G1");
    }
    for (size_t i = 0; i < nb; i++) {
        int known = 0;
        for (int e = 0; e < 5; e++) known |= b[i].param == ECON[e];
        for (size_t l = 0; l < 11; l++) known |= b[i].param == LADDER[l].id;
        for (size_t g = 0; g < 10; g++) known |= b[i].param == GOVERNED[g].id;
        CHECK(known, "UNLISTED chain_config_history row on B8");
    }

    /* (e) the IN-FORCE value of every parameter agrees at the compare
     * height: what the generation-8 readers see */
    /* the economic band 200-202 lies ABOVE the governed-parameter id range:
     * nodus_chain_config_get_u64 refuses it by design
     * (nodus_witness_chain_config.c:134 CC_PARAM_SLOTS, :508 "param_id >=
     * CC_PARAM_SLOTS: a CALLER bug"; nodus_chain_config.h:94 "their own
     * loader"). Its reader is nodus_witness_v2_econ_params_load, which also
     * validates the committed values against this build. */
    {
        nodus_v2_econ_params_t pa, pb;
        CHECK(nodus_witness_v2_econ_params_load(SA.w, &pa) == 0 &&
              nodus_witness_v2_econ_params_load(SB.w, &pb) == 0 &&
              pa.present == 1 && pb.present == 1 &&
              pa.blocks_per_year == pb.blocks_per_year &&
              pa.decimal_unit == pb.decimal_unit &&
              pa.epoch_length == pb.epoch_length &&
              pa.epoch_length == E_LEN,
              "the economic band (200-202) loads, validated, and reads the "
              "same on both chains");
    }
    for (int e = 3; e < 5; e++) {
        uint64_t ga = 0, gb = 0;
        CHECK(nodus_chain_config_get_u64(SA.w, (uint8_t)ECON[e], LAST_H,
                                         ~0ULL, &ga) == 0 &&
              nodus_chain_config_get_u64(SB.w, (uint8_t)ECON[e], LAST_H,
                                         ~0ULL, &gb) == 0 && ga == gb,
              "an economic parameter reads the same on both chains");
    }
    for (size_t l = 0; l < 11; l++) {
        uint64_t ga = 0, gb = 0;
        CHECK(nodus_chain_config_get_u64(SA.w, LADDER[l].id, LAST_H, ~0ULL,
                                         &ga) == 0 &&
              nodus_chain_config_get_u64(SB.w, LADDER[l].id, LAST_H, ~0ULL,
                                         &gb) == 0 &&
              ga == gb && ga == LADDER[l].value,
              "a switch id is in force with the same value on both chains "
              "at the compare height");
    }
    for (size_t g = 0; g < 10; g++) {
        uint64_t ga = 0, gb = 0;
        int ra = nodus_chain_config_get_u64(SA.w, GOVERNED[g].id, LAST_H,
                                            GOVERNED[g].def, &ga);
        int rb = nodus_chain_config_get_u64(SB.w, GOVERNED[g].id, LAST_H,
                                            ~GOVERNED[g].def, &gb);
        CHECK(ra >= 0 && rb == 0 && ga == GOVERNED[g].def &&
              gb == GOVERNED[g].def,
              "a governed id reads the compiled default on both chains "
              "(G1: no row, B8: its row)");
    }
}

/* ── validator_set_snapshots ─────────────────────────────────────────── */

static int vk_of(const side_t *s, const uint8_t *pk) {
    for (int k = 0; k < s->ids.n; k++)
        if (memcmp(g_cfg->validators[k].pubkey, pk, DNAC_PUBKEY_SIZE) == 0)
            return k;
    return -1;
}

static void post_snapshots(void) {
    CHECK(qi(SA.db, "SELECT COUNT(*) FROM validator_set_snapshots") ==
          qi(SB.db, "SELECT COUNT(*) FROM validator_set_snapshots"),
          "the same number of snapshots");
    sqlite3_stmt *st = NULL;
    CHECK(sqlite3_prepare_v2(SB.db, "SELECT epoch_start, active_count, "
          "created_at_height FROM validator_set_snapshots ORDER BY "
          "epoch_start", -1, &st, NULL) == SQLITE_OK, "prepare");
    while (sqlite3_step(st) == SQLITE_ROW) {
        const uint64_t ep = (uint64_t)sqlite3_column_int64(st, 0);
        const int ac = sqlite3_column_int(st, 1);
        const int64_t ch = sqlite3_column_int64(st, 2);
        char sql[160];
        snprintf(sql, sizeof(sql), "SELECT active_count FROM "
                 "validator_set_snapshots WHERE epoch_start = %llu",
                 (unsigned long long)ep);
        CHECK(qi(SA.db, sql) == ac, "G1 holds the same epoch, same member "
                                    "count");
        snprintf(sql, sizeof(sql), "SELECT created_at_height FROM "
                 "validator_set_snapshots WHERE epoch_start = %llu",
                 (unsigned long long)ep);
        CHECK(qi(SA.db, sql) == ch, "created_at_height equal");

        dna_vset_snapshot_t *sa = NULL, *sb = NULL;
        CHECK(nodus_witness_vset_get(SA.w, ep, &sa, NULL) == 0 && sa &&
              nodus_witness_vset_get(SB.w, ep, &sb, NULL) == 0 && sb,
              "both snapshots decode (the hash check included)");
        if (!sa || !sb) { dna_vset_free(&sa); dna_vset_free(&sb); continue; }
        const int genesis_epoch = (ep == 0 || ep == E_LEN);
        printf("      epoch %llu: G1 ruleset %u, B8 ruleset %u\n",
               (unsigned long long)ep, (unsigned)sa->selection_ruleset,
               (unsigned)sb->selection_ruleset);
        CHECK(sa->epoch == sb->epoch && sa->active_count == sb->active_count,
              "epoch and member count equal");
        if (genesis_epoch) {
            CHECK(sa->selection_ruleset == DNA_VSET_RULESET_TOPN_V1 &&
                  sb->selection_ruleset == DNA_VSET_RULESET_TOPN_V2,
                  "EXPECTED: the genesis snapshots are ruleset 1 on G1 "
                  "(generation-1 genesis, vset.c commit_genesis_at) and "
                  "ruleset 2 on B8 (D5)");
            CHECK(memcmp(sa->sortition_seed, sb->sortition_seed,
                         DNA_VSET_SEED_LEN) == 0,
                  "the bootstrap path's all-zero seed on both (vset.c "
                  "commit_genesis_at)");
        } else {
            CHECK(sa->selection_ruleset == sb->selection_ruleset,
                  "a boundary-built snapshot has the same ruleset on both");
        }
        for (uint16_t i = 0; i < sb->active_count && i < sa->active_count;
             i++) {
            const dna_vset_entry_t *eb = &sb->entries[i];
            int k = vk_of(&SB, eb->pubkey);
            CHECK(k >= 0, "B8 entry names a document validator");
            if (k < 0) continue;
            const dna_vset_entry_t *ea = NULL;
            for (uint16_t j = 0; j < sa->active_count; j++)
                if (memcmp(sa->entries[j].pubkey, eb->pubkey,
                           sizeof(eb->pubkey)) == 0)
                    ea = &sa->entries[j];
            CHECK(ea != NULL, "G1 holds the same member (by pubkey)");
            if (!ea) continue;
            CHECK(memcmp(ea->voter_id, eb->voter_id, sizeof(eb->voter_id))
                  == 0 && ea->total_stake == eb->total_stake &&
                  ea->commission_bps == eb->commission_bps,
                  "member: voter id, total stake and commission equal");
            if (genesis_epoch) {
                CHECK(ea->self_bond == DNAC_SELF_STAKE_AMOUNT &&
                      eb->self_bond == BOND_RAW &&
                      is_zero(ea->validator_id, 64) &&
                      is_zero(ea->owner_fp, 64) &&
                      memcmp(eb->validator_id, SB.ids.id[k], 64) == 0 &&
                      memcmp(eb->owner_fp, FOUNDATION, 64) == 0,
                      "EXPECTED: ruleset 1 carries the whole 10M as "
                      "self_bond and no id / owner; ruleset 2 the bond, "
                      "the id and the owner");
            } else {
                CHECK(ea->self_bond == eb->self_bond &&
                      memcmp(ea->validator_id, SA.ids.id[k], 64) == 0 &&
                      memcmp(eb->validator_id, SB.ids.id[k], 64) == 0 &&
                      memcmp(ea->owner_fp, eb->owner_fp, 64) == 0,
                      "ruleset-2 member: bond and owner equal; each id is "
                      "its chain's");
            }
        }
        dna_vset_free(&sa);
        dna_vset_free(&sb);
    }
    sqlite3_finalize(st);
}

/* ── domain_registry ─────────────────────────────────────────────────── */

static int manifest_same_but_roots(const dna_domain_manifest_t *a,
                                   const dna_domain_manifest_t *b) {
    return a->manifest_version == b->manifest_version &&
           a->domain_id == b->domain_id &&
           memcmp(a->name, b->name, sizeof(a->name)) == 0 &&
           a->runtime_kind == b->runtime_kind &&
           a->runtime_abi == b->runtime_abi &&
           a->ruleset_version == b->ruleset_version &&
           memcmp(a->ruleset_hash, b->ruleset_hash, DNA_DOM_HASH_LEN) == 0 &&
           a->tx_type_count == b->tx_type_count &&
           memcmp(a->tx_types, b->tx_types, a->tx_type_count) == 0 &&
           a->fee_policy == b->fee_policy &&
           a->quota_tx_per_block == b->quota_tx_per_block &&
           a->quota_verify_cost == b->quota_verify_cost &&
           a->upgrade_authority == b->upgrade_authority &&
           a->readiness_policy == b->readiness_policy;
}

static void hex8(const uint8_t *p, char out[17]) {
    for (int i = 0; i < 8; i++) snprintf(out + 2 * i, 3, "%02x", p[i]);
}

static void post_registry(void) {
    CHECK(qi(SA.db, "SELECT COUNT(*) FROM domain_registry") == 3 &&
          qi(SB.db, "SELECT COUNT(*) FROM domain_registry") == 3,
          "three registered domains on both chains");
    uint8_t evm_empty[64];
    CHECK(nodus_rt_evm_empty_state_root(evm_empty) == 0, "empty EVM root");
    for (uint32_t d = 0; d < 3; d++) {
        dna_domreg_record_t ra, rb;
        dna_domain_manifest_t ma, mb;
        CHECK(nodus_witness_domreg_get(SA.w, d, &ra, &ma, NULL) == 0 &&
              nodus_witness_domreg_get(SB.w, d, &rb, &mb, NULL) == 0,
              "both registry records load (validated)");
        CHECK(ra.status == DNA_DOMST_ACTIVE && rb.status == DNA_DOMST_ACTIVE,
              "ACTIVE on both");
        CHECK(ra.pending_present == rb.pending_present &&
              ra.proposal_present == rb.proposal_present &&
              ra.scheduled_activation_epoch == rb.scheduled_activation_epoch &&
              ra.readiness_deadline_epoch == rb.readiness_deadline_epoch &&
              ra.postpone_count == rb.postpone_count,
              "the registry record's lifecycle fields are EQUAL (no "
              "pending, proposal, schedule or postponement)");
        CHECK(manifest_same_but_roots(&ma, &mb),
              "the current manifest is EQUAL except genesis_state_root and "
              "activation_epoch (identity, ruleset tuple, tx types, fee "
              "policy, quotas, authority, readiness)");
        const nodus_v2_gen_pin_t *p = &g_cfg->pins[d];
        CHECK(mb.domain_id == p->domain_id &&
              mb.runtime_kind == p->runtime_kind &&
              mb.runtime_abi == p->runtime_abi &&
              mb.ruleset_version == p->ruleset_version &&
              memcmp(mb.ruleset_hash, p->ruleset_hash, 64) == 0,
              "B8's registry tuple is the document's pin (and so G1's)");
        char x[17], y[17];
        hex8(ma.genesis_state_root, x);
        hex8(mb.genesis_state_root, y);
        printf("      domain %u: activation_epoch G1=%llu B8=%llu "
               "(masked); genesis_state_root G1=%s.. B8=%s..\n", d,
               (unsigned long long)ma.activation_epoch,
               (unsigned long long)mb.activation_epoch, x, y);
        if (d == DNA_DOMAIN_EVM) {
            CHECK(memcmp(ma.genesis_state_root, evm_empty, 64) == 0 &&
                  memcmp(mb.genesis_state_root, evm_empty, 64) == 0,
                  "the EVM manifest commits the empty EVM root on both "
                  "(HF-5 edge manifest, plan D4)");
        } else if (d == DNA_DOMAIN_SYSTEM) {
            uint8_t sys[64];
            CHECK(nodus_witness_system_payload_root_v2(SB.w, sys) == 0 &&
                  memcmp(sys, mb.genesis_state_root, 64) == 0,
                  "B8: SYSTEM genesis root = NDS.SYSPAYL.v3 over the "
                  "late-born rows (plan Q-4)");
            CHECK(memcmp(ma.genesis_state_root, mb.genesis_state_root, 64)
                  != 0,
                  "EXPECTED: SYSTEM payload roots differ (G1's is the "
                  "generation-1 genesis commitment over different rows)");
        } else {
            uint8_t core[64];
            CHECK(nodus_witness_core_root_v4(SB.w, core) == 0 &&
                  memcmp(core, mb.genesis_state_root, 64) == 0,
                  "B8: CORE genesis root = NDS.CORE.v4 (plan Q-4)");
        }
    }
}

/* ── v2_manifests (the global manifests) ─────────────────────────────── */

static int latest_gman(const side_t *s, dna_gman_t *out, int64_t *height) {
    sqlite3_stmt *st = NULL;
    int ok = -1;
    if (sqlite3_prepare_v2(s->db, "SELECT manifest, committed_height FROM "
                           "v2_manifests ORDER BY committed_height DESC, "
                           "manifest_seq DESC LIMIT 1", -1, &st, NULL)
        != SQLITE_OK)
        return -1;
    if (sqlite3_step(st) == SQLITE_ROW &&
        dna_gman_decode(sqlite3_column_blob(st, 0),
                        (size_t)sqlite3_column_bytes(st, 0), out) == 0) {
        *height = sqlite3_column_int64(st, 1);
        ok = 0;
    }
    sqlite3_finalize(st);
    return ok;
}

static void post_manifests(void) {
    dna_gman_t ga, gb;
    int64_t ha = -1, hb = -1;
    memset(&ga, 0, sizeof(ga));
    memset(&gb, 0, sizeof(gb));
    CHECK(latest_gman(&SA, &ga, &ha) == 0 && latest_gman(&SB, &gb, &hb) == 0,
          "the latest global manifest decodes on both chains");
    printf("      global manifests: G1=%lld rows (latest committed at %lld), "
           "B8=%lld rows (latest committed at %lld)\n",
           (long long)qi(SA.db, "SELECT COUNT(*) FROM v2_manifests"),
           (long long)ha,
           (long long)qi(SB.db, "SELECT COUNT(*) FROM v2_manifests"),
           (long long)hb);
    CHECK(qi(SB.db, "SELECT COUNT(*) FROM v2_manifests") == 1 && hb == 0,
          "B8: the one genesis manifest");
    /* The global manifest is a GENESIS document: only the genesis block
     * writes a v2_manifests row (nodus_witness_v2_apply.c:9571
     * nodus_witness_v2_manifest_commit(..., 0, 0), the sole caller outside
     * the claims module); none of the seven edges does. G1's therefore
     * stays the generation-1 genesis manifest (FIXTURE: the two domains
     * TIER B seeds, v2_genesis_fixture.h v2x_seed_manifest) while the edges
     * rewrite the REGISTRY rows (domain_registry) through
     * nodus_witness_domreg_generation_switch / register_active
     * (nodus_witness_domreg.c:566, nodus_witness_v2_apply.c:5526). A live
     * generation-1 chain derived by the ceremony has the same shape: one
     * genesis manifest naming the genesis-time domain manifests. */
    CHECK(qi(SA.db, "SELECT COUNT(*) FROM v2_manifests") == 1 && ha == 0,
          "G1: the one genesis manifest (no edge writes a global manifest)");
    CHECK(ga.domain_count == 2 && gb.domain_count == 3,
          "EXPECTED (FIXTURE / birth): G1's genesis manifest names SYSTEM "
          "and CORE (the EVM domain is registered by the edge), B8's names "
          "all three");
    for (uint16_t i = 0; i < 2 && i < ga.domain_count && i < gb.domain_count;
         i++) {
        CHECK(ga.domains[i].domain_id == gb.domains[i].domain_id,
              "the same domains in the same order");
    }
    for (uint16_t i = 0; i < gb.domain_count; i++) {
        dna_domain_manifest_t dm;
        uint8_t h[64];
        CHECK(nodus_witness_domreg_get(SB.w, gb.domains[i].domain_id, NULL,
                                       &dm, NULL) == 0 &&
              dna_domman_hash(&dm, h) == 0 &&
              memcmp(h, gb.domains[i].manifest_hash, 64) == 0,
              "B8: the genesis manifest names the registry's current domain "
              "manifests (born at generation 8)");
    }
    for (uint16_t i = 0; i < ga.domain_count; i++) {
        dna_domain_manifest_t dm;
        uint8_t h[64];
        CHECK(nodus_witness_domreg_get(SA.w, ga.domains[i].domain_id, NULL,
                                       &dm, NULL) == 0 &&
              dna_domman_hash(&dm, h) == 0 &&
              memcmp(h, ga.domains[i].manifest_hash, 64) != 0,
              "EXPECTED: G1's genesis manifest names the generation-1 "
              "domain manifests, which the generation switches have since "
              "replaced in the registry");
    }
    CHECK(ga.dist_present == 0 && gb.dist_present == 1,
          "EXPECTED (FIXTURE): G1's manifest has no claim distribution, "
          "B8's (the ceremony's) has");
    CHECK(ga.genesis_supply_raw == (uint64_t)SA.ids.n * DNAC_SELF_STAKE_AMOUNT
          && gb.genesis_supply_raw == g_cfg->total_supply_raw,
          "EXPECTED (FIXTURE): the manifests' genesis supply is each "
          "chain's supply row");
}

/* ── v2_balance_copy ─────────────────────────────────────────────────── */

static void post_balance_copy(void) {
    tbl_t a, b, a1, b1;
    if (tbl_load(SA.db, "v2_balance_copy", &SA.ids, &a) != 0 ||
        tbl_load(SB.db, "v2_balance_copy", &SB.ids, &b) != 0) {
        CHECK(0, "v2_balance_copy loads");
        return;
    }
    CHECK(qi(SA.db, "SELECT COUNT(DISTINCT epoch_start) FROM v2_balance_copy")
          == qi(SB.db, "SELECT COUNT(DISTINCT epoch_start) FROM "
                       "v2_balance_copy"),
          "the same epochs hold a copy on both chains");
    /* every copy above epoch 0 is written by the generation-8 writer from
     * rows that compare equal: EQUAL */
    CHECK(tbl_filter_int(&a, "epoch_start", 0, 0, &a1) == 0 &&
          tbl_filter_int(&b, "epoch_start", 0, 0, &b1) == 0, "filter");
    int mask[MAXC];
    memset(mask, 0, sizeof(mask));
    int un = tbl_diff("v2_balance_copy(epoch > 0)", &a1, &b1, mask);
    printf("      copies above epoch 0: G1=%zu rows B8=%zu rows (E = %llu; "
           "none are written before the first boundary at the production "
           "epoch length)\n", a1.nr, b1.nr, (unsigned long long)E_LEN);
    CHECK(un == 0, "an UNLISTED difference in a copy above epoch 0");
    tbl_free(&a1);
    tbl_free(&b1);
    tbl_free(&a);
    tbl_free(&b);

    /* copy(0): the per-validator weight is the same 10M; the SHAPE differs.
     * G1: one kind-0 row of the whole self_stake, untouched by the
     * migration (nodus_witness_v2_migrate.h "v2_balance_copy (every epoch)
     * ... amounts untouched"). B8: nodus_witness_v2_balance_copy_write_gen
     * at generation 8 (econ.c: bond kind 0, delegation kind 1). The
     * distribution at the second boundary reads copy(0) (econ.c
     * "copy(B - 2E) the SOURCE copy of the distribution at B + E"): a
     * FINDING for the orchestrator, not asserted away - see the report. */
    for (int k = 0; k < SA.ids.n; k++) {
        CHECK(qi_blob(SA.db, "SELECT COALESCE(SUM(amount), 0) FROM "
                      "v2_balance_copy WHERE epoch_start = 0 AND "
                      "validator_fp = ?1 AND kind = 0", SA.ids.id[k])
              == (int64_t)DNAC_SELF_STAKE_AMOUNT &&
              qi_blob(SA.db, "SELECT COUNT(*) FROM v2_balance_copy WHERE "
                      "epoch_start = 0 AND validator_fp = ?1 AND kind != 0",
                      SA.ids.id[k]) == 0,
              "EXPECTED: G1 copy(0): the whole 10M as one kind-0 row");
        CHECK(qi_blob(SB.db, "SELECT COALESCE(SUM(amount), 0) FROM "
                      "v2_balance_copy WHERE epoch_start = 0 AND "
                      "validator_fp = ?1 AND kind = 0", SB.ids.id[k])
              == (int64_t)BOND_RAW &&
              qi_blob(SB.db, "SELECT COALESCE(SUM(amount), 0) FROM "
                      "v2_balance_copy WHERE epoch_start = 0 AND "
                      "validator_fp = ?1 AND kind = 1", SB.ids.id[k])
              == (int64_t)DELEG_RAW,
              "EXPECTED: B8 copy(0): the bond as kind 0, the "
              "self-delegation as kind 1");
        CHECK(qi_blob(SA.db, "SELECT COALESCE(SUM(amount), 0) FROM "
                      "v2_balance_copy WHERE epoch_start = 0 AND "
                      "validator_fp = ?1", SA.ids.id[k])
              == qi_blob(SB.db, "SELECT COALESCE(SUM(amount), 0) FROM "
                         "v2_balance_copy WHERE epoch_start = 0 AND "
                         "validator_fp = ?1", SB.ids.id[k]),
              "copy(0): the per-validator TOTAL weight is equal");
    }
}

/* ── v2_trie_roots and the per-chain invariants ──────────────────────── */

/* the legs whose rows differ between the chains, each with its listed cause:
 *  7  validator_set_snapshots (nodus_witness_v2_trie.c:228
 *     "SELECT epoch_start, snapshot_hash"): G1's epoch-0 / epoch-E genesis
 *     snapshots are ruleset 1, B8's ruleset 2 (post_snapshots), and the
 *     snapshot entries carry the chain-bound validator ids;
 *  9  validators + v2_validator_roles: the key AND the leaf body begin with
 *     validator_id (nodus_witness_validator.h leaf layout, offset 0), and
 *     validator_id = dna_validator_id_migrated(chain_id, pk): the two chains
 *     have different chain ids, so every id differs while every other
 *     column compares EQUAL (the tables, through the id map);
 *  10 delegations: keyed by delegator_hash || validator_hash (both ids,
 *     nodus_witness_v2_trie.h leg 10) and delegated_at_block (8 vs 1);
 *  13 chain_config_history: effective heights, tx_hash, nonce and the ten
 *     governed rows (post_cc). Every other leg's rows
 * are byte-equal on both chains (their tables compare EQUAL without any id
 * rewriting) and their stored roots must be too. */
static int leg_expected_to_differ(int leg) {
    return leg == 7 || leg == 9 || leg == 10 || leg == 13;
}

static void post_trie_roots(void) {
    /* the cause of legs 9 and 10: the two chains' ids differ, validator by
     * validator, because their chain ids do */
    CHECK(memcmp(SA.chain32, SB.chain32, 32) != 0,
          "the two chains have different chain ids");
    for (int k = 0; k < SA.ids.n; k++)
        CHECK(memcmp(SA.ids.id[k], SB.ids.id[k], 64) != 0,
              "EXPECTED: a validator's id is chain-bound, so it differs "
              "between the chains (legs 9 and 10 are keyed by it)");
    for (int leg = 1; leg <= NODUS_V2_TRIE_LEGS_G8; leg++) {
        uint8_t ra[64], rb[64];
        CHECK(nodus_witness_v2_trie_leg_root(SA.w, leg, ra) == 0 &&
              nodus_witness_v2_trie_leg_root(SB.w, leg, rb) == 0,
              "a stored root for every leg on both chains");
        const int differ = memcmp(ra, rb, 64) != 0;
        char x[17], y[17];
        hex8(ra, x);
        hex8(rb, y);
        printf("      leg %2d: G1=%s.. B8=%s.. %s\n", leg, x, y,
               differ ? "DIFFERS" : "equal");
        if (leg_expected_to_differ(leg))
            CHECK(differ, "EXPECTED: this leg's rows differ, so its root "
                          "differs (id-keyed or chain-config rows)");
        else
            CHECK(!differ, "an UNLISTED leg-root difference: the rows of "
                           "this leg compare equal");
    }
}

static void chain_invariants(const side_t *s) {
    printf("  invariants of %s\n", s->tag);
    CHECK(gen_of(s->w) == (int)BORN, "the key generation is 8");
    int g6 = -1, g7 = -1, g8 = -1;
    CHECK(nodus_witness_db_s20_trie_capture(s->w, &g6) == 0 && g6 == 1 &&
          nodus_witness_db_s21_trie_capture(s->w, &g7) == 0 && g7 == 1 &&
          nodus_witness_db_s22_trie_capture(s->w, &g8) == 0 && g8 == 1,
          "all three capture gates read 1");
    CHECK(qi(s->db, "SELECT COUNT(*) FROM v2_trie_dirty") == 0 &&
          qi(s->db, "SELECT COUNT(*) FROM v2_trie_dirty2") == 0,
          "no dirty trie key");
    for (int leg = 1; leg <= NODUS_V2_TRIE_LEGS_G8; leg++) {
        uint8_t stored[64], inc[64], full[64];
        CHECK(nodus_witness_v2_trie_leg_root(s->w, leg, stored) == 0 &&
              nodus_witness_v2_trie_build_leg(s->w, leg, inc, full) == 0 &&
              memcmp(inc, full, 64) == 0 && memcmp(stored, full, 64) == 0,
              "every leg root equals a full rebuild from its rows");
    }
    CHECK(nodus_witness_v2_supply_check(s->w) == 0, "the supply equation");
    for (uint32_t d = 0; d < 3; d++) {
        dna_domain_manifest_t m;
        const nodus_v2_gen_pin_t *p = &g_cfg->pins[d];
        CHECK(nodus_witness_domreg_get(s->w, d, NULL, &m, NULL) == 0 &&
              m.domain_id == p->domain_id &&
              m.runtime_kind == p->runtime_kind &&
              m.runtime_abi == p->runtime_abi &&
              m.ruleset_version == p->ruleset_version &&
              memcmp(m.ruleset_hash, p->ruleset_hash, 64) == 0,
              "the registry tuple is generation 8's (the document's pin)");
    }
}

/* ── the run ─────────────────────────────────────────────────────────── */

/* the registry generation G1 must hold after block `h`: the seven edges at
 * the ends of blocks H9-1, HE-1, HS-1, H5-1, HA-1, A7-1, A8-1 */
static int g1_generation_after(uint64_t h) {
    static const uint64_t EDGE_BLOCK[7] = { H9 - 1, HE - 1, HS - 1, H5 - 1,
                                            HA - 1, A7 - 1, A8 - 1 };
    int g = 1;
    for (int i = 0; i < 7; i++)
        if (h >= EDGE_BLOCK[i]) g++;
    return g;
}

#define MAX_TABLES 160
static int collect_tables(char names[MAX_TABLES][64]) {
    int n = 0;
    sqlite3 *dbs[2] = { SA.db, SB.db };
    for (int d = 0; d < 2; d++) {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(dbs[d], "SELECT name FROM sqlite_master "
                               "WHERE type='table' AND name NOT LIKE "
                               "'sqlite_%' ORDER BY name", -1, &st, NULL)
            != SQLITE_OK)
            return -1;
        while (sqlite3_step(st) == SQLITE_ROW && n < MAX_TABLES) {
            const char *nm = (const char *)sqlite3_column_text(st, 0);
            int dup = 0;
            for (int i = 0; i < n; i++)
                if (strcmp(names[i], nm) == 0) dup = 1;
            if (!dup) snprintf(names[n++], 64, "%s", nm);
        }
        sqlite3_finalize(st);
    }
    return n;
}

int main(void) {
    say("=== mainnet genesis T-5b: a generation-1 genesis + every edge vs a "
        "chain born at generation %u (compared at block %u, E = %llu) ===\n\n",
        (unsigned)BORN, (unsigned)LAST_H, (unsigned long long)E_LEN);
    {
        v2x_cfgbox_t probe;
        if (t5b_born_box(&probe, 0x00) != 0) {
            fprintf(stderr, "SKIPPED: this build cannot build a version-7 "
                    "document (D7 / D8 literals exist only for "
                    "DNAC_EPOCH_LENGTH 720 / 15 / 30 and "
                    "DNAC_GOV_WINDOW_BLOCKS 17280 / 45) - NO COVERAGE\n");
            return 77;
        }
        v2x_cfg_free(&probe);
    }
    if (b8_open() != 0 || g1_open() != 0) {
        fprintf(stderr, "cannot open the two chains\n");
        return 1;
    }
    CHECK(idmap_build(&SA) == 0 && idmap_build(&SB) == 0, "id maps");
    CHECK(gen_of(SA.w) == 1 && gen_of(SB.w) == (int)BORN,
          "G1 starts at generation 1, B8 at generation 8");
    CHECK(memcmp(SA.chain32, SB.chain32, 32) != 0,
          "two different documents, two chain ids");
    /* B8's rows are keyed by the id from the start; G1's rows are re-keyed
     * by the generation-4 edge, so G1 is checked after the climb */
    check_idmap(&SB);
    for (int k = 0; k < SA.ids.n; k++)
        CHECK(memcmp(SA.ids.id[k], SB.ids.id[k], 64) != 0,
              "the same key has a different id on the two chains");
    if (g_fail) return 1;

    /* the same blocks on both chains; G1 crosses its seven edges */
    for (uint64_t h = 1; h <= LAST_H; h++) {
        if (apply_voted(SA.w, h) != 0 || apply_voted(SB.w, h) != 0) {
            CHECK(0, "a voted empty block applied on both chains");
            break;
        }
        CHECK(gen_of(SA.w) == g1_generation_after(h),
              "G1's registry generation follows the seven edges");
        CHECK(gen_of(SB.w) == (int)BORN, "B8 never leaves generation 8");
    }
    if (g_fail) return 1;

    check_idmap(&SA);
    chain_invariants(&SA);
    chain_invariants(&SB);

    static char names[MAX_TABLES][64];
    int n = collect_tables(names);
    CHECK(n > 0, "tables enumerated");
    say("\n--- table by table (G1 = generation 1 + edges, B8 = born at 8) "
        "---\n");
    for (int i = 0; i < n; i++) compare_table(names[i]);

    v2x_chain_close(&g_b8);
    g1_close();
    if (g_fail) {
        fprintf(stderr, "\nT-5b FAILED (%d checks): every UNLISTED line "
                "above is a finding, never to be added to the list "
                "unexplained\n", g_checks);
        return 1;
    }
    say("\nALL T-5b CHECKS PASSED (%d checks)\n", g_checks);
    return 0;
}
