/**
 * @file nodus/tests/test_genesis_born.c
 * @brief Mainnet genesis (plan docs/plans/approved/2026-12-11-mainnet-
 *        genesis.md, WP-2 / WP-4): a chain BORN at generation 8 from a
 *        version-7 document — every hard fork active at its first block.
 *
 * It drives the REAL production paths: nodus_witness_v2_gen_derive_v3 (the
 * producer), nodus_witness_v2_bundle_get / _apply (the joiner),
 * nodus_witness_v2_gen_seed_from_doc + nodus_witness_v2_genesis_cmt_gen
 * (the two halves of both), the engine's block apply (v2x_cmt_apply, the
 * test as the host — v2_genesis_fixture.h) and the production readers.
 *
 * Sections (plan §7 test ids):
 *   §1  T-3   determinism: two derivations, producer + joiner — one chain
 *             id, one app_hash, every table byte-equal; every genesis
 *             validator id == dna_validator_id_migrated(chain id, pubkey);
 *             ZERO nodus_witness_v2_chain_id calls inside seed_from_doc
 *             and inside genesis_cmt_gen (C-9, a linker wrap — see the
 *             false-pass note).
 *   §2  state the derivation committed: the generation-4 row shape, the
 *             document's parameter rows, the ruleset-2 snapshots, the
 *             registry of generation 8 with its three commitments, the
 *             U-3 assertion (the SYSTEM payload root computes on the
 *             derived rows and equals the registry's genesis_state_root),
 *             the keyed tries (T-5a: every leg root == a full rebuild from
 *             its rows), the three capture gates, no dirty key.
 *   §3  T-4 / T-6  the engine on the late-born chain: empty blocks across
 *             three epoch boundaries, the registry never leaves
 *             generation 8, every switch reader answers "in force" at the
 *             heights around the first boundary, every stored snapshot is
 *             ruleset 2.
 *   §4  T-7 (b)  the version-7 row-power function against
 *             nodus_witness_vset_powers on UNEQUAL totals and ratios
 *             500 / 3000 (Rule P.1 cannot show the difference).
 *   §4b T-7 (a)  InitChain (nodus_cmt_app_init_chain) accepts the stored
 *             document of a derived version-7 chain — the document's Comet
 *             rows against nodus_witness_vset_powers(snapshot 0), a
 *             ruleset-2 snapshot — and refuses a power off by one.
 *   §5  T-8  the WP-2 refusals at DERIVE (and a clean directory), and the
 *             joiner: a bundle whose document has an honest body and a
 *             wrong app_hash is refused AFTER a derivation and a clean
 *             retry succeeds.
 *   §5b T-8  app_hash under option A, on a STORED version-7 document of a
 *             fresh chain (zero blocks): (a) with one app_hash byte altered
 *             and written back through nodus_cmt_store_set, the stored-
 *             document reader still passes (it does not re-derive the
 *             app_hash) and the chain id is unchanged; (b)
 *             nodus_witness_v2_preflight raises
 *             NODUS_V2_PF_GENESIS_APP_HASH_MISMATCH (nodus_witness_v2_
 *             preflight.c:355-356, the n_blocks == 0 branch) and neither
 *             GENESIS_MALFORMED nor CHAIN_ID_DISAGREEMENT, and writes
 *             nothing; (c) InitChain at height 0 refuses that document at
 *             nodus_witness_cmt_app.c:1657-1664 (the app_hash comparison,
 *             NOT the chain-id comparison at :1630-1637 or the validator
 *             comparison) — and the same request with the honest document
 *             restored is accepted, so the refusal is the app_hash alone.
 *   §6  T-4 (single use)  on the late-born chain every switch id of the
 *             generation-8 registry — {7, 8, 9, 14, 17, 18, 22, 23, 24, 26,
 *             27} — has exactly one committed row (effective 0). A vote for
 *             each id is judged on the two admission paths a generation-8
 *             chain has, at RULE level (see HOW IT CAN LIE):
 *             stake governance (nodus_gov_propose_rules, the function the
 *             GOV_PROPOSE exec calls, nodus_witness_rt_native.c:7391) and
 *             the committee CHAIN_CONFIG path (the transition gate,
 *             nodus_cc_transition_rules, nodus_witness_chain_config.c:
 *             1768 — the first refusal of the exec, rt_native.c:8703, and
 *             of the 0x71 approval answer, chain_config.c:2121 — then the
 *             stateful rules). Rule (a) "any committed row of this id" is
 *             isolated per id with a labelled control: the same facts with
 *             the fact cleared are admitted.
 *
 * NOT here (stated, not hidden):
 *   - T-5b (late-born vs generation-1 + the edges, unit level): needs a
 *     chain REACHED by the seven edges; the edge fixtures live in the
 *     harness scenarios (test_cmt_hf9/10/11.sh, WP-5 / T-9).
 *   - T-5c (the trie helper vs the state-sync restore sequence): the
 *     restore code is on another branch. nodus_witness_v2_trie_build_for_
 *     generation is written to be compared with it
 *     (nodus_witness_ss_restore.c:603-606).
 *   - A REALLY signed GOV_PROPOSE / CHAIN_CONFIG envelope through the
 *     engine: the fixture's committee keys are synthetic byte patterns
 *     (v2_genesis_fixture.h v2x_cfg_make), nobody holds their secret keys,
 *     so §6 judges the RULES, not an admission. The CheckTx / exec seat
 *     checks, signatures and the "H must be above the first epoch
 *     boundary" shape rule (rtn_gov_shape) are not exercised.
 *
 * HOW IT CAN LIE
 *   - §6 reads the single-use facts with the 0x71 approval answer's own
 *     reads (nodus_witness_chain_config.c:2204-2264, transcribed in
 *     derive_facts); the engine reads the same rows through
 *     nodus_witness_v2_apply.c env_* (:1333-1375). A divergence between
 *     those two derivations would not show here. A refusal is only
 *     evidence of rule (a) where the matching cleared-fact control is
 *     admitted; for the ids the generation's rule also refuses by another
 *     branch (14, 18, 22, 24, 26, 27 need the judging generation to be the
 *     id's BASE generation, a generation-8 chain is not) the isolation is
 *     the pure stateful_rules_ex call at the base generation, and the
 *     GOV_PROPOSE / committee calls at generation 8 are refused for that
 *     reason too — their verdict is asserted, the branch is pinned by the
 *     isolated call.
 *   - §6 applies no block: the rules are pure over the facts and the
 *     height is a parameter (h = 40 E + 5). A rule that read the block
 *     store would not be seen.
 *   - §5b writes the altered document with nodus_cmt_store_set, the
 *     production writer, but at a height where no block exists; the
 *     tip >= 1 branch of the preflight (block 1's header) is another
 *     test's (test_v2_preflight.c:830-860).
 *   - The linker wrap of nodus_witness_v2_chain_id (CMake: -Wl,--wrap) sees
 *     only calls from OTHER translation units. A call from inside
 *     nodus_witness_v2_claims.c itself (nodus_witness_v2_claim_admit) is
 *     not counted; that function is a transaction-admission path and is
 *     not on the derivation's call graph (grep). The handle's cache flag
 *     is false on every scratch handle, so a reader that DID ask would
 *     read a not-yet-stored document and fail — the derivation succeeding
 *     is the second witness.
 *   - The fixture chain is the derivation's own, reopened through the
 *     production open path; its blocks are empty and carry the host's
 *     block-store record (v2_genesis_fixture.h, HOW IT CAN LIE). One empty
 *     block per height does not exercise value movement; T-9 does.
 *   - Section 3 runs at the compiled epoch length: with the production
 *     720 it applies about 2 200 blocks, with -DDNAC_EPOCH_LENGTH=15 about
 *     50. A short-epoch pass proves the logic, not production magnitudes.
 *   - The producer / joiner comparison lists the differing tables by name;
 *     a table that legitimately differs (a node-local column) would show
 *     up there and need an exemption — none is assumed.
 *
 * COMPILE FLAGS: none beyond the target's (NODUS_EVM_ENABLED is required:
 * the target is not registered without it). ENVIRONMENT: none. LEAVES
 * BEHIND: directories under /tmp, removed. EXIT 77 (SKIP) when this
 * build's economic constants have no D7 / D8 literal (dnac.h): a skip is
 * missing coverage, never a pass.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#define _DEFAULT_SOURCE   /* mkdtemp */

#include <dirent.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sqlite3.h>

#include "v2_genesis_fixture.h"

#include "witness/nodus_witness_cmt_app.h"
#include "witness/nodus_witness_cmt_store.h"
#include "witness/nodus_witness_domreg.h"
#include "witness/nodus_witness_v2_preflight.h"
#include "witness/nodus_witness_roots_v2.h"
#include "witness/nodus_witness_rt_evm.h"
#include "witness/nodus_witness_runtime.h"
#include "witness/nodus_witness_v2_bundle.h"
#include "witness/nodus_witness_v2_claims.h"
#include "witness/nodus_witness_v2_trie.h"
#include "witness/nodus_witness_validator.h"
#include "witness/nodus_witness_vset.h"
#include "nodus/nodus_chain_config.h"

#include "dnac/cmt_genesis.h"
#include "dnac/cmt_pb.h"
#include "dnac/dnac.h"
#include "dnac/valbind_wire.h"
#include "dnac/vset_wire.h"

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

#define BORN NODUS_RT_GEN_GOV                   /* birth generation 8     */
#define E_LEN ((uint64_t)DNAC_EPOCH_LENGTH)

/* ── the chain-id call counter (C-9) ─────────────────────────────────── */

int __real_nodus_witness_v2_chain_id(nodus_witness_t *w,
                                     uint8_t out[DNA_CHAIN_ID_LEN]);
int __wrap_nodus_witness_v2_chain_id(nodus_witness_t *w,
                                     uint8_t out[DNA_CHAIN_ID_LEN]);
static unsigned g_chain_id_calls;

int __wrap_nodus_witness_v2_chain_id(nodus_witness_t *w,
                                     uint8_t out[DNA_CHAIN_ID_LEN]) {
    g_chain_id_calls++;
    return __real_nodus_witness_v2_chain_id(w, out);
}

/* ── small helpers ───────────────────────────────────────────────────── */

static void rm_rf(const char *dir) {
    char cmd[300];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", dir);
    if (system(cmd) != 0) { /* best effort */ }
}

static int tmpdir(char dir[128], const char *tag) {
    snprintf(dir, 128, "/tmp/test_genesis_born_%s_XXXXXX", tag);
    return mkdtemp(dir) ? 0 : -1;
}

/* 1 when `dir` holds nothing at all */
static int dir_empty(const char *dir) {
    DIR *d = opendir(dir);
    if (!d) return -1;
    int empty = 1;
    struct dirent *e;
    while ((e = readdir(d)) != NULL)
        if (strcmp(e->d_name, ".") != 0 && strcmp(e->d_name, "..") != 0)
            empty = 0;
    closedir(d);
    return empty;
}

static int64_t q1(sqlite3 *db, const char *sql) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return -999;
    int64_t v = (sqlite3_step(st) == SQLITE_ROW)
                    ? sqlite3_column_int64(st, 0) : -999;
    sqlite3_finalize(st);
    return v;
}

/* one INTEGER column of the row keyed by one 64-byte blob; -999 absent */
static int64_t row_i64_by_blob(sqlite3 *db, const char *sql,
                               const uint8_t key[64]) {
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

/* the order-insensitive-by-construction digest of ONE table: the fixture's
 * own select (rowid or primary-key order), every column's storage type and
 * bytes hashed. 0 / -1. */
static int table_digest(sqlite3 *db, const char *name, uint8_t out[64]) {
    char sql[256];
    if (v2x_digest_select_sql(db, name, sql, sizeof(sql)) != 0) return -1;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return -1;
    uint8_t acc[64];
    memset(acc, 0, sizeof(acc));
    int rc, ret = -1;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        int nc = sqlite3_column_count(st);
        for (int c = 0; c < nc; c++) {
            int ty = sqlite3_column_type(st, c);
            const void *p = NULL;
            int len = 0;
            int64_t iv = 0;
            if (ty == SQLITE_INTEGER) {
                iv = sqlite3_column_int64(st, c); p = &iv; len = 8;
            } else if (ty == SQLITE_TEXT || ty == SQLITE_BLOB) {
                p = sqlite3_column_blob(st, c);
                len = sqlite3_column_bytes(st, c);
            }
            uint8_t *buf = malloc(65 + (size_t)len);
            if (!buf) goto done;
            memcpy(buf, acc, 64);
            buf[64] = (uint8_t)ty;
            if (p && len > 0) memcpy(buf + 65, p, (size_t)len);
            int hrc = qgp_sha3_512(buf, 65 + (size_t)len, acc);
            free(buf);
            if (hrc != 0) goto done;
        }
    }
    if (rc != SQLITE_DONE) goto done;
    memcpy(out, acc, 64);
    ret = 0;
done:
    sqlite3_finalize(st);
    return ret;
}

/* Every table of `a` against the same table of `b`. Prints the names that
 * differ; @return the number of differing tables, -1 on a fault. */
static int compare_databases(sqlite3 *a, sqlite3 *b, const char *what) {
    sqlite3_stmt *ts = NULL;
    if (sqlite3_prepare_v2(a,
            "SELECT name FROM sqlite_master WHERE type='table' "
            "AND name NOT LIKE 'sqlite_%' ORDER BY 1", -1, &ts, NULL)
        != SQLITE_OK)
        return -1;
    int diffs = 0, n = 0, rc;
    while ((rc = sqlite3_step(ts)) == SQLITE_ROW) {
        char name[128];
        snprintf(name, sizeof(name), "%s",
                 (const char *)sqlite3_column_text(ts, 0));
        uint8_t da[64], db_[64];
        n++;
        if (table_digest(a, name, da) != 0 ||
            table_digest(b, name, db_) != 0 ||
            memcmp(da, db_, 64) != 0) {
            fprintf(stderr, "  %s: table %s DIFFERS\n", what, name);
            diffs++;
        }
    }
    sqlite3_finalize(ts);
    if (rc != SQLITE_DONE || n == 0) return -1;
    return diffs;
}

/* ── the version-7 fixture ───────────────────────────────────────────── */

static void owner_for(uint8_t out[64], int k) {
    for (int b = 0; b < 64; b++) out[b] = (uint8_t)(0x40 + 7 * k + (b & 0x1F));
}

/* A complete version-7 document from the fixture's version-3 composition:
 * owners (validator 0 owns itself — owner == SHA3-512(its key) — the
 * others a Foundation-like address, so both delegation pubkey shapes are
 * exercised), the generation-7 evidence parameters, the build-filled
 * closure, the Comet rows. `prefill` may name governed rows first. */
static int born_box(v2x_cfgbox_t *b, uint8_t salt,
                    const nodus_v2_gen_param_row_t *prefill, size_t n_pre) {
    if (v2x_cfg_make(b, salt) != 0) return -1;
    nodus_v2_gen_config_t *c = b->cfg;
    c->config_version   = NODUS_V2_GEN_CONFIG_VERSION_V7;
    c->birth_generation = BORN;
    for (uint16_t k = 0; k < c->n_validators; k++) {
        if (k == 0) {
            if (qgp_sha3_512(c->validators[0].pubkey, DNAC_PUBKEY_SIZE,
                             c->validators[0].owner) != 0) {
                v2x_cfg_free(b);
                return -1;
            }
        } else {
            owner_for(c->validators[k].owner, (int)k);
        }
    }
    c->consensus_params.evidence.max_age_num_blocks =
        (int64_t)DNAC_HF10_MAX_AGE_BLOCKS;
    c->consensus_params.evidence.max_age_duration_ns =
        (int64_t)DNAC_HF10_MAX_AGE_DURATION_NS;
    c->param_row_count = 0;
    for (size_t i = 0; i < n_pre; i++) c->param_rows[i] = prefill[i];
    c->param_row_count = (uint16_t)n_pre;
    if (nodus_witness_v2_gen_v7_fill_closure(c) != 0 ||
        nodus_witness_v2_gen_v3_fill_comet_rows(c) != 0 ||
        nodus_witness_v2_gen_v3_validate(c) != 0) {
        v2x_cfg_free(b);
        return -1;
    }
    return 0;
}

static uint64_t doc_param(const nodus_v2_gen_config_t *c, uint8_t id) {
    for (uint16_t i = 0; i < c->param_row_count; i++)
        if (c->param_rows[i].param_id == id) return c->param_rows[i].value;
    return UINT64_MAX;
}

/* ── §2 the state a derivation committed ─────────────────────────────── */

static const uint8_t SWITCH_IDS[11] = { 7, 8, 9, 14, 17, 18, 22, 23, 24, 26,
                                        27 };

static int check_born_state(nodus_witness_t *w,
                            const nodus_v2_gen_config_t *cfg,
                            const uint8_t chain32[32]) {
    sqlite3 *db = w->db;
    const uint64_t bond  = doc_param(cfg, (uint8_t)DNAC_CFG_STAKE_MIN);
    const uint64_t deleg = (uint64_t)DNAC_SELF_STAKE_AMOUNT - bond;
    const int n = (int)cfg->n_validators;

    CHECK(q1(db, "SELECT COUNT(*) FROM validators") == n, "7 validators");
    CHECK(q1(db, "SELECT COUNT(*) FROM v2_validator_roles") == n, "7 roles");
    CHECK(q1(db, "SELECT COUNT(*) FROM v2_consensus_keys") == n,
          "7 consensus-key reservations");
    CHECK(q1(db, "SELECT COUNT(*) FROM delegations") == n,
          "7 self-delegations");
    CHECK(q1(db, "SELECT COUNT(*) FROM v2_blocks") == 0, "no block row");

    /* every genesis validator, by its migrated-formula id (Q-1b) */
    for (int i = 0; i < n; i++) {
        const nodus_v2_gen_validator_t *v = &cfg->validators[i];
        uint8_t vid[64], fp[64];
        CHECK(dna_validator_id_migrated(vid, chain32, v->pubkey) == 0 &&
              qgp_sha3_512(v->pubkey, DNAC_PUBKEY_SIZE, fp) == 0, "ids");
        CHECK(row_i64_by_blob(db, "SELECT self_stake FROM validators "
                              "WHERE pubkey_hash = ?1", vid)
              == (int64_t)bond, "validator row keyed by the id; bond");
        CHECK(row_i64_by_blob(db, "SELECT total_delegated FROM validators "
                              "WHERE pubkey_hash = ?1", vid)
              == (int64_t)deleg, "total_delegated == the self-delegation");
        CHECK(row_i64_by_blob(db, "SELECT external_delegated FROM "
                              "validators WHERE pubkey_hash = ?1", vid)
              == (int64_t)deleg, "external_delegated == the migration's");
        CHECK(row_i64_by_blob(db, "SELECT active_since_block FROM "
                              "validators WHERE pubkey_hash = ?1", vid) == 1,
              "active from block 1");
        CHECK(row_i64_by_blob(db, "SELECT status FROM validators "
                              "WHERE pubkey_hash = ?1", vid)
              == (int64_t)DNAC_VALIDATOR_ACTIVE, "ACTIVE");

        nodus_v2_validator_row_t *row = calloc(1, sizeof(*row));
        CHECK(row && nodus_validator_v2_get(w, vid, row) == 0,
              "readable through the v2 accessor");
        CHECK(row && memcmp(row->owner_fp, v->owner, 64) == 0,
              "role owner == the document's");
        CHECK(row && is_zero(row->pending_consensus_pubkey,
                             DNAC_PUBKEY_SIZE), "no pending key");
        free(row);

        uint8_t kv[64];
        uint8_t role = 0;
        CHECK(nodus_validator_v2_key_get(w, fp, kv, &role) == 0 &&
              memcmp(kv, vid, 64) == 0 && role == NODUS_V2_KEY_ROLE_ACTIVE,
              "consensus-key reservation (SHA3-512(pk) -> id, role 1)");

        /* the self-delegation: keyed (owner, id), full-length pubkeys
         * exactly as the generation-4 migration writes them (U-3) */
        sqlite3_stmt *st = NULL;
        CHECK(sqlite3_prepare_v2(db,
              "SELECT delegator_pubkey, validator_pubkey, amount, "
              "delegated_at_block FROM delegations "
              "WHERE delegator_hash = ?1 AND validator_hash = ?2", -1, &st,
              NULL) == SQLITE_OK, "prepare");
        sqlite3_bind_blob(st, 1, v->owner, 64, SQLITE_STATIC);
        sqlite3_bind_blob(st, 2, vid, 64, SQLITE_STATIC);
        CHECK(sqlite3_step(st) == SQLITE_ROW, "the self-delegation exists");
        CHECK(sqlite3_column_bytes(st, 0) == (int)DNAC_PUBKEY_SIZE &&
              sqlite3_column_bytes(st, 1) == (int)DNAC_PUBKEY_SIZE,
              "both pubkey columns are full length");
        CHECK(memcmp(sqlite3_column_blob(st, 1), v->pubkey,
                     DNAC_PUBKEY_SIZE) == 0, "validator_pubkey = the key");
        if (i == 0)
            CHECK(memcmp(sqlite3_column_blob(st, 0), v->pubkey,
                         DNAC_PUBKEY_SIZE) == 0,
                  "an owner that IS SHA3-512(key): delegator_pubkey = key");
        else
            CHECK(is_zero(sqlite3_column_blob(st, 0), DNAC_PUBKEY_SIZE),
                  "a Foundation-like owner: delegator_pubkey = 2592 x 0");
        CHECK((uint64_t)sqlite3_column_int64(st, 2) == deleg, "amount");
        CHECK(sqlite3_column_int64(st, 3) == 1, "at the initial height");
        sqlite3_finalize(st);
    }
    CHECK(q1(db, "SELECT self_stake_total FROM v2_validator_totals")
          == (int64_t)(bond * (uint64_t)n) &&
          q1(db, "SELECT delegated_total FROM v2_validator_totals")
          == (int64_t)(deleg * (uint64_t)n),
          "the S21 running totals equal the rows");

    /* chain_config_history: today's five + the document's rows, each
     * effective at 0 and reading back as the document */
    CHECK(q1(db, "SELECT COUNT(*) FROM chain_config_history")
          == 5 + (int64_t)cfg->param_row_count, "5 + the document's rows");
    for (uint16_t i = 0; i < cfg->param_row_count; i++) {
        uint64_t got = 0;
        const uint64_t want = cfg->param_rows[i].value;
        CHECK(nodus_chain_config_get_u64(w, cfg->param_rows[i].param_id, 1,
                                         ~want, &got) == 0 && got == want,
              "a parameter row reads back at height 1");
        CHECK(nodus_chain_config_get_u64(w, cfg->param_rows[i].param_id, 0,
                                         ~want, &got) == 0 && got == want,
              "and is in force at height 0");
    }

    /* the registry: three ACTIVE domains with the document's pins */
    CHECK(q1(db, "SELECT COUNT(*) FROM domain_registry") == 3,
          "three registered domains");
    dna_domain_manifest_t man[3];
    for (int d = 0; d < 3; d++) {
        dna_domreg_record_t rec;
        CHECK(nodus_witness_domreg_get(w, (uint32_t)d, &rec, &man[d], NULL)
              == 0 && rec.status == DNA_DOMST_ACTIVE, "ACTIVE record");
        const nodus_v2_gen_pin_t *p = &cfg->pins[d];
        CHECK(man[d].domain_id == p->domain_id &&
              man[d].runtime_kind == p->runtime_kind &&
              man[d].runtime_abi == p->runtime_abi &&
              man[d].ruleset_version == p->ruleset_version &&
              memcmp(man[d].ruleset_hash, p->ruleset_hash, 64) == 0,
              "the registry tuple is the document's pin");
    }
    {   /* the global manifest names all three */
        sqlite3_stmt *st = NULL;
        CHECK(sqlite3_prepare_v2(db, "SELECT manifest FROM v2_manifests "
              "WHERE committed_height = 0", -1, &st, NULL) == SQLITE_OK,
              "prepare");
        dna_gman_t gm;
        CHECK(sqlite3_step(st) == SQLITE_ROW &&
              dna_gman_decode(sqlite3_column_blob(st, 0),
                              (size_t)sqlite3_column_bytes(st, 0), &gm) == 0
              && gm.domain_count == 3 &&
              gm.domains[0].domain_id == DNA_DOMAIN_SYSTEM &&
              gm.domains[1].domain_id == DNA_DOMAIN_CORE &&
              gm.domains[2].domain_id == DNA_DOMAIN_EVM,
              "the global manifest names SYSTEM, CORE and EVM");
        sqlite3_finalize(st);
    }

    /* Q-4 and U-3: the three genesis commitments */
    {
        uint8_t sys[64], core[64], evm[64];
        CHECK(nodus_witness_system_payload_root_v2(w, sys) == 0,
              "U-3: NDS.SYSPAYL.v3 COMPUTES on the derived rows");
        CHECK(memcmp(sys, man[0].genesis_state_root, 64) == 0,
              "SYSTEM genesis root == NDS.SYSPAYL.v3 over the rows");
        CHECK(nodus_witness_core_root_v4(w, core) == 0 &&
              memcmp(core, man[1].genesis_state_root, 64) == 0,
              "CORE genesis root == NDS.CORE.v4");
        CHECK(nodus_rt_evm_empty_state_root(evm) == 0 &&
              memcmp(evm, man[2].genesis_state_root, 64) == 0,
              "EVM genesis root == the empty EVM root");
    }

    /* the ruleset-2 snapshots of epochs 0 and E */
    for (int k = 0; k < 2; k++) {
        dna_vset_snapshot_t *s = NULL;
        CHECK(nodus_witness_vset_get(w, k == 0 ? 0 : E_LEN, &s, NULL) == 0 &&
              s && s->selection_ruleset == DNA_VSET_RULESET_TOPN_V2 &&
              s->active_count == n, "a ruleset-2 snapshot with 7 members");
        dna_vset_free(&s);
    }

    /* the keyed tries and the three gates (T-5a) */
    {
        int g6 = -1, g7 = -1, g8 = -1;
        CHECK(nodus_witness_db_s20_trie_capture(w, &g6) == 0 && g6 == 1 &&
              nodus_witness_db_s21_trie_capture(w, &g7) == 0 && g7 == 1 &&
              nodus_witness_db_s22_trie_capture(w, &g8) == 0 && g8 == 1,
              "all three capture gates are 1");
        int64_t dirty = -1;
        CHECK(nodus_witness_v2_trie_dirty_count(w, &dirty) == 0 &&
              dirty == 0, "no dirty trie key");
        for (int leg = 1; leg <= NODUS_V2_TRIE_LEGS_G8; leg++) {
            uint8_t committed[64], inc[64], full[64];
            CHECK(nodus_witness_v2_trie_leg_root(w, leg, committed) == 0 &&
                  nodus_witness_v2_trie_build_leg(w, leg, inc, full) == 0 &&
                  memcmp(inc, full, 64) == 0 &&
                  memcmp(committed, full, 64) == 0,
                  "leg root == a full rebuild from its rows");
        }
    }

    /* the epoch-0 balance copy: each validator's bond and its delegation */
    CHECK(q1(db, "SELECT COUNT(*) FROM v2_balance_copy WHERE epoch_start "
             "= 0") == 2 * n, "copy(0): one kind-0 and one kind-1 row per "
          "validator");
    CHECK(nodus_witness_v2_supply_check(w) == 0, "the supply equation");
    return g_fail ? 1 : 0;
}

/* ── §1 T-3 ──────────────────────────────────────────────────────────── */

/* The producer's two halves driven by hand on a scratch handle, so the
 * counter brackets exactly seed_from_doc and genesis_cmt_gen. */
static int manual_producer(const nodus_v2_gen_config_t *cfg,
                           const uint8_t chain32[32], uint8_t app_hash[64]) {
    char dir[128];
    if (tmpdir(dir, "manual") != 0) return -1;
    nodus_witness_t *w2 = calloc(1, sizeof(*w2));
    int ret = -1;
    if (!w2) { rm_rf(dir); return -1; }
    w2->cached_committee_epoch_start = UINT64_MAX;
    snprintf(w2->data_path, sizeof(w2->data_path), "%s", dir);
    do {
        uint8_t id16[16];
        memcpy(id16, chain32, 16);
        if (nodus_witness_create_chain_db(w2, id16) != 0) break;
        if (w2->v2_chain32_valid) break;     /* a scratch handle's flag   */
        uint8_t mb[NODUS_V2_GEN_MANIFEST_MAX], vsh[DNA_VSET_HASH_LEN];
        size_t ml = 0;
        g_chain_id_calls = 0;
        if (nodus_witness_v2_gen_seed_from_doc(w2, cfg, mb, sizeof(mb), &ml,
                                               vsh) != 0) break;
        if (g_chain_id_calls != 0) {
            fprintf(stderr, "seed_from_doc called nodus_witness_v2_chain_id "
                    "%u time(s)\n", g_chain_id_calls);
            break;
        }
        if (nodus_witness_v2_genesis_cmt_gen(w2, BORN, vsh, mb, ml,
                                             app_hash) != 0) break;
        if (g_chain_id_calls != 0) {
            fprintf(stderr, "genesis_cmt_gen called "
                    "nodus_witness_v2_chain_id %u time(s)\n",
                    g_chain_id_calls);
            break;
        }
        ret = 0;
    } while (0);
    if (w2->db) sqlite3_close(w2->db);
    free(w2);
    rm_rf(dir);
    return ret;
}

static nodus_witness_t *joiner_open(const char *dir) {
    nodus_witness_t *w = calloc(1, sizeof(*w));
    if (!w) return NULL;
    uint8_t prov16[16];
    memset(prov16, 0xAA, sizeof(prov16));
    w->cached_committee_epoch_start = UINT64_MAX;
    snprintf(w->data_path, sizeof(w->data_path), "%s", dir);
    if (nodus_witness_create_chain_db(w, prov16) != 0) { free(w); return NULL; }
    w->v2_successor = 1;
    if (nodus_witness_db_migrate_v2s20(w) != 0 ||
        nodus_chain_config_db_migrate(w) != 0) {
        sqlite3_close(w->db);
        free(w);
        return NULL;
    }
    return w;
}

static void joiner_close(nodus_witness_t *w, const char *dir) {
    if (w) {
        if (w->db) sqlite3_close(w->db);
        free(w);
    }
    rm_rf(dir);
}

static int test_t3_determinism(void) {
    printf("§1 T-3 determinism: twin derivations, producer + joiner, ids, "
           "zero chain-id calls\n");
    v2x_chain_t a, b;
    v2x_cfgbox_t ba, bb;
    CHECK(born_box(&ba, 0x00, NULL, 0) == 0, "version-7 fixture A");
    CHECK(born_box(&bb, 0x00, NULL, 0) == 0, "version-7 fixture B");
    OK();
    CHECK(v2x_chain_open_cfg(&a, "twinA", &ba) == 0, "derive A");
    CHECK(v2x_chain_open_cfg(&b, "twinB", &bb) == 0, "derive B");
    OK();
    nodus_v2_gen_config_t *cfg = a.box.cfg;

    uint8_t want[32];
    CHECK(nodus_witness_v2_gen_chain_id(cfg, want) == 0 &&
          memcmp(want, a.chain32, 32) == 0 &&
          memcmp(a.chain32, b.chain32, 32) == 0,
          "one chain id, equal to the one computed from the document "
          "BEFORE the derivation");
    nodus_v2_gen_config_t *da = calloc(1, sizeof(*da));
    nodus_v2_gen_config_t *db_ = calloc(1, sizeof(*db_));
    nodus_v2_gen_alloc_t *aa = NULL, *ab = NULL;
    CHECK(da && db_ && nodus_witness_v2_gen_stored_doc(a.w, da, &aa) == 0 &&
          nodus_witness_v2_gen_stored_doc(b.w, db_, &ab) == 0 &&
          memcmp(da->app_hash, db_->app_hash, 64) == 0 &&
          !is_zero(da->app_hash, 64), "one app_hash, committed in both");
    OK();
    {
        uint8_t d1[64], d2[64];
        CHECK(v2x_db_digest(a.w, d1) == 0 && v2x_db_digest(b.w, d2) == 0 &&
              memcmp(d1, d2, 64) == 0,
              "whole-database digest of every table: equal");
    }
    /* the producer's halves, counted (C-9) — and the same app_hash */
    {
        uint8_t ah[64];
        CHECK(manual_producer(cfg, a.chain32, ah) == 0,
              "seed_from_doc + genesis_cmt_gen on a scratch handle: zero "
              "nodus_witness_v2_chain_id calls");
        CHECK(memcmp(ah, da->app_hash, 64) == 0,
              "and the same app_hash as the full derivation");
    }

    /* the joiner: adopts the producer's bundle, byte for byte */
    {
        uint8_t *bundle = NULL;
        size_t blen = 0;
        CHECK(nodus_witness_v2_bundle_get(a.w, &bundle, &blen) == 0 &&
              bundle, "the producer's bundle");
        char jdir[128];
        CHECK(tmpdir(jdir, "join") == 0, "joiner dir");
        nodus_witness_t *jw = joiner_open(jdir);
        CHECK(jw != NULL, "joiner scratch database");
        OK();
        CHECK(nodus_witness_v2_bundle_apply(jw, bundle, blen, a.chain32) == 0,
              "the joiner adopts the version-7 bundle under the pin");
        int diffs = compare_databases(a.w->db, jw->db, "producer vs joiner");
        CHECK(diffs == 0, "producer and joiner: every table byte-equal "
              "(names listed above on failure)");
        CHECK(check_born_state(jw, cfg, a.chain32) == 0,
              "§2 the joiner's committed state");
        joiner_close(jw, jdir);
        free(bundle);
    }

    /* The committed state, read LAST: check_born_state rebuilds each leg
     * from its rows (nodus_witness_v2_trie_build_leg) on a store that
     * already holds the nodes — an insert-if-absent over identical bytes
     * (ts_put writes nothing for a digest it holds) — and every
     * byte-comparison above has been taken before it. */
    CHECK(check_born_state(a.w, cfg, a.chain32) == 0,
          "§2 the committed state of derivation A");
    OK();

    free(aa);
    free(ab);
    free(da);
    free(db_);
    v2x_chain_close(&a);
    v2x_chain_close(&b);
    OK();
    printf("  ok\n");
    return 0;
}

/* ── §3 T-4 / T-6 ────────────────────────────────────────────────────── */

static int apply_empty_block(nodus_witness_t *w, uint64_t h) {
    nodus_v2_block_t b;
    uint8_t addrs[NODUS_V2_GEN_MAX_VALIDATORS][32];
    int32_t flags[NODUS_V2_GEN_MAX_VALIDATORS];
    memset(&b, 0, sizeof(b));
    b.global_height = h;
    b.epoch = nodus_v2_epoch_for_height(h);
    if (h > 1) {
        /* the full committee's COMMIT vote, every block above the initial
         * height (test_v2_epoch.c fx_block: without it Rule N would
         * auto-retire the whole set at the second boundary) */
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
    int rc = v2x_cmt_apply(w, &b);
    if (rc != 0)
        fprintf(stderr, "block %llu: rc %d (%s)\n", (unsigned long long)h,
                rc, b.out_reason);
    return rc == 0 ? 0 : -1;
}

/* at height h every switch reader answers "in force" with the literal, and
 * the registry still names generation 8's SYSTEM tuple */
static int check_in_force(nodus_witness_t *w, const nodus_v2_gen_config_t *cfg,
                          uint64_t h) {
    for (size_t i = 0; i < sizeof(SWITCH_IDS); i++) {
        uint64_t got = 0;
        const uint64_t want = doc_param(cfg, SWITCH_IDS[i]);
        CHECK(nodus_chain_config_get_u64(w, SWITCH_IDS[i], h, ~want, &got)
              == 0 && got == want, "a switch row is in force at this height");
    }
    dna_domain_manifest_t m;
    CHECK(nodus_witness_domreg_get(w, DNA_DOMAIN_SYSTEM, NULL, &m, NULL) == 0
          && m.ruleset_version == cfg->pins[0].ruleset_version &&
          memcmp(m.ruleset_hash, cfg->pins[0].ruleset_hash, 64) == 0,
          "the SYSTEM registry record never left generation 8");
    CHECK(q1(w->db, "SELECT COUNT(*) FROM domain_registry") == 3,
          "still three domains");
    return g_fail ? 1 : 0;
}

static int test_t4_t6_engine(void) {
    printf("§3 T-4 / T-6 the engine on the late-born chain, across three "
           "epoch boundaries (E = %llu)\n", (unsigned long long)E_LEN);
    v2x_chain_t c;
    v2x_cfgbox_t box;
    CHECK(born_box(&box, 0x00, NULL, 0) == 0, "fixture");
    OK();
    CHECK(v2x_chain_open_cfg(&c, "engine", &box) == 0, "derive and open");
    OK();
    const nodus_v2_gen_config_t *cfg = c.box.cfg;
    const uint64_t last = 3 * E_LEN + 2;
    const uint64_t probes[] = { 1, 2, E_LEN - 1, E_LEN, E_LEN + 1 };
    size_t np = 0;
    for (uint64_t h = 1; h <= last; h++) {
        if (apply_empty_block(c.w, h) != 0) {
            CHECK(0, "an empty block applied on the late-born chain");
            break;
        }
        /* T-4: no edge fires, nothing moves the registry */
        if (np < sizeof(probes) / sizeof(probes[0]) && h == probes[np]) {
            CHECK(check_in_force(c.w, cfg, h) == 0,
                  "every switch row in force; registry unchanged");
            np++;
        }
    }
    OK();
    CHECK(check_in_force(c.w, cfg, last) == 0, "and at the last height");

    /* T-6: no ruleset-1 snapshot is ever written — epochs 0, E, 2E (built
     * at boundary E), 3E (at 2E), 4E (at 3E) */
    for (uint64_t k = 0; k <= 4; k++) {
        dna_vset_snapshot_t *s = NULL;
        CHECK(nodus_witness_vset_get(c.w, k * E_LEN, &s, NULL) == 0 && s &&
              s->selection_ruleset == DNA_VSET_RULESET_TOPN_V2,
              "every stored snapshot is ruleset 2");
        dna_vset_free(&s);
    }
    {
        int64_t dirty = -1;
        CHECK(nodus_witness_v2_trie_dirty_count(c.w, &dirty) == 0 &&
              dirty == 0, "the end-of-block flush left no dirty key");
        for (int leg = 1; leg <= NODUS_V2_TRIE_LEGS_G8; leg++) {
            uint8_t committed[64], inc[64], full[64];
            CHECK(nodus_witness_v2_trie_leg_root(c.w, leg, committed) == 0 &&
                  nodus_witness_v2_trie_build_leg(c.w, leg, inc, full) == 0 &&
                  memcmp(committed, full, 64) == 0,
                  "after three epochs every leg root is still a full "
                  "rebuild from its rows");
        }
    }
    v2x_chain_close(&c);
    OK();
    printf("  ok\n");
    return 0;
}

/* ── §4 T-7 (b) ──────────────────────────────────────────────────────── */

static int power_case(const char *tag, uint32_t ratio) {
    v2x_chain_t c;
    v2x_cfgbox_t box;
    CHECK(born_box(&box, 0x00, NULL, 0) == 0, "fixture");
    OK();
    CHECK(v2x_chain_open_cfg(&c, tag, &box) == 0, "derive and open");
    OK();
    nodus_witness_t *w = c.w;

    /* the fixture bypasses Rule P.1: unequal totals written straight into
     * the rows, and the param-20 row set to the ratio under test. Nothing
     * here commits a block — only the snapshot builder and the power
     * helper read these rows. */
    char sql[256];
    CHECK(sqlite3_exec(w->db, "DROP TRIGGER IF EXISTS v2_valtot_upd", NULL,
                       NULL, NULL) == SQLITE_OK, "drop the totals trigger");
    for (int k = 0; k < 7; k++) {
        /* 1 coin x 10^8 raw per step: totals 10M, 20M, 40M, ... coins */
        snprintf(sql, sizeof(sql),
                 "UPDATE validators SET external_delegated = %llu, "
                 "total_delegated = %llu WHERE rowid = %d",
                 (unsigned long long)((uint64_t)DNAC_DECIMAL_UNIT *
                     10000000ULL * (k == 6 ? 40ULL : (uint64_t)(k + 1))),
                 (unsigned long long)((uint64_t)DNAC_DECIMAL_UNIT *
                     10000000ULL * (k == 6 ? 40ULL : (uint64_t)(k + 1))),
                 k + 1);
        CHECK(sqlite3_exec(w->db, sql, NULL, NULL, NULL) == SQLITE_OK,
              "unequal totals");
    }
    snprintf(sql, sizeof(sql), "UPDATE chain_config_history SET new_value = "
             "%u WHERE param_id = %u", ratio, (unsigned)DNAC_CFG_POWER_CAP_BPS);
    CHECK(sqlite3_exec(w->db, sql, NULL, NULL, NULL) == SQLITE_OK &&
          sqlite3_changes(w->db) == 1, "the ratio row");
    w->chain_config_cache_warm = false;
    OK();

    dna_vset_snapshot_t *snap = NULL;
    CHECK(nodus_witness_vset_build_for_epoch(w, 0, 32, BORN, &snap, NULL,
                                             NULL, NULL) == 0 && snap &&
          snap->active_count == 7, "a snapshot over the unequal rows");
    OK();
    uint64_t pw[DNA_MAX_ACTIVE_VALIDATORS];
    uint64_t tot[NODUS_V2_GEN_MAX_VALIDATORS];
    int64_t mine[NODUS_V2_GEN_MAX_VALIDATORS];
    CHECK(nodus_witness_vset_powers(w, snap, pw) == 0, "the engine's powers");
    for (uint16_t i = 0; i < snap->active_count; i++)
        tot[i] = snap->entries[i].total_stake;
    CHECK(nodus_witness_v2_gen_v7_cap_powers(tot, snap->active_count,
                                             (uint64_t)DNAC_DECIMAL_UNIT,
                                             ratio, mine) == 0,
          "the version-7 row powers");
    int capped = 0;
    for (uint16_t i = 0; i < snap->active_count; i++) {
        CHECK((uint64_t)mine[i] == pw[i], "the row power == the engine's");
        if (pw[i] < tot[i] / (uint64_t)DNAC_DECIMAL_UNIT) capped = 1;
    }
    /* anti-vacuity: the fixture must actually exercise the cap, else the
     * comparison above proves nothing about it */
    if (ratio == 500)
        CHECK(capped, "at ratio 500 the cap really binds on these totals");
    dna_vset_free(&snap);
    v2x_chain_close(&c);
    OK();
    return 0;
}

static int test_t7b_powers(void) {
    printf("§4 T-7 (b) the version-7 row power vs nodus_witness_vset_powers "
           "on unequal totals\n");
    if (power_case("pw500", 500) != 0) return 1;
    if (power_case("pw3000", 3000) != 0) return 1;
    printf("  ok\n");
    return 0;
}

/* ── §4b T-7 (a) InitChain on a real version-7 genesis ──────────────── */

/* The projection test_cmt_app.c t_init_chain_match uses, on the STORED
 * document of a derived version-7 chain: the document's Comet rows are the
 * request's validators; InitChain compares them, as a multiset of (pubkey,
 * power), with nodus_witness_vset_powers(snapshot 0) — a ruleset-2
 * snapshot here — and the document's app_hash with the ledger's committed
 * root. A flipped power is the negative control: without it a green would
 * not show the comparison reads the powers at all. */
static int test_t7a_initchain(void) {
    printf("§4b T-7 (a) InitChain accepts a real version-7 genesis\n");
    v2x_chain_t c;
    v2x_cfgbox_t box;
    CHECK(born_box(&box, 0x00, NULL, 0) == 0, "fixture");
    OK();
    CHECK(v2x_chain_open_cfg(&c, "initch", &box) == 0, "derive and open");
    OK();

    nodus_v2_gen_config_t *st = calloc(1, sizeof(*st));
    nodus_v2_gen_alloc_t *sa = NULL;
    cmt_genesis_doc_t *doc = calloc(1, sizeof(*doc));
    cmt_genesis_validator_t *gv = calloc(NODUS_V2_GEN_MAX_VALIDATORS,
                                         sizeof(*gv));
    cmt_pb_validator_update_t *vals = calloc(NODUS_V2_GEN_MAX_VALIDATORS,
                                             sizeof(*vals));
    nodus_cmt_app_ledger_t *app = calloc(1, sizeof(*app));
    CHECK(st && doc && gv && vals && app, "alloc");
    OK();
    CHECK(nodus_witness_v2_gen_stored_doc(c.w, st, &sa) == 0 &&
          nodus_witness_v2_gen_to_cmt_doc(st, doc, gv,
                                          NODUS_V2_GEN_MAX_VALIDATORS) == 0,
          "the stored document projects onto the Comet document");
    OK();
    nodus_abci_request_init_chain_t req;
    memset(&req, 0, sizeof(req));
    for (size_t i = 0; i < doc->validators_len; i++) {
        vals[i].pub_key = doc->validators[i].pub_key;
        vals[i].power   = doc->validators[i].power;
    }
    memcpy(req.chain_id, c.chain32, 32);
    req.chain_id_len   = 32;
    req.initial_height = doc->initial_height;
    req.validators     = vals;
    req.validators_len = doc->validators_len;
    CHECK(req.validators_len == (size_t)DNAC_COMMITTEE_SIZE, "seven rows");

    nodus_abci_response_init_chain_t resp;
    CHECK(nodus_cmt_app_ledger_init(app, c.w, doc) == CMT_OK, "bind");
    OK();
    CHECK(nodus_cmt_app_init_chain(app, &req, &resp) == CMT_OK,
          "a real version-7 genesis is accepted");
    uint8_t root[64];
    CHECK(nodus_witness_v2_committed_global_root(c.w, root) == 0 &&
          resp.app_hash_len == 64 && memcmp(resp.app_hash, root, 64) == 0,
          "and answers the ledger's committed global root");
    vals[0].power += 1;
    CHECK(nodus_cmt_app_init_chain(app, &req, &resp) == CMT_FAULT,
          "negative control: one power off by one is refused");
    vals[0].power -= 1;
    nodus_cmt_app_ledger_release(app);
    free(app);
    free(vals);
    free(gv);
    free(doc);
    free(sa);
    free(st);
    v2x_chain_close(&c);
    OK();
    printf("  ok\n");
    return 0;
}

/* ── §5 T-8 ──────────────────────────────────────────────────────────── */

typedef void (*mutate_fn)(nodus_v2_gen_config_t *c);

static void mut_birth7(nodus_v2_gen_config_t *c) { c->birth_generation = 7; }
static void mut_evidence(nodus_v2_gen_config_t *c) {
    c->consensus_params.evidence.max_age_num_blocks += 1;
}
static void mut_zero_owner(nodus_v2_gen_config_t *c) {
    memset(c->validators[3].owner, 0, 64);
}
static void mut_bond_all(nodus_v2_gen_config_t *c) {
    for (uint16_t i = 0; i < c->param_row_count; i++)
        if (c->param_rows[i].param_id == (uint8_t)DNAC_CFG_STAKE_MIN)
            c->param_rows[i].value = (uint64_t)DNAC_SELF_STAKE_AMOUNT;
}
static void mut_missing_row(nodus_v2_gen_config_t *c) {
    c->param_row_count--;
}
static void mut_duplicate_row(nodus_v2_gen_config_t *c) {
    c->param_rows[1] = c->param_rows[0];
}
static void mut_foreign_id(nodus_v2_gen_config_t *c) {
    c->param_rows[0].param_id = 5;
}
static void mut_literal(nodus_v2_gen_config_t *c) {
    for (uint16_t i = 0; i < c->param_row_count; i++)
        if (c->param_rows[i].param_id == (uint8_t)DNAC_CFG_RULESET_GEN_ROLES)
            c->param_rows[i].value ^= 1u;
}
static void mut_pin(nodus_v2_gen_config_t *c) {
    c->pins[0].ruleset_hash[0] ^= 1u;
}

static int refused_at_derive(const char *label, mutate_fn mut) {
    v2x_cfgbox_t box;
    char dir[128];
    if (born_box(&box, 0x00, NULL, 0) != 0) return -1;
    mut(box.cfg);
    if (tmpdir(dir, "refuse") != 0) { v2x_cfg_free(&box); return -1; }
    uint8_t c32[32];
    int rc = nodus_witness_v2_gen_derive_v3(dir, box.cfg, c32);
    int empty = dir_empty(dir);
    if (rc == 0 || empty != 1)
        fprintf(stderr, "T-8: \"%s\": derive rc %d, directory %s\n", label,
                rc, empty == 1 ? "clean" : "NOT clean");
    rm_rf(dir);
    v2x_cfg_free(&box);
    return (rc != 0 && empty == 1) ? 0 : 1;
}

static int test_t8_refusals(void) {
    printf("§5 T-8 refusals at derive, and the joiner's app_hash rule\n");
    static const struct { const char *label; mutate_fn fn; } M[] = {
        { "unknown birth generation (7)",      mut_birth7 },
        { "evidence max_age_num_blocks off",   mut_evidence },
        { "an all-zero owner",                 mut_zero_owner },
        { "param 19 leaves no self-delegation (C-7)", mut_bond_all },
        { "a missing parameter row",           mut_missing_row },
        { "a duplicate / out-of-order row",    mut_duplicate_row },
        { "a foreign parameter id (5)",        mut_foreign_id },
        { "a switch literal of another build", mut_literal },
        { "a ruleset pin of another build",    mut_pin },
    };
    for (size_t i = 0; i < sizeof(M) / sizeof(M[0]); i++) {
        int r = refused_at_derive(M[i].label, M[i].fn);
        CHECK(r == 0, M[i].label);
        OK();
    }

    /* the joiner: an honest body with a WRONG app_hash passes the pin
     * (version 7 leaves app_hash out of the chain id) and is refused after
     * the derivation; a clean retry on a fresh scratch handle adopts. */
    v2x_chain_t c;
    v2x_cfgbox_t box;
    CHECK(born_box(&box, 0x00, NULL, 0) == 0, "fixture");
    OK();
    CHECK(v2x_chain_open_cfg(&c, "joinneg", &box) == 0, "producer");
    OK();
    uint8_t *bundle = NULL;
    size_t blen = 0;
    CHECK(nodus_witness_v2_bundle_get(c.w, &bundle, &blen) == 0 && bundle,
          "bundle");
    nodus_v2_gen_config_t *sd = calloc(1, sizeof(*sd));
    nodus_v2_gen_alloc_t *sa = NULL;
    uint8_t *doc = NULL;
    size_t dlen = 0;
    CHECK(sd && nodus_witness_v2_gen_stored_doc(c.w, sd, &sa) == 0, "doc");
    OK();
    sd->app_hash[0] ^= 0x01;
    {
        uint8_t id2[32];
        CHECK(nodus_witness_v2_gen_chain_id(sd, id2) == 0 &&
              memcmp(id2, c.chain32, 32) == 0,
              "an altered app_hash does not move the version-7 chain id");
    }
    CHECK(nodus_witness_v2_gen_v3_encode(sd, &doc, &dlen) == 0 && doc &&
          dlen < blen, "re-encode the edited document");
    OK();
    /* the document is the LAST field of the frame: replace it in place */
    uint8_t *bad = malloc(blen);
    CHECK(bad != NULL, "alloc");
    OK();
    memcpy(bad, bundle, blen);
    memcpy(bad + blen - dlen, doc, dlen);
    CHECK(memcmp(bad, bundle, blen) != 0, "the bundle really changed");
    {
        char jdir[128];
        CHECK(tmpdir(jdir, "badah") == 0, "dir");
        nodus_witness_t *jw = joiner_open(jdir);
        CHECK(jw != NULL, "joiner");
        OK();
        CHECK(nodus_witness_v2_bundle_apply(jw, bad, blen, c.chain32) != 0,
              "a wrong app_hash is refused although the pin matches");
        joiner_close(jw, jdir);
    }
    {
        char jdir[128];
        CHECK(tmpdir(jdir, "retry") == 0, "dir");
        nodus_witness_t *jw = joiner_open(jdir);
        CHECK(jw != NULL, "joiner");
        OK();
        CHECK(nodus_witness_v2_bundle_apply(jw, bundle, blen, c.chain32)
              == 0, "and a clean retry with the honest bundle adopts");
        joiner_close(jw, jdir);
    }
    free(bad);
    free(doc);
    free(sa);
    free(sd);
    free(bundle);
    v2x_chain_close(&c);
    OK();
    printf("  ok\n");
    return 0;
}

/* ── §5b T-8 app_hash under option A ─────────────────────────────────── */

static int has_issue(const nodus_v2_preflight_report_t *r,
                     nodus_v2_pf_issue_t id) {
    for (size_t i = 0; i < r->n_issues; i++)
        if (r->issues[i] == id) return 1;
    return 0;
}

/* Replace the stored genesisDoc row by the canonical encoding of `cfg`,
 * through the production writer (nodus_cmt_store_set). 0 / -1. */
static int store_doc(nodus_witness_t *w, const nodus_v2_gen_config_t *cfg) {
    uint8_t *doc = NULL;
    size_t dlen = 0;
    if (nodus_witness_v2_gen_v3_encode(cfg, &doc, &dlen) != 0 || !doc)
        return -1;
    int ok = -1;
    nodus_cmt_store_t s;
    if (nodus_cmt_store_init(&s, w->db, false) == CMT_OK) {
        ok = (nodus_cmt_store_set(&s, true, NODUS_V2_GEN_GENESIS_DOC_KEY,
                                  doc, dlen) == CMT_OK) ? 0 : -1;
        nodus_cmt_store_release(&s);
    }
    free(doc);
    return ok;
}

/* InitChain (the §4b projection) over the Comet document projected from
 * `stored`. The request is the honest one — chain id, initial height and
 * the document's own validator rows — so only the document's app_hash can
 * make the answer differ. 0 with *rc_out the InitChain verdict / -1 on a
 * fixture fault. */
static int init_chain_rc(v2x_chain_t *c, const nodus_v2_gen_config_t *stored,
                         int *rc_out) {
    cmt_genesis_doc_t *doc = calloc(1, sizeof(*doc));
    cmt_genesis_validator_t *gv = calloc(NODUS_V2_GEN_MAX_VALIDATORS,
                                         sizeof(*gv));
    cmt_pb_validator_update_t *vals = calloc(NODUS_V2_GEN_MAX_VALIDATORS,
                                             sizeof(*vals));
    nodus_cmt_app_ledger_t *app = calloc(1, sizeof(*app));
    int ret = -1;
    if (doc && gv && vals && app &&
        nodus_witness_v2_gen_to_cmt_doc(stored, doc, gv,
                                        NODUS_V2_GEN_MAX_VALIDATORS) == 0) {
        nodus_abci_request_init_chain_t req;
        nodus_abci_response_init_chain_t resp;
        memset(&req, 0, sizeof(req));
        for (size_t i = 0; i < doc->validators_len; i++) {
            vals[i].pub_key = doc->validators[i].pub_key;
            vals[i].power   = doc->validators[i].power;
        }
        memcpy(req.chain_id, c->chain32, 32);
        req.chain_id_len   = 32;
        req.initial_height = doc->initial_height;
        req.validators     = vals;
        req.validators_len = doc->validators_len;
        if (nodus_cmt_app_ledger_init(app, c->w, doc) == CMT_OK) {
            *rc_out = nodus_cmt_app_init_chain(app, &req, &resp);
            nodus_cmt_app_ledger_release(app);
            ret = 0;
        }
    }
    free(app);
    free(vals);
    free(gv);
    free(doc);
    return ret;
}

static int test_t8_app_hash_under_a(void) {
    printf("§5b T-8 app_hash under option A: stored reader, preflight, "
           "InitChain\n");
    v2x_chain_t c;
    v2x_cfgbox_t box;
    CHECK(born_box(&box, 0x00, NULL, 0) == 0, "fixture");
    OK();
    CHECK(v2x_chain_open_cfg(&c, "ahA", &box) == 0, "derive and open");
    OK();
    CHECK(q1(c.w->db, "SELECT COUNT(*) FROM v2_blocks") == 0,
          "zero blocks: the preflight takes its n_blocks == 0 branch "
          "(nodus_witness_v2_preflight.c:350-356)");

    nodus_v2_gen_config_t *honest = calloc(1, sizeof(*honest));
    nodus_v2_gen_config_t *bad = calloc(1, sizeof(*bad));
    nodus_v2_gen_alloc_t *ha = NULL, *ba = NULL;
    CHECK(honest && bad &&
          nodus_witness_v2_gen_stored_doc(c.w, honest, &ha) == 0 &&
          honest->config_version == NODUS_V2_GEN_CONFIG_VERSION_V7,
          "the stored document is the honest version-7 one");
    OK();

    /* control: before the tamper the preflight does not raise issue 17 */
    nodus_v2_preflight_report_t r;
    uint8_t before[64], after[64];
    memset(&r, 0, sizeof(r));
    CHECK(nodus_witness_v2_preflight(c.w, &r) == 0, "preflight runs");
    CHECK(!has_issue(&r, NODUS_V2_PF_GENESIS_APP_HASH_MISMATCH),
          "control: the honest document raises no app_hash mismatch");

    /* the tamper: one app_hash byte of a version-7 document, re-encoded
     * canonically and written back */
    memcpy(bad, honest, sizeof(*bad));
    bad->app_hash[0] ^= 0x01;
    CHECK(memcmp(bad->app_hash, honest->app_hash, 64) != 0, "altered");
    {
        uint8_t id2[32];
        CHECK(nodus_witness_v2_gen_chain_id(bad, id2) == 0 &&
              memcmp(id2, c.chain32, 32) == 0,
              "an altered app_hash does not move the version-7 chain id");
    }
    CHECK(store_doc(c.w, bad) == 0, "the altered document is stored");
    OK();

    /* (a) the stored reader passes and returns the altered bytes */
    {
        nodus_v2_gen_config_t *back = calloc(1, sizeof(*back));
        nodus_v2_gen_alloc_t *bka = NULL;
        CHECK(back && nodus_witness_v2_gen_stored_doc(c.w, back, &bka) == 0,
              "(a) the stored-document reader accepts the altered version-7 "
              "document (it does not re-derive the app_hash)");
        OK();
        CHECK(memcmp(back->app_hash, bad->app_hash, 64) == 0 &&
              memcmp(back->app_hash, honest->app_hash, 64) != 0,
              "(a) and it hands back the altered app_hash");
        CHECK(memcmp(back->chain_id, c.chain32, sizeof(c.chain32)) == 0,
              "(a) with the chain id unchanged");
        free(bka);
        free(back);
    }

    /* (b) the preflight, read-only */
    CHECK(v2x_db_digest(c.w, before) == 0, "digest before");
    memset(&r, 0, sizeof(r));
    CHECK(nodus_witness_v2_preflight(c.w, &r) == 0, "preflight runs");
    CHECK(v2x_db_digest(c.w, after) == 0 && memcmp(before, after, 64) == 0,
          "(b) the preflight wrote nothing");
    CHECK(has_issue(&r, NODUS_V2_PF_GENESIS_APP_HASH_MISMATCH),
          "(b) NODUS_V2_PF_GENESIS_APP_HASH_MISMATCH (preflight.c:355-356)");
    CHECK(!has_issue(&r, NODUS_V2_PF_GENESIS_MALFORMED),
          "(b) not GENESIS_MALFORMED: the stored reader passed");
    CHECK(!has_issue(&r, NODUS_V2_PF_CHAIN_ID_DISAGREEMENT),
          "(b) not CHAIN_ID_DISAGREEMENT: the chain id did not move");
    CHECK(r.ready == 0, "(b) not ready");

    /* (c) InitChain at height 0: refused on the altered document, accepted
     * on the honest one with the very same request */
    {
        int rc = -12345;
        CHECK(init_chain_rc(&c, bad, &rc) == 0 && rc == CMT_FAULT,
              "(c) InitChain refuses the altered document "
              "(nodus_witness_cmt_app.c:1657-1664)");
        CHECK(store_doc(c.w, honest) == 0, "the honest document is restored");
        OK();
        rc = -12345;
        CHECK(init_chain_rc(&c, honest, &rc) == 0 && rc == CMT_OK,
              "(c) control: the same request over the honest document is "
              "accepted, so the refusal above is the app_hash comparison "
              "alone");
    }
    free(ha);
    free(ba);
    free(bad);
    free(honest);
    v2x_chain_close(&c);
    OK();
    printf("  ok\n");
    return 0;
}

/* ── §6 T-4 single use of the switch ids ─────────────────────────────── */

/* The 0x71 approval answer's fact derivation (nodus_witness_chain_config.c:
 * 2204-2264), transcribed: the height-bound reads for params 7, 8 and 5, the
 * "any committed row of this id, any effective height" reads (param read at
 * INT64_MAX, presence == return 0) for the single-use ids, the SYSTEM
 * runtime's generation, the chain's initial height. 0 / -1. */
static int cfg_any_row(nodus_witness_t *w, uint8_t id) {
    uint64_t v = 0;
    int rc = nodus_chain_config_get_u64(w, id, (uint64_t)INT64_MAX, 0ULL, &v);
    return rc < 0 ? -1 : (rc == 0 ? 1 : 0);
}

static int derive_facts(nodus_witness_t *w, uint64_t h,
                        nodus_cc_state_facts_t *f) {
    uint64_t v7 = 0, v8 = 0, v5 = 0;
    const nodus_domain_runtime_t *rt = NULL;
    memset(f, 0, sizeof(*f));
    if (nodus_chain_config_get_u64(w, (uint8_t)DNAC_CFG_HF2_ACTIVE, h, 0ULL,
                                   &v7) < 0 ||
        nodus_chain_config_get_u64(w, (uint8_t)DNAC_CFG_HF3_ACTIVE, h, 0ULL,
                                   &v8) < 0 ||
        nodus_chain_config_get_u64(w, 5, h, 0ULL, &v5) < 0)
        return -1;
    f->hf2_active   = (uint8_t)(v7 == DNAC_CFG_HF2_ACTIVE_ON ? 1u : 0u);
    f->hf3_active   = (uint8_t)(v8 == DNAC_CFG_HF3_ACTIVE_ON ? 1u : 0u);
    f->gas_price_on = (uint8_t)(v5 != 0ULL ? 1u : 0u);
    int r9 = cfg_any_row(w, (uint8_t)DNAC_CFG_RULESET_GEN2);
    int r14 = cfg_any_row(w, (uint8_t)DNAC_CFG_EVM_ACTIVE);
    int r16 = cfg_any_row(w, 16);
    int r18 = cfg_any_row(w, (uint8_t)DNAC_CFG_RULESET_GEN_ROLES);
    int r22 = cfg_any_row(w, (uint8_t)DNAC_CFG_RULESET_GEN_ROOTS);
    int r23 = cfg_any_row(w, (uint8_t)DNAC_CFG_MLDSA_ACTIVE);
    int r24 = cfg_any_row(w, (uint8_t)DNAC_CFG_RULESET_GEN_TRIE);
    int r26 = cfg_any_row(w, (uint8_t)DNAC_CFG_RULESET_GEN_SLASH);
    int r27 = cfg_any_row(w, (uint8_t)DNAC_CFG_RULESET_GEN_GOV);
    if (r9 < 0 || r14 < 0 || r16 < 0 || r18 < 0 || r22 < 0 || r23 < 0 ||
        r24 < 0 || r26 < 0 || r27 < 0)
        return -1;
    f->ruleset_gen2_voted         = (uint8_t)r9;
    f->evm_active_voted           = (uint8_t)r14;
    f->ruleset_gen_storage_voted  = (uint8_t)r16;
    f->ruleset_gen_roles_voted    = (uint8_t)r18;
    f->ruleset_gen_roots_voted    = (uint8_t)r22;
    f->mldsa_active_voted         = (uint8_t)r23;
    f->ruleset_gen_trie_voted     = (uint8_t)r24;
    f->ruleset_gen_slash_voted    = (uint8_t)r26;
    f->ruleset_gen_gov_voted      = (uint8_t)r27;
    if (nodus_witness_v2_runtime_for(w, DNA_DOMAIN_SYSTEM, 1, &rt) != 0 ||
        !rt)
        return -1;
    f->judging_generation = rt->generation;
    if (nodus_witness_v2_chain_initial_height(w, &f->chain_initial_height)
        != 0)
        return -1;
    return 0;
}

/* the single-use fact of a switch id; NULL for an id whose stateful rule
 * has none (7, 8: "no stateful rule"; 17: generation >= 2 only —
 * nodus_witness_chain_config.c:1596-1599, :1570-1580) */
static uint8_t *voted_field(nodus_cc_state_facts_t *f, uint8_t id) {
    switch (id) {
        case 9:  return &f->ruleset_gen2_voted;
        case 14: return &f->evm_active_voted;
        case 18: return &f->ruleset_gen_roles_voted;
        case 22: return &f->ruleset_gen_roots_voted;
        case 23: return &f->mldsa_active_voted;
        case 24: return &f->ruleset_gen_trie_voted;
        case 26: return &f->ruleset_gen_slash_voted;
        case 27: return &f->ruleset_gen_gov_voted;
        default: return NULL;
    }
}

/* the generation under which the id's stateful rule judges a vote (its
 * "exactly the base generation" rule); ids with no such rule keep the
 * chain's own */
static uint32_t base_generation(uint8_t id, uint32_t real) {
    switch (id) {
        case 14: return NODUS_RT_GEN_EVM_BASE;
        case 18: return NODUS_RT_GEN_STORAGE_BASE;
        case 22: return NODUS_RT_GEN_ROOTS_BASE;
        case 24: return NODUS_RT_GEN_TRIE_BASE;
        case 26: return NODUS_RT_GEN_SLASH_BASE;
        case 27: return NODUS_RT_GEN_GOV_BASE;
        default: return real;
    }
}

/* Plan T-4, "a vote for any switch id refused (single use)", on the
 * late-born chain. Every verdict is printed before any assertion can stop
 * the run, so one failing id does not hide the others. Run LAST: CHECK
 * latches g_fail and every later OK() would bail. */
static int test_t4_single_use(void) {
    printf("§6 T-4 a vote for each switch id on a late-born chain\n");
    v2x_chain_t c;
    v2x_cfgbox_t box;
    CHECK(born_box(&box, 0x00, NULL, 0) == 0, "fixture");
    OK();
    CHECK(v2x_chain_open_cfg(&c, "single", &box) == 0, "derive and open");
    OK();
    const nodus_v2_gen_config_t *cfg = c.box.cfg;
    /* a vote at height h for effective h + 7: neither effective nor
     * effective - 1 is an epoch boundary (E >= 15), effective is >= 257
     * blocks past the first height (param 14's window), valid_before is
     * ahead of both. The rules are pure over (facts, these numbers). */
    const uint64_t h = 40 * E_LEN + 5;
    const uint64_t eff = h + 7, signed_at = h, vb = eff + 1000, nonce = 1;

    nodus_cc_state_facts_t real;
    CHECK(derive_facts(c.w, h, &real) == 0, "the facts read from the chain");
    OK();
    CHECK(real.judging_generation == BORN,
          "the SYSTEM registry judges at generation 8");
    CHECK(real.hf2_active == 1 && real.hf3_active == 1,
          "the document's param 7 / 8 rows are in force at the vote height");
    uint64_t act = 99;
    CHECK(nodus_chain_config_gov_activation(c.w, &act) == 0 && act == 0,
          "A(HF-11), the param-27 row's effective, is 0 on a late-born "
          "chain (every row is effective at 0)");
    OK();

    /* controls: the same bounds and facts admit a vote that is not a switch
     * id, so a refusal below is about the id and not about the numbers */
    {
        const uint64_t v25 = doc_param(cfg, (uint8_t)DNAC_CFG_STORAGE_COPIES);
        CHECK(v25 != UINT64_MAX, "the document carries the governed row 25");
        CHECK(nodus_gov_propose_rules((uint8_t)DNAC_CFG_STORAGE_COPIES, v25,
                                      signed_at, vb, eff, nonce, &real, 0)
              == 0, "control: GOV_PROPOSE admits an in-range vote for "
              "governed id 25 under these numbers");
        CHECK(nodus_chain_config_stateful_rules_ex(
                  (uint8_t)DNAC_CFG_STORAGE_COPIES, eff, &real) == 0,
              "control: the stateful rules admit governed id 25");
        CHECK(nodus_cc_transition_rules((uint8_t)DNAC_CFG_STORAGE_COPIES,
                                        real.judging_generation, h, act, eff)
              != 0, "the committee path's transition gate refuses even the "
              "governed id 25 while A(HF-11) is 0 "
              "(nodus_witness_chain_config.c:1768)");
    }

    for (size_t i = 0; i < sizeof(SWITCH_IDS); i++) {
        const uint8_t id = SWITCH_IDS[i];
        const uint64_t v = doc_param(cfg, id);
        char msg[160];
        uint64_t rows = 0;
        int have_rows = nodus_chain_config_id_rows(c.w, id, &rows);

        /* stake governance: the full scalar + stateful branch of a DEFINED
         * id (nodus_witness_chain_config.c:1668-1683) */
        int gp = nodus_gov_propose_rules(id, v, signed_at, vb, eff, nonce,
                                         &real, rows);
        /* committee path: the transition gate, then the stateful rules */
        int tg = nodus_cc_transition_rules(id, real.judging_generation, h,
                                           act, eff);
        int tg_ctl = nodus_cc_transition_rules(id, real.judging_generation,
                                               h, 1, eff);
        int st = nodus_chain_config_stateful_rules_ex(id, eff, &real);
        /* rule (a) isolated: the id's own base generation, every other
         * precondition met, the single-use fact as read from the chain —
         * then cleared */
        nodus_cc_state_facts_t iso = real;
        iso.judging_generation = base_generation(id, real.judging_generation);
        iso.hf2_active = iso.hf3_active = iso.gas_price_on = 1;
        iso.chain_initial_height = 1;
        uint8_t *vf = voted_field(&iso, id);
        int fact = vf ? (int)*vf : -1;
        int iso_real = nodus_chain_config_stateful_rules_ex(id, eff, &iso);
        int iso_ctl = iso_real;
        if (vf) {
            *vf = 0;
            iso_ctl = nodus_chain_config_stateful_rules_ex(id, eff, &iso);
        }
        printf("  id %2u: rows %llu | GOV_PROPOSE %2d | committee gate %2d "
               "(A=1: %2d) | stateful at gen 8 %2d | single use isolated "
               "%2d (fact %d), fact cleared %2d\n", (unsigned)id,
               (unsigned long long)rows, gp, tg, tg_ctl, st, iso_real, fact,
               iso_ctl);

        snprintf(msg, sizeof(msg), "id %u: exactly one committed row, "
                 "readable", (unsigned)id);
        CHECK(have_rows == 0 && rows == 1, msg);
        snprintf(msg, sizeof(msg), "id %u: defined by generation 8, so "
                 "GOV_PROPOSE judges it by the full scalar + stateful rules",
                 (unsigned)id);
        CHECK(nodus_cc_id_defined(id, real.judging_generation) == 1, msg);
        /* Ids 7 (HF2_ACTIVE), 8 (HF3_ACTIVE) and 17 (DELEGATE_NAME_REQUIRED)
         * carry NO single-use rule in source: 7 and 8 sit in the "no
         * stateful rule" group (nodus_witness_chain_config.c:1596-1599), 17
         * only needs generation >= 2 (:1570-1580); their scalar rules admit
         * exactly value 1 (:872-884). The plan's single-use evidence
         * (§2.2) covers the other eight ids only; plan T-4's "a vote for any
         * switch id refused" is corrected for these three (plan errata
         * 2026-12-12). What holds for them: a repeat vote can only carry 1,
         * an "off" value is refused, and the value in force (the only thing
         * the engine reads, nodus_witness_v2_apply.c:1106-1120, :1145-1159,
         * :1180-1194) is 1 before and after its effective height — a repeat
         * row changes no behaviour. */
        const int no_single_use = (id == 7 || id == 8 || id == 17);
        if (no_single_use) {
            snprintf(msg, sizeof(msg), "id %u: a repeat vote with value 1 "
                     "is admitted (no single-use rule for this id)",
                     (unsigned)id);
            CHECK(gp == 0 && st == 0 && v == 1, msg);
            snprintf(msg, sizeof(msg), "id %u: an \"off\" vote (value 0) is "
                     "refused by GOV_PROPOSE (scalar rule, one-way switch)",
                     (unsigned)id);
            CHECK(nodus_gov_propose_rules(id, 0, signed_at, vb, eff, nonce,
                                          &real, rows) != 0, msg);
            const uint64_t at[3] = { h, eff, eff + E_LEN };
            for (int k = 0; k < 3; k++) {
                uint64_t cur = 0;
                snprintf(msg, sizeof(msg), "id %u: value in force at height "
                         "%llu is 1 (a repeat row cannot change it)",
                         (unsigned)id, (unsigned long long)at[k]);
                CHECK(nodus_chain_config_get_u64(c.w, id, at[k], 0, &cur)
                      == 0 && cur == 1, msg);
            }
            snprintf(msg, sizeof(msg), "id %u: the committee path refuses at "
                     "the transition gate (A == 0, chain_config.c:1768), and "
                     "admits it with A == 1", (unsigned)id);
            CHECK(tg != 0 && tg_ctl == 0, msg);
            continue;
        }
        snprintf(msg, sizeof(msg), "id %u: GOV_PROPOSE refuses a vote "
                 "(single use)", (unsigned)id);
        CHECK(gp != 0, msg);
        snprintf(msg, sizeof(msg), "id %u: the committee path refuses at "
                 "the transition gate (A == 0, chain_config.c:1768), and "
                 "admits it with A == 1", (unsigned)id);
        CHECK(tg != 0 && tg_ctl == 0, msg);
        snprintf(msg, sizeof(msg), "id %u: the committee path's stateful "
                 "rules refuse a vote (single use)", (unsigned)id);
        CHECK(st != 0, msg);
        snprintf(msg, sizeof(msg), "id %u: rule (a) isolated at the id's "
                 "base generation refuses (single use)", (unsigned)id);
        CHECK(iso_real != 0, msg);
        if (vf) {
            snprintf(msg, sizeof(msg), "id %u: the single-use fact read "
                     "from the chain is 1", (unsigned)id);
            CHECK(fact == 1, msg);
            snprintf(msg, sizeof(msg), "id %u: control — the same facts "
                     "with the single-use fact cleared are admitted, so the "
                     "refusal above is rule (a) alone", (unsigned)id);
            CHECK(iso_ctl == 0, msg);
        }
    }
    v2x_chain_close(&c);
    OK();
    printf("  ok\n");
    return 0;
}

int main(void) {
    printf("=== mainnet genesis WP-2 / WP-4: a chain born at generation "
           "%u ===\n\n", (unsigned)BORN);
    /* a build whose economic constants have no D7 / D8 literal cannot fill
     * a version-7 document: SKIP loudly, never pass */
    {
        v2x_cfgbox_t probe;
        if (born_box(&probe, 0x00, NULL, 0) != 0) {
            fprintf(stderr, "SKIPPED: this build cannot build a version-7 "
                    "document (D7 / D8 literals exist only for "
                    "DNAC_EPOCH_LENGTH 720 / 15 / 30 and "
                    "DNAC_GOV_WINDOW_BLOCKS 17280 / 45) — NO COVERAGE\n");
            return 77;
        }
        v2x_cfg_free(&probe);
    }
    if (test_t3_determinism()) return 1;
    if (test_t4_t6_engine())   return 1;
    if (test_t7b_powers())     return 1;
    if (test_t7a_initchain())  return 1;
    if (test_t8_refusals())    return 1;
    if (test_t8_app_hash_under_a()) return 1;
    if (test_t4_single_use())  return 1;     /* LAST: prints every verdict */
    if (g_fail) return 1;
    printf("\nALL GENESIS-BORN TESTS PASSED (%d checks)\n", g_checks);
    return 0;
}
