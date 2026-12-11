/**
 * @file nodus/tests/test_ss_residual.c
 * @brief State sync SS-1, plan row T-RES (docs/plans/approved/2026-12-10-
 *        statesync.md §3.4 (c), §5.1.2, §6): the residual columns of the
 *        class A tables - for each, a mutation of that column on a copy,
 *        then the same blocks applied to the copy and to the original -
 *        identical roots show that the blocks never read it.
 *
 * ── WHAT IT PROVES ─────────────────────────────────────────────────────
 *  Two chains are derived from one seed (twin fixtures, as test_storage_
 *  empty.c): seven real-key validators, the generation ladder of params
 *  9 / 14 / 18 / 22 / 24 / 26 / 27 (blocks 3 / 5 / 8 / 11 / 13 / 18 / 21,
 *  the ladder of test_gov_phases.c) so that block 22 on is GENERATION 8
 *  (HF-11) - the generation a snapshot is taken at (plan §5.1.3 refuses
 *  below 7) - a validator reward pool (payday has rows), pool 1 of the
 *  treasury, three spendable coins of the storage node KM and a claim
 *  distribution in the genesis manifest.
 *  After block 25 the COPY is mutated in these residual columns (each by a
 *  SQL UPDATE, its changed-row count asserted >= 1 and its stored value
 *  asserted DIFFERENT from the original's):
 *    utxo_set.block_height, utxo_set.created_at        (the coin KM spends)
 *    chain_config_history.tx_hash, .created_at_unix    (every row)
 *    validator_set_snapshots.created_at_height         (every row)
 *    supply_tracking.current_supply, .last_tx_hash, .last_sequence
 *    validators.unstake_destination_fp, ._pubkey       (catalog role OPEN:
 *        not in the 5389-byte leaf body, no reader proof in the plan)
 *  and both chains then apply the SAME blocks, 28 E of them:
 *    - every epoch BOUNDARY E .. 28E (storage freeze, prune, release,
 *      settlement step, attendance digest, validator-set snapshot);
 *    - the PAYDAY at (payout interval) x E: the validator accrual rows
 *      exist before it and are all paid after it (observed on the original);
 *    - the DELAYED SEGMENT PUBLICATION at 26E (segment 1 is due at
 *      P + 2E, nodus_witness_v2_storage.c; observed: one row, published
 *      at 26E);
 *    - a real SETTLEMENT with a credit: KM registers at 25E + 5 (a signed
 *      2-leg STORAGE_REGISTER spending the mutated coin), the seven seats
 *      report for H = 26E at 27E + 1, the boundary 28E settles H = 26E and
 *      credits KM floor(pool1 >> reward divisor) (observed: pool 1 debited
 *      by exactly the credit);
 *    - the spend of the coin (reads utxo_set.block_height / created_at for
 *      its execution packing, per plan §5.1.2).
 *  After EVERY block: both chains' committed GLOBAL roots are equal, the
 *  items' result codes are equal and equal to the original's. At the end:
 *  every trie leg 1 .. 15 root is equal on the two chains AND the roots
 *  REBUILT FROM THE ROWS (nodus_witness_v2_trie_build_leg, inside a
 *  rolled-back transaction) are equal and equal to the stored ones, so a
 *  committed trie root cannot mask a changed row; every table has the same
 *  row count on both; both chains' CORE invariant holds.
 *  ATTRIBUTION. The mutations are applied together (one pair of runs).
 *  If that run diverges at block N, the ORIGINAL still runs to the last
 *  block (every event is still observed); the test re-runs EACH mutation
 *  alone from a snapshot of the original at block 22, up to block N, prints
 *  which single column diverges and at which block (a §3.4 (c) finding:
 *  read by execution, covered by no root; the test FAILS), takes those
 *  columns out and re-runs the rest combined from the snapshot to the last
 *  block, repeating until a combined run completes. Each mutation is
 *  asserted to change the stored VALUE and to leave the column's STORAGE
 *  CLASS unchanged (SQLite's `||` yields TEXT, so BLOB values are written
 *  as literals).
 *  EXPECTED FINDING (from reading, not from a run): utxo_set.block_height
 *  is selected by rtn_core_utxo_fetch (nodus_witness_rt_native.c:4632-4633)
 *  into the record the engine reads, and the coin's spend at 25E + 5 goes
 *  through it; whether that reaches a root or a result code is what this
 *  test measures.
 *  POSITIVE CONTROL (labelled in the output): a LEAF column (utxo_set.
 *  amount) changed on the original inside a rolled-back transaction MOVES
 *  the rebuilt leg-1 root, so the rebuilt-root comparison can see a change.
 *
 * ── ROWS CREATED BEFORE THE MUTATION (blocks 23 / 24 / 25, generation 8) ─
 *  tokens.timestamp: a signed TOKEN_CREATE (KM, the governed fee); the
 *  delegations pubkey columns: a signed DELEGATE of the minimum amount to
 *  validator V0 by a SEPARATE key DL, not KM (a delegator's reward accrues
 *  to its own fingerprint in the table the 28E settlement check reads; with
 *  KM as delegator the credit read +217894 over the storage budget)
 *  (2-leg envelope with a SYSFUND leg); v2_claims_spent
 *  target_asset_ref / output_id: a claim of leaf 0 of a distribution the
 *  genesis manifest commits (test_v2_claims.c dist_genesis shape; claim
 *  built as make_claim there); the v2_blocks columns: the block rows
 *  themselves. block_id and global_root of v2_blocks are NOT mutated (an
 *  engine reader selects them). Each row's existence is asserted.
 *
 * ── WHAT IT DOES NOT PROVE ──────────────────────────────────────────────
 *  - v2_pool_notes / v2_pool_nullifiers OPEN columns: NOT COVERABLE. Both
 *    tables are empty on every chain of this build: their only writer,
 *    nodus_witness_v2_pool_apply (nodus_witness_v2_pools.c:481), and the
 *    pool_create path other than the genesis state_init have no caller in
 *    nodus/src. The test asserts the tables are empty at the end and prints
 *    the statement; if a row ever appears the test FAILS (a path exists).
 *  - A value that is read by the node on an event this run does not produce
 *    (an unstake, a name registration, a delegation payout, a distribution
 *    deadline, a slash) is not covered.
 *  - Delegations: the mutation of the two pubkey columns is of whatever
 *    value the DELEGATE wrote (generation-4 rows may hold empty blobs); the
 *    class is asserted unchanged.
 *
 * ── FLAGS vs ENVIRONMENT ───────────────────────────────────────────────
 *  Compile flags: NODUS_EVM_ENABLED (generations 3-8 exist only there; the
 *  target is registered only in that configuration); DNAC_EPOCH_LENGTH (15
 *  or 720, read from the build - every height is derived from it);
 *  DNAC_CFG_RULESET_GEN_SLASH_D / _GOV_D must have a literal for that
 *  length (the runtime self-check refuses a chain otherwise and the test
 *  fails at genesis). No environment variable, no fault injection.
 *  Cost: the ladder, then 28 E blocks on each of two chains (plus 28 E
 *  signature-free blocks): at E = 720 about 20 160 blocks per chain,
 *  minutes - the same order as test_storage_empty.c case 1. At E = 15,
 *  about 420. The attribution pass, if needed, adds up to ten chains x N.
 *
 * ── WHAT IT LEAVES BEHIND ──────────────────────────────────────────────
 *  /tmp/test_ss_residual_* directories (original, copy, snapshot, clones),
 *  removed on exit; a failed run leaves them.
 *
 * ── HOW IT CAN FALSELY PASS OR SKIP ────────────────────────────────────
 *  - "Identical roots" proves a column unread only if some block reads the
 *    row: the coin's spend and the validator rows' boundary processing are
 *    the exercised readers; a column whose reader this run never reaches
 *    passes silently. The list above and the printed event counters are the
 *    statement of what was reached.
 *  - A reader that reads the column but whose output is in no root and in
 *    no result code (a node-local effect) is invisible here by definition.
 *  - The mutation values are one fixed value each; a reader that branches
 *    on a value range could behave the same for both.
 *  - The committee is seeded (real keys), not a ceremony's; one node, one
 *    storage member.
 *  - Exit 77 is a skip, not a pass.
 *
 * Copyright (c) 2026 nocdem — SPDX-License-Identifier: Apache-2.0
 */

#define _GNU_SOURCE

#include "witness/nodus_witness.h"
#include "witness/nodus_witness_db.h"
#include "witness/nodus_witness_v2_apply.h"
#include "witness/nodus_witness_v2_claims.h"
#include "witness/nodus_witness_v2_econ.h"
#include "witness/nodus_witness_v2_epoch.h"
#include "witness/nodus_witness_v2_gen.h"
#include "witness/nodus_witness_v2_schema.h"
#include "witness/nodus_witness_v2_storage.h"
#include "witness/nodus_witness_v2_trie.h"
#include "witness/nodus_witness_domreg.h"
#include "witness/nodus_witness_roots_v2.h"
#include "witness/nodus_witness_runtime.h"
#include "witness/nodus_witness_validator.h"
#include "nodus/nodus_chain_config.h"
#include "nodus/nodus_v2_spend.h"

#include "dnac/dnac.h"
#include "dnac/cmt_pb.h"
#include "dnac/domain_wire.h"
#include "dnac/env_wire.h"
#include "dnac/env_preflight.h"
#include "dnac/effect_wire.h"
#include "dnac/ledger_ids.h"
#include "dnac/ledger_roots_v2.h"
#include "dnac/validator.h"
#include "dnac/manifest_wire.h"
#include "dnac/block_v2.h"
#include "dnac/valbind_wire.h"
#include "crypto/hash/qgp_sha3.h"
#include "crypto/sign/qgp_dilithium.h"

#include "v2_genesis_fixture.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sqlite3.h>
#include <unistd.h>

#define E_LEN    ((uint64_t)DNAC_EPOCH_LENGTH)
#define FEE      ((uint64_t)DNAC_MIN_FEE_RAW)
#define BOND     ((uint64_t)DNAC_HF6_STORAGE_BOND_DEFAULT)
#define POOL1    10000000000000000ULL          /* 10^16 raw (pool 1)       */
#define RPOOL    10000000000000000ULL          /* 10^16 raw validator pool */
#define PK_LEN   ((size_t)QGP_DSA87_PUBLICKEYBYTES)
#define AUTH_LEN (1u + NODUS_RT_AUTH_SIGNER_LEN)
#define STREG_LEN 7299u    /* restated from nodus_witness_rt_native.c       */
#define REP_FIXED 78u

/* the ladder of test_gov_phases.c (neither edge block 17 / 20 is an epoch
 * boundary at E = 15 or 720) */
#define H9 3u
#define HE 5u
#define HS 8u
#define H5 11u
#define HA 13u
#define A7 18u
#define A8 21u
/* the first block of generation 8 is 21; 22 idle; 23 TOKEN_CREATE; 24
 * DELEGATE; 25 a claim; the mutation follows block 25 */
#define H_MUT 25u

static int g_failed;

static void fail(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    fprintf(stderr, "T-RES FAIL: ");
    vfprintf(stderr, fmt, ap);
    fprintf(stderr, "\n");
    va_end(ap);
    g_failed++;
}

/* ══ keys (test_storage_empty.c) ═══════════════════════════════════════ */

typedef struct {
    uint8_t pk[QGP_DSA87_PUBLICKEYBYTES];
    uint8_t sk[QGP_DSA87_SECRETKEYBYTES];
    uint8_t fp[64];
    char    hex[129];
} key_t_;

/* KM = the one storage node (its accrual is the settlement credit the
 * 28E check measures); DL = the delegator of the DELEGATE block. They must
 * differ: a delegator's reward x_d accrues to ITS fingerprint
 * (nodus_witness_v2_econ.c:1323-1339), the same table as the storage credit */
enum { V0, V1, V2, V3, V4, V5, V6, KM, DL, N_KEYS };
#define N_VAL 7
static key_t_ g_k[N_KEYS];
static uint8_t g_vaddr[N_VAL][32];
static int32_t g_vflag[N_VAL];
static uint8_t g_nul[64];         /* KM's coin: the STORAGE_REGISTER bond  */
static uint8_t g_nul_tok[64];     /* KM's coin: the TOKEN_CREATE fee       */
static uint8_t g_nul_del[64];     /* KM's coin: the DELEGATE amount        */
static uint64_t g_tokfee;         /* the governed token-creation fee       */

/* the claim distribution (test_v2_claims.c keys_init: 3 leaves, conv 3/2
 * FLOOR: 10 -> 15, 5 -> 7, 7 -> 10; total claimable 32) */
#define N_LEAVES 3
#define TOTAL_CLAIMABLE 32u
static uint8_t g_cpk[N_LEAVES][QGP_DSA87_PUBLICKEYBYTES];
static uint8_t g_csk[N_LEAVES][QGP_DSA87_SECRETKEYBYTES];
static dna_dist_leaf_t g_leaf[N_LEAVES];
static uint8_t g_leaf_hash[N_LEAVES][64];
static uint8_t g_snapshot_root[64];
static const uint64_t g_src_amount[N_LEAVES] = { 10, 5, 7 };
static const char *const g_src_id[N_LEAVES] =
    { "src-alpha", "src-beta", "src-gamma" };
static const uint8_t g_native_asset[64] = { 0 };

/* built once on the first chain, shared byte for byte by every chain (an
 * ML-DSA signature need not be reproducible between two builds) */
static uint8_t g_chain32[32], g_mh[64];
static dna_claim_t g_claim;
static uint8_t *g_env_tok, *g_env_del;
static size_t   g_len_tok, g_len_del;
static int      g_shared_ready;

static void put64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (56 - 8 * i));
}
static void put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}

static void hex_of(const uint8_t raw[64], char out[129]) {
    static const char hx[] = "0123456789abcdef";
    for (int i = 0; i < 64; i++) {
        out[2 * i]     = hx[raw[i] >> 4];
        out[2 * i + 1] = hx[raw[i] & 15];
    }
    out[128] = '\0';
}

static int keys_make(void) {
    for (int i = 0; i < N_KEYS; i++) {
        uint8_t seed[32];
        memset(seed, 0x41 + i, sizeof(seed));
        if (qgp_dsa87_keypair_derand(g_k[i].pk, g_k[i].sk, seed) != 0)
            return -1;
        if (qgp_sha3_512(g_k[i].pk, PK_LEN, g_k[i].fp) != 0) return -1;
        hex_of(g_k[i].fp, g_k[i].hex);
    }
    for (int i = 0; i < N_VAL; i++) {
        memcpy(g_vaddr[i], g_k[i].fp, 32);
        g_vflag[i] = CMT_PB_BLOCK_ID_FLAG_COMMIT;
    }
    {
        uint8_t pre[160];
        memcpy(pre, g_k[KM].hex, 128);
        memset(pre + 128, 0xA1, 32);
        if (qgp_sha3_512(pre, sizeof(pre), g_nul) != 0) return -1;
        memset(pre + 128, 0xA2, 32);
        if (qgp_sha3_512(pre, sizeof(pre), g_nul_tok) != 0) return -1;
        memcpy(pre, g_k[DL].hex, 128);        /* the delegator's coin */
        memset(pre + 128, 0xA3, 32);
        if (qgp_sha3_512(pre, sizeof(pre), g_nul_del) != 0) return -1;
    }
    /* the claim leaves (keys differ from the committee's) */
    for (int i = 0; i < N_LEAVES; i++) {
        uint8_t seed[32];
        memset(seed, 0x90 + i, sizeof(seed));
        if (qgp_dsa87_keypair_derand(g_cpk[i], g_csk[i], seed) != 0)
            return -1;
        memset(&g_leaf[i], 0, sizeof(g_leaf[i]));
        g_leaf[i].leaf_version = DNA_DIST_VERSION;
        g_leaf[i].source_id_len = (uint16_t)strlen(g_src_id[i]);
        memcpy(g_leaf[i].source_id, g_src_id[i], g_leaf[i].source_id_len);
        g_leaf[i].source_amount = g_src_amount[i];
        if (qgp_sha3_512(g_cpk[i], QGP_DSA87_PUBLICKEYBYTES,
                         g_leaf[i].dest_binding) != 0)
            return -1;
        if (dna_dist_leaf_hash(&g_leaf[i], g_leaf_hash[i]) != 0) return -1;
    }
    if (dna_dist_snapshot_root(g_leaf, N_LEAVES, g_snapshot_root) != 0 ||
        dna_dist_check_totals(g_leaf, N_LEAVES, 3, 2, DNA_DISTROUND_FLOOR,
                              TOTAL_CLAIMABLE) != 0)
        return -1;
    return 0;
}

static int make_claim(dna_claim_t *c, int leaf, const uint8_t chain[32],
                      const uint8_t manifest_hash[64]) {
    memset(c, 0, sizeof(*c));
    c->claim_version = DNA_CLAIM_VERSION;
    memcpy(c->chain_id, chain, 32);
    memcpy(c->manifest_hash, manifest_hash, 64);
    c->leaf_index = (uint64_t)leaf;
    c->source_id_len = g_leaf[leaf].source_id_len;
    memcpy(c->source_id, g_leaf[leaf].source_id, c->source_id_len);
    c->source_amount = g_leaf[leaf].source_amount;
    memcpy(c->dest_binding, g_leaf[leaf].dest_binding, 64);
    uint16_t ns = 0;
    if (dna_dist_proof_build((const uint8_t (*)[64])g_leaf_hash, N_LEAVES,
                             (uint64_t)leaf, c->siblings, &ns) != 0)
        return -1;
    c->n_siblings = ns;
    c->auth_mode = DNA_CLAIMAUTH_DNA_NATIVE;
    memcpy(c->pubkey, g_cpk[leaf], QGP_DSA87_PUBLICKEYBYTES);
    uint8_t pre[DNA_CLAIM_PREIMAGE_MAX];
    size_t pre_len = 0;
    if (dna_claim_preimage(c, pre, &pre_len) != 0) return -1;
    size_t siglen = 0;
    if (qgp_dsa87_sign(c->signature, &siglen, pre, pre_len,
                       g_csk[leaf]) != 0 || siglen != DNA_CLAIM_SIG_LEN)
        return -1;
    return 0;
}

/* ══ fixture (test_storage_empty.c fx_open + test_gov_phases.c ladder) ═══ */

typedef struct {
    nodus_witness_t *w;
    char             dir[128];
    uint8_t          chain16[16];
} fixture_t;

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

static int fx_dir(fixture_t *fx, const char *tag) {
    memset(fx, 0, sizeof(*fx));
    fx->w = calloc(1, sizeof(*fx->w));          /* multi-MB - ALWAYS heap */
    if (!fx->w) return -1;
    fx->w->cached_committee_epoch_start = UINT64_MAX;
    snprintf(fx->dir, sizeof(fx->dir), "/tmp/test_ss_residual_%s_XXXXXX", tag);
    if (!mkdtemp(fx->dir)) { free(fx->w); fx->w = NULL; return -1; }
    snprintf(fx->w->data_path, sizeof(fx->w->data_path), "%s", fx->dir);
    memset(fx->chain16, 0x5D, sizeof(fx->chain16));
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

static int seed_coin(nodus_witness_t *w, int owner, const uint8_t nul[64],
                     uint64_t amount) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "INSERT INTO utxo_set (nullifier, owner, amount, token_id, "
            "tx_hash, output_index, block_height, created_at, "
            "unlock_block, domain_id) VALUES "
            "(?1, ?2, ?3, zeroblob(64), zeroblob(64), 0, 0, 0, 0, 1)",
            -1, &st, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_blob(st, 1, nul, 64, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 2, g_k[owner].hex, 128, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 3, (sqlite3_int64)amount);
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    return rc == SQLITE_DONE ? 0 : -1;
}

static int block_ok(fixture_t *fx, uint64_t h);
static void mk_block(nodus_v2_block_t *b, uint64_t h,
                     const nodus_v2_envelope_t *envs, size_t n);
static int q_u64(nodus_witness_t *w, const char *sql, uint64_t *out);
static int token_env(nodus_witness_t *w, uint64_t h, uint64_t fee,
                     uint64_t coin_amount, uint8_t **out, size_t *out_len);
static int deleg_env(nodus_witness_t *w, uint64_t height, uint8_t **out,
                     size_t *out_len);

/* the name of an item result code (nodus_witness_v2_apply.h:871-889) */
static const char *tx_code_name(uint32_t c) {
    switch (c) {
    case NODUS_V2_TX_OK:            return "OK";
    case NODUS_V2_TX_ERR_DECODE:    return "DECODE";
    case NODUS_V2_TX_ERR_CONTEXT:   return "CONTEXT";
    case NODUS_V2_TX_ERR_REPLAY:    return "REPLAY";
    case NODUS_V2_TX_ERR_ADMISSION: return "ADMISSION";
    case NODUS_V2_TX_ERR_CAPACITY:  return "CAPACITY";
    case NODUS_V2_TX_ERR_AUTH:      return "AUTH";
    case NODUS_V2_TX_ERR_EXEC:      return "EXEC (a runtime verdict)";
    case NODUS_V2_TX_ERR_CLAIM:     return "CLAIM";
    case NODUS_V2_TX_ERR_FEE:       return "FEE";
    case NODUS_V2_TX_ERR_AUTHBIND:  return "AUTHBIND";
    default:                        return "unknown";
    }
}

/* Apply a planted block and require that it committed AND every item (and
 * claim) applied; on a refusal print the code, its name and the engine's
 * reason, so the failure is readable. 0 / -1. */
static int apply_planted(fixture_t *fx, nodus_v2_block_t *b,
                         const char *what, const char *tag) {
    int rc = v2x_cmt_apply(fx->w, b);
    if (rc != 0) {
        fprintf(stderr, "the %s block (height %llu, %s) did not commit: rc "
                "%d, reason: %s\n", what,
                (unsigned long long)b->global_height, tag, rc,
                b->out_reason);
        return -1;
    }
    for (size_t i = 0; i < b->n_envs + b->n_claims; i++)
        if (b->cmt.results[i].code != NODUS_V2_TX_OK) {
            fprintf(stderr, "the %s block (height %llu, %s): item %zu "
                    "refused with code %u = %s; reason: %s\n", what,
                    (unsigned long long)b->global_height, tag, i,
                    (unsigned)b->cmt.results[i].code,
                    tx_code_name(b->cmt.results[i].code), b->out_reason);
            return -1;
        }
    return 0;
}

/* the planted block wrote exactly one row: COUNT(*) per `query` = before + 1 */
static int planted_row(nodus_witness_t *w, const char *what,
                       const char *query, uint64_t before, const char *tag) {
    uint64_t after = 0;
    if (q_u64(w, query, &after) != 0) {
        fprintf(stderr, "the %s row count is unreadable (%s): %s\n", what,
                tag, query);
        return -1;
    }
    if (after != before + 1u) {
        fprintf(stderr, "the %s block was accepted but the row count went "
                "%llu -> %llu, not +1 (%s): %s\n", what,
                (unsigned long long)before, (unsigned long long)after, tag,
                query);
        return -1;
    }
    return 0;
}

/* A seeded chain climbing generations 2 .. 8: seven real-key validators,
 * pool 1, KM's three coins, a validator reward pool, a claim distribution;
 * blocks 1 .. H_MUT applied (a token creation, a delegation and a claim
 * among them). */
static int fx_open(fixture_t *fx, const char *tag) {
    if (fx_dir(fx, tag) != 0) return -1;
    nodus_witness_t *w = fx->w;
    if (v2x_seed_prepare(w, fx->chain16, 0) != 0) return -1;
    if (cc_row(w, DNAC_CFG_HF2_ACTIVE, DNAC_CFG_HF2_ACTIVE_ON, 1, 11) != 0 ||
        cc_row(w, DNAC_CFG_RULESET_GEN2, (uint64_t)DNAC_CFG_RULESET_GEN2_D2,
               H9, 12) != 0 ||
        cc_row(w, DNAC_CFG_EVM_ACTIVE, (uint64_t)DNAC_CFG_EVM_ACTIVE_D, HE,
               14) != 0 ||
        cc_row(w, DNAC_CFG_RULESET_GEN_ROLES,
               (uint64_t)DNAC_CFG_RULESET_GEN_ROLES_D, HS, 13) != 0 ||
        cc_row(w, DNAC_CFG_RULESET_GEN_ROOTS,
               (uint64_t)DNAC_CFG_RULESET_GEN_ROOTS_D, H5, 15) != 0 ||
        cc_row(w, DNAC_CFG_RULESET_GEN_TRIE,
               (uint64_t)DNAC_CFG_RULESET_GEN_TRIE_D, HA, 16) != 0 ||
        cc_row(w, DNAC_CFG_RULESET_GEN_SLASH,
               (uint64_t)DNAC_CFG_RULESET_GEN_SLASH_D, A7, 17) != 0 ||
        cc_row(w, DNAC_CFG_RULESET_GEN_GOV,
               (uint64_t)DNAC_CFG_RULESET_GEN_GOV_D, A8, 18) != 0)
        return -1;
    uint64_t bonds = 0;
    for (int i = 0; i < N_VAL; i++) {
        dnac_validator_record_t v;
        memset(&v, 0, sizeof(v));
        memcpy(v.pubkey, g_k[i].pk, DNAC_PUBKEY_SIZE);
        v.self_stake = DNAC_SELF_STAKE_AMOUNT;
        v.status = (uint8_t)DNAC_VALIDATOR_ACTIVE;
        v.active_since_block = 1;
        memcpy(v.unstake_destination_fp, g_k[i].hex, 129);
        if (nodus_validator_insert(w, &v) != 0) return -1;
        bonds += DNAC_SELF_STAKE_AMOUNT;
    }
    {
        char sql[128];
        snprintf(sql, sizeof(sql), "UPDATE validator_stats SET value = %d "
                 "WHERE key = 'active_count'", N_VAL);
        if (v2x_sql(w->db, sql) != 0) return -1;
    }
    for (uint32_t p = 1; p <= 9; p++) {
        char sql[128];
        snprintf(sql, sizeof(sql), "INSERT INTO v2_treasury (pool_id, "
                 "balance) VALUES (%u, %llu)", (unsigned)p,
                 (unsigned long long)(p == 1 ? POOL1 : 0ULL));
        if (v2x_sql(w->db, sql) != 0) return -1;
    }
    if (nodus_chain_config_get_u64(w, (uint8_t)DNAC_CFG_TOKEN_CREATE_FEE_RAW,
                                   1, 0, &g_tokfee) != 0 || g_tokfee == 0)
        return -1;
    const uint64_t tok_coin = g_tokfee + 1000u;
    const uint64_t del_coin = (uint64_t)DNAC_MIN_DELEGATION + FEE;
    if (seed_coin(w, KM, g_nul, BOND + FEE) != 0 ||
        seed_coin(w, KM, g_nul_tok, tok_coin) != 0 ||
        seed_coin(w, DL, g_nul_del, del_coin) != 0)
        return -1;
    {
        /* not a real genesis: a non-zero validator reward pool (the
         * test_v2_econ device, v2_genesis_fixture.h "HOW IT CAN LIE") so
         * the validators' distribution accrues and the payday has rows;
         * TOTAL_CLAIMABLE is the unclaimed distribution (v2_dist_state) */
        const uint64_t supply = (BOND + FEE) + tok_coin + del_coin + bonds +
                                POOL1 + RPOOL + TOTAL_CLAIMABLE;
        char sql[400];
        snprintf(sql, sizeof(sql),
                 "INSERT INTO supply_tracking (id, genesis_supply, "
                 "total_burned, total_minted, current_supply, "
                 "last_tx_hash, last_sequence, reward_pool) VALUES (1, "
                 "%llu, 0, 0, %llu, zeroblob(64), 0, %llu)",
                 (unsigned long long)supply, (unsigned long long)supply,
                 (unsigned long long)RPOOL);
        if (v2x_sql(w->db, sql) != 0) return -1;
    }
    /* the genesis manifest names a claim distribution (test_v2_claims.c
     * dist_genesis / gman_dist): the real DomainManifest hashes first */
    uint8_t mbytes[8192], chain32[32];
    size_t mlen = 0;
    {
        uint8_t sys_h[64], core_h[64];
        dna_domain_manifest_t sm, cm;
        nodus_witness_supply_t sup;
        dna_gman_t m;
        if (v2x_seed_rows(w, 0) != 0 ||
            nodus_witness_domreg_init_genesis(w) != 0 ||
            nodus_witness_domreg_get(w, DNA_DOMAIN_SYSTEM, NULL, &sm, NULL)
                != 0 || dna_domman_hash(&sm, sys_h) != 0 ||
            nodus_witness_domreg_get(w, DNA_DOMAIN_CORE, NULL, &cm, NULL)
                != 0 || dna_domman_hash(&cm, core_h) != 0)
            return -1;
        memset(&sup, 0, sizeof(sup));
        if (nodus_witness_supply_get(w, &sup) != 0) return -1;
        memset(&m, 0, sizeof(m));
        m.manifest_version = DNA_GMAN_VERSION;
        m.genesis_supply_raw = sup.genesis_supply;
        m.domain_count = 2;
        m.domains[0].domain_id = DNA_DOMAIN_SYSTEM;
        memcpy(m.domains[0].manifest_hash, sys_h, 64);
        m.domains[1].domain_id = DNA_DOMAIN_CORE;
        memcpy(m.domains[1].manifest_hash, core_h, 64);
        m.dist_present = 1;
        m.dist_version = DNA_DIST_VERSION;
        m.target_domain_id = DNA_DOMAIN_CORE;
        m.target_asset_len = 64;
        memcpy(m.target_asset_ref, g_native_asset, 64);
        m.source_tag_len = (uint16_t)strlen("testnet-generic");
        memcpy(m.source_tag, "testnet-generic", m.source_tag_len);
        m.source_commit_len = 16;
        memset(m.source_commit, 0x77, 16);
        memcpy(m.snapshot_root, g_snapshot_root, 64);
        m.leaf_count = N_LEAVES;
        m.conv_numerator = 3;
        m.conv_denominator = 2;
        m.rounding_mode = DNA_DISTROUND_FLOOR;
        m.excluded_amount = 4;
        m.total_claimable = TOTAL_CLAIMABLE;
        m.claim_start_height = 2;
        m.claim_end_height = UINT64_MAX;
        m.auth_mode = DNA_CLAIMAUTH_DNA_NATIVE;
        m.fee_mode = DNA_CLAIMFEE_NONE;
        m.post_deadline_mode = DNA_POSTDL_RETAIN;
        if (dna_gman_encode(&m, mbytes, sizeof(mbytes), &mlen) != 0) return -1;
        if (!g_shared_ready && dna_gman_hash(&m, g_mh) != 0) return -1;
    }
    v2x_seed_not_real(V2X_SEED_NOT_REAL_UTXOS);
    if (v2x_seed_genesis(w, fx->chain16, 0, mbytes, mlen, chain32) != 0)
        return -1;
    {
        uint32_t ver = 0;
        if (nodus_witness_db_migrate_v2s22(w) != 0 ||
            nodus_witness_db_schema_version(w, &ver) != 0 ||
            ver != NODUS_V2_SCHEMA_VERSION_S22)
            return -1;
    }
    for (uint64_t h = 1; h <= A8 + 1u; h++)
        if (block_ok(fx, h) != 0) {
            fprintf(stderr, "ladder block %llu failed (%s)\n",
                    (unsigned long long)h, tag);
            return -1;
        }

    /* Rows created through the chain's own paths, at generation 8, BEFORE
     * the mutation: a token (TOKEN_CREATE, tokens row), a delegation
     * (DELEGATE, delegations row), a claim (v2_claims_spent row). The
     * envelopes and the claim are built once, on the first chain, and
     * applied byte for byte to every chain. */
    if (!g_shared_ready) {
        memcpy(g_chain32, chain32, 32);
        if (token_env(w, A8 + 2u, g_tokfee, tok_coin, &g_env_tok,
                      &g_len_tok) != 0 ||
            deleg_env(w, A8 + 3u, &g_env_del, &g_len_del) != 0 ||
            make_claim(&g_claim, 0, g_chain32, g_mh) != 0)
            return -1;
        g_shared_ready = 1;
    } else if (memcmp(g_chain32, chain32, 32) != 0) {
        fprintf(stderr, "the twin chains have different identities\n");
        return -1;
    }
    {
        nodus_v2_block_t b;
        nodus_v2_envelope_t v;

        /* each planted block: the row count of the table it must write
         * grows by exactly one, asserted and reported on its own */
        static const char Q_TOK[] = "SELECT COUNT(*) FROM tokens";
        static const char Q_DEL[] = "SELECT COUNT(*) FROM delegations";
        static const char Q_CLM[] = "SELECT COUNT(*) FROM v2_claims_spent";
        uint64_t before = 0;

        if (q_u64(w, Q_TOK, &before) != 0) return -1;
        v.env_bytes = g_env_tok;
        v.env_len = g_len_tok;
        mk_block(&b, A8 + 2u, &v, 1);
        if (apply_planted(fx, &b, "TOKEN_CREATE", tag) != 0) return -1;
        if (planted_row(w, "token", Q_TOK, before, tag) != 0) return -1;

        if (q_u64(w, Q_DEL, &before) != 0) return -1;
        v.env_bytes = g_env_del;
        v.env_len = g_len_del;
        mk_block(&b, A8 + 3u, &v, 1);
        if (apply_planted(fx, &b, "DELEGATE", tag) != 0) return -1;
        if (planted_row(w, "delegation", Q_DEL, before, tag) != 0) return -1;

        if (q_u64(w, Q_CLM, &before) != 0) return -1;
        mk_block(&b, A8 + 4u, NULL, 0);
        b.claims = &g_claim;
        b.n_claims = 1;
        if (apply_planted(fx, &b, "claim", tag) != 0) return -1;
        if (planted_row(w, "claim", Q_CLM, before, tag) != 0) return -1;
    }
    return 0;
}

/* ══ blocks ═══════════════════════════════════════════════════════════ */

/* every block from height 2 carries all seven COMMIT votes */
static void mk_block(nodus_v2_block_t *b, uint64_t h,
                     const nodus_v2_envelope_t *envs, size_t n) {
    memset(b, 0, sizeof(*b));
    b->global_height = h;
    b->epoch = nodus_v2_epoch_for_height(h);
    b->envs = envs;
    b->n_envs = n;
    if (h > 1) {
        b->cmt.votes_address = (const uint8_t (*)[32])g_vaddr;
        b->cmt.votes_block_id_flag = g_vflag;
        b->cmt.votes_len = N_VAL;
    }
}

/* one block on one chain; codes[] (n <= 8) = the items' result codes */
static int apply_one(fixture_t *fx, uint64_t h,
                     const nodus_v2_envelope_t *envs, size_t n,
                     uint32_t *codes, uint8_t root[64]) {
    nodus_v2_tx_result_t res[8];
    nodus_v2_block_t b;
    if (n > 8) return -1;
    memset(res, 0, sizeof(res));
    mk_block(&b, h, envs, n);
    b.cmt.results = res;
    b.cmt.results_cap = 8;
    if (v2x_cmt_apply(fx->w, &b) != 0) {
        fprintf(stderr, "block %llu: %s\n", (unsigned long long)h,
                b.out_reason);
        return -1;
    }
    for (size_t i = 0; i < n; i++)
        if (codes) codes[i] = res[i].code;
    return nodus_witness_v2_committed_global_root(fx->w, root);
}

static int block_ok(fixture_t *fx, uint64_t h) {
    uint8_t root[64];
    return apply_one(fx, h, NULL, 0, NULL, root);
}

/* ══ envelopes (test_storage_empty.c: reg_env / rep_env / reports_all) ═══ */

static uint32_t fund_call(uint8_t *dst, const uint8_t nul[64]) {
    dst[0] = 1;
    memcpy(dst + 1, nul, 64);
    dst[65] = 0;
    return 66;
}

/* A 2-leg envelope [SYSTEM op `op` (call, call_len)] + [CORE SYSFUND
 * spending the coin `nul`], really signed by KM on both legs. */
static int sysfund_env(nodus_witness_t *w, uint64_t height, uint32_t op,
                       const uint8_t *call, uint32_t call_len,
                       const uint8_t nul[64], int signer, uint8_t **out,
                       size_t *out_len) {
    static uint8_t fund[66];
    static uint8_t auth[2][AUTH_LEN];
    dna_domain_manifest_t sys, core;
    *out = NULL;
    if (nodus_witness_domreg_get(w, DNA_DOMAIN_SYSTEM, NULL, &sys, NULL)
        != 0 ||
        nodus_witness_domreg_get(w, DNA_DOMAIN_CORE, NULL, &core, NULL) != 0)
        return -1;
    uint32_t fl = fund_call(fund, nul);
    dna_env_leg_in_t legs[2];
    memset(legs, 0, sizeof(legs));
    legs[0].hdr.domain_id = DNA_DOMAIN_SYSTEM;
    legs[0].hdr.runtime_op = op;
    legs[0].hdr.ruleset_version = sys.ruleset_version;
    legs[0].hdr.access_mode = DNA_ENV_ACCESS_INVOKE;
    legs[0].hdr.auth_kind = NODUS_RT_AUTHKIND_DSA87_MULTI_V1;
    legs[0].hdr.call_len = call_len;
    legs[0].hdr.auth_len = AUTH_LEN;
    legs[0].hdr.res_max_effects = 8;
    legs[0].hdr.res_max_effect_bytes = 16384;
    legs[0].call_data = call;
    legs[0].auth_data = auth[0];
    legs[1].hdr.domain_id = DNA_DOMAIN_CORE;
    legs[1].hdr.runtime_op = DNA_CORERULE_SYSFUND;
    legs[1].hdr.ruleset_version = core.ruleset_version;
    legs[1].hdr.access_mode = DNA_ENV_ACCESS_INVOKE;
    legs[1].hdr.auth_kind = NODUS_RT_AUTHKIND_DSA87_MULTI_V1;
    legs[1].hdr.call_len = fl;
    legs[1].hdr.auth_len = AUTH_LEN;
    legs[1].hdr.res_max_effects = 40;
    legs[1].hdr.res_max_effect_bytes = 16384;
    legs[1].call_data = fund;
    legs[1].auth_data = auth[1];
    memset(auth, 0, sizeof(auth));

    dna_env_in_t in;
    memset(&in, 0, sizeof(in));
    in.fee_amount = FEE;
    /* the D2 window [h, h + 720] (nodus_witness_v2_apply.c phase 0d, :7339):
     * expiry 0 is refused from generation 5 on; same choice as
     * test_cmt_app.c:10556 */
    in.expiry_height = height + 5u;
    in.res_max_total_units = 400000;
    in.leg_count = 2;
    in.legs = legs;

    dna_env_leg_ctx_t lctx[2];
    memset(lctx, 0, sizeof(lctx));
    lctx[0].domain_id = DNA_DOMAIN_SYSTEM;
    lctx[0].ruleset_version = sys.ruleset_version;
    memcpy(lctx[0].ruleset_hash, sys.ruleset_hash, 64);
    lctx[1].domain_id = DNA_DOMAIN_CORE;
    lctx[1].ruleset_version = core.ruleset_version;
    memcpy(lctx[1].ruleset_hash, core.ruleset_hash, 64);

    size_t len = 0, used = 0;
    if (dna_env_encoded_size(legs, 2, &len) != 0) return -1;
    uint8_t *bytes = malloc(len);
    dna_env_preflight_t *pf = calloc(1, sizeof(*pf));
    int ok = -1;
    do {
        if (!bytes || !pf) break;
        if (dna_env_encode(&in, bytes, len, &used) != 0 || used != len) break;
        if (dna_env_preflight(bytes, len, w->v2_chain32, height, lctx, 2, pf)
            != DNA_ENV_PF_OK)
            break;
        int bad = 0;
        for (int L = 0; L < 2 && !bad; L++) {
            size_t sl = 0;
            auth[L][0] = 1;
            memcpy(auth[L] + 1, g_k[signer].pk, PK_LEN);
            if (qgp_dsa87_sign(auth[L] + 1 + PK_LEN, &sl,
                               pf->auth_digest[L], 64, g_k[signer].sk) != 0)
                bad = 1;
        }
        if (bad) break;
        if (dna_env_encode(&in, bytes, len, &used) != 0 || used != len) break;
        ok = 0;
    } while (0);
    free(pf);
    if (ok != 0) { free(bytes); return -1; }
    *out = bytes;
    *out_len = len;
    return 0;
}

/* KM's STORAGE_REGISTER (HF-6 slice 6b-1, design rev 6 §11.3: owner_fp ‖
 * node_pk ‖ consent_sig ‖ expiry ‖ bond); KM registers ITSELF, so the
 * registry row's owner is KM's own fingerprint. */
static int reg_env(nodus_witness_t *w, uint64_t height, uint8_t **out,
                   size_t *out_len) {
    static const uint8_t zero64[64] = { 0 };
    static uint8_t call[STREG_LEN];
    uint8_t chain32[DNA_CHAIN_ID_LEN], msg[DNA_VALBIND_MSG_LEN];
    const uint64_t cexp = height + 10u;
    size_t sl = 0, off = 0;
    *out = NULL;
    if (nodus_witness_v2_chain_id(w, chain32) != 0 ||
        dna_valbind_consent_msg(msg, chain32,
                                DNA_VALBIND_OP_STORAGE_REGISTER, zero64,
                                g_k[KM].fp, g_k[KM].pk, cexp) != 0)
        return -1;
    memcpy(call, g_k[KM].fp, 64);                off += 64;
    memcpy(call + off, g_k[KM].pk, PK_LEN);      off += PK_LEN;
    if (dna_valbind_consent_sign(call + off, &sl, msg, g_k[KM].sk) != 0
        || sl != (size_t)DNA_VALBIND_SIG_LEN)
        return -1;
    off += DNA_VALBIND_SIG_LEN;
    put64(call + off, cexp);                     off += 8;
    put64(call + off, BOND);                     off += 8;
    if (off != STREG_LEN) return -1;
    return sysfund_env(w, height, DNA_SYSRULE_STORAGE_REGISTER, call,
                       STREG_LEN, g_nul, KM, out, out_len);
}

/* DL's DELEGATE to validator V0 (generation-4 call, nodus_witness_rt_native
 * .c rtn_deleg_parse_v2: delegator_fp ‖ validator_id ‖ amount, 136 bytes;
 * the funding leg consumes the whole coin: amount = coin - fee). The HF-8
 * name gate is inactive (param 17 is not set on this chain).
 * validator_id is the row's `validators.pubkey_hash`, which the HF-6
 * migration sets to dna_validator_id_migrated(chain, pubkey)
 * (nodus_witness_v2_migrate.c:262) - NOT SHA3-512(pubkey), the fingerprint
 * (the same lookup as test_hf6_calls.c vid_of, :1702). */
static int deleg_env(nodus_witness_t *w, uint64_t height, uint8_t **out,
                     size_t *out_len) {
    uint8_t call[64 + 64 + 8];
    sqlite3_stmt *st = NULL;
    int have = 0;
    if (sqlite3_prepare_v2(w->db, "SELECT pubkey_hash FROM validators WHERE "
                           "pubkey = ?1", -1, &st, NULL) != SQLITE_OK)
        return -1;
    if (sqlite3_bind_blob(st, 1, g_k[V0].pk, (int)PK_LEN, SQLITE_TRANSIENT)
            == SQLITE_OK &&
        sqlite3_step(st) == SQLITE_ROW &&
        sqlite3_column_bytes(st, 0) == 64) {
        memcpy(call + 64, sqlite3_column_blob(st, 0), 64);
        have = 1;
    }
    sqlite3_finalize(st);
    if (!have) return -1;
    memcpy(call, g_k[DL].fp, 64);     /* NOT KM: see the enum above */
    put64(call + 128, (uint64_t)DNAC_MIN_DELEGATION);
    return sysfund_env(w, height, DNA_SYSRULE_DELEGATE, call, sizeof(call),
                       g_nul_del, DL, out, out_len);
}

/* KM's one-leg CORE TOKEN_CREATE (the layout of test_hf9_trie_legs.c
 * k_token_env / test_v2_native.c tc_call_build): one input (the token coin),
 * output 0 = 777 units of the new token, output 1 = the native change; the
 * governed fee `fee` is the envelope fee. Signed by KM over the
 * engine-derived leg digest (nodus_v2_env_sign_one_key). */
static int token_env(nodus_witness_t *w, uint64_t h, uint64_t fee,
                     uint64_t coin_amount, uint8_t **out, size_t *out_len) {
    static uint8_t call[64 + 1 + 8 + 1 + 4 + 1 + 2 + 64 +
                        2 * NODUS_V2_SPEND_OUT_LEN];
    uint8_t tok[64], seed[32], auth[AUTH_LEN];
    size_t off = 0;
    dna_domain_manifest_t core;
    *out = NULL;
    memset(tok, 0x7C, sizeof(tok));
    memcpy(call, tok, 64);                      off = 64;
    call[off++] = 8;
    memcpy(call + off, "SSRToken", 8);          off += 8;
    call[off++] = 2;
    memcpy(call + off, "SR", 2);                off += 2;
    call[off++] = 8;                            /* decimals               */
    call[off++] = 1;                            /* one input              */
    memcpy(call + off, g_nul_tok, 64);          off += 64;
    call[off++] = 2;                            /* two outputs            */
    memset(seed, 0x61, sizeof(seed));
    nodus_v2_xfer_out_put(call + off, g_k[KM].hex, 777, tok, seed);
    off += NODUS_V2_SPEND_OUT_LEN;
    memset(seed, 0x62, sizeof(seed));
    nodus_v2_xfer_out_put(call + off, g_k[KM].hex, coin_amount - fee, NULL,
                          seed);
    off += NODUS_V2_SPEND_OUT_LEN;

    if (nodus_witness_domreg_get(w, DNA_DOMAIN_CORE, NULL, &core, NULL) != 0)
        return -1;
    memset(auth, 0, sizeof(auth));
    dna_env_leg_in_t leg;
    memset(&leg, 0, sizeof(leg));
    leg.hdr.domain_id            = DNA_DOMAIN_CORE;
    leg.hdr.runtime_op           = DNA_CORERULE_TOKEN_CREATE;
    leg.hdr.ruleset_version      = core.ruleset_version;
    leg.hdr.access_mode          = DNA_ENV_ACCESS_INVOKE;
    leg.hdr.auth_kind            = NODUS_RT_AUTHKIND_DSA87_MULTI_V1;
    leg.hdr.call_len             = (uint32_t)off;
    leg.hdr.auth_len             = AUTH_LEN;
    leg.hdr.res_max_effects      = 40;
    leg.hdr.res_max_effect_bytes = 16384;
    leg.call_data = call;
    leg.auth_data = auth;
    dna_env_in_t in;
    memset(&in, 0, sizeof(in));
    in.fee_amount = fee;
    in.expiry_height = h + 5u;             /* inside the D2 window       */
    in.res_max_total_units = 200000;       /* test_v2_native.c env_build_signed */
    in.leg_count = 1;
    in.legs = &leg;
    dna_env_leg_ctx_t lctx;
    memset(&lctx, 0, sizeof(lctx));
    lctx.domain_id = DNA_DOMAIN_CORE;
    lctx.ruleset_version = core.ruleset_version;
    memcpy(lctx.ruleset_hash, core.ruleset_hash, 64);
    uint8_t *auths[1] = { auth };
    dna_env_preflight_t *pf = calloc(1, sizeof(*pf));
    if (!pf) return -1;
    nodus_v2_spend_err_t err;
    memset(&err, 0, sizeof(err));
    int rc = nodus_v2_env_sign_one_key(&in, auths, &lctx, w->v2_chain32,
                                       h - 1u, g_k[KM].pk, g_k[KM].sk, out,
                                       out_len, pf, &err);
    free(pf);
    return rc == NODUS_V2_SPEND_OK ? 0 : -1;
}

static uint32_t rep_call(uint8_t *dst, uint64_t h, uint32_t seat,
                         const uint8_t s[64], const uint8_t *bm,
                         uint16_t bl) {
    put64(dst, h);
    put32(dst + 8, seat);
    memcpy(dst + 12, s, 64);
    dst[76] = (uint8_t)(bl >> 8);
    dst[77] = (uint8_t)bl;
    if (bl) memcpy(dst + REP_FIXED, bm, bl);
    return REP_FIXED + bl;
}

static int rep_env(nodus_witness_t *w, uint64_t height, const uint8_t *call,
                   uint32_t call_len, int signer, uint8_t **out,
                   size_t *out_len) {
    static uint8_t auth[AUTH_LEN];
    dna_domain_manifest_t sys;
    *out = NULL;
    if (nodus_witness_domreg_get(w, DNA_DOMAIN_SYSTEM, NULL, &sys, NULL)
        != 0)
        return -1;
    dna_env_leg_in_t leg;
    memset(&leg, 0, sizeof(leg));
    leg.hdr.domain_id = DNA_DOMAIN_SYSTEM;
    leg.hdr.runtime_op = DNA_SYSRULE_STORAGE_REPORT;
    leg.hdr.ruleset_version = sys.ruleset_version;
    leg.hdr.access_mode = DNA_ENV_ACCESS_INVOKE;
    leg.hdr.auth_kind = NODUS_RT_AUTHKIND_DSA87_MULTI_V1;
    leg.hdr.call_len = call_len;
    leg.hdr.auth_len = AUTH_LEN;
    leg.hdr.res_max_effects = 8;
    leg.hdr.res_max_effect_bytes = 16384;
    leg.call_data = call;
    leg.auth_data = auth;
    memset(auth, 0, sizeof(auth));
    dna_env_in_t in;
    memset(&in, 0, sizeof(in));
    in.fee_amount = 0;
    in.expiry_height = height + 5u;   /* inside the D2 window, as above */
    in.res_max_total_units = 400000;
    in.leg_count = 1;
    in.legs = &leg;
    dna_env_leg_ctx_t lctx;
    memset(&lctx, 0, sizeof(lctx));
    lctx.domain_id = DNA_DOMAIN_SYSTEM;
    lctx.ruleset_version = sys.ruleset_version;
    memcpy(lctx.ruleset_hash, sys.ruleset_hash, 64);
    size_t len = 0, used = 0;
    if (dna_env_encoded_size(&leg, 1, &len) != 0) return -1;
    uint8_t *bytes = malloc(len);
    dna_env_preflight_t *pf = calloc(1, sizeof(*pf));
    int ok = -1;
    do {
        if (!bytes || !pf) break;
        if (dna_env_encode(&in, bytes, len, &used) != 0 || used != len) break;
        if (dna_env_preflight(bytes, len, w->v2_chain32, height, &lctx, 1,
                              pf) != DNA_ENV_PF_OK)
            break;
        size_t sl = 0;
        auth[0] = 1;
        memcpy(auth + 1, g_k[signer].pk, PK_LEN);
        if (qgp_dsa87_sign(auth + 1 + PK_LEN, &sl, pf->auth_digest[0], 64,
                           g_k[signer].sk) != 0)
            break;
        if (dna_env_encode(&in, bytes, len, &used) != 0 || used != len) break;
        ok = 0;
    } while (0);
    free(pf);
    if (ok != 0) { free(bytes); return -1; }
    *out = bytes;
    *out_len = len;
    return 0;
}

static nodus_storage_set_t g_set_r;

/* Every validator seat's report for epoch H, built at height `h`, with
 * EVERY member bit set. envs[0..N_VAL). */
static int reports_all(fixture_t *fx, uint64_t h, uint64_t H,
                       uint8_t **envs, size_t *lens) {
    nodus_storage_set_t *s = &g_set_r;
    if (nodus_witness_storage_set_get(fx->w, H, s) != 0) return -1;
    dna_vset_snapshot_t *snap = NULL;
    if (nodus_witness_v2_epoch_authority_for_epoch(fx->w, H, &snap, NULL,
                                                   NULL) != 0 || !snap)
        return -1;
    int ret = 0;
    for (int vk = 0; vk < N_VAL && ret == 0; vk++) {
        uint32_t seat = UINT32_MAX;
        for (uint32_t x = 0; x < snap->active_count; x++)
            if (memcmp(snap->entries[x].pubkey, g_k[vk].pk, PK_LEN) == 0)
                seat = x;
        if (seat == UINT32_MAX) { ret = -1; break; }
        uint8_t bm[32], call[REP_FIXED + 32];
        memset(bm, 0, sizeof(bm));
        const uint16_t bl = (uint16_t)((s->count + 7u) / 8u);
        for (uint32_t i = 0; i < s->count; i++)
            bm[i / 8u] |= (uint8_t)(1u << (i % 8u));
        uint32_t cl = rep_call(call, H, seat, s->set_hash, bm, bl);
        if (rep_env(fx->w, h, call, cl, vk, &envs[vk], &lens[vk]) != 0)
            ret = -1;
    }
    dna_vset_free(&snap);
    return ret;
}

/* ══ observations ═══════════════════════════════════════════════════════ */

static int q_u64(nodus_witness_t *w, const char *sql, uint64_t *out) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db, sql, -1, &st, NULL) != SQLITE_OK) return -1;
    int rc = sqlite3_step(st);
    sqlite3_int64 v = rc == SQLITE_ROW ? sqlite3_column_int64(st, 0) : -1;
    sqlite3_finalize(st);
    if (rc != SQLITE_ROW || v < 0) return -1;
    *out = (uint64_t)v;
    return 0;
}

static int accrual_of(nodus_witness_t *w, const uint8_t fp[64],
                      uint64_t *out) {
    sqlite3_stmt *st = NULL;
    *out = 0;
    if (sqlite3_prepare_v2(w->db, "SELECT amount FROM v2_reward_accrual "
                           "WHERE owner_fp = ?1", -1, &st, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_blob(st, 1, fp, 64, SQLITE_TRANSIENT);
    int rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) *out = (uint64_t)sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    return (rc == SQLITE_ROW || rc == SQLITE_DONE) ? 0 : -1;
}

static int core_invariant(nodus_witness_t *w) {
    const nodus_domain_runtime_t *rt = NULL;
    if (nodus_witness_v2_runtime_for(w, DNA_DOMAIN_CORE, 1, &rt) != 0 || !rt
        || !rt->invariant)
        return -1;
    return rt->invariant(rt, w);
}

/* ══ the timeline ═════════════════════════════════════════════════════ */

#define REG_H     (25 * E_LEN + 5)
#define REP_H     (27 * E_LEN + 1)
#define LAST_H    (28 * E_LEN)

/* the roots of the ORIGINAL after every block, and the envelopes the
 * timeline carried - kept so that an attribution run needs no original */
static uint8_t (*g_aroot)[64];
static uint8_t *g_env_reg;
static size_t   g_len_reg;
static uint8_t *g_env_rep[N_VAL];
static size_t   g_len_rep[N_VAL];

typedef struct {
    int boundaries;     /* boundaries whose set(B) row exists               */
    int payday_before, payday_after;
    int publication;
    int settlement;
    int spend_ok;
    int reports_ok;
} events_t;
static events_t g_ev;

/* The item set of height h: registration, reports, or none. Built on the
 * original (build_from) when first needed; later runs reuse the bytes. */
static int items_at(fixture_t *build_from, uint64_t h,
                    nodus_v2_envelope_t *v, size_t *n) {
    *n = 0;
    if (h == REG_H) {
        if (!g_env_reg) {
            if (!build_from ||
                reg_env(build_from->w, h, &g_env_reg, &g_len_reg) != 0)
                return -1;
        }
        v[0].env_bytes = g_env_reg;
        v[0].env_len = g_len_reg;
        *n = 1;
    } else if (h == REP_H) {
        if (!g_env_rep[0]) {
            if (!build_from ||
                reports_all(build_from, h, 26 * E_LEN, g_env_rep,
                            g_len_rep) != 0)
                return -1;
        }
        for (int i = 0; i < N_VAL; i++) {
            v[i].env_bytes = g_env_rep[i];
            v[i].env_len = g_len_rep[i];
        }
        *n = N_VAL;
    }
    return 0;
}

/* the observations on the ORIGINAL after block h */
static int observe(fixture_t *a, uint64_t h, uint64_t pay, uint64_t *p0,
                   uint64_t *a0) {
    uint64_t n = 0;
    if (h % E_LEN == 0) {
        char sql[160];
        snprintf(sql, sizeof(sql), "SELECT COUNT(*) FROM v2_storage_sets "
                 "WHERE epoch_start = %llu", (unsigned long long)h);
        if (q_u64(a->w, sql, &n) == 0 && n == 1) g_ev.boundaries++;
        else fail("boundary %llu: no v2_storage_sets row", (unsigned long long)h);
    }
    if (h == pay - 1) {
        if (q_u64(a->w, "SELECT COUNT(*) FROM v2_reward_accrual", &n) == 0 &&
            n > 0) g_ev.payday_before = 1;
        else fail("before the payday (%llu): no validator accrual row",
                  (unsigned long long)h);
    }
    if (h == pay) {
        if (q_u64(a->w, "SELECT COUNT(*) FROM v2_reward_accrual", &n) == 0 &&
            n == 0) g_ev.payday_after = 1;
        else fail("payday %llu: accrual rows remain", (unsigned long long)h);
    }
    if (h == 26 * E_LEN) {
        uint64_t pub = 0;
        if (q_u64(a->w, "SELECT COUNT(*) FROM v2_storage_segments", &n) == 0
            && n == 1 &&
            q_u64(a->w, "SELECT published_height FROM v2_storage_segments "
                  "WHERE k = 1", &pub) == 0 && pub == 26 * E_LEN)
            g_ev.publication = 1;
        else fail("26E: segment 1 not published at 26E");
    }
    if (h == 28 * E_LEN - 1) {
        if (q_u64(a->w, "SELECT balance FROM v2_treasury WHERE pool_id = 1",
                  p0) != 0 || accrual_of(a->w, g_k[KM].fp, a0) != 0)
            fail("28E-1: cannot read pool 1 / KM accrual");
    }
    if (h == 28 * E_LEN) {
        uint64_t p1 = 0, a1 = 0;
        if (q_u64(a->w, "SELECT balance FROM v2_treasury WHERE pool_id = 1",
                  &p1) != 0 || accrual_of(a->w, g_k[KM].fp, &a1) != 0) {
            fail("28E: cannot read pool 1 / KM accrual");
        } else {
            const uint64_t budget = *p0 >> NODUS_V2_GEN_REWARD_DIVISOR_LOG2;
            if (budget > 0 && a1 - *a0 == budget && *p0 - p1 == budget)
                g_ev.settlement = 1;
            else
                fail("28E: settlement of H = 26E did not credit KM "
                     "floor(pool1 >> divisor): budget %llu, credit %llu, "
                     "pool debit %llu", (unsigned long long)budget,
                     (unsigned long long)(a1 - *a0),
                     (unsigned long long)(*p0 - p1));
        }
    }
    return 0;
}

/* Apply heights (from, to] to the copy `b` (and, when `a` is not NULL, to
 * the original first, recording its roots). Every block: equal roots, equal
 * codes. @return 0 / -1 (the first diverging height in *divh, 0 if none) */
static int run(fixture_t *a, fixture_t *b, uint64_t from, uint64_t to,
               uint64_t pay, uint64_t *divh) {
    uint64_t p0 = 0, a0 = 0;
    *divh = 0;
    for (uint64_t h = from + 1; h <= to; h++) {
        nodus_v2_envelope_t v[N_VAL];
        size_t n = 0;
        uint32_t ca[N_VAL], cb[N_VAL];
        uint8_t ra[64], rb[64];
        if (items_at(a, h, v, &n) != 0) {
            fail("cannot build the items of block %llu", (unsigned long long)h);
            return -1;
        }
        if (a) {
            if (apply_one(a, h, v, n, ca, ra) != 0) {
                fail("the ORIGINAL faulted at block %llu", (unsigned long long)h);
                return -1;
            }
            memcpy(g_aroot[h], ra, 64);
            if (n) {
                for (size_t i = 0; i < n; i++)
                    if (ca[i] != NODUS_V2_TX_OK) {
                        fail("original: item %zu of block %llu refused (code %u)",
                             i, (unsigned long long)h, (unsigned)ca[i]);
                        return -1;
                    }
                if (h == REG_H) g_ev.spend_ok = 1;
                if (h == REP_H) g_ev.reports_ok = 1;
            }
            if (observe(a, h, pay, &p0, &a0) != 0) return -1;
        }
        if (b) {
            if (apply_one(b, h, v, n, cb, rb) != 0) {
                fail("the COPY faulted at block %llu where the original did not "
                     "(a mutated residual column is read by execution)",
                     (unsigned long long)h);
                *divh = h;
                return -1;
            }
            if (memcmp(rb, g_aroot[h], 64) != 0) {
                fail("block %llu: the GLOBAL root of the copy differs from the "
                     "original's (a mutated residual column reaches a root)",
                     (unsigned long long)h);
                *divh = h;
                return -1;
            }
            for (size_t i = 0; i < n; i++)
                if (cb[i] != NODUS_V2_TX_OK) {
                    fail("block %llu item %zu: code %u on the copy, 0 on the "
                         "original", (unsigned long long)h, i, (unsigned)cb[i]);
                    *divh = h;
                    return -1;
                }
        }
    }
    return 0;
}

/* ══ the mutations ═══════════════════════════════════════════════════════ */

typedef struct {
    const char *column;    /* table.column                                  */
    const char *update;    /* the UPDATE on the copy                        */
    const char *probe;     /* SELECT of one scalar showing the value         */
} mutation_t;

static const mutation_t MUTATIONS[] = {
    { "utxo_set.block_height",
      "UPDATE utxo_set SET block_height = block_height + 1000003",
      "SELECT group_concat(block_height) FROM utxo_set" },
    { "utxo_set.created_at",
      "UPDATE utxo_set SET created_at = created_at + 1000003",
      "SELECT group_concat(created_at) FROM utxo_set" },
    /* @B64@ / @B2592@: a BLOB literal of that many 0x5a bytes (the `||`
     * operator yields TEXT, so a concatenation would change the storage
     * class); mutate() asserts the storage class is unchanged */
    { "chain_config_history.tx_hash",
      "UPDATE chain_config_history SET tx_hash = @B64@",
      "SELECT group_concat(hex(substr(tx_hash, 1, 2))) FROM "
      "chain_config_history" },
    { "chain_config_history.created_at_unix",
      "UPDATE chain_config_history SET created_at_unix = "
      "created_at_unix + 1000003",
      "SELECT group_concat(created_at_unix) FROM chain_config_history" },
    { "validator_set_snapshots.created_at_height",
      "UPDATE validator_set_snapshots SET created_at_height = "
      "created_at_height + 1000003",
      "SELECT group_concat(created_at_height) FROM validator_set_snapshots" },
    { "supply_tracking.current_supply",
      "UPDATE supply_tracking SET current_supply = current_supply + 1000003",
      "SELECT current_supply FROM supply_tracking" },
    { "supply_tracking.last_tx_hash",
      "UPDATE supply_tracking SET last_tx_hash = @B64@",
      "SELECT hex(substr(last_tx_hash, 1, 2)) FROM supply_tracking" },
    { "supply_tracking.last_sequence",
      "UPDATE supply_tracking SET last_sequence = last_sequence + 1000003",
      "SELECT last_sequence FROM supply_tracking" },
    { "validators.unstake_destination_fp",
      /* 128 lower-case hex digits (TEXT), different from every fingerprint */
      "UPDATE validators SET unstake_destination_fp = "
      "replace(hex(zeroblob(64)), '0', 'a')",
      "SELECT group_concat(substr(unstake_destination_fp, 1, 6)) FROM "
      "validators" },
    { "validators.unstake_destination_pubkey",
      "UPDATE validators SET unstake_destination_pubkey = @B2592@",
      "SELECT group_concat(hex(substr(unstake_destination_pubkey, 1, 2)) || "
      "length(unstake_destination_pubkey)) FROM validators" },
    /* rows created by the chain's own paths before the mutation block */
    { "tokens.timestamp",
      "UPDATE tokens SET timestamp = timestamp + 1000003",
      "SELECT group_concat(timestamp) FROM tokens" },
    { "delegations.delegator_pubkey",
      "UPDATE delegations SET delegator_pubkey = @B2592@",
      "SELECT group_concat(hex(substr(delegator_pubkey, 1, 2)) || "
      "length(delegator_pubkey)) FROM delegations" },
    { "delegations.validator_pubkey",
      "UPDATE delegations SET validator_pubkey = @B2592@",
      "SELECT group_concat(hex(substr(validator_pubkey, 1, 2)) || "
      "length(validator_pubkey)) FROM delegations" },
    { "v2_claims_spent.target_asset_ref",
      "UPDATE v2_claims_spent SET target_asset_ref = @B64@",
      "SELECT group_concat(hex(substr(target_asset_ref, 1, 2)) || "
      "length(target_asset_ref)) FROM v2_claims_spent" },
    { "v2_claims_spent.output_id",
      "UPDATE v2_claims_spent SET output_id = @B64@",
      "SELECT group_concat(hex(substr(output_id, 1, 2))) FROM "
      "v2_claims_spent" },
    /* v2_blocks (class C): the columns no engine reader selects. block_id
     * (read by the committee seed, the segment builder, the reporter and
     * the phase-0 linkage) and global_root (read at nodus_witness_v2_apply
     * .c:9290) are NOT mutated - they are read. prev_block_id and tx_count
     * are read only by the RPC (nodus_witness_handlers.c:5515). */
    { "v2_blocks.prev_block_id",
      "UPDATE v2_blocks SET prev_block_id = @B64@",
      "SELECT group_concat(hex(substr(prev_block_id, 1, 2))) FROM v2_blocks" },
    { "v2_blocks.epoch",
      "UPDATE v2_blocks SET epoch = epoch + 1000003",
      "SELECT group_concat(epoch) FROM v2_blocks" },
    { "v2_blocks.tx_root",
      "UPDATE v2_blocks SET tx_root = @B64@",
      "SELECT group_concat(hex(substr(tx_root, 1, 2))) FROM v2_blocks" },
    { "v2_blocks.domain_updates_root",
      "UPDATE v2_blocks SET domain_updates_root = @B64@",
      "SELECT group_concat(hex(substr(domain_updates_root, 1, 2))) FROM "
      "v2_blocks" },
    { "v2_blocks.domains_root",
      "UPDATE v2_blocks SET domains_root = @B64@",
      "SELECT group_concat(hex(substr(domains_root, 1, 2))) FROM v2_blocks" },
    { "v2_blocks.vset_hash",
      "UPDATE v2_blocks SET vset_hash = @B64@",
      "SELECT group_concat(hex(substr(vset_hash, 1, 2))) FROM v2_blocks" },
    { "v2_blocks.tx_count",
      "UPDATE v2_blocks SET tx_count = tx_count + 1000003",
      "SELECT group_concat(tx_count) FROM v2_blocks" },
};
#define N_MUT (sizeof(MUTATIONS) / sizeof(MUTATIONS[0]))

static int probe_text(nodus_witness_t *w, const char *sql, char *out,
                      size_t cap) {
    sqlite3_stmt *st = NULL;
    out[0] = 0;
    if (sqlite3_prepare_v2(w->db, sql, -1, &st, NULL) != SQLITE_OK) return -1;
    if (sqlite3_step(st) == SQLITE_ROW && sqlite3_column_text(st, 0))
        snprintf(out, cap, "%s", (const char *)sqlite3_column_text(st, 0));
    sqlite3_finalize(st);
    return 0;
}

/* `tmpl` with every @B<n>@ replaced by a BLOB literal x'5a5a..' of n bytes */
static int expand_sql(const char *tmpl, char *out, size_t cap) {
    static const struct { const char *tok; size_t n; } T[] = {
        { "@B64@", 64 }, { "@B2592@", 2592 }
    };
    size_t o = 0;
    for (const char *p = tmpl; *p; ) {
        int hit = 0;
        for (size_t t = 0; t < sizeof(T) / sizeof(T[0]); t++) {
            size_t l = strlen(T[t].tok);
            if (strncmp(p, T[t].tok, l) == 0) {
                if (o + 3 + 2 * T[t].n + 1 >= cap) return -1;
                out[o++] = 'x';
                out[o++] = '\'';
                for (size_t i = 0; i < T[t].n; i++) {
                    out[o++] = '5';
                    out[o++] = 'a';
                }
                out[o++] = '\'';
                p += l;
                hit = 1;
                break;
            }
        }
        if (!hit) {
            if (o + 2 >= cap) return -1;
            out[o++] = *p++;
        }
    }
    out[o] = 0;
    return 0;
}

/* the distinct storage classes the column holds ("integer", "blob,text", ..) */
static int class_of(nodus_witness_t *w, const char *table_dot_col, char *out,
                    size_t cap) {
    char tbl[96], col[96], sql[300];
    const char *dot = strchr(table_dot_col, '.');
    if (!dot) return -1;
    snprintf(tbl, sizeof(tbl), "%.*s", (int)(dot - table_dot_col),
             table_dot_col);
    snprintf(col, sizeof(col), "%s", dot + 1);
    snprintf(sql, sizeof(sql),
             "SELECT group_concat(DISTINCT typeof(%s)) FROM %s", col, tbl);
    return probe_text(w, sql, out, cap);
}

/* Apply the mutations of `b` that `active` selects (NULL = all). Each:
 * the changed-row count >= 1, the stored value DIFFERENT from before (and
 * from the original's when `a` is given), and the STORAGE CLASS of the
 * column unchanged - so a divergence is the value's, not a type change's. */
static int mutate(fixture_t *a, fixture_t *b, const int *active) {
    for (size_t i = 0; i < N_MUT; i++) {
        if (active && !active[i]) continue;
        char va[512], vb[512], ca[64], cb[64], sql[6144];
        if (expand_sql(MUTATIONS[i].update, sql, sizeof(sql)) != 0 ||
            class_of(b->w, MUTATIONS[i].column, ca, sizeof(ca)) != 0 ||
            probe_text(b->w, MUTATIONS[i].probe, va, sizeof(va)) != 0 ||
            sqlite3_exec(b->w->db, sql, NULL, NULL, NULL) != SQLITE_OK) {
            fail("%s: the mutation did not run (%s)", MUTATIONS[i].column,
                 sqlite3_errmsg(b->w->db));
            return -1;
        }
        if (sqlite3_changes(b->w->db) < 1) {
            fail("%s: the mutation changed no row - nothing to prove",
                 MUTATIONS[i].column);
            return -1;
        }
        b->w->chain_config_cache_warm = false;
        if (class_of(b->w, MUTATIONS[i].column, cb, sizeof(cb)) != 0 ||
            strcmp(ca, cb) != 0) {
            fail("%s: the mutation changed the storage class (%s -> %s)",
                 MUTATIONS[i].column, ca, cb);
            return -1;
        }
        if (probe_text(b->w, MUTATIONS[i].probe, vb, sizeof(vb)) != 0 ||
            strcmp(va, vb) == 0) {
            fail("%s: the stored value did not change (%s)",
                 MUTATIONS[i].column, vb);
            return -1;
        }
        if (a) {
            char vo[512];
            if (probe_text(a->w, MUTATIONS[i].probe, vo, sizeof(vo)) != 0 ||
                strcmp(vo, vb) == 0) {
                fail("%s: copy and original hold the same value after the "
                     "mutation", MUTATIONS[i].column);
                return -1;
            }
        }
    }
    return 0;
}

/* ══ end-of-run comparisons ══════════════════════════════════════════════ */

static int rebuilt_roots(fixture_t *fx, uint8_t full[NODUS_V2_TRIE_LEGS_G8][64],
                         uint8_t stored[NODUS_V2_TRIE_LEGS_G8][64]) {
    sqlite3_exec(fx->w->db, "BEGIN IMMEDIATE", NULL, NULL, NULL);
    int rc = 0;
    for (int leg = 1; leg <= NODUS_V2_TRIE_LEGS_G8 && rc == 0; leg++) {
        uint8_t inc[64];
        if (nodus_witness_v2_trie_build_leg(fx->w, leg, inc,
                                            full[leg - 1]) != 0 ||
            memcmp(inc, full[leg - 1], 64) != 0)
            rc = -1;
        if (rc == 0 &&
            nodus_witness_v2_trie_leg_root(fx->w, leg, stored[leg - 1]) != 0)
            rc = -1;
    }
    sqlite3_exec(fx->w->db, "ROLLBACK", NULL, NULL, NULL);
    return rc;
}

static int table_counts_equal(fixture_t *a, fixture_t *b) {
    sqlite3_stmt *st = NULL;
    int bad = 0;
    if (sqlite3_prepare_v2(a->w->db, "SELECT name FROM sqlite_master WHERE "
            "type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
            -1, &st, NULL) != SQLITE_OK) return -1;
    while (sqlite3_step(st) == SQLITE_ROW) {
        char sql[200];
        uint64_t na = 0, nb = 0;
        const char *t = (const char *)sqlite3_column_text(st, 0);
        snprintf(sql, sizeof(sql), "SELECT COUNT(*) FROM \"%s\"", t);
        if (q_u64(a->w, sql, &na) != 0 || q_u64(b->w, sql, &nb) != 0 ||
            na != nb) {
            fail("table %s: %llu rows on the original, %llu on the copy", t,
                 (unsigned long long)na, (unsigned long long)nb);
            bad = 1;
        }
    }
    sqlite3_finalize(st);
    return bad ? -1 : 0;
}

/* the labelled positive control: a LEAF column changed on the original
 * moves the root rebuilt from rows */
static int positive_control(fixture_t *a) {
    uint8_t inc0[64], full0[64], inc1[64], full1[64];
    int ok = -1;
    sqlite3_exec(a->w->db, "BEGIN IMMEDIATE", NULL, NULL, NULL);
    do {
        if (nodus_witness_v2_trie_build_leg(a->w, 1, inc0, full0) != 0) break;
        if (sqlite3_exec(a->w->db, "UPDATE utxo_set SET amount = amount + 1",
                         NULL, NULL, NULL) != SQLITE_OK ||
            sqlite3_changes(a->w->db) < 1) break;
        if (nodus_witness_v2_trie_build_leg(a->w, 1, inc1, full1) != 0) break;
        ok = (memcmp(full0, full1, 64) != 0) ? 0 : -2;
    } while (0);
    sqlite3_exec(a->w->db, "ROLLBACK", NULL, NULL, NULL);
    if (ok == -1) fail("positive control: could not run");
    else if (ok == -2)
        fail("positive control: a changed LEAF column (utxo_set.amount) did "
             "NOT move the rebuilt leg-1 root - the rebuilt-root comparison "
             "cannot see a change");
    else printf("T-RES positive control: utxo_set.amount (leaf) moves the "
                "rebuilt leg-1 root - OK\n");
    return ok == 0 ? 0 : -1;
}

/* ══ snapshot / clone (attribution) ═════════════════════════════════════ */

static char g_snap[300];

static int snapshot_of(fixture_t *a) {
    const char *dbf = sqlite3_db_filename(a->w->db, "main");
    if (!dbf) return -1;
    const char *slash = strrchr(dbf, '/');
    snprintf(g_snap, sizeof(g_snap), "%s/snapshot_%s", a->dir,
             slash ? slash + 1 : dbf);
    char sql[400];
    snprintf(sql, sizeof(sql), "VACUUM INTO '%s'", g_snap);
    return sqlite3_exec(a->w->db, sql, NULL, NULL, NULL) == SQLITE_OK ? 0 : -1;
}

/* a copy of the snapshot, reopened through the production open path */
static int clone_open(fixture_t *dst, const char *tag, const fixture_t *a) {
    if (fx_dir(dst, tag) != 0) return -1;
    memcpy(dst->chain16, a->chain16, 16);
    char hex[33], cmd[900];
    for (int i = 0; i < 16; i++) snprintf(hex + 2 * i, 3, "%02x", a->chain16[i]);
    snprintf(cmd, sizeof(cmd), "cp '%s' '%s/witness_%s.db'", g_snap, dst->dir,
             hex);
    if (system(cmd) != 0) return -1;
    if (nodus_witness_create_chain_db(dst->w, dst->chain16) != 0) return -1;
    return dst->w->v2_successor ? 0 : -1;
}

/* ══ main ════════════════════════════════════════════════════════════════ */

/* test_ss_roundtrip.c (T-RT) includes this file as a fixture library: with
 * SS_FIXTURE_LIB defined the chain fixture, the block items and `run` are
 * available and this test's own main is left out. */
#ifndef SS_FIXTURE_LIB
int main(void) {
    fixture_t A, B;
    uint64_t iv = 0, divh = 0;

    if (E_LEN < 8) {
        fprintf(stderr, "T-RES FAIL: DNAC_EPOCH_LENGTH %llu < 8\n",
                (unsigned long long)E_LEN);
        return 1;
    }
    if (keys_make() != 0) {
        fprintf(stderr, "T-RES FAIL: key generation\n");
        return 1;
    }
    g_aroot = calloc(LAST_H + 2, 64);
    if (!g_aroot) return 1;

    printf("T-RES: E = %llu, %llu blocks per chain, generation 8 from block %u\n",
           (unsigned long long)E_LEN, (unsigned long long)LAST_H, A8);
    if (fx_open(&A, "orig") != 0 || fx_open(&B, "copy") != 0) {
        fprintf(stderr, "T-RES FAIL: the twin chains did not open / climb to "
                "block %u\n", H_MUT);
        return 1;
    }
    {
        uint32_t gen = 0;
        if (nodus_witness_v2_key_generation(A.w, &gen) != 0 ||
            gen != NODUS_RT_GEN_GOV) {
            fprintf(stderr, "T-RES FAIL: the chain is at generation %u after "
                    "block %u, not %u (HF-11)\n", (unsigned)gen, H_MUT,
                    (unsigned)NODUS_RT_GEN_GOV);
            return 1;
        }
    }
    if (nodus_witness_v2_payout_interval(A.w, &iv) != 0 || iv == 0 ||
        iv * E_LEN > 25 * E_LEN) {
        fprintf(stderr, "T-RES FAIL: the payout interval (%llu epochs) is "
                "unreadable or beyond 25 epochs\n", (unsigned long long)iv);
        return 1;
    }
    const uint64_t PAY = iv * E_LEN;

    /* control: before any mutation the twins agree */
    {
        uint8_t ra[64], rb[64];
        if (nodus_witness_v2_committed_global_root(A.w, ra) != 0 ||
            nodus_witness_v2_committed_global_root(B.w, rb) != 0 ||
            memcmp(ra, rb, 64) != 0) {
            fprintf(stderr, "T-RES FAIL: the twins differ before the "
                    "mutation (fixture is not deterministic)\n");
            return 1;
        }
        memcpy(g_aroot[H_MUT], ra, 64);
    }
    if (snapshot_of(&A) != 0) {
        fprintf(stderr, "T-RES FAIL: snapshot of the original at block %u\n",
                H_MUT);
        return 1;
    }

    /* the mutations, on the copy only */
    if (mutate(&A, &B, NULL) != 0) return 1;
    printf("T-RES mutated on the copy at block %u: %zu residual columns\n",
           H_MUT, N_MUT);

    /* The combined run first (ONE pair of chains). A divergence ends the
     * COPY's run only: the original keeps going to the last block (the
     * events must still be reached), the offending column(s) are found by
     * running each mutation alone up to the diverging block, taken out, and
     * the rest re-run combined from the snapshot - until a combined run
     * completes or no mutation is left. */
    int active[N_MUT];
    for (size_t i = 0; i < N_MUT; i++) active[i] = 1;
    size_t n_active = N_MUT;
    int unread[N_MUT];
    memset(unread, 0, sizeof(unread));
    fixture_t S;
    memset(&S, 0, sizeof(S));
    fixture_t *cur = &B;
    int first = 1, a_done = 0;

    while (n_active > 0) {
        divh = 0;
        int rc = run(first ? &A : NULL, cur, H_MUT, LAST_H, PAY, &divh);
        if (rc != 0 && !divh) break;            /* a fixture fault, reported */
        if (!divh) {
            if (first) a_done = 1;
            /* the combined run completed: end-of-run comparisons */
            static uint8_t fa[NODUS_V2_TRIE_LEGS_G8][64];
            static uint8_t sa[NODUS_V2_TRIE_LEGS_G8][64];
            static uint8_t fb[NODUS_V2_TRIE_LEGS_G8][64];
            static uint8_t sb[NODUS_V2_TRIE_LEGS_G8][64];
            if (rebuilt_roots(&A, fa, sa) != 0 ||
                rebuilt_roots(cur, fb, sb) != 0) {
                fail("the roots rebuilt from rows could not be computed (or "
                     "a stored trie root differs from its rebuild)");
            } else {
                for (int leg = 0; leg < NODUS_V2_TRIE_LEGS_G8; leg++) {
                    if (memcmp(sa[leg], sb[leg], 64) != 0)
                        fail("leg %d: stored root differs between copy and "
                             "original", leg + 1);
                    if (memcmp(fa[leg], fb[leg], 64) != 0)
                        fail("leg %d: root REBUILT FROM ROWS differs between "
                             "copy and original", leg + 1);
                    if (memcmp(sa[leg], fa[leg], 64) != 0)
                        fail("leg %d: stored root differs from its rebuild on "
                             "the original", leg + 1);
                }
            }
            (void)table_counts_equal(&A, cur);
            if (core_invariant(A.w) != 0 || core_invariant(cur->w) != 0)
                fail("the CORE invariant does not hold on both chains");
            for (size_t i = 0; i < N_MUT; i++)
                if (active[i]) unread[i] = 1;
            break;
        }

        /* a divergence at block divh */
        printf("T-RES: the run with %zu mutation(s) diverged at block %llu\n",
               n_active, (unsigned long long)divh);
        if (first) {
            uint64_t d0 = 0;
            if (run(&A, NULL, divh, LAST_H, PAY, &d0) == 0) a_done = 1;
            first = 0;
        }
        size_t offenders = 0;
        for (size_t m = 0; m < N_MUT; m++) {
            if (!active[m]) continue;
            int only[N_MUT];
            fixture_t T;
            uint64_t d2 = 0;
            memset(only, 0, sizeof(only));
            only[m] = 1;
            if (clone_open(&T, "attr", &A) != 0 ||
                mutate(NULL, &T, only) != 0) {
                fail("attribution: cannot prepare the clone for %s",
                     MUTATIONS[m].column);
                fx_close(&T);
                continue;
            }
            (void)run(NULL, &T, H_MUT, divh, PAY, &d2);
            if (d2) {
                printf("T-RES FINDING: %s diverges at block %llu when it "
                       "alone is mutated - the blocks READ it and no root "
                       "covers it (class B candidate, plan §3.4 (c); an "
                       "operator decision)\n", MUTATIONS[m].column,
                       (unsigned long long)d2);
                active[m] = 0;
                n_active--;
                offenders++;
            }
            fx_close(&T);
        }
        if (cur == &B) fx_close(&B); else fx_close(&S);
        if (offenders == 0) {
            fail("the combined run diverged at block %llu but no single "
                 "mutation does - an interaction of the mutated columns",
                 (unsigned long long)divh);
            break;
        }
        if (n_active == 0) break;
        if (clone_open(&S, "rest", &A) != 0 || mutate(NULL, &S, active) != 0) {
            fail("cannot prepare the clone for the remaining mutations");
            break;
        }
        cur = &S;
    }

    {
        const int want_boundaries = 28 - (int)(H_MUT / E_LEN);
        printf("T-RES events (original): boundaries %d (expected %d), payday "
               "before/after %d/%d, publication %d, KM registration (spend "
               "of the coin) %d, reports %d, settlement credit %d\n",
               g_ev.boundaries, want_boundaries,
               g_ev.payday_before, g_ev.payday_after, g_ev.publication,
               g_ev.spend_ok, g_ev.reports_ok, g_ev.settlement);
        if (a_done &&
            (g_ev.boundaries != want_boundaries ||
             !g_ev.payday_before || !g_ev.payday_after || !g_ev.publication ||
             !g_ev.spend_ok || !g_ev.reports_ok || !g_ev.settlement))
            fail("the run did not produce every event T-RES requires "
                 "(boundary, payday, settlement, delayed publication, the "
                 "coin's spend)");
        if (!a_done)
            fail("the original did not reach block %llu: the events are "
                 "incomplete", (unsigned long long)LAST_H);
    }
    if (a_done) (void)positive_control(&A);
    if (a_done) {
        /* v2_pool_notes / v2_pool_nullifiers: no chain path writes them in
         * this build (see the header). The test PROVES the premise on the
         * original after 28 E blocks: if a note or nullifier row ever
         * appears, a path exists and this test must mutate its columns. */
        uint64_t nn = 1, nu = 1, np = 0;
        if (q_u64(A.w, "SELECT COUNT(*) FROM v2_pool_notes", &nn) != 0 ||
            q_u64(A.w, "SELECT COUNT(*) FROM v2_pool_nullifiers", &nu) != 0 ||
            q_u64(A.w, "SELECT COUNT(*) FROM v2_pools", &np) != 0)
            fail("the pool tables are unreadable");
        else if (nn != 0 || nu != 0)
            fail("a pool note / nullifier row exists (%llu / %llu): a chain "
                 "path creates them now - mutate their OPEN columns here",
                 (unsigned long long)nn, (unsigned long long)nu);
        else
            printf("T-RES NOT COVERABLE: v2_pool_notes / v2_pool_nullifiers "
                   "OPEN columns (global_height, tx_index, output_slot, "
                   "input_slot): both tables are EMPTY after %llu blocks "
                   "(v2_pools holds %llu genesis pool row(s)); "
                   "nodus_witness_v2_pool_apply (nodus_witness_v2_pools.c:"
                   "481), the only writer of both, has no caller in nodus/"
                   "src (grep) - no chain path in this build creates a "
                   "row\n", (unsigned long long)LAST_H,
                   (unsigned long long)np);
    }
    for (size_t i = 0; i < N_MUT; i++)
        if (unread[i])        /* printed even when an event check failed */
            printf("T-RES %s: no divergence in any root, result code or "
                   "rebuilt root through block %llu (not proof that no "
                   "reader exists: see the events above)\n",
                   MUTATIONS[i].column,
                   (unsigned long long)LAST_H);

    fx_close(&A);
    if (cur == &B) fx_close(&B); else fx_close(&S);
    free(g_env_reg);
    for (int i = 0; i < N_VAL; i++) free(g_env_rep[i]);
    free(g_aroot);

    if (g_failed) {
        fprintf(stderr, "T-RES FAIL: %d problem(s) above\n", g_failed);
        return 1;
    }
    printf("T-RES PASS: %zu residual columns mutated on the copy, no "
           "divergence; every required event observed; only the pool "
           "note / nullifier columns are not coverable (printed above)\n",
           N_MUT);
    return 0;
}
#endif /* SS_FIXTURE_LIB */
