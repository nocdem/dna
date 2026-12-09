/**
 * Nodus — Ledger V2: atomic apply engine on the TYPED EXECUTION PATH
 * (execution season), genesis roots, supply gate, rollback and
 * cross-domain atomicity (INACTIVE layer).
 *
 * The raw-SQL op scaffold is gone: every block below carries ENVELOPES,
 * whose state transitions run through preflight → derived identity →
 * frozen-snapshot runtime resolution → reservation → native scripted
 * exec → typed-effect decode/validate/charge → adapter application
 * (fixture: v2_exec_fixture.h — builtin-copied SYSTEM/CORE runtimes
 * with compiled test adapters over the same tables the old SQL ops
 * mutated).
 *
 * Rollback claims are NEVER made from return codes alone: v2x_db_digest
 * (v2_genesis_fixture.h) serializes EVERY table (sorted names, rows by
 * rowid, typed column bytes, sqlite_sequence included) into one SHA3-512
 * and the tests byte-compare it around every fault point; an ITEM
 * refusal is proven with v2x_ledger_digest (every table except the
 * per-block bookkeeping the block itself writes).
 *
 * THE LANE (tokenomics-v3 P4). Every chain is a version-3 chain (the
 * seeded version-3 genesis, v2x_seed_prepare / v2x_seed_genesis) and
 * every block goes through the cometbft lane (v2x_cmt_apply — the one
 * lane nodus_witness_v2_apply_block has a production caller for): a
 * block either COMMITS with a code per item, or is a node FAULT the host
 * rolls back. There is no block-level verdict, no idempotent replay
 * (rc 1) and no post-commit crash window (rc 2).
 *
 * Sections:
 *   1. Genesis: the cometbft genesis's refusals (no manifest, a foreign
 *      validator set, any second genesis); GENESIS-ROOT CYCLE PROOF; the
 *      committed genesis root == recomputation == the document's
 *      app_hash; an independent twin lands on the same roots.
 *   2. Heads/updates: initial heads; CORE-only block (SYSTEM does not
 *      advance); SYSTEM-only block; two-tx one-update with DERIVED-id
 *      local indices; declared no-op, undeclared mutation (adapter
 *      domain-escape) and a wrong expected root — block-level checks,
 *      node FAULTs.
 *   3. Replay/linkage: the committed height again, identity assertions,
 *      a gap, height 0, a stale height, a reused block hash, a lying
 *      epoch — node FAULTs that write nothing.
 *   4. Cross-domain atomicity: one envelope with SYSTEM+CORE legs →
 *      both commit (one DERIVED identity, two local indices); a fault
 *      between its legs (F38) → the item is refused and NEITHER half
 *      survives.
 *   5. Fault injection on a rich block: every block-level point on the
 *      lane's path → FAULT, FULL DB digest byte-identical; a fault inside
 *      one item (F31) refuses only that item; restart reproduces the
 *      committed state.
 *   6. Resource limits: no item-count cap; the engine's memory ceiling
 *      (FAULT); global UNIT budget, per-domain tx quota and per-domain
 *      unit budget (item CAPACITY codes) from a consistent
 *      fixture-written CORE manifest; per-item auth verdict reuse.
 *   7. Supply (fixture 2, official DNA numbers): unchanged direct-SQL
 *      invariant matrix + engine blocks (mint/pool/burn/sneak/fault
 *      matrix) driven through typed effects.
 *   8. HF-3 (test_hf3_engine): the engine and the seam at H-1 vs H over
 *      N large envelopes (N derived from env_len; applied bytes > 2 MiB
 *      AND count > 255 at H), zero code-9 items in a seam-accepted block,
 *      rule 5 at the dry run / seam / item loop, the recheck-across-a-
 *      price-change pin, twin-chain root + results identity.
 *   9. Z-49 (test_z49_precheck): the CheckTx pre-signature input-
 *      existence check on the NATIVE CORE runtime - zero signature
 *      verifications for a missing input, ERR_AUTH unchanged for an
 *      existing one, a read fault is -2, verdict reuse does not skip it,
 *      the bind-fault of the adapter read, and the twin-chain
 *      differential (the block lane never runs the check).
 *
 * @file test_v2_apply.c
 */

#define NODUS_WITNESS_INTERNAL_API 1

#include "witness/nodus_witness.h"
#include "witness/nodus_witness_db.h"
#include "witness/nodus_witness_v2_schema.h"
#include "witness/nodus_witness_v2_apply.h"
#include "witness/nodus_witness_domreg.h"
#include "witness/nodus_witness_roots_v2.h"
#include "witness/nodus_witness_v2_produce.h"  /* HF-3: the seam, as
                                                * ProcessProposal calls it */
#include "nodus/nodus_chain_config.h"

#include "dnac/domain_wire.h"
#include "crypto/hash/qgp_sha3.h"

#include "v2_exec_fixture.h"
#include "v2_genesis_fixture.h"

#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sqlite3.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
        return 1; \
    } \
} while (0)

static int g_checks = 0;
#define OK() do { g_checks++; } while (0)

/* ── fs + fixture ───────────────────────────────────────────────────── */
static void rmrf(const char *path) {
    DIR *d = opendir(path);
    if (d) {
        struct dirent *ent;
        while ((ent = readdir(d)) != NULL) {
            if (strcmp(ent->d_name, ".") == 0 ||
                strcmp(ent->d_name, "..") == 0) continue;
            char child[1024];
            snprintf(child, sizeof(child), "%s/%s", path, ent->d_name);
            struct stat st;
            if (lstat(child, &st) == 0) {
                if (S_ISDIR(st.st_mode)) rmrf(child);
                else (void)unlink(child);
            }
        }
        closedir(d);
        (void)rmdir(path);
    } else {
        (void)unlink(path);
    }
}

typedef struct {
    nodus_witness_t *w;
    char             dir[256];
    uint8_t          chain_id16[16];
} fixture_t;

/* tokenomics-v3 P4: the SEEDED VERSION-3 GENESIS (v2_genesis_fixture.h
 * v2x_seed_prepare / v2x_seed_genesis) — the derivation's own steps with
 * the test's genesis rows seeded before the engine genesis — because
 * section 1 captures the payload roots BETWEEN the rows and the
 * registry, which the ceremony's one-call derivation cannot expose, and
 * section 7 seeds its official-numbers state before genesis. Salt 0 for
 * every fixture, so twin fixtures are the same chain. */
static int fx_open(fixture_t *fx) {
    fx->w = calloc(1, sizeof(*fx->w));
    if (!fx->w) return -1;
    snprintf(fx->dir, sizeof(fx->dir), "/tmp/test_v2_apply_XXXXXX");
    if (!mkdtemp(fx->dir)) { free(fx->w); fx->w = NULL; return -1; }
    snprintf(fx->w->data_path, sizeof(fx->w->data_path), "%s", fx->dir);
    memset(fx->chain_id16, 0x33, sizeof(fx->chain_id16));
    if (v2x_seed_prepare(fx->w, fx->chain_id16, 0) != 0) {
        if (fx->w->db) sqlite3_close(fx->w->db);
        rmrf(fx->dir); free(fx->w); fx->w = NULL;
        return -1;
    }
    return 0;
}

static int fx_reopen(fixture_t *fx) {
    const nodus_domain_runtime_t *tbl = fx->w->v2_runtime_table;
    size_t tbl_n = fx->w->v2_runtime_table_n;
    sqlite3_close(fx->w->db);
    fx->w->db = NULL;
    int rc = nodus_witness_create_chain_db(fx->w, fx->chain_id16);
    fx->w->v2_runtime_table = tbl;      /* the scripted table survives a
                                         * restart like compiled code    */
    fx->w->v2_runtime_table_n = tbl_n;
    return rc;
}

static void fx_close(fixture_t *fx) {
    if (!fx->w) return;
    if (fx->w->db) { sqlite3_close(fx->w->db); fx->w->db = NULL; }
    free(fx->w);
    fx->w = NULL;
    rmrf(fx->dir);
}

static int run_sql(sqlite3 *db, const char *sql) {
    char *err = NULL;
    if (sqlite3_exec(db, sql, NULL, NULL, &err) != SQLITE_OK) {
        fprintf(stderr, "SQL failed: %s\n", err ? err : "?");
        sqlite3_free(err);
        return -1;
    }
    return 0;
}

/* ── block + envelope helpers ───────────────────────────────────────── */
/* A block as nodus_cmt_app_finalize_block hands it to the engine: height,
 * the DERIVED epoch, the items. The cometbft-lane identity (block hash,
 * validators hash, results) is filled by v2x_cmt_apply; the ledger
 * derives no identity of its own in this lane. The whole-database
 * rollback oracle is v2x_db_digest (v2_genesis_fixture.h). */
static void mk_block(nodus_v2_block_t *b, uint64_t h,
                     const nodus_v2_envelope_t *envs, size_t n) {
    memset(b, 0, sizeof(*b));
    b->global_height = h;
    b->epoch = nodus_v2_epoch_for_height(h);
    b->envs = envs;
    b->n_envs = n;
}

/* One CORE UTXO CREATE envelope: 64-byte key = 63 zeros + last byte. */
static int env_core_utxo_create(v2x_env_t *e, uint8_t keylast,
                                uint64_t amount) {
    uint8_t key[64] = { 0 };
    key[63] = keylast;
    uint8_t val[8];
    v2x_put64(val, amount);
    uint8_t res[512];
    size_t rl = 0;
    if (v2x_eff1(res, sizeof(res), V2X_OP_UTXO, DNA_EFFECT_CREATE,
                 DNA_EFFECT_PRE_ABSENT, key, 64, val, 8, &rl) != 0)
        return -1;
    uint8_t call[600];
    uint32_t cl = v2x_script_build(call, sizeof(call), NULL, 0, res, rl);
    if (!cl) return -1;
    v2x_leg_t leg = { 1, 1, call, cl, 4, 2048 };
    return v2x_env_build(e, &leg, 1);
}

/* R3 W4-C delta 3: same leg shape as env_core_utxo_create, but with a
 * caller-chosen res_max_total_units instead of v2x_env_build's default
 * 200000. Needed because the reservation formula (res_meter.h:84-87)
 * takes the FULL declared ceiling from NODUS_V2_GLOBAL_UNIT_BUDGET
 * (nodus_witness_v2_apply.h) at reserve — at the trial-B value 2097152
 * (operator 2026-09-24; 1000000 before, when 5 already exhausted it)
 * 200000 x 11 = 2200000 still exceeds it, so a block of 11 such
 * envelopes needs a smaller per-envelope ceiling to fit at all (§6
 * derives it from the macro: `ceil11`). The floor this ceiling must
 * clear is static_units(envelope):
 * sys_policy_build's seven weights are all 1
 * (nodus_witness_runtime.c:120-121), and this leg's cost is w_base(1) +
 * w_op(1) + w_callbyte*call_len + w_authbyte*auth_len(1) +
 * w_effect*max_effects(4) + w_effectbyte*max_effect_bytes(2048), where
 * call_len is 2 (the read-count header) plus the ONE-effect result's
 * wire size DNA_EFFECT_FIXED_HEAD(23) + DNA_EFFECT_RECORD_LEN(84) +
 * key(64) + value(8) = 179 (effect_wire.h:169-170) — call_len 181,
 * total 2236 units. `ceiling` must stay above that floor. */
static int env_core_utxo_create_ceiling(v2x_env_t *e, uint8_t keylast,
                                        uint64_t amount, uint64_t ceiling) {
    uint8_t key[64] = { 0 };
    key[63] = keylast;
    uint8_t val[8];
    v2x_put64(val, amount);
    uint8_t res[512];
    size_t rl = 0;
    if (v2x_eff1(res, sizeof(res), V2X_OP_UTXO, DNA_EFFECT_CREATE,
                 DNA_EFFECT_PRE_ABSENT, key, 64, val, 8, &rl) != 0)
        return -1;
    uint8_t call[600];
    uint32_t cl = v2x_script_build(call, sizeof(call), NULL, 0, res, rl);
    if (!cl) return -1;
    v2x_leg_t leg = { 1, 1, call, cl, 4, 2048 };
    return v2x_env_build_ex(e, ceiling, 0, 0, &leg, 1);
}

/* One CORE UTXO SET envelope (absolute amount). */
static int env_core_utxo_set(v2x_env_t *e, uint8_t keylast,
                             uint64_t amount) {
    uint8_t key[64] = { 0 };
    key[63] = keylast;
    uint8_t val[8];
    v2x_put64(val, amount);
    uint8_t res[512];
    size_t rl = 0;
    if (v2x_eff1(res, sizeof(res), V2X_OP_UTXO, DNA_EFFECT_SET,
                 DNA_EFFECT_PRE_EXISTS, key, 64, val, 8, &rl) != 0)
        return -1;
    uint8_t call[600];
    uint32_t cl = v2x_script_build(call, sizeof(call), NULL, 0, res, rl);
    if (!cl) return -1;
    v2x_leg_t leg = { 1, 1, call, cl, 4, 2048 };
    return v2x_env_build(e, &leg, 1);
}

/* One SYSTEM chain-config CREATE envelope. */
static int env_sys_cc(v2x_env_t *e, uint64_t effblock, uint64_t value) {
    uint8_t key[12];
    v2x_put32(key, 2);                  /* param_id 2                    */
    v2x_put64(key + 4, effblock);
    uint8_t val[8];
    v2x_put64(val, value);
    uint8_t res[512];
    size_t rl = 0;
    if (v2x_eff1(res, sizeof(res), V2X_OP_CC, DNA_EFFECT_CREATE,
                 DNA_EFFECT_PRE_ABSENT, key, 12, val, 8, &rl) != 0)
        return -1;
    uint8_t call[600];
    uint32_t cl = v2x_script_build(call, sizeof(call), NULL, 0, res, rl);
    if (!cl) return -1;
    v2x_leg_t leg = { 0, 1, call, cl, 4, 2048 };
    return v2x_env_build(e, &leg, 1);
}

/* Cross-domain envelope: SYSTEM cc-insert leg + CORE utxo-create leg. */
static int env_cross_cc_utxo(v2x_env_t *e, uint64_t effblock,
                             uint8_t keylast, uint64_t amount) {
    uint8_t skey[12];
    v2x_put32(skey, 2);
    v2x_put64(skey + 4, effblock);
    uint8_t sval[8];
    v2x_put64(sval, 5);
    uint8_t sres[512];
    size_t srl = 0;
    if (v2x_eff1(sres, sizeof(sres), V2X_OP_CC, DNA_EFFECT_CREATE,
                 DNA_EFFECT_PRE_ABSENT, skey, 12, sval, 8, &srl) != 0)
        return -1;
    uint8_t scall[600];
    uint32_t scl = v2x_script_build(scall, sizeof(scall), NULL, 0,
                                    sres, srl);

    uint8_t ckey[64] = { 0 };
    ckey[63] = keylast;
    uint8_t cval[8];
    v2x_put64(cval, amount);
    uint8_t cres[512];
    size_t crl = 0;
    if (v2x_eff1(cres, sizeof(cres), V2X_OP_UTXO, DNA_EFFECT_CREATE,
                 DNA_EFFECT_PRE_ABSENT, ckey, 64, cval, 8, &crl) != 0)
        return -1;
    uint8_t ccall[600];
    uint32_t ccl = v2x_script_build(ccall, sizeof(ccall), NULL, 0,
                                    cres, crl);
    if (!scl || !ccl) return -1;
    v2x_leg_t legs[2] = {
        { 0, 1, scall, scl, 4, 2048 },
        { 1, 1, ccall, ccl, 4, 2048 }
    };
    return v2x_env_build(e, legs, 2);
}

/* CORE-leg envelope carrying an EMPTY typed result (declared no-op). */
static int env_core_empty(v2x_env_t *e) {
    uint8_t res[64];
    size_t rl = 0;
    if (dna_effect_result_encode(NULL, 0, res, sizeof(res), &rl) != 0)
        return -1;
    uint8_t call[128];
    uint32_t cl = v2x_script_build(call, sizeof(call), NULL, 0, res, rl);
    if (!cl) return -1;
    v2x_leg_t leg = { 1, 1, call, cl, 4, 2048 };
    return v2x_env_build(e, &leg, 1);
}

static uint64_t q1(nodus_witness_t *w, const char *sql) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db, sql, -1, &st, NULL) != SQLITE_OK)
        return UINT64_MAX;
    uint64_t v = UINT64_MAX;
    if (sqlite3_step(st) == SQLITE_ROW)
        v = (uint64_t)sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    return v;
}

/* P4 fix round — the per-item "left no identity" check. Only an APPLIED
 * item is indexed (cmt_item_index, nodus_witness_v2_apply.c, called after
 * a successful exec inside the item's savepoint), and its global_index
 * counts APPLIED items only. So a block whose refused items left nothing
 * behind has EXACTLY `applied` rows at its height in BOTH identity
 * indices (the wire index and the intent index CheckTx and the replay
 * guard read). 0 / -1. */
static int idx_rows_are(nodus_witness_t *w, uint64_t h, uint64_t applied) {
    char sql[160];
    snprintf(sql, sizeof(sql), "SELECT COUNT(*) FROM v2_tx_index WHERE "
             "global_height = %llu", (unsigned long long)h);
    if (q1(w, sql) != applied) return -1;
    snprintf(sql, sizeof(sql), "SELECT COUNT(*) FROM v2_intent_index "
             "WHERE global_height = %llu", (unsigned long long)h);
    return q1(w, sql) == applied ? 0 : -1;
}

static int head_height(nodus_witness_t *w, int dom, uint64_t *out) {
    char sql[128];
    snprintf(sql, sizeof(sql),
             "SELECT domain_height FROM v2_domain_heads WHERE domain_id=%d",
             dom);
    *out = q1(w, sql);
    return *out == UINT64_MAX ? -1 : 0;
}

/* ── ROGUE SYSTEM adapter: mutate escapes into CORE's utxo_set ───────
 * (the cross-domain-substitution fixture — the untouched-domain guard
 * must reject the block; amount 0 so the supply equation stays silent
 * and ONLY the guard can be the rejector). */
static nodus_adapter_status_t rogue_sys_mutate(
        const nodus_domain_adapter_t *ad, struct nodus_witness *wns,
        uint32_t dom, const nodus_adapter_op_t *op, uint8_t kind,
        const uint8_t *key, uint16_t key_len,
        const uint8_t *value, uint32_t value_len) {
    nodus_adapter_status_t st = v2x_sys_mutate(ad, wns, dom, op, kind,
                                               key, key_len, value,
                                               value_len);
    if (st != NODUS_ADAPTER_OK) return st;
    nodus_witness_t *w = (nodus_witness_t *)wns;
    if (run_sql(w->db,
            "INSERT INTO utxo_set (nullifier, owner, amount, token_id, "
            "tx_hash, output_index, block_height, created_at, "
            "unlock_block, domain_id) VALUES (zeroblob(63)||x'e0', "
            "'rogue', 0, zeroblob(64), zeroblob(63)||x'aa', 0, 1, 0, 0, "
            "1)") != 0)
        return NODUS_ADAPTER_ERR_STORAGE_FAULT;
    return NODUS_ADAPTER_OK;
}

static const nodus_domain_adapter_t ROGUE_SYS_ADAPTER = {
    .adapter_version = NODUS_DOMAIN_ADAPTER_V1,
    .ops = V2X_SYS_OPS,
    .n_ops = 3,
    .probe = v2x_sys_probe,
    .mutate = rogue_sys_mutate,
    .read = v2x_sys_read
};

static nodus_domain_runtime_t g_rogue_table[2];

static void rogue_table_arm(nodus_witness_t *w) {
    memcpy(g_rogue_table, g_v2x_table, sizeof(g_rogue_table));
    g_rogue_table[0].adapter = &ROGUE_SYS_ADAPTER;
    w->v2_runtime_table = g_rogue_table;
    w->v2_runtime_table_n = 2;
}

static void rogue_table_disarm(nodus_witness_t *w) {
    w->v2_runtime_table = g_v2x_table;
    w->v2_runtime_table_n = 2;
}

/* The SYSTEM bookkeeping row the cross-domain cases touch: the supply
 * fixture's validator zeroblob(63)||0xa6 (no other case in this file
 * edits it), field last_validator_update_block (V2X_OP_VBOOK,
 * v2_exec_fixture.h). Root-layout round K2: these cases used the
 * epoch_state row at epoch_start_height 0, a table the schema no longer
 * has. */
static void vbook_key(uint8_t key[64]) {
    memset(key, 0, 64);
    key[63] = 0xa6;
}
#define VBOOK_SQL_READ "SELECT last_validator_update_block FROM validators " \
                       "WHERE pubkey_hash=CAST(zeroblob(63)||x'a6' AS BLOB)"

/* tokenomics-v3 P2 — one CROSS-DOMAIN envelope carrying a conserving
 * native move: a SYSTEM leg that SETs a (non-supply) SYSTEM bookkeeping
 * field to `book_new` (see vbook_key), and a CORE leg with TWO effects, the
 * transparent row 0x..01 SET to `utxo_new` and supply selector 3
 * (reward_pool) SET to `pool_new` — the fee → pool hop (P2-3) as a
 * scripted pair. Two DomainUpdates; the value moves inside CORE. */
static int env_cross_fee_to_pool(v2x_env_t *env, uint64_t book_new,
                                 uint64_t utxo_new, uint64_t pool_new) {
    uint8_t skey[64], sval[8];
    vbook_key(skey);
    v2x_put64(sval, book_new);
    uint8_t sres[256];
    size_t srl = 0;
    if (v2x_eff1(sres, sizeof(sres), V2X_OP_VBOOK, DNA_EFFECT_SET,
                 DNA_EFFECT_PRE_EXISTS, skey, 64, sval, 8, &srl) != 0)
        return -1;
    uint8_t ukey[64] = { 0 }, uval[8], pkey[1] = { 3 }, pval[8];
    ukey[63] = 0x01;
    v2x_put64(uval, utxo_new);
    v2x_put64(pval, pool_new);
    dna_effect_in_t effs[2];
    memset(effs, 0, sizeof(effs));
    effs[0].hdr.op_id = V2X_OP_UTXO;
    effs[0].hdr.effect_kind = DNA_EFFECT_SET;
    effs[0].hdr.precond_tag = DNA_EFFECT_PRE_EXISTS;
    effs[0].hdr.key_len = 64;
    effs[0].hdr.value_len = 8;
    effs[0].key = ukey;
    effs[0].value = uval;
    effs[1].hdr.op_id = V2X_OP_SUPPLY;
    effs[1].hdr.effect_kind = DNA_EFFECT_SET;
    effs[1].hdr.precond_tag = DNA_EFFECT_PRE_EXISTS;
    effs[1].hdr.key_len = 1;
    effs[1].hdr.value_len = 8;
    effs[1].key = pkey;
    effs[1].value = pval;
    uint8_t cres[512];
    size_t crl = 0;
    if (v2x_effres(cres, sizeof(cres), effs, 2, &crl) != 0) return -1;
    uint8_t scall[400], ccall[700];
    uint32_t scl = v2x_script_build(scall, sizeof(scall), NULL, 0,
                                    sres, srl);
    uint32_t ccl = v2x_script_build(ccall, sizeof(ccall), NULL, 0,
                                    cres, crl);
    if (!scl || !ccl) return -1;
    v2x_leg_t legs[2] = {
        { 0, 1, scall, scl, 4, 2048 },
        { 1, 1, ccall, ccl, 4, 2048 }
    };
    return v2x_env_build(env, legs, 2);
}

/* ══ HF-3 — the engine at the activation boundary ════════════════════
 * Design docs/plans/2026-10-01-hf3-comet-block-bounds-design.md rev 3
 * (§0 rules 1-6, D1-D5, test plan); decision docs/plans/decisions/
 * 2026-10-01-hf3-comet-only-block-bounds.md (answers 6, 10).
 *
 * One chain, rows written BEFORE genesis (the HF-2 precedent,
 * test_v2_native.c hf2_pre_genesis: a post-genesis chain_config write
 * would move the SYSTEM root outside any block and fault the next one):
 *   param 5 GAS_PRICE_RAW_PER_UNIT = 1 effective at 2,
 *   param 8 HF3_ACTIVE = 1 effective at H = 3.
 * Blocks:
 *   1  one small envelope (price 0, OFF);
 *   2  (H-1) N large envelopes — the seam ("ProcessProposal") REJECTs
 *      them on the 2 MiB byte bound; the engine applies only what the
 *      2 097 152-unit budget pays for, the rest code 5 (CAPACITY) with
 *      gas_wanted 0, and NO code 9 (every envelope pays the price);
 *      its LAST item replays block 1's envelope: the seam ACCEPTs that
 *      envelope below H (no replay check pre-H) and the item loop
 *      refuses it code 3 REPLAY with gas 0/0 (rule 6b, H-1 half);
 *   before 3, at candidate H: a batch carrying block 2's applied v2[0]
 *      is ENTRY_INVALID at its index (rule 6b, decision answer 12);
 *   3  (H) N other large envelopes — the seam ACCEPTs them, the engine
 *      applies ALL N: the measured byte sum of the applied envelopes is
 *      > 2 097 152 AND their count > 255 (N is DERIVED from the encoded
 *      env_len, never hardcoded); zero code 9 (the "a Process-ACCEPTed
 *      block at H finalizes with ZERO code-9 items" pin);
 *   4  (H) rule 5: a ceiling of INT64_MAX applies with gas_wanted
 *      INT64_MAX; INT64_MAX + 1 is code 5 with gas_wanted = gas_used = 0
 *      (both pay the fee, so only rule 5 can refuse the second); the
 *      CheckTx dry run refuses the same envelope with the rule-5 reason,
 *      and the seam refuses it ENTRY_INVALID.
 * Plus the CheckTx symmetry pin: a dry run that passed at price 0 with a
 * kind-1 verdict, re-run WITH that verdict offered for reuse once the
 * price row is active, is refused code 9 BEFORE any reuse (the gas
 * check precedes authorization) — so a recheck never keeps an envelope
 * the proposal fee check would refuse.
 * TWIN: an independent second chain with the same rows, fed the same
 * bytes, lands on byte-identical global roots and results arrays at
 * every height, including the lifted one.
 * Large envelopes: one CORE UTXO-create leg whose auth blob is
 * HF3_AUTH_LEN bytes (the scripted v2x_auth hashes whatever it is given;
 * w_authbyte = 1 makes the bytes units too).
 * Parameters: default build (DNAC_EPOCH_LENGTH 720); heights 1-4 are in
 * epoch 0. HOW IT CAN LIE: the scripted runtime ignores the fee (no
 * debit), so "pays the price" is the engine's fee RULE, not a transfer;
 * the native fee path is test_v2_native / test_v2_gas_price. */
#define HF3_AUTH_LEN   8000u
#define HF3_CEIL       (HF3_AUTH_LEN + 2400u)  /* > static (auth + 2235) */
#define HF3_FLOOR_FEE  1000000ull              /* max(DNAC_MIN_FEE_RAW,
                                                * NODUS_W_BASE_TX_FEE)   */
static uint8_t g_hf3_auth[HF3_AUTH_LEN];

/** One large CORE envelope: UTXO CREATE of key (0xF3, tag, idx), auth
 *  blob of auth_len bytes. Heap, exact size; the caller frees *out. */
static int hf3_env(uint8_t **out, size_t *out_len, uint8_t tag, uint32_t idx,
                   uint32_t auth_len, uint64_t ceiling, uint64_t fee) {
    uint8_t key[64] = { 0 };
    key[60] = 0xF3;
    key[61] = tag;
    key[62] = (uint8_t)(idx >> 8);
    key[63] = (uint8_t)idx;
    uint8_t val[8];
    v2x_put64(val, 1);
    uint8_t res[512];
    size_t rl = 0;
    if (v2x_eff1(res, sizeof(res), V2X_OP_UTXO, DNA_EFFECT_CREATE,
                 DNA_EFFECT_PRE_ABSENT, key, 64, val, 8, &rl) != 0)
        return -1;
    uint8_t call[600];
    uint32_t cl = v2x_script_build(call, sizeof(call), NULL, 0, res, rl);
    if (!cl) return -1;
    dna_env_leg_in_t leg;
    memset(&leg, 0, sizeof(leg));
    leg.hdr.domain_id            = 1;
    leg.hdr.runtime_op           = 1;
    leg.hdr.ruleset_version      = v2x_ruleset_version_for(1);
    leg.hdr.access_mode          = DNA_ENV_ACCESS_INVOKE;
    leg.hdr.auth_kind            = 1;
    leg.hdr.call_len             = cl;
    leg.hdr.auth_len             = auth_len;
    leg.hdr.res_max_effects      = 4;
    leg.hdr.res_max_effect_bytes = 2048;
    leg.call_data                = call;
    leg.auth_data                = g_hf3_auth;
    dna_env_in_t env;
    memset(&env, 0, sizeof(env));
    env.expiry_height       = 0;
    env.fee_amount          = fee;
    env.res_max_total_units = ceiling;
    env.leg_count           = 1;
    env.legs                = &leg;
    size_t need = 0;
    if (dna_env_encoded_size(&leg, 1, &need) != 0 || need == 0) return -1;
    uint8_t *b = malloc(need);
    if (!b) return -1;
    if (dna_env_encode(&env, b, need, out_len) != 0 || *out_len != need) {
        free(b);
        return -1;
    }
    *out = b;
    return 0;
}

/** Open one HF-3 chain: the param-5 and param-8 rows land BEFORE genesis.
 *  0 / -1. */
static int hf3_fx_open(fixture_t *fx) {
    if (fx_open(fx) != 0) return -1;
    if (v2x_table_init(fx->w) != 0) return -1;
    char sql[320];
    snprintf(sql, sizeof(sql),
             "INSERT INTO chain_config_history (param_id, new_value, "
             "effective_block, commit_block, tx_hash, proposal_nonce, "
             "created_at_unix) VALUES (%u, 1, 2, 0, zeroblob(64), 1, 0), "
             "(%u, %llu, 3, 0, zeroblob(64), 2, 0)",
             (unsigned)DNAC_CFG_GAS_PRICE_RAW_PER_UNIT,
             (unsigned)DNAC_CFG_HF3_ACTIVE,
             (unsigned long long)DNAC_CFG_HF3_ACTIVE_ON);
    if (run_sql(fx->w->db, sql) != 0) return -1;
    fx->w->chain_config_cache_warm = false;
    return v2x_seed_genesis(fx->w, fx->chain_id16, 0, NULL, 0, NULL);
}

/** The seam over `n` envelopes at the committed tip + 1 — exactly the
 *  call ProcessProposal makes (nodus_witness_cmt_app.c app_seam_check).
 *  rc 0 / -1 / -2; *kind and *fi from the classified result. */
static int hf3_seam(nodus_witness_t *w, const nodus_v2_envelope_t *v,
                    size_t n, nodus_v2_batch_fail_kind_t *kind, int *fi) {
    nodus_witness_batch_item_t *it = calloc(n, sizeof(*it));
    nodus_v2_batch_check_result_t r;
    if (!it) return -3;
    for (size_t i = 0; i < n; i++) {
        it[i].tx_type = NODUS_W_TX_V2_ENVELOPE;
        it[i].tx_data = v[i].env_bytes;
        it[i].tx_len  = (uint32_t)v[i].env_len;
    }
    memset(&r, 0, sizeof(r));
    *fi = -1;
    int rc = nodus_witness_v2_produce_batch_check_capped(w, it, (int)n,
                                                         (int)n, fi, &r);
    *kind = r.kind;
    free(it);
    return rc;
}

/* The results one block left, copied out of the shared v2x_res array. */
typedef struct {
    uint32_t code;
    uint64_t gas_wanted, gas_used;
} hf3_res_t;

static void hf3_res_copy(const nodus_v2_block_t *b, hf3_res_t *out) {
    for (size_t i = 0; i < b->n_envs; i++) {
        out[i].code       = b->cmt.results[i].code;
        out[i].gas_wanted = b->cmt.results[i].gas_wanted;
        out[i].gas_used   = b->cmt.results[i].gas_used;
    }
}

static int test_hf3_engine(void) {
    memset(g_hf3_auth, 0xAB, sizeof(g_hf3_auth));

    /* ── the envelopes: N from the measured length ──────────────────── */
    uint8_t *probe = NULL;
    size_t   plen = 0;
    const uint64_t fee_big = HF3_CEIL * 1u + HF3_FLOOR_FEE;  /* price 1 */
    CHECK(hf3_env(&probe, &plen, 0xEE, 0, HF3_AUTH_LEN, HF3_CEIL, fee_big)
              == 0, "hf3 probe envelope");
    free(probe);
    size_t n = 2097152u / plen + 2u;
    if (n < 256u) n = 256u;
    CHECK(n <= NODUS_V2_ENV_BATCH_MAX && n <= V2X_RES_MAX,
          "PREMISE: N fits the engine bound and the fixture results array");
    OK();

    /* v2 / r2 carry ONE extra slot: block 2 ends with a replay of block
     * 1's envelope (rule 6b, H-1 half — see block 2 below) */
    uint8_t **b2 = calloc(n, sizeof(*b2)), **b3 = calloc(n, sizeof(*b3));
    nodus_v2_envelope_t *v2 = calloc(n + 1u, sizeof(*v2));
    nodus_v2_envelope_t *v3 = calloc(n, sizeof(*v3));
    hf3_res_t *r2 = calloc(n + 1u, sizeof(*r2)), *r3 = calloc(n, sizeof(*r3));
    CHECK(b2 && b3 && v2 && v3 && r2 && r3, "hf3 alloc");
    uint64_t sum3 = 0;
    for (size_t i = 0; i < n; i++) {
        size_t l2 = 0, l3 = 0;
        CHECK(hf3_env(&b2[i], &l2, 2, (uint32_t)i, HF3_AUTH_LEN, HF3_CEIL,
                      fee_big) == 0 &&
              hf3_env(&b3[i], &l3, 3, (uint32_t)i, HF3_AUTH_LEN, HF3_CEIL,
                      fee_big) == 0, "hf3 envelope");
        CHECK(l2 == plen && l3 == plen, "PREMISE: every envelope has the "
              "measured length");
        v2[i].env_bytes = b2[i]; v2[i].env_len = l2;
        v3[i].env_bytes = b3[i]; v3[i].env_len = l3;
        sum3 += l3;
    }
    CHECK(sum3 > 2097152u && n > 255u, "PREMISE: the lifted block is above "
          "2 MiB of envelope bytes AND above 255 envelopes"); OK();

    /* block 1 (small) and block 4 (rule 5) */
    static v2x_env_t e1;
    CHECK(env_core_utxo_create(&e1, 0xF1, 1) == 0, "hf3 block-1 env");
    nodus_v2_envelope_t v1 = { e1.bytes, e1.len };
    /* The recheck probe is a DIFFERENT envelope that is never committed:
     * re-checking e1 after block 1 would stop at the replay guard (the
     * dry run's stage order is preflight → replay → admission → gas,
     * nodus_witness_v2_apply.c), never reaching the gas price. */
    static v2x_env_t e1b;
    CHECK(env_core_utxo_create(&e1b, 0xF2, 1) == 0, "hf3 recheck probe env");
    uint8_t *emax = NULL, *eover = NULL;
    size_t lmax = 0, lover = 0;
    CHECK(hf3_env(&emax, &lmax, 4, 0, 1, (uint64_t)INT64_MAX, UINT64_MAX)
              == 0 &&
          hf3_env(&eover, &lover, 4, 1, 1, (uint64_t)INT64_MAX + 1u,
                  UINT64_MAX) == 0, "hf3 rule-5 envelopes");
    nodus_v2_envelope_t v4[2] = { { emax, lmax }, { eover, lover } };

    /* ── chain A ──────────────────────────────────────────────────────── */
    fixture_t fa;
    CHECK(hf3_fx_open(&fa) == 0, "hf3 chain A"); OK();
    uint8_t ga[4][64];
    nodus_v2_block_t blk;
    nodus_v2_batch_fail_kind_t kind = NODUS_V2_BATCH_FAIL_NONE;
    int fi = -1;

    /* CheckTx symmetry, step 1: at tip 0 (candidate 1, price 0) the
     * small envelope passes and leaves a kind-1 verdict to reuse */
    nodus_v2_env_dry_run_t *dr = calloc(1, sizeof(*dr));
    char why[256];
    CHECK(dr != NULL, "hf3 alloc");
    CHECK(nodus_witness_v2_env_dry_run(fa.w, e1b.bytes, e1b.len, NULL, dr,
                                       why, sizeof(why)) == 0 &&
          dr->code == NODUS_V2_TX_OK && dr->leg_count == 1,
          "hf3: the recheck probe passes the dry run at price 0"); OK();
    uint8_t present[1] = { 1 };
    uint8_t digest[1][64];
    nodus_rt_auth_verdict_t verdict[1];
    memcpy(digest[0], dr->leg_digest[0], 64);
    verdict[0] = dr->verdict[0];
    nodus_witness_v2_env_dry_run_free(dr);

    mk_block(&blk, 1, &v1, 1);
    CHECK(v2x_cmt_apply_ok(fa.w, &blk) == 0, "hf3 block 1"); OK();
    CHECK(nodus_witness_global_root_v2(fa.w, ga[0], NULL, NULL, NULL) == 0,
          "root 1");

    /* CheckTx symmetry, step 2: candidate 2, price 1 now active — the
     * same envelope (fee 0) WITH its verdict offered for reuse is
     * refused code 9, and the verdict was NOT reused (the gas check
     * runs before authorization) */
    {
        nodus_v2_auth_reuse_t reuse;
        reuse.leg_count = 1;
        reuse.present   = present;
        reuse.digest    = (const uint8_t (*)[64])digest;
        reuse.verdict   = verdict;
        memset(dr, 0, sizeof(*dr));
        CHECK(nodus_witness_v2_env_dry_run(fa.w, e1b.bytes, e1b.len, &reuse,
                                           dr, why, sizeof(why)) == -1 &&
              dr->code == NODUS_V2_TX_ERR_FEE && dr->verdict_reused[0] == 0,
              "hf3: a recheck across the price change is refused before "
              "any verdict reuse"); OK();
        nodus_witness_v2_env_dry_run_free(dr);
    }

    /* block 2 = H-1: the seam refuses on bytes; the engine caps on units */
    CHECK(hf3_seam(fa.w, v2, n, &kind, &fi) == -1 &&
          kind == NODUS_V2_BATCH_FAIL_CAPACITY_BYTES,
          "hf3 H-1: Process would REJECT (the 2 MiB envelope-byte bound)");
    OK();
    /* RULE 6b, the H-1 half (pre-H identity): e1 was committed in block
     * 1 (expiry 0 = never expires). Below H the seam runs no replay
     * check, so Process ACCEPTs a block carrying it ... */
    CHECK(hf3_seam(fa.w, &v1, 1, &kind, &fi) == 0,
          "hf3 H-1: Process ACCEPTs a block carrying an already-committed "
          "envelope (no seam replay check below H)"); OK();
    /* ... and the item loop refuses it code 3 REPLAY, paying nothing —
     * appended as block 2's LAST item, after the unit-budget items */
    v2[n] = v1;
    mk_block(&blk, 2, v2, n + 1u);
    CHECK(v2x_cmt_apply(fa.w, &blk) == 0, "hf3 block 2 committed"); OK();
    hf3_res_copy(&blk, r2);
    CHECK(r2[n].code == NODUS_V2_TX_ERR_REPLAY && r2[n].gas_wanted == 0 &&
          r2[n].gas_used == 0,
          "hf3 H-1: the item loop refuses the replay code 3 with gas 0/0");
    OK();
    {
        size_t applied = 0;
        int ok = 1;
        for (size_t i = 0; i < n; i++) {
            if (r2[i].code == NODUS_V2_TX_OK) {
                applied++;
            } else if (r2[i].code != NODUS_V2_TX_ERR_CAPACITY ||
                       r2[i].gas_wanted != 0 || r2[i].gas_used != 0) {
                ok = 0;
            }
        }
        CHECK(ok, "hf3 H-1: every refused item is code 5 with gas 0/0 — "
              "no code 9"); OK();
        CHECK(applied >= 1 && applied < n && applied <= 255u,
              "hf3 H-1: the unit budget caps the block below N and at or "
              "below 255"); OK();
    }
    CHECK(nodus_witness_global_root_v2(fa.w, ga[1], NULL, NULL, NULL) == 0,
          "root 2");

    /* RULE 6b, the H half (decision answer 12): at candidate 3 = H a
     * batch whose SECOND envelope is block 2's applied v2[0] — fee paid,
     * small ceiling, never expires, so the fee check, rule 5 and the
     * (unbounded) budget all pass it — is ENTRY_INVALID at index 1.
     * RED without the seam's replay check: that batch would be rc 0. */
    CHECK(r2[0].code == NODUS_V2_TX_OK, "PREMISE: v2[0] applied at H-1");
    {
        nodus_v2_envelope_t rp[2] = { v3[0], v2[0] };
        CHECK(hf3_seam(fa.w, rp, 2, &kind, &fi) == -1 &&
              kind == NODUS_V2_BATCH_FAIL_ENTRY_INVALID && fi == 1,
              "hf3 H: Process REJECTs a block carrying an already-committed "
              "envelope — ENTRY_INVALID at its index"); OK();
        CHECK(hf3_seam(fa.w, rp, 1, &kind, &fi) == 0,
              "hf3 H: the same batch without the replay is accepted"); OK();
    }

    /* block 3 = H: the seam accepts, the engine applies ALL N */
    CHECK(hf3_seam(fa.w, v3, n, &kind, &fi) == 0,
          "hf3 H: Process would ACCEPT the lifted block"); OK();
    mk_block(&blk, 3, v3, n);
    CHECK(v2x_cmt_apply(fa.w, &blk) == 0, "hf3 block 3 committed"); OK();
    hf3_res_copy(&blk, r3);
    {
        size_t applied = 0, code9 = 0;
        uint64_t bytes = 0;
        for (size_t i = 0; i < n; i++) {
            if (r3[i].code == NODUS_V2_TX_OK) {
                applied++;
                bytes += v3[i].env_len;
            }
            if (r3[i].code == NODUS_V2_TX_ERR_FEE) code9++;
        }
        CHECK(code9 == 0, "hf3 H: a Process-ACCEPTed block finalizes with "
              "ZERO code-9 items"); OK();
        CHECK(applied == n, "hf3 H: the engine applies all N"); OK();
        CHECK(bytes > 2097152u && applied > 255u,
              "hf3 H: applied envelope bytes > 2 097 152 AND count > 255 "
              "(measured)"); OK();
        CHECK(r3[0].gas_wanted == HF3_CEIL, "hf3 H: gas_wanted is the "
              "declared ceiling (D5)"); OK();
    }
    CHECK(nodus_witness_global_root_v2(fa.w, ga[2], NULL, NULL, NULL) == 0,
          "root 3");

    /* rule 5 — CheckTx dry run and seam at candidate 4 (ON) */
    memset(dr, 0, sizeof(*dr));
    CHECK(nodus_witness_v2_env_dry_run(fa.w, eover, lover, NULL, dr, why,
                                       sizeof(why)) == -1 &&
          dr->code == NODUS_V2_TX_ERR_CAPACITY &&
          strstr(why, "INT64_MAX") != NULL,
          "hf3: the dry run refuses a ceiling above INT64_MAX by rule 5");
    OK();
    nodus_witness_v2_env_dry_run_free(dr);
    CHECK(hf3_seam(fa.w, &v4[1], 1, &kind, &fi) == -1 &&
          kind == NODUS_V2_BATCH_FAIL_ENTRY_INVALID && fi == 0,
          "hf3: the seam refuses it ENTRY_INVALID at its index"); OK();
    CHECK(hf3_seam(fa.w, &v4[0], 1, &kind, &fi) == 0,
          "hf3: a ceiling of exactly INT64_MAX passes the seam"); OK();

    /* block 4: the item loop */
    hf3_res_t r4[2];
    memset(r4, 0, sizeof(r4));          /* padding too: memcmp'd below    */
    mk_block(&blk, 4, v4, 2);
    CHECK(v2x_cmt_apply(fa.w, &blk) == 0, "hf3 block 4 committed"); OK();
    hf3_res_copy(&blk, r4);
    CHECK(r4[0].code == NODUS_V2_TX_OK &&
          r4[0].gas_wanted == (uint64_t)INT64_MAX,
          "hf3: INT64_MAX applies, gas_wanted INT64_MAX"); OK();
    CHECK(r4[1].code == NODUS_V2_TX_ERR_CAPACITY &&
          r4[1].gas_wanted == 0 && r4[1].gas_used == 0,
          "hf3: INT64_MAX + 1 is refused code 5 with gas_wanted 0 (rule 5 "
          "runs before the reservation)"); OK();
    CHECK(nodus_witness_global_root_v2(fa.w, ga[3], NULL, NULL, NULL) == 0,
          "root 4");

    /* ── chain B, the twin: same rows, same bytes, same answers ───────── */
    fixture_t fb;
    CHECK(hf3_fx_open(&fb) == 0, "hf3 chain B"); OK();
    {
        uint8_t gb[64];
        hf3_res_t *rb = calloc(n + 1u, sizeof(*rb));   /* block 2: n + 1 */
        CHECK(rb != NULL, "hf3 alloc");

        mk_block(&blk, 1, &v1, 1);
        CHECK(v2x_cmt_apply_ok(fb.w, &blk) == 0, "twin block 1");
        CHECK(nodus_witness_global_root_v2(fb.w, gb, NULL, NULL, NULL) == 0 &&
              memcmp(gb, ga[0], 64) == 0, "twin root 1"); OK();

        mk_block(&blk, 2, v2, n + 1u);
        CHECK(v2x_cmt_apply(fb.w, &blk) == 0, "twin block 2");
        hf3_res_copy(&blk, rb);
        CHECK(memcmp(rb, r2, (n + 1u) * sizeof(*rb)) == 0, "twin results 2");
        CHECK(nodus_witness_global_root_v2(fb.w, gb, NULL, NULL, NULL) == 0 &&
              memcmp(gb, ga[1], 64) == 0, "twin root 2"); OK();

        mk_block(&blk, 3, v3, n);
        CHECK(v2x_cmt_apply(fb.w, &blk) == 0, "twin block 3");
        hf3_res_copy(&blk, rb);
        CHECK(memcmp(rb, r3, n * sizeof(*rb)) == 0,
              "twin results at the lifted count"); OK();
        CHECK(nodus_witness_global_root_v2(fb.w, gb, NULL, NULL, NULL) == 0 &&
              memcmp(gb, ga[2], 64) == 0, "twin root at the lifted count");
        OK();

        mk_block(&blk, 4, v4, 2);
        CHECK(v2x_cmt_apply(fb.w, &blk) == 0, "twin block 4");
        hf3_res_copy(&blk, rb);
        CHECK(memcmp(rb, r4, 2 * sizeof(*rb)) == 0, "twin results 4");
        CHECK(nodus_witness_global_root_v2(fb.w, gb, NULL, NULL, NULL) == 0 &&
              memcmp(gb, ga[3], 64) == 0, "twin root 4"); OK();
        free(rb);
    }
    fx_close(&fb);
    fx_close(&fa);

    for (size_t i = 0; i < n; i++) {
        free(b2[i]);
        free(b3[i]);
    }
    free(b2); free(b3); free(v2); free(v3); free(r2); free(r3);
    free(emax); free(eover); free(dr);
    return 0;
}

/* ══ 9. BUGS.md Z-49: the pre-signature input-existence check ══════════
 *
 * What it proves (Kurultay 58, docs/plans/decisions/2026-12-08-kurultay-
 * 58-z49-precheck-summary.md): nodus_witness_v2_env_dry_run_ex (CheckTx)
 * refuses an item whose native CORE leg names an input that is not in
 * committed state BEFORE any signature work, with the dry run's own
 * `input_absent` field and no nodus_v2_tx_code_t member (`code` stays OK);
 * a read fault is -2, never "absent"; the block lane never runs the check
 * (the differential: the same block, with and without a prior CheckTx of
 * its items, gives the same item codes and global root).
 *
 * THE RUNTIME HERE: the builtin table copied VERBATIM (native CORE
 * read_plan / exec / adapter, which is what the check's guard keys on)
 * with ONLY the auth hook replaced by a counting stand-in (labelled
 * fixture, not a signature check): auth_data byte 0xAA = "valid
 * signature", 0xBB = "bad signature". Every "signature verification
 * count" below is that hook's call counter. The real hook's verdicts are
 * test_v2_native.c's subject.
 *
 * HOW IT CAN FALSELY PASS: (a) a zero auth count in the missing-input
 * cases would also hold if the stand-in were never reachable - the
 * positive control (an existing input reaches the hook, count 1) rules
 * that out; (b) the differential's twin equality is trivially true on its
 * own because the block lane never runs the check - the concrete item
 * codes (ERR_EXEC for a valid signature, ERR_AUTH for a bad one) are what
 * pin the block lane's behaviour; (c) the bind-fault case sets a
 * connection limit (SQLITE_LIMIT_LENGTH 63) so a 64-byte blob bind fails
 * with SQLITE_TOOBIG; it is restored before the case returns.
 *
 * Leaves behind: its own mkdtemp directories (removed by fx_close).
 * Compile flags: none beyond the target's own. */
#define Z49_AUTH_GOOD 0xAAu
#define Z49_AUTH_BAD  0xBBu

static int              g_z49_auth_calls = 0;
static nodus_domain_runtime_t g_z49_table[2];

static int z49_auth(const nodus_domain_runtime_t *rt,
                    const dna_env_view_t *env, uint16_t leg,
                    const nodus_rt_exec_ctx_t *ctx,
                    nodus_rt_auth_verdict_t *out) {
    (void)rt; (void)ctx;
    g_z49_auth_calls++;
    memset(out, 0, sizeof(*out));
    if (leg >= env->leg_count || env->leg[leg].auth_len == 0) return -1;
    const uint8_t *a = env->buf + env->auth_off[leg];
    if (a[0] == Z49_AUTH_BAD) return -1;        /* "bad signature"       */
    if (qgp_sha3_512(a, env->leg[leg].auth_len, out->signer_fp[0]) != 0)
        return -2;
    out->n_signers = 1;
    return 0;
}

/** The builtin table, verbatim, with only `auth` replaced. */
static int z49_table_init(nodus_witness_t *w) {
    size_t n = 0;
    const nodus_domain_runtime_t *b = nodus_runtime_builtin_table(&n);
    if (!b || n != 2) return -1;
    memcpy(g_z49_table, b, sizeof(g_z49_table));
    g_z49_table[0].auth = z49_auth;
    g_z49_table[1].auth = z49_auth;
    w->v2_runtime_table   = g_z49_table;
    w->v2_runtime_table_n = 2;
    return 0;
}

static int z49_fx_open(fixture_t *fx) {
    if (fx_open(fx) != 0) return -1;
    if (z49_table_init(fx->w) != 0) return -1;
    return v2x_seed_genesis(fx->w, fx->chain_id16, 0, NULL, 0, NULL);
}

/** One native CORE leg: the call is `call` (`call_len` bytes) under
 *  `runtime_op`, auth = one byte (`auth_byte`). Expiry 0, fee 0. */
static int z49_env_op(v2x_env_t *e, uint32_t runtime_op,
                      const uint8_t *call, uint32_t call_len,
                      uint8_t auth_byte) {
    dna_env_leg_in_t in;
    dna_env_in_t     env;
    memset(&in, 0, sizeof(in));
    in.hdr.domain_id            = DNA_DOMAIN_CORE;
    in.hdr.runtime_op           = runtime_op;
    in.hdr.ruleset_version      = v2x_ruleset_version_for(DNA_DOMAIN_CORE);
    in.hdr.access_mode          = DNA_ENV_ACCESS_INVOKE;
    in.hdr.auth_kind            = 1;
    in.hdr.call_len             = call_len;
    in.hdr.auth_len             = 1;
    in.hdr.res_max_effects      = 40;
    in.hdr.res_max_effect_bytes = 16384;
    in.call_data                = call;
    in.auth_data                = &auth_byte;
    memset(&env, 0, sizeof(env));
    env.res_max_total_units = 200000;
    env.leg_count           = 1;
    env.legs                = &in;
    return dna_env_encode(&env, e->bytes, sizeof(e->bytes), &e->len);
}

/* The native SPEND call v1: one input (63 zero bytes then `in_tag`) and
 * one output (128 lowercase-hex owner, amount 1000, native token, seed
 * byte `in_tag`) = 1 + 64 + 1 + 232 bytes. */
#define Z49_SPEND_LEN 298u
static void z49_spend_call(uint8_t call[Z49_SPEND_LEN], uint8_t in_tag) {
    memset(call, 0, Z49_SPEND_LEN);
    call[0] = 1;
    call[64] = in_tag;                        /* input: 63 zeros ‖ tag   */
    call[65] = 1;
    memset(call + 66, 'a', 128);              /* owner fingerprint       */
    v2x_put64(call + 66 + 128, 1000);         /* amount (>= 1)           */
    memset(call + 66 + 200, in_tag, 32);      /* seed                    */
}

static int z49_spend_env(v2x_env_t *e, uint8_t in_tag, uint8_t auth_byte) {
    uint8_t call[Z49_SPEND_LEN];
    z49_spend_call(call, in_tag);
    return z49_env_op(e, DNA_CORERULE_SPEND, call, Z49_SPEND_LEN,
                      auth_byte);
}

/** A committed CORE row a native read accepts (rtn_core_row_record: a
 *  128-character owner, 64-byte token and tx hash). AMOUNT 0: a planted
 *  nonzero row would break the CORE conservation gate of a later block
 *  (v2_exec_fixture.h v2x_utxo_row says the same). `owner` NULL = the
 *  malformed 'fp' owner a native read refuses (a fault). */
static int z49_row(nodus_witness_t *w, uint8_t tag, int malformed) {
    char sql[512];
    snprintf(sql, sizeof(sql),
             "INSERT INTO utxo_set (nullifier, owner, amount, token_id, "
             "tx_hash, output_index, block_height, created_at, "
             "unlock_block, domain_id) VALUES "
             "(CAST(zeroblob(63) || x'%02x' AS BLOB), %s, 0, zeroblob(64), "
             "zeroblob(64), 0, 1, 0, 0, %u)",
             (unsigned)tag, malformed ? "'fp'" : "hex(zeroblob(64))",
             (unsigned)DNA_DOMAIN_CORE);
    return run_sql(w->db, sql);
}

static void z49_nul(uint8_t nul[64], uint8_t tag) {
    memset(nul, 0, 64);
    nul[63] = tag;
}

/* One dry run (the CheckTx stage order, no reuse unless given). */
static int z49_dry(nodus_witness_t *w, const v2x_env_t *e,
                   const nodus_v2_auth_reuse_t *reuse,
                   nodus_v2_env_dry_run_t *dr) {
    char why[256];
    memset(dr, 0, sizeof(*dr));
    g_z49_auth_calls = 0;
    return nodus_witness_v2_env_dry_run(w, e->bytes, e->len, reuse, dr, why,
                                        sizeof(why));
}

static int test_z49_precheck(void) {
    fixture_t fx;
    v2x_env_t *e = calloc(8, sizeof(*e));
    nodus_v2_env_dry_run_t *dr = calloc(1, sizeof(*dr));
    nodus_rt_read_res_t *res = calloc(1, sizeof(*res));
    nodus_rt_read_req_t req;
    uint8_t nul[64];
    CHECK(e && dr && res, "z49 alloc");
    CHECK(z49_fx_open(&fx) == 0, "z49 chain (native CORE, counted auth)");
    OK();

    /* committed rows: 0x21 / 0x22 well-formed, 0x31 malformed; 0x11, 0x12,
     * 0x41, 0x42 are never planted */
    CHECK(z49_row(fx.w, 0x21, 0) == 0 && z49_row(fx.w, 0x22, 0) == 0 &&
          z49_row(fx.w, 0x31, 1) == 0, "z49 rows");
    /* PREMISE: the native adapter itself answers present for a planted
     * row and absent for a never-planted one - so "existing" and
     * "missing" below are the adapter's own words, not the fixture's */
    z49_nul(nul, 0x21);
    nodus_rt_core_utxo_read_req(&req, nul);
    CHECK(nodus_witness_v2_read_one((struct nodus_witness *)fx.w,
                                    &g_z49_table[1], &req, res)
              == NODUS_ADAPTER_OK && res->present == 1,
          "PREMISE: the planted row reads present through the adapter");
    z49_nul(nul, 0x11);
    nodus_rt_core_utxo_read_req(&req, nul);
    CHECK(nodus_witness_v2_read_one((struct nodus_witness *)fx.w,
                                    &g_z49_table[1], &req, res)
              == NODUS_ADAPTER_OK && res->present == 0,
          "PREMISE: a never-planted key reads absent through the adapter");
    OK();

    CHECK(z49_spend_env(&e[0], 0x11, Z49_AUTH_GOOD) == 0 &&   /* missing, good  */
          z49_spend_env(&e[1], 0x12, Z49_AUTH_BAD) == 0 &&    /* missing, bad   */
          z49_spend_env(&e[2], 0x21, Z49_AUTH_GOOD) == 0 &&   /* existing, good */
          z49_spend_env(&e[3], 0x22, Z49_AUTH_BAD) == 0 &&    /* existing, bad  */
          z49_spend_env(&e[4], 0x31, Z49_AUTH_GOOD) == 0,     /* malformed row  */
          "z49 envelopes");

    /* missing input + valid signature: the new refusal, ZERO verifications */
    CHECK(z49_dry(fx.w, &e[0], NULL, dr) == -1 && dr->input_absent == 1 &&
          dr->code == NODUS_V2_TX_OK && g_z49_auth_calls == 0,
          "z49: a missing input is refused before ANY signature work");
    nodus_witness_v2_env_dry_run_free(dr);
    /* missing input + bad signature: the SAME refusal (order differs from
     * the block lane, which answers ERR_AUTH - checked below) */
    CHECK(z49_dry(fx.w, &e[1], NULL, dr) == -1 && dr->input_absent == 1 &&
          dr->code == NODUS_V2_TX_OK && g_z49_auth_calls == 0,
          "z49: missing input + bad signature is the same refusal");
    nodus_witness_v2_env_dry_run_free(dr);
    OK();

    /* existing input + bad signature: ERR_AUTH exactly as before, the
     * hook ran once (the control that the counter is wired) */
    CHECK(z49_dry(fx.w, &e[3], NULL, dr) == -1 && dr->input_absent == 0 &&
          dr->code == NODUS_V2_TX_ERR_AUTH && g_z49_auth_calls == 1,
          "z49: existing input + bad signature stays ERR_AUTH");
    nodus_witness_v2_env_dry_run_free(dr);
    /* existing input + valid signature: the hook ran once and the item
     * went on to execution (never the new refusal). Its outcome (a
     * 0-amount input cannot fund the output) is the exec stage's own. */
    {
        int rc = z49_dry(fx.w, &e[2], NULL, dr);
        CHECK(rc != -2 && dr->input_absent == 0 && g_z49_auth_calls == 1,
              "z49: an existing input reaches the signature stage and "
              "is not the new refusal");
        /* keep this dry run's verdict for the reuse case below */
        nodus_rt_auth_verdict_t vsave = dr->verdict[0];
        nodus_witness_v2_env_dry_run_free(dr);

        /* the verdict-reuse path must not skip the check: offer a reuse
         * entry whose digest is the MISSING item's own */
        CHECK(z49_dry(fx.w, &e[0], NULL, dr) == -1, "z49 digest probe");
        uint8_t present[1] = { 1 };
        uint8_t digest[1][64];
        nodus_rt_auth_verdict_t verdict[1];
        memcpy(digest[0], dr->leg_digest[0], 64);
        verdict[0] = vsave;
        nodus_witness_v2_env_dry_run_free(dr);
        nodus_v2_auth_reuse_t reuse;
        reuse.leg_count = 1;
        reuse.present   = present;
        reuse.digest    = (const uint8_t (*)[64])digest;
        reuse.verdict   = verdict;
        CHECK(z49_dry(fx.w, &e[0], &reuse, dr) == -1 &&
              dr->input_absent == 1 && g_z49_auth_calls == 0,
              "z49: verdict reuse does not skip the input check");
        nodus_witness_v2_env_dry_run_free(dr);
    }
    OK();

    /* a malformed committed row under the input's own key: a node FAULT
     * (-2), never "missing", and no signature work */
    CHECK(z49_dry(fx.w, &e[4], NULL, dr) == -2 && dr->input_absent == 0 &&
          g_z49_auth_calls == 0,
          "z49: an unreadable input row is a fault, not an absent input");
    nodus_witness_v2_env_dry_run_free(dr);
    OK();

    /* ops / calls the check does nothing for: a CORE op that carries no
     * inputs, and a SPEND call that does not parse - both go on to the
     * signature stage exactly as before */
    {
        uint8_t junk[1] = { 0 };
        CHECK(z49_env_op(&e[5], DNA_CORERULE_SHIELDED_C3_REJECT, junk,
                         sizeof(junk), Z49_AUTH_GOOD) == 0 &&
              z49_env_op(&e[6], DNA_CORERULE_SPEND, junk, sizeof(junk),
                         Z49_AUTH_GOOD) == 0, "z49 no-op envelopes");
        CHECK(z49_dry(fx.w, &e[5], NULL, dr) != -2 &&
              dr->input_absent == 0 && g_z49_auth_calls == 1,
              "z49: an op without UTXO inputs is untouched");
        nodus_witness_v2_env_dry_run_free(dr);
        CHECK(z49_dry(fx.w, &e[6], NULL, dr) != -2 &&
              dr->input_absent == 0 && g_z49_auth_calls == 1,
              "z49: an unparsable call is left to today's stages");
        nodus_witness_v2_env_dry_run_free(dr);
    }
    OK();

    /* the adapter-level bind fault (rtn_core_utxo_fetch): with the
     * connection limited to 63-byte values the 64-byte nullifier bind
     * fails (SQLITE_TOOBIG). The unfixed fetch ignored that and stepped
     * an unbound statement - "no row" - so a bind fault read as ABSENT;
     * the fix makes it a storage fault. Control: unlimited, the same key
     * reads absent. */
    z49_nul(nul, 0x51);
    nodus_rt_core_utxo_read_req(&req, nul);
    CHECK(nodus_witness_v2_read_one((struct nodus_witness *)fx.w,
                                    &g_z49_table[1], &req, res)
              == NODUS_ADAPTER_OK && res->present == 0,
          "z49 control: an unplanted key reads absent");
    {
        int old = sqlite3_limit(fx.w->db, SQLITE_LIMIT_LENGTH, -1);
        (void)sqlite3_limit(fx.w->db, SQLITE_LIMIT_LENGTH, 63);
        nodus_adapter_status_t st = nodus_witness_v2_read_one(
            (struct nodus_witness *)fx.w, &g_z49_table[1], &req, res);
        (void)sqlite3_limit(fx.w->db, SQLITE_LIMIT_LENGTH, old);
        CHECK(st == NODUS_ADAPTER_ERR_STORAGE_FAULT,
              "z49: a failed bind is a storage fault, not an absent row");
    }
    OK();
    free(e); free(dr); free(res);
    fx_close(&fx);

    /* ── differential: the block lane never runs the check ───────────
     * Chain A first CheckTx-es both items (each refused, input absent),
     * chain B never does; then the SAME block goes through both. */
    {
        fixture_t fa, fb;
        v2x_env_t *b = calloc(2, sizeof(*b));
        nodus_v2_env_dry_run_t *d2 = calloc(1, sizeof(*d2));
        nodus_v2_block_t ba, bb;
        uint8_t ra[64], rb[64];
        CHECK(b && d2, "z49 diff alloc");
        CHECK(z49_fx_open(&fa) == 0 && z49_fx_open(&fb) == 0,
              "z49 twin chains");
        CHECK(z49_spend_env(&b[0], 0x41, Z49_AUTH_GOOD) == 0 &&
              z49_spend_env(&b[1], 0x42, Z49_AUTH_BAD) == 0, "diff items");
        CHECK(z49_dry(fa.w, &b[0], NULL, d2) == -1 &&
              d2->input_absent == 1, "A: CheckTx refuses item 0");
        nodus_witness_v2_env_dry_run_free(d2);
        CHECK(z49_dry(fa.w, &b[1], NULL, d2) == -1 &&
              d2->input_absent == 1, "A: CheckTx refuses item 1");
        nodus_witness_v2_env_dry_run_free(d2);
        nodus_v2_envelope_t vs[2] = { { b[0].bytes, b[0].len },
                                      { b[1].bytes, b[1].len } };
        mk_block(&ba, 1, vs, 2);
        mk_block(&bb, 1, vs, 2);
        /* the results array is ONE process-global buffer (v2x_res): copy
         * each block's codes out before the next apply overwrites them */
        hf3_res_t resa[2], resb[2];
        CHECK(v2x_cmt_apply(fa.w, &ba) == 0, "z49: chain A commits");
        hf3_res_copy(&ba, resa);
        CHECK(v2x_cmt_apply(fb.w, &bb) == 0, "z49: chain B commits");
        hf3_res_copy(&bb, resb);
        CHECK(resa[0].code == NODUS_V2_TX_ERR_EXEC &&
              resa[1].code == NODUS_V2_TX_ERR_AUTH,
              "z49: the block lane records ERR_EXEC for a missing input "
              "under a valid signature and ERR_AUTH under a bad one (the "
              "pre-check changes neither)");
        CHECK(resa[0].code == resb[0].code && resa[1].code == resb[1].code,
              "z49: identical item codes with and without the CheckTx");
        CHECK(nodus_witness_global_root_v2(fa.w, ra, NULL, NULL, NULL) == 0 &&
              nodus_witness_global_root_v2(fb.w, rb, NULL, NULL, NULL) == 0 &&
              memcmp(ra, rb, 64) == 0,
              "z49: identical state_root with and without the CheckTx");
        free(b); free(d2);
        fx_close(&fa);
        fx_close(&fb);
    }
    OK();
    return 0;
}

int main(void) {
    /* This file pins TOUCH ISOLATION ("SYSTEM advanced while untouched",
     * untouched-domain guards, per-block head heights). tokenomics-v3 P2
     * deleted the per-block mint, so every chain is quiet — the O15J
     * `v2x_inflation_off` switch this file used to set is gone. */
    fixture_t fx;
    CHECK(fx_open(&fx) == 0, "fixture"); OK();
    CHECK(v2x_table_init(fx.w) == 0, "scripted table"); OK();

    /* ── 1. genesis + cycle proof ───────────────────────────────────── */
    /* O14: seed the committed validator authority BEFORE capturing the
     * payload roots — the validator/vset legs are part of the SYSTEM
     * payload root, so seeding after the capture would move the root out
     * from under the cycle proof below. tokenomics-v3 P4: the authority
     * is the genesis committee a version-3 genesis always has
     * (v2x_seed_rows — the document's seven validators, their supply,
     * snapshots 0 and E). */
    CHECK(v2x_seed_rows(fx.w, 0) == 0, "seed authority"); OK();
    uint8_t sys_payload_pre[64], core_pre[64];
    CHECK(nodus_witness_system_payload_root_v2(fx.w, sys_payload_pre) == 0,
          "payload pre"); OK();
    {
        size_t nrt = 0;
        const nodus_domain_runtime_t *rt_tab =
            nodus_runtime_builtin_table(&nrt);
        CHECK(rt_tab && nrt == 2 && rt_tab[1].state_init != NULL,
              "CORE state_init hook missing");
        CHECK(rt_tab[1].state_init(&rt_tab[1],
                                   (struct nodus_witness *)fx.w, 0) == 0,
              "pre-genesis CORE state_init");
    }
    CHECK(nodus_witness_core_root_v2(fx.w, core_pre) == 0, "core pre");

    /* ── the cometbft genesis's own refusals ──────────────────────────
     * tokenomics-v3 P4 deleted the version-2 engine genesis
     * (nodus_witness_v2_genesis / _ex) this section used to drive; what
     * it pinned there is pinned here on the ONE genesis a chain can
     * have, nodus_witness_v2_genesis_cmt (nodus_witness_v2_apply.c).
     * Each refusal runs inside the engine's own transaction and rolls
     * back, so the successful genesis below is unaffected. The
     * version-2 entry's epoch argument and caller-asserted genesis id
     * have no counterpart — the cometbft genesis takes neither. */
    uint8_t vsh0[DNA_VSET_HASH_LEN], groot[64];
    uint8_t gman[8192];
    size_t gman_len = 0;
    CHECK(v2x_seed_vset_hash(fx.w, vsh0) == 0, "committed epoch-0 set");
    /* a genesis with NO manifest has no committed source binding */
    CHECK(nodus_witness_v2_genesis_cmt(fx.w, vsh0, NULL, 0, groot) == -1,
          "no-manifest genesis accepted"); OK();
    CHECK(v2x_seed_manifest(fx.w, gman, sizeof(gman), &gman_len) == 0,
          "genesis manifest");
    /* O14 review R1-F2, on the cometbft genesis: `vset_hash` is an
     * ASSERTION that must EQUAL the committed epoch-0 authority; a
     * foreign set rejects. */
    {
        uint8_t foreign[64];
        memset(foreign, 0x5C, sizeof(foreign));
        CHECK(nodus_witness_v2_genesis_cmt(fx.w, foreign, gman, gman_len,
                                           groot) == -1,
              "genesis bound a foreign validator_set_hash"); OK();
    }
    CHECK(v2x_seed_genesis(fx.w, fx.chain_id16, 0, gman, gman_len, NULL)
              == 0, "genesis");
    OK();
    /* NOT idempotent, by design (nodus_witness_v2_apply.h, the cometbft
     * genesis): a database that already carries a committed genesis
     * manifest refuses ANY second genesis — the committed one, a
     * DIVERGENT one, or none at all — where the version-2 entry's
     * idempotency probe accepted the committed one. A restarting node
     * verifies its genesis through InitChain; it never re-applies it.
     * HONEST LABEL (P4 fix round): nodus_witness_v2_genesis_cmt does NOT
     * compare a presented manifest with the committed one at all — it
     * refuses on the existence of ANY committed genesis manifest
     * ("already carries a committed genesis manifest"). So the DIVERGENT
     * case below proves only that a second genesis is refused whatever
     * its bytes; the version-2 entry's byte-for-byte divergence check
     * (O15A) has no counterpart, because nothing re-presents a manifest
     * to an existing genesis any more. */
    {
        static const uint8_t other_manifest[] =
            "this is definitively not the committed genesis manifest";
        CHECK(nodus_witness_v2_genesis_cmt(fx.w, vsh0, gman, gman_len,
                                           groot) == -1,
              "a second cometbft genesis (the committed manifest) was "
              "accepted"); OK();
        CHECK(nodus_witness_v2_genesis_cmt(fx.w, vsh0, other_manifest,
                                           sizeof(other_manifest),
                                           groot) == -1,
              "a DIVERGENT genesis manifest was accepted"); OK();
        CHECK(nodus_witness_v2_genesis_cmt(fx.w, vsh0, NULL, 0, groot)
                  == -1,
              "a no-manifest genesis must be refused even once genesis "
              "is already committed"); OK();
    }

    dna_domain_manifest_t sys_man, core_man;
    CHECK(nodus_witness_domreg_get(fx.w, 0, NULL, &sys_man, NULL) == 0,
          "get sys man");
    CHECK(nodus_witness_domreg_get(fx.w, 1, NULL, &core_man, NULL) == 0,
          "get core man");
    uint8_t zero64[64];
    memset(zero64, 0, 64);
    CHECK(memcmp(sys_man.genesis_state_root, zero64, 64) != 0,
          "SYSTEM gsr is a zero placeholder"); OK();
    CHECK(memcmp(core_man.genesis_state_root, zero64, 64) != 0,
          "CORE gsr is a zero placeholder"); OK();
    CHECK(memcmp(sys_man.genesis_state_root, sys_payload_pre, 64) == 0,
          "SYSTEM gsr != payload root"); OK();
    CHECK(memcmp(core_man.genesis_state_root, core_pre, 64) == 0,
          "CORE gsr != core payload root"); OK();

    /* stored roots equal an independent full recomputation */
    {
        uint8_t sys_full[64];
        CHECK(nodus_witness_system_root_v2(fx.w, sys_full) == 0,
              "sys full");
        CHECK(memcmp(sys_full, sys_payload_pre, 64) != 0,
              "final root did not commit the registry"); OK();
        sqlite3_stmt *st = NULL;
        CHECK(sqlite3_prepare_v2(fx.w->db,
              "SELECT head FROM v2_domain_heads WHERE domain_id=0",
              -1, &st, NULL) == SQLITE_OK, "prep");
        CHECK(sqlite3_step(st) == SQLITE_ROW, "sys head row");
        uint8_t stored_sys[64];
        memcpy(stored_sys,
               (const uint8_t *)sqlite3_column_blob(st, 0) + 4, 64);
        sqlite3_finalize(st);
        CHECK(memcmp(stored_sys, sys_full, 64) == 0,
              "stored SYSTEM head != full recomputation"); OK();
        /* A version-3 chain writes NO height-0 block row (D-19 rev 6):
         * the genesis roots it commits are the activation heads, which
         * nodus_witness_v2_committed_global_root recomposes when no
         * block row exists, and the global root the genesis returned is
         * the stored document's app_hash. Both must equal an independent
         * full recomputation. */
        CHECK(q1(fx.w, "SELECT COUNT(*) FROM v2_blocks") == 0,
              "a version-3 genesis wrote a block row"); OK();
        uint8_t stored_g[64];
        CHECK(nodus_witness_v2_committed_global_root(fx.w, stored_g) == 0,
              "committed genesis root");
        uint8_t re_d[64], re_g[64];
        CHECK(nodus_witness_global_root_v2(fx.w, re_g, re_d, NULL, NULL)
                  == 0, "recompute");
        nodus_v2_gen_config_t *doc = calloc(1, sizeof(*doc));
        nodus_v2_gen_alloc_t *doc_allocs = NULL;
        CHECK(doc != NULL, "doc alloc");
        CHECK(nodus_witness_v2_gen_stored_doc(fx.w, doc, &doc_allocs) == 0,
              "stored genesis document");
        int app_ok = memcmp(doc->app_hash, re_g, 64) == 0;
        free(doc_allocs);
        free(doc);
        CHECK(memcmp(stored_g, re_g, 64) == 0 && app_ok,
              "genesis roots != recomputation"); OK();
    }

    /* an INDEPENDENT second fixture lands on byte-identical roots */
    {
        fixture_t fx2;
        CHECK(fx_open(&fx2) == 0, "fx2");
        CHECK(v2x_table_init(fx2.w) == 0, "table2");
        CHECK(v2x_seed_genesis(fx2.w, fx2.chain_id16, 0, NULL, 0, NULL)
                  == 0, "genesis2");
        uint8_t g1[64], g2[64];
        CHECK(nodus_witness_global_root_v2(fx.w, g1, NULL, NULL, NULL)
                  == 0 &&
              nodus_witness_global_root_v2(fx2.w, g2, NULL, NULL, NULL)
                  == 0 && memcmp(g1, g2, 64) == 0,
              "independent genesis roots diverged"); OK();
        fx_close(&fx2);
    }

    /* ── 2+3. heads / updates / replay ──────────────────────────────── */
    uint64_t h_sys = 9, h_core = 9;
    CHECK(head_height(fx.w, 0, &h_sys) == 0 && h_sys == 0, "sys h0"); OK();
    CHECK(head_height(fx.w, 1, &h_core) == 0 && h_core == 0, "core h0");
    OK();

    /* block 1: CORE-only */
    static v2x_env_t e1;
    CHECK(env_core_utxo_create(&e1, 0x01, 100) == 0, "env1");
    nodus_v2_envelope_t v1 = { e1.bytes, e1.len };
    nodus_v2_block_t b1;
    mk_block(&b1, 1, &v1, 1);
    CHECK(v2x_cmt_apply_ok(fx.w, &b1) == 0, "block 1"); OK();
    CHECK(q1(fx.w, "SELECT amount FROM utxo_set WHERE "
                   "nullifier=CAST(zeroblob(63)||x'01' AS BLOB)") == 100,
          "typed effect did not land"); OK();
    CHECK(head_height(fx.w, 0, &h_sys) == 0 && h_sys == 0,
          "SYSTEM advanced while untouched"); OK();
    CHECK(head_height(fx.w, 1, &h_core) == 0 && h_core == 1, "core h1");
    OK();
    CHECK(q1(fx.w, "SELECT COUNT(*) FROM v2_domain_updates "
                   "WHERE global_height=1") == 1,
          "block1 must carry exactly one update"); OK();
    CHECK(q1(fx.w, "SELECT COUNT(*) FROM v2_root_history "
                   "WHERE domain_id=1 AND domain_height=1") == 1,
          "history row missing"); OK();
    CHECK(q1(fx.w, "SELECT COUNT(*) FROM v2_root_history "
                   "WHERE domain_id=0 AND domain_height>0") == 0,
          "phantom SYSTEM history"); OK();

    /* replay matrix — THE COMETBFT LANE. Consensus decides the height
     * and hands the ledger each decided block once, so this lane has no
     * idempotent replay path (the legacy lane's rc 1 required an
     * asserted expect_block_id, which this lane refuses) and no
     * block-level verdict: every linkage anomaly below — the committed
     * height again, a gap, height 0, an identity assertion, a reused
     * block hash, a lying epoch — is this node being handed a block it
     * cannot place, i.e. a node FAULT (NODUS_V2_INTERNAL_FAULT, the
     * wrapper's fold in nodus_witness_v2_apply_block), and none of them
     * may write a byte (v2x_cmt_fault: whole-database digest). The
     * legacy lane's DISTINCT classes (NOT_YET_LINKABLE vs
     * CONSENSUS_INVALID) are not observable here — they fold into the
     * one FAULT — and the classifier functions are pinned directly
     * below instead. */
    uint8_t dg[64], dg2[64];
    CHECK(v2x_db_digest(fx.w, dg) == 0, "digest");
    /* The hash block 1 was committed under — consensus's, stored
     * verbatim (the ledger derives no identity in this lane). */
    uint8_t b1_hash[64];
    memcpy(b1_hash, b1.cmt.block_hash, 64);
    CHECK(q1(fx.w, "SELECT COUNT(*) FROM v2_blocks WHERE "
                   "global_height = 1") == 1 &&
          memcmp(b1.out_block_id, b1_hash, 64) == 0,
          "block 1 was not committed under the block hash it carried");
    OK();

    /* The committed height again: no fast path, a FAULT, no write. */
    nodus_v2_block_t rb;
    mk_block(&rb, 1, &v1, 1);
    CHECK(v2x_cmt_fault_why(fx.w, &rb, V2X_VERDICT, "at or below") == 0,
          "identical replay not idempotent"); OK();

    /* An identity ASSERTION (the legacy follower channel) is refused
     * outright in this lane — the identity is the caller's input, not a
     * derivation to assert (nodus_witness_v2_apply.c, the cmt.on entry
     * gate). */
    uint8_t bad_id[64];
    memcpy(bad_id, b1_hash, 64);
    bad_id[0] ^= 1;                            /* same height, diff id  */
    mk_block(&rb, 1, &v1, 1);
    rb.expect_block_id = bad_id;
    CHECK(v2x_cmt_fault_why(fx.w, &rb, V2X_FAULT,
                            "identity assertions") == 0,
          "conflicting height accepted"); OK();

    static v2x_env_t ex;
    CHECK(env_core_utxo_create(&ex, 0x0f, 5) == 0, "envx");
    nodus_v2_envelope_t vx = { ex.bytes, ex.len };
    nodus_v2_block_t bx;
    /* a height GAP: predecessors absent on this node */
    mk_block(&bx, 3, &vx, 1);                  /* gap                    */
    /* the body still CLASSIFIES it a DEFERRAL (O15A: predecessor state
     * absent, nothing judged) before the fold makes it a FAULT */
    CHECK(v2x_cmt_fault_why(fx.w, &bx, V2X_DEFER, "AHEAD") == 0,
          "height gap must be NOT_YET_LINKABLE, not a verdict");
    OK();

    /* ── O15A §9: the LINKAGE MATRIX, in the cometbft lane ───────────
     * Each shape a FAULT that writes nothing (asserted per case by
     * v2x_cmt_fault, and once more over the whole matrix). */
    {
        uint8_t lg[64], lg2[64];
        CHECK(v2x_db_digest(fx.w, lg) == 0, "linkage digest"); OK();

        mk_block(&bx, 1000000, &vx, 1);
        CHECK(v2x_cmt_fault_why(fx.w, &bx, V2X_DEFER, "AHEAD") == 0,
              "large height gap must be NOT_YET_LINKABLE"); OK();

        /* Height 0: the chain's genesis is its document, never a block
         * this entry applies — a VERDICT in the body, tested FIRST. */
        mk_block(&bx, 0, &vx, 1);
        CHECK(v2x_cmt_fault_why(fx.w, &bx, V2X_VERDICT,
                                "height 0 cannot be applied") == 0,
              "height 0 through apply_block must be a verdict");
        OK();

        /* STALE — at or below the head: evaluable now, a VERDICT, never
         * the deferral class. */
        mk_block(&bx, 1, &vx, 1);
        CHECK(v2x_cmt_fault_why(fx.w, &bx, V2X_VERDICT, "at or below")
                  == 0,
              "stale height must stay a verdict, not NOT_YET_LINKABLE");
        OK();

        /* None of the above may touch a single byte of state. */
        CHECK(v2x_db_digest(fx.w, lg2) == 0 && memcmp(lg, lg2, 64) == 0,
              "linkage classification wrote state"); OK();

        /* The classifiers must agree with the values, so a future edit
         * cannot move a class between families unnoticed. */
        CHECK(!nodus_v2_result_is_verdict(NODUS_V2_NOT_YET_LINKABLE),
              "NOT_YET_LINKABLE must never be a verdict"); OK();
        CHECK(!nodus_v2_result_is_verdict(NODUS_V2_INTERNAL_FAULT),
              "INTERNAL_FAULT must never be a verdict"); OK();
        CHECK(nodus_v2_result_is_undecided(NODUS_V2_NOT_YET_LINKABLE) &&
              nodus_v2_result_is_undecided(NODUS_V2_INTERNAL_FAULT),
              "both undecided classes must classify as undecided"); OK();
        CHECK(nodus_v2_result_is_verdict(NODUS_V2_CONSENSUS_INVALID) &&
              nodus_v2_result_is_verdict(NODUS_V2_RETIRED_VERSION) &&
              nodus_v2_result_is_verdict(NODUS_V2_UNSUPPORTED_VERSION),
              "the three verdict classes must classify as verdicts"); OK();
        CHECK(!nodus_v2_result_is_accepted(NODUS_V2_NOT_YET_LINKABLE),
              "NOT_YET_LINKABLE must never count as accepted"); OK();

        /* Every class is distinct — the property the old contract could
         * not hold, since three of these shared the value -1. */
        CHECK(NODUS_V2_NOT_YET_LINKABLE != NODUS_V2_CONSENSUS_INVALID &&
              NODUS_V2_NOT_YET_LINKABLE != NODUS_V2_INTERNAL_FAULT &&
              NODUS_V2_RETIRED_VERSION  != NODUS_V2_UNSUPPORTED_VERSION &&
              NODUS_V2_RETIRED_VERSION  != NODUS_V2_CONSENSUS_INVALID,
              "result classes must be pairwise distinct"); OK();
    }
    /* an asserted PARENT is an identity assertion too: refused */
    mk_block(&bx, 2, &vx, 1);
    uint8_t wrong_prev[64];
    memset(wrong_prev, 0x5A, 64);              /* wrong prev             */
    bx.expect_prev_block_id = wrong_prev;
    CHECK(v2x_cmt_fault_why(fx.w, &bx, V2X_FAULT,
                            "identity assertions") == 0,
          "wrong prev accepted"); OK();
    /* A block at height 2 carrying block 1's HASH: the one identity this
     * lane stores is consensus's, and phase 13's duplicate-id probe
     * refuses a hash already committed at another height. */
    mk_block(&bx, 2, &vx, 1);
    CHECK(v2x_cmt_fault_with_hash_why(fx.w, &bx, b1_hash, V2X_VERDICT,
                                      "committed at ANOTHER height") == 0,
          "reused BlockID accepted"); OK();
    /* wrong DECLARED epoch: the derivation is the authority */
    mk_block(&bx, 2, &vx, 1);
    bx.epoch = 1;                              /* height 2 is epoch 0    */
    CHECK(v2x_cmt_fault_why(fx.w, &bx, V2X_VERDICT, "declares epoch")
              == 0,
          "wrong block epoch accepted"); OK();
    CHECK(v2x_db_digest(fx.w, dg2) == 0 && memcmp(dg, dg2, 64) == 0,
          "rejected blocks wrote state"); OK();

    /* block 2: SYSTEM-only */
    static v2x_env_t e2;
    CHECK(env_sys_cc(&e2, 999991, 5) == 0, "env2");
    nodus_v2_envelope_t v2 = { e2.bytes, e2.len };
    nodus_v2_block_t b2;
    mk_block(&b2, 2, &v2, 1);
    CHECK(v2x_cmt_apply_ok(fx.w, &b2) == 0, "block 2"); OK();
    CHECK(head_height(fx.w, 0, &h_sys) == 0 && h_sys == 1, "sys h1"); OK();
    CHECK(head_height(fx.w, 1, &h_core) == 0 && h_core == 1,
          "core advanced while untouched"); OK();

    /* block 3: two CORE txs → ONE update, DERIVED-id local indices */
    static v2x_env_t e31, e32;
    CHECK(env_core_utxo_create(&e31, 0x31, 10) == 0, "env31");
    CHECK(env_core_utxo_create(&e32, 0x32, 20) == 0, "env32");
    nodus_v2_envelope_t v3[2] = {
        { e31.bytes, e31.len }, { e32.bytes, e32.len }
    };
    /* learn the DERIVED ids through the (pure, read-only) preflight
     * seam, with the same contextual ruleset table the engine builds */
    uint8_t id31[64], id32[64];
    {
        dna_env_leg_ctx_t rs[2];
        rs[0].domain_id = 0;
        rs[0].ruleset_version = sys_man.ruleset_version;
        memcpy(rs[0].ruleset_hash, sys_man.ruleset_hash, 64);
        rs[1].domain_id = 1;
        rs[1].ruleset_version = core_man.ruleset_version;
        memcpy(rs[1].ruleset_hash, core_man.ruleset_hash, 64);
        dna_env_preflight_t *pf = calloc(2, sizeof(*pf));
        CHECK(pf != NULL, "pf alloc");
        CHECK(nodus_witness_v2_env_preflight_batch(fx.w, 3, rs, 2, v3, 2,
                                                   pf, NULL, NULL)
                  == NODUS_V2_ENV_OK, "preflight ids");
        memcpy(id31, pf[0].wire_id, 64);
        memcpy(id32, pf[1].wire_id, 64);
        free(pf);
    }
    nodus_v2_block_t b3;
    mk_block(&b3, 3, v3, 2);
    CHECK(v2x_cmt_apply_ok(fx.w, &b3) == 0, "block 3"); OK();
    CHECK(q1(fx.w, "SELECT COUNT(*) FROM v2_domain_updates "
                   "WHERE global_height=3") == 1, "one update for 2 tx");
    OK();
    {
        /* the persisted ids ARE the derived ids, in batch order */
        sqlite3_stmt *st = NULL;
        CHECK(sqlite3_prepare_v2(fx.w->db,
              "SELECT tx_id, local_index FROM v2_tx_local_index WHERE "
              "domain_id=1 AND domain_height=2 ORDER BY local_index",
              -1, &st, NULL) == SQLITE_OK, "prep li");
        CHECK(sqlite3_step(st) == SQLITE_ROW &&
              sqlite3_column_bytes(st, 0) == 64 &&
              memcmp(sqlite3_column_blob(st, 0), id31, 64) == 0 &&
              sqlite3_column_int64(st, 1) == 0, "local index 0");
        CHECK(sqlite3_step(st) == SQLITE_ROW &&
              memcmp(sqlite3_column_blob(st, 0), id32, 64) == 0 &&
              sqlite3_column_int64(st, 1) == 1, "local index 1");
        CHECK(sqlite3_step(st) == SQLITE_DONE, "exactly two");
        sqlite3_finalize(st);
        OK();
    }
    /* update carries the summed ACTUAL consumed units: per envelope,
     * with every placeholder weight 1 and one 1-effect result —
     *   fixed  = w_op(1) + call_len + auth_len(1)
     *   charge = n_eff(1) + res_len
     * (no reads). call/res lengths are read back from the encoding. */
    {
        sqlite3_stmt *st = NULL;
        CHECK(sqlite3_prepare_v2(fx.w->db,
              "SELECT upd FROM v2_domain_updates WHERE global_height=3",
              -1, &st, NULL) == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW,
              "upd row");
        dna_domain_update_t u;
        CHECK(dna_dupd_decode(sqlite3_column_blob(st, 0),
                              (size_t)sqlite3_column_bytes(st, 0), &u) == 0,
              "upd decode");
        sqlite3_finalize(st);
        dna_env_view_t vv;
        CHECK(dna_env_decode(e31.bytes, e31.len, &vv) == 0, "dec31");
        uint64_t call_len = vv.leg[0].call_len;
        uint64_t res_len = call_len - 2;      /* script: 0 reads + tail */
        uint64_t per_env = (1 + call_len + 1) + (1 + res_len);
        CHECK(u.res_tx_count == 2 &&
              u.res_verify_cost == 2 * per_env &&
              u.old_height == 1 && u.new_height == 2,
              "update resource/height fields wrong"); OK();
    }

    /* The three shapes below are BLOCK-level checks (phase 9's declared
     * no-op, phase 8's untouched-domain guard, phase 13's expected-root
     * compare). The cometbft lane runs them after the item loop, over
     * the block as a whole, and a decided block is never refused — so
     * each is a node FAULT here (the item applied inside the block's
     * transaction and the host rolled the whole block back), where the
     * legacy lane returned a verdict. Nothing may be written either
     * way. */
    CHECK(v2x_db_digest(fx.w, dg) == 0, "digest");
    /* declared no-op (empty typed result, no fake updates) */
    static v2x_env_t enoop;
    CHECK(env_core_empty(&enoop) == 0, "enoop");
    nodus_v2_envelope_t vnoop = { enoop.bytes, enoop.len };
    nodus_v2_block_t b4;
    mk_block(&b4, 4, &vnoop, 1);
    CHECK(v2x_cmt_fault_why(fx.w, &b4, V2X_VERDICT, "DECLARED no-op")
              == 0,
          "declared no-op produced an update"); OK();
    /* undeclared mutation (adapter domain-escape caught by the
     * untouched-domain guard) */
    rogue_table_arm(fx.w);
    static v2x_env_t erogue;
    CHECK(env_sys_cc(&erogue, 999992, 5) == 0, "erogue");
    nodus_v2_envelope_t vrogue = { erogue.bytes, erogue.len };
    mk_block(&b4, 4, &vrogue, 1);
    CHECK(v2x_cmt_fault_why(fx.w, &b4, V2X_VERDICT,
                            "UNTOUCHED-DOMAIN GUARD") == 0,
          "undeclared CORE mutation accepted"); OK();
    rogue_table_disarm(fx.w);
    /* wrong expected root */
    static v2x_env_t eok4;
    CHECK(env_core_utxo_create(&eok4, 0x42, 5) == 0, "eok4");
    nodus_v2_envelope_t vok4 = { eok4.bytes, eok4.len };
    mk_block(&b4, 4, &vok4, 1);
    uint8_t bad_root[64];
    memset(bad_root, 0xDD, 64);
    b4.expect_global_root = bad_root;
    CHECK(v2x_cmt_fault_why(fx.w, &b4, V2X_VERDICT,
                            "global_root mismatch") == 0,
          "wrong expected root accepted"); OK();
    CHECK(v2x_db_digest(fx.w, dg2) == 0 && memcmp(dg, dg2, 64) == 0,
          "rejected block 4 candidates wrote state"); OK();

    /* ── 4. cross-domain atomicity ──────────────────────────────────── */
    static v2x_env_t ecross;
    CHECK(env_cross_cc_utxo(&ecross, 999992, 0x50, 30) == 0, "ecross");
    nodus_v2_envelope_t vcross = { ecross.bytes, ecross.len };
    nodus_v2_block_t b4c;
    mk_block(&b4c, 4, &vcross, 1);
    CHECK(v2x_cmt_apply_ok(fx.w, &b4c) == 0, "cross block");
    OK();
    CHECK(head_height(fx.w, 0, &h_sys) == 0 && h_sys == 2 &&
          head_height(fx.w, 1, &h_core) == 0 && h_core == 3,
          "cross block heights"); OK();
    CHECK(q1(fx.w, "SELECT COUNT(*) FROM v2_domain_updates "
                   "WHERE global_height=4") == 2, "two updates"); OK();
    CHECK(q1(fx.w, "SELECT COUNT(*) FROM v2_tx_index WHERE "
                   "global_height=4") == 1 &&
          q1(fx.w, "SELECT COUNT(*) FROM v2_tx_local_index WHERE "
                   "domain_height=3 AND domain_id=1") +
          q1(fx.w, "SELECT COUNT(*) FROM v2_tx_local_index WHERE "
                   "domain_height=2 AND domain_id=0") == 2,
          "one identity, two local indices"); OK();

    /* A fault BETWEEN the two legs of one cross-domain envelope →
     * NEITHER half survives. The legacy lane proved this with its
     * phase-order points (after the SYSTEM phase, after the CORE batch),
     * which the cometbft lane does not have — it executes the block in
     * item order, one SAVEPOINT per item. The lane's own half-envelope
     * point is F38 (V2AP_FAIL_AFTER_LEG_APPLY, nodus_witness_v2_apply.h):
     * it fires after the named leg has fully applied and before the
     * next one starts, the item is refused (EXEC) and its SAVEPOINT
     * carries both halves away — the ledger is byte-identical. Leg 0 is
     * the SYSTEM record leg, leg 1 the CORE leg. Each refusal commits
     * its (itemless) block and consumes a height. */
    uint64_t h = 5;
    uint32_t code = 0;
    static v2x_env_t ecross2;
    CHECK(env_cross_cc_utxo(&ecross2, 999993, 0x51, 40) == 0, "ecross2");
    nodus_v2_envelope_t vcross2 = { ecross2.bytes, ecross2.len };
    nodus_v2_block_t b5;
    mk_block(&b5, h++, &vcross2, 1);
    b5.fail_at = V2AP_FAIL_AFTER_LEG_APPLY;
    b5.fail_env_index = 0;
    b5.fail_leg_index = 0;
    CHECK(v2x_cmt_refused(fx.w, &b5, 0, &code) == 0 &&
          code == NODUS_V2_TX_ERR_EXEC,
          "SYSTEM half survived"); OK();
    mk_block(&b5, h++, &vcross2, 1);
    b5.fail_at = V2AP_FAIL_AFTER_LEG_APPLY;
    b5.fail_env_index = 0;
    b5.fail_leg_index = 1;
    CHECK(v2x_cmt_refused(fx.w, &b5, 0, &code) == 0 &&
          code == NODUS_V2_TX_ERR_EXEC,
          "CORE half survived"); OK();

    /* ── 5. fault injection (rich block), then a restart ─────────────
     * Every BLOCK-level point the cometbft lane reaches — the ones on
     * its own path from the (host's) transaction to the block row:
     * after BEGIN, the post-stage supply gate, domain roots, updates,
     * heads, history, the tx index, the envelope and claim bytes, the
     * block row, and before the (host's) commit. Each is a node FAULT
     * and the host's ROLLBACK leaves the WHOLE database byte-identical.
     * The legacy lane's phase-order points (after SYSTEM, after CROSS,
     * after a domain batch, after the UTXO phase), its whole-batch
     * pre-BEGIN points (F26 after the batch reserve, F27 after an
     * envelope's exec), its engine-owned COMMIT (F14) and its
     * post-commit crash window (F15, rc 2) have NO cometbft-lane
     * counterpart: those stages do not exist there (the host owns the
     * commit). The per-ITEM counterpart of F27 follows the loop. */
    static v2x_env_t er1, er2, er3;
    CHECK(env_sys_cc(&er1, 999994, 5) == 0, "er1");
    CHECK(env_cross_cc_utxo(&er2, 999995, 0x62, 11) == 0, "er2");
    CHECK(env_core_utxo_create(&er3, 0x63, 12) == 0, "er3");
    nodus_v2_envelope_t rich[3] = {
        { er1.bytes, er1.len }, { er2.bytes, er2.len },
        { er3.bytes, er3.len }
    };
    {
        static const nodus_v2_apply_fail_t cmt_pts[] = {
            V2AP_FAIL_AFTER_BEGIN,        V2AP_FAIL_AFTER_SUPPLY_MUT,
            V2AP_FAIL_AFTER_DOMAIN_ROOTS, V2AP_FAIL_AFTER_UPDATES,
            V2AP_FAIL_AFTER_HEADS,        V2AP_FAIL_AFTER_HISTORY,
            V2AP_FAIL_AFTER_TX_INDEX,     /* F48 retired: P4 fix round */
            V2AP_FAIL_AFTER_CLAIM_BYTES,  V2AP_FAIL_AFTER_BLOCK_META,
            V2AP_FAIL_BEFORE_COMMIT
        };
        for (size_t f = 0; f < sizeof(cmt_pts) / sizeof(cmt_pts[0]); f++) {
            nodus_v2_block_t bf;
            mk_block(&bf, h, rich, 3);
            bf.fail_at = cmt_pts[f];
            CHECK(v2x_cmt_fault_why(fx.w, &bf, V2X_VERDICT,
                                    "fault-injection point") == 0,
                  "fault point did not fail");
        }
    }
    OK();
    /* The per-ITEM counterpart of F27: a fault point INSIDE one item's
     * execution (F31, after the native exec hook returned) refuses THAT
     * item — its effects and identity rows go with its SAVEPOINT — while
     * the block's other items commit around it. */
    {
        nodus_v2_block_t bf;
        mk_block(&bf, h, rich, 3);
        bf.fail_at = V2AP_FAIL_AFTER_EXEC_HOOK;
        bf.fail_env_index = 1;
        CHECK(v2x_cmt_apply(fx.w, &bf) == 0 &&
              bf.cmt.results[0].code == NODUS_V2_TX_OK &&
              bf.cmt.results[1].code == NODUS_V2_TX_ERR_EXEC &&
              bf.cmt.results[2].code == NODUS_V2_TX_OK, "F27 rc");
        CHECK(q1(fx.w, "SELECT COUNT(*) FROM chain_config_history WHERE "
                       "param_id = 2 AND effective_block = 999994") == 1 &&
              q1(fx.w, "SELECT COUNT(*) FROM utxo_set WHERE "
                       "nullifier=CAST(zeroblob(63)||x'63' AS BLOB)") == 1,
              "the refused item's siblings did not commit"); OK();
        CHECK(q1(fx.w, "SELECT COUNT(*) FROM chain_config_history WHERE "
                       "param_id = 2 AND effective_block = 999995") == 0 &&
              q1(fx.w, "SELECT COUNT(*) FROM utxo_set WHERE "
                       "nullifier=CAST(zeroblob(63)||x'62' AS BLOB)") == 0 &&
              q1(fx.w, "SELECT COUNT(*) FROM v2_tx_index WHERE "
                       "global_height = (SELECT MAX(global_height) FROM "
                       "v2_blocks)") == 2,
              "F27 leaked state"); OK();
    }
    /* restart: the committed state survives a reopen byte-identically */
    uint8_t dg_committed[64];
    CHECK(v2x_db_digest(fx.w, dg_committed) == 0, "digest");
    CHECK(fx_reopen(&fx) == 0, "reopen after F15");
    CHECK(v2x_db_digest(fx.w, dg2) == 0 &&
          memcmp(dg_committed, dg2, 64) == 0,
          "restart lost committed state"); OK();
    /* After the restart: the committed height again is a FAULT that
     * writes nothing (the legacy lane's idempotent rc 1 has no
     * counterpart — see the replay matrix above), and the item that
     * was REFUSED left no identity behind: resubmitted at the next
     * height it applies, where an applied sibling would be a REPLAY. */
    nodus_v2_block_t b5r;
    mk_block(&b5r, h, rich, 3);
    CHECK(v2x_cmt_fault_why(fx.w, &b5r, V2X_VERDICT, "at or below") == 0,
          "post-crash replay applied twice"); OK();
    h++;
    {
        nodus_v2_envelope_t again[2] = {
            { er2.bytes, er2.len }, { er1.bytes, er1.len }
        };
        mk_block(&b5r, h++, again, 2);
        CHECK(v2x_cmt_apply(fx.w, &b5r) == 0 &&
              b5r.cmt.results[0].code == NODUS_V2_TX_OK &&
              b5r.cmt.results[1].code == NODUS_V2_TX_ERR_REPLAY,
              "restart served a different identity"); OK();
        /* per-item effects (P4 fix round): the REPLAY-refused copy wrote
         * no second identity row — only the resubmitted item is indexed
         * at this height (fee 0, no funding input: see the quota block) */
        CHECK(idx_rows_are(fx.w, b5r.global_height, 1) == 0,
              "the REPLAY-refused item left an identity row"); OK();
    }

    /* ── 6. resource limits ─────────────────────────────────────────── */
    {   /* R3 W4-C delta 2 (operator "kaldır" 2026-09-18;
         * atlas-dec-5b7568512b95e6d2e671c4eaad2c1879 rev 1): the global
         * tx-count cap (chain-config MAX_TXS_PER_BLOCK, the retired
         * parameter) is DELETED from the engine (apply.c's "global
         * tx-count cap" block is gone). 11 envelopes — one MORE than the
         * old hard cap of 10 — now APPLY: RED on delta 1, which asserted
         * `== -1` ("global tx cap ignored") for this exact same block
         * shape. This block COMMITS at height 6, becoming the first
         * real height-6 row in this fixture (delta 1's own mixed-leg
         * test below moves to height 7 to make room).
         *
         * R3 W4-C delta 3 fix: the default ceiling (200000,
         * v2x_env_build) is what actually binds 11 envelopes — NOT a
         * count. dna_meter_reserve takes the FULL declared
         * res_max_total_units from NODUS_V2_GLOBAL_UNIT_BUDGET at
         * reserve time: at 1000000 the 6th reservation faulted with
         * DNA_METER_ERR_GLOBAL_BUDGET; at the trial-B 2097152 (operator
         * 2026-09-24) the 11th still does (11 x 200000 = 2200000) — the
         * UNIT BUDGET binding, not the retired count cap, and the wrong
         * thing for this case to prove. Each envelope here uses
         * env_core_utxo_create_ceiling with a ceiling DERIVED from the
         * macro instead: budget / 12, so 11 of them take 11/12 of the
         * budget (comfortably under it, whatever its value) while the
         * ceiling stays far above the ~2236-unit floor this leg's own
         * static_units cost (see the helper's comment) — both checked
         * below, so a future budget small enough to break either fails
         * HERE, named, not as an unexplained apply refusal. */
        const uint64_t ceil11 = (uint64_t)NODUS_V2_GLOBAL_UNIT_BUDGET / 12u;
        CHECK(ceil11 >= 2236u * 4u &&
              11u * ceil11 < (uint64_t)NODUS_V2_GLOBAL_UNIT_BUDGET,
              "the derived per-envelope ceiling must clear the leg's "
              "static floor and fit 11 times under the global budget");
        OK();
        static v2x_env_t many[11];
        nodus_v2_envelope_t vm[11];
        for (int i = 0; i < 11; i++) {
            CHECK(env_core_utxo_create_ceiling(&many[i],
                      (uint8_t)(0x70 + i), 1, ceil11)
                      == 0, "env many");
            vm[i].env_bytes = many[i].bytes;
            vm[i].env_len = many[i].len;
        }
        nodus_v2_block_t bm;
        mk_block(&bm, h++, vm, 11);
        CHECK(v2x_cmt_apply_ok(fx.w, &bm) == 0,
              "R3 W4-C delta 2: 11 envelopes did not apply — the retired "
              "chain-config item cap must no longer bind them (RED on "
              "delta 1: -1, \"global tx cap ignored\")"); OK();
    }
    {   /* the engine's OWN surviving envelope-count ceiling
         * (`NODUS_V2_ENV_BATCH_MAX`, a derived MEMORY bound — never a
         * consensus parameter, R3 W4-C delta 2), proven with a STUB
         * array: `v2_apply_block_body`'s SECOND check (apply.c, right
         * after the NULL-envs FAULT and BEFORE schema/epoch/replay)
         * rejects on `blk->n_envs` ALONE, before decoding envelope 0 —
         * env.c's own ARG gate (`nodus_witness_v2_env_preflight_
         * reserve_batch`, :59/:305) is the identical shape one layer
         * down. Building NODUS_V2_ENV_BATCH_MAX + 1 (thousands) of REAL
         * distinct envelopes to reach a VERDICT that fires before any of
         * them are read would prove nothing more than this one real,
         * valid, non-NULL entry does — it clears the NULL-envs FAULT and
         * is never actually indexed. */
        static v2x_env_t stub_env;
        nodus_v2_envelope_t stub[1];
        nodus_v2_block_t bx;
        CHECK(env_core_utxo_create(&stub_env, 0x7B, 1) == 0, "stub env");
        stub[0].env_bytes = stub_env.bytes;
        stub[0].env_len   = stub_env.len;
        /* cometbft lane: a count the engine cannot hold is refused on
         * the count alone, and — a decided block is never refused — as a
         * node FAULT that writes nothing (ProcessProposal never lets an
         * honest network decide such a block). */
        mk_block(&bx, h, stub, NODUS_V2_ENV_BATCH_MAX + 1);
        CHECK(v2x_cmt_fault_why(fx.w, &bx, V2X_VERDICT,
                                "exceeds the engine bound") == 0,
              "NODUS_V2_ENV_BATCH_MAX + 1 declared envelopes accepted — "
              "the engine's own memory-ceiling VERDICT must reject on "
              "the count alone"); OK();
    }
    {   /* global UNIT budget: a reservation ceiling the block budget
         * cannot cover rejects at reserve — the item's CAPACITY code */
        uint8_t key[64] = { 0 };
        key[63] = 0x7F;
        uint8_t val[8];
        v2x_put64(val, 1);
        uint8_t res[512];
        size_t rl = 0;
        CHECK(v2x_eff1(res, sizeof(res), V2X_OP_UTXO, DNA_EFFECT_CREATE,
                       DNA_EFFECT_PRE_ABSENT, key, 64, val, 8, &rl) == 0,
              "res");
        uint8_t call[600];
        uint32_t cl = v2x_script_build(call, sizeof(call), NULL, 0, res,
                                       rl);
        CHECK(cl != 0, "call");
        v2x_leg_t leg = { 1, 1, call, cl, 4, 2048 };
        static v2x_env_t ebig;
        CHECK(v2x_env_build_ex(&ebig, (uint64_t)NODUS_V2_GLOBAL_UNIT_BUDGET
                               + 1, 0, 0, &leg, 1) == 0, "ebig");
        nodus_v2_envelope_t vb = { ebig.bytes, ebig.len };
        nodus_v2_block_t bb;
        mk_block(&bb, h++, &vb, 1);
        CHECK(v2x_cmt_refused(fx.w, &bb, 0, &code) == 0 &&
              code == NODUS_V2_TX_ERR_CAPACITY,
              "global unit budget ignored"); OK();
        CHECK(idx_rows_are(fx.w, bb.global_height, 0) == 0,
              "the over-global-budget item left an identity row"); OK();
    }
    {   /* per-domain quota + unit budget via a CONSISTENT
         * fixture-written CORE manifest.
         *
         * The rewrite is an out-of-band SYSTEM mutation (the registry is
         * a SYSTEM root leg): a block that does not TOUCH SYSTEM would
         * die at phase 8's untouched-domain guard — a block-level check,
         * a node FAULT in the cometbft lane, which would mask the quota.
         * So each quota block LEADS with a SYSTEM chain-config item
         * (fresh keys 999980/999981), and the refusal under test is the
         * CORE item's own per-item CAPACITY code. The manifest restore
         * at the end is absorbed by 6b's block, which touches SYSTEM
         * too. */
        dna_domain_manifest_t qman = core_man;
        qman.quota_tx_per_block = 1;
        qman.quota_verify_cost = 0;      /* tx-count quota only first    */
        uint8_t enc[DNA_DOMMAN_MAX_ENC_LEN], mh[64];
        size_t el = 0;
        dna_domreg_record_t rec;
        uint8_t recb[DNA_DOMREG_REC_ENC_LEN];
        sqlite3_stmt *st = NULL;
#define WRITE_CORE_MAN(M) do { \
        CHECK(dna_domman_encode((M), enc, sizeof(enc), &el) == 0, "enc"); \
        CHECK(dna_domman_hash((M), mh) == 0, "hash"); \
        CHECK(nodus_witness_domreg_get(fx.w, 1, &rec, NULL, NULL) == 0, \
              "rec"); \
        memcpy(rec.current_manifest_hash, mh, 64); \
        CHECK(dna_domreg_record_encode(&rec, recb) == 0, "recb"); \
        CHECK(sqlite3_prepare_v2(fx.w->db, \
              "UPDATE domain_registry SET record=?1, current_manifest=?2 " \
              "WHERE domain_id=1", -1, &st, NULL) == SQLITE_OK, "prep"); \
        sqlite3_bind_blob(st, 1, recb, sizeof(recb), SQLITE_TRANSIENT); \
        sqlite3_bind_blob(st, 2, enc, (int)el, SQLITE_TRANSIENT); \
        CHECK(sqlite3_step(st) == SQLITE_DONE, "update"); \
        sqlite3_finalize(st); \
} while (0)
        WRITE_CORE_MAN(&qman);

        static v2x_env_t eqs1, eq1, eq2;
        CHECK(env_sys_cc(&eqs1, 999980, 5) == 0, "eqs1");
        CHECK(env_core_utxo_create(&eq1, 0x81, 1) == 0, "eq1");
        CHECK(env_core_utxo_create(&eq2, 0x82, 1) == 0, "eq2");
        nodus_v2_envelope_t vq[3] = {
            { eqs1.bytes, eqs1.len },
            { eq1.bytes, eq1.len }, { eq2.bytes, eq2.len }
        };
        nodus_v2_block_t bq;
        mk_block(&bq, h++, vq, 3);
        CHECK(v2x_cmt_apply(fx.w, &bq) == 0 &&
              bq.cmt.results[0].code == NODUS_V2_TX_OK &&
              bq.cmt.results[1].code == NODUS_V2_TX_OK &&
              bq.cmt.results[2].code == NODUS_V2_TX_ERR_CAPACITY,
              "per-domain tx quota ignored"); OK();
        CHECK(q1(fx.w, "SELECT COUNT(*) FROM utxo_set WHERE "
                       "nullifier=CAST(zeroblob(63)||x'81' AS BLOB)") == 1 &&
              q1(fx.w, "SELECT COUNT(*) FROM utxo_set WHERE "
                       "nullifier=CAST(zeroblob(63)||x'82' AS BLOB)") == 0,
              "resource rejections leaked state"); OK();
        /* per-item effects (P4 fix round): the refused item left no
         * identity row — exactly the two APPLIED items are indexed. These
         * script-runtime envelopes declare fee 0 and spend no funding
         * input (v2x_env_build_ex), so there is no fee debit or funding
         * spend to check here; those legs are pinned at the native sites
         * (test_v2_native C6 and the token duplicate). */
        CHECK(idx_rows_are(fx.w, bq.global_height, 2) == 0,
              "the quota-refused item left an identity row"); OK();

        /* per-domain UNIT budget: quota_verify_cost is the committed
         * per-block unit budget — 5 units cannot cover any real leg's
         * static reservation */
        qman.quota_tx_per_block = 0;
        qman.quota_verify_cost = 5;
        WRITE_CORE_MAN(&qman);
        static v2x_env_t eqs2, eqc;
        CHECK(env_sys_cc(&eqs2, 999981, 5) == 0, "eqs2");
        CHECK(env_core_utxo_create(&eqc, 0x83, 1) == 0, "eqc");
        nodus_v2_envelope_t vqc[2] = {
            { eqs2.bytes, eqs2.len }, { eqc.bytes, eqc.len }
        };
        mk_block(&bq, h++, vqc, 2);
        CHECK(v2x_cmt_apply(fx.w, &bq) == 0 &&
              bq.cmt.results[0].code == NODUS_V2_TX_OK &&
              bq.cmt.results[1].code == NODUS_V2_TX_ERR_CAPACITY,
              "per-domain unit budget ignored"); OK();
        CHECK(q1(fx.w, "SELECT COUNT(*) FROM utxo_set WHERE "
                       "nullifier=CAST(zeroblob(63)||x'83' AS BLOB)") == 0,
              "the over-budget item leaked state"); OK();
        CHECK(idx_rows_are(fx.w, bq.global_height, 1) == 0,
              "the over-budget item left an identity row"); OK();
        /* restore the genesis manifest (consistent again) */
        WRITE_CORE_MAN(&core_man);
#undef WRITE_CORE_MAN
    }

    /* ── 6b. R3 W4 package C: per-item auth verdicts ──────────────────
     * The cometbft lane authorizes each item into ONE reusable
     * DNA_ENV_MAX_LEGS-slot buffer, indexed relative to that item
     * (nodus_witness_v2_apply.c, the Comet item loop; the legacy lane's
     * whole-batch `auth_off` table is deleted with that lane). A block
     * mixing a TWO-leg envelope with ONE-leg envelopes stresses exactly
     * that reuse: a later item reading a slot the earlier two-leg item
     * left behind would get an empty/garbage verdict (`n_signers < 1`, a
     * FAULT in `exec_one_env`) or a MISAUTHORIZED leg. `env0` (SYSTEM+
     * CORE cross-domain, 2 legs) followed by `env1`/`env2` (CORE-only, 1
     * leg each) applying cleanly, with every one of the three
     * envelopes' derived identities committed, is the proof: every leg
     * found ITS OWN verdict, not a neighbour's. (This block also touches
     * SYSTEM, which absorbs the registry restore just above.) */
    {
        static v2x_env_t emix_cross, emix_a, emix_b;
        nodus_v2_envelope_t vmix[3];
        nodus_v2_block_t bmix;
        uint64_t h_sys6 = 0, h_core6 = 0;

        /* ORCHESTRATOR (W4-C ORC-1): the writer's first draft reused
         * effblock 999994 — already committed by er1 at :912 — so the
         * SYSTEM leg's CREATE/ABSENT precondition refused the block
         * (status 7) and the section was RED for the wrong reason. Every
         * key here is fresh (grep: 999996 / 0xa1-0xa3 unused elsewhere). */
        CHECK(env_cross_cc_utxo(&emix_cross, 999996, 0xa1, 7) == 0,
              "emix_cross (2 legs: SYSTEM+CORE)");
        CHECK(env_core_utxo_create(&emix_a, 0xa2, 1) == 0,
              "emix_a (1 leg: CORE)");
        CHECK(env_core_utxo_create(&emix_b, 0xa3, 1) == 0,
              "emix_b (1 leg: CORE)");
        vmix[0].env_bytes = emix_cross.bytes;
        vmix[0].env_len   = emix_cross.len;
        vmix[1].env_bytes = emix_a.bytes;
        vmix[1].env_len   = emix_a.len;
        vmix[2].env_bytes = emix_b.bytes;
        vmix[2].env_len   = emix_b.len;

        const uint64_t hmix = h++;
        char sqlmix[128];
        mk_block(&bmix, hmix, vmix, 3);
        CHECK(v2x_cmt_apply_ok(fx.w, &bmix) == 0,
              "mixed 2-leg + 1-leg + 1-leg block did not apply — a wrong "
              "auth_off entry would misauthorize or FAULT a later "
              "envelope's leg"); OK();
        CHECK(head_height(fx.w, 0, &h_sys6) == 0 &&
              head_height(fx.w, 1, &h_core6) == 0,
              "post-mix heads readable"); OK();
        snprintf(sqlmix, sizeof(sqlmix), "SELECT COUNT(*) FROM v2_tx_index "
                 "WHERE global_height=%llu", (unsigned long long)hmix);
        CHECK(q1(fx.w, sqlmix) == 3,
              "all three envelopes' identities committed — none lost to "
              "a misrouted auth verdict"); OK();
    }
    fx_close(&fx);

    /* ── 7. supply (official DNA numbers) ───────────────────────────── */
    /* O15J — this is the ONE section of this file that tests the
     * conservation equation ITSELF. The fixture arms a test-only bypass
     * on EVERY seeded genesis (v2x_seed_genesis, v2_genesis_fixture.h),
     * and from here to the end of the run this file asserts things about
     * the live invariant, so it is disarmed once here.
     *
     * CORRECTED after review R1: an earlier version of this comment said
     * the negative assertions (`supply_check(...) != 0`, e.g. the
     * additive-70M case below) would "pass trivially" with the bypass
     * armed. That is the wrong polarity — an armed bypass returns 0, so
     * those assertions FAIL loudly rather than passing. What the disarm
     * actually protects are the ~15 POSITIVE assertions in this section
     * (`supply_check(...) == 0`), which an armed bypass satisfies
     * unconditionally and which would therefore prove nothing. */
    nodus_witness_v2_supply_test_bypass(0);

    /* The official numbers are the genesis rows of THIS chain (seeded
     * between v2x_seed_prepare and v2x_seed_genesis — the test's own
     * seven 10M validators, so the fixture adds no committee), and the
     * direct-SQL matrix below runs on them BEFORE the engine genesis. */
    fixture_t fs;
    CHECK(fx_open(&fs) == 0, "supply fixture"); OK();
    CHECK(v2x_table_init(fs.w) == 0, "scripted table (supply)");

    CHECK(run_sql(fs.w->db,
        "INSERT INTO supply_tracking (id, genesis_supply, total_burned, "
        "total_minted, current_supply, last_tx_hash, last_sequence) "
        "VALUES (1, 100000000000000000, 0, 0, 100000000000000000, "
        "x'00', 0)") == 0, "supply row"); OK();
    for (int i = 0; i < 7; i++) {
        /* P4 fix round: the destination fingerprint is WRITABLE-SHAPED
         * (128 lowercase hex, nodus_witness_v2_epoch_val_rec_ok) — it
         * was 'fpN', a row no real genesis can commit and the seeded
         * genesis's post-conditions now refuse. */
        char fpx[129];
        memset(fpx, 'a', 128);
        snprintf(fpx + 126, 3, "%02x", (unsigned)i);
        char sql[768];
        snprintf(sql, sizeof(sql),
            "INSERT INTO validators (pubkey_hash, pubkey, self_stake, "
            "total_delegated, commission_bps, status, active_since_block, "
            "unstake_destination_fp, unstake_destination_pubkey) "
            "VALUES (CAST(zeroblob(63)||x'%02x' AS BLOB), "
            "zeroblob(2591)||x'%02x', "
            "1000000000000000, 0, 100, 0, 0, '%s', zeroblob(2592))",
            0xA0 + i, 0xB0 + i, fpx);
        CHECK(run_sql(fs.w->db, sql) == 0, "validator");
    }
    CHECK(run_sql(fs.w->db,
        "INSERT INTO utxo_set (nullifier, owner, amount, token_id, "
        "tx_hash, output_index, block_height, created_at, unlock_block, "
        "domain_id) "
        "VALUES (CAST(zeroblob(63)||x'01' AS BLOB), 'genesis', 93000000000000000, "
        "zeroblob(64), zeroblob(63)||x'aa', 0, 0, 0, 0, 1)") == 0,
        "930M utxo");
    CHECK(nodus_witness_v2_supply_check(fs.w) == 0,
          "official 1B/70M carve-out does not conserve"); OK();

    /* ADDITIVE 70M (on top of 1B) must violate */
    CHECK(run_sql(fs.w->db,
        "INSERT INTO utxo_set (nullifier, owner, amount, token_id, "
        "tx_hash, output_index, block_height, created_at, unlock_block, "
        "domain_id) "
        "VALUES (CAST(zeroblob(63)||x'02' AS BLOB), 'bogus', 7000000000000000, "
        "zeroblob(64), zeroblob(63)||x'bb', 0, 0, 0, 0, 1)") == 0,
        "additive");
    CHECK(nodus_witness_v2_supply_check(fs.w) != 0,
          "additive 70M conserved"); OK();
    CHECK(run_sql(fs.w->db,
        "DELETE FROM utxo_set WHERE nullifier=CAST(zeroblob(63)||x'02' AS BLOB)") == 0, "undo");
    CHECK(nodus_witness_v2_supply_check(fs.w) == 0, "restore"); OK();

    /* transparent → self-bond lock (move, no mint) + unlock */
    CHECK(run_sql(fs.w->db,
        "UPDATE utxo_set SET amount = amount - 1000000000000000 "
        "WHERE nullifier=CAST(zeroblob(63)||x'01' AS BLOB);"
        "UPDATE validators SET self_stake = self_stake + 1000000000000000 "
        "WHERE pubkey_hash=CAST(zeroblob(63)||x'a0' AS BLOB)") == 0, "lock");
    CHECK(nodus_witness_v2_supply_check(fs.w) == 0, "bond lock broke"); OK();
    CHECK(run_sql(fs.w->db,
        "UPDATE validators SET self_stake = self_stake - 1000000000000000 "
        "WHERE pubkey_hash=CAST(zeroblob(63)||x'a0' AS BLOB);"
        "UPDATE utxo_set SET amount = amount + 1000000000000000 "
        "WHERE nullifier=CAST(zeroblob(63)||x'01' AS BLOB)") == 0, "unlock");
    CHECK(nodus_witness_v2_supply_check(fs.w) == 0, "unlock broke"); OK();
    /* delegation lock (classification change, not total) */
    CHECK(run_sql(fs.w->db,
        "UPDATE utxo_set SET amount = amount - 10000000000 "
        "WHERE nullifier=CAST(zeroblob(63)||x'01' AS BLOB);"
        "UPDATE validators SET total_delegated = total_delegated + "
        "10000000000 WHERE pubkey_hash=CAST(zeroblob(63)||x'a1' AS BLOB)") == 0, "delegate");
    CHECK(nodus_witness_v2_supply_check(fs.w) == 0, "delegation broke");
    OK();
    /* fee burn EXACTLY once */
    CHECK(run_sql(fs.w->db,
        "UPDATE utxo_set SET amount = amount - 1000000 "
        "WHERE nullifier=CAST(zeroblob(63)||x'01' AS BLOB);"
        "UPDATE supply_tracking SET total_burned = total_burned + 1000000")
        == 0, "burn");
    CHECK(nodus_witness_v2_supply_check(fs.w) == 0, "single burn broke");
    OK();
    CHECK(run_sql(fs.w->db,
        "UPDATE supply_tracking SET total_burned = total_burned + 1000000")
        == 0, "double burn");
    CHECK(nodus_witness_v2_supply_check(fs.w) != 0,
          "fee processed twice conserved"); OK();
    CHECK(run_sql(fs.w->db,
        "UPDATE supply_tracking SET total_burned = total_burned - 1000000")
        == 0, "undo double");
    /* tokenomics-v3 P2-2: the reward reserve's three hops are MOVES —
     * fee utxo → reward_pool (P2-3), pool → v2_reward_accrual (the
     * boundary distribution, P2-6), accrual → utxo (payday, P2-7) —
     * and the equation must hold after each. KILLED BY: a supply gate
     * that omits the pool term or the accrual term. */
    CHECK(run_sql(fs.w->db,
        "UPDATE utxo_set SET amount = amount - 3200 "
        "WHERE nullifier=CAST(zeroblob(63)||x'01' AS BLOB);"
        "UPDATE supply_tracking SET reward_pool = reward_pool + 3200")
        == 0, "fee to pool");
    CHECK(nodus_witness_v2_supply_check(fs.w) == 0, "fee→pool broke"); OK();
    CHECK(run_sql(fs.w->db,
        "UPDATE supply_tracking SET reward_pool = reward_pool - 3200;"
        "INSERT INTO v2_reward_accrual (owner_fp, amount) "
        "VALUES (zeroblob(64), 3200)") == 0, "distribute");
    CHECK(nodus_witness_v2_supply_check(fs.w) == 0, "pool→accrual broke");
    OK();
    CHECK(run_sql(fs.w->db,
        "DELETE FROM v2_reward_accrual;"
        "UPDATE utxo_set SET amount = amount + 3200 "
        "WHERE nullifier=CAST(zeroblob(63)||x'01' AS BLOB)") == 0, "payday");
    CHECK(nodus_witness_v2_supply_check(fs.w) == 0, "accrual→utxo broke");
    OK();
    /* the RETIRED O15J term: a mint is no longer backed by anything the
     * gate counts (P2-4 deleted the mint and its epoch_state pool term;
     * the root-layout round K2 dropped the epoch_state table itself, so
     * the old "parked in epoch_state" half of this case has nothing left
     * to park in) — an unbacked total_minted must violate. KILLED BY: a
     * gate that treats total_minted as backed. */
    CHECK(run_sql(fs.w->db,
        "UPDATE supply_tracking SET total_minted = total_minted + 3200")
        == 0, "old mint");
    CHECK(nodus_witness_v2_supply_check(fs.w) != 0,
          "an unbacked mint still conserved"); OK();
    CHECK(run_sql(fs.w->db,
        "UPDATE supply_tracking SET total_minted = total_minted - 3200")
        == 0, "undo old mint");
    CHECK(nodus_witness_v2_supply_check(fs.w) == 0,
          "undoing the mint restores conservation"); OK();
    /* duplicate ownership: value in a UTXO AND a bond simultaneously */
    CHECK(run_sql(fs.w->db,
        "UPDATE validators SET self_stake = self_stake + 5 "
        "WHERE pubkey_hash=CAST(zeroblob(63)||x'a2' AS BLOB)") == 0, "dup owner");
    CHECK(nodus_witness_v2_supply_check(fs.w) != 0,
          "double-counted value conserved"); OK();
    CHECK(run_sql(fs.w->db,
        "UPDATE validators SET self_stake = self_stake - 5 "
        "WHERE pubkey_hash=CAST(zeroblob(63)||x'a2' AS BLOB)") == 0, "undo");
    /* missing ownership */
    CHECK(run_sql(fs.w->db,
        "UPDATE utxo_set SET amount = amount - 5 WHERE nullifier=CAST(zeroblob(63)||x'01' AS BLOB)")
        == 0, "vanish");
    CHECK(nodus_witness_v2_supply_check(fs.w) != 0, "vanished conserved");
    OK();
    CHECK(run_sql(fs.w->db,
        "UPDATE utxo_set SET amount = amount + 5 WHERE nullifier=CAST(zeroblob(63)||x'01' AS BLOB)")
        == 0, "undo");
    /* underflow / overflow */
    CHECK(run_sql(fs.w->db,
        "UPDATE supply_tracking SET total_burned = 200000000000000001")
        == 0, "uf");
    CHECK(nodus_witness_v2_supply_check(fs.w) != 0, "underflow passed");
    OK();
    CHECK(run_sql(fs.w->db,
        "UPDATE supply_tracking SET total_burned = 1000000, "
        "total_minted = 18446744073709551615") == 0, "of");
    CHECK(nodus_witness_v2_supply_check(fs.w) != 0, "overflow passed");
    OK();
    CHECK(run_sql(fs.w->db,
        "UPDATE supply_tracking SET total_minted = 0") == 0, "restore");
    CHECK(nodus_witness_v2_supply_check(fs.w) == 0, "restore broke"); OK();
    /* unbacked native pool balance must fail the equation */
    CHECK(run_sql(fs.w->db,
        "INSERT INTO v2_pools (domain_id, pool_id, config_version, "
        "tree_depth, history_limit, asset_ref, note_count, note_root, "
        "frontier, nul_count, nul_root, balance, hist_count, "
        "hist_next_seq) VALUES (1, 9, 1, 24, 720, zeroblob(64), 0, "
        "zeroblob(32), zeroblob(768), 0, zeroblob(64), 5, 1, 1)") == 0,
          "mk pool row");
    CHECK(nodus_witness_v2_supply_check(fs.w) != 0,
          "unbacked pool balance tolerated"); OK();
    CHECK(run_sql(fs.w->db,
        "UPDATE v2_pools SET balance = 0 WHERE pool_id = 9") == 0,
          "zero pool");
    CHECK(nodus_witness_v2_supply_check(fs.w) == 0,
          "zero pool balance broke conservation"); OK();
    CHECK(run_sql(fs.w->db, "DELETE FROM v2_pools WHERE pool_id = 9")
          == 0, "drop pool row");
    /* The engine genesis over these rows — its own supply gate must
     * pass on them — and the RESTART: v2x_seed_genesis ends by reopening
     * the database through the production open path, so the invariant
     * below is evaluated on the restarted chain. (A pre-genesis S16
     * database cannot be reopened through that path at all: its
     * post-open gate refuses S14 stores without a stored document —
     * nodus_witness.c, the chain-role gate.) */
    /* not a real genesis: the official-numbers carve-out is ONE spendable
     * 930M genesis UTXO, where the derivation's allocations hold none */
    v2x_seed_not_real(V2X_SEED_NOT_REAL_UTXOS);
    CHECK(v2x_seed_genesis(fs.w, fs.chain_id16, 0, NULL, 0, NULL) == 0,
          "supply-fixture genesis"); OK();
    /* O15J — the seeded genesis RE-ARMS the test-only bypass, so it
     * must be disarmed again here.
     *
     * CORRECTED after review R1: with the bypass live the assertions
     * below would FAIL, not become vacuous — the block would commit.
     * The disarm is still required; the hazard is simply a loud failure
     * rather than a silent pass. The silent-pass hazard belongs to the
     * positive assertions after this point. */
    nodus_witness_v2_supply_test_bypass(0);
    CHECK(nodus_witness_v2_supply_check(fs.w) == 0, "restart broke"); OK();

    /* an engine block that BREAKS supply. The post-stage supply gate is
     * a BLOCK-level check (phase 7, after the item loop), so in the
     * cometbft lane the conjuring item applies inside the block's
     * transaction and the gate turns the whole block into a node FAULT
     * the host rolls back: nothing leaks (whole-database digest). */
    static v2x_env_t einf;
    CHECK(env_core_utxo_create(&einf, 0x90, 999) == 0, "einf");
    nodus_v2_envelope_t vinf = { einf.bytes, einf.len };
    nodus_v2_block_t sb;
    mk_block(&sb, 1, &vinf, 1);
    CHECK(v2x_cmt_fault_why(fs.w, &sb, V2X_VERDICT,
                            "POST-STAGE supply gate") == 0,
          "supply-breaking block accepted"); OK();

    /* ── 8. SUPPLY OWNERSHIP through TYPED cross-domain envelopes ───── */
    {
        /* (a) THE RETIRED MINT: total_minted (CORE, SUPPLY_SET absolute)
         * + a SYSTEM leg (VBOOK_SET absolute — it stood for the O15J
         * epoch pool, whose table the root-layout round dropped). Since
         * tokenomics-v3 P2-2/P2-4 nothing backs the mint: the supply gate
         * rejects the block and nothing leaks. KILLED BY: a gate that
         * treats total_minted as backed. */
        uint64_t minted = q1(fs.w, "SELECT total_minted FROM "
                                   "supply_tracking");
        uint64_t accum = q1(fs.w, VBOOK_SQL_READ);
        uint8_t skey[64], sval[8], ckey[1] = { 1 }, cval[8];
        vbook_key(skey);
        v2x_put64(sval, accum + 500);
        v2x_put64(cval, minted + 500);
        uint8_t sres[256], cres[256];
        size_t srl = 0, crl = 0;
        CHECK(v2x_eff1(sres, sizeof(sres), V2X_OP_VBOOK, DNA_EFFECT_SET,
                       DNA_EFFECT_PRE_EXISTS, skey, 64, sval, 8, &srl)
                  == 0, "sres");
        CHECK(v2x_eff1(cres, sizeof(cres), V2X_OP_SUPPLY, DNA_EFFECT_SET,
                       DNA_EFFECT_PRE_EXISTS, ckey, 1, cval, 8, &crl)
                  == 0, "cres");
        uint8_t scall[400], ccall[400];
        uint32_t scl = v2x_script_build(scall, sizeof(scall), NULL, 0,
                                        sres, srl);
        uint32_t ccl = v2x_script_build(ccall, sizeof(ccall), NULL, 0,
                                        cres, crl);
        CHECK(scl && ccl, "calls");
        v2x_leg_t mlegs[2] = {
            { 0, 1, scall, scl, 4, 2048 },
            { 1, 1, ccall, ccl, 4, 2048 }
        };
        static v2x_env_t emint;
        CHECK(v2x_env_build(&emint, mlegs, 2) == 0, "emint");
        nodus_v2_envelope_t vmint = { emint.bytes, emint.len };
        nodus_v2_block_t mb;
        /* the supply gate is block-level: a node FAULT in the cometbft
         * lane, rolled back by the host (whole-database digest) */
        mk_block(&mb, 1, &vmint, 1);
        CHECK(v2x_cmt_fault_why(fs.w, &mb, V2X_VERDICT,
                                "POST-STAGE supply gate") == 0,
              "an unbacked mint (the retired epoch-pool shape) accepted");
        CHECK(q1(fs.w, "SELECT total_minted FROM supply_tracking")
                  == minted, "nothing minted");
        OK();

        /* (b) FEE → POOL across a cross-domain envelope: SYSTEM leg (the
         * non-supply bookkeeping field, vbook_key) + CORE leg (transparent row −500,
         * reward_pool +500) — two DomainUpdates, conserved. */
        uint64_t amt = q1(fs.w, "SELECT amount FROM utxo_set WHERE "
                                "nullifier=CAST(zeroblob(63)||x'01' AS BLOB)");
        uint64_t pool = q1(fs.w, "SELECT reward_pool FROM supply_tracking");
        static v2x_env_t efee;
        CHECK(env_cross_fee_to_pool(&efee, accum + 500, amt - 500,
                                    pool + 500) == 0, "efee");
        nodus_v2_envelope_t vfee = { efee.bytes, efee.len };
        mk_block(&mb, 1, &vfee, 1);
        CHECK(v2x_cmt_apply_ok(fs.w, &mb) == 0, "fee block");
        CHECK(q1(fs.w, "SELECT COUNT(*) FROM v2_domain_updates "
                       "WHERE global_height=1") == 2,
              "the move must update BOTH domains atomically"); OK();
        CHECK(q1(fs.w, "SELECT reward_pool FROM supply_tracking")
                  == pool + 500, "pooled exactly once");
        CHECK(nodus_witness_v2_supply_check(fs.w) == 0,
              "cross-domain move conserves total supply"); OK();

        /* (c) BURN: CORE-LOCAL — one leg, TWO effects (utxo decrement +
         * burned counter), exactly one DomainUpdate. */
        uint64_t sys_h_burn = q1(fs.w,
            "SELECT domain_height FROM v2_domain_heads WHERE domain_id=0");
        uint64_t amt2 = q1(fs.w, "SELECT amount FROM utxo_set WHERE "
                                 "nullifier=CAST(zeroblob(63)||x'01' AS BLOB)");
        uint64_t burned = q1(fs.w, "SELECT total_burned FROM "
                                   "supply_tracking");
        uint8_t bkey[64] = { 0 }, bval[8], b2key[1] = { 2 }, b2val[8];
        bkey[63] = 0x01;
        v2x_put64(bval, amt2 - 100);
        v2x_put64(b2val, burned + 100);
        dna_effect_in_t burn_effs[2];
        memset(burn_effs, 0, sizeof(burn_effs));
        burn_effs[0].hdr.op_id = V2X_OP_UTXO;
        burn_effs[0].hdr.effect_kind = DNA_EFFECT_SET;
        burn_effs[0].hdr.precond_tag = DNA_EFFECT_PRE_EXISTS;
        burn_effs[0].hdr.key_len = 64;
        burn_effs[0].hdr.value_len = 8;
        burn_effs[0].key = bkey;
        burn_effs[0].value = bval;
        burn_effs[1].hdr.op_id = V2X_OP_SUPPLY;
        burn_effs[1].hdr.effect_kind = DNA_EFFECT_SET;
        burn_effs[1].hdr.precond_tag = DNA_EFFECT_PRE_EXISTS;
        burn_effs[1].hdr.key_len = 1;
        burn_effs[1].hdr.value_len = 8;
        burn_effs[1].key = b2key;
        burn_effs[1].value = b2val;
        uint8_t bres[512];
        size_t brl = 0;
        CHECK(v2x_effres(bres, sizeof(bres), burn_effs, 2, &brl) == 0,
              "bres");
        uint8_t bcall[700];
        uint32_t bcl = v2x_script_build(bcall, sizeof(bcall), NULL, 0,
                                        bres, brl);
        CHECK(bcl != 0, "bcall");
        v2x_leg_t bleg = { 1, 1, bcall, bcl, 4, 2048 };
        static v2x_env_t eburn;
        CHECK(v2x_env_build(&eburn, &bleg, 1) == 0, "eburn");
        nodus_v2_envelope_t vburn = { eburn.bytes, eburn.len };
        mk_block(&mb, 2, &vburn, 1);
        CHECK(v2x_cmt_apply_ok(fs.w, &mb) == 0, "burn block");
        CHECK(q1(fs.w, "SELECT COUNT(*) FROM v2_domain_updates "
                       "WHERE global_height=2") == 1,
              "burn is CORE-local: exactly one update"); OK();
        CHECK(q1(fs.w, "SELECT domain_height FROM v2_domain_heads "
                       "WHERE domain_id=0") == sys_h_burn,
              "burn must not advance SYSTEM"); OK();
        CHECK(q1(fs.w, "SELECT total_burned FROM supply_tracking")
                  == burned + 100, "burned exactly once");
        CHECK(nodus_witness_v2_supply_check(fs.w) == 0, "burn conserves");
        OK();

        /* (d) an adapter escape that mutates CORE without declaring it
         * trips the untouched-domain guard — block-level, a node FAULT
         * in the cometbft lane (whole-database digest). */
        uint8_t g0[64], g1[64];
        CHECK(v2x_db_digest(fs.w, g0) == 0, "digest");
        rogue_table_arm(fs.w);
        static v2x_env_t esneak;
        CHECK(env_sys_cc(&esneak, 999997, 5) == 0, "esneak");
        nodus_v2_envelope_t vsneak = { esneak.bytes, esneak.len };
        mk_block(&mb, 3, &vsneak, 1);
        CHECK(v2x_cmt_fault_why(fs.w, &mb, V2X_VERDICT,
                                "UNTOUCHED-DOMAIN GUARD") == 0,
              "undeclared issuance mutation accepted"); OK();
        rogue_table_disarm(fs.w);
        CHECK(v2x_db_digest(fs.w, g1) == 0 && memcmp(g0, g1, 64) == 0,
              "undeclared issuance mutation leaked state"); OK();

        /* (e) fault during a cross-domain native move rolls BOTH
         * domains, heads, roots, accounting and metadata back.
         *
         * cometbft lane: the block-level points on the lane's path are
         * node FAULTs (the host rolls back; whole-database digest). The
         * legacy phase-order point (after the CROSS phase) and the two
         * pre-BEGIN whole-batch points (F26 after the batch reserve, F27
         * after an envelope's exec) have no counterpart there; the
         * lane's own per-item points close the case instead — F38
         * between the move's two legs and F37 mid-leg (after the first
         * leg's first effect), each refusing the ITEM (EXEC) with the ledger
         * byte-identical, in a block that commits and so consumes a
         * height. */
        uint64_t accum2 = q1(fs.w, VBOOK_SQL_READ);
        uint64_t amt3 = q1(fs.w, "SELECT amount FROM utxo_set WHERE "
                                 "nullifier=CAST(zeroblob(63)||x'01' AS "
                                 "BLOB)");
        uint64_t pool2 = q1(fs.w, "SELECT reward_pool FROM supply_tracking");
        static v2x_env_t emint2;
        CHECK(env_cross_fee_to_pool(&emint2, accum2 + 9, amt3 - 9,
                                    pool2 + 9) == 0, "emint2");
        nodus_v2_envelope_t vmint2 = { emint2.bytes, emint2.len };
        static const nodus_v2_apply_fail_t xpts[] = {
            V2AP_FAIL_AFTER_SUPPLY_MUT,
            V2AP_FAIL_AFTER_UPDATES, V2AP_FAIL_AFTER_HEADS,
            V2AP_FAIL_AFTER_BLOCK_META, V2AP_FAIL_BEFORE_COMMIT
        };
        for (size_t i = 0; i < sizeof(xpts) / sizeof(xpts[0]); i++) {
            mk_block(&mb, 3, &vmint2, 1);
            mb.fail_at = xpts[i];
            mb.fail_env_index = 0;
            CHECK(v2x_cmt_fault_why(fs.w, &mb, V2X_VERDICT,
                                    "fault-injection point") == 0,
                  "cross-move fault did not fail");
            CHECK(v2x_db_digest(fs.w, g1) == 0 &&
                  memcmp(g0, g1, 64) == 0,
                  "cross-move fault leaked one domain's half");
        }
        OK();
        uint64_t hx = 3;
        {
            uint32_t xcode = 0;
            mk_block(&mb, hx++, &vmint2, 1);
            mb.fail_at = V2AP_FAIL_AFTER_LEG_APPLY;
            mb.fail_env_index = 0;
            mb.fail_leg_index = 0;              /* after the SYSTEM leg  */
            CHECK(v2x_cmt_refused(fs.w, &mb, 0, &xcode) == 0 &&
                  xcode == NODUS_V2_TX_ERR_EXEC,
                  "cross-move fault leaked one domain's half"); OK();
            mk_block(&mb, hx++, &vmint2, 1);
            mb.fail_at = V2AP_FAIL_AFTER_EFFECT_APPLY;
            mb.fail_env_index = 0;
            mb.fail_effect_index = 0;   /* fires after effect 0 of the
                                         * FIRST leg that has one — the
                                         * SYSTEM leg (exec_one_env)    */
            CHECK(v2x_cmt_refused(fs.w, &mb, 0, &xcode) == 0 &&
                  xcode == NODUS_V2_TX_ERR_EXEC,
                  "cross-move fault leaked one domain's half"); OK();
        }
        /* determinism after failed attempts: the same move with no
         * fault commits, proving no meter/budget residue from the
         * refused attempts survived */
        mk_block(&mb, hx++, &vmint2, 1);
        CHECK(v2x_cmt_apply_ok(fs.w, &mb) == 0,
              "post-fault clean apply"); OK();
        CHECK(nodus_witness_v2_supply_check(fs.w) == 0, "conserved");
    }
    fx_close(&fs);

    /* ── 8. HF-3 at the activation boundary ─────────────────────────── */
    CHECK(test_hf3_engine() == 0, "HF-3 engine section"); OK();

    /* ── 9. Z-49: the pre-signature input-existence check ────────────── */
    CHECK(test_z49_precheck() == 0, "Z-49 pre-check section"); OK();

    printf("test_v2_apply: ALL %d checks passed\n", g_checks);
    return 0;
}
