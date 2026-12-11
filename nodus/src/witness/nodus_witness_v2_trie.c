/**
 * @file nodus_witness_v2_trie.c
 * @brief HF-9 WP2 — the eight keyed Patricia tries over SQLite. Contract:
 *        nodus_witness_v2_trie.h. Plan docs/plans/approved/2026-11-04-hf9.md
 *        §4 (legs), §5 (integration), §7.2 step 4 / §7.4 (build from rows).
 */

#include "witness/nodus_witness_v2_trie.h"
#include "witness/nodus_witness_merkle.h"   /* nodus_witness_merkle_leaf_hash */
#include "witness/nodus_witness_v2_schema.h"
#include "witness/nodus_witness_v2_storage.h"   /* g_nodus_storage_work (T-9) */
#include "witness/nodus_witness_runtime.h"      /* HF-10: NODUS_RT_GEN_SLASH */
#include "witness/nodus_witness_validator.h"    /* HF-10: L9 v2 row reader   */
#include "witness/nodus_witness_delegation.h"   /* HF-10: L10 v2 row reader  */

#include "evm/trie/evm_trie.h"
#include "evm/trie/evm_trie_full.h"

#include "dnac/dnac.h"                      /* DNAC_PUBKEY_SIZE            */
#include "dnac/ledger_ids.h"                /* DNA_DOMAIN_CORE             */
#include "dnac/ledger_roots_v2.h"
#include "dnac/manifest_wire.h"             /* dna_claims_entry_t / leaf   */
#include "crypto/hash/qgp_sha3.h"
#include "crypto/utils/qgp_log.h"

#include <sqlite3.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define LOG_TAG "W_V2TRIE"

/* ── the node store (plan §5.1) ───────────────────────────────────────
 * The EVM store contract (evm_trie.h STORE CONTRACT) over v2_trie_nodes.
 * Every sqlite3_bind_* result is checked before the statement is stepped
 * (HF-9 review row Z-51): a discarded bind leaves the parameter NULL and
 * the step then runs with the wrong key or value. */

/* HF-9 WP5 (plan §5.3, §11): the shadow run updates its tries with THIS
 * code against the node-local shadow node table. The store context says
 * which table; the SQL text of the consensus store is unchanged. */
typedef struct {
    sqlite3 *db;
    int      shadow;       /* 0 = v2_trie_nodes, 1 = v2_trie_shadow_nodes */
} ts_ctx_t;

static const char *const TS_SQL_SELECT[2] = {
    "SELECT rlp FROM v2_trie_nodes WHERE digest = ?1",
    "SELECT rlp FROM v2_trie_shadow_nodes WHERE digest = ?1"
};
static const char *const TS_SQL_INSERT[2] = {
    "INSERT INTO v2_trie_nodes (digest, rlp) VALUES (?1, ?2)",
    "INSERT INTO v2_trie_shadow_nodes (digest, rlp) VALUES (?1, ?2)"
};

static int ts_get(void *ctx, const uint8_t digest[64], uint8_t **rlp,
                  size_t *len) {
    const ts_ctx_t *c = (const ts_ctx_t *)ctx;
    sqlite3 *db = c->db;
    sqlite3_stmt *st = NULL;
    /* T-9: nodes loaded by the CONSENSUS path only; the shadow's loads
     * are node-local work outside block processing */
    if (!c->shadow) g_nodus_storage_work.trie_nodes_loaded++;
    if (sqlite3_prepare_v2(db, TS_SQL_SELECT[c->shadow ? 1 : 0],
            -1, &st, NULL) != SQLITE_OK)
        return -2;
    if (sqlite3_bind_blob(st, 1, digest, 64, SQLITE_TRANSIENT) != SQLITE_OK) {
        sqlite3_finalize(st);
        return -2;
    }
    int rc = sqlite3_step(st);
    int ret = -2;
    if (rc == SQLITE_DONE) {
        ret = 1;
    } else if (rc == SQLITE_ROW) {
        int n = sqlite3_column_bytes(st, 0);
        const void *b = sqlite3_column_blob(st, 0);
        if (n > 0 && b) {
            uint8_t *c = malloc((size_t)n);
            if (c) {
                memcpy(c, b, (size_t)n);
                *rlp = c;
                *len = (size_t)n;
                ret = 0;
            }
        }
    }
    sqlite3_finalize(st);
    return ret;
}

/* INSERT if absent; an existing digest must hold the SAME bytes — a
 * different node under one digest is this node's corruption (FAULT). */
static int ts_put(void *ctx, const uint8_t digest[64], const uint8_t *rlp,
                  size_t len) {
    const ts_ctx_t *c = (const ts_ctx_t *)ctx;
    sqlite3 *db = c->db;
    sqlite3_stmt *st = NULL;
    if (len == 0 || len > INT32_MAX) return -2;
    if (sqlite3_prepare_v2(db, TS_SQL_SELECT[c->shadow ? 1 : 0],
            -1, &st, NULL) != SQLITE_OK)
        return -2;
    if (sqlite3_bind_blob(st, 1, digest, 64, SQLITE_TRANSIENT) != SQLITE_OK) {
        sqlite3_finalize(st);
        return -2;
    }
    int rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        int same = (size_t)sqlite3_column_bytes(st, 0) == len &&
                   memcmp(sqlite3_column_blob(st, 0), rlp, len) == 0;
        sqlite3_finalize(st);
        if (!same) {
            QGP_LOG_ERROR(LOG_TAG, "%s",
                          "trie node store: one digest, two bodies");
            return -2;
        }
        return 0;
    }
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE) return -2;
    if (sqlite3_prepare_v2(db, TS_SQL_INSERT[c->shadow ? 1 : 0],
            -1, &st, NULL) != SQLITE_OK)
        return -2;
    if (sqlite3_bind_blob(st, 1, digest, 64, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_blob(st, 2, rlp, (int)len, SQLITE_TRANSIENT)
            != SQLITE_OK) {
        sqlite3_finalize(st);
        return -2;
    }
    rc = sqlite3_step(st);
    sqlite3_finalize(st);
    return rc == SQLITE_DONE ? 0 : -2;
}

/* `c` must outlive the store (the trie handle keeps the pointer). */
static void store_of(nodus_witness_t *w, int shadow, ts_ctx_t *c,
                     evm_trie_store_t *s) {
    c->db = w->db;
    c->shadow = shadow ? 1 : 0;
    s->ctx = c;
    s->get = ts_get;
    s->put = ts_put;
}

/* ── the legs: table, primary key, SELECT, row reader ─────────────────── */

typedef struct {
    uint8_t key[NODUS_V2_TRIE_KEY_MAX_G7]; /* canonical key bytes (names:
                            * 3..36, others 64 or 8; HF-10 leg 10: 128,
                            * leg 13: 9) — the per-leg limits are the
                            * readers' own, this is only the buffer       */
    size_t  key_len;
    uint8_t val[64];       /* the leg's leaf value                         */
    int     selected;      /* 0 = the row is not part of this leg (claims
                            * of another domain): treated as absent       */
} v2t_item_t;

static void put_be64(uint64_t v, uint8_t out[8]) {
    for (int i = 7; i >= 0; i--) { out[i] = (uint8_t)v; v >>= 8; }
}

/* an integer-keyed leg: the dirty key and the lookup parameter are INTEGER
 * (segments, vset, attendance); the others are BLOB. HF-10 (plan §3.1 F-89):
 * PER LEG, no longer `leg >= 6` — legs 9, 11, 12 are blob-keyed and leg 13
 * (two INTEGER columns, v2_trie_dirty2) is neither: it is leg_pair_keyed. */
static int leg_int_keyed(int leg) {
    return leg == NODUS_V2_TRIE_LEG_SEGMENTS ||
           leg == NODUS_V2_TRIE_LEG_VSET ||
           leg == NODUS_V2_TRIE_LEG_ATTENDANCE;
}

/* a two-column-key leg: its dirty keys are in v2_trie_dirty2 (HF-10 plan
 * §4.3, P-13): L10 delegations (two 64-byte BLOBs) and L13
 * chain_config_history (two INTEGERs) */
static int leg_pair_keyed(int leg) {
    return leg == NODUS_V2_TRIE_LEG_DELEGATION ||
           leg == NODUS_V2_TRIE_LEG_CHAINCFG;
}

/* a leg that exists only from S21 (generation 7) */
static int leg_is_g7(int leg) { return leg > NODUS_V2_TRIE_LEG_ATTENDANCE; }

/* every leg this module can build / flush / read a root of: 1..15 (HF-11
 * added the governance legs 14 and 15) */
static int leg_valid(int leg) {
    return leg >= NODUS_V2_TRIE_LEG_UTXO && leg <= NODUS_V2_TRIE_LEGS_G8;
}

/* the generation-6 legs only (the shadow run, build_all) */
static int leg_valid_g6(int leg) {
    return leg >= NODUS_V2_TRIE_LEG_UTXO && leg <= NODUS_V2_TRIE_LEG_ATTENDANCE;
}

/* the SELECT of each leg (column order = its reader's) and the primary-key
 * column for the point lookup */
static const struct {
    const char *select;
    const char *pk;        /* leg 13's second key column, effective_block,
                            * is spelled in leg_where()                    */
} LEG_SQL[NODUS_V2_TRIE_LEGS_G8 + 1] = {
    [0] = { NULL, NULL },
    [NODUS_V2_TRIE_LEG_UTXO] = {
        "SELECT nullifier, owner, amount, token_id, tx_hash, output_index, "
        "unlock_block FROM utxo_set", "nullifier" },
    [NODUS_V2_TRIE_LEG_TOKENS] = {
        "SELECT token_id, name, symbol, decimals, supply, creator_fp, "
        "flags, block_height FROM tokens", "token_id" },
    [NODUS_V2_TRIE_LEG_CLAIMS] = {
        /* column 5 is the historical predicate evaluated by SQL itself
         * (`target_domain_id = <CORE>`, nodus_witness_v2_claims.c:139):
         * 1 or 0, no integer coercion of the stored value */
        "SELECT nullifier, manifest_hash, leaf_index, amount, "
        "claimed_height, (target_domain_id = 1) FROM v2_claims_spent",
        "nullifier" },
    [NODUS_V2_TRIE_LEG_NAMES] = {
        "SELECT name, owner, registered_height, typeof(name), "
        "typeof(owner), typeof(registered_height) FROM v2_names", "name" },
    [NODUS_V2_TRIE_LEG_REGISTRY] = {
        "SELECT node_fp, node_pk, payee_fp, bond, status, "
        "registered_height, exit_height, fail_streak, grace_until, "
        "typeof(node_fp), typeof(node_pk), typeof(payee_fp), typeof(bond), "
        "typeof(status), typeof(registered_height), typeof(exit_height), "
        "typeof(fail_streak), typeof(grace_until) FROM v2_storage_nodes",
        "node_fp" },
    [NODUS_V2_TRIE_LEG_SEGMENTS] = {
        "SELECT k, root, published_height FROM v2_storage_segments", "k" },
    [NODUS_V2_TRIE_LEG_VSET] = {
        "SELECT epoch_start, snapshot_hash FROM validator_set_snapshots",
        "epoch_start" },
    [NODUS_V2_TRIE_LEG_ATTENDANCE] = {
        "SELECT epoch_start, digest FROM v2_attendance_epoch",
        "epoch_start" },
    /* HF-10 legs 9 and 10 have no SELECT: their rows come through the v2
     * validator / delegation readers (nodus_validator_v2_scan / _get,
     * nodus_delegation_v2_scan / _get), which own those rows' checks. */
    [NODUS_V2_TRIE_LEG_VALIDATOR] = { NULL, NULL },
    [NODUS_V2_TRIE_LEG_DELEGATION] = { NULL, NULL },
    [NODUS_V2_TRIE_LEG_SLASH] = {
        "SELECT validator_id, kind, infraction_height, evidence_block, "
        "cut_boundary, q, status, cut_source, cut_amount, "
        "typeof(validator_id), typeof(kind), typeof(infraction_height), "
        "typeof(evidence_block), typeof(cut_boundary), typeof(q), "
        "typeof(status), typeof(cut_source), typeof(cut_amount) "
        "FROM v2_slash_record", "validator_id" },
    [NODUS_V2_TRIE_LEG_EVCOMMIT] = {
        "SELECT hash, height, typeof(hash), typeof(height) "
        "FROM v2_evidence_committed", "hash" },
    /* the chain-config leaf's own columns (nodus_chain_config_compute_root,
     * nodus_witness_chain_config.c:615-640) */
    [NODUS_V2_TRIE_LEG_CHAINCFG] = {
        "SELECT param_id, new_value, effective_block, commit_block, "
        "proposal_nonce, typeof(param_id), typeof(new_value), "
        "typeof(effective_block), typeof(commit_block), "
        "typeof(proposal_nonce) FROM chain_config_history",
        "param_id" },
    /* HF-11 legs 14 / 15: the governance rows' own columns (the row layouts
     * of nodus_witness_rt_native.c GOVPROP / GOVVOTE) */
    [NODUS_V2_TRIE_LEG_GOVPROP] = {
        "SELECT pkey, new_value, proposal_height, nonce, proposer, tx_hash, "
        "status, typeof(pkey), typeof(new_value), typeof(proposal_height), "
        "typeof(nonce), typeof(proposer), typeof(tx_hash), typeof(status) "
        "FROM v2_gov_proposals", "pkey" },
    [NODUS_V2_TRIE_LEG_GOVVOTE] = {
        "SELECT pkey, opt, vote_height, typeof(pkey), typeof(opt), "
        "typeof(vote_height) FROM v2_gov_votes", "pkey" }
};

/* The ORDER BY / WHERE tail of a leg's SELECT: the scan order is the
 * primary key (leg 13: (param_id, effective_block), the table's PRIMARY
 * KEY), the point lookup one `?1` per key column (leg 13: two). */
static const char *leg_order_by(int leg) {
    return leg == NODUS_V2_TRIE_LEG_CHAINCFG
        ? " ORDER BY param_id ASC, effective_block ASC" : NULL;
}
static const char *leg_where(int leg) {
    return leg == NODUS_V2_TRIE_LEG_CHAINCFG
        ? " WHERE param_id = ?1 AND effective_block = ?2" : NULL;
}

/* L1 utxo. Mirror of load_utxo_leaves (nodus_witness_merkle.c:193-304):
 * the same columns, the negative-unlock check and the 64-byte checks; the
 * trie value is the OUTER hash SHA3-512(0x00 ‖ D) (decision D21), D the
 * unchanged nodus_witness_merkle_leaf_hash output. */
static int rd_utxo(sqlite3_stmt *st, v2t_item_t *it) {
    const uint8_t *nullifier = sqlite3_column_blob(st, 0);
    int nlen = sqlite3_column_bytes(st, 0);
    const char *owner = (const char *)sqlite3_column_text(st, 1);
    uint64_t amount = (uint64_t)sqlite3_column_int64(st, 2);
    const uint8_t *token_id = sqlite3_column_blob(st, 3);
    int tlen = sqlite3_column_bytes(st, 3);
    const uint8_t *tx_hash = sqlite3_column_blob(st, 4);
    int thlen = sqlite3_column_bytes(st, 4);
    uint32_t output_index = (uint32_t)sqlite3_column_int(st, 5);
    sqlite3_int64 unlock_raw = sqlite3_column_int64(st, 6);
    if (unlock_raw < 0) {
        QGP_LOG_ERROR(LOG_TAG, "utxo row: negative unlock_block %lld",
                      (long long)unlock_raw);
        return -1;
    }
    if (!nullifier || nlen != 64 || !owner || !token_id || tlen != 64 ||
        !tx_hash || thlen != 64) {
        QGP_LOG_ERROR(LOG_TAG, "utxo row malformed (nlen=%d tlen=%d "
                      "thlen=%d owner=%s)", nlen, tlen, thlen,
                      owner ? "present" : "NULL");
        return -1;
    }
    uint8_t pre[65];
    pre[0] = 0x00;
    if (nodus_witness_merkle_leaf_hash(nullifier, owner, amount, token_id,
                                       tx_hash, output_index, pre + 1,
                                       (uint64_t)unlock_raw) != 0)
        return -1;
    if (qgp_sha3_512(pre, sizeof(pre), it->val) != 0) return -1;
    memcpy(it->key, nullifier, 64);
    it->key_len = 64;
    it->selected = 1;
    return 0;
}

/* L2 tokens. Mirror of nodus_witness_token_root_v2
 * (nodus_witness_roots_v2.c:37-140): the NULL checks, the 64-byte id, the
 * decimals / flags range check; timestamp is not read (D7). */
static int rd_tokens(sqlite3_stmt *st, v2t_item_t *it) {
    const void *tid = sqlite3_column_blob(st, 0);
    int tid_len = sqlite3_column_bytes(st, 0);
    const unsigned char *name = sqlite3_column_text(st, 1);
    const unsigned char *symbol = sqlite3_column_text(st, 2);
    const unsigned char *cfp = sqlite3_column_text(st, 5);
    if (!tid || tid_len != DNA_V2_TOKEN_ID_LEN || !name || !symbol || !cfp) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "token row malformed");
        return -1;
    }
    int dec = sqlite3_column_int(st, 3);
    int flg = sqlite3_column_int(st, 6);
    if (dec < 0 || dec > 255 || flg < 0 || flg > 255) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "token row out-of-range decimals/flags");
        return -1;
    }
    dna_v2_token_leaf_t L;
    memset(&L, 0, sizeof(L));
    memcpy(L.token_id, tid, DNA_V2_TOKEN_ID_LEN);
    L.name = (const char *)name;       L.name_len = strlen(L.name);
    L.symbol = (const char *)symbol;   L.symbol_len = strlen(L.symbol);
    L.creator_fp = (const char *)cfp;  L.creator_fp_len = strlen(L.creator_fp);
    L.decimals = (uint8_t)dec;
    L.supply = (uint64_t)sqlite3_column_int64(st, 4);
    L.flags = (uint8_t)flg;
    L.block_height = (uint64_t)sqlite3_column_int64(st, 7);
    if (dna_v2_token_leaf_hash(&L, it->val) != 0) return -1;
    memcpy(it->key, tid, DNA_V2_TOKEN_ID_LEN);
    it->key_len = DNA_V2_TOKEN_ID_LEN;
    it->selected = 1;
    return 0;
}

/* L3 claims (CORE). Mirror of nodus_witness_claims_root_v2
 * (nodus_witness_v2_claims.c:126-188) for the one domain that has a
 * caller, CORE: a row of another target_domain_id is not part of the leg
 * (selected = 0, not validated — the loader's WHERE filter); a CORE row
 * is checked exactly as the loader does. */
_Static_assert(DNA_DOMAIN_CORE == 1,
               "LEG_SQL spells the CORE domain id literally in the claims "
               "selection");
static int rd_claims(sqlite3_stmt *st, v2t_item_t *it) {
    /* the SQL equality, not sqlite3_column_int64 of the stored value: a
     * REAL 1.5 would coerce to 1 and enter the leg (Sol verifier row 1) */
    if (sqlite3_column_type(st, 5) != SQLITE_INTEGER ||
        sqlite3_column_int64(st, 5) != 1) {
        it->selected = 0;
        return 0;
    }
    const void *nul = sqlite3_column_blob(st, 0);
    const void *mh = sqlite3_column_blob(st, 1);
    sqlite3_int64 idx = sqlite3_column_int64(st, 2);
    sqlite3_int64 amt = sqlite3_column_int64(st, 3);
    sqlite3_int64 hgt = sqlite3_column_int64(st, 4);
    if (!nul || sqlite3_column_bytes(st, 0) != 64 ||
        !mh || sqlite3_column_bytes(st, 1) != 64 ||
        idx < 0 || amt < 1 || hgt < 0) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "claim row malformed");
        return -1;
    }
    dna_claims_entry_t e;
    memset(&e, 0, sizeof(e));
    memcpy(e.nullifier, nul, 64);
    memcpy(e.manifest_hash, mh, 64);
    e.target_domain_id = DNA_DOMAIN_CORE;
    e.leaf_index = (uint64_t)idx;
    e.amount = (uint64_t)amt;
    e.claimed_height = (uint64_t)hgt;
    if (dna_claims_leaf_hash(&e, it->val) != 0) return -1;
    memcpy(it->key, nul, 64);
    it->key_len = 64;
    it->selected = 1;
    return 0;
}

/* L4 names. Mirror of names_root_v2 (nodus_witness_roots_v2.c:254-320):
 * storage types, lengths 3..36 / 64, height >= 1, the a-z0-9 alphabet. */
static int rd_names(sqlite3_stmt *st, v2t_item_t *it) {
    const uint8_t *nm = sqlite3_column_blob(st, 0);
    int nl = sqlite3_column_bytes(st, 0);
    const uint8_t *ow = sqlite3_column_blob(st, 1);
    int ol = sqlite3_column_bytes(st, 1);
    sqlite3_int64 h = sqlite3_column_int64(st, 2);
    const char *tn = (const char *)sqlite3_column_text(st, 3);
    const char *to = (const char *)sqlite3_column_text(st, 4);
    const char *th = (const char *)sqlite3_column_text(st, 5);
    int ok = nm && ow && tn && to && th &&
             strcmp(tn, "blob") == 0 && strcmp(to, "blob") == 0 &&
             strcmp(th, "integer") == 0 &&
             nl >= 3 && nl <= (int)DNA_V2_NAME_MAX_LEN && ol == 64 &&
             h >= 1;
    for (int i = 0; ok && i < nl; i++)
        ok = (nm[i] >= 'a' && nm[i] <= 'z') ||
             (nm[i] >= '0' && nm[i] <= '9');
    if (!ok) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "v2_names row malformed");
        return -1;
    }
    dna_v2_name_row_t r;
    memset(&r, 0, sizeof(r));
    r.name_len = (uint8_t)nl;
    memcpy(r.name, nm, (size_t)nl);
    memcpy(r.owner, ow, 64);
    r.registered_height = (uint64_t)h;
    if (dna_v2_name_leaf_hash(&r, it->val) != 0) return -1;
    memcpy(it->key, nm, (size_t)nl);
    it->key_len = (size_t)nl;
    it->selected = 1;
    return 0;
}

/* L5 registry (every row, RELEASED included). Mirror of storage_scan
 * (nodus_witness_roots_v2.c:440-533): typed columns, lengths, ranges, and
 * node_fp = SHA3-512(node_pk). */
#define REG_COLS 9
static int rd_registry(sqlite3_stmt *st, v2t_item_t *it) {
    static const char *const want_type[REG_COLS] = {
        "blob", "blob", "blob", "integer", "integer", "integer", "integer",
        "integer", "integer"
    };
    int ok = 1;
    for (int c = 0; c < REG_COLS && ok; c++) {
        const char *t = (const char *)sqlite3_column_text(st, REG_COLS + c);
        ok = t && strcmp(t, want_type[c]) == 0;
    }
    const uint8_t *fp = sqlite3_column_blob(st, 0);
    const uint8_t *pk = sqlite3_column_blob(st, 1);
    const uint8_t *py = sqlite3_column_blob(st, 2);
    sqlite3_int64 bond = sqlite3_column_int64(st, 3);
    sqlite3_int64 stat = sqlite3_column_int64(st, 4);
    sqlite3_int64 rh = sqlite3_column_int64(st, 5);
    sqlite3_int64 eh = sqlite3_column_int64(st, 6);
    sqlite3_int64 fs = sqlite3_column_int64(st, 7);
    sqlite3_int64 gu = sqlite3_column_int64(st, 8);
    ok = ok && fp && pk && py &&
         sqlite3_column_bytes(st, 0) == 64 &&
         sqlite3_column_bytes(st, 1) == DNAC_PUBKEY_SIZE &&
         sqlite3_column_bytes(st, 2) == 64 &&
         bond >= 0 && rh >= 1 && eh >= 0 &&
         fs >= 0 && fs <= (sqlite3_int64)UINT32_MAX && gu >= 0 &&
         stat >= (sqlite3_int64)DNA_V2_STORAGE_ACTIVE &&
         stat <= (sqlite3_int64)DNA_V2_STORAGE_RELEASED;
    if (ok) {
        uint8_t want_fp[64];
        if (qgp_sha3_512(pk, DNAC_PUBKEY_SIZE, want_fp) != 0) return -1;
        ok = memcmp(want_fp, fp, 64) == 0;
    }
    if (!ok) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "v2_storage_nodes row malformed");
        return -1;
    }
    dna_v2_storage_node_row_t r;
    memset(&r, 0, sizeof(r));
    memcpy(r.node_fp, fp, 64);
    memcpy(r.payee_fp, py, 64);
    r.bond = (uint64_t)bond;
    r.status = (uint8_t)stat;
    r.registered_height = (uint64_t)rh;
    r.exit_height = (uint64_t)eh;
    r.fail_streak = (uint32_t)fs;
    r.grace_until = (uint64_t)gu;
    if (dna_v2_storage_node_leaf_hash(&r, it->val) != 0) return -1;
    memcpy(it->key, fp, 64);
    it->key_len = 64;
    it->selected = 1;
    return 0;
}

/* L6 segments. Mirror of st_segments_load's row checks
 * (nodus_witness_v2_storage.c:352-411): typed INTEGER k and
 * published_height in 1..INT64_MAX, a 64-byte BLOB root. The loader's
 * k == 1..n contiguity is a whole-table property, checked in the build
 * scan. */
static int rd_segments(sqlite3_stmt *st, v2t_item_t *it) {
    if (sqlite3_column_type(st, 0) != SQLITE_INTEGER ||
        sqlite3_column_type(st, 2) != SQLITE_INTEGER ||
        sqlite3_column_type(st, 1) != SQLITE_BLOB ||
        sqlite3_column_bytes(st, 1) != 64) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "v2_storage_segments row malformed");
        return -1;
    }
    sqlite3_int64 k = sqlite3_column_int64(st, 0);
    sqlite3_int64 ph = sqlite3_column_int64(st, 2);
    const void *root = sqlite3_column_blob(st, 1);
    if (k < 1 || ph < 1 || !root) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "v2_storage_segments row out of range");
        return -1;
    }
    if (dna_v2_segment_leaf_hash_v2((uint64_t)k, root, (uint64_t)ph,
                                    it->val) != 0)
        return -1;
    put_be64((uint64_t)k, it->key);
    it->key_len = 8;
    it->selected = 1;
    return 0;
}

/* L7 vset. Mirror of nodus_witness_vset_root (nodus_witness_vset.c:
 * 298-366): a non-NULL 64-byte snapshot_hash; epoch_start as the loader
 * casts it. */
static int rd_vset(sqlite3_stmt *st, v2t_item_t *it) {
    const void *h = sqlite3_column_blob(st, 1);
    int hl = sqlite3_column_bytes(st, 1);
    if (!h || hl != DNA_V2_ROOT_LEN) {
        QGP_LOG_ERROR(LOG_TAG, "vset row hash malformed (%d B)", hl);
        return -1;
    }
    uint64_t epoch = (uint64_t)sqlite3_column_int64(st, 0);
    if (dna_v2_vset_leaf_hash(epoch, h, it->val) != 0) return -1;
    put_be64(epoch, it->key);
    it->key_len = 8;
    it->selected = 1;
    return 0;
}

/* L8 attendance. Mirror of nodus_witness_attendance_root
 * (nodus_witness_roots_v2.c:615-660): a non-NULL 64-byte digest. */
static int rd_attendance(sqlite3_stmt *st, v2t_item_t *it) {
    const void *dg = sqlite3_column_blob(st, 1);
    int dg_len = sqlite3_column_bytes(st, 1);
    if (!dg || dg_len != 64) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "attendance row digest malformed");
        return -1;
    }
    uint64_t es = (uint64_t)sqlite3_column_int64(st, 0);
    if (dna_v2_attendance_leaf_hash(es, dg, it->val) != 0) return -1;
    put_be64(es, it->key);
    it->key_len = 8;
    it->selected = 1;
    return 0;
}

/* ── HF-10 WP1: the generation-7 legs (plan §7.2) ────────────────────── */

/* SHA3-512(0x00 ‖ SHA3-512(tag ‖ body)): the outer form of a tagged leaf
 * (the D21 precedent of the utxo leg; for validators and delegations the
 * inner SHA3-512(tag ‖ body) is exactly what the Merkle loaders feed to
 * `leaf_hash`, nodus_witness_merkle.c merkle_v2_leaf_push / merkle_v2_root).
 * body_len <= NODUS_V2_VALIDATOR_LEAF_BODY_LEN. @return 0 / -1. */
static int outer_tagged_leaf(uint8_t tag, const uint8_t *body, size_t body_len,
                             uint8_t out[64]) {
    uint8_t pre[1 + NODUS_V2_VALIDATOR_LEAF_BODY_LEN];
    if (body_len > NODUS_V2_VALIDATOR_LEAF_BODY_LEN) return -1;
    pre[0] = tag;
    memcpy(pre + 1, body, body_len);
    uint8_t outer[65];
    outer[0] = 0x00;
    if (qgp_sha3_512(pre, 1 + body_len, outer + 1) != 0) return -1;
    return qgp_sha3_512(outer, sizeof(outer), out);
}

/* L9 value of one v2 validator row (the row came from the strict v2 reader,
 * which owns every row check: blob lengths, the roles join, both pending
 * fields zero). Key = validator_id. */
static int g7_validator_item(const nodus_v2_validator_row_t *row,
                             v2t_item_t *it) {
    uint8_t body[NODUS_V2_VALIDATOR_LEAF_BODY_LEN];
    if (nodus_validator_v2_leaf_encode(row, body) != 0) return -1;
    if (outer_tagged_leaf((uint8_t)NODUS_TREE_TAG_VALIDATOR, body,
                          sizeof(body), it->val) != 0) return -1;
    memcpy(it->key, row->validator_id, NODUS_V2_VALIDATOR_ID_LEN);
    it->key_len = NODUS_V2_VALIDATOR_ID_LEN;
    it->selected = 1;
    return 0;
}

/* L10 value of one v2 delegation row. Key = delegator_hash ‖
 * validator_hash (the PRIMARY KEY column order, = the leaf body's first two
 * fields): 128 bytes. NOTE: the build reads the rows through
 * nodus_delegation_v2_scan, which orders by (validator_hash,
 * delegator_hash) — the Merkle leaf order — not by this key's order; the
 * trie root and the full-rebuild root do not depend on insertion order
 * (evm_trie_full_root: "any order"), so the one-time build is unaffected. */
static int g7_delegation_item(const nodus_v2_delegation_row_t *row,
                              v2t_item_t *it) {
    uint8_t body[NODUS_V2_DELEGATION_LEAF_BODY_LEN];
    if (nodus_delegation_v2_leaf_encode(row, body) != 0) return -1;
    if (outer_tagged_leaf((uint8_t)NODUS_TREE_TAG_DELEGATION, body,
                          sizeof(body), it->val) != 0) return -1;
    memcpy(it->key, row->delegator_fp, NODUS_V2_DELEGATION_KEY_LEN);
    memcpy(it->key + NODUS_V2_DELEGATION_KEY_LEN, row->validator_id,
           NODUS_V2_DELEGATION_KEY_LEN);
    it->key_len = 2u * NODUS_V2_DELEGATION_KEY_LEN;
    it->selected = 1;
    return 0;
}

/* L11 value (plan §6.2; widths: operator "a", answers item 8):
 * SHA3-512(0x00 ‖ dna_v2_slashrec_leaf_hash(...)) — the D21 outer form over
 * the 123-byte "NDS.SLASHREC.v1" record (ledger_roots_v2.h). The caller
 * (rd_slash) has range-checked every column, so the narrowing casts below
 * lose nothing; the leaf hash re-checks kind, status and cut_source. */
static int slashrec_value(const uint8_t validator_id[64], int64_t kind,
                          int64_t infraction_height, int64_t evidence_block,
                          int64_t cut_boundary, int64_t q, int64_t status,
                          int64_t cut_source, int64_t cut_amount,
                          uint8_t out[64]) {
    uint8_t inner[64], outer[65];
    if (dna_v2_slashrec_leaf_hash(validator_id, (uint8_t)kind,
            (uint64_t)infraction_height, (uint64_t)evidence_block,
            (uint64_t)cut_boundary, (uint64_t)q, (uint8_t)status,
            (uint8_t)cut_source, (uint64_t)cut_amount, inner) != 0) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "v2_slash_record row: the slash-record "
                      "leaf could not be computed");
        return -1;
    }
    outer[0] = 0x00;
    memcpy(outer + 1, inner, 64);
    return qgp_sha3_512(outer, sizeof(outer), out) == 0 ? 0 : -1;
}

/* L11 slash records. Row checks: the storage class of every column
 * (typeof), a 64-byte validator_id, kind and status in their closed sets,
 * cut_source 0..2 (one byte in the record, answers item 8), no negative
 * number. */
static int rd_slash(sqlite3_stmt *st, v2t_item_t *it) {
    const int ncol = 9;
    for (int c = 0; c < ncol; c++) {
        const char *t = (const char *)sqlite3_column_text(st, ncol + c);
        if (!t || strcmp(t, c == 0 ? "blob" : "integer") != 0) {
            QGP_LOG_ERROR(LOG_TAG, "%s", "v2_slash_record row malformed "
                          "(storage class)");
            return -1;
        }
    }
    const void *vid = sqlite3_column_blob(st, 0);
    int64_t v[8];
    for (int c = 1; c < ncol; c++) v[c - 1] = sqlite3_column_int64(st, c);
    int ok = vid && sqlite3_column_bytes(st, 0) == 64 &&
             (v[0] == 1 || v[0] == 2) && (v[5] == 1 || v[5] == 2) &&
             v[6] <= 2;
    for (int i = 0; ok && i < 8; i++) ok = v[i] >= 0;
    if (!ok) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "v2_slash_record row malformed");
        return -1;
    }
    if (slashrec_value(vid, v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7],
                       it->val) != 0)
        return -1;
    memcpy(it->key, vid, 64);
    it->key_len = 64;
    it->selected = 1;
    return 0;
}

/* L12 committed evidence (plan §5.5, §7.2): a 64-byte hash, an INTEGER
 * height >= 0; value SHA3-512(0x00 ‖ dna_v2_evcommit_leaf_hash). */
static int rd_evcommit(sqlite3_stmt *st, v2t_item_t *it) {
    const char *t0 = (const char *)sqlite3_column_text(st, 2);
    const char *t1 = (const char *)sqlite3_column_text(st, 3);
    const void *h = sqlite3_column_blob(st, 0);
    sqlite3_int64 ht = sqlite3_column_int64(st, 1);
    if (!t0 || !t1 || strcmp(t0, "blob") != 0 || strcmp(t1, "integer") != 0 ||
        !h || sqlite3_column_bytes(st, 0) != 64 || ht < 0) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "v2_evidence_committed row malformed");
        return -1;
    }
    uint8_t inner[64], outer[65];
    if (dna_v2_evcommit_leaf_hash(h, (uint64_t)ht, inner) != 0) return -1;
    outer[0] = 0x00;
    memcpy(outer + 1, inner, 64);
    if (qgp_sha3_512(outer, sizeof(outer), it->val) != 0) return -1;
    memcpy(it->key, h, 64);
    it->key_len = 64;
    it->selected = 1;
    return 0;
}

/* L13 chain config (plan §7.2, R26): key = param_id (u8) ‖ effective_block
 * (BE8); value = the leaf hash of nodus_chain_config_compute_root over the
 * same 33-byte record, param_id u8 ‖ new_value ‖ effective_block ‖
 * commit_block ‖ proposal_nonce (all BE8) — SHA3-512(0x00 ‖ record)
 * (nodus_witness_chain_config.c cc_leaf_hash, :571-584). Row checks (the
 * loader has none beyond the casts; these are the bounds the WRITERS already
 * guarantee, so an honest chain never trips them): every column an INTEGER;
 * param_id one byte (the vote rules refuse every id outside the known set,
 * 1..CC_PARAM_MAX_ID and the economic band 200..202 written at genesis,
 * nodus_witness_chain_config.c default arm / nodus_chain_config.h:99-107; the
 * loader's own cast is (uint8_t)); the
 * effective block, the commit block and the proposal nonce non-negative
 * (the int64 bound of docs/plans/decisions/2026-09-30-chain-config-int64-
 * bounds.md, nodus_witness_chain_config.c:1008-1011; commit_block is a block
 * height). new_value is cast exactly as the loader casts it. */
static int rd_chaincfg(sqlite3_stmt *st, v2t_item_t *it) {
    for (int c = 0; c < 5; c++) {
        const char *t = (const char *)sqlite3_column_text(st, 5 + c);
        if (!t || strcmp(t, "integer") != 0) {
            QGP_LOG_ERROR(LOG_TAG, "%s", "chain_config_history row "
                          "malformed (storage class)");
            return -1;
        }
    }
    sqlite3_int64 pid = sqlite3_column_int64(st, 0);
    sqlite3_int64 nv = sqlite3_column_int64(st, 1);
    sqlite3_int64 eff = sqlite3_column_int64(st, 2);
    sqlite3_int64 cb = sqlite3_column_int64(st, 3);
    sqlite3_int64 nonce = sqlite3_column_int64(st, 4);
    if (pid < 0 || pid > 255 || eff < 0 || cb < 0 || nonce < 0) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "chain_config_history row malformed "
                      "(range)");
        return -1;
    }
    uint8_t raw[1 + 8 * 4];
    raw[0] = (uint8_t)pid;
    put_be64((uint64_t)nv, raw + 1);
    put_be64((uint64_t)eff, raw + 9);
    put_be64((uint64_t)cb, raw + 17);
    put_be64((uint64_t)nonce, raw + 25);
    uint8_t pre[1 + sizeof(raw)];
    pre[0] = 0x00;
    memcpy(pre + 1, raw, sizeof(raw));
    if (qgp_sha3_512(pre, sizeof(pre), it->val) != 0) return -1;
    it->key[0] = (uint8_t)pid;
    put_be64((uint64_t)eff, it->key + 1);
    it->key_len = 9;
    it->selected = 1;
    return 0;
}

/* L14 governance proposals (HF-11, plan §2.5 step 6). Key = the 12-byte
 * pkey (param_id u32 BE ‖ effective u64 BE); value = SHA3-512(0x00 ‖
 * record), the L13 form (rd_chaincfg), with record = pkey ‖ new_value u64
 * BE ‖ proposal_height u64 BE ‖ nonce u64 BE ‖ proposer[64] ‖ tx_hash[64]
 * ‖ status u8 — every column of the row, the status included, so a tally
 * moves the leaf. Row checks (the bounds the writers already guarantee, so
 * an honest chain never trips them): every column of its storage class, the
 * blob lengths 12 / 64 / 64, no negative number, status in 2..5. */
static int rd_govprop(sqlite3_stmt *st, v2t_item_t *it) {
    static const char *const cls[7] = {
        "blob", "integer", "integer", "integer", "blob", "blob", "integer"
    };
    for (int c = 0; c < 7; c++) {
        const char *t = (const char *)sqlite3_column_text(st, 7 + c);
        if (!t || strcmp(t, cls[c]) != 0) {
            QGP_LOG_ERROR(LOG_TAG, "%s", "v2_gov_proposals row malformed "
                          "(storage class)");
            return -1;
        }
    }
    const uint8_t *pk = sqlite3_column_blob(st, 0);
    const uint8_t *pr = sqlite3_column_blob(st, 4);
    const uint8_t *tx = sqlite3_column_blob(st, 5);
    const sqlite3_int64 nv = sqlite3_column_int64(st, 1);
    const sqlite3_int64 ph = sqlite3_column_int64(st, 2);
    const sqlite3_int64 pn = sqlite3_column_int64(st, 3);
    const sqlite3_int64 sv = sqlite3_column_int64(st, 6);
    if (!pk || sqlite3_column_bytes(st, 0) != 12 || !pr ||
        sqlite3_column_bytes(st, 4) != 64 || !tx ||
        sqlite3_column_bytes(st, 5) != 64 || nv < 0 || ph < 0 || pn < 0 ||
        sv < 2 || sv > 5) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "v2_gov_proposals row malformed "
                      "(range)");
        return -1;
    }
    uint8_t pre[1 + 12 + 8 + 8 + 8 + 64 + 64 + 1];
    size_t o = 0;
    pre[o++] = 0x00;
    memcpy(pre + o, pk, 12);              o += 12;
    put_be64((uint64_t)nv, pre + o);      o += 8;
    put_be64((uint64_t)ph, pre + o);      o += 8;
    put_be64((uint64_t)pn, pre + o);      o += 8;
    memcpy(pre + o, pr, 64);              o += 64;
    memcpy(pre + o, tx, 64);              o += 64;
    pre[o++] = (uint8_t)sv;
    if (qgp_sha3_512(pre, o, it->val) != 0) return -1;
    memcpy(it->key, pk, 12);
    it->key_len = 12;
    it->selected = 1;
    return 0;
}

/* L15 governance votes (HF-11). Key = the 76-byte pkey (proposal key ‖
 * voter fingerprint); value = SHA3-512(0x00 ‖ pkey ‖ opt u8 ‖
 * vote_height u64 BE). Row checks as rd_govprop: opt in 1..4. */
static int rd_govvote(sqlite3_stmt *st, v2t_item_t *it) {
    static const char *const cls[3] = { "blob", "integer", "integer" };
    for (int c = 0; c < 3; c++) {
        const char *t = (const char *)sqlite3_column_text(st, 3 + c);
        if (!t || strcmp(t, cls[c]) != 0) {
            QGP_LOG_ERROR(LOG_TAG, "%s", "v2_gov_votes row malformed "
                          "(storage class)");
            return -1;
        }
    }
    const uint8_t *pk = sqlite3_column_blob(st, 0);
    const sqlite3_int64 op = sqlite3_column_int64(st, 1);
    const sqlite3_int64 vh = sqlite3_column_int64(st, 2);
    if (!pk || sqlite3_column_bytes(st, 0) != 76 || op < 1 || op > 4 ||
        vh < 0) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "v2_gov_votes row malformed (range)");
        return -1;
    }
    uint8_t pre[1 + 76 + 1 + 8];
    size_t o = 0;
    pre[o++] = 0x00;
    memcpy(pre + o, pk, 76);              o += 76;
    pre[o++] = (uint8_t)op;
    put_be64((uint64_t)vh, pre + o);      o += 8;
    if (qgp_sha3_512(pre, o, it->val) != 0) return -1;
    memcpy(it->key, pk, 76);
    it->key_len = 76;
    it->selected = 1;
    return 0;
}

static int leg_read(int leg, sqlite3_stmt *st, v2t_item_t *it) {
    memset(it, 0, sizeof(*it));
    switch (leg) {
    case NODUS_V2_TRIE_LEG_GOVPROP:    return rd_govprop(st, it);
    case NODUS_V2_TRIE_LEG_GOVVOTE:    return rd_govvote(st, it);
    case NODUS_V2_TRIE_LEG_SLASH:      return rd_slash(st, it);
    case NODUS_V2_TRIE_LEG_EVCOMMIT:   return rd_evcommit(st, it);
    case NODUS_V2_TRIE_LEG_CHAINCFG:   return rd_chaincfg(st, it);
    case NODUS_V2_TRIE_LEG_UTXO:       return rd_utxo(st, it);
    case NODUS_V2_TRIE_LEG_TOKENS:     return rd_tokens(st, it);
    case NODUS_V2_TRIE_LEG_CLAIMS:     return rd_claims(st, it);
    case NODUS_V2_TRIE_LEG_NAMES:      return rd_names(st, it);
    case NODUS_V2_TRIE_LEG_REGISTRY:   return rd_registry(st, it);
    case NODUS_V2_TRIE_LEG_SEGMENTS:   return rd_segments(st, it);
    case NODUS_V2_TRIE_LEG_VSET:       return rd_vset(st, it);
    case NODUS_V2_TRIE_LEG_ATTENDANCE: return rd_attendance(st, it);
    default:                           return -1;
    }
}

/* ── v2_trie_roots ───────────────────────────────────────────────────── */

/* The committed root of `leg`. A missing row, a root that is not a
 * 64-byte BLOB or a read fault is -1. */
static int roots_read(nodus_witness_t *w, int shadow, int leg,
                      uint8_t root[64]) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db, shadow
            ? "SELECT root, typeof(root) FROM v2_trie_shadow_roots "
              "WHERE leg = ?1"
            : "SELECT root, typeof(root) FROM v2_trie_roots WHERE leg = ?1",
            -1, &st, NULL) != SQLITE_OK)
        return -1;
    if (sqlite3_bind_int(st, 1, leg) != SQLITE_OK) {
        sqlite3_finalize(st);
        return -1;
    }
    int ret = -1;
    if (sqlite3_step(st) == SQLITE_ROW) {
        const char *t = (const char *)sqlite3_column_text(st, 1);
        const void *b = sqlite3_column_blob(st, 0);
        if (t && strcmp(t, "blob") == 0 && b &&
            sqlite3_column_bytes(st, 0) == 64) {
            memcpy(root, b, 64);
            ret = 0;
        }
    }
    sqlite3_finalize(st);
    return ret;
}

/* The dirty rows of `leg`. Legs 1-8 live in v2_trie_dirty only (the
 * generation-6 statement, unchanged: an S20 database has no v2_trie_dirty2).
 * Legs 9-13 count BOTH tables (HF-10 plan §3.1 F-89, red team A note): a
 * leg-10 key in v2_trie_dirty or a leg-9 key in v2_trie_dirty2 is as much a
 * pending key as one in the leg's own table, and a root read or a flush that
 * ignored it would be stale. */
static int count_leg_dirty(nodus_witness_t *w, int leg, int64_t *n) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db, leg_is_g7(leg)
            ? "SELECT (SELECT COUNT(*) FROM v2_trie_dirty WHERE leg = ?1) + "
              "(SELECT COUNT(*) FROM v2_trie_dirty2 WHERE leg = ?1)"
            : "SELECT COUNT(*) FROM v2_trie_dirty WHERE leg = ?1", -1, &st,
            NULL) != SQLITE_OK)
        return -1;
    if (sqlite3_bind_int(st, 1, leg) != SQLITE_OK) {
        sqlite3_finalize(st);
        return -1;
    }
    int ret = -1;
    if (sqlite3_step(st) == SQLITE_ROW) {
        *n = (int64_t)sqlite3_column_int64(st, 0);
        ret = 0;
    }
    sqlite3_finalize(st);
    return ret;
}

/* The dirty rows of `leg` in ONE table: v2_trie_dirty2 (pair = 1) or
 * v2_trie_dirty (pair = 0). */
static int count_leg_dirty_in(nodus_witness_t *w, int leg, int pair,
                              int64_t *n) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db, pair
            ? "SELECT COUNT(*) FROM v2_trie_dirty2 WHERE leg = ?1"
            : "SELECT COUNT(*) FROM v2_trie_dirty WHERE leg = ?1", -1, &st,
            NULL) != SQLITE_OK)
        return -1;
    if (sqlite3_bind_int(st, 1, leg) != SQLITE_OK) {
        sqlite3_finalize(st);
        return -1;
    }
    int ret = -1;
    if (sqlite3_step(st) == SQLITE_ROW) {
        *n = (int64_t)sqlite3_column_int64(st, 0);
        ret = 0;
    }
    sqlite3_finalize(st);
    return ret;
}

int nodus_witness_v2_trie_dirty_count(nodus_witness_t *w, int64_t *n) {
    if (!w || !w->db || !n) return -1;
    /* from S21 the count covers both dirty tables (plan §4.3: "13-bis
     * counts both dirty tables"); below it v2_trie_dirty2 does not exist
     * and the statement is the generation-6 one, byte for byte */
    uint32_t ver = 0;
    if (nodus_witness_db_schema_version(w, &ver) != 0) return -1;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db, ver >= NODUS_V2_SCHEMA_VERSION_S21
            ? "SELECT (SELECT COUNT(*) FROM v2_trie_dirty) + "
              "(SELECT COUNT(*) FROM v2_trie_dirty2)"
            : "SELECT COUNT(*) FROM v2_trie_dirty", -1,
                           &st, NULL) != SQLITE_OK)
        return -1;
    int ret = -1;
    if (sqlite3_step(st) == SQLITE_ROW) {
        *n = (int64_t)sqlite3_column_int64(st, 0);
        ret = 0;
    }
    sqlite3_finalize(st);
    return ret;
}

int nodus_witness_v2_trie_dirty_clear(nodus_witness_t *w) {
    if (!w || !w->db) return -1;
    if (sqlite3_get_autocommit(w->db)) return -1;     /* inside a txn only */
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db, "DELETE FROM v2_trie_dirty", -1, &st,
                           NULL) != SQLITE_OK)
        return -1;
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    return rc == SQLITE_DONE ? 0 : -1;
}

int nodus_witness_v2_trie_leg_root(nodus_witness_t *w, int leg,
                                   uint8_t root[64]) {
    if (!w || !w->db || !root || !leg_valid(leg)) return -1;
    int64_t pending = 0;
    if (count_leg_dirty(w, leg, &pending) != 0) return -1;
    if (pending != 0) {
        /* plan §5.3, the head_activate guard: a stale root is never
         * returned */
        QGP_LOG_ERROR(LOG_TAG, "leg %d root read with %lld dirty key(s) "
                      "pending", leg, (long long)pending);
        return -1;
    }
    return roots_read(w, 0, leg, root);
}

int nodus_witness_v2_trie_shadow_leg_root(nodus_witness_t *w, int leg,
                                          uint8_t root[64]) {
    if (!w || !w->db || !root || !leg_valid_g6(leg)) return -1;
    return roots_read(w, 1, leg, root);
}

int nodus_witness_v2_trie_set_capture(nodus_witness_t *w, int capture) {
    if (!w || !w->db || (capture != 0 && capture != 1)) return -1;
    if (sqlite3_get_autocommit(w->db)) return -1;     /* inside a txn only */
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "UPDATE v2_trie_state SET capture = ?1 WHERE id = 1", -1, &st,
            NULL) != SQLITE_OK)
        return -1;
    if (sqlite3_bind_int(st, 1, capture) != SQLITE_OK) {
        sqlite3_finalize(st);
        return -1;
    }
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE || sqlite3_changes(w->db) != 1) return -1;
    return 0;
}

/* ── build from rows ─────────────────────────────────────────────────── */

/* One selected row of the build. The key bytes live in the build's key
 * arena (HF-10: keys are 64 bytes for most legs and 128 for leg 10, so a
 * fixed 128-byte slot would add 64 bytes to every row of the big legs —
 * utxo, claims — of the one-time build); `koff` is the offset there. */
typedef struct {
    size_t  koff;
    size_t  key_len;
    uint8_t val[64];
} kv_t;

/* The per-leg scan (plan §7.2 step 4): every row ORDER BY primary key with
 * the reader's row checks and the post-loop SQLITE_DONE check; the rows
 * the leg selects go to `fn` in that order. Used by the build (consensus
 * and shadow) and by the shadow's row comparison (plan §11), so both read
 * the rows through the one set of readers. */
typedef struct {
    nodus_v2_trie_row_fn fn;
    void                *ctx;
} g7_scan_ctx_t;

static int g7_validator_visit(const nodus_v2_validator_row_t *row, void *ud) {
    g7_scan_ctx_t *s = (g7_scan_ctx_t *)ud;
    v2t_item_t it;
    memset(&it, 0, sizeof(it));
    if (g7_validator_item(row, &it) != 0) return -1;
    return s->fn(s->ctx, it.key, it.key_len, it.val);
}

static int g7_delegation_visit(const nodus_v2_delegation_row_t *row,
                               void *ud) {
    g7_scan_ctx_t *s = (g7_scan_ctx_t *)ud;
    v2t_item_t it;
    memset(&it, 0, sizeof(it));
    if (g7_delegation_item(row, &it) != 0) return -1;
    return s->fn(s->ctx, it.key, it.key_len, it.val);
}

int nodus_witness_v2_trie_scan_leg(nodus_witness_t *w, int leg,
                                   nodus_v2_trie_row_fn fn, void *fn_ctx) {
    if (!w || !w->db || !fn || !leg_valid(leg)) return -1;
    /* L9 / L10: the strict v2 scans (validators ORDER BY pubkey_hash,
     * delegations ORDER BY validator_hash, delegator_hash - a total order
     * over the primary key; the trie root does not depend on insertion
     * order). Each owns its row checks, its orphan-roles-row refusal, its
     * post-loop SQLITE_DONE check. */
    if (leg == NODUS_V2_TRIE_LEG_VALIDATOR ||
        leg == NODUS_V2_TRIE_LEG_DELEGATION) {
        g7_scan_ctx_t s = { fn, fn_ctx };
        int rc = leg == NODUS_V2_TRIE_LEG_VALIDATOR
            ? nodus_validator_v2_scan(w, g7_validator_visit, &s)
            : nodus_delegation_v2_scan(w, g7_delegation_visit, &s);
        return rc == 0 ? 0 : -1;
    }
    char sql[1100];
    const char *ob = leg_order_by(leg);
    int nw = ob ? snprintf(sql, sizeof(sql), "%s%s", LEG_SQL[leg].select, ob)
                : snprintf(sql, sizeof(sql), "%s ORDER BY %s ASC",
                           LEG_SQL[leg].select, LEG_SQL[leg].pk);
    if (nw <= 0 || (size_t)nw >= sizeof(sql)) return -1;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db, sql, -1, &st, NULL) != SQLITE_OK) {
        QGP_LOG_ERROR(LOG_TAG, "leg %d scan prepare failed: %s", leg,
                      sqlite3_errmsg(w->db));
        return -1;
    }
    int rc, fail = 0;
    uint64_t expect_k = 1;                    /* L6: k must be exactly 1..n */
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        v2t_item_t it;
        if (leg_read(leg, st, &it) != 0) { fail = 1; break; }
        if (!it.selected) continue;
        if (leg == NODUS_V2_TRIE_LEG_SEGMENTS) {
            uint64_t k = 0;
            for (int i = 0; i < 8; i++) k = (k << 8) | it.key[i];
            if (k != expect_k) {
                QGP_LOG_ERROR(LOG_TAG, "%s", "v2_storage_segments are not "
                              "contiguous 1..n");
                fail = 1;
                break;
            }
            expect_k++;
        }
        if (fn(fn_ctx, it.key, it.key_len, it.val) != 0) { fail = 1; break; }
    }
    /* an interrupted scan is never a shorter tree */
    if (!fail && rc != SQLITE_DONE) {
        QGP_LOG_ERROR(LOG_TAG, "leg %d scan aborted mid-stream (rc=%d)",
                      leg, rc);
        fail = 1;
    }
    sqlite3_finalize(st);
    return fail ? -1 : 0;
}

typedef struct {
    evm_trie_t *t;
    kv_t       *kv;
    size_t      n, cap;
    uint8_t    *arena;              /* the keys of kv[0..n), back to back */
    size_t      arena_n, arena_cap;
    nodus_v2_trie_row_fn sink;      /* the shadow seeding's row copy      */
    void                *sink_ctx;
} build_ctx_t;

static int build_row(void *vctx, const uint8_t *key, size_t key_len,
                     const uint8_t val[64]) {
    build_ctx_t *b = (build_ctx_t *)vctx;
    if (key_len == 0 || key_len > NODUS_V2_TRIE_KEY_MAX_G7) return -1;
    if (b->n == b->cap) {
        size_t nc = b->cap ? b->cap * 2 : 64;
        kv_t *nk = realloc(b->kv, nc * sizeof(*b->kv));
        if (!nk) return -1;
        b->kv = nk;
        b->cap = nc;
    }
    if (b->arena_n + key_len > b->arena_cap) {
        size_t nc = b->arena_cap ? b->arena_cap * 2 : 64 * 64;
        while (nc < b->arena_n + key_len) nc *= 2;
        uint8_t *na = realloc(b->arena, nc);
        if (!na) return -1;
        b->arena = na;
        b->arena_cap = nc;
    }
    memcpy(b->arena + b->arena_n, key, key_len);
    b->kv[b->n].koff = b->arena_n;
    b->arena_n += key_len;
    b->kv[b->n].key_len = key_len;
    memcpy(b->kv[b->n].val, val, 64);
    if (evm_trie_set(b->t, key, key_len, val, 64) != 0) return -1;
    if (b->sink && b->sink(b->sink_ctx, key, key_len, val) != 0) return -1;
    b->n++;
    return 0;
}

/* The build of one leg into the consensus store (shadow = 0) or the
 * shadow node table (shadow = 1) - the one code path of the edge's build
 * and the shadow seeding (plan §11: "the same build function as the
 * edge"). `sink` (shadow seeding only) sees each selected row. */
static int build_leg_impl(nodus_witness_t *w, int leg, int shadow,
                          nodus_v2_trie_row_fn sink, void *sink_ctx,
                          uint8_t root_inc[64], uint8_t root_full[64]) {
    /* the shadow run keeps the eight HF-9 legs only */
    if (!w || !w->db || !root_inc || !root_full ||
        !(shadow ? leg_valid_g6(leg) : leg_valid(leg)))
        return -1;
    ts_ctx_t tctx;
    evm_trie_store_t store;
    store_of(w, shadow, &tctx, &store);
    uint8_t empty[64];
    if (evm_trie_empty_root(empty) != 0) return -1;
    evm_trie_t *t = NULL;
    if (evm_trie_open(&store, empty, &t) != 0) return -1;

    build_ctx_t b;
    memset(&b, 0, sizeof(b));
    b.t = t;
    b.sink = sink;
    b.sink_ctx = sink_ctx;
    kv_t *kv = NULL;
    size_t n = 0;
    int fail = nodus_witness_v2_trie_scan_leg(w, leg, build_row, &b) != 0;
    kv = b.kv;
    n = b.n;

    int ret = -1;
    evm_trie_full_kv *fk = NULL;
    if (!fail && evm_trie_commit(t, root_inc) == 0) {
        fk = n ? malloc(n * sizeof(*fk)) : NULL;
        if (n == 0 || fk) {
            for (size_t i = 0; i < n; i++) {
                fk[i].key = b.arena + kv[i].koff;
                fk[i].key_len = kv[i].key_len;
                fk[i].val = kv[i].val;
                fk[i].val_len = 64;
            }
            if (evm_trie_full_root(fk, n, 1, EVM_TRIE_FULL_SHA3_512,
                                   root_full) == 0)
                ret = 0;
        }
    }
    free(fk);
    free(kv);
    free(b.arena);
    evm_trie_close(t);
    return ret;
}

int nodus_witness_v2_trie_build_leg(nodus_witness_t *w, int leg,
                                    uint8_t root_inc[64],
                                    uint8_t root_full[64]) {
    return build_leg_impl(w, leg, 0, NULL, NULL, root_inc, root_full);
}

int nodus_witness_v2_trie_shadow_build_leg(nodus_witness_t *w, int leg,
                                           nodus_v2_trie_row_fn sink,
                                           void *sink_ctx,
                                           uint8_t root_inc[64],
                                           uint8_t root_full[64]) {
    return build_leg_impl(w, leg, 1, sink, sink_ctx, root_inc, root_full);
}

#ifdef QGP_FAULT_INJECT
/* HF-9 WP3 T-6: an incremental / full-rebuild mismatch hook for
 * nodus_witness_v2_trie_build_all, compiled only under QGP_FAULT_INJECT.
 * While armed with a leg (1..8), build_all flips one bit of that leg's
 * FULL-rebuild root before comparing, so the leg reads as a mismatch.
 * Arming 0 disarms. Test-only: no consensus path calls it, and a build
 * without the flag has neither the variable nor the function. */
static int g_test_corrupt_full_leg;
int nodus_witness_v2_trie_test_corrupt_full(int leg);
int nodus_witness_v2_trie_test_corrupt_full(int leg) {
    /* legs 1-8: build_all; legs 9-13 (HF-10 WP1): build_g7 */
    if (leg < 0 || leg > NODUS_V2_TRIE_LEGS_G8) return -1;
    g_test_corrupt_full_leg = leg;
    return 0;
}
#endif

int nodus_witness_v2_trie_build_all(nodus_witness_t *w) {
    if (!w || !w->db) return -1;
    uint8_t roots[NODUS_V2_TRIE_LEGS][64];
    for (int leg = NODUS_V2_TRIE_LEG_UTXO; leg <= NODUS_V2_TRIE_LEG_ATTENDANCE;
         leg++) {
        uint8_t full[64];
        if (nodus_witness_v2_trie_build_leg(w, leg, roots[leg - 1], full) != 0)
            return -1;
#ifdef QGP_FAULT_INJECT
        if (g_test_corrupt_full_leg == leg) full[0] ^= 0x01;
#endif
        if (memcmp(roots[leg - 1], full, 64) != 0) {
            QGP_LOG_ERROR(LOG_TAG, "leg %d: incremental root != full "
                          "rebuild", leg);
            return -1;
        }
    }
    for (int leg = NODUS_V2_TRIE_LEG_UTXO; leg <= NODUS_V2_TRIE_LEG_ATTENDANCE;
         leg++) {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(w->db,
                "INSERT OR REPLACE INTO v2_trie_roots (leg, root) "
                "VALUES (?1, ?2)", -1, &st, NULL) != SQLITE_OK)
            return -1;
        if (sqlite3_bind_int(st, 1, leg) != SQLITE_OK ||
            sqlite3_bind_blob(st, 2, roots[leg - 1], 64, SQLITE_STATIC)
                != SQLITE_OK) {
            sqlite3_finalize(st);
            return -1;
        }
        int rc = sqlite3_step(st);
        sqlite3_finalize(st);
        if (rc != SQLITE_DONE) return -1;
    }
    return 0;
}

/* ── the flush (plan §5.3) ───────────────────────────────────────────── */

/* The update of one key against an open trie (plan §5.3: "read row, set
 * or delete") - THE code the consensus flush and the shadow run share.
 * `rq` is the leg's point-lookup statement (the leg's SELECT WHERE pk = ?1),
 * `kb`/`kl` the canonical key bytes and `ikey` the integer primary key of
 * an integer-keyed leg. The row is re-read with the reader's row checks:
 * present and selected -> evm_trie_set, absent or not selected ->
 * evm_trie_delete. @return 0 / -1. */
static int apply_key(nodus_witness_t *w, int leg, sqlite3_stmt *rq,
                     evm_trie_t *t, const uint8_t *kb, size_t kl,
                     sqlite3_int64 ikey) {
    /* HF-10 legs 9 / 10: the strict v2 point readers (0 found, 1 absent,
     * -1 fault - a roles row without a validators row, or the reverse, is a
     * FAULT here, never a delete). */
    if (leg == NODUS_V2_TRIE_LEG_VALIDATOR ||
        leg == NODUS_V2_TRIE_LEG_DELEGATION) {
        v2t_item_t it;
        int rc;
        memset(&it, 0, sizeof(it));
        if (leg == NODUS_V2_TRIE_LEG_VALIDATOR) {
            if (kl != NODUS_V2_VALIDATOR_ID_LEN) return -1;
            nodus_v2_validator_row_t *row = calloc(1, sizeof(*row)); /* 5.4 KB */
            if (!row) return -1;
            rc = nodus_validator_v2_get(w, kb, row);
            if (rc == 0 && g7_validator_item(row, &it) != 0) rc = -1;
            free(row);
        } else {
            if (kl != 2u * NODUS_V2_DELEGATION_KEY_LEN) return -1;
            nodus_v2_delegation_row_t row;
            rc = nodus_delegation_v2_get(w, kb,
                                         kb + NODUS_V2_DELEGATION_KEY_LEN,
                                         &row);
            if (rc == 0 && g7_delegation_item(&row, &it) != 0) rc = -1;
        }
        if (rc == 0) {
            if (it.key_len != kl || memcmp(it.key, kb, kl) != 0)
                return -1;         /* the row's key is not the dirty key */
            return evm_trie_set(t, kb, kl, it.val, 64) == 0 ? 0 : -1;
        }
        if (rc != 1) return -1;
        return evm_trie_delete(t, kb, kl) == 0 ? 0 : -1;
    }

    if (sqlite3_reset(rq) != SQLITE_OK ||
        sqlite3_clear_bindings(rq) != SQLITE_OK) return -1;
    int bind_ok;
    if (leg == NODUS_V2_TRIE_LEG_CHAINCFG) {
        /* key = param_id (u8) ‖ effective_block (BE8): two INTEGER binds */
        if (kl != 9) return -1;
        uint64_t eff = 0;
        for (int i = 1; i < 9; i++) eff = (eff << 8) | kb[i];
        if (eff > (uint64_t)INT64_MAX) return -1;
        bind_ok = sqlite3_bind_int(rq, 1, kb[0]) == SQLITE_OK &&
                  sqlite3_bind_int64(rq, 2, (sqlite3_int64)eff) == SQLITE_OK;
    } else {
        bind_ok = leg_int_keyed(leg)
            ? sqlite3_bind_int64(rq, 1, ikey) == SQLITE_OK
            : sqlite3_bind_blob(rq, 1, kb, (int)kl, SQLITE_STATIC)
                  == SQLITE_OK;
    }
    if (!bind_ok) return -1;

    v2t_item_t it;
    int rr = sqlite3_step(rq);
    if (rr == SQLITE_ROW) {
        if (leg_read(leg, rq, &it) != 0) return -1;
        /* a second row would be a table without its key */
        if (sqlite3_step(rq) != SQLITE_DONE) return -1;
        if (it.selected) {
            if (it.key_len != kl || memcmp(it.key, kb, kl) != 0)
                return -1;         /* the row's key is not the dirty key */
            return evm_trie_set(t, kb, kl, it.val, 64) == 0 ? 0 : -1;
        }
    } else if (rr != SQLITE_DONE) {
        return -1;
    }
    /* row absent, or present but not part of the leg */
    return evm_trie_delete(t, kb, kl) == 0 ? 0 : -1;
}

/* THE trie update after the sorted key list (plan §5.3: "read row, set or
 * delete, commit, store the leg root ... is the same code in both"): open
 * the trie of the store (`shadow` 0 = v2_trie_nodes / v2_trie_roots, 1 =
 * the node-local shadow tables) at `root_in`, take every key of `src` in its
 * order through apply_key, commit, and store the new root in the store's
 * roots table (UPDATE of the one existing row, exactly one change). The
 * consensus flush and the shadow run differ ONLY in the key source and the
 * store selected by the arguments. @return 0 / -1; *root_out is the stored
 * root. */
/* The key of one dirty row, in canonical bytes. Wider than the public
 * nodus_v2_trie_key_t (64 B, the shadow's): leg 10's key is 128 bytes
 * (HF-10 plan §3.1 F-89). */
typedef struct {
    uint8_t b[NODUS_V2_TRIE_KEY_MAX_G7];
    size_t  len;
} tkey_t;

typedef struct {
    /* 1 = a key in *k / *ik, 0 = no more keys, -1 = fault */
    int  (*next)(void *ctx, tkey_t *k, sqlite3_int64 *ik);
    void  *ctx;
} key_src_t;

static int update_leg_core(nodus_witness_t *w, int leg, int shadow,
                           const uint8_t root_in[64], key_src_t *src,
                           uint8_t root_out[64]) {
    ts_ctx_t tctx;
    evm_trie_store_t store;
    store_of(w, shadow, &tctx, &store);
    evm_trie_t *t = NULL;
    if (evm_trie_open(&store, root_in, &t) != 0) return -1;

    /* the point lookup: legs 9 / 10 read through the strict v2 readers
     * (no statement); the others `SELECT ... WHERE <pk> = ?1` (leg 13:
     * `WHERE param_id = ?1 AND effective_block = ?2`) */
    const int via_reader = leg == NODUS_V2_TRIE_LEG_VALIDATOR ||
                           leg == NODUS_V2_TRIE_LEG_DELEGATION;
    char sql[1200];
    int nw = 0;
    if (!via_reader) {
        const char *wh = leg_where(leg);
        nw = wh ? snprintf(sql, sizeof(sql), "%s%s", LEG_SQL[leg].select, wh)
                : snprintf(sql, sizeof(sql), "%s WHERE %s = ?1",
                           LEG_SQL[leg].select, LEG_SQL[leg].pk);
    }
    sqlite3_stmt *rq = NULL;
    int ret = -1;
    do {
        if (!via_reader) {
            if (nw <= 0 || (size_t)nw >= sizeof(sql)) break;
            if (sqlite3_prepare_v2(w->db, sql, -1, &rq, NULL) != SQLITE_OK)
                break;
        }
        int got, bad = 0;
        for (;;) {
            tkey_t k;
            sqlite3_int64 ik = 0;
            got = src->next(src->ctx, &k, &ik);
            if (got != 1) break;
            if (apply_key(w, leg, rq, t, k.b, k.len, ik) != 0) {
                bad = 1;
                break;
            }
        }
        if (bad || got != 0) break;
        /* T-9 "rows read" (consensus only): the work EXAMINED by the
         * per-key row lookup; the key source adds its own */
        if (!shadow && rq)
            g_nodus_storage_work.flush_source_vm_steps += (uint64_t)
                sqlite3_stmt_status(rq, SQLITE_STMTSTATUS_VM_STEP, 0);
        sqlite3_finalize(rq); rq = NULL;

        if (evm_trie_commit(t, root_out) != 0) break;

        sqlite3_stmt *up = NULL;
        if (sqlite3_prepare_v2(w->db, shadow
                ? "UPDATE v2_trie_shadow_roots SET root = ?1 WHERE leg = ?2"
                : "UPDATE v2_trie_roots SET root = ?1 WHERE leg = ?2", -1,
                &up, NULL) != SQLITE_OK) break;
        int ok = sqlite3_bind_blob(up, 1, root_out, 64, SQLITE_STATIC)
                     == SQLITE_OK &&
                 sqlite3_bind_int(up, 2, leg) == SQLITE_OK &&
                 sqlite3_step(up) == SQLITE_DONE &&
                 sqlite3_changes(w->db) == 1;
        sqlite3_finalize(up);
        if (!ok) break;
        ret = 0;
    } while (0);
    sqlite3_finalize(rq);
    evm_trie_close(t);
    return ret;
}

/* key source of the shadow: the sorted list the row comparison made */
typedef struct {
    int                        leg;
    const nodus_v2_trie_key_t *keys;
    size_t                     n, i;
} arr_src_t;

static int arr_next(void *vctx, tkey_t *k, sqlite3_int64 *ik) {
    arr_src_t *a = (arr_src_t *)vctx;
    if (a->i >= a->n) return 0;
    const nodus_v2_trie_key_t *s = &a->keys[a->i++];
    *ik = 0;
    if (leg_int_keyed(a->leg)) {
        if (s->len != 8) return -1;
        uint64_t u = 0;
        for (int b = 0; b < 8; b++) u = (u << 8) | s->b[b];
        *ik = (sqlite3_int64)u;
    } else if (s->len < 1 || s->len > 64) {
        return -1;
    }
    memcpy(k->b, s->b, s->len);
    k->len = s->len;
    return 1;
}

/* HF-9 WP5 (plan §11): the shadow's trie update. The sorted changed-key
 * list comes from the post-commit row comparison; the update, the commit and
 * the root store are update_leg_core, the code the consensus flush runs, with
 * the shadow tables selected. The new root is stored in
 * v2_trie_shadow_roots (the row must exist) and returned in `root_out`. */
int nodus_witness_v2_trie_shadow_update_leg(nodus_witness_t *w, int leg,
                                            const nodus_v2_trie_key_t *keys,
                                            size_t n,
                                            const uint8_t root_in[64],
                                            uint8_t root_out[64]) {
    if (!w || !w->db || !root_in || !root_out || !leg_valid_g6(leg) ||
        (n && !keys))
        return -1;
    arr_src_t a = { leg, keys, n, 0 };
    key_src_t src = { arr_next, &a };
    int ret = update_leg_core(w, leg, 1, root_in, &src, root_out);
    if (ret != 0)
        QGP_LOG_ERROR(LOG_TAG, "leg %d shadow update FAULT", leg);
    return ret;
}

/* key source of the consensus flush: the leg's dirty keys, ascending */
typedef struct {
    sqlite3_stmt *dq;
    int           leg;
    int           is_int;
    int           is_pair;       /* a v2_trie_dirty2 row (k1, k2)           */
} dirty_src_t;

/* The key limits are PER LEG (HF-10 plan §3.1 F-89): legs 1-8 keep their
 * historical 1..64-byte blob / 8-byte integer refusal; legs 9, 11, 12 are
 * exactly 64 bytes; leg 10 is two 64-byte BLOBs (k1 ‖ k2, 128 bytes); leg 13
 * is two INTEGERs (param_id 0..255, effective_block >= 0 -> 9 bytes). */
static int dirty_next(void *vctx, tkey_t *k, sqlite3_int64 *ik) {
    dirty_src_t *d = (dirty_src_t *)vctx;
    int rc = sqlite3_step(d->dq);
    if (rc == SQLITE_DONE) {
        g_nodus_storage_work.flush_source_vm_steps += (uint64_t)
            sqlite3_stmt_status(d->dq, SQLITE_STMTSTATUS_VM_STEP, 0);
        return 0;
    }
    if (rc != SQLITE_ROW) return -1;
    *ik = 0;
    if (d->is_pair) {
        const char *t1 = (const char *)sqlite3_column_text(d->dq, 1);
        const char *t2 = (const char *)sqlite3_column_text(d->dq, 3);
        if (!t1 || !t2) return -1;
        if (d->leg == NODUS_V2_TRIE_LEG_DELEGATION) {
            if (strcmp(t1, "blob") != 0 || strcmp(t2, "blob") != 0)
                return -1;
            const void *b1 = sqlite3_column_blob(d->dq, 0);
            const void *b2 = sqlite3_column_blob(d->dq, 2);
            if (!b1 || !b2 || sqlite3_column_bytes(d->dq, 0) != 64 ||
                sqlite3_column_bytes(d->dq, 2) != 64) return -1;
            memcpy(k->b, b1, 64);
            memcpy(k->b + 64, b2, 64);
            k->len = 128;
        } else if (d->leg == NODUS_V2_TRIE_LEG_CHAINCFG) {
            if (strcmp(t1, "integer") != 0 || strcmp(t2, "integer") != 0)
                return -1;
            sqlite3_int64 pid = sqlite3_column_int64(d->dq, 0);
            sqlite3_int64 eff = sqlite3_column_int64(d->dq, 2);
            if (pid < 0 || pid > 255 || eff < 0) return -1;
            k->b[0] = (uint8_t)pid;
            put_be64((uint64_t)eff, k->b + 1);
            k->len = 9;
        } else {
            return -1;
        }
        return 1;
    }
    const char *ty = (const char *)sqlite3_column_text(d->dq, 1);
    if (d->is_int) {
        if (!ty || strcmp(ty, "integer") != 0) return -1;
        *ik = sqlite3_column_int64(d->dq, 0);
        put_be64((uint64_t)*ik, k->b);
        k->len = 8;
    } else {
        if (!ty || strcmp(ty, "blob") != 0) return -1;
        int bl = sqlite3_column_bytes(d->dq, 0);
        const void *bp = sqlite3_column_blob(d->dq, 0);
        if (!bp) return -1;
        if (d->leg == NODUS_V2_TRIE_LEG_GOVPROP) {
            /* HF-11 L14: exactly the 12-byte proposal key */
            if (bl != 12) return -1;
        } else if (d->leg == NODUS_V2_TRIE_LEG_GOVVOTE) {
            /* HF-11 L15: exactly the 76-byte vote key */
            if (bl != 76) return -1;
        } else {
            if (bl < 1 || bl > 64) return -1;
            /* legs 9, 11, 12 hold exactly a 64-byte hash */
            if (leg_is_g7(d->leg) && bl != 64) return -1;
        }
        memcpy(k->b, bp, (size_t)bl);
        k->len = (size_t)bl;
    }
    return 1;
}

static int flush_leg(nodus_witness_t *w, int leg) {
    int64_t pending = 0;
    if (count_leg_dirty(w, leg, &pending) != 0) return -1;
    if (pending == 0) return 0;               /* nothing to change          */
    const int pair = leg_pair_keyed(leg);
    if (leg_is_g7(leg)) {
        /* a dirty row of this leg in the table the leg does not use is a
         * writer this leg's triggers cannot have produced: FAULT, never a
         * key silently left behind */
        int64_t own = 0;
        if (count_leg_dirty_in(w, leg, pair, &own) != 0) return -1;
        if (own != pending) {
            QGP_LOG_ERROR(LOG_TAG, "leg %d has %lld dirty row(s) in the "
                          "wrong dirty table", leg,
                          (long long)(pending - own));
            return -1;
        }
    }

    uint8_t root[64];
    if (roots_read(w, 0, leg, root) != 0) {
        QGP_LOG_ERROR(LOG_TAG, "leg %d has dirty keys but no committed "
                      "root row", leg);
        return -1;
    }
    sqlite3_stmt *dq = NULL;
    int ret = -1;
    do {
        if (sqlite3_prepare_v2(w->db, pair
                ? "SELECT k1, typeof(k1), k2, typeof(k2) FROM "
                  "v2_trie_dirty2 WHERE leg = ?1 ORDER BY k1 ASC, k2 ASC"
                : "SELECT key, typeof(key) FROM v2_trie_dirty WHERE leg = ?1 "
                  "ORDER BY key ASC", -1, &dq, NULL) != SQLITE_OK) break;
        if (sqlite3_bind_int(dq, 1, leg) != SQLITE_OK) break;

        /* the update, the commit and the root store: update_leg_core, the
         * code the shadow run shares (plan §5.3) */
        dirty_src_t ds = { dq, leg, leg_int_keyed(leg), pair };
        key_src_t src = { dirty_next, &ds };
        uint8_t nroot[64];
        if (update_leg_core(w, leg, 0, root, &src, nroot) != 0) break;
        sqlite3_finalize(dq); dq = NULL;

        sqlite3_stmt *del = NULL;
        if (sqlite3_prepare_v2(w->db, pair
                ? "DELETE FROM v2_trie_dirty2 WHERE leg = ?1"
                : "DELETE FROM v2_trie_dirty WHERE leg = ?1", -1, &del, NULL)
            != SQLITE_OK) break;
        int ok = sqlite3_bind_int(del, 1, leg) == SQLITE_OK &&
                 sqlite3_step(del) == SQLITE_DONE;
        sqlite3_finalize(del);
        if (!ok) break;
        ret = 0;
    } while (0);
    sqlite3_finalize(dq);
    if (ret != 0)
        QGP_LOG_ERROR(LOG_TAG, "leg %d flush FAULT — the host rolls the "
                      "block back", leg);
    return ret;
}

int nodus_witness_v2_trie_flush_ex(nodus_witness_t *w, int max_leg) {
    if (!w || !w->db) return -1;
    if (sqlite3_get_autocommit(w->db)) return -1;      /* inside a txn only */
    /* the three ceilings of the three generations; nothing in between */
    if (max_leg != NODUS_V2_TRIE_LEGS && max_leg != NODUS_V2_TRIE_LEGS_G7 &&
        max_leg != NODUS_V2_TRIE_LEGS_G8)
        return -1;
    for (int leg = NODUS_V2_TRIE_LEG_UTXO; leg <= max_leg; leg++)
        if (flush_leg(w, leg) != 0) return -1;
    return 0;
}

int nodus_witness_v2_trie_flush(nodus_witness_t *w) {
    return nodus_witness_v2_trie_flush_ex(w, NODUS_V2_TRIE_LEGS);
}

/* ── HF-10 WP1: the generation-7 gate consistency (plan §4.3) ──────────── */

/* the cheap half: the second gate agrees with the generation (a read per
 * call, no shape check); `full` adds the generation-7 half of the shape /
 * first-gate check */
static int gate_agrees(nodus_witness_t *w, uint32_t gen, int full) {
    if (!w || !w->db) return -1;
    uint32_t ver = 0;
    if (nodus_witness_db_schema_version(w, &ver) != 0) return -1;
    const int g7_gen = gen >= NODUS_RT_GEN_SLASH;
    if (ver < NODUS_V2_SCHEMA_VERSION_S21) {
        if (g7_gen) {
            QGP_LOG_ERROR(LOG_TAG, "generation %u needs schema %u and the "
                          "database is at %u", (unsigned)gen,
                          (unsigned)NODUS_V2_SCHEMA_VERSION_S21,
                          (unsigned)ver);
            return -1;
        }
        return 0;                 /* no second gate below S21 */
    }
    int g7 = -1;
    if (nodus_witness_db_s21_trie_capture(w, &g7) != 0) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "the second capture gate is missing or "
                      "unreadable");
        return -1;
    }
    if (g7 != (g7_gen ? 1 : 0)) {
        QGP_LOG_ERROR(LOG_TAG, "generation %u needs the second capture gate "
                      "%d, it is %d", (unsigned)gen, g7_gen ? 1 : 0, g7);
        return -1;
    }
    if (g7_gen && full) {
        int g6 = -1;
        if (nodus_witness_db_s20_trie_capture(w, &g6) != 0 || g6 != 1 ||
            nodus_witness_db_s20_trie_shape_ok(w) != 1 ||
            nodus_witness_db_s21_shape_ok(w) != 1) {
            QGP_LOG_ERROR(LOG_TAG, "generation %u needs the first gate 1 and "
                          "all 42 dirty-capture triggers with their tables",
                          (unsigned)gen);
            return -1;
        }
    }
    /* HF-11: the THIRD gate agrees with the generation the same way (0
     * below the GOV generation, 1 from it); below S22 there is no third
     * gate and a generation >= 8 is -1 */
    const int g8_gen = gen >= NODUS_RT_GEN_GOV;
    if (ver < NODUS_V2_SCHEMA_VERSION_S22) {
        if (g8_gen) {
            QGP_LOG_ERROR(LOG_TAG, "generation %u needs schema %u and the "
                          "database is at %u", (unsigned)gen,
                          (unsigned)NODUS_V2_SCHEMA_VERSION_S22,
                          (unsigned)ver);
            return -1;
        }
        return 0;                 /* no third gate below S22 */
    }
    int g8 = -1;
    if (nodus_witness_db_s22_trie_capture(w, &g8) != 0) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "the third capture gate is missing or "
                      "unreadable");
        return -1;
    }
    if (g8 != (g8_gen ? 1 : 0)) {
        QGP_LOG_ERROR(LOG_TAG, "generation %u needs the third capture gate "
                      "%d, it is %d", (unsigned)gen, g8_gen ? 1 : 0, g8);
        return -1;
    }
    if (g8_gen && full && nodus_witness_db_s22_shape_ok(w) != 1) {
        QGP_LOG_ERROR(LOG_TAG, "generation %u needs the governance tables "
                      "and all 48 dirty-capture triggers", (unsigned)gen);
        return -1;
    }
    return 0;
}

int nodus_witness_v2_trie_gate_check(nodus_witness_t *w, uint32_t gen) {
    return gate_agrees(w, gen, 1);
}

int nodus_witness_v2_trie_flush_for_generation(nodus_witness_t *w,
                                               uint32_t gen) {
    if (!w || !w->db) return -1;
    /* the ceiling follows the generation; the gate must AGREE (a mismatch
     * is a FAULT, never a flush to the other ceiling) */
    if (gate_agrees(w, gen, 0) != 0) return -1;
    return nodus_witness_v2_trie_flush_ex(w, gen >= NODUS_RT_GEN_GOV
                                              ? NODUS_V2_TRIE_LEGS_G8
                                              : gen >= NODUS_RT_GEN_SLASH
                                                  ? NODUS_V2_TRIE_LEGS_G7
                                                  : NODUS_V2_TRIE_LEGS);
}

/* ── HF-10 WP1: the second capture gate, the build of legs 9-13, the
 *    edge's trie part (plan §4.2 steps 4-5, §4.3) ──────────────────────── */

int nodus_witness_v2_trie_set_capture_g7(nodus_witness_t *w, int capture) {
    if (!w || !w->db || (capture != 0 && capture != 1)) return -1;
    if (sqlite3_get_autocommit(w->db)) return -1;     /* inside a txn only */
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "UPDATE v2_trie_state_g7 SET capture = ?1 WHERE id = 1", -1, &st,
            NULL) != SQLITE_OK)
        return -1;
    if (sqlite3_bind_int(st, 1, capture) != SQLITE_OK) {
        sqlite3_finalize(st);
        return -1;
    }
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE || sqlite3_changes(w->db) != 1) return -1;
    return 0;
}

int nodus_witness_v2_trie_build_g7(nodus_witness_t *w) {
    if (!w || !w->db) return -1;
    const int n = NODUS_V2_TRIE_LEGS_G7 - NODUS_V2_TRIE_LEGS;       /* 5 */
    uint8_t roots[NODUS_V2_TRIE_LEGS_G7 - NODUS_V2_TRIE_LEGS][64];
    for (int i = 0; i < n; i++) {
        const int leg = NODUS_V2_TRIE_LEGS + 1 + i;
        uint8_t full[64];
        if (nodus_witness_v2_trie_build_leg(w, leg, roots[i], full) != 0)
            return -1;
#ifdef QGP_FAULT_INJECT
        if (g_test_corrupt_full_leg == leg) full[0] ^= 0x01;
#endif
        if (memcmp(roots[i], full, 64) != 0) {
            QGP_LOG_ERROR(LOG_TAG, "leg %d: incremental root != full "
                          "rebuild", leg);
            return -1;
        }
    }
    for (int i = 0; i < n; i++) {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(w->db,
                "INSERT OR REPLACE INTO v2_trie_roots (leg, root) "
                "VALUES (?1, ?2)", -1, &st, NULL) != SQLITE_OK)
            return -1;
        if (sqlite3_bind_int(st, 1, NODUS_V2_TRIE_LEGS + 1 + i) != SQLITE_OK ||
            sqlite3_bind_blob(st, 2, roots[i], 64, SQLITE_STATIC)
                != SQLITE_OK) {
            sqlite3_finalize(st);
            return -1;
        }
        int rc = sqlite3_step(st);
        sqlite3_finalize(st);
        if (rc != SQLITE_DONE) return -1;
    }
    return 0;
}

/* ATOMICITY IS THE CALLER'S ROLLBACK. The steps run in plan order (checks,
 * build and root rows, dirty-row assertion, gate); a refusal at step 3 (a
 * dirty row of a leg 9-13) therefore returns -1 AFTER the five v2_trie_roots
 * rows and the trie nodes of the build were written, with the gate still 0.
 * Nothing here rolls back: the engine's block transaction is rolled back whole
 * by the host on the node FAULT this -1 becomes (the same contract as
 * nodus_witness_v2_trie_build_all). Never call it outside a transaction the
 * caller rolls back on -1. */
int nodus_witness_v2_trie_g7_edge(nodus_witness_t *w) {
    if (!w || !w->db) return -1;
    if (sqlite3_get_autocommit(w->db)) return -1;      /* inside a txn only */
    /* 1. the second gate is 0 (this edge runs once) and the S21 objects are
     * exactly this build's */
    int gate = -1;
    if (nodus_witness_db_s21_trie_capture(w, &gate) != 0 || gate != 0) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "g7 edge: the second capture gate is "
                      "not a readable 0");
        return -1;
    }
    /* all 42 dirty-capture triggers (24 of S20 + 18 of S21; plan §4.2 step
     * 5) and the tables / indexes they need */
    if (nodus_witness_db_s20_trie_shape_ok(w) != 1 ||
        nodus_witness_db_s21_shape_ok(w) != 1) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "g7 edge: the S20 / S21 tables or the "
                      "42 dirty-capture triggers are missing, altered or "
                      "unreadable");
        return -1;
    }
    /* 2. one-time build, incremental root == full rebuild, roots written */
    if (nodus_witness_v2_trie_build_g7(w) != 0) return -1;
    /* 3. legs 9-13 hold no dirty row in either table (their gate was 0).
     * Only these legs are looked at: the L1-L8 keys captured earlier in the
     * block stay for the 8-pre flush (plan §4.2 step 5, F-58). */
    {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(w->db,
                "SELECT (SELECT COUNT(*) FROM v2_trie_dirty WHERE leg > ?1) "
                "     + (SELECT COUNT(*) FROM v2_trie_dirty2 WHERE leg > ?1)",
                -1, &st, NULL) != SQLITE_OK)
            return -1;
        if (sqlite3_bind_int(st, 1, NODUS_V2_TRIE_LEGS) != SQLITE_OK) {
            sqlite3_finalize(st);
            return -1;
        }
        int64_t n = -1;
        if (sqlite3_step(st) == SQLITE_ROW)
            n = (int64_t)sqlite3_column_int64(st, 0);
        sqlite3_finalize(st);
        if (n != 0) {
            QGP_LOG_ERROR(LOG_TAG, "g7 edge: %lld dirty row(s) of legs 9-13 "
                          "exist while their gate was 0 (or the count is "
                          "unreadable)", (long long)n);
            return -1;
        }
    }
    /* 4. the gate */
    return nodus_witness_v2_trie_set_capture_g7(w, 1);
}

/* ── HF-11: the third capture gate, the (empty) build of legs 14-15 and the
 *    edge's trie part (plan docs/plans/approved/2026-12-09-hf11.md §2.4,
 *    §2.5 step 6) ────────────────────────────────────────────────────── */

int nodus_witness_v2_trie_set_capture_g8(nodus_witness_t *w, int capture) {
    if (!w || !w->db || (capture != 0 && capture != 1)) return -1;
    if (sqlite3_get_autocommit(w->db)) return -1;     /* inside a txn only */
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "UPDATE v2_trie_state_g8 SET capture = ?1 WHERE id = 1", -1, &st,
            NULL) != SQLITE_OK)
        return -1;
    if (sqlite3_bind_int(st, 1, capture) != SQLITE_OK) {
        sqlite3_finalize(st);
        return -1;
    }
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE || sqlite3_changes(w->db) != 1) return -1;
    return 0;
}

int nodus_witness_v2_trie_build_g8(nodus_witness_t *w) {
    if (!w || !w->db) return -1;
    const int n = NODUS_V2_TRIE_LEGS_G8 - NODUS_V2_TRIE_LEGS_G7;    /* 2 */
    uint8_t roots[NODUS_V2_TRIE_LEGS_G8 - NODUS_V2_TRIE_LEGS_G7][64];
    for (int i = 0; i < n; i++) {
        const int leg = NODUS_V2_TRIE_LEGS_G7 + 1 + i;
        uint8_t full[64];
        if (nodus_witness_v2_trie_build_leg(w, leg, roots[i], full) != 0)
            return -1;
#ifdef QGP_FAULT_INJECT
        if (g_test_corrupt_full_leg == leg) full[0] ^= 0x01;
#endif
        if (memcmp(roots[i], full, 64) != 0) {
            QGP_LOG_ERROR(LOG_TAG, "leg %d: incremental root != full "
                          "rebuild", leg);
            return -1;
        }
    }
    for (int i = 0; i < n; i++) {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(w->db,
                "INSERT OR REPLACE INTO v2_trie_roots (leg, root) "
                "VALUES (?1, ?2)", -1, &st, NULL) != SQLITE_OK)
            return -1;
        if (sqlite3_bind_int(st, 1, NODUS_V2_TRIE_LEGS_G7 + 1 + i) !=
                SQLITE_OK ||
            sqlite3_bind_blob(st, 2, roots[i], 64, SQLITE_STATIC)
                != SQLITE_OK) {
            sqlite3_finalize(st);
            return -1;
        }
        int rc = sqlite3_step(st);
        sqlite3_finalize(st);
        if (rc != SQLITE_DONE) return -1;
    }
    return 0;
}

/* ATOMICITY IS THE CALLER'S ROLLBACK, exactly as nodus_witness_v2_trie_
 * g7_edge: a refusal after the build returns -1 with the two roots written
 * and the gate still 0; the engine's block transaction is rolled back whole
 * by the host on the node FAULT this -1 becomes. */
int nodus_witness_v2_trie_g8_edge(nodus_witness_t *w) {
    if (!w || !w->db) return -1;
    if (sqlite3_get_autocommit(w->db)) return -1;      /* inside a txn only */
    /* 1. the third gate is 0 (this edge runs once), the first two are 1 and
     * every S20 / S21 / S22 object is exactly this build's */
    int gate = -1, g7 = -1, g6 = -1;
    if (nodus_witness_db_s22_trie_capture(w, &gate) != 0 || gate != 0) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "g8 edge: the third capture gate is "
                      "not a readable 0");
        return -1;
    }
    if (nodus_witness_db_s20_trie_capture(w, &g6) != 0 || g6 != 1 ||
        nodus_witness_db_s21_trie_capture(w, &g7) != 0 || g7 != 1) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "g8 edge: the first or second capture "
                      "gate is not a readable 1");
        return -1;
    }
    if (nodus_witness_db_s20_trie_shape_ok(w) != 1 ||
        nodus_witness_db_s22_shape_ok(w) != 1) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "g8 edge: the S20 / S21 / S22 tables "
                      "or the 48 dirty-capture triggers are missing, "
                      "altered or unreadable");
        return -1;
    }
    /* 2. one-time build (both legs empty at activation), incremental root
     * == full rebuild, roots written */
    if (nodus_witness_v2_trie_build_g8(w) != 0) return -1;
    /* 3. legs 14-15 hold no dirty row in either table (their gate was 0).
     * Only these legs are looked at: the L1-L13 keys captured earlier in
     * the block stay for the 8-pre flush. */
    {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(w->db,
                "SELECT (SELECT COUNT(*) FROM v2_trie_dirty WHERE leg > ?1) "
                "     + (SELECT COUNT(*) FROM v2_trie_dirty2 WHERE leg > ?1)",
                -1, &st, NULL) != SQLITE_OK)
            return -1;
        if (sqlite3_bind_int(st, 1, NODUS_V2_TRIE_LEGS_G7) != SQLITE_OK) {
            sqlite3_finalize(st);
            return -1;
        }
        int64_t n = -1;
        if (sqlite3_step(st) == SQLITE_ROW)
            n = (int64_t)sqlite3_column_int64(st, 0);
        sqlite3_finalize(st);
        if (n != 0) {
            QGP_LOG_ERROR(LOG_TAG, "g8 edge: %lld dirty row(s) of legs "
                          "14-15 exist while their gate was 0 (or the "
                          "count is unreadable)", (long long)n);
            return -1;
        }
    }
    /* 4. the gate */
    return nodus_witness_v2_trie_set_capture_g8(w, 1);
}

/* ── mainnet genesis (plan docs/plans/approved/2026-12-11-mainnet-genesis.md
 *    D7): the tries and the capture gates of a chain BORN at generation
 *    `gen`, from the genesis rows ─────────────────────────────────────── */

int nodus_witness_v2_trie_build_for_generation(nodus_witness_t *w,
                                               uint32_t gen) {
    if (!w || !w->db) return -1;
    if (sqlite3_get_autocommit(w->db)) return -1;      /* inside a txn only */
    if (gen < NODUS_RT_GEN_TRIE) {
        QGP_LOG_ERROR(LOG_TAG, "genesis trie build: generation %u has no "
                      "keyed tries (the first is %u)", (unsigned)gen,
                      (unsigned)NODUS_RT_GEN_TRIE);
        return -1;
    }
    /* the schema must hold the objects of every leg this generation has */
    if (nodus_witness_db_s20_trie_shape_ok(w) != 1 ||
        (gen >= NODUS_RT_GEN_SLASH &&
         nodus_witness_db_s21_shape_ok(w) != 1) ||
        (gen >= NODUS_RT_GEN_GOV &&
         nodus_witness_db_s22_shape_ok(w) != 1)) {
        QGP_LOG_ERROR(LOG_TAG, "genesis trie build: the tables or the "
                      "dirty-capture triggers of generation %u are "
                      "missing, altered or unreadable", (unsigned)gen);
        return -1;
    }
    /* every gate is still 0: a genesis writes nothing the gates have not
     * been told to capture, and the three edges below each require it */
    int g6 = -1;
    if (nodus_witness_db_s20_trie_capture(w, &g6) != 0 || g6 != 0) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "genesis trie build: the first capture "
                      "gate is not a readable 0");
        return -1;
    }
    /* the eight generation-6 legs, from the rows as they stand */
    if (nodus_witness_v2_trie_build_all(w) != 0) return -1;
    int64_t dirty = -1;
    if (nodus_witness_v2_trie_dirty_count(w, &dirty) != 0 || dirty != 0) {
        QGP_LOG_ERROR(LOG_TAG, "genesis trie build: %lld dirty key(s) with "
                      "the gate at 0 (or the count is unreadable)",
                      (long long)dirty);
        return -1;
    }
    if (nodus_witness_v2_trie_set_capture(w, 1) != 0) return -1;
    /* the generation-7 and generation-8 legs and their gates: the edges'
     * own trie parts (checks, build, zero-dirty assertion, gate) */
    if (gen >= NODUS_RT_GEN_SLASH &&
        nodus_witness_v2_trie_g7_edge(w) != 0) return -1;
    if (gen >= NODUS_RT_GEN_GOV &&
        nodus_witness_v2_trie_g8_edge(w) != 0) return -1;
    /* nothing the build or the gates did may have left a dirty key */
    dirty = -1;
    if (nodus_witness_v2_trie_dirty_count(w, &dirty) != 0 || dirty != 0) {
        QGP_LOG_ERROR(LOG_TAG, "genesis trie build: %lld dirty key(s) after "
                      "the gates were set (or the count is unreadable)",
                      (long long)dirty);
        return -1;
    }
    return 0;
}
