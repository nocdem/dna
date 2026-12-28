/**
 * @file nodus_witness_v2_apply.c
 * @brief Ledger V2 Season 5/6 — atomic global-block apply engine, V2
 *        genesis and the V2 supply gate (INACTIVE). Contract:
 *        nodus_witness_v2_apply.h.
 *
 * GENERICITY: the engine is domain-count agnostic. The domain set is
 * loaded from the domain registry (any registered IDs, any count up to
 * the engine bound); state roots, claim application and supply
 * invariants dispatch through the REGISTERED runtime hooks
 * (nodus_witness_runtime.h) — no branch in this file names a concrete
 * domain beyond "the mandatory SYSTEM protocol domain comes first",
 * which is a protocol rule, not a consumer rule.
 *
 * @file nodus_witness_v2_apply.c
 */

#include "witness/nodus_witness_v2_apply.h"
#include "witness/nodus_witness_rt_native.h"   /* HF-4: the CheckTx OWNER
                                                * conflict key           */
#include "witness/nodus_witness_v2_schema.h"
#include "witness/nodus_witness_v2_storage.h"  /* HF-9 WP4: the storage
                                                * transition of the edge */
#include "witness/nodus_witness_v2_claims.h"
#include "witness/nodus_witness_v2_migrate.h"  /* HF-6 3b: the gen-4 edge's
                                                * validator migration    */
#include "witness/nodus_witness_v2_adapter.h"
#include "witness/nodus_witness_v2_epoch.h"    /* O12 S2: the boundary  */
#include "witness/nodus_witness_v2_econ.h"     /* econ params (6f),
                                                * balance copy (genesis) */
#include "witness/nodus_witness_runtime.h"
#include "witness/nodus_witness_domreg.h"
#include "witness/nodus_witness_roots_v2.h"
#include "witness/nodus_witness_db.h"
#include "witness/nodus_witness_cmt_store.h"   /* Nodus EVM §10: the tip block's
                                                * header time (CheckTx) */
#include "witness/nodus_witness_v2_gen.h"      /* the cometbft lane's
                                                * chain identity: the
                                                * STORED genesis document
                                                * (D-18 rev 4)           */
#include "witness/nodus_witness_committee.h"   /* capacity season: the
                                        * governing snapshot resolution */
#include "witness/nodus_witness_addr_index.h"  /* node-local address
                                        * index — out of every root     */
#include "witness/nodus_witness_emission.h"    /* HF-2: DNAC_DECIMAL_UNIT,
                                        * the voting-power unit          */
/* HF-1: nodus/nodus_chain_config.h is back (R3 W4-C delta 2 had dropped
 * it with the retired DNAC_CFG_MAX_TXS_PER_BLOCK read). Its uses here are
 * nodus_chain_config_get_u64 of DNAC_CFG_GAS_PRICE_RAW_PER_UNIT
 * (env_gas_price_check), — final pre-testnet wipe W-C — of
 * DNAC_CFG_TOKEN_CREATE_FEE_RAW (env_token_create_fee), — HF-2 — of
 * DNAC_CFG_HF2_ACTIVE (env_hf2_active), — HF-3 — of
 * DNAC_CFG_HF3_ACTIVE (env_hf3_active), — HF-8 — of
 * DNAC_CFG_DELEGATE_NAME_REQUIRED (env_delegate_name_required) and — HF-6
 * slice 8a — of DNAC_CFG_STAKE_MIN (env_stake_min) and
 * DNAC_CFG_STORAGE_BOND (env_storage_bond). */
#include "nodus/nodus_chain_config.h"
#include "nodus/nodus_types.h"         /* NODUS_W_BASE_TX_FEE,
                                        * NODUS_W_TOKEN_CREATE_FEE       */
/* Unconditional (every build): the ML-DSA-87 switch reader
 * nodus_rt_evm_mldsa_active_at is a static inline in this header and
 * env_evm_facts calls it in every build; the per-leg trie batch
 * (exec_evm_leg, red-team-1 F6) is still called under NODUS_EVM_ENABLED
 * only. The header needs no EVM type (runtime / chain-config / dnac). */
#include "witness/nodus_witness_rt_evm.h"
#ifdef NODUS_EVM_ENABLED
/* HF-9 WP3: the keyed tries (nodus_witness_v2_trie.c is EVM-only, like
 * nodus_witness_rt_evm.c): the generation-6 edge's build, the phase 8-pre
 * flush, the dirty-empty assertion. A build without NODUS_EVM_ENABLED
 * never passes the EVM edge, so it never reaches generation 6. */
#include "witness/nodus_witness_v2_trie.h"
#endif

#include "dnac/dnac.h"                 /* DNAC_EPOCH_LENGTH (via apply.h,
                                        * kept explicit here too),
                                        * DNAC_MIN_FEE_RAW, DNAC_CFG_*  */
#include "dnac/ledger_ids.h"           /* DNA_DOMAIN_SYSTEM              */
#include "dnac/res_meter.h"            /* dna_ck_mul_u64                 */
#include "crypto/hash/qgp_sha3.h"      /* committee member fingerprints */
#include "crypto/utils/qgp_log.h"

#include <sqlite3.h>
#include <stdarg.h>                    /* the refusal-reason formatter  */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LOG_TAG "W_V2APPLY"

/* (tokenomics-v3 P4: the file-local MAX_OPS alias of
 * NODUS_V2_APPLY_MAX_OPS lost its last use — the legacy lane's pool-batch
 * bound — and is deleted; the exported bound itself stays in the header,
 * where the Comet application's caps derive from it.) */
#define MAX_DOMS 64     /* engine bound on registered domains per DB —
                         * a resource bound, never a protocol maximum    */

/* The block-start context this engine hands out (nodus_witness_v2_env.h)
 * carries the ruleset table BY VALUE, so its array bound and this
 * engine's bound are the same number or the shared builder silently
 * truncates one caller's view of the domain set. Proven, not assumed. */
_Static_assert(NODUS_V2_BLOCK_CTX_MAX_DOMS == MAX_DOMS,
               "block-ctx domain bound drifted from the engine's MAX_DOMS");

static int exec_sql(nodus_witness_t *w, const char *sql) {
    char *err = NULL;
    if (sqlite3_exec(w->db, sql, NULL, NULL, &err) != SQLITE_OK) {
        QGP_LOG_ERROR(LOG_TAG, "SQL failed: %s", err ? err : "?");
        sqlite3_free(err);
        return -1;
    }
    return 0;
}

/* Sum one u64 aggregate; fail-closed (D1: DB error is never a value). */
static int sum_q(nodus_witness_t *w, const char *sql, uint64_t *out) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db, sql, -1, &st, NULL) != SQLITE_OK)
        return -1;
    int rc = sqlite3_step(st);
    if (rc != SQLITE_ROW) { sqlite3_finalize(st); return -1; }
    sqlite3_int64 v = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    if (v < 0) return -1;
    *out = (uint64_t)v;
    return 0;
}

/* 1 = table exists, 0 = not, -1 = fault (probe fault ≠ empty). */
static int table_exists(nodus_witness_t *w, const char *name) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1",
            -1, &st, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_text(st, 1, name, -1, SQLITE_TRANSIENT);
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    if (rc == SQLITE_ROW) return 1;
    return rc == SQLITE_DONE ? 0 : -1;
}

/* ── V2 supply gate: runtime-owned invariant DISPATCH ───────────────── */

int nodus_witness_v2_supply_check(nodus_witness_t *w) {
    if (!w || !w->db) return -1;

    /* The registered domain set is the authority. A database that has
     * no registry yet (pre-V2-genesis) dispatches the CONFIGURED native
     * runtime table instead — the initial configuration, not a
     * framework limit. */
    uint32_t dom_ids[MAX_DOMS];
    size_t n_dom = 0;
    int has = table_exists(w, "domain_registry");
    if (has < 0) return -1;
    if (has == 1) {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(w->db,
                "SELECT domain_id FROM domain_registry "
                "ORDER BY domain_id ASC", -1, &st, NULL) != SQLITE_OK)
            return -1;
        int rc;
        while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
            if (n_dom >= MAX_DOMS) { sqlite3_finalize(st); return -1; }
            sqlite3_int64 v = sqlite3_column_int64(st, 0);
            if (v < 0 || v > (sqlite3_int64)UINT32_MAX) {
                sqlite3_finalize(st);
                return -1;
            }
            dom_ids[n_dom++] = (uint32_t)v;
        }
        sqlite3_finalize(st);
        if (rc != SQLITE_DONE) return -1;   /* mid-scan fault ≠ a value  */
    }

    if (n_dom == 0) {
        /* Pre-registry: the configured native runtimes check their own
         * invariants (NULL hook = no asset state declared). HF-4 (design
         * 2026-10-02-onchain-names-design.md rev 4 §1.1): GENERATION 1
         * only — nodus_runtime_builtin_table is the genesis generation;
         * a chain without a registry has never switched. */
        const nodus_domain_runtime_t *table = w->v2_runtime_table;
        size_t n = w->v2_runtime_table_n;
        if (!table)
            table = nodus_runtime_builtin_table(&n);
        if (!table) return -1;
        for (size_t i = 0; i < n; i++)
            if (table[i].invariant &&
                table[i].invariant(&table[i], w) != 0)
                return -1;
        return 0;
    }

    for (size_t i = 0; i < n_dom; i++) {
        dna_domreg_record_t rec;
        if (nodus_witness_domreg_get(w, dom_ids[i], &rec, NULL, NULL)
            != 0)
            return -1;
        const nodus_domain_runtime_t *rt = NULL;
        if (nodus_witness_v2_runtime_for(w, dom_ids[i], 0, &rt) != 0) {
            if (rec.status == DNA_DOMST_ACTIVE) {
                /* An ACTIVE domain whose runtime this build cannot
                 * resolve holds UNKNOWN state — never "conserved". */
                QGP_LOG_ERROR(LOG_TAG, "SUPPLY V2: no runtime for ACTIVE "
                              "domain %u — failing the gate", dom_ids[i]);
                return -1;
            }
            continue;                   /* not active, no runtime: inert */
        }
        if (rt->invariant && rt->invariant(rt, w) != 0) {
            QGP_LOG_ERROR(LOG_TAG,
                "SUPPLY V2: domain %u invariant violated", dom_ids[i]);
            return -1;
        }
    }
    return 0;
}

/* ── DomainHead persistence ─────────────────────────────────────────── */

/* HF-7 P1c-1 (DomainHead v2 head-authoritative — snapshot design §10.2
 * item 8, §10.9; Kurultay #27 summary item 7): `last_upd_hash` NULL = the
 * statement before HF-7, byte for byte (the column is not named, so the
 * REPLACE leaves it NULL exactly as today — every generation below ROOTS
 * passes NULL); non-NULL = the ROOTS generation's write, which ALWAYS
 * names and binds the column — an INSERT OR REPLACE that omitted it would
 * delete the row and re-insert it with the column NULL, destroying the
 * edge's seed on the first touched head. */
static int head_store(nodus_witness_t *w, const dna_v2_domain_head_t *h,
                      const uint8_t *last_upd_hash) {
    uint8_t enc[DNA_V2_DOMHEAD_ENC_LEN];
    if (dna_v2_domain_head_encode(h, enc) != 0) return -1;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db, last_upd_hash
            ? "INSERT OR REPLACE INTO v2_domain_heads "
              "(domain_id, head, domain_height, last_updated_global, "
              "last_upd_hash) VALUES (?1, ?2, ?3, ?4, ?5)"
            : "INSERT OR REPLACE INTO v2_domain_heads "
              "(domain_id, head, domain_height, last_updated_global) "
              "VALUES (?1, ?2, ?3, ?4)", -1, &st, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_int64(st, 1, (sqlite3_int64)h->domain_id);
    sqlite3_bind_blob(st, 2, enc, DNA_V2_DOMHEAD_ENC_LEN, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 3, (sqlite3_int64)h->domain_height);
    sqlite3_bind_int64(st, 4, (sqlite3_int64)h->last_updated_global_height);
    if (last_upd_hash)
        sqlite3_bind_blob(st, 5, last_upd_hash, 64, SQLITE_TRANSIENT);
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    return rc == SQLITE_DONE ? 0 : -1;
}

/* Decode the 89-byte canonical head blob (layout: ledger_roots_v2.h). */
static void head_decode(const uint8_t enc[DNA_V2_DOMHEAD_ENC_LEN],
                        dna_v2_domain_head_t *h) {
    memset(h, 0, sizeof(*h));
    h->domain_id = ((uint32_t)enc[0] << 24) | ((uint32_t)enc[1] << 16) |
                   ((uint32_t)enc[2] << 8) | enc[3];
    memcpy(h->domain_state_root, enc + 4, 64);
    for (int i = 0; i < 8; i++)
        h->domain_height = (h->domain_height << 8) | enc[68 + i];
    for (int i = 0; i < 8; i++)
        h->last_updated_global_height =
            (h->last_updated_global_height << 8) | enc[76 + i];
    h->ruleset_version = ((uint32_t)enc[84] << 24) |
                         ((uint32_t)enc[85] << 16) |
                         ((uint32_t)enc[86] << 8) | enc[87];
    h->status = enc[88];
}

/* The state of a head row's last_upd_hash column as head_load read it
 * (HF-7 P1c-1). Only the ROOTS generation acts on it; below it the column
 * is never selected and the state stays LUH_UNREAD. */
#define LUH_UNREAD   0     /* not selected (generation below ROOTS)      */
#define LUH_NULL     1     /* selected, NULL — never seeded              */
#define LUH_OK       2     /* selected, a 64-byte BLOB                   */
#define LUH_BAD      3     /* selected, any other storage class / length */

/* 0 found (validated blob + mirror agreement), 1 absent, -1 fault.
 * HF-7 P1c-1: `luh_on` (the ROOTS generation) additionally selects the
 * last_upd_hash column into `luh` / `*luh_state` (LUH_*); a NULL or
 * malformed column is reported, not judged — the reader that needs it
 * (phase 9, phase 13) faults. `luh_on` == 0 runs the statement before
 * HF-7, byte for byte (it also runs on an S16-S18 database, which has no
 * such column). */
static int head_load(nodus_witness_t *w, uint32_t domain_id,
                     dna_v2_domain_head_t *out, int luh_on,
                     uint8_t luh[64], int *luh_state) {
    *luh_state = LUH_UNREAD;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db, luh_on
            ? "SELECT head, domain_height, last_updated_global, "
              "last_upd_hash, typeof(last_upd_hash) "
              "FROM v2_domain_heads WHERE domain_id = ?1"
            : "SELECT head, domain_height, last_updated_global "
              "FROM v2_domain_heads WHERE domain_id = ?1", -1, &st, NULL)
        != SQLITE_OK)
        return -1;
    sqlite3_bind_int64(st, 1, (sqlite3_int64)domain_id);
    int rc = sqlite3_step(st);
    if (rc == SQLITE_DONE) { sqlite3_finalize(st); return 1; }
    int out_rc = -1;
    if (rc == SQLITE_ROW &&
        sqlite3_column_bytes(st, 0) == DNA_V2_DOMHEAD_ENC_LEN) {
        dna_v2_domain_head_t h;
        head_decode(sqlite3_column_blob(st, 0), &h);
        uint64_t mh = (uint64_t)sqlite3_column_int64(st, 1);
        uint64_t ml = (uint64_t)sqlite3_column_int64(st, 2);
        if (h.domain_id == domain_id && h.domain_height == mh &&
            h.last_updated_global_height == ml) {
            *out = h;
            out_rc = 0;
            if (luh_on) {
                const char *t = (const char *)sqlite3_column_text(st, 4);
                if (t && strcmp(t, "null") == 0) {
                    *luh_state = LUH_NULL;
                } else if (t && strcmp(t, "blob") == 0 &&
                           sqlite3_column_bytes(st, 3) == 64) {
                    memcpy(luh, sqlite3_column_blob(st, 3), 64);
                    *luh_state = LUH_OK;
                } else {
                    *luh_state = LUH_BAD;
                }
            }
        }
    }
    sqlite3_finalize(st);
    return out_rc;
}

/* TODAY'S HISTORY QUERY (before HF-7 the previous-update authority; from
 * the ROOTS generation only the one-time seed of the head column reads
 * it — nodus_witness_v2_domain_heads_seed_last_upd). ONE string for both
 * readers. */
#define PREV_UPDATE_SQL                                                   \
    "SELECT upd_hash FROM v2_domain_updates WHERE domain_id = ?1 "        \
    "ORDER BY global_height DESC LIMIT 1"

/* Latest committed update hash for a domain (genesis sentinel if none). */
static int prev_update_hash(nodus_witness_t *w, uint32_t domain_id,
                            uint8_t out[64]) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db, PREV_UPDATE_SQL, -1, &st, NULL)
        != SQLITE_OK)
        return -1;
    sqlite3_bind_int64(st, 1, (sqlite3_int64)domain_id);
    int rc = sqlite3_step(st);
    int out_rc = -1;
    if (rc == SQLITE_ROW) {
        if (sqlite3_column_bytes(st, 0) == 64) {
            memcpy(out, sqlite3_column_blob(st, 0), 64);
            out_rc = 0;
        }
    } else if (rc == SQLITE_DONE) {
        out_rc = dna_dupd_prev_genesis(out);
    }
    sqlite3_finalize(st);
    return out_rc;
}

/* ── HF-7 P1c-1: the head-authoritative previous-update read ───────────
 * Snapshot design §10.2 item 8 / §10.7 G4, Kurultay #24 item 7, Kurultay
 * #27 summary item 7. THE MIRROR is the history row bound to the head's
 * OWN coordinates — v2_root_history (domain_id, domain_height =
 * head.domain_height), PRIMARY KEY, whose upd_hash is the update that
 * produced exactly this head: phase 11 writes d->upd_hash at the new
 * height, head_activate the genesis sentinel at height 0 — never "the
 * latest row" of a table (Astra r1 #6: an arbitrary latest row must not
 * regain authority). JUDGMENT (no Kurultay text names the row): the
 * choice of v2_root_history, and the ABSENT row = the head stands (G4:
 * "a history row DISAGREEING with it stops the node"; absent is not
 * disagreeing, and head-authority exists so a restore (P5) that ships no
 * history can execute). @return 0 agree, 1 absent, 2 disagree, -1 fault
 * (a malformed row, a read fault, a height outside the INTEGER range). */
static int head_history_mirror(nodus_witness_t *w, uint32_t domain_id,
                               uint64_t domain_height,
                               const uint8_t luh[64]) {
    if (domain_height > (uint64_t)INT64_MAX) return -1;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "SELECT upd_hash, typeof(upd_hash) FROM v2_root_history "
            "WHERE domain_id = ?1 AND domain_height = ?2", -1, &st, NULL)
        != SQLITE_OK)
        return -1;
    sqlite3_bind_int64(st, 1, (sqlite3_int64)domain_id);
    sqlite3_bind_int64(st, 2, (sqlite3_int64)domain_height);
    int rc = sqlite3_step(st);
    int out = -1;
    if (rc == SQLITE_DONE) {
        out = 1;
    } else if (rc == SQLITE_ROW) {
        const char *t = (const char *)sqlite3_column_text(st, 1);
        if (t && strcmp(t, "blob") == 0 &&
            sqlite3_column_bytes(st, 0) == 64)
            out = memcmp(sqlite3_column_blob(st, 0), luh, 64) == 0 ? 0 : 2;
    }
    sqlite3_finalize(st);
    return out;
}

/* Contract: nodus_witness_v2_apply.h. */
int nodus_witness_v2_head_last_upd(nodus_witness_t *w, uint32_t domain_id,
                                   uint8_t out[64]) {
    if (!w || !w->db || !out) return -1;
    dna_v2_domain_head_t h;
    uint8_t luh[64];
    int st = LUH_UNREAD;
    int hrc = head_load(w, domain_id, &h, /*luh_on=*/1, luh, &st);
    if (hrc != 0) return -1;            /* absent head or fault          */
    if (st == LUH_NULL) return NODUS_V2_LUH_UNSEEDED;
    if (st != LUH_OK) return -1;        /* not a 64-byte BLOB            */
    int m = head_history_mirror(w, domain_id, h.domain_height, luh);
    if (m < 0) return -1;
    if (m == 2) return NODUS_V2_LUH_MIRROR;
    memcpy(out, luh, 64);               /* agree (0) or absent (1)       */
    return NODUS_V2_LUH_OK;
}

/* Contract: nodus_witness_v2_apply.h. */
int nodus_witness_v2_domain_heads_seed_last_upd(nodus_witness_t *w) {
    if (!w || !w->db) return -1;
    if (sqlite3_get_autocommit(w->db) != 0) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "last_upd_hash seed: called outside a "
                      "transaction — refusing (it is one step of a block)");
        return -1;
    }
    uint32_t ids[MAX_DOMS];
    dna_v2_domain_head_t heads[MAX_DOMS];
    size_t n = 0;
    {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(w->db,
                "SELECT domain_id, typeof(domain_id) FROM v2_domain_heads "
                "ORDER BY domain_id ASC", -1, &st, NULL) != SQLITE_OK)
            return -1;
        int rc, bad = 0;
        while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
            const char *t = (const char *)sqlite3_column_text(st, 1);
            sqlite3_int64 v = sqlite3_column_int64(st, 0);
            /* P1a audit finding A: range-check before the u32 narrowing */
            if (n >= MAX_DOMS || !t || strcmp(t, "integer") != 0 ||
                v < 0 || v > (sqlite3_int64)UINT32_MAX) {
                bad = 1;
                break;
            }
            ids[n++] = (uint32_t)v;
        }
        sqlite3_finalize(st);
        if (bad || rc != SQLITE_DONE || n == 0) {
            QGP_LOG_ERROR(LOG_TAG, "%s", "last_upd_hash seed: the head table "
                          "is unreadable, malformed or empty");
            return -1;
        }
    }
    for (size_t i = 0; i < n; i++) {
        uint8_t have[64], want[64];
        int st = LUH_UNREAD;
        if (head_load(w, ids[i], &heads[i], /*luh_on=*/1, have, &st) != 0 ||
            (st != LUH_NULL && st != LUH_OK))
            return -1;
        /* today's history query: the latest DomainUpdate, the genesis
         * sentinel for a domain that never had one */
        if (prev_update_hash(w, ids[i], want) != 0) return -1;
        int m = head_history_mirror(w, ids[i], heads[i].domain_height, want);
        if (m < 0 || m == 2) {
            QGP_LOG_ERROR(LOG_TAG, "last_upd_hash seed: domain %u's latest "
                          "update disagrees with its head-height history "
                          "row (or the row is unreadable)",
                          (unsigned)ids[i]);
            return -1;
        }
        if (st == LUH_OK) {
            if (memcmp(have, want, 64) != 0) {
                QGP_LOG_ERROR(LOG_TAG, "last_upd_hash seed: domain %u "
                              "already carries a different value",
                              (unsigned)ids[i]);
                return -1;
            }
            continue;                   /* already this value: idempotent */
        }
        sqlite3_stmt *up = NULL;
        if (sqlite3_prepare_v2(w->db,
                "UPDATE v2_domain_heads SET last_upd_hash = ?1 "
                "WHERE domain_id = ?2 AND last_upd_hash IS NULL", -1, &up,
                NULL) != SQLITE_OK)
            return -1;
        sqlite3_bind_blob(up, 1, want, 64, SQLITE_TRANSIENT);
        sqlite3_bind_int64(up, 2, (sqlite3_int64)ids[i]);
        int rc = sqlite3_step(up);
        int ch = sqlite3_changes(w->db);
        sqlite3_finalize(up);
        if (rc != SQLITE_DONE || ch != 1) return -1;
    }
    return 0;
}

/* ── The registered-domain working set ──────────────────────────────── */

typedef struct {
    uint32_t domain_id;
    uint8_t  status;                    /* registry record status (this
                                         * scan's view)                  */
    uint8_t  pre_status;                /* status at BLOCK ENTRY — the
                                         * executability authority       */
    const nodus_domain_runtime_t *rt;   /* NULL = not locally resolvable */
    dna_domain_manifest_t man;          /* current manifest (quotas)     */
    int      has_head;                  /* persisted head row existed    */
    int      activated;                 /* head CREATED in this block    */
    dna_v2_domain_head_t head;          /* pre-block (or activation) head*/
    int      touched;
    /* R3 W4 package C — HEAP, sized to the BLOCK's own `n_envs` and
     * allocated LAZILY, on this domain's first leg (the write site: the
     * Comet per-item loop). Bounded by `blk->n_envs` because a domain
     * cannot appear
     * twice in one envelope's leg list — env_wire.c:364-365 (decode) and
     * :276 (encode) both refuse a non-strictly-ascending domain_id — so
     * `n_tx` (LEGS naming this domain) can never exceed the number of
     * ENVELOPES in the block; a MAX_OPS-sized array (now up to 17 371
     * entries x 64 domains) would have been over four orders of
     * magnitude larger than this bound ever requires. NULL until first
     * touched, which is fine: `dna_v2_tx_batch_root` (domain_wire.c:545)
     * accepts (NULL, 0) by contract — a domain touched only by a claim
     * (n_tx stays 0) reads its own root over zero wire ids exactly as it
     * did when this was a fixed all-zero array. Ownership transfers
     * (never copies) across the phase-6c lifecycle re-scan — see the
     * `post`/`pre` loop below — and is freed by `doms_free`. */
    uint8_t  (*wire_ids)[64];
    uint32_t n_tx;
    uint64_t res_cost;                  /* checked accumulation of ACTUAL
                                         * consumed units (the
                                         * DomainUpdate res_verify_cost
                                         * field is u64 on the wire)     */
    int      root_known;
    uint8_t  root_now[64];
    dna_v2_domain_head_t newhead;
    dna_domain_update_t upd;
    uint8_t  upd_hash[64];
    /* HF-7 P1c-1 (DomainHead v2): the head row's last_upd_hash as loaded
     * (`head`'s, LUH_* state — LUH_UNREAD below the ROOTS generation) and
     * the value phase 10 gives `newhead` (touched: this block's update
     * hash; untouched: `luh` unchanged). Read only under ROOTS. */
    int      luh_state;
    uint8_t  luh[64];
    uint8_t  newluh[64];
} dom_ctx_t;

/* HF-7 P1c-1 — THE generation gate of every root phase (8-13, the
 * recompute, the genesis): 1 when the working set's SYSTEM domain resolved
 * (doms_load → nodus_witness_v2_runtime_for) to a runtime of generation
 * >= NODUS_RT_GEN_ROOTS. It is the same input phase 8's SYSTEM state-root
 * hook reads (nodus_rt_system_state_root: rt->generation), and after the
 * 6c re-scan it is the generation the edge of phase 6b switched TO — so
 * block A−1's roots are under the new generation, as the matrix (§10.3)
 * says. A SYSTEM without a resolved runtime answers 0: the hook's own
 * NULL rule (the older composition, never a guessed newer one). */
static int doms_roots_on(const dom_ctx_t *doms, size_t n) {
    for (size_t i = 0; i < n; i++)
        if (doms[i].domain_id == DNA_DOMAIN_SYSTEM)
            return doms[i].rt != NULL &&
                   doms[i].rt->generation >= NODUS_RT_GEN_ROOTS;
    return 0;
}

/* HF-9 WP3 (plan docs/plans/approved/2026-11-04-hf9.md §5.3, §7.3) — THE
 * generation gate of the trie phases (8-pre flush, the end-of-block dirty
 * assertion): 1 when the working set's SYSTEM domain resolved to a runtime
 * of generation >= NODUS_RT_GEN_TRIE. Evaluated on the POST-6c working
 * set, so block A-1 — whose registry the edge moved 5 -> 6 — already
 * flushes the writes that follow the edge (§7.3 "Tries" row). A SYSTEM
 * without a resolved runtime answers 0, doms_roots_on's own NULL rule. */
/* HF-10 WP1: the generation of the working set's SYSTEM runtime (0 when
 * there is none), the value the generation-aware phases judge on. */
__attribute__((unused))     /* used by the EVM-only 8-pre flush */
static uint32_t doms_system_generation(const dom_ctx_t *doms, size_t n) {
    for (size_t i = 0; i < n; i++)
        if (doms[i].domain_id == DNA_DOMAIN_SYSTEM)
            return doms[i].rt != NULL ? doms[i].rt->generation : 0;
    return 0;
}

static int doms_trie_on(const dom_ctx_t *doms, size_t n) {
    for (size_t i = 0; i < n; i++)
        if (doms[i].domain_id == DNA_DOMAIN_SYSTEM)
            return doms[i].rt != NULL &&
                   doms[i].rt->generation >= NODUS_RT_GEN_TRIE;
    return 0;
}

/**
 * Free a `doms`/`post` array allocated by `calloc(MAX_DOMS, sizeof(*doms))`
 * — every per-domain heap sub-allocation (today: `wire_ids`) FIRST, then
 * the array itself. Always walks the FULL `MAX_DOMS` span, never just the
 * loaded count: the whole array was `calloc`'d (every unloaded entry's
 * `wire_ids` is therefore NULL, and `free(NULL)` is a no-op), so this is
 * correct at every early-exit call site regardless of how far `doms_load`
 * got before failing. NULL-safe (mirrors plain `free`). R3 W4 package C —
 * replaces the bare `free(doms)` this file used before `wire_ids` became
 * heap-owned. */
static void doms_free(dom_ctx_t *doms) {
    if (!doms) return;
    for (size_t i = 0; i < MAX_DOMS; i++) {
        free(doms[i].wire_ids);
    }
    free(doms);
}

/*
 * Load EVERY registered domain (ORDER BY domain_id ASC — fail-closed):
 * record + manifest + runtime resolution + persisted head. There is NO
 * head synthesis anywhere: a DomainHead exists ONLY from the exact
 * activation block onward (canonical lifecycle).
 *
 * strict_active enforces the ACTIVE-domain consensus preconditions
 * (every ACTIVE domain has exactly one persisted head AND resolves to
 * exactly one runtime — a witness that cannot execute an active domain
 * must not apply blocks). It is 0 only where activation heads are still
 * pending: the genesis constructor and the in-block lifecycle re-scan,
 * both of which apply the same rules explicitly afterwards.
 */
static int doms_load(nodus_witness_t *w, dom_ctx_t *doms, size_t *n_out,
                     int strict_active) {
    size_t n = 0;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "SELECT domain_id FROM domain_registry ORDER BY domain_id ASC",
            -1, &st, NULL) != SQLITE_OK)
        return -1;
    int rc;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        if (n >= MAX_DOMS) { sqlite3_finalize(st); return -1; }
        sqlite3_int64 v = sqlite3_column_int64(st, 0);
        if (v < 0 || v > (sqlite3_int64)UINT32_MAX) {
            sqlite3_finalize(st);
            return -1;
        }
        memset(&doms[n], 0, sizeof(doms[n]));
        doms[n].domain_id = (uint32_t)v;
        n++;
    }
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE) return -1;
    if (n == 0) return -1;              /* V2 apply needs a registry     */

    int luh_on = 0;                     /* HF-7: decided by SYSTEM (i = 0,
                                         * ORDER BY domain_id ASC — SYSTEM
                                         * is domain 0) before any head is
                                         * loaded: doms_roots_on's rule   */
    for (size_t i = 0; i < n; i++) {
        dom_ctx_t *d = &doms[i];
        dna_domreg_record_t rec;
        if (nodus_witness_domreg_get(w, d->domain_id, &rec, &d->man,
                                     NULL) != 0)
            return -1;                  /* incl. UNKNOWN lifecycle values
                                         * — record validation is
                                         * fail-closed (1..5 only)       */
        switch (rec.status) {           /* defense in depth: never treat
                                         * an unknown value as any known
                                         * lifecycle state               */
            case DNA_DOMST_REGISTERED:
            case DNA_DOMST_SCHEDULED:
            case DNA_DOMST_ACTIVE:
            case DNA_DOMST_PAUSED:
            case DNA_DOMST_RETIRED:
                break;
            default:
                return -1;
        }
        d->status = rec.status;
        d->pre_status = rec.status;
        (void)nodus_witness_v2_runtime_for(w, d->domain_id, 0, &d->rt);
        if (i == 0) luh_on = doms_roots_on(doms, 1);

        int hrc = head_load(w, d->domain_id, &d->head, luh_on, d->luh,
                            &d->luh_state);
        if (hrc < 0) return -1;
        d->has_head = (hrc == 0);
        if (!d->has_head) {
            memset(&d->head, 0, sizeof(d->head));
            d->head.domain_id = d->domain_id;
        }
        if (strict_active && d->status == DNA_DOMST_ACTIVE) {
            if (!d->rt) {
                QGP_LOG_ERROR(LOG_TAG, "ACTIVE domain %u has no locally "
                              "resolvable runtime — consensus failure",
                              d->domain_id);
                return -1;
            }
            if (!d->has_head) {
                QGP_LOG_ERROR(LOG_TAG, "ACTIVE domain %u has no committed "
                              "DomainHead — consensus failure (heads are "
                              "created ONLY at activation, never "
                              "synthesized)", d->domain_id);
                return -1;
            }
        }
    }
    *n_out = n;
    return 0;
}

/*
 * Canonical ACTIVATION DomainHead construction — the ONLY way a
 * DomainHead comes into existence, used identically by V2 genesis
 * (activation block = the genesis block) and by in-block activation of
 * a later-registered domain. Every field takes ONE exact value:
 *
 *   domain_id                  = the registry id
 *   domain_state_root          = the runtime's state root, evaluated in
 *                                the activation block. BINDING: the
 *                                runtime's ACTIVATION PAYLOAD root
 *                                (payload_root hook, or the state root
 *                                itself when the hook is NULL) MUST
 *                                equal the registry-committed
 *                                genesis_state_root — an activation
 *                                whose initial state does not match the
 *                                committed genesis root fails closed.
 *   domain_height              = 0
 *   last_updated_global_height = the activation block's global height
 *   ruleset_version            = the ACTIVE manifest's ruleset_version
 *   status                     = DNA_DOMST_ACTIVE
 *
 * Also appends the height-0 root-history row (upd_hash = the genesis
 * linkage sentinel — no DomainUpdate exists for an activation). Runs
 * INSIDE the caller's transaction. @return 0 / -1 (nothing partial).
 *
 * HF-7 P1c-1: `luh_on` (the ROOTS generation, doms_roots_on) also gives
 * the new head its last_upd_hash = the SAME genesis sentinel (Kurultay #27
 * summary item 7: "genesis sentinel for never-updated / new domains") and
 * stores it with the head, so the height-0 history row it writes below is
 * the head's mirror. Below ROOTS the column stays NULL, as today.
 */
static int head_activate(nodus_witness_t *w, dom_ctx_t *d,
                         uint64_t global_height, int luh_on) {
    if (!d || !d->rt || d->status != DNA_DOMST_ACTIVE) return -1;

    /* S7: the runtime's activation-time state initialization (if any)
     * runs BEFORE the roots are evaluated — deterministic, inside THE
     * transaction, idempotent when the genesis path already ran it.
     * Heads are still never synthesized: this initializes the
     * runtime's OWN domain state, then the ONE constructor below
     * builds the head from it. */
    if (d->rt->state_init &&
        d->rt->state_init(d->rt, (struct nodus_witness *)w,
                          global_height) != 0)
        return -1;

    uint8_t sr[64], chk[64];
    if (d->rt->state_root(d->rt, w, sr) != 0) return -1;
    if (d->rt->payload_root) {
        if (d->rt->payload_root(d->rt, w, chk) != 0) return -1;
    } else {
        memcpy(chk, sr, 64);
    }
    if (memcmp(chk, d->man.genesis_state_root, 64) != 0) {
        QGP_LOG_ERROR(LOG_TAG, "domain %u activation root does not match "
                      "the registry-committed genesis_state_root — "
                      "rejected", d->domain_id);
        return -1;
    }

    memset(&d->head, 0, sizeof(d->head));
    d->head.domain_id = d->domain_id;
    memcpy(d->head.domain_state_root, sr, 64);
    d->head.domain_height = 0;
    d->head.last_updated_global_height = global_height;
    d->head.ruleset_version = d->man.ruleset_version;
    d->head.status = DNA_DOMST_ACTIVE;

    uint8_t sentinel[64];
    if (dna_dupd_prev_genesis(sentinel) != 0) return -1;
    if (luh_on) {
        memcpy(d->luh, sentinel, 64);
        d->luh_state = LUH_OK;
    }
    if (head_store(w, &d->head, luh_on ? sentinel : NULL) != 0) return -1;
    sqlite3_stmt *hs = NULL;
    if (sqlite3_prepare_v2(w->db,
            "INSERT INTO v2_root_history (domain_id, domain_height, "
            "global_height, state_root, upd_hash, ruleset_version, "
            "ruleset_hash) VALUES (?1, 0, ?2, ?3, ?4, ?5, ?6)",
            -1, &hs, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_int64(hs, 1, (sqlite3_int64)d->domain_id);
    sqlite3_bind_int64(hs, 2, (sqlite3_int64)global_height);
    sqlite3_bind_blob(hs, 3, d->head.domain_state_root, 64,
                      SQLITE_TRANSIENT);
    sqlite3_bind_blob(hs, 4, sentinel, 64, SQLITE_TRANSIENT);
    sqlite3_bind_int64(hs, 5, (sqlite3_int64)d->man.ruleset_version);
    sqlite3_bind_blob(hs, 6, d->man.ruleset_hash, 64, SQLITE_TRANSIENT);
    int rc = sqlite3_step(hs);
    sqlite3_finalize(hs);
    if (rc != SQLITE_DONE) return -1;

    d->has_head = 1;
    d->activated = 1;
    return 0;
}

static dom_ctx_t *dom_for(dom_ctx_t *doms, size_t n, uint32_t id) {
    for (size_t i = 0; i < n; i++)
        if (doms[i].domain_id == id) return &doms[i];
    return NULL;
}

/* ── THE block-start execution context (ONE construction) ───────────── */

/*
 * Fill the frozen context from an ALREADY-LOADED domain set.
 *
 * This is THE body. The apply engine calls it with the doms[] it already
 * holds; the public nodus_witness_v2_block_ctx_build below calls it after
 * loading its own. There is deliberately no second implementation, and
 * that is the entire point of the extraction: the propose-time batch
 * check asks this exact question, and a leader whose ruleset table,
 * per-domain unit budgets or price policy differ from the engine's in any
 * detail proposes batches the engine then deterministically rejects — the
 * whole block dies and every client in it gets an error. A scratch global
 * budget alone would NOT do: it omits the per-domain quotas and the
 * SYSTEM-runtime policy, both of which decide admission.
 *
 * NOT consensus-visible: this only MOVES existing engine code. The set of
 * blocks the engine accepts is unchanged, byte for byte.
 *
 * HF-3 (design docs/plans/2026-10-01-hf3-comet-block-bounds-design.md rev
 * 3, D1/D2): `w` and `height` select the HF-3 switch — the committed
 * chain_config param 8 at the height of the block this context judges
 * (tip + 1 on every pre-commit path, the block's own height in
 * FinalizeBlock). It is resolved HERE, once per context, through the one
 * fail-closed reader env_hf3_active, and carried in ctx->hf3_active; when
 * it is 1 the global remainder and every domain slot that takes the
 * NODUS_V2_GLOBAL_UNIT_BUDGET literal (quota_verify_cost 0) are marked
 * unbounded (res_meter.h flags; §0 rules 2-3), while a non-zero quota
 * keeps its real budget (rule 4, decided: it stays a block bound). With
 * no param-8 row every field is what it was before HF-3.
 *
 * @return 0 / -1 chain-state verdict (SYSTEM unusable) / -2 node fault
 *         (including an unreadable or impossible param-8 row — read
 *         FIRST, so this node abstains before judging anything else).
 */
static int env_hf3_active(nodus_witness_t *w, uint64_t height,
                          uint8_t *on, char *reason, size_t reason_size);
static int env_evm_block_gas_limit(nodus_witness_t *w, uint64_t height,
                                   uint64_t *out, char *reason,
                                   size_t reason_size);

static int block_ctx_from_doms(nodus_witness_t *w, uint64_t height,
                               dom_ctx_t *doms, size_t n_dom,
                               nodus_witness_v2_block_ctx_t *ctx) {
    if (!w || !doms || !ctx) return -2;
    memset(ctx, 0, sizeof(*ctx));

    /* HF-3: the switch, once. A read that cannot be answered is a node
     * FAULT (the env_hf2_active discipline) — never "off". */
    {
        char why[192];

        why[0] = '\0';
        if (env_hf3_active(w, height, &ctx->hf3_active, why,
                           sizeof why) != 0) {
            QGP_LOG_ERROR(LOG_TAG, "block context: %s", why);
            memset(ctx, 0, sizeof(*ctx));
            return -2;
        }
    }
    ctx->budget.global_unbounded = ctx->hf3_active;

    /* Contextual ruleset table: one entry per block-entry-ACTIVE,
     * runtime-backed domain, ascending by construction (doms[] is ASC).
     * A leg addressing any OTHER domain dies in the preflight seam
     * (ERR_CTX_MISSING) — the caller cannot widen this table.
     *
     * The engine-owned unit budgets are filled in the SAME walk, so the
     * two arrays can never disagree about which domains exist. Per-domain
     * budget = the committed manifest quota where non-zero (denominated
     * in units — the header's honest label), else the global constant. */
    ctx->budget.global_remaining = NODUS_V2_GLOBAL_UNIT_BUDGET;
    for (size_t i = 0; i < n_dom; i++) {
        if (doms[i].status != DNA_DOMST_ACTIVE || !doms[i].rt) continue;
        if (ctx->n_rulesets >= MAX_DOMS ||
            ctx->budget.n_domains >= DNA_METER_MAX_DOMAINS)
            return -2;                   /* engine bound — resource fault */
        ctx->rulesets[ctx->n_rulesets].domain_id = doms[i].domain_id;
        ctx->rulesets[ctx->n_rulesets].ruleset_version =
            doms[i].man.ruleset_version;
        memcpy(ctx->rulesets[ctx->n_rulesets].ruleset_hash,
               doms[i].man.ruleset_hash, DNA_ENV_RULESET_HASH_LEN);
        ctx->n_rulesets++;
        ctx->budget.dom[ctx->budget.n_domains].domain_id = doms[i].domain_id;
        ctx->budget.dom[ctx->budget.n_domains].remaining_units =
            doms[i].man.quota_verify_cost != 0
                ? (uint64_t)doms[i].man.quota_verify_cost
                : (uint64_t)NODUS_V2_GLOBAL_UNIT_BUDGET;
        /* HF-3 rule 3: the literal fallback is no bound from the HF-3
         * height (the remainder value stays and is simply not read —
         * res_meter.h); a non-zero committed quota stays one (rule 4). */
        ctx->budget.dom[ctx->budget.n_domains].unbounded =
            (ctx->hf3_active && doms[i].man.quota_verify_cost == 0) ? 1u
                                                                    : 0u;
        ctx->budget.n_domains++;
        /* Nodus EVM: the ONE ABI-2 (EVM) domain — the streamed leg and the
         * block gas sum key on it; a second would be a compiled table
         * this engine cannot meter (one streamed leg per envelope) */
        if (doms[i].rt->runtime_abi == NODUS_DOMAIN_RUNTIME_ABI_V2) {
            if (ctx->evm_active) return -2;
            ctx->evm_active = 1;
            ctx->evm_domain_id = doms[i].domain_id;
        }
    }
    /* Nodus EVM: the block gas limit at this height — read ONLY while the EVM
     * domain is ACTIVE, so a context built on any chain before the EVM
     * edge reads nothing it did not read before */
    if (ctx->evm_active) {
        char why[192];
        why[0] = '\0';
        if (env_evm_block_gas_limit(w, height, &ctx->evm_block_gas_limit,
                                    why, sizeof why) != 0) {
            QGP_LOG_ERROR(LOG_TAG, "block context: %s", why);
            memset(ctx, 0, sizeof(*ctx));
            return -2;
        }
    }

    /* THE block metering policy: the resolved SYSTEM runtime's compiled
     * policy, verified against BOTH its seal and the descriptor-
     * committed identity digest. SYSTEM is the mandatory protocol
     * domain (genesis enforces it ACTIVE), so a block on a chain whose
     * SYSTEM is not executable is unappliable. A missing, unsealed,
     * mutated or digest-mismatched policy is a BROKEN COMPILED TABLE on
     * this node — a fault: this node must not vote, and it must
     * certainly not improvise a price table. */
    {
        dom_ctx_t *sys = dom_for(doms, n_dom, DNA_DOMAIN_SYSTEM);
        if (!sys || sys->status != DNA_DOMST_ACTIVE || !sys->rt)
            return -1;   /* chain state: SYSTEM not ACTIVE/backed        */
        uint8_t zero[DNA_DOM_HASH_LEN] = { 0 };
        uint8_t pd[64];
        if (!sys->rt->meter_policy ||
            memcmp(sys->rt->descriptor.meter_policy_digest, zero,
                   DNA_DOM_HASH_LEN) == 0 ||
            dna_meter_policy_check(sys->rt->meter_policy) != 0 ||
            dna_meter_policy_digest(sys->rt->meter_policy, pd) != 0 ||
            memcmp(pd, sys->rt->descriptor.meter_policy_digest, 64) != 0)
            return -2;
        ctx->policy = sys->rt->meter_policy;
        /* HF-7 P1c-2: the block-start generation, from the SAME resolved
         * SYSTEM runtime (nodus_witness_v2_env.h `generation`). */
        ctx->generation = sys->rt->generation;
    }

    return 0;
}

/* Contract: nodus_witness_v2_env.h. */
int nodus_witness_v2_block_ctx_build(nodus_witness_t *w, uint64_t height,
                                     nodus_witness_v2_block_ctx_t *ctx) {
    if (!w || !w->db || !ctx) return -2;
    memset(ctx, 0, sizeof(*ctx));

    /* MAX_DOMS × dom_ctx_t is multi-KB — heap, exactly as the engine's
     * own block-start load does it. */
    dom_ctx_t *doms = calloc(MAX_DOMS, sizeof(*doms));
    if (!doms) return -2;
    size_t n_dom = 0;
    /* strict_active=1 — the SAME preconditions the engine demands before
     * it will apply anything (every ACTIVE domain resolves to exactly one
     * runtime and has exactly one persisted head). A node that cannot
     * execute an ACTIVE domain has no business judging a batch against
     * it either, so an unmet precondition is a node FAULT here, never a
     * verdict about the batch. */
    int rc = (doms_load(w, doms, &n_dom, /*strict_active=*/1) != 0)
                 ? -2
                 : block_ctx_from_doms(w, height, doms, n_dom, ctx);
    doms_free(doms);
    if (rc != 0) memset(ctx, 0, sizeof(*ctx));
    return rc;
}

/* ── V2 genesis ─────────────────────────────────────────────────────────
 * tokenomics-v3 P4 (OBLIGATION atlas-dec-71525f3b): the version-2 engine
 * genesis (nodus_witness_v2_genesis / nodus_witness_v2_genesis_ex — a
 * height-0 v2_blocks row with a derived dna_bh2 genesis BlockID, schema
 * S9-S12) is DELETED with the legacy block lane that consumed it. The
 * one genesis is nodus_witness_v2_genesis_cmt, at the end of this file. */

/* ── Apply ──────────────────────────────────────────────────────────── */

/* ── WHY the engine refused: the diagnostic reason channel ────────────
 * Contract, in full, at nodus_v2_block_t.out_reason. The three rules
 * that matter while reading the code below:
 *
 *   1. NO VERDICT MOVES. Every macro here only writes characters into
 *      blk->out_reason. Not one of them returns, jumps, or evaluates a
 *      condition that a return depends on — the `goto`s and `return`s
 *      around them are exactly the ones that were there before, which is
 *      why they were deliberately left VISIBLE at every site instead of
 *      being folded into the reason macro. A reviewer can diff the set
 *      of `goto fail` / `goto fail_fault` / `return` statements and see
 *      that it is unchanged.
 *   2. THE CLASS TAG IS MECHANICAL. V2AP_VERDICT / V2AP_FAULT /
 *      V2AP_DEFER stamp the prefix; a site never types it. The macro
 *      used is paired with the exit taken, so a -2 exit cannot be
 *      labelled a verdict by a typo.
 *   3. ASCII AND BOUNDED. Format strings are engine literals. The only
 *      substitutions are integers, v2ap_hex8 output, and string literals
 *      the ENGINE picks (a ternary between two fixed phrases, or a
 *      stringified fault-point name). No block-, peer- or
 *      runtime-carried text is ever interpolated, so nothing an attacker
 *      controls reaches a log line as characters.
 */

/** Write one class-tagged refusal reason. Truncation is silent — a
 *  clipped diagnostic is strictly better than a branch on a length. */
__attribute__((format(printf, 4, 5)))
static void v2ap_reason(char *buf, size_t sz, const char *cls,
                        const char *fmt, ...) {
    if (!buf || sz == 0) return;
    int n = snprintf(buf, sz, "%s", cls);
    if (n < 0) { buf[0] = '\0'; return; }
    if ((size_t)n >= sz) return;             /* clipped at the tag alone */
    va_list ap;
    va_start(ap, fmt);
    (void)vsnprintf(buf + n, sz - (size_t)n, fmt, ap);
    va_end(ap);
}

/** The first 8 bytes of a 64-byte root/id as lowercase ASCII hex — just
 *  enough to tell two roots apart in a log without printing 128 chars.
 *  ASCII by construction, so interpolating it keeps the ASCII rule. */
static const char *v2ap_hex8(const uint8_t *b, char out[17]) {
    static const char hx[] = "0123456789abcdef";
    for (int i = 0; i < 8; i++) {
        out[i * 2]     = hx[(b[i] >> 4) & 0x0F];
        out[i * 2 + 1] = hx[b[i] & 0x0F];
    }
    out[16] = '\0';
    return out;
}

/* Inside nodus_witness_v2_apply_block, where `blk` is the writable
 * block. */
#define V2AP_VERDICT(...) \
    v2ap_reason(blk->out_reason, sizeof blk->out_reason, "VERDICT: ", \
                __VA_ARGS__)
#define V2AP_FAULT(...) \
    v2ap_reason(blk->out_reason, sizeof blk->out_reason, "FAULT: ", \
                __VA_ARGS__)
#define V2AP_DEFER(...) \
    v2ap_reason(blk->out_reason, sizeof blk->out_reason, "DEFER: ", \
                __VA_ARGS__)

/* Inside exec_one_env, where `blk` is const and the buffer arrives as
 * the (reason, reason_size) pair the caller aimed at blk->out_reason. */
#define V2AP_ENV_VERDICT(...) \
    v2ap_reason(reason, reason_size, "VERDICT: ", __VA_ARGS__)
#define V2AP_ENV_FAULT(...) \
    v2ap_reason(reason, reason_size, "FAULT: ", __VA_ARGS__)

/* Final pre-testnet wipe W-C (decision 2026-09-28-token-create-fee-
 * governance.md): the token-creation fee the CORE TOKEN_CREATE exec
 * enforces — the COMMITTED chain_config param 6 (TOKEN_CREATE_FEE_RAW)
 * active at `height`, the compiled NODUS_W_TOKEN_CREATE_FEE when no row is
 * active. The SAME read discipline as env_gas_price_check: the one
 * three-valued accessor over committed rows (cache ≡ DB), and a read that
 * cannot be answered is a node FAULT, never a default — a guessed fee
 * would let two nodes judge one TOKEN_CREATE differently. Filled into
 * every exec context the engine builds (env_authorize_legs, exec_one_env)
 * so the pure hooks never touch the database. `height` is the block being
 * applied — tip + 1 on the CheckTx dry run, which builds its block the
 * same way — so CheckTx and FinalizeBlock read the same row.
 * @return 0 (value in *out) / -2 fault (reason written). */
static int env_token_create_fee(nodus_witness_t *w, uint64_t height,
                                uint64_t *out,
                                char *reason, size_t reason_size)
{
    if (nodus_chain_config_get_u64(
            w, (uint8_t)DNAC_CFG_TOKEN_CREATE_FEE_RAW, height,
            NODUS_W_TOKEN_CREATE_FEE, out) < 0) {
        V2AP_ENV_FAULT("token-create fee: TOKEN_CREATE_FEE_RAW at height "
                       "%llu is unreadable on this node - refusing to "
                       "judge a TOKEN_CREATE against a guessed fee",
                       (unsigned long long)height);
        return -2;
    }
    return 0;
}

/* HF-2 (design docs/plans/2026-09-30-gov-weight-netzero-design.md rev 2;
 * decision 2026-09-30-governance-stake-weight-and-power-cap.md): is the
 * second height-activated hard fork ON at `height`? The COMMITTED
 * chain_config param 7 (HF2_ACTIVE) through the same three-valued
 * accessor and the same read discipline as env_token_create_fee: a read
 * that cannot be answered is a node FAULT, never a default — a guessed
 * answer would let two nodes judge one approval set, or one block, by
 * different rules. No active row = OFF (the default 0), which is what
 * keeps a chain without the vote byte-identical to the pre-HF-2 binary.
 * The only value a committed row can hold is DNAC_CFG_HF2_ACTIVE_ON (the
 * scalar rules refuse every other); any other stored value is this
 * node's storage disagreeing with every writer, so it is a FAULT too.
 * `height` is the block being applied — tip + 1 on the CheckTx dry run —
 * so CheckTx and FinalizeBlock read the same row.
 * @return 0 (*on = 0/1) / -2 fault (reason written). */
static int env_hf2_active(nodus_witness_t *w, uint64_t height,
                          uint8_t *on, char *reason, size_t reason_size)
{
    uint64_t v = 0;

    if (nodus_chain_config_get_u64(w, (uint8_t)DNAC_CFG_HF2_ACTIVE, height,
                                   0ULL, &v) < 0) {
        V2AP_ENV_FAULT("HF-2: HF2_ACTIVE at height %llu is unreadable on "
                       "this node - refusing to judge under a guessed "
                       "rule set", (unsigned long long)height);
        return -2;
    }
    if (v != 0ULL && v != DNAC_CFG_HF2_ACTIVE_ON) {
        V2AP_ENV_FAULT("HF-2: HF2_ACTIVE at height %llu reads %llu, a value "
                       "no committed row can hold - this node's "
                       "chain_config storage is inconsistent",
                       (unsigned long long)height, (unsigned long long)v);
        return -2;
    }
    *on = (v == DNAC_CFG_HF2_ACTIVE_ON) ? 1u : 0u;
    return 0;
}

/* HF-8 (design docs/plans/2026-10-07-delegate-name-required-design.md rev
 * 2 §1; Kurultay #11): does "delegation requires an on-chain name" hold
 * at `height`? The env_hf2_active shape above, statement for statement,
 * over chain_config param 17 (DELEGATE_NAME_REQUIRED): the one
 * three-valued accessor over committed rows, an unanswerable read is a
 * node FAULT, never a default; no active row = OFF (keeps a chain
 * without the vote byte-identical to the pre-HF-8 binary — the CORE
 * SYSFUND hooks plan and charge no extra read); a stored value other
 * than 0/1 is this node's storage disagreeing with every writer (the
 * scalar rules admit only DNAC_CFG_DELEGATE_NAME_REQUIRED_ON), a FAULT
 * too. `height` is the block being applied — tip + 1 on the CheckTx dry
 * run — so CheckTx and FinalizeBlock read the same row. UNMETERED (no
 * mediated read). Filled into every ctx the engine builds (exec_one_env
 * and env_authorize_legs). @return 0 (*on = 0/1) / -2 fault. */
static int env_delegate_name_required(nodus_witness_t *w, uint64_t height,
                                      uint8_t *on, char *reason,
                                      size_t reason_size)
{
    uint64_t v = 0;

    if (nodus_chain_config_get_u64(w,
                                   (uint8_t)DNAC_CFG_DELEGATE_NAME_REQUIRED,
                                   height, 0ULL, &v) < 0) {
        V2AP_ENV_FAULT("HF-8: DELEGATE_NAME_REQUIRED at height %llu is "
                       "unreadable on this node - refusing to judge under "
                       "a guessed rule set", (unsigned long long)height);
        return -2;
    }
    if (v != 0ULL && v != DNAC_CFG_DELEGATE_NAME_REQUIRED_ON) {
        V2AP_ENV_FAULT("HF-8: DELEGATE_NAME_REQUIRED at height %llu reads "
                       "%llu, a value no committed row can hold - this "
                       "node's chain_config storage is inconsistent",
                       (unsigned long long)height, (unsigned long long)v);
        return -2;
    }
    *on = (v == DNAC_CFG_DELEGATE_NAME_REQUIRED_ON) ? 1u : 0u;
    return 0;
}

/* HF-3 (design docs/plans/2026-10-01-hf3-comet-block-bounds-design.md rev
 * 3; decision 2026-10-01-hf3-comet-only-block-bounds.md): is the third
 * height-activated hard fork ON at `height`? The env_hf2_active shape
 * above, statement for statement, over chain_config param 8
 * (HF3_ACTIVE): the one three-valued accessor over committed rows, an
 * unanswerable read is a node FAULT, never a default; no active row = OFF
 * (keeps a chain without the vote byte-identical to the pre-HF-3 binary);
 * a stored value other than 0/1 is this node's storage disagreeing with
 * every writer (the scalar rules admit only DNAC_CFG_HF3_ACTIVE_ON), a
 * FAULT too. ONE caller: block_ctx_from_doms, which resolves the switch
 * once per block-start context (D2) at the height that context judges.
 * @return 0 (*on = 0/1) / -2 fault (reason written). */
static int env_hf3_active(nodus_witness_t *w, uint64_t height,
                          uint8_t *on, char *reason, size_t reason_size)
{
    uint64_t v = 0;

    if (nodus_chain_config_get_u64(w, (uint8_t)DNAC_CFG_HF3_ACTIVE, height,
                                   0ULL, &v) < 0) {
        V2AP_ENV_FAULT("HF-3: HF3_ACTIVE at height %llu is unreadable on "
                       "this node - refusing to judge under a guessed "
                       "rule set", (unsigned long long)height);
        return -2;
    }
    if (v != 0ULL && v != DNAC_CFG_HF3_ACTIVE_ON) {
        V2AP_ENV_FAULT("HF-3: HF3_ACTIVE at height %llu reads %llu, a value "
                       "no committed row can hold - this node's "
                       "chain_config storage is inconsistent",
                       (unsigned long long)height, (unsigned long long)v);
        return -2;
    }
    *on = (v == DNAC_CFG_HF3_ACTIVE_ON) ? 1u : 0u;
    return 0;
}

/* HF-4 (design docs/plans/2026-10-02-onchain-names-design.md rev 4 §1.2
 * rule (a)): has ANY chain_config param-9 (RULESET_GEN2) row been
 * committed — at any effective height? The one three-valued accessor at
 * current_block INT64_MAX: every committed effective_block is <=
 * INT64_MAX (the scalar rules' int64 bound), the cache path compares
 * `effective_block <= current_block` and the DB path binds the value as
 * an int64 — UINT64_MAX would bind as -1 and find nothing. An
 * unanswerable read is a node FAULT, never "no row". Read by the engine
 * (UNMETERED — not a mediated read) into ctx.ruleset_gen2_voted on every
 * ctx it builds, once per item, so a row an EARLIER item of the same
 * block wrote counts (the CHAIN_CONFIG adapter's mutate drops the lookup
 * cache, nodus_witness_rt_native.c). @return 0 (*voted = 0/1) / -2. */
static int env_ruleset_gen2_voted(nodus_witness_t *w, uint8_t *voted,
                                  char *reason, size_t reason_size)
{
    uint64_t v = 0;
    int rc = nodus_chain_config_get_u64(w, (uint8_t)DNAC_CFG_RULESET_GEN2,
                                        (uint64_t)INT64_MAX, 0ULL, &v);

    if (rc < 0) {
        V2AP_ENV_FAULT("%s", "HF-4: the RULESET_GEN2 history is unreadable "
                       "on this node - refusing to judge a vote's single-"
                       "use rule against a guess");
        return -2;
    }
    *voted = (rc == 0) ? 1u : 0u;
    return 0;
}

/* Has ANY chain_config param-16 (RULESET_GEN_STORAGE — RETIRED by HF-6
 * slice 8c) row been committed, at any effective height?
 * env_ruleset_gen2_voted's contract verbatim (the INT64_MAX
 * current_block, the three-valued accessor, a read fault = node FAULT,
 * UNMETERED, once per item) — into ctx.ruleset_gen_storage_voted. No new
 * param-16 row can be committed since 8c (the scalar rules refuse the
 * id); one committed before refuses every param-18 vote (design docs/
 * plans/2026-10-03-hf5-validator-owner-stake-design.md rev 6 §8, the
 * param-18 stateful rule (a') — "a read fault is distinct from absence").
 * @return 0 (*voted = 0/1) / -2. */
static int env_ruleset_gen_storage_voted(nodus_witness_t *w, uint8_t *voted,
                                         char *reason, size_t reason_size)
{
    uint64_t v = 0;
    int rc = nodus_chain_config_get_u64(w,
                                        (uint8_t)DNAC_CFG_RULESET_GEN_STORAGE,
                                        (uint64_t)INT64_MAX, 0ULL, &v);

    if (rc < 0) {
        V2AP_ENV_FAULT("%s", "HF-6: the RULESET_GEN_STORAGE (retired param "
                       "16) history is unreadable on this node - refusing "
                       "to judge the generation-4 vote against a guess");
        return -2;
    }
    *voted = (rc == 0) ? 1u : 0u;
    return 0;
}

/* HF-6 (design docs/plans/2026-10-03-hf5-validator-owner-stake-design.md
 * rev 6 §8): has ANY chain_config param-18 (RULESET_GEN_ROLES) row been
 * committed, at any effective height? env_ruleset_gen2_voted's contract
 * verbatim — into ctx.ruleset_gen_roles_voted, the param-18 single-use
 * rule (a). @return 0 (*voted = 0/1) / -2. */
static int env_ruleset_gen_roles_voted(nodus_witness_t *w, uint8_t *voted,
                                       char *reason, size_t reason_size)
{
    uint64_t v = 0;
    int rc = nodus_chain_config_get_u64(w,
                                        (uint8_t)DNAC_CFG_RULESET_GEN_ROLES,
                                        (uint64_t)INT64_MAX, 0ULL, &v);

    if (rc < 0) {
        V2AP_ENV_FAULT("%s", "HF-6: the RULESET_GEN_ROLES history is "
                       "unreadable on this node - refusing to judge a "
                       "vote's single-use rule against a guess");
        return -2;
    }
    *voted = (rc == 0) ? 1u : 0u;
    return 0;
}

/* HF-7 (design docs/plans/2026-09-11-nodus-ledger-snapshot-design.md
 * §10.2 item 1 "Stateful vote rules as param 18"): has ANY chain_config
 * param-22 (RULESET_GEN_ROOTS) row been committed, at any effective
 * height? env_ruleset_gen2_voted's contract verbatim — into
 * ctx.ruleset_gen_roots_voted, the param-22 single-use rule (a): a second
 * row whose A'-1 edge found the registry already at generation 5 would
 * FAULT every node there. @return 0 (*voted = 0/1) / -2. */
static int env_ruleset_gen_roots_voted(nodus_witness_t *w, uint8_t *voted,
                                       char *reason, size_t reason_size)
{
    uint64_t v = 0;
    int rc = nodus_chain_config_get_u64(w,
                                        (uint8_t)DNAC_CFG_RULESET_GEN_ROOTS,
                                        (uint64_t)INT64_MAX, 0ULL, &v);

    if (rc < 0) {
        V2AP_ENV_FAULT("%s", "HF-7: the RULESET_GEN_ROOTS history is "
                       "unreadable on this node - refusing to judge a "
                       "vote's single-use rule against a guess");
        return -2;
    }
    *voted = (rc == 0) ? 1u : 0u;
    return 0;
}

/* HF-9 (plan docs/plans/approved/2026-11-04-hf9.md §7.1, "rules copied
 * from param 22"): has ANY chain_config param-24 (RULESET_GEN_TRIE) row
 * been committed, at any effective height? env_ruleset_gen_roots_voted's
 * contract verbatim — into ctx.ruleset_gen_trie_voted, the param-24
 * single-use rule (a): a second row whose A'-1 edge found the registry
 * already at generation 6 would FAULT every node there.
 * @return 0 (*voted = 0/1) / -2. */
static int env_ruleset_gen_trie_voted(nodus_witness_t *w, uint8_t *voted,
                                      char *reason, size_t reason_size)
{
    uint64_t v = 0;
    int rc = nodus_chain_config_get_u64(w,
                                        (uint8_t)DNAC_CFG_RULESET_GEN_TRIE,
                                        (uint64_t)INT64_MAX, 0ULL, &v);

    if (rc < 0) {
        V2AP_ENV_FAULT("%s", "HF-9: the RULESET_GEN_TRIE history is "
                       "unreadable on this node - refusing to judge a "
                       "vote's single-use rule against a guess");
        return -2;
    }
    *voted = (rc == 0) ? 1u : 0u;
    return 0;
}

/* HF-10 (plan docs/plans/approved/2026-12-04-hf10.md §4.1, "single use"):
 * has ANY chain_config param-26 (RULESET_GEN_SLASH) row been committed, at
 * any effective height? env_ruleset_gen_trie_voted's contract verbatim —
 * into ctx.ruleset_gen_slash_voted, the param-26 single-use rule (a).
 * @return 0 (*voted = 0/1) / -2. */
static int env_ruleset_gen_slash_voted(nodus_witness_t *w, uint8_t *voted,
                                       char *reason, size_t reason_size)
{
    uint64_t v = 0;
    int rc = nodus_chain_config_get_u64(w,
                                        (uint8_t)DNAC_CFG_RULESET_GEN_SLASH,
                                        (uint64_t)INT64_MAX, 0ULL, &v);

    if (rc < 0) {
        V2AP_ENV_FAULT("%s", "HF-10: the RULESET_GEN_SLASH history is "
                       "unreadable on this node - refusing to judge a "
                       "vote's single-use rule against a guess");
        return -2;
    }
    *voted = (rc == 0) ? 1u : 0u;
    return 0;
}

/* HF-11 (plan docs/plans/approved/2026-12-09-hf11.md §2.4, "single use"):
 * has ANY chain_config param-27 (RULESET_GEN_GOV) row been committed, at
 * any effective height? env_ruleset_gen_slash_voted's contract verbatim —
 * into ctx.ruleset_gen_gov_voted, the param-27 single-use rule (a).
 * @return 0 (*voted = 0/1) / -2. */
static int env_ruleset_gen_gov_voted(nodus_witness_t *w, uint8_t *voted,
                                     char *reason, size_t reason_size)
{
    uint64_t v = 0;
    int rc = nodus_chain_config_get_u64(w,
                                        (uint8_t)DNAC_CFG_RULESET_GEN_GOV,
                                        (uint64_t)INT64_MAX, 0ULL, &v);

    if (rc < 0) {
        V2AP_ENV_FAULT("%s", "HF-11: the RULESET_GEN_GOV history is "
                       "unreadable on this node - refusing to judge a "
                       "vote's single-use rule against a guess");
        return -2;
    }
    *voted = (rc == 0) ? 1u : 0u;
    return 0;
}

/* HF-11 (plan §2.5 step 5): the effective height A(HF-11) of the committed
 * param-27 row, into ctx.gov_activation_height — the transition clock of
 * the committee-approved CHAIN_CONFIG path. 0 while no param-27 row exists
 * (`gov_voted` = the answer of env_ruleset_gen_gov_voted, so a chain that
 * never voted HF-11 pays no extra read). An unreadable row is a node
 * FAULT, never a default: a node must not judge the transition on a guess.
 * @return 0 / -2. */
static int env_gov_activation(nodus_witness_t *w, uint8_t gov_voted,
                              uint64_t *activation, char *reason,
                              size_t reason_size)
{
    *activation = 0;
    if (!gov_voted) return 0;
    uint64_t a = 0;
    int rc = nodus_chain_config_gov_activation(w, &a);

    if (rc < 0) {
        V2AP_ENV_FAULT("%s", "HF-11: the RULESET_GEN_GOV row is unreadable "
                       "on this node - refusing to judge the CHAIN_CONFIG "
                       "transition against a guess");
        return -2;
    }
    if (rc == 0) *activation = a;
    return 0;
}

/* Storage-offline rule (plan docs/plans/approved/2026-12-25-storage-
 * offline.md §5.6): is setting 28 DEFINED at `height`, the height of the
 * block that is judged (never height + 1)? nodus_chain_config_storage_limit_
 * defined's contract; an unreadable row is a node FAULT, never "undefined"
 * and never "defined". Read only from generation 8 (`generation`, the
 * block-START generation): below it the vote mechanism does not exist and
 * nodus_cc_id_defined_at ignores the fact, so no extra read is paid there.
 * @return 0 (*defined = 0/1) / -2. */
static int env_storage_limit_defined(nodus_witness_t *w, uint32_t generation,
                                     uint64_t height, uint8_t *defined,
                                     char *reason, size_t reason_size)
{
    *defined = 0;
    if (generation < NODUS_RT_GEN_GOV) return 0;
    if (nodus_chain_config_storage_limit_defined(w, height, defined) != 0) {
        *defined = 0;
        V2AP_ENV_FAULT("%s", "storage-offline: the STORAGE_FAIL_LIMIT "
                       "history is unreadable on this node - refusing to "
                       "judge a vote on setting 28 against a guess");
        return -2;
    }
    return 0;
}

/* HF-4 (design docs/plans/2026-10-02-onchain-names-design.md rev 4 §2
 * Price): the four NAME_REGISTER price tiers at `height` — chain_config
 * params 10..13 (NAME_PRICE_3P..6P), each the committed row active at
 * `height` or the compiled DNAC_NAME_PRICE_*_DEFAULT (no genesis row on
 * the testnet chain — the design's stated deviation). The
 * env_token_create_fee discipline: the one three-valued accessor, and an
 * unanswerable read is a node FAULT, never a default. A stored value
 * outside the votable range is this node's storage disagreeing with every
 * writer (the scalar rules admit only [10^8, 10^15]) — a FAULT too.
 * Filled into every exec ctx (both sites) so the pure CORE hook never
 * touches the database. @return 0 / -2 (reason written). */
static int env_name_prices(nodus_witness_t *w, uint64_t height,
                           uint64_t out[4], char *reason,
                           size_t reason_size)
{
    static const uint8_t ids[4] = {
        (uint8_t)DNAC_CFG_NAME_PRICE_3P, (uint8_t)DNAC_CFG_NAME_PRICE_4P,
        (uint8_t)DNAC_CFG_NAME_PRICE_5P, (uint8_t)DNAC_CFG_NAME_PRICE_6P };
    static const uint64_t dflt[4] = {
        DNAC_NAME_PRICE_3P_DEFAULT, DNAC_NAME_PRICE_4P_DEFAULT,
        DNAC_NAME_PRICE_5P_DEFAULT, DNAC_NAME_PRICE_6P_DEFAULT };

    for (int k = 0; k < 4; k++) {
        if (nodus_chain_config_get_u64(w, ids[k], height, dflt[k],
                                       &out[k]) < 0) {
            V2AP_ENV_FAULT("HF-4: NAME_PRICE param %u at height %llu is "
                           "unreadable on this node - refusing to judge a "
                           "registration against a guessed price",
                           (unsigned)ids[k], (unsigned long long)height);
            return -2;
        }
        if (out[k] < DNAC_CFG_MIN_NAME_PRICE ||
            out[k] > DNAC_CFG_MAX_NAME_PRICE) {
            V2AP_ENV_FAULT("HF-4: NAME_PRICE param %u at height %llu reads "
                           "%llu, a value no committed row can hold",
                           (unsigned)ids[k], (unsigned long long)height,
                           (unsigned long long)out[k]);
            return -2;
        }
    }
    return 0;
}

/* HF-6 slice 8a (design docs/plans/2026-10-03-hf5-validator-owner-stake-
 * design.md rev 6 §1.5, §8; Kurultay #14 K9): the generation-4 STAKE bond
 * floor at `height` — chain_config param 19 (STAKE_MIN), the committed row
 * active at `height` or the compiled DNAC_HF6_STAKE_MIN_DEFAULT. The
 * env_name_prices discipline: the one three-valued accessor; an
 * unanswerable read is a node FAULT, never a default; a stored value
 * outside the votable range [DNAC_HF6_STAKE_MIN_MIN, INT64_MAX] is this
 * node's storage disagreeing with every writer (the scalar rule — the
 * SAME constant pair — admits nothing else), a FAULT too. A value above
 * INT64_MAX is what a NEGATIVE stored int64 reads back as. UNMETERED;
 * filled into every ctx the engine builds (exec_one_env,
 * env_authorize_legs) so the pure STAKE hook never touches the database.
 * `height` is the block being applied — tip + 1 on the CheckTx dry run —
 * so CheckTx and FinalizeBlock read the same row. @return 0 / -2. */
static int env_stake_min(nodus_witness_t *w, uint64_t height,
                         uint64_t *out, char *reason, size_t reason_size)
{
    if (nodus_chain_config_get_u64(w, (uint8_t)DNAC_CFG_STAKE_MIN, height,
                                   (uint64_t)DNAC_HF6_STAKE_MIN_DEFAULT,
                                   out) < 0) {
        V2AP_ENV_FAULT("HF-6: STAKE_MIN at height %llu is unreadable on "
                       "this node - refusing to judge a STAKE against a "
                       "guessed bond floor", (unsigned long long)height);
        return -2;
    }
    if (*out < (uint64_t)DNAC_HF6_STAKE_MIN_MIN ||
        *out > (uint64_t)INT64_MAX) {
        V2AP_ENV_FAULT("HF-6: STAKE_MIN at height %llu reads %llu, a value "
                       "no committed row can hold - this node's "
                       "chain_config storage is inconsistent",
                       (unsigned long long)height,
                       (unsigned long long)*out);
        return -2;
    }
    return 0;
}

/* HF-6 slice 8a (design rev 6 §11.3, §8; Kurultay #16 khan decision 3):
 * the EXACT storage registration bond at `height` — chain_config param 21
 * (STORAGE_BOND), the committed row active at `height` or the compiled
 * DNAC_HF6_STORAGE_BOND_DEFAULT. The env_stake_min contract above
 * statement for statement, over the range [DNAC_HF6_STORAGE_BOND_MIN,
 * DNAC_HF6_STORAGE_BOND_MAX] (the scalar rule's pair). @return 0 / -2. */
static int env_storage_bond(nodus_witness_t *w, uint64_t height,
                            uint64_t *out, char *reason, size_t reason_size)
{
    if (nodus_chain_config_get_u64(w, (uint8_t)DNAC_CFG_STORAGE_BOND, height,
                                   (uint64_t)DNAC_HF6_STORAGE_BOND_DEFAULT,
                                   out) < 0) {
        V2AP_ENV_FAULT("HF-6: STORAGE_BOND at height %llu is unreadable on "
                       "this node - refusing to judge a STORAGE_REGISTER "
                       "against a guessed bond",
                       (unsigned long long)height);
        return -2;
    }
    if (*out < (uint64_t)DNAC_HF6_STORAGE_BOND_MIN ||
        *out > (uint64_t)DNAC_HF6_STORAGE_BOND_MAX) {
        V2AP_ENV_FAULT("HF-6: STORAGE_BOND at height %llu reads %llu, a "
                       "value no committed row can hold - this node's "
                       "chain_config storage is inconsistent",
                       (unsigned long long)height,
                       (unsigned long long)*out);
        return -2;
    }
    return 0;
}

/* Nodus EVM (design docs/plans/2026-10-04-nodus-evm-chain-integration-design.md
 * rev 3 §8-§10): the EVM block gas limit in force at `height` — chain_config
 * param 15 (EVM_BLOCK_GAS_LIMIT), or the compiled
 * DNAC_EVM_BLOCK_GAS_LIMIT_DEFAULT when no row is active. The
 * env_token_create_fee discipline: an unreadable row, or a stored value
 * outside the votable range (no committed row can hold one), is a node
 * FAULT, never a default. @return 0 / -2 (reason written). */
static int env_evm_block_gas_limit(nodus_witness_t *w, uint64_t height,
                                   uint64_t *out, char *reason,
                                   size_t reason_size)
{
    if (nodus_chain_config_get_u64(w, (uint8_t)DNAC_CFG_EVM_BLOCK_GAS_LIMIT,
                                   height, DNAC_EVM_BLOCK_GAS_LIMIT_DEFAULT,
                                   out) < 0) {
        V2AP_ENV_FAULT("Nodus EVM: EVM_BLOCK_GAS_LIMIT at height %llu is "
                       "unreadable on this node",
                       (unsigned long long)height);
        return -2;
    }
    if (*out < DNAC_CFG_MIN_EVM_BLOCK_GAS ||
        *out > DNAC_CFG_MAX_EVM_BLOCK_GAS) {
        V2AP_ENV_FAULT("Nodus EVM: EVM_BLOCK_GAS_LIMIT at height %llu reads %llu, "
                       "a value no committed row can hold",
                       (unsigned long long)height,
                       (unsigned long long)*out);
        return -2;
    }
    return 0;
}

/* Nodus EVM — the engine facts of the EVM_ACTIVE vote's stateful rules
 * (runtime.h nodus_rt_exec_ctx_t hf3_active / gas_price_on /
 * evm_active_voted) and the EVM block gas limit, filled on EVERY ctx the
 * engine builds (both sites — the HF-4 discipline: a hook never sees a
 * ctx whose engine facts are partly zero). UNMETERED: none is a mediated
 * read, so no committed block's gas_used moves. Every unreadable answer
 * is a node FAULT. "Any param-14 row" is read at INT64_MAX (the
 * env_ruleset_gen2_voted reasoning). @return 0 / -2. */
static int env_evm_facts(nodus_witness_t *w, uint64_t height,
                         nodus_rt_exec_ctx_t *ctx, char *reason,
                         size_t reason_size)
{
    uint64_t price = 0, v14 = 0, v23 = 0;
    int      r14, r23;

    if (env_hf3_active(w, height, &ctx->hf3_active, reason,
                       reason_size) != 0)
        return -2;
    if (nodus_witness_v2_gas_price_at(w, height, &price, reason,
                                      reason_size) != 0)
        return -2;
    ctx->gas_price_on = (price != 0) ? 1u : 0u;
    r14 = nodus_chain_config_get_u64(w, (uint8_t)DNAC_CFG_EVM_ACTIVE,
                                     (uint64_t)INT64_MAX, 0ULL, &v14);
    if (r14 < 0) {
        V2AP_ENV_FAULT("%s", "Nodus EVM: the EVM_ACTIVE history is unreadable on "
                       "this node - refusing to judge a vote's single-use "
                       "rule against a guess");
        return -2;
    }
    ctx->evm_active_voted = (r14 == 0) ? 1u : 0u;
    /* ML-DSA-87 precompile (decision 2026-10-21-mldsa87-evm-precompile.md,
     * Route B): the switch at `height` through THE one reader
     * (nodus_witness_rt_evm.h nodus_rt_evm_mldsa_active_at — the RPC
     * simulation calls it too), and "any param-23 row" at INT64_MAX for
     * the single-use rule. Unreadable = FAULT like every fact here. */
    if (nodus_rt_evm_mldsa_active_at(w, height, &ctx->mldsa_active) != 0) {
        V2AP_ENV_FAULT("ML-DSA-87 precompile: MLDSA_ACTIVE at height %llu "
                       "is unreadable or holds a value no committed row "
                       "can hold on this node - refusing to judge under a "
                       "guessed rule set", (unsigned long long)height);
        return -2;
    }
    r23 = nodus_chain_config_get_u64(w, (uint8_t)DNAC_CFG_MLDSA_ACTIVE,
                                     (uint64_t)INT64_MAX, 0ULL, &v23);
    if (r23 < 0) {
        V2AP_ENV_FAULT("%s", "ML-DSA-87 precompile: the MLDSA_ACTIVE history "
                       "is unreadable on this node - refusing to judge a "
                       "vote's single-use rule against a guess");
        return -2;
    }
    ctx->mldsa_active_voted = (r23 == 0) ? 1u : 0u;
    /* red-team 1 F5: the chain's first height — the once-per-open cache
     * (nodus_witness.h v2_initial_height) on every gate-accepted handle,
     * so no per-item document read there; the same function derives it
     * from the document on a handle without the cache. Unreadable = FAULT
     * like every fact here. */
    if (nodus_witness_v2_chain_initial_height(w,
                                              &ctx->chain_initial_height)
            != 0) {
        V2AP_ENV_FAULT("%s", "Nodus EVM: the chain's initial height is "
                       "underivable on this node");
        return -2;
    }
    return env_evm_block_gas_limit(w, height, &ctx->evm_block_gas_limit,
                                   reason, reason_size);
}

/* Nodus EVM — contract: nodus_witness_v2_apply.h (the one read above). */
int nodus_witness_v2_evm_block_gas_limit(nodus_witness_t *w, uint64_t height,
                                         uint64_t *out,
                                         char *reason, size_t reason_size)
{
    if (!w || !out) return -2;
    return env_evm_block_gas_limit(w, height, out, reason, reason_size);
}

/* Red-team 1 F5 — contract: nodus_witness_v2_apply.h. The stored
 * genesis DOCUMENT is the one source (never the node's oldest row): its
 * initial_height as written, completed 0 → 1 the way the reference
 * completes a document (types/genesis.go:79-81) — the height the chain's
 * first block carries (nodus_witness_v2_gen.h initial_height). */
int nodus_witness_v2_chain_initial_height(nodus_witness_t *w, uint64_t *out)
{
    nodus_v2_gen_config_t *cfg;
    nodus_v2_gen_alloc_t  *allocs = NULL;
    uint64_t               ih;
    int                    rc;

    if (!w || !w->db || !out) return -2;
    *out = 0;
    /* the once-per-open cache (nodus_witness.h v2_initial_height): filled
     * by the post-open gate through THIS function from the same document,
     * so a hit answers what the derivation below would (cache symmetry) */
    if (w->v2_chain32_valid && w->v2_initial_height != 0) {
        *out = w->v2_initial_height;
        return 0;
    }
    cfg = calloc(1, sizeof(*cfg));                         /* ~240 KB    */
    if (!cfg) return -2;
    rc = nodus_witness_v2_gen_stored_doc(w, cfg, &allocs);
    ih = cfg->initial_height;
    free(allocs);
    free(cfg);
    if (rc != 0) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "Nodus EVM: the stored genesis document does "
                      "not read back - the chain's initial height is "
                      "underivable on this node");
        return -2;
    }
    *out = ih == 0 ? 1u : ih;
    return 0;
}

/* Contract: nodus_witness_v2_apply.h. */
int nodus_witness_v2_tip_block_time(nodus_witness_t *w, uint64_t tip,
                                    uint64_t *out_secs)
{
    if (!w || !w->db || !out_secs || tip == 0 ||
        tip > (uint64_t)INT64_MAX)
        return -1;
    nodus_cmt_store_t      s;
    nodus_cmt_block_meta_t *meta = calloc(1, sizeof(*meta));
    bool                   found = false;
    int                    ret = -1;
    if (!meta) return -1;
    if (nodus_cmt_store_init(&s, w->db, false) != CMT_OK) {
        free(meta);
        return -1;
    }
    if (nodus_cmt_bs_load_block_meta(&s, (int64_t)tip, meta, &found) ==
            CMT_OK &&
        found && meta->header.height == (int64_t)tip &&
        meta->header.time.seconds >= 0) {
        *out_secs = (uint64_t)meta->header.time.seconds;
        ret = 0;
    }
    nodus_cmt_store_release(&s);
    free(meta);
    return ret;
}

/* A fault-injection point firing is a TEST harness event, not a real
 * defect — it says so in its own words rather than borrowing the words
 * of the check it stands in for. */
#define FAIL_POINT(pt)                                                  \
    do {                                                                \
        if (blk->fail_at == (pt)) {                                     \
            V2AP_VERDICT("fault-injection point %s fired (test "        \
                         "harness; no real check failed)", #pt);        \
            goto fail;                                                  \
        }                                                               \
    } while (0)

/* (tokenomics-v3 P4: the S7 pool-stage mapping — pool_fault_ctx_t /
 * pool_stage_fault, fault points 19-25 on `fail_pool_index` — is
 * deleted with the legacy lane's phase 6p, its only caller.) */

/* O12 S2: the same mapping for the epoch-boundary module's stages. The
 * per-graduate stages fire on candidate index 0 only — see the F40/F41
 * note on the fault enum (nodus_witness_v2_apply.h). */
static int epoch_stage_fault(void *ud, nodus_v2_epoch_stage_t s,
                             uint32_t graduate_index) {
    const nodus_v2_block_t *blk = (const nodus_v2_block_t *)ud;
    switch (s) {
        case NODUS_V2_EPST_COMMISSIONS:
            return blk->fail_at == V2AP_FAIL_AFTER_EPOCH_COMMISSIONS;
        case NODUS_V2_EPST_GRAD_RELEASE:
            return graduate_index == 0 &&
                   blk->fail_at == V2AP_FAIL_AFTER_FIRST_GRAD_RELEASE;
        case NODUS_V2_EPST_GRAD_APPLIED:
            return graduate_index == 0 &&
                   blk->fail_at == V2AP_FAIL_AFTER_FIRST_GRAD_APPLIED;
        case NODUS_V2_EPST_GRAD_BATCH:
            return blk->fail_at == V2AP_FAIL_AFTER_GRAD_BATCH;
        case NODUS_V2_EPST_BOUNDARY_FLIPS:
            return blk->fail_at == V2AP_FAIL_AFTER_BOUNDARY_FLIPS;
        case NODUS_V2_EPST_SNAPSHOT_BUILD:
            return blk->fail_at == V2AP_FAIL_AFTER_SNAPSHOT_BUILD;
        case NODUS_V2_EPST_SNAPSHOT_PERSIST:
            return blk->fail_at == V2AP_FAIL_AFTER_SNAPSHOT_PERSIST;
        case NODUS_V2_EPST_RULE_N:
            /* O15C — no dedicated injection point: the Rule N rows ride
             * the same ONE transaction, and the surrounding stages
             * (SETTLE_APPLIED before, BOUNDARY_FLIPS after) already
             * prove the rollback bracket for this region. */
            return 0;
        /* NODUS_V2_EPST_SETTLE_EMITTED / _APPLIED (9, 10) are RETIRED by
         * tokenomics-v3 P2 with the burning settlement; the module never
         * fires them, and an unexpected one lands in `default` (fail
         * closed). Their engine ids F50/F51 are retired with them. */
        case NODUS_V2_EPST_ATTENDANCE_DIGEST:
            return blk->fail_at == V2AP_FAIL_AFTER_ATTENDANCE_DIGEST;
        case NODUS_V2_EPST_ATTENDANCE_RESET:
            return blk->fail_at == V2AP_FAIL_AFTER_ATTENDANCE_RESET;
        /* tokenomics-v3 P2 — the reward stages, mapped BY NAME onto the
         * appended engine ids F55-F59. */
        case NODUS_V2_EPST_DIST_ACCRUED:
            return blk->fail_at == V2AP_FAIL_AFTER_DIST_ACCRUED;
        case NODUS_V2_EPST_DIST_APPLIED:
            return blk->fail_at == V2AP_FAIL_AFTER_DIST_APPLIED;
        case NODUS_V2_EPST_PAYDAY_EMITTED:
            return blk->fail_at == V2AP_FAIL_AFTER_PAYDAY_EMITTED;
        case NODUS_V2_EPST_PAYDAY_APPLIED:
            return blk->fail_at == V2AP_FAIL_AFTER_PAYDAY_APPLIED;
        case NODUS_V2_EPST_BALANCE_COPY:
            return blk->fail_at == V2AP_FAIL_AFTER_BALANCE_COPY;
        /* tokenomics-v3 P3-4 — the graduation's delegation release,
         * mapped BY NAME onto the appended engine id F60; first graduate
         * only, the F40/F41 convention. */
        case NODUS_V2_EPST_GRAD_DELEG_RELEASED:
            return graduate_index == 0 &&
                   blk->fail_at == V2AP_FAIL_AFTER_FIRST_GRAD_DELEG_RELEASE;
        /* F61 / F62 (the HF-6 6e rotation swap / sweep) are RETIRED with
         * the steps (khan decision 2026-10-13-kurultay-18-summary.md item
         * 1): the module never fires a stage for them. */
        default:
            return 1;                    /* unknown stage: fail closed   */
    }
}

/* ── The typed execution pipeline (contract: nodus_witness_v2_apply.h) ─
 *
 * FAULT vs VERDICT: every failure in this half of the file exits through
 * exactly one of two labels — `fail` (consensus VERDICT, rc -1) or
 * `fail_fault` (node-local FAULT, rc -2). Both roll the ONE transaction
 * back and abort every non-terminal meter; they differ only in what the
 * caller may conclude. Classification rule: a deterministic function of
 * (committed state, block bytes) is a verdict; storage/hash/alloc/
 * compiled-table failures are faults. HONEST LABEL: the S6 claim and S7
 * pool subpaths and the supply gate keep their pre-season conflated -1
 * helpers — inside them a database fault and a semantic rejection are
 * not yet distinguishable, so their failures conservatively exit
 * through `fail` exactly as before this season; precise classification
 * there is that surface's own migration. */

int nodus_witness_v2_local_index_find(const uint8_t ids[][64], uint32_t n,
                                      const uint8_t wire_id[64],
                                      uint32_t *lidx_out) {
    if (!ids || !wire_id || !lidx_out) return -1;
    for (uint32_t k = 0; k < n; k++)
        if (memcmp(ids[k], wire_id, 64) == 0) {
            *lidx_out = k;
            return 0;
        }
    return -1;   /* a MISS FAILS CLOSED — it never aliases index 0 */
}

/** Abort every meter still holding a reservation (RESERVED or ACTIVE).
 *  FINALIZED/ABORTED/ZERO meters are left alone — double release is a
 *  lifecycle violation, not cleanup. */
static void meters_abort_all(dna_meter_t *m, size_t n) {
    if (!m) return;
    for (size_t i = 0; i < n; i++)
        if (m[i].state == DNA_METER_ST_RESERVED ||
            m[i].state == DNA_METER_ST_ACTIVE)
            (void)dna_meter_abort(&m[i]);
}

/** Does the domain's COMMITTED ruleset own this runtime_op? The rule-id
 *  list of the checked-in descriptor is the ownership authority — the
 *  same list the ruleset_hash commits, so ownership can never drift
 *  from the identity every validator matched. Ascending list, early
 *  stop (the rt_owns_type shape). */
static int rt_owns_runtime_op(const nodus_domain_runtime_t *rt,
                              uint32_t runtime_op) {
    const dna_ruleset_desc_t *d = &rt->descriptor;
    for (size_t i = 0; i < d->rule_count; i++) {
        if (d->rule_ids[i] == runtime_op) return 1;
        if (d->rule_ids[i] > runtime_op) break;
    }
    return 0;
}

/** Nodus EVM (design §3): can this runtime execute envelope legs at all? An
 *  ABI-1 runtime needs its exec hook, an ABI-2 runtime its exec_evm hook;
 *  any other ABI executes nothing (fail-closed). For every ABI-1 runtime
 *  this is exactly the `rt->exec != NULL` test it replaces. */
static int rt_can_execute(const nodus_domain_runtime_t *rt) {
    if (rt->runtime_abi == NODUS_DOMAIN_RUNTIME_ABI_V1)
        return rt->exec != NULL;
    if (rt->runtime_abi == NODUS_DOMAIN_RUNTIME_ABI_V2)
        return rt->exec_evm != NULL;
    return 0;
}

/** Nodus EVM: the streamed leg of an envelope for dna_meter_reserve_ex — 0
 *  when no leg's runtime is ABI 2 (every envelope on every chain today:
 *  no compiled production table carries an ABI-2 entry), else 1 + the
 *  index of the FIRST such leg (env_admit_legs refuses a second one). A
 *  leg whose domain has no resolvable runtime is not streamed; admission
 *  refuses it anyway. */
static uint16_t env_stream_leg(const dna_env_view_t *v, dom_ctx_t *doms,
                               size_t n_dom) {
    /* (Nodus EVM activation: the block context's evm_active / evm_domain_id
     * — nodus_witness_v2_ctx_stream_leg, the seam's and the pack's — are
     * built from the SAME doms walk, so both derive the same index.) */
    for (uint16_t l = 0; l < v->leg_count; l++) {
        dom_ctx_t *d = dom_for(doms, n_dom, v->leg[l].domain_id);
        if (d && d->rt && d->rt->runtime_abi == NODUS_DOMAIN_RUNTIME_ABI_V2)
            return (uint16_t)(l + 1u);
    }
    return 0;
}

/** Canonical mediated-read request order: op_id ascending, then key
 *  bytes lexicographic (memcmp over the common prefix; shorter first;
 *  full equality = duplicate). Mirrors the effect-wire record order so
 *  ONE ordering discipline governs both request and result spaces.
 *  @return <0 / 0 (equal = duplicate) / >0. */
static int read_req_cmp(const nodus_rt_read_req_t *a,
                        const nodus_rt_read_req_t *b) {
    if (a->op_id != b->op_id) return a->op_id < b->op_id ? -1 : 1;
    uint16_t min = a->key_len < b->key_len ? a->key_len : b->key_len;
    int c = memcmp(a->key, b->key, min);
    if (c != 0) return c;
    if (a->key_len != b->key_len) return a->key_len < b->key_len ? -1 : 1;
    return 0;
}

/**
 * CHECKTX-P1 — the adapter's DECISION without its MUTATION: the generic
 * driver `nodus_witness_v2_effects_apply_ex` (nodus_witness_v2_adapter.c)
 * step for step — validate, then per effect op lookup → probe → the ONE
 * shipped precondition table (`nodus_adapter_precond_eval`) — stopping
 * short of `ad->mutate` and of the test-only stop index. The probe
 * coercion is the driver's: any probe answer other than OK is a
 * node-local STORAGE fault, so a precondition status can only come from
 * the shipped table. Used ONLY by the dry run; the apply path still calls
 * the driver itself.
 */
static nodus_adapter_status_t effects_probe_only(
        nodus_witness_t *w, const nodus_domain_runtime_t *rt,
        const dna_effect_view_t *ev, uint16_t *fail_index_out) {
    if (fail_index_out) *fail_index_out = 0;
    if (!w) return NODUS_ADAPTER_ERR_ARG;
    nodus_adapter_status_t st =
        nodus_witness_v2_effects_validate(rt, ev, fail_index_out);
    if (st != NODUS_ADAPTER_OK) return st;

    const nodus_domain_adapter_t *ad = rt->adapter;
    for (uint16_t i = 0; i < ev->effect_count; i++) {
        const dna_effect_hdr_t *h = &ev->eff[i];
        const nodus_adapter_op_t *op = nodus_adapter_op_lookup(ad, h->op_id);
        if (!op) {
            if (fail_index_out) *fail_index_out = i;
            return NODUS_ADAPTER_ERR_UNKNOWN_OP;
        }
        nodus_adapter_row_facts_t facts;
        memset(&facts, 0, sizeof(facts));
        st = ad->probe(ad, w, rt->domain_id, op, ev->buf + ev->key_off[i],
                       h->key_len, &facts);
        if (st != NODUS_ADAPTER_OK) {
            if (fail_index_out) *fail_index_out = i;
            return NODUS_ADAPTER_ERR_STORAGE_FAULT;
        }
        st = nodus_adapter_precond_eval(h->effect_kind, h->precond_tag,
                                        h->expected_version,
                                        h->expected_vhash, &facts);
        if (st != NODUS_ADAPTER_OK) {
            if (fail_index_out) *fail_index_out = i;
            return st;
        }
    }
    return NODUS_ADAPTER_OK;
}

/** CHECKTX-P1 — is this effect a ROW-IDENTITY claim (the apply.h
 *  `nodus_v2_dry_run_row_t` rule)? A DELETE (any precondition) or a
 *  PRE_ABSENT CREATE. Round 3: PRE_EXISTS_VHASH SETs are NOT claims —
 *  in a block each item re-reads the row after the earlier items'
 *  effects and derives its expected hash from that fresh read, so two
 *  such SETs of one row both apply. BUGS.md Z-15: nor is a CREATE of an
 *  op the leg's adapter lists in `reshaping_create_ops` — the runtime
 *  turns it into such a SET when its own read finds the row. */
int nodus_v2_dry_run_row_claim(const dna_effect_hdr_t *h,
                               const struct nodus_domain_adapter *ad) {
    if (h->effect_kind == DNA_EFFECT_DELETE) return 1;
    if (h->precond_tag != DNA_EFFECT_PRE_ABSENT) return 0;
    if (h->effect_kind == DNA_EFFECT_CREATE && ad &&
        ad->reshaping_create_ops) {
        for (size_t k = 0; k < ad->n_reshaping_create_ops; k++)
            if (ad->reshaping_create_ops[k] == h->op_id) return 0;
    }
    return 1;
}

/** CHECKTX-P1 — append every row-identity effect of one decoded leg
 *  result to the dry run's row list (heap, grown per leg).
 *  @return 0 / -1 alloc. */
static int dry_run_note_rows(nodus_v2_env_dry_run_t *dry,
                             uint32_t domain_id,
                             const nodus_domain_adapter_t *ad,
                             const dna_effect_view_t *ev) {
    size_t add = 0;
    for (uint16_t i = 0; i < ev->effect_count; i++)
        if (nodus_v2_dry_run_row_claim(&ev->eff[i], ad)) add++;
    if (add == 0) return 0;
    nodus_v2_dry_run_row_t *grown =
        realloc(dry->rows, (dry->n_rows + add) * sizeof(*grown));
    if (!grown) return -1;
    dry->rows = grown;
    for (uint16_t i = 0; i < ev->effect_count; i++) {
        const dna_effect_hdr_t *h = &ev->eff[i];
        nodus_v2_dry_run_row_t *r;
        if (!nodus_v2_dry_run_row_claim(h, ad)) continue;
        if (h->key_len > DNA_EFFECT_MAX_KEY_LEN) return -1;  /* codec cap */
        r = &dry->rows[dry->n_rows++];
        memset(r, 0, sizeof(*r));
        r->domain_id = domain_id;
        r->op_id     = h->op_id;
        r->key_len   = h->key_len;
        memcpy(r->key, ev->buf + ev->key_off[i], h->key_len);
    }
    return 0;
}

/* ══ Nodus EVM: THE RUNTIME-ABI-2 LEG (design docs/plans/2026-10-04-nodus-evm-chain-
 * integration-design.md rev 3 §3, §4, §7) ══════════════════════════════
 *
 * An ABI-2 runtime reads committed state WHILE it executes, through the
 * engine-owned reader below, and hands back one canonical effect stream
 * (or, on a failed execution, its fixed failure effects). Everything here
 * is engine code: the runtime never sees this witness, the database or
 * the meter. Nothing here runs on a chain without an ABI-2 runtime — the
 * only caller is exec_one_env's ABI-2 branch, reached only for a leg whose
 * resolved runtime has runtime_abi == NODUS_DOMAIN_RUNTIME_ABI_V2, and no
 * compiled production table carries one in this release. */

static int cmt_savepoint_release(nodus_witness_t *w, const char *name);
static int cmt_savepoint_rollback(nodus_witness_t *w, const char *name);

/** One cached logical read: (op, key) → the answer, for the life of ONE
 *  leg (design §3 I11: the overlay — and so this cache — is fresh per
 *  leg; nothing survives into the next leg, item or block). */
typedef struct {
    uint32_t op;
    uint16_t key_len;
    uint8_t  key[DNA_EFFECT_MAX_KEY_LEN];
    uint8_t  present;
    uint32_t value_len;
    uint8_t *value;                     /* heap, value_len bytes          */
} v2rd_entry_t;

/** The engine side of nodus_rt_v2_reader_t. */
typedef struct {
    nodus_witness_t              *w;
    const nodus_domain_runtime_t *rt;
    dna_meter_t                  *m;
    uint32_t                      domain_id;
    uint64_t                      global_height;
    int                           vm_leg;           /* 0 only for an EVM
                                                     * bridge op (no VM, no
                                                     * paid failure path);
                                                     * set from the leg's
                                                     * domain + runtime_op
                                                     * when the reader is
                                                     * created           */
    int                           gas_declared;
    uint64_t                      gas_limit;        /* declared          */
    uint64_t                      max_reads;        /* logical-read cap  */
    uint64_t                      n_reads;          /* charged reads     */
    uint64_t                      read_bytes;
    v2rd_entry_t                **ents;             /* sorted (op, key)  */
    size_t                        n_ents, cap_ents;
} v2rd_ctx_t;

static void v2rd_free(v2rd_ctx_t *c) {
    for (size_t i = 0; i < c->n_ents; i++) {
        free(c->ents[i]->value);
        free(c->ents[i]);
    }
    free(c->ents);
    c->ents = NULL;
    c->n_ents = c->cap_ents = 0;
}

/** (op, key) order — op first, then key bytes, shorter first (the
 *  mediated-read request order, read_req_cmp). */
static int v2rd_cmp(uint32_t op_a, const uint8_t *ka, uint16_t la,
                    uint32_t op_b, const uint8_t *kb, uint16_t lb) {
    if (op_a != op_b) return op_a < op_b ? -1 : 1;
    uint16_t mn = la < lb ? la : lb;
    int c = mn ? memcmp(ka, kb, mn) : 0;
    if (c != 0) return c;
    if (la != lb) return la < lb ? -1 : 1;
    return 0;
}

/** Binary search: *pos = the entry's index (return 1) or its insertion
 *  point (return 0). Lookup only — what is cached never changes WHAT is
 *  charged (design §3: one charge per logical key per leg). */
static int v2rd_find(const v2rd_ctx_t *c, uint32_t op, const uint8_t *key,
                     uint16_t key_len, size_t *pos) {
    size_t lo = 0, hi = c->n_ents;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        const v2rd_entry_t *e = c->ents[mid];
        int r = v2rd_cmp(e->op, e->key, e->key_len, op, key, key_len);
        if (r == 0) { *pos = mid; return 1; }
        if (r < 0) lo = mid + 1; else hi = mid;
    }
    *pos = lo;
    return 0;
}

/** BLOCKHASH(n) for the block at `height` (design §3, §10): window
 *  [H-256, H-1]; outside it present = 0; a window height whose v2_blocks
 *  row is missing (or malformed) is a node FAULT — the reference always
 *  holds those 256 hashes. @return 0 / -2. */
static int v2rd_blockhash(nodus_witness_t *w, uint64_t height, uint64_t n,
                          nodus_rt_read_res_t *res) {
    memset(res, 0, sizeof(*res));
    if (n >= height || height - n > 256) return 0;       /* outside      */
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "SELECT block_id FROM v2_blocks WHERE global_height = ?1",
            -1, &st, NULL) != SQLITE_OK)
        return -2;
    sqlite3_bind_int64(st, 1, (sqlite3_int64)n);
    int rc = sqlite3_step(st);
    int ret = -2;
    if (rc == SQLITE_ROW && sqlite3_column_bytes(st, 0) >= 32 &&
        sqlite3_column_blob(st, 0)) {
        memcpy(res->value, sqlite3_column_blob(st, 0), 32);
        res->present = 1;
        res->value_len = 32;
        ret = 0;
    } else if (rc == SQLITE_DONE) {
        QGP_LOG_ERROR(LOG_TAG, "Nodus EVM BLOCKHASH: height %llu is inside the "
                      "256-block window of %llu but has no v2_blocks row",
                      (unsigned long long)n, (unsigned long long)height);
    }
    sqlite3_finalize(st);
    return ret;
}

/* Nodus EVM — contract: nodus_witness_v2_apply.h (the §18 RPC simulation's
 * BLOCKHASH: the SAME window and FAULT rule as the engine's reader). */
int nodus_witness_v2_evm_blockhash(nodus_witness_t *w, uint64_t height,
                                   uint64_t n, nodus_rt_read_res_t *res) {
    if (!w || !w->db || !res) return -2;
    return v2rd_blockhash(w, height, n, res);
}

/* nodus_rt_v2_reader_t.read — contract: nodus_witness_runtime.h. */
static int v2rd_read(void *ctxp, uint32_t op, const uint8_t *key,
                     uint16_t key_len, nodus_rt_read_res_t *res) {
    v2rd_ctx_t *c = (v2rd_ctx_t *)ctxp;
    if (!c || !key || !res || key_len < 1 ||
        key_len > DNA_EFFECT_MAX_KEY_LEN)
        return -2;                       /* a compiled runtime's misuse  */
    memset(res, 0, sizeof(*res));

    size_t pos = 0;
    if (v2rd_find(c, op, key, key_len, &pos)) {
        const v2rd_entry_t *e = c->ents[pos];   /* repeat: free (§3 I2) */
        res->present = e->present;
        res->value_len = e->value_len;
        if (e->value_len) memcpy(res->value, e->value, e->value_len);
        return 0;
    }

    /* ── a NEW logical read: the caps, then the charge, THEN the read ─ */
    if (c->n_reads + 1 > c->max_reads) return NODUS_RT_V2_READ_BUDGET;
    if (c->vm_leg) {
        /* A VM leg (CALL / CREATE) keeps FAIL_RESERVE and the declared gas
         * units free: a read may never eat the units the failure path and
         * the gas charge need (design §4 — the failure path can never run
         * out; §8 "CALL/CREATE kabulü: res_max_total_units ≥ statik +
         * gas_limit × w_gas + FAIL_RESERVE"). A bridge op (DEPOSIT /
         * WITHDRAW / REDEEM) reserves nothing beyond the read itself: it
         * runs no code, has no paid failure path and declares no gas —
         * its failure is a refusal of the whole item (§4 "Köprü op'ları
         * (3-5) kod yürütmez: hepsi ön doğrulamadır; başarısızlık → -1"),
         * and its ceiling is the one the shared builder prices
         * (client/nodus_v2_evm.c nodus_v2_evm_min_units: static + reads ×
         * w_read). The meter charge below bounds its reads by the ceiling
         * either way. */
        uint64_t gas_units = 0, need = 0, room = 0;
        if (dna_ck_mul_u64(c->gas_limit, DNA_METER_EVM_W_GAS,
                           &gas_units) != 0 ||
            dna_ck_add_u64(c->m->plan.w_read, DNA_METER_EVM_FAIL_RESERVE,
                           &need) != 0 ||
            dna_ck_add_u64(need, gas_units, &need) != 0 ||
            dna_ck_sub_u64(c->m->g_reserved, c->m->g_consumed, &room) != 0)
            return NODUS_RT_V2_READ_BUDGET;
        if (need > room) return NODUS_RT_V2_READ_BUDGET;
    }
    dna_meter_status_t ms = dna_meter_charge_read(c->m, c->domain_id);
    if (ms == DNA_METER_ERR_FAULT) return -2;
    if (ms != DNA_METER_OK) return NODUS_RT_V2_READ_BUDGET;
    c->n_reads++;

    if (op == NODUS_RT_V2_OP_BLOCKHASH) {
        uint64_t n = 0;
        if (key_len != 8) return -2;
        for (int i = 0; i < 8; i++) n = (n << 8) | key[i];
        if (v2rd_blockhash(c->w, c->global_height, n, res) != 0) return -2;
    } else {
        nodus_rt_read_req_t req;
        memset(&req, 0, sizeof(req));
        req.op_id = op;
        req.key_len = key_len;
        memcpy(req.key, key, key_len);
        nodus_adapter_status_t ast =
            nodus_witness_v2_read_one(c->w, c->rt, &req, res);
        /* every non-OK answer is this node or a compiled runtime asking
         * for a key its own adapter cannot shape — never a verdict */
        if (ast != NODUS_ADAPTER_OK) return -2;
    }

    if (dna_ck_add_u64(c->read_bytes, res->value_len, &c->read_bytes) != 0 ||
        c->read_bytes > NODUS_RT_EVM_MAX_READ_BYTES)
        return NODUS_RT_V2_READ_BUDGET;

    /* cache it — the next request for (op, key) in this leg is free */
    if (c->n_ents == c->cap_ents) {
        size_t nc = c->cap_ents ? c->cap_ents * 2 : 64;
        v2rd_entry_t **g = realloc(c->ents, nc * sizeof(*g));
        if (!g) return -2;
        c->ents = g;
        c->cap_ents = nc;
    }
    v2rd_entry_t *e = calloc(1, sizeof(*e));
    if (!e) return -2;
    e->op = op;
    e->key_len = key_len;
    memcpy(e->key, key, key_len);
    e->present = res->present;
    e->value_len = res->value_len;
    if (res->value_len) {
        e->value = malloc(res->value_len);
        if (!e->value) { free(e); return -2; }
        memcpy(e->value, res->value, res->value_len);
    }
    memmove(&c->ents[pos + 1], &c->ents[pos],
            (c->n_ents - pos) * sizeof(*c->ents));
    c->ents[pos] = e;
    c->n_ents++;
    return 0;
}

/* nodus_rt_v2_reader_t.declare_gas — contract: nodus_witness_runtime.h. */
static int v2rd_declare_gas(void *ctxp, uint64_t gas_limit,
                            uint64_t n_access_keys) {
    v2rd_ctx_t *c = (v2rd_ctx_t *)ctxp;
    if (!c || c->gas_declared) return -2;   /* once per leg              */
    if (gas_limit > NODUS_RT_EVM_TX_GAS_CAP) return -1;
    /* design §8: res_max_total_units >= static + gas_limit × w_gas +
     * FAIL_RESERVE — the declared ceiling prices the gas */
    uint64_t gas_units = 0, need = 0;
    if (dna_ck_mul_u64(gas_limit, DNA_METER_EVM_W_GAS, &gas_units) != 0 ||
        dna_ck_add_u64(c->m->plan.static_total, gas_units, &need) != 0 ||
        dna_ck_add_u64(need, DNA_METER_EVM_FAIL_RESERVE, &need) != 0)
        return -1;
    if (need > c->m->plan.total_ceiling) return -1;
    /* the leg's declared effect ceilings must admit the fixed failure
     * result — a failed execution is always APPLIED and paid (design §4,
     * S1), so a declaration that could not carry it is refused here,
     * before anything executes */
    {
        int li = -1;
        for (uint16_t i = 0; i < c->m->plan.n_legs; i++)
            if (c->m->plan.leg[i].domain_id == c->domain_id) li = (int)i;
        if (li < 0) return -2;
        if (c->m->plan.leg[li].res_max_effects < DNA_METER_EVM_FAIL_EFFECTS ||
            c->m->plan.leg[li].res_max_effect_bytes < DNA_METER_EVM_FAIL_BYTES)
            return -1;
    }
    /* design §3 EVM_MAX_READS = ceil(cap / 2100) + 2 × keys + 2048 */
    uint64_t kk = 0, mr = 0;
    if (dna_ck_mul_u64(n_access_keys, 2, &kk) != 0 ||
        dna_ck_add_u64(NODUS_RT_EVM_READS_BASE, kk, &mr) != 0)
        return -1;
    c->gas_limit = gas_limit;
    c->max_reads = mr;
    c->gas_declared = 1;
    return 0;
}

/** The canonical length of ONE effect inside a result (record + blobs). */
static uint64_t v2evm_eff_len(const dna_effect_in_t *e) {
    return (uint64_t)DNA_EFFECT_RECORD_LEN + e->hdr.key_len +
           e->hdr.value_len;
}

/** The effect codec's total order (effect_wire.c eff_order_cmp): kind,
 *  then op, then key bytes (shorter first). */
static int v2evm_eff_cmp(const dna_effect_in_t *a, const dna_effect_in_t *b) {
    if (a->hdr.effect_kind != b->hdr.effect_kind)
        return a->hdr.effect_kind < b->hdr.effect_kind ? -1 : 1;
    return v2rd_cmp(a->hdr.op_id, a->key, a->hdr.key_len,
                    b->hdr.op_id, b->key, b->hdr.key_len);
}

/** qsort comparator over effect POINTERS by LOGICAL key (op, key) — the
 *  stream-wide uniqueness check sorts a pointer copy; the stream itself is
 *  never reordered. Keys are compared fully, so equal elements are true
 *  duplicates and the comparator is a total order. */
static int v2evm_logical_cmp(const void *pa, const void *pb) {
    const dna_effect_in_t *a = *(const dna_effect_in_t *const *)pa;
    const dna_effect_in_t *b = *(const dna_effect_in_t *const *)pb;
    return v2rd_cmp(a->hdr.op_id, a->key, a->hdr.key_len,
                    b->hdr.op_id, b->key, b->hdr.key_len);
}

/**
 * The stream the runtime handed back must be ONE canonical result cut in
 * pages: every effect inside the codec's per-effect caps, strictly
 * ascending under the codec's order across the WHOLE stream, every
 * logical key once. The runtime promises it; the engine checks it, and a
 * broken promise is a compiled-runtime defect on this node — a FAULT.
 * Also returns the stream's one-result canonical length.
 * @return 0 / -1 (broken).
 */
static int v2evm_stream_check(const dna_effect_in_t *e, uint32_t n,
                              uint64_t *bytes_out) {
    uint64_t bytes = DNA_EFFECT_FIXED_HEAD;
    for (uint32_t k = 0; k < n; k++) {
        if (e[k].hdr.key_len < 1 ||
            e[k].hdr.key_len > DNA_EFFECT_MAX_KEY_LEN ||
            e[k].hdr.value_len > DNA_EFFECT_MAX_VALUE_LEN ||
            !e[k].key || (e[k].hdr.value_len && !e[k].value))
            return -1;
        if (k > 0 && v2evm_eff_cmp(&e[k - 1], &e[k]) >= 0) return -1;
        bytes += v2evm_eff_len(&e[k]);   /* ≤ 2^32 × ~8.4 KB: no wrap   */
    }
    if (n > 1) {
        const dna_effect_in_t **p = malloc((size_t)n * sizeof(*p));
        if (!p) return -1;
        for (uint32_t k = 0; k < n; k++) p[k] = &e[k];
        qsort(p, n, sizeof(*p), v2evm_logical_cmp);
        int dup = 0;
        for (uint32_t k = 1; k < n && !dup; k++)
            if (v2evm_logical_cmp(&p[k - 1], &p[k]) == 0) dup = 1;
        free(p);
        if (dup) return -1;
    }
    *bytes_out = bytes;
    return 0;
}

/**
 * Apply effects [from, from + cnt) as ONE page: encode, strictly decode,
 * hand the page to the open stream (if any), then the adapter. Every
 * failure is a FAULT: the runtime's own output that its own adapter
 * refuses after the charge cannot happen on a healthy node (design §4,
 * "sayfa uygulaması başladıktan sonra … FAULT").
 * @return 0 / -2.
 */
static int v2evm_apply_page(nodus_witness_t *w,
                            const nodus_domain_runtime_t *rt,
                            const dna_meter_t *m, dna_meter_stream_t *s,
                            const dna_effect_in_t *e, uint16_t cnt,
                            uint8_t *resbuf, int probe_only,
                            char *reason, size_t reason_size) {
    size_t rl = 0;
    dna_effect_view_t *ev = calloc(1, sizeof(*ev));
    if (!ev) {
        V2AP_ENV_FAULT("%s", "Nodus EVM: page view allocation failed");
        return -2;
    }
    int ret = -2;
    do {
        if (dna_effect_result_encode(e, cnt, resbuf, DNA_EFFECT_MAX_TOTAL_LEN,
                                     &rl) != 0 ||
            dna_effect_result_decode(resbuf, rl, ev) != 0) {
            V2AP_ENV_FAULT("Nodus EVM: a %u-effect page of the runtime's stream "
                           "is not a canonical result", (unsigned)cnt);
            break;
        }
        if (s && dna_meter_charge_effects_page(m, s, ev) != DNA_METER_OK) {
            V2AP_ENV_FAULT("%s", "Nodus EVM: the meter refused a page of the "
                           "charged stream (engine bookkeeping)");
            break;
        }
        uint16_t fidx = 0;
        /* Nodus EVM activation — the CheckTx dry run (design §4 "CheckTx
         * dry-run ... yalnız YOKLAR"): the SAME decision, no mutation */
        nodus_adapter_status_t ast = probe_only
            ? effects_probe_only(w, rt, ev, &fidx)
            : nodus_witness_v2_effects_apply_ex(w, rt, ev, &fidx,
                                                UINT32_MAX);
        if (ast != NODUS_ADAPTER_OK) {
            V2AP_ENV_FAULT("Nodus EVM: the EVM adapter refused effect %u of a "
                           "charged page (status %d) - the runtime's state "
                           "view and this node's storage disagree",
                           (unsigned)fidx, (int)ast);
            break;
        }
        ret = 0;
    } while (0);
    free(ev);
    return ret;
}

/** Write the node-local receipt / log index rows of one applied EVM leg
 *  (design §7: no root reads them; they go with the item's savepoint).
 *  @return 0 / -2. */
static int v2evm_index(nodus_witness_t *w, uint64_t height, size_t item,
                       const uint8_t intent_id[64], const uint8_t *rcpt,
                       size_t rcpt_len, const uint8_t digest[64],
                       const nodus_rt_v2_log_t *logs, uint32_t n_logs) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "INSERT INTO evm_receipts (intent_id, global_height, item_index,"
            " receipt, digest) VALUES (?1, ?2, ?3, ?4, ?5)",
            -1, &st, NULL) != SQLITE_OK)
        return -2;
    sqlite3_bind_blob(st, 1, intent_id, 64, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 2, (sqlite3_int64)height);
    sqlite3_bind_int64(st, 3, (sqlite3_int64)item);
    sqlite3_bind_blob(st, 4, rcpt, (int)rcpt_len, SQLITE_TRANSIENT);
    sqlite3_bind_blob(st, 5, digest, 64, SQLITE_TRANSIENT);
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE) return -2;
    for (uint32_t k = 0; k < n_logs; k++) {
        if (!logs[k].addr || logs[k].n_topics > 4 ||
            (logs[k].n_topics && !logs[k].topics) ||
            (logs[k].data_len && !logs[k].data))
            return -2;
        st = NULL;
        if (sqlite3_prepare_v2(w->db,
                "INSERT INTO evm_logs (intent_id, log_index, global_height,"
                " addr, topics, data) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                -1, &st, NULL) != SQLITE_OK)
            return -2;
        sqlite3_bind_blob(st, 1, intent_id, 64, SQLITE_TRANSIENT);
        sqlite3_bind_int64(st, 2, (sqlite3_int64)k);
        sqlite3_bind_int64(st, 3, (sqlite3_int64)height);
        sqlite3_bind_blob(st, 4, logs[k].addr, 32, SQLITE_TRANSIENT);
        if (logs[k].n_topics)
            sqlite3_bind_blob(st, 5, logs[k].topics,
                              (int)logs[k].n_topics * 32, SQLITE_TRANSIENT);
        else
            sqlite3_bind_zeroblob(st, 5, 0);
        if (logs[k].data_len)
            sqlite3_bind_blob(st, 6, logs[k].data, (int)logs[k].data_len,
                              SQLITE_TRANSIENT);
        else
            sqlite3_bind_zeroblob(st, 6, 0);
        rc = sqlite3_step(st);
        sqlite3_finalize(st);
        if (rc != SQLITE_DONE) return -2;
    }
    return 0;
}

/**
 * Execute ONE runtime-ABI-2 leg (design §3, §4, §7) inside the item's
 * savepoint. Order:
 *   1. the runtime runs over a fresh reader (pre-validation inside it:
 *      a refusal before anything executed is -1, the item rolls back);
 *   2. success: the WHOLE stream's count / canonical bytes are checked
 *      against the leg's declared ceilings, the stream caps and the unit
 *      budget (the gas units included) BEFORE any page — over is the
 *      deterministic failure path (or -1 for a non-failable leg), so page
 *      boundaries can never enter the outcome (§4 N2); within budget the
 *      stream is charged once, applied in pages inside an INNER savepoint
 *      nested in the item's, the gas units charged, the inner released;
 *   3. failure (execution failed, or the over-ceiling case): only the
 *      fixed failure effects are applied and gas_limit × w_gas charged;
 *   4. the receipt digest becomes the item's Data; the receipt and the
 *      logs go to the node-local index.
 * After step 1 there is no -1 for an executing leg: every check that can
 * fail after it is a FAULT (-2), except the documented bounded-budget
 * case below.
 * @return 0 applied / -1 refused (verdict) / -2 node fault.
 */
/* Nodus EVM activation — file one ABI-2 leg's conflict keys (design §8: the
 * synthetic (sender, nonce) / ticket keys, NEVER the leg's effect rows)
 * into the dry run's row list, under the leg's domain. The ONE derivation
 * (nodus_rt_evm_conflict_keys). @return 0 / -2 (alloc, or an underivable
 * key for a leg that already ran). */
_Static_assert(NODUS_RT_V2_KEY_MAX_LEN <= DNA_EFFECT_MAX_KEY_LEN,
               "an ABI-2 conflict key must fit a dry-run row");
static int dry_run_note_evm_keys(nodus_v2_env_dry_run_t *dry,
                                 uint32_t domain_id,
                                 const dna_env_view_t *v, uint16_t l,
                                 const nodus_rt_auth_verdict_t *av) {
    nodus_rt_v2_keys_t keys;
    if (nodus_rt_evm_conflict_keys(v, l, av, &keys) != 0) return -2;
    if (keys.n == 0) return 0;
    nodus_v2_dry_run_row_t *grown =
        realloc(dry->rows, (dry->n_rows + keys.n) * sizeof(*grown));
    if (!grown) return -2;
    dry->rows = grown;
    for (uint8_t k = 0; k < keys.n; k++) {
        nodus_v2_dry_run_row_t *r = &dry->rows[dry->n_rows++];
        memset(r, 0, sizeof(*r));
        r->domain_id = domain_id;
        r->op_id     = keys.k[k].op_id;
        r->key_len   = keys.k[k].key_len;
        memcpy(r->key, keys.k[k].key, keys.k[k].key_len);
    }
    return 0;
}

static int exec_evm_leg(nodus_witness_t *w, const nodus_v2_block_t *blk,
                        size_t env_index, uint16_t l, dom_ctx_t *d,
                        const nodus_rt_exec_ctx_t *ctx,
                        const dna_env_preflight_t *pf, dna_meter_t *m,
                        uint8_t *resbuf, nodus_v2_tx_result_t *res_out,
                        nodus_v2_env_dry_run_t *dry, int dry_novm,
                        char *reason, size_t reason_size) {
    const nodus_domain_runtime_t *rt = d->rt;
    const dna_env_view_t *v = &pf->view;
    v2rd_ctx_t rc;
    memset(&rc, 0, sizeof(rc));
    rc.w = w;
    rc.rt = rt;
    rc.m = m;
    rc.domain_id = d->domain_id;
    /* the headroom rule of v2rd_read is decided by the leg's own op, once,
     * here — the SAME for FinalizeBlock, the CheckTx dry run and its
     * VM-less recheck (all three create the reader here). Only an EVM
     * bridge op (3-5) is exempt; every other ABI-2 leg keeps the reserve
     * (the stricter rule is the default for an op this code does not
     * name). */
    rc.vm_leg = !(d->domain_id == DNA_DOMAIN_EVM &&
                  (v->leg[l].runtime_op == NODUS_RT_EVM_DEPOSIT ||
                   v->leg[l].runtime_op == NODUS_RT_EVM_WITHDRAW ||
                   v->leg[l].runtime_op == NODUS_RT_EVM_REDEEM));
    rc.global_height = blk->global_height;
    rc.max_reads = NODUS_RT_EVM_READS_BASE;   /* until declare_gas       */
    nodus_rt_v2_reader_t rdr = { &rc, v2rd_read, v2rd_declare_gas };

    nodus_rt_v2_out_t out;
    memset(&out, 0, sizeof(out));
    char sp[48];
    int inner_open = 0;
#ifdef NODUS_EVM_ENABLED
    int batch_open = 0;            /* the EVM adapter's per-leg trie batch */
#endif
    int ret = -2;

    /* ── Nodus EVM activation — the CheckTx admission, NEW and RECHECK alike
     * since red-team 1 F1 (design §8 "Recheck: VM YÜRÜTÜLMEZ", extended to
     * the new entry): ONLY the shared pre-validation (the same function
     * exec runs first), the reads it does charged on the dry run's meter,
     * then the conflict keys. Nothing executes, nothing is probed. */
    if (dry && dry_novm) {
        int prc = rt->prevalidate_evm
                      ? rt->prevalidate_evm(rt, v, l, ctx, &rdr, NULL)
                      : -2;
        if (prc == -2) {
            V2AP_ENV_FAULT("env %u leg %u domain %u: the ABI-2 pre-"
                           "validation backend failed", (unsigned)env_index,
                           (unsigned)l, (unsigned)d->domain_id);
        } else if (prc != 0) {
            V2AP_ENV_VERDICT("env %u leg %u domain %u op %u: the ABI-2 "
                             "pre-validation refused the leg (no-VM "
                             "admission)",
                             (unsigned)env_index, (unsigned)l,
                             (unsigned)d->domain_id,
                             (unsigned)v->leg[l].runtime_op);
            /* HF-10 Z-04: the verdict-reading class keeps its class */
            ret = prc == NODUS_RT_REFUSE_AUTHBIND ? prc : -1;
        } else if (dry_run_note_evm_keys(dry, d->domain_id, v, l,
                                         ctx->auth) != 0) {
            V2AP_ENV_FAULT("env %u leg %u: the conflict keys of a "
                           "pre-validated EVM leg could not be filed",
                           (unsigned)env_index, (unsigned)l);
        } else {
            ret = 0;
        }
        v2rd_free(&rc);
        return ret;
    }

    int xrc = rt->exec_evm(rt, v, l, ctx, &rdr, &out);
    if (xrc == -2) {
        V2AP_ENV_FAULT("env %u leg %u domain %u op %u: exec_evm backend "
                       "failure", (unsigned)env_index, (unsigned)l,
                       (unsigned)d->domain_id,
                       (unsigned)v->leg[l].runtime_op);
        goto done;
    }
    if (xrc != 0) {
        V2AP_ENV_VERDICT("env %u leg %u domain %u op %u: the ABI-2 runtime "
                         "refused the leg before execution (rc %d)",
                         (unsigned)env_index, (unsigned)l,
                         (unsigned)d->domain_id,
                         (unsigned)v->leg[l].runtime_op, xrc);
        /* HF-10 Z-04: the verdict-reading class keeps its class */
        ret = xrc == NODUS_RT_REFUSE_AUTHBIND ? xrc : -1;
        goto done;
    }
    if ((out.success != 0 && out.success != 1) ||
        (out.n_effects && !out.effects) ||
        (out.n_fail_effects && !out.fail_effects) ||
        !out.receipt || out.receipt_len == 0 ||
        (out.failable && (!out.fail_receipt || out.fail_receipt_len == 0 ||
                          out.n_fail_effects == 0)) ||
        (!out.success && !out.failable) ||
        out.gas_used > out.gas_limit ||
        out.gas_limit > NODUS_RT_EVM_TX_GAS_CAP ||
        (out.n_logs && !out.logs)) {
        V2AP_ENV_FAULT("env %u leg %u: the ABI-2 runtime returned an "
                       "out-of-contract result", (unsigned)env_index,
                       (unsigned)l);
        goto done;
    }

    int take_failure = !out.success;
    if (out.success) {
        uint64_t bytes = 0, extra = 0;
        if (v2evm_stream_check(out.effects, out.n_effects, &bytes) != 0) {
            V2AP_ENV_FAULT("env %u leg %u: the runtime's effect stream is "
                           "not canonical (order, uniqueness or caps)",
                           (unsigned)env_index, (unsigned)l);
            goto done;
        }
        if (dna_ck_mul_u64(out.gas_used, DNA_METER_EVM_W_GAS, &extra) != 0) {
            V2AP_ENV_FAULT("%s", "Nodus EVM: gas units overflow");
            goto done;
        }
        dna_meter_stream_t s;
        memset(&s, 0, sizeof(s));
        dna_meter_status_t ms = dna_meter_charge_effects_begin(
            m, d->domain_id, out.n_effects, bytes, extra, &s);
        if (ms == DNA_METER_ERR_FAULT || ms == DNA_METER_ERR_ARG ||
            ms == DNA_METER_ERR_STATE || ms == DNA_METER_ERR_DOMAIN) {
            V2AP_ENV_FAULT("env %u leg %u: the meter refused to open the "
                           "stream (status %d)", (unsigned)env_index,
                           (unsigned)l, (int)ms);
            goto done;
        }
        if (ms != DNA_METER_OK) {
            /* LIMIT / CEILING / DOMAIN_BUDGET / OVERFLOW: deterministic —
             * decided over the WHOLE stream before any page (§4 N2) */
            if (!out.failable) {
                V2AP_ENV_VERDICT("env %u leg %u: %u effects / %llu bytes "
                                 "exceed the declared ceilings or the unit "
                                 "budget (meter status %d)",
                                 (unsigned)env_index, (unsigned)l,
                                 (unsigned)out.n_effects,
                                 (unsigned long long)bytes, (int)ms);
                ret = -1;
                goto done;
            }
            take_failure = 1;
        } else {
            /* the CheckTx dry run opens no savepoint (design §4 "CheckTx'te
             * savepoint açılmaz"): its pages are probed, never applied */
            if (!dry) {
                snprintf(sp, sizeof(sp), "cmt_evm_%llu",
                         (unsigned long long)env_index);
                if (nodus_witness_db_savepoint(w, sp) != 0) {
                    V2AP_ENV_FAULT("%s", "Nodus EVM: inner SAVEPOINT failed");
                    goto done;
                }
                inner_open = 1;
#ifdef NODUS_EVM_ENABLED
                /* red-team-1 F6: the pages' trie changes go to in-memory
                 * tries, committed once below (rt_evm.h leg batch) */
                if (rt->adapter == &NODUS_RT_EVM_ADAPTER) {
                    if (nodus_rt_evm_leg_begin((struct nodus_witness *)w)
                            != 0) {
                        V2AP_ENV_FAULT("%s", "Nodus EVM: the leg's trie batch "
                                       "could not be opened");
                        goto done;
                    }
                    batch_open = 1;
                }
#endif
            }
            uint32_t k = 0;
            while (k < out.n_effects) {
                uint16_t cnt = 0;
                uint64_t plen = DNA_EFFECT_FIXED_HEAD;
                while (k + cnt < out.n_effects && cnt < DNA_EFFECT_MAX_COUNT &&
                       plen + v2evm_eff_len(&out.effects[k + cnt]) <=
                           DNA_EFFECT_MAX_TOTAL_LEN) {
                    plen += v2evm_eff_len(&out.effects[k + cnt]);
                    cnt++;
                }
                if (cnt == 0) {             /* one effect never fits: the
                                             * per-effect caps say it does */
                    V2AP_ENV_FAULT("%s", "Nodus EVM: an effect fits no page");
                    goto done;
                }
                if (v2evm_apply_page(w, rt, m, &s, &out.effects[k], cnt,
                                     resbuf, dry != NULL, reason,
                                     reason_size) != 0)
                    goto done;
                k += cnt;
            }
            if (dna_meter_charge_effects_finish(m, &s) != DNA_METER_OK) {
                V2AP_ENV_FAULT("%s", "Nodus EVM: the applied pages do not add up "
                               "to the charged stream");
                goto done;
            }
            /* begin proved effects + this charge fit together */
            if (dna_meter_charge_evm_gas(m, d->domain_id, out.gas_used) !=
                    DNA_METER_OK) {
                V2AP_ENV_FAULT("%s", "Nodus EVM: the gas charge the stream begin "
                               "reserved did not fit");
                goto done;
            }
#ifdef NODUS_EVM_ENABLED
            if (batch_open) {
                /* every touched trie committed ONCE, inside the inner
                 * savepoint; the batch is closed whatever the result */
                batch_open = 0;
                if (nodus_rt_evm_leg_flush((struct nodus_witness *)w) != 0) {
                    V2AP_ENV_FAULT("%s", "Nodus EVM: the leg's trie batch could "
                                   "not be committed");
                    goto done;
                }
            }
#endif
            if (inner_open) {
                if (cmt_savepoint_release(w, sp) != 0) {
                    V2AP_ENV_FAULT("%s", "Nodus EVM: inner RELEASE failed");
                    goto done;
                }
                inner_open = 0;
            }
        }
    }

    if (take_failure) {
        /* design §4: the fixed failure effects only — sender nonce + 1 —
         * and gas_limit × w_gas. No page of the success stream was
         * applied (the over-ceiling decision came before any). */
        uint16_t nf = (uint16_t)out.n_fail_effects;
        uint64_t fbytes = 0;
        if (out.n_fail_effects > DNA_METER_EVM_FAIL_EFFECTS ||
            v2evm_stream_check(out.fail_effects, out.n_fail_effects,
                               &fbytes) != 0 ||
            fbytes > DNA_METER_EVM_FAIL_BYTES) {
            V2AP_ENV_FAULT("%s", "Nodus EVM: the failure effects are not one "
                           "canonical result");
            goto done;
        }
        {
            /* the reserve the reads were kept away from must cover them */
            uint64_t fu = 0, t1 = 0, t2 = 0;
            if (dna_ck_mul_u64(m->plan.w_effect, nf, &t1) != 0 ||
                dna_ck_mul_u64(m->plan.w_effectbyte, fbytes, &t2) != 0 ||
                dna_ck_add_u64(t1, t2, &fu) != 0 ||
                fu > DNA_METER_EVM_FAIL_RESERVE) {
                V2AP_ENV_FAULT("Nodus EVM: the failure effects price above "
                               "FAIL_RESERVE (%u units)",
                               (unsigned)DNA_METER_EVM_FAIL_RESERVE);
                goto done;
            }
        }
        size_t rl = 0;
        dna_effect_view_t *ev = calloc(1, sizeof(*ev));
        if (!ev) {
            V2AP_ENV_FAULT("%s", "Nodus EVM: failure view allocation failed");
            goto done;
        }
        if (dna_effect_result_encode(out.fail_effects, nf, resbuf,
                                     DNA_EFFECT_MAX_TOTAL_LEN, &rl) != 0 ||
            dna_effect_result_decode(resbuf, rl, ev) != 0) {
            free(ev);
            V2AP_ENV_FAULT("%s", "Nodus EVM: failure effects do not encode");
            goto done;
        }
        dna_meter_status_t ms = dna_meter_charge_effects(m, d->domain_id, ev);
        if (ms == DNA_METER_OK)
            ms = dna_meter_charge_evm_gas(m, d->domain_id, out.gas_limit);
        if (ms == DNA_METER_ERR_FAULT) {
            free(ev);
            V2AP_ENV_FAULT("%s", "Nodus EVM: meter fault on the failure path");
            goto done;
        }
        if (ms != DNA_METER_OK) {
            /* HONEST LABEL: reads keep FAIL_RESERVE and the gas units free
             * of the GLOBAL ceiling, but a BOUNDED per-domain budget (a
             * non-zero quota, or any domain before HF-3) can still be
             * spent by earlier items of the block. Design §8 makes the
             * EVM domain's budget unbounded (HF-3), where this cannot
             * happen; on a bounded one the item is refused whole —
             * deterministic, the same on every node. */
            free(ev);
            V2AP_ENV_VERDICT("env %u leg %u: the failure path does not fit "
                             "the domain's block budget (meter status %d)",
                             (unsigned)env_index, (unsigned)l, (int)ms);
            ret = -1;
            goto done;
        }
        uint16_t fidx = 0;
        nodus_adapter_status_t ast = dry
            ? effects_probe_only(w, rt, ev, &fidx)       /* CheckTx      */
            : nodus_witness_v2_effects_apply_ex(w, rt, ev, &fidx,
                                                UINT32_MAX);
        free(ev);
        if (ast != NODUS_ADAPTER_OK) {
            V2AP_ENV_FAULT("Nodus EVM: the EVM adapter refused failure effect %u "
                           "(status %d)", (unsigned)fidx, (int)ast);
            goto done;
        }
    }

    /* Nodus EVM activation — the CheckTx dry run ends here: no receipt index,
     * no Data; the conflict keys are the synthetic ones (design §8 —
     * the EVM effect rows are NOT keys) */
    if (dry) {
        if (dry_run_note_evm_keys(dry, d->domain_id, v, l, ctx->auth) != 0) {
            V2AP_ENV_FAULT("env %u leg %u: the conflict keys of an executed "
                           "EVM leg could not be filed", (unsigned)env_index,
                           (unsigned)l);
            goto done;
        }
        ret = 0;
        goto done;
    }

    /* the receipt of the outcome that was applied (design §7) */
    {
        const uint8_t *rcpt = take_failure ? out.fail_receipt : out.receipt;
        size_t rlen = take_failure ? out.fail_receipt_len : out.receipt_len;
        uint8_t dg[64];
        if (qgp_sha3_512(rcpt, rlen, dg) != 0) {
            V2AP_ENV_FAULT("%s", "Nodus EVM: receipt hash backend failed");
            goto done;
        }
        /* item_index = the item's BLOCK position (red-team 1 F12; the
         * envelope ordinal when the caller supplied no map) — node-local
         * index data only */
        size_t item_pos = blk->env_block_pos
                              ? blk->env_block_pos[env_index] : env_index;
        if (v2evm_index(w, blk->global_height, item_pos, pf->intent_id,
                        rcpt, rlen, dg,
                        take_failure ? NULL : out.logs,
                        take_failure ? 0 : out.n_logs) != 0) {
            V2AP_ENV_FAULT("%s", "Nodus EVM: the node-local receipt index could "
                           "not be written");
            goto done;
        }
        if (res_out) {
            memcpy(res_out->data, dg, 64);
            res_out->data_len = 64;
        }
    }
    ret = 0;

done:
#ifdef NODUS_EVM_ENABLED
    /* a FAULT between begin and flush: the in-memory trie changes go;
     * nothing of them reached the database (the rows go with the inner
     * savepoint below) */
    if (batch_open) nodus_rt_evm_leg_discard((struct nodus_witness *)w);
#endif
    if (inner_open) {
        /* only a FAULT leaves it open; the item's own rollback discards
         * it too — undone here so the transaction's savepoint stack is
         * what the item loop expects */
        (void)cmt_savepoint_rollback(w, sp);
        (void)cmt_savepoint_release(w, sp);
    }
    if (out.release) out.release(&out);
    v2rd_free(&rc);
    return ret;
}

/* Fires a native-auth-season per-leg fault point for THIS envelope. */
#define ENV_FAIL_POINT(pt)                                              \
    do {                                                                \
        if (blk->fail_at == (pt) &&                                     \
            blk->fail_env_index == (uint32_t)env_index) {               \
            V2AP_ENV_VERDICT("fault-injection point %s fired at env %u "\
                             "leg %u (test harness; no real check "     \
                             "failed)", #pt, (unsigned)env_index,       \
                             (unsigned)l);                              \
            return -1;                                                  \
        }                                                               \
    } while (0)

/**
 * Execute ONE preflighted, reserved, AUTH-VERIFIED envelope inside THE
 * transaction: activate → per leg (verified-verdict bind → reads →
 * native exec → strict decode → charge → adapter apply) → finalize →
 * per-domain consumed-unit accounting. `auths` is the engine-owned
 * verdict array the per-item authorization stage filled for THIS
 * envelope — indexed by leg alone (`auths[l]`), never
 * `env_index * DNA_ENV_MAX_LEGS + leg` (R3 W4 package C: one per-item,
 * DNA_ENV_MAX_LEGS-sized buffer).
 *
 * `reason`/`reason_size` are the caller's blk->out_reason (this `blk` is
 * const, so the buffer arrives separately). The CALLEE OWNS the reason:
 * every failing site here names its own check, and the call site must
 * not overwrite what it is handed — the inner site always knows more
 * than "envelope N failed".
 *
 * `dry` (CHECKTX-P1): NULL on the apply path. Non-NULL is the per-item
 * DRY RUN (nodus_witness_v2_env_dry_run): every step below runs
 * unchanged EXCEPT the adapter application, which is replaced by
 * `effects_probe_only` (validate → probe → the ONE precondition table,
 * no mutate), and every row-identity effect of the decoded result
 * (every DELETE and every PRE_ABSENT CREATE that is not a reshaping one
 * — `nodus_v2_dry_run_row_claim`) is
 * recorded into `dry->rows`. The apply path's behaviour is byte-identical:
 * with `dry == NULL` the only new code is the branch that selects it.
 * Nodus EVM activation: an ABI-2 leg in the dry run runs probe-only (its
 * effect rows are NOT recorded; its synthetic conflict keys are), and
 * with `dry_novm` (CheckTx, NEW and RECHECK — red-team 1 F1) only its
 * shared pre-validation runs — no VM. `dry_novm` is ignored when `dry`
 * is NULL.
 *
 * @return 0 / -1 verdict / -2 node fault. On a verdict the caller rolls
 * the item's SAVEPOINT back (item code EXEC); on a fault it aborts the
 * whole block — there is no partial-envelope outcome.
 */
static int exec_one_env(nodus_witness_t *w, const nodus_v2_block_t *blk,
                        size_t env_index,
                        const uint8_t chain_id[DNA_CHAIN_ID_LEN],
                        uint64_t epoch,
                        dom_ctx_t *doms, size_t n_dom,
                        const dna_env_preflight_t *pf, dna_meter_t *m,
                        const nodus_rt_auth_verdict_t *auths,
                        nodus_rt_read_res_t *reads, uint8_t *resbuf,
                        nodus_v2_env_dry_run_t *dry, int dry_novm,
                        nodus_v2_tx_result_t *res_out,
                        char *reason, size_t reason_size) {
    /* RESERVED → ACTIVE. The reservation covered the fixed work by
     * construction, so any failure here is an accounting invariant
     * fault of this node, never a budget verdict. */
    if (dna_meter_activate(m) != DNA_METER_OK) {
        V2AP_ENV_FAULT("env %u: meter RESERVED->ACTIVE failed (state %d)",
                       (unsigned)env_index, (int)m->state);
        return -2;
    }

    const dna_env_view_t *v = &pf->view;
    /* W-C: the governed token-creation fee at this block's height, read
     * ONCE per envelope (every leg judges against the same committed
     * row) — a read fault aborts, never defaults. */
    uint64_t tc_fee = 0;
    if (env_token_create_fee(w, blk->global_height, &tc_fee,
                             reason, reason_size) != 0)
        return -2;
    /* HF-2: the rule set in force at this block's height, read ONCE per
     * envelope with the same discipline (fault = abort, never default) */
    uint8_t hf2 = 0;
    if (env_hf2_active(w, blk->global_height, &hf2, reason,
                       reason_size) != 0)
        return -2;
    /* HF-8: the delegation name rule at this block's height, read ONCE
     * per envelope with the same discipline (fault = abort, never
     * default) */
    uint8_t dlg_name = 0;
    if (env_delegate_name_required(w, blk->global_height, &dlg_name, reason,
                                   reason_size) != 0)
        return -2;
    /* HF-4: "any param-9 row", read ONCE per envelope (= per item: one
     * item is live at a time), so a vote an earlier item of this block
     * committed counts — fault = abort, never default */
    uint8_t gen2_voted = 0;
    if (env_ruleset_gen2_voted(w, &gen2_voted, reason, reason_size) != 0)
        return -2;
    /* HF-6: "any param-16 row" (RETIRED id — the param-18 vote's rule
     * (a')) and "any param-18 row" (its single use), the same discipline */
    uint8_t gen_storage_voted = 0;
    if (env_ruleset_gen_storage_voted(w, &gen_storage_voted, reason,
                                      reason_size) != 0)
        return -2;
    uint8_t gen_roles_voted = 0;
    if (env_ruleset_gen_roles_voted(w, &gen_roles_voted, reason,
                                    reason_size) != 0)
        return -2;
    /* HF-7: "any param-22 row" (the param-22 vote's single use), the same
     * discipline */
    uint8_t gen_roots_voted = 0;
    if (env_ruleset_gen_roots_voted(w, &gen_roots_voted, reason,
                                    reason_size) != 0)
        return -2;
    /* HF-9: "any param-24 row" (the param-24 vote's single use), the same
     * discipline */
    uint8_t gen_trie_voted = 0;
    if (env_ruleset_gen_trie_voted(w, &gen_trie_voted, reason,
                                   reason_size) != 0)
        return -2;
    /* HF-10: "any param-26 row" (the param-26 vote's single use) */
    uint8_t gen_slash_voted = 0;
    if (env_ruleset_gen_slash_voted(w, &gen_slash_voted, reason,
                                    reason_size) != 0)
        return -2;
    /* HF-11: "any param-27 row" (the param-27 vote's single use) and the
     * row's effective height (the CHAIN_CONFIG transition clock) */
    uint8_t gen_gov_voted = 0;
    uint64_t gov_activation = 0;
    if (env_ruleset_gen_gov_voted(w, &gen_gov_voted, reason,
                                  reason_size) != 0 ||
        env_gov_activation(w, gen_gov_voted, &gov_activation, reason,
                           reason_size) != 0)
        return -2;
    /* HF-4: the name price tiers at this block's height, once per item */
    uint64_t name_price[4];
    if (env_name_prices(w, blk->global_height, name_price, reason,
                        reason_size) != 0)
        return -2;
    /* HF-6 slice 8a: the STAKE bond floor (param 19) and the exact
     * storage bond (param 21) at this block's height, once per item, the
     * same discipline */
    uint64_t stake_min = 0, storage_bond = 0;
    if (env_stake_min(w, blk->global_height, &stake_min, reason,
                      reason_size) != 0)
        return -2;
    if (env_storage_bond(w, blk->global_height, &storage_bond, reason,
                         reason_size) != 0)
        return -2;
    /* Nodus EVM: the EVM_ACTIVE vote facts and the EVM block gas limit, once
     * per item (an earlier item's vote row counts — the HF-4 rule) */
    nodus_rt_exec_ctx_t evm_facts;
    memset(&evm_facts, 0, sizeof(evm_facts));
    if (env_evm_facts(w, blk->global_height, &evm_facts, reason,
                      reason_size) != 0)
        return -2;
    /* HF-10 Z-04: the judging generation, the SYSTEM runtime's (the block-
     * start generation, bctx.generation) — what the EVM runtime, which has
     * one compiled entry across generations, reads as ctx.rule_generation */
    uint32_t rule_gen = 0;
    {
        const dom_ctx_t *sd = dom_for(doms, n_dom, DNA_DOMAIN_SYSTEM);
        if (sd && sd->rt) rule_gen = sd->rt->generation;
    }
    /* Storage-offline rule (plan §5.6): setting 28 defined at THIS block's
     * height — blk->global_height, the height every other fact above reads
     * at and ctx.global_height below carries. The block apply, the replay
     * of a block and the CheckTx dry run (tip + 1) all come through here, so
     * one function gives one height per judged block. Read once per item. */
    uint8_t st_limit_defined = 0;
    if (env_storage_limit_defined(w, rule_gen, blk->global_height,
                                  &st_limit_defined, reason,
                                  reason_size) != 0)
        return -2;
    for (uint16_t l = 0; l < v->leg_count; l++) {
        dom_ctx_t *d = dom_for(doms, n_dom, v->leg[l].domain_id);
        if (!d || !d->rt || !rt_can_execute(d->rt)) { /* admission-scan
                                         * invariant — defensive        */
            V2AP_ENV_FAULT("env %u leg %u domain %u: runtime/exec hook "
                           "absent inside the txn (admission-scan "
                           "invariant broken on this node)",
                           (unsigned)env_index, (unsigned)l,
                           (unsigned)v->leg[l].domain_id);
            return -2;
        }
        const nodus_domain_runtime_t *rt = d->rt;

        /* The ENGINE-owned verified verdict for THIS leg. The item's
         * authorization stage refused the item unless every leg
         * verified, so an empty slot here is an engine invariant broken
         * on this node — a fault, never a verdict.
         *
         * R3 W4 package C — `auths` is the one per-item buffer, which IS
         * this envelope's base since only one item is ever live at a
         * time, so this callee indexes by leg alone — no
         * `env_index * DNA_ENV_MAX_LEGS` multiplication. */
        const nodus_rt_auth_verdict_t *av = &auths[l];
        if (av->n_signers < 1) {
            V2AP_ENV_FAULT("env %u leg %u: empty authorization verdict "
                           "slot (item auth stage invariant broken on "
                           "this node)",
                           (unsigned)env_index, (unsigned)l);
            return -2;
        }

        nodus_rt_exec_ctx_t ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.chain_id            = chain_id;
        ctx.global_height       = blk->global_height;
        ctx.epoch               = epoch;
        ctx.wire_id             = pf->wire_id;
        ctx.intent_id           = pf->intent_id;
        ctx.auth_context_commit = pf->auth_context_commit;
        ctx.leg_auth_digest     = pf->auth_digest[l];
        ctx.auth                = av;
        ctx.token_create_fee    = tc_fee;
        ctx.hf2_active          = hf2;
        ctx.ruleset_gen2_voted  = gen2_voted;
        ctx.ruleset_gen_storage_voted = gen_storage_voted;
        ctx.ruleset_gen_roles_voted = gen_roles_voted;
        ctx.ruleset_gen_roots_voted = gen_roots_voted;
        ctx.ruleset_gen_trie_voted = gen_trie_voted;
        ctx.ruleset_gen_slash_voted = gen_slash_voted;
        ctx.ruleset_gen_gov_voted = gen_gov_voted;
        ctx.storage_limit_defined = st_limit_defined;
        ctx.gov_activation_height = gov_activation;
        ctx.delegate_name_required = dlg_name;
        memcpy(ctx.name_price, name_price, sizeof(ctx.name_price));
        ctx.stake_min           = stake_min;
        ctx.storage_bond        = storage_bond;
        /* Nodus EVM (design §10): the block environment an ABI-2 runtime
         * reads — the Comet header seconds and the EVM block gas limit
         * (chain_config param 15 at this height, the compiled default
         * without a row). No ABI-1 hook reads either. */
        ctx.block_time_s        = blk->timestamp;
        ctx.evm_block_gas_limit = evm_facts.evm_block_gas_limit;
        ctx.hf3_active          = evm_facts.hf3_active;
        ctx.gas_price_on        = evm_facts.gas_price_on;
        ctx.evm_active_voted    = evm_facts.evm_active_voted;
        ctx.mldsa_active        = evm_facts.mldsa_active;
        ctx.mldsa_active_voted  = evm_facts.mldsa_active_voted;
        ctx.chain_initial_height = evm_facts.chain_initial_height; /* F5 */
        /* Nodus EVM pairing rule: every leg's verified verdict (the item's
         * auth stage verified and filled `auths` for all legs before this
         * envelope executes), so the EVM runtime can bind
         * its sender to the CORE EVMFUND leg's signers (runtime.h) */
        ctx.env_auths           = auths;
        ctx.env_auth_count      = v->leg_count;
        ctx.rule_generation     = rule_gen;

        /* ── Nodus EVM: a runtime-ABI-2 leg reads at RUN TIME through the
         * engine's reader and returns an effect STREAM (design §3/§4) —
         * its own path, exec_evm_leg. The executing dry run (`dry`,
         * novm 0) runs the SAME path probe-only on a fresh overlay with
         * no savepoint (design §4); the `dry_novm` form — what CheckTx
         * runs for every entry since red-team 1 F1 — runs only the shared
         * pre-validation (design §8 — no VM). */
        if (rt->runtime_abi == NODUS_DOMAIN_RUNTIME_ABI_V2) {
            int erc = exec_evm_leg(w, blk, env_index, l, d, &ctx, pf, m,
                                   resbuf, res_out, dry, dry_novm,
                                   reason, reason_size);
            if (erc != 0) return erc;    /* -1 verdict / -2 fault / -3
                                          * authorization-binding class  */
            continue;
        }

        /* ── mediated reads: request phase → engine-charged execution ─
         * TRUST NOTE: the count/length rejects below detect a hook that
         * LIES about how much it wrote; they cannot detect a compiled
         * hook that ignores the caps it was handed and scribbles past
         * its buffer — an in-process C function pointer is inside the
         * trust boundary by construction (nodus_witness_v2_adapter.h
         * "broken TRUSTED component"). The caps are the contract; the
         * checks are tamper-evidence, not memory safety. */
        uint16_t n_reads = 0;
        if (rt->read_plan) {
            nodus_rt_read_req_t reqs[NODUS_RT_MAX_READS];
            memset(reqs, 0, sizeof(reqs));
            uint16_t nr = 0;
            int prc = rt->read_plan(rt, v, l, &ctx, reqs,
                                    NODUS_RT_MAX_READS, &nr);
            if (prc == -2) {             /* hook backend: node fault     */
                V2AP_ENV_FAULT("env %u leg %u domain %u op %u: read_plan "
                               "hook backend failure",
                               (unsigned)env_index, (unsigned)l,
                               (unsigned)d->domain_id,
                               (unsigned)v->leg[l].runtime_op);
                return -2;
            }
            if (prc != 0) {              /* deterministic refusal        */
                V2AP_ENV_VERDICT("env %u leg %u domain %u op %u: "
                                 "read_plan refused (rc %d)",
                                 (unsigned)env_index, (unsigned)l,
                                 (unsigned)d->domain_id,
                                 (unsigned)v->leg[l].runtime_op, prc);
                /* HF-10 Z-04: a refusal that reads the authorization
                 * verdict keeps its class (the hook returns it only from
                 * generation 7) */
                return prc == NODUS_RT_REFUSE_AUTHBIND ? prc : -1;
            }
            if (nr > NODUS_RT_MAX_READS) {            /* over-plan       */
                V2AP_ENV_VERDICT("env %u leg %u domain %u: read_plan "
                                 "over-planned %u reads (max %u)",
                                 (unsigned)env_index, (unsigned)l,
                                 (unsigned)d->domain_id, (unsigned)nr,
                                 (unsigned)NODUS_RT_MAX_READS);
                return -1;
            }
            for (uint16_t r = 0; r < nr; r++) {
                if (reqs[r].key_len < 1 ||
                    reqs[r].key_len > DNA_EFFECT_MAX_KEY_LEN) {
                    V2AP_ENV_VERDICT("env %u leg %u domain %u: read %u "
                                     "key_len %u out of range [1,%u]",
                                     (unsigned)env_index, (unsigned)l,
                                     (unsigned)d->domain_id, (unsigned)r,
                                     (unsigned)reqs[r].key_len,
                                     (unsigned)DNA_EFFECT_MAX_KEY_LEN);
                    return -1;
                }
                /* strictly ascending (op_id, key): duplicates AND
                 * disorder both reject — an ambiguous read list has no
                 * canonical charge order */
                if (r > 0 && read_req_cmp(&reqs[r - 1], &reqs[r]) >= 0) {
                    V2AP_ENV_VERDICT("env %u leg %u domain %u: read plan "
                                     "not strictly ascending at index %u "
                                     "(duplicate or disordered key)",
                                     (unsigned)env_index, (unsigned)l,
                                     (unsigned)d->domain_id, (unsigned)r);
                    return -1;
                }
            }
            ENV_FAIL_POINT(V2AP_FAIL_AFTER_READ_PLAN);
            for (uint16_t r = 0; r < nr; r++) {
                nodus_adapter_status_t ast =
                    nodus_witness_v2_read_one(w, rt, &reqs[r], &reads[r]);
                if (ast == NODUS_ADAPTER_ERR_STORAGE_FAULT ||
                    ast == NODUS_ADAPTER_ERR_ARG) {
                    V2AP_ENV_FAULT("env %u leg %u domain %u: mediated "
                                   "read %u storage/arg fault (adapter "
                                   "status %d)",
                                   (unsigned)env_index, (unsigned)l,
                                   (unsigned)d->domain_id, (unsigned)r,
                                   (int)ast);
                    return -2;           /* node fault, never "absent"   */
                }
                if (ast != NODUS_ADAPTER_OK) {
                    V2AP_ENV_VERDICT("env %u leg %u domain %u: mediated "
                                     "read %u refused (adapter status "
                                     "%d)",
                                     (unsigned)env_index, (unsigned)l,
                                     (unsigned)d->domain_id, (unsigned)r,
                                     (int)ast);
                    return -1;           /* NO_ADAPTER/UNKNOWN_OP/SHAPE:
                                          * deterministic verdict        */
                }
                /* exactly ONE w_read per executed read, from the sealed
                 * plan-pinned policy — the engine is the only charger */
                dna_meter_status_t ms =
                    dna_meter_charge_read(m, d->domain_id);
                if (ms == DNA_METER_ERR_FAULT) {
                    V2AP_ENV_FAULT("env %u leg %u domain %u: meter "
                                   "accounting fault charging read %u",
                                   (unsigned)env_index, (unsigned)l,
                                   (unsigned)d->domain_id, (unsigned)r);
                    return -2;
                }
                if (ms != DNA_METER_OK) {             /* budget verdict  */
                    V2AP_ENV_VERDICT("env %u leg %u domain %u: read %u "
                                     "exceeded the unit budget (meter "
                                     "status %d)",
                                     (unsigned)env_index, (unsigned)l,
                                     (unsigned)d->domain_id, (unsigned)r,
                                     (int)ms);
                    return -1;
                }
            }
            n_reads = nr;
            ENV_FAIL_POINT(V2AP_FAIL_AFTER_READS);
        }

        /* ── native compiled execution → canonical result bytes ─────── */
        size_t rl = 0;
        memset(resbuf, 0, DNA_EFFECT_MAX_TOTAL_LEN);
        {
            int xrc = rt->exec(rt, v, l, &ctx, reads, n_reads,
                               resbuf, DNA_EFFECT_MAX_TOTAL_LEN, &rl);
            if (xrc == -2) {             /* hook backend: node fault     */
                V2AP_ENV_FAULT("env %u leg %u domain %u op %u: exec hook "
                               "backend failure",
                               (unsigned)env_index, (unsigned)l,
                               (unsigned)d->domain_id,
                               (unsigned)v->leg[l].runtime_op);
                return -2;
            }
            if (xrc != 0) {              /* deterministic refusal        */
                V2AP_ENV_VERDICT("env %u leg %u domain %u op %u: runtime "
                                 "exec refused (rc %d)",
                                 (unsigned)env_index, (unsigned)l,
                                 (unsigned)d->domain_id,
                                 (unsigned)v->leg[l].runtime_op, xrc);
                /* HF-10 Z-04: the verdict-reading class passes through */
                return xrc == NODUS_RT_REFUSE_AUTHBIND ? xrc : -1;
            }
        }
        if (rl > DNA_EFFECT_MAX_TOTAL_LEN) {
            V2AP_ENV_VERDICT("env %u leg %u domain %u: exec hook claimed "
                             "%llu result bytes (max %llu)",
                             (unsigned)env_index, (unsigned)l,
                             (unsigned)d->domain_id,
                             (unsigned long long)rl,
                             (unsigned long long)DNA_EFFECT_MAX_TOTAL_LEN);
            return -1;
        }
        ENV_FAIL_POINT(V2AP_FAIL_AFTER_EXEC_HOOK);

        /* exact-length strict decode: canonical order, logical-key
         * uniqueness, kind/precondition legality — all codec-enforced;
         * a malformed result from a compiled runtime is the same bytes
         * on every node, hence a VERDICT */
        dna_effect_view_t ev;
        if (dna_effect_result_decode(resbuf, rl, &ev) != 0) {
            V2AP_ENV_VERDICT("env %u leg %u domain %u: strict decode of "
                             "the %llu-byte runtime result failed "
                             "(non-canonical effect list)",
                             (unsigned)env_index, (unsigned)l,
                             (unsigned)d->domain_id,
                             (unsigned long long)rl);
            return -1;
        }
        ENV_FAIL_POINT(V2AP_FAIL_AFTER_EFFECT_DECODE);

        /* charge BEFORE mutation (the season's step order): w_effect ×
         * actual count + w_effectbyte × actual canonical bytes, gated
         * by the leg's declared ceilings */
        dna_meter_status_t ms = dna_meter_charge_effects(m, d->domain_id,
                                                         &ev);
        if (ms == DNA_METER_ERR_FAULT) {
            V2AP_ENV_FAULT("env %u leg %u domain %u: meter accounting "
                           "fault charging %u effects",
                           (unsigned)env_index, (unsigned)l,
                           (unsigned)d->domain_id,
                           (unsigned)ev.effect_count);
            return -2;
        }
        if (ms != DNA_METER_OK) {
            V2AP_ENV_VERDICT("env %u leg %u domain %u: %u effects "
                             "exceeded the declared ceiling / unit budget "
                             "(meter status %d)",
                             (unsigned)env_index, (unsigned)l,
                             (unsigned)d->domain_id,
                             (unsigned)ev.effect_count, (int)ms);
            return -1;
        }
        ENV_FAIL_POINT(V2AP_FAIL_AFTER_EFFECT_CHARGE);

        /* adapter application: validate → probe → the ONE precondition
         * decision table → mutate, all through the runtime's compiled
         * adapter, scoped by rt->domain_id and nothing else. Fault
         * point 37 (burn season) injects a MID-EFFECT-LIST stop after
         * the named applied effect; the ERR_INJECTED it produces rides
         * the ordinary deterministic-verdict abort below, so rollback
         * is proven through the same path every real rejection takes. */
        uint16_t fidx = 0;
        uint32_t stop_after = UINT32_MAX;
        if (blk->fail_at == V2AP_FAIL_AFTER_EFFECT_APPLY &&
            blk->fail_env_index == (uint32_t)env_index &&
            blk->fail_effect_index < ev.effect_count)
            stop_after = blk->fail_effect_index;
        nodus_adapter_status_t ast;
        if (dry) {
            /* CHECKTX-P1 dry run: the same decision, no mutation; the
             * row-identity rows are the mempool's conflict keys. */
            if (dry_run_note_rows(dry, d->domain_id, rt->adapter,
                                  &ev) != 0) {
                V2AP_ENV_FAULT("env %u leg %u domain %u: allocation of the "
                               "dry run's row list failed",
                               (unsigned)env_index, (unsigned)l,
                               (unsigned)d->domain_id);
                return -2;
            }
            /* HF-4 (design §2 "Same owner, two names pending"): a CORE
             * NAME_REGISTER leg also claims a SYNTHETIC OWNER(owner) row,
             * so one node's mempool admits one registration per owner
             * (the effect rows key only NAME(name)). Mempool only: the
             * apply path never reaches this branch. */
            {
                uint32_t oop = 0;
                uint8_t  okey[64];
                int krc = nodus_rt_core_name_owner_key(v, l, av, &oop,
                                                       okey);
                if (krc < 0) {
                    V2AP_ENV_FAULT("env %u leg %u: the owner key of an "
                                   "executed registration is underivable "
                                   "(engine invariant broken on this "
                                   "node)", (unsigned)env_index,
                                   (unsigned)l);
                    return -2;
                }
                if (krc == 0) {
                    nodus_v2_dry_run_row_t *grown = realloc(
                        dry->rows, (dry->n_rows + 1) * sizeof(*grown));
                    if (!grown) {
                        V2AP_ENV_FAULT("env %u leg %u: allocation of the "
                                       "dry run's owner key failed",
                                       (unsigned)env_index, (unsigned)l);
                        return -2;
                    }
                    dry->rows = grown;
                    nodus_v2_dry_run_row_t *r = &dry->rows[dry->n_rows++];
                    memset(r, 0, sizeof(*r));
                    r->domain_id = d->domain_id;
                    r->op_id     = oop;
                    r->key_len   = 64;
                    memcpy(r->key, okey, 64);
                }
            }
            ast = effects_probe_only(w, rt, &ev, &fidx);
        } else {
            ast = nodus_witness_v2_effects_apply_ex(w, rt, &ev, &fidx,
                                                    stop_after);
        }
        if (ast == NODUS_ADAPTER_ERR_STORAGE_FAULT ||
            ast == NODUS_ADAPTER_ERR_ARG) {
            V2AP_ENV_FAULT("env %u leg %u domain %u: storage/arg fault "
                           "applying effect %u of %u (adapter status %d)",
                           (unsigned)env_index, (unsigned)l,
                           (unsigned)d->domain_id, (unsigned)fidx,
                           (unsigned)ev.effect_count, (int)ast);
            return -2;                   /* node fault                   */
        }
        if (ast != NODUS_ADAPTER_OK) {            /* precondition etc.   */
            V2AP_ENV_VERDICT("env %u leg %u domain %u: effect %u of %u "
                             "rejected by the adapter (status %d - "
                             "precondition/probe)",
                             (unsigned)env_index, (unsigned)l,
                             (unsigned)d->domain_id, (unsigned)fidx,
                             (unsigned)ev.effect_count, (int)ast);
            return -1;
        }

        /* F38 (O11): the leg at blk->fail_leg_index has now FULLY
         * applied every one of its effects, and the NEXT leg of the same
         * envelope has not started. This is the HALF-ENVELOPE point: for
         * a cross-domain staking envelope it fires between the SYSTEM
         * record leg's row writes and the CORE funding leg, so a test
         * can prove that a record without its funding (or funding
         * without its record) never survives. It rides the ordinary
         * deterministic-verdict abort, exactly like F37, so the rollback
         * it proves is the one every real rejection takes. */
        if (blk->fail_at == V2AP_FAIL_AFTER_LEG_APPLY &&
            blk->fail_env_index == (uint32_t)env_index &&
            blk->fail_leg_index == (uint32_t)l) {
            V2AP_ENV_VERDICT("fault-injection point "
                             "V2AP_FAIL_AFTER_LEG_APPLY fired at env %u "
                             "leg %u (test harness; no real check "
                             "failed)",
                             (unsigned)env_index, (unsigned)l);
            return -1;
        }
    }

    /* ACTIVE → FINALIZED: unused units return to the budgets. */
    if (dna_meter_finalize(m) != DNA_METER_OK) {
        V2AP_ENV_FAULT("env %u: meter ACTIVE->FINALIZED failed (state %d)",
                       (unsigned)env_index, (int)m->state);
        return -2;
    }

    /* Per-domain consumed-unit accounting for the DomainUpdate resource
     * fields (ACTUAL consumed units, not the reservation). Each item's
     * consumed units are bounded by its own declared ceiling (the
     * meter's CEILING gate) and are the real fixed work plus the real
     * effect counts / bytes and reads / writes × the policy weights.
     * Below the HF-3 height the block budgets also bound the sum; from
     * it the global and quota-0 budgets are unbounded (res_meter.h
     * flags), so nothing bounds the per-block SUM except the item count
     * — the checked add below is the guard: a wrap is a node FAULT,
     * never a silently wrong res_cost. */
    for (uint16_t l = 0; l < v->leg_count; l++) {
        dom_ctx_t *d = dom_for(doms, n_dom, v->leg[l].domain_id);
        if (!d) {
            V2AP_ENV_FAULT("env %u leg %u: domain %u vanished from the "
                           "block-start snapshot during consumed-unit "
                           "accounting",
                           (unsigned)env_index, (unsigned)l,
                           (unsigned)v->leg[l].domain_id);
            return -2;
        }
        if (dna_ck_add_u64(d->res_cost, m->dom_consumed[l],
                           &d->res_cost) != 0) {
            V2AP_ENV_FAULT("env %u leg %u domain %u: consumed-unit "
                           "accumulator overflowed",
                           (unsigned)env_index, (unsigned)l,
                           (unsigned)d->domain_id);
            return -2;
        }
    }
    return 0;
}

/**
 * `RELEASE SAVEPOINT <name>`. The witness DB layer ships
 * `nodus_witness_db_savepoint` and
 * `nodus_witness_db_rollback_to_savepoint` (nodus_witness_db.h:486-487)
 * but no release, and a savepoint that is rolled back is still ACTIVE
 * until it is released — so the cometbft lane, which opens one per item,
 * needs this to avoid accumulating one nesting level per transaction in
 * the block.
 *
 * The name is ENGINE-GENERATED (`cmt_item_<n>`), never caller- or
 * peer-derived, which is what makes inlining it into the SQL safe — the
 * same contract the two shipped helpers state.
 *
 * @return 0 / -1.
 */
static int cmt_savepoint_release(nodus_witness_t *w, const char *name)
{
    char sql[96];

    snprintf(sql, sizeof(sql), "RELEASE SAVEPOINT %s", name);
    return exec_sql(w, sql);
}

/**
 * `ROLLBACK TO SAVEPOINT <name>` (nodus_witness_db_rollback_to_savepoint)
 * and the chain_config lookup cache made COLD — every item / claim / inner
 * savepoint of the cometbft lane rolls back through here.
 *
 * Why (HF-6 red-team round 1 close-out): a chain_config row written
 * inside the savepoint marks the cache cold (rt_native.c, the SYSTEM
 * adapter's "invalidate-before-commit" rule), but a lookup LATER in the
 * same savepoint re-warms it from the database — which then holds the
 * uncommitted row. Rolled back, the row is gone and a warm cache would
 * still answer with it, while a cold one re-reads the database
 * (nodus_witness_chain_config.c: a hit and the DB-direct fallback answer
 * identically only while the cache holds exactly the committed rows).
 * Cooling is always safe — the next lookup re-warms from the database —
 * and costs one re-warm SELECT. Unconditional: a failed ROLLBACK TO
 * leaves the cache cold too.
 *
 * @return nodus_witness_db_rollback_to_savepoint's return.
 */
static int cmt_savepoint_rollback(nodus_witness_t *w, const char *name)
{
    int rc = nodus_witness_db_rollback_to_savepoint(w, name);

    w->chain_config_cache_warm = false;
    return rc;
}

/**
 * The GOVERNING COMMITTEE SNAPSHOT for a block at `height` — the
 * authority a committee-indexed (`auth_kind` 2) leg's approvals are
 * verified against.
 *
 * FACTORED OUT of the phase-0b block it used to be written inline in,
 * with the logic byte-for-byte unchanged: the same
 * `nodus_committee_get_for_block_alloc` at the same governing height
 * `height - 1` (the SAME authority the legacy chain-config apply
 * consults — nodus_witness_chain_config.c's lookup_height =
 * commit_block - 1), the same contract bound on the member count, the
 * same per-member fingerprint, the same set hash, the same epoch. It
 * became a function when two lanes had to resolve it (the legacy lane
 * is deleted since tokenomics-v3 P4); a drift here would make two
 * builds reach different authorization verdicts for the same bytes,
 * which is a chain split.
 *
 * The transaction can neither carry nor select the snapshot: nothing in
 * an envelope names an epoch, a height or a set hash; approvals merely
 * FAIL against the wrong one. An EMPTY committee is deterministic chain
 * state and flows into the view (the auth hook rejects kind-2 legs at
 * count 0).
 *
 * On success `*out_pubkeys` / `*out_fps` / `*out_powers` (HF-2: the
 * seats' voting powers, view->powers) receive heap buffers the CALLER
 * frees; on every failure they are left as they were.
 *
 * @return 0 resolved (possibly empty); 1 `height` is 0, so the governing
 *         height would be below genesis — the CALLER decides the class,
 *         because it differs by lane; -2 node-local fault, with the
 *         reason written into (reason, reason_size).
 */
static int committee_snapshot_for_height(nodus_witness_t *w, uint64_t height,
                                         nodus_rt_committee_t *view,
                                         uint8_t **out_pubkeys,
                                         uint8_t (**out_fps)[64],
                                         uint64_t **out_powers,
                                         char *reason, size_t reason_size)
{
    nodus_committee_member_t *mem = NULL;
    uint8_t                  *cm_pubkeys = NULL;
    uint8_t                 (*cm_fps)[64] = NULL;
    uint64_t                 *cm_powers = NULL;
    int                       cm_count = 0;

    if (height == 0) {
        return 1;                                    /* below genesis    */
    }
    if (nodus_committee_get_for_block_alloc(w, height - 1, &mem,
                                            &cm_count) != 0) {
        V2AP_ENV_FAULT("phase 0b: governing committee lookup at height "
                       "%llu failed on this node",
                       (unsigned long long)(height - 1));
        return -2;
    }
    if (cm_count < 0 || cm_count > DNA_MAX_ACTIVE_VALIDATORS) {
        free(mem);
        V2AP_ENV_FAULT("phase 0b: committee resolution returned %d "
                       "members, outside the contract [0,%u]",
                       cm_count, (unsigned)DNA_MAX_ACTIVE_VALIDATORS);
        return -2;                       /* out-of-contract resolution   */
    }
    if (cm_count > 0) {
        int ci;

        cm_pubkeys = malloc((size_t)cm_count * NODUS_CC_PUBKEY_SIZE);
        cm_fps = malloc((size_t)cm_count * 64);
        cm_powers = malloc((size_t)cm_count * sizeof(*cm_powers));
        if (!cm_pubkeys || !cm_fps || !cm_powers) {
            free(cm_pubkeys);
            free(cm_fps);
            free(cm_powers);
            free(mem);
            V2AP_ENV_FAULT("phase 0b: allocation for the %d-member "
                           "committee snapshot failed", cm_count);
            return -2;
        }
        for (ci = 0; ci < cm_count; ci++) {
            memcpy(cm_pubkeys + (size_t)ci * NODUS_CC_PUBKEY_SIZE,
                   mem[ci].pubkey, NODUS_CC_PUBKEY_SIZE);
            /* HF-2 (GW-1): the seat's VOTING POWER, copied out BEFORE
             * `mem` is freed below, in the same seat order the approvals
             * index. HF-6 slice 5b: it is the member's `power`, which
             * nodus_committee_get_for_block fills (cache hit and miss
             * alike) from nodus_witness_vset_powers over the epoch's
             * snapshot — the SAME helper the block-commit validator set
             * uses (nodus_witness_cmt_app.c's FinalizeBlock
             * validator-update loop). For a ruleset-1 snapshot that is
             * floor(total_stake / DNAC_DECIMAL_UNIT), byte-identical to
             * the pre-slice-5 derivation; for ruleset 2 the counted
             * power (design rev 6 §5 "HF-2 yönetişim gücü"). */
            cm_powers[ci] = mem[ci].power;
            if (qgp_sha3_512(mem[ci].pubkey, NODUS_CC_PUBKEY_SIZE,
                             cm_fps[ci]) != 0) {
                free(cm_pubkeys);
                free(cm_fps);
                free(cm_powers);
                free(mem);
                V2AP_ENV_FAULT("phase 0b: hash backend failed on "
                               "committee member %d of %d", ci, cm_count);
                return -2;
            }
        }
        if (nodus_rt_committee_set_hash((const uint8_t (*)[64])cm_fps,
                                        (uint32_t)cm_count,
                                        view->set_hash) != 0) {
            free(cm_pubkeys);
            free(cm_fps);
            free(cm_powers);
            free(mem);
            V2AP_ENV_FAULT("phase 0b: committee set-hash over %d members "
                           "failed", cm_count);
            return -2;
        }
        view->pubkeys = cm_pubkeys;
        view->fps = (const uint8_t (*)[64])cm_fps;
        view->powers = cm_powers;
        *out_pubkeys = cm_pubkeys;
        *out_fps = cm_fps;
        *out_powers = cm_powers;
    }
    free(mem);
    view->count = (uint32_t)cm_count;
    view->epoch = nodus_v2_epoch_for_height(height - 1);
    return 0;
}

/**
 * THE ITEM'S REPLAY GUARD — the committed intent index, then the
 * committed wire index (the SQL the item loop has always run; CheckTx's
 * admission lane runs the intent half textually, nodus_witness_verify.c
 * "Committed-intent replay"). FACTORED OUT of the Comet item loop with
 * the statements and fault texts unchanged (CHECKTX-P1) so the dry run
 * asks the SAME question.
 *
 * @param item  the item index, for the fault text only.
 * @return 0 with `*hit` set (1 = replay); -2 a node-local fault, reason
 *         written into (reason, reason_size).
 *
 * HF-3 rule 6b (decision 2026-10-01-hf3-comet-only-block-bounds.md answer
 * 12): EXPORTED as nodus_witness_v2_replay_guard so the proposal seam
 * (nodus_witness_v2_produce.c) asks the SAME question from the HF-3
 * height; env_replay_guard below is a one-line wrapper, so the dry run
 * and the item loop run these statements unchanged.
 */
int nodus_witness_v2_replay_guard(nodus_witness_t *w,
                                  const dna_env_preflight_t *p,
                                  uint32_t generation,
                                  size_t item, int *hit,
                                  char *reason, size_t reason_size)
{
    static const char *const guard_sql[2] = {
        "SELECT 1 FROM v2_intent_index WHERE intent_id = ?1",
        "SELECT 1 FROM v2_tx_index WHERE tx_id = ?1"
    };
    /* HF-7 P1c-2 (Kurultay #27 summary item 5, design §10.2 item 7): from
     * the roots generation the guard is the rooted replay relation ONLY;
     * the two index tables above stay node-local RPC indexes. Same
     * order (intent, then wire), same binding, same fault texts. */
    static const char *const guard_sql_roots[2] = {
        "SELECT 1 FROM v2_replay WHERE intent_id = ?1",
        "SELECT 1 FROM v2_replay WHERE tx_id = ?1"
    };
    const char *const *sqls = generation >= NODUS_RT_GEN_ROOTS
                                  ? guard_sql_roots : guard_sql;
    const uint8_t *guard_id[2] = { p->intent_id, p->wire_id };
    int g;

    *hit = 0;
    for (g = 0; g < 2 && !*hit; g++) {
        sqlite3_stmt *st = NULL;
        int rc;

        if (sqlite3_prepare_v2(w->db, sqls[g], -1, &st, NULL)
            != SQLITE_OK) {
            V2AP_ENV_FAULT("cometbft item %llu: the replay guard could not "
                           "be prepared on this node",
                           (unsigned long long)item);
            return -2;
        }
        sqlite3_bind_blob(st, 1, guard_id[g], 64, SQLITE_TRANSIENT);
        rc = sqlite3_step(st);
        sqlite3_finalize(st);
        if (rc == SQLITE_ROW) {
            *hit = 1;
        } else if (rc != SQLITE_DONE) {
            V2AP_ENV_FAULT("cometbft item %llu: the replay guard failed to "
                           "step on this node (sqlite rc %d)",
                           (unsigned long long)item, rc);
            return -2;
        }
    }
    return 0;
}

static int env_replay_guard(nodus_witness_t *w, const dna_env_preflight_t *p,
                            uint32_t generation, size_t item, int *hit,
                            char *reason, size_t reason_size)
{
    return nodus_witness_v2_replay_guard(w, p, generation, item, hit, reason,
                                         reason_size);
}

/* HF-7 P1c-2 — phase 12d. Contract: nodus_witness_v2_apply.h. */
int nodus_witness_v2_replay_prune(nodus_witness_t *w, uint32_t generation,
                                  uint64_t height, uint64_t *n_deleted,
                                  char *reason, size_t reason_size)
{
    sqlite3_stmt *st = NULL;
    int rc;

    if (n_deleted) *n_deleted = 0;
    if (generation < NODUS_RT_GEN_ROOTS) return 0;   /* below ROOTS: inert */
    if (!w || !w->db || height > (uint64_t)INT64_MAX) {
        V2AP_ENV_FAULT("phase 12d: the replay prune was handed no database "
                       "or the height %llu, beyond the INTEGER range",
                       (unsigned long long)height);
        return -2;
    }
    if (sqlite3_prepare_v2(w->db,
            "DELETE FROM v2_replay WHERE expiry_height <= ?1", -1, &st,
            NULL) != SQLITE_OK) {
        V2AP_ENV_FAULT("phase 12d: could not prepare the v2_replay prune "
                       "at height %llu", (unsigned long long)height);
        return -2;
    }
    sqlite3_bind_int64(st, 1, (sqlite3_int64)height);
    rc = sqlite3_step(st);
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE) {
        V2AP_ENV_FAULT("phase 12d: the v2_replay prune at height %llu failed "
                       "(sqlite rc %d)", (unsigned long long)height, rc);
        return -2;
    }
    if (n_deleted) *n_deleted = (uint64_t)sqlite3_changes(w->db);
    return 0;
}

/**
 * THE ITEM'S PER-LEG ADMISSION — the resolved runtime exists and carries
 * exec + auth hooks, the leg is an INVOKE, the committed ruleset OWNS the
 * runtime_op, the auth_kind is on the runtime's allowlist, and the
 * domain's committed per-block quota has room. FACTORED OUT of the Comet
 * item loop with the predicate, the order and the classes unchanged
 * (CHECKTX-P1) so the dry run asks the SAME question.
 *
 * @param n_envs  the block's envelope count (1 for the dry run's
 *                one-item block) — the bound of the proven-unreachable
 *                n_tx FAULT below.
 * @param item    the item index, for the fault text only.
 * @return 0 admitted; -1 refused with `*code` set (ADMISSION or
 *         CAPACITY); -2 the one-leg-per-domain invariant broke on this
 *         node, reason written into (reason, reason_size).
 */
static int env_admit_legs(const dna_env_view_t *v, dom_ctx_t *doms,
                          size_t n_dom, uint64_t n_envs, size_t item,
                          uint32_t *code, char *reason, size_t reason_size)
{
    uint16_t l;
    unsigned n_abi2 = 0;

    for (l = 0; l < v->leg_count; l++) {
        dom_ctx_t *d = dom_for(doms, n_dom, v->leg[l].domain_id);
        uint8_t ak = v->leg[l].auth_kind;

        /* Nodus EVM: at most ONE runtime-ABI-2 leg per envelope — the meter
         * carries one streamed leg (res_meter.h plan.stream_leg). Only
         * the EVM domain speaks ABI 2, and legs are one per domain, so a
         * second one cannot occur today; the check keeps it a refusal,
         * never an unmetered leg. */
        if (d && d->rt && d->rt->runtime_abi == NODUS_DOMAIN_RUNTIME_ABI_V2)
            n_abi2++;
        if (!d || !d->rt || !rt_can_execute(d->rt) || !d->rt->auth ||
            n_abi2 > 1 ||
            v->leg[l].access_mode != DNA_ENV_ACCESS_INVOKE ||
            !rt_owns_runtime_op(d->rt, v->leg[l].runtime_op) ||
            ak >= 32 ||
            (d->rt->allowed_auth_kinds & NODUS_RT_AUTHKIND_BIT(ak)) == 0) {
            *code = NODUS_V2_TX_ERR_ADMISSION;
            return -1;
        }
        /* R3 W4 package C — PROVEN, not policy, and split from the quota
         * check below (they used to share one `||` and one CAPACITY
         * verdict). A domain cannot appear twice in one envelope's leg
         * list (env_wire.c:364-365 decode / :276 encode both refuse a
         * domain_id that is not strictly ascending), so this domain's
         * `n_tx` — incremented once per LEG naming it — can never reach
         * the block's own `n_envs`. Reaching this branch means that
         * invariant broke on THIS node: a FAULT, never the CAPACITY
         * verdict the quota half below still is. */
        if (d->n_tx >= n_envs) {
            V2AP_ENV_FAULT("cometbft item %llu leg %u: domain %u's n_tx "
                           "reached the block's own n_envs (%llu) - the "
                           "one-leg-per-domain-per-envelope invariant "
                           "(env_wire.c:364-365) broke on this node",
                           (unsigned long long)item, (unsigned)l,
                           (unsigned)d->domain_id,
                           (unsigned long long)n_envs);
            return -2;
        }
        /* the committed manifest's own per-domain quota — CAPACITY,
         * because it is about what is LEFT, not about the bytes */
        if (d->man.quota_tx_per_block != 0 &&
            d->n_tx + 1 > (uint32_t)d->man.quota_tx_per_block) {
            *code = NODUS_V2_TX_ERR_CAPACITY;
            return -1;
        }
    }
    return 0;
}

/**
 * THE HF-1 GAS-PRICE FEE RULE (decision docs/plans/decisions/2026-09-25-
 * gas-price.md; design docs/plans/2026-09-26-hf1-gas-price-design.md
 * §2.2). ONE helper, two callers: the Comet item loop at the block's own
 * height and the CheckTx dry run at tip + 1 — both right after per-leg
 * admission and BEFORE the meter reservation, so a refused item has
 * reserved nothing.
 *
 *   price = the committed GAS_PRICE_RAW_PER_UNIT row active at `height`
 *           (nodus_chain_config_get_u64, default 0 — no row = 0).
 *   price 0            → the rule is OFF: return 0 before ANY other
 *                        test. No floor check here, no comparison — the
 *                        flat floors stay where they were (the CORE exec
 *                        hooks, nodus_witness_rt_native.c), so a chain
 *                        without a price row behaves byte-identically to
 *                        0.19.79 (design D3).
 *   all legs SYSTEM    → exempt (governance; its fee must be 0 anyway,
 *                        rt_native's CHAIN_CONFIG exec) — a vote can
 *                        always lower the price again (design G3).
 *   otherwise          → required = res_max_total_units × price, checked
 *                        u64 multiply. An overflow is a VERDICT, not a
 *                        fault: no u64 fee_amount can pay a product that
 *                        does not fit in u64, so "overflow ⇒ refuse" is
 *                        exactly the 128-bit comparison. Refuse when
 *                        fee_amount < max(required, the flat floor).
 *
 * DETERMINISM: the price is read ONLY from committed chain_config rows
 * at the caller's height (the cache and the DB fallback answer
 * identically, nodus_witness_chain_config.c); the exemption reads only
 * the envelope's leg domains; the comparison is total integer
 * arithmetic. No clock, no local setting, no mempool state.
 *
 * @return 0 pass (rule off, exempt, or paid); -1 refused with `*code` =
 *         NODUS_V2_TX_ERR_FEE; -2 the committed price could not be read
 *         on this node — a FAULT, never a verdict (the three-valued
 *         get_u64 contract, nodus_chain_config.h), reason written into
 *         (reason, reason_size).
 *
 * HF-3 (design 2026-10-01-hf3-comet-block-bounds-design.md §0.2): the body
 * is split into its two exported halves, nodus_witness_v2_gas_price_at
 * (the read) and nodus_witness_v2_gas_price_judge (the pure rule), so the
 * proposal seam can read the price ONCE per run and judge every envelope
 * with the SAME rule. env_gas_price_check (below the two) is exactly the
 * two in sequence — the same statements, the same order, the same answers
 * as before the split.
 */
int nodus_witness_v2_gas_price_at(nodus_witness_t *w, uint64_t height,
                                  uint64_t *price_out,
                                  char *reason, size_t reason_size)
{
    uint64_t price = 0;
    int      crc;

    crc = nodus_chain_config_get_u64(
        w, (uint8_t)DNAC_CFG_GAS_PRICE_RAW_PER_UNIT, height, 0ULL, &price);
    if (crc < 0) {
        V2AP_ENV_FAULT("gas price: GAS_PRICE_RAW_PER_UNIT at height %llu "
                       "is unreadable on this node - refusing to judge a "
                       "fee against a guessed price",
                       (unsigned long long)height);
        return -2;
    }
    *price_out = price;
    return 0;
}

int nodus_witness_v2_gas_price_judge(const dna_env_view_t *v, uint64_t price,
                                     uint32_t *code,
                                     char *reason, size_t reason_size)
{
    uint64_t required = 0, floor_fee;
    uint16_t l;
    int      all_system = 1;

    if (price == 0) {
        /* Operator decision D1 (docs/plans/decisions/2026-10-05-nodus-evm-
         * redteam1-operator.md): while the price in force is 0 the EVM
         * stops — a CALL, CREATE or DEPOSIT leg would buy gas for nothing
         * (w_gas units unpriced). The exits stay open: WITHDRAW and
         * REDEEM (fixed 21 000 gas, no code runs). Every other envelope
         * passes exactly as before; an EVM-domain leg never reaches this
         * judge on a chain without the EVM domain (admission / the
         * context table refuse it first — contract: apply.h). */
        for (l = 0; l < v->leg_count; l++) {
            uint32_t op = v->leg[l].runtime_op;

            if (v->leg[l].domain_id == DNA_DOMAIN_EVM &&
                (op == NODUS_RT_EVM_CALL || op == NODUS_RT_EVM_CREATE ||
                 op == NODUS_RT_EVM_DEPOSIT)) {
                V2AP_ENV_VERDICT("gas price: 0 in force - EVM leg %u op %u "
                                 "(CALL / CREATE / DEPOSIT) is refused while "
                                 "gas is unpriced (decision D1)",
                                 (unsigned)l, (unsigned)op);
                *code = NODUS_V2_TX_ERR_FEE;
                return -1;
            }
        }
        return 0;                        /* rule OFF: nothing else runs  */
    }
    for (l = 0; l < v->leg_count; l++) {
        if (v->leg[l].domain_id != DNA_DOMAIN_SYSTEM) {
            all_system = 0;
            break;
        }
    }
    if (all_system) {
        return 0;                        /* governance: exempt           */
    }
    if (dna_ck_mul_u64(v->res_max_total_units, price, &required) != 0) {
        V2AP_ENV_VERDICT("gas price: res_max_total_units %llu x price %llu "
                         "overflows u64 - no fee can pay it",
                         (unsigned long long)v->res_max_total_units,
                         (unsigned long long)price);
        *code = NODUS_V2_TX_ERR_FEE;
        return -1;
    }
    floor_fee = DNAC_MIN_FEE_RAW > NODUS_W_BASE_TX_FEE
                    ? DNAC_MIN_FEE_RAW : NODUS_W_BASE_TX_FEE;
    if (v->fee_amount < required || v->fee_amount < floor_fee) {
        V2AP_ENV_VERDICT("gas price: fee %llu < max(units %llu x price "
                         "%llu = %llu, floor %llu)",
                         (unsigned long long)v->fee_amount,
                         (unsigned long long)v->res_max_total_units,
                         (unsigned long long)price,
                         (unsigned long long)required,
                         (unsigned long long)floor_fee);
        *code = NODUS_V2_TX_ERR_FEE;
        return -1;
    }
    return 0;
}

static int env_gas_price_check(nodus_witness_t *w, const dna_env_view_t *v,
                               uint64_t height, uint32_t *code,
                               char *reason, size_t reason_size)
{
    uint64_t price = 0;

    if (nodus_witness_v2_gas_price_at(w, height, &price, reason,
                                      reason_size) != 0) {
        return -2;                       /* the reader wrote the reason  */
    }
    return nodus_witness_v2_gas_price_judge(v, price, code, reason,
                                            reason_size);
}

/* HF-3 rule 5 (decision 2026-10-01-hf3-comet-only-block-bounds.md answer
 * 10). Contract: nodus_witness_v2_apply.h. The caller has already decided
 * that HF-3 is on (its block-start context's hf3_active). */
int nodus_witness_v2_units_ceiling_check(const dna_env_view_t *v,
                                         uint32_t *code,
                                         char *reason, size_t reason_size)
{
    if (v->res_max_total_units > (uint64_t)INT64_MAX) {
        V2AP_ENV_VERDICT("HF-3: res_max_total_units %llu exceeds INT64_MAX "
                         "- the item's gas_wanted must fit the reference's "
                         "int64 gas",
                         (unsigned long long)v->res_max_total_units);
        *code = NODUS_V2_TX_ERR_CAPACITY;
        return -1;
    }
    return 0;
}

/**
 * THE PER-ENVELOPE AUTHORIZATION STAGE: every leg's authorization
 * COMMITMENT turned into a VERDICT by the resolved runtime's own `auth`
 * hook, against the ENGINE-DERIVED leg auth digest.
 *
 * This is the ONE implementation. The cometbft item loop calls it inside
 * the item's SAVEPOINT, and `nodus_witness_v2_env_dry_run` calls it for
 * the mempool (CheckTx) — because NOTHING ELSE in the tree verifies an
 * envelope's signatures. `dna_env_preflight` says so in its own honest
 * label (env_preflight.h:57-63: it decides nothing about "whether any
 * authorization is VALID"), and the admission lane
 * (`verify_v2_successor_tx`, nodus_witness_verify.c:674-784) runs only
 * the marker, the ruleset table, that preflight, a wire_id comparison
 * and the committed-intent guard. Without this stage at CheckTx a
 * transaction with a forged or corrupted signature is admitted to the
 * mempool and only refused when a block carrying it is applied.
 *
 * (The legacy lane's whole-batch authorization stage, which performed
 * the identical checks inline, is deleted since tokenomics-v3 P4.)
 *
 * `out_verdicts` receives DNA_ENV_MAX_LEGS verdicts (the engine-owned
 * array the exec context later reads); a caller that only wants the
 * yes/no may point it at scratch.
 *
 * `reuse` / `reused_out` (CHECKTX-P1, both NULL on the apply path): a
 * caller-held verdict for an auth_kind-1 or auth_kind-3 (general
 * multisig) leg whose digest equals the one derived here is taken
 * instead of re-running the hook — the recheck cache's light path.
 * auth_kind 2 never takes this branch.
 * `reused_out[l]` (DNA_ENV_MAX_LEGS slots) receives 1 for a reused leg.
 *
 * @return 0 every leg authorized; -1 a leg REFUSED (deterministic — the
 *         same bytes give the same answer on every node); -2 a node-local
 *         backend failure. The reason goes into (reason, reason_size).
 */
static int env_authorize_legs(nodus_witness_t *w,
                              const dna_env_preflight_t *p,
                              dom_ctx_t *doms, size_t n_dom,
                              const uint8_t chain_id[DNA_CHAIN_ID_LEN],
                              uint64_t height, uint64_t epoch,
                              const nodus_rt_committee_t *cm,
                              const nodus_v2_auth_reuse_t *reuse,
                              uint8_t *reused_out,
                              nodus_rt_auth_verdict_t *out_verdicts,
                              char *reason, size_t reason_size)
{
    const dna_env_view_t *v = &p->view;
    uint16_t l;
    uint64_t tc_fee = 0;
    uint8_t  hf2 = 0;
    uint8_t  dlg_name = 0;
    uint8_t  gen2_voted = 0;
    uint8_t  gen_storage_voted = 0;
    uint8_t  gen_roles_voted = 0;
    uint8_t  gen_roots_voted = 0;
    uint8_t  gen_trie_voted = 0;
    uint8_t  gen_slash_voted = 0;
    uint8_t  gen_gov_voted = 0;
    uint64_t name_price[4];
    uint64_t stake_min = 0, storage_bond = 0;

    /* W-C: every ctx the engine builds carries the committed
     * token-creation fee (runtime.h contract); no auth hook reads it
     * today, but a hook must never see a ctx whose engine facts are
     * partly zero. Same read, same fault rule as exec_one_env. HF-2's
     * switch rides along for the same reason (the auth hook computes the
     * power sums unconditionally and does not read it), and so do
     * HF-4's single-use fact, HF-6's two generation-4 vote facts and
     * HF-7's param-22 single-use fact (no auth hook reads any of them),
     * and HF-8's name rule (read_plan/exec only — no auth hook
     * reads it), and HF-6's STAKE floor and storage bond (exec only). */
    if (env_token_create_fee(w, height, &tc_fee, reason, reason_size) != 0)
        return -2;
    if (env_hf2_active(w, height, &hf2, reason, reason_size) != 0)
        return -2;
    if (env_delegate_name_required(w, height, &dlg_name, reason,
                                   reason_size) != 0)
        return -2;
    if (env_ruleset_gen2_voted(w, &gen2_voted, reason, reason_size) != 0)
        return -2;
    if (env_ruleset_gen_storage_voted(w, &gen_storage_voted, reason,
                                      reason_size) != 0)
        return -2;
    if (env_ruleset_gen_roles_voted(w, &gen_roles_voted, reason,
                                    reason_size) != 0)
        return -2;
    if (env_ruleset_gen_roots_voted(w, &gen_roots_voted, reason,
                                    reason_size) != 0)
        return -2;
    if (env_ruleset_gen_trie_voted(w, &gen_trie_voted, reason,
                                   reason_size) != 0)
        return -2;
    if (env_ruleset_gen_slash_voted(w, &gen_slash_voted, reason,
                                    reason_size) != 0)
        return -2;
    if (env_ruleset_gen_gov_voted(w, &gen_gov_voted, reason,
                                  reason_size) != 0)
        return -2;
    if (env_name_prices(w, height, name_price, reason, reason_size) != 0)
        return -2;
    if (env_stake_min(w, height, &stake_min, reason, reason_size) != 0)
        return -2;
    if (env_storage_bond(w, height, &storage_bond, reason, reason_size) != 0)
        return -2;
    /* Nodus EVM: the EVM_ACTIVE facts and the EVM block gas limit ride along
     * like the facts above (no auth hook reads them) */
    nodus_rt_exec_ctx_t evm_facts;
    memset(&evm_facts, 0, sizeof(evm_facts));
    if (env_evm_facts(w, height, &evm_facts, reason, reason_size) != 0)
        return -2;
    for (l = 0; l < v->leg_count; l++) {
        dom_ctx_t          *d = dom_for(doms, n_dom, v->leg[l].domain_id);
        nodus_rt_exec_ctx_t actx;
        int                 arc;

        if (!d || !d->rt || !d->rt->auth) {
            V2AP_ENV_FAULT("auth: domain %u lost its runtime or auth hook "
                           "between admission and verification (leg %u) - "
                           "engine invariant broken on this node",
                           (unsigned)v->leg[l].domain_id, (unsigned)l);
            return -2;
        }
        if (reused_out) {
            reused_out[l] = 0;
        }
        if (reuse && l < reuse->leg_count && reuse->present &&
            reuse->digest && reuse->verdict && reuse->present[l] &&
            (v->leg[l].auth_kind == NODUS_RT_AUTHKIND_DSA87_MULTI_V1 ||
             v->leg[l].auth_kind == NODUS_RT_AUTHKIND_DSA87_MSIG_V1) &&
            memcmp(reuse->digest[l], p->auth_digest[l], 64) == 0 &&
            reuse->verdict[l].n_signers >= 1 &&
            reuse->verdict[l].n_signers <= NODUS_RT_AUTH_MAX_SIGNERS &&
            /* general multisig (F1.3): a kind-3 verdict carries its
             * descriptor facts, a kind-1 verdict none — the cache key
             * is the wire_id, which commits the auth bytes, so the
             * cached facts are the ones the hook would recompute */
            (v->leg[l].auth_kind == NODUS_RT_AUTHKIND_DSA87_MSIG_V1
                 ? (reuse->verdict[l].n_msig >= 1 &&
                    reuse->verdict[l].n_msig <= NODUS_RT_MSIG_MAX_DESC)
                 : (reuse->verdict[l].n_msig == 0))) {
            out_verdicts[l] = reuse->verdict[l];
            if (reused_out) {
                reused_out[l] = 1;
            }
            continue;
        }
        memset(&actx, 0, sizeof(actx));
        actx.chain_id            = chain_id;
        actx.global_height       = height;
        actx.epoch               = epoch;
        actx.wire_id             = p->wire_id;
        actx.intent_id           = p->intent_id;
        actx.auth_context_commit = p->auth_context_commit;
        actx.leg_auth_digest     = p->auth_digest[l];
        actx.token_create_fee    = tc_fee;
        actx.hf2_active          = hf2;
        actx.delegate_name_required = dlg_name;
        actx.ruleset_gen2_voted  = gen2_voted;
        actx.ruleset_gen_storage_voted = gen_storage_voted;
        actx.ruleset_gen_roles_voted = gen_roles_voted;
        actx.ruleset_gen_roots_voted = gen_roots_voted;
        actx.ruleset_gen_trie_voted = gen_trie_voted;
        actx.ruleset_gen_slash_voted = gen_slash_voted;
        actx.ruleset_gen_gov_voted = gen_gov_voted;
        memcpy(actx.name_price, name_price, sizeof(actx.name_price));
        actx.stake_min           = stake_min;
        actx.storage_bond        = storage_bond;
        /* Nodus EVM: the gas limit rides along like the facts above; the auth
         * stage has no block time (the dry run has no header) and no auth
         * hook reads either — block_time_s stays 0 here (runtime.h) */
        actx.evm_block_gas_limit = evm_facts.evm_block_gas_limit;
        actx.hf3_active          = evm_facts.hf3_active;
        actx.gas_price_on        = evm_facts.gas_price_on;
        actx.evm_active_voted    = evm_facts.evm_active_voted;
        actx.mldsa_active        = evm_facts.mldsa_active;
        actx.mldsa_active_voted  = evm_facts.mldsa_active_voted;
        actx.chain_initial_height = evm_facts.chain_initial_height;
        /* the resolved snapshot view, ONLY for the kind that consumes it
         * (runtime.h's ctx contract) */
        actx.committee =
            v->leg[l].auth_kind == NODUS_RT_AUTHKIND_DSA87_CC_V1
                ? cm : NULL;
        arc = d->rt->auth(d->rt, v, l, &actx, &out_verdicts[l]);
        if (arc == -2) {
            V2AP_ENV_FAULT("auth: the verification backend failed for leg "
                           "%u domain %u auth_kind %u", (unsigned)l,
                           (unsigned)d->domain_id,
                           (unsigned)v->leg[l].auth_kind);
            return -2;
        }
        if (arc != 0) {
            V2AP_ENV_VERDICT("auth: leg %u domain %u auth_kind %u FAILED "
                             "verification against the engine-derived leg "
                             "digest (rc %d)", (unsigned)l,
                             (unsigned)d->domain_id,
                             (unsigned)v->leg[l].auth_kind, arc);
            return -1;
        }
    }
    return 0;
}

/**
 * ONE ENVELOPE'S JUDGEMENT CONTEXT at the candidate height — the
 * working set of the mempool-side entry `nodus_witness_v2_env_dry_run`:
 * the candidate height, the chain id, the domain snapshot, the
 * block-start context, the item's own preflight and the governing
 * committee. CHECKTX-P1 lifted it, statement for statement, out of the
 * former signature-only entry `nodus_witness_v2_env_authorize` (deleted
 * in round 2 — the dry run subsumes it).
 */
typedef struct {
    uint64_t                      height;
    uint8_t                       chain_id[DNA_CHAIN_ID_LEN];
    nodus_witness_v2_block_ctx_t *bctx;
    dom_ctx_t                    *doms;
    size_t                        n_dom;
    dna_env_preflight_t          *pf;
    uint8_t                      *cm_pubkeys;
    uint8_t                     (*cm_fps)[64];
    uint64_t                     *cm_powers;
    nodus_rt_committee_t          cmview;
} env_item_setup_t;

static void env_item_setup_free(env_item_setup_t *s)
{
    free(s->cm_pubkeys);
    free(s->cm_fps);
    free(s->cm_powers);
    free(s->pf);
    doms_free(s->doms);
    free(s->bctx);
    memset(s, 0, sizeof(*s));
}

/**
 * Build `s` for one envelope. The preflight classes follow the item
 * loop's: a decode failure or a leg outside the committed context table
 * is DECODE / CONTEXT; the preflight's own ERR_CTX_* is CONTEXT, every
 * other preflight refusal DECODE, and ERR_HASH is this node's hash
 * backend — a FAULT, never a verdict (env_preflight.h's rule, the item
 * loop's own routing).
 *
 * @return 0 built; -1 refused with `*code` set; -2 node-local fault.
 *         The reason goes into (reason, reason_size). `s` is always safe
 *         to pass to env_item_setup_free.
 */
static int env_item_setup(nodus_witness_t *w, const uint8_t *bytes,
                          size_t len, env_item_setup_t *s, uint32_t *code,
                          char *reason, size_t reason_size)
{
    dna_env_leg_ctx_t          lctx[DNA_ENV_MAX_LEGS];
    dna_env_view_t             probe;
    dna_env_preflight_status_t pfst;
    uint64_t                   tip = 0;
    uint16_t                   l;

    memset(s, 0, sizeof(*s));
    memset(&probe, 0, sizeof(probe));
    *code = NODUS_V2_TX_OK;

    /* The CANDIDATE height, exactly as the admission lane picks it
     * (nodus_witness_verify.c:735-741): an envelope is judged at the
     * height it would be INCLUDED in, not at the tip. The tip read is
     * the engine's own — the same statement phase 0 uses — so a chain
     * with no block rows at all (the cometbft lane's genesis) answers 0
     * and the candidate is 1, which is that lane's first block. */
    if (sum_q(w, "SELECT COALESCE(MAX(global_height),0) FROM v2_blocks",
              &tip) != 0) {
        V2AP_ENV_FAULT("%s", "auth: the chain height is unreadable on this "
                       "node");
        return -2;
    }
    s->height = tip + 1;
    if (nodus_witness_v2_chain_id(w, s->chain_id) != 0) {
        V2AP_ENV_FAULT("%s", "auth: the chain id is underivable on this "
                       "node");
        return -2;
    }
    s->bctx = calloc(1, sizeof(*s->bctx));
    s->doms = calloc(MAX_DOMS, sizeof(*s->doms));
    s->pf   = calloc(1, sizeof(*s->pf));
    if (!s->bctx || !s->doms || !s->pf) {
        V2AP_ENV_FAULT("%s", "auth: the working set could not be allocated");
        return -2;
    }
    if (doms_load(w, s->doms, &s->n_dom, /*strict_active=*/1) != 0) {
        V2AP_ENV_FAULT("%s", "auth: the domain registry / heads / runtime "
                       "tuples are unreadable on this node");
        return -2;
    }
    /* HF-3 D1 (a): the context is built at the candidate height (tip + 1)
     * the whole dry run uses, so its switch is the one the item would be
     * judged under. */
    if (block_ctx_from_doms(w, s->height, s->doms, s->n_dom, s->bctx) != 0) {
        V2AP_ENV_FAULT("%s", "auth: the block-start context could not be "
                       "built on this node");
        return -2;
    }
    /* the positional ruleset table, as the item loop builds it */
    if (dna_env_decode(bytes, len, &probe) != 0) {
        V2AP_ENV_VERDICT("%s", "auth: the envelope does not decode");
        *code = NODUS_V2_TX_ERR_DECODE;
        return -1;
    }
    for (l = 0; l < probe.leg_count; l++) {
        size_t k;
        int    found = 0;

        for (k = 0; k < s->bctx->n_rulesets; k++) {
            if (s->bctx->rulesets[k].domain_id == probe.leg[l].domain_id) {
                lctx[l] = s->bctx->rulesets[k];
                found = 1;
                break;
            }
        }
        if (!found) {
            V2AP_ENV_VERDICT("auth: leg %u names domain %u, which has no "
                             "entry in the committed context table",
                             (unsigned)l, (unsigned)probe.leg[l].domain_id);
            *code = NODUS_V2_TX_ERR_CONTEXT;
            return -1;
        }
    }
    pfst = dna_env_preflight(bytes, len, s->chain_id, s->height, lctx,
                             probe.leg_count, s->pf);
    if (pfst != DNA_ENV_PF_OK) {
        if (pfst == DNA_ENV_PF_ERR_HASH) {
            V2AP_ENV_FAULT("%s", "auth: the preflight's hash backend failed "
                           "on this node");
            return -2;
        }
        V2AP_ENV_VERDICT("%s", "auth: the envelope failed preflight");
        *code = (pfst == DNA_ENV_PF_ERR_CTX_COUNT ||
                 pfst == DNA_ENV_PF_ERR_CTX_DOMAIN ||
                 pfst == DNA_ENV_PF_ERR_CTX_VERSION)
                    ? NODUS_V2_TX_ERR_CONTEXT
                    : NODUS_V2_TX_ERR_DECODE;
        return -1;
    }
    /* the governing committee for the SAME candidate height the item
     * loop would use */
    {
        int crc = committee_snapshot_for_height(w, s->height, &s->cmview,
                                                &s->cm_pubkeys, &s->cm_fps,
                                                &s->cm_powers,
                                                reason, reason_size);
        if (crc != 0) {
            if (crc == 1) {
                V2AP_ENV_FAULT("%s", "auth: the governing committee height "
                               "would be below genesis");
            }
            return -2;                   /* the helper wrote the reason  */
        }
    }
    return 0;
}

/* ══════════════════════════════════════════════════════════════════════
 * HF-10 Z-04 — a failed item pays its fee (plan docs/plans/approved/
 * 2026-12-04-hf10.md §8.3; P-7 and P-20 approved 2026-12-04; decision
 * docs/plans/decisions/2026-09-25-failed-tx-pays-fee.md).
 *
 * ONE predicate, P_fee (nodus_rt_core_fee_coin), serves both CheckTx (the
 * dry run: an item whose fee is not collectible is refused at admission)
 * and the charge (cmt_fee_charge below); this reader is the one place the
 * engine feeds it the committed UTXO rows.
 * ════════════════════════════════════════════════════════════════════ */

typedef struct {
    nodus_witness_t              *w;
    const nodus_domain_runtime_t *rt;      /* the CORE runtime (adapter)   */
} fee_rd_t;

/* @return 0 / -1 the storage read faulted or the adapter refused the
 * request (a node fault: the request is one the CORE adapter owns) */
static int fee_utxo_reader(void *ud, const uint8_t nullifier[64],
                           nodus_rt_read_res_t *out) {
    fee_rd_t *f = (fee_rd_t *)ud;
    nodus_rt_read_req_t req;

    nodus_rt_core_utxo_read_req(&req, nullifier);
    return nodus_witness_v2_read_one(f->w, f->rt, &req, out) ==
                   NODUS_ADAPTER_OK ? 0 : -1;
}

/* P_fee over the CURRENT state of `w` (committed state for the dry run;
 * the block's working state, after the failed item's savepoint rolled
 * back, for the charge). @return NODUS_RT_FEE_HOLDS / _NO / _NONE, or -2
 * with the reason written. */
static int env_fee_coin(nodus_witness_t *w, dom_ctx_t *doms, size_t n_dom,
                        const dna_env_view_t *v,
                        const nodus_rt_auth_verdict_t *auths,
                        uint64_t height, nodus_rt_fee_coin_t *coin,
                        char *reason, size_t reason_size)
{
    dom_ctx_t *core;
    fee_rd_t   f;
    int        rc;

    if (v->fee_amount == 0) {
        return NODUS_RT_FEE_NONE;          /* nothing to collect          */
    }
    core = dom_for(doms, n_dom, DNA_DOMAIN_CORE);
    if (!core || !core->rt) {
        return NODUS_RT_FEE_NO;            /* no CORE leg: no fee coin    */
    }
    f.w  = w;
    f.rt = core->rt;
    rc = nodus_rt_core_fee_coin(v, auths, height, fee_utxo_reader, &f, coin);
    if (rc == -2) {
        V2AP_ENV_FAULT("Z-04: P_fee could not be evaluated on this node "
                       "(a UTXO read faulted or a verdict is malformed)");
    }
    return rc;
}

/* The charge: the item at index `item` failed with code ERR_EXEC (its
 * savepoint is already rolled back and released). Under a NEW savepoint,
 * if P_fee holds against the state AT THIS POINT: delete the fee coin,
 * credit the reward pool, create the refund coin, write the item's row
 * into the EXISTING v2_replay relation (P-20 option (i), operator "yaz",
 * answers record item 7: a later copy — the same intent_id or the same
 * wire id — is refused by the replay guard), and declare CORE touched (its
 * root moves; phase 8 refuses an undeclared root move, F-87). Otherwise no
 * charge and no row. The charge is a constant-size write, not metered
 * (DV-13); the meter was already aborted (budget restored).
 * @param charged set 1 when a charge was written.
 * @return 0 / -2 a node fault (reason written). */
static int cmt_fee_charge(nodus_witness_t *w, const nodus_v2_block_t *blk,
                          size_t item, const dna_env_preflight_t *pf,
                          dom_ctx_t *doms, size_t n_dom,
                          const nodus_rt_auth_verdict_t *auths,
                          char *reason, size_t reason_size, int *charged)
{
    const dna_env_view_t *v = &pf->view;
    nodus_rt_fee_coin_t   coin;
    char                  sp[48];
    int                   rc;

    *charged = 0;
    snprintf(sp, sizeof(sp), "cmt_fee_%llu", (unsigned long long)item);
    if (nodus_witness_db_savepoint(w, sp) != 0) {
        V2AP_ENV_FAULT("Z-04 item %llu: SAVEPOINT failed on this node",
                       (unsigned long long)item);
        return -2;
    }
    rc = env_fee_coin(w, doms, n_dom, v, auths, blk->global_height, &coin,
                      reason, reason_size);
    if (rc == -2) {
        (void)cmt_savepoint_rollback(w, sp);
        (void)cmt_savepoint_release(w, sp);
        return -2;
    }
    if (rc == NODUS_RT_FEE_HOLDS) {
        dom_ctx_t           *core = dom_for(doms, n_dom, DNA_DOMAIN_CORE);
        nodus_rt_read_req_t  preq;
        nodus_rt_read_res_t *pres = calloc(1, sizeof(*pres));  /* 8 KB:
                                              * heap, like the engine's
                                              * own read buffers         */
        uint64_t             pool = 0;
        uint8_t              resbuf[2048];   /* <= 3 effects, one 284-byte
                                              * record: ~700 bytes       */
        size_t               rl = 0;
        dna_effect_view_t    ev;
        uint16_t             fidx = 0;
        sqlite3_stmt        *st = NULL;
        int                  src;

        /* the reward pool the charge credits — the CORE adapter's own row */
        if (!pres) {
            V2AP_ENV_FAULT("Z-04 item %llu: allocation failed on this "
                           "node", (unsigned long long)item);
            goto fault;
        }
        nodus_rt_core_pool_read_req(&preq);
        if (nodus_witness_v2_read_one(w, core->rt, &preq, pres) !=
                NODUS_ADAPTER_OK ||
            !pres->present || pres->value_len != 8) {
            V2AP_ENV_FAULT("Z-04 item %llu: the reward pool row is "
                           "unreadable or absent on this node",
                           (unsigned long long)item);
            free(pres);
            goto fault;
        }
        for (int i = 0; i < 8; i++) {
            pool = (pool << 8) | pres->value[i];
        }
        free(pres);
        pres = NULL;
        if (nodus_rt_core_fee_charge_result(&coin, v->fee_amount,
                                            pf->intent_id,
                                            blk->global_height, pool, resbuf,
                                            sizeof(resbuf), &rl) != 0 ||
            dna_effect_result_decode(resbuf, rl, &ev) != 0) {
            V2AP_ENV_FAULT("Z-04 item %llu: the charge's effect list could "
                           "not be built on this node",
                           (unsigned long long)item);
            goto fault;
        }
        /* P_fee established every precondition (the coin is present and
         * unchanged, the pool row was just read, the refund id is a SHA3-512
         * image of the intent): a refusal here is this node's, never a
         * verdict about the item */
        if (nodus_witness_v2_effects_apply_ex(w, core->rt, &ev, &fidx,
                                              UINT32_MAX) !=
                NODUS_ADAPTER_OK) {
            V2AP_ENV_FAULT("Z-04 item %llu: the CORE adapter refused the "
                           "charge's effect %u", (unsigned long long)item,
                           (unsigned)fidx);
            goto fault;
        }
        /* P-20 (i): the item's row in the existing replay relation */
        if (v->expiry_height == 0 ||
            v->expiry_height > (uint64_t)INT64_MAX) {
            V2AP_ENV_FAULT("Z-04 item %llu: expiry %llu outside the D2 "
                           "window phase 0d enforces",
                           (unsigned long long)item,
                           (unsigned long long)v->expiry_height);
            goto fault;
        }
        if (sqlite3_prepare_v2(w->db,
                "INSERT INTO v2_replay (tx_id, intent_id, expiry_height) "
                "VALUES (?1,?2,?3)", -1, &st, NULL) != SQLITE_OK) {
            V2AP_ENV_FAULT("Z-04 item %llu: could not prepare the "
                           "v2_replay insert", (unsigned long long)item);
            goto fault;
        }
        sqlite3_bind_blob(st, 1, pf->wire_id, 64, SQLITE_TRANSIENT);
        sqlite3_bind_blob(st, 2, pf->intent_id, 64, SQLITE_TRANSIENT);
        sqlite3_bind_int64(st, 3, (sqlite3_int64)v->expiry_height);
        src = sqlite3_step(st);
        sqlite3_finalize(st);
        if (src != SQLITE_DONE) {
            V2AP_ENV_FAULT("Z-04 item %llu: the v2_replay insert failed "
                           "(sqlite rc %d)", (unsigned long long)item, src);
            goto fault;
        }
        core->touched = 1;                 /* its root moved (F-87)        */
        *charged = 1;
    }
    if (cmt_savepoint_release(w, sp) != 0) {
        V2AP_ENV_FAULT("Z-04 item %llu: RELEASE SAVEPOINT failed on this "
                       "node", (unsigned long long)item);
        return -2;
    }
    return 0;

fault:
    (void)cmt_savepoint_rollback(w, sp);
    (void)cmt_savepoint_release(w, sp);
    return -2;
}

void nodus_witness_v2_env_dry_run_free(nodus_v2_env_dry_run_t *out)
{
    if (!out) {
        return;
    }
    free(out->rows);
    out->rows   = NULL;
    out->n_rows = 0;
}

/* Contract: nodus_witness_v2_apply.h. The stage ORDER is the Comet item
 * loop's (v2_apply_block_body, "4-6b"): preflight → replay → admission →
 * gas price (HF-1) → reserve → authorization → execute. Every stage is
 * the item loop's own
 * helper; the one-item "block" the exec body is handed carries only the
 * candidate height and its epoch (no fault injection, no claims). */
int nodus_witness_v2_env_dry_run(nodus_witness_t *w, const uint8_t *bytes,
                                 size_t len,
                                 const nodus_v2_auth_reuse_t *reuse,
                                 nodus_v2_env_dry_run_t *out,
                                 char *reason, size_t reason_size)
{
    return nodus_witness_v2_env_dry_run_ex(w, bytes, len, reuse, 0, NULL,
                                           NULL, out, reason, reason_size);
}

/* Red-team 1 F1 — the pending-conflict probe of every ABI-2 leg, after
 * the authorization stage (the keys need the VERIFIED signer) and before
 * anything executes. The keys come from the ONE derivation
 * (nodus_rt_evm_conflict_keys) and are filed under the leg's domain the
 * way dry_run_note_evm_keys files them, so the probe sees exactly the
 * rows the caller later inserts. @return 0 / -1 verdict / -2 fault. */
static int dry_run_probe_evm(const dna_env_view_t *v, dom_ctx_t *doms,
                             size_t n_dom,
                             const nodus_rt_auth_verdict_t *verdicts,
                             nodus_v2_conflict_probe_fn probe,
                             void *probe_ctx,
                             char *reason, size_t reason_size)
{
    for (uint16_t l = 0; l < v->leg_count; l++) {
        dom_ctx_t *d = dom_for(doms, n_dom, v->leg[l].domain_id);
        nodus_rt_v2_keys_t keys;
        nodus_v2_dry_run_row_t rows[NODUS_RT_V2_MAX_KEYS];
        int prc;

        if (!d || !d->rt || d->rt->runtime_abi != NODUS_DOMAIN_RUNTIME_ABI_V2)
            continue;
        if (nodus_rt_evm_conflict_keys(v, l, &verdicts[l], &keys) != 0) {
            /* the pre-validation's prologue refuses the same head / the
             * same signer count (rtevm_prologue: one codec) */
            V2AP_ENV_VERDICT("dry run: env leg %u: the EVM call head or its "
                             "signer does not yield conflict keys",
                             (unsigned)l);
            return -1;
        }
        if (keys.n > NODUS_RT_V2_MAX_KEYS) {
            V2AP_ENV_FAULT("dry run: leg %u: %u conflict keys exceed the "
                           "bound", (unsigned)l, (unsigned)keys.n);
            return -2;
        }
        for (uint8_t k = 0; k < keys.n; k++) {
            memset(&rows[k], 0, sizeof(rows[k]));
            rows[k].domain_id = d->domain_id;
            rows[k].op_id     = keys.k[k].op_id;
            rows[k].key_len   = keys.k[k].key_len;
            memcpy(rows[k].key, keys.k[k].key, keys.k[k].key_len);
        }
        prc = probe(probe_ctx, rows, keys.n);
        if (prc == -2) {
            V2AP_ENV_FAULT("dry run: leg %u: the pending-conflict probe "
                           "failed on this node", (unsigned)l);
            return -2;
        }
        if (prc != 0) {
            V2AP_ENV_VERDICT("dry run: leg %u: a pending mempool entry "
                             "already holds this EVM sender's nonce / this "
                             "ticket", (unsigned)l);
            return -1;
        }
    }
    return 0;
}

/* BUGS.md Z-49 (Kurultay 58; khan: Kurultay #20 decision 5a): CheckTx's
 * pre-signature input-existence check - ONLY ever called from the dry run
 * below, never from code the block lane shares (exec_one_env,
 * env_authorize_legs). The envelope's native CORE leg (the runtime bound to
 * the compiled NODUS_RT_CORE_ADAPTER; any other runtime - the scripted test
 * fixtures - is not judged here) names its UTXO inputs through the ONE
 * existing parse (nodus_rt_core_leg_input_keys); each is read through the
 * same adapter path execution uses (nodus_witness_v2_read_one) on the same
 * committed state, no meter charge, and the walk stops at the first absent
 * input. Existence only: ownership, lock and amounts stay with execution.
 *
 * Why the admitted set does not change (the shipping obligation, per op):
 * execution refuses an absent input with a -1 verdict (ERR_EXEC) - SPEND and
 * BURN nodus_witness_rt_native.c rtn_xfer_exec (`!r->present`), TOKEN_CREATE
 * rtn_tc_exec, NAME_REGISTER rtn_name_exec, SYSFUND rtn_sysfund_exec,
 * EVMFUND rtn_evmfund_exec - and the dry run reads the committed state
 * those reads see, so the check moves a refusal the item would get anyway
 * before the signature work; it adds none. A parse failure or an op without
 * inputs does nothing and the item goes on through today's stages.
 *
 * @return 0 every input present / nothing to check; -1 an input is absent
 *         (*absent = 1); -2 a node fault - a read that is anything but OK
 *         is never "missing". */
static int dry_run_input_precheck(nodus_witness_t *w, const dna_env_view_t *v,
                                  dom_ctx_t *doms, size_t n_dom,
                                  uint8_t *absent, char *reason,
                                  size_t reason_size)
{
    for (uint16_t l = 0; l < v->leg_count; l++) {
        dom_ctx_t           *d;
        const uint8_t       *ins = NULL;
        uint8_t              n = 0;
        nodus_rt_read_res_t *res;

        if (v->leg[l].domain_id != DNA_DOMAIN_CORE) {
            continue;
        }
        d = dom_for(doms, n_dom, DNA_DOMAIN_CORE);
        if (!d || !d->rt || d->rt->adapter != &NODUS_RT_CORE_ADAPTER ||
            d->rt->read_plan != nodus_rt_core_read_plan) {
            continue;                    /* not the compiled native CORE */
        }
        if (nodus_rt_core_leg_input_keys(v, l, &ins, &n) != 1) {
            continue;                    /* no inputs / does not parse   */
        }
        res = calloc(1, sizeof(*res));   /* 8 KB: heap, like the engine's
                                          * own read buffers             */
        if (!res) {
            V2AP_ENV_FAULT("%s", "dry run: the input check's read buffer "
                           "could not be allocated");
            return -2;
        }
        for (uint8_t i = 0; i < n; i++) {
            nodus_rt_read_req_t    req;
            nodus_adapter_status_t ast;

            nodus_rt_core_utxo_read_req(&req, ins + (size_t)i * 64u);
            memset(res, 0, sizeof(*res));
            ast = nodus_witness_v2_read_one(w, d->rt, &req, res);
            if (ast != NODUS_ADAPTER_OK) {
                V2AP_ENV_FAULT("dry run: leg %u: the input %u existence "
                               "read failed on this node (adapter status "
                               "%d)", (unsigned)l, (unsigned)i, (int)ast);
                free(res);
                return -2;
            }
            if (!res->present) {
                V2AP_ENV_VERDICT("dry run: leg %u: input %u is not in "
                                 "committed state", (unsigned)l,
                                 (unsigned)i);
                *absent = 1;
                free(res);
                return -1;
            }
        }
        free(res);
    }
    return 0;
}

/* Contract: nodus_witness_v2_apply.h (Nodus EVM: `novm`; red-team 1 F1:
 * `probe`). */
int nodus_witness_v2_env_dry_run_ex(nodus_witness_t *w, const uint8_t *bytes,
                                    size_t len,
                                    const nodus_v2_auth_reuse_t *reuse,
                                    int novm,
                                    nodus_v2_conflict_probe_fn probe,
                                    void *probe_ctx,
                                    nodus_v2_env_dry_run_t *out,
                                    char *reason, size_t reason_size)
{
    env_item_setup_t     s;
    nodus_v2_block_t    *blk    = NULL;
    dna_meter_t         *meter  = NULL;
    nodus_rt_read_res_t *reads  = NULL;
    uint8_t             *resbuf = NULL;
    const dna_env_view_t *v;
    uint32_t             code = NODUS_V2_TX_OK;
    uint16_t             l;
    int                  ret;

    if (reason && reason_size) {
        reason[0] = '\0';
    }
    if (!out) {
        return -2;
    }
    memset(out, 0, sizeof(*out));
    if (!w || !w->db || !bytes || len == 0) {
        return -2;
    }

    /* ── preflight at tip + 1 (and the committee the auth stage reads) */
    ret = env_item_setup(w, bytes, len, &s, &code, reason, reason_size);
    if (ret != 0) {
        goto done;
    }
    v = &s.pf->view;
    memcpy(out->wire_id, s.pf->wire_id, 64);
    memcpy(out->intent_id, s.pf->intent_id, 64);
    out->leg_count = v->leg_count;
    for (l = 0; l < v->leg_count; l++) {
        out->auth_kind[l] = v->leg[l].auth_kind;
        memcpy(out->leg_digest[l], s.pf->auth_digest[l], 64);
    }

    /* ── replay: the committed intent / wire index — from the roots
     * generation the rooted v2_replay relation (HF-7 P1c-2), judged by
     * the candidate block's (tip + 1) block-start generation, the
     * context env_item_setup built at s.height ─────────────────────── */
    {
        int hit = 0;

        ret = env_replay_guard(w, s.pf, s.bctx->generation, 0, &hit, reason,
                               reason_size);
        if (ret != 0) {
            goto done;
        }
        if (hit) {
            V2AP_ENV_VERDICT("%s", "dry run: the intent or the wire id is "
                             "already committed");
            code = NODUS_V2_TX_ERR_REPLAY;
            ret = -1;
            goto done;
        }
    }

    /* ── admission, per leg — a one-item block (n_envs 1) ──────────── */
    ret = env_admit_legs(v, s.doms, s.n_dom, 1, 0, &code, reason,
                         reason_size);
    if (ret == -1) {
        V2AP_ENV_VERDICT("dry run: per-leg admission refused the item "
                         "(code %u)", (unsigned)code);
    }
    if (ret != 0) {
        goto done;
    }

    /* ── HF-1 gas price at the SAME candidate height (tip + 1) the
     * preflight and the committee used — the item loop's own helper,
     * which writes its own verdict / fault text ─────────────────────── */
    ret = env_gas_price_check(w, v, s.height, &code, reason, reason_size);
    if (ret != 0) {
        goto done;
    }

    /* ── HF-3 rule 5: the declared ceiling fits int64 — from the HF-3
     * height only (the context's switch, built at the same tip + 1), the
     * item loop's own order: after the gas price, before the reserve ── */
    if (s.bctx->hf3_active) {
        ret = nodus_witness_v2_units_ceiling_check(v, &code, reason,
                                                   reason_size);
        if (ret != 0) {
            goto done;
        }
    }

    /* ── reserve against a FRESH block budget (the block-start context
     * this call built is untouched by anything else) ────────────────── */
    meter = calloc(1, sizeof(*meter));
    if (!meter) {
        V2AP_ENV_FAULT("%s", "dry run: the meter could not be allocated");
        ret = -2;
        goto done;
    }
    {
        /* Nodus EVM: an ABI-2 leg is reserved as a streamed leg — the item
         * loop's own rule (env_stream_leg is 0 on every chain without an
         * ABI-2 runtime, so this is dna_meter_reserve there) */
        dna_meter_status_t mst = dna_meter_reserve_ex(
            meter, s.bctx->policy, v, &s.bctx->budget,
            env_stream_leg(v, s.doms, s.n_dom));

        if (mst == DNA_METER_ERR_FAULT) {
            V2AP_ENV_FAULT("%s", "dry run: the meter reported an accounting "
                           "fault on this node");
            ret = -2;
            goto done;
        }
        if (mst != DNA_METER_OK) {
            V2AP_ENV_VERDICT("dry run: the reservation against a fresh "
                             "block budget refused the item (meter status "
                             "%d)", (int)mst);
            code = NODUS_V2_TX_ERR_CAPACITY;
            ret = -1;
            goto done;
        }
    }

    /* ── BUGS.md Z-49: the pre-signature input-existence check - after the
     * reserve, before ANY signature work, on every call whether or not a
     * verdict is offered for reuse. Dry-run only (see the helper). ──── */
    ret = dry_run_input_precheck(w, v, s.doms, s.n_dom, &out->input_absent,
                                 reason, reason_size);
    if (ret != 0) {
        goto done;
    }

    /* ── authorization: the ONE stage (reuse only for kind 1) ──────── */
    ret = env_authorize_legs(w, s.pf, s.doms, s.n_dom, s.chain_id, s.height,
                             nodus_v2_epoch_for_height(s.height), &s.cmview,
                             reuse, out->verdict_reused, out->verdict,
                             reason, reason_size);
    if (ret == -1) {
        code = NODUS_V2_TX_ERR_AUTH;
    }
    if (ret != 0) {
        goto done;
    }

    /* ── red-team 1 F1: the pending-conflict PROBE (non-mutating) of
     * every ABI-2 leg — after the authorization stage, before anything
     * executes or pre-validates; the caller inserts the keys only after
     * this whole run succeeded ─────────────────────────────────────── */
    if (probe) {
        ret = dry_run_probe_evm(v, s.doms, s.n_dom, out->verdict, probe,
                                probe_ctx, reason, reason_size);
        if (ret == -1) {
            code = NODUS_V2_TX_ERR_EXEC;
        }
        if (ret != 0) {
            goto done;
        }
    }

    /* ── execute: the per-envelope body, probe-only ─────────────────── */
    blk    = calloc(1, sizeof(*blk));
    reads  = calloc(NODUS_RT_MAX_READS, sizeof(*reads));
    resbuf = calloc(1, DNA_EFFECT_MAX_TOTAL_LEN);
    if (!blk || !reads || !resbuf) {
        V2AP_ENV_FAULT("%s", "dry run: the execution working set could not "
                       "be allocated");
        ret = -2;
        goto done;
    }
    blk->global_height = s.height;
    blk->epoch         = nodus_v2_epoch_for_height(s.height);
    blk->fail_at       = V2AP_FAIL_NONE;
    /* Nodus EVM (design §10 "CheckTx simülasyonu tip bloğunun zamanını
     * kullanır"): an ABI-2 (EVM) leg that EXECUTES sees TIMESTAMP = the
     * committed tip block's header seconds — the same read the §18 RPC
     * simulation uses. Only then: an ordinary envelope reads no block
     * store, and the `novm` mode runs no VM (its shared pre-validation
     * reads no block time — evm_tx.c tx_validate). Since red-team 1 F1
     * CheckTx runs `novm` for every entry, so this read serves only the
     * executing mode (novm 0 — nodus_witness_v2_env_dry_run's callers).
     * Unreadable = FAULT, like the other unreadable-tip paths here.
     * FinalizeBlock runs on the decided block's own header time. */
    if (!novm && env_stream_leg(v, s.doms, s.n_dom) != 0 &&
        nodus_witness_v2_tip_block_time(w, s.height - 1,
                                        &blk->timestamp) != 0) {
        V2AP_ENV_FAULT("dry run: the tip block's (height %llu) header "
                       "time is unreadable on this node",
                       (unsigned long long)(s.height - 1));
        ret = -2;
        goto done;
    }
    ret = exec_one_env(w, blk, 0, s.chain_id, blk->epoch, s.doms, s.n_dom,
                       s.pf, meter, out->verdict, reads, resbuf, out,
                       novm ? 1 : 0, NULL, reason, reason_size);
    if (ret == -1) {
        code = NODUS_V2_TX_ERR_EXEC;
    } else if (ret == NODUS_RT_REFUSE_AUTHBIND) {
        /* HF-10 Z-04: the verdict-reading class is refused at admission
         * like any exec refusal, under its own item code from generation
         * 7 (the block loop's gate; the hooks return the class only from
         * there) */
        code = s.bctx->generation >= NODUS_RT_GEN_SLASH
                   ? NODUS_V2_TX_ERR_AUTHBIND : NODUS_V2_TX_ERR_EXEC;
        ret = -1;
    }

    /* ── HF-10 Z-04 (plan §8.3, revision 1 Sol row 11): from generation 7
     * CheckTx — a NEW entry and every RECHECK, both run this function —
     * also requires P_fee against COMMITTED state, so an item whose fee
     * could not be collected if it failed is refused at admission (the
     * decision's "Kabul şartı": the first native input exists, belongs to
     * a signer, pays the fee alone — mempool'a girişte collectable). The
     * aggregate fee check of the apply body does not establish it. Fee 0
     * envelopes (SYSTEM-only votes) pay nothing and are not subject. ─── */
    if (ret == 0 && s.bctx->generation >= NODUS_RT_GEN_SLASH) {
        nodus_rt_fee_coin_t fcoin;
        int frc = env_fee_coin(w, s.doms, s.n_dom, v, out->verdict,
                               s.height, &fcoin, reason, reason_size);

        if (frc == -2) {
            ret = -2;
        } else if (frc == NODUS_RT_FEE_NO) {
            V2AP_ENV_VERDICT("%s", "dry run: P_fee does not hold - the "
                             "first native input is absent, locked, not "
                             "owned by the signer or does not cover the "
                             "fee alone");
            code = NODUS_V2_TX_ERR_FEE;
            ret = -1;
        }
    }

done:
    if (meter) {
        meters_abort_all(meter, 1);      /* a refused item's reservation */
    }
    out->code = (ret == -1) ? code : NODUS_V2_TX_OK;
    free(resbuf);
    free(reads);
    free(blk);
    free(meter);
    env_item_setup_free(&s);
    return ret;
}

/**
 * ONE CLAIM'S PRE-EXECUTION DERIVATION: shape, the committed manifest,
 * its distribution section, the distribution leaf hash and the canonical
 * NULLIFIER — the claim's semantic identity.
 *
 * FACTORED OUT of the legacy lane's pre-BEGIN claim scan (deleted with
 * that lane, tokenomics-v3 P4), logic unchanged: the cometbft lane runs
 * it for ONE claim inside that claim's own SAVEPOINT. It is a pure
 * function of
 * the claim's bytes and COMMITTED context — `dna_claim_validate`,
 * `nodus_witness_v2_manifest_load_by_hash`, `dna_dist_leaf_hash` and
 * `dna_claim_nullifier` (the "NDS.CLNUL.v1" preimage over chain,
 * manifest hash, target domain, target asset and leaf) — so moving WHEN
 * it runs cannot change WHAT it answers.
 *
 * ⚠ TRI-STATE, TV3-P0 item 2 — the conflation the engine's header used to
 * record is CLOSED here: `nodus_witness_v2_manifest_load_by_hash`'s own
 * contract already splits "not committed" (1, deterministic) from "local
 * read/corruption fault" (-1, node-local), and this function now maps
 * those two into ITS OWN -1 VERDICT / -2 FAULT rather than folding both
 * into one code the way its caller used to.
 *
 * @param out_target receives the manifest's target domain id.
 * @return 0 with `out_nul` and `out_target` filled; -1 VERDICT / -2 FAULT,
 *         with the reason written into (reason, reason_size).
 */
static int claim_prescan_one(nodus_witness_t *w, const dna_claim_t *c,
                             size_t idx, uint8_t out_nul[64],
                             uint32_t *out_target,
                             char *reason, size_t reason_size)
{
    dna_gman_t      m;
    dna_dist_leaf_t leaf;
    uint8_t         leaf_hash[64];
    int             mrc;

    if (dna_claim_validate(c) != 0) {
        V2AP_ENV_VERDICT("claim %llu failed dna_claim_validate "
                         "(malformed shape)", (unsigned long long)idx);
        return -1;
    }
    mrc = nodus_witness_v2_manifest_load_by_hash(w, c->manifest_hash, &m);
    if (mrc < 0) {
        char h[17];

        V2AP_ENV_FAULT("claim %llu: manifest %s lookup faulted on this "
                       "node (read/corruption)",
                       (unsigned long long)idx,
                       v2ap_hex8(c->manifest_hash, h));
        return -2;
    }
    if (mrc > 0) {
        char h[17];

        V2AP_ENV_VERDICT("claim %llu names manifest %s, which is not "
                         "committed here",
                         (unsigned long long)idx,
                         v2ap_hex8(c->manifest_hash, h));
        return -1;
    }
    if (m.dist_present != 1) {
        V2AP_ENV_VERDICT("claim %llu names a manifest with no distribution "
                         "section (dist_present %u)",
                         (unsigned long long)idx, (unsigned)m.dist_present);
        return -1;
    }
    memset(&leaf, 0, sizeof(leaf));
    leaf.leaf_version  = DNA_DIST_VERSION;
    leaf.source_id_len = c->source_id_len;
    memcpy(leaf.source_id, c->source_id, c->source_id_len);
    leaf.source_amount = c->source_amount;
    memcpy(leaf.dest_binding, c->dest_binding, 64);
    if (dna_dist_leaf_hash(&leaf, leaf_hash) != 0) {
        V2AP_ENV_FAULT("claim %llu: distribution leaf hash backend failed",
                       (unsigned long long)idx);
        return -2;
    }
    if (dna_claim_nullifier(c->chain_id, c->manifest_hash,
                            m.target_domain_id, m.target_asset_ref,
                            m.target_asset_len, leaf_hash, out_nul) != 0) {
        V2AP_ENV_FAULT("claim %llu: nullifier hash backend failed for "
                       "target domain %u", (unsigned long long)idx,
                       (unsigned)m.target_domain_id);
        return -2;
    }
    *out_target = m.target_domain_id;
    return 0;
}

/* Contract: nodus_witness_v2_apply.h. The claim lane's own derivation,
 * `claim_prescan_one`, over the claim's decoded bytes. */
int nodus_witness_v2_claim_nullifier(nodus_witness_t *w, const uint8_t *bytes,
                                     size_t len, uint8_t out_nul[64])
{
    dna_claim_t *c;
    char         reason[NODUS_V2_APPLY_REASON_MAX];
    uint32_t     target = 0;
    int          rc;

    if (!w || !w->db || !bytes || len == 0 || !out_nul) {
        return -2;
    }
    c = calloc(1, sizeof(*c));                       /* large — heap     */
    if (!c) {
        return -2;
    }
    if (dna_claim_decode(bytes, len, c) != 0) {
        free(c);
        return -1;
    }
    reason[0] = '\0';
    rc = claim_prescan_one(w, c, 0, out_nul, &target, reason,
                           sizeof(reason));
    free(c);
    return rc;
}

/**
 * ONE CLAIM'S EXECUTION: admission, the derived-nullifier cross-check and
 * the three write stages — target-runtime output, spent-claim insert,
 * distribution-state decrement.
 *
 * FACTORED OUT of the legacy lane's phase 6b (deleted with that lane,
 * tokenomics-v3 P4), logic unchanged: the cometbft lane runs it for ONE
 * claim inside that claim's SAVEPOINT. The fault points fire exactly
 * where they did.
 *
 * ⚠ TRI-STATE, TV3-P0 item 2. `nodus_witness_v2_claim_admit` now answers
 * 0 / -1 VERDICT / -2 FAULT (header contract); this function propagates
 * that split. The three EXECUTE-stage helpers below it (output_create /
 * spend_insert / state_update) return 0 / -2 ONLY by their OWN header
 * contract — by EXECUTE time the verdict is already settled, so nothing
 * they can fail on is a new judgement about this claim.
 *
 * The three `blk->fail_at == V2AP_FAIL_AFTER_CLAIM_*` blocks are TEST
 * HARNESS fault-injection points, not real check failures, and are left
 * returning -1 unchanged so the existing F16/F17/F18 fault-point tests
 * keep pinning exactly the code path they always have.
 *
 * @return 0; -1 VERDICT / -2 FAULT, reason written into (reason,
 *         reason_size).
 */
static int claim_execute_one(nodus_witness_t *w, const nodus_v2_block_t *blk,
                             size_t idx, const uint8_t expect_nul[64],
                             char *reason, size_t reason_size)
{
    const dna_claim_t      *c = &blk->claims[idx];
    nodus_v2_claim_admit_t  adm;
    uint8_t                 output_id[64];
    int                     arc;

    arc = nodus_witness_v2_claim_admit(w, c, blk->global_height, &adm);
    if (arc == -2) {
        V2AP_ENV_FAULT("phase 6b: claim %llu admission faulted on this "
                       "node (chain id / manifest / spent-set / remaining-"
                       "cover read, runtime resolution, or a SHA3 backend "
                       "call)", (unsigned long long)idx);
        return -2;
    }
    if (arc != 0) {
        V2AP_ENV_VERDICT("phase 6b: claim %llu refused at admission",
                         (unsigned long long)idx);
        return -1;
    }
    if (memcmp(adm.nullifier, expect_nul, 64) != 0) {
        char a[17], p[17];

        V2AP_ENV_VERDICT("phase 6b: claim %llu nullifier %s from admission "
                         "disagrees with the derivation %s",
                         (unsigned long long)idx,
                         v2ap_hex8(adm.nullifier, a),
                         v2ap_hex8(expect_nul, p));
        return -1;
    }
    if (nodus_witness_v2_claim_output_create(w, c, &adm, blk->global_height,
                                             output_id) != 0) {
        V2AP_ENV_FAULT("phase 6b: claim %llu target-runtime output "
                       "creation faulted on this node",
                       (unsigned long long)idx);
        return -2;
    }
    if (blk->fail_at == V2AP_FAIL_AFTER_CLAIM_OUTPUT &&
        blk->fail_claim_index == (uint32_t)idx) {
        V2AP_ENV_VERDICT("fault-injection point V2AP_FAIL_AFTER_CLAIM_OUTPUT "
                         "fired after claim %llu (test harness; no real "
                         "check failed)", (unsigned long long)idx);
        return -1;
    }
    if (nodus_witness_v2_claim_spend_insert(w, c, &adm, output_id,
                                            blk->global_height) != 0) {
        V2AP_ENV_FAULT("phase 6b: claim %llu spent-claim insert faulted "
                       "on this node", (unsigned long long)idx);
        return -2;
    }
    if (blk->fail_at == V2AP_FAIL_AFTER_CLAIM_SPEND &&
        blk->fail_claim_index == (uint32_t)idx) {
        V2AP_ENV_VERDICT("fault-injection point V2AP_FAIL_AFTER_CLAIM_SPEND "
                         "fired after claim %llu (test harness; no real "
                         "check failed)", (unsigned long long)idx);
        return -1;
    }
    if (nodus_witness_v2_claim_state_update(w, adm.manifest_hash,
                                            adm.converted) != 0) {
        V2AP_ENV_FAULT("phase 6b: claim %llu distribution-state decrement "
                       "faulted on this node", (unsigned long long)idx);
        return -2;
    }
    if (blk->fail_at == V2AP_FAIL_AFTER_CLAIM_STATE &&
        blk->fail_claim_index == (uint32_t)idx) {
        V2AP_ENV_VERDICT("fault-injection point V2AP_FAIL_AFTER_CLAIM_STATE "
                         "fired after claim %llu (test harness; no real "
                         "check failed)", (unsigned long long)idx);
        return -1;
    }
    return 0;
}

/**
 * ONE APPLIED ITEM'S INDEX ROWS — the semantic index first
 * (`v2_intent_index`: intent_id PK + its ONE accepted wire realization),
 * then the wire index `v2_tx_index` (the `v2_tx_local_index` row follows
 * in phase 12, which alone knows the domain head height).
 *
 * FACTORED OUT of phase 12 with the logic unchanged: the cometbft lane
 * writes these rows INSIDE the item's own SAVEPOINT — so that a refused
 * item leaves none. (The legacy lane's whole-batch copy of this writer is
 * deleted since tokenomics-v3 P4.)
 *
 * `gidx` is the item's GLOBAL INDEX in the block: its position among the
 * APPLIED items, so a refused item consumes no index.
 *
 * A UNIQUE-constraint violation here means this node's replay guard and
 * this write disagree — an engine/storage fault on THIS node, never a
 * block property; every failure is therefore the caller's -2.
 *
 * HF-7 P1c-2 (Kurultay #27 summary item 3, design §10.9): at
 * `generation` >= NODUS_RT_GEN_ROOTS (the block-start generation) the
 * item's REPLAY ROW follows the two index rows, in the same savepoint:
 * v2_replay (tx_id = the wire realization id, intent_id, expiry_height).
 * The ids are bound as BLOBs and the expiry as an INTEGER — the S19
 * CHECKs refuse any other storage class. The two index tables keep being
 * written as before (node-local RPC indexes, §10.2 item 5); nothing copies
 * them into v2_replay. An expiry of 0 or beyond INT64_MAX cannot reach
 * here at that generation (phase 0d FAULTs the whole block first); it is
 * still refused as a node fault rather than stored.
 *
 * @return 0; -1 with the reason written into (reason, reason_size).
 */
static int cmt_item_index(nodus_witness_t *w, uint64_t global_height,
                          const dna_env_preflight_t *p, dom_ctx_t *doms,
                          size_t n_dom, uint32_t gidx, uint32_t generation,
                          char *reason, size_t reason_size)
{
    const dna_env_view_t *v = &p->view;
    uint32_t touched_ids[DNA_ENV_MAX_LEGS];
    uint8_t  tl[2 + 4 * DNA_TOUCHED_MAX];   /* domain_wire.h:450, :500-505 */
    size_t   tw = 0;
    uint32_t owner;
    uint16_t t;
    sqlite3_stmt *st = NULL;
    int rc;

    /* v2_intent_index */
    if (sqlite3_prepare_v2(w->db,
            "INSERT INTO v2_intent_index (intent_id, tx_id, "
            "global_height, global_index) VALUES (?1,?2,?3,?4)",
            -1, &st, NULL) != SQLITE_OK) {
        V2AP_ENV_FAULT("index: could not prepare the v2_intent_index "
                       "insert at global index %u", (unsigned)gidx);
        return -1;
    }
    sqlite3_bind_blob(st, 1, p->intent_id, 64, SQLITE_TRANSIENT);
    sqlite3_bind_blob(st, 2, p->wire_id, 64, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 3, (sqlite3_int64)global_height);
    sqlite3_bind_int64(st, 4, (sqlite3_int64)gidx);
    rc = sqlite3_step(st);
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE) {
        V2AP_ENV_FAULT("index: v2_intent_index insert at global index %u "
                       "failed (sqlite rc %d)", (unsigned)gidx, rc);
        return -1;
    }

    /* v2_tx_index. The touched list is built exactly as phase 12 builds
     * it: the leg domains in leg order (an envelope's legs are strictly
     * ascending by construction, which is what the canonical encoder
     * requires — domain_wire.h:502-505). */
    if (v->leg_count > DNA_TOUCHED_MAX) {
        V2AP_ENV_FAULT("index: the item at global index %u declares %u "
                       "legs; the touched-set encoding admits at most %u",
                       (unsigned)gidx, (unsigned)v->leg_count,
                       (unsigned)DNA_TOUCHED_MAX);
        return -1;
    }
    for (t = 0; t < v->leg_count; t++) {
        touched_ids[t] = v->leg[t].domain_id;
    }
    if (dna_touched_encode(touched_ids, (uint16_t)v->leg_count, tl,
                           sizeof(tl), &tw) != 0) {
        V2AP_ENV_FAULT("index: touched-set encoding for the item at "
                       "global index %u (%u legs) failed",
                       (unsigned)gidx, (unsigned)v->leg_count);
        return -1;
    }
    owner = (v->leg_count == 1) ? v->leg[0].domain_id : DNA_TX_OWNER_NONE;
    st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "INSERT INTO v2_tx_index (global_height, global_index, "
            "tx_id, owner_domain, touched, wire_version) "
            "VALUES (?1,?2,?3,?4,?5,3)", -1, &st, NULL) != SQLITE_OK) {
        V2AP_ENV_FAULT("index: could not prepare the v2_tx_index insert "
                       "at global index %u", (unsigned)gidx);
        return -1;
    }
    sqlite3_bind_int64(st, 1, (sqlite3_int64)global_height);
    sqlite3_bind_int64(st, 2, (sqlite3_int64)gidx);
    sqlite3_bind_blob(st, 3, p->wire_id, 64, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 4, (sqlite3_int64)owner);
    sqlite3_bind_blob(st, 5, tl, (int)tw, SQLITE_TRANSIENT);
    rc = sqlite3_step(st);
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE) {
        V2AP_ENV_FAULT("index: v2_tx_index insert at global index %u "
                       "failed (sqlite rc %d)", (unsigned)gidx, rc);
        return -1;
    }

    /* v2_replay — HF-7 P1c-2, from the roots generation only (above). */
    if (generation >= NODUS_RT_GEN_ROOTS) {
        if (v->expiry_height == 0 ||
            v->expiry_height > (uint64_t)INT64_MAX) {
            V2AP_ENV_FAULT("index: the item at global index %u reached its "
                           "replay row with expiry %llu, outside the D2 "
                           "window phase 0d enforces", (unsigned)gidx,
                           (unsigned long long)v->expiry_height);
            return -1;
        }
        st = NULL;
        if (sqlite3_prepare_v2(w->db,
                "INSERT INTO v2_replay (tx_id, intent_id, expiry_height) "
                "VALUES (?1,?2,?3)", -1, &st, NULL) != SQLITE_OK) {
            V2AP_ENV_FAULT("index: could not prepare the v2_replay insert "
                           "at global index %u", (unsigned)gidx);
            return -1;
        }
        sqlite3_bind_blob(st, 1, p->wire_id, 64, SQLITE_TRANSIENT);
        sqlite3_bind_blob(st, 2, p->intent_id, 64, SQLITE_TRANSIENT);
        sqlite3_bind_int64(st, 3, (sqlite3_int64)v->expiry_height);
        rc = sqlite3_step(st);
        sqlite3_finalize(st);
        if (rc != SQLITE_DONE) {
            V2AP_ENV_FAULT("index: v2_replay insert at global index %u "
                           "failed (sqlite rc %d)", (unsigned)gidx, rc);
            return -1;
        }
    }

    (void)doms;
    (void)n_dom;
    /* v2_tx_local_index is NOT written here, and cannot be: its
     * `domain_height` column is `d->newhead.domain_height` (phase 12's
     * own binding), a value the domain-head phase computes AFTER every
     * item has executed. In the Comet lane the local rows are therefore
     * written in phase 12 for the APPLIED items only — a refused item
     * never enters `d->wire_ids`, so it gets no local row there either,
     * and the two identity rows it did write went away with its
     * SAVEPOINT. */
    return 0;
}

/* The engine body. `nodus_witness_v2_apply_block` (below the body) is
 * the public entry and is where the cometbft lane's ONE global rule is
 * applied: a DECIDED block is never refused, so every -1 this body would
 * return becomes -2 there. Splitting it that way keeps each refusal site
 * below saying exactly WHY it refused — the reason text is unchanged —
 * while the CLASS is corrected in one auditable place. */
/*
 * PHASE 6b' — HF-4 RULE-SET GENERATION SWITCH (design docs/plans/
 * 2026-10-02-onchain-names-design.md rev 4 §1.3-§1.4; decision
 * docs/plans/decisions/2026-10-02-onchain-names.md).
 *
 * EDGE TRIGGER at block h (idempotent — replay of h switches exactly
 * once, because the host rolls a faulted block back whole):
 *   param 9 (RULESET_GEN2) present at h+1 AND absent at h — i.e. the
 *   committed row's effective height H is h+1 — and
 *     the registry's SYSTEM and CORE manifests are generation 1 → switch;
 *     the registry is anything else → node FAULT;
 *   otherwise → nothing.
 * Either read unanswerable → node FAULT, never "absent". The row's value
 * must be the compiled D2 (the scalar rules admit nothing else); another
 * value is this node's storage disagreeing with every writer → FAULT.
 *
 * WHY HERE: after the item/claim loop (every item of h ran under
 * generation 1) and BEFORE the 6c lifecycle re-scan, so 6c reloads the
 * generation-2 manifests and runtimes, phases 8-11 commit the rewritten
 * registry into SYSTEM's root, the heads and h's app_hash — and block H
 * starts under generation 2. Doing it after apply_block returns would
 * leave h's app_hash without the rewrite and stop every node at H.
 *
 * TOUCHED: SYSTEM (its root moves — domreg_root is a SYSTEM leg) and
 * CORE (its root does NOT move; phase 9 accepts that only while HF-2 is
 * on — guaranteed by the vote's stateful rule (b), HF-2 having no off
 * vote). Both are declared on the pre-6c working set, which 6c carries
 * over (the 6e pattern).
 *
 * The H-1 DomainUpdate / root-history rows therefore name generation 2
 * although h's items ran under generation 1 — outside the app hash,
 * stated in the design (§1.3) for explorers.
 *
 * The table holds ONE row today (param 9). Storage reward v1 put a
 * second row here (param 16, EVM generation -> GEN_STORAGE); HF-6
 * sub-slice 3b moved that edge into its own phase, phase_6b_gen4_edge
 * (after 6b'' below), because generation 4 now carries the validator
 * migration (design 2026-10-03-hf5-validator-owner-stake rev 6 §7-§8).
 * The param-9 edge's behaviour (and its log/fault wording) is
 * byte-for-byte the HF-4 one. Two unmetered chain_config reads per
 * block, no state effect when no edge fires.
 *
 * @return 0 (switched or nothing to do) / -2 node FAULT (reason written).
 */
typedef struct {
    uint8_t     param_id;       /* the upgrade vote's chain_config id   */
    const char *param_name;     /* its name in fault text               */
    uint64_t    literal;        /* the compiled vote literal            */
    const char *literal_name;   /* the literal's name in fault/log text */
    uint32_t    from_gen;       /* the registry before the edge         */
    uint32_t    to_gen;         /* the registry after the edge          */
    const char *log_label;      /* the INFO line's prefix               */
} ruleset_edge_t;

static const ruleset_edge_t RULESET_EDGES[] = {
    { (uint8_t)DNAC_CFG_RULESET_GEN2, "RULESET_GEN2",
      (uint64_t)DNAC_CFG_RULESET_GEN2_D2, "D2",
      NODUS_RT_GEN_1, NODUS_RT_GEN_2, "HF-4" },
    /* HF-6 sub-slice 3b (design 2026-10-03-hf5-validator-owner-stake rev 6
     * §8): the param-16 row (EVM generation -> GEN_STORAGE) that stood
     * here is REMOVED. Generation 4 is now storage + the validator role,
     * and its edge is its own phase, phase_6b_gen4_edge below (after
     * 6b''), because the switch must be followed by the §7 migration in
     * the same block. It never activated on any chain (design §8). */
};

/* One edge: 0 (switched or not this edge) / -2 node FAULT. */
static int phase_6b_one_edge(nodus_witness_t *w, nodus_v2_block_t *blk,
                             dom_ctx_t *doms, size_t n_dom,
                             const ruleset_edge_t *e) {
    const uint64_t h = blk->global_height;
    uint64_t h_next = 0, v_next = 0, v_h = 0;
    int at_next, at_h, src;

    if (dna_ck_add_u64(h, 1u, &h_next) != 0 ||
        h_next > (uint64_t)INT64_MAX) {
        V2AP_FAULT("phase 6b': height %llu + 1 leaves the int64 range of "
                   "chain_config effective heights",
                   (unsigned long long)h);
        return -2;
    }
    at_next = nodus_chain_config_get_u64(w, e->param_id, h_next, 0ULL,
                                         &v_next);
    at_h = nodus_chain_config_get_u64(w, e->param_id, h, 0ULL, &v_h);
    if (at_next < 0 || at_h < 0) {
        V2AP_FAULT("phase 6b': %s at heights %llu/%llu is "
                   "unreadable on this node - refusing to decide the "
                   "generation switch on a guess", e->param_name,
                   (unsigned long long)h_next, (unsigned long long)h);
        return -2;
    }
    if (!(at_next == 0 && at_h == 1))
        return 0;                       /* not the H-1 edge: nothing     */
    if (v_next != e->literal) {
        V2AP_FAULT("phase 6b': the %s row effective at %llu reads "
                   "0x%016llx, not this build's %s 0x%016llx - a value no "
                   "committed row can hold here", e->param_name,
                   (unsigned long long)h_next, (unsigned long long)v_next,
                   e->literal_name, (unsigned long long)e->literal);
        return -2;
    }

    src = nodus_witness_domreg_generation_switch(w, e->from_gen, e->to_gen);
    if (src == 1) {
        V2AP_FAULT("phase 6b': the generation-%u vote reaches its edge at "
                   "height %llu but the registry is not generation %u",
                   (unsigned)e->to_gen, (unsigned long long)h,
                   (unsigned)e->from_gen);
        return -2;
    }
    if (src != 0) {
        V2AP_FAULT("phase 6b': the registry rewrite to generation %u failed "
                   "on this node at height %llu (read, precondition or "
                   "write)", (unsigned)e->to_gen, (unsigned long long)h);
        return -2;
    }

    {
        dom_ctx_t *dsys = dom_for(doms, n_dom, DNA_DOMAIN_SYSTEM);
        dom_ctx_t *dcore = dom_for(doms, n_dom, DNA_DOMAIN_CORE);
        if (!dsys || !dcore) {
            V2AP_FAULT("phase 6b': SYSTEM or CORE is absent from the "
                       "block-start working set at height %llu",
                       (unsigned long long)h);
            return -2;
        }
        dsys->touched = 1;
        dcore->touched = 1;
    }
    QGP_LOG_INFO(LOG_TAG, "%s: rule-set generation %u -> %u at the end of "
                 "height %llu (%s 0x%016llx); height %llu is judged under "
                 "generation %u", e->log_label, (unsigned)e->from_gen,
                 (unsigned)e->to_gen, (unsigned long long)h,
                 e->literal_name, (unsigned long long)e->literal,
                 (unsigned long long)h_next, (unsigned)e->to_gen);
    return 0;
}

static int phase_6b_ruleset_switch(nodus_witness_t *w, nodus_v2_block_t *blk,
                                   dom_ctx_t *doms, size_t n_dom) {
    for (size_t i = 0; i < sizeof(RULESET_EDGES) / sizeof(RULESET_EDGES[0]);
         i++)
        if (phase_6b_one_edge(w, blk, doms, n_dom, &RULESET_EDGES[i]) != 0)
            return -2;
    return 0;
}

/*
 * PHASE 6b'' — Nodus EVM: THE EVM ACTIVATION EDGE (design docs/plans/2026-10-
 * 04-nodus-evm-chain-integration-design.md rev 3 §9; operator decisions
 * 2026-10-04-nodus-evm-kurultay-k1.md / -k2-summary.md).
 *
 * EDGE TRIGGER at block h, the phase-6b' shape: chain_config param 14
 * (EVM_ACTIVE) present at h+1 AND absent at h — the committed row's
 * effective height H is h+1. Then, in this order, inside the block's
 * transaction:
 *   1. the row's value must be this build's DNAC_CFG_EVM_ACTIVE_D (the
 *      scalar rules admit nothing else; another value is this node's
 *      storage) and this build must carry the EVM generation — else FAULT;
 *   2. the schema must be S17 or S18 (the EVM tables, the CORE reserve
 *      row; S18 = S17 + HF-6's empty v2_validator_roles, the live rung
 *      since HF-6 3a) — a node-local shape, so FAULT, never a verdict;
 *   3. SYSTEM and CORE switch from NODUS_RT_GEN_EVM_BASE to
 *      NODUS_RT_GEN_EVM (nodus_witness_domreg_generation_switch — the
 *      HF-4 procedure); "not at the base" is a FAULT (the vote's stateful
 *      rule refused every vote cast away from the base);
 *   4. the EVM domain's record is written DIRECTLY ACTIVE with NO head
 *      (nodus_witness_domreg_register_active), its manifest exactly the one
 *      the D literal hashed (genesis_state_root = the empty EVM root);
 *      an already-registered domain 2 is a FAULT;
 *   5. SYSTEM and CORE are declared touched (CORE's root moves: its supply
 *      leaf now commits the reserve, "NDS.SUPPLY.v3"; HF-2 is on by the
 *      vote's rule, so an unchanged root would be accepted too).
 * The 6c lifecycle re-scan right after then sees an ACTIVE domain with no
 * head and activates it through head_activate (state_init = the empty
 * tries and zero META, the root checked against the manifest's genesis
 * root, the height-0 history row) — so block H starts with three domains
 * under the EVM generation. Either chain_config read unanswerable → FAULT.
 * Not the edge → nothing (byte-inert on every block of every chain that
 * has no param-14 row).
 * @return 0 / -2 node FAULT (reason written).
 */
static int phase_6b_evm_activation(nodus_witness_t *w, nodus_v2_block_t *blk,
                                   dom_ctx_t *doms, size_t n_dom) {
    const uint64_t h = blk->global_height;
    uint64_t h_next = 0, v_next = 0, v_h = 0;
    int at_next, at_h;

    if (dna_ck_add_u64(h, 1u, &h_next) != 0 ||
        h_next > (uint64_t)INT64_MAX) {
        V2AP_FAULT("phase 6b'': height %llu + 1 leaves the int64 range of "
                   "chain_config effective heights", (unsigned long long)h);
        return -2;
    }
    at_next = nodus_chain_config_get_u64(w, (uint8_t)DNAC_CFG_EVM_ACTIVE,
                                         h_next, 0ULL, &v_next);
    at_h = nodus_chain_config_get_u64(w, (uint8_t)DNAC_CFG_EVM_ACTIVE, h,
                                      0ULL, &v_h);
    if (at_next < 0 || at_h < 0) {
        V2AP_FAULT("phase 6b'': EVM_ACTIVE at heights %llu/%llu is "
                   "unreadable on this node - refusing to decide the EVM "
                   "edge on a guess", (unsigned long long)h_next,
                   (unsigned long long)h);
        return -2;
    }
    if (!(at_next == 0 && at_h == 1))
        return 0;                       /* not the H-1 edge: nothing     */
    if (v_next != (uint64_t)DNAC_CFG_EVM_ACTIVE_D) {
        V2AP_FAULT("phase 6b'': the EVM_ACTIVE row effective at %llu reads "
                   "0x%016llx, not this build's D 0x%016llx",
                   (unsigned long long)h_next, (unsigned long long)v_next,
                   (unsigned long long)DNAC_CFG_EVM_ACTIVE_D);
        return -2;
    }
#ifndef NODUS_EVM_ENABLED
    (void)doms;
    (void)n_dom;
    V2AP_FAULT("phase 6b'': the EVM activation edge is at height %llu but "
               "this build does not carry the EVM generation (built "
               "without NODUS_EVM_ENABLED)", (unsigned long long)h);
    return -2;
#else
    {
        uint32_t ver = 0;
        /* S17, S18 or S19: a node replaying from genesis on this build
         * is at S19 (the at-open rung) when it reaches the EVM edge;
         * HF-7 P1b: S19 = S18 + the inert v2_replay, its index and
         * v2_domain_heads.last_upd_hash — nothing this edge touches */
        if (nodus_witness_db_schema_version(w, &ver) != 0 ||
            (ver != NODUS_V2_SCHEMA_VERSION_S17 &&
             ver != NODUS_V2_SCHEMA_VERSION_S18 &&
             ver != NODUS_V2_SCHEMA_VERSION_S19 &&
             ver != NODUS_V2_SCHEMA_VERSION_S20 &&    /* HF-9: S19 + the
                                                       * supply totals */
             ver != NODUS_V2_SCHEMA_VERSION_S21 &&
             ver != NODUS_V2_SCHEMA_VERSION_S22)) {   /* HF-10/11: the live
                                                       * rung (S20 + the
                                                       * slash / evidence
                                                       * tables, gate 2,
                                                       * validator totals) */
            V2AP_FAULT("phase 6b'': the EVM edge needs schema S17, S18, "
                       "S19, S20, S21 or S22; this node's database is at %u",
                       (unsigned)ver);
            return -2;
        }
    }
    dna_domain_manifest_t evm_man;
    {
        uint64_t d = 0;
        if (nodus_runtime_evm_activation_digest(&d, &evm_man) != 0 ||
            d != (uint64_t)DNAC_CFG_EVM_ACTIVE_D) {
            V2AP_FAULT("%s", "phase 6b'': the compiled EVM generation does "
                       "not re-derive this build's EVM_ACTIVE literal");
            return -2;
        }
    }
    int src = nodus_witness_domreg_generation_switch(w, NODUS_RT_GEN_EVM_BASE,
                                                     NODUS_RT_GEN_EVM);
    if (src == 1) {
        V2AP_FAULT("phase 6b'': the EVM vote reaches its edge at height "
                   "%llu but the registry is not at the base generation %u",
                   (unsigned long long)h, (unsigned)NODUS_RT_GEN_EVM_BASE);
        return -2;
    }
    if (src != 0) {
        V2AP_FAULT("phase 6b'': the registry rewrite to the EVM generation "
                   "failed on this node at height %llu",
                   (unsigned long long)h);
        return -2;
    }
    int rrc = nodus_witness_domreg_register_active(w, &evm_man);
    if (rrc != 0) {
        V2AP_FAULT("phase 6b'': the EVM domain record could not be written "
                   "at height %llu (%s)", (unsigned long long)h,
                   rrc == 1 ? "domain 2 is already registered"
                            : "invalid manifest or storage fault");
        return -2;
    }
    {
        dom_ctx_t *dsys = dom_for(doms, n_dom, DNA_DOMAIN_SYSTEM);
        dom_ctx_t *dcore = dom_for(doms, n_dom, DNA_DOMAIN_CORE);
        if (!dsys || !dcore) {
            V2AP_FAULT("phase 6b'': SYSTEM or CORE is absent from the "
                       "block-start working set at height %llu",
                       (unsigned long long)h);
            return -2;
        }
        dsys->touched = 1;
        dcore->touched = 1;
    }
    QGP_LOG_INFO(LOG_TAG, "Nodus EVM: rule-set generation %u -> %u and the EVM "
                 "domain registered ACTIVE at the end of height %llu (D "
                 "0x%016llx); height %llu is judged under the EVM "
                 "generation", (unsigned)NODUS_RT_GEN_EVM_BASE,
                 (unsigned)NODUS_RT_GEN_EVM, (unsigned long long)h,
                 (unsigned long long)DNAC_CFG_EVM_ACTIVE_D,
                 (unsigned long long)h_next);
    return 0;
#endif
}

/*
 * PHASE 6b''' — HF-6: THE GENERATION-4 EDGE + THE VALIDATOR MIGRATION
 * (design docs/plans/2026-10-03-hf5-validator-owner-stake-design.md rev 6
 * §7, §8; plan tasks/hf6-slice3-plan.md §1 "Migration step placement",
 * §2 "3b"; decisions docs/plans/decisions/2026-10-08-kurultay-14-hf6-
 * summary.md K4 / K8 and 2026-10-09-kurultay-16-hf6-storage-summary.md
 * D2).
 *
 * TRIGGER (design §8, §8.1; HF-6 slice 8c): the param-18
 * (RULESET_GEN_ROLES) row with this build's DNAC_CFG_RULESET_GEN_ROLES_D
 * (D4) literal, effective at H = h+1 and absent at h — the phase-6b'
 * shape. The storage boundary gate (nodus_witness_v2_storage.c) reads the
 * same param 18. RETIRED param 16 is not read here: a committed param-16
 * row refuses the param-18 vote itself (stateful rule (a')), so no chain
 * this binary judges carries both.
 *
 * Then, in this order, inside the block's transaction:
 *   1. the row's value must be this build's D4 (the scalar rules admit
 *      nothing else; another value is this node's storage) and this
 *      build must carry the EVM-based generation 4 (NODUS_EVM_ENABLED) —
 *      else FAULT;
 *   2. the schema must be EXACTLY S18 (v2_validator_roles exists) — a
 *      node-local shape, so FAULT, never a verdict;
 *   3. SYSTEM and CORE switch from NODUS_RT_GEN_STORAGE_BASE (3) to
 *      NODUS_RT_GEN_STORAGE (4) through nodus_witness_domreg_generation_
 *      switch — the procedure the removed RULESET_EDGES row ran; "not at
 *      generation 3" is a FAULT (the vote's stateful rule (c) refused
 *      every vote judged away from generation 3);
 *   4. nodus_witness_v2_roles_migrate (nodus_witness_v2_migrate.h): keys
 *      re-valued to validator_id, roles rows, 10M → 2M + 8M
 *      self-delegation, balance copies re-keyed with equal amounts, the
 *      Foundation accrual merge; any surprise is a FAULT;
 *   5. SYSTEM and CORE are declared touched (SYSTEM: the registry and the
 *      staking tables; CORE: accrual_root is a CORE leg and K4 moves it).
 * Generation-4 descriptors are unchanged by 3b (storage content); the
 * gen-4 readers of the re-keyed tables are sub-slice 3d's.
 *
 * Runs as 6b''': after 6b' (phase_6b_ruleset_switch), BEFORE 6b''
 * (phase_6b_evm_activation — the call order in the phase list below is
 * 6b' → 6b''' → 6b''), and BEFORE 6c, so the re-scan reloads the
 * generation-4 runtimes and phases 7-11 commit the migrated tables into
 * H−1's roots and app hash. A faulted block is rolled back whole by the
 * host, so the edge is atomic and a replay of H−1 re-runs it exactly
 * once (the 6b' argument). Not the edge → nothing.
 * @return 0 / -2 node FAULT (reason written).
 */
static int phase_6b_gen4_edge(nodus_witness_t *w, nodus_v2_block_t *blk,
                              dom_ctx_t *doms, size_t n_dom) {
    const uint64_t h = blk->global_height;
    uint64_t h_next = 0, v_next = 0, v_h = 0;
    int at_next, at_h;

    if (dna_ck_add_u64(h, 1u, &h_next) != 0 ||
        h_next > (uint64_t)INT64_MAX) {
        V2AP_FAULT("phase 6b''': height %llu + 1 leaves the int64 range of "
                   "chain_config effective heights", (unsigned long long)h);
        return -2;
    }
    at_next = nodus_chain_config_get_u64(w,
                                         (uint8_t)DNAC_CFG_RULESET_GEN_ROLES,
                                         h_next, 0ULL, &v_next);
    at_h = nodus_chain_config_get_u64(w,
                                      (uint8_t)DNAC_CFG_RULESET_GEN_ROLES,
                                      h, 0ULL, &v_h);
    if (at_next < 0 || at_h < 0) {
        V2AP_FAULT("phase 6b''': RULESET_GEN_ROLES at heights %llu/%llu "
                   "is unreadable on this node - refusing to decide the "
                   "generation-4 edge on a guess", (unsigned long long)h_next,
                   (unsigned long long)h);
        return -2;
    }
    if (!(at_next == 0 && at_h == 1))
        return 0;                       /* not the H-1 edge: nothing     */
    if (v_next != (uint64_t)DNAC_CFG_RULESET_GEN_ROLES_D) {
        V2AP_FAULT("phase 6b''': the RULESET_GEN_ROLES row effective at "
                   "%llu reads 0x%016llx, not this build's generation-4 vote "
                   "D4 0x%016llx - a value no committed row can hold here",
                   (unsigned long long)h_next, (unsigned long long)v_next,
                   (unsigned long long)DNAC_CFG_RULESET_GEN_ROLES_D);
        return -2;
    }
#ifndef NODUS_EVM_ENABLED
    (void)doms;
    (void)n_dom;
    V2AP_FAULT("phase 6b''': the generation-4 edge is at height %llu but "
               "this build does not carry generation 4 (built without "
               "NODUS_EVM_ENABLED)", (unsigned long long)h);
    return -2;
#else
    {
        uint32_t ver = 0;
        /* S18 or S19 (HF-7 P1b): a node replaying from genesis on this
         * build is at S19 (the at-open rung) when it reaches the HF-6
         * edge; S19 = S18 + the inert v2_replay, its index and
         * v2_domain_heads.last_upd_hash — nothing this edge touches */
        if (nodus_witness_db_schema_version(w, &ver) != 0 ||
            (ver != NODUS_V2_SCHEMA_VERSION_S18 &&
             ver != NODUS_V2_SCHEMA_VERSION_S19 &&
             ver != NODUS_V2_SCHEMA_VERSION_S20 &&    /* HF-9              */
             ver != NODUS_V2_SCHEMA_VERSION_S21 &&
             ver != NODUS_V2_SCHEMA_VERSION_S22)) {   /* HF-10/11: the live
                                                       * rung */
            V2AP_FAULT("phase 6b''': the generation-4 edge needs schema "
                       "S18, S19, S20, S21 or S22; this node's database is "
                       "at %u",
                       (unsigned)ver);
            return -2;
        }
    }
    int src = nodus_witness_domreg_generation_switch(
        w, NODUS_RT_GEN_STORAGE_BASE, NODUS_RT_GEN_STORAGE);
    if (src == 1) {
        V2AP_FAULT("phase 6b''': the generation-%u vote reaches its edge at "
                   "height %llu but the registry is not generation %u",
                   (unsigned)NODUS_RT_GEN_STORAGE, (unsigned long long)h,
                   (unsigned)NODUS_RT_GEN_STORAGE_BASE);
        return -2;
    }
    if (src != 0) {
        V2AP_FAULT("phase 6b''': the registry rewrite to generation %u "
                   "failed on this node at height %llu (read, precondition "
                   "or write)", (unsigned)NODUS_RT_GEN_STORAGE,
                   (unsigned long long)h);
        return -2;
    }
    {
        /* K8 / D2: the compiled Foundation owner; the unsized array and
         * the assert refuse a short (zero-padded) or long override */
        static const uint8_t foundation[] = DNAC_HF6_FOUNDATION_OWNER;
        _Static_assert(sizeof(foundation) == 64,
                       "DNAC_HF6_FOUNDATION_OWNER must be exactly 64 bytes");
        uint8_t chain32[DNA_CHAIN_ID_LEN];
        if (nodus_witness_v2_chain_id(w, chain32) != 0) {
            V2AP_FAULT("phase 6b''': the chain id (validator_id input) is "
                       "underivable on this node at height %llu",
                       (unsigned long long)h);
            return -2;
        }
        if (nodus_witness_v2_roles_migrate(w, h_next, chain32,
                                           foundation) != 0) {
            V2AP_FAULT("phase 6b''': the generation-4 validator migration "
                       "failed on this node at height %llu (reason in the "
                       "W_V2MIGRATE log)", (unsigned long long)h);
            return -2;
        }
    }
    {
        dom_ctx_t *dsys = dom_for(doms, n_dom, DNA_DOMAIN_SYSTEM);
        dom_ctx_t *dcore = dom_for(doms, n_dom, DNA_DOMAIN_CORE);
        if (!dsys || !dcore) {
            V2AP_FAULT("phase 6b''': SYSTEM or CORE is absent from the "
                       "block-start working set at height %llu",
                       (unsigned long long)h);
            return -2;
        }
        dsys->touched = 1;
        dcore->touched = 1;
    }
    /* The text is pinned by the harness (test_hf6_edge.sh HF6_LINE,
     * test_storage_archive.sh STOR_LINE) and quoted by DEPLOY_RUNBOOK
     * §2.2: change all of them together. */
    QGP_LOG_INFO(LOG_TAG, "HF-6: rule-set generation %u -> %u and the "
                 "validator migration at the end of height %llu (param %u "
                 "RULESET_GEN_ROLES, D4 0x%016llx); height %llu is judged "
                 "under generation %u",
                 (unsigned)NODUS_RT_GEN_STORAGE_BASE,
                 (unsigned)NODUS_RT_GEN_STORAGE, (unsigned long long)h,
                 (unsigned)DNAC_CFG_RULESET_GEN_ROLES,
                 (unsigned long long)DNAC_CFG_RULESET_GEN_ROLES_D,
                 (unsigned long long)h_next,
                 (unsigned)NODUS_RT_GEN_STORAGE);
    return 0;
#endif
}

/* The ONE constant D5 binds (dnac.h DNAC_CFG_RULESET_GEN_ROOTS_D) is the
 * runtime module's restatement of this engine's D2 window: pinned equal
 * here, the one TU that sees both (nodus_witness_runtime.h). */
_Static_assert(NODUS_RT_GEN5_VOTE_EXPIRY_WINDOW ==
                   NODUS_V2_EXPIRY_WINDOW_BLOCKS,
               "D5 must bind the expiry window the engine enforces");

/*
 * PHASE 6b'''' — HF-7: THE GENERATION-5 EDGE (design docs/plans/2026-09-
 * 11-nodus-ledger-snapshot-design.md §10.2 items 1-3, §10.3, §10.9,
 * §10.11; decision docs/plans/decisions/2026-10-20-kurultay-27-hf7-p1-
 * summary.md items 1, 2, 7).
 *
 * TRIGGER: the param-22 (RULESET_GEN_ROOTS) row with this build's
 * DNAC_CFG_RULESET_GEN_ROOTS_D (D5) literal, effective at A = h+1 and
 * absent at h — the phase-6b''' shape, read exactly as phase_6b_gen4_edge
 * reads param 18. Then, in this order, inside the block's transaction:
 *   1. the row's value must be this build's D5 (the scalar rules admit
 *      nothing else; another value is this node's storage) and this build
 *      must carry generation 5 (NODUS_EVM_ENABLED) — else FAULT;
 *   2. the schema must be EXACTLY S19 (v2_replay and
 *      v2_domain_heads.last_upd_hash exist) — a node-local shape, so
 *      FAULT, never a verdict;
 *   3. SYSTEM and CORE switch from NODUS_RT_GEN_ROOTS_BASE (4) to
 *      NODUS_RT_GEN_ROOTS (5) through nodus_witness_domreg_generation_
 *      switch; "not at generation 4" is a FAULT (the vote's stateful rule
 *      (c) refused every vote judged away from generation 4);
 *   4. nodus_witness_v2_domain_heads_seed_last_upd: every head's
 *      last_upd_hash is filled ONCE from today's history query (the
 *      latest DomainUpdate, the genesis sentinel for a domain that never
 *      had one) — BEFORE the 6c re-scan reloads the heads and phase 9
 *      reads the column under the new generation;
 *   5. SYSTEM and CORE are declared touched — the HF-6 edge's step 5:
 *      their roots move (SYSTEM v5 -> v6 composition; the registry is a
 *      SYSTEM leg), and phase 8's untouched-domain guard would otherwise
 *      refuse A-1 on every node (an untouched domain's recomputed root
 *      must equal its head's).
 *
 * TRANSITION TABLE (§10.3; the edge runs at the END of block A-1):
 *   item                  | block A-1 (this edge)          | block A on
 *   ----------------------+--------------------------------+---------------
 *   items' judge          | generation 4 (block start)     | generation 5
 *   registry generation   | 4 -> 5 here, step 3            | 5
 *   SYSTEM / CORE version | v10 / v9 -> v11 / v10 here     | v11 / v10
 *   SYSTEM state root     | v6 (phase 8 runs after 6b/6c)  | v6
 *   segment leaves        | v2 (re-tag, no publication)    | v2
 *   DomainHead            | v2: column seeded here, step 4 | v2, head read
 *   GLOBAL                | v2, replay_root = S7 EMPTY root| v2
 *   replay guard          | the two index tables           | v2_replay only
 *   v2_replay rows        | NONE (A-1's items judged by 4) | inserted; prune
 *                         |                                | expiry <= H
 *   expiry block rule     | today's (expired = failed item)| D2 whole-block
 * Why A-1's replay set is empty: the edge precedent plus D5 (summary item
 * 2; snapshot design §10.9) — A-1's items were admitted under generation
 * 4, and from A every pre-A envelope is dead anyway (its SYSTEM / CORE
 * legs name v10 / v9; an EVM envelope's mandatory CORE EVMFUND leg names
 * CORE v9 — the selfcheck refuses a generation 5 that does not bump them).
 *
 * Runs as 6b'''': after 6b''' (phase_6b_gen4_edge — one edge timing for
 * every HF, §10.2 item 2) and BEFORE 6b'' and 6c. Unlike 6b''' before
 * 6b'' this order does NOT make a same-block coincidence of the two
 * generation edges FAULT (the generation-4 edge would switch 3 -> 4 and
 * this one 4 -> 5 in one block); that block is unreachable through
 * transactions by the param-22 vote's rule (c): a vote judged at
 * generation 4 is committed at or after the generation-4 edge's H, so its
 * own A-1 >= H, strictly above that edge's block H-1. A faulted block is
 * rolled back whole by the host, so the edge (switch + seed) is atomic and
 * a replay of A-1 re-runs it exactly once (the 6b' argument). Not the
 * edge → nothing (two unmetered chain_config reads per block).
 * @return 0 / -2 node FAULT (reason written).
 */
static int phase_6b_gen5_edge(nodus_witness_t *w, nodus_v2_block_t *blk,
                              dom_ctx_t *doms, size_t n_dom) {
    const uint64_t h = blk->global_height;
    uint64_t h_next = 0, v_next = 0, v_h = 0;
    int at_next, at_h;

    if (dna_ck_add_u64(h, 1u, &h_next) != 0 ||
        h_next > (uint64_t)INT64_MAX) {
        V2AP_FAULT("phase 6b'''': height %llu + 1 leaves the int64 range "
                   "of chain_config effective heights",
                   (unsigned long long)h);
        return -2;
    }
    at_next = nodus_chain_config_get_u64(w,
                                         (uint8_t)DNAC_CFG_RULESET_GEN_ROOTS,
                                         h_next, 0ULL, &v_next);
    at_h = nodus_chain_config_get_u64(w,
                                      (uint8_t)DNAC_CFG_RULESET_GEN_ROOTS,
                                      h, 0ULL, &v_h);
    if (at_next < 0 || at_h < 0) {
        V2AP_FAULT("phase 6b'''': RULESET_GEN_ROOTS at heights %llu/%llu "
                   "is unreadable on this node - refusing to decide the "
                   "generation-5 edge on a guess", (unsigned long long)h_next,
                   (unsigned long long)h);
        return -2;
    }
    if (!(at_next == 0 && at_h == 1))
        return 0;                       /* not the A-1 edge: nothing     */
    if (v_next != (uint64_t)DNAC_CFG_RULESET_GEN_ROOTS_D) {
        V2AP_FAULT("phase 6b'''': the RULESET_GEN_ROOTS row effective at "
                   "%llu reads 0x%016llx, not this build's generation-5 "
                   "vote D5 0x%016llx - a value no committed row can hold "
                   "here", (unsigned long long)h_next,
                   (unsigned long long)v_next,
                   (unsigned long long)DNAC_CFG_RULESET_GEN_ROOTS_D);
        return -2;
    }
#ifndef NODUS_EVM_ENABLED
    (void)doms;
    (void)n_dom;
    V2AP_FAULT("phase 6b'''': the generation-5 edge is at height %llu but "
               "this build does not carry generation 5 (built without "
               "NODUS_EVM_ENABLED)", (unsigned long long)h);
    return -2;
#else
    {
        uint32_t ver = 0;
        /* S19 or S20: v2_replay (the generation-5 replay relation) and
         * v2_domain_heads.last_upd_hash (the column step 4 seeds) exist
         * from S19; HF-9's S20 = S19 + tables this edge never touches, and
         * it is the live rung a replay from genesis reaches (plan §5.5:
         * "Every gate that accepts 19 also accepts 20") */
        if (nodus_witness_db_schema_version(w, &ver) != 0 ||
            (ver != NODUS_V2_SCHEMA_VERSION_S19 &&
             ver != NODUS_V2_SCHEMA_VERSION_S20 &&
             ver != NODUS_V2_SCHEMA_VERSION_S21 &&
             ver != NODUS_V2_SCHEMA_VERSION_S22)) {   /* HF-10/11: the live
                                                       * rung */
            V2AP_FAULT("phase 6b'''': the generation-5 edge needs schema "
                       "S19, S20, S21 or S22; this node's database is at "
                       "%u",
                       (unsigned)ver);
            return -2;
        }
    }
    int src = nodus_witness_domreg_generation_switch(
        w, NODUS_RT_GEN_ROOTS_BASE, NODUS_RT_GEN_ROOTS);
    if (src == 1) {
        V2AP_FAULT("phase 6b'''': the generation-%u vote reaches its edge "
                   "at height %llu but the registry is not generation %u",
                   (unsigned)NODUS_RT_GEN_ROOTS, (unsigned long long)h,
                   (unsigned)NODUS_RT_GEN_ROOTS_BASE);
        return -2;
    }
    if (src != 0) {
        V2AP_FAULT("phase 6b'''': the registry rewrite to generation %u "
                   "failed on this node at height %llu (read, precondition "
                   "or write)", (unsigned)NODUS_RT_GEN_ROOTS,
                   (unsigned long long)h);
        return -2;
    }
    if (nodus_witness_v2_domain_heads_seed_last_upd(w) != 0) {
        V2AP_FAULT("phase 6b'''': the one-time last_upd_hash seed of the "
                   "domain heads failed on this node at height %llu (an "
                   "unreadable or empty head table, a head disagreeing "
                   "with its history mirror, or a write fault — reason in "
                   "the log)", (unsigned long long)h);
        return -2;
    }
    {
        dom_ctx_t *dsys = dom_for(doms, n_dom, DNA_DOMAIN_SYSTEM);
        dom_ctx_t *dcore = dom_for(doms, n_dom, DNA_DOMAIN_CORE);
        if (!dsys || !dcore) {
            V2AP_FAULT("phase 6b'''': SYSTEM or CORE is absent from the "
                       "block-start working set at height %llu",
                       (unsigned long long)h);
            return -2;
        }
        dsys->touched = 1;
        dcore->touched = 1;
    }
    QGP_LOG_INFO(LOG_TAG, "HF-7: rule-set generation %u -> %u and the "
                 "head last_upd_hash seed at the end of height %llu (param "
                 "%u RULESET_GEN_ROOTS, D5 0x%016llx); height %llu is "
                 "judged under generation %u",
                 (unsigned)NODUS_RT_GEN_ROOTS_BASE,
                 (unsigned)NODUS_RT_GEN_ROOTS, (unsigned long long)h,
                 (unsigned)DNAC_CFG_RULESET_GEN_ROOTS,
                 (unsigned long long)DNAC_CFG_RULESET_GEN_ROOTS_D,
                 (unsigned long long)h_next,
                 (unsigned)NODUS_RT_GEN_ROOTS);
    return 0;
#endif
}

#ifdef NODUS_EVM_ENABLED
/* HF-9 plan §7.2 step 6 / §8.6: the storage transition steps E-s1 (the XOR
 * union counts of the two epochs settled at B1 and B1 + E), E-s2 (the
 * rendezvous holders of every published segment, rows from_h = B1) and
 * E-s3 (the one-use XOR-vs-rendezvous diff table), run only if the storage
 * gate is open (param 18 in effect); the body is
 * nodus_witness_storage_gen6_transition (nodus_witness_v2_storage.c). The
 * edge's order (step 6 after the capture switch, before the touched
 * declaration) is fixed here. @return 0 / -2 (node FAULT). */
static int phase_6b_gen6_storage_transition(nodus_witness_t *w,
                                            nodus_v2_block_t *blk) {
    if (nodus_witness_storage_gen6_transition(w, blk->global_height) != 0) {
        V2AP_FAULT("phase 6b''''': the storage transition (E-s1..E-s3) "
                   "failed on this node at height %llu (reason in the log); "
                   "this node does not vote",
                   (unsigned long long)blk->global_height);
        return -2;
    }
    return 0;
}
#endif

/*
 * PHASE 6b''''' — HF-9: THE GENERATION-6 EDGE (plan docs/plans/approved/
 * 2026-11-04-hf9.md §7.2, §7.3, §5.2; decisions D12, D17 report 1 finding
 * 1, D24, D25).
 *
 * TRIGGER: the param-24 (RULESET_GEN_TRIE) row with this build's
 * DNAC_CFG_RULESET_GEN_TRIE_D (D6) literal, effective at A = h+1 and
 * absent at h — the phase-6b'''' shape; absence, presence and a read
 * failure are distinguished (a failed read is a FAULT, never "not the
 * edge"). Then, in this order, inside the block's transaction:
 *   1. the row's value must be this build's D6 and this build must carry
 *      generation 6 (NODUS_EVM_ENABLED) — else FAULT;
 *   2. the schema must be EXACTLY S20 (the keyed-trie tables and the 24
 *      triggers exist) — a node-local shape, so FAULT, never a verdict;
 *   3. SYSTEM and CORE switch from NODUS_RT_GEN_TRIE_BASE (5) to
 *      NODUS_RT_GEN_TRIE (6) through nodus_witness_domreg_generation_
 *      switch; "not at generation 5" is a FAULT (the vote's stateful rule
 *      (c) refused every vote judged away from generation 5);
 *   4. the one-time build of the eight tries (operator exception D12) from
 *      the rows as they stand after A-1's items and phases up to 6b:
 *      nodus_witness_v2_trie_build_all scans each table ORDER BY primary
 *      key with the loader's row checks, builds incrementally, computes the
 *      full rebuild over the same list and requires the two roots equal —
 *      a mismatch, a malformed row or an interrupted scan is a FAULT (the
 *      node stops and does not vote), then writes v2_trie_roots;
 *   5. the 24 triggers are verified present and unaltered (FAULT
 *      otherwise), v2_trie_dirty is cleared and v2_trie_state.capture is
 *      set to 1 — inside THIS block's transaction, so a rolled-back A-1
 *      leaves it 0. The shadow status is neither read nor written here:
 *      local readiness never selects commitment rules (D17, report 1
 *      finding 1);
 *   6. the storage transition (WP4 seam, inert here);
 *   7. SYSTEM and CORE are declared touched — their compositions change
 *      (CORE v2/EVM -> "NDS.CORE.v4", SYSTEM v6 -> "NDS.SYS.v7"); phase 8's
 *      untouched-domain guard would otherwise refuse A-1 on every node.
 *
 * TRANSITION TABLE (§7.3; the edge runs at the END of block A-1):
 *   item                  | block A-1 (this edge)          | block A on
 *   ----------------------+--------------------------------+---------------
 *   items' judge          | generation 5 (block start)     | generation 6
 *   registry generation   | 5 -> 6 here, step 3            | 6
 *   SYSTEM / CORE version | v11 / v10 -> v12 / v11, step 3 | v12 / v11
 *   tries                 | built at step 4; writes after  | incremental,
 *                         | step 5 in A-1 flushed at 8-pre | flushed at 8-pre
 *   dirty capture         | 0 until step 5, then 1         | 1
 *   composition tags      | CORE.v4 / SYS.v7 / STOR.v3     | same
 *                         | (phase 8 runs after 6b/6c)     |
 *   first header carrying | —                              | header A
 *                         |                                | (app_hash = the
 *                         |                                | root A-1 made)
 *
 * Runs as 6b''''': after 6b'''' (phase_6b_gen5_edge — one edge timing for
 * every HF) and BEFORE 6b'' and 6c. A faulted block is rolled back whole
 * by the host, so the edge (switch + build + capture) is atomic and a
 * replay of A-1 re-runs it exactly once. Not the edge -> nothing (two
 * unmetered chain_config reads per block).
 * @return 0 / -2 node FAULT (reason written).
 */
static int phase_6b_gen6_edge(nodus_witness_t *w, nodus_v2_block_t *blk,
                              dom_ctx_t *doms, size_t n_dom) {
    const uint64_t h = blk->global_height;
    uint64_t h_next = 0, v_next = 0, v_h = 0;
    int at_next, at_h;

    if (dna_ck_add_u64(h, 1u, &h_next) != 0 ||
        h_next > (uint64_t)INT64_MAX) {
        V2AP_FAULT("phase 6b''''': height %llu + 1 leaves the int64 range "
                   "of chain_config effective heights",
                   (unsigned long long)h);
        return -2;
    }
    at_next = nodus_chain_config_get_u64(w,
                                         (uint8_t)DNAC_CFG_RULESET_GEN_TRIE,
                                         h_next, 0ULL, &v_next);
    at_h = nodus_chain_config_get_u64(w,
                                      (uint8_t)DNAC_CFG_RULESET_GEN_TRIE,
                                      h, 0ULL, &v_h);
    if (at_next < 0 || at_h < 0) {
        V2AP_FAULT("phase 6b''''': RULESET_GEN_TRIE at heights %llu/%llu "
                   "is unreadable on this node - refusing to decide the "
                   "generation-6 edge on a guess", (unsigned long long)h_next,
                   (unsigned long long)h);
        return -2;
    }
    if (!(at_next == 0 && at_h == 1))
        return 0;                       /* not the A-1 edge: nothing     */
    if (v_next != (uint64_t)DNAC_CFG_RULESET_GEN_TRIE_D) {
        V2AP_FAULT("phase 6b''''': the RULESET_GEN_TRIE row effective at "
                   "%llu reads 0x%016llx, not this build's generation-6 "
                   "vote D6 0x%016llx - a value no committed row can hold "
                   "here", (unsigned long long)h_next,
                   (unsigned long long)v_next,
                   (unsigned long long)DNAC_CFG_RULESET_GEN_TRIE_D);
        return -2;
    }
#ifndef NODUS_EVM_ENABLED
    (void)doms;
    (void)n_dom;
    V2AP_FAULT("phase 6b''''': the generation-6 edge is at height %llu but "
               "this build does not carry generation 6 (built without "
               "NODUS_EVM_ENABLED)", (unsigned long long)h);
    return -2;
#else
    {
        uint32_t ver = 0;
        /* S20 or S21 (plan §7.2 step 2; HF-10 plan §4.3, F-60: "every gate
         * that accepts S20 also accepts S21, INCLUDING the generation-6
         * edge's 'S20 exactly' check, which would otherwise FAULT a replay
         * from genesis on the new binary"): the keyed-trie tables and the
         * 24 triggers exist from S20; S21 only adds objects this edge never
         * touches (its second capture gate stays 0 here, so none of its 18
         * triggers writes a key) */
        if (nodus_witness_db_schema_version(w, &ver) != 0 ||
            (ver != NODUS_V2_SCHEMA_VERSION_S20 &&
             ver != NODUS_V2_SCHEMA_VERSION_S21 &&
             ver != NODUS_V2_SCHEMA_VERSION_S22)) {
            V2AP_FAULT("phase 6b''''': the generation-6 edge needs schema "
                       "S20, S21 or S22; this node's database is at %u",
                       (unsigned)ver);
            return -2;
        }
    }
    int src = nodus_witness_domreg_generation_switch(
        w, NODUS_RT_GEN_TRIE_BASE, NODUS_RT_GEN_TRIE);
    if (src == 1) {
        V2AP_FAULT("phase 6b''''': the generation-%u vote reaches its edge "
                   "at height %llu but the registry is not generation %u",
                   (unsigned)NODUS_RT_GEN_TRIE, (unsigned long long)h,
                   (unsigned)NODUS_RT_GEN_TRIE_BASE);
        return -2;
    }
    if (src != 0) {
        V2AP_FAULT("phase 6b''''': the registry rewrite to generation %u "
                   "failed on this node at height %llu (read, precondition "
                   "or write)", (unsigned)NODUS_RT_GEN_TRIE,
                   (unsigned long long)h);
        return -2;
    }
    if (nodus_witness_v2_trie_build_all(w) != 0) {
        V2AP_FAULT("phase 6b''''': the one-time build of the eight tries "
                   "failed on this node at height %llu (an unreadable or "
                   "malformed row, an interrupted scan, a store fault, or "
                   "an incremental root that differs from the full "
                   "rebuild - reason in the log); this node does not "
                   "vote", (unsigned long long)h);
        return -2;
    }
    if (nodus_witness_db_s20_trie_shape_ok(w) != 1) {
        V2AP_FAULT("phase 6b''''': the 24 dirty-capture triggers, the five "
                   "trie tables or the status index are missing, altered "
                   "or unreadable on this node at height %llu - the "
                   "capture cannot be turned on", (unsigned long long)h);
        return -2;
    }
    if (nodus_witness_v2_trie_dirty_clear(w) != 0 ||
        nodus_witness_v2_trie_set_capture(w, 1) != 0) {
        V2AP_FAULT("phase 6b''''': clearing v2_trie_dirty or setting "
                   "v2_trie_state.capture failed on this node at height "
                   "%llu", (unsigned long long)h);
        return -2;
    }
    if (phase_6b_gen6_storage_transition(w, blk) != 0)
        return -2;                      /* the helper wrote the reason   */
    {
        dom_ctx_t *dsys = dom_for(doms, n_dom, DNA_DOMAIN_SYSTEM);
        dom_ctx_t *dcore = dom_for(doms, n_dom, DNA_DOMAIN_CORE);
        if (!dsys || !dcore) {
            V2AP_FAULT("phase 6b''''': SYSTEM or CORE is absent from the "
                       "block-start working set at height %llu",
                       (unsigned long long)h);
            return -2;
        }
        dsys->touched = 1;
        dcore->touched = 1;
    }
    QGP_LOG_INFO(LOG_TAG, "HF-9: rule-set generation %u -> %u, the eight "
                 "keyed tries built and the dirty capture on at the end of "
                 "height %llu (param %u RULESET_GEN_TRIE, D6 0x%016llx); "
                 "height %llu is judged under generation %u",
                 (unsigned)NODUS_RT_GEN_TRIE_BASE,
                 (unsigned)NODUS_RT_GEN_TRIE, (unsigned long long)h,
                 (unsigned)DNAC_CFG_RULESET_GEN_TRIE,
                 (unsigned long long)DNAC_CFG_RULESET_GEN_TRIE_D,
                 (unsigned long long)h_next,
                 (unsigned)NODUS_RT_GEN_TRIE);
    return 0;
#endif
}

/*
 * PHASE 6b'''''' — HF-10: THE GENERATION-7 EDGE (plan docs/plans/approved/
 * 2026-12-04-hf10.md §4.2 steps 1-7, §4.3, §4.5).
 *
 * TRIGGER: the param-26 (RULESET_GEN_SLASH) row with this build's
 * DNAC_CFG_RULESET_GEN_SLASH_D (D7) literal, effective at A = h+1 and
 * absent at h — the phase-6b''''' shape; absence, presence and a read
 * failure are distinguished (a failed read is a FAULT, never "not the
 * edge"). Then, in this order, inside the block's transaction:
 *   1. the row's value must be this build's D7 and this build must carry
 *      generation 7 (NODUS_EVM_ENABLED) — else FAULT;
 *   2. the schema must be EXACTLY S21 (the six new tables, the second
 *      capture gate and the 18 + 3 triggers exist) — a node-local shape,
 *      so FAULT, never a verdict;
 *   3. SYSTEM and CORE switch from NODUS_RT_GEN_SLASH_BASE (6) to
 *      NODUS_RT_GEN_SLASH (7) through nodus_witness_domreg_generation_
 *      switch; "not at generation 6" is a FAULT (the vote's stateful rule
 *      (c) refused every vote judged away from generation 6);
 *   4. nodus_witness_v2_trie_g7_edge (WP1): the 42 dirty-capture triggers
 *      and the S21 shape verified, the one-time build of L9-L13 from the
 *      rows as they stand after A-1's items and phases up to here
 *      (root_inc == root_full per leg or FAULT, v2_trie_roots rows 9-13
 *      written), ZERO dirty rows asserted for legs 9-13, and the SECOND
 *      capture gate v2_trie_state_g7 set to 1 — inside THIS block's
 *      transaction, so a rolled-back A-1 leaves it 0. It does NOT clear
 *      v2_trie_dirty: the L1-L8 keys captured earlier in A-1 stay for the
 *      8-pre flush (plan step 5; F-58);
 *   5. SYSTEM and CORE are declared touched — the SYSTEM composition
 *      changes (SYS v7 -> "NDS.SYS.v8") and the CORE ruleset version
 *      moves; phase 8's untouched-domain guard would otherwise refuse A-1
 *      on every node;
 *   6. `blk->out_gen7_edge` is set: the host's FinalizeBlock(A-1) answer
 *      (nodus_witness_cmt_app.c) returns the evidence-parameter update
 *      (N, D) from THIS result, so a replay of A-1 answers the same update
 *      (plan step 6; the update governs height A).
 *
 * BLOCK A-1's OWN EVIDENCE: phase 6d' (slash records, committed-evidence
 * rows) is gated on the generation of the registry at the START of the
 * block (block_start_gen), which for A-1 is 6 — this edge, which moves the
 * working generation to 7 inside A-1, changes nothing about that gate
 * (plan §4.2 boundary row).
 *
 * Runs as 6b'''''': after 6b''''' (phase_6b_gen6_edge — one edge timing
 * for every HF) and BEFORE 6b'' and 6c, so the 6c re-scan reloads the
 * generation-7 runtimes and phases 8-pre..13 commit A-1's roots under
 * generation 7 (SYSTEM "NDS.SYS.v8"; 8-pre flushes legs 1-13). A faulted
 * block is rolled back whole by the host, so the edge is atomic and a
 * replay of A-1 re-runs it exactly once. Not the edge -> nothing (two
 * unmetered chain_config reads per block).
 * @return 0 / -2 node FAULT (reason written).
 */
static int phase_6b_gen7_edge(nodus_witness_t *w, nodus_v2_block_t *blk,
                              dom_ctx_t *doms, size_t n_dom) {
    const uint64_t h = blk->global_height;
    uint64_t h_next = 0, v_next = 0, v_h = 0;
    int at_next, at_h;

    if (dna_ck_add_u64(h, 1u, &h_next) != 0 ||
        h_next > (uint64_t)INT64_MAX) {
        V2AP_FAULT("phase 6b'''''': height %llu + 1 leaves the int64 range "
                   "of chain_config effective heights",
                   (unsigned long long)h);
        return -2;
    }
    at_next = nodus_chain_config_get_u64(w,
                                         (uint8_t)DNAC_CFG_RULESET_GEN_SLASH,
                                         h_next, 0ULL, &v_next);
    at_h = nodus_chain_config_get_u64(w,
                                      (uint8_t)DNAC_CFG_RULESET_GEN_SLASH,
                                      h, 0ULL, &v_h);
    if (at_next < 0 || at_h < 0) {
        V2AP_FAULT("phase 6b'''''': RULESET_GEN_SLASH at heights %llu/%llu "
                   "is unreadable on this node - refusing to decide the "
                   "generation-7 edge on a guess", (unsigned long long)h_next,
                   (unsigned long long)h);
        return -2;
    }
    if (!(at_next == 0 && at_h == 1))
        return 0;                       /* not the A-1 edge: nothing     */
    if (v_next != (uint64_t)DNAC_CFG_RULESET_GEN_SLASH_D) {
        V2AP_FAULT("phase 6b'''''': the RULESET_GEN_SLASH row effective at "
                   "%llu reads 0x%016llx, not this build's generation-7 "
                   "vote D7 0x%016llx - a value no committed row can hold "
                   "here", (unsigned long long)h_next,
                   (unsigned long long)v_next,
                   (unsigned long long)DNAC_CFG_RULESET_GEN_SLASH_D);
        return -2;
    }
#ifndef NODUS_EVM_ENABLED
    (void)doms;
    (void)n_dom;
    V2AP_FAULT("phase 6b'''''': the generation-7 edge is at height %llu but "
               "this build does not carry generation 7 (built without "
               "NODUS_EVM_ENABLED)", (unsigned long long)h);
    return -2;
#else
    {
        uint32_t ver = 0;
        if (nodus_witness_db_schema_version(w, &ver) != 0 ||
            (ver != NODUS_V2_SCHEMA_VERSION_S21 &&
             ver != NODUS_V2_SCHEMA_VERSION_S22)) {
            V2AP_FAULT("phase 6b'''''': the generation-7 edge needs schema "
                       "S21 or S22; this node's database is at %u",
                       (unsigned)ver);
            return -2;
        }
    }
    int src = nodus_witness_domreg_generation_switch(
        w, NODUS_RT_GEN_SLASH_BASE, NODUS_RT_GEN_SLASH);
    if (src == 1) {
        V2AP_FAULT("phase 6b'''''': the generation-%u vote reaches its edge "
                   "at height %llu but the registry is not generation %u",
                   (unsigned)NODUS_RT_GEN_SLASH, (unsigned long long)h,
                   (unsigned)NODUS_RT_GEN_SLASH_BASE);
        return -2;
    }
    if (src != 0) {
        V2AP_FAULT("phase 6b'''''': the registry rewrite to generation %u "
                   "failed on this node at height %llu (read, precondition "
                   "or write)", (unsigned)NODUS_RT_GEN_SLASH,
                   (unsigned long long)h);
        return -2;
    }
    if (nodus_witness_v2_trie_g7_edge(w) != 0) {
        V2AP_FAULT("phase 6b'''''': the generation-7 trie edge failed on "
                   "this node at height %llu (the second capture gate, the "
                   "42 dirty-capture triggers or the S21 shape missing or "
                   "unreadable; a malformed row or an interrupted scan; an "
                   "incremental root that differs from the full rebuild; "
                   "a dirty row of legs 9-13 before the gate - reason in "
                   "the log); this node does not vote",
                   (unsigned long long)h);
        return -2;
    }
    {
        dom_ctx_t *dsys = dom_for(doms, n_dom, DNA_DOMAIN_SYSTEM);
        dom_ctx_t *dcore = dom_for(doms, n_dom, DNA_DOMAIN_CORE);
        if (!dsys || !dcore) {
            V2AP_FAULT("phase 6b'''''': SYSTEM or CORE is absent from the "
                       "block-start working set at height %llu",
                       (unsigned long long)h);
            return -2;
        }
        dsys->touched = 1;
        dcore->touched = 1;
    }
    blk->out_gen7_edge = 1;
    QGP_LOG_INFO(LOG_TAG, "HF-10: rule-set generation %u -> %u, legs 9-13 "
                 "built and the second dirty capture on at the end of "
                 "height %llu (param %u RULESET_GEN_SLASH, D7 0x%016llx); "
                 "height %llu is judged under generation %u",
                 (unsigned)NODUS_RT_GEN_SLASH_BASE,
                 (unsigned)NODUS_RT_GEN_SLASH, (unsigned long long)h,
                 (unsigned)DNAC_CFG_RULESET_GEN_SLASH,
                 (unsigned long long)DNAC_CFG_RULESET_GEN_SLASH_D,
                 (unsigned long long)h_next,
                 (unsigned)NODUS_RT_GEN_SLASH);
    return 0;
#endif
}

/*
 * PHASE 6b'''''''' — HF-11: THE GENERATION-8 EDGE (plan docs/plans/approved/
 * 2026-12-09-hf11.md §2.4).
 *
 * TRIGGER: the param-27 (RULESET_GEN_GOV) row with this build's
 * DNAC_CFG_RULESET_GEN_GOV_D (D8) literal, effective at A = h+1 and absent
 * at h — the phase-6b'''''' shape; absence, presence and a read failure are
 * distinguished (a failed read is a FAULT, never "not the edge"). Then, in
 * this order, inside the block's transaction:
 *   1. the row's value must be this build's D8 and this build must carry
 *      generation 8 (NODUS_EVM_ENABLED) — else FAULT;
 *   2. the schema must be EXACTLY S22 (the two governance tables, the third
 *      capture gate and the 6 + 3 + 2 triggers exist) — a node-local shape,
 *      so FAULT, never a verdict;
 *   3. SYSTEM and CORE switch from NODUS_RT_GEN_GOV_BASE (7) to
 *      NODUS_RT_GEN_GOV (8) through nodus_witness_domreg_generation_switch;
 *      "not at generation 7" is a FAULT (the vote's stateful rule (c)
 *      refused every vote judged away from generation 7);
 *   4. nodus_witness_v2_trie_g8_edge: the 6 generation-8 dirty-capture
 *      triggers (3 per table, legs 14 / 15) and the
 *      S22 shape verified, the one-time build of the EMPTY legs L14 / L15
 *      (root_inc == root_full per leg or FAULT, v2_trie_roots rows 14-15
 *      written), ZERO dirty rows asserted for legs 14-15, and the THIRD
 *      capture gate v2_trie_state_g8 set to 1 — inside THIS block's
 *      transaction, so a rolled-back A-1 leaves it 0. It does NOT clear
 *      v2_trie_dirty / v2_trie_dirty2: the L1-L13 keys captured earlier in
 *      A-1 stay for the 8-pre flush;
 *   5. SYSTEM and CORE are declared touched — the CORE ruleset version
 *      moves (and, once the root-composition package lands, the SYSTEM
 *      composition); phase 8's untouched-domain guard would otherwise
 *      refuse A-1 on every node.
 * There is no FinalizeBlock side effect (unlike generation 7's evidence
 * parameters): the edge answers nothing to the host.
 *
 * Runs as 6b'''''''': after 6b'''''' (phase_6b_gen7_edge — one edge timing
 * for every HF) and BEFORE 6b'' and 6c, so the 6c re-scan reloads the
 * generation-8 runtimes. A faulted block is rolled back whole by the host,
 * so the edge is atomic and a replay of A-1 re-runs it exactly once. Not
 * the edge -> nothing (two unmetered chain_config reads per block).
 * @return 0 / -2 node FAULT (reason written).
 */
static int phase_6b_gen8_edge(nodus_witness_t *w, nodus_v2_block_t *blk,
                              dom_ctx_t *doms, size_t n_dom) {
    const uint64_t h = blk->global_height;
    uint64_t h_next = 0, v_next = 0, v_h = 0;
    int at_next, at_h;

    if (dna_ck_add_u64(h, 1u, &h_next) != 0 ||
        h_next > (uint64_t)INT64_MAX) {
        V2AP_FAULT("phase 6b'''''''': height %llu + 1 leaves the int64 "
                   "range of chain_config effective heights",
                   (unsigned long long)h);
        return -2;
    }
    at_next = nodus_chain_config_get_u64(w,
                                         (uint8_t)DNAC_CFG_RULESET_GEN_GOV,
                                         h_next, 0ULL, &v_next);
    at_h = nodus_chain_config_get_u64(w,
                                      (uint8_t)DNAC_CFG_RULESET_GEN_GOV,
                                      h, 0ULL, &v_h);
    if (at_next < 0 || at_h < 0) {
        V2AP_FAULT("phase 6b'''''''': RULESET_GEN_GOV at heights %llu/%llu "
                   "is unreadable on this node - refusing to decide the "
                   "generation-8 edge on a guess", (unsigned long long)h_next,
                   (unsigned long long)h);
        return -2;
    }
    if (!(at_next == 0 && at_h == 1))
        return 0;                       /* not the A-1 edge: nothing     */
    if (v_next != (uint64_t)DNAC_CFG_RULESET_GEN_GOV_D) {
        V2AP_FAULT("phase 6b'''''''': the RULESET_GEN_GOV row effective at "
                   "%llu reads 0x%016llx, not this build's generation-8 "
                   "vote D8 0x%016llx - a value no committed row can hold "
                   "here", (unsigned long long)h_next,
                   (unsigned long long)v_next,
                   (unsigned long long)DNAC_CFG_RULESET_GEN_GOV_D);
        return -2;
    }
#ifndef NODUS_EVM_ENABLED
    (void)doms;
    (void)n_dom;
    V2AP_FAULT("phase 6b'''''''': the generation-8 edge is at height %llu "
               "but this build does not carry generation 8 (built without "
               "NODUS_EVM_ENABLED)", (unsigned long long)h);
    return -2;
#else
    {
        uint32_t ver = 0;
        if (nodus_witness_db_schema_version(w, &ver) != 0 ||
            ver != NODUS_V2_SCHEMA_VERSION_S22) {
            V2AP_FAULT("phase 6b'''''''': the generation-8 edge needs schema "
                       "S22 exactly; this node's database is at %u",
                       (unsigned)ver);
            return -2;
        }
    }
    int src = nodus_witness_domreg_generation_switch(
        w, NODUS_RT_GEN_GOV_BASE, NODUS_RT_GEN_GOV);
    if (src == 1) {
        V2AP_FAULT("phase 6b'''''''': the generation-%u vote reaches its "
                   "edge at height %llu but the registry is not generation "
                   "%u", (unsigned)NODUS_RT_GEN_GOV,
                   (unsigned long long)h, (unsigned)NODUS_RT_GEN_GOV_BASE);
        return -2;
    }
    if (src != 0) {
        V2AP_FAULT("phase 6b'''''''': the registry rewrite to generation %u "
                   "failed on this node at height %llu (read, precondition "
                   "or write)", (unsigned)NODUS_RT_GEN_GOV,
                   (unsigned long long)h);
        return -2;
    }
    if (nodus_witness_v2_trie_g8_edge(w) != 0) {
        V2AP_FAULT("phase 6b'''''''': the generation-8 trie edge failed on "
                   "this node at height %llu (the third capture gate, the "
                   "6 generation-8 dirty-capture triggers or the S22 shape missing or "
                   "unreadable; an interrupted scan; an incremental root "
                   "that differs from the full rebuild; a dirty row of legs "
                   "14-15 before the gate - reason in the log); this node "
                   "does not vote", (unsigned long long)h);
        return -2;
    }
    {
        dom_ctx_t *dsys = dom_for(doms, n_dom, DNA_DOMAIN_SYSTEM);
        dom_ctx_t *dcore = dom_for(doms, n_dom, DNA_DOMAIN_CORE);
        if (!dsys || !dcore) {
            V2AP_FAULT("phase 6b'''''''': SYSTEM or CORE is absent from the "
                       "block-start working set at height %llu",
                       (unsigned long long)h);
            return -2;
        }
        dsys->touched = 1;
        dcore->touched = 1;
    }
    QGP_LOG_INFO(LOG_TAG, "HF-11: rule-set generation %u -> %u, legs 14-15 "
                 "built empty and the third dirty capture on at the end of "
                 "height %llu (param %u RULESET_GEN_GOV, D8 0x%016llx); "
                 "height %llu is judged under generation %u",
                 (unsigned)NODUS_RT_GEN_GOV_BASE,
                 (unsigned)NODUS_RT_GEN_GOV, (unsigned long long)h,
                 (unsigned)DNAC_CFG_RULESET_GEN_GOV,
                 (unsigned long long)DNAC_CFG_RULESET_GEN_GOV_D,
                 (unsigned long long)h_next,
                 (unsigned)NODUS_RT_GEN_GOV);
    return 0;
#endif
}

/*
 * PHASE 6b'''''''''' — HF-11 plan §2.5 step 8 (DV-G10, G6 (b)): the LAGGING
 * BINARY STOPS. From generation 8 (judged on block_start_gen), while
 * applying block h, a committed chain_config_history row whose param id
 * THIS binary does not know (nodus_chain_config_param_unknown) and whose
 * effective height is <= h + 1 is a node FAULT (-2): h is NOT committed.
 * h + 1 is the checked form the edge itself uses; the stopped block is the
 * block A-1 in which a binary that knows the id migrates (its edge reads
 * the row at h + 1 while applying h). The block store saved A-1 before it
 * was applied, so the restart with a binary that knows the id re-executes
 * A-1 (CMT_REPLAY_LAST_BLOCK_REAL_APP) with no wipe — the reference's
 * "binary without the handler halts before applying the upgrade block"
 * (cosmos-sdk x/upgrade/abci.go:73-108). A row far ahead stops nothing.
 * Below generation 8 the behaviour is today's (replay). Work: PRIMARY KEY
 * range reads over the ids above this build's id space — bounded by the
 * distinct unknown ids, not chain age (G13).
 * @return 0 / -2 node FAULT (reason written).
 */
static int phase_gov_unknown_stop(nodus_witness_t *w, nodus_v2_block_t *blk,
                                  uint32_t block_start_gen) {
    if (block_start_gen < NODUS_RT_GEN_GOV) return 0;
    uint64_t h_next = 0;
    uint8_t id = 0;
    uint64_t eff = 0;
    if (dna_ck_add_u64(blk->global_height, 1u, &h_next) != 0) {
        V2AP_FAULT("HF-11: height %llu + 1 overflows",
                   (unsigned long long)blk->global_height);
        return -2;
    }
    int rc = nodus_chain_config_unknown_row_due(w, h_next, &id, &eff);
    if (rc < 0) {
        V2AP_FAULT("%s", "HF-11: the committed chain_config history "
                   "above this build's parameter ids is unreadable on "
                   "this node - refusing to apply a block on a guess");
        return -2;
    }
    if (rc == 1) {
        V2AP_FAULT("HF-11: UPDATE REQUIRED - a committed chain_config "
                   "row for parameter id %u (effective %llu) is a "
                   "fork this binary does not know; stopping before "
                   "block %llu is committed (restart with a binary "
                   "that knows it; no wipe needed)", (unsigned)id,
                   (unsigned long long)eff,
                   (unsigned long long)blk->global_height);
        return -2;
    }
    return 0;
}

/*
 * PHASE 6d'' — HF-11 THE TALLY (plan docs/plans/approved/2026-12-09-hf11.md
 * §2.5 step 4). A fixed phase after the item loop and before the roots, at
 * the END of block T = proposal_height + DNAC_GOV_WINDOW_BLOCKS, judged on
 * block_start_gen (so block A-1, whose working generation is 8 only after
 * its own edge, tallies nothing). For every OPEN proposal that ends at T, in
 * ASCENDING proposal-key bytes (param_id u32 BE, then effective u64 BE — a
 * stable total key, DETERMINISM):
 *   - the votes are read in ascending voter fingerprint (one PRIMARY KEY
 *     range) and weighed by the voter's CAPPED voting power in the
 *     governing committee of block T (nodus_committee_get_for_block at T-1,
 *     the committee that governed T's own items and the unit of the HF-2
 *     quorum); a voter that is not a seat at T adds nothing (cosmos
 *     x/gov/keeper/tally.go:119-143); delegators do not vote (Q-4);
 *   - nodus_gov_tally_decide: participation >= 1/3, no-with-veto <= 1/3,
 *     the class threshold (chain-rule 3*yes >= 2*(yes+no), settings yes >
 *     no); every sum is checked, an overflow passes nothing;
 *   - storage-offline rule (plan §5.6): param 28 is counted by the class of
 *     "defined" once a row of 28 with a value in [3, 72] is in effect at T
 *     (effective_block <= T, the height of THIS block): settings (yes >
 *     no), re-judged like a defined id (value in range, no single use);
 *     before that it is an id the generation does not define, exactly as
 *     every build judges it;
 *   - a PASS is re-judged at T: the grace floor effective >= T + 1 +
 *     grace(param) and the upper bound effective <= T + B; for an id the
 *     generation does not define, single use against the history INCLUDING
 *     the rows written earlier in this same phase; then the history key is
 *     probed through the adapter's PRE_ABSENT check (never the bare INSERT)
 *     and the chain_config_history row is written as the CHAIN_CONFIG exec
 *     writes it. A re-judge refusal, a single-use hit or an occupied key
 *     makes the proposal FAILED — its status is written, history is
 *     untouched (cosmos x/gov/abci.go:163-215); any other adapter status is
 *     a node FAULT;
 *   - every outcome writes the proposal's final status; SYSTEM is declared
 *     touched when a proposal was decided.
 * The phase runs after the item loop, so a transition-path CHAIN_CONFIG
 * write in block T itself wins over a proposal for the same key. Work:
 * O(votes of the proposals ending at T) <= open proposals (<= one per
 * seat) x seats — bounded by set size, not chain age (G13).
 * @return 0 / -2 node FAULT (reason written).
 */
int nodus_witness_v2_gov_rejudge(nodus_witness_t *w, uint8_t param_id,
                                 uint32_t generation, uint64_t tally_height,
                                 uint64_t new_value, uint64_t effective,
                                 uint64_t nonce) {
    if (!w || !w->db) return -2;
    char reason[NODUS_V2_APPLY_REASON_MAX];
    const size_t reason_size = sizeof(reason);
    reason[0] = '\0';
    nodus_cc_state_facts_t f;
    memset(&f, 0, sizeof(f));
    uint8_t v = 0;
    if (env_hf2_active(w, tally_height, &f.hf2_active, reason,
                       reason_size) != 0 ||
        env_ruleset_gen2_voted(w, &f.ruleset_gen2_voted, reason,
                               reason_size) != 0 ||
        env_ruleset_gen_storage_voted(w, &f.ruleset_gen_storage_voted,
                                      reason, reason_size) != 0 ||
        env_ruleset_gen_roles_voted(w, &f.ruleset_gen_roles_voted, reason,
                                    reason_size) != 0 ||
        env_ruleset_gen_roots_voted(w, &f.ruleset_gen_roots_voted, reason,
                                    reason_size) != 0 ||
        env_ruleset_gen_trie_voted(w, &f.ruleset_gen_trie_voted, reason,
                                   reason_size) != 0 ||
        env_ruleset_gen_slash_voted(w, &f.ruleset_gen_slash_voted, reason,
                                    reason_size) != 0 ||
        env_ruleset_gen_gov_voted(w, &v, reason, reason_size) != 0)
        return -2;
    f.ruleset_gen_gov_voted = v;
    {   /* HF-3, the gas price and the EVM / ML-DSA single-use facts — only
         * the facts the stateful rules read (env_evm_facts also derives the
         * block gas limit and the chain's initial height from the stored
         * genesis document, which no rule here needs except param 14's) */
        uint64_t price = 0, v14 = 0, v23 = 0;
        if (env_hf3_active(w, tally_height, &f.hf3_active, reason,
                           reason_size) != 0 ||
            nodus_witness_v2_gas_price_at(w, tally_height, &price, reason,
                                          reason_size) != 0)
            return -2;
        f.gas_price_on = (price != 0) ? 1u : 0u;
        int r14 = nodus_chain_config_get_u64(
            w, (uint8_t)DNAC_CFG_EVM_ACTIVE, (uint64_t)INT64_MAX, 0ULL, &v14);
        int r23 = nodus_chain_config_get_u64(
            w, (uint8_t)DNAC_CFG_MLDSA_ACTIVE, (uint64_t)INT64_MAX, 0ULL,
            &v23);
        if (r14 < 0 || r23 < 0) return -2;
        f.evm_active_voted = (r14 == 0) ? 1u : 0u;
        f.mldsa_active_voted = (r23 == 0) ? 1u : 0u;
        /* the EVM_ACTIVE rule's first-window check is the one reader of
         * the initial height (param 14 only, as the 0x71 responder) */
        if (param_id == DNAC_CFG_EVM_ACTIVE &&
            nodus_witness_v2_chain_initial_height(
                w, &f.chain_initial_height) != 0)
            return -2;
    }
    f.judging_generation = generation;
    /* storage-offline rule (plan §5.6): setting 28 defined at the tally
     * block's height — the one height the count and the re-judge use */
    if (env_storage_limit_defined(w, generation, tally_height,
                                  &f.storage_limit_defined, reason,
                                  reason_size) != 0)
        return -2;
    /* signed_at / valid_before are not stored with the proposal: they were
     * bounded at admission, so neutral values keep only the id's own value
     * range and the int64 bounds in play */
    if (nodus_chain_config_scalar_rules(param_id, new_value, 1,
                                        (uint64_t)INT64_MAX, effective,
                                        nonce) != 0)
        return -1;
    if (param_id == DNAC_CFG_TARGET_ACTIVE_COUNT &&
        new_value > NODUS_V2_ACTIVE_SET_MAX)
        return -1;
    return nodus_chain_config_stateful_rules_ex(param_id, effective, &f) == 0
        ? 0 : -1;
}

static int phase_6d_gov_tally(nodus_witness_t *w, nodus_v2_block_t *blk,
                              uint32_t block_start_gen,
                              dom_ctx_t *doms, size_t n_dom) {
    if (block_start_gen < NODUS_RT_GEN_GOV) return 0;
    const uint64_t h = blk->global_height;
    const uint64_t n = (uint64_t)DNAC_GOV_WINDOW_BLOCKS;
    if (h <= n) return 0;               /* no proposal can end this early */
    nodus_rt_gov_prop_t *props = NULL;
    size_t np = 0;
    if (nodus_rt_gov_proposals_ending_at(w, h - n, &props, &np) != 0) {
        V2AP_FAULT("phase 6d'': the proposals ending at height %llu are "
                   "unreadable on this node", (unsigned long long)h);
        return -2;
    }
    if (np == 0) {
        free(props);
        return 0;
    }

    int ret = -2;
    nodus_committee_member_t *mem = NULL;
    int ncm = 0;
    uint8_t (*fps)[64] = NULL;
    if (nodus_committee_get_for_block_alloc(w, h - 1u, &mem, &ncm) != 0 ||
        !mem || ncm < 0) {
        V2AP_FAULT("phase 6d'': the governing committee of height %llu is "
                   "unreadable on this node", (unsigned long long)h);
        goto out;
    }
    fps = calloc(ncm > 0 ? (size_t)ncm : 1u, sizeof(*fps));
    if (!fps) {
        V2AP_FAULT("%s", "phase 6d'': allocation failed");
        goto out;
    }
    uint64_t total_power = 0;
    int unweighable = 0;
    for (int i = 0; i < ncm; i++) {
        if (qgp_sha3_512(mem[i].pubkey, DNAC_PUBKEY_SIZE, fps[i]) != 0) {
            V2AP_FAULT("%s", "phase 6d'': hashing a committee key failed");
            goto out;
        }
        if (dna_ck_add_u64(total_power, mem[i].power, &total_power) != 0)
            unweighable = 1;             /* an unweighable total passes
                                          * nothing (the HF-2 rule)       */
    }

    /* Storage-offline rule (plan §5.6): is setting 28 defined at THIS
     * block's height h (the tally block, never h + 1)? One fact for every
     * proposal counted here: the class of a vote on 28, the re-judge and
     * the single-use branch below all use it. A row a proposal of this very
     * phase writes has effective >= h + 1 + grace, so it cannot change the
     * answer at h. */
    uint8_t st_limit_defined = 0;
    if (env_storage_limit_defined(w, block_start_gen, h, &st_limit_defined,
                                  blk->out_reason,
                                  sizeof blk->out_reason) != 0)
        goto out;

    for (size_t pi = 0; pi < np; pi++) {
        const nodus_rt_gov_prop_t *p = &props[pi];
        const uint32_t pid32 = ((uint32_t)p->pkey[0] << 24) |
                               ((uint32_t)p->pkey[1] << 16) |
                               ((uint32_t)p->pkey[2] << 8) | p->pkey[3];
        uint64_t effective = 0;
        for (int b = 0; b < 8; b++)
            effective = (effective << 8) | p->pkey[4 + b];
        if (pid32 > 255u) {              /* the proposal CREATE bounds it */
            V2AP_FAULT("phase 6d'': a stored proposal names parameter id "
                       "%u", (unsigned)pid32);
            goto out;
        }
        const uint8_t param_id = (uint8_t)pid32;

        nodus_rt_gov_vote_t *votes = NULL;
        size_t nv = 0;
        if (nodus_rt_gov_votes_of(w, p->pkey, &votes, &nv) != 0) {
            V2AP_FAULT("phase 6d'': the votes of a proposal ending at "
                       "height %llu are unreadable on this node",
                       (unsigned long long)h);
            goto out;
        }
        nodus_gov_counts_t cn;
        memset(&cn, 0, sizeof(cn));
        cn.total_power = unweighable ? 0u : total_power;
        int overflow = 0;
        for (size_t vi = 0; vi < nv; vi++) {
            int seat = -1;
            for (int s = 0; s < ncm; s++)
                if (memcmp(fps[s], votes[vi].voter, 64) == 0) {
                    seat = s;
                    break;
                }
            if (seat < 0) continue;      /* not a seat at T: adds nothing */
            uint64_t *slot =
                votes[vi].option == DNAC_GOV_OPT_YES     ? &cn.yes :
                votes[vi].option == DNAC_GOV_OPT_NO      ? &cn.no :
                votes[vi].option == DNAC_GOV_OPT_ABSTAIN ? &cn.abstain :
                                                           &cn.veto;
            if (dna_ck_add_u64(*slot, mem[seat].power, slot) != 0)
                overflow = 1;
        }
        free(votes);

        uint8_t status = (uint8_t)DNAC_GOV_STATUS_REJECTED;
        /* the class at THIS height: the static table, except param 28 once
         * it is defined at h (settings: yes > no) */
        const dnac_gov_class_t cls =
            (dnac_gov_class_t)nodus_cc_gov_class_at(param_id,
                                                    st_limit_defined);
        const int id_defined =
            nodus_cc_id_defined_at(param_id, block_start_gen,
                                   st_limit_defined);
        if (!overflow && cls != DNAC_GOV_CLASS_REFUSED &&
            nodus_gov_tally_decide(cls == DNAC_GOV_CLASS_CHAIN_RULE,
                                   &cn) == 1) {
            int failed = 0;
            if (nodus_gov_effective_rules(param_id, block_start_gen, h,
                                          effective) != 0)
                failed = 1;
            if (!failed && id_defined) {
                /* a DEFINED id: the admission rules again over the facts
                 * at T (single use included — rows written earlier in
                 * this same phase count) */
                int jr = nodus_witness_v2_gov_rejudge(
                    w, param_id, block_start_gen, h, p->new_value,
                    effective, p->nonce);
                if (jr == -2) {
                    V2AP_FAULT("phase 6d'': re-judging a passed proposal "
                               "failed on this node (state unreadable)");
                    goto out;
                }
                if (jr != 0) failed = 1;
            }
            if (!failed && !id_defined) {
                uint64_t rows = 0;
                if (nodus_chain_config_id_rows(w, param_id, &rows) != 0) {
                    V2AP_FAULT("phase 6d'': the history of parameter id %u "
                               "is unreadable on this node",
                               (unsigned)param_id);
                    goto out;
                }
                if (rows != 0) failed = 1;       /* single use */
            }
            if (!failed) {
                int crc = nodus_rt_gov_history_create(
                    w, param_id, effective, p->new_value, h, p->nonce,
                    p->tx_hash);
                if (crc == 1) {
                    failed = 1;                  /* occupied key */
                } else if (crc != 0) {
                    V2AP_FAULT("phase 6d'': writing the history row of a "
                               "passed proposal failed on this node "
                               "(adapter status, not an occupied key)");
                    goto out;
                }
            }
            status = failed ? (uint8_t)DNAC_GOV_STATUS_FAILED
                            : (uint8_t)DNAC_GOV_STATUS_PASSED;
        }
        if (nodus_rt_gov_set_status(w, p->pkey, status) != 0) {
            V2AP_FAULT("phase 6d'': writing a proposal's final status "
                       "failed on this node at height %llu",
                       (unsigned long long)h);
            goto out;
        }
    }
    {
        dom_ctx_t *dsys = dom_for(doms, n_dom, DNA_DOMAIN_SYSTEM);
        if (!dsys) {
            V2AP_FAULT("phase 6d'': proposals were decided at height %llu "
                       "but SYSTEM domain %u is absent from the working "
                       "set", (unsigned long long)h,
                       (unsigned)DNA_DOMAIN_SYSTEM);
            goto out;
        }
        dsys->touched = 1;
    }
    ret = 0;
out:
    free(fps);
    free(mem);
    free(props);
    return ret;
}

static int v2_apply_block_body(nodus_witness_t *w, nodus_v2_block_t *blk) {
    /* A NULL/misused argument is a LOCAL programming fault, not a
     * statement about a block — there is no block here to judge.
     * Reporting it as a verdict would make a node with a caller bug vote
     * a perfectly valid block invalid. Same reasoning, and now the same
     * classification, as nodus_witness_v2_qc.c:24-30. (O14 review R2-F5:
     * this guard had returned -1 since S5, which contradicted the
     * convention the engine states in its own header.) */
    /* Split from the guard below ONLY so the reason buffer can be cleared
     * the instant `blk` is known non-NULL. Same operands, same
     * short-circuit order, same -2: this is the ONE exit in the engine
     * that cannot carry a reason, because there is no block to write it
     * into. */
    if (!w || !w->db || !blk) return -2;
    blk->out_reason[0] = '\0';
    blk->out_gen7_edge = 0;
    if (blk->n_envs > 0 && !blk->envs) {
        V2AP_FAULT("caller passed n_envs=%llu with a NULL envs array",
                   (unsigned long long)blk->n_envs);
        return -2;
    }
    /* An over-large batch IS a property of the block: verdict. */
    if (blk->n_envs > NODUS_V2_ENV_BATCH_MAX) {
        V2AP_VERDICT("batch of %llu envelopes exceeds the engine bound %u",
                     (unsigned long long)blk->n_envs,
                     (unsigned)NODUS_V2_ENV_BATCH_MAX);
        return -1;
    }

    /* THIS NODE'S schema level is not a property of the block. A read
     * fault and a version mismatch are both node-local: the block may be
     * perfectly valid and every peer at the right schema will commit it.
     * Returning -1 here would make a lagging or mis-migrated node
     * declare a valid, quorum-certified block CONSENSUS-INVALID — and
     * deterministically, on every block, because the S9 migration
     * refuses a populated v2_blocks by design. Abstain instead.
     * (O14 review R2-F1; the -1 predates O14, but O14 is what gives the
     * code a production relay that re-exports it as a verdict.) */
    /* ── THE ONE LANE (tokenomics-v3 P4, OBLIGATION atlas-dec-71525f3b).
     * The legacy block lane — the engine owning its own BEGIN/COMMIT, a
     * whole-batch all-or-nothing verdict, the rc 1 idempotent replay,
     * the rc 2 post-commit window, the derived dna_bh2 identity and the
     * S9-S12 schema — is DELETED. A caller that does not set `cmt.on`
     * is asking for that lane; nothing about the block is judged. */
    if (!blk->cmt.on) {
        V2AP_FAULT("the legacy (non-cometbft) block lane is deleted - "
                   "this engine applies decided cometbft blocks only "
                   "(cmt.on); nothing about the block was judged");
        return -2;
    }
    uint32_t ver = 0;
    /* HF-10 WP3 (plan §4.2 boundary row): the generation of the committed
     * registry at the START of this block, read below with the capture
     * check. Phase 6d' (slash records, committed-evidence rows) judges on
     * THIS value, never on the post-6c working set: block A-1's edge has
     * already moved that one to 7, and A-1 must record nothing. */
    uint32_t block_start_gen = 0;
    {
        /* ── THE COMETBFT LANE'S OWN PRECONDITIONS (D-23 rev 5) ───────
         * S16 ONLY (tokenomics-v3 P1 moved the live rung from S14 to
         * S15, P2 from S15 to S16): this lane writes a `v2_blocks` row
         * without `header`, `qc` or `commit_cert`, and at S12 `header`
         * is NOT NULL, so the insert could not even be expressed; below
         * S16 the reward tables the boundary writes are not guaranteed.
         * Nothing about the block is judged by either refusal — both are
         * this node's shape. Nodus EVM: S17 = S16 + the EVM domain's EMPTY
         * tables and the CORE EVM reserve row at 0
         * (nodus_witness_v2_schema.h), so the lane writes the same rows
         * at either rung; S17 is the live rung (every builder and the
         * at-open rung, nodus_witness.c, migrate to it). The EVM edge
         * itself (phase 6b'') FAULTs below S17. HF-6 3a: S18 = S17 + the
         * empty v2_validator_roles is the live rung; the lane writes the
         * same rows at 16, 17 or 18. HF-7 P1b: S19 = S18 + the inert
         * v2_replay, its index and v2_domain_heads.last_upd_hash (nothing
         * writes or reads them before HF-7 P1c) is the live rung; the
         * lane writes the same rows at 16, 17, 18 or 19. */
        if (nodus_witness_db_schema_version(w, &ver) != 0 ||
            (ver != NODUS_V2_SCHEMA_VERSION_S16 &&
             ver != NODUS_V2_SCHEMA_VERSION_S17 &&
             ver != NODUS_V2_SCHEMA_VERSION_S18 &&
             ver != NODUS_V2_SCHEMA_VERSION_S19 &&
             ver != NODUS_V2_SCHEMA_VERSION_S20 &&    /* HF-9: S19 + the
                                                       * supply totals */
             ver != NODUS_V2_SCHEMA_VERSION_S21 &&
             ver != NODUS_V2_SCHEMA_VERSION_S22)) {   /* HF-10/11: the live
                                                       * rung (S20 + the
                                                       * slash / evidence
                                                       * tables, gate 2,
                                                       * validator totals) */
            V2AP_FAULT("cometbft lane: this node's schema version is %u, "
                       "not %u, %u, %u, %u, %u, %u or %u - the Comet block row "
                       "cannot be written here; nothing about the block "
                       "was judged",
                       (unsigned)ver,
                       (unsigned)NODUS_V2_SCHEMA_VERSION_S16,
                       (unsigned)NODUS_V2_SCHEMA_VERSION_S17,
                       (unsigned)NODUS_V2_SCHEMA_VERSION_S18,
                       (unsigned)NODUS_V2_SCHEMA_VERSION_S19,
                       (unsigned)NODUS_V2_SCHEMA_VERSION_S20,
                       (unsigned)NODUS_V2_SCHEMA_VERSION_S21,
                       (unsigned)NODUS_V2_SCHEMA_VERSION_S22);
            return -2;
        }
        /* HF-9 WP2, plan §5.2 "capture consistency at every block start,
         * before any item runs": from S20 the consensus capture flag
         * v2_trie_state.capture exists. Generation >= 6 (NODUS_RT_GEN_
         * TRIE; the generation the committed SYSTEM registry row
         * resolves — nodus_witness_v2_key_generation, the block-start
         * generation) requires capture = 1 AND all 24 dirty-capture
         * triggers present (HF-9 WP3, plan §5.2); generation <= 5
         * requires capture = 0. A missing or unreadable row, a value
         * outside {0, 1}, a mismatch with the generation or a missing /
         * altered trigger is a node FAULT before any of the block's
         * writes are processed — never a skipped capture: a missing row
         * would make the triggers' WHEN condition NULL, i.e. silently off
         * (nodus/CLAUDE.md "A DB failure is never a value"). Committed
         * state selects consensus behaviour, node-local state stays
         * node-local (nodus/CLAUDE.md): the shadow status is not read
         * here.
         *
         * The committed generation is resolved at EVERY accepted schema
         * (HF-9 WP3, Sol verifier row 1): the entry gate above accepts
         * S16-S20, and a generation-6 registry on a database below S20
         * has no capture flag and no triggers to check - that schema is
         * incompatible with the generation, so it is a node FAULT here,
         * never a block processed with the capture silently absent. */
        uint32_t gen = 0;
        if (nodus_witness_v2_key_generation(w, &gen) != 0) {
            V2AP_FAULT("%s", "cometbft lane: the rule-set generation "
                       "judging this block is unreadable on this node "
                       "- the trie capture check cannot be made; "
                       "nothing about the block was judged");
            return -2;
        }
        block_start_gen = gen;
        if (ver < NODUS_V2_SCHEMA_VERSION_S20 && gen >= NODUS_RT_GEN_TRIE) {
            V2AP_FAULT("cometbft lane: generation %u needs schema %u (the "
                       "trie capture flag and the 24 dirty-capture "
                       "triggers) and this node's database is at %u; "
                       "nothing about the block was judged",
                       (unsigned)gen,
                       (unsigned)NODUS_V2_SCHEMA_VERSION_S20,
                       (unsigned)ver);
            return -2;
        }
        if (ver >= NODUS_V2_SCHEMA_VERSION_S20) {
            int capture = -1;
            const int want = (gen >= NODUS_RT_GEN_TRIE) ? 1 : 0;
            if (nodus_witness_db_s20_trie_capture(w, &capture) != 0 ||
                capture != want) {
                V2AP_FAULT("cometbft lane: the trie capture flag "
                           "v2_trie_state.capture is %s - generation %u "
                           "needs it %d; nothing about the block was "
                           "judged",
                           capture < 0 ? "missing or unreadable"
                                       : (capture ? "1" : "0"),
                           (unsigned)gen, want);
                return -2;
            }
            if (want && nodus_witness_db_s20_trie_shape_ok(w) != 1) {
                V2AP_FAULT("cometbft lane: generation %u needs the five "
                           "trie tables, the status index and all 24 "
                           "dirty-capture triggers, and one is missing, "
                           "altered or unreadable; nothing about the "
                           "block was judged", (unsigned)gen);
                return -2;
            }
        }
        /* HF-10 WP1 (plan §4.3, the block-start check): on an S21 database
         * the SECOND capture gate v2_trie_state_g7.capture must read 0
         * under every generation up to 6 (the old flag: 0 up to 5, 1 at 6).
         * A 1 here would capture leg-9+ keys under a generation whose
         * flush drains legs 1-8 only (and 13-bis would fault on the first
         * validator write), a missing row would leave the triggers' WHEN
         * NULL — silently off — so both are a node FAULT before any item
         * runs. From the SLASH generation (7) BOTH gates must read 1 and all
         * 42 dirty-capture triggers with the S21 tables must be intact, and
         * the schema must be S21 (nodus_witness_v2_trie_gate_check, which
         * holds the whole rule so it can be tested at both generations). */
#ifdef NODUS_EVM_ENABLED
        if (nodus_witness_v2_trie_gate_check(w, gen) != 0) {
            V2AP_FAULT("cometbft lane: generation %u needs the second trie "
                       "capture gate v2_trie_state_g7.capture %d (and, from "
                       "generation %u, the first gate 1, schema S21 and all "
                       "42 dirty-capture triggers); it is missing, "
                       "unreadable or disagrees - reason in the log; "
                       "nothing about the block was judged",
                       (unsigned)gen, gen >= NODUS_RT_GEN_SLASH ? 1 : 0,
                       (unsigned)NODUS_RT_GEN_SLASH);
            return -2;
        }
#endif
        /* The HOST owns the transaction (D-23 rev 5 (5)): this entry
         * issues no BEGIN, no COMMIT and no ROLLBACK, so being called
         * outside one would silently autocommit every statement below
         * and make the block un-rollbackable. Node-local invariant. */
        if (sqlite3_get_autocommit(w->db)) {
            V2AP_FAULT("cometbft lane: called outside the host's "
                       "transaction - this entry never opens one");
            return -2;
        }
        if (blk->cmt.results == NULL ||
            blk->cmt.results_cap < blk->n_envs + blk->n_claims) {
            V2AP_FAULT("cometbft lane: the caller's result array holds "
                       "%llu of the %llu items this block carries",
                       (unsigned long long)blk->cmt.results_cap,
                       (unsigned long long)(blk->n_envs + blk->n_claims));
            return -2;
        }
        if (blk->expect_block_id || blk->expect_prev_block_id ||
            blk->expect_vset_hash) {
            V2AP_FAULT("cometbft lane: the identity assertions are the "
                       "legacy lane's - here the identity is the "
                       "caller's input, not a derivation to assert");
            return -2;
        }
        memset(blk->cmt.results, 0,
               (blk->n_envs + blk->n_claims) * sizeof(*blk->cmt.results));
        blk->cmt.results_len = 0;
    }

    /* ── epoch: DERIVED from the global block count, never trusted ────
     * blk->epoch is caller-carried block material; it MUST equal the
     * canonical derivation or the block is a lie about its own epoch.
     * No clock, no timestamp, no domain_height participates. */
    if (blk->epoch != nodus_v2_epoch_for_height(blk->global_height)) {
        V2AP_VERDICT("block at height %llu declares epoch %llu; the "
                     "canonical derivation is %llu",
                     (unsigned long long)blk->global_height,
                     (unsigned long long)blk->epoch,
                     (unsigned long long)
                         nodus_v2_epoch_for_height(blk->global_height));
        return -1;
    }

    /* ── 0. linkage (read-only) ──────────────────────────────────────
     * The block's identity is consensus's (phase 13 stores it
     * verbatim); what the ledger checks here is height continuity and
     * the parent row. (tokenomics-v3 P4: the legacy lane's rc-1
     * idempotent replay fast path — an asserted `expect_block_id`
     * matching the row already committed at this height — is deleted
     * with the lane; the entry gate refuses every identity assertion.)
     * The "same BlockID at another height" check is in phase 13. */
    {
        sqlite3_stmt *st = NULL;
        int rc;

        /* height continuity + prev linkage */
        uint64_t maxh = 0;
        if (sum_q(w, "SELECT COALESCE(MAX(global_height),0) FROM v2_blocks",
                  &maxh) != 0) {
            V2AP_FAULT("phase 0: could not read MAX(global_height) from "
                       "v2_blocks on this node");
            return -2;
        }
        uint64_t rows = 0;
        if (sum_q(w, "SELECT COUNT(*) FROM v2_blocks", &rows) != 0) {
            V2AP_FAULT("phase 0: could not read COUNT(*) from v2_blocks "
                       "on this node");
            return -2;
        }

        /* O15A — the linkage classes, in this order deliberately.
         *
         * Height 0 is tested FIRST: genesis has its own entry point
         * (nodus_witness_v2_genesis_cmt), so a height-0 block cannot be
         * applied through this path at all — and without this check an
         * EMPTY `v2_blocks` (the normal state of a fresh version-3 chain,
         * below) would let one through as the chain's "first" block. */
        if (blk->global_height == 0) {
            V2AP_VERDICT("phase 0: height 0 cannot be applied through "
                         "this path - genesis has its own entry point "
                         "(nodus_witness_v2_genesis_cmt)");
            return NODUS_V2_CONSENSUS_INVALID;
        }

        /* A version-3 chain writes NO height-0 `v2_blocks` row at all
         * (D-19 rev 6 withdrew the genesis block;
         * nodus_witness_v2_genesis_cmt, apply.h), so an EMPTY table is
         * the normal state of a freshly derived chain and the block
         * arriving here is simply its FIRST. Its `prev_block_id` is 64
         * zero bytes — block 1's LastBlockID is empty in the reference
         * too (D-18 rev 3). The genesis the ledger applied is still
         * proven to exist: the committed manifest and the domain heads
         * are what phase 0a reads, and a chain without them fails there.
         * (tokenomics-v3 P4: the legacy lane's "no genesis committed
         * here yet" deferral on an empty table is deleted with it.) */

        /* maxh + 1 would wrap at UINT64_MAX and make an impossible height
         * look like the expected next one. Checked before it is used. */
        if (maxh == UINT64_MAX) {
            V2AP_FAULT("phase 0: committed head height is UINT64_MAX - "
                       "maxh+1 would wrap, so no successor height can be "
                       "computed on this node");
            return NODUS_V2_INTERNAL_FAULT;
        }

        /* AHEAD of our chain: we cannot evaluate it yet, because the
         * predecessors it builds on are absent here. A node that is
         * merely behind reports this while synced peers accept the very
         * same bytes, so it must never be a verdict, must not commit,
         * must not advance a head and must not be held against the peer.
         * Fetching the gap is a SYNC concern and is deliberately not
         * implemented here. */
        if (blk->global_height > maxh + 1) {
            V2AP_DEFER("phase 0: height %llu is AHEAD of this node's head "
                       "%llu (next expected %llu) - predecessor state is "
                       "absent, NOTHING was judged",
                       (unsigned long long)blk->global_height,
                       (unsigned long long)maxh,
                       (unsigned long long)(maxh + 1));
            return NODUS_V2_NOT_YET_LINKABLE;
        }

        /* THE COMETBFT LANE'S FIRST BLOCK. With no committed row there
         * is no predecessor height to be continuous with: the chain's
         * `initial_height` is a field of the genesis DOCUMENT (D-18
         * rev 3) that this engine never reads, and consensus — which
         * owns the height — has already decided this block. So the
         * linkage checks below are skipped exactly once, and the
         * `prev_block_id` is the reference's empty LastBlockID: 64 zero
         * bytes. Every later Comet block takes the ordinary path. */
        if (rows == 0) {
            memset(blk->out_prev_block_id, 0, 64);
        } else {

        /* AT or BEHIND the head: a height already committed, or a hole
         * in the local chain. */
        if (blk->global_height != maxh + 1) {
            V2AP_VERDICT("phase 0: height %llu is at or below this node's "
                         "head %llu (next expected %llu) - evaluable now, "
                         "and it is not the successor",
                         (unsigned long long)blk->global_height,
                         (unsigned long long)maxh,
                         (unsigned long long)(maxh + 1));
            return NODUS_V2_CONSENSUS_INVALID;
        }

        /* prev_block_id is DERIVED from the previous committed row. */
        if (sqlite3_prepare_v2(w->db,
                "SELECT block_id FROM v2_blocks WHERE global_height = ?1",
                -1, &st, NULL) != SQLITE_OK) {
            V2AP_FAULT("phase 0: could not prepare the parent lookup for "
                       "height %llu", (unsigned long long)maxh);
            return -2;
        }
        sqlite3_bind_int64(st, 1, (sqlite3_int64)maxh);
        rc = sqlite3_step(st);
        int prev_ok = (rc == SQLITE_ROW &&
                       sqlite3_column_bytes(st, 0) == 64);
        if (prev_ok)
            memcpy(blk->out_prev_block_id, sqlite3_column_blob(st, 0), 64);
        sqlite3_finalize(st);
        if (!prev_ok) {                 /* missing/malformed parent row  */
            V2AP_FAULT("phase 0: parent row at height %llu is missing or "
                       "malformed on this node (sqlite rc %d)",
                       (unsigned long long)maxh, rc);
            return -2;
        }
        }   /* end of the ordinary linkage path (see the first block
             * above) */
    }

    /* ── 0a. FROZEN BLOCK-START EXECUTION SNAPSHOT (read-only) ────────
     * Registered-domain working set (STRICT lifecycle preconditions),
     * contextual ruleset table, derived chain id, the SYSTEM-committed
     * metering policy and the unit budgets — built ONCE, before any
     * mutation, used by every transaction in the block. Nothing the
     * block executes can change what a later transaction in the SAME
     * block resolves. */
    dom_ctx_t *doms = calloc(MAX_DOMS, sizeof(*doms));
    if (!doms) {
        V2AP_FAULT("phase 0a: allocation of the %u-entry domain snapshot "
                   "failed", (unsigned)MAX_DOMS);
        return -2;
    }
    size_t n_dom = 0;
    if (doms_load(w, doms, &n_dom, /*strict_active=*/1) != 0) {
        doms_free(doms);
        V2AP_FAULT("phase 0a: the domain registry / heads / runtime "
                   "tuples are unreadable or broken on THIS node - never "
                   "a statement about the block");
        return -2;   /* registry/head/runtime state unreadable or broken
                      * on THIS node — never a statement about the block */
    }

    uint8_t chain_id[DNA_CHAIN_ID_LEN];
    /* ONE derivation of the chain identity: `nodus_witness_v2_chain_id`
     * answers from the STORED GENESIS DOCUMENT (nodus_witness_v2_claims.c;
     * a version-3 chain writes no genesis block row at all, D-19 rev 6 —
     * and since tokenomics-v3 P4 nothing does). */
    if (nodus_witness_v2_chain_id(w, chain_id) != 0) {
        doms_free(doms);
        V2AP_FAULT("phase 0a: chain id underivable on this node - no "
                   "stored genesis document answered");
        return -2;   /* an underivable chain id is a node-local read
                      * failure, never a statement about the block       */
    }

    /* ── BLOCK-START VALIDATOR AUTHORITY (O14) ────────────────────────
     * The governing snapshot is resolved HERE — pre-BEGIN, before this
     * block mutates anything and in particular BEFORE the epoch boundary
     * runs commit_next. That ordering is the whole point: a block is
     * verified against the authority the chain had committed when the
     * block STARTED, so the snapshot a boundary block itself creates can
     * never be the snapshot that validates it. (The v2_blocks row's
     * `vset_hash` is the block's Comet ValidatorsHash, phase 13; what
     * this resolution gates is that a governing snapshot EXISTS.)
     *
     * An absent/unreadable snapshot is a NODE FAULT (-2), never a
     * verdict — the O12 resolver contract and the same reasoning
     * `nodus_witness_v2_qc.h` used to state before R3 W4 deleted it
     * with the closed consensus lane: a node that cannot know who was
     * permitted to sign must abstain, not declare a valid block
     * invalid. */
    {
        dna_vset_snapshot_t *snap = NULL;
        uint32_t vn = 0, vq = 0;
        if (nodus_witness_v2_epoch_authority_for_height(
                w, blk->global_height, &snap, &vn, &vq) != 0 || !snap) {
            dna_vset_free(&snap);
            doms_free(doms);
            V2AP_FAULT("phase 0a: no committed validator-set snapshot "
                       "governs height %llu on this node - cannot know "
                       "who was permitted to sign, so abstain",
                       (unsigned long long)blk->global_height);
            return -2;
        }
        /* HF-6 slice 5d: the governing snapshot may be ruleset 2 from the
         * first generation-4 boundary's stored row on, so hash it through
         * the `_ex` family at max ruleset 2. The layout and the tag follow
         * the snapshot's own header (shared/dnac/vset_wire.c
         * dna_vset_hash_ex → dna_vset_hash_bytes_ex): a ruleset-1
         * snapshot hashes to exactly the bytes dna_vset_hash produced
         * (v1 layout, NDS.VSET.v1 tag); the ruleset-1-only wrapper would
         * refuse a ruleset-2 one and fault every block it governs. */
        int hrc = dna_vset_hash_ex(snap, DNA_VSET_RULESET_TOPN_V2,
                                   blk->out_vset_hash);
        dna_vset_free(&snap);
        if (hrc != 0) {
            doms_free(doms);
            V2AP_FAULT("phase 0a: hashing the governing validator-set "
                       "snapshot (%u members, quorum %u) failed",
                       (unsigned)vn, (unsigned)vq);
            return -2;
        }
    }

    /* Contextual ruleset table, per-domain unit budgets and THE committed
     * metering policy — built by the ONE shared body above, from the
     * doms[] this engine already loaded (no second registry scan). The
     * propose-time batch check reaches the SAME body through
     * nodus_witness_v2_block_ctx_build, which is what makes a leader's
     * pre-commit answer and this engine's answer the same answer.
     * ~5.7 KB, the same footprint the two locals it replaces had. */
    nodus_witness_v2_block_ctx_t bctx;
    {
        /* HF-3 D1 (d): the block's own height — the one FinalizeBlock
         * hands the engine (req->height); phase 0 above already
         * classified any mismatch with the local head. */
        int bcrc = block_ctx_from_doms(w, blk->global_height, doms, n_dom,
                                       &bctx);
        if (bcrc != 0) {
            /* The class follows the value the builder already chose —
             * the reason must never re-decide it. */
            if (bcrc == -1)
                V2AP_VERDICT("phase 0a: block context (ruleset table / "
                             "metering policy / unit budgets) rejected "
                             "the committed chain state across %llu "
                             "registered domains",
                             (unsigned long long)n_dom);
            else
                V2AP_FAULT("phase 0a: block context build failed on this "
                           "node (rc %d, %llu registered domains)",
                           bcrc, (unsigned long long)n_dom);
            doms_free(doms);
            return bcrc;    /* -1 chain-state verdict / -2 node fault,
                             * both unchanged from the inline original  */
        }
    }

    /* ── 0b. the item working set ─────────────────────────────────────
     * Heap allocations: the per-item preflight results are multi-KB each
     * (env_preflight.h size audit) and the read/result buffers are the
     * codec maxima — none of it belongs on the stack. */
    dna_env_preflight_t *pf = NULL;
    dna_meter_t *meters = NULL;
    nodus_rt_read_res_t *reads = NULL;
    uint8_t *resbuf = NULL;
    /* R3 W4 package C — auths is no longer sized `n_envs × DNA_ENV_MAX_LEGS`
     * (a fixed per-leg-cap multiplication): one item is ever live at a
     * time (its own SAVEPOINT), so ONE small reusable buffer sized
     * DNA_ENV_MAX_LEGS (never touching n_envs) serves every item in turn
     * — allocated in the item loop below. `exec_one_env` /
     * `env_authorize_legs` index `auths[l]`, never
     * `auths[env_index * DNA_ENV_MAX_LEGS + l]`. */
    nodus_rt_auth_verdict_t *auths = NULL;
    /* capacity season: the ENGINE-resolved governing committee snapshot
     * for auth_kind-2 legs — resolved lazily ONCE per block (heap: up to
     * 128 × 2592 B of pubkeys; never on the stack). */
    uint8_t *cm_pubkeys = NULL;
    uint8_t (*cm_fps)[64] = NULL;
    uint64_t *cm_powers = NULL;              /* HF-2: seat voting powers */
    nodus_rt_committee_t cmview;
    memset(&cmview, 0, sizeof(cmview));
    /* R3 W4 package C — HEAP, sized to the BLOCK's own n_claims, not the
     * engine's release bound (NODUS_V2_APPLY_MAX_OPS is now 17 371; a
     * `claim_nuls[MAX_OPS][64]` STACK array at that size would be a
     * ~907 KB frame). Allocated in the claim stage of the item loop
     * below — NULL/0 for a claim-free block is the always-safe starting
     * state. (tokenomics-v3 P4: the legacy lane's `auth_off` offset
     * table and `env_phase` phase-order array are deleted with it.) */
    uint8_t (*claim_nuls)[64] = NULL;

    if (blk->n_envs > 0) {
        pf        = calloc(blk->n_envs, sizeof(*pf));
        meters    = calloc(blk->n_envs, sizeof(*meters));
        reads     = calloc(NODUS_RT_MAX_READS, sizeof(*reads));
        resbuf    = calloc(1, DNA_EFFECT_MAX_TOTAL_LEN);
        if (!pf || !meters || !reads || !resbuf) {
            V2AP_FAULT("phase 0b: allocation of the preflight/meter/read/"
                       "result working set for %llu envelopes failed",
                       (unsigned long long)blk->n_envs);
            goto fail_fault_pre;
        }
    }

    /* ── 0c. Nodus EVM: THE EVM BLOCK GAS SUM, re-checked (design §8: "apply
     * aynı ayrıştırıcıyla FAULT olarak denetler"). The summed DECLARED gas
     * of every envelope's EVM leg (bridge ops count 21 000) — through the
     * ONE decoder and the ONE share rule ProcessProposal's seam and
     * PrepareProposal's pack apply (nodus_witness_v2_ctx_block_gas_add);
     * a refused or failing item keeps its share, an undecodable envelope
     * has none. ProcessProposal REJECTs a block over the limit, so a
     * decided one over it means honest validators did not decide it: this
     * node stops (FAULT), never a verdict. Inert before the EVM edge
     * (bctx.evm_active 0: the add is a no-op). */
    if (bctx.evm_active) {
        uint64_t gas_sum = 0;
        for (size_t i = 0; i < blk->n_envs; i++) {
            dna_env_view_t gv;
            memset(&gv, 0, sizeof(gv));
            if (dna_env_decode(blk->envs[i].env_bytes, blk->envs[i].env_len,
                               &gv) != 0)
                continue;                /* no declared share            */
            if (nodus_witness_v2_ctx_block_gas_add(&bctx, &gv,
                                                   &gas_sum) != 0) {
                V2AP_FAULT("phase 0c: the block's declared EVM gas exceeds "
                           "EVM_BLOCK_GAS_LIMIT %llu at envelope %llu - "
                           "ProcessProposal refuses such a block",
                           (unsigned long long)bctx.evm_block_gas_limit,
                           (unsigned long long)i);
                goto fail_fault_pre;
            }
        }
    }

    /* ── 0d. HF-7 P1c-2: THE D2 EXPIRY BLOCK RULE, re-checked (design
     * docs/plans/2026-09-11-nodus-ledger-snapshot-design.md §10.2 item 6
     * rev 1; Kurultay #27 summary item 4). From the roots generation —
     * the BLOCK-START generation bctx.generation, so block A−1 keeps
     * today's rule (an expired item is a failed item) — every envelope of
     * a decided block must satisfy the ONE predicate
     * nodus_witness_v2_expiry_in_window at the block's own height.
     * ProcessProposal REJECTs a proposal that does not (the seam,
     * nodus_witness_v2_produce.c), so a decided block that violates it
     * was not decided by honest validators: this node stops (FAULT, with
     * the envelope and both integers in the reason), never "fail the
     * item". BEFORE any per-item work, as phase 0c. An envelope that does
     * not decode has no expiry to judge — it stays the item loop's
     * DECODE refusal, exactly as 0c skips it. Integers only, no clock. */
    if (bctx.generation >= NODUS_RT_GEN_ROOTS) {
        for (size_t i = 0; i < blk->n_envs; i++) {
            dna_env_view_t ev;

            memset(&ev, 0, sizeof(ev));
            if (dna_env_decode(blk->envs[i].env_bytes, blk->envs[i].env_len,
                               &ev) != 0)
                continue;                /* the item loop's DECODE        */
            if (!nodus_witness_v2_expiry_in_window(ev.expiry_height,
                                                   blk->global_height)) {
                V2AP_FAULT("phase 0d: envelope %llu carries expiry_height "
                           "%llu, outside the D2 window [%llu, %llu + %llu] "
                           "of block %llu (0 is refused) - ProcessProposal "
                           "refuses such a block",
                           (unsigned long long)i,
                           (unsigned long long)ev.expiry_height,
                           (unsigned long long)blk->global_height,
                           (unsigned long long)blk->global_height,
                           (unsigned long long)NODUS_V2_EXPIRY_WINDOW_BLOCKS,
                           (unsigned long long)blk->global_height);
                goto fail_fault_pre;
            }
        }
    }

    /* ── 1. THE transaction ─────────────────────────────────────────
     * The HOST owns it (D-23 rev 5 (5)): `apply_verified_block` opened
     * one before `FinalizeBlock` and `app.commit` will close it, so this
     * entry never opens, commits or rolls back anything. The entry gate
     * already refused to run outside a transaction, so one is open
     * here. (tokenomics-v3 P4: the legacy lane's own BEGIN, its whole-
     * batch pre-BEGIN stage — batch preflight + reserve, replay guard,
     * per-leg admission, committee snapshot, authorization, claim and
     * pool pre-scans — and its all-or-nothing verdicts are deleted with
     * the lane; the cometbft item loop below does the same work PER
     * ITEM.) */
    FAIL_POINT(V2AP_FAIL_AFTER_BEGIN);

    /* 2. supply gate (pre-apply) */
    if (nodus_witness_v2_supply_check(w) != 0) {
        V2AP_VERDICT("phase 2: PRE-APPLY supply gate failed - committed "
                     "state was already non-conserving before this block "
                     "touched anything (gate helper conflates a read "
                     "fault: honest label in the header)");
        goto fail;
    }

    /* ══ 4-6b, THE COMETBFT LANE: ONE ITEM AT A TIME ════════════════
     *
     * D-23 rev 4/5. A decided block is applied, never re-judged, so the
     * unit of failure is the ITEM, not the block. Each item runs inside
     * its own SAVEPOINT nested in the host's transaction; an
     * item-attributable refusal rolls that savepoint back — its
     * mutations, its fee and its index rows go with it — records a
     * nonzero `nodus_v2_tx_code_t`, and the block continues with the
     * next item. A NODE-LOCAL fault is never an item verdict: it aborts
     * the whole apply and the host rolls the block back.
     *
     * ORDER: the block's own order, envelopes then claims. (The deleted
     * legacy lane's SYSTEM → cross-domain → domain-local phase order was
     * that consensus's rule, never this one's.)
     *
     * WHAT IS REUSED, not re-implemented: `dna_env_preflight` (the same
     * derivation the batch seam runs, with the chain id passed in),
     * `dna_meter_reserve`/`dna_meter_abort`, the admission predicates
     * `dom_for` / `rt_owns_runtime_op`, the runtime's own `auth` hook,
     * and `exec_one_env` — the per-envelope body.
     */
    {
        uint32_t gidx = 0;          /* global index of the APPLIED items */

        /* The governing committee snapshot, resolved ONCE for the block.
         * It is resolved UNCONDITIONALLY (the deleted legacy lane
         * resolved it only when its batch scan saw a committee-indexed
         * leg): there is no batch scan here, and pre-decoding every item
         * just to learn whether one does would be the scan again. The
         * cost is one committed-state read per block; the alternative —
         * verifying a kind-2 leg against an empty view — would refuse
         * every chain-config transaction. A height-0 block cannot reach
         * here (phase 0 refused it), so the helper's "below genesis"
         * answer is a node-local invariant. */
        {
            int crc = committee_snapshot_for_height(
                w, blk->global_height, &cmview, &cm_pubkeys, &cm_fps,
                &cm_powers, blk->out_reason, sizeof blk->out_reason);

            if (crc != 0) {
                if (crc == 1) {
                    V2AP_FAULT("cometbft lane: the governing committee "
                               "height would be below genesis at block "
                               "height %llu",
                               (unsigned long long)blk->global_height);
                }
                goto fail_fault;
            }
        }

        /* R3 W4 package C — the Comet lane's own `auths`: ONE item is
         * ever live at a time (each runs inside its own SAVEPOINT, in
         * block order), so a single reusable buffer sized DNA_ENV_MAX_LEGS
         * — the per-envelope leg cap, independent of `n_envs` — serves
         * every item in turn. No offset table is needed: index `l` is
         * always relative to THIS item, and `env_authorize_legs` never
         * writes
         * past `v->leg_count <= DNA_ENV_MAX_LEGS` slots. */
        if (blk->n_envs > 0) {
            auths = calloc(DNA_ENV_MAX_LEGS, sizeof(*auths));
            if (!auths) {
                V2AP_FAULT("cometbft lane: allocation of the per-item "
                           "%u-slot auth-verdict scratch failed",
                           (unsigned)DNA_ENV_MAX_LEGS);
                goto fail_fault;
            }
        }

        for (size_t i = 0; i < blk->n_envs; i++) {
            nodus_v2_tx_result_t *res = &blk->cmt.results[i];
            const dna_env_view_t *v;
            dna_env_leg_ctx_t lctx[DNA_ENV_MAX_LEGS];
            dna_env_preflight_status_t pfst;
            char sp[48];
            uint32_t code = NODUS_V2_TX_OK;
            uint16_t l;
            int metered = 0;

            res->code = NODUS_V2_TX_OK;
            res->gas_wanted = 0;
            res->gas_used = 0;
            res->data_len = 0;          /* Nodus EVM: set only by an applied */
            memset(res->data, 0, sizeof(res->data));   /* EVM leg       */

            snprintf(sp, sizeof(sp), "cmt_item_%llu",
                     (unsigned long long)i);
            if (nodus_witness_db_savepoint(w, sp) != 0) {
                V2AP_FAULT("cometbft item %llu: SAVEPOINT failed on this "
                           "node", (unsigned long long)i);
                goto fail_fault;
            }

            /* ── the item's own contextual ruleset table, POSITIONAL ──
             * `dna_env_preflight` wants one entry per leg, in leg order
             * (env_preflight.h step 5). The block-start table is by
             * domain; a leg whose domain is absent from it is the
             * CONTEXT class. The decode has to happen first to know the
             * legs, and the codec is the same one preflight re-runs. */
            {
                dna_env_view_t probe;

                memset(&probe, 0, sizeof(probe));
                if (dna_env_decode(blk->envs[i].env_bytes,
                                   blk->envs[i].env_len, &probe) != 0) {
                    code = NODUS_V2_TX_ERR_DECODE;
                    goto cmt_item_failed;
                }
                for (l = 0; l < probe.leg_count; l++) {
                    size_t k;
                    int found = 0;

                    for (k = 0; k < bctx.n_rulesets; k++) {
                        if (bctx.rulesets[k].domain_id ==
                            probe.leg[l].domain_id) {
                            lctx[l] = bctx.rulesets[k];
                            found = 1;
                            break;
                        }
                    }
                    if (!found) {
                        code = NODUS_V2_TX_ERR_CONTEXT;
                        goto cmt_item_failed;
                    }
                }
                pfst = dna_env_preflight(blk->envs[i].env_bytes,
                                         blk->envs[i].env_len, chain_id,
                                         blk->global_height, lctx,
                                         probe.leg_count, &pf[i]);
                if (pfst != DNA_ENV_PF_OK) {
                    /* ERR_HASH is the hash backend failing on THIS node
                     * — never a statement about the bytes (the
                     * env_preflight.h ERR_HASH rule, engine-wide). */
                    if (pfst == DNA_ENV_PF_ERR_HASH) {
                        V2AP_FAULT("cometbft item %llu: the preflight's "
                                   "hash backend failed on this node",
                                   (unsigned long long)i);
                        (void)cmt_savepoint_rollback(w, sp);
                        (void)cmt_savepoint_release(w, sp);
                        goto fail_fault;
                    }
                    /* The ERR_CTX_* family says the envelope does not fit
                     * the COMMITTED CONTEXT it was handed — a wrong leg
                     * count, another domain, another ruleset version
                     * (env_preflight.h:92-94) — which is class 2, not a
                     * statement about the bytes. Everything else left
                     * here (ERR_ARG, ERR_DECODE, ERR_EXPIRED,
                     * env_preflight.h:89-91) is class 1. */
                    code = (pfst == DNA_ENV_PF_ERR_CTX_COUNT ||
                            pfst == DNA_ENV_PF_ERR_CTX_DOMAIN ||
                            pfst == DNA_ENV_PF_ERR_CTX_VERSION)
                               ? NODUS_V2_TX_ERR_CONTEXT
                               : NODUS_V2_TX_ERR_DECODE;
                    goto cmt_item_failed;
                }
            }
            v = &pf[i].view;

            /* ── REPLAY: the committed indices, then this block ───────
             * The intent guard, then the wire guard (the deleted legacy
             * lane ran the same two pre-BEGIN), here per item and
             * ALSO against the items this block already applied — an
             * earlier item's rows are visible inside the transaction, so
             * the committed check covers them, but an item that was
             * rolled back must not block a later duplicate either, which
             * is exactly what reading the live index gives.
             *
             * The intent query is textually the one CheckTx runs at
             * admission (verify_v2_successor_tx, nodus_witness_verify.c
             * "Committed-intent replay"), so a node admits nothing this
             * guard would refuse. Both indices are written ONLY by
             * cmt_item_index, inside an APPLIED item's savepoint (a
             * refused item leaves no row), so a byte-identical copy of an
             * applied envelope is refused REPLAY here — no state effect —
             * while a copy of a REFUSED one is judged afresh.
             *
             * HF-7 P1c-2: from the roots generation (bctx.generation, the
             * BLOCK-START generation — block A−1 is still judged by the
             * index tables) the guard reads v2_replay only; its rows are
             * written by cmt_item_index inside the same applied-item
             * savepoint, so the in-block and the rolled-back cases above
             * hold for it unchanged. */
            {
                int hit = 0;

                if (env_replay_guard(w, &pf[i], bctx.generation, i, &hit,
                                     blk->out_reason,
                                     sizeof blk->out_reason) != 0) {
                    (void)cmt_savepoint_rollback(w, sp);
                    (void)cmt_savepoint_release(w, sp);
                    goto fail_fault;   /* the helper owns the reason     */
                }
                if (hit) {
                    code = NODUS_V2_TX_ERR_REPLAY;
                    goto cmt_item_failed;
                }
            }

            /* ── ADMISSION, per leg (env_admit_legs — the ONE predicate,
             * shared with the CheckTx dry run) ──────────────────────── */
            {
                int arc = env_admit_legs(v, doms, n_dom, blk->n_envs, i,
                                         &code, blk->out_reason,
                                         sizeof blk->out_reason);

                if (arc == -2) {
                    (void)cmt_savepoint_rollback(w, sp);
                    (void)cmt_savepoint_release(w, sp);
                    goto fail_fault;   /* the helper owns the reason     */
                }
                if (arc != 0) {
                    goto cmt_item_failed;
                }
            }

            /* ── HF-1 GAS PRICE at the block's own height (the ONE
             * helper, shared with the CheckTx dry run) — BEFORE the
             * reservation, so a refused item reserves nothing (code 9,
             * gas_wanted = gas_used = 0). Inert while no price row is
             * active. ─────────────────────────────────────────────── */
            {
                int grc = env_gas_price_check(w, v, blk->global_height,
                                              &code, blk->out_reason,
                                              sizeof blk->out_reason);

                if (grc == -2) {
                    (void)cmt_savepoint_rollback(w, sp);
                    (void)cmt_savepoint_release(w, sp);
                    goto fail_fault;   /* the helper owns the reason     */
                }
                if (grc != 0) {
                    goto cmt_item_failed;
                }
            }

            /* ── HF-3 RULE 5 (decision 2026-10-01-hf3-comet-only-block-
             * bounds.md answer 10): from the HF-3 height the declared
             * ceiling must fit int64 — it becomes gas_wanted below. After
             * the gas price, BEFORE the reservation, so a refused item
             * keeps gas_wanted = gas_used = 0 (metered stays 0). The
             * switch is the block-start context's (D2). ─────────────── */
            if (bctx.hf3_active &&
                nodus_witness_v2_units_ceiling_check(
                    v, &code, blk->out_reason,
                    sizeof blk->out_reason) != 0) {
                goto cmt_item_failed;
            }

            /* ── RESERVE against what is LEFT of the block's budget ──
             * Nodus EVM: an ABI-2 leg is the plan's streamed leg
             * (env_stream_leg — 0 on every chain without an ABI-2
             * runtime, which makes this dna_meter_reserve exactly). */
            {
                dna_meter_status_t mst =
                    dna_meter_reserve_ex(&meters[i], bctx.policy, v,
                                         &bctx.budget,
                                         env_stream_leg(v, doms, n_dom));

                if (mst == DNA_METER_ERR_FAULT) {
                    V2AP_FAULT("cometbft item %llu: the meter reported an "
                               "accounting fault on this node",
                               (unsigned long long)i);
                    (void)cmt_savepoint_rollback(w, sp);
                    (void)cmt_savepoint_release(w, sp);
                    goto fail_fault;
                }
                if (mst != DNA_METER_OK) {
                    code = NODUS_V2_TX_ERR_CAPACITY;
                    goto cmt_item_failed;
                }
                metered = 1;
                res->gas_wanted = meters[i].g_reserved;
            }

            /* ── AUTHORIZATION: the ONE stage, shared with CheckTx ──── */
            {
                int arc = env_authorize_legs(
                    w, &pf[i], doms, n_dom, chain_id, blk->global_height,
                    blk->epoch, &cmview, NULL, NULL, auths,
                    blk->out_reason, sizeof blk->out_reason);

                if (arc == -2) {
                    (void)cmt_savepoint_rollback(w, sp);
                    (void)cmt_savepoint_release(w, sp);
                    goto fail_fault;   /* the helper owns the reason     */
                }
                if (arc != 0) {
                    code = NODUS_V2_TX_ERR_AUTH;
                    goto cmt_item_failed;
                }
            }

            /* ── EXECUTE: the per-envelope body ─────────────────────── */
            {
                int rc = exec_one_env(w, blk, i, chain_id, blk->epoch,
                                      doms, n_dom, &pf[i], &meters[i],
                                      auths, reads, resbuf, NULL, 0, res,
                                      blk->out_reason,
                                      sizeof blk->out_reason);
                if (rc == -2) {
                    (void)cmt_savepoint_rollback(w, sp);
                    (void)cmt_savepoint_release(w, sp);
                    goto fail_fault;      /* exec_one_env owns the reason */
                }
                if (rc != 0) {
                    blk->out_reason[0] = '\0';   /* an ITEM's refusal is
                                                  * not the block's      */
                    /* HF-10 Z-04: a refusal that reads an authorization
                     * verdict (the hooks return the class only from
                     * generation 7) is its own item code and no-charge */
                    code = (rc == NODUS_RT_REFUSE_AUTHBIND &&
                            bctx.generation >= NODUS_RT_GEN_SLASH)
                               ? NODUS_V2_TX_ERR_AUTHBIND
                               : NODUS_V2_TX_ERR_EXEC;
                    goto cmt_item_failed;
                }
                res->gas_used = meters[i].g_consumed;
            }

            /* ── the item's IDENTITY INDEX ROWS, inside its savepoint ─
             * Both identities or neither: a refused item's rows go away
             * with its SAVEPOINT, which is what makes "no index rows for
             * a failed item" true rather than merely intended. The LOCAL
             * index rows follow in phase 12 — see cmt_item_index. */
            if (cmt_item_index(w, blk->global_height, &pf[i], doms, n_dom,
                               gidx, bctx.generation, blk->out_reason,
                               sizeof blk->out_reason) != 0) {
                (void)cmt_savepoint_rollback(w, sp);
                (void)cmt_savepoint_release(w, sp);
                goto fail_fault;       /* the helper owns the reason     */
            }

            /* ── the NODE-LOCAL address index rows, inside the same
             * savepoint (decision 2026-10-01-node-address-history-
             * index.md rev 2): a refused item never reaches here, and a
             * failed block takes them with the host's ROLLBACK. No root
             * reads them; a no-op unless the node flag is on. A write
             * failure is this node's FAULT, never a skipped row. */
            if (nodus_witness_addr_index_env(w, blk->global_height,
                                             (uint32_t)i, &pf[i], auths,
                                             blk->out_reason,
                                             sizeof blk->out_reason) != 0) {
                (void)cmt_savepoint_rollback(w, sp);
                (void)cmt_savepoint_release(w, sp);
                goto fail_fault;       /* the helper owns the reason     */
            }

            /* APPLIED. Only now does the item join the per-domain id
             * lists and the touched set: a rolled-back item must not
             * reach tx_root, a domain root or a local index. */
            for (l = 0; l < v->leg_count; l++) {
                dom_ctx_t *d = dom_for(doms, n_dom, v->leg[l].domain_id);

                d->touched = 1;
                /* R3 W4 package C — HEAP, lazily, sized to the block's
                 * own n_envs (the admission-phase FAULT check above
                 * already proved n_tx < n_envs for this leg, so the write
                 * below is in-bounds by construction). */
                if (!d->wire_ids) {
                    d->wire_ids = calloc(blk->n_envs, sizeof(*d->wire_ids));
                    if (!d->wire_ids) {
                        V2AP_FAULT("cometbft item %llu leg %u: allocation "
                                   "of domain %u's %llu-entry wire-id "
                                   "scratch failed",
                                   (unsigned long long)i, (unsigned)l,
                                   (unsigned)d->domain_id,
                                   (unsigned long long)blk->n_envs);
                        (void)cmt_savepoint_rollback(w, sp);
                        (void)cmt_savepoint_release(w, sp);
                        goto fail_fault;
                    }
                }
                memcpy(d->wire_ids[d->n_tx++], pf[i].wire_id, 64);
            }
            gidx++;
            blk->cmt.results_len = i + 1;
            if (cmt_savepoint_release(w, sp) != 0) {
                V2AP_FAULT("cometbft item %llu: RELEASE SAVEPOINT failed "
                           "on this node", (unsigned long long)i);
                goto fail_fault;
            }
            continue;

cmt_item_failed:
            /* The item pays nothing and leaves nothing: its savepoint
             * carries away every mutation it made, its fee with them,
             * and its index rows were never written. The meter is
             * ABORTED, which restores the block budget byte-identically
             * (res_meter.h:506-509) so the NEXT item is judged against
             * the budget as if this one had never been reserved. */
            if (metered) {
                res->gas_used = meters[i].g_consumed;
                (void)dna_meter_abort(&meters[i]);
            }
            res->code = code;
            /* Nodus EVM: a refused item has no receipt — whatever an EVM leg
             * of it wrote here went away with its savepoint */
            res->data_len = 0;
            memset(res->data, 0, sizeof(res->data));
            blk->cmt.results_len = i + 1;
            blk->out_reason[0] = '\0';
            if (cmt_savepoint_rollback(w, sp) != 0 ||
                cmt_savepoint_release(w, sp) != 0) {
                V2AP_FAULT("cometbft item %llu: its savepoint could not "
                           "be rolled back on this node",
                           (unsigned long long)i);
                goto fail_fault;
            }
            /* HF-10 Z-04 (plan §8.3, R10): from generation 7 an item that
             * failed in EXECUTION — and only that code: ERR_EXEC says the
             * authorization stage passed; ERR_AUTHBIND (a refusal that
             * read an authorization verdict) and every earlier failure pay
             * nothing — is charged its fee, after the savepoint rollback
             * above, under a savepoint of its own. `pf[i]` and `auths` are
             * those of this item: the authorization stage ran. */
            if (code == NODUS_V2_TX_ERR_EXEC &&
                bctx.generation >= NODUS_RT_GEN_SLASH) {
                int charged = 0;

                if (cmt_fee_charge(w, blk, i, &pf[i], doms, n_dom, auths,
                                   blk->out_reason,
                                   sizeof blk->out_reason, &charged) != 0) {
                    goto fail_fault;      /* the helper owns the reason  */
                }
                (void)charged;
            }
        }

        /* ── POOL BATCHES ARE NOT ITEMS ──────────────────────────────
         * A block does not carry them: the block message declares
         * `pool_batch_count` must be zero (shared/dnac/blockmsg_v2.h),
         * and the S7 surface is an INACTIVE test/fixture input the
         * engine accepts only from a direct caller. A decided Comet
         * block that somehow carries one is therefore not something to
         * judge — it is this node being handed a shape consensus cannot
         * produce: stop. */
        if (blk->n_pool_muts > 0) {
            V2AP_FAULT("cometbft lane: this block carries %llu pool "
                       "batches; a block message cannot express one, so "
                       "this is a node-local shape, not a verdict",
                       (unsigned long long)blk->n_pool_muts);
            goto fail_fault;
        }

        /* ── THE CLAIM ARRAY'S BOUNDS ────────────────────────────────
         * Without this the loop below would write into a NULL
         * `claim_nuls`. R3 W4 package C: the array is heap, sized to
         * THIS block's own
         * n_claims, not a fixed MAX_OPS-sized (17 371-entry) frame — but
         * the engine still must not depend on ONE caller's arithmetic for
         * its own memory safety: a direct caller (every V2 test is one)
         * reaches this loop unfiltered, and an absurd n_claims must not
         * become an absurd allocation attempt either.
         *
         * Neither refusal is a judgement about anyone's block: an array
         * this engine cannot hold is this node's shape. */
        if (blk->n_claims > NODUS_V2_APPLY_MAX_CLAIMS ||
            (blk->n_claims > 0 && !blk->claims)) {
            V2AP_FAULT("cometbft lane: the block declares %llu claims "
                       "with %s array; this engine holds %zu",
                       (unsigned long long)blk->n_claims,
                       blk->claims ? "an over-long" : "a NULL",
                       NODUS_V2_APPLY_MAX_CLAIMS);
            goto fail_fault;
        }
        if (blk->n_claims > 0) {
            claim_nuls = calloc(blk->n_claims, sizeof(*claim_nuls));
            if (!claim_nuls) {
                V2AP_FAULT("cometbft lane: allocation of the %llu-entry "
                           "claim-nullifier scratch failed",
                           (unsigned long long)blk->n_claims);
                goto fail_fault;
            }
        }

        /* ── CLAIMS ARE ITEMS, and take the same discipline ───────────
         * Each claim runs in its own SAVEPOINT: the derivation
         * (`claim_prescan_one` — a pure
         * function of the claim bytes and committed context), the
         * in-block duplicate check against the claims this block has
         * ALREADY applied, the target-domain check, then
         * `claim_execute_one` (admission, the nullifier cross-check and
         * the three write stages). Any refusal is code CLAIM, the
         * savepoint is rolled back and the block continues.
         *
         * A claim reserves and consumes no metered units, so its
         * `gas_wanted`/`gas_used` are 0/0 — apply.h's contract. */
        for (size_t i = 0; i < blk->n_claims; i++) {
            nodus_v2_tx_result_t *res =
                &blk->cmt.results[blk->n_envs + i];
            uint32_t  target = 0;
            char      sp[48];
            uint32_t  code = NODUS_V2_TX_OK;
            dom_ctx_t *d;
            size_t    j;

            res->code = NODUS_V2_TX_OK;
            res->gas_wanted = 0;
            res->gas_used   = 0;
            res->data_len   = 0;        /* Nodus EVM: a claim carries no Data */
            memset(res->data, 0, sizeof(res->data));
            snprintf(sp, sizeof(sp), "cmt_claim_%llu",
                     (unsigned long long)i);
            if (nodus_witness_db_savepoint(w, sp) != 0) {
                V2AP_FAULT("cometbft claim %llu: SAVEPOINT failed on this "
                           "node", (unsigned long long)i);
                goto fail_fault;
            }
            {
                int prc = claim_prescan_one(w, &blk->claims[i], i,
                                            claim_nuls[i], &target,
                                            blk->out_reason,
                                            sizeof blk->out_reason);
                if (prc == -2) {
                    /* NODE-LOCAL: block FAULT, no item code. The host
                     * owns the whole-transaction ROLLBACK
                     * (nodus_witness_cmt_host.c apply_verified_block:
                     * BEGIN IMMEDIATE before finalize, plain ROLLBACK at
                     * its fail label), which subsumes this savepoint —
                     * it is still unwound here so the claim lane and
                     * the envelope lane (every in-savepoint
                     * `goto fail_fault` above) exit the same way. */
                    (void)cmt_savepoint_rollback(w, sp);
                    (void)cmt_savepoint_release(w, sp);
                    goto fail_fault;
                }
                if (prc != 0) {
                    code = NODUS_V2_TX_ERR_CLAIM;
                    goto cmt_claim_failed;
                }
            }
            for (j = 0; j < i; j++) {
                if (blk->cmt.results[blk->n_envs + j].code ==
                        NODUS_V2_TX_OK &&
                    memcmp(claim_nuls[i], claim_nuls[j], 64) == 0) {
                    code = NODUS_V2_TX_ERR_CLAIM;   /* duplicate in-block */
                    goto cmt_claim_failed;
                }
            }
            d = dom_for(doms, n_dom, target);
            if (!d || d->status != DNA_DOMST_ACTIVE) {
                code = NODUS_V2_TX_ERR_CLAIM;   /* deterministic: registry */
                goto cmt_claim_failed;
            }
            if (!d->rt) {
                /* TV3-P0 (ORCHESTRATOR delta, verifier N7): the
                 * runtime-resolution miss is NODE-LOCAL (a registry read
                 * fault or a compiled table lacking the tuple) and must
                 * not become item code
                 * CLAIM — that would write a build-local condition into
                 * LastResultsHash, the class this package closes.
                 * Unreachable in practice (phase 0a's doms_load already
                 * FAULTed), kept fail-closed in the same class. */
                V2AP_FAULT("cometbft claim %llu targets ACTIVE domain %u "
                           "whose runtime this node cannot resolve",
                           (unsigned long long)i, (unsigned)target);
                (void)cmt_savepoint_rollback(w, sp);
                (void)cmt_savepoint_release(w, sp);
                goto fail_fault;
            }
            {
                int erc = claim_execute_one(w, blk, i, claim_nuls[i],
                                            blk->out_reason,
                                            sizeof blk->out_reason);
                if (erc == -2) {
                    /* NODE-LOCAL, see above — unwound like the envelope
                     * lane, then the host's ROLLBACK. */
                    (void)cmt_savepoint_rollback(w, sp);
                    (void)cmt_savepoint_release(w, sp);
                    goto fail_fault;
                }
                if (erc != 0) {
                    code = NODUS_V2_TX_ERR_CLAIM;
                    goto cmt_claim_failed;
                }
            }
            /* the NODE-LOCAL address index row of the applied claim,
             * inside its savepoint (see the envelope lane above) */
            if (nodus_witness_addr_index_claim(
                    w, blk->global_height, (uint32_t)(blk->n_envs + i),
                    &blk->claims[i], claim_nuls[i], target,
                    blk->out_reason, sizeof blk->out_reason) != 0) {
                (void)cmt_savepoint_rollback(w, sp);
                (void)cmt_savepoint_release(w, sp);
                goto fail_fault;       /* the helper owns the reason     */
            }
            /* APPLIED: only now is the target domain touched, so a
             * refused claim moves no domain root. */
            d->touched = 1;
            blk->cmt.results_len = blk->n_envs + i + 1;
            blk->out_reason[0] = '\0';
            if (cmt_savepoint_release(w, sp) != 0) {
                V2AP_FAULT("cometbft claim %llu: RELEASE SAVEPOINT failed "
                           "on this node", (unsigned long long)i);
                goto fail_fault;
            }
            continue;

cmt_claim_failed:
            res->code = code;
            blk->cmt.results_len = blk->n_envs + i + 1;
            blk->out_reason[0] = '\0';   /* an ITEM's refusal is not the
                                          * block's                     */
            if (cmt_savepoint_rollback(w, sp) != 0 ||
                cmt_savepoint_release(w, sp) != 0) {
                V2AP_FAULT("cometbft claim %llu: its savepoint could not "
                           "be rolled back on this node",
                           (unsigned long long)i);
                goto fail_fault;
            }
        }
    }
    /* (tokenomics-v3 P4: the legacy lane's phases 4-6p — SYSTEM-local,
     * cross-domain and domain-local envelope execution over the whole
     * batch, the batch claim execution and the S7 in-block pool batches
     * — are deleted with the lane. Pool batches cannot reach this engine
     * at all: the item loop above refuses a block carrying one as a node
     * FAULT.) */

    /* 6b'. HF-4 RULE-SET GENERATION SWITCH — at the end of block H-1 only
     * (phase_6b_ruleset_switch above: edge trigger, registry rewrite,
     * SYSTEM + CORE declared touched). BEFORE 6c, so the re-scan below
     * reloads the generation-2 manifests and runtimes. */
    if (phase_6b_ruleset_switch(w, blk, doms, n_dom) != 0)
        goto fail_fault;               /* the helper wrote the reason     */

    /* 6b'''. HF-6 — the GENERATION-4 EDGE, at the end of block H-1 of the
     * param-18 (RULESET_GEN_ROLES) vote only (phase_6b_gen4_edge above):
     * the registry 3 -> 4, then the validator migration, SYSTEM + CORE
     * touched. BEFORE 6b'' — the slot the removed param-16 RULESET_EDGES
     * row held (6b') — so an EVM edge and a generation-4 edge in the SAME
     * block still FAULT here (the registry is not at generation 3 yet)
     * instead of switching 2 -> 3 -> 4 in one block (test_hf4_switch F3;
     * the vote's stateful rule (c) keeps them apart, this is the second
     * line). BEFORE 6c, so the re-scan reloads the generation-4 runtimes
     * and the roots below commit the migration. */
    if (phase_6b_gen4_edge(w, blk, doms, n_dom) != 0)
        goto fail_fault;               /* the helper wrote the reason     */

    /* 6b''''. HF-7 — the GENERATION-5 EDGE, at the end of block A-1 of the
     * param-22 (RULESET_GEN_ROOTS) vote only (phase_6b_gen5_edge above):
     * the registry 4 -> 5, the one-time head last_upd_hash seed, SYSTEM +
     * CORE touched. After 6b''' (one edge timing, after the HF-6 edge) and
     * BEFORE 6c, so the re-scan reloads the generation-5 runtimes and the
     * seeded heads, and phases 8-13 commit A-1's roots under generation 5
     * (SYSTEM v6, GLOBAL v2 over the EMPTY replay root). */
    if (phase_6b_gen5_edge(w, blk, doms, n_dom) != 0)
        goto fail_fault;               /* the helper wrote the reason     */

    /* 6b'''''. HF-9 — the GENERATION-6 EDGE, at the end of block A-1 of the
     * param-24 (RULESET_GEN_TRIE) vote only (phase_6b_gen6_edge above): the
     * registry 5 -> 6, the one-time build of the eight keyed tries checked
     * against the full rebuild, the dirty capture on, SYSTEM + CORE
     * touched. After 6b'''' (one edge timing, after the HF-7 edge) and
     * BEFORE 6b'' and 6c, so the re-scan reloads the generation-6 runtimes
     * and phases 8-pre..13 commit A-1's roots under generation 6 (SYSTEM
     * "NDS.SYS.v7", CORE "NDS.CORE.v4"). */
    if (phase_6b_gen6_edge(w, blk, doms, n_dom) != 0)
        goto fail_fault;               /* the helper wrote the reason     */

    /* 6b''''''. HF-10 — the GENERATION-7 EDGE, at the end of block A-1 of
     * the param-26 (RULESET_GEN_SLASH) vote only (phase_6b_gen7_edge
     * above): the registry 6 -> 7, the one-time build of legs 9-13 checked
     * against the full rebuild, the second dirty capture on (the L1-L8
     * keys of A-1 kept), SYSTEM + CORE touched, `out_gen7_edge` for the
     * FinalizeBlock evidence-parameter update. After 6b''''' (one edge
     * timing, after the HF-9 edge) and BEFORE 6b'' and 6c, so the re-scan
     * reloads the generation-7 runtimes and phases 8-pre..13 commit A-1's
     * roots under generation 7 (SYSTEM "NDS.SYS.v8"). Phase 6d' below
     * judges on block_start_gen (6 for A-1), not on this working
     * generation. */
    if (phase_6b_gen7_edge(w, blk, doms, n_dom) != 0)
        goto fail_fault;               /* the helper wrote the reason     */

    /* 6b'''''''. HF-11 — the GENERATION-8 EDGE, at the end of block A-1 of
     * the param-27 (RULESET_GEN_GOV) vote only (phase_6b_gen8_edge above):
     * the registry 7 -> 8, the one-time build of the empty legs 14-15, the
     * third dirty capture on, SYSTEM + CORE touched. After 6b'''''' (one
     * edge timing, after the HF-10 edge) and BEFORE 6b'' and 6c, so the
     * re-scan reloads the generation-8 runtimes. Phase 6d'' below judges
     * on block_start_gen (7 for A-1), not on this working generation. */
    if (phase_6b_gen8_edge(w, blk, doms, n_dom) != 0)
        goto fail_fault;               /* the helper wrote the reason     */

    /* 6b''''''''. HF-11 — THE LAGGING-BINARY STOP (plan §2.5 step 8, G6
     * (b)): from block_start_gen >= 8, a committed history row for an id
     * this binary does not know with effective <= h+1 is a node FAULT and
     * h is not committed (phase_gov_unknown_stop above). Beside the edge
     * phases, before the roots. */
    if (phase_gov_unknown_stop(w, blk, block_start_gen) != 0)
        goto fail_fault;               /* the helper wrote the reason     */

    /* 6b''. Nodus EVM — the EVM ACTIVATION EDGE, at the end of block H-1 of the
     * EVM_ACTIVE vote only (phase_6b_evm_activation above): SYSTEM / CORE
     * to the EVM generation, the EVM record ACTIVE with no head. After 6b'
     * and BEFORE 6c, so the re-scan activates the EVM domain through
     * head_activate in this same block. */
    if (phase_6b_evm_activation(w, blk, doms, n_dom) != 0)
        goto fail_fault;               /* the helper wrote the reason     */

    /* 6c. LIFECYCLE re-scan (unchanged from S5/S6: canonical DomainHead
     * lifecycle; execution authority stays the BLOCK-ENTRY status). */
    {
        dom_ctx_t *post = calloc(MAX_DOMS, sizeof(*post));
        size_t n_post = 0;
        if (!post) {
            V2AP_FAULT("phase 6c: allocation of the post-block domain "
                       "snapshot failed");
            goto fail_fault;
        }
        if (doms_load(w, post, &n_post, /*strict_active=*/0) != 0) {
            doms_free(post);
            V2AP_FAULT("phase 6c: the domain registry became unreadable "
                       "on this node during the lifecycle re-scan");
            goto fail_fault;
        }
        for (size_t i = 0; i < n_post; i++) {
            dom_ctx_t *p = &post[i];
            dom_ctx_t *pre = dom_for(doms, n_dom, p->domain_id);
            if (pre) {
                p->pre_status = pre->status;
                p->touched = pre->touched;
                p->n_tx = pre->n_tx;
                /* TRANSFER, never copy: `wire_ids` is heap-owned and
                 * sized to `pre`'s own allocation (R3 W4 package C). `pre`
                 * (in the OLD `doms`) gives up ownership immediately so
                 * `doms_free(doms)` — reached later at the
                 * `doms_free(doms); doms = post;` pair closing this
                 * re-scan (:3986-3987) and at every failure label —
                 * cannot double-free what `post`
                 * (soon the function's `doms`) now owns. */
                p->wire_ids = pre->wire_ids;
                pre->wire_ids = NULL;
                p->res_cost = pre->res_cost;
                if (pre->status == DNA_DOMST_RETIRED &&
                    p->status != DNA_DOMST_RETIRED) {
                    QGP_LOG_ERROR(LOG_TAG, "domain %u left RETIRED — "
                                  "terminal state, rejected",
                                  p->domain_id);
                    /* Reason FIRST: p points into `post`, so reading it
                     * after free(post) is a use-after-free. */
                    V2AP_VERDICT("phase 6c: domain %u left the terminal "
                                 "RETIRED state (now status %u)",
                                 (unsigned)p->domain_id,
                                 (unsigned)p->status);
                    doms_free(post);
                    goto fail;
                }
            } else {
                p->pre_status = p->status;
                if (p->has_head) {
                    /* Reason FIRST — p points into `post`. */
                    V2AP_VERDICT("phase 6c: domain %u appeared during "
                                 "this block already carrying a "
                                 "committed head",
                                 (unsigned)p->domain_id);
                    doms_free(post);
                    goto fail;
                }
                if (p->status == DNA_DOMST_ACTIVE)
                    p->pre_status = DNA_DOMST_REGISTERED;
            }
            if (p->status == DNA_DOMST_ACTIVE) {
                if (!p->rt) {
                    /* Mid-block re-resolution failure (incl. resume).
                     * nodus_witness_v2_runtime_for conflates "tuple not
                     * carried" with a node-local domreg read fault, so
                     * this is classified NODE-LOCAL (the SAFE
                     * direction): a witness that cannot resolve must
                     * not vote — silence is tolerated, a confident
                     * reject is not. The deterministic unsupported-
                     * tuple case therefore also reads as -2 here; the
                     * deterministic VERDICTS live in the pre-BEGIN
                     * admission scan. */
                    /* Reason FIRST — p points into `post`. */
                    V2AP_FAULT("phase 6c: domain %u is ACTIVE but its "
                               "runtime tuple no longer resolves on this "
                               "node (conflated seam - classified "
                               "node-local, the SAFE direction)",
                               (unsigned)p->domain_id);
                    doms_free(post);
                    goto fail_fault;
                }
                if (!p->has_head) {
                    if (pre && pre->status == DNA_DOMST_ACTIVE) {
                        /* Reason FIRST — p points into `post`. */
                        V2AP_VERDICT("phase 6c: domain %u was ACTIVE at "
                                     "block entry yet has no committed "
                                     "head - heads are never synthesized "
                                     "here",
                                     (unsigned)p->domain_id);
                        doms_free(post);
                        goto fail;
                    }
                    if (head_activate(w, p, blk->global_height,
                                      doms_roots_on(post, n_post)) != 0) {
                        /* Reason FIRST — p points into `post`. */
                        V2AP_VERDICT("phase 6c: activation head for "
                                     "domain %u could not be built at "
                                     "height %llu (runtime state root vs "
                                     "registry genesis_state_root)",
                                     (unsigned)p->domain_id,
                                     (unsigned long long)
                                         blk->global_height);
                        doms_free(post);
                        goto fail;
                    }
                }
            }
        }
        for (size_t i = 0; i < n_dom; i++)
            if (!dom_for(post, n_post, doms[i].domain_id)) {
                doms_free(post);
                V2AP_VERDICT("phase 6c: domain %u vanished from the "
                             "registry during this block",
                             (unsigned)doms[i].domain_id);
                goto fail;
            }
        doms_free(doms);
        doms = post;
        n_dom = n_post;
    }

    /* 6d-bis. tokenomics-v3 P1 (D-2, D-4, Q1) ATTENDANCE — the Rule N
     * source. Credits every COMMIT-flagged vote of cometbft's
     * `decided_last_commit` (`blk->cmt.votes_address` /
     * `.votes_block_id_flag`, copied verbatim by the app,
     * nodus_witness_v2_apply.h) INSIDE this one transaction, before the
     * boundary below and before every root phase (the O15B.1 ordering
     * invariant). Deterministic: a pure function of the request's own
     * bytes, so live application and replay through this same engine
     * write identical rows. Declares NO domain touched: `v2_attendance`
     * is OUT OF EVERY ROOT (D-4) — a credit here moves no state_root
     * byte until the epoch boundary's digest leg commits its SUMMARY of
     * the ended epoch (attendance_root, shared/dnac/ledger_roots_v2.c).
     * `votes_len == 0` (the initial height) is the legal empty case: the
     * writer no-ops. */
    if (nodus_witness_v2_attendance_credit(w, blk->global_height,
                                           blk->cmt.votes_address,
                                           blk->cmt.votes_block_id_flag,
                                           blk->cmt.votes_len) != 0) {
        V2AP_FAULT("phase 6d: attendance credit at height %llu failed on "
                   "this node", (unsigned long long)blk->global_height);
        goto fail_fault;
    }

    /* 6d'. HF-10 WP3 (plan §5.3, §5.5, §6.2): the block's misbehavior
     * becomes v2_slash_record rows (once per validator, cut boundary X
     * strictly above this block) and each evidence item a
     * v2_evidence_committed row carrying the evidence's own height. After
     * the attendance credit and before the boundary below; written before
     * 8-pre so the L11 / L12 trigger keys are flushed in this same block.
     * Gated on the generation at the START of the block (block_start_gen):
     * block A-1 — whose working generation is 7 only after its own edge —
     * and every earlier block record nothing, whatever their evidence
     * lists hold (they were judged by a rule set that accepts any
     * duplicate-vote list unverified, plan §4.4). Offender resolution
     * reads rooted state only; every failure is a node FAULT. L11 and L12
     * are SYSTEM legs (SYS v8), so SYSTEM is declared touched exactly when
     * a row was written. */
    if (block_start_gen >= NODUS_RT_GEN_SLASH) {
        uint32_t n_rows = 0;
        if (nodus_witness_v2_slash_record_block(
                w, blk->global_height, chain_id,
                blk->cmt.misbehavior, blk->cmt.misbehavior_len,
                blk->cmt.evidence, blk->cmt.evidence_len, &n_rows) != 0) {
            V2AP_FAULT("phase 6d': recording the evidence of height %llu "
                       "failed on this node",
                       (unsigned long long)blk->global_height);
            goto fail_fault;
        }
        if (n_rows > 0) {
            dom_ctx_t *dsys = dom_for(doms, n_dom, DNA_DOMAIN_SYSTEM);
            if (!dsys) {
                V2AP_FAULT("phase 6d': evidence rows were written at "
                           "height %llu but SYSTEM domain %u is absent "
                           "from the working set",
                           (unsigned long long)blk->global_height,
                           (unsigned)DNA_DOMAIN_SYSTEM);
                goto fail_fault;
            }
            dsys->touched = 1;
        }
    }

    /* 6d''. HF-11 (plan §2.5 step 4): THE TALLY of every proposal that ends
     * at this block, after the item loop, the attendance credit and the
     * evidence rows and before the boundary below; its status and history
     * writes happen before 8-pre so the trigger keys are flushed in this
     * same block. Gated on block_start_gen (phase_6d_gov_tally). */
    if (phase_6d_gov_tally(w, blk, block_start_gen, doms, n_dom) != 0)
        goto fail_fault;               /* the helper wrote the reason     */

    /* 6e. O12 S2 EPOCH BOUNDARY — engine-MANDATORY, not caller-declared.
     * A no-op on every non-boundary height, so it runs unconditionally
     * (including for a ZERO-envelope block: nothing earlier in this
     * function short-circuits an empty batch — every envelope stage is
     * guarded by `blk->n_envs > 0`). It sits AFTER the claim/pool phases
     * and the lifecycle re-scan (so `doms` is the post-scan working set)
     * and BEFORE the supply gate, so the gate covers the graduation's
     * self_stake → UTXO bucket move inside this very block.
     *
     * There is no verdict class at a boundary — its input is committed
     * state and the height alone — so any failure is a NODE FAULT
     * (contract: nodus_witness_v2_epoch.h). */
    {
        nodus_v2_epoch_result_t ep;
        if (nodus_witness_v2_epoch_boundary_apply(w, blk->global_height,
                                                  chain_id,
                                                  epoch_stage_fault, blk,
                                                  &ep) != 0) {
            V2AP_FAULT("phase 6e: epoch-boundary apply at height %llu "
                       "failed - a boundary has no verdict class, its "
                       "input is committed state and the height alone",
                       (unsigned long long)blk->global_height);
            goto fail_fault;
        }
        if (ep.fired) {
            /* TOUCHED DECLARATION. The boundary moves consensus state
             * that feeds domain roots: `validators` and
             * `validator_set_snapshots` are legs of system_state_root
             * (nodus_witness_roots_v2.c:279-311), and a graduation
             * release writes `utxo_set`, a leg of core_state_root. The
             * untouched-domain guard below would otherwise reject the
             * block. CORE is declared ONLY when a graduate actually
             * released — declaring it on a graduate-free boundary would
             * trip the "declared but changed nothing" reject instead. */
            dom_ctx_t *dsys = dom_for(doms, n_dom, DNA_DOMAIN_SYSTEM);
            if (!dsys) {                  /* a boundary mutated SYSTEM
                                           * state on a chain with no
                                           * SYSTEM domain: unresolvable
                                           * on THIS node, fail closed  */
                V2AP_FAULT("phase 6e: epoch boundary fired at height %llu "
                           "but SYSTEM domain %u is absent from the "
                           "working set",
                           (unsigned long long)blk->global_height,
                           (unsigned)DNA_DOMAIN_SYSTEM);
                goto fail_fault;
            }
            dsys->touched = 1;
            /* tokenomics-v3 P2 — CORE is touched by a graduation release
             * (utxo_set), by the reward distribution (v2_reward_accrual
             * and supply_tracking.reward_pool) and by the payday
             * (utxo_set and v2_reward_accrual) — all CORE state-root legs
             * (nodus_witness_roots_v2.c nodus_witness_core_root_v2). A
             * boundary that credits nothing and pays nothing moves none
             * of them and must NOT declare CORE: phase 9 rejects a
             * declared no-op as hard as phase 8 rejects an undeclared
             * mutation. The balance copy is out of every root below the
             * roots generation; from NODUS_RT_GEN_ROOTS it is SYSTEM v6
             * leg S1 (HF-7) — the epoch boundary declares SYSTEM touched
             * above, so its writes are covered there. */
            /* General multisig (decision 2026-09-29-general-multisig.md)
             * withdrew W-A's genesis-seat refund into the Foundation
             * treasury pool: EVERY graduate again releases its bond as a
             * UTXO (a genesis seat's to the Foundation multisig
             * address), so a graduate is again proof that utxo_set — a
             * CORE leg — moved, and the graduate count is the input. */
            /* Archive reward (storage reward v1 rev 4, design rev 2.2
             * §5.6 "CORE when storage credit > 0 or an exit UTXO is
             * created"): the storage boundary's accrual credits and exit
             * release UTXOs are CORE legs too. */
            /* HF-10 WP3: the slash step's cut credits the reward pool and
             * may delete or reduce a bond coin — CORE legs — so CORE is
             * touched also when the cut total is positive. */
            if (ep.n_graduates > 0 || ep.dist_accrued > 0 ||
                ep.n_payday_utxos > 0 || ep.storage_accrued > 0 ||
                ep.n_storage_releases > 0 || ep.slash_cut_total > 0) {
                dom_ctx_t *dcore = dom_for(doms, n_dom, DNA_DOMAIN_CORE);
                if (!dcore) {
                    V2AP_FAULT("phase 6e: the boundary moved CORE state "
                               "(%u graduates, %llu accrued, %u payday "
                               "utxos) but CORE domain %u is absent from "
                               "the working set",
                               (unsigned)ep.n_graduates,
                               (unsigned long long)ep.dist_accrued,
                               (unsigned)ep.n_payday_utxos,
                               (unsigned)DNA_DOMAIN_CORE);
                    goto fail_fault;
                }
                dcore->touched = 1;
            }
        }
    }

    /* 6e+. The NODE-LOCAL address index closes the block (decision
     * 2026-10-01-node-address-history-index.md rev 2): every writer
     * above has run (items, claims, the boundary's payout and release
     * rows), so the block time — `blk->timestamp`, the Comet header's
     * time the host copied from RequestFinalizeBlock.time.seconds — is
     * stamped on this height's rows here, still inside the block
     * transaction, and the first-indexed-height marker advances. Out of
     * every root; a no-op unless the node flag is on; a failure is this
     * node's FAULT. */
    if (nodus_witness_addr_index_block_close(w, blk->global_height,
                                             blk->timestamp,
                                             blk->out_reason,
                                             sizeof blk->out_reason) != 0)
        goto fail_fault;               /* the helper owns the reason     */

    /* 6f. PER-BLOCK BUILD-IDENTITY CHECK (tokenomics-v3 P2, P2-4).
     *
     * This phase used to be the O15J per-block INFLATION EMISSION
     * (nodus_witness_v2_emission_apply). P2 deletes the mint (decision
     * file §1: "Yeni token basılmayacak"; §3 S-4), but the mint was also
     * the per-block caller of nodus_witness_v2_econ_params_load, whose
     * build-identity refusals must STILL run on every block: a node whose
     * compiled DNAC_EPOCH_LENGTH disagrees with the chain's committed one
     * would key its boundaries differently from its peers, and one whose
     * compiled DNAC_DECIMAL_UNIT disagrees would derive every voting power
     * (and the reward split's power) differently. This phase runs AFTER
     * 6e, so on a boundary block a mismatched node has already executed
     * its boundary in this transaction — the fault below rolls the whole
     * block back, boundary included, so nothing it computed commits.
     * That call is what remains here, with the same behaviour
     * the mint gave it: a fault is a node fault, never a fallback; an
     * absent band (present == 0, a chain built before Block 2C) keeps the
     * compiled constants. It moves no state and declares nothing. The
     * old F52 injection point (V2AP_FAIL_AFTER_EMISSION) is RETIRED with
     * the mint it bracketed. */
    {
        nodus_v2_econ_params_t econ;
        if (nodus_witness_v2_econ_params_load(w, &econ) != 0) {
            V2AP_FAULT("phase 6f: the committed economic parameters at "
                       "height %llu could not be established on this "
                       "node (unreadable band, partial band, or an "
                       "epoch_length or decimal_unit this build did not "
                       "compile)",
                       (unsigned long long)blk->global_height);
            goto fail_fault;
        }
    }

    /* 7. supply gate (post-stage) */
    if (nodus_witness_v2_supply_check(w) != 0) {
        V2AP_VERDICT("phase 7: POST-STAGE supply gate failed - a "
                     "registered runtime's conservation invariant does "
                     "not hold after this block's mutations (gate helper "
                     "conflates a read fault: honest label in the "
                     "header)");
        goto fail;
    }
    FAIL_POINT(V2AP_FAIL_AFTER_SUPPLY_MUT);

    /* 8-pre. HF-9 — THE FLUSH (plan §5.3, the only place the tries
     * change): from the resolved generation >= NODUS_RT_GEN_TRIE (judged
     * on the POST-6c working set, so block A-1 flushes the writes that
     * follow its own edge), after phase 7 and before phase 8, every dirty
     * key the S20 triggers captured in this transaction is applied to its
     * leg's trie (legs ascending, keys ascending, values recomputed from
     * the final row state), the leg roots are written to v2_trie_roots and
     * the dirty rows are deleted. Capture = 1 was checked at the block
     * start (or set by the edge in this very block). Any trie fault, store
     * fault or malformed row is a node FAULT, never a verdict and never a
     * substituted root; the host rolls the block back. Phase 8's root
     * functions below then only READ the flushed roots. */
    if (doms_trie_on(doms, n_dom)) {
#ifdef NODUS_EVM_ENABLED
        /* HF-10 WP1 (plan §4.3: "the flush leg loop becomes generation-
         * aware"): the ceiling is 8 (the HF-9 legs) below the SLASH
         * generation and 13 from it, judged on the generation of the POST-6c
         * working set exactly like the rest of this phase (so block A-1,
         * whose registry the HF-10 edge moved, already flushes legs 1-13,
         * plan §4.2 step 5). The second capture gate must AGREE with that
         * generation (0 below, 1 from it): a disagreement - an edge that
         * switched the registry without turning the gate on, or the
         * reverse - is a node FAULT here, never a flush to the other
         * ceiling (nodus_witness_v2_trie_flush_for_generation). */
        if (nodus_witness_v2_trie_flush_for_generation(
                w, doms_system_generation(doms, n_dom)) != 0) {
            V2AP_FAULT("phase 8-pre: the keyed-trie flush failed on this "
                       "node at height %llu (an unreadable or malformed "
                       "row, a trie or store fault - reason in the log); "
                       "nothing about the block was judged",
                       (unsigned long long)blk->global_height);
            goto fail_fault;
        }
#else
        V2AP_FAULT("phase 8-pre: generation %u is in force at height %llu "
                   "but this build does not carry it (built without "
                   "NODUS_EVM_ENABLED)", (unsigned)NODUS_RT_GEN_TRIE,
                   (unsigned long long)blk->global_height);
        goto fail_fault;
#endif
    }

    /* 8. domain roots (runtime-dispatched) + untouched-domain guard. */
    for (size_t i = 0; i < n_dom; i++) {
        dom_ctx_t *d = &doms[i];
        d->root_known = 0;
        if (d->activated) {
            memcpy(d->root_now, d->head.domain_state_root, 64);
            d->root_known = 1;
            continue;
        }
        if (d->pre_status == DNA_DOMST_ACTIVE) {
            if (!d->rt) {                /* was executable at block entry
                                         * (strict doms_load proved the
                                         * runtime) — losing it mid-block
                                         * is the conflated re-resolution
                                         * seam above: node-local, never
                                         * a verdict                     */
                V2AP_FAULT("phase 8: domain %u was executable at block "
                           "entry but its runtime no longer resolves on "
                           "this node", (unsigned)d->domain_id);
                goto fail_fault;
            }
            if (d->rt->state_root(d->rt, w, d->root_now) != 0) {
                V2AP_FAULT("phase 8: domain %u's runtime could not "
                           "compute its own state root",
                           (unsigned)d->domain_id);
                goto fail_fault;        /* the runtime could not compute
                                         * its own root — node fault    */
            }
            d->root_known = 1;
        }
        if (d->touched && !d->root_known) {
            V2AP_VERDICT("phase 8: domain %u is declared touched but its "
                         "root is unknowable (block-entry status %u, "
                         "current status %u)",
                         (unsigned)d->domain_id, (unsigned)d->pre_status,
                         (unsigned)d->status);
            goto fail;
        }
        if (!d->touched && d->root_known && d->has_head &&
            memcmp(d->root_now, d->head.domain_state_root, 64) != 0) {
            char n[17], o[17];
            QGP_LOG_ERROR(LOG_TAG,
                "domain %u mutated without being declared touched",
                d->domain_id);
            V2AP_VERDICT("phase 8: UNTOUCHED-DOMAIN GUARD - domain %u was "
                         "not declared touched yet its root moved %s -> "
                         "%s (cross-domain substitution)",
                         (unsigned)d->domain_id,
                         v2ap_hex8(d->head.domain_state_root, o),
                         v2ap_hex8(d->root_now, n));
            goto fail;
        }
    }
    FAIL_POINT(V2AP_FAIL_AFTER_DOMAIN_ROOTS);

    /* 9. DomainUpdates (touched only).
     *
     * A touched domain whose root this block left UNCHANGED (post == pre):
     *   - HF-2 OFF (below the HF-2 height; every chain without the
     *     chain_config param-7 row): a block VERDICT, as before HF-2 — "no
     *     fake empty updates". On this lane the verdict is a CMT_FAULT at
     *     FinalizeBlock, i.e. every node stops at the same block.
     *   - HF-2 ON (GW-2, nodus/BUGS.md ACİL-4): a LEGITIMATE outcome, not
     *     a fake update. Valid items can net to zero — a DELEGATE that
     *     creates a (delegator, validator) row and a full UNDELEGATE of the
     *     same pair in one block leave the SYSTEM root byte-identical — and
     *     a proposer who orders them into one block must not be able to
     *     stop every honest node. The DomainUpdate is written with
     *     pre_root == post_root exactly like a changed domain's (its
     *     tx_batch_root still names the items that ran), and phases 10-12
     *     treat the domain as touched. Treating it as UNTOUCHED instead
     *     would keep its head height, so phase 12's v2_tx_local_index
     *     rows (PRIMARY KEY domain_id, domain_height, local_index) would
     *     collide with the rows the block that last advanced the domain
     *     wrote at that height — a FAULT (design §4a F6).
     * The cometbft lane is the only lane (the entry refused !cmt.on), so
     * "Comet lane AND HF-2" reduces to HF-2 alone. The switch is read once
     * for the block at its own height, fault = abort (env_hf2_active). */
    {
        size_t n_upd = 0;
        uint8_t hf2 = 0;
        if (env_hf2_active(w, blk->global_height, &hf2, blk->out_reason,
                           sizeof blk->out_reason) != 0)
            goto fail_fault;          /* the helper wrote the reason      */
        for (size_t i = 0; i < n_dom; i++) {
            dom_ctx_t *d = &doms[i];
            if (!d->touched) continue;
            if (!hf2 &&
                memcmp(d->root_now, d->head.domain_state_root, 64) == 0) {
                char r[17];
                V2AP_VERDICT("phase 9: domain %u is declared touched but "
                             "its root is unchanged at %s - a DECLARED "
                             "no-op, no fake empty updates",
                             (unsigned)d->domain_id,
                             v2ap_hex8(d->root_now, r));
                goto fail;               /* declared but changed nothing */
            }
            memset(&d->upd, 0, sizeof(d->upd));
            d->upd.update_version = DNA_DUPD_VERSION;
            d->upd.domain_id = d->domain_id;
            d->upd.old_height = d->head.domain_height;
            d->upd.new_height = d->head.domain_height + 1;
            d->upd.global_height = blk->global_height;
            memcpy(d->upd.pre_root, d->head.domain_state_root, 64);
            memcpy(d->upd.post_root, d->root_now, 64);
            if (dna_v2_tx_batch_root(
                    (const uint8_t (*)[64])d->wire_ids, d->n_tx,
                    d->upd.tx_batch_root) != 0) {
                V2AP_FAULT("phase 9: tx_batch_root over domain %u's %u "
                           "wire ids could not be computed",
                           (unsigned)d->domain_id, (unsigned)d->n_tx);
                goto fail_fault;
            }
            d->upd.ruleset_version = d->man.ruleset_version;
            memcpy(d->upd.ruleset_hash, d->man.ruleset_hash, 64);
            d->upd.res_tx_count = d->n_tx;
            d->upd.res_verify_cost = d->res_cost;   /* ACTUAL consumed
                                         * units (env legs; claims/pools
                                         * ride their own accounting)   */
            /* HF-7 P1c-1 (DomainHead v2 head-authoritative, §10.2 item
             * 8): under the ROOTS generation the previous update hash is
             * the HEAD's committed column (under the state root, S6) —
             * never today's history query — and the history row at the
             * head's own height mirrors it: a disagreeing row, or a
             * column the edge never seeded, stops THIS node (G4). Below
             * ROOTS the read is exactly today's. */
            if (doms_roots_on(doms, n_dom)) {
                int lrc = nodus_witness_v2_head_last_upd(
                              w, d->domain_id, d->upd.prev_update_hash);
                if (lrc == NODUS_V2_LUH_UNSEEDED) {
                    V2AP_FAULT("phase 9: domain %u's head carries no "
                               "last_upd_hash under the roots generation "
                               "(the HF-7 edge did not seed it)",
                               (unsigned)d->domain_id);
                    goto fail_fault;
                }
                if (lrc == NODUS_V2_LUH_MIRROR) {
                    V2AP_FAULT("phase 9: domain %u's head last_upd_hash "
                               "disagrees with its history mirror row at "
                               "domain height %llu",
                               (unsigned)d->domain_id,
                               (unsigned long long)d->head.domain_height);
                    goto fail_fault;
                }
                if (lrc != NODUS_V2_LUH_OK) {
                    V2AP_FAULT("phase 9: domain %u's head last_upd_hash is "
                               "unreadable or malformed on this node",
                               (unsigned)d->domain_id);
                    goto fail_fault;
                }
            } else if (prev_update_hash(w, d->domain_id,
                                        d->upd.prev_update_hash) != 0) {
                V2AP_FAULT("phase 9: previous DomainUpdate hash for "
                           "domain %u is unreadable on this node",
                           (unsigned)d->domain_id);
                goto fail_fault;
            }
            if (dna_dupd_hash(&d->upd, d->upd_hash) != 0) {
                V2AP_FAULT("phase 9: DomainUpdate hash for domain %u "
                           "could not be computed",
                           (unsigned)d->domain_id);
                goto fail_fault;
            }

            uint8_t enc[DNA_DUPD_ENC_LEN];
            if (dna_dupd_encode(&d->upd, enc) != 0) {
                V2AP_FAULT("phase 9: DomainUpdate for domain %u could not "
                           "be encoded", (unsigned)d->domain_id);
                goto fail_fault;
            }
            sqlite3_stmt *st = NULL;
            if (sqlite3_prepare_v2(w->db,
                    "INSERT INTO v2_domain_updates (global_height, "
                    "domain_id, upd, upd_hash) VALUES (?1, ?2, ?3, ?4)",
                    -1, &st, NULL) != SQLITE_OK) {
                V2AP_FAULT("phase 9: could not prepare the "
                           "v2_domain_updates insert for domain %u",
                           (unsigned)d->domain_id);
                goto fail_fault;
            }
            sqlite3_bind_int64(st, 1, (sqlite3_int64)blk->global_height);
            sqlite3_bind_int64(st, 2, (sqlite3_int64)d->domain_id);
            sqlite3_bind_blob(st, 3, enc, DNA_DUPD_ENC_LEN,
                              SQLITE_TRANSIENT);
            sqlite3_bind_blob(st, 4, d->upd_hash, 64, SQLITE_TRANSIENT);
            int rc = sqlite3_step(st);
            sqlite3_finalize(st);
            if (rc != SQLITE_DONE) {
                V2AP_FAULT("phase 9: v2_domain_updates insert for domain "
                           "%u failed (sqlite rc %d)",
                           (unsigned)d->domain_id, rc);
                goto fail_fault;
            }
            n_upd++;
        }
        (void)n_upd;
    }
    FAIL_POINT(V2AP_FAIL_AFTER_UPDATES);

    /* 10. heads
     * HF-7 P1c-1 (Kurultay #27 summary item 7): under the ROOTS generation
     * a touched head's last_upd_hash becomes THIS block's update hash
     * (phase 9) and is stored with the head; an untouched head keeps its
     * loaded value (no write — the row is not rewritten). Below ROOTS the
     * store is exactly today's (column not named). */
    for (size_t i = 0; i < n_dom; i++) {
        dom_ctx_t *d = &doms[i];
        d->newhead = d->head;
        memcpy(d->newluh, d->luh, 64);
        if (d->touched) {
            memcpy(d->newhead.domain_state_root, d->root_now, 64);
            d->newhead.domain_height = d->head.domain_height + 1;
            d->newhead.last_updated_global_height = blk->global_height;
            d->newhead.status = d->status;
            d->newhead.ruleset_version = d->man.ruleset_version;
            const int luh_on = doms_roots_on(doms, n_dom);
            if (luh_on) memcpy(d->newluh, d->upd_hash, 64);
            if (head_store(w, &d->newhead, luh_on ? d->newluh : NULL)
                != 0) {
                V2AP_FAULT("phase 10: DomainHead write for domain %u "
                           "(domain height %llu) failed",
                           (unsigned)d->domain_id,
                           (unsigned long long)d->newhead.domain_height);
                goto fail_fault;
            }
        }
    }
    FAIL_POINT(V2AP_FAIL_AFTER_HEADS);

    /* 11. root history (touched only) */
    for (size_t i = 0; i < n_dom; i++) {
        dom_ctx_t *d = &doms[i];
        if (!d->touched) continue;
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(w->db,
                "INSERT INTO v2_root_history (domain_id, domain_height, "
                "global_height, state_root, upd_hash, ruleset_version, "
                "ruleset_hash) VALUES (?1,?2,?3,?4,?5,?6,?7)", -1, &st,
                NULL) != SQLITE_OK) {
            V2AP_FAULT("phase 11: could not prepare the v2_root_history "
                       "insert for domain %u", (unsigned)d->domain_id);
            goto fail_fault;
        }
        sqlite3_bind_int64(st, 1, (sqlite3_int64)d->domain_id);
        sqlite3_bind_int64(st, 2, (sqlite3_int64)d->newhead.domain_height);
        sqlite3_bind_int64(st, 3, (sqlite3_int64)blk->global_height);
        sqlite3_bind_blob(st, 4, d->newhead.domain_state_root, 64,
                          SQLITE_TRANSIENT);
        sqlite3_bind_blob(st, 5, d->upd_hash, 64, SQLITE_TRANSIENT);
        sqlite3_bind_int64(st, 6, (sqlite3_int64)d->upd.ruleset_version);
        sqlite3_bind_blob(st, 7, d->upd.ruleset_hash, 64,
                          SQLITE_TRANSIENT);
        int rc = sqlite3_step(st);
        sqlite3_finalize(st);
        if (rc != SQLITE_DONE) {
            V2AP_FAULT("phase 11: v2_root_history insert for domain %u "
                       "failed (sqlite rc %d)",
                       (unsigned)d->domain_id, rc);
            goto fail_fault;
        }
    }
    FAIL_POINT(V2AP_FAIL_AFTER_HISTORY);

    /* 12. transaction indices — DERIVED identities ONLY. TWO indices per
     * transaction (intent season): the SEMANTIC index (v2_intent_index —
     * intent_id PK + the ONE accepted wire realization) and the WIRE
     * indices (v2_tx_index / v2_tx_local_index from pf[i].wire_id).
     *
     * The two IDENTITY rows of every APPLIED item were already written
     * inside that item's own SAVEPOINT (cmt_item_index — so a refused
     * item left none), and only the LOCAL index rows are left: they
     * could not be written there because their `domain_height` column
     * is the head height phases 9-10 compute. The loop below writes them
     * over the APPLIED items in block order. (tokenomics-v3 P4: the
     * legacy lane's whole-batch identity inserts, in its phase order,
     * are deleted with the lane.) */
    for (size_t i = 0; i < blk->n_envs; i++) {
        const dna_env_view_t *v;
        uint16_t t;

        if (blk->cmt.results[i].code != NODUS_V2_TX_OK) {
            continue;                    /* refused: no rows at all      */
        }
        v = &pf[i].view;
        for (t = 0; t < v->leg_count; t++) {
            dom_ctx_t *d = dom_for(doms, n_dom, v->leg[t].domain_id);
            uint32_t lidx = 0;
            sqlite3_stmt *ls = NULL;
            int rc;

            if (!d) {
                V2AP_FAULT("phase 12: applied item %llu leg %u names "
                           "domain %u, absent from the working set at "
                           "index time",
                           (unsigned long long)i, (unsigned)t,
                           (unsigned)v->leg[t].domain_id);
                goto fail_fault;
            }
            if (nodus_witness_v2_local_index_find(
                    (const uint8_t (*)[64])d->wire_ids, d->n_tx,
                    pf[i].wire_id, &lidx) != 0) {
                V2AP_FAULT("phase 12: applied item %llu's wire id is "
                           "missing from domain %u's own %u-entry id "
                           "list - engine invariant broken on THIS node",
                           (unsigned long long)i, (unsigned)d->domain_id,
                           (unsigned)d->n_tx);
                goto fail_fault;
            }
            if (sqlite3_prepare_v2(w->db,
                    "INSERT INTO v2_tx_local_index (tx_id, domain_id, "
                    "domain_height, local_index) VALUES (?1,?2,?3,?4)",
                    -1, &ls, NULL) != SQLITE_OK) {
                V2AP_FAULT("phase 12: could not prepare the "
                           "v2_tx_local_index insert for applied item "
                           "%llu domain %u",
                           (unsigned long long)i, (unsigned)d->domain_id);
                goto fail_fault;
            }
            sqlite3_bind_blob(ls, 1, pf[i].wire_id, 64, SQLITE_TRANSIENT);
            sqlite3_bind_int64(ls, 2, (sqlite3_int64)v->leg[t].domain_id);
            sqlite3_bind_int64(ls, 3,
                               (sqlite3_int64)d->newhead.domain_height);
            sqlite3_bind_int64(ls, 4, (sqlite3_int64)lidx);
            rc = sqlite3_step(ls);
            sqlite3_finalize(ls);
            if (rc != SQLITE_DONE) {
                V2AP_FAULT("phase 12: v2_tx_local_index insert for "
                           "applied item %llu domain %u (local index %u) "
                           "failed (sqlite rc %d)", (unsigned long long)i,
                           (unsigned)d->domain_id, (unsigned)lidx, rc);
                goto fail_fault;
            }
        }
    }
    FAIL_POINT(V2AP_FAIL_AFTER_TX_INDEX);

    /* (12b, the O15E Faz B `v2_tx_bytes` persistence of every carried
     * envelope's wire bytes, is DELETED — tokenomics-v3 P4 fix round.
     * It had no reader (its BlockMessage v1 consumer went with the
     * closed lane, R3 W4), it was out of every state root, and its
     * `tx_id UNIQUE` made a byte-identical envelope in a later block —
     * refused items were written too — fail the insert: a node FAULT on
     * every node, i.e. a chain halt any one proposer could trigger. The
     * table goes with it (nodus_witness_v2_schema.c, the S11 rung); F48
     * is retired.) */

    /* 12c. O15F Task 4 — per-block canonical claim byte availability.
     * For EVERY block (claims or not) the claim COUNT is recorded inside
     * the SAME block transaction, so a serving seam can tell "this block
     * had zero claims" from "this height predates S12" (the count row is
     * ABSENT pre-S12 — that height fails closed at the seam). When the
     * block carries claims, each claim's canonical dna_claim_encode bytes
     * — the SAME bytes admission verified and the engine re-executes — are
     * persisted in block claim order (claim_index = the position in
     * blk->claims), keyed with claim_hash = SHA3-512(bytes). Unlike
     * envelopes (bound DIRECTLY through tx_root) claims are bound only
     * TRANSITIVELY (claims_root leg), so these bytes are what a peer needs
     * to re-derive the claim. (The S12 schema guard this phase carried
     * for pre-S12 fixture databases is gone with the legacy lane: this
     * engine runs at S16 only.) */
    {
        {
            sqlite3_stmt *st = NULL;
            if (sqlite3_prepare_v2(w->db,
                    "INSERT INTO v2_claim_counts (global_height, n_claims) "
                    "VALUES (?1,?2)", -1, &st, NULL) != SQLITE_OK) {
                V2AP_FAULT("phase 12c: could not prepare the "
                           "v2_claim_counts insert for height %llu",
                           (unsigned long long)blk->global_height);
                goto fail_fault;
            }
            sqlite3_bind_int64(st, 1, (sqlite3_int64)blk->global_height);
            sqlite3_bind_int64(st, 2, (sqlite3_int64)blk->n_claims);
            int rc = sqlite3_step(st);
            sqlite3_finalize(st);
            if (rc != SQLITE_DONE) {
                V2AP_FAULT("phase 12c: v2_claim_counts insert for height "
                           "%llu (%llu claims) failed (sqlite rc %d)",
                           (unsigned long long)blk->global_height,
                           (unsigned long long)blk->n_claims, rc);
                goto fail_fault;
            }
        }
        for (size_t i = 0; i < blk->n_claims; i++) {
            /* the SAME canonical encoding admission verified — one
             * accepted encoding per claim; a re-encode failure here is an
             * engine invariant broken on THIS node (the claim already
             * validated + applied), so it is a node fault, not a verdict.
             * Exact-size heap buffer (worst claim ≈ 11.6 KB — kept off the
             * already-large apply frame). */
            size_t need = dna_claim_encoded_len(&blk->claims[i]);
            if (need == 0) {
                V2AP_FAULT("phase 12c: claim %llu re-encode length is 0 "
                           "although the claim already validated and "
                           "applied - engine invariant broken on THIS "
                           "node", (unsigned long long)i);
                goto fail_fault;
            }
            uint8_t *cbuf = (uint8_t *)malloc(need);
            if (!cbuf) {
                V2AP_FAULT("phase 12c: allocation of %llu bytes for claim "
                           "%llu re-encode failed",
                           (unsigned long long)need,
                           (unsigned long long)i);
                goto fail_fault;
            }
            size_t clen = 0;
            if (dna_claim_encode(&blk->claims[i], cbuf, need, &clen) != 0 ||
                clen != need) {
                free(cbuf);
                V2AP_FAULT("phase 12c: claim %llu re-encode produced %llu "
                           "bytes, expected %llu",
                           (unsigned long long)i,
                           (unsigned long long)clen,
                           (unsigned long long)need);
                goto fail_fault;
            }
            uint8_t chash[64];
            if (qgp_sha3_512(cbuf, clen, chash) != 0) {
                free(cbuf);
                V2AP_FAULT("phase 12c: hash backend failed over claim "
                           "%llu's %llu canonical bytes",
                           (unsigned long long)i,
                           (unsigned long long)clen);
                goto fail_fault;
            }
            sqlite3_stmt *st = NULL;
            if (sqlite3_prepare_v2(w->db,
                    "INSERT INTO v2_claim_bytes (global_height, "
                    "claim_index, claim_hash, claim) VALUES (?1,?2,?3,?4)",
                    -1, &st, NULL) != SQLITE_OK) {
                free(cbuf);
                V2AP_FAULT("phase 12c: could not prepare the "
                           "v2_claim_bytes insert for claim %llu",
                           (unsigned long long)i);
                goto fail_fault;
            }
            sqlite3_bind_int64(st, 1, (sqlite3_int64)blk->global_height);
            sqlite3_bind_int64(st, 2, (sqlite3_int64)i);
            sqlite3_bind_blob(st, 3, chash, 64, SQLITE_TRANSIENT);
            sqlite3_bind_blob(st, 4, cbuf, (int)clen, SQLITE_TRANSIENT);
            int rc = sqlite3_step(st);
            sqlite3_finalize(st);
            free(cbuf);
            if (rc != SQLITE_DONE) {
                V2AP_FAULT("phase 12c: v2_claim_bytes insert for claim "
                           "%llu failed (sqlite rc %d)",
                           (unsigned long long)i, rc);
                goto fail_fault;
            }
        }
    }
    FAIL_POINT(V2AP_FAIL_AFTER_CLAIM_BYTES);

    /* 12d. HF-7 P1c-2 — THE REPLAY PRUNE (Kurultay #27 summary item 3,
     * design §10.2 item 7 / §10.9): after every item, before phase 13, so
     * the replay root phase 13 composes covers the PRUNED relation. Gated
     * by the BLOCK-START generation (bctx.generation, not a re-read after
     * a phase-6b edge in this block): block A−1 inserted nothing and
     * prunes nothing; from block A `DELETE … WHERE expiry_height <= H`.
     * A row whose expiry is H was inserted by this block's own item and
     * leaves with this prune — it can never apply again at H + 1 (D2
     * refuses e < H + 1 there). No clock: the integer height only. */
    if (nodus_witness_v2_replay_prune(w, bctx.generation, blk->global_height,
                                      NULL, blk->out_reason,
                                      sizeof blk->out_reason) != 0) {
        goto fail_fault;                 /* the helper owns the reason    */
    }

    /* 13. block-level roots + expectation compare + metadata */
    {
        /* R3 W4 package C — HEAP, sized to the block's own n_envs (not
         * the release bound NODUS_V2_ENV_BATCH_MAX, which has moved
         * several times — 16 originally, 10 at delta 1, now 3 209 as a
         * derived memory ceiling since delta 2 — but the point stands
         * regardless of its value: this array's true size has always
         * been n_envs, never the engine's compile-time cap). Self-
         * contained: allocated and freed within this one nested block,
         * on every exit from it. */
        uint8_t (*all_ids)[64] = NULL;
        uint32_t n_all = 0;
        if (blk->n_envs > 0) {
            all_ids = calloc(blk->n_envs, sizeof(*all_ids));
            if (!all_ids) {
                V2AP_FAULT("phase 13: allocation of the %llu-entry "
                           "tx_root id scratch failed",
                           (unsigned long long)blk->n_envs);
                goto fail_fault;
            }
        }
        /* R3-C1a-7, and the ROW'S OWN RULE: `tx_root` commits the ids
         * of the items this block APPLIED, in block order, and
         * `tx_count` is the size of exactly that list. A refused item
         * contributes neither — its effects went away with its
         * SAVEPOINT, and committing its id would bind the block to a
         * transaction whose state changes were rolled back. (A refused
         * item's `pf[i]` is zeroed by the preflight's own reject path,
         * so including it would commit a run of zero bytes, which is
         * the same defect wearing a disguise.)
         *
         * This is NOT the block's `Data.Txs` count: that one is
         * consensus's, it counts every item the block carries, and it
         * lives in the Comet header's DataHash. The row's `tx_count` is
         * the LEDGER's, and the two differ exactly by the refused items
         * — by design. */
        for (size_t i = 0; i < blk->n_envs; i++)
            if (blk->cmt.results[i].code == NODUS_V2_TX_OK)
                memcpy(all_ids[n_all++], pf[i].wire_id, 64);
        if (dna_v2_tx_batch_root(
                n_all ? (const uint8_t (*)[64])all_ids : NULL, n_all,
                blk->out_tx_root) != 0) {
            V2AP_FAULT("phase 13: tx_root over %u derived ids could not "
                       "be computed", (unsigned)n_all);
            free(all_ids);
            goto fail_fault;
        }
        free(all_ids);

        dna_domain_update_t upd_sorted[MAX_DOMS];
        size_t n_upd = 0;
        for (size_t i = 0; i < n_dom; i++)
            if (doms[i].touched)
                upd_sorted[n_upd++] = doms[i].upd;
        if (dna_v2_domain_updates_root(n_upd ? upd_sorted : NULL, n_upd,
                                       blk->out_dupd_root) != 0) {
            V2AP_FAULT("phase 13: domain_updates_root over %llu updates "
                       "could not be computed",
                       (unsigned long long)n_upd);
            goto fail_fault;
        }

        /* HF-7 P1c-1: ONE composer for every GLOBAL site
         * (nodus_witness_global_compose — Kurultay #27 summary item 8).
         * Below ROOTS: dna_v2_domains_root + dna_v2_global_root, the bytes
         * before HF-7. Under ROOTS: DomainHead v2 over each head's
         * newluh (phase 10) and GLOBAL v2 with the replay leg, read HERE —
         * after phase 12 and the replay relation's prune (P1c-2); at
         * block A−1 the relation is empty (matrix §10.3), the S7 empty
         * root. A head whose column is not a 64-byte value under ROOTS
         * (an unseeded or malformed untouched head) is this node's FAULT. */
        const int roots_v2 = doms_roots_on(doms, n_dom);
        dna_v2_domain_head_t root_heads[MAX_DOMS];
        uint8_t root_luh[MAX_DOMS][64];
        size_t n_heads = 0;
        for (size_t i = 0; i < n_dom; i++) {
            if (!doms[i].has_head) continue;
            if (roots_v2 && !doms[i].touched &&
                doms[i].luh_state != LUH_OK) {
                V2AP_FAULT("phase 13: untouched domain %u's head carries "
                           "no valid last_upd_hash under the roots "
                           "generation (state %d)",
                           (unsigned)doms[i].domain_id,
                           doms[i].luh_state);
                goto fail_fault;
            }
            root_heads[n_heads] = doms[i].newhead;
            memcpy(root_luh[n_heads], doms[i].newluh, 64);
            n_heads++;
        }
        if (nodus_witness_global_compose(w, roots_v2, root_heads,
                                         (const uint8_t (*)[64])root_luh,
                                         n_heads, blk->out_domains_root,
                                         blk->out_global_root) != 0) {
            V2AP_FAULT("phase 13: domains_root / global_root over %llu "
                       "heads could not be computed (roots generation %d)",
                       (unsigned long long)n_heads, roots_v2);
            goto fail_fault;
        }

        /* The expectation compares. These are the follower/leader
         * assertion channel, and they are the most likely way a block
         * that every witness VOTED for still dies at commit — so each
         * one names the field and both values. */
        if (blk->expect_tx_root &&
            memcmp(blk->expect_tx_root, blk->out_tx_root, 64) != 0) {
            char e[17], d[17];
            V2AP_VERDICT("phase 13: tx_root mismatch - asserted %s, "
                         "engine derived %s over %u transactions at "
                         "height %llu",
                         v2ap_hex8(blk->expect_tx_root, e),
                         v2ap_hex8(blk->out_tx_root, d), (unsigned)n_all,
                         (unsigned long long)blk->global_height);
            goto fail;
        }
        if (blk->expect_dupd_root &&
            memcmp(blk->expect_dupd_root, blk->out_dupd_root, 64) != 0) {
            char e[17], d[17];
            V2AP_VERDICT("phase 13: domain_updates_root mismatch - "
                         "asserted %s, engine derived %s over %llu "
                         "updates at height %llu",
                         v2ap_hex8(blk->expect_dupd_root, e),
                         v2ap_hex8(blk->out_dupd_root, d),
                         (unsigned long long)n_upd,
                         (unsigned long long)blk->global_height);
            goto fail;
        }
        if (blk->expect_domains_root &&
            memcmp(blk->expect_domains_root, blk->out_domains_root, 64)
                != 0) {
            char e[17], d[17];
            V2AP_VERDICT("phase 13: domains_root mismatch - asserted %s, "
                         "engine derived %s over %llu heads at height "
                         "%llu",
                         v2ap_hex8(blk->expect_domains_root, e),
                         v2ap_hex8(blk->out_domains_root, d),
                         (unsigned long long)n_heads,
                         (unsigned long long)blk->global_height);
            goto fail;
        }
        if (blk->expect_global_root &&
            memcmp(blk->expect_global_root, blk->out_global_root, 64)
                != 0) {
            char e[17], d[17], dm[17];
            V2AP_VERDICT("phase 13: global_root mismatch at height %llu - "
                         "asserted %s, engine derived %s (domains_root "
                         "%s, %llu heads)",
                         (unsigned long long)blk->global_height,
                         v2ap_hex8(blk->expect_global_root, e),
                         v2ap_hex8(blk->out_global_root, d),
                         v2ap_hex8(blk->out_domains_root, dm),
                         (unsigned long long)n_heads);
            goto fail;
        }

        /* ── THE LEDGER DERIVES NO IDENTITY (D-17 rev 7 (6)) ──────────
         * The identity a validator signed is cometbft's header hash, and
         * consensus handed it to FinalizeBlock. The ledger stores it
         * verbatim and derives nothing of its own: header v3 is
         * withdrawn (D-19 rev 6), and the `header` column that would
         * hold it does not exist at S14. `vset_hash` is likewise the
         * block's Comet ValidatorsHash, passed in. The ledger's own
         * global root goes into `global_root` as always and is bound by
         * consensus as the NEXT header's AppHash. (tokenomics-v3 P4: the
         * legacy lane's own dna_bh2 header build, its derived BlockID
         * and the expect_block_id assertion against it — with the
         * F46/F47 injection points that bracketed them — are deleted
         * with the lane.) */
        memcpy(blk->out_block_id, blk->cmt.block_hash, 64);
        memcpy(blk->out_vset_hash, blk->cmt.validators_hash, 64);

        /* Same BlockID already committed at ANOTHER height? The UNIQUE
         * constraint backstops it; checking explicitly names the case.
         * The id is consensus's, so a duplicate means this node is being
         * asked to commit a block it already has — the wrapper turns the
         * verdict below into a fault. */
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(w->db,
                "SELECT 1 FROM v2_blocks WHERE block_id = ?1", -1, &st,
                NULL) != SQLITE_OK) {
            V2AP_FAULT("phase 13: could not prepare the duplicate-BlockID "
                       "probe");
            goto fail_fault;
        }
        sqlite3_bind_blob(st, 1, blk->out_block_id, 64, SQLITE_TRANSIENT);
        int drc = sqlite3_step(st);
        sqlite3_finalize(st);
        if (drc == SQLITE_ROW) {
            char d[17];
            V2AP_VERDICT("phase 13: block hash %s is already "
                         "committed at ANOTHER height",
                         v2ap_hex8(blk->out_block_id, d));
            goto fail;
        }
        if (drc != SQLITE_DONE) {
            V2AP_FAULT("phase 13: duplicate-BlockID probe failed to step "
                       "(sqlite rc %d)", drc);
            goto fail_fault;
        }

        st = NULL;
        /* THE ROW SHAPE. S14 drops `header`, `qc` and `commit_cert`
         * (D-17 rev 5/7): under cometbft the header lives in the block
         * store's BlockMeta, the seen commit under `SC:<h>` and the
         * canonical commit under `C:<h>` — none of them is the ledger's
         * to keep. So the insert names TEN columns. */
        if (sqlite3_prepare_v2(w->db,
                "INSERT INTO v2_blocks (global_height, block_id, "
                "prev_block_id, epoch, tx_root, domain_updates_root, "
                "domains_root, global_root, vset_hash, tx_count) "
                "VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
                -1, &st, NULL) != SQLITE_OK) {
            V2AP_FAULT("phase 13: could not prepare the Comet v2_blocks "
                       "metadata insert for height %llu",
                       (unsigned long long)blk->global_height);
            goto fail_fault;
        }
        sqlite3_bind_int64(st, 1, (sqlite3_int64)blk->global_height);
        sqlite3_bind_blob(st, 2, blk->out_block_id, 64, SQLITE_TRANSIENT);
        sqlite3_bind_blob(st, 3, blk->out_prev_block_id, 64,
                          SQLITE_TRANSIENT);
        sqlite3_bind_int64(st, 4, (sqlite3_int64)blk->epoch);
        sqlite3_bind_blob(st, 5, blk->out_tx_root, 64, SQLITE_TRANSIENT);
        sqlite3_bind_blob(st, 6, blk->out_dupd_root, 64, SQLITE_TRANSIENT);
        sqlite3_bind_blob(st, 7, blk->out_domains_root, 64,
                          SQLITE_TRANSIENT);
        sqlite3_bind_blob(st, 8, blk->out_global_root, 64,
                          SQLITE_TRANSIENT);
        sqlite3_bind_blob(st, 9, blk->out_vset_hash, 64, SQLITE_TRANSIENT);
        sqlite3_bind_int64(st, 10, (sqlite3_int64)n_all);
        int rc = sqlite3_step(st);
        sqlite3_finalize(st);
        if (rc != SQLITE_DONE) {
            V2AP_FAULT("phase 13: v2_blocks metadata insert for height "
                       "%llu failed (sqlite rc %d)",
                       (unsigned long long)blk->global_height, rc);
            goto fail_fault;
        }
    }
    FAIL_POINT(V2AP_FAIL_AFTER_BLOCK_META);

    /* 13-bis. HF-9 — THE DIRTY-EMPTY ASSERTION (plan §5.3): from
     * generation >= NODUS_RT_GEN_TRIE the 8-pre flush emptied
     * v2_trie_dirty, so any key still there was written AFTER phase 8 —
     * a writer the roots did not see. That is a node FAULT before the
     * block can commit, never a root that disagrees with its rows. */
    if (doms_trie_on(doms, n_dom)) {
#ifdef NODUS_EVM_ENABLED
        int64_t pending = -1;
        if (nodus_witness_v2_trie_dirty_count(w, &pending) != 0 ||
            pending != 0) {
            V2AP_FAULT("phase 13-bis: v2_trie_dirty holds %lld key(s) "
                       "after phase 8 at height %llu (or cannot be "
                       "read): a migrated table was written after the "
                       "roots were composed - this block cannot commit",
                       (long long)pending,
                       (unsigned long long)blk->global_height);
            goto fail_fault;
        }
#else
        V2AP_FAULT("phase 13-bis: generation %u is in force at height "
                   "%llu but this build does not carry it",
                   (unsigned)NODUS_RT_GEN_TRIE,
                   (unsigned long long)blk->global_height);
        goto fail_fault;
#endif
    }

    /* 14. supply gate (pre-commit) */
    if (nodus_witness_v2_supply_check(w) != 0) {
        V2AP_VERDICT("phase 14: PRE-COMMIT supply gate failed - a "
                     "registered runtime's conservation invariant does "
                     "not hold with every row this block wrote (gate "
                     "helper conflates a read fault: honest label in the "
                     "header)");
        goto fail;
    }
    FAIL_POINT(V2AP_FAIL_BEFORE_COMMIT);

    /* 15. THE ENGINE COMMITS NOTHING. The host opened the transaction
     * before FinalizeBlock and `app.commit` closes it (D-23 rev 5 (5)),
     * so this entry returns with the transaction still OPEN and every
     * row it wrote still uncommitted — which is exactly what lets
     * `SaveFinalizeBlockResponse` and `updateState` join it.
     * (tokenomics-v3 P4: the legacy lane's own COMMIT, its simulated
     * COMMIT failure F14 and its post-commit window F15 / rc 2 are
     * deleted with the lane.) */
    free(pf); free(meters); free(reads); free(resbuf); free(auths);
    free(claim_nuls);
    free(cm_pubkeys); free(cm_fps); free(cm_powers);
    doms_free(doms);
    return 0;

/* ── the two rejection exits (contract in the header) ────────────────
 * Meter/budget rollback: aborting every non-terminal meter restores the
 * engine-owned budget byte-identically (res_meter abort contract); the
 * budget itself is per-block and dies with this frame, so no residue
 * can reach a later block either way.
 *
 * Each label ends with the same belt-and-braces line: if the site that
 * jumped here recorded nothing, say SO — plainly, naming the label —
 * rather than letting a caller print an empty string or, worse, invent a
 * cause. Reading out_reason[0] here selects a string and nothing else;
 * no return code depends on it. */
fail:
    if (blk->out_reason[0] == '\0')
        V2AP_VERDICT("in-transaction rejection with no reason recorded "
                     "(`fail` label)");
    /* THE ROLLBACK IS THE TRANSACTION OWNER'S: the host owns it (D-23
     * rev 5 (5)) and rolls it back itself when this entry fails; issuing
     * one here would close a transaction the host still believes is
     * open. */
    meters_abort_all(meters, blk->n_envs);
    free(pf); free(meters); free(reads); free(resbuf); free(auths);
    free(claim_nuls);
    free(cm_pubkeys); free(cm_fps); free(cm_powers);
    doms_free(doms);
    return -1;

fail_fault:
    /* the host's rollback, as at `fail` */
    if (blk->out_reason[0] == '\0')
        V2AP_FAULT("in-transaction node fault with no reason recorded "
                   "(`fail_fault` label)");
    meters_abort_all(meters, blk->n_envs);
    free(pf); free(meters); free(reads); free(resbuf); free(auths);
    free(claim_nuls);
    free(cm_pubkeys); free(cm_fps); free(cm_powers);
    doms_free(doms);
    return -2;

/* the pre-transaction exit: the working-set allocation (nothing written
 * to the database yet) */
fail_fault_pre:
    if (blk->out_reason[0] == '\0')
        V2AP_FAULT("pre-transaction node fault with no reason recorded "
                   "(`fail_fault_pre` label)");
    meters_abort_all(meters, blk->n_envs);
    free(pf); free(meters); free(reads); free(resbuf); free(auths);
    free(claim_nuls);
    free(cm_pubkeys); free(cm_fps); free(cm_powers);
    doms_free(doms);
    return -2;
}

int nodus_witness_v2_committed_global_root(nodus_witness_t *w,
                                           uint8_t out[64]) {
    sqlite3_stmt *st = NULL;
    dom_ctx_t    *doms = NULL;
    dna_v2_domain_head_t *heads = NULL;
    uint8_t       domains_root[64];
    size_t        n_dom = 0, n_heads = 0, i;
    int           rc, ret = -1;

    if (!w || !w->db || !out) {
        return -1;
    }
    /* (1) the TIP row, if there is one. ORDER BY ... DESC LIMIT 1 rather
     * than MAX(global_height) so the row and its column come from the
     * same read. */
    if (sqlite3_prepare_v2(w->db,
            "SELECT global_root FROM v2_blocks "
            "ORDER BY global_height DESC LIMIT 1", -1, &st, NULL)
        != SQLITE_OK) {
        return -1;
    }
    rc = sqlite3_step(st);
    if (rc == SQLITE_ROW && sqlite3_column_bytes(st, 0) == 64) {
        memcpy(out, sqlite3_column_blob(st, 0), 64);
        sqlite3_finalize(st);
        return 0;
    }
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE) {
        return -1;                       /* a read fault is not "empty"  */
    }

    /* (2) no block row — the cometbft lane's genesis state. Recompute
     * exactly as nodus_witness_v2_genesis_cmt composed it: the COMMITTED
     * heads of the ACTIVE domains, in domain_id order (doms_load's ORDER
     * BY), through the same two functions. */
    doms = calloc(MAX_DOMS, sizeof(*doms));
    if (!doms) {
        return -1;
    }
    if (doms_load(w, doms, &n_dom, /*strict_active=*/0) != 0) {
        doms_free(doms);
        return -1;
    }
    heads = calloc(n_dom ? n_dom : 1, sizeof(*heads));
    uint8_t (*luh)[64] = calloc(n_dom ? n_dom : 1, sizeof(*luh));
    if (!heads || !luh) {
        free(heads);
        free(luh);
        doms_free(doms);
        return -1;
    }
    /* HF-7 P1c-1: the genesis composition of the SAME generation — the
     * one composer (nodus_witness_global_compose), gated as phase 13 is
     * (doms_roots_on); under ROOTS every head's column must be a valid
     * value (head_activate stored the sentinel) or there is no root. */
    const int roots_v2 = doms_roots_on(doms, n_dom);
    int bad = 0;
    for (i = 0; i < n_dom; i++) {
        if (doms[i].status == DNA_DOMST_ACTIVE && doms[i].has_head) {
            if (roots_v2 && doms[i].luh_state != LUH_OK) bad = 1;
            memcpy(luh[n_heads], doms[i].luh, 64);
            heads[n_heads++] = doms[i].head;
        }
    }
    if (!bad && n_heads > 0 &&
        nodus_witness_global_compose(w, roots_v2, heads,
                                     (const uint8_t (*)[64])luh, n_heads,
                                     domains_root, out) == 0) {
        ret = 0;
    }
    free(heads);
    free(luh);
    doms_free(doms);
    return ret;
}

int nodus_witness_v2_apply_block(nodus_witness_t *w, nodus_v2_block_t *blk) {
    int rc = v2_apply_block_body(w, blk);

    /* ── A DECIDED BLOCK IS NEVER REFUSED (D-23 rev 5 (6)) ────────────
     * In the cometbft lane the block reached this engine only AFTER a
     * quorum committed to it, and `ProcessProposal` ran the ledger's
     * whole-block check BEFORE that vote. So a refusal here is not a
     * judgement about the proposer — it is this node disagreeing with a
     * decision the network already made, which is a node defect. Every
     * class the body can still produce becomes INTERNAL_FAULT: the host
     * rolls the transaction back and the node stops, exactly as the
     * reference's `ApplyVerifiedBlock` error does (state.go:1783-1785,
     * `panic("failed to apply block; error %v")`; :1790 is
     * `recordMetrics`, and D-23 rev 5 carries the same wrong number).
     *
     * The body's REASON text is untouched, so an operator still reads
     * WHICH check refused — only the class changes, and it changes here,
     * once, rather than at fifty sites.
     *
     * ITEM-level verdicts are NOT affected: they never travel as a
     * return code. They live in `blk->cmt.results[i].code` and the block
     * committed around them.
     *
     * tokenomics-v3 P4: the body has ONE lane, so the fold is
     * unconditional; it maps negative returns only — 0 (applied) passes
     * through, and no positive return exists any more (the legacy rc 1
     * replay / rc 2 post-commit window are deleted with that lane). */
    if (rc < 0 && w) {
        /* the host rolls the block's transaction back on every failure
         * (above): a cache warmed inside it may hold rows that are about
         * to vanish — cold, as at cmt_savepoint_rollback (HF-6 red-team
         * round 1 close-out). The host's own later rollbacks (after a
         * successful body) cannot reach this witness from the generic
         * executor (nodus_witness_cmt_host.c ledger_txn_rollback). */
        w->chain_config_cache_warm = false;
    }
    if (rc < 0 && rc != NODUS_V2_INTERNAL_FAULT) {
        return NODUS_V2_INTERNAL_FAULT;
    }
    return rc;
}

/* ── the cometbft-lane genesis (FLEET-TM-R3 W2, R3-C1b) ───────────────
 *
 * Contract: the header (nodus_witness_v2_apply.h,
 * `nodus_witness_v2_genesis_cmt`). THE genesis since tokenomics-v3 P4:
 * the version-2 entry it was written beside (nodus_witness_v2_genesis_ex
 * — a height-0 v2_blocks row with a derived dna_bh2 BlockID, S9-S12,
 * idempotent on that row) is deleted with the legacy lane. The steps
 * below keep the order that entry had (domreg_init_genesis,
 * nodus_witness_v2_manifest_commit, doms_load, head_activate,
 * dna_v2_domains_root, dna_v2_global_root, the committed-authority
 * cross-check, nodus_witness_v2_supply_check, the epoch-0 balance copy);
 * the ":NNN —" line references in the step comments below point at that
 * deleted function's text in this file at a794910f, and are history
 * only.
 */
int nodus_witness_v2_genesis_cmt(nodus_witness_t *w,
                                 const uint8_t vset_hash[64],
                                 const uint8_t *manifest_bytes,
                                 size_t manifest_len,
                                 uint8_t out_global_root[64]) {
    /* every chain this entry point ever produced is born at generation 1 */
    return nodus_witness_v2_genesis_cmt_gen(w, NODUS_RT_GEN_1, vset_hash,
                                            manifest_bytes, manifest_len,
                                            out_global_root);
}

int nodus_witness_v2_genesis_cmt_gen(nodus_witness_t *w,
                                     uint32_t birth_generation,
                                     const uint8_t vset_hash[64],
                                     const uint8_t *manifest_bytes,
                                     size_t manifest_len,
                                     uint8_t out_global_root[64]) {
    if (!w || !w->db || !vset_hash || !out_global_root) return -1;
    if (birth_generation == 0) return -1;
    /* The manifest is REQUIRED. It is the chain's committed source
     * binding; a genesis that cannot present it has no identity to bind
     * to the document that names it. */
    if (!manifest_bytes || manifest_len == 0) return -1;

    /* SCHEMA GATE (HISTORY): S12 OR S14 IN W2 — S14 ALONE FROM W3.
     * CURRENT (tokenomics-v3 P2): S16 alone (P1 round 5 had S15) — see the gate's
     * own check below and the paragraph's last sentence; everything
     * above this point in the comment is the W2/W3 history that led
     * here, not today's requirement.
     *
     * The destination is S14 and only S14: that is where the Comet
     * stores live (D-17 rev 6). S12 was accepted for ONE release window
     * in W2, for a reason that was not this function's: the ledger
     * genesis below runs every runtime's `state_init`
     * (nodus_witness_domreg.c:326-340), and the CORE hook gated itself
     * on an equality list ending at S12
     * (nodus_rt_core_state_init, nodus_witness_v2_pools.c:1176-1193 as
     * widened below), so a genesis applied at S14 failed there with no
     * diagnosis. That gate was one of the five D-17 rev 7 (7) moved to W3
     * together with the live S14 flip.
     *
     * R3 W3 (D-17 rev 10 (8)) NARROWS THIS BACK TO S14 in the same commit
     * that widens the pool gate (nodus_witness_v2_pools.c,
     * nodus_rt_core_state_init and nodus_witness_v2_pools_startup_check)
     * — the two edits belong together and neither is safe alone. With the
     * pool gate now accepting S14, the derivation migrates to S14 BEFORE
     * the ledger genesis runs (D-18 rev 5 (1)'s S12-then-climb order is
     * withdrawn), so this function is never reached at S12 on the live
     * path any more. (The version-2 entry's own S9-S12 gate is deleted
     * with that entry, tokenomics-v3 P4.)
     * tokenomics-v3 P1 moves this gate's accepted value S14 -> S15 (the
     * derivation now migrates to S15 before this point); tokenomics-v3
     * P2 moves it S15 -> S16 (the reward pool column and the two reward
     * tables; the derivation migrates to S16 first). Nodus EVM: every live
     * builder migrates to S17 first (the EVM tables, empty, and the CORE
     * EVM reserve row at 0 — nothing a generation-1 genesis reads), so the
     * gate accepts S17; S16 stays accepted because S17 is a pure
     * superset whose additions no genesis step touches (the S16 test
     * fixtures and an S16 scratch database produce the identical
     * genesis). HF-6 3a: every live builder migrates to S18 first (S17 +
     * the empty v2_validator_roles, which no genesis step touches), so
     * the gate accepts S18 too. HF-7 P1b: every live builder migrates to
     * S19 first (S18 + the empty v2_replay, its index and the NULL
     * v2_domain_heads.last_upd_hash — no genesis step writes or reads
     * them), so the gate accepts S19 too. */
    uint32_t ver = 0;
    if (nodus_witness_db_schema_version(w, &ver) != 0 ||
        (ver != NODUS_V2_SCHEMA_VERSION_S16 &&
         ver != NODUS_V2_SCHEMA_VERSION_S17 &&
         ver != NODUS_V2_SCHEMA_VERSION_S18 &&
         ver != NODUS_V2_SCHEMA_VERSION_S19 &&
         ver != NODUS_V2_SCHEMA_VERSION_S20 &&    /* HF-9: S19 + the supply
                                                   * totals */
         ver != NODUS_V2_SCHEMA_VERSION_S21 &&
             ver != NODUS_V2_SCHEMA_VERSION_S22)) {   /* HF-10/11: the live rung
                                                   * (S20 + the slash /
                                                   * evidence tables, the
                                                   * second gate, the
                                                   * validator totals) */
        QGP_LOG_ERROR(LOG_TAG, "cometbft genesis needs schema S16, S17, "
                      "S18, S19, S20, S21 or S22, the database is at %u — "
                      "refusing", (unsigned)ver);
        return -1;
    }

    /* FAIL CLOSED ON AN EXISTING GENESIS. There is no height-0 row to
     * decide "already done" from, so the committed genesis MANIFEST is
     * the probe — and the verdict is a refusal, not an idempotent
     * success: a node that restarts VERIFIES its committed genesis
     * through InitChain (D-23 rev 5 (7)) and never re-applies it. A
     * probe fault is a refusal too; it is never read as "absent". */
    {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(w->db,
                "SELECT 1 FROM v2_manifests WHERE committed_height = 0",
                -1, &st, NULL) != SQLITE_OK)
            return -1;
        int rc = sqlite3_step(st);
        sqlite3_finalize(st);
        if (rc == SQLITE_ROW) {
            QGP_LOG_ERROR(LOG_TAG, "%s", "this database already carries a "
                          "committed genesis manifest — the cometbft "
                          "genesis is not idempotent and will not re-apply "
                          "it (fail closed)");
            return -1;
        }
        if (rc != SQLITE_DONE) return -1;
    }
    /* And no block may exist yet. */
    {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(w->db, "SELECT COUNT(*) FROM v2_blocks",
                               -1, &st, NULL) != SQLITE_OK)
            return -1;
        int rc = sqlite3_step(st);
        sqlite3_int64 n = (rc == SQLITE_ROW) ? sqlite3_column_int64(st, 0)
                                             : -1;
        sqlite3_finalize(st);
        if (rc != SQLITE_ROW || n != 0) {
            QGP_LOG_ERROR(LOG_TAG, "v2_blocks holds %lld rows before a "
                          "cometbft genesis — refusing", (long long)n);
            return -1;
        }
    }

    /* A chain born at a generation with keyed tries (mainnet genesis, plan
     * D8 step 9): the capture gates must already read what that generation
     * judges blocks by — all set for generation 8 — and the schema must be
     * the shape that generation's legs need. Read-only; below generation 6
     * there is nothing to read and this branch does not exist. */
    if (birth_generation >= NODUS_RT_GEN_TRIE) {
#ifdef NODUS_EVM_ENABLED
        if (nodus_witness_v2_trie_gate_check(w, birth_generation) != 0) {
            QGP_LOG_ERROR(LOG_TAG, "cometbft genesis at generation %u: the "
                          "capture gates or the trie shape do not match it "
                          "— refusing", (unsigned)birth_generation);
            return -1;
        }
#else
        QGP_LOG_ERROR(LOG_TAG, "cometbft genesis at generation %u needs the "
                      "keyed tries, which this build (without "
                      "NODUS_EVM_ENABLED) does not carry",
                      (unsigned)birth_generation);
        return -1;
#endif
    }

    if (exec_sql(w, "BEGIN IMMEDIATE") != 0) return -1;
    int ok = 0;
    dna_v2_domain_head_t *heads = NULL;
    uint8_t global_root[64];
    memset(global_root, 0, sizeof(global_root));
    do {
        /* :699 — the registry with REAL payload-root manifests. A chain
         * BORN at a later generation writes that generation's records
         * (the same seed the late-born derivation ran, so a re-run here
         * is the idempotent no-op). */
        if (nodus_witness_domreg_init_genesis_gen(w, birth_generation) != 0)
            break;

        /* :710-713 — the canonical genesis manifest at seq 0, height 0,
         * committed BEFORE the root computation. Non-circular for the
         * same reason stated there. */
        if (nodus_witness_v2_manifest_commit(w, manifest_bytes,
                                             manifest_len, 0, 0) != 0)
            break;

        /* :722-759 — one canonical activation head per ACTIVE domain,
         * built by the ONE activation constructor. An allocation failure
         * here is a NODE-LOCAL FAULT and is reported as one, never
         * folded into the generic refusal below (the rule this file
         * states at :724-732). */
        /* From the ROOTS generation the SYSTEM state root commits the
         * balance copy ("NDS.SYS.v6" and later compose bcopy_root), so a
         * chain BORN there must have copy(0) in place BEFORE the
         * activation heads read the SYSTEM root — written after, the
         * block-1 recomputation moved the root and the untouched-domain
         * guard refused block 1. Generation 1 keeps its order (its
         * composition has no such leg; written below, after every root). */
        if (birth_generation >= NODUS_RT_GEN_ROOTS &&
            nodus_witness_v2_balance_copy_write_gen(w, 0, birth_generation)
                != 0) {
            (void)exec_sql(w, "ROLLBACK");
            free(heads);
            return NODUS_V2_INTERNAL_FAULT;
        }

        dom_ctx_t *doms = calloc(MAX_DOMS, sizeof(*doms));
        if (!doms) {
            (void)exec_sql(w, "ROLLBACK");
            free(heads);
            return NODUS_V2_INTERNAL_FAULT;
        }
        size_t n_dom = 0;
        if (doms_load(w, doms, &n_dom, /*strict_active=*/0) != 0) {
            doms_free(doms);
            break;
        }
        if (n_dom < 1 || doms[0].domain_id != DNA_DOMAIN_SYSTEM ||
            doms[0].status != DNA_DOMST_ACTIVE) {
            doms_free(doms);                 /* ACTIVE SYSTEM is mandatory    */
            break;
        }
        heads = calloc(n_dom, sizeof(*heads));
        if (!heads) {
            doms_free(doms);
            (void)exec_sql(w, "ROLLBACK");
            return NODUS_V2_INTERNAL_FAULT;
        }

        /* HF-7 P1c-1: the genesis generation decides the composition the
         * same way phase 13 does (doms_roots_on — doms[0] is SYSTEM,
         * checked above).
         * A birth-1 registry genesis gives 0 and the
         * generation-1 bytes; a birth generation >= ROOTS (version 7)
         * activates every head with the sentinel column and composes
         * DomainHead v2 + GLOBAL v2 over the (empty) replay relation. */
        const int roots_v2 = doms_roots_on(doms, n_dom);
        uint8_t (*gluh)[64] = calloc(n_dom, sizeof(*gluh));
        if (!gluh) {
            doms_free(doms);
            (void)exec_sql(w, "ROLLBACK");
            free(heads);
            return NODUS_V2_INTERNAL_FAULT;
        }
        int all_ok = 1;
        size_t n_heads = 0;
        for (size_t i = 0; i < n_dom; i++) {
            if (doms[i].status != DNA_DOMST_ACTIVE) continue;
            if (doms[i].has_head) { all_ok = 0; break; }   /* impossible
                                         * pre-genesis — fail closed     */
            if (head_activate(w, &doms[i], 0, roots_v2) != 0) {
                all_ok = 0;
                break;
            }
            memcpy(gluh[n_heads], doms[i].luh, 64);
            heads[n_heads++] = doms[i].head;
        }
        if (!all_ok || n_heads == 0) {
            free(gluh);
            doms_free(doms);
            break;
        }

        /* :761-769 — the roots, over the heads just activated and in the
         * order they were activated (domain_id ASC, doms_load's ORDER
         * BY). This is the value that becomes the document's app_hash. */
        uint8_t domains_root[64];
        int crc = nodus_witness_global_compose(w, roots_v2, heads,
                                               (const uint8_t (*)[64])gluh,
                                               n_heads, domains_root,
                                               global_root);
        free(gluh);
        if (crc != 0) {
            doms_free(doms);
            break;
        }

        /* :816-857 — the committed-authority cross-check, verbatim in
         * intent: `vset_hash` is an ASSERTION, never a source. When a
         * genesis snapshot is already committed (the ordinary case: the
         * builder seeds epoch 0 before genesis) the parameter MUST equal
         * it; when none is committed there is nothing to check against
         * and the parameter stands, which is an honestly labelled
         * bootstrap gap rather than a silent one. A hash failure
         * allocates, so it is a NODE-LOCAL FAULT, not a judgement. */
        {
            dna_vset_snapshot_t *gsnap = NULL;
            uint32_t gn = 0, gq = 0;
            int garc = nodus_witness_v2_epoch_authority_for_height(
                           w, 0, &gsnap, &gn, &gq);
            if (garc == 0 && gsnap) {
                uint8_t committed_vsh[DNA_VSET_HASH_LEN];
                /* generation 1 keeps the call it always made; a chain born
                 * later committed a ruleset-2 snapshot, which only the
                 * ruleset-explicit variant hashes */
                int ghrc = birth_generation == NODUS_RT_GEN_1
                    ? dna_vset_hash(gsnap, committed_vsh)
                    : dna_vset_hash_ex(gsnap, DNA_VSET_RULESET_TOPN_V2,
                                       committed_vsh);
                dna_vset_free(&gsnap);
                if (ghrc != 0) {
                    doms_free(doms);
                    (void)exec_sql(w, "ROLLBACK");
                    free(heads);
                    return NODUS_V2_INTERNAL_FAULT;
                }
                if (memcmp(committed_vsh, vset_hash,
                           DNA_VSET_HASH_LEN) != 0) {
                    doms_free(doms);
                    break;      /* genesis named a foreign validator set */
                }
            } else {
                dna_vset_free(&gsnap);
                if (garc < 0) { doms_free(doms); break; }   /* read fault */
            }
        }

        doms_free(doms);

        /* NO v2_blocks INSERT. D-19 rev 6 withdrew the genesis block;
         * the height-0 root-history rows were already written by
         * head_activate — the ONE canonical activation path — so the
         * ledger's committed state is complete without it. */

        /* :906 — the conservation invariant must balance before this
         * genesis is allowed to exist. */
        if (nodus_witness_v2_supply_check(w) != 0) break;

        /* tokenomics-v3 P2 (P2-5) — the epoch-0 frozen balance copy: the
         * balances the first epoch starts from, read by the first
         * boundary's reward distribution (nodus_witness_v2_econ.c). Out
         * of every root, so written after every root above; written by
         * THE ENGINE, so every path that commits a genesis produces the
         * same rows. A write failure is a NODE-LOCAL FAULT. A
         * joiner reaches this same function (nodus_witness_v2_bundle.c)
         * over the bundle's validators/delegations, so it writes the
         * byte-identical rows the builder wrote. */
        if (birth_generation < NODUS_RT_GEN_ROOTS &&
            nodus_witness_v2_balance_copy_write_gen(w, 0, birth_generation)
                != 0) {
            (void)exec_sql(w, "ROLLBACK");
            free(heads);
            return NODUS_V2_INTERNAL_FAULT;
        }
        /* A chain born with keyed tries: nothing this transaction wrote
         * may have reached a leg table after its gate was set (the
         * triggers would have left a dirty key — then the first flush
         * would apply a key no block changed). */
#ifdef NODUS_EVM_ENABLED
        if (birth_generation >= NODUS_RT_GEN_TRIE) {
            int64_t dirty = -1;
            if (nodus_witness_v2_trie_dirty_count(w, &dirty) != 0 ||
                dirty != 0) {
                QGP_LOG_ERROR(LOG_TAG, "cometbft genesis at generation %u "
                              "left %lld dirty trie key(s) (or the count "
                              "is unreadable) — refusing",
                              (unsigned)birth_generation, (long long)dirty);
                break;
            }
        }
#endif
        ok = 1;
    } while (0);
    free(heads);

    if (!ok) { (void)exec_sql(w, "ROLLBACK"); return -1; }
    if (exec_sql(w, "COMMIT") != 0) {
        (void)exec_sql(w, "ROLLBACK");
        return -1;
    }
    memcpy(out_global_root, global_root, 64);
    return 0;
}
