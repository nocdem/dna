/**
 * Nodus — HF-10 WP3: the penalty (slashing) state machine.
 *
 * Contract, generation gate, fault classes and every plan anchor:
 * nodus_witness_v2_slash.h. Reference logic: consensus-specs v1.6.1
 * phase0 slash_validator / decrease_balance, electra process_slashings
 * (pinned paths in the header).
 *
 * Copyright (c) 2026 nocdem — SPDX-License-Identifier: Apache-2.0
 */

#include "witness/nodus_witness_v2_slash.h"
#include "witness/nodus_witness_v2_epoch.h"
#include "witness/nodus_witness_validator.h"
#include "witness/nodus_witness_db.h"        /* nodus_witness_supply_get  */

#include "dnac/validator.h"                  /* DNAC_VALIDATOR_*          */
#include "dnac/vset_wire.h"                  /* dna_vset_snapshot_t       */
#include "dnac/valbind_wire.h"               /* dna_validator_id_migrated */
#include "dnac/cmt_vote.h"                   /* cmt_pubkey_address        */
#include "dnac/res_meter.h"                  /* dna_ck_add_u64 / _mul_    */
#include "crypto/utils/qgp_log.h"

#include <sqlite3.h>
#include <stdlib.h>
#include <string.h>

#define LOG_TAG "W_V2SLASH"

_Static_assert(CMT_PB_PUBKEY_LEN == DNA_VSET_PUBKEY_LEN,
               "a snapshot entry's key is the key cmt_pubkey_address hashes");
_Static_assert(DNA_VALBIND_CHAIN_LEN == DNA_CHAIN_ID_LEN,
               "the chain id the migrated validator_id derivation takes");

/* ── pure arithmetic (plan §6.4) ───────────────────────────────────────── */

int nodus_v2_slash_q(int64_t power, int64_t total_power, uint64_t *q_out) {
    if (!q_out || power < 0 || total_power <= 0) return -1;
    /* V < 2^63, S = 2^32: the product is below 2^95. */
    const unsigned __int128 num =
        (unsigned __int128)(uint64_t)power * NODUS_V2_SLASH_SCALE;
    const unsigned __int128 q = num / (uint64_t)total_power;
    /* Plan §6.4 as approved: no cap. q above u64 needs V / T >= 2^32,
     * which no chain state reaches (T >= one self stake = 10^7 whole
     * units, V < 2^63 / 10^8); such an input is malformed. */
    if (q > (unsigned __int128)UINT64_MAX) return -1;
    *q_out = (uint64_t)q;
    return 0;
}

int nodus_v2_slash_cut(uint64_t bond, uint64_t q_sum, uint64_t *cut_out) {
    if (!cut_out) return -1;
    /* min(3 · Q, S): a product that overflows u64 is above S, so the
     * minimum is S — the saturation, not an error. */
    uint64_t f;
    if (dna_ck_mul_u64(q_sum, NODUS_V2_SLASH_CORR_MULT, &f) != 0 ||
        f > NODUS_V2_SLASH_SCALE)
        f = NODUS_V2_SLASH_SCALE;
    const uint64_t base = bond / NODUS_V2_SLASH_BASE_DEN;
    /* corr = floor(B · f / S), 128-bit intermediate (B < 2^64, f <= 2^32). */
    const uint64_t corr = (uint64_t)(((unsigned __int128)bond * f) /
                                     NODUS_V2_SLASH_SCALE);
    uint64_t sum;
    if (dna_ck_add_u64(base, corr, &sum) != 0) return -1;
    *cut_out = sum < bond ? sum : bond;           /* decrease_balance :1190 */
    return 0;
}

int nodus_v2_slash_cut_boundary(uint64_t b, uint64_t *x_out) {
    if (!x_out) return -1;
    const uint64_t E = (uint64_t)DNAC_EPOCH_LENGTH;
    const uint64_t k = b / E + 1;            /* the first boundary > b     */
    if (k > (uint64_t)INT64_MAX / E) return -1;   /* stored as an INTEGER  */
    *x_out = k * E;
    return 0;
}

/* ── phase 6d' helpers ─────────────────────────────────────────────────── */

/* The offender in ONE rooted snapshot: the snapshot of the epoch containing
 * m - 2 (plan §5.3: the CometBFT set changes two heights after the boundary
 * block that announces it; heights below 2 use epoch 0).
 * @return 1 exactly one entry matches (validator_id written), 0 no entry,
 *         -2 fault: the snapshot is absent / unreadable, or two entries
 *         carry one address (a broken invariant, never a verdict). */
static int slash_find_in_snapshot(nodus_witness_t *w,
                                  const uint8_t chain_id[DNA_CHAIN_ID_LEN],
                                  const uint8_t addr[32], int64_t m,
                                  uint8_t vid_out[64]) {
    const uint64_t key = m >= 2 ? (uint64_t)(m - 2) : 0;
    dna_vset_snapshot_t *snap = NULL;
    int arc = nodus_witness_v2_epoch_authority_for_height(w, key, &snap,
                                                          NULL, NULL);
    if (arc != 0 || !snap) {
        QGP_LOG_ERROR(LOG_TAG, "offender resolution at height %lld: the "
                      "snapshot of the epoch holding height %llu is %s "
                      "(rc=%d) — a node fault",
                      (long long)m, (unsigned long long)key,
                      arc == 1 ? "absent" : "unreadable", arc);
        return -2;
    }
    int found = 0, ret = -2;
    for (size_t j = 0; j < (size_t)snap->active_count; j++) {
        uint8_t a[CMT_ADDRESS_SIZE];
        if (cmt_pubkey_address(snap->entries[j].pubkey, a) != CMT_OK) {
            QGP_LOG_ERROR(LOG_TAG, "%s", "offender resolution: the address "
                          "of a snapshot entry did not derive");
            goto done;
        }
        if (memcmp(a, addr, 32) != 0) continue;
        if (++found > 1) {
            QGP_LOG_ERROR(LOG_TAG, "%s", "offender resolution: two entries "
                          "of one snapshot carry the offender's address — "
                          "a broken invariant");
            goto done;
        }
        if (snap->selection_ruleset == DNA_VSET_RULESET_TOPN_V2) {
            memcpy(vid_out, snap->entries[j].validator_id, 64);
        } else if (snap->selection_ruleset == DNA_VSET_RULESET_TOPN_V1) {
            /* a pre-HF-6 snapshot names no validator_id: the migrated one,
             * exactly v2ep_member_in_snapshot's bridge */
            if (dna_validator_id_migrated(vid_out, chain_id,
                                          snap->entries[j].pubkey) != 0) {
                QGP_LOG_ERROR(LOG_TAG, "%s", "offender resolution: the "
                              "migrated validator_id did not derive");
                goto done;
            }
        } else {
            QGP_LOG_ERROR(LOG_TAG, "offender resolution: snapshot ruleset "
                          "%u is not one this build reads",
                          (unsigned)snap->selection_ruleset);
            goto done;
        }
    }
    ret = found;
done:
    dna_vset_free(&snap);
    return ret;
}

static int slash_record_exists(nodus_witness_t *w, const uint8_t vid[64]) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "SELECT 1 FROM v2_slash_record WHERE validator_id = ?1", -1, &st,
            NULL) != SQLITE_OK) {
        QGP_LOG_ERROR(LOG_TAG, "record lookup prepare failed: %s",
                      sqlite3_errmsg(w->db));
        return -2;
    }
    sqlite3_bind_blob(st, 1, vid, 64, SQLITE_STATIC);
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    if (rc == SQLITE_ROW) return 1;
    return rc == SQLITE_DONE ? 0 : -2;
}

int nodus_witness_v2_slash_record_block(
        nodus_witness_t *w, uint64_t block_height,
        const uint8_t chain_id[DNA_CHAIN_ID_LEN],
        const nodus_v2_misbehavior_t *mis, size_t n_mis,
        const nodus_v2_evidence_item_t *items, size_t n_items,
        uint32_t *n_rows_out) {
    if (!w || !w->db || !chain_id || !n_rows_out ||
        (n_mis && !mis) || (n_items && !items))
        return -2;
    *n_rows_out = 0;
    if (block_height > (uint64_t)INT64_MAX) return -2;

    nodus_v2_validator_row_t *row = NULL;
    uint64_t x = 0;
    if (n_mis) {
        if (nodus_v2_slash_cut_boundary(block_height, &x) != 0) return -2;
        row = calloc(1, sizeof(*row));
        if (!row) return -2;
    }
    int ret = -2;

    for (size_t i = 0; i < n_mis; i++) {
        const nodus_v2_misbehavior_t *m = &mis[i];
        uint64_t q = 0;
        uint8_t  vid[64];

        if ((m->type != NODUS_V2_SLASH_KIND_DVE &&
             m->type != NODUS_V2_SLASH_KIND_LCA) ||
            m->address_len != 32 || m->height < 0 ||
            m->conflicting_height < 0 ||
            nodus_v2_slash_q(m->power, m->total_voting_power, &q) != 0) {
            QGP_LOG_ERROR(LOG_TAG, "misbehavior %zu of block %llu is "
                          "malformed (type %u, address_len %zu, height "
                          "%lld, power %lld / %lld) — a node fault",
                          i, (unsigned long long)block_height,
                          (unsigned)m->type, m->address_len,
                          (long long)m->height, (long long)m->power,
                          (long long)m->total_voting_power);
            goto done;
        }

        /* Address → validator_id from rooted state only (S3, S4). */
        int rc = slash_find_in_snapshot(w, chain_id, m->address, m->height,
                                        vid);
        if (rc < 0) goto done;
        if (rc == 0 && m->type == NODUS_V2_SLASH_KIND_LCA &&
            m->conflicting_height > 0 &&
            m->conflicting_height != m->height) {
            /* P-4 option 1: not in the common-height snapshot, then the
             * conflicting-height one (an offender that joined between the
             * two heights) */
            rc = slash_find_in_snapshot(w, chain_id, m->address,
                                        m->conflicting_height, vid);
            if (rc < 0) goto done;
        }
        if (rc == 0) {
            QGP_LOG_ERROR(LOG_TAG, "misbehavior %zu of block %llu: no "
                          "snapshot entry carries the offender's address — "
                          "the evidence was verified against a set built "
                          "from these snapshots, so this is a broken "
                          "invariant, a node fault",
                          i, (unsigned long long)block_height);
            goto done;
        }
        if (nodus_validator_v2_get(w, vid, row) != 0) {
            QGP_LOG_ERROR(LOG_TAG, "misbehavior %zu of block %llu: the "
                          "resolved validator_id has no readable validators "
                          "row — a node fault", i,
                          (unsigned long long)block_height);
            goto done;
        }

        /* Once per validator (P-4): a later item for the same validator,
         * in this block or an earlier one, changes nothing. */
        int ex = slash_record_exists(w, vid);
        if (ex < 0) goto done;
        if (ex) continue;

        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(w->db,
                "INSERT INTO v2_slash_record (validator_id, kind, "
                "infraction_height, evidence_block, cut_boundary, q, "
                "status, cut_source, cut_amount) "
                "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0)", -1, &st, NULL)
            != SQLITE_OK) {
            QGP_LOG_ERROR(LOG_TAG, "record insert prepare failed: %s",
                          sqlite3_errmsg(w->db));
            goto done;
        }
        sqlite3_bind_blob(st, 1, vid, 64, SQLITE_STATIC);
        sqlite3_bind_int(st, 2, (int)m->type);
        sqlite3_bind_int64(st, 3, (sqlite3_int64)m->height);
        sqlite3_bind_int64(st, 4, (sqlite3_int64)block_height);
        sqlite3_bind_int64(st, 5, (sqlite3_int64)x);
        sqlite3_bind_int64(st, 6, (sqlite3_int64)q);
        sqlite3_bind_int(st, 7, NODUS_V2_SLASH_ST_RECORDED);
        sqlite3_bind_int(st, 8, NODUS_V2_SLASH_SRC_NONE);
        rc = sqlite3_step(st);
        sqlite3_finalize(st);
        if (rc != SQLITE_DONE || sqlite3_changes(w->db) != 1) {
            QGP_LOG_ERROR(LOG_TAG, "record insert failed (rc=%d): %s", rc,
                          sqlite3_errmsg(w->db));
            goto done;
        }
        (*n_rows_out)++;
    }

    /* One committed-evidence row per item, carrying the evidence's own
     * height (plan §5.5). Plain INSERT: a clash means check_evidence
     * accepted what the rooted set already holds. */
    for (size_t i = 0; i < n_items; i++) {
        if (items[i].height < 0) {
            QGP_LOG_ERROR(LOG_TAG, "evidence item %zu of block %llu has a "
                          "negative height — a node fault", i,
                          (unsigned long long)block_height);
            goto done;
        }
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(w->db,
                "INSERT INTO v2_evidence_committed (hash, height) "
                "VALUES (?1, ?2)", -1, &st, NULL) != SQLITE_OK) {
            QGP_LOG_ERROR(LOG_TAG, "evidence insert prepare failed: %s",
                          sqlite3_errmsg(w->db));
            goto done;
        }
        sqlite3_bind_blob(st, 1, items[i].hash, 64, SQLITE_STATIC);
        sqlite3_bind_int64(st, 2, (sqlite3_int64)items[i].height);
        int rc = sqlite3_step(st);
        sqlite3_finalize(st);
        if (rc != SQLITE_DONE || sqlite3_changes(w->db) != 1) {
            QGP_LOG_ERROR(LOG_TAG, "evidence insert failed (rc=%d): %s", rc,
                          sqlite3_errmsg(w->db));
            goto done;
        }
        (*n_rows_out)++;
    }
    ret = 0;
done:
    free(row);
    return ret;
}

/* ── step 1d ───────────────────────────────────────────────────────────── */

typedef struct {
    uint8_t  vid[64];
    uint64_t infraction_height;
} slash_due_t;

/* Q_X: Σ q over records with cut_boundary in [X - (W-1)·E, X], each
 * validator once (the primary key), validator_id ASC, checked adds. */
static int slash_window_q(nodus_witness_t *w, uint64_t x, uint64_t *q_out) {
    const uint64_t E = (uint64_t)DNAC_EPOCH_LENGTH;
    const uint64_t span = (NODUS_V2_SLASH_WINDOW_EPOCHS - 1) * E;
    const uint64_t lo = x >= span ? x - span : 0;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "SELECT q FROM v2_slash_record WHERE cut_boundary >= ?1 AND "
            "cut_boundary <= ?2 ORDER BY validator_id ASC", -1, &st, NULL)
        != SQLITE_OK) {
        QGP_LOG_ERROR(LOG_TAG, "window prepare failed: %s",
                      sqlite3_errmsg(w->db));
        return -2;
    }
    sqlite3_bind_int64(st, 1, (sqlite3_int64)lo);
    sqlite3_bind_int64(st, 2, (sqlite3_int64)x);
    uint64_t sum = 0;
    int rc;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        if (dna_ck_add_u64(sum, (uint64_t)sqlite3_column_int64(st, 0),
                           &sum) != 0) {
            sqlite3_finalize(st);
            QGP_LOG_ERROR(LOG_TAG, "%s", "the correlation sum overflows");
            return -2;
        }
    }
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE) return -2;
    *q_out = sum;
    return 0;
}

static int slash_collect_due(nodus_witness_t *w, uint64_t x,
                             slash_due_t **out, size_t *n_out) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "SELECT validator_id, infraction_height FROM v2_slash_record "
            "WHERE cut_boundary = ?1 AND status = ?2 "
            "ORDER BY validator_id ASC", -1, &st, NULL) != SQLITE_OK) {
        QGP_LOG_ERROR(LOG_TAG, "due prepare failed: %s",
                      sqlite3_errmsg(w->db));
        return -2;
    }
    sqlite3_bind_int64(st, 1, (sqlite3_int64)x);
    sqlite3_bind_int(st, 2, NODUS_V2_SLASH_ST_RECORDED);
    slash_due_t *a = NULL;
    size_t n = 0, cap = 0;
    int rc;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        const void *v = sqlite3_column_blob(st, 0);
        if (!v || sqlite3_column_bytes(st, 0) != 64) {
            sqlite3_finalize(st);
            free(a);
            return -2;
        }
        if (n == cap) {
            size_t nc = cap ? cap * 2 : 8;
            slash_due_t *na = realloc(a, nc * sizeof(*a));
            if (!na) {
                sqlite3_finalize(st);
                free(a);
                return -2;
            }
            a = na;
            cap = nc;
        }
        memcpy(a[n].vid, v, 64);
        a[n].infraction_height = (uint64_t)sqlite3_column_int64(st, 1);
        n++;
    }
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE) {
        free(a);
        return -2;
    }
    *out = a;
    *n_out = n;
    return 0;
}

/* The UNSTAKED offender's bond coin (plan §6.6, P-18): the graduation at
 * boundary Hg released it under grad_id(chain, Hg, key). Hg is a boundary in
 * [ceil((h_e - 1) / E) · E, X - E] (chain step 1 of plan §6.5: h_e - 1 <=
 * m - 1 <= H_grad <= X - E), at most NODUS_V2_SLASH_COIN_PROBE_MAX of them;
 * each is probed in ascending order. At most one can exist (a validator
 * graduates once). @return 0 found (*nul, *amount), -2 absent (a broken
 * invariant: CORE executors refuse a locked input, so the coin cannot have
 * been spent or deleted before X) or more than one. */
static int slash_find_bond_coin(nodus_witness_t *w,
                                const uint8_t chain_id[DNA_CHAIN_ID_LEN],
                                const uint8_t pubkey[DNAC_PUBKEY_SIZE],
                                uint64_t infraction_height, uint64_t x,
                                uint8_t nul_out[64], uint64_t *amount_out) {
    const uint64_t E = (uint64_t)DNAC_EPOCH_LENGTH;
    uint64_t lo = infraction_height >= 1
                      ? ((infraction_height - 1 + E - 1) / E) * E : 0;
    if (lo < E) lo = E;                       /* boundary 0 is genesis     */
    if (x < E || x - E < lo) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "bond coin probe: no boundary lies in "
                      "the graduation interval — a broken invariant");
        return -2;
    }
    const uint64_t hi = x - E;
    if ((hi - lo) / E + 1 > NODUS_V2_SLASH_COIN_PROBE_MAX) {
        QGP_LOG_ERROR(LOG_TAG, "bond coin probe: the interval [%llu, %llu] "
                      "holds more than %llu boundaries — the evidence age "
                      "bound is broken", (unsigned long long)lo,
                      (unsigned long long)hi,
                      (unsigned long long)NODUS_V2_SLASH_COIN_PROBE_MAX);
        return -2;
    }
    int n_found = 0;
    for (uint64_t hg = lo; hg <= hi; hg += E) {
        uint8_t gid[64], nul[64];
        if (nodus_witness_v2_epoch_grad_id(chain_id, hg, pubkey, gid) != 0 ||
            nodus_witness_v2_epoch_grad_nullifier(gid, nul) != 0)
            return -2;
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(w->db,
                "SELECT amount FROM utxo_set WHERE nullifier = ?1", -1, &st,
                NULL) != SQLITE_OK)
            return -2;
        sqlite3_bind_blob(st, 1, nul, 64, SQLITE_STATIC);
        int rc = sqlite3_step(st);
        if (rc == SQLITE_ROW) {
            sqlite3_int64 a = sqlite3_column_int64(st, 0);
            if (a < 0) {
                sqlite3_finalize(st);
                return -2;
            }
            memcpy(nul_out, nul, 64);
            *amount_out = (uint64_t)a;
            n_found++;
        } else if (rc != SQLITE_DONE) {
            sqlite3_finalize(st);
            return -2;
        }
        sqlite3_finalize(st);
    }
    if (n_found != 1) {
        QGP_LOG_ERROR(LOG_TAG, "bond coin probe found %d coins — the "
                      "offender's still-locked bond coin must exist exactly "
                      "once, a node fault otherwise", n_found);
        return -2;
    }
    return 0;
}

static int slash_exec_coin(nodus_witness_t *w, const uint8_t nul[64],
                           uint64_t old_amount, uint64_t cut) {
    sqlite3_stmt *st = NULL;
    const int del = (cut == old_amount);
    if (sqlite3_prepare_v2(w->db, del
            ? "DELETE FROM utxo_set WHERE nullifier = ?1 AND amount = ?2"
            : "UPDATE utxo_set SET amount = amount - ?3 "
              "WHERE nullifier = ?1 AND amount = ?2", -1, &st, NULL)
        != SQLITE_OK)
        return -2;
    sqlite3_bind_blob(st, 1, nul, 64, SQLITE_STATIC);
    sqlite3_bind_int64(st, 2, (sqlite3_int64)old_amount);
    if (!del) sqlite3_bind_int64(st, 3, (sqlite3_int64)cut);
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    return (rc == SQLITE_DONE && sqlite3_changes(w->db) == 1) ? 0 : -2;
}

static int slash_mark_cut(nodus_witness_t *w, const uint8_t vid[64],
                          int source, uint64_t cut) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "UPDATE v2_slash_record SET status = ?2, cut_source = ?3, "
            "cut_amount = ?4 WHERE validator_id = ?1 AND status = ?5", -1,
            &st, NULL) != SQLITE_OK)
        return -2;
    sqlite3_bind_blob(st, 1, vid, 64, SQLITE_STATIC);
    sqlite3_bind_int(st, 2, NODUS_V2_SLASH_ST_CUT);
    sqlite3_bind_int(st, 3, source);
    sqlite3_bind_int64(st, 4, (sqlite3_int64)cut);
    sqlite3_bind_int(st, 5, NODUS_V2_SLASH_ST_RECORDED);
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    return (rc == SQLITE_DONE && sqlite3_changes(w->db) == 1) ? 0 : -2;
}

int nodus_witness_v2_slash_boundary(
        nodus_witness_t *w, uint64_t boundary_height,
        const uint8_t chain_id[DNA_CHAIN_ID_LEN],
        nodus_v2_slash_result_t *out) {
    if (!w || !w->db || !chain_id || !out) return -2;
    memset(out, 0, sizeof(*out));
    const uint64_t E = (uint64_t)DNAC_EPOCH_LENGTH;
    if (boundary_height == 0 || boundary_height % E != 0 ||
        boundary_height > (uint64_t)INT64_MAX)
        return -2;

    slash_due_t *due = NULL;
    size_t n_due = 0;
    nodus_v2_validator_row_t *row = NULL;
    int ret = -2;

    /* Q_X is computed ONCE, before any cut: the order of the cuts below
     * cannot change it. */
    uint64_t q_x = 0;
    if (slash_window_q(w, boundary_height, &q_x) != 0) return -2;
    if (slash_collect_due(w, boundary_height, &due, &n_due) != 0) return -2;
    if (n_due) {
        row = calloc(1, sizeof(*row));
        if (!row) goto done;
    }

    for (size_t i = 0; i < n_due; i++) {
        if (nodus_validator_v2_get(w, due[i].vid, row) != 0) {
            QGP_LOG_ERROR(LOG_TAG, "slash at boundary %llu: the offender's "
                          "validators row is unreadable — a node fault",
                          (unsigned long long)boundary_height);
            goto done;
        }
        const uint8_t status = row->rec.status;
        uint64_t cut = 0;
        int source;

        if (status == (uint8_t)DNAC_VALIDATOR_UNSTAKED) {
            /* R19: the still-locked bond coin is the offender's stake. */
            uint8_t  nul[64];
            uint64_t amount = 0;
            if (slash_find_bond_coin(w, chain_id, row->rec.pubkey,
                                     due[i].infraction_height,
                                     boundary_height, nul, &amount) != 0)
                goto done;
            if (nodus_v2_slash_cut(amount, q_x, &cut) != 0) goto done;
            if (cut > 0 && slash_exec_coin(w, nul, amount, cut) != 0) {
                QGP_LOG_ERROR(LOG_TAG, "%s", "the bond coin cut did not "
                              "land — a node fault");
                goto done;
            }
            source = NODUS_V2_SLASH_SRC_BOND_COIN;
        } else if (status == (uint8_t)DNAC_VALIDATOR_ACTIVE ||
                   status == (uint8_t)DNAC_VALIDATOR_ELIGIBLE ||
                   status == (uint8_t)DNAC_VALIDATOR_RETIRING ||
                   status == (uint8_t)DNAC_VALIDATOR_AUTO_RETIRED) {
            if (nodus_v2_slash_cut(row->rec.self_stake, q_x, &cut) != 0)
                goto done;
            row->rec.self_stake -= cut;               /* cut <= self_stake */
            const int leaves_set =
                status == (uint8_t)DNAC_VALIDATOR_ACTIVE ||
                status == (uint8_t)DNAC_VALIDATOR_ELIGIBLE;
            if (leaves_set)
                row->rec.status = (uint8_t)DNAC_VALIDATOR_AUTO_RETIRED;
            if (nodus_validator_v2_update(w, row) != 0) {
                QGP_LOG_ERROR(LOG_TAG, "%s", "the self-stake cut did not "
                              "land — a node fault");
                goto done;
            }
            /* active_count once, for the row that leaves the counted set;
             * a RETIRING row is decremented by its own graduation, an
             * AUTO_RETIRED one already left at Rule N (plan §6.3, P-6). */
            if (leaves_set && nodus_witness_v2_epoch_active_count_dec(w) != 0)
                goto done;
            if (leaves_set) out->n_retired++;
            source = NODUS_V2_SLASH_SRC_SELF_STAKE;
        } else {
            QGP_LOG_ERROR(LOG_TAG, "slash at boundary %llu: the offender's "
                          "row carries status %u — a node fault",
                          (unsigned long long)boundary_height,
                          (unsigned)status);
            goto done;
        }
        if (slash_mark_cut(w, due[i].vid, source, cut) != 0) {
            QGP_LOG_ERROR(LOG_TAG, "%s", "the record's cut mark did not "
                          "land — a node fault");
            goto done;
        }
        if (dna_ck_add_u64(out->cut_total, cut, &out->cut_total) != 0)
            goto done;
        out->n_cut++;
    }

    /* reward_pool += Σ cut: an absolute write bound to the value this
     * transaction observed (the distribution's discipline, v2_econ.c). */
    if (out->cut_total > 0) {
        nodus_witness_supply_t sup;
        memset(&sup, 0, sizeof(sup));
        uint64_t np;
        if (nodus_witness_supply_get(w, &sup) != 0 ||
            dna_ck_add_u64(sup.reward_pool, out->cut_total, &np) != 0 ||
            np > (uint64_t)INT64_MAX) {
            QGP_LOG_ERROR(LOG_TAG, "%s", "slash: the reward pool is "
                          "unreadable or cannot absorb the cut");
            goto done;
        }
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(w->db,
                "UPDATE supply_tracking SET reward_pool = ?1 "
                "WHERE id = 1 AND reward_pool = ?2", -1, &st, NULL)
            != SQLITE_OK)
            goto done;
        sqlite3_bind_int64(st, 1, (sqlite3_int64)np);
        sqlite3_bind_int64(st, 2, (sqlite3_int64)sup.reward_pool);
        int rc = sqlite3_step(st);
        sqlite3_finalize(st);
        if (rc != SQLITE_DONE || sqlite3_changes(w->db) != 1) {
            QGP_LOG_ERROR(LOG_TAG, "%s", "slash: the pool credit did not "
                          "land — a node fault");
            goto done;
        }
    }

    /* The committed-evidence prune (plan §5.5): evidence older than N is
     * expired on every node, so no later block needs its marker. */
    if (boundary_height - 1 > NODUS_V2_SLASH_MAX_AGE_BLOCKS) {
        const uint64_t below = boundary_height - 1 -
                               NODUS_V2_SLASH_MAX_AGE_BLOCKS;
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(w->db,
                "DELETE FROM v2_evidence_committed WHERE height < ?1", -1,
                &st, NULL) != SQLITE_OK)
            goto done;
        sqlite3_bind_int64(st, 1, (sqlite3_int64)below);
        int rc = sqlite3_step(st);
        const int ch = sqlite3_changes(w->db);
        sqlite3_finalize(st);
        if (rc != SQLITE_DONE) goto done;
        out->n_pruned = (uint64_t)ch;
    }
    ret = 0;
done:
    free(due);
    free(row);
    return ret;
}
