/**
 * @file nodus_witness_ss_evm.c
 * @brief State sync SS-4: EVM flat-table rebuild with root recomputation.
 *        Contract: nodus_witness_ss_evm.h.
 */

#include "witness/nodus_witness_ss_evm.h"
#include "witness/nodus_witness_rt_evm.h"

#include "evm/evm.h"                 /* EVM_MAX_CODE_SIZE */
#include "crypto/hash/keccak256.h"
#include "crypto/hash/qgp_sha3.h"
#include "crypto/utils/qgp_log.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LOG_TAG "W_SS_EVM"

static void det(char *d, size_t cap, const char *what) {
    if (d && cap) snprintf(d, cap, "EVM: %s", what);
}

static int q64(sqlite3 *db, const char *sql, int64_t *out) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return -1;
    int rc = sqlite3_step(st) == SQLITE_ROW ? 0 : -1;
    if (rc == 0) *out = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    return rc;
}

/* commit an in-memory trie and compare its root with `want` */
static int root_is(evm_trie_t *t, const uint8_t want[64]) {
    uint8_t root[64];
    if (evm_trie_commit(t, root) != 0) return -1;
    return memcmp(root, want, 64) == 0 ? 1 : 0;
}

int nodus_ss_evm_rebuild(nodus_witness_t *R, char *detail, size_t cap) {
    if (!R || !R->db) return -1;
    sqlite3 *db = R->db;
    int64_t n_acct = 0, n_slot = 0, n_code = 0, n_tkt = 0, n_meta = 0;
    if (q64(db, "SELECT COUNT(*) FROM evm_accounts", &n_acct) != 0 ||
        q64(db, "SELECT COUNT(*) FROM evm_slots", &n_slot) != 0 ||
        q64(db, "SELECT COUNT(*) FROM evm_code", &n_code) != 0 ||
        q64(db, "SELECT COUNT(*) FROM evm_tickets", &n_tkt) != 0 ||
        q64(db, "SELECT COUNT(*) FROM evm_meta", &n_meta) != 0) return -1;
    if (n_meta == 0) {
        if (n_acct || n_slot || n_code || n_tkt) {
            det(detail, cap, "flat rows without an evm_meta row");
            return 1;
        }
        return 0;                                  /* EVM not activated */
    }
    /* the class-C targets start empty (they are never shipped) */
    int64_t n_nodes = 0, n_refs = 0;
    if (q64(db, "SELECT COUNT(*) FROM evm_trie_nodes", &n_nodes) != 0 ||
        q64(db, "SELECT COUNT(*) FROM evm_code_refs", &n_refs) != 0) return -1;
    if (n_nodes || n_refs) {
        QGP_LOG_ERROR(LOG_TAG, "the rebuild targets are not empty: not a "
                      "restore target");
        return -1;
    }

    uint8_t acct_root_want[64], tkt_root_want[64];
    {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(db, "SELECT account_trie_root, tickets_root "
                "FROM evm_meta WHERE id = 1", -1, &st, NULL) != SQLITE_OK)
            return -1;
        if (sqlite3_step(st) != SQLITE_ROW ||
            sqlite3_column_bytes(st, 0) != 64 ||
            sqlite3_column_bytes(st, 1) != 64) {
            sqlite3_finalize(st);
            det(detail, cap, "evm_meta roots malformed");
            return 1;
        }
        memcpy(acct_root_want, sqlite3_column_blob(st, 0), 64);
        memcpy(tkt_root_want, sqlite3_column_blob(st, 1), 64);
        sqlite3_finalize(st);
    }

    evm_trie_store_t store;
    uint8_t empty[64];
    if (nodus_rt_evm_ss_trie_store(db, &store) != 0 ||
        evm_trie_empty_root(empty) != 0) return -1;

    evm_trie_t *at = NULL, *tt = NULL;
    sqlite3_stmt *sa = NULL, *ss = NULL, *stk = NULL;
    int ret = -1;
    if (evm_trie_open(&store, empty, &at) != 0) goto out;

    /* 1+2: storage tries per account, the account trie */
    if (sqlite3_prepare_v2(db, "SELECT addr, nonce, balance, code_hash, "
            "code_size, code_digest, storage_count, storage_root FROM "
            "evm_accounts ORDER BY addr ASC", -1, &sa, NULL) != SQLITE_OK ||
        sqlite3_prepare_v2(db, "SELECT addr, slot, value FROM evm_slots "
            "ORDER BY addr ASC, slot ASC", -1, &ss, NULL) != SQLITE_OK)
        goto out;
    int srow = sqlite3_step(ss);          /* the pending slot row */
    if (srow != SQLITE_ROW && srow != SQLITE_DONE) goto out;
    int arc;
    while ((arc = sqlite3_step(sa)) == SQLITE_ROW) {
        if (sqlite3_column_bytes(sa, 0) != 32 ||
            sqlite3_column_bytes(sa, 2) != 32 ||
            sqlite3_column_bytes(sa, 3) != 32 ||
            sqlite3_column_bytes(sa, 5) != 64 ||
            sqlite3_column_bytes(sa, 7) != 64) {
            det(detail, cap, "an account row is malformed");
            ret = 1;
            goto out;
        }
        const uint8_t *addr = sqlite3_column_blob(sa, 0);
        /* an orphan slot (addr below this account) has no account */
        if (srow == SQLITE_ROW &&
            (sqlite3_column_bytes(ss, 0) != 32 ||
             memcmp(sqlite3_column_blob(ss, 0), addr, 32) < 0)) {
            det(detail, cap, "a storage slot belongs to no account");
            ret = 1;
            goto out;
        }
        evm_trie_t *st = NULL;
        if (evm_trie_open(&store, empty, &st) != 0) goto out;
        int64_t slots = 0;
        int bad = 0;
        while (srow == SQLITE_ROW && sqlite3_column_bytes(ss, 0) == 32 &&
               memcmp(sqlite3_column_blob(ss, 0), addr, 32) == 0) {
            if (sqlite3_column_bytes(ss, 1) != 32 ||
                sqlite3_column_bytes(ss, 2) != 32) { bad = 1; break; }
            const uint8_t *slot = sqlite3_column_blob(ss, 1);
            const uint8_t *val = sqlite3_column_blob(ss, 2);
            static const uint8_t z32[32] = { 0 };
            if (memcmp(val, z32, 32) == 0) { bad = 1; break; }  /* zero = absent */
            evm_trie_rlp_buf b;
            memset(&b, 0, sizeof(b));
            int rc = nodus_rt_evm_ss_leaf_slot(val, &b);
            if (rc == 0) rc = evm_trie_set(st, slot, 32, b.p, b.len);
            evm_trie_rlp_buf_free(&b);
            if (rc != 0) { evm_trie_close(st); goto out; }
            slots++;
            srow = sqlite3_step(ss);
            if (srow != SQLITE_ROW && srow != SQLITE_DONE) {
                evm_trie_close(st);
                goto out;
            }
        }
        int sr = bad ? 0 : root_is(st, sqlite3_column_blob(sa, 7));
        evm_trie_close(st);
        if (sr < 0) goto out;
        if (bad || sr == 0 ||
            (uint64_t)slots != (uint64_t)sqlite3_column_int64(sa, 6)) {
            det(detail, cap, "an account's storage rows do not reproduce its "
                "storage_root / storage_count");
            ret = 1;
            goto out;
        }
        evm_trie_rlp_buf lb;
        memset(&lb, 0, sizeof(lb));
        sqlite3_int64 cs = sqlite3_column_int64(sa, 4);
        if (cs < 0 || cs > (sqlite3_int64)UINT32_MAX) {
            det(detail, cap, "an account's code_size is out of range");
            ret = 1;
            goto out;
        }
        int lr = nodus_rt_evm_ss_leaf_account(
            (uint64_t)sqlite3_column_int64(sa, 1), sqlite3_column_blob(sa, 2),
            sqlite3_column_blob(sa, 7), sqlite3_column_blob(sa, 3),
            (uint32_t)cs, sqlite3_column_blob(sa, 5),
            (uint64_t)sqlite3_column_int64(sa, 6), &lb);
        if (lr == 0) lr = evm_trie_set(at, addr, 32, lb.p, lb.len);
        evm_trie_rlp_buf_free(&lb);
        if (lr != 0) goto out;
    }
    if (arc != SQLITE_DONE) goto out;
    if (srow == SQLITE_ROW) {
        det(detail, cap, "a storage slot belongs to no account");
        ret = 1;
        goto out;
    }
    {
        int r = root_is(at, acct_root_want);
        if (r < 0) goto out;
        if (r == 0) {
            det(detail, cap, "the account trie rebuilt from the rows has "
                "another root than evm_meta.account_trie_root");
            ret = 1;
            goto out;
        }
    }

    /* 3: the tickets trie */
    if (evm_trie_open(&store, empty, &tt) != 0 ||
        sqlite3_prepare_v2(db, "SELECT ticket_id, amount_raw, dest_fp FROM "
            "evm_tickets ORDER BY ticket_id ASC", -1, &stk, NULL) != SQLITE_OK)
        goto out;
    int trc;
    while ((trc = sqlite3_step(stk)) == SQLITE_ROW) {
        sqlite3_int64 amount = sqlite3_column_int64(stk, 1);
        if (sqlite3_column_bytes(stk, 0) != 64 ||
            sqlite3_column_bytes(stk, 2) != 64 || amount <= 0) {
            det(detail, cap, "a ticket row is malformed");
            ret = 1;
            goto out;
        }
        evm_trie_rlp_buf b;
        memset(&b, 0, sizeof(b));
        int rc = nodus_rt_evm_ss_leaf_ticket((uint64_t)amount,
                                             sqlite3_column_blob(stk, 2), &b);
        if (rc == 0) rc = evm_trie_set(tt, sqlite3_column_blob(stk, 0), 64,
                                       b.p, b.len);
        evm_trie_rlp_buf_free(&b);
        if (rc != 0) goto out;
    }
    if (trc != SQLITE_DONE) goto out;
    {
        int r = root_is(tt, tkt_root_want);
        if (r < 0) goto out;
        if (r == 0) {
            det(detail, cap, "the tickets trie rebuilt from the rows has "
                "another root than evm_meta.tickets_root");
            ret = 1;
            goto out;
        }
    }
    sqlite3_finalize(sa); sa = NULL;
    sqlite3_finalize(ss); ss = NULL;
    sqlite3_finalize(stk); stk = NULL;

    /* 4: code, and evm_code_refs */
    {
        sqlite3_stmt *g = NULL, *ch = NULL, *ins = NULL;
        int rc2;
        int fail = -1;
        if (sqlite3_prepare_v2(db, "SELECT code_digest, MIN(code_hash), "
                "MAX(code_hash), MIN(code_size), MAX(code_size), COUNT(*) "
                "FROM evm_accounts WHERE code_size > 0 GROUP BY code_digest "
                "ORDER BY code_digest ASC", -1, &g, NULL) != SQLITE_OK ||
            sqlite3_prepare_v2(db, "SELECT chunk, bytes FROM evm_code WHERE "
                "digest = ?1 ORDER BY chunk ASC", -1, &ch, NULL) != SQLITE_OK ||
            sqlite3_prepare_v2(db, "INSERT INTO evm_code_refs (digest, refs, "
                "code_size) VALUES (?1, ?2, ?3)", -1, &ins, NULL) != SQLITE_OK)
            goto code_out;
        while ((rc2 = sqlite3_step(g)) == SQLITE_ROW) {
            sqlite3_int64 size = sqlite3_column_int64(g, 3);
            if (sqlite3_column_bytes(g, 0) != 64 ||
                sqlite3_column_bytes(g, 1) != 32 ||
                sqlite3_column_bytes(g, 2) != 32 ||
                memcmp(sqlite3_column_blob(g, 1), sqlite3_column_blob(g, 2),
                       32) != 0 ||
                size != sqlite3_column_int64(g, 4) || size <= 0 ||
                size > (sqlite3_int64)EVM_MAX_CODE_SIZE) {
                det(detail, cap, "accounts sharing a code digest disagree on "
                    "code_hash / code_size");
                fail = 1;
                goto code_out;
            }
            uint8_t *code = malloc((size_t)size);
            if (!code) goto code_out;
            sqlite3_reset(ch);
            sqlite3_bind_blob(ch, 1, sqlite3_column_blob(g, 0), 64,
                              SQLITE_STATIC);
            size_t off = 0;
            uint32_t idx = 0;
            int ok = 1, crc;
            while ((crc = sqlite3_step(ch)) == SQLITE_ROW) {
                size_t want = (size_t)size - off;
                if (want > NODUS_RT_EVM_CODE_CHUNK)
                    want = NODUS_RT_EVM_CODE_CHUNK;
                if (off >= (size_t)size ||
                    sqlite3_column_int64(ch, 0) != (sqlite3_int64)idx ||
                    (size_t)sqlite3_column_bytes(ch, 1) != want) { ok = 0; break; }
                memcpy(code + off, sqlite3_column_blob(ch, 1), want);
                off += want;
                idx++;
            }
            uint8_t d[64], k[32];
            ok = ok && crc == SQLITE_DONE && off == (size_t)size &&
                 qgp_sha3_512(code, off, d) == 0 &&
                 memcmp(d, sqlite3_column_blob(g, 0), 64) == 0 &&
                 keccak256(code, off, k) == 0 &&
                 memcmp(k, sqlite3_column_blob(g, 1), 32) == 0;
            free(code);
            if (!ok) {
                det(detail, cap, "stored code chunks do not hash to the "
                    "account's code_digest / code_hash");
                fail = 1;
                goto code_out;
            }
            sqlite3_reset(ins);
            sqlite3_bind_blob(ins, 1, sqlite3_column_blob(g, 0), 64,
                              SQLITE_STATIC);
            sqlite3_bind_int64(ins, 2, sqlite3_column_int64(g, 5));
            sqlite3_bind_int64(ins, 3, size);
            if (sqlite3_step(ins) != SQLITE_DONE) goto code_out;
        }
        if (rc2 != SQLITE_DONE) goto code_out;
        {
            int64_t orphan = -1;
            if (q64(db, "SELECT COUNT(*) FROM evm_code WHERE digest NOT IN "
                    "(SELECT code_digest FROM evm_accounts WHERE code_size > "
                    "0)", &orphan) != 0) goto code_out;
            if (orphan != 0) {
                det(detail, cap, "code chunks of a digest no account holds");
                fail = 1;
                goto code_out;
            }
        }
        fail = 0;
    code_out:
        if (g) sqlite3_finalize(g);
        if (ch) sqlite3_finalize(ch);
        if (ins) sqlite3_finalize(ins);
        if (fail != 0) { ret = fail; goto out; }
    }
    ret = 0;
out:
    if (sa) sqlite3_finalize(sa);
    if (ss) sqlite3_finalize(ss);
    if (stk) sqlite3_finalize(stk);
    if (at) evm_trie_close(at);
    if (tt) evm_trie_close(tt);
    return ret;
}
