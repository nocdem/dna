/**
 * @file nodus/tests/test_ss_evm.c
 * @brief State sync SS-4: the EVM flat-table rebuild with root recomputation
 *        (nodus_witness_ss_evm.h; plan docs/plans/approved/2026-12-10-
 *        statesync.md §3.2, §5.4 item 3 d / f, U-13, §6 T-NEG).
 *
 * ── WHAT IT PROVES ─────────────────────────────────────────────────────
 *  A schema-only restore database is filled with EVM flat rows by SQL:
 *  four accounts (two with storage, two sharing one 20 000-byte code of
 *  three chunks, one plain) and two tickets. The three expected roots
 *  (every storage root, the account trie, the tickets trie) are computed by
 *  the INDEPENDENT full-rebuild port (evm_trie_full_root, shared/evm/trie)
 *  over leaves from the engine's encoders - not by the incremental trie the
 *  rebuild under test uses - and written into evm_accounts.storage_root and
 *  evm_meta.
 *   RESTORE   nodus_ss_evm_rebuild = 0; evm_trie_nodes is filled; evm_code_
 *             refs holds one row (refs 2, size 20 000); the rebuilt account
 *             trie, reopened at evm_meta.account_trie_root from the node
 *             table and committed again, has the same root (the nodes are
 *             complete: later blocks open the tries at their committed
 *             roots); a second rebuild refuses (targets not empty: -1).
 *   NEGATIVE  each is a SEPARATE database and must return 1 (the rows
 *             disagree with the stored roots) with the stated reason: a slot
 *             value changed; an account nonce changed; a ticket amount
 *             changed; one code byte flipped; a slot of no account; a code
 *             chunk of a digest nobody holds; flat rows with no evm_meta.
 *   EMPTY     no evm_meta and no rows passes (EVM not activated).
 *
 * ── FLAGS vs ENVIRONMENT ───────────────────────────────────────────────
 *  Compile flag: NODUS_EVM_ENABLED (target registered only then). No
 *  environment, no fault injection.
 *
 * ── WHAT IT LEAVES BEHIND ──────────────────────────────────────────────
 *  /tmp/test_ss_residual_* restore directories, removed by fx_close.
 *
 * ── HOW IT CAN FALSELY PASS OR SKIP ────────────────────────────────────
 *  - The leaf encodings are the engine's own (shared by the oracle and the
 *    rebuild): a wrong ENCODING of the engine would not be caught here, only
 *    a difference between the incremental trie and the full-rebuild port.
 *    The encodings are pinned by test_v2_evm.c.
 *  - No chain is driven: a post-restore EVM transaction touching a
 *    pre-restore slot is NOT covered here (needs the EVM fixture of
 *    test_v2_evm.c; reported as open).
 *
 * Copyright (c) 2026 nocdem - SPDX-License-Identifier: Apache-2.0
 */

#define SS_STREAM_LIB 1
#include "test_ss_stream.c"

#include "witness/nodus_witness_ss_evm.h"
#include "witness/nodus_witness_ss_restore.h"
#include "evm/trie/evm_trie_full.h"
#include "crypto/hash/keccak256.h"

static int ev_bad;
#define ECHECK(c, ...) do { if (!(c)) { ev_bad++; \
    fprintf(stderr, "T-SSEVM FAIL line %d: ", __LINE__); \
    fprintf(stderr, __VA_ARGS__); fprintf(stderr, "\n"); } } while (0)

#define CODE_LEN 20000u

typedef enum {
    MUT_NONE = 0, MUT_SLOT, MUT_NONCE, MUT_TICKET, MUT_CODE, MUT_ORPHAN_SLOT,
    MUT_ORPHAN_CODE, MUT_NO_META
} mut_t;

static int ex(sqlite3 *db, const char *sql) {
    char *e = NULL;
    if (sqlite3_exec(db, sql, NULL, NULL, &e) != SQLITE_OK) {
        fprintf(stderr, "sql: %s (%s)\n", sql, e ? e : "?");
        sqlite3_free(e);
        return -1;
    }
    return 0;
}

static void addr_of(int i, uint8_t a[32]) {
    memset(a, 0, 32);
    a[0] = (uint8_t)(0x10 + i);
    a[31] = (uint8_t)i;
}

/* the independent oracle: a root over (key, rlp) pairs */
static int oracle_root(const uint8_t (*keys)[64], const size_t *klen,
                       evm_trie_rlp_buf *vals, size_t n, uint8_t root[64]) {
    evm_trie_full_kv kv[8];
    if (n > 8) return -1;
    for (size_t i = 0; i < n; i++) {
        kv[i].key = keys[i]; kv[i].key_len = klen[i];
        kv[i].val = vals[i].p; kv[i].val_len = vals[i].len;
    }
    return evm_trie_full_root(kv, n, 1, EVM_TRIE_FULL_SHA3_512, root);
}

/* fill R with the reference EVM state, then apply one mutation */
static int populate(fixture_t *R, mut_t m) {
    sqlite3 *db = R->w->db;
    uint8_t code[CODE_LEN], cdig[64], chash[32];
    for (unsigned i = 0; i < CODE_LEN; i++) code[i] = (uint8_t)(i * 7u + 3u);
    if (qgp_sha3_512(code, CODE_LEN, cdig) != 0 ||
        keccak256(code, CODE_LEN, chash) != 0) return -1;
    uint8_t edig[64], ehash[32];            /* the empty code */
    if (qgp_sha3_512((const uint8_t *)"", 0, edig) != 0 ||
        keccak256((const uint8_t *)"", 0, ehash) != 0) return -1;

    /* accounts: 0 two slots, 1 code + one slot, 2 plain, 3 code (shared) */
    struct { uint64_t nonce; int slots; int code; } acc[4] = {
        { 5, 2, 0 }, { 7, 1, 1 }, { 1, 0, 0 }, { 2, 0, 1 } };
    uint8_t stor_root[4][64];
    int64_t scount[4];
    uint8_t slotv[4][2][32], slotk[4][2][32];
    uint8_t acct_keys[4][64];
    size_t acct_klen[4];
    evm_trie_rlp_buf acct_vals[4];
    memset(acct_vals, 0, sizeof(acct_vals));
    uint8_t zero32[32] = { 0 };

    for (int a = 0; a < 4; a++) {
        uint8_t addr[32];
        addr_of(a, addr);
        uint8_t keys[2][64];
        size_t kl[2];
        evm_trie_rlp_buf vals[2];
        memset(vals, 0, sizeof(vals));
        for (int s = 0; s < acc[a].slots; s++) {
            memset(slotk[a][s], 0, 32);
            slotk[a][s][31] = (uint8_t)(s + 1);
            memset(slotv[a][s], 0, 32);
            slotv[a][s][30] = (uint8_t)(a + 1);
            slotv[a][s][31] = (uint8_t)(0x40 + s);
            memcpy(keys[s], slotk[a][s], 32);
            kl[s] = 32;
            if (nodus_rt_evm_ss_leaf_slot(slotv[a][s], &vals[s]) != 0)
                return -1;
        }
        if (acc[a].slots == 0) {
            if (evm_trie_empty_root(stor_root[a]) != 0) return -1;
        } else if (oracle_root((const uint8_t (*)[64])keys, kl, vals,
                               (size_t)acc[a].slots, stor_root[a]) != 0) {
            return -1;
        }
        for (int s = 0; s < acc[a].slots; s++) evm_trie_rlp_buf_free(&vals[s]);
        scount[a] = acc[a].slots;
        const uint8_t *dg = acc[a].code ? cdig : edig;
        const uint8_t *ch = acc[a].code ? chash : ehash;
        uint32_t cs = acc[a].code ? CODE_LEN : 0;
        uint8_t bal[32];
        memset(bal, 0, 32);
        bal[31] = (uint8_t)(a + 9);
        if (nodus_rt_evm_ss_leaf_account(acc[a].nonce, bal, stor_root[a], ch,
                                         cs, dg, (uint64_t)scount[a],
                                         &acct_vals[a]) != 0) return -1;
        memcpy(acct_keys[a], addr, 32);
        acct_klen[a] = 32;
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(db, "INSERT INTO evm_accounts (addr, nonce, "
                "balance, code_hash, code_size, code_digest, storage_count, "
                "storage_root) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)", -1, &st,
                NULL) != SQLITE_OK) return -1;
        sqlite3_bind_blob(st, 1, addr, 32, SQLITE_STATIC);
        sqlite3_bind_int64(st, 2, (sqlite3_int64)acc[a].nonce);
        sqlite3_bind_blob(st, 3, bal, 32, SQLITE_STATIC);
        sqlite3_bind_blob(st, 4, ch, 32, SQLITE_STATIC);
        sqlite3_bind_int64(st, 5, cs);
        sqlite3_bind_blob(st, 6, dg, 64, SQLITE_STATIC);
        sqlite3_bind_int64(st, 7, scount[a]);
        sqlite3_bind_blob(st, 8, stor_root[a], 64, SQLITE_STATIC);
        int rc = sqlite3_step(st);
        sqlite3_finalize(st);
        if (rc != SQLITE_DONE) return -1;
        for (int s = 0; s < acc[a].slots; s++) {
            if (sqlite3_prepare_v2(db, "INSERT INTO evm_slots (addr, slot, "
                    "value) VALUES (?1,?2,?3)", -1, &st, NULL) != SQLITE_OK)
                return -1;
            sqlite3_bind_blob(st, 1, addr, 32, SQLITE_STATIC);
            sqlite3_bind_blob(st, 2, slotk[a][s], 32, SQLITE_STATIC);
            sqlite3_bind_blob(st, 3, slotv[a][s], 32, SQLITE_STATIC);
            rc = sqlite3_step(st);
            sqlite3_finalize(st);
            if (rc != SQLITE_DONE) return -1;
        }
    }
    uint8_t acct_root[64];
    if (oracle_root((const uint8_t (*)[64])acct_keys, acct_klen, acct_vals, 4,
                    acct_root) != 0) return -1;
    for (int a = 0; a < 4; a++) evm_trie_rlp_buf_free(&acct_vals[a]);

    /* code chunks of the shared digest */
    for (unsigned c = 0; c * 8192u < CODE_LEN; c++) {
        size_t n = CODE_LEN - c * 8192u;
        if (n > 8192u) n = 8192u;
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(db, "INSERT INTO evm_code (digest, chunk, "
                "bytes) VALUES (?1,?2,?3)", -1, &st, NULL) != SQLITE_OK)
            return -1;
        sqlite3_bind_blob(st, 1, cdig, 64, SQLITE_STATIC);
        sqlite3_bind_int64(st, 2, c);
        sqlite3_bind_blob(st, 3, code + c * 8192u, (int)n, SQLITE_STATIC);
        int rc = sqlite3_step(st);
        sqlite3_finalize(st);
        if (rc != SQLITE_DONE) return -1;
    }

    /* tickets */
    uint8_t tk_keys[2][64];
    size_t tk_klen[2] = { 64, 64 };
    evm_trie_rlp_buf tk_vals[2];
    memset(tk_vals, 0, sizeof(tk_vals));
    for (int t = 0; t < 2; t++) {
        uint8_t dest[64];
        memset(tk_keys[t], 0xC0 + t, 64);
        memset(dest, 0x50 + t, 64);
        uint64_t amount = 1000u + (uint64_t)t;
        if (nodus_rt_evm_ss_leaf_ticket(amount, dest, &tk_vals[t]) != 0)
            return -1;
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(db, "INSERT INTO evm_tickets (ticket_id, "
                "amount_raw, dest_fp) VALUES (?1,?2,?3)", -1, &st, NULL)
            != SQLITE_OK) return -1;
        sqlite3_bind_blob(st, 1, tk_keys[t], 64, SQLITE_STATIC);
        sqlite3_bind_int64(st, 2, (sqlite3_int64)amount);
        sqlite3_bind_blob(st, 3, dest, 64, SQLITE_STATIC);
        int rc = sqlite3_step(st);
        sqlite3_finalize(st);
        if (rc != SQLITE_DONE) return -1;
    }
    uint8_t tkt_root[64];
    if (oracle_root((const uint8_t (*)[64])tk_keys, tk_klen, tk_vals, 2,
                    tkt_root) != 0) return -1;
    for (int t = 0; t < 2; t++) evm_trie_rlp_buf_free(&tk_vals[t]);

    if (m != MUT_NO_META) {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(db, "INSERT INTO evm_meta (id, wei_live, "
                "wei_tickets, wei_lost, account_trie_root, tickets_root) "
                "VALUES (1,?1,?1,?1,?2,?3)", -1, &st, NULL) != SQLITE_OK)
            return -1;
        sqlite3_bind_blob(st, 1, zero32, 32, SQLITE_STATIC);
        sqlite3_bind_blob(st, 2, acct_root, 64, SQLITE_STATIC);
        sqlite3_bind_blob(st, 3, tkt_root, 64, SQLITE_STATIC);
        int rc = sqlite3_step(st);
        sqlite3_finalize(st);
        if (rc != SQLITE_DONE) return -1;
    }
    switch (m) {
    case MUT_SLOT:
        return ex(db, "UPDATE evm_slots SET value = x'0000000000000000"
                      "0000000000000000" "0000000000000000"
                      "00000000000000EE' "
                      "WHERE rowid = (SELECT MIN(rowid) FROM evm_slots)");
    case MUT_NONCE:
        return ex(db, "UPDATE evm_accounts SET nonce = nonce + 1 WHERE addr = "
                      "(SELECT MIN(addr) FROM evm_accounts)");
    case MUT_TICKET:
        return ex(db, "UPDATE evm_tickets SET amount_raw = amount_raw + 1 "
                      "WHERE rowid = (SELECT MIN(rowid) FROM evm_tickets)");
    case MUT_CODE:
        return ex(db, "UPDATE evm_code SET bytes = zeroblob(length(bytes)) "
                      "WHERE chunk = 1");
    case MUT_ORPHAN_SLOT:
        return ex(db, "INSERT INTO evm_slots (addr, slot, value) VALUES "
                      "(zeroblob(32), zeroblob(32), x'0000000000000000"
                      "0000000000000000" "0000000000000000"
                      "0000000000000001')");
    case MUT_ORPHAN_CODE:
        return ex(db, "INSERT INTO evm_code (digest, chunk, bytes) VALUES "
                      "(zeroblob(64), 0, x'01')");
    default:
        return 0;
    }
}

static int one(const char *tag, mut_t m, int want, const char *needle) {
    fixture_t R;
    char det[200] = { 0 };
    ECHECK(fresh_schema(&R, tag) == 0, "%s: schema-only database", tag);
    ECHECK(populate(&R, m) == 0, "%s: populate", tag);
    ECHECK(ex(R.w->db, "BEGIN IMMEDIATE") == 0, "%s: begin", tag);
    int rc = nodus_ss_evm_rebuild(R.w, det, sizeof(det));
    ECHECK(rc == want && (!needle || strstr(det, needle)),
           "%s: rebuild returned %d (want %d), detail '%s'", tag, rc, want, det);
    if (want == 0) {
        int64_t refs = 0, rrefs = 0, rsize = 0;
        uint64_t nodes = 0;
        sqlite3_stmt *st = NULL;
        ECHECK(qdb_u64(R.w->db, "SELECT COUNT(*) FROM evm_trie_nodes", &nodes)
               == 0 && nodes > 0, "%s: trie nodes written (%llu)", tag,
               (unsigned long long)nodes);
        if (sqlite3_prepare_v2(R.w->db, "SELECT COUNT(*), COALESCE(MAX(refs),0)"
                ", COALESCE(MAX(code_size),0) FROM evm_code_refs", -1, &st,
                NULL) == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW) {
            refs = sqlite3_column_int64(st, 0);
            rrefs = sqlite3_column_int64(st, 1);
            rsize = sqlite3_column_int64(st, 2);
        }
        if (st) sqlite3_finalize(st);
        ECHECK(refs == 1 && rrefs == 2 && rsize == CODE_LEN,
               "%s: one code digest, refs 2, size %u (%lld / %lld / %lld)",
               tag, CODE_LEN, (long long)refs, (long long)rrefs,
               (long long)rsize);
        /* the nodes are complete: the account trie reopened at its stored
         * root commits to the same root */
        {
            evm_trie_store_t store;
            uint8_t root[64], again[64];
            evm_trie_t *t = NULL;
            sqlite3_stmt *q = NULL;
            int ok = 0;
            if (sqlite3_prepare_v2(R.w->db, "SELECT account_trie_root FROM "
                    "evm_meta WHERE id = 1", -1, &q, NULL) == SQLITE_OK &&
                sqlite3_step(q) == SQLITE_ROW &&
                sqlite3_column_bytes(q, 0) == 64) {
                memcpy(root, sqlite3_column_blob(q, 0), 64);
                ok = nodus_rt_evm_ss_trie_store(R.w->db, &store) == 0 &&
                     evm_trie_open(&store, root, &t) == 0 &&
                     evm_trie_commit(t, again) == 0 &&
                     memcmp(root, again, 64) == 0;
            }
            if (q) sqlite3_finalize(q);
            if (t) evm_trie_close(t);
            ECHECK(ok, "%s: the account trie reopens at its root from the "
                   "rebuilt node table", tag);
        }
        ECHECK(nodus_ss_evm_rebuild(R.w, det, sizeof(det)) == -1,
               "%s: a second rebuild into a filled target is refused", tag);
    }
    ex(R.w->db, "ROLLBACK");
    fx_close(&R);
    return 0;
}

int main(void) {
    if (E_LEN < 8 || keys_make() != 0) { fprintf(stderr, "setup\n"); return 1; }
    one("e_ok", MUT_NONE, 0, NULL);
    one("e_slot", MUT_SLOT, 1, "storage");
    one("e_nonce", MUT_NONCE, 1, "account trie");
    one("e_ticket", MUT_TICKET, 1, "tickets trie");
    one("e_code", MUT_CODE, 1, "code");
    one("e_orph", MUT_ORPHAN_SLOT, 1, "no account");
    one("e_ocode", MUT_ORPHAN_CODE, 1, "no account holds");
    one("e_nometa", MUT_NO_META, 1, "evm_meta");
    /* EVM not activated: nothing at all passes */
    {
        fixture_t R;
        char det[100] = { 0 };
        ECHECK(fresh_schema(&R, "e_none") == 0, "schema-only database");
        ECHECK(nodus_ss_evm_rebuild(R.w, det, sizeof(det)) == 0,
               "no EVM state passes (%s)", det);
        fx_close(&R);
    }
    if (ev_bad) { fprintf(stderr, "T-SSEVM: %d failure(s)\n", ev_bad); return 1; }
    printf("T-SSEVM: PASS\n");
    return 0;
}
