/**
 * @file nodus/tests/test_msig_query.c
 * @brief dnac_msig_utxo / dnac_msig_addr_history — a multisig VAULT
 *        MEMBER reads the vault address's coins and history — driven
 *        through the REAL dispatcher (nodus_witness_handle_dnac) over a
 *        socketpair, and the client SDK's decoders over the bytes it
 *        answers.
 *
 * ── WHAT THIS PROVES ────────────────────────────────────────────────────
 * Governing records: docs/plans/2026-09-29-general-multisig-design.md §8
 * + §8.6 rev 2; docs/plans/decisions/2026-10-08-kurultay-15-vault-member-
 * query-summary.md (approved 2026-10-08). If any of these is false, the
 * matching case fails:
 *  t_member_coins    a session whose public key is one of the descriptor's
 *                    keys gets the address's coins: q = dnac_msig_utxo,
 *                    "r" = count / block_height / utxos / trunc (4 keys,
 *                    "trunc" last), every coin decoded by the client's
 *                    dnac_utxo decoder with "trunc" required.
 *  t_trunc           5 coins: max 3 → 3 coins, trunc true; max 5 → 5,
 *                    false; no max → 5, false; and the 3 returned are the
 *                    first 3 of the max-5 answer (amount DESC order).
 *  t_not_member      a valid descriptor of the target address, session
 *                    key NOT in it → NOT_AUTHENTICATED; a descriptor that
 *                    DOES hold the session key but whose address is not
 *                    `owner` → NOT_AUTHENTICATED; a disordered and a
 *                    truncated descriptor → NOT_AUTHENTICATED; all four
 *                    with the SAME message (nothing says which step).
 *  t_bad_args        owner uppercase / 127 / 129 chars / not a string,
 *                    owner or msig repeated, msig empty / oversize / a
 *                    text string / missing, max 0 / cap + 1 / not a uint, a
 *                    non-text key → PROTOCOL_ERROR — each with a member
 *                    session, so the refusal is the argument's.
 *  t_unauth          peer_id_set false → NOT_AUTHENTICATED even for a
 *                    payload with no args map at all (checked before any
 *                    parse), for both methods.
 *  t_db_fault        the coin store unreadable (w->db NULL) → INTERNAL_
 *                    ERROR, never an empty success (§8.6 item 7).
 *  t_history         dnac_msig_addr_history: member → the gate PASSES and
 *                    the builder answers NOT_FOUND (this fixture serves no
 *                    version-3 chain); non-member → NOT_AUTHENTICATED;
 *                    repeated limit, limit 0 / 101, bi without before →
 *                    PROTOCOL_ERROR; a crafted dnac_msig_addr_history
 *                    reply decodes with nodus_dnac_addr_history_decode.
 *  t_builder_gate    the gate cannot be skipped by calling the history
 *                    builder directly: nodus_witness_msig_member_ok is
 *                    true for each member key and false for a non-member
 *                    key, an address that is not the descriptor's, a
 *                    disordered descriptor and every NULL input;
 *                    nodus_witness_msig_addr_history_build with a
 *                    non-member key, with NULL key or NULL descriptor →
 *                    NOT_AUTHENTICATED carrying the handler's exact text
 *                    (NODUS_WITNESS_MSIG_NOT_MEMBER) and no frame; a
 *                    malformed owner → PROTOCOL_ERROR before the gate; a
 *                    member key → NOT_FOUND (the gate passed; this
 *                    fixture serves no version-3 chain).
 *  t_dnac_utxo_same  REGRESSION: dnac_utxo with owner == session still
 *                    answers exactly 3 keys (no "trunc"), q = dnac_utxo;
 *                    its decoder still accepts it; the msig decoder
 *                    REFUSES it (no "trunc"); dnac_utxo for another owner
 *                    is still NOT_AUTHENTICATED (C11).
 *  t_dnac_utxo_strict BUGS.md Z-11: dnac_utxo's owner must be exactly 128
 *                    lowercase hex — uppercase / 127 / 129 / 400 chars /
 *                    a non-hex char / empty / a byte string →
 *                    PROTOCOL_ERROR (no truncation); a canonical foreign
 *                    owner is still NOT_AUTHENTICATED (C11); the coin
 *                    store unreadable (w->db NULL) → INTERNAL_ERROR; the
 *                    chain height unreadable (`blocks` dropped) →
 *                    INTERNAL_ERROR for dnac_utxo and dnac_msig_utxo (the
 *                    shared encoder), never block_height 0.
 *  t_dnac_utxo_token dnac_utxo "tok" (bstr 64; operator 2026-10-22): no tok
 *                    = all six coins as before (3 "r" keys); tok A = this
 *                    owner's A coins only (another owner's A coin absent),
 *                    amount DESC / nullifier ASC, same 3-key shape; the
 *                    zero id = native only; an unheld token = an empty
 *                    success; "max" applies to the filtered list; cap + 1
 *                    coins of one token → the cap largest (the cap is
 *                    NODUS_DNAC_MAX_UTXO_RESULTS, 1000 since 2026-11-26;
 *                    coins planted with plant_coin_idx); tok of 63 / 65 bytes,
 *                    a text string, a uint, a repeated tok → PROTOCOL_ERROR;
 *                    a foreign owner / no session → NOT_AUTHENTICATED; the
 *                    client seam (nodus_client_dnac_utxo_token's check)
 *                    REFUSES an all-token answer (what a node that skips
 *                    the unknown "tok" sends) with
 *                    NODUS_CLIENT_ERR_TOKEN_FILTER_IGNORED and frees it,
 *                    and accepts a filtered one. A store fault with tok is
 *                    not driven separately (the fault path is the shared
 *                    nodus_witness_utxo_by_owner body, driven by
 *                    t_dnac_utxo_strict without tok).
 *  t_dnac_utxo_sp    dnac_utxo "sp" true (2026-11-26): only coins with
 *                    unlock_block <= the tip (a spend in tip + 1 may use
 *                    them), four "r" keys with "trunc" last; max and tok
 *                    apply to the filtered list; "trunc" true exactly when
 *                    more unlocked coins exist; cap + 1 unlocked coins and
 *                    50 larger locked ones → a full page of unlocked
 *                    coins (the plain listing's page starts with the
 *                    locked ones — the control); sp false = the plain
 *                    three-key listing; sp as a uint or repeated →
 *                    PROTOCOL_ERROR; the client's sp decoder accepts the
 *                    plain reply an older node sends and derives "trunc"
 *                    from the page (the requested max or 100).
 *  t_dnac_utxo_token_strict_tid  hand-built replies to the token call: a
 *                    repeated tid (B then A for an A request), a missing
 *                    tid (native request), a 63-byte tid and a text-string
 *                    tid each give NODUS_ERR_PROTOCOL_ERROR and a freed
 *                    result; one well-formed tid is accepted; the legacy
 *                    decode still accepts an entry without a tid.
 *  t_error_mapping   the dispatcher's answer to an unknown dnac_* method
 *                    maps to NODUS_CLIENT_ERR_METHOD_UNSUPPORTED; a
 *                    PROTOCOL_ERROR with other text stays 7; a
 *                    NOT_AUTHENTICATED stays 1; a non-bool "trunc" is
 *                    refused by the decoder.
 *  t_nul             dnac_msig_utxo "nul" (2026-10-13 — nodus-cli `msig
 *                    sign`'s input check, design 2026-10-03-hf5-validator-
 *                    owner-stake §2 "ÖDEYİCİ BAĞLAMA"): named [a vault
 *                    native coin, a vault coin of ANOTHER token, another
 *                    owner's coin, a missing coin] → exactly the two vault
 *                    coins, in request order, owner = the vault, five "r"
 *                    keys with the "nul" marker LAST; the client seam
 *                    (nodus_client_test_parse_msig_utxo_nuls — the checks
 *                    of nodus_client_dnac_msig_utxo_nuls) accepts it and
 *                    refuses it against a list of another length (marker
 *                    != count) or one that did not ask a returned coin;
 *                    the request WITHOUT "nul" answers exactly as before
 *                    (4 keys, "trunc" last) and that reply — what a node
 *                    that skips the unknown "nul" sends — is REFUSED by
 *                    the "nul" decoder (no marker) while the page decoder
 *                    still accepts it; "nul" empty / 16 entries / not
 *                    ascending / a duplicate / a 63-byte element / not an
 *                    array / together with "max" / repeated →
 *                    PROTOCOL_ERROR, 15 entries accepted; a non-member →
 *                    NOT_AUTHENTICATED; a store fault → INTERNAL_ERROR.
 *  t_nul_beyond_page cap + 1 vault coins: the page (the cap, amount DESC)
 *                    is truncated and lacks the smallest coin; "nul"
 *                    naming that coin answers it — the capped page no
 *                    longer hides an input.
 *  t_msig_utxo_token dnac_msig_utxo "tok" (BUGS.md W-17): cap + 1 token coins
 *                    larger than the vault's two native coins fill the
 *                    unfiltered page (truncated, no native coin in it);
 *                    tok zero = both native coins, not truncated, and
 *                    the client's token call accepts it; tok A = A's
 *                    coins, "max" and "trunc" applied to the filtered
 *                    list; another owner's native coin is absent; the
 *                    client's token call REFUSES the unfiltered (mixed)
 *                    answer with NODUS_CLIENT_ERR_TOKEN_FILTER_IGNORED and
 *                    frees it; tok of 63 bytes / as a text string /
 *                    repeated / together with "nul" → PROTOCOL_ERROR; a
 *                    non-member with tok → NOT_AUTHENTICATED.
 *
 * ── WHAT IT REQUIRES ────────────────────────────────────────────────────
 * Compile flags: none beyond a default build (the target compiles
 * src/client/nodus_client.c itself with NODUS_CLIENT_TEST_SEAM=1 and
 * defines NODUS_WITNESS_INTERNAL_API — nodus/CMakeLists.txt). Environment:
 * none. No network: one AF_UNIX socketpair per case.
 *
 * ── WHAT IT LEAVES BEHIND ───────────────────────────────────────────────
 * One `/tmp/test_msig_query_*` directory per case (the chain database);
 * removed at close. A case that aborts through CHECK leaves it behind.
 *
 * ── HOW IT CAN LIE ──────────────────────────────────────────────────────
 *  1. The descriptor keys are PATTERN bytes, not ML-DSA-87 keys: the gate
 *     compares bytes (dna_msig_desc_parse checks tag, order and the zero
 *     prefix, not key validity), so this is the gate's real input class,
 *     but no signature is ever made with them.
 *  2. The session identity is SET on the connection (peer_id_set,
 *     peer_pk), as nodus_auth.c / nodus_witness_ipc.c would; the AUTH
 *     handshake itself is not driven here.
 *  3. The history SUCCESS answer is not driven: this fixture has no
 *     version-3 chain, so a member reaches the shared builder and gets
 *     NOT_FOUND. That proves the gate passed and the msig builder ran
 *     (NOT_FOUND comes only from it); the rows it would read are pinned by
 *     test_addr_index.c (same builder, ai_history_build). The client side
 *     of a success is pinned with a crafted reply.
 *  4. The client request functions (nodus_client_dnac_msig_utxo /
 *     _utxo_nuls / _addr_history) are not round-tripped (no client
 *     session); their decoders, the "nul" reply checks and their error
 *     mapping are, over the node's real bytes. nodus-cli `msig sign` (the
 *     --pin requirement, the pinned session, the horizon) is not driven
 *     here — test_cmt_multisig.sh does, on a cluster.
 *  5. Coins are planted in utxo_set by SQL with domain_id = CORE when the
 *     column exists; no block applies them.
 *  6. Nothing here was RUN by its author (BUILDER: compile only). Every
 *     expectation is an expectation.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#define NODUS_WITNESS_INTERNAL_API 1

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sqlite3.h>

#include "nodus/nodus.h"
#include "witness/nodus_witness.h"
#include "witness/nodus_witness_db.h"
#include "witness/nodus_witness_handlers.h"
#include "witness/nodus_witness_addr_index.h"   /* the builder + member gate */
#include "transport/nodus_tcp.h"
#include "protocol/nodus_cbor.h"
#include "protocol/nodus_tier2.h"
#include "protocol/nodus_wire.h"
#include "dnac/msig_wire.h"
#include "dnac/ledger_ids.h"

/* NODUS_CLIENT_TEST_SEAM entry points (src/client/nodus_client.c) */
int nodus_client_test_parse_utxo(const uint8_t *raw, size_t raw_len,
                                 nodus_dnac_utxo_result_t *out);
int nodus_client_test_parse_msig_utxo(const uint8_t *raw, size_t raw_len,
                                      nodus_dnac_utxo_result_t *out,
                                      bool *trunc_out);
int nodus_client_test_msig_error_rc(const uint8_t *raw, size_t raw_len);
int nodus_client_test_parse_msig_utxo_token(const uint8_t *raw,
                                            size_t raw_len,
                                            const uint8_t token_id[64],
                                            nodus_dnac_utxo_result_t *out,
                                            bool *trunc_out);
int nodus_client_test_parse_utxo_token(const uint8_t *raw, size_t raw_len,
                                       const uint8_t token_id[64],
                                       nodus_dnac_utxo_result_t *out);
int nodus_client_test_parse_utxo_sp(const uint8_t *raw, size_t raw_len,
                                    const uint8_t *token_id, int max_results,
                                    nodus_dnac_utxo_result_t *out,
                                    bool *trunc_out);
int nodus_client_test_parse_msig_utxo_nuls(const uint8_t *raw,
                                           size_t raw_len,
                                           const uint8_t (*nuls)[64],
                                           uint32_t n_nuls,
                                           nodus_dnac_utxo_result_t *out);

static int g_checks = 0;
#define CHECK(c, msg)                                                     \
    do {                                                                  \
        if (!(c)) {                                                       \
            printf("CHECK failed at %s:%d: %s\n", __FILE__, __LINE__,      \
                   msg);                                                  \
            exit(1);                                                      \
        }                                                                 \
        g_checks++;                                                       \
    } while (0)

/* ── keys and descriptors ───────────────────────────────────────────── */

#define PK  DNA_MSIG_PUBKEY_LEN

/* Pattern key k: every byte (0x10 + k) — ascending in k, never a zero
 * prefix. Keys 0..3 are used; key 3 is a member of no descriptor. */
static void key_fill(int k, uint8_t out[PK])
{
    memset(out, 0x10 + k, PK);
}

static void hex64(const uint8_t raw[64], char out[129])
{
    static const char hx[] = "0123456789abcdef";
    for (int i = 0; i < 64; i++) {
        out[2 * i]     = hx[raw[i] >> 4];
        out[2 * i + 1] = hx[raw[i] & 0x0F];
    }
    out[128] = '\0';
}

typedef struct {
    uint8_t d[DNA_MSIG_MAX_DESC_LEN];
    size_t  len;
    char    owner[129];
} desc_t;

/* A 2-of-n descriptor over keys `ks` (ascending), its address as hex. */
static void desc_make(desc_t *o, const int *ks, uint8_t n)
{
    static uint8_t keys[DNA_MSIG_MAX_N * PK];
    uint8_t addr[DNA_MSIG_ADDR_LEN];
    for (uint8_t i = 0; i < n; i++) key_fill(ks[i], keys + (size_t)i * PK);
    CHECK(dna_msig_desc_encode(2, n, keys, o->d, sizeof(o->d),
                               &o->len) == 0, "descriptor encodes");
    CHECK(dna_msig_address(o->d, o->len, addr) == 0, "descriptor address");
    hex64(addr, o->owner);
}

/* ── fixture: a bare chain database + a socketpair session ───────────── */

typedef struct {
    char              dir[256];
    nodus_witness_t  *w;
    int               sv[2];       /* [0] the node's end, [1] ours */
    nodus_tcp_conn_t *conn;
} fx_t;

static void fx_session(fx_t *f, bool authed, int key)
{
    f->conn->peer_id_set = authed;
    memset(f->conn->peer_pk.bytes, 0, sizeof(f->conn->peer_pk.bytes));
    memset(f->conn->peer_id.bytes, 0, sizeof(f->conn->peer_id.bytes));
    if (authed && key >= 0) {
        key_fill(key, f->conn->peer_pk.bytes);
        /* a fingerprint-shaped id; dnac_utxo's C11 compares against it */
        memset(f->conn->peer_id.bytes, 0xA0 + key,
               sizeof(f->conn->peer_id.bytes));
    }
}

static void fx_open(fx_t *f, const char *tag)
{
    memset(f, 0, sizeof(*f));
    f->sv[0] = f->sv[1] = -1;
    snprintf(f->dir, sizeof(f->dir), "/tmp/test_msig_query_%s_XXXXXX", tag);
    CHECK(mkdtemp(f->dir) != NULL, "mkdtemp");
    f->w = calloc(1, sizeof(*f->w));      /* multi-MB — never the stack */
    CHECK(f->w != NULL, "witness alloc");
    snprintf(f->w->data_path, sizeof(f->w->data_path), "%s", f->dir);
    uint8_t chain_id16[16];
    memset(chain_id16, 0x3c, sizeof(chain_id16));
    CHECK(nodus_witness_create_chain_db(f->w, chain_id16) == 0,
          "chain database");

    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, f->sv) == 0, "socketpair");
    CHECK(fcntl(f->sv[0], F_SETFL, O_NONBLOCK) == 0 &&
          fcntl(f->sv[1], F_SETFL, O_NONBLOCK) == 0, "nonblocking");
    f->conn = calloc(1, sizeof(*f->conn));
    CHECK(f->conn != NULL, "conn alloc");
    f->conn->fd = f->sv[0];
    f->conn->state = NODUS_CONN_CONNECTED;
    fx_session(f, true, 0);
}

static void fx_close(fx_t *f)
{
    char cmd[300];
    if (f->conn) {
        free(f->conn->wbuf);
        free(f->conn->rbuf);
        free(f->conn);
    }
    if (f->sv[0] >= 0) close(f->sv[0]);
    if (f->sv[1] >= 0) close(f->sv[1]);
    if (f->w) {
        if (f->w->db) sqlite3_close(f->w->db);
        free(f->w);
    }
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", f->dir);
    if (system(cmd) != 0) printf("note: could not remove %s\n", f->dir);
    memset(f, 0, sizeof(*f));
}

/* Plant one CORE coin of `owner` (128 hex), token every byte `tok_byte`
 * (0 = native). */
static void plant_coin_tok(fx_t *f, const char *owner, uint8_t nf_byte,
                           uint64_t amount, uint8_t tok_byte)
{
    sqlite3_stmt *ti = NULL;
    bool has_dom = false;
    CHECK(sqlite3_prepare_v2(f->w->db, "PRAGMA table_info(utxo_set)", -1,
                             &ti, NULL) == SQLITE_OK, "table_info");
    while (sqlite3_step(ti) == SQLITE_ROW) {
        const unsigned char *nm = sqlite3_column_text(ti, 1);
        if (nm && strcmp((const char *)nm, "domain_id") == 0)
            has_dom = true;
    }
    sqlite3_finalize(ti);

    sqlite3_stmt *st = NULL;
    const char *sql = has_dom
        ? "INSERT INTO utxo_set (nullifier, owner, amount, token_id, "
          "tx_hash, output_index, block_height, created_at, domain_id) "
          "VALUES (?1, ?2, ?3, ?4, ?5, 0, 1, 0, ?6)"
        : "INSERT INTO utxo_set (nullifier, owner, amount, token_id, "
          "tx_hash, output_index, block_height, created_at) "
          "VALUES (?1, ?2, ?3, ?4, ?5, 0, 1, 0)";
    CHECK(sqlite3_prepare_v2(f->w->db, sql, -1, &st, NULL) == SQLITE_OK,
          "prepare coin insert");
    uint8_t nf[64], tok[64], txh[64];
    memset(nf, nf_byte, sizeof(nf));
    memset(tok, tok_byte, sizeof(tok));
    memset(txh, nf_byte ^ 0x5a, sizeof(txh));
    sqlite3_bind_blob(st, 1, nf, 64, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 2, owner, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 3, (sqlite3_int64)amount);
    sqlite3_bind_blob(st, 4, tok, 64, SQLITE_TRANSIENT);
    sqlite3_bind_blob(st, 5, txh, 64, SQLITE_TRANSIENT);
    if (has_dom) sqlite3_bind_int64(st, 6, (sqlite3_int64)DNA_DOMAIN_CORE);
    CHECK(sqlite3_step(st) == SQLITE_DONE, "coin planted");
    sqlite3_finalize(st);
}

/* Plant coin number `idx` (0..65535) of `owner` in CORE: nullifier
 * 0x80 + (idx >> 8), idx & 0xff, then 62 bytes 0x55 — never equal to a
 * plant_coin_tok nullifier (64 equal bytes) — token `tok_byte` repeated,
 * unlock_block `unlock` (0 = spendable at any tip). For pages larger than
 * the 256 distinct one-byte nullifiers allow. */
static void plant_coin_idx(fx_t *f, const char *owner, unsigned idx,
                           uint64_t amount, uint8_t tok_byte,
                           uint64_t unlock)
{
    sqlite3_stmt *ti = NULL;
    bool has_dom = false;
    CHECK(sqlite3_prepare_v2(f->w->db, "PRAGMA table_info(utxo_set)", -1,
                             &ti, NULL) == SQLITE_OK, "table_info");
    while (sqlite3_step(ti) == SQLITE_ROW) {
        const unsigned char *nm = sqlite3_column_text(ti, 1);
        if (nm && strcmp((const char *)nm, "domain_id") == 0)
            has_dom = true;
    }
    sqlite3_finalize(ti);

    sqlite3_stmt *st = NULL;
    CHECK(sqlite3_prepare_v2(f->w->db, has_dom
              ? "INSERT INTO utxo_set (nullifier, owner, amount, token_id, "
                "tx_hash, output_index, block_height, created_at, "
                "unlock_block, domain_id) "
                "VALUES (?1, ?2, ?3, ?4, ?5, 0, 1, 0, ?6, ?7)"
              : "INSERT INTO utxo_set (nullifier, owner, amount, token_id, "
                "tx_hash, output_index, block_height, created_at, "
                "unlock_block) VALUES (?1, ?2, ?3, ?4, ?5, 0, 1, 0, ?6)",
              -1, &st, NULL) == SQLITE_OK, "prepare indexed coin insert");
    uint8_t nf[64], tok[64], txh[64];
    memset(nf, 0x55, sizeof(nf));
    nf[0] = (uint8_t)(0x80u + ((idx >> 8) & 0x7fu));
    nf[1] = (uint8_t)(idx & 0xffu);
    memset(tok, tok_byte, sizeof(tok));
    memcpy(txh, nf, sizeof(txh));
    txh[2] ^= 0x5a;
    sqlite3_bind_blob(st, 1, nf, 64, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 2, owner, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 3, (sqlite3_int64)amount);
    sqlite3_bind_blob(st, 4, tok, 64, SQLITE_TRANSIENT);
    sqlite3_bind_blob(st, 5, txh, 64, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 6, (sqlite3_int64)unlock);
    if (has_dom) sqlite3_bind_int64(st, 7, (sqlite3_int64)DNA_DOMAIN_CORE);
    CHECK(sqlite3_step(st) == SQLITE_DONE, "indexed coin planted");
    sqlite3_finalize(st);
}

/* Plant one native CORE coin of `owner` (128 hex). */
static void plant_coin(fx_t *f, const char *owner, uint8_t nf_byte,
                       uint64_t amount)
{
    plant_coin_tok(f, owner, nf_byte, amount, 0);
}

/* ── requests ───────────────────────────────────────────────────────── */

typedef enum { A_TSTR, A_BSTR, A_UINT, A_UINTKEY, A_BOOL } akind_t;
typedef struct {
    const char *key;      /* A_UINTKEY: ignored, the key is uint 7 */
    akind_t     kind;
    const void *p;
    size_t      len;
    uint64_t    u;
} arg_t;

static uint8_t g_req[64 * 1024];

/* {t, y:"q", q:method, a:{args}}; `no_args` = no "a" at all. */
static size_t build_req(const char *method, const arg_t *args, size_t n,
                        bool no_args)
{
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, g_req, sizeof(g_req));
    cbor_encode_map(&enc, no_args ? 3 : 4);
    cbor_encode_cstr(&enc, "t"); cbor_encode_uint(&enc, 77);
    cbor_encode_cstr(&enc, "y"); cbor_encode_cstr(&enc, "q");
    cbor_encode_cstr(&enc, "q"); cbor_encode_cstr(&enc, method);
    if (!no_args) {
        cbor_encode_cstr(&enc, "a");
        cbor_encode_map(&enc, n);
        for (size_t i = 0; i < n; i++) {
            if (args[i].kind == A_UINTKEY) cbor_encode_uint(&enc, 7);
            else                           cbor_encode_cstr(&enc, args[i].key);
            switch (args[i].kind) {
            case A_TSTR:    cbor_encode_tstr(&enc, args[i].p, args[i].len); break;
            case A_BSTR:    cbor_encode_bstr(&enc, args[i].p, args[i].len); break;
            case A_UINT:
            case A_UINTKEY: cbor_encode_uint(&enc, args[i].u); break;
            case A_BOOL:    cbor_encode_bool(&enc, args[i].u != 0); break;
            }
        }
    }
    size_t len = cbor_encoder_len(&enc);
    CHECK(len > 0, "request encodes");
    return len;
}

#define ARG_T(k, s, l)  { (k), A_TSTR, (s), (l), 0 }
#define ARG_B(k, b, l)  { (k), A_BSTR, (b), (l), 0 }
#define ARG_U(k, v)     { (k), A_UINT, NULL, 0, (v) }
#define ARG_BOOL(k, v)  { (k), A_BOOL, NULL, 0, (v) }

/* ── replies ────────────────────────────────────────────────────────── */

typedef struct {
    uint8_t  payload[1 << 20];
    size_t   len;
    char     type;             /* 'r' / 'e' */
    int      code;
    char     msg[128];
    char     q[64];
    size_t   rkeys;            /* entries of "r" (responses) */
    bool     has_trunc;
    char     last_rkey[16];
} reply_t;

static reply_t g_rep;
static uint8_t g_rx[1 << 20];

/* Dispatch one request and read its ONE framed reply off our end. */
static reply_t *call(fx_t *f, const char *method, size_t req_len)
{
    size_t have = 0;
    nodus_frame_t fr;

    nodus_witness_handle_dnac(f->w, f->conn, g_req, req_len, method, 77);
    /* A reply larger than the socketpair's buffer (a page of 1000 coins is
     * about 460 KB) stays partly in the connection's write buffer: there
     * is no event loop here, so this loop writes the rest out itself, as
     * the server's write handler would, while it reads. */
    for (;;) {
        ssize_t n = read(f->sv[1], g_rx + have, sizeof(g_rx) - have);
        if (n > 0) { have += (size_t)n; continue; }
        if (n < 0 && errno == EINTR) continue;
        if (f->conn->wpos < f->conn->wlen) {     /* EAGAIN with output left */
            ssize_t w = write(f->conn->fd, f->conn->wbuf + f->conn->wpos,
                              f->conn->wlen - f->conn->wpos);
            if (w > 0) { f->conn->wpos += (size_t)w; continue; }
            if (w < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        }
        break;                                 /* EAGAIN: all read */
    }
    CHECK(have > 0, "the node answered");
    CHECK(nodus_frame_decode(g_rx, have, &fr) == (int)have,
          "exactly one complete frame");
    memset(&g_rep, 0, sizeof(g_rep));
    memcpy(g_rep.payload, fr.payload, fr.payload_len);
    g_rep.len = fr.payload_len;

    nodus_tier2_msg_t msg;
    memset(&msg, 0, sizeof(msg));
    CHECK(nodus_t2_decode(g_rep.payload, g_rep.len, &msg) == 0,
          "reply decodes as the client decodes it");
    g_rep.type = msg.type;
    g_rep.code = msg.error_code;
    snprintf(g_rep.msg, sizeof(g_rep.msg), "%s", msg.error_msg);
    nodus_t2_msg_free(&msg);

    /* "q" and the "r" map's keys, walked here */
    cbor_decoder_t dec;
    cbor_decoder_init(&dec, g_rep.payload, g_rep.len);
    cbor_item_t top = cbor_decode_next(&dec);
    CHECK(top.type == CBOR_ITEM_MAP, "reply is a map");
    for (size_t i = 0; i < top.count; i++) {
        cbor_item_t k = cbor_decode_next(&dec);
        CHECK(k.type == CBOR_ITEM_TSTR, "text keys");
        if (k.tstr.len == 1 && k.tstr.ptr[0] == 'q') {
            cbor_item_t v = cbor_decode_next(&dec);
            CHECK(v.type == CBOR_ITEM_TSTR && v.tstr.len < sizeof(g_rep.q),
                  "q is text");
            memcpy(g_rep.q, v.tstr.ptr, v.tstr.len);
        } else if (k.tstr.len == 1 && k.tstr.ptr[0] == 'r') {
            cbor_item_t r = cbor_decode_next(&dec);
            CHECK(r.type == CBOR_ITEM_MAP, "r is a map");
            g_rep.rkeys = r.count;
            for (size_t j = 0; j < r.count; j++) {
                cbor_item_t rk = cbor_decode_next(&dec);
                CHECK(rk.type == CBOR_ITEM_TSTR &&
                      rk.tstr.len < sizeof(g_rep.last_rkey), "r key");
                memset(g_rep.last_rkey, 0, sizeof(g_rep.last_rkey));
                memcpy(g_rep.last_rkey, rk.tstr.ptr, rk.tstr.len);
                if (rk.tstr.len == 5 && memcmp(rk.tstr.ptr, "trunc", 5) == 0)
                    g_rep.has_trunc = true;
                cbor_decode_skip(&dec);
            }
        } else {
            cbor_decode_skip(&dec);
        }
    }
    return &g_rep;
}

static reply_t *msig_utxo(fx_t *f, const char *owner, const desc_t *d,
                          bool with_max, uint64_t max)
{
    arg_t a[3] = {
        ARG_T("owner", owner, strlen(owner)),
        ARG_B("msig", d->d, d->len),
        ARG_U("max", max),
    };
    return call(f, "dnac_msig_utxo",
                build_req("dnac_msig_utxo", a, with_max ? 3 : 2, false));
}

static void expect_err(const reply_t *r, int code, const char *what)
{
    if (r->type != 'e' || r->code != code)
        printf("  got type=%c code=%d msg=\"%s\" for: %s\n",
               r->type ? r->type : '?', r->code, r->msg, what);
    CHECK(r->type == 'e' && r->code == code, what);
}

/* ── cases ──────────────────────────────────────────────────────────── */

static const int K012[3] = {0, 1, 2};

static void t_member_coins(void)
{
    fx_t f; desc_t d;
    fx_open(&f, "member");
    desc_make(&d, K012, 3);
    plant_coin(&f, d.owner, 0x31, 700);
    plant_coin(&f, d.owner, 0x32, 500);

    for (int member = 0; member < 3; member++) {
        fx_session(&f, true, member);
        reply_t *r = msig_utxo(&f, d.owner, &d, false, 0);
        CHECK(r->type == 'r', "a member gets an answer");
        CHECK(strcmp(r->q, "dnac_msig_utxo") == 0, "q = dnac_msig_utxo");
        CHECK(r->rkeys == 4 && r->has_trunc &&
              strcmp(r->last_rkey, "trunc") == 0,
              "count / block_height / utxos, then trunc LAST");

        nodus_dnac_utxo_result_t res;
        bool trunc = true;
        CHECK(nodus_client_test_parse_msig_utxo(r->payload, r->len, &res,
                                                &trunc) == 0,
              "the client decodes it");
        CHECK(res.count == 2 && !trunc, "both coins, not truncated");
        CHECK(res.entries[0].amount == 700 && res.entries[1].amount == 500,
              "amount DESC");
        CHECK(strcmp(res.entries[0].owner, d.owner) == 0,
              "owner = the vault address");
        nodus_client_free_utxo_result(&res);
    }
    fx_close(&f);
}

static void t_trunc(void)
{
    fx_t f; desc_t d;
    fx_open(&f, "trunc");
    desc_make(&d, K012, 3);
    for (int c = 0; c < 5; c++)
        plant_coin(&f, d.owner, (uint8_t)(0x40 + c), 100u * (uint64_t)(c + 1));
    fx_session(&f, true, 1);

    nodus_dnac_utxo_result_t r5, r3;
    bool t = false;
    reply_t *r = msig_utxo(&f, d.owner, &d, true, 5);
    CHECK(nodus_client_test_parse_msig_utxo(r->payload, r->len, &r5, &t) == 0
          && r5.count == 5 && !t, "max 5 of 5: all, not truncated");

    r = msig_utxo(&f, d.owner, &d, true, 3);
    CHECK(nodus_client_test_parse_msig_utxo(r->payload, r->len, &r3, &t) == 0
          && r3.count == 3 && t, "max 3 of 5: 3 coins, trunc TRUE");
    for (int i = 0; i < 3; i++)
        CHECK(memcmp(r3.entries[i].nullifier, r5.entries[i].nullifier,
                     sizeof(r3.entries[i].nullifier)) == 0,
              "the page is the first max of the ordered list");
    nodus_client_free_utxo_result(&r3);
    nodus_client_free_utxo_result(&r5);

    r = msig_utxo(&f, d.owner, &d, false, 0);
    CHECK(nodus_client_test_parse_msig_utxo(r->payload, r->len, &r5, &t) == 0
          && r5.count == 5 && !t, "no max = the cap: all 5, not truncated");
    nodus_client_free_utxo_result(&r5);
    fx_close(&f);
}

static void t_not_member(void)
{
    fx_t f; desc_t d, d_other;
    char msg0[128];
    fx_open(&f, "notmember");
    desc_make(&d, K012, 3);
    plant_coin(&f, d.owner, 0x51, 900);

    /* key 3 is in no descriptor */
    fx_session(&f, true, 3);
    reply_t *r = msig_utxo(&f, d.owner, &d, false, 0);
    expect_err(r, NODUS_ERR_NOT_AUTHENTICATED,
               "valid descriptor of the owner, session not a member");
    snprintf(msg0, sizeof(msg0), "%s", r->msg);

    /* the session IS in d_other, but d_other's address is not owner */
    static const int K03[2] = {0, 3};
    desc_make(&d_other, K03, 2);
    r = msig_utxo(&f, d.owner, &d_other, false, 0);
    expect_err(r, NODUS_ERR_NOT_AUTHENTICATED,
               "member of ANOTHER descriptor whose address != owner");
    CHECK(strcmp(r->msg, msg0) == 0, "same message (step not revealed)");

    /* a member of d, but d disordered (keys 0 and 1 swapped) */
    fx_session(&f, true, 0);
    desc_t bad = d;
    memcpy(bad.d + DNA_MSIG_HDR_LEN, d.d + DNA_MSIG_HDR_LEN + PK, PK);
    memcpy(bad.d + DNA_MSIG_HDR_LEN + PK, d.d + DNA_MSIG_HDR_LEN, PK);
    r = msig_utxo(&f, d.owner, &bad, false, 0);
    expect_err(r, NODUS_ERR_NOT_AUTHENTICATED, "disordered descriptor");
    CHECK(strcmp(r->msg, msg0) == 0, "same message (parse step)");

    /* a member of d, d truncated by one byte */
    bad = d;
    bad.len = d.len - 1;
    r = msig_utxo(&f, d.owner, &bad, false, 0);
    expect_err(r, NODUS_ERR_NOT_AUTHENTICATED, "truncated descriptor");
    CHECK(strcmp(r->msg, msg0) == 0, "same message (length step)");

    /* and the honest member still reads it */
    r = msig_utxo(&f, d.owner, &d, false, 0);
    CHECK(r->type == 'r', "the member of d still gets the answer");
    fx_close(&f);
}

static void t_bad_args(void)
{
    fx_t f; desc_t d;
    char own[130];
    static uint8_t big[DNA_MSIG_MAX_DESC_LEN + 1];
    fx_open(&f, "badargs");
    desc_make(&d, K012, 3);
    fx_session(&f, true, 0);

    /* uppercase */
    memcpy(own, d.owner, 129);
    for (int i = 0; i < 128; i++)
        if (own[i] >= 'a' && own[i] <= 'f') { own[i] = (char)(own[i] - 32); break; }
    CHECK(strcmp(own, d.owner) != 0, "an uppercase letter was made");
    expect_err(msig_utxo(&f, own, &d, false, 0), NODUS_ERR_PROTOCOL_ERROR,
               "uppercase owner");

    /* 127 and 129 characters */
    memcpy(own, d.owner, 127); own[127] = '\0';
    expect_err(msig_utxo(&f, own, &d, false, 0), NODUS_ERR_PROTOCOL_ERROR,
               "127-character owner");
    memcpy(own, d.owner, 128); own[128] = '0'; own[129] = '\0';
    expect_err(msig_utxo(&f, own, &d, false, 0), NODUS_ERR_PROTOCOL_ERROR,
               "129-character owner");

    /* max out of bounds */
    expect_err(msig_utxo(&f, d.owner, &d, true, 0), NODUS_ERR_PROTOCOL_ERROR,
               "max 0");
    expect_err(msig_utxo(&f, d.owner, &d, true,
                         NODUS_DNAC_MAX_UTXO_RESULTS + 1u),
               NODUS_ERR_PROTOCOL_ERROR, "max above the cap");

    {   /* owner repeated (both copies valid) */
        arg_t a[3] = { ARG_T("owner", d.owner, 128),
                       ARG_B("msig", d.d, d.len),
                       ARG_T("owner", d.owner, 128) };
        expect_err(call(&f, "dnac_msig_utxo",
                        build_req("dnac_msig_utxo", a, 3, false)),
                   NODUS_ERR_PROTOCOL_ERROR, "repeated owner");
    }
    {   /* msig repeated */
        arg_t a[3] = { ARG_T("owner", d.owner, 128),
                       ARG_B("msig", d.d, d.len),
                       ARG_B("msig", d.d, d.len) };
        expect_err(call(&f, "dnac_msig_utxo",
                        build_req("dnac_msig_utxo", a, 3, false)),
                   NODUS_ERR_PROTOCOL_ERROR, "repeated msig");
    }
    {   /* max repeated */
        arg_t a[4] = { ARG_T("owner", d.owner, 128),
                       ARG_B("msig", d.d, d.len),
                       ARG_U("max", 3), ARG_U("max", 3) };
        expect_err(call(&f, "dnac_msig_utxo",
                        build_req("dnac_msig_utxo", a, 4, false)),
                   NODUS_ERR_PROTOCOL_ERROR, "repeated max");
    }
    {   /* max not a uint */
        arg_t a[3] = { ARG_T("owner", d.owner, 128),
                       ARG_B("msig", d.d, d.len),
                       ARG_T("max", "3", 1) };
        expect_err(call(&f, "dnac_msig_utxo",
                        build_req("dnac_msig_utxo", a, 3, false)),
                   NODUS_ERR_PROTOCOL_ERROR, "max as text");
    }
    {   /* owner not a string */
        arg_t a[2] = { ARG_B("owner", d.owner, 128),
                       ARG_B("msig", d.d, d.len) };
        expect_err(call(&f, "dnac_msig_utxo",
                        build_req("dnac_msig_utxo", a, 2, false)),
                   NODUS_ERR_PROTOCOL_ERROR, "owner as bytes");
    }
    {   /* msig empty */
        arg_t a[2] = { ARG_T("owner", d.owner, 128),
                       ARG_B("msig", d.d, 0) };
        expect_err(call(&f, "dnac_msig_utxo",
                        build_req("dnac_msig_utxo", a, 2, false)),
                   NODUS_ERR_PROTOCOL_ERROR, "empty msig");
    }
    {   /* msig one byte over the longest descriptor */
        memcpy(big, d.d, d.len);
        arg_t a[2] = { ARG_T("owner", d.owner, 128),
                       ARG_B("msig", big, sizeof(big)) };
        expect_err(call(&f, "dnac_msig_utxo",
                        build_req("dnac_msig_utxo", a, 2, false)),
                   NODUS_ERR_PROTOCOL_ERROR, "oversize msig");
    }
    {   /* msig as text */
        arg_t a[2] = { ARG_T("owner", d.owner, 128),
                       ARG_T("msig", "abc", 3) };
        expect_err(call(&f, "dnac_msig_utxo",
                        build_req("dnac_msig_utxo", a, 2, false)),
                   NODUS_ERR_PROTOCOL_ERROR, "msig as text");
    }
    {   /* msig missing: NOT "absent = plain C11" */
        arg_t a[1] = { ARG_T("owner", d.owner, 128) };
        expect_err(call(&f, "dnac_msig_utxo",
                        build_req("dnac_msig_utxo", a, 1, false)),
                   NODUS_ERR_PROTOCOL_ERROR, "missing msig");
    }
    {   /* a non-text key */
        arg_t a[3] = { ARG_T("owner", d.owner, 128),
                       ARG_B("msig", d.d, d.len),
                       { NULL, A_UINTKEY, NULL, 0, 1 } };
        expect_err(call(&f, "dnac_msig_utxo",
                        build_req("dnac_msig_utxo", a, 3, false)),
                   NODUS_ERR_PROTOCOL_ERROR, "non-text key");
    }
    {   /* an unknown key is skipped: the request still answers */
        arg_t a[3] = { ARG_T("owner", d.owner, 128),
                       ARG_B("msig", d.d, d.len),
                       ARG_U("zz", 1) };
        reply_t *r = call(&f, "dnac_msig_utxo",
                          build_req("dnac_msig_utxo", a, 3, false));
        CHECK(r->type == 'r', "an unknown key is skipped");
    }
    fx_close(&f);
}

static void t_unauth(void)
{
    fx_t f; desc_t d;
    fx_open(&f, "unauth");
    desc_make(&d, K012, 3);
    fx_session(&f, false, -1);

    expect_err(msig_utxo(&f, d.owner, &d, false, 0),
               NODUS_ERR_NOT_AUTHENTICATED, "no session (valid request)");
    expect_err(call(&f, "dnac_msig_utxo",
                    build_req("dnac_msig_utxo", NULL, 0, true)),
               NODUS_ERR_NOT_AUTHENTICATED,
               "no session, NO args map: refused before any parse");
    expect_err(call(&f, "dnac_msig_addr_history",
                    build_req("dnac_msig_addr_history", NULL, 0, true)),
               NODUS_ERR_NOT_AUTHENTICATED,
               "history: no session, NO args map");

    /* with a session the same args-less request is a PROTOCOL_ERROR */
    fx_session(&f, true, 0);
    expect_err(call(&f, "dnac_msig_utxo",
                    build_req("dnac_msig_utxo", NULL, 0, true)),
               NODUS_ERR_PROTOCOL_ERROR, "session, no args map");
    fx_close(&f);
}

static void t_db_fault(void)
{
    fx_t f; desc_t d;
    fx_open(&f, "dbfault");
    desc_make(&d, K012, 3);
    plant_coin(&f, d.owner, 0x61, 10);
    fx_session(&f, true, 2);

    sqlite3 *db = f.w->db;
    f.w->db = NULL;                    /* the store cannot be read */
    expect_err(msig_utxo(&f, d.owner, &d, false, 0),
               NODUS_ERR_INTERNAL_ERROR,
               "a store fault is INTERNAL_ERROR, never an empty list");
    f.w->db = db;
    fx_close(&f);
}

static reply_t *msig_hist(fx_t *f, const desc_t *d, const char *owner,
                          const arg_t *extra, size_t n_extra)
{
    arg_t a[8];
    size_t n = 0;
    a[n++] = (arg_t)ARG_T("owner", owner, strlen(owner));
    a[n++] = (arg_t)ARG_B("msig", d->d, d->len);
    for (size_t i = 0; i < n_extra && n < 8; i++) a[n++] = extra[i];
    return call(f, "dnac_msig_addr_history",
                build_req("dnac_msig_addr_history", a, n, false));
}

static void t_history(void)
{
    fx_t f; desc_t d;
    fx_open(&f, "history");
    desc_make(&d, K012, 3);

    const arg_t lim10[1] = { ARG_U("limit", 10) };
    fx_session(&f, true, 1);
    reply_t *r = msig_hist(&f, &d, d.owner, lim10, 1);
    expect_err(r, NODUS_ERR_NOT_FOUND,
               "member: the gate passes and the builder answers NOT_FOUND "
               "(no version-3 chain in this fixture)");

    fx_session(&f, true, 3);
    char msg_nm[128];
    r = msig_hist(&f, &d, d.owner, lim10, 1);
    expect_err(r, NODUS_ERR_NOT_AUTHENTICATED, "history: non-member");
    snprintf(msg_nm, sizeof(msg_nm), "%s", r->msg);

    fx_session(&f, true, 0);
    {
        const arg_t two[2] = { ARG_U("limit", 10), ARG_U("limit", 10) };
        expect_err(msig_hist(&f, &d, d.owner, two, 2),
                   NODUS_ERR_PROTOCOL_ERROR, "history: repeated limit");
    }
    {
        const arg_t z[1] = { ARG_U("limit", 0) };
        expect_err(msig_hist(&f, &d, d.owner, z, 1),
                   NODUS_ERR_PROTOCOL_ERROR, "history: limit 0");
    }
    {
        const arg_t o[1] = { ARG_U("limit", NODUS_DNAC_ADDR_HISTORY_MAX_LIMIT + 1) };
        expect_err(msig_hist(&f, &d, d.owner, o, 1),
                   NODUS_ERR_PROTOCOL_ERROR, "history: limit 101");
    }
    {
        const arg_t bi[2] = { ARG_U("limit", 10), ARG_U("bi", 1) };
        expect_err(msig_hist(&f, &d, d.owner, bi, 2),
                   NODUS_ERR_PROTOCOL_ERROR, "history: bi without before");
    }
    expect_err(msig_hist(&f, &d, d.owner, NULL, 0),
               NODUS_ERR_PROTOCOL_ERROR, "history: missing limit");

    /* the member gate on a descriptor whose address is not owner */
    {
        static const int K03[2] = {0, 3};
        desc_t d2;
        desc_make(&d2, K03, 2);
        r = msig_hist(&f, &d2, d.owner, lim10, 1);
        expect_err(r, NODUS_ERR_NOT_AUTHENTICATED,
                   "history: descriptor address != owner");
        CHECK(strcmp(r->msg, msg_nm) == 0, "history: same message");
    }

    /* the client decoder over a dnac_msig_addr_history reply */
    {
        uint8_t buf[512];
        cbor_encoder_t enc;
        nodus_dnac_addr_history_result_t hr;
        cbor_encoder_init(&enc, buf, sizeof(buf));
        cbor_encode_map(&enc, 4);
        cbor_encode_cstr(&enc, "t"); cbor_encode_uint(&enc, 9);
        cbor_encode_cstr(&enc, "y"); cbor_encode_cstr(&enc, "r");
        cbor_encode_cstr(&enc, "q");
        cbor_encode_cstr(&enc, "dnac_msig_addr_history");
        cbor_encode_cstr(&enc, "r");
        cbor_encode_map(&enc, 4);
        cbor_encode_cstr(&enc, "count");       cbor_encode_uint(&enc, 0);
        cbor_encode_cstr(&enc, "enabled");     cbor_encode_bool(&enc, true);
        cbor_encode_cstr(&enc, "from_height"); cbor_encode_uint(&enc, 5);
        cbor_encode_cstr(&enc, "entries");     cbor_encode_array(&enc, 0);
        size_t blen = cbor_encoder_len(&enc);
        CHECK(blen > 0, "crafted history reply");
        CHECK(nodus_dnac_addr_history_decode(buf, blen, &hr) == 0 &&
              hr.count == 0 && hr.enabled && hr.from_height == 5,
              "the dnac_addr_history decoder reads a dnac_msig_addr_history "
              "reply");
        nodus_client_free_addr_history_result(&hr);
    }
    fx_close(&f);
}

/* The member gate lives in the builder itself: a caller that skips the
 * handler still has to present a member key. */
static void t_builder_gate(void)
{
    fx_t f; desc_t d, d_other;
    uint8_t owner_raw[64], other_raw[64], pk[PK];
    fx_open(&f, "buildergate");
    desc_make(&d, K012, 3);
    static const int K03[2] = {0, 3};
    desc_make(&d_other, K03, 2);
    CHECK(nodus_witness_owner_hex_to_raw(d.owner, 128, owner_raw) == 0,
          "owner raw");
    CHECK(nodus_witness_owner_hex_to_raw(d_other.owner, 128, other_raw) == 0,
          "other owner raw");

    /* nodus_witness_msig_member_ok */
    for (int k = 0; k < 3; k++) {
        key_fill(k, pk);
        CHECK(nodus_witness_msig_member_ok(pk, owner_raw, d.d, d.len),
              "each descriptor key is a member");
    }
    key_fill(3, pk);
    CHECK(!nodus_witness_msig_member_ok(pk, owner_raw, d.d, d.len),
          "key 3 is not a member of d");
    CHECK(nodus_witness_msig_member_ok(pk, other_raw, d_other.d,
                                       d_other.len),
          "key 3 is a member of d_other at d_other's address");
    CHECK(!nodus_witness_msig_member_ok(pk, owner_raw, d_other.d,
                                        d_other.len),
          "d_other's address is not owner");
    {
        desc_t bad = d;
        memcpy(bad.d + DNA_MSIG_HDR_LEN, d.d + DNA_MSIG_HDR_LEN + PK, PK);
        memcpy(bad.d + DNA_MSIG_HDR_LEN + PK, d.d + DNA_MSIG_HDR_LEN, PK);
        key_fill(0, pk);
        CHECK(!nodus_witness_msig_member_ok(pk, owner_raw, bad.d, bad.len),
              "a disordered descriptor admits nobody");
    }
    key_fill(0, pk);
    CHECK(!nodus_witness_msig_member_ok(NULL, owner_raw, d.d, d.len),
          "NULL key");
    CHECK(!nodus_witness_msig_member_ok(pk, NULL, d.d, d.len),
          "NULL owner");
    CHECK(!nodus_witness_msig_member_ok(pk, owner_raw, NULL, d.len),
          "NULL descriptor");
    CHECK(!nodus_witness_msig_member_ok(pk, owner_raw, d.d, 0),
          "empty descriptor");

    /* nodus_witness_msig_addr_history_build called directly */
    uint8_t *frame = NULL;
    size_t   frame_len = 0;
    int      ecode = 0;
    char     emsg[128];

    key_fill(3, pk);
    CHECK(nodus_witness_msig_addr_history_build(
              f.w, 7, pk, d.d, d.len, d.owner, NULL, 10, &frame,
              &frame_len, &ecode, emsg, sizeof(emsg)) == -1 &&
          ecode == NODUS_ERR_NOT_AUTHENTICATED && frame == NULL &&
          frame_len == 0 &&
          strcmp(emsg, NODUS_WITNESS_MSIG_NOT_MEMBER) == 0,
          "builder: non-member key refused with the handler's text");

    CHECK(nodus_witness_msig_addr_history_build(
              f.w, 7, NULL, d.d, d.len, d.owner, NULL, 10, &frame,
              &frame_len, &ecode, emsg, sizeof(emsg)) == -1 &&
          ecode == NODUS_ERR_NOT_AUTHENTICATED && frame == NULL &&
          strcmp(emsg, NODUS_WITNESS_MSIG_NOT_MEMBER) == 0,
          "builder: no key refused");

    key_fill(0, pk);
    CHECK(nodus_witness_msig_addr_history_build(
              f.w, 7, pk, NULL, 0, d.owner, NULL, 10, &frame,
              &frame_len, &ecode, emsg, sizeof(emsg)) == -1 &&
          ecode == NODUS_ERR_NOT_AUTHENTICATED && frame == NULL &&
          strcmp(emsg, NODUS_WITNESS_MSIG_NOT_MEMBER) == 0,
          "builder: no descriptor refused");

    CHECK(nodus_witness_msig_addr_history_build(
              f.w, 7, pk, d_other.d, d_other.len, d.owner, NULL, 10,
              &frame, &frame_len, &ecode, emsg, sizeof(emsg)) == -1 &&
          ecode == NODUS_ERR_NOT_AUTHENTICATED && frame == NULL &&
          strcmp(emsg, NODUS_WITNESS_MSIG_NOT_MEMBER) == 0,
          "builder: a member of another descriptor refused");

    {
        char upper[129];
        snprintf(upper, sizeof(upper), "%s", d.owner);
        for (int i = 0; i < 128; i++) {
            if (upper[i] >= 'a' && upper[i] <= 'f') {
                upper[i] = (char)(upper[i] - 'a' + 'A');
                break;
            }
        }
        CHECK(strcmp(upper, d.owner) != 0, "an uppercase letter was made");
        CHECK(nodus_witness_msig_addr_history_build(
                  f.w, 7, pk, d.d, d.len, upper, NULL, 10, &frame,
                  &frame_len, &ecode, emsg, sizeof(emsg)) == -1 &&
              ecode == NODUS_ERR_PROTOCOL_ERROR && frame == NULL,
              "builder: malformed owner is a PROTOCOL_ERROR");
    }

    CHECK(nodus_witness_msig_addr_history_build(
              f.w, 7, pk, d.d, d.len, d.owner, NULL, 10, &frame,
              &frame_len, &ecode, emsg, sizeof(emsg)) == -1 &&
          ecode == NODUS_ERR_NOT_FOUND && frame == NULL,
          "builder: a member passes the gate (NOT_FOUND: no version-3 "
          "chain in this fixture)");
    fx_close(&f);
}

static void t_dnac_utxo_same(void)
{
    fx_t f;
    char me[129];
    uint8_t raw[64];
    fx_open(&f, "dnacutxo");
    fx_session(&f, true, 2);
    memcpy(raw, f.conn->peer_id.bytes, 64);
    hex64(raw, me);
    plant_coin(&f, me, 0x71, 42);

    arg_t a[2] = { ARG_T("owner", me, 128), ARG_U("max", 10) };
    reply_t *r = call(&f, "dnac_utxo", build_req("dnac_utxo", a, 2, false));
    CHECK(r->type == 'r' && strcmp(r->q, "dnac_utxo") == 0,
          "dnac_utxo answers its owner, q = dnac_utxo");
    CHECK(r->rkeys == 3 && !r->has_trunc && strcmp(r->last_rkey, "utxos") == 0,
          "dnac_utxo: still exactly count / block_height / utxos");

    nodus_dnac_utxo_result_t res;
    bool t = false;
    CHECK(nodus_client_test_parse_utxo(r->payload, r->len, &res) == 0 &&
          res.count == 1 && res.entries[0].amount == 42,
          "dnac_utxo decoder unchanged");
    nodus_client_free_utxo_result(&res);
    CHECK(nodus_client_test_parse_msig_utxo(r->payload, r->len, &res, &t) ==
          NODUS_ERR_PROTOCOL_ERROR && res.entries == NULL,
          "the msig decoder refuses a reply without trunc");

    /* C11 unchanged: another owner */
    desc_t d;
    desc_make(&d, K012, 3);
    arg_t b[2] = { ARG_T("owner", d.owner, 128), ARG_B("msig", d.d, d.len) };
    r = call(&f, "dnac_utxo", build_req("dnac_utxo", b, 2, false));
    expect_err(r, NODUS_ERR_NOT_AUTHENTICATED,
               "dnac_utxo ignores msig and keeps C11 (key 2 is a member, "
               "still refused there)");
    fx_close(&f);
}

/* BUGS.md Z-11: dnac_utxo's owner is strict (exactly 128 lowercase hex,
 * the shape nodus_witness_owner_hex_to_raw accepts), a coin-store fault
 * and a chain-height fault are INTERNAL_ERROR, never an empty success. */
static reply_t *dnac_utxo_owner(fx_t *f, const char *owner, size_t len)
{
    arg_t a[1] = { ARG_T("owner", owner, len) };
    return call(f, "dnac_utxo", build_req("dnac_utxo", a, 1, false));
}

static void t_dnac_utxo_strict(void)
{
    fx_t f;
    char me[129];
    char own[400];
    uint8_t raw[64];
    fx_open(&f, "dnacutxostrict");
    fx_session(&f, true, 2);            /* peer_id 0xA2.. → "a2a2…" */
    memcpy(raw, f.conn->peer_id.bytes, 64);
    hex64(raw, me);
    plant_coin(&f, me, 0x72, 43);

    /* the success path still answers the session's own coins */
    reply_t *r = dnac_utxo_owner(&f, me, 128);
    CHECK(r->type == 'r' && r->rkeys == 3 && !r->has_trunc,
          "strict: a canonical owner == session still answers");

    /* uppercase: the session's own address, one letter raised */
    memcpy(own, me, 129);
    for (int i = 0; i < 128; i++)
        if (own[i] >= 'a' && own[i] <= 'f') { own[i] = (char)(own[i] - 32); break; }
    CHECK(strcmp(own, me) != 0, "an uppercase letter was made");
    expect_err(dnac_utxo_owner(&f, own, 128), NODUS_ERR_PROTOCOL_ERROR,
               "dnac_utxo: uppercase owner");

    /* 127 / 129 characters (both used to reach C11 as NOT_AUTHENTICATED) */
    expect_err(dnac_utxo_owner(&f, me, 127), NODUS_ERR_PROTOCOL_ERROR,
               "dnac_utxo: 127-character owner");
    memcpy(own, me, 128); own[128] = '0'; own[129] = '\0';
    expect_err(dnac_utxo_owner(&f, own, 129), NODUS_ERR_PROTOCOL_ERROR,
               "dnac_utxo: 129-character owner");

    /* longer than the old char[256] copy: no truncation, a refusal */
    memset(own, '0', sizeof(own));
    memcpy(own, me, 128);
    expect_err(dnac_utxo_owner(&f, own, sizeof(own)),
               NODUS_ERR_PROTOCOL_ERROR, "dnac_utxo: 400-character owner");

    /* 128 characters, one not hex */
    memcpy(own, me, 129);
    own[5] = 'g';
    expect_err(dnac_utxo_owner(&f, own, 128), NODUS_ERR_PROTOCOL_ERROR,
               "dnac_utxo: non-hex owner");

    /* empty text and a byte string */
    expect_err(dnac_utxo_owner(&f, "", 0), NODUS_ERR_PROTOCOL_ERROR,
               "dnac_utxo: empty owner");
    {
        arg_t a[1] = { ARG_B("owner", me, 128) };
        expect_err(call(&f, "dnac_utxo", build_req("dnac_utxo", a, 1, false)),
                   NODUS_ERR_PROTOCOL_ERROR, "dnac_utxo: owner as bytes");
    }

    /* C11 still refuses a canonical owner that is not the session */
    memset(own, 'b', 128); own[128] = '\0';
    expect_err(dnac_utxo_owner(&f, own, 128), NODUS_ERR_NOT_AUTHENTICATED,
               "dnac_utxo: canonical but foreign owner keeps C11");

    /* the coin store unreadable → INTERNAL_ERROR, not count 0 */
    {
        sqlite3 *db = f.w->db;
        f.w->db = NULL;
        expect_err(dnac_utxo_owner(&f, me, 128), NODUS_ERR_INTERNAL_ERROR,
                   "dnac_utxo: a store fault is INTERNAL_ERROR, never an "
                   "empty list");
        f.w->db = db;
    }

    /* the chain height unreadable (the legacy `blocks` table this
     * non-successor fixture reads its height from is gone) while the coin
     * read still works → INTERNAL_ERROR, not block_height 0 */
    CHECK(!f.w->v2_successor, "fixture reads its height from `blocks`");
    CHECK(sqlite3_exec(f.w->db, "DROP TABLE blocks", NULL, NULL, NULL) ==
          SQLITE_OK, "drop the height table");
    expect_err(dnac_utxo_owner(&f, me, 128), NODUS_ERR_INTERNAL_ERROR,
               "dnac_utxo: a height fault is INTERNAL_ERROR, never "
               "block_height 0");
    {   /* the shared encoder: dnac_msig_utxo fails closed the same way */
        desc_t d;
        desc_make(&d, K012, 3);
        expect_err(msig_utxo(&f, d.owner, &d, false, 0),
                   NODUS_ERR_INTERNAL_ERROR,
                   "dnac_msig_utxo: a height fault is INTERNAL_ERROR");
    }
    fx_close(&f);
}

static void t_error_mapping(void)
{
    fx_t f;
    fx_open(&f, "errmap");

    /* the dispatcher's own answer to a method it lacks */
    reply_t *r = call(&f, "dnac_no_such_method",
                      build_req("dnac_no_such_method", NULL, 0, true));
    expect_err(r, NODUS_ERR_PROTOCOL_ERROR, "unknown method answer");
    CHECK(strcmp(r->msg, NODUS_DNAC_UNKNOWN_METHOD_MSG) == 0,
          "the dispatcher sends the contract text");
    CHECK(nodus_client_test_msig_error_rc(r->payload, r->len) ==
          NODUS_CLIENT_ERR_METHOD_UNSUPPORTED,
          "the client maps it to METHOD_UNSUPPORTED");

    /* other PROTOCOL_ERROR text stays PROTOCOL_ERROR */
    r = call(&f, "dnac_msig_utxo", build_req("dnac_msig_utxo", NULL, 0, true));
    expect_err(r, NODUS_ERR_PROTOCOL_ERROR, "args-less msig_utxo");
    CHECK(nodus_client_test_msig_error_rc(r->payload, r->len) ==
          NODUS_ERR_PROTOCOL_ERROR, "another PROTOCOL_ERROR stays 7");

    /* NOT_AUTHENTICATED stays NOT_AUTHENTICATED */
    fx_session(&f, false, -1);
    r = call(&f, "dnac_msig_utxo", build_req("dnac_msig_utxo", NULL, 0, true));
    CHECK(nodus_client_test_msig_error_rc(r->payload, r->len) ==
          NODUS_ERR_NOT_AUTHENTICATED, "NOT_AUTHENTICATED stays 1");

    /* a non-bool trunc is refused */
    {
        uint8_t buf[256];
        cbor_encoder_t enc;
        nodus_dnac_utxo_result_t res;
        bool t = false;
        cbor_encoder_init(&enc, buf, sizeof(buf));
        cbor_encode_map(&enc, 4);
        cbor_encode_cstr(&enc, "t"); cbor_encode_uint(&enc, 3);
        cbor_encode_cstr(&enc, "y"); cbor_encode_cstr(&enc, "r");
        cbor_encode_cstr(&enc, "q"); cbor_encode_cstr(&enc, "dnac_msig_utxo");
        cbor_encode_cstr(&enc, "r");
        cbor_encode_map(&enc, 4);
        cbor_encode_cstr(&enc, "count");        cbor_encode_uint(&enc, 0);
        cbor_encode_cstr(&enc, "block_height"); cbor_encode_uint(&enc, 0);
        cbor_encode_cstr(&enc, "utxos");        cbor_encode_array(&enc, 0);
        cbor_encode_cstr(&enc, "trunc");        cbor_encode_uint(&enc, 1);
        size_t blen = cbor_encoder_len(&enc);
        CHECK(blen > 0, "crafted reply");
        CHECK(nodus_client_test_parse_msig_utxo(buf, blen, &res, &t) ==
              NODUS_ERR_PROTOCOL_ERROR, "trunc as a uint is refused");
    }
    fx_close(&f);
}

/* ── dnac_msig_utxo "nul" (2026-10-13, `msig sign`'s input check) ───── */

/* dnac_msig_utxo {owner, msig, nul:[n × 64-byte bstr of bytes nf[i]]}
 * (+ "max" when with_max). `elem_len` != 64 makes every element that
 * long; `as_array` false sends "nul" as one byte string instead. */
static size_t nul_req(const char *owner, const desc_t *d, const uint8_t *nf,
                      size_t n, bool with_max, size_t elem_len,
                      bool as_array, bool twice)
{
    cbor_encoder_t enc;
    uint8_t el[80];
    cbor_encoder_init(&enc, g_req, sizeof(g_req));
    cbor_encode_map(&enc, 4);
    cbor_encode_cstr(&enc, "t"); cbor_encode_uint(&enc, 77);
    cbor_encode_cstr(&enc, "y"); cbor_encode_cstr(&enc, "q");
    cbor_encode_cstr(&enc, "q"); cbor_encode_cstr(&enc, "dnac_msig_utxo");
    cbor_encode_cstr(&enc, "a");
    cbor_encode_map(&enc, 3 + (with_max ? 1u : 0u) + (twice ? 1u : 0u));
    cbor_encode_cstr(&enc, "owner");
    cbor_encode_tstr(&enc, owner, strlen(owner));
    cbor_encode_cstr(&enc, "msig");
    cbor_encode_bstr(&enc, d->d, d->len);
    for (int rep = 0; rep < (twice ? 2 : 1); rep++) {
        cbor_encode_cstr(&enc, "nul");
        if (!as_array) {
            memset(el, nf[0], 64);
            cbor_encode_bstr(&enc, el, 64);
            continue;
        }
        cbor_encode_array(&enc, n);
        for (size_t i = 0; i < n; i++) {
            memset(el, nf[i], sizeof(el));
            cbor_encode_bstr(&enc, el, elem_len);
        }
    }
    if (with_max) {
        cbor_encode_cstr(&enc, "max");
        cbor_encode_uint(&enc, 5);
    }
    size_t len = cbor_encoder_len(&enc);
    CHECK(len > 0, "nul request encodes");
    return len;
}

/* the client-side nullifier array for bytes nf[0..n) */
static void nuls_fill(uint8_t (*out)[64], const uint8_t *nf, size_t n)
{
    for (size_t i = 0; i < n; i++) memset(out[i], nf[i], 64);
}

static void t_nul(void)
{
    fx_t f; desc_t d, d_other;
    static const int K123[3] = {1, 2, 3};
    fx_open(&f, "nul");
    desc_make(&d, K012, 3);
    desc_make(&d_other, K123, 3);
    plant_coin(&f, d.owner, 0x31, 700);
    plant_coin_tok(&f, d.owner, 0x32, 500, 0x77);      /* another token  */
    plant_coin(&f, d_other.owner, 0x33, 900);           /* not the vault's */
    fx_session(&f, true, 1);

    /* the named coins only: 0x31 (native), 0x32 (token 0x77..), 0x33 is
     * another owner's, 0x34 does not exist */
    {
        static const uint8_t nf[4] = {0x31, 0x32, 0x33, 0x34};
        uint8_t nuls[4][64];
        nuls_fill(nuls, nf, 4);
        reply_t *r = call(&f, "dnac_msig_utxo",
                          nul_req(d.owner, &d, nf, 4, false, 64, true,
                                  false));
        CHECK(r->type == 'r' && strcmp(r->q, "dnac_msig_utxo") == 0,
              "nul: a member gets an answer");
        CHECK(r->rkeys == 5 && r->has_trunc &&
              strcmp(r->last_rkey, "nul") == 0,
              "nul: count / block_height / utxos / trunc, then the \"nul\" "
              "marker LAST");
        nodus_dnac_utxo_result_t res;
        CHECK(nodus_client_test_parse_msig_utxo_nuls(
                  r->payload, r->len, (const uint8_t (*)[64])nuls, 4,
                  &res) == 0, "nul: the client accepts the named answer");
        CHECK(res.count == 2, "nul: exactly the two vault coins named");
        CHECK(res.entries[0].nullifier[0] == 0x31 &&
              res.entries[1].nullifier[0] == 0x32,
              "nul: in request order");
        CHECK(strcmp(res.entries[0].owner, d.owner) == 0 &&
              strcmp(res.entries[1].owner, d.owner) == 0,
              "nul: owner = the vault address");
        CHECK(res.entries[0].amount == 700 && res.entries[1].amount == 500 &&
              res.entries[1].token_id[0] == 0x77 &&
              res.entries[0].token_id[0] == 0x00,
              "nul: any token, amounts as stored");
        nodus_client_free_utxo_result(&res);

        /* the client refuses the same reply checked against another list:
         * the marker (4) != 3 asked; a returned coin (0x32) not asked */
        CHECK(nodus_client_test_parse_msig_utxo_nuls(
                  r->payload, r->len, (const uint8_t (*)[64])nuls, 3,
                  &res) == NODUS_ERR_PROTOCOL_ERROR && res.count == 0,
              "nul: a marker that is not the count asked is refused");
        static const uint8_t nf2[4] = {0x31, 0x35, 0x36, 0x37};
        uint8_t nuls2[4][64];
        nuls_fill(nuls2, nf2, 4);
        CHECK(nodus_client_test_parse_msig_utxo_nuls(
                  r->payload, r->len, (const uint8_t (*)[64])nuls2, 4,
                  &res) == NODUS_ERR_PROTOCOL_ERROR && res.count == 0,
              "nul: a returned coin that was not asked is refused");
    }

    /* an OLD node skips "nul" and answers the page — no marker: the
     * client refuses it (here: the page answer of today's request) */
    {
        static const uint8_t nf[1] = {0x31};
        uint8_t nuls[1][64];
        nuls_fill(nuls, nf, 1);
        reply_t *r = msig_utxo(&f, d.owner, &d, false, 0);
        CHECK(r->type == 'r' && r->rkeys == 4 &&
              strcmp(r->last_rkey, "trunc") == 0,
              "no nul: the answer is exactly as before (4 keys, trunc "
              "last)");
        nodus_dnac_utxo_result_t res;
        CHECK(nodus_client_test_parse_msig_utxo_nuls(
                  r->payload, r->len, (const uint8_t (*)[64])nuls, 1,
                  &res) == NODUS_ERR_PROTOCOL_ERROR && res.count == 0,
              "nul: a reply without the marker (a node that ignored "
              "\"nul\") is refused");
        bool trunc = true;
        CHECK(nodus_client_test_parse_msig_utxo(r->payload, r->len, &res,
                                                &trunc) == 0 &&
              res.count == 2 && !trunc,
              "no nul: the page decoder is unchanged");
        nodus_client_free_utxo_result(&res);
    }

    /* argument refusals, each PROTOCOL_ERROR with a member session */
    {
        static const uint8_t asc[2] = {0x31, 0x32};
        static const uint8_t desc_order[2] = {0x32, 0x31};
        static const uint8_t dup[2] = {0x31, 0x31};
        static uint8_t many[16];
        for (int i = 0; i < 16; i++) many[i] = (uint8_t)(0x40 + i);
        expect_err(call(&f, "dnac_msig_utxo",
                        nul_req(d.owner, &d, asc, 0, false, 64, true,
                                false)),
                   NODUS_ERR_PROTOCOL_ERROR, "nul: an empty array");
        expect_err(call(&f, "dnac_msig_utxo",
                        nul_req(d.owner, &d, many, 16, false, 64, true,
                                false)),
                   NODUS_ERR_PROTOCOL_ERROR, "nul: 16 entries (> 15)");
        expect_err(call(&f, "dnac_msig_utxo",
                        nul_req(d.owner, &d, desc_order, 2, false, 64, true,
                                false)),
                   NODUS_ERR_PROTOCOL_ERROR, "nul: not ascending");
        expect_err(call(&f, "dnac_msig_utxo",
                        nul_req(d.owner, &d, dup, 2, false, 64, true,
                                false)),
                   NODUS_ERR_PROTOCOL_ERROR, "nul: a duplicate");
        expect_err(call(&f, "dnac_msig_utxo",
                        nul_req(d.owner, &d, asc, 2, false, 63, true,
                                false)),
                   NODUS_ERR_PROTOCOL_ERROR, "nul: a 63-byte element");
        expect_err(call(&f, "dnac_msig_utxo",
                        nul_req(d.owner, &d, asc, 2, false, 64, false,
                                false)),
                   NODUS_ERR_PROTOCOL_ERROR, "nul: not an array");
        expect_err(call(&f, "dnac_msig_utxo",
                        nul_req(d.owner, &d, asc, 2, true, 64, true,
                                false)),
                   NODUS_ERR_PROTOCOL_ERROR, "nul and max together");
        expect_err(call(&f, "dnac_msig_utxo",
                        nul_req(d.owner, &d, asc, 2, false, 64, true,
                                true)),
                   NODUS_ERR_PROTOCOL_ERROR, "nul repeated");
        /* 15 entries is the bound, accepted */
        reply_t *r = call(&f, "dnac_msig_utxo",
                          nul_req(d.owner, &d, many, 15, false, 64, true,
                                  false));
        CHECK(r->type == 'r' && strcmp(r->last_rkey, "nul") == 0,
              "nul: 15 entries accepted");
    }

    /* the member gate is unchanged: a non-member asking by name */
    {
        static const uint8_t nf[1] = {0x31};
        fx_session(&f, true, 3);                /* key 3: not in d     */
        expect_err(call(&f, "dnac_msig_utxo",
                        nul_req(d.owner, &d, nf, 1, false, 64, true, false)),
                   NODUS_ERR_NOT_AUTHENTICATED,
                   "nul: a non-member is NOT_AUTHENTICATED");
        fx_session(&f, true, 1);
    }

    /* a store fault answers INTERNAL_ERROR, never an empty list */
    {
        static const uint8_t nf[1] = {0x31};
        sqlite3 *db = f.w->db;
        f.w->db = NULL;
        expect_err(call(&f, "dnac_msig_utxo",
                        nul_req(d.owner, &d, nf, 1, false, 64, true, false)),
                   NODUS_ERR_INTERNAL_ERROR,
                   "nul: a store fault is INTERNAL_ERROR");
        f.w->db = db;
    }
    fx_close(&f);
}

/* the capped page no longer hides an input: cap + 1 coins, the named one
 * the SMALLEST (outside the amount-DESC page) */
static void t_nul_beyond_page(void)
{
    fx_t f; desc_t d;
    fx_open(&f, "nulpage");
    desc_make(&d, K012, 3);
    for (unsigned c = 0; c < NODUS_DNAC_MAX_UTXO_RESULTS; c++)
        plant_coin_idx(&f, d.owner, c, 1000u + (uint64_t)c, 0, 0);
    plant_coin(&f, d.owner, 0x20, 1);                   /* the smallest   */
    fx_session(&f, true, 0);

    nodus_dnac_utxo_result_t res;
    bool trunc = false;
    reply_t *r = msig_utxo(&f, d.owner, &d, false, 0);
    CHECK(nodus_client_test_parse_msig_utxo(r->payload, r->len, &res,
                                            &trunc) == 0 &&
          res.count == NODUS_DNAC_MAX_UTXO_RESULTS && trunc,
          "the page: cap of cap + 1, truncated");
    bool seen = false;
    for (int i = 0; i < res.count; i++)
        if (res.entries[i].nullifier[0] == 0x20) seen = true;
    CHECK(!seen, "the page does not carry the smallest coin");
    nodus_client_free_utxo_result(&res);

    static const uint8_t nf[1] = {0x20};
    uint8_t nuls[1][64];
    nuls_fill(nuls, nf, 1);
    r = call(&f, "dnac_msig_utxo",
             nul_req(d.owner, &d, nf, 1, false, 64, true, false));
    CHECK(nodus_client_test_parse_msig_utxo_nuls(
              r->payload, r->len, (const uint8_t (*)[64])nuls, 1,
              &res) == 0 && res.count == 1 &&
          res.entries[0].nullifier[0] == 0x20 && res.entries[0].amount == 1,
          "nul: the named coin is answered whatever the page holds");
    nodus_client_free_utxo_result(&res);
    fx_close(&f);
}

/* dnac_utxo "tok" (operator 2026-10-22, decision 2026-10-22-testnet-test-
 * tokens-faucet-dex.md answer 3): the token-only listing, its refusals, and
 * the client's refusal of a mixed answer. */
static reply_t *utxo_tok(fx_t *f, const char *owner, const void *tok,
                         size_t tok_len, bool with_max, uint64_t max)
{
    arg_t a[3];
    size_t n = 0;
    a[n++] = (arg_t)ARG_T("owner", owner, 128);
    if (with_max) a[n++] = (arg_t)ARG_U("max", max);
    if (tok) a[n++] = (arg_t)ARG_B("tok", tok, tok_len);
    return call(f, "dnac_utxo", build_req("dnac_utxo", a, n, false));
}

static void t_dnac_utxo_token(void)
{
    fx_t f;
    char me[129], other[129];
    uint8_t raw[64], tokA[64], tokB[64], tokC[64], tok0[64];
    nodus_dnac_utxo_result_t res;
    reply_t *r;

    fx_open(&f, "utxotok");
    fx_session(&f, true, 2);
    memcpy(raw, f.conn->peer_id.bytes, 64);
    hex64(raw, me);
    memset(other, 'f', 128); other[128] = '\0';
    memset(tokA, 0xA1, 64); memset(tokB, 0xB2, 64);
    memset(tokC, 0xC3, 64); memset(tok0, 0, 64);

    plant_coin(&f, me, 0x81, 100);                /* native */
    plant_coin(&f, me, 0x82, 50);                 /* native */
    plant_coin_tok(&f, me, 0x83, 70, 0xA1);       /* token A */
    plant_coin_tok(&f, me, 0x84, 70, 0xA1);       /* token A, same amount */
    plant_coin_tok(&f, me, 0x85, 5, 0xA1);        /* token A */
    plant_coin_tok(&f, me, 0x86, 999, 0xB2);      /* token B */
    plant_coin_tok(&f, other, 0x87, 8000, 0xA1);  /* another owner's A */

    /* no "tok": every token, amount DESC then nullifier ASC, 3 keys */
    r = utxo_tok(&f, me, NULL, 0, false, 0);
    CHECK(r->type == 'r' && r->rkeys == 3 && !r->has_trunc,
          "no tok: the unchanged three-key answer");
    CHECK(nodus_client_test_parse_utxo(r->payload, r->len, &res) == 0 &&
          res.count == 6 && res.entries[0].amount == 999 &&
          res.entries[1].amount == 100 && res.entries[2].amount == 70 &&
          res.entries[3].amount == 70 && res.entries[4].amount == 50 &&
          res.entries[5].amount == 5 &&
          res.entries[2].nullifier[0] == 0x83 &&
          res.entries[3].nullifier[0] == 0x84,
          "no tok: all six coins of the owner, same order as before");
    nodus_client_free_utxo_result(&res);

    /* the client refuses that mixed answer when it asked for token A */
    CHECK(nodus_client_test_parse_utxo_token(r->payload, r->len, tokA, &res)
          == NODUS_CLIENT_ERR_TOKEN_FILTER_IGNORED &&
          res.entries == NULL && res.count == 0,
          "client: a mixed answer to a token request is refused, freed");
    CHECK(nodus_client_test_parse_utxo_token(r->payload, r->len, tok0, &res)
          == NODUS_CLIENT_ERR_TOKEN_FILTER_IGNORED && res.entries == NULL,
          "client: the mixed answer is refused for the native id too");

    /* tok A: only A's three coins, same order, 3 keys */
    r = utxo_tok(&f, me, tokA, 64, false, 0);
    CHECK(r->type == 'r' && r->rkeys == 3 && !r->has_trunc,
          "tok: same three-key response shape");
    CHECK(nodus_client_test_parse_utxo_token(r->payload, r->len, tokA, &res)
          == 0 && res.count == 3 && res.entries[0].amount == 70 &&
          res.entries[1].amount == 70 && res.entries[2].amount == 5 &&
          res.entries[0].nullifier[0] == 0x83 &&
          res.entries[1].nullifier[0] == 0x84 &&
          memcmp(res.entries[0].token_id, tokA, 64) == 0 &&
          strcmp(res.entries[0].owner, me) == 0,
          "tok A: this owner's A coins only, amount DESC / nullifier ASC "
          "(the other owner's 8000 coin is absent)");
    nodus_client_free_utxo_result(&res);
    CHECK(nodus_client_test_parse_utxo_token(r->payload, r->len, tokB, &res)
          == NODUS_CLIENT_ERR_TOKEN_FILTER_IGNORED,
          "client: an A-only answer is refused for a B request");

    /* the all-zero id = native only */
    r = utxo_tok(&f, me, tok0, 64, false, 0);
    CHECK(nodus_client_test_parse_utxo_token(r->payload, r->len, tok0, &res)
          == 0 && res.count == 2 && res.entries[0].amount == 100 &&
          res.entries[1].amount == 50,
          "tok zero: native coins only");
    nodus_client_free_utxo_result(&res);

    /* tok B, and a token the owner does not hold (success, empty) */
    r = utxo_tok(&f, me, tokB, 64, false, 0);
    CHECK(nodus_client_test_parse_utxo(r->payload, r->len, &res) == 0 &&
          res.count == 1 && res.entries[0].amount == 999, "tok B: one coin");
    nodus_client_free_utxo_result(&res);
    r = utxo_tok(&f, me, tokC, 64, false, 0);
    CHECK(r->type == 'r' && nodus_client_test_parse_utxo_token(
              r->payload, r->len, tokC, &res) == 0 && res.count == 0,
          "tok of an unheld token: an empty success");

    /* "max" applies to the filtered list: the first of tok A's order */
    r = utxo_tok(&f, me, tokA, 64, true, 1);
    CHECK(nodus_client_test_parse_utxo_token(r->payload, r->len, tokA, &res)
          == 0 && res.count == 1 && res.entries[0].nullifier[0] == 0x83,
          "tok A, max 1: the first coin of the filtered order");
    nodus_client_free_utxo_result(&res);

    /* refusals: never silently ignored */
    expect_err(utxo_tok(&f, me, tokA, 63, false, 0), NODUS_ERR_PROTOCOL_ERROR,
               "tok of 63 bytes refused");
    {
        uint8_t long_tok[65];
        memset(long_tok, 0xA1, sizeof(long_tok));
        expect_err(utxo_tok(&f, me, long_tok, 65, false, 0),
                   NODUS_ERR_PROTOCOL_ERROR, "tok of 65 bytes refused");
    }
    {
        arg_t a[2] = { ARG_T("owner", me, 128), ARG_T("tok", me, 64) };
        expect_err(call(&f, "dnac_utxo", build_req("dnac_utxo", a, 2, false)),
                   NODUS_ERR_PROTOCOL_ERROR, "tok as a text string refused");
        arg_t b[2] = { ARG_T("owner", me, 128), ARG_U("tok", 7) };
        expect_err(call(&f, "dnac_utxo", build_req("dnac_utxo", b, 2, false)),
                   NODUS_ERR_PROTOCOL_ERROR, "tok as a uint refused");
        arg_t c[3] = { ARG_T("owner", me, 128), ARG_B("tok", tokA, 64),
                       ARG_B("tok", tokB, 64) };
        expect_err(call(&f, "dnac_utxo", build_req("dnac_utxo", c, 3, false)),
                   NODUS_ERR_PROTOCOL_ERROR, "a repeated tok refused");
    }

    /* the owner == session gate is unchanged with tok */
    expect_err(utxo_tok(&f, other, tokA, 64, false, 0),
               NODUS_ERR_NOT_AUTHENTICATED,
               "tok does not widen C11: a foreign owner is refused");
    fx_session(&f, false, -1);
    expect_err(utxo_tok(&f, me, tokA, 64, false, 0),
               NODUS_ERR_NOT_AUTHENTICATED,
               "tok without a session is refused");
    fx_close(&f);

    /* the cap: cap + 1 coins of one token → the cap largest */
    fx_open(&f, "utxotokcap");
    fx_session(&f, true, 2);
    memcpy(raw, f.conn->peer_id.bytes, 64);
    hex64(raw, me);
    for (unsigned c = 1; c <= NODUS_DNAC_MAX_UTXO_RESULTS + 1u; c++)
        plant_coin_idx(&f, me, c, (uint64_t)c, 0xA1, 0);
    r = utxo_tok(&f, me, tokA, 64, false, 0);
    CHECK(nodus_client_test_parse_utxo_token(r->payload, r->len, tokA, &res)
          == 0 && res.count == NODUS_DNAC_MAX_UTXO_RESULTS &&
          res.entries[0].amount == NODUS_DNAC_MAX_UTXO_RESULTS + 1u &&
          res.entries[NODUS_DNAC_MAX_UTXO_RESULTS - 1].amount == 2,
          "tok: capped at the cap, the largest coins kept");
    nodus_client_free_utxo_result(&res);
    fx_close(&f);
}

/* dnac_utxo with "sp" (bool `sp`), optional "max" and "tok" */
static reply_t *utxo_sp(fx_t *f, const char *owner, const void *tok,
                        bool with_max, uint64_t max, bool sp)
{
    arg_t a[4];
    size_t n = 0;
    a[n++] = (arg_t)ARG_T("owner", owner, 128);
    if (with_max) a[n++] = (arg_t)ARG_U("max", max);
    if (tok) a[n++] = (arg_t)ARG_B("tok", tok, 64);
    a[n++] = (arg_t)ARG_BOOL("sp", sp ? 1u : 0u);
    return call(f, "dnac_utxo", build_req("dnac_utxo", a, n, false));
}

/* dnac_utxo "sp" (operator 2026-11-26): only coins a spend in block tip + 1
 * may use, plus "trunc"; the client's sp decoder over that reply and over
 * the plain reply an older node sends. */
static void t_dnac_utxo_sp(void)
{
    fx_t f;
    char me[129];
    uint8_t raw[64], tokA[64];
    nodus_dnac_utxo_result_t res;
    bool trunc = true;
    reply_t *r;

    /* the operator's number (2026-11-26, "3 icin her ikisi de"): the cap is
     * 1000 — pinned here, since every other cap case is derived from it;
     * the node's own DNAC_MAX_UTXO_RESULTS is held equal by a
     * _Static_assert in nodus_witness_handlers.c */
    CHECK(NODUS_DNAC_MAX_UTXO_RESULTS == 1000, "the coin-list cap is 1000");

    fx_open(&f, "utxosp");
    fx_session(&f, true, 2);
    memcpy(raw, f.conn->peer_id.bytes, 64);
    hex64(raw, me);
    memset(tokA, 0xA1, 64);
    uint64_t tip = 0;
    CHECK(nodus_witness_block_height_checked(f.w, &tip) == 0,
          "sp: the fixture's tip reads");

    /* native: amounts 10..14 unlocked at the tip (unlock = tip: a spend in
     * tip + 1 may use it), 20..22 locked (unlock = tip + 1: refused there);
     * token A: 30 unlocked, 40 locked */
    for (unsigned c = 0; c < 5; c++)
        plant_coin_idx(&f, me, c, 10u + c, 0, tip);
    for (unsigned c = 5; c < 8; c++)
        plant_coin_idx(&f, me, c, 15u + c, 0, tip + 1u);
    plant_coin_idx(&f, me, 8, 30, 0xA1, 0);
    plant_coin_idx(&f, me, 9, 40, 0xA1, tip + 1u);

    r = utxo_sp(&f, me, NULL, false, 0, true);
    CHECK(r->type == 'r' && strcmp(r->q, "dnac_utxo") == 0 &&
          r->rkeys == 4 && r->has_trunc && strcmp(r->last_rkey, "trunc") == 0,
          "sp: four keys, \"trunc\" last");
    CHECK(nodus_client_test_parse_utxo_sp(r->payload, r->len, NULL,
                                          NODUS_DNAC_MAX_UTXO_RESULTS, &res,
                                          &trunc) == 0 &&
          res.count == 6 && !trunc && res.block_height == tip &&
          res.entries[0].amount == 30 && res.entries[1].amount == 14 &&
          res.entries[5].amount == 10,
          "sp: the six unlocked coins (both tokens), largest first, "
          "not truncated");
    for (int i = 0; i < res.count; i++)
        CHECK(res.entries[i].unlock_block <= tip,
              "sp: no listed coin is locked at the reported tip");
    nodus_client_free_utxo_result(&res);

    r = utxo_sp(&f, me, NULL, true, 4, true);
    CHECK(nodus_client_test_parse_utxo_sp(r->payload, r->len, NULL, 4, &res,
                                          &trunc) == 0 &&
          res.count == 4 && trunc && res.entries[3].amount == 12,
          "sp, max 4: the four largest unlocked coins, truncated");
    nodus_client_free_utxo_result(&res);
    r = utxo_sp(&f, me, NULL, true, 6, true);
    CHECK(nodus_client_test_parse_utxo_sp(r->payload, r->len, NULL, 6, &res,
                                          &trunc) == 0 &&
          res.count == 6 && !trunc,
          "sp, max 6 = every unlocked coin: not truncated");
    nodus_client_free_utxo_result(&res);

    static const uint8_t zero64[64] = {0};
    r = utxo_sp(&f, me, tokA, false, 0, true);
    CHECK(nodus_client_test_parse_utxo_sp(r->payload, r->len, tokA,
                                          NODUS_DNAC_MAX_UTXO_RESULTS, &res,
                                          &trunc) == 0 &&
          res.count == 1 && res.entries[0].amount == 30 && !trunc,
          "sp + tok A: the one unlocked A coin");
    nodus_client_free_utxo_result(&res);
    r = utxo_sp(&f, me, zero64, false, 0, true);
    CHECK(nodus_client_test_parse_utxo_sp(r->payload, r->len, zero64,
                                          NODUS_DNAC_MAX_UTXO_RESULTS, &res,
                                          &trunc) == 0 &&
          res.count == 5 && res.entries[0].amount == 14,
          "sp + tok zero: the five unlocked native coins");
    nodus_client_free_utxo_result(&res);

    /* sp false and no sp: the plain listing, locked coins included */
    r = utxo_sp(&f, me, NULL, false, 0, false);
    CHECK(r->type == 'r' && r->rkeys == 3 && !r->has_trunc,
          "sp false: the plain three-key answer");
    CHECK(nodus_client_test_parse_utxo(r->payload, r->len, &res) == 0 &&
          res.count == 10, "sp false: all ten coins, locked ones included");
    nodus_client_free_utxo_result(&res);

    /* the sp decoder over a plain reply (what a node that skips "sp"
     * sends): accepted, trunc derived from the page */
    r = utxo_tok(&f, me, NULL, 0, false, 0);
    CHECK(nodus_client_test_parse_utxo_sp(r->payload, r->len, NULL,
                                          NODUS_DNAC_MAX_UTXO_RESULTS, &res,
                                          &trunc) == 0 &&
          res.count == 10 && !trunc,
          "client: an old node's plain reply below its 100 cap: accepted, "
          "not truncated");
    nodus_client_free_utxo_result(&res);
    CHECK(nodus_client_test_parse_utxo_sp(r->payload, r->len, NULL, 10, &res,
                                          &trunc) == 0 && trunc,
          "client: a plain reply that fills the requested page may be cut");
    nodus_client_free_utxo_result(&res);

    /* "sp" malformed */
    {
        arg_t a[2] = { ARG_T("owner", me, 128), ARG_U("sp", 1) };
        expect_err(call(&f, "dnac_utxo", build_req("dnac_utxo", a, 2, false)),
                   NODUS_ERR_PROTOCOL_ERROR, "sp as a uint is refused");
        arg_t b[3] = { ARG_T("owner", me, 128), ARG_BOOL("sp", 1),
                       ARG_BOOL("sp", 1) };
        expect_err(call(&f, "dnac_utxo", build_req("dnac_utxo", b, 3, false)),
                   NODUS_ERR_PROTOCOL_ERROR, "a repeated sp is refused");
    }

    /* the cap applies after the lock filter: cap + 1 unlocked coins and
     * 50 larger locked ones → a full page of unlocked coins, truncated */
    fx_close(&f);
    fx_open(&f, "utxospcap");
    fx_session(&f, true, 2);
    memcpy(raw, f.conn->peer_id.bytes, 64);
    hex64(raw, me);
    CHECK(nodus_witness_block_height_checked(f.w, &tip) == 0,
          "sp cap: the tip reads");
    for (unsigned c = 0; c < 50; c++)
        plant_coin_idx(&f, me, c, 1000000u + c, 0, tip + 7u);
    for (unsigned c = 50; c < 51u + NODUS_DNAC_MAX_UTXO_RESULTS; c++)
        plant_coin_idx(&f, me, c, 1u + c, 0, 0);
    r = utxo_sp(&f, me, NULL, false, 0, true);
    CHECK(nodus_client_test_parse_utxo_sp(r->payload, r->len, NULL,
                                          NODUS_DNAC_MAX_UTXO_RESULTS, &res,
                                          &trunc) == 0 &&
          res.count == NODUS_DNAC_MAX_UTXO_RESULTS && trunc &&
          res.entries[0].unlock_block == 0 &&
          res.entries[0].amount == 51u + NODUS_DNAC_MAX_UTXO_RESULTS,
          "sp cap: the page is the cap largest UNLOCKED coins, truncated; "
          "the larger locked coins take no row");
    nodus_client_free_utxo_result(&res);
    r = utxo_tok(&f, me, NULL, 0, false, 0);
    CHECK(nodus_client_test_parse_utxo(r->payload, r->len, &res) == 0 &&
          res.count == NODUS_DNAC_MAX_UTXO_RESULTS &&
          res.entries[0].unlock_block == tip + 7u,
          "sp cap (control): the plain listing's page starts with the "
          "locked coins");
    nodus_client_free_utxo_result(&res);
    fx_close(&f);
}

/* Reply bytes for the token-filtered call, hand-built so a hostile node's
 * entry can be shaped: one utxo entry of amount 5 whose token id is carried
 * per `mode`. The client must read the token id of EVERY entry strictly. */
enum { TE_GOOD, TE_REPEATED_TID, TE_NO_TID, TE_SHORT_TID, TE_TID_TSTR,
       TE_NESTED_IDX,     /* idx holds ["tid", first]; the real tid = second */
       TE_AMOUNT_BSTR,    /* amount is a bstr, then a good tid(first) */
       TE_INT_KEY,        /* a uint key (7 -> 1), then a good tid(first) */
       TE_UNKNOWN_MAP,    /* unknown "zz" -> {"tid": second}, tid = first */
       /* response-map level (the entry is a good one unless said) */
       TE_R_COUNT_MAP,    /* "count": {"utxos":[A(first)]}, "utxos":[B(second)] */
       TE_R_COUNT_ARRAY,  /* "count": ["utxos", [A(first)]], "utxos":[B(second)] */
       TE_R_UTXOS_UINT,   /* "count": 0, "utxos": 7 */
       TE_R_NO_UTXOS,     /* "count": 0, "block_height": 3 */
       TE_R_TRUNC_ENTRY,  /* entry declares 3 pairs, ends after its 3rd key */
       TE_R_TRUNC_RESP,   /* response map declares 3 pairs, holds 2 */
       TE_R_COUNT_MISMATCH, /* "count": 2 over a one-entry list */
       TE_R_BH_MAP };     /* "block_height": {"utxos":[A(first)]}, "utxos":[B] */

/* one entry {"amount": 5, "tid": tid} */
static void craft_entry(cbor_encoder_t *enc, const uint8_t tid[64])
{
    cbor_encode_map(enc, 2);
    cbor_encode_cstr(enc, "amount"); cbor_encode_uint(enc, 5);
    cbor_encode_cstr(enc, "tid"); cbor_encode_bstr(enc, tid, 64);
}

static size_t craft_token_reply(uint8_t *buf, size_t cap, int mode,
                                const uint8_t first[64],
                                const uint8_t second[64])
{
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, cap);
    cbor_encode_map(&enc, 4);
    cbor_encode_cstr(&enc, "t"); cbor_encode_uint(&enc, 9);
    cbor_encode_cstr(&enc, "y"); cbor_encode_cstr(&enc, "r");
    cbor_encode_cstr(&enc, "q"); cbor_encode_cstr(&enc, "dnac_utxo");
    cbor_encode_cstr(&enc, "r");
    if (mode >= TE_R_COUNT_MAP) {
        switch (mode) {
        case TE_R_COUNT_MAP:
        case TE_R_BH_MAP:
            cbor_encode_map(&enc, 2);
            cbor_encode_cstr(&enc, mode == TE_R_COUNT_MAP ? "count"
                                                          : "block_height");
            cbor_encode_map(&enc, 1);
            cbor_encode_cstr(&enc, "utxos");
            cbor_encode_array(&enc, 1); craft_entry(&enc, first);
            cbor_encode_cstr(&enc, "utxos");
            cbor_encode_array(&enc, 1); craft_entry(&enc, second);
            break;
        case TE_R_COUNT_ARRAY:
            cbor_encode_map(&enc, 2);
            cbor_encode_cstr(&enc, "count");
            cbor_encode_array(&enc, 2);
            cbor_encode_cstr(&enc, "utxos");
            cbor_encode_array(&enc, 1); craft_entry(&enc, first);
            cbor_encode_cstr(&enc, "utxos");
            cbor_encode_array(&enc, 1); craft_entry(&enc, second);
            break;
        case TE_R_UTXOS_UINT:
            cbor_encode_map(&enc, 2);
            cbor_encode_cstr(&enc, "count"); cbor_encode_uint(&enc, 0);
            cbor_encode_cstr(&enc, "utxos"); cbor_encode_uint(&enc, 7);
            break;
        case TE_R_NO_UTXOS:
            cbor_encode_map(&enc, 2);
            cbor_encode_cstr(&enc, "count"); cbor_encode_uint(&enc, 0);
            cbor_encode_cstr(&enc, "block_height"); cbor_encode_uint(&enc, 3);
            break;
        case TE_R_TRUNC_ENTRY:
            cbor_encode_map(&enc, 2);
            cbor_encode_cstr(&enc, "count"); cbor_encode_uint(&enc, 1);
            cbor_encode_cstr(&enc, "utxos");
            cbor_encode_array(&enc, 1);
            cbor_encode_map(&enc, 3);
            cbor_encode_cstr(&enc, "amount"); cbor_encode_uint(&enc, 5);
            cbor_encode_cstr(&enc, "tid"); cbor_encode_bstr(&enc, first, 64);
            cbor_encode_cstr(&enc, "zz");   /* the value never comes */
            break;
        case TE_R_TRUNC_RESP:
            cbor_encode_map(&enc, 3);
            cbor_encode_cstr(&enc, "count"); cbor_encode_uint(&enc, 1);
            cbor_encode_cstr(&enc, "utxos");
            cbor_encode_array(&enc, 1); craft_entry(&enc, first);
            break;
        default: /* TE_R_COUNT_MISMATCH */
            cbor_encode_map(&enc, 2);
            cbor_encode_cstr(&enc, "count"); cbor_encode_uint(&enc, 2);
            cbor_encode_cstr(&enc, "utxos");
            cbor_encode_array(&enc, 1); craft_entry(&enc, first);
            break;
        }
        return cbor_encoder_len(&enc);
    }
    cbor_encode_map(&enc, 2);
    cbor_encode_cstr(&enc, "count"); cbor_encode_uint(&enc, 1);
    cbor_encode_cstr(&enc, "utxos");
    cbor_encode_array(&enc, 1);
    cbor_encode_map(&enc, mode == TE_NO_TID ? 1 :
                           (mode == TE_REPEATED_TID ||
                            mode == TE_INT_KEY ||
                            mode == TE_UNKNOWN_MAP) ? 3 :
                           mode == TE_NESTED_IDX ? 4 : 2);
    cbor_encode_cstr(&enc, "amount");
    if (mode == TE_AMOUNT_BSTR) cbor_encode_bstr(&enc, first, 8);
    else cbor_encode_uint(&enc, 5);
    switch (mode) {
    case TE_NESTED_IDX:
        cbor_encode_cstr(&enc, "idx");
        cbor_encode_array(&enc, 2);
        cbor_encode_cstr(&enc, "tid"); cbor_encode_bstr(&enc, first, 64);
        cbor_encode_cstr(&enc, "n"); cbor_encode_bstr(&enc, second, 64);
        cbor_encode_cstr(&enc, "tid"); cbor_encode_bstr(&enc, second, 64);
        break;
    case TE_AMOUNT_BSTR:
        cbor_encode_cstr(&enc, "tid"); cbor_encode_bstr(&enc, first, 64);
        break;
    case TE_INT_KEY:
        cbor_encode_uint(&enc, 7); cbor_encode_uint(&enc, 1);
        cbor_encode_cstr(&enc, "tid"); cbor_encode_bstr(&enc, first, 64);
        break;
    case TE_UNKNOWN_MAP:
        cbor_encode_cstr(&enc, "zz");
        cbor_encode_map(&enc, 1);
        cbor_encode_cstr(&enc, "tid"); cbor_encode_bstr(&enc, second, 64);
        cbor_encode_cstr(&enc, "tid"); cbor_encode_bstr(&enc, first, 64);
        break;
    case TE_GOOD:
        cbor_encode_cstr(&enc, "tid"); cbor_encode_bstr(&enc, first, 64);
        break;
    case TE_REPEATED_TID:
        cbor_encode_cstr(&enc, "tid"); cbor_encode_bstr(&enc, first, 64);
        cbor_encode_cstr(&enc, "tid"); cbor_encode_bstr(&enc, second, 64);
        break;
    case TE_SHORT_TID:
        cbor_encode_cstr(&enc, "tid"); cbor_encode_bstr(&enc, first, 63);
        break;
    case TE_TID_TSTR:
        cbor_encode_cstr(&enc, "tid"); cbor_encode_tstr(&enc, "x", 1);
        break;
    default: break;
    }
    return cbor_encoder_len(&enc);
}

static void t_dnac_utxo_token_strict_tid(void)
{
    uint8_t buf[1024], tokA[64], tokB[64], tok0[64];
    nodus_dnac_utxo_result_t res;
    size_t n;

    memset(tokA, 0xA1, 64); memset(tokB, 0xB2, 64); memset(tok0, 0, 64);

    /* control: one well-formed entry of the requested token is accepted */
    n = craft_token_reply(buf, sizeof(buf), TE_GOOD, tokA, NULL);
    CHECK(nodus_client_test_parse_utxo_token(buf, n, tokA, &res) == 0 &&
          res.count == 1 && memcmp(res.entries[0].token_id, tokA, 64) == 0,
          "strict tid: a single 64-byte tid of the requested token is accepted");
    nodus_client_free_utxo_result(&res);

    /* B then A for an A request: the last-wins reading would pass it */
    n = craft_token_reply(buf, sizeof(buf), TE_REPEATED_TID, tokB, tokA);
    CHECK(nodus_client_test_parse_utxo_token(buf, n, tokA, &res)
          == NODUS_ERR_PROTOCOL_ERROR && res.entries == NULL &&
          res.count == 0,
          "strict tid: a repeated tid (B then A) for an A request is refused");

    /* no tid: the entry would read as the all-zero id = native */
    n = craft_token_reply(buf, sizeof(buf), TE_NO_TID, NULL, NULL);
    CHECK(nodus_client_test_parse_utxo_token(buf, n, tok0, &res)
          == NODUS_ERR_PROTOCOL_ERROR && res.entries == NULL &&
          res.count == 0,
          "strict tid: a missing tid for a native request is refused");

    /* 63 bytes: ignored by the lenient reader, leaving the id all-zero */
    n = craft_token_reply(buf, sizeof(buf), TE_SHORT_TID, tokA, NULL);
    CHECK(nodus_client_test_parse_utxo_token(buf, n, tok0, &res)
          == NODUS_ERR_PROTOCOL_ERROR && res.entries == NULL &&
          res.count == 0,
          "strict tid: a 63-byte tid is refused");

    /* a tid of the wrong type */
    n = craft_token_reply(buf, sizeof(buf), TE_TID_TSTR, NULL, NULL);
    CHECK(nodus_client_test_parse_utxo_token(buf, n, tok0, &res)
          == NODUS_ERR_PROTOCOL_ERROR && res.entries == NULL,
          "strict tid: a text-string tid is refused");

    /* a recognized key holding a container: the array header alone must not
     * be consumed, or its children read as the entry's next keys — here the
     * nested "tid"=A would satisfy the A request while the real tid is B */
    n = craft_token_reply(buf, sizeof(buf), TE_NESTED_IDX, tokA, tokB);
    CHECK(nodus_client_test_parse_utxo_token(buf, n, tokA, &res)
          == NODUS_ERR_PROTOCOL_ERROR && res.entries == NULL &&
          res.count == 0,
          "strict: a nested container under idx (hiding a tid) is refused");

    /* a recognized key of the wrong type */
    n = craft_token_reply(buf, sizeof(buf), TE_AMOUNT_BSTR, tokA, NULL);
    CHECK(nodus_client_test_parse_utxo_token(buf, n, tokA, &res)
          == NODUS_ERR_PROTOCOL_ERROR && res.entries == NULL &&
          res.count == 0,
          "strict: a wrong-typed amount (bstr) is refused");

    /* a non-text entry key */
    n = craft_token_reply(buf, sizeof(buf), TE_INT_KEY, tokA, NULL);
    CHECK(nodus_client_test_parse_utxo_token(buf, n, tokA, &res)
          == NODUS_ERR_PROTOCOL_ERROR && res.entries == NULL &&
          res.count == 0,
          "strict: a non-text entry key is refused");

    /* an unknown key whose value is a nested map is skipped whole: its
     * inner "tid"=B must not be read, the entry's own tid=A is */
    n = craft_token_reply(buf, sizeof(buf), TE_UNKNOWN_MAP, tokA, tokB);
    CHECK(nodus_client_test_parse_utxo_token(buf, n, tokA, &res) == 0 &&
          res.count == 1 && res.entries[0].amount == 5 &&
          memcmp(res.entries[0].token_id, tokA, 64) == 0,
          "strict: an unknown key with a nested map is skipped whole");
    nodus_client_free_utxo_result(&res);

    /* response-map level. A recognized key holding a container must not
     * leak its children as response keys: here the nested "utxos" holds A
     * (an A request would be satisfied) while the real list holds B. */
    n = craft_token_reply(buf, sizeof(buf), TE_R_COUNT_MAP, tokA, tokB);
    CHECK(nodus_client_test_parse_utxo_token(buf, n, tokA, &res)
          == NODUS_ERR_PROTOCOL_ERROR && res.entries == NULL &&
          res.count == 0,
          "strict: a response \"count\" map hiding a fake utxos list is refused");
    n = craft_token_reply(buf, sizeof(buf), TE_R_COUNT_ARRAY, tokA, tokB);
    CHECK(nodus_client_test_parse_utxo_token(buf, n, tokA, &res)
          == NODUS_ERR_PROTOCOL_ERROR && res.entries == NULL &&
          res.count == 0,
          "strict: a response \"count\" array hiding a fake list is refused");
    n = craft_token_reply(buf, sizeof(buf), TE_R_BH_MAP, tokA, tokB);
    CHECK(nodus_client_test_parse_utxo_token(buf, n, tokA, &res)
          == NODUS_ERR_PROTOCOL_ERROR && res.entries == NULL &&
          res.count == 0,
          "strict: a response \"block_height\" map hiding a fake list is refused");
    n = craft_token_reply(buf, sizeof(buf), TE_R_UTXOS_UINT, NULL, NULL);
    CHECK(nodus_client_test_parse_utxo_token(buf, n, tokA, &res)
          == NODUS_ERR_PROTOCOL_ERROR && res.entries == NULL &&
          res.count == 0,
          "strict: a non-array \"utxos\" is refused (no empty success)");
    n = craft_token_reply(buf, sizeof(buf), TE_R_NO_UTXOS, NULL, NULL);
    CHECK(nodus_client_test_parse_utxo_token(buf, n, tokA, &res)
          == NODUS_ERR_PROTOCOL_ERROR && res.entries == NULL &&
          res.count == 0,
          "strict: a reply without \"utxos\" is refused");
    n = craft_token_reply(buf, sizeof(buf), TE_R_TRUNC_ENTRY, tokA, NULL);
    CHECK(nodus_client_test_parse_utxo_token(buf, n, tokA, &res)
          == NODUS_ERR_PROTOCOL_ERROR && res.entries == NULL &&
          res.count == 0,
          "strict: an entry that ends before its declared pairs is refused");
    n = craft_token_reply(buf, sizeof(buf), TE_R_TRUNC_RESP, tokA, NULL);
    CHECK(nodus_client_test_parse_utxo_token(buf, n, tokA, &res)
          == NODUS_ERR_PROTOCOL_ERROR && res.entries == NULL &&
          res.count == 0,
          "strict: a response map that ends before its declared pairs is refused");
    n = craft_token_reply(buf, sizeof(buf), TE_R_COUNT_MISMATCH, tokA, NULL);
    CHECK(nodus_client_test_parse_utxo_token(buf, n, tokA, &res)
          == NODUS_ERR_PROTOCOL_ERROR && res.entries == NULL &&
          res.count == 0,
          "strict: a \"count\" that is not the number of entries is refused");

    /* C-11: the unfiltered decode (nodus_client_test_parse_utxo) is the SAME
     * strict decode now. These checks used to pin the lenient behaviour
     * ("legacy: ... still accepted / still an empty success"); each of them
     * is inverted — the same malformed bytes are refused. */
    n = craft_token_reply(buf, sizeof(buf), TE_R_COUNT_MAP, tokA, tokB);
    CHECK(nodus_client_test_parse_utxo(buf, n, &res) == NODUS_ERR_PROTOCOL_ERROR &&
          res.entries == NULL && res.count == 0,
          "unfiltered: the response count-map leak is refused");
    n = craft_token_reply(buf, sizeof(buf), TE_R_UTXOS_UINT, NULL, NULL);
    CHECK(nodus_client_test_parse_utxo(buf, n, &res) == NODUS_ERR_PROTOCOL_ERROR &&
          res.entries == NULL && res.count == 0,
          "unfiltered: a non-array utxos is refused (no empty success)");
    n = craft_token_reply(buf, sizeof(buf), TE_R_NO_UTXOS, NULL, NULL);
    CHECK(nodus_client_test_parse_utxo(buf, n, &res) == NODUS_ERR_PROTOCOL_ERROR &&
          res.entries == NULL && res.count == 0,
          "unfiltered: a reply without utxos is refused");
    n = craft_token_reply(buf, sizeof(buf), TE_R_TRUNC_ENTRY, tokA, NULL);
    CHECK(nodus_client_test_parse_utxo(buf, n, &res) == NODUS_ERR_PROTOCOL_ERROR &&
          res.entries == NULL && res.count == 0,
          "unfiltered: a truncated entry is refused");
    n = craft_token_reply(buf, sizeof(buf), TE_R_COUNT_MISMATCH, tokA, NULL);
    CHECK(nodus_client_test_parse_utxo(buf, n, &res) == NODUS_ERR_PROTOCOL_ERROR &&
          res.entries == NULL && res.count == 0,
          "unfiltered: a count that differs from the list is refused");

    /* the token id of every entry, unfiltered */
    n = craft_token_reply(buf, sizeof(buf), TE_GOOD, tokA, NULL);
    CHECK(nodus_client_test_parse_utxo(buf, n, &res) == 0 && res.count == 1 &&
          memcmp(res.entries[0].token_id, tokA, 64) == 0,
          "unfiltered: a well-formed entry with its tid decodes");
    nodus_client_free_utxo_result(&res);
    n = craft_token_reply(buf, sizeof(buf), TE_NO_TID, NULL, NULL);
    CHECK(nodus_client_test_parse_utxo(buf, n, &res) == NODUS_ERR_PROTOCOL_ERROR &&
          res.entries == NULL && res.count == 0,
          "unfiltered: an entry without a tid is refused (not read as native)");
    n = craft_token_reply(buf, sizeof(buf), TE_SHORT_TID, tokA, NULL);
    CHECK(nodus_client_test_parse_utxo(buf, n, &res) == NODUS_ERR_PROTOCOL_ERROR &&
          res.entries == NULL && res.count == 0,
          "unfiltered: a 63-byte tid is refused");
    n = craft_token_reply(buf, sizeof(buf), TE_REPEATED_TID, tokB, tokA);
    CHECK(nodus_client_test_parse_utxo(buf, n, &res) == NODUS_ERR_PROTOCOL_ERROR &&
          res.entries == NULL && res.count == 0,
          "unfiltered: a repeated tid is refused (last one does not win)");
}

/* dnac_msig_utxo "tok" (BUGS.md W-17). */
static reply_t *msig_utxo_tok(fx_t *f, const char *owner, const desc_t *d,
                              const void *tok, size_t tok_len, bool tok_bstr,
                              bool with_max, uint64_t max)
{
    arg_t a[4];
    size_t n = 0;
    a[n++] = (arg_t)ARG_T("owner", owner, strlen(owner));
    a[n++] = (arg_t)ARG_B("msig", d->d, d->len);
    if (with_max) a[n++] = (arg_t)ARG_U("max", max);
    if (tok) a[n++] = tok_bstr ? (arg_t)ARG_B("tok", tok, tok_len)
                               : (arg_t)ARG_T("tok", tok, tok_len);
    return call(f, "dnac_msig_utxo",
                build_req("dnac_msig_utxo", a, n, false));
}

static void t_msig_utxo_token(void)
{
    fx_t f; desc_t d;
    char other[129];
    uint8_t tokA[64], tok0[64];
    nodus_dnac_utxo_result_t res;
    bool trunc = false;
    reply_t *r;

    fx_open(&f, "msigtok");
    desc_make(&d, K012, 3);
    memset(other, 'f', 128); other[128] = '\0';
    memset(tokA, 0xA1, 64); memset(tok0, 0, 64);

    plant_coin(&f, d.owner, 0xF1, 300);           /* native */
    plant_coin(&f, d.owner, 0xF2, 200);           /* native */
    for (unsigned c = 1; c <= NODUS_DNAC_MAX_UTXO_RESULTS + 1u; c++)
        plant_coin_idx(&f, d.owner, c, 1000u + (uint64_t)c, 0xA1, 0);
                                                  /* token A, all larger */
    plant_coin(&f, other, 0xF3, 999999);          /* another owner's */
    fx_session(&f, true, 1);

    /* no tok: the unchanged page — a full page of token coins, truncated, the
     * native coins pushed out of it (the W-17 defect on the old call) */
    r = msig_utxo_tok(&f, d.owner, &d, NULL, 0, true, false, 0);
    CHECK(r->type == 'r' && r->rkeys == 4 && r->has_trunc,
          "no tok: the unchanged four-key answer");
    CHECK(nodus_client_test_parse_msig_utxo(r->payload, r->len, &res,
                                            &trunc) == 0 &&
          res.count == NODUS_DNAC_MAX_UTXO_RESULTS && trunc,
          "no tok: a full, truncated page");
    {
        int native = 0;
        for (int i = 0; i < res.count; i++)
            if (memcmp(res.entries[i].token_id, tok0, 64) == 0) native++;
        CHECK(native == 0, "no tok: no native coin is in the page");
    }
    nodus_client_free_utxo_result(&res);
    trunc = true;
    CHECK(nodus_client_test_parse_msig_utxo_token(r->payload, r->len, tok0,
                                                  &res, &trunc)
          == NODUS_CLIENT_ERR_TOKEN_FILTER_IGNORED &&
          res.entries == NULL && res.count == 0 && !trunc,
          "client: the mixed answer (a node that skips tok) is refused, "
          "freed");

    /* tok zero: both native coins, amount DESC, not truncated */
    r = msig_utxo_tok(&f, d.owner, &d, tok0, 64, true, false, 0);
    CHECK(r->type == 'r' && r->rkeys == 4 && r->has_trunc &&
          strcmp(r->last_rkey, "trunc") == 0,
          "tok: the same four-key shape, trunc LAST");
    trunc = true;
    CHECK(nodus_client_test_parse_msig_utxo_token(r->payload, r->len, tok0,
                                                  &res, &trunc) == 0 &&
          res.count == 2 && !trunc &&
          res.entries[0].amount == 300 && res.entries[1].amount == 200 &&
          strcmp(res.entries[0].owner, d.owner) == 0,
          "tok zero: the vault's two native coins, not truncated "
          "(another owner's coin absent)");
    nodus_client_free_utxo_result(&res);
    CHECK(nodus_client_test_parse_msig_utxo_token(r->payload, r->len, tokA,
                                                  &res, &trunc)
          == NODUS_CLIENT_ERR_TOKEN_FILTER_IGNORED,
          "client: a native-only answer is refused for a token A request");

    /* tok A: "max" and "trunc" apply to the filtered list */
    r = msig_utxo_tok(&f, d.owner, &d, tokA, 64, true, true, 2);
    CHECK(nodus_client_test_parse_msig_utxo_token(r->payload, r->len, tokA,
                                                  &res, &trunc) == 0 &&
          res.count == 2 && trunc &&
          res.entries[0].amount == 1000u + NODUS_DNAC_MAX_UTXO_RESULTS + 1u &&
          res.entries[1].amount == 1000u + NODUS_DNAC_MAX_UTXO_RESULTS,
          "tok A, max 2: the two largest A coins, truncated");
    nodus_client_free_utxo_result(&res);
    r = msig_utxo_tok(&f, d.owner, &d, tok0, 64, true, true, 1);
    CHECK(nodus_client_test_parse_msig_utxo_token(r->payload, r->len, tok0,
                                                  &res, &trunc) == 0 &&
          res.count == 1 && trunc && res.entries[0].amount == 300,
          "tok zero, max 1: the larger native coin, truncated");
    nodus_client_free_utxo_result(&res);

    /* refusals */
    expect_err(msig_utxo_tok(&f, d.owner, &d, tokA, 63, true, false, 0),
               NODUS_ERR_PROTOCOL_ERROR, "tok of 63 bytes refused");
    expect_err(msig_utxo_tok(&f, d.owner, &d, d.owner, 64, false, false, 0),
               NODUS_ERR_PROTOCOL_ERROR, "tok as a text string refused");
    {
        arg_t a[4] = { ARG_T("owner", d.owner, 128),
                       ARG_B("msig", d.d, d.len),
                       ARG_B("tok", tokA, 64), ARG_B("tok", tok0, 64) };
        expect_err(call(&f, "dnac_msig_utxo",
                        build_req("dnac_msig_utxo", a, 4, false)),
                   NODUS_ERR_PROTOCOL_ERROR, "a repeated tok refused");
    }
    {
        /* "nul" naming one native coin, plus "tok" */
        cbor_encoder_t enc;
        uint8_t el[64];
        cbor_encoder_init(&enc, g_req, sizeof(g_req));
        cbor_encode_map(&enc, 4);
        cbor_encode_cstr(&enc, "t"); cbor_encode_uint(&enc, 77);
        cbor_encode_cstr(&enc, "y"); cbor_encode_cstr(&enc, "q");
        cbor_encode_cstr(&enc, "q"); cbor_encode_cstr(&enc, "dnac_msig_utxo");
        cbor_encode_cstr(&enc, "a");
        cbor_encode_map(&enc, 4);
        cbor_encode_cstr(&enc, "owner");
        cbor_encode_tstr(&enc, d.owner, 128);
        cbor_encode_cstr(&enc, "msig");
        cbor_encode_bstr(&enc, d.d, d.len);
        cbor_encode_cstr(&enc, "nul");
        cbor_encode_array(&enc, 1);
        memset(el, 0xF1, sizeof(el));
        cbor_encode_bstr(&enc, el, 64);
        cbor_encode_cstr(&enc, "tok");
        cbor_encode_bstr(&enc, tok0, 64);
        size_t len = cbor_encoder_len(&enc);
        CHECK(len > 0, "tok + nul request encodes");
        expect_err(call(&f, "dnac_msig_utxo", len), NODUS_ERR_PROTOCOL_ERROR,
                   "tok together with nul refused");
    }

    /* the member gate is unchanged with tok */
    fx_session(&f, true, 3);
    expect_err(msig_utxo_tok(&f, d.owner, &d, tok0, 64, true, false, 0),
               NODUS_ERR_NOT_AUTHENTICATED,
               "tok does not widen the gate: a non-member is refused");
    fx_close(&f);
}

int main(void)
{
    printf("=== dnac_msig_utxo / dnac_msig_addr_history (vault member) ===\n");
    t_member_coins();
    t_trunc();
    t_not_member();
    t_bad_args();
    t_unauth();
    t_db_fault();
    t_history();
    t_builder_gate();
    t_dnac_utxo_same();
    t_dnac_utxo_strict();
    t_dnac_utxo_token();
    t_dnac_utxo_sp();
    t_dnac_utxo_token_strict_tid();
    t_error_mapping();
    t_nul();
    t_nul_beyond_page();
    t_msig_utxo_token();
    printf("test_msig_query: ALL %d checks passed\n", g_checks);
    return 0;
}
