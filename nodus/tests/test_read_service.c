/**
 * @file nodus/tests/test_read_service.c
 * @brief HF-11 P4 part 1 (BUGS.md Z-34, plan docs/plans/approved/2026-12-09-
 *        hf11.md section 5) - the client READ service
 *        (nodus/src/witness/nodus_witness_read_svc.h): the read-only dnac_*
 *        methods answered on reader threads, off the consensus loop.
 *
 * Governing record: docs/plans/decisions/2026-10-14-kurultay-20-summary.md
 * decision 1b (reader threads inside nodus-witness, private read-only
 * SQLite, ONE committed snapshot per answer) and agreed items 2 and 4
 * (a full service answers RATE_LIMITED, never a fabricated empty answer).
 *
 * ── WHAT IT PROVES ──────────────────────────────────────────────────────
 *  A. same_bytes      for each of the 13 moved methods (dnac_supply, _utxo,
 *                     _msig_utxo, _msig_addr_history, _addr_history,
 *                     _balance, _delegations, _token_list, _token_info,
 *                     _ruleset_info, _name_lookup, _name_of,
 *                     _validator_list_query) the frames a READER THREAD
 *                     produces are byte-for-byte the frames the inline
 *                     handler produces on the loop, for the same request and
 *                     the same database state (a file-backed chain database
 *                     with coins, a token, a name, a version-3 flag and a
 *                     block row planted by SQL). The planted-data methods
 *                     must also answer type "r" (a reader that failed its
 *                     own checks would answer an error and the inline
 *                     handler would not). dnac_supply is the one method whose
 *                     handler tests transaction state (the loop requires NO
 *                     open ledger transaction; a reader requires its OWN read
 *                     transaction): it answers "r" on the reader too.
 *  B. one_snapshot    a COMMIT on a second connection between the moment the
 *                     reader pinned its snapshot and the moment its handler
 *                     reads: dnac_utxo answers the PRE-commit coin count and
 *                     the PRE-commit block_height together (count 1, tip 3),
 *                     and the next request sees the committed state (count 2,
 *                     tip 4).
 *  C. queue_full      a service with one reader and two slots, the reader
 *                     held inside a job: the third request is answered
 *                     NODUS_ERR_RATE_LIMITED at once as an ERROR frame (never
 *                     an empty "r"), and after the reader is released the two
 *                     admitted requests are both answered "r" on their own
 *                     connection, in order.
 *  D. disconnect      the connection that asked is gone (a) while its job is
 *                     still QUEUED, (b) while its job is RUNNING, (c)
 *                     replaced in its slot by a new connection (another
 *                     serial): nothing is delivered to the replacement, the
 *                     other connection's answer is delivered, no crash.
 *  E. shutdown        nodus_read_svc_free with one job running and two
 *                     queued: every job is handed back exactly once - a
 *                     finished-but-undelivered job and the queued ones as
 *                     `dropped` - and a job already delivered through poll is
 *                     not handed back again.
 *  F. routing         without a service the router answers inline (the
 *                     reply is on the socket at once); with one it does not
 *                     (the reply arrives with nodus_witness_read_svc_tick);
 *                     a connection that carries neither generation nor
 *                     serial is answered inline; a request above
 *                     NODUS_READ_SVC_MAX_PAYLOAD is answered PROTOCOL_ERROR;
 *                     a combined-server style connection (no identity) is
 *                     answered later through host->find_session_conn when
 *                     the session handle is given
 *                     (nodus_witness_dispatch_dnac_session).
 *  H. dropped         a job handed back dropped when the service is stopped
 *                     (the database handle replaced, the limits
 *                     reconfigured, the final shutdown) is not silent: its
 *                     asking connection, if still alive, receives exactly
 *                     one error frame (NODUS_ERR_RATE_LIMITED, "retry
 *                     later") carrying that request's own txn. One job in
 *                     each of the three states (finished and unpolled,
 *                     running, queued) on three connections, each with its
 *                     own txn. A connection that is gone or closing receives
 *                     nothing; no use-after-free.
 *  I. members_first   one reader held, a table of 8: requests that are not a
 *                     storage member's fill 7 slots (8 / NODUS_READ_SVC_
 *                     MEMBER_PART = 1 is kept) and the next is FULL; a
 *                     member's request is still admitted, and the next
 *                     member's is FULL. After the release the member's job is
 *                     the next one read and the others follow in the order
 *                     they came. Breaks: `0u` for both sides of the slot test
 *                     in nodus_read_svc_submit (8 are admitted); `at = 0`
 *                     in reader_main (the member's job is read last).
 *  G. off_loop        the reads ran on a thread other than the creating one
 *                     (counter loop_runs == 0 and the stage hook saw another
 *                     pthread_self()).
 *
 * ── COMPILE FLAGS / ENVIRONMENT ─────────────────────────────────────────
 * Compile flags: none beyond a default build (NODUS_WITNESS_INTERNAL_API is
 * defined by the target, nodus/CMakeLists.txt). Environment: none. No
 * network: AF_UNIX socketpairs only. Built for TSan and ASan/UBSan runs by
 * the orchestrator: the only cross-thread state is the service's own mutex,
 * the atomic stage hook and the test's gate (mutex + condition variable).
 *
 * ── WHAT IT LEAVES BEHIND ───────────────────────────────────────────────
 * One /tmp/test_read_service_* directory (the chain database and its WAL
 * files) per fixture, removed at close. A case that aborts through CHECK
 * leaves it behind.
 *
 * ── HOW IT CAN LIE ──────────────────────────────────────────────────────
 *  1. "Same bytes" compares the reader with the inline handler of the SAME
 *     build: it proves the move did not change an answer, not that the
 *     handler's answer is right (the handlers have their own tests, for
 *     example test_msig_query).
 *  2. Not every method reaches its success arm on this fixture:
 *     dnac_ruleset_info, dnac_addr_history and dnac_msig_addr_history
 *     answer whatever the fixture's registry / address index gives (usually
 *     an error), and equality of two identical error frames is all that is
 *     shown for them. Only the methods listed in A are asserted "r".
 *  3. The wait for a published answer is a bounded poll of the service's own
 *     state (nodus_read_svc_published), not a sleep for a result; if the
 *     state never arrives the case fails.
 *  4. The fake connections are heap structs with a hand-set slot, serial and
 *     a zeroed transport (as test_msig_query's are, plus a transport back
 *     pointer); the real accept path, the real event loop and the IPC
 *     listener are not driven here (test_hf9_proof_service drives that glue
 *     for the state proof service, whose identity helpers are the same
 *     design).
 *  5. Races are ordered by the test's gate, never by sleeping: a different
 *     schedule cannot change a verdict, but a race the gate cannot reach is
 *     for TSan, not for this test.
 *  7. H stops the service on a helper thread so the stop can wait for the
 *     held reader; the frames are read only after that thread is joined.
 *     "Replaced database handle" is simulated by pointing w->db at the
 *     fixture's second connection to the same file; it exercises
 *     ensure_service's handle comparison, not a real reopen. The
 *     use-after-free half of the shutdown case is only visible under
 *     ASan; a plain build proves the absence of a send.
 *  6. Nothing here was RUN by its author (BUILDER: compile only). Every
 *     expectation is an expectation.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#define NODUS_WITNESS_INTERNAL_API 1

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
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
#include "witness/nodus_witness_v2_schema.h"
#include "witness/nodus_witness_host.h"
#include "witness/nodus_witness_read_svc.h"
#include "transport/nodus_tcp.h"
#include "protocol/nodus_cbor.h"
#include "protocol/nodus_tier2.h"
#include "protocol/nodus_wire.h"
#include "crypto/hash/qgp_sha3.h"
#include "dnac/msig_wire.h"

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

/* CHECK for a SQLite step: the failure line names the connection's error */
#define CHECKDB(db, c, msg)                                               \
    do {                                                                  \
        if (!(c)) {                                                       \
            printf("CHECK failed at %s:%d: %s (sqlite: %s)\n", __FILE__,   \
                   __LINE__, msg, sqlite3_errmsg(db));                    \
            exit(1);                                                      \
        }                                                                 \
        g_checks++;                                                       \
    } while (0)

/* ── the test's gate: holds a reader inside a job ───────────────────── */

typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    int             armed;       /* hold the readers inside the hook        */
    int             released;
    unsigned        entered;     /* readers that reached the hook           */
    pthread_t       last_thread; /* the thread that ran the last hook       */
    /* snapshot case */
    uint32_t        snap_txn;    /* 0 = off                                  */
    sqlite3        *snap_db;     /* the committing connection               */
    const char     *snap_owner;  /* the owner of the coin it commits        */
    int             snap_done;
} gate_t;

static gate_t g_gate = { PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER,
                         0, 0, 0, 0, 0, NULL, NULL, 0 };

static void put_block(sqlite3 *db, uint64_t h);
static void plant_coin(sqlite3 *db, const char *owner, uint8_t nf_byte,
                       uint64_t amount);

static void stage_hook(void *ctx, uint32_t txn)
{
    (void)ctx;
    pthread_mutex_lock(&g_gate.mu);
    g_gate.last_thread = pthread_self();
    g_gate.entered++;
    pthread_cond_broadcast(&g_gate.cv);
    if (g_gate.snap_txn != 0 && txn == g_gate.snap_txn && !g_gate.snap_done) {
        /* the COMMIT between the snapshot pin and the handler's reads */
        put_block(g_gate.snap_db, 4);
        plant_coin(g_gate.snap_db, g_gate.snap_owner, 0x62, 400);
        g_gate.snap_done = 1;
    }
    while (g_gate.armed && !g_gate.released)
        pthread_cond_wait(&g_gate.cv, &g_gate.mu);
    pthread_mutex_unlock(&g_gate.mu);
}

static void gate_arm(void)
{
    pthread_mutex_lock(&g_gate.mu);
    g_gate.armed = 1;
    g_gate.released = 0;
    g_gate.entered = 0;
    pthread_mutex_unlock(&g_gate.mu);
}

static void gate_wait_entered(unsigned n)
{
    pthread_mutex_lock(&g_gate.mu);
    while (g_gate.entered < n)
        pthread_cond_wait(&g_gate.cv, &g_gate.mu);
    pthread_mutex_unlock(&g_gate.mu);
}

static void gate_release(void)
{
    pthread_mutex_lock(&g_gate.mu);
    g_gate.released = 1;
    g_gate.armed = 0;
    pthread_cond_broadcast(&g_gate.cv);
    pthread_mutex_unlock(&g_gate.mu);
}

/* a bounded wait for an expected asynchronous STATE: `want` answers are
 * published (JOB_DONE, set under the service mutex after the answer is
 * stored). It fails (0) when the state never arrives. */
static int wait_published(nodus_read_svc_t *svc, size_t want)
{
    for (int i = 0; i < 4000; i++) {
        if (nodus_read_svc_published(svc) >= want) return 1;
        usleep(5000);
    }
    return 0;
}

/* ── fixture: a file-backed chain database + a loop witness ─────────── */

typedef struct {
    char             dir[256];
    char             path[512];
    nodus_witness_t *w;
    sqlite3         *wdb;          /* a second, writing connection */
    nodus_tcp_conn_t *conn;        /* the inline conn (no transport) */
} fx_t;

static void fx_open(fx_t *f, const char *tag)
{
    memset(f, 0, sizeof(*f));
    snprintf(f->dir, sizeof(f->dir), "/tmp/test_read_service_%s_XXXXXX", tag);
    CHECK(mkdtemp(f->dir) != NULL, "mkdtemp");
    f->w = calloc(1, sizeof(*f->w));          /* multi-MB - never the stack */
    CHECK(f->w != NULL, "witness alloc");
    snprintf(f->w->data_path, sizeof(f->w->data_path), "%s", f->dir);
    uint8_t chain_id16[16];
    memset(chain_id16, 0x5d, sizeof(chain_id16));
    CHECK(nodus_witness_create_chain_db(f->w, chain_id16) == 0,
          "chain database");
    /* create_chain_db leaves the version-3 tables (v2_blocks, v2_treasury,
     * v2_dist_state, ...) uncreated: the schema ladder makes them, the path
     * test_storage_by_owner takes (v2_successor first, then the ladder) */
    f->w->v2_successor = true;
    CHECK(nodus_witness_db_migrate_v2s16(f->w) == 0, "v2 schema");
    const char *p = sqlite3_db_filename(f->w->db, "main");
    CHECK(p != NULL && *p, "the database is file-backed");
    snprintf(f->path, sizeof(f->path), "%s", p);
    CHECK(sqlite3_open(f->path, &f->wdb) == SQLITE_OK, "second connection");
    CHECK(sqlite3_busy_timeout(f->wdb, 0) == SQLITE_OK, "no busy wait");
    f->conn = calloc(1, sizeof(*f->conn));
    CHECK(f->conn != NULL, "conn alloc");
    f->conn->fd = -1;
}

static void fx_close(fx_t *f)
{
    char cmd[300];
    nodus_witness_read_svc_disable(f->w);
    free(f->conn);
    if (f->wdb) sqlite3_close(f->wdb);
    if (f->w) {
        if (f->w->db) sqlite3_close(f->w->db);
        free(f->w);
    }
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", f->dir);
    if (system(cmd) != 0) printf("note: could not remove %s\n", f->dir);
    memset(f, 0, sizeof(*f));
}

static void exec_ok(sqlite3 *db, const char *sql, const char *what)
{
    char *err = NULL;
    if (sqlite3_exec(db, sql, NULL, NULL, &err) != SQLITE_OK) {
        printf("  sql failed (%s): %s\n", what, err ? err : "?");
        sqlite3_free(err);
        CHECK(0, what);
    }
}

/* one coin of `owner` (128 hex) in CORE, native token */
static void plant_coin(sqlite3 *db, const char *owner, uint8_t nf_byte,
                       uint64_t amount)
{
    sqlite3_stmt *ti = NULL;
    bool has_dom = false;
    CHECK(sqlite3_prepare_v2(db, "PRAGMA table_info(utxo_set)", -1, &ti,
                             NULL) == SQLITE_OK, "table_info");
    while (sqlite3_step(ti) == SQLITE_ROW) {
        const unsigned char *nm = sqlite3_column_text(ti, 1);
        if (nm && strcmp((const char *)nm, "domain_id") == 0) has_dom = true;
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
    CHECKDB(db, sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK,
            "prepare coin insert");
    uint8_t nf[64], tok[64], txh[64];
    memset(nf, nf_byte, sizeof(nf));
    memset(tok, 0, sizeof(tok));
    memset(txh, nf_byte ^ 0x5a, sizeof(txh));
    sqlite3_bind_blob(st, 1, nf, 64, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 2, owner, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 3, (sqlite3_int64)amount);
    sqlite3_bind_blob(st, 4, tok, 64, SQLITE_TRANSIENT);
    sqlite3_bind_blob(st, 5, txh, 64, SQLITE_TRANSIENT);
    if (has_dom) sqlite3_bind_int64(st, 6, 1 /* DNA_DOMAIN_CORE */);
    CHECKDB(db, sqlite3_step(st) == SQLITE_DONE, "coin planted");
    sqlite3_finalize(st);
}

/* a committed block row at height `h` (only global_height is read by the
 * moved handlers' tip reads; the other columns are filler) */
static void put_block(sqlite3 *db, uint64_t h)
{
    sqlite3_stmt *st = NULL;
    uint8_t id[64];
    memset(id, (int)(0x70 + h), sizeof(id));
    /* `header` (NOT NULL) exists only on a chain database that went through
     * the S9 rebuild (nodus_witness_v2_schema.c V2S9_TABLES_DDL); the s16
     * ladder this fixture runs leaves the plain table (:29). Try the row with
     * the column, then without — the pattern of test_node_duties_rpc.c:281. */
    if (sqlite3_prepare_v2(db,
            "INSERT INTO v2_blocks (global_height, block_id, prev_block_id, "
            "epoch, tx_root, domain_updates_root, domains_root, global_root, "
            "vset_hash, tx_count, header) VALUES (?1, ?2, zeroblob(64), 0, "
            "zeroblob(64), zeroblob(64), zeroblob(64), zeroblob(64), "
            "zeroblob(64), 0, zeroblob(64))", -1, &st, NULL) != SQLITE_OK) {
        sqlite3_finalize(st);
        st = NULL;
        CHECKDB(db, sqlite3_prepare_v2(db,
            "INSERT INTO v2_blocks (global_height, block_id, prev_block_id, "
            "epoch, tx_root, domain_updates_root, domains_root, global_root, "
            "vset_hash, tx_count) VALUES (?1, ?2, zeroblob(64), 0, "
            "zeroblob(64), zeroblob(64), zeroblob(64), zeroblob(64), "
            "zeroblob(64), 0)", -1, &st, NULL) == SQLITE_OK,
            "prepare block insert");
    }
    sqlite3_bind_int64(st, 1, (sqlite3_int64)h);
    sqlite3_bind_blob(st, 2, id, 64, SQLITE_TRANSIENT);
    CHECKDB(db, sqlite3_step(st) == SQLITE_DONE, "block planted");
    sqlite3_finalize(st);
}

static const char OWNER_A[] =
    "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"
    "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";

/* the planted data every case but B starts from */
static void fx_plant(fx_t *f)
{
    plant_coin(f->w->db, OWNER_A, 0x61, 900);
    plant_coin(f->w->db, OWNER_A, 0x63, 100);
    put_block(f->w->db, 3);
    {   /* one token */
        sqlite3_stmt *st = NULL;
        uint8_t tid[64];
        memset(tid, 0x7e, sizeof(tid));
        CHECKDB(f->w->db, sqlite3_prepare_v2(f->w->db,
            "INSERT INTO tokens (token_id, name, symbol, decimals, supply, "
            "creator_fp) VALUES (?1, 'Fixture', 'FIX', 8, 1000000, ?2)", -1,
            &st, NULL) == SQLITE_OK, "prepare token insert");
        sqlite3_bind_blob(st, 1, tid, 64, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 2, OWNER_A, -1, SQLITE_TRANSIENT);
        CHECKDB(f->w->db, sqlite3_step(st) == SQLITE_DONE, "token planted");
        sqlite3_finalize(st);
    }
    {   /* one name owned by A */
        sqlite3_stmt *st = NULL;
        uint8_t own[64];
        memset(own, 0xa1, sizeof(own));
        CHECKDB(f->w->db, sqlite3_prepare_v2(f->w->db,
            "INSERT INTO v2_names (name, owner, registered_height) "
            "VALUES (?1, ?2, 2)", -1, &st, NULL) == SQLITE_OK,
            "prepare name insert");
        sqlite3_bind_blob(st, 1, "alice", 5, SQLITE_TRANSIENT);
        sqlite3_bind_blob(st, 2, own, 64, SQLITE_TRANSIENT);
        CHECKDB(f->w->db, sqlite3_step(st) == SQLITE_DONE, "name planted");
        sqlite3_finalize(st);
    }
    /* the version-3 arms of dnac_supply / dnac_balance / the history
     * methods read this flag (snapshotted per job by the service) */
    f->w->v2_successor = true;
}

/* ── requests ───────────────────────────────────────────────────────── */

typedef enum { A_TSTR, A_BSTR, A_UINT } akind_t;
typedef struct {
    const char *key;
    akind_t     kind;
    const void *p;
    size_t      len;
    uint64_t    u;
} arg_t;

#define ARG_T(k, s, l)  { (k), A_TSTR, (s), (l), 0 }
#define ARG_B(k, b, l)  { (k), A_BSTR, (b), (l), 0 }
#define ARG_U(k, v)     { (k), A_UINT, NULL, 0, (v) }

#define TXN 77u

static uint8_t g_req[96 * 1024];

static size_t build_req(const char *method, const arg_t *args, size_t n,
                        bool no_args)
{
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, g_req, sizeof(g_req));
    cbor_encode_map(&enc, no_args ? 3 : 4);
    cbor_encode_cstr(&enc, "t"); cbor_encode_uint(&enc, TXN);
    cbor_encode_cstr(&enc, "y"); cbor_encode_cstr(&enc, "q");
    cbor_encode_cstr(&enc, "q"); cbor_encode_cstr(&enc, method);
    if (!no_args) {
        cbor_encode_cstr(&enc, "a");
        cbor_encode_map(&enc, n);
        for (size_t i = 0; i < n; i++) {
            cbor_encode_cstr(&enc, args[i].key);
            switch (args[i].kind) {
            case A_TSTR: cbor_encode_tstr(&enc, args[i].p, args[i].len); break;
            case A_BSTR: cbor_encode_bstr(&enc, args[i].p, args[i].len); break;
            case A_UINT: cbor_encode_uint(&enc, args[i].u); break;
            }
        }
    }
    size_t len = cbor_encoder_len(&enc);
    CHECK(len > 0, "request encodes");
    return len;
}

/* ── multisig descriptor of keys 0..2 (as test_msig_query builds it) ──── */

#define PK DNA_MSIG_PUBKEY_LEN

static void key_fill(int k, uint8_t out[PK]) { memset(out, 0x10 + k, PK); }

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

static void desc_make(desc_t *o)
{
    static uint8_t keys[DNA_MSIG_MAX_N * PK];
    uint8_t addr[DNA_MSIG_ADDR_LEN];
    for (uint8_t i = 0; i < 3; i++) key_fill(i, keys + (size_t)i * PK);
    CHECK(dna_msig_desc_encode(2, 3, keys, o->d, sizeof(o->d), &o->len) == 0,
          "descriptor encodes");
    CHECK(dna_msig_address(o->d, o->len, addr) == 0, "descriptor address");
    hex64(addr, o->owner);
}

/* ── one request of every moved method, with the identity it needs ───── */

typedef struct {
    const char       *method;
    nodus_read_method_t id;
    size_t            len;                 /* payload in g_req             */
    nodus_read_peer_t peer;
    bool              must_succeed;        /* asserted type "r"            */
} req_t;

static void peer_as(nodus_read_peer_t *p, uint8_t id_byte, int key)
{
    memset(p, 0, sizeof(*p));
    p->set = true;
    memset(p->id.bytes, id_byte, sizeof(p->id.bytes));
    if (key >= 0) key_fill(key, p->pk.bytes);
}

/* payload copies, one per method, so a request outlives g_req */
static uint8_t g_payload[NODUS_READ_M_COUNT][96 * 1024];

static void make_requests(req_t *out, const desc_t *d)
{
    static uint8_t pubkey[2592];
    uint8_t fp[64];
    uint8_t tid[64];
    memset(pubkey, 0x33, sizeof(pubkey));
    CHECK(qgp_sha3_512(pubkey, sizeof(pubkey), fp) == 0, "fingerprint");
    memset(tid, 0x7e, sizeof(tid));
    size_t i = 0;
#define NEXT(m, id_, must) do { out[i].method = (m); out[i].id = (id_);     \
        out[i].must_succeed = (must);                                       \
        memcpy(g_payload[id_], g_req, out[i].len); i++; } while (0)

    out[i].len = build_req("dnac_supply", NULL, 0, true);
    peer_as(&out[i].peer, 0xa1, 0);
    NEXT("dnac_supply", NODUS_READ_M_SUPPLY, true);

    {
        arg_t a[] = { ARG_T("owner", OWNER_A, 128) };
        out[i].len = build_req("dnac_utxo", a, 1, false);
        peer_as(&out[i].peer, 0xa1, 0);
        NEXT("dnac_utxo", NODUS_READ_M_UTXO, true);
    }
    {
        arg_t a[] = { ARG_T("owner", d->owner, 128), ARG_B("msig", d->d, d->len) };
        out[i].len = build_req("dnac_msig_utxo", a, 2, false);
        peer_as(&out[i].peer, 0xb2, 1);
        NEXT("dnac_msig_utxo", NODUS_READ_M_MSIG_UTXO, false);
    }
    {
        arg_t a[] = { ARG_T("owner", d->owner, 128), ARG_B("msig", d->d, d->len),
                      ARG_U("limit", 10) };
        out[i].len = build_req("dnac_msig_addr_history", a, 3, false);
        peer_as(&out[i].peer, 0xb2, 2);
        NEXT("dnac_msig_addr_history", NODUS_READ_M_MSIG_ADDR_HISTORY, false);
    }
    {
        arg_t a[] = { ARG_T("owner", OWNER_A, 128), ARG_U("limit", 10) };
        out[i].len = build_req("dnac_addr_history", a, 2, false);
        peer_as(&out[i].peer, 0xa1, 0);
        NEXT("dnac_addr_history", NODUS_READ_M_ADDR_HISTORY, false);
    }
    {
        arg_t a[] = { ARG_T("owner", OWNER_A, 128) };
        out[i].len = build_req("dnac_balance", a, 1, false);
        peer_as(&out[i].peer, 0x00, -1);
        NEXT("dnac_balance", NODUS_READ_M_BALANCE, true);
    }
    {
        arg_t a[] = { ARG_B("pubkey", pubkey, sizeof(pubkey)), ARG_U("limit", 10) };
        out[i].len = build_req("dnac_delegations", a, 2, false);
        peer_as(&out[i].peer, 0x00, -1);
        memcpy(out[i].peer.id.bytes, fp, 64);   /* SHA3-512(pubkey) == session */
        NEXT("dnac_delegations", NODUS_READ_M_DELEGATIONS, false);
    }
    out[i].len = build_req("dnac_token_list", NULL, 0, true);
    peer_as(&out[i].peer, 0x00, -1);
    NEXT("dnac_token_list", NODUS_READ_M_TOKEN_LIST, true);
    {
        arg_t a[] = { ARG_B("tid", tid, 64) };
        out[i].len = build_req("dnac_token_info", a, 1, false);
        peer_as(&out[i].peer, 0x00, -1);
        NEXT("dnac_token_info", NODUS_READ_M_TOKEN_INFO, true);
    }
    out[i].len = build_req("dnac_ruleset_info", NULL, 0, true);
    peer_as(&out[i].peer, 0x00, -1);
    NEXT("dnac_ruleset_info", NODUS_READ_M_RULESET_INFO, false);
    {
        arg_t a[] = { ARG_T("name", "alice", 5) };
        out[i].len = build_req("dnac_name_lookup", a, 1, false);
        peer_as(&out[i].peer, 0x00, -1);
        NEXT("dnac_name_lookup", NODUS_READ_M_NAME_LOOKUP, false);
    }
    {
        arg_t a[] = { ARG_T("owner", OWNER_A, 128) };
        out[i].len = build_req("dnac_name_of", a, 1, false);
        peer_as(&out[i].peer, 0x00, -1);
        NEXT("dnac_name_of", NODUS_READ_M_NAME_OF, false);
    }
    out[i].len = build_req("dnac_validator_list_query", NULL, 0, true);
    peer_as(&out[i].peer, 0x00, -1);
    NEXT("dnac_validator_list_query", NODUS_READ_M_VALIDATOR_LIST, false);
#undef NEXT
    CHECK(i == (size_t)NODUS_READ_M_COUNT - 1, "one request per moved method");
}

/* ── replies ────────────────────────────────────────────────────────── */

typedef struct {
    char     type;     /* 'r' / 'e' */
    int      code;
    uint32_t txn;
} rep_t;

static rep_t decode_rep(const uint8_t *p, size_t len)
{
    nodus_tier2_msg_t m;
    rep_t r = { '?', 0, 0 };
    memset(&m, 0, sizeof(m));
    CHECK(nodus_t2_decode(p, len, &m) == 0, "reply decodes as a client does");
    r.type = (char)m.type;
    r.code = m.error_code;
    r.txn = m.txn_id;
    nodus_t2_msg_free(&m);
    return r;
}

/* the uint `key` of the reply's "r" map */
static bool r_uint(const uint8_t *p, size_t len, const char *key, uint64_t *out)
{
    cbor_decoder_t dec;
    cbor_decoder_init(&dec, p, len);
    cbor_item_t top = cbor_decode_next(&dec);
    if (top.type != CBOR_ITEM_MAP) return false;
    for (size_t i = 0; i < top.count; i++) {
        cbor_item_t k = cbor_decode_next(&dec);
        if (k.type != CBOR_ITEM_TSTR) return false;
        if (k.tstr.len == 1 && k.tstr.ptr[0] == 'r') {
            cbor_item_t r = cbor_decode_next(&dec);
            if (r.type != CBOR_ITEM_MAP) return false;
            for (size_t j = 0; j < r.count; j++) {
                cbor_item_t rk = cbor_decode_next(&dec);
                if (rk.type != CBOR_ITEM_TSTR) return false;
                if (rk.tstr.len == strlen(key) &&
                    memcmp(rk.tstr.ptr, key, rk.tstr.len) == 0) {
                    cbor_item_t v = cbor_decode_next(&dec);
                    if (v.type != CBOR_ITEM_UINT) return false;
                    *out = v.uint_val;
                    return true;
                }
                cbor_decode_skip(&dec);
            }
            return false;
        }
        cbor_decode_skip(&dec);
    }
    return false;
}

/* ── the inline answer, collected the way a reader's is ─────────────── */

static void inline_answer(fx_t *f, const req_t *r, nodus_read_capture_t *cap)
{
    f->conn->peer_id_set = r->peer.set;
    f->conn->peer_id = r->peer.id;
    f->conn->peer_pk = r->peer.pk;
    nodus_read_capture_begin(cap);
    nodus_witness_handle_dnac(f->w, f->conn, g_payload[r->id], r->len,
                              r->method, TXN);
    nodus_read_capture_end();
    CHECK(!cap->overflow && !cap->oom, "the inline answer was captured");
}

/* ── a collector for poll / free callbacks, keyed by an int tag ──────── */

#define MAX_TAGS 16

typedef struct {
    int                  delivered[MAX_TAGS];
    int                  dropped[MAX_TAGS];
    nodus_read_capture_t answer[MAX_TAGS];
    int                  have[MAX_TAGS];
} sink_t;

static void sink_done(void *user, const void *tag, nodus_read_capture_t *ans,
                      int dropped)
{
    sink_t *s = user;
    int t;
    memcpy(&t, tag, sizeof(t));
    CHECK(t >= 0 && t < MAX_TAGS, "a known tag");
    if (dropped) {
        s->dropped[t]++;
    } else {
        s->delivered[t]++;
        s->answer[t] = *ans;               /* ownership moves to the sink */
        s->have[t] = 1;
        memset(ans, 0, sizeof(*ans));
    }
}

static void sink_free(sink_t *s)
{
    for (int i = 0; i < MAX_TAGS; i++)
        if (s->have[i]) nodus_read_capture_free(&s->answer[i]);
}

static int submit_req(nodus_read_svc_t *svc, fx_t *f, const req_t *r, int tag)
{
    nodus_read_env_t env;
    nodus_read_env_capture(f->w, &env);
    return nodus_read_svc_submit(svc, r->id, &env, &r->peer,
                                 g_payload[r->id], r->len, TXN, &tag,
                                 sizeof(tag));
}

/* ══ A. same bytes ═════════════════════════════════════════════════════ */

static void t_same_bytes(void)
{
    fx_t f;
    desc_t d;
    req_t reqs[NODUS_READ_M_COUNT];
    nodus_read_svc_limits_t lim = { 2, 32 };
    sink_t sink;
    memset(&sink, 0, sizeof(sink));
    fx_open(&f, "same");
    desc_make(&d);
    plant_coin(f.w->db, d.owner, 0x41, 700);
    fx_plant(&f);
    make_requests(reqs, &d);

    nodus_read_svc_t *svc = nodus_read_svc_new(f.path, &lim);
    CHECK(svc != NULL, "the service starts on the file database");
    nodus_read_svc_set_stage_hook(stage_hook, NULL);

    for (size_t k = 0; k < (size_t)NODUS_READ_M_COUNT - 1; k++) {
        nodus_read_capture_t want;
        const req_t *r = &reqs[k];
        inline_answer(&f, r, &want);
        CHECK(want.n >= 1, "the inline handler answered");
        CHECK(submit_req(svc, &f, r, (int)k) == NODUS_READ_SUBMIT_OK,
              "the request is admitted");
        CHECK(wait_published(svc, 1), "the reader answered");
        CHECK(nodus_read_svc_poll(svc, sink_done, &sink) == 1,
              "one answer delivered");
        CHECK(sink.have[k] && sink.delivered[k] == 1, "the tag came back");
        const nodus_read_capture_t *got = &sink.answer[k];
        if (got->n != want.n)
            printf("  %s: frames inline %zu, reader %zu\n", r->method, want.n,
                   got->n);
        CHECK(got->n == want.n, "the same number of frames");
        for (size_t j = 0; j < want.n; j++) {
            if (got->frames[j].len != want.frames[j].len ||
                memcmp(got->frames[j].data, want.frames[j].data,
                       want.frames[j].len) != 0)
                printf("  %s: frame %zu differs\n", r->method, j);
            CHECK(got->frames[j].len == want.frames[j].len &&
                  memcmp(got->frames[j].data, want.frames[j].data,
                         want.frames[j].len) == 0,
                  "the reader's frame is byte-for-byte the inline frame");
        }
        if (r->must_succeed) {
            rep_t rep = decode_rep(want.frames[0].data, want.frames[0].len);
            if (rep.type != 'r')
                printf("  %s answered type %c code %d\n", r->method, rep.type,
                       rep.code);
            CHECK(rep.type == 'r', "a planted-data method answers \"r\"");
        }
        nodus_read_capture_free(&want);
    }
    nodus_read_svc_counters_t c = nodus_read_svc_counters(svc);
    CHECK(c.loop_runs == 0, "no job ran on the creating thread");
    CHECK(c.submitted == (uint64_t)NODUS_READ_M_COUNT - 1 &&
          c.finished == c.submitted, "every request ran once");
    CHECK(!pthread_equal(g_gate.last_thread, pthread_self()),
          "the handler ran on a reader thread, not the test's thread");

    nodus_read_svc_set_stage_hook(NULL, NULL);
    nodus_read_svc_free(svc, sink_done, &sink);
    sink_free(&sink);
    fx_close(&f);
}

/* ══ B. one committed snapshot per answer ══════════════════════════════ */

static void t_one_snapshot(void)
{
    fx_t f;
    nodus_read_svc_limits_t lim = { 1, 4 };
    sink_t sink;
    nodus_read_peer_t peer;
    nodus_read_env_t env;
    arg_t a[] = { ARG_T("owner", OWNER_A, 128) };
    size_t len;
    uint64_t v = 0;
    memset(&sink, 0, sizeof(sink));
    fx_open(&f, "snap");
    plant_coin(f.w->db, OWNER_A, 0x61, 900);       /* the one coin at tip 3 */
    put_block(f.w->db, 3);
    f.w->v2_successor = true;
    peer_as(&peer, 0xa1, 0);
    nodus_read_env_capture(f.w, &env);
    len = build_req("dnac_utxo", a, 1, false);

    nodus_read_svc_t *svc = nodus_read_svc_new(f.path, &lim);
    CHECK(svc != NULL, "the service starts");
    g_gate.snap_txn = TXN;
    g_gate.snap_db = f.wdb;
    g_gate.snap_owner = OWNER_A;
    g_gate.snap_done = 0;
    nodus_read_svc_set_stage_hook(stage_hook, NULL);

    /* the hook COMMITS coin B and block 4 on the second connection after the
     * reader pinned its snapshot and before the handler reads */
    int tag = 0;
    CHECK(nodus_read_svc_submit(svc, NODUS_READ_M_UTXO, &env, &peer, g_req,
                                len, TXN, &tag, sizeof(tag)) ==
          NODUS_READ_SUBMIT_OK, "admitted");
    CHECK(wait_published(svc, 1), "answered");
    CHECK(g_gate.snap_done, "the commit happened inside the read transaction");
    CHECK(nodus_read_svc_poll(svc, sink_done, &sink) == 1, "delivered");
    const nodus_read_frame_t *fr = &sink.answer[0].frames[0];
    CHECK(sink.answer[0].n == 1 && decode_rep(fr->data, fr->len).type == 'r',
          "an answer");
    CHECK(r_uint(fr->data, fr->len, "count", &v) && v == 1,
          "the coins are the snapshot's: one, not the committed two");
    CHECK(r_uint(fr->data, fr->len, "block_height", &v) && v == 3,
          "the tip is the snapshot's (3), the same snapshot as the coins");

    /* the next answer is a new snapshot: it sees the commit */
    g_gate.snap_txn = 0;
    CHECK(nodus_read_svc_submit(svc, NODUS_READ_M_UTXO, &env, &peer, g_req,
                                len, TXN, &(int){1}, sizeof(int)) ==
          NODUS_READ_SUBMIT_OK, "admitted");
    CHECK(wait_published(svc, 1), "answered");
    CHECK(nodus_read_svc_poll(svc, sink_done, &sink) == 1, "delivered");
    fr = &sink.answer[1].frames[0];
    CHECK(r_uint(fr->data, fr->len, "count", &v) && v == 2,
          "the next answer holds both coins");
    CHECK(r_uint(fr->data, fr->len, "block_height", &v) && v == 4,
          "and the committed tip (4)");

    nodus_read_svc_set_stage_hook(NULL, NULL);
    nodus_read_svc_free(svc, sink_done, &sink);
    sink_free(&sink);
    fx_close(&f);
}

/* ══ fake connections with a transport back pointer ════════════════════ */

typedef struct {
    nodus_tcp_t      *tcp;
    nodus_tcp_conn_t *conn;
    int               sv[2];       /* [0] the node's end, [1] ours */
    int               slot;
} fconn_t;

static nodus_tcp_t *g_tcp;

static void fconn_open(fconn_t *c, int slot, uint64_t serial)
{
    memset(c, 0, sizeof(*c));
    if (!g_tcp) {
        g_tcp = calloc(1, sizeof(*g_tcp));
        CHECK(g_tcp != NULL, "transport alloc");
    }
    c->tcp = g_tcp;
    c->slot = slot;
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, c->sv) == 0, "socketpair");
    CHECK(fcntl(c->sv[0], F_SETFL, O_NONBLOCK) == 0 &&
          fcntl(c->sv[1], F_SETFL, O_NONBLOCK) == 0, "nonblocking");
    c->conn = calloc(1, sizeof(*c->conn));
    CHECK(c->conn != NULL, "conn alloc");
    c->conn->fd = c->sv[0];
    c->conn->state = NODUS_CONN_CONNECTED;
    c->conn->tcp_parent = g_tcp;
    c->conn->slot = slot;
    c->conn->generation = 0;                         /* the IPC transport */
    c->conn->user_data = (void *)(uintptr_t)serial;  /* the accept serial */
    g_tcp->pool[slot] = c->conn;
    c->conn->peer_id_set = true;
    memset(c->conn->peer_id.bytes, 0xa1, sizeof(c->conn->peer_id.bytes));
}

/* the connection goes away (the transport's slot is emptied) */
static void fconn_drop(fconn_t *c)
{
    if (c->tcp && c->tcp->pool[c->slot] == c->conn) c->tcp->pool[c->slot] = NULL;
}

static void fconn_close(fconn_t *c)
{
    fconn_drop(c);
    if (c->conn) { free(c->conn->wbuf); free(c->conn->rbuf); free(c->conn); }
    if (c->sv[0] >= 0) close(c->sv[0]);
    if (c->sv[1] >= 0) close(c->sv[1]);
    memset(c, 0, sizeof(*c));
}

/* every complete frame on our end of the socket (payloads, malloc'd) */
typedef struct {
    int      n;
    char     type[8];
    int      code[8];
    uint32_t txn[8];
} got_t;

static got_t read_frames(fconn_t *c)
{
    static uint8_t rx[1 << 20];
    size_t have = 0;
    got_t g;
    memset(&g, 0, sizeof(g));
    for (;;) {
        ssize_t n = read(c->sv[1], rx + have, sizeof(rx) - have);
        if (n > 0) { have += (size_t)n; continue; }
        if (n < 0 && errno == EINTR) continue;
        break;                                  /* EAGAIN or EOF: all read */
    }
    size_t off = 0;
    while (off < have && g.n < 8) {
        nodus_frame_t fr;
        int used = nodus_frame_decode(rx + off, have - off, &fr);
        if (used <= 0) break;
        rep_t r = decode_rep(fr.payload, fr.payload_len);
        g.type[g.n] = r.type;
        g.code[g.n] = r.code;
        g.txn[g.n] = r.txn;
        g.n++;
        off += (size_t)used;
    }
    return g;
}

/* a router call: the request of method `m` on `conn` */
static void route(fx_t *f, fconn_t *c, const char *method)
{
    size_t len = build_req(method, NULL, 0, true);
    c->conn->peer_id_set = true;
    nodus_witness_handle_dnac(f->w, c->conn, g_req, len, method, TXN);
}

static void tick_until(fx_t *f, size_t want_published_then_deliver)
{
    nodus_read_svc_t *svc = nodus_witness_read_svc_of(f->w);
    CHECK(svc != NULL, "a service");
    CHECK(wait_published(svc, want_published_then_deliver),
          "the answers are published");
    nodus_witness_read_svc_tick(f->w);
}

/* ══ C. a full table answers RATE_LIMITED ══════════════════════════════ */

static void t_queue_full(void)
{
    fx_t f;
    fconn_t x;
    fx_open(&f, "full");
    fx_plant(&f);
    fconn_open(&x, 3, 42);
    CHECK(nodus_witness_read_svc_configure(f.w, 1, 2) == 0, "configured");
    CHECK(nodus_witness_read_svc_running(f.w), "the service runs");
    nodus_read_svc_set_stage_hook(stage_hook, NULL);

    gate_arm();
    route(&f, &x, "dnac_token_list");              /* job 1: the reader holds it */
    gate_wait_entered(1);
    route(&f, &x, "dnac_token_list");              /* job 2: queued              */
    got_t g = read_frames(&x);
    CHECK(g.n == 0, "two admitted requests are answered later, not now");
    route(&f, &x, "dnac_token_list");              /* job 3: no slot             */
    g = read_frames(&x);
    CHECK(g.n == 1 && g.type[0] == 'e' && g.code[0] == NODUS_ERR_RATE_LIMITED,
          "the third request is refused RATE_LIMITED at once, as an error");
    {
        nodus_read_svc_counters_t c =
            nodus_read_svc_counters(nodus_witness_read_svc_of(f.w));
        CHECK(c.refused_full == 1 && c.submitted == 2, "counted");
    }

    gate_release();
    tick_until(&f, 2);
    g = read_frames(&x);
    CHECK(g.n == 2 && g.type[0] == 'r' && g.type[1] == 'r',
          "both admitted requests were answered \"r\" on their connection");

    nodus_read_svc_set_stage_hook(NULL, NULL);
    fconn_close(&x);
    fx_close(&f);
}

/* ══ I. a member's request is not behind the ordinary reads ════════════ */

static uint32_t g_order[16];
static int      g_order_n;

static void order_hook(void *ctx, uint32_t txn)
{
    pthread_mutex_lock(&g_gate.mu);
    if (g_order_n < 16) g_order[g_order_n++] = txn;
    pthread_mutex_unlock(&g_gate.mu);
    stage_hook(ctx, txn);
}

static int submit_as(nodus_read_svc_t *svc, fx_t *f, const req_t *r, int tag,
                     bool member)
{
    nodus_read_env_t env;
    nodus_read_peer_t peer = r->peer;
    nodus_read_env_capture(f->w, &env);
    peer.member = member;
    return nodus_read_svc_submit(svc, r->id, &env, &peer, g_payload[r->id],
                                 r->len, (uint32_t)(100 + tag), &tag,
                                 sizeof(tag));
}

static void t_members_first(void)
{
    fx_t f;
    desc_t d;
    req_t reqs[NODUS_READ_M_COUNT];
    nodus_read_svc_limits_t lim = { 1, 8 };
    static const uint32_t want[8] = { 100, 107, 101, 102, 103, 104, 105, 106 };
    fx_open(&f, "member");
    desc_make(&d);
    fx_plant(&f);
    make_requests(reqs, &d);
    const req_t *tl = &reqs[NODUS_READ_M_TOKEN_LIST - 1];
    nodus_read_svc_t *svc = nodus_read_svc_new(f.path, &lim);
    CHECK(svc != NULL, "the service starts");
    g_order_n = 0;
    nodus_read_svc_set_stage_hook(order_hook, NULL);

    gate_arm();
    CHECK(submit_as(svc, &f, tl, 0, false) == NODUS_READ_SUBMIT_OK, "admitted 0");
    gate_wait_entered(1);
    for (int t = 1; t < 7; t++)
        CHECK(submit_as(svc, &f, tl, t, false) == NODUS_READ_SUBMIT_OK,
              "ordinary requests take seven slots");
    CHECK(submit_as(svc, &f, tl, 9, false) == NODUS_READ_SUBMIT_FULL,
          "the eighth ordinary request is refused: the last slot is kept");
    CHECK(submit_as(svc, &f, tl, 7, true) == NODUS_READ_SUBMIT_OK,
          "a member's request gets it");
    CHECK(submit_as(svc, &f, tl, 9, true) == NODUS_READ_SUBMIT_FULL,
          "with every slot taken a member is refused too");
    gate_release();
    CHECK(wait_published(svc, 8), "all eight are read");
    pthread_mutex_lock(&g_gate.mu);
    const int n = g_order_n;
    const int same = memcmp(g_order, want, sizeof(want)) == 0;
    pthread_mutex_unlock(&g_gate.mu);
    CHECK(n == 8 && same,
          "the member's job is read next, the others in the order they came");

    nodus_read_svc_set_stage_hook(NULL, NULL);
    nodus_read_svc_free(svc, NULL, NULL);
    fx_close(&f);
}

/* ══ D. the connection that asked is gone ══════════════════════════════ */

static void t_disconnect(void)
{
    fx_t f;
    fconn_t x, y;
    fx_open(&f, "gone");
    fx_plant(&f);
    fconn_open(&x, 3, 42);
    fconn_open(&y, 4, 43);
    CHECK(nodus_witness_read_svc_configure(f.w, 1, 4) == 0, "configured");
    nodus_read_svc_set_stage_hook(stage_hook, NULL);

    /* (a) y asks while x's job holds the only reader: y's job is QUEUED when
     * y goes away; x stays */
    gate_arm();
    route(&f, &x, "dnac_token_list");
    gate_wait_entered(1);
    route(&f, &y, "dnac_token_list");
    CHECK(nodus_read_svc_queued(nodus_witness_read_svc_of(f.w)) == 1,
          "y's job is queued");
    fconn_drop(&y);                                   /* y disconnects        */
    gate_release();
    tick_until(&f, 2);
    got_t gx = read_frames(&x), gy = read_frames(&y);
    CHECK(gx.n == 1 && gx.type[0] == 'r', "x still gets its answer");
    CHECK(gy.n == 0, "nothing is delivered to the connection that left");

    /* (b) x's job is RUNNING when x closes */
    gate_arm();
    route(&f, &x, "dnac_token_list");
    gate_wait_entered(1);                             /* the reader holds it  */
    CHECK(nodus_read_svc_running(nodus_witness_read_svc_of(f.w)) == 1,
          "x's job is running");
    x.conn->close_pending = true;                     /* the transport tore it down */
    gate_release();
    tick_until(&f, 1);
    gx = read_frames(&x);
    CHECK(gx.n == 0, "a closing connection gets nothing");
    x.conn->close_pending = false;

    /* (c) a REPLACEMENT connection in the slot of the one that asked, with
     * another serial, must not receive the old answer */
    gate_arm();
    route(&f, &x, "dnac_token_list");
    gate_wait_entered(1);
    fconn_t z;
    fconn_open(&z, 3, 44);                  /* same slot 3, serial 44         */
    gate_release();
    tick_until(&f, 1);
    got_t gz = read_frames(&z);
    CHECK(gz.n == 0, "the replacement connection received nothing");
    gx = read_frames(&x);
    CHECK(gx.n == 0, "nor did the connection it replaced (it is not in its slot)");
    fconn_close(&z);

    nodus_read_svc_set_stage_hook(NULL, NULL);
    fconn_close(&x);
    fconn_close(&y);
    fx_close(&f);
}

/* ══ E. shutdown with jobs in flight ═══════════════════════════════════ */

typedef struct {
    nodus_read_svc_t *svc;
    sink_t           *sink;
} free_arg_t;

static void *free_thread(void *p)
{
    free_arg_t *a = p;
    nodus_read_svc_free(a->svc, sink_done, a->sink);
    return NULL;
}

static void t_shutdown(void)
{
    fx_t f;
    desc_t d;
    req_t reqs[NODUS_READ_M_COUNT];
    nodus_read_svc_limits_t lim = { 1, 4 };
    sink_t sink;
    pthread_t th;
    free_arg_t fa;
    memset(&sink, 0, sizeof(sink));
    fx_open(&f, "stop");
    desc_make(&d);
    fx_plant(&f);
    make_requests(reqs, &d);
    const req_t *tl = &reqs[NODUS_READ_M_TOKEN_LIST - 1];

    nodus_read_svc_t *svc = nodus_read_svc_new(f.path, &lim);
    CHECK(svc != NULL, "the service starts");
    nodus_read_svc_set_stage_hook(stage_hook, NULL);

    /* tag 0 runs to completion and is delivered by poll */
    CHECK(submit_req(svc, &f, tl, 0) == NODUS_READ_SUBMIT_OK, "admitted 0");
    CHECK(wait_published(svc, 1), "answered 0");
    CHECK(nodus_read_svc_poll(svc, sink_done, &sink) == 1, "delivered 0");

    /* tag 1 is held inside the reader, tags 2 and 3 queue behind it */
    gate_arm();
    CHECK(submit_req(svc, &f, tl, 1) == NODUS_READ_SUBMIT_OK, "admitted 1");
    gate_wait_entered(1);
    CHECK(submit_req(svc, &f, tl, 2) == NODUS_READ_SUBMIT_OK, "admitted 2");
    CHECK(submit_req(svc, &f, tl, 3) == NODUS_READ_SUBMIT_OK, "admitted 3");

    fa.svc = svc;
    fa.sink = &sink;
    CHECK(pthread_create(&th, NULL, free_thread, &fa) == 0, "free thread");
    /* the free has set `stop` once the service reports it; only then is the
     * reader released, so the running job finishes and the reader exits
     * without taking the queued ones */
    for (int i = 0; i < 4000 && !nodus_read_svc_stopping(svc); i++)
        usleep(5000);
    CHECK(nodus_read_svc_stopping(svc), "the service is stopping");
    gate_release();
    pthread_join(th, NULL);

    CHECK(sink.delivered[0] == 1 && sink.dropped[0] == 0,
          "tag 0: delivered once, never handed back again");
    for (int t = 1; t <= 3; t++)
        CHECK(sink.delivered[t] == 0 && sink.dropped[t] == 1,
              "tags 1-3: handed back exactly once, as dropped");

    nodus_read_svc_set_stage_hook(NULL, NULL);
    sink_free(&sink);
    fx_close(&f);
}

/* ══ F. routing ════════════════════════════════════════════════════════ */

static struct nodus_tcp_conn *g_find_conn;
static uint8_t g_find_pk[NODUS_PK_BYTES];
static uint8_t g_find_token[NODUS_SESSION_TOKEN_LEN];

static struct nodus_tcp_conn *find_session_stub(
        void *ctx, const uint8_t pk[NODUS_PK_BYTES],
        const uint8_t token[NODUS_SESSION_TOKEN_LEN])
{
    (void)ctx;
    if (memcmp(pk, g_find_pk, NODUS_PK_BYTES) == 0 &&
        memcmp(token, g_find_token, NODUS_SESSION_TOKEN_LEN) == 0)
        return g_find_conn;
    return NULL;
}

static void t_routing(void)
{
    fx_t f;
    fconn_t x, n;
    got_t g;
    nodus_witness_host_t host;
    fx_open(&f, "route");
    fx_plant(&f);
    fconn_open(&x, 3, 42);

    /* no service: the router answers inline, the reply is on the socket */
    route(&f, &x, "dnac_token_list");
    g = read_frames(&x);
    CHECK(g.n == 1 && g.type[0] == 'r', "no service: answered inline, at once");

    CHECK(nodus_witness_read_svc_configure(f.w, 1, 4) == 0, "configured");
    CHECK(nodus_witness_read_svc_running(f.w), "the service runs");

    /* with a service: nothing on the socket until the loop's tick */
    route(&f, &x, "dnac_token_list");
    {
        nodus_read_svc_t *svc = nodus_witness_read_svc_of(f.w);
        CHECK(wait_published(svc, 1), "the reader answered");
    }
    g = read_frames(&x);
    CHECK(g.n == 0, "with a service the reply is not sent by the router");
    nodus_witness_read_svc_tick(f.w);
    g = read_frames(&x);
    CHECK(g.n == 1 && g.type[0] == 'r', "the tick delivers it");

    /* a connection with neither generation nor serial: answered inline */
    fconn_open(&n, 5, 0);
    route(&f, &n, "dnac_token_list");
    g = read_frames(&n);
    CHECK(g.n == 1 && g.type[0] == 'r',
          "a connection that cannot be identified is answered inline");

    /* ... unless the session handle is given and the host can find it */
    memset(&host, 0, sizeof(host));
    host.find_session_conn = find_session_stub;
    f.w->host = &host;
    memset(g_find_pk, 0x44, sizeof(g_find_pk));
    memset(g_find_token, 0x55, sizeof(g_find_token));
    g_find_conn = n.conn;
    {
        size_t len = build_req("dnac_token_list", NULL, 0, true);
        nodus_witness_dispatch_dnac_session(f.w, n.conn, g_find_pk,
                                            g_find_token, g_req, len,
                                            "dnac_token_list", TXN);
    }
    g = read_frames(&n);
    CHECK(g.n == 0, "a session-handled request is queued, not answered");
    CHECK(wait_published(nodus_witness_read_svc_of(f.w), 1), "answered");
    nodus_witness_read_svc_tick(f.w);
    g = read_frames(&n);
    CHECK(g.n == 1 && g.type[0] == 'r',
          "delivered through host->find_session_conn");
    f.w->host = NULL;

    /* a request above the payload bound is refused, not queued */
    {
        static uint8_t big[NODUS_READ_SVC_MAX_PAYLOAD + 64];
        memset(big, 0x00, sizeof(big));
        nodus_witness_handle_dnac(f.w, x.conn, big, sizeof(big),
                                  "dnac_token_list", TXN);
        g = read_frames(&x);
        CHECK(g.n == 1 && g.type[0] == 'e' &&
              g.code[0] == NODUS_ERR_PROTOCOL_ERROR,
              "an oversized request is answered PROTOCOL_ERROR at once");
        CHECK(nodus_read_svc_counters(nodus_witness_read_svc_of(f.w))
                  .refused_size == 1, "counted");
    }

    /* a method that stays on the loop is never routed */
    {
        size_t len = build_req("dnac_not_a_method", NULL, 0, true);
        nodus_witness_handle_dnac(f.w, x.conn, g_req, len, "dnac_not_a_method",
                                  TXN);
        g = read_frames(&x);
        CHECK(g.n == 1 && g.type[0] == 'e', "answered by the loop's router");
    }

    fconn_close(&n);
    fconn_close(&x);
    fx_close(&f);
}

/* ══ H. a stopped service does not drop jobs silently ══════════════════ */

enum { STOP_DB_REPLACED = 0, STOP_RECONFIGURED = 1, STOP_SHUTDOWN = 2 };

typedef struct {
    fx_t *f;
    int   how;
} stop_arg_t;

static void *stop_thread(void *p)
{
    stop_arg_t *a = p;
    switch (a->how) {
    case STOP_DB_REPLACED:  nodus_witness_read_svc_tick(a->f->w);        break;
    case STOP_RECONFIGURED: nodus_witness_read_svc_configure(a->f->w, 2, 4); break;
    default:                nodus_witness_read_svc_disable(a->f->w);     break;
    }
    return NULL;
}

/* a request of `method` on `c` with its own txn (the router's txn argument
 * is what the tag carries) */
static void route_txn(fx_t *f, fconn_t *c, uint32_t txn)
{
    size_t len = build_req("dnac_token_list", NULL, 0, true);
    c->conn->peer_id_set = true;
    nodus_witness_handle_dnac(f->w, c->conn, g_req, len, "dnac_token_list",
                              txn);
}

static void expect_one_error(fconn_t *c, uint32_t txn, const char *what)
{
    got_t g = read_frames(c);
    CHECK(g.n == 1, what);
    CHECK(g.n >= 1 && g.type[0] == 'e' && g.code[0] == NODUS_ERR_RATE_LIMITED,
          "the frame is a RATE_LIMITED error (retry later)");
    CHECK(g.n >= 1 && g.txn[0] == txn, "the frame carries the request's txn");
}

static void t_stopped_service(int how)
{
    enum { TXN_DONE = 101, TXN_RUN = 102, TXN_QUEUED = 103 };
    fx_t f;
    fconn_t x[3];
    stop_arg_t sa;
    pthread_t th;
    sqlite3 *orig;
    got_t g;
    fx_open(&f, "dropped");
    fx_plant(&f);
    fconn_open(&x[0], 3, 42);
    fconn_open(&x[1], 4, 43);
    fconn_open(&x[2], 5, 44);
    CHECK(nodus_witness_read_svc_configure(f.w, 1, 4) == 0, "configured");
    nodus_read_svc_t *svc = nodus_witness_read_svc_of(f.w);
    CHECK(svc != NULL, "the service runs");
    nodus_read_svc_set_stage_hook(stage_hook, NULL);

    /* one job finished and not yet polled, one held inside the only reader,
     * one queued behind it: every state a stop has to hand back */
    route_txn(&f, &x[0], TXN_DONE);       /* gate not armed: runs through */
    CHECK(wait_published(svc, 1), "the first job is answered, unpolled");
    gate_arm();
    route_txn(&f, &x[1], TXN_RUN);
    gate_wait_entered(1);
    route_txn(&f, &x[2], TXN_QUEUED);
    CHECK(nodus_read_svc_running(svc) == 1 && nodus_read_svc_queued(svc) == 1,
          "one running, one queued");
    for (int i = 0; i < 3; i++) {
        g = read_frames(&x[i]);
        CHECK(g.n == 0, "nothing is on any socket before the stop");
    }

    orig = f.w->db;
    if (how == STOP_DB_REPLACED) {
        f.w->db = f.wdb;                  /* another handle on the same file */
    } else if (how == STOP_SHUTDOWN) {
        fconn_drop(&x[1]);                /* gone */
        x[2].conn->close_pending = true;  /* closing */
    }

    sa.f = &f;
    sa.how = how;
    CHECK(pthread_create(&th, NULL, stop_thread, &sa) == 0, "stop thread");
    for (int i = 0; i < 4000 && !nodus_read_svc_stopping(svc); i++)
        usleep(5000);
    CHECK(nodus_read_svc_stopping(svc), "the service is stopping");
    gate_release();
    pthread_join(th, NULL);
    f.w->db = orig;

    if (how == STOP_SHUTDOWN) {
        expect_one_error(&x[0], TXN_DONE,
                         "the live connection gets exactly one frame");
        g = read_frames(&x[1]);
        CHECK(g.n == 0, "a connection that is gone gets nothing");
        g = read_frames(&x[2]);
        CHECK(g.n == 0, "a closing connection gets nothing");
    } else {
        expect_one_error(&x[0], TXN_DONE, "finished-unpolled job: one frame");
        expect_one_error(&x[1], TXN_RUN, "running job: one frame");
        expect_one_error(&x[2], TXN_QUEUED, "queued job: one frame");
        /* never twice: a later tick (the restarted service) adds nothing */
        nodus_witness_read_svc_tick(f.w);
        for (int i = 0; i < 3; i++) {
            g = read_frames(&x[i]);
            CHECK(g.n == 0, "no second frame for any job");
        }
    }

    nodus_read_svc_set_stage_hook(NULL, NULL);
    x[2].conn->close_pending = false;
    for (int i = 0; i < 3; i++) fconn_close(&x[i]);
    fx_close(&f);
}

int main(void)
{
    printf("=== HF-11 P4: the client read service ===\n");
    t_same_bytes();
    t_one_snapshot();
    t_queue_full();
    t_members_first();
    t_disconnect();
    t_shutdown();
    t_routing();
    t_stopped_service(STOP_DB_REPLACED);
    t_stopped_service(STOP_RECONFIGURED);
    t_stopped_service(STOP_SHUTDOWN);
    free(g_tcp);
    printf("test_read_service: ALL %d checks passed\n", g_checks);
    return 0;
}
