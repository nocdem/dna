/**
 * @file nodus/tests/test_storage_rows_rpc.c
 * @brief T4 of the light storage node plan (package 3): the `dnac_storage_rows`
 *        method - the bytes of tables 1 to 7, paging, left-out rows, the
 *        bounds, the unknown-method answer, table 6 for members only, and the
 *        client decoder's checks.
 *
 * Plan docs/plans/approved/2026-12-23-light-storage-node.md §6.1, §10 row T4.
 * The session-key and session-place cases of T4 are in test_fair_admission.c.
 *
 * ── WHAT IT PROVES ─────────────────────────────────────────────────────
 *  A. The bytes. A file database holds three frozen sets (3E, 4E, 5E), six
 *     registry rows (three statuses), three segments, four chain-config rows
 *     and P block ids. For tables 1, 2, 3 and 5 the rows the method answers
 *     are fed to the EXISTING root functions of shared/dnac/ledger_roots_v2
 *     (dna_v2_stmem_root, dna_v2_storage_sets_root, dna_v2_segments_root_v2,
 *     dna_v2_storage_registry_root) and the result must equal the node's own
 *     committed root (nodus_witness_stmem_root, _storage_sets_root,
 *     _storage_segments_root_v2, _storage_registry_root): a layout that only
 *     agrees with itself fails here. Table 4 (chain config) and table 7 (keys)
 *     are compared with bytes the test builds from the same values by hand
 *     (the chain-config leaf function is package 2's; table 7 is also bound to
 *     its fingerprint by SHA3-512).
 *  B. Paging. With the page limit lowered by the test seam to 2 rows, the
 *     pages of tables 1 to 4 follow each other by `after`, their concatenation
 *     equals the unpaged answer, every page but the last says more = true and
 *     the last more = false, and the decoder refuses a page whose first key is
 *     not above `after`.
 *  C. Rows left out. Tables 5 and 7 asked for three fingerprints, one of them
 *     unknown, answer the two present rows in the order asked; the unknown one
 *     is simply absent ("unknown", never "absent" on the chain). A row whose
 *     fingerprint was not asked is refused by the decoder.
 *  D. The request. nodus_storage_rows_request_decode refuses: t = 0 and 8, no
 *     t, a repeated t, after of the wrong length, after on table 5, fps not
 *     strictly ascending, a repeated fp, 129 fps, an fp of 63 bytes, k = 0, k
 *     on table 1, fps on table 1 and the client encoder refuses the same.
 *  E. Table 6. A stranger gets RATE_LIMITED; a member gets exactly 64 x P
 *     bytes equal to the block ids of the segment in height order; a missing
 *     block id (a row deleted) is NOT_FOUND, and so is an unpublished k and a
 *     published k with no blocks. NOT covered: a database restored by state
 *     sync (the plan's "table 6 on a database restored by state sync
 *     succeeds"): the restore path is state sync's and has no fixture here;
 *     this test's database is a plain one.
 *  F. The client decoder (nodus_dnac_storage_rows_decode) on frames the test
 *     builds: a good frame, t other than asked, a rows length that is not a
 *     whole number of rows, keys descending, a key equal to / below `after`,
 *     status 9 in a registry row, more = true on table 5, table 6 one hash
 *     short, a table 7 row of an fp not asked, an fp row out of the asked
 *     order, and a missing key of the reply.
 *  G. The unknown-method answer of an older node: the router answers
 *     PROTOCOL_ERROR with NODUS_DNAC_UNKNOWN_METHOD_MSG for a method it does
 *     not know (the text a newer client tells "this node lacks the method"
 *     by).
 *  H. dnac_state_proof, client side (plan §6.2, defect D-2): the encoder takes
 *     leg 15 and a key of 128 bytes and refuses leg 16 and a key of 129; the
 *     decoder reads a composition step of 16 roots (the width of SYSTEM v9) and
 *     refuses 17. The bytes of the request and the reply do not change.
 *
 * ── PARAMETERS ──────────────────────────────────────────────────────────
 *  E = DNAC_EPOCH_LENGTH of the build (720 in the release build; run it also
 *  with -DDNAC_EPOCH_LENGTH=15, P = 24 E = 360), P = DNA_V2_SEGMENT_BLOCKS.
 *  register_witness_test (NODUS_WITNESS_INTERNAL_API); no environment.
 *
 * ── LEFT BEHIND ─────────────────────────────────────────────────────────
 *  /tmp/test_storage_rows_rpc_XXXXXX, removed at exit.
 *
 * ── HOW IT CAN PASS FALSELY ─────────────────────────────────────────────
 *  Pages never filled: the page limit is lowered to 2 and the test asserts
 *  more = true on the first page, so a seam that is not applied fails. Table 4
 *  is compared with hand-built bytes: if both the handler and the test read
 *  the column order the same wrong way they agree (the chain-config root of
 *  the node is not compared; its leaf function is package 2's). The single
 *  line that fails each: sr_page's ORDER BY (B, D), the registry status
 *  column order (A, F), `more` set at a full page (B), the member check of
 *  table 6 (E), the fps-ascending check of the decoder (C, F).
 */

#include "witness/nodus_witness.h"
#include "witness/nodus_witness_db.h"
#include "witness/nodus_witness_handlers.h"
#include "witness/nodus_witness_read_svc.h"
#include "witness/nodus_witness_roots_v2.h"
#include "witness/nodus_witness_v2_schema.h"
#include "witness/nodus_witness_v2_storage.h"
#include "nodus/nodus.h"
#include "nodus/nodus_chain_config.h"
#include "protocol/nodus_cbor.h"
#include "protocol/nodus_tier2.h"
#include "transport/nodus_tcp.h"

#include "dnac/dnac.h"
#include "dnac/ledger_roots_v2.h"
#include "crypto/hash/qgp_sha3.h"

#include <dirent.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_checks = 0;
static char g_ctx[96] = "(setup)";

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "CHECK failed at %s:%d: %s [%s]\n", __FILE__, \
                __LINE__, (msg), g_ctx); \
        return 1; \
    } \
    g_checks++; \
} while (0)

#define E_LEN  ((uint64_t)DNAC_EPOCH_LENGTH)
#define P_LEN  ((uint64_t)DNA_V2_SEGMENT_BLOCKS)
#define NM     6u

static nodus_witness_t *g_w;
static char     g_dir[128];
static uint8_t  g_pk[NM][DNAC_PUBKEY_SIZE];
static uint8_t  g_fp[NM][64];      /* ascending */
static uint8_t  g_payee[NM][64];

static void rmrf(const char *path) {
    DIR *d = opendir(path);
    if (d) {
        struct dirent *e;
        while ((e = readdir(d)) != NULL) {
            char c[512];
            struct stat st;
            if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
            snprintf(c, sizeof(c), "%s/%s", path, e->d_name);
            if (lstat(c, &st) == 0) {
                if (S_ISDIR(st.st_mode)) rmrf(c); else (void)unlink(c);
            }
        }
        closedir(d);
        (void)rmdir(path);
    } else {
        (void)unlink(path);
    }
}

static int sqlx(const char *sql) {
    char *err = NULL;
    if (sqlite3_exec(g_w->db, sql, NULL, NULL, &err) != SQLITE_OK) {
        fprintf(stderr, "SQL failed: %s [%s]\n", err ? err : "?", sql);
        sqlite3_free(err);
        return -1;
    }
    return 0;
}

static int step_done(sqlite3_stmt *st) {
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    return rc == SQLITE_DONE ? 0 : -1;
}

static int plant_set(uint64_t H, unsigned first, unsigned count) {
    uint8_t fps[NM][64];
    for (unsigned i = 0; i < count; i++) memcpy(fps[i], g_fp[first + i], 64);
    uint8_t sh[64];
    sqlite3_stmt *st = NULL;
    if (dna_v2_storage_set_hash(H, (const uint8_t (*)[64])fps, count, sh))
        return -1;
    if (sqlite3_prepare_v2(g_w->db, "INSERT INTO v2_storage_sets "
            "(epoch_start, set_hash, member_count) VALUES (?1, ?2, ?3)", -1,
            &st, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_int64(st, 1, (sqlite3_int64)H);
    sqlite3_bind_blob(st, 2, sh, 64, SQLITE_STATIC);
    sqlite3_bind_int(st, 3, (int)count);
    if (step_done(st) != 0) return -1;
    for (unsigned i = 0; i < count; i++) {
        if (sqlite3_prepare_v2(g_w->db, "INSERT INTO v2_storage_set_members "
                "(epoch_start, node_fp, fail_streak, grace_until) VALUES "
                "(?1, ?2, ?3, ?4)", -1, &st, NULL) != SQLITE_OK)
            return -1;
        sqlite3_bind_int64(st, 1, (sqlite3_int64)H);
        sqlite3_bind_blob(st, 2, fps[i], 64, SQLITE_STATIC);
        sqlite3_bind_int(st, 3, (int)(first + i));          /* fail_streak */
        sqlite3_bind_int64(st, 4, (sqlite3_int64)(100 + H / E_LEN + i));
        if (step_done(st) != 0) return -1;
    }
    return 0;
}

static int plant_node(unsigned i, int status) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(g_w->db,
            "INSERT INTO v2_storage_nodes (node_fp, node_pk, payee_fp, bond, "
            "status, registered_height, exit_height, fail_streak, grace_until)"
            " VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)", -1, &st, NULL)
        != SQLITE_OK)
        return -1;
    sqlite3_bind_blob(st, 1, g_fp[i], 64, SQLITE_STATIC);
    sqlite3_bind_blob(st, 2, g_pk[i], DNAC_PUBKEY_SIZE, SQLITE_STATIC);
    sqlite3_bind_blob(st, 3, g_payee[i], 64, SQLITE_STATIC);
    sqlite3_bind_int64(st, 4, 100000 + i);
    sqlite3_bind_int(st, 5, status);
    sqlite3_bind_int64(st, 6, 7 + i);
    sqlite3_bind_int64(st, 7, status == 1 ? 0 : 900 + i);
    sqlite3_bind_int(st, 8, (int)(i * 3));
    sqlite3_bind_int64(st, 9, 50 + i);
    return step_done(st);
}

static int plant_seg(unsigned k, uint64_t pub) {
    uint8_t r[64];
    uint8_t pre[8] = "rows-seg";
    sqlite3_stmt *st = NULL;
    pre[7] = (uint8_t)k;
    if (qgp_sha3_512(pre, sizeof(pre), r) != 0) return -1;
    if (sqlite3_prepare_v2(g_w->db, "INSERT INTO v2_storage_segments (k, "
            "root, published_height) VALUES (?1, ?2, ?3)", -1, &st, NULL)
        != SQLITE_OK)
        return -1;
    sqlite3_bind_int(st, 1, (int)k);
    sqlite3_bind_blob(st, 2, r, 64, SQLITE_STATIC);
    sqlite3_bind_int64(st, 3, (sqlite3_int64)pub);
    return step_done(st);
}

static int plant_cc(unsigned param, uint64_t value, uint64_t effective,
                    uint64_t commit, uint64_t nonce) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(g_w->db,
            "INSERT INTO chain_config_history (param_id, new_value, "
            "effective_block, commit_block, tx_hash, proposal_nonce, "
            "created_at_unix) VALUES (?1, ?2, ?3, ?4, zeroblob(64), ?5, 0)",
            -1, &st, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_int64(st, 1, (sqlite3_int64)param);
    sqlite3_bind_int64(st, 2, (sqlite3_int64)value);
    sqlite3_bind_int64(st, 3, (sqlite3_int64)effective);
    sqlite3_bind_int64(st, 4, (sqlite3_int64)commit);
    sqlite3_bind_int64(st, 5, (sqlite3_int64)nonce);
    return step_done(st);
}

static void block_id(uint64_t h, uint8_t out[64]) {
    uint8_t pre[16] = "rows-blk";
    for (int i = 0; i < 8; i++) pre[8 + i] = (uint8_t)(h >> (56 - 8 * i));
    (void)qgp_sha3_512(pre, sizeof(pre), out);
}

static int plant_blocks(uint64_t first, uint64_t last) {
    sqlite3_stmt *st = NULL;
    if (sqlx("BEGIN") != 0) return -1;
    if (sqlite3_prepare_v2(g_w->db,
            "INSERT INTO v2_blocks (global_height, block_id, prev_block_id, "
            "epoch, tx_root, domain_updates_root, domains_root, global_root, "
            "vset_hash, tx_count) VALUES (?1, ?2, zeroblob(64), "
            "0, zeroblob(64), zeroblob(64), zeroblob(64), zeroblob(64), "
            "zeroblob(64), 0)", -1, &st, NULL) != SQLITE_OK)
        return -1;
    for (uint64_t h = first; h <= last; h++) {
        uint8_t id[64];
        block_id(h, id);
        sqlite3_reset(st);
        sqlite3_bind_int64(st, 1, (sqlite3_int64)h);
        sqlite3_bind_blob(st, 2, id, 64, SQLITE_STATIC);
        if (sqlite3_step(st) != SQLITE_DONE) { sqlite3_finalize(st); return -1; }
    }
    sqlite3_finalize(st);
    return sqlx("COMMIT");
}

/* ── helpers over the answer ─────────────────────────────────────────── */

static uint64_t be64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | p[i];
    return v;
}

static int cmp64(const void *a, const void *b) { return memcmp(a, b, 64); }

/* one request through the server's build, then through the client decoder */
typedef struct {
    uint8_t *raw;
    size_t   raw_len;
    nodus_dnac_storage_rows_t rows;
} answer_t;

static void answer_free(answer_t *a) { free(a->raw); memset(a, 0, sizeof(*a)); }

static int ask(unsigned t, const uint8_t *after, size_t after_len,
               const uint8_t (*fps)[64], size_t n_fps, uint64_t k,
               bool member, answer_t *a, int *ec) {
    nodus_storage_rows_req_t req;
    uint8_t token[NODUS_SESSION_TOKEN_LEN], buf[16384];
    size_t len = 0;
    char em[96];
    int code = 0;
    memset(token, 0x42, sizeof(token));
    memset(a, 0, sizeof(*a));
    if (nodus_dnac_storage_rows_request_encode(9, token, t, after, after_len,
                                               fps, n_fps, k, buf,
                                               sizeof(buf), &len) != 0)
        return -2;
    if (nodus_storage_rows_request_decode(buf, len, &req, &code, em,
                                          sizeof(em)) != 0) {
        if (ec) *ec = code;
        return -3;
    }
    if (nodus_storage_rows_build(g_w, &req, member, 9, &a->raw, &a->raw_len,
                                 &code, em, sizeof(em)) != 0) {
        if (ec) *ec = code;
        return -1;
    }
    return nodus_dnac_storage_rows_decode(a->raw, a->raw_len, t, after,
                                          after_len, fps, n_fps, P_LEN,
                                          &a->rows) == 0 ? 0 : -4;
}

/* hand-built request frames {"a": {...}} for the refusals of the decoder */
typedef struct { int t; const uint8_t *after; size_t after_len;
                 const uint8_t (*fps)[64]; size_t n_fps; bool has_k; uint64_t k;
                 bool t_twice; size_t fp_len; } rq_t;

static size_t mk_req(const rq_t *r, uint8_t *buf, size_t cap) {
    cbor_encoder_t e;
    size_t n = 0;
    if (r->t >= 0) n++;
    if (r->t_twice) n++;
    if (r->after) n++;
    if (r->fps) n++;
    if (r->has_k) n++;
    cbor_encoder_init(&e, buf, cap);
    cbor_encode_map(&e, 1);
    cbor_encode_cstr(&e, "a");
    cbor_encode_map(&e, n);
    if (r->t >= 0) { cbor_encode_cstr(&e, "t"); cbor_encode_uint(&e, (uint64_t)r->t); }
    if (r->t_twice) { cbor_encode_cstr(&e, "t"); cbor_encode_uint(&e, 1); }
    if (r->after) { cbor_encode_cstr(&e, "after"); cbor_encode_bstr(&e, r->after, r->after_len); }
    if (r->fps) {
        cbor_encode_cstr(&e, "fps");
        cbor_encode_array(&e, r->n_fps);
        for (size_t i = 0; i < r->n_fps; i++)
            cbor_encode_bstr(&e, r->fps[i], r->fp_len ? r->fp_len : 64);
    }
    if (r->has_k) { cbor_encode_cstr(&e, "k"); cbor_encode_uint(&e, r->k); }
    return cbor_encoder_len(&e);
}

static int decode_refused(const rq_t *r, const char *what) {
    uint8_t buf[16384];
    nodus_storage_rows_req_t req;
    int ec = 0;
    char em[96];
    size_t n = mk_req(r, buf, sizeof(buf));
    CHECK(n > 0, "request encodes");
    CHECK(nodus_storage_rows_request_decode(buf, n, &req, &ec, em, sizeof(em))
          != 0 && ec == NODUS_ERR_PROTOCOL_ERROR, what);
    return 0;
}

/* a response frame the way the server builds it */
static size_t mk_reply(unsigned t, const uint8_t *rows, size_t rows_len,
                       bool more, bool with_h, uint8_t *buf, size_t cap) {
    cbor_encoder_t e;
    cbor_encoder_init(&e, buf, cap);
    cbor_encode_map(&e, 4);
    cbor_encode_cstr(&e, "t"); cbor_encode_uint(&e, 9);
    cbor_encode_cstr(&e, "y"); cbor_encode_cstr(&e, "r");
    cbor_encode_cstr(&e, "q"); cbor_encode_cstr(&e, "dnac_storage_rows");
    cbor_encode_cstr(&e, "r");
    cbor_encode_map(&e, with_h ? 4 : 3);
    if (with_h) { cbor_encode_cstr(&e, "h"); cbor_encode_uint(&e, 123); }
    cbor_encode_cstr(&e, "t"); cbor_encode_uint(&e, t);
    cbor_encode_cstr(&e, "rows"); cbor_encode_bstr(&e, rows, rows_len);
    cbor_encode_cstr(&e, "more"); cbor_encode_bool(&e, more);
    return cbor_encoder_len(&e);
}

static int dec_t(const uint8_t *raw, size_t n, unsigned t, const uint8_t *after,
                 size_t after_len, const uint8_t (*fps)[64], size_t n_fps) {
    nodus_dnac_storage_rows_t o;
    return nodus_dnac_storage_rows_decode(raw, n, t, after, after_len, fps,
                                          n_fps, P_LEN, &o);
}

int main(void) {
    for (unsigned i = 0; i < NM; i++) {
        for (size_t j = 0; j < DNAC_PUBKEY_SIZE; j++)
            g_pk[i][j] = (uint8_t)(i * 29u + j * 13u + 7u);
        g_pk[i][0] = (uint8_t)i;
        g_pk[i][1] = 0xC4;
        (void)qgp_sha3_512(g_pk[i], DNAC_PUBKEY_SIZE, g_fp[i]);
        memset(g_payee[i], 0xA0 + i, 64);
    }
    qsort(g_fp, NM, 64, cmp64);       /* pks follow: re-pair by hash */
    for (unsigned i = 0; i < NM; i++) {         /* g_pk[i] must hash to g_fp[i] */
        for (unsigned j = i; j < NM; j++) {
            uint8_t h[64];
            (void)qgp_sha3_512(g_pk[j], DNAC_PUBKEY_SIZE, h);
            if (memcmp(h, g_fp[i], 64) == 0) {
                if (j != i) {
                    static uint8_t tmp[DNAC_PUBKEY_SIZE];
                    memcpy(tmp, g_pk[i], sizeof(tmp));
                    memcpy(g_pk[i], g_pk[j], sizeof(tmp));
                    memcpy(g_pk[j], tmp, sizeof(tmp));
                }
                break;
            }
        }
    }

    g_w = calloc(1, sizeof(*g_w));
    CHECK(g_w != NULL, "alloc");
    snprintf(g_dir, sizeof(g_dir), "/tmp/test_storage_rows_rpc_XXXXXX");
    CHECK(mkdtemp(g_dir) != NULL, "tmpdir");
    snprintf(g_w->data_path, sizeof(g_w->data_path), "%s", g_dir);
    uint8_t c16[16];
    memset(c16, 0x46, sizeof(c16));
    CHECK(nodus_witness_create_chain_db(g_w, c16) == 0 &&
          nodus_witness_db_migrate_v2s20(g_w) == 0, "fixture database");

    CHECK(plant_set(3 * E_LEN, 0, 4) == 0 && plant_set(4 * E_LEN, 1, 4) == 0 &&
          plant_set(5 * E_LEN, 2, 4) == 0, "sets");
    static const int st[NM] = { 1, 1, 1, 2, 3, 1 };
    for (unsigned i = 0; i < NM; i++) CHECK(plant_node(i, st[i]) == 0, "registry");
    CHECK(plant_seg(1, 100) == 0 && plant_seg(2, 200) == 0 &&
          plant_seg(3, 300) == 0, "segments");
    /* the keys of table 4: (24,10) (25,0) (25,500) (25,900), inserted out of order */
    CHECK(plant_cc(25, 16, 900, 880, 4) == 0 && plant_cc(24, 777, 10, 3, 2) == 0 &&
          plant_cc(25, 5, 500, 450, 3) == 0 && plant_cc(25, 4, 0, 0, 1) == 0,
          "chain config");
    CHECK(plant_blocks(1, P_LEN) == 0, "blocks of segment 1");

    answer_t a;
    int ec = 0;

    /* ── A. the bytes, against the committed roots ─────────────────────── */
    snprintf(g_ctx, sizeof(g_ctx), "A table 1");
    {
        CHECK(ask(1, NULL, 0, NULL, 0, 0, false, &a, &ec) == 0, "table 1");
        CHECK(a.rows.t == 1 && !a.rows.more && a.rows.rows_len == 12 * 84,
              "12 member rows of 84 bytes");
        dna_v2_stmem_row_t rows[12];
        uint8_t got[64], want[64];
        for (size_t i = 0; i < 12; i++) {
            const uint8_t *r = a.rows.rows + i * 84;
            rows[i].epoch_start = be64(r);
            memcpy(rows[i].node_fp, r + 8, 64);
            rows[i].fail_streak = ((uint32_t)r[72] << 24) | ((uint32_t)r[73] << 16) |
                                  ((uint32_t)r[74] << 8) | r[75];
            rows[i].grace_until = be64(r + 76);
        }
        CHECK(dna_v2_stmem_root(rows, 12, got) == 0 &&
              nodus_witness_stmem_root(g_w, want) == 0 &&
              memcmp(got, want, 64) == 0,
              "the rows rebuild the committed stmem root");
        CHECK(a.rows.height == P_LEN, "h is the committed height of the snapshot");
        answer_free(&a);
    }
    snprintf(g_ctx, sizeof(g_ctx), "A table 2");
    {
        CHECK(ask(2, NULL, 0, NULL, 0, 0, false, &a, &ec) == 0 &&
              a.rows.rows_len == 3 * 72, "table 2");
        uint64_t ep[3];
        uint8_t hs[3][64], got[64], want[64];
        for (size_t i = 0; i < 3; i++) {
            ep[i] = be64(a.rows.rows + i * 72);
            memcpy(hs[i], a.rows.rows + i * 72 + 8, 64);
        }
        CHECK(dna_v2_storage_sets_root(ep, (const uint8_t (*)[64])hs, 3, got) == 0 &&
              nodus_witness_storage_sets_root(g_w, want) == 0 &&
              memcmp(got, want, 64) == 0, "the rows rebuild the sets root");
        answer_free(&a);
    }
    snprintf(g_ctx, sizeof(g_ctx), "A table 3");
    {
        CHECK(ask(3, NULL, 0, NULL, 0, 0, false, &a, &ec) == 0 &&
              a.rows.rows_len == 3 * 80, "table 3");
        uint64_t ks[3], pub[3];
        uint8_t rt[3][64], got[64], want[64];
        for (size_t i = 0; i < 3; i++) {
            const uint8_t *r = a.rows.rows + i * 80;
            ks[i] = be64(r);
            memcpy(rt[i], r + 8, 64);
            pub[i] = be64(r + 72);
        }
        CHECK(dna_v2_segments_root_v2(ks, (const uint8_t (*)[64])rt, pub, 3, got) == 0 &&
              nodus_witness_storage_segments_root_v2(g_w, want) == 0 &&
              memcmp(got, want, 64) == 0, "the rows rebuild the segments root");
        answer_free(&a);
    }
    snprintf(g_ctx, sizeof(g_ctx), "A table 4");
    {
        static const uint64_t want[4][5] = {     /* param, value, eff, commit, nonce */
            { 24, 777, 10, 3, 2 }, { 25, 4, 0, 0, 1 },
            { 25, 5, 500, 450, 3 }, { 25, 16, 900, 880, 4 } };
        CHECK(ask(4, NULL, 0, NULL, 0, 0, false, &a, &ec) == 0 &&
              a.rows.rows_len == 4 * 33, "table 4");
        for (size_t i = 0; i < 4; i++) {
            const uint8_t *r = a.rows.rows + i * 33;
            CHECK(r[0] == want[i][0] && be64(r + 1) == want[i][1] &&
                  be64(r + 9) == want[i][2] && be64(r + 17) == want[i][3] &&
                  be64(r + 25) == want[i][4], "a chain-config row, 33 bytes");
        }
        answer_free(&a);
    }
    snprintf(g_ctx, sizeof(g_ctx), "A table 5");
    {
        CHECK(ask(5, NULL, 0, (const uint8_t (*)[64])g_fp, NM, 0, false, &a, &ec) == 0 &&
              a.rows.rows_len == NM * 165, "table 5");
        dna_v2_storage_node_row_t rows[NM];
        uint8_t got[64], want[64];
        for (size_t i = 0; i < NM; i++) {
            const uint8_t *r = a.rows.rows + i * 165;
            memset(&rows[i], 0, sizeof(rows[i]));
            memcpy(rows[i].node_fp, r, 64);
            memcpy(rows[i].payee_fp, r + 64, 64);
            rows[i].bond = be64(r + 128);
            rows[i].status = r[136];
            rows[i].registered_height = be64(r + 137);
            rows[i].exit_height = be64(r + 145);
            rows[i].fail_streak = ((uint32_t)r[153] << 24) | ((uint32_t)r[154] << 16) |
                                  ((uint32_t)r[155] << 8) | r[156];
            rows[i].grace_until = be64(r + 157);
        }
        CHECK(dna_v2_storage_registry_root(rows, NM, got) == 0 &&
              nodus_witness_storage_registry_root(g_w, want) == 0 &&
              memcmp(got, want, 64) == 0, "the rows rebuild the registry root");
        answer_free(&a);
    }
    snprintf(g_ctx, sizeof(g_ctx), "A table 7");
    {
        CHECK(ask(7, NULL, 0, (const uint8_t (*)[64])g_fp, 2, 0, false, &a, &ec) == 0 &&
              a.rows.rows_len == 2 * 2656, "table 7");
        for (size_t i = 0; i < 2; i++) {
            const uint8_t *r = a.rows.rows + i * 2656;
            uint8_t h[64];
            CHECK(memcmp(r, g_fp[i], 64) == 0 &&
                  memcmp(r + 64, g_pk[i], DNAC_PUBKEY_SIZE) == 0 &&
                  qgp_sha3_512(r + 64, DNAC_PUBKEY_SIZE, h) == 0 &&
                  memcmp(h, r, 64) == 0, "a key bound by its fingerprint");
        }
        answer_free(&a);
    }

    /* ── B. paging ─────────────────────────────────────────────────────── */
    snprintf(g_ctx, sizeof(g_ctx), "B paging");
    for (unsigned t = 1; t <= 4; t++) {
        const size_t rl = nodus_dnac_storage_rows_row_len(t);
        const size_t kl = nodus_dnac_storage_rows_key_len(t);
        answer_t whole;
        CHECK(ask(t, NULL, 0, NULL, 0, 0, false, &whole, &ec) == 0, "whole");
        const size_t total = whole.rows.rows_len / rl;
        uint8_t *cat = malloc(whole.rows.rows_len ? whole.rows.rows_len : 1);
        size_t have = 0, pages = 0;
        uint8_t after[72];
        size_t after_len = 0;
        CHECK(cat != NULL, "alloc");
        nodus_storage_rows_set_page_rows(2);
        for (;;) {
            CHECK(ask(t, after_len ? after : NULL, after_len, NULL, 0, 0, false,
                      &a, &ec) == 0, "a page");
            const size_t n = a.rows.rows_len / rl;
            CHECK(n <= 2 && have + a.rows.rows_len <= whole.rows.rows_len,
                  "a page holds at most the lowered limit");
            memcpy(cat + have, a.rows.rows, a.rows.rows_len);
            have += a.rows.rows_len;
            pages++;
            if (!a.rows.more) { answer_free(&a); break; }
            CHECK(n == 2, "a page that says more is full");
            /* the key of the last row received */
            const uint8_t *last = a.rows.rows + (n - 1) * rl;
            if (t == 4) { after[0] = last[0]; memcpy(after + 1, last + 9, 8); }
            else memcpy(after, last, kl);
            after_len = kl;
            answer_free(&a);
            CHECK(pages < 100, "paging ends");
        }
        nodus_storage_rows_set_page_rows(0);
        CHECK(have == whole.rows.rows_len && memcmp(cat, whole.rows.rows, have) == 0,
              "the pages together equal the whole answer");
        CHECK(pages == (total + 1) / 2, "the number of pages");
        free(cat);
        answer_free(&whole);
    }
    snprintf(g_ctx, sizeof(g_ctx), "B after");
    {
        /* a page whose first key is not above `after` is refused */
        answer_t whole;
        CHECK(ask(3, NULL, 0, NULL, 0, 0, false, &whole, &ec) == 0, "whole");
        uint8_t key[8];
        memcpy(key, whole.rows.rows, 8);                      /* the first row's key */
        CHECK(nodus_dnac_storage_rows_decode(whole.raw, whole.raw_len, 3, key, 8,
                                             NULL, 0, P_LEN, &a.rows) != 0,
              "a first key equal to `after` is refused");
        memcpy(key, whole.rows.rows + 80, 8);
        CHECK(nodus_dnac_storage_rows_decode(whole.raw, whole.raw_len, 3, key, 8,
                                             NULL, 0, P_LEN, &a.rows) != 0,
              "a first key below `after` is refused");
        answer_free(&whole);
    }

    /* ── C. rows left out ──────────────────────────────────────────────── */
    snprintf(g_ctx, sizeof(g_ctx), "C left out");
    {
        uint8_t ask_fps[3][64];
        memcpy(ask_fps[0], g_fp[1], 64);
        memset(ask_fps[1], 0x01, 64);           /* unknown, sorts between */
        memcpy(ask_fps[2], g_fp[4], 64);
        qsort(ask_fps, 3, 64, cmp64);
        for (unsigned t = 5; t <= 7; t += 2) {
            CHECK(ask(t, NULL, 0, (const uint8_t (*)[64])ask_fps, 3, 0, false, &a, &ec) == 0,
                  "table 5 / 7 with an unknown fp");
            CHECK(a.rows.rows_len == 2 * nodus_dnac_storage_rows_row_len(t),
                  "only the two present rows");
            const size_t rl = nodus_dnac_storage_rows_row_len(t);
            CHECK(memcmp(a.rows.rows, g_fp[1], 64) == 0 &&
                  memcmp(a.rows.rows + rl, g_fp[4], 64) == 0,
                  "in the order asked");
            /* the same rows, asked for fewer fps: a row not asked is refused */
            CHECK(nodus_dnac_storage_rows_decode(a.raw, a.raw_len, t, NULL, 0,
                      (const uint8_t (*)[64])&ask_fps[0], 1, P_LEN, &a.rows) != 0,
                  "a row of an fp that was not asked is refused");
            answer_free(&a);
        }
    }

    /* ── D. the request ─────────────────────────────────────────────────── */
    snprintf(g_ctx, sizeof(g_ctx), "D request");
    {
        uint8_t k72[72] = {0}, k71[71] = {0};
        uint8_t fl[2][64], fd[2][64], fb[129][64];
        memcpy(fl[0], g_fp[1], 64); memcpy(fl[1], g_fp[0], 64);   /* descending */
        memcpy(fd[0], g_fp[1], 64); memcpy(fd[1], g_fp[1], 64);   /* a repeat   */
        for (unsigned i = 0; i < 129; i++) { memset(fb[i], 0, 64); fb[i][0] = (uint8_t)(i >> 8); fb[i][1] = (uint8_t)i; }
        rq_t r;
        memset(&r, 0, sizeof(r)); r.t = 0;
        CHECK(decode_refused(&r, "t = 0") == 0, "t0");
        memset(&r, 0, sizeof(r)); r.t = 8;
        CHECK(decode_refused(&r, "t = 8") == 0, "t8");
        memset(&r, 0, sizeof(r)); r.t = -1;
        CHECK(decode_refused(&r, "no t") == 0, "no t");
        memset(&r, 0, sizeof(r)); r.t = 2; r.t_twice = true;
        CHECK(decode_refused(&r, "t twice") == 0, "t twice");
        memset(&r, 0, sizeof(r)); r.t = 1; r.after = k71; r.after_len = 71;
        CHECK(decode_refused(&r, "after of 71 bytes on table 1") == 0, "after 71");
        memset(&r, 0, sizeof(r)); r.t = 2; r.after = k72; r.after_len = 72;
        CHECK(decode_refused(&r, "after of 72 bytes on table 2") == 0, "after 72 on 2");
        memset(&r, 0, sizeof(r)); r.t = 5; r.after = k72; r.after_len = 8;
        CHECK(decode_refused(&r, "after on table 5") == 0, "after on 5");
        memset(&r, 0, sizeof(r)); r.t = 5; r.fps = (const uint8_t (*)[64])fl; r.n_fps = 2;
        CHECK(decode_refused(&r, "fps descending") == 0, "fps desc");
        memset(&r, 0, sizeof(r)); r.t = 7; r.fps = (const uint8_t (*)[64])fd; r.n_fps = 2;
        CHECK(decode_refused(&r, "a repeated fp") == 0, "fps dup");
        memset(&r, 0, sizeof(r)); r.t = 5; r.fps = (const uint8_t (*)[64])fb; r.n_fps = 129;
        CHECK(decode_refused(&r, "129 fps") == 0, "129 fps");
        memset(&r, 0, sizeof(r)); r.t = 5; r.fps = (const uint8_t (*)[64])fd; r.n_fps = 1; r.fp_len = 63;
        CHECK(decode_refused(&r, "an fp of 63 bytes") == 0, "fp 63");
        memset(&r, 0, sizeof(r)); r.t = 6; r.has_k = true; r.k = 0;
        CHECK(decode_refused(&r, "k = 0") == 0, "k0");
        memset(&r, 0, sizeof(r)); r.t = 1; r.has_k = true; r.k = 1;
        CHECK(decode_refused(&r, "k on table 1") == 0, "k on 1");
        memset(&r, 0, sizeof(r)); r.t = 1; r.fps = (const uint8_t (*)[64])fd; r.n_fps = 1;
        CHECK(decode_refused(&r, "fps on table 1") == 0, "fps on 1");
        memset(&r, 0, sizeof(r)); r.t = 6; r.fps = (const uint8_t (*)[64])fd; r.n_fps = 1; r.has_k = true; r.k = 1;
        CHECK(decode_refused(&r, "fps and k on table 6") == 0, "fps on 6");
        /* a value that is owed and missing at the end of the input (point 1):
         * after an unknown key, and inside an unknown container, is a
         * PROTOCOL_ERROR. The frames are valid ones with their last byte(s)
         * cut off. Break: delete cbor_decoder_set_max_items in
         * nodus_storage_rows_request_decode. */
        {
            uint8_t fr[128], ok[128];
            nodus_storage_rows_req_t q;
            cbor_encoder_t e;
            size_t n_ok, n_cut;
            int ec2 = 0;
            char em2[96];
            /* {"a": {"t": 2, "zz": 5}} - whole, accepted */
            cbor_encoder_init(&e, ok, sizeof(ok));
            cbor_encode_map(&e, 1); cbor_encode_cstr(&e, "a");
            cbor_encode_map(&e, 2);
            cbor_encode_cstr(&e, "t");  cbor_encode_uint(&e, 2);
            cbor_encode_cstr(&e, "zz"); cbor_encode_uint(&e, 5);
            n_ok = cbor_encoder_len(&e);
            CHECK(nodus_storage_rows_request_decode(ok, n_ok, &q, &ec2, em2,
                                                    sizeof(em2)) == 0,
                  "the whole frame with an unknown key is accepted");
            n_cut = n_ok - 1;                    /* the value of "zz" is gone */
            memcpy(fr, ok, n_cut);
            CHECK(nodus_storage_rows_request_decode(fr, n_cut, &q, &ec2, em2,
                                                    sizeof(em2)) != 0 &&
                  ec2 == NODUS_ERR_PROTOCOL_ERROR,
                  "an unknown key whose value is cut off is refused");
            /* {"a": {"t": 2, "zz": [1, 2, 3]}} with the last element cut */
            cbor_encoder_init(&e, ok, sizeof(ok));
            cbor_encode_map(&e, 1); cbor_encode_cstr(&e, "a");
            cbor_encode_map(&e, 2);
            cbor_encode_cstr(&e, "t");  cbor_encode_uint(&e, 2);
            cbor_encode_cstr(&e, "zz");
            cbor_encode_array(&e, 3);
            cbor_encode_uint(&e, 1); cbor_encode_uint(&e, 2); cbor_encode_uint(&e, 3);
            n_ok = cbor_encoder_len(&e);
            CHECK(nodus_storage_rows_request_decode(ok, n_ok, &q, &ec2, em2,
                                                    sizeof(em2)) == 0,
                  "the whole frame with an unknown array is accepted");
            memcpy(fr, ok, n_ok - 1);
            CHECK(nodus_storage_rows_request_decode(fr, n_ok - 1, &q, &ec2, em2,
                                                    sizeof(em2)) != 0 &&
                  ec2 == NODUS_ERR_PROTOCOL_ERROR,
                  "an unknown container cut off inside is refused");
        }
        /* the client encoder refuses the same shapes */
        uint8_t token[NODUS_SESSION_TOKEN_LEN] = {0}, buf[16384];
        size_t len;
        CHECK(nodus_dnac_storage_rows_request_encode(1, token, 5, NULL, 0,
                  (const uint8_t (*)[64])fl, 2, 0, buf, sizeof(buf), &len) != 0,
              "the encoder refuses descending fps");
        CHECK(nodus_dnac_storage_rows_request_encode(1, token, 6, NULL, 0, NULL,
                  0, 0, buf, sizeof(buf), &len) != 0, "the encoder refuses k = 0");
        CHECK(nodus_dnac_storage_rows_request_encode(1, token, 1, k71, 71, NULL,
                  0, 0, buf, sizeof(buf), &len) != 0, "the encoder refuses a short after");
    }

    /* ── E. table 6 ─────────────────────────────────────────────────────── */
    snprintf(g_ctx, sizeof(g_ctx), "E table 6");
    {
        CHECK(ask(6, NULL, 0, NULL, 0, 1, false, &a, &ec) == -1 &&
              ec == NODUS_ERR_RATE_LIMITED, "a stranger gets RATE_LIMITED");
        CHECK(ask(6, NULL, 0, NULL, 0, 1, true, &a, &ec) == 0 &&
              a.rows.rows_len == (size_t)(P_LEN * 64u), "a member gets 64 x P bytes");
        for (uint64_t h = 1; h <= P_LEN; h++) {          /* EVERY hash */
            uint8_t id[64];
            block_id(h, id);
            CHECK(memcmp(a.rows.rows + (h - 1) * 64, id, 64) == 0,
                  "every hash of the segment, in height order");
        }
        answer_free(&a);
        CHECK(ask(6, NULL, 0, NULL, 0, 2, true, &a, &ec) == -1 &&
              ec == NODUS_ERR_NOT_FOUND, "a published k without blocks is NOT_FOUND");
        CHECK(ask(6, NULL, 0, NULL, 0, 4, true, &a, &ec) == -1 &&
              ec == NODUS_ERR_NOT_FOUND, "an unpublished k is NOT_FOUND");
        CHECK(sqlx("DELETE FROM v2_blocks WHERE global_height = 5") == 0 &&
              ask(6, NULL, 0, NULL, 0, 1, true, &a, &ec) == -1 &&
              ec == NODUS_ERR_NOT_FOUND,
              "a row removed from the segment: NOT_FOUND, never a part of the list");
        /* a row that is THERE but malformed (a block id of 63 bytes) is a read
         * fault, not "a block is not held" (point 2 of the corrections) */
        CHECK(sqlx("UPDATE v2_blocks SET block_id = zeroblob(63) "
                   "WHERE global_height = 6") == 0 &&
              ask(6, NULL, 0, NULL, 0, 1, true, &a, &ec) == -1 &&
              ec == NODUS_ERR_INTERNAL_ERROR,
              "a malformed block id is INTERNAL_ERROR, not NOT_FOUND");
    }

    /* ── F. the client decoder ──────────────────────────────────────────── */
    snprintf(g_ctx, sizeof(g_ctx), "F decoder");
    {
        uint8_t rows[3 * 80], buf[4096];
        size_t n;
        for (unsigned i = 0; i < 3; i++) {
            memset(rows + i * 80, 0, 80);
            rows[i * 80 + 7] = (uint8_t)(i + 1);          /* k */
            rows[i * 80 + 79] = 5;                        /* published */
        }
        n = mk_reply(3, rows, sizeof(rows), false, true, buf, sizeof(buf));
        CHECK(dec_t(buf, n, 3, NULL, 0, NULL, 0) == 0, "a good frame");
        CHECK(dec_t(buf, n, 2, NULL, 0, NULL, 0) != 0, "t other than asked");
        n = mk_reply(3, rows, sizeof(rows) - 1, false, true, buf, sizeof(buf));
        CHECK(dec_t(buf, n, 3, NULL, 0, NULL, 0) != 0, "not a whole number of rows");
        n = mk_reply(3, rows, sizeof(rows), false, false, buf, sizeof(buf));
        CHECK(dec_t(buf, n, 3, NULL, 0, NULL, 0) != 0, "a reply without h");
        {
            uint8_t sw[3 * 80];
            memcpy(sw, rows + 80, 80); memcpy(sw + 80, rows, 80);
            memcpy(sw + 160, rows + 160, 80);
            n = mk_reply(3, sw, sizeof(sw), false, true, buf, sizeof(buf));
            CHECK(dec_t(buf, n, 3, NULL, 0, NULL, 0) != 0, "keys descending");
            memcpy(sw, rows, 80); memcpy(sw + 80, rows, 80); memcpy(sw + 160, rows + 160, 80);
            n = mk_reply(3, sw, sizeof(sw), false, true, buf, sizeof(buf));
            CHECK(dec_t(buf, n, 3, NULL, 0, NULL, 0) != 0, "a repeated key");
        }
        {
            uint8_t zero_k[80];
            memset(zero_k, 0, sizeof(zero_k));            /* k = 0 */
            n = mk_reply(3, zero_k, sizeof(zero_k), false, true, buf, sizeof(buf));
            CHECK(dec_t(buf, n, 3, NULL, 0, NULL, 0) != 0, "k = 0 is out of range");
        }
        /* registry: a status of 9; more on table 5; a row of an fp not asked;
         * rows out of the asked order */
        {
            uint8_t reg[2 * 165];
            uint8_t fa[2][64];
            memset(reg, 0, sizeof(reg));
            memset(fa[0], 0x11, 64); memset(fa[1], 0x22, 64);
            for (unsigned i = 0; i < 2; i++) {
                memcpy(reg + i * 165, fa[i], 64);
                reg[i * 165 + 136] = 1;                     /* status */
                reg[i * 165 + 144] = 1;                     /* registered */
            }
            n = mk_reply(5, reg, sizeof(reg), false, true, buf, sizeof(buf));
            CHECK(dec_t(buf, n, 5, NULL, 0, (const uint8_t (*)[64])fa, 2) == 0,
                  "a good registry frame");
            reg[136] = 9;
            n = mk_reply(5, reg, sizeof(reg), false, true, buf, sizeof(buf));
            CHECK(dec_t(buf, n, 5, NULL, 0, (const uint8_t (*)[64])fa, 2) != 0,
                  "status 9 is refused");
            reg[136] = 1;
            n = mk_reply(5, reg, sizeof(reg), true, true, buf, sizeof(buf));
            CHECK(dec_t(buf, n, 5, NULL, 0, (const uint8_t (*)[64])fa, 2) != 0,
                  "more = true on table 5 is refused");
            n = mk_reply(5, reg, sizeof(reg), false, true, buf, sizeof(buf));
            {
                uint8_t fo[2][64];                           /* asked 0x22 then 0x11 order */
                memcpy(fo[0], fa[1], 64); memcpy(fo[1], fa[0], 64);
                CHECK(dec_t(buf, n, 5, NULL, 0, (const uint8_t (*)[64])fo, 2) != 0,
                      "rows out of the asked order are refused");
            }
        }
        {
            uint8_t *h = calloc(1, (size_t)(P_LEN * 64u) + 4096);
            uint8_t *fr = calloc(1, (size_t)(P_LEN * 64u) + 4096);
            CHECK(h && fr, "alloc");
            n = mk_reply(6, h, (size_t)(P_LEN * 64u), false, true, fr,
                         (size_t)(P_LEN * 64u) + 4096);
            CHECK(dec_t(fr, n, 6, NULL, 0, NULL, 0) == 0, "table 6, exactly 64 x P");
            n = mk_reply(6, h, (size_t)(P_LEN * 64u) - 64, false, true, fr,
                         (size_t)(P_LEN * 64u) + 4096);
            CHECK(dec_t(fr, n, 6, NULL, 0, NULL, 0) != 0, "table 6 one hash short");
            n = mk_reply(6, h, (size_t)(P_LEN * 64u) + 64, false, true, fr,
                         (size_t)(P_LEN * 64u) + 4096);
            CHECK(dec_t(fr, n, 6, NULL, 0, NULL, 0) != 0, "table 6 one hash long");
            free(h); free(fr);
        }
    }

    /* ── G. the unknown-method answer ───────────────────────────────────── */
    snprintf(g_ctx, sizeof(g_ctx), "G unknown method");
    {
        nodus_tcp_conn_t *conn = calloc(1, sizeof(*conn));
        nodus_read_capture_t cap;
        uint8_t req[128];
        cbor_encoder_t e;
        CHECK(conn != NULL, "alloc");
        cbor_encoder_init(&e, req, sizeof(req));
        cbor_encode_map(&e, 1);
        cbor_encode_cstr(&e, "a");
        cbor_encode_map(&e, 0);
        nodus_read_capture_begin(&cap);
        nodus_witness_handle_dnac(g_w, conn, req, cbor_encoder_len(&e),
                                  "dnac_storage_rows_v9", 5);
        nodus_read_capture_end();
        CHECK(cap.n == 1, "one frame answers");
        nodus_tier2_msg_t m;
        memset(&m, 0, sizeof(m));
        CHECK(nodus_t2_decode(cap.frames[0].data, cap.frames[0].len, &m) == 0 &&
              m.type == 'e' && m.error_code == NODUS_ERR_PROTOCOL_ERROR &&
              strcmp(m.error_msg, NODUS_DNAC_UNKNOWN_METHOD_MSG) == 0,
              "PROTOCOL_ERROR with the fixed text");
        nodus_t2_msg_free(&m);
        nodus_read_capture_free(&cap);
        free(conn);
    }

    /* ── H. dnac_state_proof, client side (§6.2, defect D-2) ───────────────── */
    snprintf(g_ctx, sizeof(g_ctx), "H state proof client");
    {
        uint8_t token[NODUS_SESSION_TOKEN_LEN] = {0}, buf[8192], key[128], rep[8192];
        const uint8_t *kp[1] = { key };
        const size_t k128[1] = { 128 }, k129[1] = { 129 };
        size_t len = 0;
        memset(key, 0x09, sizeof(key));
        CHECK(nodus_dnac_state_proof_request_encode(1, token, 15, kp, k128, 1, buf,
                  sizeof(buf), &len) == 0,
              "leg 15 and a key of 128 bytes are encoded");
        CHECK(nodus_dnac_state_proof_request_encode(1, token, 16, kp, k128, 1, buf,
                  sizeof(buf), &len) != 0 &&
              nodus_dnac_state_proof_request_encode(1, token, 15, kp, k129, 1, buf,
                  sizeof(buf), &len) != 0,
              "leg 16 and a key of 129 bytes are refused");
        /* a reply whose composition step carries 16 roots (SYSTEM v9) is read;
         * 17 are refused */
        for (unsigned nl = 16; nl <= 17; nl++) {
            cbor_encoder_t e;
            uint8_t root[64], tag[16];
            nodus_dnac_state_proof_t p;
            memset(root, 0x11, sizeof(root));
            memset(tag, 0x22, sizeof(tag));
            cbor_encoder_init(&e, rep, sizeof(rep));
            cbor_encode_map(&e, 4);
            cbor_encode_cstr(&e, "t"); cbor_encode_uint(&e, 9);
            cbor_encode_cstr(&e, "y"); cbor_encode_cstr(&e, "r");
            cbor_encode_cstr(&e, "q"); cbor_encode_cstr(&e, "dnac_state_proof");
            cbor_encode_cstr(&e, "r");
            cbor_encode_map(&e, 5);
            cbor_encode_cstr(&e, "h");     cbor_encode_uint(&e, 5);
            cbor_encode_cstr(&e, "lr");    cbor_encode_bstr(&e, root, 64);
            cbor_encode_cstr(&e, "nodes"); cbor_encode_array(&e, 0);
            cbor_encode_cstr(&e, "res");
            cbor_encode_array(&e, 1);
            cbor_encode_map(&e, 1);
            cbor_encode_cstr(&e, "f"); cbor_encode_bool(&e, false);
            cbor_encode_cstr(&e, "cp");
            cbor_encode_array(&e, 1);
            cbor_encode_map(&e, 4);
            cbor_encode_cstr(&e, "t");    cbor_encode_uint(&e, 1);
            cbor_encode_cstr(&e, "tag");  cbor_encode_bstr(&e, tag, 16);
            cbor_encode_cstr(&e, "legs");
            cbor_encode_array(&e, nl);
            for (unsigned i = 0; i < nl; i++) cbor_encode_bstr(&e, root, 64);
            cbor_encode_cstr(&e, "i");    cbor_encode_uint(&e, 3);
            len = cbor_encoder_len(&e);
            CHECK(len > 0, "reply encodes");
            if (nl == 16) {
                CHECK(nodus_dnac_state_proof_decode(rep, len, 1, &p) == 0 &&
                      p.cp[0].n_legs == 16, "16 roots in one step are accepted");
                nodus_dnac_state_proof_free(&p);
            } else {
                CHECK(nodus_dnac_state_proof_decode(rep, len, 1, &p) != 0,
                      "17 roots in one step are refused");
            }
        }
    }

    sqlite3_close(g_w->db);
    free(g_w);
    rmrf(g_dir);
    printf("test_storage_rows_rpc: %d checks passed (E=%llu, P=%llu)\n",
           g_checks, (unsigned long long)E_LEN, (unsigned long long)P_LEN);
    return 0;
}
