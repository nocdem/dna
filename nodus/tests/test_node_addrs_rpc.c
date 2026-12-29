/**
 * @file nodus/tests/test_node_addrs_rpc.c
 * @brief N2 of the wallet node-list plan: the `dnac_node_addrs` client
 *        message - the node's request decoder and handler, the encoder of
 *        its answer, and the client's request encoder and STRICT decoder.
 *
 * Plan docs/plans/approved/2026-12-29-wallet-node-list.md 7.1 and the rows
 * N2 of 12 and 12.1. The look-up of a signed address by the key hash (the
 * bonded set, the address book, the connected peer's announcement) needs a
 * real 4004 host and is test_witness_p2p.c part 4; the announcement itself
 * (nodus_p2p_host_web_entry_text, the NodeInfo, the own-hash look-up) is
 * test_p2p_host.c part (8).
 *
 * ── WHAT IT PROVES ─────────────────────────────────────────────────────
 *  A. The request. nodus_node_addrs_request_decode refuses, each with its own
 *     case and PROTOCOL_ERROR: no "a" map, "a" not a map, no "fps", "fps"
 *     twice, "fps" not an array, an empty array, 65 hashes, a hash of 63 and
 *     of 65 bytes, a hash that is text, a key that is not text, hashes not
 *     strictly ascending, a repeated hash, a frame cut off inside the array.
 *     It accepts 1 and 64 hashes and skips unknown keys and values. The
 *     client's encoder refuses the same bounds (0, 65, unordered, repeated, no
 *     token, a buffer too small).
 *  B. The handler, through the real dispatcher (nodus_witness_handle_dnac)
 *     with a chain database and NO 4004 host: a good request is answered by
 *     one frame that the client decoder reads, with "h" = the committed
 *     height of the database (a v2_blocks row planted at 4242) and no row
 *     (a node with no host knows no address: every hash is unknown, never
 *     an error); a refused request is one 'e' frame, PROTOCOL_ERROR; the
 *     height unreadable (v2_blocks renamed) is INTERNAL_ERROR, never a
 *     height of 0. A method the node does not have is answered with the
 *     fixed text of NODUS_DNAC_UNKNOWN_METHOD_MSG, and the client maps
 *     exactly that to NODUS_CLIENT_ERR_METHOD_UNSUPPORTED while another
 *     PROTOCOL_ERROR text stays PROTOCOL_ERROR and another code stays itself
 *     (the three are different to the caller).
 *  C. The size. 64 rows of the longest address ("255.255.255.255:65535",
 *     web 1) with the largest height and transaction number are encoded in
 *     at most 6600 bytes (the 6.6 KB of 7.1), fit NODUS_NODE_ADDRS_FRAME_MAX,
 *     and the client decoder reads every row back unchanged.
 *  D. The decoder. A good answer (some of the asked hashes, ascending) is
 *     read; an empty "rows" is read (every hash unknown); unknown keys at the
 *     top and in a row are skipped; a "web" other than 1 reads as 0. Each of
 *     these refuses the WHOLE answer (the result zeroed), each its own case:
 *     "h" missing, repeated, text; "rows" missing, repeated, not an array;
 *     more rows than hashes asked; a row that is not a map; a row without
 *     "fp", "addr" or "web"; "fp" of 63 bytes or text; "addr" as bytes; "web"
 *     as text; a repeated key in a row; a hash that was not asked; a hash
 *     repeated; rows descending; every malformed address (no port, port 0,
 *     65536, a leading zero in a field or in the port, 256, a sign, a space,
 *     a name, 22 characters, empty); a frame cut off at several places; an
 *     asked list that is itself not ascending.
 *
 * ── PARAMETERS ──────────────────────────────────────────────────────────
 *  None. Default build; register as test_msig_query is: the target compiles
 *  src/client/nodus_client.c with NODUS_CLIENT_TEST_SEAM=1 (for the error
 *  mapping) and defines NODUS_WITNESS_INTERNAL_API. No network, no TCP port.
 *
 * ── LEFT BEHIND ─────────────────────────────────────────────────────────
 *  /tmp/test_node_addrs_rpc_XXXXXX (the chain database), removed at exit;
 *  left when a CHECK stops the test.
 *
 * ── HOW IT CAN PASS FALSELY ─────────────────────────────────────────────
 *  1. The answers of D are built by this file's own encoder, not by a node:
 *     the node's bytes are those of B and C (the node's own encoder), read by
 *     the same decoder, and test_witness_p2p part 4 reads a real node's rows.
 *     If this file's builder and the decoder shared a wrong reading of the
 *     contract in 7.1 they would agree; the contract text is nodus.h.
 *  2. Each refusal case is checked as "-1 and a zeroed result" only: that it
 *     is refused for the intended reason is the case's construction (one
 *     change from a good answer, which the same file decodes first).
 *  3. The client call nodus_client_dnac_node_addrs is NOT round-tripped (no
 *     client session here); its request encoder, its decoder and its error
 *     mapping are driven on bytes. The mapping function is the one the call
 *     uses (dnac_msig_error_rc), reached through the existing test seam.
 *  4. B runs without a 4004 host, so no row ever appears from the handler
 *     here: the rows a node does give are test_witness_p2p part 4's.
 */

#define NODUS_WITNESS_INTERNAL_API 1

#include "witness/nodus_witness.h"
#include "witness/nodus_witness_db.h"
#include "witness/nodus_witness_handlers.h"
#include "witness/nodus_witness_read_svc.h"
#include "witness/nodus_witness_v2_schema.h"
#include "nodus/nodus.h"
#include "protocol/nodus_cbor.h"
#include "protocol/nodus_tier2.h"
#include "transport/nodus_tcp.h"
#include "crypto/hash/qgp_sha3.h"

#include <dirent.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* NODUS_CLIENT_TEST_SEAM entry point (src/client/nodus_client.c): the code
 * the dnac_* calls hand back for an error frame. */
int nodus_client_test_msig_error_rc(const uint8_t *raw, size_t raw_len);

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

#define TIP 4242u
#define NH  70                       /* hashes made; ascending            */

static nodus_witness_t *g_w;
static char    g_dir[128];
static uint8_t g_fp[NH][64];         /* ascending                         */

static int cmp64(const void *a, const void *b) { return memcmp(a, b, 64); }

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

/* ── raw request frames {"a": {...}} for the refusals of the decoder ──── */

enum {
    Q_OK = 0,        /* a: {fps: [...]}                                    */
    Q_TWICE,         /* a: {fps, fps}                                      */
    Q_NO_FPS,        /* a: {}                                              */
    Q_NOT_ARRAY,     /* a: {fps: bstr}                                     */
    Q_ELEM_TSTR,     /* the first element is text of 64 characters         */
    Q_ELEM_SHORT,    /* the first element has 63 bytes                     */
    Q_ELEM_LONG,     /* the first element has 65 bytes                     */
    Q_UNKNOWN,       /* a: {x: 1, fps: [...], y: {z: [1, 2]}}              */
    Q_KEY_NUM,       /* a: {1: 2, fps: [...]}                              */
    Q_A_ARRAY,       /* {"a": [1]}                                         */
    Q_NO_A           /* {"b": 1}                                           */
};

static size_t mk_req(int mode, const uint8_t (*fps)[64], size_t n,
                     uint8_t *buf, size_t cap) {
    cbor_encoder_t e;
    uint8_t blob[65];
    memset(blob, 0x5A, sizeof(blob));
    cbor_encoder_init(&e, buf, cap);
    cbor_encode_map(&e, 1);
    if (mode == Q_NO_A) {
        cbor_encode_cstr(&e, "b"); cbor_encode_uint(&e, 1);
        return cbor_encoder_len(&e);
    }
    cbor_encode_cstr(&e, "a");
    if (mode == Q_A_ARRAY) {
        cbor_encode_array(&e, 1); cbor_encode_uint(&e, 1);
        return cbor_encoder_len(&e);
    }
    cbor_encode_map(&e, mode == Q_NO_FPS ? 0 : mode == Q_TWICE ? 2 :
                        mode == Q_UNKNOWN ? 3 : mode == Q_KEY_NUM ? 2 : 1);
    if (mode == Q_NO_FPS) return cbor_encoder_len(&e);
    if (mode == Q_UNKNOWN) {
        cbor_encode_cstr(&e, "x"); cbor_encode_uint(&e, 1);
    }
    if (mode == Q_KEY_NUM) {
        cbor_encode_uint(&e, 1); cbor_encode_uint(&e, 2);
    }
    for (int rep = 0; rep < (mode == Q_TWICE ? 2 : 1); rep++) {
        cbor_encode_cstr(&e, "fps");
        if (mode == Q_NOT_ARRAY) {
            cbor_encode_bstr(&e, blob, 64);
            continue;
        }
        cbor_encode_array(&e, n);
        for (size_t i = 0; i < n; i++) {
            if (i == 0 && mode == Q_ELEM_TSTR)
                cbor_encode_tstr(&e, "0123456789012345678901234567890123456789"
                                     "01234567890123456789012345678901", 64);
            else if (i == 0 && mode == Q_ELEM_SHORT)
                cbor_encode_bstr(&e, blob, 63);
            else if (i == 0 && mode == Q_ELEM_LONG)
                cbor_encode_bstr(&e, blob, 65);
            else
                cbor_encode_bstr(&e, fps[i], 64);
        }
    }
    if (mode == Q_UNKNOWN) {
        cbor_encode_cstr(&e, "y");
        cbor_encode_map(&e, 1);
        cbor_encode_cstr(&e, "z");
        cbor_encode_array(&e, 2);
        cbor_encode_uint(&e, 1); cbor_encode_uint(&e, 2);
    }
    return cbor_encoder_len(&e);
}

static int refused(int mode, const uint8_t (*fps)[64], size_t n,
                   size_t cut, const char *what) {
    static uint8_t buf[16384];
    nodus_node_addrs_req_t req;
    int ec = 0;
    char em[96];
    size_t len = mk_req(mode, fps, n, buf, sizeof(buf));
    CHECK(len > 0, "the request frame encodes");
    if (cut) {
        CHECK(cut < len, "the cut is inside the frame");
        len -= cut;
    }
    snprintf(g_ctx, sizeof(g_ctx), "%s", what);
    CHECK(nodus_node_addrs_request_decode(buf, len, &req, &ec, em, sizeof(em))
          != 0 && ec == NODUS_ERR_PROTOCOL_ERROR && em[0] != '\0', what);
    CHECK(req.n_fps == 0, "a refused request leaves nothing behind");
    return 0;
}

/* ── the answer: built here for the decoder's cases ────────────────────── */

enum {
    R_NORMAL = 0,
    R_NO_FP, R_NO_ADDR, R_NO_WEB,
    R_FP_SHORT, R_FP_TSTR, R_ADDR_BSTR, R_WEB_TSTR,
    R_DUP_KEY, R_EXTRA_KEY, R_NOT_MAP
};
enum { T_NORMAL = 0, T_H_OMIT, T_H_TWICE, T_H_TSTR, T_ROWS_OMIT, T_ROWS_TWICE,
       T_ROWS_UINT, T_EXTRA };

typedef struct {
    int       top;             /* T_*                                      */
    size_t    n;
    const nodus_dnac_node_addr_t *rows;
    size_t    bad_at;          /* the row `row_mode` applies to            */
    int       row_mode;        /* R_*                                      */
    uint64_t  web_value;       /* the "web" the rows carry when R_NORMAL   */
    bool      use_web_value;
} rep_t;

static void enc_row(cbor_encoder_t *e, const nodus_dnac_node_addr_t *r,
                    int mode, const rep_t *x) {
    uint8_t blob[64];
    const uint64_t web = x->use_web_value ? x->web_value : r->web;
    memset(blob, 0x33, sizeof(blob));
    switch (mode) {
    case R_NOT_MAP:
        cbor_encode_uint(e, 7);
        return;
    case R_NO_FP:
        cbor_encode_map(e, 2);
        break;
    case R_NO_ADDR: case R_NO_WEB:
        cbor_encode_map(e, 2);
        break;
    case R_DUP_KEY: case R_EXTRA_KEY:
        cbor_encode_map(e, 4);
        break;
    default:
        cbor_encode_map(e, 3);
        break;
    }
    if (mode != R_NO_FP) {
        cbor_encode_cstr(e, "fp");
        if (mode == R_FP_SHORT) cbor_encode_bstr(e, r->fp, 63);
        else if (mode == R_FP_TSTR) cbor_encode_tstr(e, "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijkl", 64);
        else cbor_encode_bstr(e, r->fp, 64);
    }
    if (mode == R_DUP_KEY) {
        cbor_encode_cstr(e, "fp"); cbor_encode_bstr(e, r->fp, 64);
    }
    if (mode != R_NO_ADDR) {
        cbor_encode_cstr(e, "addr");
        if (mode == R_ADDR_BSTR) cbor_encode_bstr(e, (const uint8_t *)r->addr, strlen(r->addr));
        else cbor_encode_cstr(e, r->addr);
    }
    if (mode != R_NO_WEB) {
        cbor_encode_cstr(e, "web");
        if (mode == R_WEB_TSTR) cbor_encode_cstr(e, "1");
        else cbor_encode_uint(e, web);
    }
    if (mode == R_EXTRA_KEY) {
        cbor_encode_cstr(e, "x");
        cbor_encode_array(e, 2);
        cbor_encode_uint(e, 1); cbor_encode_bstr(e, blob, 3);
    }
}

static size_t mk_reply(const rep_t *x, uint8_t *buf, size_t cap) {
    cbor_encoder_t e;
    size_t keys = 2;
    if (x->top == T_H_OMIT || x->top == T_ROWS_OMIT) keys--;
    if (x->top == T_H_TWICE || x->top == T_ROWS_TWICE || x->top == T_EXTRA) keys++;
    cbor_encoder_init(&e, buf, cap);
    cbor_encode_map(&e, 4);
    cbor_encode_cstr(&e, "t"); cbor_encode_uint(&e, 9);
    cbor_encode_cstr(&e, "y"); cbor_encode_cstr(&e, "r");
    cbor_encode_cstr(&e, "q"); cbor_encode_cstr(&e, "dnac_node_addrs");
    cbor_encode_cstr(&e, "r");
    cbor_encode_map(&e, keys);
    if (x->top != T_H_OMIT) {
        cbor_encode_cstr(&e, "h");
        if (x->top == T_H_TSTR) cbor_encode_cstr(&e, "4242");
        else cbor_encode_uint(&e, TIP);
    }
    if (x->top == T_H_TWICE) {
        cbor_encode_cstr(&e, "h"); cbor_encode_uint(&e, TIP);
    }
    if (x->top == T_EXTRA) {
        cbor_encode_cstr(&e, "zz");
        cbor_encode_map(&e, 1);
        cbor_encode_cstr(&e, "k"); cbor_encode_array(&e, 1);
        cbor_encode_uint(&e, 5);
    }
    for (int rep = 0; rep < (x->top == T_ROWS_TWICE ? 2 : 1); rep++) {
        if (x->top == T_ROWS_OMIT) break;
        cbor_encode_cstr(&e, "rows");
        if (x->top == T_ROWS_UINT) {
            cbor_encode_uint(&e, 3);
            continue;
        }
        cbor_encode_array(&e, x->n);
        for (size_t i = 0; i < x->n; i++)
            enc_row(&e, &x->rows[i], i == x->bad_at ? x->row_mode : R_NORMAL, x);
    }
    return cbor_encoder_len(&e);
}

/* a row: the hash number `i` of g_fp, the address, web */
static nodus_dnac_node_addr_t row(int i, const char *addr, uint8_t web) {
    nodus_dnac_node_addr_t r;
    memset(&r, 0, sizeof(r));
    memcpy(r.fp, g_fp[i], 64);
    snprintf(r.addr, sizeof(r.addr), "%s", addr);
    r.web = web;
    return r;
}

static int dec(const uint8_t *raw, size_t n, size_t n_fps,
               nodus_dnac_node_addrs_t *out) {
    return nodus_dnac_node_addrs_decode(raw, n, (const uint8_t (*)[64])g_fp,
                                        n_fps, out);
}

/* a refusal: -1 and the whole result zeroed */
static int bad(const rep_t *x, size_t n_fps, const char *what) {
    static uint8_t buf[16384];
    static nodus_dnac_node_addrs_t out;
    size_t n = mk_reply(x, buf, sizeof(buf));
    static const nodus_dnac_node_addrs_t zero;
    snprintf(g_ctx, sizeof(g_ctx), "%s", what);
    CHECK(n > 0, "the reply encodes");
    memset(&out, 0xEE, sizeof(out));
    CHECK(dec(buf, n, n_fps, &out) == -1, what);
    CHECK(memcmp(&out, &zero, sizeof(out)) == 0, "a refused answer is zeroed");
    return 0;
}

/* a request through the real dispatcher: the frames the node sent */
typedef struct {
    nodus_read_capture_t cap;
} said_t;

static void said_free(said_t *s) { nodus_read_capture_free(&s->cap); }

static void say(const uint8_t *payload, size_t len, const char *method,
                said_t *s) {
    nodus_tcp_conn_t *conn = calloc(1, sizeof(*conn));
    memset(s, 0, sizeof(*s));
    nodus_read_capture_begin(&s->cap);
    if (conn) nodus_witness_handle_dnac(g_w, conn, payload, len, method, 77);
    nodus_read_capture_end();
    free(conn);
}

static int plant_tip(uint64_t h) {
    sqlite3_stmt *st = NULL;
    uint8_t id[64];
    int ok;
    memset(id, 0x6B, sizeof(id));
    ok = sqlite3_prepare_v2(g_w->db,
            "INSERT INTO v2_blocks (global_height, block_id, prev_block_id, "
            "epoch, tx_root, domain_updates_root, domains_root, global_root, "
            "vset_hash, tx_count) VALUES (?1, ?2, zeroblob(64), 0, "
            "zeroblob(64), zeroblob(64), zeroblob(64), zeroblob(64), "
            "zeroblob(64), 0)", -1, &st, NULL) == SQLITE_OK &&
         sqlite3_bind_int64(st, 1, (sqlite3_int64)h) == SQLITE_OK &&
         sqlite3_bind_blob(st, 2, id, 64, SQLITE_STATIC) == SQLITE_OK &&
         sqlite3_step(st) == SQLITE_DONE;
    if (st) sqlite3_finalize(st);
    return ok ? 0 : -1;
}

int main(void) {
    static uint8_t buf[16384], tok[NODUS_SESSION_TOKEN_LEN];
    static nodus_dnac_node_addrs_t out;
    size_t len = 0;

    for (int i = 0; i < NH; i++) {
        uint8_t pre[4] = { 'n', 'a', (uint8_t)i, 0x77 };
        (void)qgp_sha3_512(pre, sizeof(pre), g_fp[i]);
    }
    qsort(g_fp, NH, 64, cmp64);
    memset(tok, 0x42, sizeof(tok));

    /* ── A. the request ─────────────────────────────────────────────────── */
    snprintf(g_ctx, sizeof(g_ctx), "A request");
    {
        nodus_node_addrs_req_t req;
        int ec = 0;
        char em[96];
        for (size_t n = 1; n <= 64; n += 63) {          /* 1 and 64 */
            len = mk_req(Q_OK, (const uint8_t (*)[64])g_fp, n, buf, sizeof(buf));
            CHECK(nodus_node_addrs_request_decode(buf, len, &req, &ec, em,
                      sizeof(em)) == 0 && req.n_fps == n &&
                  memcmp(req.fps[n - 1], g_fp[n - 1], 64) == 0,
                  "1 and 64 hashes are accepted");
        }
        len = mk_req(Q_UNKNOWN, (const uint8_t (*)[64])g_fp, 3, buf, sizeof(buf));
        CHECK(nodus_node_addrs_request_decode(buf, len, &req, &ec, em,
                  sizeof(em)) == 0 && req.n_fps == 3,
              "unknown keys and values are skipped");
        /* the client's encoder is read by the node's decoder */
        CHECK(nodus_dnac_node_addrs_request_encode(5, tok,
                  (const uint8_t (*)[64])g_fp, 64, buf, sizeof(buf), &len) == 0 &&
              nodus_node_addrs_request_decode(buf, len, &req, &ec, em,
                  sizeof(em)) == 0 && req.n_fps == 64 &&
              memcmp(req.fps[63], g_fp[63], 64) == 0,
              "the client's frame is the node's request");
    }
    {
        uint8_t dup[3][64], unsorted[3][64];
        memcpy(dup[0], g_fp[0], 64); memcpy(dup[1], g_fp[1], 64);
        memcpy(dup[2], g_fp[1], 64);
        memcpy(unsorted[0], g_fp[0], 64); memcpy(unsorted[1], g_fp[2], 64);
        memcpy(unsorted[2], g_fp[1], 64);
        if (refused(Q_A_ARRAY, NULL, 0, 0, "A: \"a\" is not a map")) return 1;
        if (refused(Q_NO_A, NULL, 0, 0, "A: no \"a\"")) return 1;
        if (refused(Q_NO_FPS, NULL, 0, 0, "A: no fps")) return 1;
        if (refused(Q_TWICE, (const uint8_t (*)[64])g_fp, 2, 0, "A: fps twice")) return 1;
        if (refused(Q_NOT_ARRAY, NULL, 0, 0, "A: fps is a byte string")) return 1;
        if (refused(Q_OK, (const uint8_t (*)[64])g_fp, 0, 0, "A: fps is empty")) return 1;
        if (refused(Q_OK, (const uint8_t (*)[64])g_fp, 65, 0, "A: 65 hashes")) return 1;
        if (refused(Q_ELEM_TSTR, (const uint8_t (*)[64])g_fp, 2, 0, "A: a hash is text")) return 1;
        if (refused(Q_ELEM_SHORT, (const uint8_t (*)[64])g_fp, 2, 0, "A: a hash of 63 bytes")) return 1;
        if (refused(Q_ELEM_LONG, (const uint8_t (*)[64])g_fp, 2, 0, "A: a hash of 65 bytes")) return 1;
        if (refused(Q_KEY_NUM, (const uint8_t (*)[64])g_fp, 2, 0, "A: a key that is not text")) return 1;
        if (refused(Q_OK, (const uint8_t (*)[64])unsorted, 3, 0, "A: not ascending")) return 1;
        if (refused(Q_OK, (const uint8_t (*)[64])dup, 3, 0, "A: a repeated hash")) return 1;
        if (refused(Q_OK, (const uint8_t (*)[64])g_fp, 4, 3, "A: cut off inside the array")) return 1;
        if (refused(Q_OK, (const uint8_t (*)[64])g_fp, 4, 70, "A: cut off after two hashes")) return 1;
    }
    snprintf(g_ctx, sizeof(g_ctx), "A client encoder");
    {
        uint8_t dup[2][64], down[2][64];
        memcpy(dup[0], g_fp[1], 64); memcpy(dup[1], g_fp[1], 64);
        memcpy(down[0], g_fp[2], 64); memcpy(down[1], g_fp[1], 64);
        CHECK(nodus_dnac_node_addrs_request_encode(1, tok, (const uint8_t (*)[64])g_fp,
                  0, buf, sizeof(buf), &len) != 0 && len == 0, "0 hashes refused");
        CHECK(nodus_dnac_node_addrs_request_encode(1, tok, (const uint8_t (*)[64])g_fp,
                  65, buf, sizeof(buf), &len) != 0, "65 hashes refused");
        CHECK(nodus_dnac_node_addrs_request_encode(1, tok, (const uint8_t (*)[64])dup,
                  2, buf, sizeof(buf), &len) != 0, "a repeated hash refused");
        CHECK(nodus_dnac_node_addrs_request_encode(1, tok, (const uint8_t (*)[64])down,
                  2, buf, sizeof(buf), &len) != 0, "descending hashes refused");
        CHECK(nodus_dnac_node_addrs_request_encode(1, NULL, (const uint8_t (*)[64])g_fp,
                  2, buf, sizeof(buf), &len) != 0, "no token refused");
        CHECK(nodus_dnac_node_addrs_request_encode(1, tok, NULL, 2, buf,
                  sizeof(buf), &len) != 0, "no hashes refused");
        CHECK(nodus_dnac_node_addrs_request_encode(1, tok, (const uint8_t (*)[64])g_fp,
                  64, buf, 100, &len) != 0 && len == 0, "a buffer too small refused");
        CHECK(nodus_dnac_node_addrs_request_encode(1, tok, (const uint8_t (*)[64])g_fp,
                  64, buf, sizeof(buf), &len) == 0 && len > 64 * 66 &&
              len < 64 * 66 + 200, "64 hashes are about 4.2 KB");
    }

    /* ── the fixture of B ───────────────────────────────────────────────── */
    g_w = calloc(1, sizeof(*g_w));
    CHECK(g_w != NULL, "alloc");
    snprintf(g_dir, sizeof(g_dir), "/tmp/test_node_addrs_rpc_XXXXXX");
    CHECK(mkdtemp(g_dir) != NULL, "tmpdir");
    snprintf(g_w->data_path, sizeof(g_w->data_path), "%s", g_dir);
    {
        uint8_t c16[16];
        memset(c16, 0x4E, sizeof(c16));
        CHECK(nodus_witness_create_chain_db(g_w, c16) == 0 &&
              nodus_witness_db_migrate_v2s20(g_w) == 0, "fixture database");
    }
    CHECK(g_w->p2p == NULL, "the fixture has no 4004 host");
    CHECK(plant_tip(TIP) == 0, "a committed height is planted");

    /* ── B. the handler ─────────────────────────────────────────────────── */
    snprintf(g_ctx, sizeof(g_ctx), "B answer without a 4004 host");
    {
        said_t s;
        nodus_tier2_msg_t m;
        CHECK(nodus_dnac_node_addrs_request_encode(77, tok,
                  (const uint8_t (*)[64])g_fp, 64, buf, sizeof(buf), &len) == 0,
              "the request encodes");
        say(buf, len, "dnac_node_addrs", &s);
        CHECK(s.cap.n == 1, "one frame answers");
        memset(&m, 0, sizeof(m));
        CHECK(nodus_t2_decode(s.cap.frames[0].data, s.cap.frames[0].len, &m) == 0 &&
              m.type == 'r', "a response frame");
        nodus_t2_msg_free(&m);
        CHECK(dec(s.cap.frames[0].data, s.cap.frames[0].len, 64, &out) == 0 &&
              out.height == TIP && out.n_rows == 0,
              "h is the committed height; a node with no host knows no "
              "address: no row, no error");
        said_free(&s);
    }
    snprintf(g_ctx, sizeof(g_ctx), "B a refused request");
    {
        said_t s;
        nodus_tier2_msg_t m;
        len = mk_req(Q_NO_FPS, NULL, 0, buf, sizeof(buf));
        say(buf, len, "dnac_node_addrs", &s);
        CHECK(s.cap.n == 1, "one frame answers");
        memset(&m, 0, sizeof(m));
        CHECK(nodus_t2_decode(s.cap.frames[0].data, s.cap.frames[0].len, &m) == 0 &&
              m.type == 'e' && m.error_code == NODUS_ERR_PROTOCOL_ERROR,
              "PROTOCOL_ERROR");
        CHECK(nodus_client_test_msig_error_rc(s.cap.frames[0].data,
                  s.cap.frames[0].len) == NODUS_ERR_PROTOCOL_ERROR,
              "the caller sees PROTOCOL_ERROR, not 'node too old'");
        nodus_t2_msg_free(&m);
        said_free(&s);
    }
    snprintf(g_ctx, sizeof(g_ctx), "B height unreadable");
    {
        said_t s;
        nodus_tier2_msg_t m;
        CHECK(sqlite3_exec(g_w->db, "ALTER TABLE v2_blocks RENAME TO v2_blocks_gone",
                           NULL, NULL, NULL) == SQLITE_OK, "rename");
        CHECK(nodus_dnac_node_addrs_request_encode(77, tok,
                  (const uint8_t (*)[64])g_fp, 2, buf, sizeof(buf), &len) == 0,
              "the request encodes");
        say(buf, len, "dnac_node_addrs", &s);
        CHECK(s.cap.n == 1, "one frame answers");
        memset(&m, 0, sizeof(m));
        CHECK(nodus_t2_decode(s.cap.frames[0].data, s.cap.frames[0].len, &m) == 0 &&
              m.type == 'e' && m.error_code == NODUS_ERR_INTERNAL_ERROR,
              "an unreadable height is INTERNAL_ERROR, never a height of 0");
        nodus_t2_msg_free(&m);
        said_free(&s);
        CHECK(sqlite3_exec(g_w->db, "ALTER TABLE v2_blocks_gone RENAME TO v2_blocks",
                           NULL, NULL, NULL) == SQLITE_OK, "rename back");
    }
    snprintf(g_ctx, sizeof(g_ctx), "B an older node's answer");
    {
        /* an older node has no dnac_node_addrs: its router gives the fixed
         * text for a dnac_* method it does not know. This node is asked for
         * one it does not know. */
        said_t s;
        nodus_tier2_msg_t m;
        len = mk_req(Q_OK, (const uint8_t (*)[64])g_fp, 2, buf, sizeof(buf));
        say(buf, len, "dnac_node_addrs_v9", &s);
        CHECK(s.cap.n == 1, "one frame answers");
        memset(&m, 0, sizeof(m));
        CHECK(nodus_t2_decode(s.cap.frames[0].data, s.cap.frames[0].len, &m) == 0 &&
              m.type == 'e' && m.error_code == NODUS_ERR_PROTOCOL_ERROR &&
              strcmp(m.error_msg, NODUS_DNAC_UNKNOWN_METHOD_MSG) == 0,
              "PROTOCOL_ERROR with the fixed text");
        nodus_t2_msg_free(&m);
        CHECK(nodus_client_test_msig_error_rc(s.cap.frames[0].data,
                  s.cap.frames[0].len) == NODUS_CLIENT_ERR_METHOD_UNSUPPORTED,
              "the caller reads it as METHOD_UNSUPPORTED");
        CHECK(NODUS_CLIENT_ERR_METHOD_UNSUPPORTED != NODUS_ERR_PROTOCOL_ERROR &&
              NODUS_CLIENT_ERR_METHOD_UNSUPPORTED < 0,
              "and that is not any code a node sends");
        said_free(&s);
    }
    {
        /* another code stays itself */
        uint8_t eb[256];
        size_t el = 0;
        CHECK(nodus_t2_error(5, NODUS_ERR_RATE_LIMITED, "chain request budget "
                  "exceeded, retry later", eb, sizeof(eb), &el) == 0,
              "an error frame");
        CHECK(nodus_client_test_msig_error_rc(eb, el) == NODUS_ERR_RATE_LIMITED,
              "RATE_LIMITED stays RATE_LIMITED");
        CHECK(nodus_t2_error(5, NODUS_ERR_INTERNAL_ERROR, "the committed height "
                  "is unreadable", eb, sizeof(eb), &el) == 0 &&
              nodus_client_test_msig_error_rc(eb, el) == NODUS_ERR_INTERNAL_ERROR,
              "INTERNAL_ERROR stays INTERNAL_ERROR");
    }

    /* ── C. the size ────────────────────────────────────────────────────── */
    snprintf(g_ctx, sizeof(g_ctx), "C 64 rows");
    {
        static nodus_dnac_node_addr_t rows[64];
        static uint8_t fr[NODUS_NODE_ADDRS_FRAME_MAX];
        size_t flen = 0;
        for (int i = 0; i < 64; i++)
            rows[i] = row(i, "255.255.255.255:65535", 1);
        CHECK(nodus_node_addrs_reply_encode(UINT32_MAX, UINT64_MAX, rows, 64, fr,
                  sizeof(fr), &flen) == 0, "64 rows encode in the room given");
        CHECK(flen <= 6600, "64 rows of the longest address are at most 6.6 KB");
        CHECK(flen > 64 * 100, "and the bound is the row count, not an empty answer");
        CHECK(nodus_dnac_node_addrs_decode(fr, flen, (const uint8_t (*)[64])g_fp,
                  64, &out) == 0 && out.height == UINT64_MAX && out.n_rows == 64,
              "the client decoder reads them");
        for (int i = 0; i < 64; i++)
            CHECK(memcmp(out.rows[i].fp, g_fp[i], 64) == 0 &&
                  strcmp(out.rows[i].addr, "255.255.255.255:65535") == 0 &&
                  out.rows[i].web == 1, "a row is read back unchanged");
        CHECK(nodus_node_addrs_reply_encode(1, 1, rows, 65, fr, sizeof(fr),
                  &flen) != 0, "65 rows are refused by the encoder");
        CHECK(nodus_node_addrs_reply_encode(1, 1, rows, 64, fr, 100, &flen) != 0 &&
              flen == 0, "a buffer too small is refused");
        CHECK(nodus_node_addrs_reply_encode(1, 1, NULL, 0, fr, sizeof(fr),
                  &flen) == 0 && flen > 0 &&
              nodus_dnac_node_addrs_decode(fr, flen, (const uint8_t (*)[64])g_fp,
                  3, &out) == 0 && out.n_rows == 0 && out.height == 1,
              "no row at all is an answer: every hash unknown");
    }

    /* ── D. the decoder ─────────────────────────────────────────────────── */
    snprintf(g_ctx, sizeof(g_ctx), "D good answers");
    {
        nodus_dnac_node_addr_t rows[3] = {
            row(1, "203.0.113.9:4004", 1), row(3, "1.2.3.4:1", 0),
            row(4, "198.51.100.77:65535", 7) };
        rep_t x;
        size_t n;
        memset(&x, 0, sizeof(x));
        x.n = 3; x.rows = rows; x.bad_at = 99;
        n = mk_reply(&x, buf, sizeof(buf));
        CHECK(dec(buf, n, 5, &out) == 0 && out.height == TIP && out.n_rows == 3,
              "some of the hashes asked, ascending");
        CHECK(memcmp(out.rows[0].fp, g_fp[1], 64) == 0 &&
              strcmp(out.rows[0].addr, "203.0.113.9:4004") == 0 &&
              out.rows[0].web == 1 &&
              memcmp(out.rows[1].fp, g_fp[3], 64) == 0 &&
              strcmp(out.rows[1].addr, "1.2.3.4:1") == 0 && out.rows[1].web == 0 &&
              memcmp(out.rows[2].fp, g_fp[4], 64) == 0 &&
              strcmp(out.rows[2].addr, "198.51.100.77:65535") == 0,
              "every field is read");
        CHECK(out.rows[2].web == 0, "a web value other than 1 (here 7) reads as 0");
        x.use_web_value = true;
        for (uint64_t v = 0; v < 4; v++) {
            x.web_value = v;
            n = mk_reply(&x, buf, sizeof(buf));
            CHECK(dec(buf, n, 5, &out) == 0 && out.rows[0].web == (v == 1 ? 1 : 0) &&
                  out.rows[1].web == (v == 1 ? 1 : 0), "web is 1 only for 1");
        }
        x.web_value = UINT64_MAX;
        n = mk_reply(&x, buf, sizeof(buf));
        CHECK(dec(buf, n, 5, &out) == 0 && out.rows[0].web == 0,
              "the largest web value reads as 0");
        x.use_web_value = false;
        x.top = T_EXTRA;
        n = mk_reply(&x, buf, sizeof(buf));
        CHECK(dec(buf, n, 5, &out) == 0 && out.n_rows == 3 && out.height == TIP,
              "an unknown top-level key is skipped");
        x.top = T_NORMAL; x.bad_at = 1; x.row_mode = R_EXTRA_KEY;
        n = mk_reply(&x, buf, sizeof(buf));
        CHECK(dec(buf, n, 5, &out) == 0 && out.n_rows == 3 &&
              strcmp(out.rows[1].addr, "1.2.3.4:1") == 0,
              "an unknown key in a row is skipped");
        x.n = 0; x.bad_at = 99; x.row_mode = R_NORMAL;
        n = mk_reply(&x, buf, sizeof(buf));
        CHECK(dec(buf, n, 5, &out) == 0 && out.n_rows == 0 && out.height == TIP,
              "an empty rows is an answer");
        x.n = 5;
        {
            nodus_dnac_node_addr_t five[5];
            for (int i = 0; i < 5; i++) five[i] = row(i, "9.9.9.9:9", 1);
            x.rows = five;
            n = mk_reply(&x, buf, sizeof(buf));
            CHECK(dec(buf, n, 5, &out) == 0 && out.n_rows == 5,
                  "every hash asked, all answered");
        }
    }

    snprintf(g_ctx, sizeof(g_ctx), "D refusals of the top level");
    {
        nodus_dnac_node_addr_t rows[2] = { row(0, "5.6.7.8:9", 1),
                                           row(1, "5.6.7.9:9", 0) };
        rep_t x;
        memset(&x, 0, sizeof(x));
        x.n = 2; x.rows = rows; x.bad_at = 99;
        x.top = T_H_OMIT;    if (bad(&x, 3, "D: h missing")) return 1;
        x.top = T_H_TWICE;   if (bad(&x, 3, "D: h repeated")) return 1;
        x.top = T_H_TSTR;    if (bad(&x, 3, "D: h is text")) return 1;
        x.top = T_ROWS_OMIT; if (bad(&x, 3, "D: rows missing")) return 1;
        x.top = T_ROWS_TWICE; if (bad(&x, 3, "D: rows repeated")) return 1;
        x.top = T_ROWS_UINT; if (bad(&x, 3, "D: rows is not an array")) return 1;
        x.top = T_NORMAL;
        if (bad(&x, 1, "D: 2 rows for 1 hash asked")) return 1;
    }
    snprintf(g_ctx, sizeof(g_ctx), "D refusals of a row");
    {
        nodus_dnac_node_addr_t rows[3] = { row(0, "5.6.7.8:9", 1),
                                           row(1, "5.6.7.9:9", 0),
                                           row(2, "5.6.7.10:9", 1) };
        static const struct { int mode; const char *what; } M[] = {
            { R_NOT_MAP,    "D: a row is not a map" },
            { R_NO_FP,      "D: a row without fp" },
            { R_NO_ADDR,    "D: a row without addr" },
            { R_NO_WEB,     "D: a row without web" },
            { R_FP_SHORT,   "D: fp of 63 bytes" },
            { R_FP_TSTR,    "D: fp is text" },
            { R_ADDR_BSTR,  "D: addr is a byte string" },
            { R_WEB_TSTR,   "D: web is text" },
            { R_DUP_KEY,    "D: a key repeated in a row" },
        };
        rep_t x;
        memset(&x, 0, sizeof(x));
        x.n = 3; x.rows = rows;
        for (size_t i = 0; i < sizeof(M) / sizeof(M[0]); i++)
            for (size_t at = 0; at < 3; at += 2) {   /* first and last row */
                x.bad_at = at;
                x.row_mode = M[i].mode;
                if (bad(&x, 5, M[i].what)) return 1;
            }
        /* the same rows without a change are good */
        x.bad_at = 99;
        {
            size_t n = mk_reply(&x, buf, sizeof(buf));
            CHECK(dec(buf, n, 5, &out) == 0 && out.n_rows == 3,
                  "the unchanged rows are read");
        }
    }
    snprintf(g_ctx, sizeof(g_ctx), "D hashes");
    {
        nodus_dnac_node_addr_t unasked[2] = { row(0, "5.6.7.8:9", 1),
                                              row(5, "5.6.7.9:9", 0) };
        nodus_dnac_node_addr_t twice[2] = { row(1, "5.6.7.8:9", 1),
                                            row(1, "5.6.7.9:9", 0) };
        nodus_dnac_node_addr_t down[2] = { row(2, "5.6.7.8:9", 1),
                                           row(1, "5.6.7.9:9", 0) };
        nodus_dnac_node_addr_t gap[2] = { row(0, "5.6.7.8:9", 1),
                                          row(4, "5.6.7.9:9", 0) };
        rep_t x;
        size_t n;
        memset(&x, 0, sizeof(x));
        x.n = 2; x.bad_at = 99;
        x.rows = unasked;
        if (bad(&x, 3, "D: a hash that was not asked")) return 1;
        x.rows = twice;
        if (bad(&x, 3, "D: a hash answered twice")) return 1;
        x.rows = down;
        if (bad(&x, 3, "D: rows descending")) return 1;
        x.rows = gap;                  /* 0 and 4 asked among 5: fine */
        n = mk_reply(&x, buf, sizeof(buf));
        CHECK(dec(buf, n, 5, &out) == 0 && out.n_rows == 2,
              "hashes asked, some left out between: read");
        /* the same two rows against a list that does not hold 4 */
        CHECK(dec(buf, n, 4, &out) == -1, "the same answer to 4 hashes asked "
              "(g_fp[4] is not among them): refused");
    }
    snprintf(g_ctx, sizeof(g_ctx), "D addresses");
    {
        static const char *const ok[] = {
            "0.0.0.0:1", "1.2.3.4:1", "255.255.255.255:65535", "10.0.0.1:4004",
            "100.200.150.99:10" };
        static const char *const no[] = {
            "", "1.2.3.4", "1.2.3.4:", "1.2.3.4:0", "1.2.3.4:65536",
            "1.2.3.4:099999", "1.2.3.4:00", "1.2.3.4:05", "01.2.3.4:5",
            "1.02.3.4:5", "1.2.3.04:5", "256.2.3.4:5", "1.2.3.256:5",
            "1.2.3:5", "1.2.3.4.5:5", "1..3.4:5", ".1.2.3:5", "1.2.3.4:5 ",
            " 1.2.3.4:5", "1.2.3.4 :5", "+1.2.3.4:5", "1.2.3.-4:5",
            "1.2.3.4:-5", "1.2.3.4:5a", "a.b.c.d:5", "example.com:4004",
            "[::1]:4004", "1.2.3.4:5:6", "1.2.3.4,5", "1111.2.3.4:5",
            "255.255.255.255:655355", "1.2.3.4:1234567" };
        nodus_dnac_node_addr_t r[1];
        rep_t x;
        size_t n;
        memset(&x, 0, sizeof(x));
        x.n = 1; x.rows = r; x.bad_at = 99;
        for (size_t i = 0; i < sizeof(ok) / sizeof(ok[0]); i++) {
            r[0] = row(0, ok[i], 1);
            n = mk_reply(&x, buf, sizeof(buf));
            CHECK(dec(buf, n, 1, &out) == 0 && strcmp(out.rows[0].addr, ok[i]) == 0,
                  ok[i]);
        }
        for (size_t i = 0; i < sizeof(no) / sizeof(no[0]); i++) {
            r[0] = row(0, "9.9.9.9:9", 1);
            /* row() keeps addr[24]: the longest refusals still fit it */
            CHECK(strlen(no[i]) < sizeof(r[0].addr), "the case fits the row");
            snprintf(r[0].addr, sizeof(r[0].addr), "%s", no[i]);
            if (bad(&x, 1, no[i][0] ? no[i] : "(empty address)")) return 1;
        }
        /* a text of 24 characters or more cannot be an address of 21 */
        {
            nodus_dnac_node_addr_t big;
            rep_t y;
            static uint8_t fr[2048];
            memset(&big, 0, sizeof(big));
            memcpy(big.fp, g_fp[0], 64);
            memset(big.addr, '1', 23);              /* 23 digits */
            big.addr[23] = '\0';
            memset(&y, 0, sizeof(y));
            y.n = 1; y.rows = &big; y.bad_at = 99;
            n = mk_reply(&y, fr, sizeof(fr));
            CHECK(dec(fr, n, 1, &out) == -1, "a text of 23 characters is refused");
        }
    }
    snprintf(g_ctx, sizeof(g_ctx), "D framing");
    {
        nodus_dnac_node_addr_t rows[3] = { row(0, "5.6.7.8:9", 1),
                                           row(1, "5.6.7.9:9", 0),
                                           row(2, "5.6.7.10:9", 1) };
        rep_t x;
        size_t n;
        static const size_t cuts[] = { 1, 2, 7, 30, 100, 150 };
        memset(&x, 0, sizeof(x));
        x.n = 3; x.rows = rows; x.bad_at = 99;
        n = mk_reply(&x, buf, sizeof(buf));
        CHECK(dec(buf, n, 3, &out) == 0, "the whole frame is read");
        for (size_t i = 0; i < sizeof(cuts) / sizeof(cuts[0]); i++) {
            CHECK(n > cuts[i], "the cut is inside the frame");
            CHECK(dec(buf, n - cuts[i], 3, &out) == -1, "a frame cut off is refused");
        }
        CHECK(dec(buf, n / 2, 3, &out) == -1, "a frame cut in half is refused");
        CHECK(dec(buf, 0, 3, &out) == -1, "an empty frame is refused");
        CHECK(dec(NULL, 0, 3, &out) == -1, "no frame is refused");
        CHECK(nodus_dnac_node_addrs_decode(buf, n, NULL, 3, &out) == -1 &&
              nodus_dnac_node_addrs_decode(buf, n, (const uint8_t (*)[64])g_fp, 0,
                                           &out) == -1 &&
              nodus_dnac_node_addrs_decode(buf, n, (const uint8_t (*)[64])g_fp, 65,
                                           &out) == -1 &&
              nodus_dnac_node_addrs_decode(buf, n, (const uint8_t (*)[64])g_fp, 3,
                                           NULL) == -1,
              "no asked list, 0 or 65 asked, no result: refused");
        {
            uint8_t unsorted[3][64];
            memcpy(unsorted[0], g_fp[0], 64); memcpy(unsorted[1], g_fp[2], 64);
            memcpy(unsorted[2], g_fp[1], 64);
            CHECK(nodus_dnac_node_addrs_decode(buf, n, (const uint8_t (*)[64])unsorted,
                      3, &out) == -1, "an asked list that is not ascending: refused");
        }
        /* an error frame is not an answer */
        CHECK(nodus_t2_error(5, NODUS_ERR_INTERNAL_ERROR, "x", buf, sizeof(buf),
                             &n) == 0 && dec(buf, n, 3, &out) == -1,
              "an error frame is not read as an answer");
    }

    snprintf(g_ctx, sizeof(g_ctx), "end");
    sqlite3_close(g_w->db);
    free(g_w);
    rmrf(g_dir);
    fprintf(stderr, "test_node_addrs_rpc: all %d checks passed\n", g_checks);
    return 0;
}
