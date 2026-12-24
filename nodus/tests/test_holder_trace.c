/**
 * @file test_holder_trace.c
 * @brief Light storage node, package 5, step 1 — the TRACE of the holder's
 *        fetch client (plan docs/plans/approved/2026-12-23-light-storage-node.md
 *        §11 package 5, §10 T7: "the witness's requests and files are
 *        byte-equal before and after").
 *
 * WHAT IT IS FOR. The full node's fetch client (nodus_witness_storage_
 * holder.c, header "THE FETCH CLIENT") is replaced by a portable module
 * (nodus/src/storage/nodus_seg_fetch.*). This test drives the holder's own
 * tick and message entry (nodus_witness_sthold_tick / _on_msg) against FAKE
 * peers and records, for every scenario, every request the holder sends —
 * with its peer, its fields (k, h, part, cont) and the time — and the bytes
 * of the segment file it leaves. It is written to run UNCHANGED against the
 * old holder and the new one; main runs it on both and compares the trace.
 *
 * HOW MAIN RUNS IT.
 *   1. Old code: build the target test_holder_trace in the tree that has the
 *      holder as it was (on deus-linux: /ai/nodus/ls-fetch/old/build), run
 *      `./test_holder_trace > old.txt`. It prints every line of the trace
 *      (prefix "TRACE ") and, last, "TRACE-HASH <128 hex>". Without the hash
 *      constant filled in, the run FAILS on purpose and says so.
 *   2. Put that hash into EXPECTED_TRACE_HASH below (empty = the test fails
 *      until it is filled), rebuild, run again: it must pass.
 *   3. New code: the same file in the tree with the module; run it, compare
 *      `new.txt` with `old.txt` (diff) and the test checks the hash itself.
 *      The optional environment variable HOLDER_TRACE_OUT=<path> also writes
 *      the trace lines to that file.
 * The trace has no path, no pid, no pointer and no wall-clock time: the time
 * is the test's own counter (linker wrap of nodus_p2p_mono_ns), the peers
 * are labelled A, B, C, D, the files are named by their SHA3-512.
 *
 * THE SCENARIOS (each: a fresh witness, one segment k = 1 whose first 40
 * heights are real and signed in the Merkle sense — parts, proofs, headers
 * that hash to v2_blocks — the holder's tick every 250 ms of fake time;
 * peers A, B hold k at H, D only at H − E, C is connected and holds nothing;
 * the candidate order is therefore A/B (in their rank), D, C):
 *   good        peer 1 answers every request: the requests follow each other
 *   refusal     peer 1 refuses (code NOT_HELD): next peer
 *   shape       peer 1 answers another shape: next peer
 *   badpiece    peer 1's piece does not verify: next peer
 *   silence     peer 1 never answers: NODUS_STFETCH_TIMEOUT_MS, next peer
 *   goneaway    peer 1 is good for a while, then disconnects with a request
 *               outstanding: the time-out, then the next peer
 *   noround     every peer refuses: a full round without progress, then
 *               NODUS_STFETCH_RETRY_MS, again
 *   round2      peer 1 serves some pieces, then everybody refuses: the round
 *               WITH progress starts over at once, the second round waits
 *   localfault  the file write fails once (this node's fault, not a peer's):
 *               the job is closed, NODUS_STFETCH_RETRY_MS later it is opened
 *               again, the partial file is resumed and the fetch goes on
 * One more, AFTER the trace is closed (it is about new behaviour and is not
 * part of the trace):
 *   otherchain  the segment directory holds a complete, published file of
 *               segment 1 of ANOTHER chain (a data path used again): it is
 *               not counted as held, is taken out of the published state,
 *               found bad at its first record and built again from the peers;
 *               the same file is held when the ledger names its last block,
 *               and the answer is a fault while the ledger has no row there
 * The test also checks the outcomes that do not depend on the old and the
 * new code being equal (the first request goes to the first candidate, a
 * refusal moves to another peer, the time-out is not before 10 s, a local
 * fault does not move to another peer, the file grows by whole heights).
 *
 * BREAKS (one line each, must still compile with -Werror):
 *   good        in the holder (or the module) turn `rt->cand++` of rotate()
 *               into `rt->cand += 2` → "refusal" skips a peer: trace and the
 *               check "the second request goes to the next candidate" fail.
 *   silence     NODUS_STFETCH_TIMEOUT_MS 10000 → 1000: the time of the
 *               second request in "silence" changes (trace hash, and the
 *               check "no time-out before 10 s").
 *   noround     NODUS_STFETCH_RETRY_MS 30000 → 3000: "noround" shows the
 *               second round early (trace hash, and the retry check).
 *   localfault  in take_answer's IO branch call rotate() instead of
 *               job_fault(): the request after the fault goes to another
 *               peer at once (check "a local fault does not rotate").
 *   otherchain  nodus_witness_storage_holder.c held_state: `: SH_OTHER_CHAIN;`
 *               → `: 1;` (the foreign file is held for ever, nothing is asked
 *               for), or in the tick `nodus_seg_unpublish(dir, rt->want[i])`
 *               → `0` (the build cannot be opened: nothing is asked for).
 * LEAVES BEHIND: a mkdtemp directory in $TMPDIR (segment directory of the
 * scenarios), removed at the end. FALSE PASS: the trace hash compares the
 * code with ITSELF at one time; it proves old == new only when the same
 * constant passes on both. A scenario whose peers never answer in the shape
 * the holder wants would trace only silence — the checks require progress
 * (heights written) in each scenario that must make some.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "witness/nodus_witness.h"
#include "witness/nodus_witness_cmt_node.h"
#include "witness/nodus_witness_host.h"
#include "witness/nodus_witness_p2p.h"
#include "witness/nodus_witness_storage_fetch.h"
#include "witness/nodus_witness_storage_holder.h"
#include "witness/nodus_witness_storage_segment.h"
#include "witness/nodus_witness_v2_storage.h"
#include "net/nodus_p2p_host.h"

#include "dnac/dnac.h"
#include "dnac/cmt_block.h"
#include "dnac/cmt_conr.h"
#include "dnac/cmt_part_set.h"
#include "dnac/cmt_pb.h"
#include "dnac/ledger_roots_v2.h"
#include "crypto/hash/qgp_sha3.h"

#include <dirent.h>
#include <inttypes.h>
#include <stdarg.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* ── THE TRACE'S OWN HASH ────────────────────────────────────────────────
 * ⚠ EMPTY ON PURPOSE: with an empty constant the test FAILS and prints the
 * hash of the trace it recorded. Main fills it (after running the old
 * holder) and the test then compares against it on old and new code. */
/* Both recorded from the holder before this module (8de0d1051 with packages
 * 1 to 3 and 6), 2026-12-23: the segment length follows the epoch length. */
#if DNAC_EPOCH_LENGTH == 15
#define EXPECTED_TRACE_HASH \
    "bcabf345081615b2db674f03b63ad604ae0dc83bd3f57eaedf4d69921414aa57" \
    "5f033345726787a1ac6d99c7a8be22b3b08b24201c97fe45264efecfb12044bb"
#else
#define EXPECTED_TRACE_HASH \
    "f8bbc9ebcfdcf863aa87e6992f38887f5a6147a32f5ece53703a2c2e81522924" \
    "835f30faee1d87baf867a00c567ac34788a3703277817c68d79964c7df3ba2c7"
#endif

static int g_checks;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, \
                (msg)); \
        return 1; \
    } \
    g_checks++; \
} while (0)

#define E_LEN  ((uint64_t)DNAC_EPOCH_LENGTH)
#define NH     40u                 /* real heights of the fixture          */

static char g_root[512];

static void fill(uint8_t *p, size_t n, uint8_t seed) {
    for (size_t i = 0; i < n; i++) p[i] = (uint8_t)(seed + i * 7u);
}

static void rm_flat(const char *path) {
    DIR *d = opendir(path);
    struct dirent *e;
    if (d) {
        while ((e = readdir(d)) != NULL) {
            char p[1024];
            if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
            snprintf(p, sizeof(p), "%s/%s", path, e->d_name);
            if (unlink(p) != 0) rm_flat(p);
        }
        closedir(d);
    }
    rmdir(path);
}

/* ══ the fixture: heights 1 … NH of segment 1 ═════════════════════════════ */

static const uint8_t CHAIN[32] = {
    'h','o','l','d','e','r','-','t','r','a','c','e','-','c','h','a',
    'i','n','-','0','0','0','0','0','0','0','0','0','0','0','0','1'
};

static uint8_t  g_v2[NH + 2][64];             /* block hash of height h    */
static uint8_t  g_data[NH + 1][200];          /* the payload of block h    */
static size_t   g_data_len[NH + 1];
static uint8_t  g_hdr[NH + 2][NODUS_SEG_HEADER_MAX];   /* header(h) proto  */
static size_t   g_hdr_len[NH + 2];
static uint8_t  g_proof[NH + 1][NODUS_STPROBE_PROOF_MAX];
static size_t   g_proof_len[NH + 1];

static int fixture_build(void) {
    cmt_part_t parts[2];
    const char seed[] = "holder-trace-fixture-block-0";
    if (qgp_sha3_512((const uint8_t *)seed, sizeof(seed), g_v2[1]) != 0)
        return -1;
    for (uint64_t h = 1; h <= NH; h++) {
        cmt_part_set_t ps;
        cmt_part_set_header_t psh;
        cmt_pb_header_t hd;
        g_data_len[h] = 120u + (size_t)(h % 50u);
        for (size_t j = 0; j < g_data_len[h]; j++)
            g_data[h][j] = (uint8_t)(h * 31u + j * 7u);
        if (cmt_new_part_set_from_data(g_data[h], g_data_len[h],
                                       CMT_BLOCK_PART_SIZE_BYTES, parts, 2,
                                       &ps) != CMT_OK ||
            cmt_part_set_header(&ps, &psh) != CMT_OK ||
            ps.total != 1 ||
            cmt_pb_proof_marshal(&parts[0].proof, g_proof[h],
                                 sizeof(g_proof[h]), &g_proof_len[h]) != CMT_OK)
            return -1;
        cmt_pb_header_init(&hd);
        hd.version.block = CMT_BLOCK_PROTOCOL;
        memcpy(hd.chain_id, CHAIN, 32);
        hd.chain_id_len = 32;
        hd.height = (int64_t)h + 1;
        hd.time.seconds = 1700000000 + (int64_t)h + 1;
        hd.time.nanos = 0;
        memcpy(hd.last_block_id.hash, g_v2[h], 64);
        hd.last_block_id.hash_len = 64;
        hd.last_block_id.part_set_header = psh;
        fill(hd.last_commit_hash, 64, 1);      hd.last_commit_hash_len = 64;
        fill(hd.data_hash, 64, 2);             hd.data_hash_len = 64;
        fill(hd.validators_hash, 64, 3);       hd.validators_hash_len = 64;
        fill(hd.next_validators_hash, 64, 4);  hd.next_validators_hash_len = 64;
        fill(hd.consensus_hash, 64, 5);        hd.consensus_hash_len = 64;
        fill(hd.app_hash, 64, 6);              hd.app_hash_len = 64;
        fill(hd.last_results_hash, 64, 7);     hd.last_results_hash_len = 64;
        fill(hd.evidence_hash, 64, 8);         hd.evidence_hash_len = 64;
        fill(hd.proposer_address, 32, 9);      hd.proposer_address_len = 32;
        if (cmt_header_hash(&hd, g_v2[h + 1]) != CMT_OK ||
            cmt_pb_header_marshal(&hd, g_hdr[h + 1], sizeof(g_hdr[h + 1]),
                                  &g_hdr_len[h + 1]) != CMT_OK)
            return -1;
    }
    return 0;
}

/* ══ the fake world ═══════════════════════════════════════════════════════ */

typedef enum { M_GOOD = 0, M_REFUSE, M_SHAPE, M_BADPIECE, M_SILENT } pmode_t;

typedef struct {
    char     label;
    uint8_t  fp[64];
    char     id[CMT_P2P_ID_CAP];
    int      connected;
    pmode_t  mode;
    unsigned good_left;          /* answers good while > 0, when `limited` */
    int      limited;
    pmode_t  then;               /* what it does when good_left ran out    */
} wpeer_t;

static pmode_t g_first_mode;     /* the answer to the scenario's 1st request */

#define NPEER 4
static wpeer_t g_peer[NPEER];      /* A, B, C, D */

typedef struct { char peer; uint8_t *msg; size_t len; } reply_t;
static reply_t g_reply[64];
static size_t  g_n_reply;

static int64_t g_now_ns;
static int64_t g_t0_ns;
static uint64_t g_tip;
static unsigned g_sends;
static int g_fail_pwrite;

static char  *g_trace;
static size_t g_trace_len, g_trace_cap;
static int    g_scn;

static void trace_add(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void trace_add(const char *fmt, ...) {
    char line[512];
    va_list ap;
    int n;
    va_start(ap, fmt);
    n = vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= sizeof(line)) n = (int)sizeof(line) - 1;
    if (g_trace_len + (size_t)n + 2 > g_trace_cap) {
        size_t nc = g_trace_cap ? g_trace_cap * 2 : 8192;
        char *g = realloc(g_trace, nc);
        if (!g) return;
        g_trace = g;
        g_trace_cap = nc;
    }
    memcpy(g_trace + g_trace_len, line, (size_t)n);
    g_trace_len += (size_t)n;
    g_trace[g_trace_len++] = '\n';
    g_trace[g_trace_len] = '\0';
}

static wpeer_t *peer_by_id(const char *id) {
    for (int i = 0; i < NPEER; i++)
        if (strcmp(g_peer[i].id, id) == 0) return &g_peer[i];
    return NULL;
}

/* ── the wraps (the p2p calls the holder uses, the clock) ────────────────── */

int64_t __wrap_nodus_p2p_mono_ns(void *ctx);
int64_t __wrap_nodus_p2p_mono_ns(void *ctx) {
    (void)ctx;
    return g_now_ns;
}

int __wrap_nodus_witness_p2p_peer_count(const nodus_witness_p2p_t *p);
int __wrap_nodus_witness_p2p_peer_count(const nodus_witness_p2p_t *p) {
    int n = 0;
    (void)p;
    for (int i = 0; i < NPEER; i++) n += g_peer[i].connected;
    return n;
}

bool __wrap_nodus_witness_p2p_peer_id_at(const nodus_witness_p2p_t *p, int i,
                                         char out[CMT_P2P_ID_CAP]);
bool __wrap_nodus_witness_p2p_peer_id_at(const nodus_witness_p2p_t *p, int i,
                                         char out[CMT_P2P_ID_CAP]) {
    int n = 0;
    (void)p;
    for (int j = 0; j < NPEER; j++) {
        if (!g_peer[j].connected) continue;
        if (n++ == i) {
            memcpy(out, g_peer[j].id, CMT_P2P_ID_CAP);
            return true;
        }
    }
    return false;
}

bool __wrap_nodus_witness_p2p_has_peer(const nodus_witness_p2p_t *p,
                                       const char *peer_id);
bool __wrap_nodus_witness_p2p_has_peer(const nodus_witness_p2p_t *p,
                                       const char *peer_id) {
    const wpeer_t *w;
    (void)p;
    w = peer_by_id(peer_id);
    return w && w->connected;
}

static void queue_reply(const wpeer_t *p, const uint8_t *msg, size_t len) {
    if (g_n_reply >= sizeof(g_reply) / sizeof(g_reply[0])) return;
    g_reply[g_n_reply].peer = p->label;
    g_reply[g_n_reply].msg = malloc(len);
    if (!g_reply[g_n_reply].msg) return;
    memcpy(g_reply[g_n_reply].msg, msg, len);
    g_reply[g_n_reply].len = len;
    g_n_reply++;
}

/* The honest answer to `req` (heights 1 … NH, parts of one part). */
static int honest_answer(const nodus_stfetch_req_t *req, const uint8_t rq[64],
                         int shape_wrong, int bad_piece, uint8_t *out,
                         size_t cap, size_t *len) {
    const uint64_t h = req->h;
    uint8_t body[256];
    size_t blen;
    int with_hdr = req->cont == NODUS_STFETCH_CONT_FIRST;
    if (h < 1 || h > NH || req->part != 0) return -1;
    blen = g_data_len[h];
    memcpy(body, g_data[h], blen);
    if (bad_piece) body[0] ^= 0x01;
    if (shape_wrong) with_hdr = !with_hdr;
    return nodus_stfetch_ans_encode(rq, with_hdr ? g_hdr[h + 1] : NULL,
                                    with_hdr ? g_hdr_len[h + 1] : 0, body, blen,
                                    g_proof[h], g_proof_len[h], out, cap, len);
}

bool __wrap_nodus_witness_p2p_send(nodus_witness_p2p_t *p, const char *peer_id,
                                   uint8_t ch, const uint8_t *msg, size_t len);
bool __wrap_nodus_witness_p2p_send(nodus_witness_p2p_t *p, const char *peer_id,
                                   uint8_t ch, const uint8_t *msg, size_t len) {
    wpeer_t *wp = peer_by_id(peer_id);
    nodus_stfetch_req_t req;
    uint8_t rq[64];
    (void)p;
    if (!wp || !wp->connected || ch != NODUS_P2P_CH_STFETCH) {
        trace_add("S%d %" PRId64 " SEND-FAIL %c", g_scn,
                  (g_now_ns - g_t0_ns) / 1000000, wp ? wp->label : '?');
        return false;
    }
    if (nodus_stfetch_req_decode(msg, len, &req) != 0 ||
        nodus_stfetch_req_id(&req, rq) != 0) {
        trace_add("S%d %" PRId64 " SEND-BAD %c", g_scn,
                  (g_now_ns - g_t0_ns) / 1000000, wp->label);
        return true;
    }
    g_sends++;
    trace_add("S%d %" PRId64 " SEND %c k=%" PRIu64 " h=%" PRIu64
              " part=%u cont=%u", g_scn, (g_now_ns - g_t0_ns) / 1000000,
              wp->label, req.k, req.h, (unsigned)req.part, (unsigned)req.cont);
    {
        uint8_t ans[NODUS_STFETCH_MSG_MAX];
        size_t al = 0;
        pmode_t m = wp->mode;
        if (wp->limited && m == M_GOOD) {
            if (wp->good_left == 0) m = wp->then;
            else wp->good_left--;
        }
        if (g_sends == 1 && g_first_mode != M_GOOD) m = g_first_mode;
        switch (m) {
        case M_SILENT:
            return true;
        case M_REFUSE: {
            uint8_t ref[NODUS_STFETCH_REFUSAL_LEN];
            if (nodus_stfetch_ans_refusal(rq, NODUS_STFETCH_REF_NOT_HELD, ref) == 0)
                queue_reply(wp, ref, sizeof(ref));
            return true;
        }
        case M_SHAPE:
            if (honest_answer(&req, rq, 1, 0, ans, sizeof(ans), &al) == 0)
                queue_reply(wp, ans, al);
            return true;
        case M_BADPIECE:
            if (honest_answer(&req, rq, 0, 1, ans, sizeof(ans), &al) == 0)
                queue_reply(wp, ans, al);
            return true;
        case M_GOOD:
        default:
            if (honest_answer(&req, rq, 0, 0, ans, sizeof(ans), &al) == 0)
                queue_reply(wp, ans, al);
            return true;
        }
    }
}

int __real_nodus_fs_pwrite_all(int fd, const uint8_t *p, size_t n, uint64_t off);
int __wrap_nodus_fs_pwrite_all(int fd, const uint8_t *p, size_t n, uint64_t off);
int __wrap_nodus_fs_pwrite_all(int fd, const uint8_t *p, size_t n, uint64_t off) {
    if (g_fail_pwrite > 0 && --g_fail_pwrite == 0) return -1;
    return __real_nodus_fs_pwrite_all(fd, p, n, off);
}

bool __wrap_cmt_conr_wait_sync(const cmt_conr_t *conR);
bool __wrap_cmt_conr_wait_sync(const cmt_conr_t *conR) {
    (void)conR;
    return false;
}

int __wrap_nodus_witness_v2_tip_height(nodus_witness_t *w, uint64_t *height_out);
int __wrap_nodus_witness_v2_tip_height(nodus_witness_t *w, uint64_t *height_out) {
    (void)w;
    *height_out = g_tip;
    return 0;
}

/* ══ the witness of a scenario ════════════════════════════════════════════ */

static int w_exec(nodus_witness_t *w, const char *sql, uint64_t a,
                  const uint8_t *blob, int blen, uint64_t b) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db, sql, -1, &st, NULL) != SQLITE_OK) return -1;
    sqlite3_bind_int64(st, 1, (sqlite3_int64)a);
    if (blob) sqlite3_bind_blob(st, 2, blob, blen, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 3, (sqlite3_int64)b);
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    return rc == SQLITE_DONE ? 0 : -1;
}

/* storage_set(H) of the given members (sorted here), streaks all 0. */
static int w_set(nodus_witness_t *w, uint64_t H, uint8_t (*fps)[64], size_t n) {
    for (size_t i = 1; i < n; i++)
        for (size_t j = i; j > 0 && memcmp(fps[j - 1], fps[j], 64) > 0; j--) {
            uint8_t t[64];
            memcpy(t, fps[j], 64);
            memcpy(fps[j], fps[j - 1], 64);
            memcpy(fps[j - 1], t, 64);
        }
    uint8_t sh[64];
    if (dna_v2_storage_set_hash(H, (const uint8_t (*)[64])fps, n, sh) != 0 ||
        w_exec(w, "INSERT INTO v2_storage_sets VALUES (?1, ?2, ?3)", H, sh,
               64, n) != 0)
        return -1;
    for (size_t i = 0; i < n; i++)
        if (w_exec(w, "INSERT INTO v2_storage_set_members VALUES (?1, ?2, ?3, "
                   "0)", H, fps[i], 64, 0) != 0)
            return -1;
    return 0;
}

typedef struct {
    nodus_witness_t      *w;
    nodus_witness_host_t  host;
    nodus_identity_t     *ident;
    nodus_cmt_node_t     *node;
    char                  dir[512];       /* the segment directory          */
    uint8_t               me[64];
} world_t;

static void world_free(world_t *x) {
    if (!x->w) return;
    nodus_witness_sthold_free(x->w);
    if (x->w->db) sqlite3_close(x->w->db);
    free(x->w);
    free(x->node);
    free(x->ident);
    for (size_t i = 0; i < g_n_reply; i++) free(g_reply[i].msg);
    g_n_reply = 0;
    memset(x, 0, sizeof(*x));
}

static int world_open(world_t *x, const char *name) {
    nodus_witness_t *w = calloc(1, sizeof(*w));
    uint8_t m[3][64], root[64];
    char base[512];
    memset(x, 0, sizeof(*x));
    x->w = w;
    if (!w) return -1;
    if (sqlite3_open(":memory:", &w->db) != SQLITE_OK ||
        sqlite3_exec(w->db, NODUS_V2_STSETS_DDL, NULL, NULL, NULL) != SQLITE_OK ||
        sqlite3_exec(w->db, NODUS_V2_STMEMB_DDL, NULL, NULL, NULL) != SQLITE_OK ||
        sqlite3_exec(w->db, NODUS_V2_STSEGS_DDL, NULL, NULL, NULL) != SQLITE_OK ||
        sqlite3_exec(w->db, NODUS_V2_STORAGE_DDL, NULL, NULL, NULL) != SQLITE_OK ||
        sqlite3_exec(w->db, "CREATE TABLE v2_blocks (global_height INTEGER "
                     "PRIMARY KEY, block_id BLOB NOT NULL)", NULL, NULL,
                     NULL) != SQLITE_OK)
        return -1;
    for (uint64_t h = 1; h <= NH + 1; h++)
        if (w_exec(w, "INSERT INTO v2_blocks VALUES (?1, ?2)", h, g_v2[h], 64,
                   0) != 0)
            return -1;

    /* this node: its identity's key fingerprint is `me` */
    x->ident = calloc(1, sizeof(*x->ident));
    x->node = calloc(1, sizeof(*x->node));
    if (!x->ident || !x->node) return -1;
    fill(x->ident->pk.bytes, NODUS_PK_BYTES, 0x44);
    if (qgp_sha3_512(x->ident->pk.bytes, NODUS_PK_BYTES, x->me) != 0) return -1;
    x->host.identity = x->ident;
    w->host = &x->host;
    w->running = true;
    w->v2_successor = true;
    w->cmt_live = true;
    w->p2p = (struct nodus_witness_p2p *)(void *)x;   /* never dereferenced */
    w->cmt_node = x->node;
    w->cmt_conr = (void *)x;                          /* wait_sync is wrapped */
    x->node->store_ready = true;                      /* base 0: no export  */

    snprintf(base, sizeof(base), "%s/%s", g_root, name);
    if (mkdir(base, 0700) != 0) return -1;
    snprintf(w->data_path, sizeof(w->data_path), "%s", base);
    if (nodus_witness_sthold_dir(w, x->dir, sizeof(x->dir)) != 0) return -1;

    /* segment 1 published at E; set(H) = {me, A, B}, set(H − E) = {me, D, A} */
    fill(root, 64, 0x3C);
    if (w_exec(w, "INSERT INTO v2_storage_segments VALUES (?1, ?2, ?3)", 1,
               root, 64, E_LEN) != 0)
        return -1;
    g_tip = 3 * E_LEN + 5;
    memcpy(m[0], x->me, 64);
    memcpy(m[1], g_peer[0].fp, 64);
    memcpy(m[2], g_peer[1].fp, 64);
    if (w_set(w, 3 * E_LEN, m, 3) != 0) return -1;
    memcpy(m[0], x->me, 64);
    memcpy(m[1], g_peer[3].fp, 64);
    memcpy(m[2], g_peer[0].fp, 64);
    if (w_set(w, 2 * E_LEN, m, 3) != 0) return -1;
    return 0;
}

static void peers_reset(void) {
    static const char L[NPEER] = { 'A', 'B', 'C', 'D' };
    static const char hexd[] = "0123456789abcdef";
    for (int i = 0; i < NPEER; i++) {
        wpeer_t *p = &g_peer[i];
        memset(p, 0, sizeof(*p));
        p->label = L[i];
        fill(p->fp, 64, (uint8_t)(0x60 + 0x13 * i));
        for (int j = 0; j < 32; j++) {
            p->id[2 * j] = hexd[p->fp[j] >> 4];
            p->id[2 * j + 1] = hexd[p->fp[j] & 15];
        }
        p->id[64] = '\0';
        p->connected = 1;
        p->mode = M_GOOD;
    }
}

/* one step of the scenario: 250 ms pass, the tick, the replies delivered
 * (each may send the next request) — at most `max_deliver` of them */
static void step(world_t *x, int max_deliver) {
    int delivered = 0;
    g_now_ns += 250 * 1000000LL;
    nodus_witness_sthold_tick(x->w);
    while (g_n_reply > 0 && delivered < max_deliver) {
        reply_t r = g_reply[0];
        wpeer_t *p = NULL;
        memmove(&g_reply[0], &g_reply[1], (g_n_reply - 1) * sizeof(g_reply[0]));
        g_n_reply--;
        for (int i = 0; i < NPEER; i++)
            if (g_peer[i].label == r.peer) p = &g_peer[i];
        if (p && p->connected)
            (void)nodus_witness_sthold_on_msg(x->w, p->id, p->fp, r.msg, r.len);
        free(r.msg);
        delivered++;
    }
}

/* the partial / published file of segment 1: size and SHA3-512 */
static void file_line(world_t *x, const char *tag) {
    char path[600];
    FILE *f;
    uint8_t *b;
    long n;
    uint8_t h[64];
    char hex[33];
    snprintf(path, sizeof(path), "%s/seg-1.dat.tmp", x->dir);
    f = fopen(path, "rb");
    if (!f) { trace_add("S%d FILE %s none", g_scn, tag); return; }
    fseek(f, 0, SEEK_END);
    n = ftell(f);
    fseek(f, 0, SEEK_SET);
    b = malloc(n > 0 ? (size_t)n : 1);
    if (!b || (n > 0 && fread(b, 1, (size_t)n, f) != (size_t)n)) {
        free(b);
        fclose(f);
        return;
    }
    fclose(f);
    if (qgp_sha3_512(b, (size_t)n, h) != 0) memset(h, 0, 64);
    free(b);
    for (int i = 0; i < 16; i++) snprintf(hex + 2 * i, 3, "%02x", h[i]);
    trace_add("S%d FILE %s bytes=%ld sha3=%s", g_scn, tag, n, hex);
}

static long file_bytes(world_t *x) {
    char path[600];
    struct stat st;
    snprintf(path, sizeof(path), "%s/seg-1.dat.tmp", x->dir);
    return stat(path, &st) == 0 ? (long)st.st_size : -1;
}

/* the sends of scenario g_scn, in the order of the trace: (label, h) */
typedef struct { char peer; uint64_t h; int64_t ms; } send_rec_t;

static size_t sends_of(const char *tr, int scn, send_rec_t *out, size_t cap) {
    size_t n = 0;
    char tag[16];
    const char *p = tr;
    snprintf(tag, sizeof(tag), "S%d ", scn);
    while (p && *p) {
        const char *nl = strchr(p, '\n');
        size_t ll = nl ? (size_t)(nl - p) : strlen(p);
        char line[256];
        if (ll >= sizeof(line)) ll = sizeof(line) - 1;
        memcpy(line, p, ll);
        line[ll] = '\0';
        if (strncmp(line, tag, strlen(tag)) == 0) {
            int64_t ms = 0;
            char lab = 0;
            unsigned long long hh = 0;
            if (sscanf(line + strlen(tag), "%" SCNd64 " SEND %c k=%*u h=%llu", &ms,
                       &lab, &hh) == 3 && n < cap) {
                out[n].peer = lab;
                out[n].h = hh;
                out[n].ms = ms;
                n++;
            }
        }
        p = nl ? nl + 1 : NULL;
    }
    return n;
}

static void scn_begin(int n, const char *name, world_t *x) {
    g_scn = n;
    g_sends = 0;
    g_fail_pwrite = 0;
    g_now_ns = 1000LL * 1000000000LL;
    g_t0_ns = g_now_ns;
    trace_add("== S%d %s", n, name);
    (void)x;
}

/* ══ the scenarios ════════════════════════════════════════════════════════ */

/* The label of the first candidate: the first SEND of the scenario. */
static char first_peer(int scn) {
    send_rec_t r[4];
    return sends_of(g_trace, scn, r, 4) ? r[0].peer : '?';
}

static int s_good(world_t *x) {
    send_rec_t r[64];
    size_t n;
    peers_reset();
    CHECK(world_open(x, "s1") == 0, "world");
    scn_begin(1, "good", x);
    for (int i = 0; i < 12; i++) step(x, 4);
    n = sends_of(g_trace, 1, r, 64);
    CHECK(n >= 8, "a good peer: the requests follow each other");
    for (size_t i = 1; i < n; i++)
        CHECK(r[i].peer == r[0].peer, "the same peer for every request");
    CHECK(r[1].h == r[0].h + 1, "heights ascend by one (one-part blocks)");
    CHECK(file_bytes(x) > (long)NODUS_SEG_DATA_HDR_LEN, "pieces were written");
    file_line(x, "end");
    return 0;
}

/* The FIRST request of the scenario is answered as `m` says (whoever gets it:
 * the first candidate), every later one honestly. */
static int s_bad_first(world_t *x, int scn, const char *name, pmode_t m,
                       const char *dirname) {
    send_rec_t r[64];
    size_t n;
    peers_reset();
    CHECK(world_open(x, dirname) == 0, "world");
    scn_begin(scn, name, x);
    g_first_mode = m;
    for (int i = 0; i < (m == M_SILENT ? 70 : 12); i++) step(x, 4);
    g_first_mode = M_GOOD;
    n = sends_of(g_trace, scn, r, 64);
    CHECK(n >= 6, "the fetch went on");
    CHECK(r[1].peer != r[0].peer, "the second request goes to another peer");
    CHECK(r[1].h == r[0].h, "the same height is asked again");
    CHECK(r[2].peer == r[1].peer && r[2].h == r[1].h + 1,
          "and the fetch goes on with that peer");
    if (m == M_SILENT) {
        CHECK(r[1].ms - r[0].ms >= NODUS_STFETCH_TIMEOUT_MS,
              "no time-out before 10 s");
        CHECK(r[1].ms - r[0].ms <= NODUS_STFETCH_TIMEOUT_MS + 1000,
              "the time-out is not late");
    }
    CHECK(file_bytes(x) > (long)NODUS_SEG_DATA_HDR_LEN, "pieces were written");
    file_line(x, "end");
    return 0;
}

static int s_goneaway(world_t *x) {
    send_rec_t r[64];
    size_t n, at;
    char first;
    peers_reset();
    CHECK(world_open(x, "s6") == 0, "world");
    scn_begin(6, "goneaway", x);
    step(x, 0);
    first = first_peer(6);
    for (int i = 0; i < NPEER; i++)
        if (g_peer[i].label == first) {
            g_peer[i].limited = 1;           /* three more good answers, then */
            g_peer[i].good_left = 3;         /* silence                       */
            g_peer[i].then = M_SILENT;
        }
    /* the first request's reply is already queued (good); deliver it and the
     * next ones: the fifth request is outstanding and never answered, and
     * the peer disconnects */
    for (int i = 0; i < 12; i++) step(x, 1);
    for (int i = 0; i < NPEER; i++)
        if (g_peer[i].label == first) g_peer[i].connected = 0;
    for (int i = 0; i < 80; i++) step(x, 4);
    n = sends_of(g_trace, 6, r, 64);
    at = 0;
    while (at < n && r[at].peer == first) at++;
    CHECK(at >= 3 && at < n, "after the disconnect the requests go elsewhere");
    CHECK(r[at].ms - r[at - 1].ms >= NODUS_STFETCH_TIMEOUT_MS,
          "the lost request waits its time-out first");
    file_line(x, "end");
    return 0;
}

static int s_noround(world_t *x) {
    send_rec_t r[64];
    size_t n;
    peers_reset();
    for (int i = 0; i < NPEER; i++) g_peer[i].mode = M_REFUSE;
    CHECK(world_open(x, "s7") == 0, "world");
    scn_begin(7, "noround", x);
    for (int i = 0; i < 400; i++) step(x, 4);
    n = sends_of(g_trace, 7, r, 64);
    CHECK(n >= 8, "two rounds were made");
    /* one request per peer in a round (4 peers): the wait between rounds */
    CHECK(r[4].ms - r[3].ms >= NODUS_STFETCH_RETRY_MS,
          "a round without progress waits NODUS_STFETCH_RETRY_MS");
    CHECK(r[4].h == r[0].h, "the second round asks the same height");
    return 0;
}

static int s_round2(world_t *x) {
    send_rec_t r[96];
    size_t n;
    peers_reset();
    CHECK(world_open(x, "s8") == 0, "world");
    scn_begin(8, "round2", x);
    step(x, 0);
    {
        const char first = first_peer(8);
        for (int i = 0; i < NPEER; i++)
            if (g_peer[i].label == first) {
                g_peer[i].limited = 1;           /* good 3 times, then refuses */
                g_peer[i].good_left = 3;
                g_peer[i].then = M_REFUSE;
            }
        for (int i = 0; i < NPEER; i++)
            if (g_peer[i].label != first) g_peer[i].mode = M_REFUSE;
    }
    for (int i = 0; i < 500; i++) step(x, 4);
    n = sends_of(g_trace, 8, r, 96);
    CHECK(n >= 12, "enough requests to see the rounds");
    file_line(x, "end");
    return 0;
}

static int s_localfault(world_t *x) {
    send_rec_t r[64];
    size_t n, at = 0;
    peers_reset();
    CHECK(world_open(x, "s9") == 0, "world");
    scn_begin(9, "localfault", x);
    for (int i = 0; i < 4; i++) step(x, 1);
    g_fail_pwrite = 1;                            /* the next write fails */
    for (int i = 0; i < 4; i++) step(x, 1);
    CHECK(g_fail_pwrite == 0, "the write failure was reached");
    for (int i = 0; i < 200; i++) step(x, 4);
    n = sends_of(g_trace, 9, r, 64);
    CHECK(n >= 8, "the fetch resumed");
    /* the request after the fault is for the same height, from the same
     * peer, and not before NODUS_STFETCH_RETRY_MS */
    for (size_t i = 1; i < n; i++)
        if (r[i].ms - r[i - 1].ms >= NODUS_STFETCH_RETRY_MS) { at = i; break; }
    CHECK(at > 0, "a retry wait followed the fault");
    CHECK(r[at].peer == r[at - 1].peer && r[at].h == r[at - 1].h,
          "a local fault does not rotate: same peer, same height");
    file_line(x, "end");
    return 0;
}

/* ── a complete file of another chain ─────────────────────────────────────── */

static void be32(uint8_t *p, uint32_t v) {
    for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (24 - 8 * i));
}

static void be64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (56 - 8 * i));
}

static int put_file(const char *dir, const char *name, const uint8_t *b, size_t n) {
    char path[600];
    FILE *f;
    int ok;
    snprintf(path, sizeof(path), "%s/%s", dir, name);
    f = fopen(path, "wb");
    ok = f && fwrite(b, 1, n, f) == n;
    if (f && fclose(f) != 0) ok = 0;
    return ok ? 0 : -1;
}

/* Segment 1 as nodus_seg_held accepts it: the three files agree with each
 * other. Every index entry names the one record there is, that of the LAST
 * height, whose header names g_v2[1] as that height's block. */
static int foreign_segment(const char *dir) {
    const uint64_t last = NODUS_SEG_COUNT;
    const size_t tail = 28u + (size_t)NODUS_SEG_COUNT * NODUS_SEG_INDEX_ENTRY_LEN;
    uint8_t dat[NODUS_SEG_DATA_HDR_LEN + 12 + NODUS_SEG_HEADER_MAX + 64];
    uint8_t ok[NODUS_SEG_DONE_LEN];
    uint8_t *idx = calloc(1, NODUS_SEG_INDEX_LEN);
    size_t n = 0, commit_off, valset_off;
    int ret = -1;
    if (!idx) return -1;
    memset(dat, 0, sizeof(dat));
    memcpy(dat, NODUS_SEG_FILE_TAG, strlen(NODUS_SEG_FILE_TAG));
    be64(dat + 16, 1);
    be32(dat + 24, NODUS_SEG_COUNT);
    n = NODUS_SEG_DATA_HDR_LEN;
    be64(dat + n, last);
    be32(dat + n + 8, (uint32_t)g_hdr_len[2]);
    memcpy(dat + n + 12, g_hdr[2], g_hdr_len[2]);
    n += 12 + g_hdr_len[2];
    be32(dat + n, 1);                                    /* one part, 8 bytes */
    be32(dat + n + 4, 8);
    n += 16;
    be32(dat + n, 8);                                    /* the commit, 8     */
    commit_off = n + 4;
    be32(dat + commit_off + 8, 8);                       /* the set, 8        */
    valset_off = commit_off + 12;
    n = valset_off + 8;

    memcpy(idx, NODUS_SEG_INDEX_TAG, strlen(NODUS_SEG_INDEX_TAG));
    be64(idx + 16, 1);
    be32(idx + 24, NODUS_SEG_COUNT);
    for (size_t i = 0; i < NODUS_SEG_COUNT; i++) {
        be64(idx + 28 + i * NODUS_SEG_INDEX_ENTRY_LEN, NODUS_SEG_DATA_HDR_LEN);
        be32(idx + 28 + i * NODUS_SEG_INDEX_ENTRY_LEN + 8, 1);
    }
    be64(idx + tail, commit_off);
    be32(idx + tail + 8, 8);
    be64(idx + tail + 12, valset_off);
    be32(idx + tail + 20, 8);
    be64(idx + tail + 24, n);

    memset(ok, 0, sizeof(ok));
    memcpy(ok, NODUS_SEG_DONE_TAG, strlen(NODUS_SEG_DONE_TAG));
    be64(ok + 16, 1);
    be64(ok + 24, n);
    be64(ok + 32, NODUS_SEG_INDEX_LEN);
    ok[40] = NODUS_SEG_FLAG_SIGS;
    if (qgp_sha3_512(idx, NODUS_SEG_INDEX_LEN, ok + 41) == 0 &&
        put_file(dir, "seg-1.dat", dat, n) == 0 &&
        put_file(dir, "seg-1.idx", idx, NODUS_SEG_INDEX_LEN) == 0 &&
        put_file(dir, "seg-1.ok", ok, sizeof(ok)) == 0)
        ret = 0;
    free(idx);
    return ret;
}

static int s_otherchain(world_t *x) {
    const uint64_t last = NODUS_SEG_COUNT;
    send_rec_t r[64];
    size_t n;

    /* the ledger names the file's last block: it is this chain's, held */
    peers_reset();
    CHECK(world_open(x, "s10") == 0, "world");
    CHECK(mkdir(x->dir, 0700) == 0 && foreign_segment(x->dir) == 0, "the file");
    CHECK(nodus_seg_held(x->dir, 1) == 1, "the three files agree with each other");
    CHECK(nodus_witness_sthold_held(x->w, x->dir, 1) == -1,
          "no row at the last height: no answer");
    CHECK(w_exec(x->w, "INSERT INTO v2_blocks VALUES (?1, ?2)", last, g_v2[1], 64,
                 0) == 0, "the ledger's row");
    CHECK(nodus_witness_sthold_held(x->w, x->dir, 1) == 1, "this chain's: held");
    scn_begin(10, "samechain", x);
    for (int i = 0; i < 12; i++) step(x, 4);
    CHECK(sends_of(g_trace, 10, r, 64) == 0 && nodus_seg_held(x->dir, 1) == 1,
          "nothing is fetched, the file stays");
    world_free(x);

    /* another block at that height: another chain's file */
    peers_reset();
    CHECK(world_open(x, "s11") == 0, "world");
    CHECK(mkdir(x->dir, 0700) == 0 && foreign_segment(x->dir) == 0, "the file");
    CHECK(w_exec(x->w, "INSERT INTO v2_blocks VALUES (?1, ?2)", last, g_v2[2], 64,
                 0) == 0, "the ledger's row");
    CHECK(nodus_seg_held(x->dir, 1) == 1 &&
          nodus_witness_sthold_held(x->w, x->dir, 1) == 0,
          "complete in itself, and not held for this chain");
    scn_begin(11, "otherchain", x);
    for (int i = 0; i < 12; i++) step(x, 4);
    n = sends_of(g_trace, 11, r, 64);
    CHECK(n >= 6 && r[0].h == 1, "the segment is fetched from its first height");
    CHECK(nodus_seg_held(x->dir, 1) == 0, "the foreign file is no longer published");
    CHECK(file_bytes(x) > (long)NODUS_SEG_DATA_HDR_LEN, "pieces were written");
    world_free(x);
    return 0;
}

/* ══ main ═════════════════════════════════════════════════════════════════ */

int main(void) {
    const char *tmp = getenv("TMPDIR");
    const char *out_path = getenv("HOLDER_TRACE_OUT");
    world_t x;
    int rc = 0;
    uint8_t h[64];
    char hex[129];

    snprintf(g_root, sizeof(g_root), "%s/test_holder_trace.XXXXXX",
             (tmp && tmp[0]) ? tmp : "/tmp");
    if (!mkdtemp(g_root)) {
        perror("mkdtemp");
        return 1;
    }
    if (fixture_build() != 0) {
        fprintf(stderr, "fixture failed\n");
        rm_flat(g_root);
        return 1;
    }
    memset(&x, 0, sizeof(x));
    {
        struct { const char *name; int (*fn)(world_t *); } c[] = {
            { "good", s_good }, { "noround", s_noround },
            { "round2", s_round2 }, { "goneaway", s_goneaway },
            { "localfault", s_localfault },
        };
        for (size_t i = 0; rc == 0 && i < sizeof(c) / sizeof(c[0]); i++) {
            rc = c[i].fn(&x);
            printf("%-12s %s\n", c[i].name, rc ? "FAIL" : "ok");
            world_free(&x);
        }
        if (rc == 0) {
            static const struct { int scn; const char *name; pmode_t m;
                                  const char *dir; } bad[] = {
                { 2, "refusal", M_REFUSE, "s2" },
                { 3, "shape", M_SHAPE, "s3" },
                { 4, "badpiece", M_BADPIECE, "s4" },
                { 5, "silence", M_SILENT, "s5" },
            };
            for (size_t i = 0; rc == 0 && i < sizeof(bad) / sizeof(bad[0]); i++) {
                rc = s_bad_first(&x, bad[i].scn, bad[i].name, bad[i].m,
                                 bad[i].dir);
                printf("%-12s %s\n", bad[i].name, rc ? "FAIL" : "ok");
                world_free(&x);
            }
        }
    }

    /* the trace, its hash, the comparison with the constant */
    if (g_trace && qgp_sha3_512((const uint8_t *)g_trace, g_trace_len, h) == 0) {
        for (int i = 0; i < 64; i++) snprintf(hex + 2 * i, 3, "%02x", h[i]);
        for (const char *p = g_trace; *p;) {
            const char *nl = strchr(p, '\n');
            printf("TRACE %.*s\n", (int)(nl ? nl - p : (long)strlen(p)), p);
            p = nl ? nl + 1 : p + strlen(p);
        }
        printf("TRACE-HASH %s\n", hex);
        if (out_path) {
            FILE *f = fopen(out_path, "wb");
            if (f) {
                fwrite(g_trace, 1, g_trace_len, f);
                fclose(f);
            }
        }
        if (rc == 0) {
            if (strlen(EXPECTED_TRACE_HASH) == 0) {
                fprintf(stderr, "EXPECTED_TRACE_HASH is empty: the test fails "
                        "until main fills it with the hash of the OLD "
                        "holder's trace (TRACE-HASH above)\n");
                rc = 1;
            } else if (strcmp(EXPECTED_TRACE_HASH, hex) != 0) {
                fprintf(stderr, "the trace differs from the recorded one: "
                        "expected %s\n", EXPECTED_TRACE_HASH);
                rc = 1;
            } else {
                g_checks++;
            }
        }
    } else {
        rc = 1;
    }
    if (rc == 0) {
        rc = s_otherchain(&x);
        printf("%-12s %s\n", "otherchain", rc ? "FAIL" : "ok");
        world_free(&x);
    }
    free(g_trace);
    rm_flat(g_root);
    printf("%d checks, %s\n", g_checks, rc ? "FAILED" : "all passed");
    return rc;
}
