/**
 * @file nodus/tests/test_light_storage_files.c
 * @brief Light storage node, package 7, step 2, part 2a: the fetch of the
 *        ASSIGNED FILES (tools/nodus_light_storage_files.c, driven by the host
 *        object tools/nodus_light_storage_host.c) on REAL 4004 hosts over
 *        loopback and REAL segment files; plan docs/plans/approved/2026-12-23-
 *        light-storage-node.md 5.4, 5.9, 5.10, 6.1 table 6, 6.4, section 10 T7,
 *        T8, T13.
 *
 * ── THE WORLD ───────────────────────────────────────────────────────────
 *  Two light storage nodes A (127.0.0.2) and B (127.0.0.3), each a REAL nlsh_t
 *  with its own hub, storage.db, segment directory and a hand-built context
 *  (the test is the chain thread: it serves the hash lists through the REAL
 *  nlsc_serve_requests with scripted nodes), and one raw member R (127.0.0.4)
 *  that asks for files and probes. Real ML-DSA-87 / ML-KEM-1024 keys, real
 *  worker threads, production filters (allow_duplicate_ip off), only
 *  addr_book_strict off, PEX period one hour (no host dials by PEX: a
 *  connection to a holder exists only because the adapter dialled it or the
 *  test did).
 *  The chain is the fixture of ls_segment_fixture.h: segments 1 and 2 (1 to 9
 *  at epoch length 15) of P
 *  blocks (P = 24 E: 17 280 in production, 360 at E = 15), written by a full
 *  node's own export; B holds whole files, A holds the first P - 6 heights of
 *  one (a resumable .dat.tmp) so that a fetch needs 6 heights, the set and the
 *  commit: 8 to 14 requests, each about 0.3 s (the flush throttle is 100 ms
 *  each way).
 *
 * ── THE CASES (each: what it proves; break; how it can pass falsely) ────
 *  fetch    A fetches segment 2 from B over 0x73: B is NOT connected and its
 *           signed record is in A's book, so the adapter dials it; node 0's
 *           hash list is wrong, node 1's right (the chain side counts node 0
 *           wrong and asks node 1); the file is complete, its three files
 *           equal B's, storage.db has the row with Root(2), `status` counts it
 *           ("1 of N"), A asked exactly as many pieces as B answered; and it is
 *           then SERVED: a real 0x73 piece and a real 0x72 sample (R asks A)
 *           are byte-equal with the full node's nodus_stfetch_answer_build /
 *           nodus_stprobe_answer_build over the fixture's block store.
 *           Break: nodus_light_storage_files.c finish_build: skip
 *           nodus_sdb_put_file (nothing is served: the case fails at the
 *           piece); chain.c serve_hash_lists: drop the `memcmp(calc, root...)`
 *           test (the wrong list of node 0 reaches the host, which refuses it
 *           and starts again: the case then fails at its hash-list count).
 *           Falsely: a connection made another way (PEX has a one-hour period;
 *           A's host holds no dial list).
 *  mutual   A holds segment 2 and fetches 1, B holds segment 1 and fetches 2,
 *           at once, each from the other over ONE connection: both finish in
 *           less than NODUS_STFETCH_RETRY_MS (30 s), nobody's request was
 *           turned away (requests_refused 0). Then the channel itself: behind
 *           one waiting message a second finds a place, a third does not.
 *           Break: k_d73 send_queue_capacity 2 -> 1 in nodus_light_storage_
 *           host.c (a request that meets an answer just queued is turned away,
 *           the client rotates and waits 30 s). Falsely: the clock part alone
 *           holds with capacity 1 on a machine where no request meets an
 *           answer; the channel part is what decides.
 *  busy     R asks A for a piece while two large messages of A to R fill A's
 *           queue: the request is kept and answered when they have left, with
 *           the right piece. Break: nodus_light_storage_host.c r_recv_73:
 *           `p->pend73 = 0` instead of 1 (no answer comes). Falsely: a machine
 *           that sends 1.2 MB before it reads the request; the statistics show
 *           that (files_pending_served would not rise, the case fails).
 *  copied   A holds segment 2 as a copied-in file (no row in storage.db, as
 *           after a lost database): R asks for a piece and for a sample: not
 *           served (NOT_HELD) before the check, nothing read from the disk; the
 *           check (the resume scan) runs, NO piece is asked for, the row is
 *           written, then both are served. A copy with ONE CHANGED BYTE is never
 *           served as it is, and is rebuilt: the damaged records are cut and
 *           fetched again from B, the result equals B's file. Break: nodus_seg_
 *           file_use returning USE for a held file (it is served unchecked);
 *           nodus_light_storage_host.c file_trusted returning 1.
 *  restart  A is freed in the middle of a build and made again over the same
 *           directory and database: the second run asks only for what was not
 *           yet written (not more than the missing pieces minus what the first
 *           run asked, plus one in flight). Break: nlsf_close_build calling
 *           nodus_seg_build_discard instead of nodus_seg_build_free.
 *  leave    k leaves the hold list while its build is open: closed first (no
 *           open build is reported); a newer verified header between the
 *           publication and the deletion deletes nothing; then the partial file
 *           of the closed build is deleted, one of the newest seven periods is
 *           not. The complete file of the other k, not assigned any more
 *           either, goes only when 7 newer complete files are on the disk: at
 *           epoch length 15 they are (segments 3 to 9), so it goes and they
 *           stay; at the production length it is the only one, so it stays.
 *           Break: nlsf_set_context without its close; nls_next_delete's height
 *           test; in nodus_light_storage_host.c delete_partials drop
 *           NODUS_SEG_F_DAT_TMP, or its test of the newest seven periods.
 *  claimed  the fresh-block module claims k in the middle of its fetch: the
 *           build is closed, nothing more is written into the partial file and
 *           nothing asked; when the claim ends the fetch goes on. A claimed
 *           segment that is the first of the list does not hold up the next
 *           one. Break: the claim test of nlsf_poll; the one of start_next (the
 *           claimed one is taken up and closed on every pass, the next one
 *           never starts). Falsely: the claim row is a variable of the test, not
 *           the fresh-block module (test_light_storage_join has the real one).
 *  released a RELEASED node that is in set(H - E) only serves its hold list for
 *           this epoch (a real piece from a real file) and, in the next one,
 *           when it is in neither set, answers nothing. Break: nlsh_decide
 *           `c.files = 1` on the RELEASED_PREV row.
 *  writeerr a segment directory that cannot be written (a directory where the
 *           temporary file must be): building stops, the hub's disk error is
 *           visible in the caps, the complete segment is still served, the next
 *           context tries again (the build opens). When the error comes back
 *           with every context (a full disk), a half file that is not assigned
 *           any more is deleted all the same. Break: nodus_light_storage_
 *           host.c nlsh_poll: drop `nlsf_clear_error`; or `h->disk_error = 0`
 *           after nlsh_decide instead of before it (nothing is ever deleted).
 *
 * ── PARAMETERS ──────────────────────────────────────────────────────────
 *  E = DNAC_EPOCH_LENGTH of the build (P = 24 E). Hosts on 127.0.0.2 .. .4,
 *  kernel-chosen ports. Waits are bounded by a condition and the clock (a
 *  message costs the flush throttle). The fixture builds 2 P + 1 blocks: the
 *  case run time is that, plus the pieces. Release or ASan/UBSan builds; the
 *  ThreadSanitizer build (NODUS_LS_TSAN) runs the same cases.
 *
 * ── LEAVES BEHIND ───────────────────────────────────────────────────────
 *  A mkdtemp directory under $TMPDIR (host address books, storage.db files,
 *  segment directories), removed at the end.
 *
 * ── HOW IT CAN PASS FALSELY ─────────────────────────────────────────────
 *  The contexts are built by hand, not by nodus_sa_build (T3 covers that). The
 *  hash-list service is real, its nodes are scripted. Loopback hides NAT. The
 *  fixture's chain has blocks of 120 to 170 bytes and every thousandth of 70 KB.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "nodus_light_storage_host.h"
#include "ls_segment_fixture.h"

#include "crypto/nodus_sign.h"
#include "crypto/enc/qgp_mlkem.h"
#include "dnac/cmt_p2p_addrbook.h"
#include "dnac/cmt_p2p_pex.h"
#include "storage/nodus_fs.h"

#include <dirent.h>
#include <errno.h>
#include <stdbool.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define E_LEN ((uint64_t)DNAC_EPOCH_LENGTH)
#define P_LEN LSFX_P
#define PROBE_GAP_MS ((int)(NLSH_PROBE_GAP_NS / 1000000LL) + 150)
#define MISSING 6u                   /* heights A has not got of a partial file */

static int g_checks;
static char g_ctx[160] = "(setup)";
static char g_dir[300];
static int g_dirs;
static lsfx_t FX;
static uint64_t g_wall = 500;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "CHECK failed at %s:%d: %s [%s]\n", __FILE__, __LINE__, \
                (msg), g_ctx); \
        return 1; \
    } \
    g_checks++; \
} while (0)

static int64_t now_ms(void) { return nodus_p2p_mono_ns(NULL) / 1000000; }

/* ── identities, nodes ───────────────────────────────────────────────── */

static int ident_make(nodus_identity_t *id, uint8_t dsa_seed, uint8_t kem_coin) {
    uint8_t seed[32];
    uint8_t coins[QGP_MLKEM1024_COINS_BYTES];
    memset(id, 0, sizeof(*id));
    memset(seed, dsa_seed, sizeof(seed));
    if (qgp_dsa87_keypair_derand(id->pk.bytes, id->sk.bytes, seed) != 0 ||
        qgp_sha3_512(id->pk.bytes, NODUS_PK_BYTES, id->node_id.bytes) != 0)
        return -1;
    memset(coins, kem_coin, sizeof(coins));
    if (qgp_mlkem1024_keypair_derand(id->mlkem_pk, id->mlkem_sk, coins) != 0)
        return -1;
    id->has_mlkem = true;
    return 0;
}

enum { IA = 0, IB = 1, IR = 2 };       /* the three members of every set        */

typedef struct {
    int               idx;
    char              ip[16];
    nodus_identity_t  id;
    char              sid[CMT_P2P_ID_CAP];
    uint8_t           fp[64];
    cmt_p2p_ip_t      ipb;
    char              dir[320], seg[360];
    nls_t            *hub;
    nlsc_t           *ch;
    nlsc_io_t         io;
    int               chain_on;          /* the test serves the hash lists    */
    int               bad_first;         /* node 0 sends a wrong list         */
    unsigned          hl_calls[2];
    nlsh_db_t        *db;
    nlsh_t           *L;
    uint64_t          h;                 /* proof height of the next context  */
    int               built;
} node_t;

static node_t N[2];
static uint8_t g_set_hash[64];
static uint8_t g_fp_sorted[3][64];

static int fp_cmp(const void *a, const void *b) { return memcmp(a, b, 64); }

static int64_t emb_mono(void *u) { (void)u; return nodus_p2p_mono_ns(NULL); }
static uint64_t emb_wall(void *u) { (void)u; return g_wall; }
static uint64_t emb_pin_gen(void *u) { (void)u; return 1; }
static int emb_pin_get(void *u, nlsh_pinned_t **out, size_t *n) {
    (void)u;
    *out = calloc(1, sizeof(**out));
    *n = 0;
    return *out ? 0 : -1;
}

/* the scripted nodes of the chain side: the list of segment k from node 0 or
 * node 1; node 0's is wrong when bad_first (one hash changed) */
static size_t io_node_count(void *u) { (void)u; return 2; }
static nlsc_reply_t io_hash_list(void *u, size_t node, uint64_t k,
                                 uint8_t **bytes, size_t *len) {
    node_t *n = u;
    const size_t L = (size_t)P_LEN * 64u;
    uint8_t *b;
    if (node < 2) n->hl_calls[node]++;
    if (k < 1 || k > FX.nseg) return NLSC_R_BAD;
    b = malloc(L);
    if (!b) return NLSC_R_SILENT;
    memcpy(b, lsfx_list(&FX, k), L);
    if (n->bad_first && node == 0) b[L / 2] ^= 1;
    *bytes = b;
    *len = L;
    return NLSC_R_OK;
}

static int node_make(node_t *n, int idx) {
    nlsc_cfg_t cc;
    nodus_sdb_t *sdb = NULL;
    char path[420];
    memset(n, 0, sizeof(*n));
    n->idx = idx;
    snprintf(n->ip, sizeof(n->ip), "127.0.0.%c", (char)('2' + (idx & 1)));
    snprintf(n->dir, sizeof(n->dir), "%s/N%d", g_dir, g_dirs++);
    snprintf(n->seg, sizeof(n->seg), "%s/seg", n->dir);
    if (mkdir(n->dir, 0700) != 0 || mkdir(n->seg, 0700) != 0) return -1;
    if (ident_make(&n->id, (uint8_t)(0x71 + idx), (uint8_t)(0xc1 + idx)) != 0 ||
        cmt_p2p_pubkey_to_id(n->id.pk.bytes, n->sid) != CMT_OK ||
        !cmt_p2p_ip_parse(n->ip, strlen(n->ip), &n->ipb))
        return -1;
    memcpy(n->fp, n->id.node_id.bytes, 64);
    n->hub = nls_new();
    if (!n->hub) return -1;
    {
        nls_status_t ns;
        memset(&ns, 0, sizeof(ns));
        ns.state = NLS_ST_ACTIVE;
        nls_status_update(n->hub, &ns);
    }
    memset(&cc, 0, sizeof(cc));
    memcpy(cc.me, n->fp, 64);
    n->ch = nlsc_new(&cc);
    if (!n->ch) return -1;
    n->io.user = n;
    n->io.node_count = io_node_count;
    n->io.hash_list = io_hash_list;
    snprintf(path, sizeof(path), "%s/storage.db", n->dir);
    if (nodus_sdb_open(path, LSFX_CHAIN, &sdb) != NODUS_SDB_CREATED) return -1;
    n->db = nlsh_db_new(sdb, 1);
    if (!n->db) return -1;
    n->h = 40 * E_LEN + 5;
    n->built = 1;
    return 0;
}

/* the chain side's work for one node: the hash-list requests */
static void chain_pump(node_t *n) {
    if (n->chain_on) (void)nlsc_serve_requests(n->ch, &n->io, n->hub);
}

/* ── the raw member R: asks for pieces and probes ────────────────────── */

typedef struct { uint8_t ch; size_t len; uint8_t *buf; } rmsg_t;

typedef struct {
    nodus_p2p_host_t   h;
    nodus_identity_t   id;
    char               sid[CMT_P2P_ID_CAP];
    uint8_t            fp[64];
    char               dir[320];
    uint16_t           port;
    int                built;
    rmsg_t             q[8];
    int                nq;
    cmt_p2p_ch_desc_t  desc[3];
    uint8_t            chans[3];
} raw_t;
static raw_t R;

static void raw_recv(void *ctx, cmt_p2p_peer_t *src, uint8_t ch_id,
                     const uint8_t *msg, size_t len) {
    raw_t *r = ctx;
    (void)src;
    if (r->nq < 8) {
        r->q[r->nq].buf = malloc(len ? len : 1);
        if (!r->q[r->nq].buf) return;
        memcpy(r->q[r->nq].buf, msg, len);
        r->q[r->nq].ch = ch_id;
        r->q[r->nq].len = len;
        r->nq++;
    }
}
static bool raw_pubkey(void *ctx, const char *id, uint8_t pk[QGP_DSA87_PUBLICKEYBYTES]) {
    (void)ctx;
    if (R.sid[0] && strcmp(R.sid, id) == 0) {
        memcpy(pk, R.id.pk.bytes, QGP_DSA87_PUBLICKEYBYTES);
        return true;
    }
    for (int i = 0; i < 2; i++)
        if (N[i].built && strcmp(N[i].sid, id) == 0) {
            memcpy(pk, N[i].id.pk.bytes, QGP_DSA87_PUBLICKEYBYTES);
            return true;
        }
    return false;
}
static const cmt_p2p_ch_desc_t *raw_chan(void *ctx, int *n) {
    *n = 3;
    return ((raw_t *)ctx)->desc;
}
static void raw_nop_peer(void *ctx, cmt_p2p_peer_t *p) { (void)ctx; (void)p; }
static void raw_nop_rm(void *ctx, cmt_p2p_peer_t *p, int rs) {
    (void)ctx; (void)p; (void)rs;
}
static bool raw_member(void *ctx, const char *id) {
    (void)ctx;
    for (int i = 0; i < 2; i++)
        if (N[i].built && strcmp(N[i].sid, id) == 0) return true;
    return false;
}
static uint64_t raw_height(void *ctx) { (void)ctx; return 0; }

static int raw_build(void) {
    nodus_p2p_host_params_t prm;
    nodus_p2p_reach_cfg_t rc;
    nodus_p2p_config_t cfg;
    cmt_p2p_reactor_t re;
    static cmt_p2p_reactor_t re_keep;
    memset(&R, 0, sizeof(R));
    snprintf(R.dir, sizeof(R.dir), "%s/R%d", g_dir, g_dirs++);
    if (mkdir(R.dir, 0700) != 0 || ident_make(&R.id, 0x7f, 0xcf) != 0 ||
        cmt_p2p_pubkey_to_id(R.id.pk.bytes, R.sid) != CMT_OK)
        return -1;
    memcpy(R.fp, R.id.node_id.bytes, 64);
    R.chans[0] = NLSH_CH_BLOCKSYNC;
    R.chans[1] = NLSH_CH_STPROBE;
    R.chans[2] = NLSH_CH_STFETCH;
    for (int k = 0; k < 3; k++) {
        R.desc[k].id = R.chans[k];
        R.desc[k].priority = 1;
        R.desc[k].send_queue_capacity = 8;
        R.desc[k].recv_message_capacity = 1 << 20;
    }
    nodus_p2p_config_default(&cfg);
    cfg.pex = true;
    cfg.addr_book_strict = false;
    cfg.allow_duplicate_ip = false;
    cfg.max_num_outbound_peers = 30;
    memset(&re, 0, sizeof(re));
    re.name = "RAW";
    re.ctx = &R;
    re.get_channels = raw_chan;
    re.add_peer = raw_nop_peer;
    re.remove_peer = raw_nop_rm;
    re.receive = raw_recv;
    re_keep = re;
    memset(&prm, 0, sizeof(prm));
    prm.identity = &R.id;
    prm.chain_id = LSFX_CHAIN;
    prm.cfg = &cfg;
    prm.listen_ip = "127.0.0.4";
    prm.listen_port = 0;
    prm.external_ip = "";
    prm.data_path = R.dir;
    prm.seq_dir = R.dir;
    prm.open_listener = true;
    prm.reach_channel = true;
    prm.channels = R.chans;
    prm.n_channels = 3;
    prm.reactors = &re_keep;
    prm.n_reactors = 1;
    prm.policy.bonded_pubkey = raw_pubkey;
    R.built = 1;
    if (nodus_p2p_host_init(&R.h, &prm) != 0 ||
        nodus_p2p_host_set_dial_source(&R.h, "127.0.0.4") != 0)
        return -1;
    if (R.h.pex)
        cmt_p2p_pex_set_ensure_peers_period(R.h.pex, 3600LL * 1000 * 1000 * 1000);
    memset(&rc, 0, sizeof(rc));
    rc.checker = false;
    rc.policy.is_member = raw_member;
    rc.policy.height = raw_height;
    rc.epoch_len = E_LEN;
    if (nodus_p2p_reach_enable(&R.h, &rc) != 0 ||
        nodus_p2p_host_start(&R.h) != 0)
        return -1;
    R.port = nodus_p2p_host_listen_port(&R.h);
    return R.port ? 0 : -1;
}

static void raw_clear(void) {
    for (int i = 0; i < R.nq; i++) free(R.q[i].buf);
    R.nq = 0;
}

static void raw_free(void) {
    if (!R.built) return;
    raw_clear();
    nodus_p2p_host_free(&R.h);
    R.built = 0;
}

/* the first message of channel `ch`: copied out (caller frees), 1 / 0 */
static int raw_take(uint8_t ch, uint8_t **buf, size_t *len) {
    for (int i = 0; i < R.nq; i++)
        if (R.q[i].ch == ch) {
            *buf = R.q[i].buf;
            *len = R.q[i].len;
            memmove(&R.q[i], &R.q[i + 1], (size_t)(R.nq - i - 1) * sizeof(rmsg_t));
            R.nq--;
            return 1;
        }
    return 0;
}

/* ── driving ─────────────────────────────────────────────────────────── */

static void pump(int ms) {
    int64_t end = now_ms() + ms;
    do {
        for (int i = 0; i < 2; i++)
            if (N[i].built && N[i].L) {
                nlsh_poll(N[i].L, 1);
                chain_pump(&N[i]);
            }
        if (R.built) (void)nodus_p2p_host_poll(&R.h, 1);
    } while (now_ms() < end);
}

#define WAIT(cond, ms, msg) do { \
    int64_t e_ = now_ms() + (ms); \
    while (!(cond)) { \
        if (now_ms() > e_) { CHECK(0, "timeout: " msg); } \
        pump(10); \
    } \
    g_checks++; \
} while (0)

/* The same for a state that passes by ("the build is under way"): the condition
 * is looked at after EVERY pass of the two nodes. A pass sends at most one
 * request of a build, so the state between the third request and the end cannot
 * be missed; pump(10) makes many passes, and a build of a few pieces can begin
 * and end inside one of them. */
#define WAIT_EVERY_PASS(cond, ms, msg) do { \
    int64_t e_ = now_ms() + (ms); \
    while (!(cond)) { \
        if (now_ms() > e_) { CHECK(0, "timeout: " msg); } \
        pump(0); \
    } \
    g_checks++; \
} while (0)

/* ── the context ─────────────────────────────────────────────────────── */

typedef struct {
    unsigned h_mask;            /* the nodes (bit IA, IB, IR) of set(H)         */
    unsigned prev_mask;         /* the nodes of set(H - E); 0 = no such set     */
    unsigned n_seg;             /* published segments 1 .. n_seg                */
    unsigned holders[12];       /* per segment: nodes that hold it at H         */
    unsigned holders_prev[12];  /* ... at H - E                                 */
    unsigned hold[12];          /* this node's hold list (segment numbers)      */
    unsigned n_hold;
    uint64_t boundary;
} cspec_t;

static int mask_fill(nodus_sa_set_t *s, unsigned mask, uint64_t epoch_start,
                     int pos[3]) {
    size_t n = 0;
    s->epoch_start = epoch_start;
    memcpy(s->set_hash, g_set_hash, 64);
    for (int i = 0; i < 3; i++) if (mask & (1u << i)) n++;
    s->n = n;
    s->fp = calloc(n ? n : 1, 64);
    s->fail_streak = calloc(n ? n : 1, sizeof(uint32_t));
    s->grace_until = calloc(n ? n : 1, sizeof(uint64_t));
    if (!s->fp || !s->fail_streak || !s->grace_until) return -1;
    {
        size_t w = 0;
        for (int p = 0; p < 3; p++) {          /* sorted order of the fps      */
            for (int i = 0; i < 3; i++)
                if ((mask & (1u << i)) &&
                    memcmp(g_fp_sorted[p], i == IR ? R.fp : N[i].fp, 64) == 0) {
                    memcpy(s->fp[w], g_fp_sorted[p], 64);
                    pos[i] = (int)w;
                    w++;
                }
        }
    }
    return 0;
}

static const uint8_t *fp_of(int i) { return i == IR ? R.fp : N[i].fp; }
static const uint8_t *pk_of(int i) {
    return i == IR ? R.id.pk.bytes : N[i].id.pk.bytes;
}

static void seg_root(unsigned k, uint8_t out[64]) {
    if (k <= FX.nseg) {
        (void)lsfx_root(&FX, k, out);
    } else {
        uint8_t s[4] = { 'r', 'o', 'o', (uint8_t)k };
        (void)qgp_sha3_512(s, sizeof(s), out);
    }
}

static nls_ctx_t *ctx_make(node_t *n, const cspec_t *s, uint64_t h) {
    nodus_sa_ctx_t *sa = calloc(1, sizeof(*sa));
    nls_seats_t seats;
    uint8_t app[64];
    nls_ctx_t *c;
    int pos_h[3] = { -1, -1, -1 }, pos_p[3] = { -1, -1, -1 };
    uint8_t (*sf)[64];
    if (!sa) return NULL;
    sa->h = h;
    sa->epoch_length = E_LEN;
    sa->boundary = s->boundary;
    /* no row of chain setting 28: the old storage rule. A context without a
     * rule is no input at all, and nothing is deleted under it */
    (void)nodus_storage_rule_of(0, 0, &sa->rule_h);
    sa->rule_prev = sa->rule_h;
    sa->have_set_h = 1;
    if (mask_fill(&sa->set_h, s->h_mask, s->boundary, pos_h) != 0) return NULL;
    if (s->prev_mask) {
        sa->have_set_prev = 1;
        if (mask_fill(&sa->set_prev, s->prev_mask, s->boundary - E_LEN, pos_p) != 0)
            return NULL;
    }
    sa->n_seg = s->n_seg;
    sa->seg = calloc(s->n_seg ? s->n_seg : 1, sizeof(*sa->seg));
    sa->hn[0] = calloc(s->n_seg ? s->n_seg : 1, 1);
    sa->hi[0] = calloc((size_t)(s->n_seg ? s->n_seg : 1) * NODUS_SA_HOLDER_STRIDE,
                       sizeof(uint16_t));
    sa->hn[1] = calloc(s->n_seg ? s->n_seg : 1, 1);
    sa->hi[1] = calloc((size_t)(s->n_seg ? s->n_seg : 1) * NODUS_SA_HOLDER_STRIDE,
                       sizeof(uint16_t));
    sa->hold = calloc(s->n_hold ? s->n_hold : 1, sizeof(uint64_t));
    if (!sa->seg || !sa->hn[0] || !sa->hi[0] || !sa->hn[1] || !sa->hi[1] || !sa->hold)
        return NULL;
    for (unsigned k = 1; k <= s->n_seg; k++) {
        sa->seg[k - 1].k = k;
        seg_root(k, sa->seg[k - 1].root);
        sa->seg[k - 1].published_height = s->boundary - 1;
        for (int i = 0; i < 3; i++) {
            if ((s->holders[k] & (1u << i)) && pos_h[i] >= 0)
                sa->hi[0][(size_t)(k - 1) * NODUS_SA_HOLDER_STRIDE +
                          sa->hn[0][k - 1]++] = (uint16_t)pos_h[i];
            if ((s->holders_prev[k] & (1u << i)) && pos_p[i] >= 0)
                sa->hi[1][(size_t)(k - 1) * NODUS_SA_HOLDER_STRIDE +
                          sa->hn[1][k - 1]++] = (uint16_t)pos_p[i];
        }
    }
    for (unsigned i = 0; i < s->n_hold; i++) sa->hold[sa->n_hold++] = s->hold[i];
    sa->assigned = 1;
    memcpy(sa->me, n->fp, 64);
    sa->reg = calloc(3, sizeof(*sa->reg));
    sa->keys = calloc(3, sizeof(*sa->keys));
    if (!sa->reg || !sa->keys) return NULL;
    for (int i = 0; i < 3; i++) {
        nodus_sa_reg_t *g = &sa->reg[sa->n_reg++];
        memcpy(g->fp, fp_of(i), 64);
        g->state = NODUS_SA_REG_PROVEN;
        g->row.status = DNA_V2_STORAGE_ACTIVE;
        memcpy(sa->keys[sa->n_keys].fp, fp_of(i), 64);
        memcpy(sa->keys[sa->n_keys].pk, pk_of(i), NODUS_PK_BYTES);
        sa->n_keys++;
    }
    memset(&seats, 0, sizeof(seats));
    seats.known = 1;
    seats.height = s->boundary + 2;
    seats.n = 1;
    sf = calloc(1, 64);
    if (!sf) return NULL;
    memcpy(sf[0], R.fp, 64);                    /* R holds a reporter seat      */
    seats.fp = sf;
    memset(app, 0x5a, sizeof(app));
    c = nls_ctx_new(n->hub, sa, h, app, NODUS_SA_RULESET_GEN, s->boundary, E_LEN,
                    &seats, 0, NULL);
    free(sf);
    if (!c) nodus_sa_ctx_free(sa);
    return c;
}

static int publish(node_t *n, const cspec_t *s) {
    nls_ctx_t *c = ctx_make(n, s, n->h);
    if (!c) return -1;
    (void)nls_publish(n->hub, c);
    (void)nls_note_trusted(n->hub, n->h + 1);
    /* the next context is one block higher, but never out of this epoch: since
     * the decision 2026-12-25 files are served from a context only while the
     * latest verified header is in ITS epoch (a short-epoch build has only E
     * blocks of it) */
    if (n->h + 2 <= s->boundary + E_LEN) n->h++;
    return 0;
}

/* the common spec: A, B and R in set(H), `n_seg` published segments, nothing
 * held by anybody yet (a case sets holders and hold) */
static cspec_t spec_basic(void) {
    cspec_t s;
    memset(&s, 0, sizeof(s));
    s.h_mask = 7;
    s.n_seg = 2;
    s.boundary = 40 * E_LEN;
    return s;
}

/* ── starting and stopping ───────────────────────────────────────────── */

static uint64_t g_claim_k;               /* the fresh-block module claims this k */
static bool claim_row(void *ctx, uint64_t k) {
    (void)ctx;
    return g_claim_k != 0 && k == g_claim_k;
}

static int node_start(node_t *n) {
    nlsh_params_t p;
    memset(&p, 0, sizeof(p));
    p.identity = &n->id;
    p.chain_id = LSFX_CHAIN;
    p.listen_ip = n->ip;
    p.listen_port = 0;
    p.external_ip = "";
    p.data_path = n->dir;
    p.seq_dir = n->dir;
    p.seg_dir = n->seg;
    p.epoch_length = E_LEN;
    p.hub = n->hub;
    p.db = n->db;
    p.embed.mono_ns = emb_mono;
    p.embed.wall_ms = emb_wall;
    p.embed.pinned_gen = emb_pin_gen;
    p.embed.pinned_get = emb_pin_get;
    p.test_lax = true;
    p.test_dial_src = n->ip;
    p.claimed = claim_row;
    n->L = nlsh_new(&p);
    if (!n->L || nlsh_start(n->L) != 0) return -1;
    return 0;
}

static void node_stop(node_t *n) {
    if (n->L) nlsh_free(n->L);
    n->L = NULL;
}

static void node_free(node_t *n) {
    if (!n->built) return;
    node_stop(n);
    nlsc_free(n->ch);
    nlsh_db_free(n->db);
    nls_free(n->hub);
    n->built = 0;
}

static void world_free(void) {
    for (int i = 0; i < 2; i++) node_free(&N[i]);
    raw_free();
}

static int world_make(void) {
    uint8_t s[4] = { 's', 'e', 't', 1 };
    if (node_make(&N[IA], 0) != 0 || node_make(&N[IB], 1) != 0 ||
        raw_build() != 0)
        return -1;
    (void)qgp_sha3_512(s, sizeof(s), g_set_hash);
    memcpy(g_fp_sorted[0], N[IA].fp, 64);
    memcpy(g_fp_sorted[1], N[IB].fp, 64);
    memcpy(g_fp_sorted[2], R.fp, 64);
    qsort(g_fp_sorted, 3, 64, fp_cmp);
    return 0;
}

/* the signed record of node `who` in the book of `target` (what the validators
 * would give: the adapter dials from it) */
static int put_record(node_t *target, node_t *who) {
    uint8_t rec[CMT_P2P_ADDR_REC_SIZE];
    nodus_sig_t sig;
    cmt_p2p_netaddr_t src;
    memset(&src, 0, sizeof(src));
    if (cmt_p2p_netaddr_new(who->sid, &who->ipb, nlsh_port(who->L), &src) != CMT_OK)
        return -1;
    if (cmt_p2p_addr_rec_payload(LSFX_CHAIN, who->fp, &who->ipb,
                                 nlsh_port(who->L), 1, rec) != CMT_OK ||
        nodus_sign_witness_addr(&sig, rec, CMT_P2P_ADDR_REC_PAYLOAD_SIZE,
                                &who->id.sk) != 0)
        return -1;
    memcpy(rec + CMT_P2P_ADDR_REC_PAYLOAD_SIZE, sig.bytes,
           CMT_P2P_ADDR_REC_SIG_SIZE);
    return cmt_p2p_addrbook_add_signed(nlsh_host(target->L)->book, NULL, &src, rec,
                                       CMT_P2P_ADDR_REC_SIZE, NULL);
}

/* The record of `w` in the book of `t`. The book takes a record only of an
 * identity it knows (the host has read its context: one pass) and verifies the
 * signature on a worker thread, so the record is there a moment later. */
#define PUT_RECORD(t, w) do { \
    int rc_; \
    pump(1); \
    rc_ = put_record((t), (w)); \
    CHECK(rc_ == CMT_P2P_AB_OK || rc_ == CMT_P2P_AB_PENDING || \
          rc_ == CMT_P2P_AB_ERR_RECORD_NOT_NEWER /* read back from its file */, \
          "the record is taken"); \
    WAIT(cmt_p2p_addrbook_record(nlsh_host((t)->L)->book, (w)->sid, NULL) != NULL, \
         10000, "the record is in the book"); \
} while (0)

static int dial_to(nodus_p2p_host_t *from, node_t *to) {
    char a[200];
    const char *addrs[1] = { a };
    snprintf(a, sizeof(a), "%s@%s:%u", to->sid, to->ip, (unsigned)nlsh_port(to->L));
    return nodus_p2p_host_set_dial_list(from, addrs, 1);
}

/* ── files ───────────────────────────────────────────────────────────── */

static uint8_t *slurp(const char *path, size_t *len) {
    FILE *f = fopen(path, "rb");
    uint8_t *b;
    long n;
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0 || (n = ftell(f)) < 0 || fseek(f, 0, SEEK_SET) != 0) {
        fclose(f);
        return NULL;
    }
    b = malloc((size_t)n + 1);
    if (!b || fread(b, 1, (size_t)n, f) != (size_t)n) { free(b); fclose(f); return NULL; }
    fclose(f);
    *len = (size_t)n;
    return b;
}

static int files_equal_k(const char *a, const char *b, uint64_t k) {
    static const nodus_seg_file_t w[3] = { NODUS_SEG_F_DAT, NODUS_SEG_F_IDX,
                                           NODUS_SEG_F_OK };
    for (int i = 0; i < 3; i++) {
        char pa[NODUS_SEG_PATH_MAX], pb[NODUS_SEG_PATH_MAX];
        size_t la = 0, lb = 0;
        uint8_t *ba, *bb;
        int same;
        if (nodus_seg_path(a, k, w[i], pa, sizeof(pa)) != 0 ||
            nodus_seg_path(b, k, w[i], pb, sizeof(pb)) != 0)
            return 0;
        ba = slurp(pa, &la);
        bb = slurp(pb, &lb);
        same = ba && bb && la == lb && memcmp(ba, bb, la) == 0;
        free(ba);
        free(bb);
        if (!same) return 0;
    }
    return 1;
}

static int copy_file_k(const char *from, const char *to, uint64_t k) {
    static const nodus_seg_file_t w[3] = { NODUS_SEG_F_DAT, NODUS_SEG_F_IDX,
                                           NODUS_SEG_F_OK };
    for (int i = 0; i < 3; i++) {
        char pa[NODUS_SEG_PATH_MAX], pb[NODUS_SEG_PATH_MAX];
        size_t la = 0;
        uint8_t *ba;
        FILE *f;
        int ok;
        if (nodus_seg_path(from, k, w[i], pa, sizeof(pa)) != 0 ||
            nodus_seg_path(to, k, w[i], pb, sizeof(pb)) != 0)
            return -1;
        ba = slurp(pa, &la);
        if (!ba) return -1;
        f = fopen(pb, "wb");
        ok = f && fwrite(ba, 1, la, f) == la;
        if (f && fclose(f) != 0) ok = 0;
        free(ba);
        if (!ok) return -1;
    }
    return 0;
}

/* a record of storage.db: this program completed segment k with Root(k) */
static int db_record(node_t *n, uint64_t k) {
    uint8_t root[64];
    nodus_sdb_rc_t rc;
    if (lsfx_root(&FX, k, root) != 0) return -1;
    nlsh_db_lock(n->db);
    rc = nodus_sdb_put_file(nlsh_db_handle(n->db), k, root);
    nlsh_db_unlock(n->db);
    return rc == NODUS_SDB_OK ? 0 : -1;
}

static int db_has(node_t *n, uint64_t k, uint8_t root[64]) {
    nodus_sdb_rc_t rc;
    nlsh_db_lock(n->db);
    rc = nodus_sdb_get_file(nlsh_db_handle(n->db), k, root);
    nlsh_db_unlock(n->db);
    return rc == NODUS_SDB_OK;
}

/* the hash of height kP + 1 in the node's storage.db (the downloader's row) */
static int db_next_hash(node_t *n, uint64_t k) {
    const uint8_t (*row)[64] = (const uint8_t (*)[64])FX.v2[k * P_LEN + 1];
    nodus_sdb_rc_t rc;
    nlsh_db_lock(n->db);
    rc = nodus_sdb_put_hashes(nlsh_db_handle(n->db), k * P_LEN + 1, row, 1);
    nlsh_db_unlock(n->db);
    return rc == NODUS_SDB_OK ? 0 : -1;
}

/* how many requests the heights above `keep` of segment k and its two last
 * pieces take: one per part, the set and the commit */
static unsigned pieces_missing(uint64_t k, uint64_t keep) {
    unsigned n = 2;
    for (uint64_t h = (k - 1) * P_LEN + keep + 1; h <= k * P_LEN; h++)
        n += (h % 1000u == 7u) ? 2u : 1u;
    return n;
}

/* ── asking A like a member ──────────────────────────────────────────── */

static int r_connect(node_t *to) {
    return dial_to(&R.h, to);
}
static int r_connected(node_t *to) {
    return nodus_p2p_host_has_peer(&R.h, nodus_p2p_host_id(nlsh_host(to->L)));
}

/* A 0x73 request of segment k, height h, as the full node's reader answers it
 * from the fixture's block store: byte-equal. @return 0 equal / 1 other /
 * 2 refused (*why) / 3 no answer within `wait_ms` */
static int r_ask_piece(node_t *to, uint64_t k, uint64_t h, nodus_stfetch_req_t *rq) {
    uint8_t msg[NODUS_STFETCH_REQ_MSG_LEN];
    memset(rq, 0, sizeof(*rq));
    rq->k = k;
    rq->h = h;
    rq->part = 0;
    rq->cont = NODUS_STFETCH_CONT_FIRST;
    return nodus_stfetch_req_encode(rq, msg) == 0 &&
           nodus_p2p_host_send(&R.h, nodus_p2p_host_id(nlsh_host(to->L)),
                               NLSH_CH_STFETCH, msg, sizeof(msg)) ? 0 : -1;
}
static int r_take_piece(const nodus_stfetch_req_t *rq, nodus_stfetch_code_t *why,
                        int wait_ms) {
    uint8_t *got = NULL, *want;
    size_t gl = 0, wl = 0;
    int rc;
    {
        int64_t e = now_ms() + wait_ms;
        while (!raw_take(NLSH_CH_STFETCH, &got, &gl)) {
            if (now_ms() > e) return 3;            /* no answer at all          */
            pump(10);
        }
    }
    {
        nodus_stfetch_ans_view_t a;
        if (nodus_stfetch_ans_decode(got, gl, &a) != 0) { free(got); return 1; }
        if (a.code != NODUS_STFETCH_OK) {
            if (why) *why = (nodus_stfetch_code_t)a.code;
            free(got);
            return 2;
        }
    }
    want = malloc(NODUS_STFETCH_MSG_MAX);
    if (!want) { free(got); return 1; }
    rc = nodus_stfetch_answer_build(&FX.store, NULL, rq, want, NODUS_STFETCH_MSG_MAX,
                                    &wl) == NODUS_STFETCH_OK &&
         wl == gl && memcmp(want, got, gl) == 0 ? 0 : 1;
    free(want);
    free(got);
    return rc;
}
static int r_fetch_piece(node_t *to, uint64_t k, uint64_t h, nodus_stfetch_code_t *why,
                         int wait_ms) {
    nodus_stfetch_req_t rq;
    raw_clear();
    if (r_ask_piece(to, k, h, &rq) != 0) return 1;
    return r_take_piece(&rq, why, wait_ms);
}

/* A 0x72 probe from R to `to` (target = to): the answer must equal the full
 * node's over the fixture's block store, for the hold list `ks`. @return 0 equal
 * / 1 other / 2 refused */
static int r_probe(node_t *to, const uint64_t *ks, size_t nk, uint64_t boundary,
                   nodus_stprobe_code_t *why) {
    nodus_stprobe_req_t rq;
    uint8_t msg[NODUS_STPROBE_REQ_MSG_LEN], rid[64], *got = NULL, *want;
    uint8_t x[DNA_V2_STORAGE_SAMPLES][64];
    uint64_t hh[DNA_V2_STORAGE_SAMPLES];
    size_t gl = 0, wl = 0;
    int rc;
    raw_clear();
    memset(&rq, 0, sizeof(rq));
    memcpy(rq.chain_id, LSFX_CHAIN, 32);
    rq.epoch_start = boundary;
    memcpy(rq.set_hash, g_set_hash, 64);
    memcpy(rq.target_fp, to->fp, 64);
    memcpy(rq.reporter_fp, R.fp, 64);
    rq.deadline_ms = 1000000;
    if (nodus_stprobe_req_encode(&rq, msg) != 0 || nodus_stprobe_req_id(&rq, rid) != 0 ||
        !nodus_p2p_host_send(&R.h, nodus_p2p_host_id(nlsh_host(to->L)),
                             NLSH_CH_STPROBE, msg, sizeof(msg)))
        return 1;
    {
        int64_t e = now_ms() + 20000;
        while (!raw_take(NLSH_CH_STPROBE, &got, &gl)) {
            if (now_ms() > e) return 1;
            pump(10);
        }
    }
    {
        nodus_stprobe_ans_view_t a;
        if (nodus_stprobe_ans_decode(got, gl, &a) != 0) { free(got); return 1; }
        if (a.code != NODUS_STPROBE_OK) {
            if (why) *why = (nodus_stprobe_code_t)a.code;
            free(got);
            return 2;
        }
    }
    want = malloc(NODUS_STPROBE_MSG_MAX);
    if (!want || nodus_stprobe_samples(rq.nonce, to->fp, ks, nk, x, hh) != 0) {
        free(want);
        free(got);
        return 1;
    }
    rc = nodus_stprobe_answer_build(&FX.store, rid, (const uint8_t (*)[64])x, hh,
                                    (uint64_t)nk * P_LEN, want, NODUS_STPROBE_MSG_MAX,
                                    &wl) == NODUS_STPROBE_OK &&
         wl == gl && memcmp(want, got, gl) == 0 ? 0 : 1;
    free(want);
    free(got);
    return rc;
}

/* ── the cases ───────────────────────────────────────────────────────── */

/* A holds the first heights of segment 2 only, B the whole file. */
static int setup_partial(void) {
    CHECK(lsfx_export(&FX, N[IB].seg, 2, P_LEN) == 0, "B's whole segment 2");
    CHECK(db_record(&N[IB], 2) == 0, "B's row");
    CHECK(lsfx_export(&FX, N[IA].seg, 2, P_LEN - MISSING) == 0, "A's partial file");
    CHECK(nodus_seg_held(N[IA].seg, 2) == 0, "A does not hold it");
    CHECK(db_next_hash(&N[IA], 2) == 0, "the hash of height 2P + 1 (downloader)");
    return 0;
}

static int case_fetch(void) {
    cspec_t sa = spec_basic(), sb = spec_basic();
    nodus_stfetch_code_t wf = NODUS_STFETCH_OK;
    nlsf_stats_t fs;
    nlsh_stats_t bs;
    nls_status_t st;
    uint8_t root[64], want[64];
    uint64_t ks[1] = { 2 };
    snprintf(g_ctx, sizeof(g_ctx), "fetch: setup");
    CHECK(world_make() == 0, "world");
    sa.holders[2] = sb.holders[2] = (1u << IA) | (1u << IB);
    sa.hold[0] = 2; sa.n_hold = 1; sb.hold[0] = 2; sb.n_hold = 1;
    N[IA].chain_on = 1;
    N[IA].bad_first = 1;
    CHECK(setup_partial() == 0, "files");
    CHECK(publish(&N[IA], &sa) == 0 && publish(&N[IB], &sb) == 0, "contexts");
    CHECK(node_start(&N[IA]) == 0 && node_start(&N[IB]) == 0, "nodes");
    /* B is not connected to A: only B's signed record in A's book can bring the
     * connection, by the adapter's dial */
    CHECK(!nodus_p2p_host_has_peer(nlsh_host(N[IA].L), N[IB].sid), "not connected");
    PUT_RECORD(&N[IA], &N[IB]);

    snprintf(g_ctx, sizeof(g_ctx), "fetch: the file arrives");
    WAIT((nlsf_stats(nlsh_files(N[IA].L), &fs), fs.files_done == 1), 240000,
         "A completed segment 2");
    CHECK(nodus_seg_held(N[IA].seg, 2) == 1, "the file is held");
    CHECK(files_equal_k(N[IA].seg, N[IB].seg, 2),
          ".dat .idx .ok equal the full node's export");
    CHECK(db_has(&N[IA], 2, root) && lsfx_root(&FX, 2, want) == 0 &&
          memcmp(root, want, 64) == 0, "storage.db has the row with Root(2)");
    WAIT((nls_status_get(N[IA].hub, &st), st.periods_on_disk == 1), 10000,
         "`status` counts it");
    CHECK(fs.requests_sent >= 3, "the pieces were asked for");
    nlsh_stats(N[IB].L, &bs);
    CHECK(fs.requests_sent == bs.files_answered,
          "B answered every request A sent (and none was sent twice)");
    CHECK(fs.requests_sent <= pieces_missing(2, P_LEN - MISSING) + 1u &&
          fs.requests_sent + 1u >= pieces_missing(2, P_LEN - MISSING),
          "only the missing pieces were asked for");
    CHECK(N[IA].hl_calls[0] >= 1 && N[IA].hl_calls[1] >= 1,
          "node 0's wrong list was counted wrong, node 1's right one taken");
    CHECK(fs.lists_bad == 0, "the host never saw the wrong list");
    CHECK(nodus_p2p_host_has_peer(nlsh_host(N[IA].L), N[IB].sid) && fs.dials >= 1,
          "A dialled the holder (the adapter's own dial counter)");

    snprintf(g_ctx, sizeof(g_ctx), "fetch: and it is served");
    CHECK(r_connect(&N[IA]) == 0, "R dials A");
    WAIT(r_connected(&N[IA]), 20000, "R is connected");
    CHECK(r_fetch_piece(&N[IA], 2, P_LEN + 10, &wf, 20000) == 0,
          "a real 0x73 piece equals the full node's answer");
    CHECK(r_probe(&N[IA], ks, 1, sa.boundary, NULL) == 0,
          "a real 0x72 answer equals the full node's");
    world_free();
    return 0;
}

static int case_mutual(void) {
    cspec_t sa = spec_basic(), sb;
    nlsf_stats_t fa, fb;
    int64_t t0;
    snprintf(g_ctx, sizeof(g_ctx), "mutual: setup");
    CHECK(world_make() == 0, "world");
    sa.holders[1] = sa.holders[2] = (1u << IA) | (1u << IB);
    sa.hold[0] = 1; sa.hold[1] = 2; sa.n_hold = 2;
    sb = sa;
    N[IA].chain_on = N[IB].chain_on = 1;
    /* A: segment 2 whole, segment 1 partial; B: segment 1 whole, 2 partial */
    CHECK(lsfx_export(&FX, N[IA].seg, 2, P_LEN) == 0 &&
          lsfx_export(&FX, N[IA].seg, 1, P_LEN - MISSING) == 0 &&
          lsfx_export(&FX, N[IB].seg, 1, P_LEN) == 0 &&
          lsfx_export(&FX, N[IB].seg, 2, P_LEN - MISSING) == 0, "files");
    CHECK(db_record(&N[IA], 2) == 0 && db_record(&N[IB], 1) == 0, "rows");
    CHECK(db_next_hash(&N[IB], 2) == 0, "B's hash of 2P + 1");
    CHECK(publish(&N[IA], &sa) == 0 && publish(&N[IB], &sb) == 0, "contexts");
    CHECK(node_start(&N[IA]) == 0 && node_start(&N[IB]) == 0, "nodes");
    /* only A can dial, so there is one connection: two nodes that dial each
     * other at the same moment refuse each other (one connection per IP); the
     * random wait that ends that is tested in test_p2p_admission K8 */
    PUT_RECORD(&N[IA], &N[IB]);
    snprintf(g_ctx, sizeof(g_ctx), "mutual: both finish");
    /* the clock starts at the first request that leaves: the resume scan, the
     * lists and a dial before it are not what a rotation costs */
    WAIT((nlsf_stats(nlsh_files(N[IA].L), &fa), nlsf_stats(nlsh_files(N[IB].L), &fb),
          fa.requests_sent + fb.requests_sent > 0), 120000, "the first request");
    t0 = now_ms();
    WAIT((nlsf_stats(nlsh_files(N[IA].L), &fa), nlsf_stats(nlsh_files(N[IB].L), &fb),
          fa.files_done == 1 && fb.files_done == 1), 120000, "both completed");
    CHECK(now_ms() - t0 < NODUS_STFETCH_RETRY_MS,
          "in less than the 30 s a rotation over one holder costs");
    CHECK(fa.requests_refused == 0 && fb.requests_refused == 0,
          "no request of either was turned away");
    CHECK(files_equal_k(N[IA].seg, N[IB].seg, 1) && files_equal_k(N[IA].seg, N[IB].seg, 2),
          "both have both files, equal");
    /* the clock above does not say WHY no request was turned away (on a fast
     * machine none meets an answer): the channel itself is asked. Nothing is
     * polled between the three sends, so nothing leaves the queue. */
    snprintf(g_ctx, sizeof(g_ctx), "mutual: the places of the send queue");
    pump(500);
    {
        nodus_stfetch_req_t rq;
        uint8_t msg[NODUS_STFETCH_REQ_MSG_LEN];
        nodus_p2p_host_t *ha = nlsh_host(N[IA].L);
        memset(&rq, 0, sizeof(rq));
        rq.k = 1;
        rq.h = 1;
        rq.cont = NODUS_STFETCH_CONT_FIRST;
        CHECK(nodus_stfetch_req_encode(&rq, msg) == 0, "a message");
        CHECK(nodus_p2p_host_send(ha, N[IB].sid, NLSH_CH_STFETCH, msg, sizeof(msg)),
              "the one that stands for an answer");
        CHECK(nodus_p2p_host_send(ha, N[IB].sid, NLSH_CH_STFETCH, msg, sizeof(msg)),
              "a request of this node still finds a place behind it");
        CHECK(!nodus_p2p_host_send(ha, N[IB].sid, NLSH_CH_STFETCH, msg, sizeof(msg)),
              "a third does not");
    }
    world_free();
    return 0;
}

static int case_copied(void) {
    cspec_t sa = spec_basic(), sb = spec_basic();
    nodus_stfetch_code_t wf = NODUS_STFETCH_OK;
    nodus_stprobe_code_t pw = NODUS_STPROBE_OK;
    nlsf_stats_t fs;
    nlsh_stats_t as;
    uint64_t ks[1] = { 2 };
    uint8_t root[64];
    char p[NODUS_SEG_PATH_MAX];
    snprintf(g_ctx, sizeof(g_ctx), "copied: not served before the check");
    CHECK(world_make() == 0, "world");
    sa.holders[2] = sb.holders[2] = (1u << IA) | (1u << IB);
    sa.hold[0] = 2; sa.n_hold = 1; sb.hold[0] = 2; sb.n_hold = 1;
    /* B has the whole file (the peer for the changed-byte part); A has a copy
     * with no row in storage.db, and does not get its hash list yet */
    CHECK(lsfx_export(&FX, N[IB].seg, 2, P_LEN) == 0 && db_record(&N[IB], 2) == 0, "B");
    CHECK(copy_file_k(N[IB].seg, N[IA].seg, 2) == 0 && nodus_seg_held(N[IA].seg, 2) == 1,
          "the copied-in file");
    CHECK(db_next_hash(&N[IA], 2) == 0, "hash of 2P + 1");
    CHECK(publish(&N[IA], &sa) == 0 && publish(&N[IB], &sb) == 0, "contexts");
    CHECK(node_start(&N[IA]) == 0, "A");
    CHECK(r_connect(&N[IA]) == 0, "R dials A");
    WAIT(r_connected(&N[IA]), 20000, "R connected");
    CHECK(r_fetch_piece(&N[IA], 2, P_LEN + 10, &wf, 20000) == 2 &&
          wf == NODUS_STFETCH_REF_NOT_HELD,
          "a copied-in file is not served before it was checked");
    nlsh_stats(N[IA].L, &as);
    CHECK(as.disk_reads == 0, "and nothing was read from the disk");
    CHECK(r_probe(&N[IA], ks, 1, sa.boundary, &pw) == 2 &&
          pw == NODUS_STPROBE_REF_NOT_HELD, "a sample is not read from it either");
    snprintf(g_ctx, sizeof(g_ctx), "copied: the check");
    N[IA].chain_on = 1;                       /* the list comes: the check runs */
    WAIT((nlsf_stats(nlsh_files(N[IA].L), &fs), fs.files_done == 1), 120000, "checked");
    CHECK(fs.checks_opened == 1 && fs.requests_sent == 0,
          "checked in full, and not one piece was asked for");
    CHECK(db_has(&N[IA], 2, root), "the row is written");
    CHECK(r_fetch_piece(&N[IA], 2, P_LEN + 10, &wf, 20000) == 0, "now it is served");
    pump(PROBE_GAP_MS);                       /* the refused probe stamped the gap */
    CHECK(r_probe(&N[IA], ks, 1, sa.boundary, NULL) == 0, "and the sample too");

    snprintf(g_ctx, sizeof(g_ctx), "copied: one changed byte");
    node_stop(&N[IA]);
    WAIT(!nodus_p2p_host_has_peer(&R.h, N[IA].sid), 20000,
         "R sees the old connection end");
    raw_clear();
    nlsh_db_lock(N[IA].db);
    CHECK(nodus_sdb_del_file(nlsh_db_handle(N[IA].db), 2) == NODUS_SDB_OK, "row gone");
    nlsh_db_unlock(N[IA].db);
    CHECK(nodus_seg_path(N[IA].seg, 2, NODUS_SEG_F_DAT, p, sizeof(p)) == 0, "path");
    {   /* a byte of the terminal commit, which lies before the set record at
         * the end of the data file: the commit and set unit is what the resume
         * scan cuts, so the fetch needs two pieces. (Not a byte of the set
         * record: its proposer, priorities and total are not in
         * validators_hash, so a change there is not a wrong file.) */
        size_t n = 0, vl = 0;
        uint8_t *b = slurp(p, &n);
        uint8_t *vb = malloc(NODUS_SEG_VALSET_MAX);
        FILE *f;
        CHECK(vb && nodus_seg_valset_from_store(&FX.store, 2 * P_LEN, vb,
                                                NODUS_SEG_VALSET_MAX, &vl) == 0,
              "the length of the set record");
        free(vb);
        CHECK(b && n > vl + 4u + 1000u, "read the data file");
        b[n - vl - 4u - 1000u] ^= 0x40;
        f = fopen(p, "wb");
        CHECK(f && fwrite(b, 1, n, f) == n && fclose(f) == 0, "write it back");
        free(b);
    }
    CHECK(!files_equal_k(N[IA].seg, N[IB].seg, 2), "the copy differs now");
    N[IA].chain_on = 0;
    CHECK(node_start(&N[IB]) == 0 && node_start(&N[IA]) == 0, "B and A");
    PUT_RECORD(&N[IA], &N[IB]);
    CHECK(r_connect(&N[IA]) == 0, "R dials A");
    WAIT(r_connected(&N[IA]), 20000, "R connected again");
    CHECK(r_fetch_piece(&N[IA], 2, P_LEN + 10, &wf, 20000) == 2 &&
          wf == NODUS_STFETCH_REF_NOT_HELD, "the damaged copy is never served");
    N[IA].chain_on = 1;
    WAIT((nlsf_stats(nlsh_files(N[IA].L), &fs), fs.files_done == 1), 240000,
         "rebuilt");
    CHECK(fs.checks_opened == 1 && fs.requests_sent >= 1 && fs.requests_sent <= 3,
          "the damaged unit was cut and fetched again, nothing else");
    CHECK(files_equal_k(N[IA].seg, N[IB].seg, 2), "equal to B's file again");
    CHECK(r_fetch_piece(&N[IA], 2, P_LEN + 10, &wf, 20000) == 0, "and served");
    world_free();
    return 0;
}

static int case_restart(void) {
    cspec_t sa = spec_basic(), sb = spec_basic();
    nlsf_stats_t f1, f2;
    snprintf(g_ctx, sizeof(g_ctx), "restart: setup");
    CHECK(world_make() == 0, "world");
    sa.holders[2] = sb.holders[2] = (1u << IA) | (1u << IB);
    sa.hold[0] = 2; sa.n_hold = 1; sb.hold[0] = 2; sb.n_hold = 1;
    N[IA].chain_on = 1;
    CHECK(setup_partial() == 0, "files");
    CHECK(publish(&N[IA], &sa) == 0 && publish(&N[IB], &sb) == 0, "contexts");
    CHECK(node_start(&N[IA]) == 0 && node_start(&N[IB]) == 0, "nodes");
    PUT_RECORD(&N[IA], &N[IB]);
    WAIT_EVERY_PASS((nlsf_stats(nlsh_files(N[IA].L), &f1), f1.requests_sent >= 3 && f1.files_done == 0),
         240000, "the build is under way");
    node_stop(&N[IA]);                        /* freed in the middle of a build */
    CHECK(nodus_seg_held(N[IA].seg, 2) == 0, "nothing was published");
    CHECK(node_start(&N[IA]) == 0, "A again over the same directory");
    PUT_RECORD(&N[IA], &N[IB]);
    snprintf(g_ctx, sizeof(g_ctx), "restart: it goes on");
    WAIT((nlsf_stats(nlsh_files(N[IA].L), &f2), f2.files_done == 1), 240000, "completed");
    CHECK(f1.requests_sent - 1u + f2.requests_sent <= pieces_missing(2, P_LEN - MISSING) + 1u,
          "the second run asked only for what was not written (one request may "
          "have been in flight)");
    CHECK(f2.requests_sent < pieces_missing(2, P_LEN - MISSING),
          "and for fewer than a whole fetch");
    CHECK(files_equal_k(N[IA].seg, N[IB].seg, 2), "the file equals B's");
    world_free();
    return 0;
}

static int case_claimed(void) {
    cspec_t sa = spec_basic(), sb = spec_basic();
    nlsf_stats_t fs;
    uint64_t sent;
    struct stat s0, s1;
    char p[NODUS_SEG_PATH_MAX];
    snprintf(g_ctx, sizeof(g_ctx), "claimed: a claim in the middle of a fetch");
    CHECK(world_make() == 0, "world");
    g_claim_k = 0;
    sa.holders[2] = sb.holders[2] = (1u << IA) | (1u << IB);
    sa.hold[0] = 2; sa.n_hold = 1; sb.hold[0] = 2; sb.n_hold = 1;
    N[IA].chain_on = 1;
    CHECK(setup_partial() == 0, "files");
    CHECK(publish(&N[IA], &sa) == 0 && publish(&N[IB], &sb) == 0, "contexts");
    CHECK(node_start(&N[IA]) == 0 && node_start(&N[IB]) == 0, "nodes");
    PUT_RECORD(&N[IA], &N[IB]);
    WAIT_EVERY_PASS((nlsf_stats(nlsh_files(N[IA].L), &fs), fs.requests_sent >= 3 &&
          fs.open_k == 2 && fs.files_done == 0), 240000, "the build is under way");
    CHECK(nodus_seg_path(N[IA].seg, 2, NODUS_SEG_F_DAT_TMP, p, sizeof(p)) == 0, "path");
    g_claim_k = 2;                            /* the fresh-block module claims it */
    WAIT((nlsf_stats(nlsh_files(N[IA].L), &fs), fs.open_k == 0), 5000,
         "the build is closed by the next pass");
    CHECK(stat(p, &s0) == 0, "the .dat.tmp is still there");
    nlsf_stats(nlsh_files(N[IA].L), &fs);
    sent = fs.requests_sent;
    pump(2500);                               /* an answer in flight arrives, is dropped */
    nlsf_stats(nlsh_files(N[IA].L), &fs);
    CHECK(stat(p, &s1) == 0 && s1.st_size == s0.st_size,
          "nothing was written into it after the claim");
    CHECK(fs.requests_sent == sent && fs.open_k == 0, "and no request for k went out");
    snprintf(g_ctx, sizeof(g_ctx), "claimed: the claim ends");
    g_claim_k = 0;
    WAIT((nlsf_stats(nlsh_files(N[IA].L), &fs), fs.files_done == 1), 240000,
         "the fetch resumed and finished");
    CHECK(files_equal_k(N[IA].seg, N[IB].seg, 2), "equal to B's file");
    world_free();

    /* the claimed one is the FIRST of the list: the others do not wait for it */
    snprintf(g_ctx, sizeof(g_ctx), "claimed: another segment meanwhile");
    CHECK(world_make() == 0, "world");
    sa = spec_basic();
    sa.holders[1] = sa.holders[2] = (1u << IA) | (1u << IB);
    sa.hold[0] = 1; sa.hold[1] = 2; sa.n_hold = 2;
    sb = sa;
    N[IA].chain_on = 1;
    CHECK(setup_partial() == 0, "files of segment 2");
    CHECK(lsfx_export(&FX, N[IB].seg, 1, P_LEN) == 0 && db_record(&N[IB], 1) == 0 &&
          lsfx_export(&FX, N[IA].seg, 1, P_LEN - MISSING) == 0, "files of segment 1");
    g_claim_k = 1;
    CHECK(publish(&N[IA], &sa) == 0 && publish(&N[IB], &sb) == 0, "contexts");
    CHECK(node_start(&N[IA]) == 0 && node_start(&N[IB]) == 0, "nodes");
    PUT_RECORD(&N[IA], &N[IB]);
    WAIT((nlsf_stats(nlsh_files(N[IA].L), &fs), fs.files_done == 1), 240000,
         "segment 2 is fetched while segment 1 is claimed");
    CHECK(files_equal_k(N[IA].seg, N[IB].seg, 2), "segment 2 equals B's file");
    CHECK(nodus_seg_held(N[IA].seg, 1) == 0 && fs.open_k == 0, "segment 1 was left alone");
    g_claim_k = 0;
    WAIT((nlsf_stats(nlsh_files(N[IA].L), &fs), fs.files_done == 2), 240000,
         "then segment 1");
    CHECK(files_equal_k(N[IA].seg, N[IB].seg, 1), "segment 1 equals B's file");
    world_free();
    return 0;
}

static int case_leave(void) {
    cspec_t sa = spec_basic();
    nlsf_stats_t fs;
    char p[NODUS_SEG_PATH_MAX], p10[NODUS_SEG_PATH_MAX];
    const int many = FX.nseg >= 9;            /* segments 3 .. 9 are there too */
    snprintf(g_ctx, sizeof(g_ctx), "leave: a build is open");
    CHECK(world_make() == 0, "world");
    sa.holders[1] = sa.holders[2] = 1u << IA;
    sa.hold[0] = 1; sa.hold[1] = 2; sa.n_hold = 2;
    N[IA].chain_on = 1;
    CHECK(lsfx_export(&FX, N[IA].seg, 1, P_LEN) == 0 && db_record(&N[IA], 1) == 0,
          "segment 1 complete and recorded");
    CHECK(lsfx_export(&FX, N[IA].seg, 2, P_LEN - MISSING) == 0, "segment 2 partial");
    for (uint64_t k = 3; many && k <= 9; k++)
        CHECK(lsfx_export(&FX, N[IA].seg, k, P_LEN) == 0, "segments 3 to 9 complete");
    /* a partial file of the newest period: the fresh blocks may be building it */
    CHECK(nodus_seg_path(N[IA].seg, 10, NODUS_SEG_F_DAT_TMP, p10, sizeof(p10)) == 0, "path");
    { FILE *f = fopen(p10, "wb"); CHECK(f && fputc('x', f) == 'x' && fclose(f) == 0, "partial 10"); }
    CHECK(db_next_hash(&N[IA], 2) == 0, "hash of 2P + 1");
    CHECK(publish(&N[IA], &sa) == 0, "context");
    CHECK(node_start(&N[IA]) == 0, "A (no holder is reachable: the build stays open)");
    WAIT((nlsf_stats(nlsh_files(N[IA].L), &fs), fs.open_k == 2), 60000, "build of 2 open");

    snprintf(g_ctx, sizeof(g_ctx), "leave: closed first, a newer header deletes nothing");
    sa.n_seg = 10;                            /* 1 .. 3 are outside the window  */
    sa.holders[1] = sa.holders[2] = 0;
    sa.n_hold = 0;
    CHECK(publish(&N[IA], &sa) == 0, "a context that holds nothing");
    /* CHANGED (decision 2026-12-25): the height moved INTO THE NEXT EPOCH; a newer
     * header of the same epoch (h + 20 was one) no longer pauses the deletion */
    (void)nls_note_trusted(N[IA].hub, 41 * E_LEN + 1);
    pump(800);
    CHECK((nlsf_stats(nlsh_files(N[IA].L), &fs), fs.open_k == 0),
          "the build of 2 was closed when k left the hold list");
    CHECK(nodus_seg_held(N[IA].seg, 1) == 1, "the newer header deleted nothing");
    CHECK(nodus_seg_path(N[IA].seg, 2, NODUS_SEG_F_DAT_TMP, p, sizeof(p)) == 0 &&
          access(p, F_OK) == 0, "nor the partial file");

    snprintf(g_ctx, sizeof(g_ctx), "leave: then the loop deletes");
    N[IA].h = 41 * E_LEN + 5;                 /* the next epoch's context          */
    sa.boundary = 41 * E_LEN;
    CHECK(publish(&N[IA], &sa) == 0, "the context of the new epoch");
    WAIT(access(p, F_OK) != 0, 20000, "the partial file of segment 2 is deleted");
    CHECK(access(p10, F_OK) == 0, "the one of the newest period is not");
    CHECK(nodus_seg_held(N[IA].seg, 1) == !many,
          "segment 1 goes when seven newer files are there, else it stays");
    for (uint64_t k = 3; many && k <= 9; k++)
        CHECK(nodus_seg_held(N[IA].seg, k) == 1, "the newest seven files stay");
    world_free();
    return 0;
}

/* A request that finds an answer waiting to leave is kept and answered. */
static int case_busy(void) {
    enum { BIG = 600000 };
    static uint8_t big[BIG];
    cspec_t sa = spec_basic();
    nodus_stfetch_code_t wf = NODUS_STFETCH_OK;
    nodus_stfetch_req_t rq;
    nlsh_stats_t s0, s1;
    uint8_t *got = NULL;
    size_t gl = 0;
    snprintf(g_ctx, sizeof(g_ctx), "busy: a request behind two large messages");
    CHECK(world_make() == 0, "world");
    sa.holders[2] = 1u << IA;
    sa.hold[0] = 2; sa.n_hold = 1;
    CHECK(lsfx_export(&FX, N[IA].seg, 2, P_LEN) == 0 && db_record(&N[IA], 2) == 0, "file");
    CHECK(publish(&N[IA], &sa) == 0, "context");
    CHECK(node_start(&N[IA]) == 0, "A");
    CHECK(r_connect(&N[IA]) == 0, "R dials A");
    WAIT(r_connected(&N[IA]), 20000, "R connected");
    CHECK(r_fetch_piece(&N[IA], 2, P_LEN + 10, &wf, 20000) == 0, "A serves the piece");
    nlsh_stats(N[IA].L, &s0);
    raw_clear();
    /* one is on its way, one waits: more than A's socket and one send step take */
    CHECK(nodus_p2p_host_send(nlsh_host(N[IA].L), R.sid, NLSH_CH_STFETCH, big, BIG) &&
          nodus_p2p_host_send(nlsh_host(N[IA].L), R.sid, NLSH_CH_STFETCH, big, BIG),
          "two large messages from A to R");
    CHECK(r_ask_piece(&N[IA], 2, P_LEN + 11, &rq) == 0, "R asks meanwhile");
    for (int i = 0; i < 2; i++) {
        WAIT(raw_take(NLSH_CH_STFETCH, &got, &gl), 20000, "a large message");
        CHECK(gl == BIG, "it is the large one");
        free(got);
        got = NULL;
    }
    CHECK(r_take_piece(&rq, &wf, 20000) == 0, "and then the answer, the right piece");
    nlsh_stats(N[IA].L, &s1);
    CHECK(s1.files_pending_served == s0.files_pending_served + 1 &&
          s1.files_pending_dropped == s0.files_pending_dropped &&
          s1.files_dropped_no_room == s0.files_dropped_no_room,
          "the request was kept once, answered, not dropped");
    world_free();
    return 0;
}

static int case_released(void) {
    cspec_t sa = spec_basic();
    nodus_stfetch_code_t wf = NODUS_STFETCH_OK;
    nls_status_t ns;
    snprintf(g_ctx, sizeof(g_ctx), "released: one epoch");
    CHECK(world_make() == 0, "world");
    /* A is in set(H - E) only: it holds segment 2 there */
    sa.h_mask = (1u << IB) | (1u << IR);
    sa.prev_mask = 7;
    sa.holders_prev[2] = 1u << IA;
    sa.hold[0] = 2; sa.n_hold = 1;
    CHECK(lsfx_export(&FX, N[IA].seg, 2, P_LEN) == 0 && db_record(&N[IA], 2) == 0, "file");
    memset(&ns, 0, sizeof(ns));
    ns.state = NLS_ST_RELEASED_PREV;
    nls_status_update(N[IA].hub, &ns);
    CHECK(publish(&N[IA], &sa) == 0, "context");
    CHECK(node_start(&N[IA]) == 0, "A");
    CHECK(r_connect(&N[IA]) == 0, "R dials A");
    WAIT(r_connected(&N[IA]), 20000, "R connected");
    CHECK(r_fetch_piece(&N[IA], 2, P_LEN + 10, &wf, 20000) == 0,
          "a released node serves the list of set(H - E) from a real file");
    snprintf(g_ctx, sizeof(g_ctx), "released: and nothing after it");
    sa.boundary += E_LEN;
    sa.prev_mask = 0;
    sa.holders_prev[2] = 0;
    sa.n_hold = 0;
    ns.state = NLS_ST_RELEASED_OUT;
    nls_status_update(N[IA].hub, &ns);
    CHECK(publish(&N[IA], &sa) == 0, "the next epoch's context");
    pump(600);
    CHECK(r_fetch_piece(&N[IA], 2, P_LEN + 10, &wf, 2500) == 3,
          "in neither set: no answer at all");
    world_free();
    return 0;
}

static int case_writeerr(void) {
    cspec_t sa = spec_basic();
    nodus_stfetch_code_t wf = NODUS_STFETCH_OK;
    nlsf_stats_t fs;
    nlsh_stats_t hs;
    char p[NODUS_SEG_PATH_MAX];
    snprintf(g_ctx, sizeof(g_ctx), "writeerr: a directory where the file must go");
    CHECK(world_make() == 0, "world");
    sa.holders[1] = sa.holders[2] = 1u << IA;
    sa.hold[0] = 1; sa.hold[1] = 2; sa.n_hold = 2;
    N[IA].chain_on = 1;
    CHECK(lsfx_export(&FX, N[IA].seg, 1, P_LEN) == 0 && db_record(&N[IA], 1) == 0,
          "segment 1 complete and recorded");
    CHECK(db_next_hash(&N[IA], 2) == 0, "hash of 2P + 1");
    CHECK(nodus_seg_path(N[IA].seg, 2, NODUS_SEG_F_DAT_TMP, p, sizeof(p)) == 0 &&
          mkdir(p, 0700) == 0, "a directory at the temporary file's name");
    CHECK(publish(&N[IA], &sa) == 0, "context");
    CHECK(node_start(&N[IA]) == 0, "A");
    WAIT((nlsf_stats(nlsh_files(N[IA].L), &fs), fs.write_errors == 1), 60000,
         "the write error");
    CHECK(nlsf_write_error(nlsh_files(N[IA].L)), "it is visible");
    pump(300);
    nlsh_stats(N[IA].L, &hs);
    CHECK(!hs.caps.build && hs.caps.files, "building stopped, serving did not");
    pump(1500);
    nlsf_stats(nlsh_files(N[IA].L), &fs);
    CHECK(fs.write_errors == 1 && fs.builds_opened == 0, "nothing tried again by itself");
    CHECK(r_connect(&N[IA]) == 0, "R dials A");
    WAIT(r_connected(&N[IA]), 20000, "R connected");
    CHECK(r_fetch_piece(&N[IA], 1, 10, &wf, 20000) == 0,
          "the complete file is still served");
    snprintf(g_ctx, sizeof(g_ctx), "writeerr: the next context tries again");
    CHECK(rmdir(p) == 0, "the directory is gone");
    CHECK(publish(&N[IA], &sa) == 0, "the next context");
    WAIT((nlsf_stats(nlsh_files(N[IA].L), &fs), fs.builds_opened == 1), 60000,
         "the build opens");
    CHECK(!nlsf_write_error(nlsh_files(N[IA].L)), "the error is cleared");
    world_free();

    /* a full disk: the error comes back with every context, and what is not
     * assigned any more has to go all the same, or there is never room again */
    snprintf(g_ctx, sizeof(g_ctx), "writeerr: room is made although the error comes back");
    CHECK(world_make() == 0, "world");
    sa = spec_basic();
    sa.n_seg = 10;                            /* 1 .. 3 are outside the window  */
    sa.holders[1] = sa.holders[2] = 1u << IA;
    sa.hold[0] = 1; sa.hold[1] = 2; sa.n_hold = 2;
    N[IA].chain_on = 1;
    CHECK(lsfx_export(&FX, N[IA].seg, 2, P_LEN - MISSING) == 0, "segment 2 half written");
    CHECK(db_next_hash(&N[IA], 1) == 0, "hash of P + 1");
    CHECK(nodus_seg_path(N[IA].seg, 1, NODUS_SEG_F_DAT_TMP, p, sizeof(p)) == 0 &&
          mkdir(p, 0700) == 0, "a directory where the file of segment 1 must go");
    CHECK(nodus_seg_path(N[IA].seg, 2, NODUS_SEG_F_DAT_TMP, p, sizeof(p)) == 0, "path");
    CHECK(publish(&N[IA], &sa) == 0, "context");
    CHECK(node_start(&N[IA]) == 0, "A");
    WAIT((nlsf_stats(nlsh_files(N[IA].L), &fs), fs.write_errors == 1), 60000,
         "the write error");
    CHECK(access(p, F_OK) == 0, "the half file of segment 2 is assigned: it stays");
    sa.holders[2] = 0;
    sa.n_hold = 1;
    CHECK(publish(&N[IA], &sa) == 0, "a context without segment 2");
    WAIT((nlsf_stats(nlsh_files(N[IA].L), &fs), fs.write_errors == 2), 60000,
         "the error is back");
    CHECK(access(p, F_OK) != 0, "and the half file of segment 2 is gone");
    world_free();
    return 0;
}

static void rm_tree(const char *path) {
    DIR *d = opendir(path);
    struct dirent *e;
    if (d) {
        while ((e = readdir(d)) != NULL) {
            char q[1024];
            if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
            snprintf(q, sizeof(q), "%s/%s", path, e->d_name);
            if (unlink(q) != 0) rm_tree(q);
        }
        closedir(d);
    }
    (void)rmdir(path);
}

int main(int argc, char **argv) {
    static const struct { const char *name; int (*fn)(void); } cases[] = {
        { "fetch", case_fetch }, { "mutual", case_mutual }, { "busy", case_busy },
        { "copied", case_copied },
        { "restart", case_restart }, { "claimed", case_claimed },
        { "leave", case_leave },
        { "released", case_released }, { "writeerr", case_writeerr },
    };
    const char *tmp = getenv("TMPDIR");
    int rc = 0;
    snprintf(g_dir, sizeof(g_dir), "%s/test_light_storage_files_XXXXXX",
             tmp && *tmp ? tmp : "/tmp");
    if (!mkdtemp(g_dir)) { perror("mkdtemp"); return 1; }
    if (lsfx_build(&FX, P_LEN <= 1000u ? 9 : 2) != 0) {
        fprintf(stderr, "the fixture could not be built\n");
        rm_tree(g_dir);
        return 1;
    }
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]) && !rc; i++) {
        int want = argc < 2;
        for (int a = 1; a < argc; a++) if (!strcmp(argv[a], cases[i].name)) want = 1;
        if (!want) continue;
        fprintf(stderr, "case %s\n", cases[i].name);
        rc = cases[i].fn();
        world_free();
        if (rc) fprintf(stderr, "case %s FAILED (%s)\n", cases[i].name, g_ctx);
    }
    lsfx_free(&FX);
    if (!rc) {
        rm_tree(g_dir);
        printf("test_light_storage_files: %d checks passed\n", g_checks);
    } else {
        fprintf(stderr, "kept: %s\n", g_dir);
    }
    return rc;
}
