/**
 * @file nodus/tests/test_light_storage_join.c
 * @brief Light storage node, package 7, second step: the fresh blocks and the
 *        assigned files JOINED in the host object (tools/nodus_light_storage_
 *        host.c) on real 4004 hosts over loopback; plan docs/plans/approved/
 *        2026-12-23-light-storage-node.md 5.4, 5.6, 5.10, T7, T9.
 *
 * ── THE WORLD ───────────────────────────────────────────────────────────
 *  One light storage node L (127.0.0.2), a REAL nlsh_t with its hub, its
 *  storage.db and its segment directory, and four raw validators V0 .. V3
 *  (127.0.0.11 .. .14): 4004 hosts that answer StatusRequest and BlockRequest
 *  on 0x40 from the chain of test_span_fixture.h (real, decodable blocks P + 1
 *  .. P + MAX, block 2P + 1 with the signed commit of 2P). L gets them as its
 *  verified validators and dials them. The test is the chain thread: it
 *  publishes hand-built contexts and answers embed.light_block; it serves NO
 *  hash list, so a fetch of an assigned file is visible (lists_requested) and
 *  goes no further. Real ML-DSA-87 / ML-KEM-1024 keys and worker threads,
 *  production filters (allow_duplicate_ip off), only addr_book_strict off.
 *
 * ── THE CASES ───────────────────────────────────────────────────────────
 *  spans    (every epoch length) a header E above the published segment: the
 *           span arrives over the wire, its hashes are in storage.db; a
 *           validator that asks L for its status and for a block while the span
 *           is open gets NO answer to the first (a height 0 would make a node
 *           that is behind take itself for caught up) and exactly ONE to the
 *           second (the host's; the module makes one too, which is dropped);
 *           nobody was closed. Break:
 *           r_recv_40 without the `len > 64` hand-over (no block arrives).
 *  whole    (only when a period has at most 1 000 blocks: epoch length 15)
 *           segment 2 is published and ASSIGNED to L while the span that
 *           brings its last blocks is still open: in every pass until the
 *           file is recorded the module of the assigned files does nothing
 *           (no list, no build, no request), because the period is claimed;
 *           then the file is held, recorded with Root(2) and counted in
 *           `status`. For four deferral periods (4 s) after the record that
 *           module, whose list still has the entry of the absent file, asks
 *           for no list, opens no build and no check, sends no request and
 *           reports no disk error; the file stays held and recorded.
 *           Breaks: host_claimed returning false (the other module
 *           asks for the list of segment 2 and opens the same .dat.tmp);
 *           nodus_light_storage_files.c start_next without its file_state
 *           question (the finished file is taken up: a list is asked for);
 *           nlsb_pass after nlsf_poll in nlsh_poll is NOT caught here (both
 *           modules also guard it).
 *  refused  (the same condition) the chain published another root for segment
 *           2: the built file is not recorded (so not served) and NOT deleted,
 *           and the period is left to the module of the assigned files, which
 *           asks for the proven hashes to check it against. Break:
 *           nodus_light_storage_fresh.c record_one: `memcmp(pub, b.root, 64)
 *           == 0` to `1` (recorded with a root that is not the chain's).
 *
 * PARAMETERS. No flag of its own; the epoch length of the build decides which
 * cases run (said in the last line). Kernel-chosen ports. A message costs the
 * 100 ms flush throttle each way: 16 blocks at once from four validators.
 * LEAVES BEHIND: a mkdtemp directory under $TMPDIR, removed at the end.
 * HOW IT CAN PASS FALSELY: the contexts and light blocks are made by the
 * fixture, not by a light client; loopback hides NAT and slow links.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "test_span_fixture.h"

#include "nodus_light_storage_host.h"

#include "crypto/enc/qgp_mlkem.h"
#include "crypto/hash/qgp_sha3.h"
#include "dnac/cmt_p2p_pex.h"

#include <stdbool.h>

#define E_LEN ((uint64_t)DNAC_EPOCH_LENGTH)
#define NV 4

static int64_t now_ms(void) { return nodus_p2p_mono_ns(NULL) / 1000000; }

static int ident_make(nodus_identity_t *id, uint8_t dsa_seed, uint8_t kem_coin) {
    uint8_t seed[32], coins[QGP_MLKEM1024_COINS_BYTES];
    memset(id, 0, sizeof(*id));
    memset(seed, dsa_seed, sizeof(seed));
    memset(coins, kem_coin, sizeof(coins));
    if (qgp_dsa87_keypair_derand(id->pk.bytes, id->sk.bytes, seed) != 0 ||
        qgp_sha3_512(id->pk.bytes, NODUS_PK_BYTES, id->node_id.bytes) != 0 ||
        qgp_mlkem1024_keypair_derand(id->mlkem_pk, id->mlkem_sk, coins) != 0)
        return -1;
    id->has_mlkem = true;
    return 0;
}

/* ── the raw validators ──────────────────────────────────────────────── */

typedef struct {
    nodus_p2p_host_t  h;
    nodus_identity_t  id;
    char              sid[CMT_P2P_ID_CAP], ip[16], dir[600];
    int               built;
    uint16_t          port;
    uint8_t           chans[3];
    cmt_p2p_ch_desc_t desc[3];
    cmt_p2p_reactor_t re;
    unsigned          status_reqs, block_reqs;      /* L asked              */
    unsigned          status_answers, no_blocks;    /* L answered           */
} raw_t;
static raw_t V[NV];
static nodus_identity_t g_lid;
static char g_lsid[CMT_P2P_ID_CAP];

static void v_send(raw_t *v, const char *to, const cmt_bsync_msg_t *m) {
    size_t cap = cmt_bsync_msg_size(m) + 16, n = 0;
    uint8_t *b = malloc(cap);
    if (b && cmt_bsync_msg_marshal(m, b, cap, &n) == CMT_OK)
        (void)nodus_p2p_host_send(&v->h, to, NLSH_CH_BLOCKSYNC, b, n);
    free(b);
}

static void v_recv(void *ctx, cmt_p2p_peer_t *src, uint8_t ch, const uint8_t *msg,
                   size_t len) {
    raw_t *v = ctx;
    cmt_bsync_msg_t m, a;
    if (ch != NLSH_CH_BLOCKSYNC) return;
    cmt_bsync_msg_init(&m);
    if (cmt_bsync_msg_unmarshal(msg, len, &m) != CMT_OK) return;
    cmt_bsync_msg_init(&a);
    switch (m.kind) {
    case CMT_BSYNC_MSG_STATUS_REQUEST:
        v->status_reqs++;
        a.kind = CMT_BSYNC_MSG_STATUS_RESPONSE;
        a.base = (int64_t)FX.base + 1;
        a.height = (int64_t)fx_hi();
        v_send(v, cmt_p2p_peer_id(src), &a);
        break;
    case CMT_BSYNC_MSG_BLOCK_REQUEST: {
        const uint64_t h = (uint64_t)m.height;
        v->block_reqs++;
        if (h > FX.base && h <= fx_hi()) {
            a.kind = CMT_BSYNC_MSG_BLOCK_RESPONSE;
            a.has_block = true;
            a.block = FX.blk[h - FX.base];
            a.block_len = FX.len[h - FX.base];
        } else {
            a.kind = CMT_BSYNC_MSG_NO_BLOCK_RESPONSE;
            a.height = m.height;
        }
        v_send(v, cmt_p2p_peer_id(src), &a);
        break;
    }
    case CMT_BSYNC_MSG_STATUS_RESPONSE:
        v->status_answers++;
        break;
    case CMT_BSYNC_MSG_NO_BLOCK_RESPONSE:
        v->no_blocks++;
        break;
    default:
        break;
    }
    cmt_bsync_msg_release(&m);
}
static const cmt_p2p_ch_desc_t *v_chan(void *ctx, int *n) {
    *n = 3;
    return ((raw_t *)ctx)->desc;
}
static void v_nop_peer(void *ctx, cmt_p2p_peer_t *p) { (void)ctx; (void)p; }
static void v_nop_rm(void *ctx, cmt_p2p_peer_t *p, int r) { (void)ctx; (void)p; (void)r; }
static bool v_no_member(void *ctx, const char *id) { (void)ctx; (void)id; return false; }
static uint64_t v_height(void *ctx) { (void)ctx; return 0; }
static bool v_pubkey(void *ctx, const char *id, uint8_t pk[QGP_DSA87_PUBLICKEYBYTES]) {
    (void)ctx;
    if (strcmp(id, g_lsid) == 0) {
        memcpy(pk, g_lid.pk.bytes, QGP_DSA87_PUBLICKEYBYTES);
        return true;
    }
    for (int i = 0; i < NV; i++)
        if (strcmp(id, V[i].sid) == 0) {
            memcpy(pk, V[i].id.pk.bytes, QGP_DSA87_PUBLICKEYBYTES);
            return true;
        }
    return false;
}

static int v_build(int i) {
    static const uint8_t chans[3] = { NLSH_CH_BLOCKSYNC, NLSH_CH_STPROBE, NLSH_CH_STFETCH };
    raw_t *v = &V[i];
    nodus_p2p_host_params_t prm;
    nodus_p2p_reach_cfg_t rc;
    nodus_p2p_config_t cfg;
    char name[16];
    memset(v, 0, sizeof(*v));
    snprintf(name, sizeof(name), "V%d", i);
    snprintf(v->ip, sizeof(v->ip), "127.0.0.%u", (unsigned)(11 + i) & 0xffu);
    if (mk_sub(name, v->dir, sizeof(v->dir)) != 0 ||
        ident_make(&v->id, (uint8_t)(0x91 + i), (uint8_t)(0xa1 + i)) != 0 ||
        cmt_p2p_pubkey_to_id(v->id.pk.bytes, v->sid) != CMT_OK)
        return -1;
    for (int k = 0; k < 3; k++) {
        v->chans[k] = chans[k];
        v->desc[k].id = chans[k];
        v->desc[k].priority = 1;
        v->desc[k].send_queue_capacity = 64;
        v->desc[k].recv_message_capacity = 1 << 20;
    }
    nodus_p2p_config_default(&cfg);
    cfg.pex = true;
    cfg.addr_book_strict = false;
    cfg.allow_duplicate_ip = false;
    v->re.name = "RAW";
    v->re.ctx = v;
    v->re.get_channels = v_chan;
    v->re.add_peer = v_nop_peer;
    v->re.remove_peer = v_nop_rm;
    v->re.receive = v_recv;
    memset(&prm, 0, sizeof(prm));
    prm.identity = &v->id;
    prm.chain_id = CHAIN;
    prm.cfg = &cfg;
    prm.listen_ip = v->ip;
    prm.external_ip = "";
    prm.data_path = v->dir;
    prm.seq_dir = v->dir;
    prm.open_listener = true;
    prm.reach_channel = true;
    prm.channels = v->chans;
    prm.n_channels = 3;
    prm.reactors = &v->re;
    prm.n_reactors = 1;
    prm.policy.bonded_pubkey = v_pubkey;
    v->built = 1;
    if (nodus_p2p_host_init(&v->h, &prm) != 0 ||
        nodus_p2p_host_set_dial_source(&v->h, v->ip) != 0)
        return -1;
    if (v->h.pex) cmt_p2p_pex_set_ensure_peers_period(v->h.pex, NS(3600));
    memset(&rc, 0, sizeof(rc));
    rc.policy.is_member = v_no_member;
    rc.policy.height = v_height;
    rc.epoch_len = E_LEN;
    if (nodus_p2p_reach_enable(&v->h, &rc) != 0 || nodus_p2p_host_start(&v->h) != 0)
        return -1;
    v->port = nodus_p2p_host_listen_port(&v->h);
    return v->port ? 0 : -1;
}

/* ── the light node ──────────────────────────────────────────────────── */

typedef struct {
    char       dir[600], seg[700];
    nls_t     *hub;
    nlsh_db_t *db;
    nlsh_t    *L;
} light_t;
static light_t G;

static int64_t emb_mono(void *u) { (void)u; return nodus_p2p_mono_ns(NULL); }
static uint64_t emb_wall(void *u) { (void)u; return 500; }
static uint64_t emb_pin_gen(void *u) { (void)u; return 1; }
static int emb_pin_get(void *u, nlsh_pinned_t **out, size_t *n) {
    nlsh_pinned_t *p = calloc(NV, sizeof(*p));
    (void)u;
    if (!p) return -1;
    for (int i = 0; i < NV; i++) {
        memcpy(p[i].fp, V[i].id.node_id.bytes, 64);
        memcpy(p[i].pk, V[i].id.pk.bytes, NODUS_PK_BYTES);
        snprintf(p[i].addr, sizeof(p[i].addr), "%s@%s:%u", V[i].sid, V[i].ip,
                 (unsigned)V[i].port);
    }
    *out = p;
    *n = NV;
    return 0;
}
static int emb_light_block(void *u, uint64_t h, uint8_t **b, size_t *n) {
    (void)u;
    if (h <= FX.base || h > fx_hi()) return 1;
    return fx_light_block(h, h == 2 * P_LEN, 0, b, n) == 0 ? NLSB_LB_FOUND
                                                            : NLSB_LB_NONE;
}

static void sa_free(nodus_sa_ctx_t *sa) {
    if (!sa) return;
    free(sa->seg); free(sa->hold);
    for (int i = 0; i < 2; i++) { free(sa->hn[i]); free(sa->hi[i]); }
    free(sa);
}

/* segments 1 .. n_seg published (2 with `root2`), header T = hdr; `assigned2`:
 * segment 2 is in L's hold list */
static int publish(size_t n_seg, uint64_t hdr, const uint8_t root2[64], int assigned2) {
    nodus_sa_ctx_t *sa = calloc(1, sizeof(*sa));
    const uint64_t bnd = ((hdr - 1u) / E_LEN) * E_LEN;
    nls_seats_t seats;
    uint8_t app[64];
    nls_ctx_t *c;
    if (!sa) return -1;
    sa->h = hdr - 1u;
    sa->epoch_length = E_LEN;
    sa->boundary = bnd;
    sa->n_seg = n_seg;
    sa->seg = calloc(n_seg, sizeof(*sa->seg));
    sa->hold = calloc(2, sizeof(uint64_t));
    for (int i = 0; i < 2; i++) {
        sa->hn[i] = calloc(n_seg, 1);
        sa->hi[i] = calloc(n_seg * NODUS_SA_HOLDER_STRIDE, sizeof(uint16_t));
        if (!sa->hn[i] || !sa->hi[i]) { sa_free(sa); return -1; }
    }
    if (!sa->seg || !sa->hold) { sa_free(sa); return -1; }
    for (size_t i = 0; i < n_seg; i++) {
        sa->seg[i].k = i + 1u;
        memset(sa->seg[i].root, (int)(0x30 + i), 64);
        if (i == 1 && root2) memcpy(sa->seg[i].root, root2, 64);
        sa->seg[i].published_height = (i + 1u) * P_LEN + 2u * E_LEN;
    }
    sa->assigned = 1;
    memcpy(sa->me, g_lid.node_id.bytes, 64);
    if (assigned2) sa->hold[sa->n_hold++] = 2;
    memset(&seats, 0, sizeof(seats));
    memset(app, 0x5a, sizeof(app));
    c = nls_ctx_new(G.hub, sa, hdr - 1u, app, NODUS_SA_RULESET_GEN, bnd, E_LEN,
                    &seats, 0, sa_free);
    if (!c) { sa_free(sa); return -1; }
    (void)nls_publish(G.hub, c);
    (void)nls_note_trusted(G.hub, hdr);
    return 0;
}

static int light_start(const char *name) {
    nlsh_params_t p;
    nodus_sdb_t *sdb = NULL;
    nls_status_t ns;
    char path[720];
    memset(&G, 0, sizeof(G));
    if (mk_sub(name, G.dir, sizeof(G.dir)) != 0) return -1;
    snprintf(path, sizeof(path), "%s-seg", name);
    if (mk_sub(path, G.seg, sizeof(G.seg)) != 0) return -1;
    snprintf(path, sizeof(path), "%s/storage.db", G.dir);
    if (nodus_sdb_open(path, CHAIN, &sdb) != NODUS_SDB_CREATED) return -1;
    G.db = nlsh_db_new(sdb, 1);
    G.hub = nls_new();
    if (!G.db || !G.hub) return -1;
    memset(&ns, 0, sizeof(ns));
    ns.state = NLS_ST_ACTIVE;
    nls_status_update(G.hub, &ns);
    memset(&p, 0, sizeof(p));
    p.identity = &g_lid;
    p.chain_id = CHAIN;
    p.listen_ip = "127.0.0.2";
    p.external_ip = "";
    p.data_path = G.dir;
    p.seq_dir = G.dir;
    p.seg_dir = G.seg;
    p.epoch_length = E_LEN;
    p.hub = G.hub;
    p.db = G.db;
    p.embed.mono_ns = emb_mono;
    p.embed.wall_ms = emb_wall;
    p.embed.pinned_gen = emb_pin_gen;
    p.embed.pinned_get = emb_pin_get;
    p.embed.light_block = emb_light_block;
    p.test_lax = true;
    p.test_dial_src = "127.0.0.2";
    G.L = nlsh_new(&p);
    return G.L && nlsh_start(G.L) == 0 ? 0 : -1;
}

static void world_free(void) {
    nlsh_free(G.L);
    if (G.db) nlsh_db_free(G.db);
    if (G.hub) nls_free(G.hub);
    memset(&G, 0, sizeof(G));
    for (int i = 0; i < NV; i++) {
        if (V[i].built) nodus_p2p_host_free(&V[i].h);
        V[i].built = 0;
    }
}

static int world(const char *name) {
    for (int i = 0; i < NV; i++) if (v_build(i) != 0) return -1;
    return light_start(name);
}

static void pump_once(void) {
    nlsh_poll(G.L, 1);
    for (int i = 0; i < NV; i++)
        if (V[i].built) (void)nodus_p2p_host_poll(&V[i].h, 0);
}

#define WAIT(cond, ms, msg) do { \
    const int64_t e_ = now_ms() + (ms); \
    while (!(cond)) { \
        if (now_ms() > e_) CHECK(0, "timeout: " msg); \
        pump_once(); \
    } \
    g_checks++; \
} while (0)

static nlsb_stats_t fresh(void) {
    nlsb_stats_t s;
    nlsb_stats(nlsh_fresh(G.L), &s);
    return s;
}
static nlsf_stats_t files(void) {
    nlsf_stats_t s;
    nlsf_stats(nlsh_files(G.L), &s);
    return s;
}

/* ── the cases ───────────────────────────────────────────────────────── */

static int all_connected(void) {
    for (int i = 0; i < NV; i++)
        if (!nodus_p2p_host_has_peer(nlsh_host(G.L), V[i].sid)) return 0;
    return 1;
}

static int case_spans(void) {
    cmt_bsync_msg_t q;
    uint64_t asked = 0;
    uint8_t got[64];
    CHECK(world("spans") == 0, "the hosts");
    WAIT(all_connected(), 30000, "the four validators are connected");
    CHECK(publish(1, P_LEN + E_LEN, NULL, 0) == 0, "a header E above segment 1");
    WAIT(fresh().span_accepted >= 3, 60000, "blocks arrive over 0x40");
    /* V0 asks L for its status and for a block, with the span open */
    V[0].status_answers = V[0].no_blocks = 0;
    cmt_bsync_msg_init(&q);
    q.kind = CMT_BSYNC_MSG_STATUS_REQUEST;
    v_send(&V[0], g_lsid, &q);
    cmt_bsync_msg_init(&q);
    q.kind = CMT_BSYNC_MSG_BLOCK_REQUEST;
    q.height = (int64_t)P_LEN + 1;
    v_send(&V[0], g_lsid, &q);
    WAIT(fresh().spans_completed == 1, 300000, "the span is complete");
    WAIT(V[0].no_blocks >= 1, 20000, "the block request is answered");
    {   /* a second answer, or a late one to the status request that was sent
         * first on the same channel, would come within the flush throttle */
        const int64_t e = now_ms() + 1500;
        while (now_ms() < e) pump_once();
    }
    CHECK(V[0].status_answers == 0, "the status request is not answered");
    CHECK(V[0].no_blocks == 1, "one answer to the block request: no block");
    CHECK(fresh().closes == 0, "nobody was closed");
    CHECK(all_connected(), "every validator is still connected");
    for (int i = 0; i < NV; i++) {
        asked += V[i].block_reqs;
        CHECK(V[i].status_reqs > 0, "each was asked for its height");
    }
    CHECK(asked >= E_LEN, "and the blocks came from them");
    nlsh_db_lock(G.db);
    for (uint64_t h = P_LEN; h <= P_LEN + E_LEN; h++) {
        const nodus_sdb_rc_t rc = nodus_sdb_hash_at(nlsh_db_handle(G.db), h, got);
        if (rc != NODUS_SDB_OK || memcmp(got, FX.id[h - FX.base].hash, 64) != 0) {
            nlsh_db_unlock(G.db);
            CHECK(0, "the hashes of the span are the chain's");
        }
    }
    nlsh_db_unlock(G.db);
    world_free();
    return 0;
}

static int root_of_2(uint8_t root[64]) {
    uint8_t (*all)[64] = malloc((size_t)P_LEN * 64);
    int rc;
    if (!all) return -1;
    for (uint64_t i = 0; i < P_LEN; i++) memcpy(all[i], FX.id[1 + i].hash, 64);
    rc = dna_v2_segment_root(2, (const uint8_t (*)[64])all, root);
    free(all);
    return rc;
}

static int case_whole(void) {
    uint8_t root[64], got[64];
    nls_status_t st;
    nodus_sdb_rc_t rc;
    CHECK(root_of_2(root) == 0, "Root(2)");
    CHECK(world("whole") == 0, "the hosts");
    CHECK(publish(1, fx_hi(), NULL, 0) == 0, "segment 1 published, the longest span");
    WAIT(fresh().span_accepted >= 3, 60000, "the span is under way");
    /* the hash of height 2P + 1 is there already: without the claim the module
     * of the assigned files would ask for the list of segment 2 in the first
     * pass after the publication */
    nlsh_db_lock(G.db);
    rc = nodus_sdb_put_hashes(nlsh_db_handle(G.db), 2 * P_LEN + 1u,
                              (const uint8_t (*)[64])FX.id[2 * P_LEN + 1u - FX.base].hash, 1);
    nlsh_db_unlock(G.db);
    CHECK(rc == NODUS_SDB_OK, "the hash of the next segment's first block");
    CHECK(publish(2, fx_hi() + 1, root, 1) == 0, "segment 2 published and assigned");
    {
        const int64_t e = now_ms() + 600000;
        while (fresh().recorded == 0) {
            const nlsf_stats_t f = files();
            CHECK(now_ms() < e, "the file is built and recorded");
            CHECK(f.lists_requested == 0 && f.builds_opened == 0 &&
                  f.checks_opened == 0 && f.requests_sent == 0,
                  "the period is claimed: nothing is fetched");
            pump_once();
        }
    }
    CHECK(nodus_seg_held(G.seg, 2) == 1, "the file is held");
    nlsh_db_lock(G.db);
    rc = nodus_sdb_get_file(nlsh_db_handle(G.db), 2, got);
    nlsh_db_unlock(G.db);
    CHECK(rc == NODUS_SDB_OK && !memcmp(got, root, 64), "recorded with Root(2)");
    {   /* the claim is over and the module of the assigned files has the entry
         * of segment 2 from the time the file was absent: for several of the
         * deferral periods (by the clock, many passes) it must take it for
         * finished, not fetch a list of 1.1 MB, open a build or a check and end
         * in a disk error */
        const int64_t e = now_ms() + 4 * (NLSF_DEFER_NS / 1000000);
        nlsh_stats_t hs;
        while (now_ms() < e) {
            const nlsf_stats_t f = files();
            CHECK(f.lists_requested == 0 && f.builds_opened == 0 &&
                  f.checks_opened == 0 && f.requests_sent == 0 &&
                  f.write_errors == 0,
                  "the finished file is not taken up again");
            pump_once();
        }
        nlsh_stats(G.L, &hs);
        CHECK(hs.disk_error == 0 && !nlsf_write_error(nlsh_files(G.L)),
              "no disk error is reported");
        CHECK(nodus_seg_held(G.seg, 2) == 1, "the file is still held");
        nlsh_db_lock(G.db);
        rc = nodus_sdb_get_file(nlsh_db_handle(G.db), 2, got);
        nlsh_db_unlock(G.db);
        CHECK(rc == NODUS_SDB_OK && !memcmp(got, root, 64), "and still recorded");
    }
    WAIT((nls_status_get(G.hub, &st), st.periods_on_disk == 1), 10000, "`status` counts it");
    CHECK(files().files_done == 0 && files().lists_requested == 0, "and it was not fetched");
    CHECK(fresh().closes == 0 && fresh().errors == 0, "nobody closed, no error");
    world_free();
    return 0;
}

static int case_refused(void) {
    uint8_t root[64], got[64];
    nodus_sdb_rc_t rc;
    CHECK(root_of_2(root) == 0, "Root(2)");
    root[7] ^= 1;
    CHECK(world("refused") == 0, "the hosts");
    CHECK(publish(1, fx_hi(), NULL, 0) == 0, "segment 1 published, the longest span");
    WAIT(fresh().builds_finished == 1, 600000, "segment 2 is built");
    CHECK(nodus_seg_held(G.seg, 2) == 1, "and held");
    CHECK(publish(2, fx_hi() + 1, root, 1) == 0, "the chain published another root");
    WAIT(fresh().files_refused == 1, 30000, "the root differs");
    CHECK(nodus_seg_held(G.seg, 2) == 1, "the file stays: deletion has one place");
    nlsh_db_lock(G.db);
    rc = nodus_sdb_get_file(nlsh_db_handle(G.db), 2, got);
    nlsh_db_unlock(G.db);
    CHECK(rc == NODUS_SDB_NONE, "and was never recorded");
    WAIT(files().lists_requested >= 1, 30000, "the fetch of the assigned files takes over");
    CHECK(files().checks_opened == 0,
          "and opens nothing before it has the hashes under the published root");
    world_free();
    return 0;
}

int main(void) {
    static const struct { const char *name; int (*fn)(void); int whole; } cases[] = {
        { "spans", case_spans, 0 }, { "whole", case_whole, 1 }, { "refused", case_refused, 1 },
    };
    const char *tmp = getenv("TMPDIR");
    int rc = 0, ran = 0;
    snprintf(g_dir, sizeof(g_dir), "%s/test_light_storage_join.XXXXXX",
             tmp && *tmp ? tmp : "/tmp");
    if (!mkdtemp(g_dir)) { perror("mkdtemp"); return 1; }
    if (vs_build() != 0 || valset_protos() != 0 ||
        fx_build(P_LEN, MAXB, 0, 2 * P_LEN) != 0 ||
        ident_make(&g_lid, 0x71, 0xc1) != 0 ||
        cmt_p2p_pubkey_to_id(g_lid.pk.bytes, g_lsid) != CMT_OK) {
        fprintf(stderr, "the fixture could not be built\n");
        rm_all();
        return 1;
    }
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]) && !rc; i++) {
        if (cases[i].whole && P_LEN > 1000) continue;
        rc = cases[i].fn();
        if (rc) world_free();
        ran++;
        printf("%-8s %s\n", cases[i].name, rc ? "FAIL" : "ok");
        fflush(stdout);
    }
    fx_free();
    free(g_valset);
    free(g_valset_bad);
    rm_all();
    printf("%d checks, %d of 3 cases (epoch length %d), %s\n", g_checks, ran,
           (int)DNAC_EPOCH_LENGTH, rc ? "FAILED" : "all passed");
    return rc;
}
