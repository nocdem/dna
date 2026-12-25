/**
 * @file nodus/tests/test_p2p_admission.c
 * @brief Who may stay connected, members without a key, the replaceable
 *        dial list, the socket and memory budget, the own address at run
 *        time (light storage node plan 5.7, T11) — REAL loopback sockets,
 *        REAL ML-DSA-87 / ML-KEM-1024 keys, the REAL worker threads, the
 *        PRODUCTION filters (allow_duplicate_ip off, each host on its own
 *        127.0.0.x with a test-only dial source).
 *
 * ── WHAT IT PROVES ─────────────────────────────────────────────────────
 *  K1  A stranger that connects to the node, a stranger the node dials (its
 *      dial list) and a stranger learned through PEX never become a peer in
 *      either direction (the switch's refusal counter moves for the first
 *      two; the node never even dials the third); the same stranger IS dialed
 *      and becomes a peer once the row calls it eligible (the positive
 *      control: PEX would have used it). A second ordinary connection from a
 *      peer's IP is still refused as FILTERED. A peer that leaves the sets
 *      is dropped by nodus_p2p_host_sets_changed.
 *  K2  45 silent connections from one IP take one place, not 45: the node's
 *      inbound count stays at most 1 and a member connects at once.
 *  K3  Places full (listener cap 5, 2 reserved for unknown peers -> 3
 *      member places): a busy member is not closed for a newcomer (the
 *      newcomer is refused), a pinned peer is never closed, and once the
 *      members are idle the member idle longest makes room. A connected
 *      member that dials again from another address closes nobody.
 *  K4  The dial list is replaced while running: sized by the data (100
 *      entries), 145 refused with the old list kept, an entry that left is
 *      no longer redialed (a dead address that is being redialed when it
 *      leaves, and a peer whose connection ends later) while one that stayed
 *      is.
 *  K5  A member awaiting its key: an unsigned address is refused, its signed
 *      record is refused until the key is known and then taken; an id that
 *      joins the sets loses its old unsigned entry (purge).
 *  K6  Receive buffers: a message grows the 0x7E buffer, it goes back to the
 *      start size after delivery and the budget counter returns to 0; a
 *      message that would take the buffers above the budget closes the peer.
 *  K7  A new own address: sequence number higher, the record names the new
 *      address, the file holds the new number; when the number cannot be
 *      saved nothing changes (it is saved before the record is signed). A
 *      new run that learns its address only while it runs (0.0.0.0, no
 *      external address: the light node) goes on with the saved number, and
 *      signs nothing when the file cannot be read.
 *  K8  Holder dials: the places are bounded, a holder with no request for
 *      the idle time is closed, one that is touched stays; a connection
 *      that was there already takes no place and is not closed; a dial that
 *      fails gives its place back at once. With the random wait (here below
 *      400 ms, plan and reference: 3 s): the dial has its place at once and
 *      leaves later, never later than the wait; the waits differ; a peer
 *      that connects by itself meanwhile gives the place back, is not
 *      dialled and not closed for being idle.
 *  K9  A host without any optional row or budget behaves as before: a
 *      stranger becomes a peer, the listener ceiling is 40, no row is
 *      installed.
 *  K10 PEX dials at most max_num_outbound_peers members (here 1 of 2),
 *      also when they are named in unconditional_peer_ids (without the
 *      eligibility row such a peer would not be counted).
 *
 * ── PARAMETERS ─────────────────────────────────────────────────────────
 * Release or ASan/UBSan, no flag. allow_duplicate_ip off, addr_book_strict
 * off (the only filter off), default handshake times. The budget numbers are
 * SMALL on purpose and say so: listener cap 5, reserve 2, member idle time
 * 1 s (plan: 846, 40, 60 s), holder places 2 and idle 0.3 s (plan: 8, 60 s),
 * receive budget 600 000 bytes (plan: 256 MiB), PEX period 200 ms. Ports:
 * none fixed (port 0 of each host's own 127.0.0.x). Running time about
 * 90 s (K3 waits for a persistent redial of 5 s and more).
 *
 * ── WAITS ──────────────────────────────────────────────────────────────
 * Every wait counts PASSES of all hosts (MAX_PASSES, each pass at least
 * 1 ms per host, so the connection's 100 ms flush throttle is far inside
 * the bound); expiry FAILS the test, it is never skipped. Waits that need
 * real time (an idle time, a quiet period) also run on the monotonic clock
 * but inside the same pass bound.
 *
 * ── WHAT IT LEAVES BEHIND ──────────────────────────────────────────────
 * /tmp/test_p2p_admission_XXXXXX with a directory per host (the own-record
 * sequence file, an address book file); removed on success (the removal is
 * a CHECK), kept (path logged) on failure.
 *
 * ── HOW IT CAN PASS FALSELY ────────────────────────────────────────────
 *  · "never becomes a peer" is shown over a bounded observation, after the
 *    refusal counter proves the attempt happened (K1); the PEX case shows
 *    the address was in the book and the control then dials it.
 *  · K3 closes members by idle time; the idle time here is 1 s, so a very
 *    slow machine could see a "busy" member as idle; the busy phase sends
 *    every 100 ms, an order of magnitude inside it.
 *  · K6 reads the buffer size from the peer's connection structure, not
 *    from process memory.
 *
 * ── SINGLE-LINE BREAKS (one at a time; the named case must FAIL; each
 *    still compiles with -Werror) ────────────────────────────────────────
 *  K1  cmt_p2p_switch.c filter_peer: `== CMT_P2P_PEER_CLASS_NONE) {` of the
 *      eligibility test -> `== -1) {` (nobody is refused); cmt_p2p_pex.c
 *      ensure_peers: `== CMT_P2P_PEER_CLASS_NONE) {` -> `== -1) {` (PEX dials
 *      strangers); cmt_p2p_switch.c recheck_eligibility: `!= CMT_P2P_PEER_
 *      CLASS_NONE) {` -> `!= -1) {` (nobody is dropped).
 *  K2  cmt_p2p_transport.c cmt_p2p_transport_accept: `!t->cfg.
 *      allow_duplicate_ip &&` -> `0 &&` (the first of the two places; the
 *      second, a dialed connection, is not this case).
 *  K3  cmt_p2p_switch.c member_place: `if (members < places) {` -> `if (1) {`
 *      (no limit); `>= sw->member_idle_ns` -> `>= 0` (a busy member is
 *      closed); in the loop `q->outbound ||` -> `q->outbound || 0 ||` does
 *      nothing, so for the pinned case change
 *      `!= CMT_P2P_PEER_CLASS_MEMBER) {` of that loop to `== -1) {` (every
 *      peer, a pinned one too, may be chosen to close); the twin: delete the
 *      `cmt_p2p_peer_set_get(&sw->peers, p->id) != NULL ||` line.
 *  K4  nodus_p2p_host.c set_dial_list: `n > NODUS_P2P_DIAL_LIST_MAX` ->
 *      `n > 100000`; cmt_p2p_switch.c reconnect_timers: `if (!listed) {` ->
 *      `if (0) {`.
 *  K5  cmt_p2p_addrbook.c is_bonded: delete the `is_member` branch; the
 *      purge half: nodus_p2p_host.c sets_changed: delete the
 *      purge_bonded_ids call.
 *  K6  cmt_p2p_mconn.c: delete the `channel_shrink(ch);` call after
 *      on_receive; for the limit change `> ch->budget_max - delta` ->
 *      `> ch->budget_max * 1000`.
 *  K7  nodus_p2p_host.c own_sign: change `if (seq_write(p, seq) != 0) {` to
 *      `if (0) {` (signs without saving); in nodus_p2p_host_set_own_address
 *      `!h->have_own_rec &&` to `0 &&` (a new run begins again at 1), and delete the `return -1;`
 *      after the failed seq_read there (an emptied file: signs 1).
 *  K8  nodus_p2p_host.c holders_tick: `< h->budget.holder_idle_ns) {` to
 *      `< INT64_MAX) {` (nobody is closed); `cmt_p2p_switch_is_dialing(&h->sw,
 *      na->id)` to `true` (a failed dial keeps its place); in holder_dial
 *      `h->n_holders >= places` to `0`; `nodus_p2p_host_has_peer(h, na.id)`
 *      there to `0` (the connection that was there: the dial is refused);
 *      in holders_tick delete `!cmt_p2p_peer_is_persistent(peer) &&` (the
 *      persistent peer is closed and not dialed again); in holder_dial
 *      `h->budget.holder_jitter_ns > 0` to `0` (the dial leaves at once), the
 *      random term to `h->budget.holder_jitter_ns` (every wait is the same);
 *      in holders_tick `&& peer == NULL) {` to `) {` with the place kept (the
 *      place of a peer that connected by itself is not given back).
 *  K10 cmt_p2p_switch.c num_peers: `sw->peer_class != NULL` -> `0`; the
 *      inbound side of the same rule is in K3: `sw->peer_class == NULL &&`
 *      in accept_one -> `1 &&` (the members do not all get in).
 *  K9  nodus_p2p_host.c init: change `tc.max_incoming_cap = p->budget.
 *      listener_cap;` to `tc.max_incoming_cap = 846;`.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "net/nodus_p2p_host.h"
#include "crypto/nodus_sign.h"
#include "crypto/hash/qgp_sha3.h"
#include "crypto/sign/qgp_dilithium.h"
#include "crypto/enc/qgp_mlkem.h"
#include "crypto/utils/qgp_log.h"
#include "dnac/cmt_p2p_peer.h"
#include "dnac/cmt_p2p_pex.h"

#define LOG_TAG "TEST_P2P_ADMISSION"

#define TEST_CH        0x7E
#define TEST_START_CAP 1024                 /* the channel's start buffer   */
#define TEST_MSG_CAP   (4 * 1024 * 1024)
#define MAX_PASSES     30000
#define NN             10

static int g_checks = 0;

#define CHECK(cond, msg) do {                                              \
    if (!(cond)) {                                                         \
        QGP_LOG_ERROR(LOG_TAG, "CHECK failed at %s:%d: %s", __FILE__,      \
                      __LINE__, (msg));                                    \
        rc = 1;                                                            \
        goto out;                                                          \
    }                                                                      \
    g_checks++;                                                            \
} while (0)

/* ── identities and nodes ───────────────────────────────────────────── */

static int ident_make(nodus_identity_t *id, uint8_t dsa_seed, uint8_t kem_coin)
{
    uint8_t seed[32];
    uint8_t coins[QGP_MLKEM1024_COINS_BYTES];

    memset(id, 0, sizeof(*id));
    memset(seed, dsa_seed, sizeof(seed));
    if (qgp_dsa87_keypair_derand(id->pk.bytes, id->sk.bytes, seed) != 0 ||
        qgp_sha3_512(id->pk.bytes, NODUS_PK_BYTES, id->node_id.bytes) != 0) {
        return -1;
    }
    memset(coins, kem_coin, sizeof(coins));
    if (qgp_mlkem1024_keypair_derand(id->mlkem_pk, id->mlkem_sk, coins) != 0) {
        return -1;
    }
    id->has_mlkem = true;
    return 0;
}

typedef struct {
    int  n;                                 /* messages received            */
    char from[CMT_P2P_ID_CAP];
    const size_t *recv_used;                /* the host's receive budget    */
    size_t used_at_delivery;                /* its value inside receive()   */
} rx_t;

static const cmt_p2p_ch_desc_t g_test_desc[1] = { {
    .id = TEST_CH,
    .priority = 1,
    .send_queue_capacity = 4,
    .recv_buffer_capacity = TEST_START_CAP,
    .recv_message_capacity = TEST_MSG_CAP,
} };

static const cmt_p2p_ch_desc_t *t_channels(void *ctx, int *n)
{
    (void)ctx;
    *n = 1;
    return g_test_desc;
}

static void t_peer(void *ctx, cmt_p2p_peer_t *peer)
{
    (void)ctx;
    (void)peer;
}

static void t_remove(void *ctx, cmt_p2p_peer_t *peer, int reason)
{
    (void)ctx;
    (void)peer;
    (void)reason;
}

static void t_receive(void *ctx, cmt_p2p_peer_t *src, uint8_t ch_id,
                      const uint8_t *msg, size_t len)
{
    rx_t *rx = (rx_t *)ctx;

    (void)ch_id;
    (void)msg;
    (void)len;
    snprintf(rx->from, sizeof(rx->from), "%s", cmt_p2p_peer_id(src));
    if (rx->recv_used != NULL) {
        rx->used_at_delivery = *rx->recv_used;
    }
    rx->n++;
}

typedef struct {
    nodus_identity_t   id;
    nodus_p2p_host_t   h;
    rx_t               rx;
    char               dir[256];
    char               sid[CMT_P2P_ID_CAP];
    char               ipstr[24];
    cmt_p2p_ip_t       ip;
    uint16_t           port;
    bool               built;
} node_t;

static node_t N[NN];
static int    g_dirs;                       /* host directories made so far  */

/* The test's policy: per node index. */
static int  g_class[NN];                    /* CMT_P2P_PEER_CLASS_*          */
static bool g_member_row[NN];               /* the book's "is a member" row  */
static bool g_key_known[NN];                /* bonded_pubkey answers         */

static int idx_of(const char *id)
{
    int i;

    for (i = 0; i < NN; i++) {
        if (N[i].sid[0] != '\0' && strcmp(N[i].sid, id) == 0) {
            return i;
        }
    }
    return -1;
}

static int pol_class(void *ctx, const char *id)
{
    int i = idx_of(id);

    (void)ctx;
    return i >= 0 ? g_class[i] : CMT_P2P_PEER_CLASS_NONE;
}

static bool pol_is_member(void *ctx, const char *id)
{
    int i = idx_of(id);

    (void)ctx;
    return i >= 0 && g_member_row[i];
}

static int pol_bonded_count(void *ctx)
{
    int i, n = 0;

    (void)ctx;
    for (i = 0; i < NN; i++) {
        n += g_class[i] != CMT_P2P_PEER_CLASS_NONE ? 1 : 0;
    }
    return n;
}

static bool pol_bonded_pubkey(void *ctx, const char *id,
                              uint8_t pk[QGP_DSA87_PUBLICKEYBYTES])
{
    int i = idx_of(id);

    (void)ctx;
    if (i < 0 || !g_key_known[i]) {
        return false;
    }
    memcpy(pk, N[i].id.pk.bytes, QGP_DSA87_PUBLICKEYBYTES);
    return true;
}

typedef struct {
    const char *ip;
    int         npersist;
    int         persist[4];
    bool        pex;
    bool        rows;                       /* peer_class, is_member, bonded_count */
    bool        nostart;
    int         max_inbound;                /* 0 = the default 40            */
    int         max_outbound;               /* 0 = the default 10            */
    int         nuncond;                    /* unconditional_peer_ids        */
    int         uncond[2];
    int         twin_of;                    /* > 0: the identity of node
                                             * twin_of - 1 (default: own)    */
    const char *dir;                        /* the folder of an earlier build
                                             * (default: a new one)          */
    nodus_p2p_budget_t bud;
} spec_t;

static int node_build(int i, const char *root, const uint8_t chain[32],
                      const spec_t *s)
{
    static const uint8_t chans[1] = { TEST_CH };
    node_t *n = &N[i];
    nodus_p2p_host_params_t prm;
    nodus_p2p_config_t cfg;
    cmt_p2p_reactor_t r;
    char persist[CMT_P2P_NETADDR_STR_MAX];
    int k;

    memset(n, 0, sizeof(*n));
    if (s->dir != NULL) {
        snprintf(n->dir, sizeof(n->dir), "%s", s->dir);
    } else {
        snprintf(n->dir, sizeof(n->dir), "%s/N%d", root, g_dirs++);
    }
    snprintf(n->ipstr, sizeof(n->ipstr), "%s", s->ip);
    if ((s->dir == NULL && mkdir(n->dir, 0700) != 0) ||
        ident_make(&n->id, (uint8_t)(0x31 + (s->twin_of > 0 ? s->twin_of - 1 : i)),
                   (uint8_t)(0x91 + (s->twin_of > 0 ? s->twin_of - 1 : i))) != 0 ||
        cmt_p2p_pubkey_to_id(n->id.pk.bytes, n->sid) != CMT_OK ||
        !cmt_p2p_ip_parse(s->ip, strlen(s->ip), &n->ip)) {
        return -1;
    }
    nodus_p2p_config_default(&cfg);
    cfg.pex = s->pex;
    cfg.addr_book_strict = false;           /* the only filter off */
    cfg.allow_duplicate_ip = false;         /* production */
    if (s->max_inbound > 0) {
        cfg.max_num_inbound_peers = s->max_inbound;
    }
    if (s->max_outbound > 0) {
        cfg.max_num_outbound_peers = s->max_outbound;
    }
    for (k = 0; k < s->npersist; k++) {
        snprintf(persist, sizeof(persist), "%s@%s:%u", N[s->persist[k]].sid,
                 N[s->persist[k]].ipstr, (unsigned)N[s->persist[k]].port);
        if (nodus_p2p_config_add_persistent(&cfg, persist) != 0) {
            return -1;
        }
    }
    for (k = 0; k < s->nuncond; k++) {
        if (nodus_p2p_config_add_unconditional(&cfg, N[s->uncond[k]].sid) != 0) {
            return -1;
        }
    }
    memset(&r, 0, sizeof(r));
    r.name = "TEST";
    r.ctx = &n->rx;
    r.get_channels = t_channels;
    r.add_peer = t_peer;
    r.remove_peer = t_remove;
    r.receive = t_receive;
    memset(&prm, 0, sizeof(prm));
    prm.identity = &n->id;
    prm.chain_id = chain;
    prm.cfg = &cfg;
    prm.listen_ip = s->ip;
    prm.listen_port = 0;
    prm.external_ip = "";
    prm.data_path = n->dir;
    prm.seq_dir = n->dir;
    prm.open_listener = true;
    prm.channels = chans;
    prm.n_channels = 1;
    prm.reactors = &r;
    prm.n_reactors = 1;
    prm.policy.bonded_pubkey = pol_bonded_pubkey;
    if (s->rows) {
        prm.policy.peer_class = pol_class;
        prm.policy.is_member = pol_is_member;
        prm.policy.bonded_count = pol_bonded_count;
    }
    prm.budget = s->bud;
    n->built = true;
    if (nodus_p2p_host_init(&n->h, &prm) != 0 ||
        nodus_p2p_host_set_dial_source(&n->h, s->ip) != 0) {
        return -1;
    }
    if (n->h.pex != NULL) {
        cmt_p2p_pex_set_ensure_peers_period(n->h.pex, 200LL * 1000 * 1000);
    }
    if (!s->nostart && nodus_p2p_host_start(&n->h) != 0) {
        return -1;
    }
    n->rx.recv_used = &n->h.recv_used;
    n->port = nodus_p2p_host_listen_port(&n->h);
    return n->port != 0 ? 0 : -1;
}

static void node_free(int i)
{
    if (N[i].built) {
        nodus_p2p_host_free(&N[i].h);
        N[i].built = false;
    }
}

static void free_all(void)
{
    int i;

    for (i = 0; i < NN; i++) {
        node_free(i);
        N[i].sid[0] = '\0';
        g_class[i] = 0;
        g_member_row[i] = false;
        g_key_known[i] = false;
    }
}

/* ── driving ────────────────────────────────────────────────────────── */

typedef bool (*pred_fn)(void *ctx);

static int64_t mono_ns(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

/* One pass of every built host. False when a host is not running. */
static bool pass_all(void)
{
    int i;

    for (i = 0; i < NN; i++) {
        if (N[i].built && nodus_p2p_host_poll(&N[i].h, 1) != 0) {
            return false;
        }
    }
    return true;
}

/* Poll until `pred` holds; false at the pass bound or when `watch` fails. */
static bool drive(pred_fn pred, void *ctx, pred_fn watch, void *wctx)
{
    int pass;

    for (pass = 0; pass < MAX_PASSES; pass++) {
        if (!pass_all()) {
            return false;
        }
        if (watch != NULL && !watch(wctx)) {
            return false;
        }
        if (pred(ctx)) {
            return true;
        }
    }
    return false;
}

/* Run for `ms` of monotonic time inside the pass bound; `watch` must hold
 * the whole time. False at the pass bound or when `watch` fails. */
static bool spin_ms(int ms, pred_fn watch, void *wctx)
{
    int64_t end = mono_ns() + (int64_t)ms * 1000000LL;
    int pass;

    for (pass = 0; pass < MAX_PASSES; pass++) {
        if (!pass_all() || (watch != NULL && !watch(wctx))) {
            return false;
        }
        if (mono_ns() >= end) {
            return true;
        }
    }
    return false;
}

typedef struct {
    int a, b;
} pair_t;

static bool pred_peer(void *ctx)
{
    const pair_t *p = (const pair_t *)ctx;

    return nodus_p2p_host_has_peer(&N[p->a].h, N[p->b].sid);
}

static bool pred_no_peer(void *ctx)
{
    const pair_t *p = (const pair_t *)ctx;

    return !nodus_p2p_host_has_peer(&N[p->a].h, N[p->b].sid);
}

static void rmrf(const char *root)
{
    static const char *const names[] = { "nodus.addr_seq", "nodus.addr_seq.tmp",
                                         "p2p_addrbook.pb", "p2p_addrbook.pb.tmp" };
    char p[512];
    int i, k;

    for (i = 0; i < g_dirs; i++) {
        for (k = 0; k < 4; k++) {
            snprintf(p, sizeof(p), "%s/N%d/%s", root, i, names[k]);
            (void)unlink(p);
        }
        snprintf(p, sizeof(p), "%s/N%d/nodus.addr_seq", root, i);
        (void)rmdir(p);                     /* K7 makes it a directory once */
        snprintf(p, sizeof(p), "%s/N%d", root, i);
        (void)rmdir(p);
    }
}

static cmt_p2p_netaddr_t addr_of(int i)
{
    cmt_p2p_netaddr_t na;

    memset(&na, 0, sizeof(na));
    (void)cmt_p2p_netaddr_new(N[i].sid, &N[i].ip, N[i].port, &na);
    return na;
}

/* "id@ip:port" of node `i`. */
static void str_of(int i, char out[CMT_P2P_NETADDR_STR_MAX])
{
    snprintf(out, CMT_P2P_NETADDR_STR_MAX, "%s@%s:%u", N[i].sid, N[i].ipstr,
             (unsigned)N[i].port);
}

/* The host's own transport still refuses a second ordinary connection from
 * `from`'s IP (the production filter), exactly as in production. */
static bool filtered(int host, int from)
{
    int slot = -1;
    uint64_t gen = 0;
    int inb = N[host].h.t.n_inbound;
    int rc = cmt_p2p_transport_accept(&N[host].h.t, &N[from].ip, 55555, 0, &slot, &gen);

    return rc == CMT_P2P_ERR_REJECTED_FILTERED && N[host].h.t.n_inbound == inb;
}

/* ── K1: strangers, in both directions, and through PEX ─────────────── */

enum { K1_M = 0, K1_P, K1_X1, K1_X2, K1_X3 };

static bool pred_k1_refused2(void *ctx)
{
    (void)ctx;
    return N[K1_M].h.sw.n_refused_class >= 2;
}

static bool pred_k1_x3_in_book(void *ctx)
{
    cmt_p2p_netaddr_t na = addr_of(K1_X3);

    (void)ctx;
    return N[K1_M].h.book != NULL && cmt_p2p_addrbook_has_address(N[K1_M].h.book, &na);
}

/* No stranger is ever a peer of M, and M never dials X3 while it is one. */
static bool watch_k1(void *ctx)
{
    cmt_p2p_netaddr_t na = addr_of(K1_X3);

    (void)ctx;
    return !nodus_p2p_host_has_peer(&N[K1_M].h, N[K1_X1].sid) &&
           !nodus_p2p_host_has_peer(&N[K1_M].h, N[K1_X2].sid) &&
           !nodus_p2p_host_has_peer(&N[K1_M].h, N[K1_X3].sid) &&
           !cmt_p2p_switch_is_dialing_or_existing_address(&N[K1_M].h.sw, &na);
}

static int run_k1(const char *root, const uint8_t chain[32])
{
    int rc = 0;
    spec_t sp;
    pair_t pm = { K1_M, K1_P }, px3 = { K1_M, K1_X3 };
    char dial[2][CMT_P2P_NETADDR_STR_MAX];
    const char *list[1];
    cmt_p2p_netaddr_t na3, src;
    int dropped;

    free_all();
    g_class[K1_P] = CMT_P2P_PEER_CLASS_MEMBER;          /* the only eligible one */
    g_key_known[K1_P] = true;
    memset(&sp, 0, sizeof(sp));
    sp.ip = "127.0.0.31";
    CHECK(node_build(K1_X2, root, chain, &sp) == 0, "K1: X2");
    sp.ip = "127.0.0.32";
    CHECK(node_build(K1_X3, root, chain, &sp) == 0, "K1: X3");
    sp.ip = "127.0.0.30";
    sp.rows = true;
    sp.pex = true;
    CHECK(node_build(K1_M, root, chain, &sp) == 0, "K1: M (eligibility row, PEX)");
    CHECK(N[K1_M].h.book != NULL, "K1: M has a book");
    sp.ip = "127.0.0.33";
    sp.rows = false;
    sp.npersist = 1;
    sp.persist[0] = K1_M;
    CHECK(node_build(K1_P, root, chain, &sp) == 0, "K1: P (member)");
    sp.ip = "127.0.0.34";
    sp.pex = false;
    CHECK(node_build(K1_X1, root, chain, &sp) == 0, "K1: X1 (a stranger that dials M)");
    CHECK(drive(pred_peer, &pm, NULL, NULL), "K1: the member P connected");
    CHECK(filtered(K1_M, K1_P), "K1: a second ordinary connection from P's IP is FILTERED");
    /* the stranger that dials M, and the stranger M dials */
    str_of(K1_X2, dial[0]);
    list[0] = dial[0];
    CHECK(nodus_p2p_host_set_dial_list(&N[K1_M].h, list, 1) == 0, "K1: M's dial list = X2");
    CHECK(drive(pred_k1_refused2, NULL, watch_k1, NULL),
          "K1: both strangers were refused after authentication and none became a peer");
    /* the stranger learned through PEX: P's book holds X3, M asks P for it */
    na3 = addr_of(K1_X3);
    CHECK(cmt_p2p_netaddr_new(N[K1_P].sid, &N[K1_P].ip, N[K1_P].port, &src) == CMT_OK,
          "K1: source address");
    CHECK(cmt_p2p_addrbook_add_address(N[K1_P].h.book, &na3, &src) == CMT_P2P_AB_OK,
          "K1: X3's address enters P's book");
    CHECK(drive(pred_k1_x3_in_book, NULL, watch_k1, NULL),
          "K1: M learned X3's address through PEX");
    CHECK(spin_ms(1500, watch_k1, NULL),
          "K1: M never dialed the PEX stranger (it was in the book for 1.5 s)");
    /* the control: the same address, eligible, IS dialed and becomes a peer */
    g_class[K1_X3] = CMT_P2P_PEER_CLASS_MEMBER;
    CHECK(nodus_p2p_host_sets_changed(&N[K1_M].h, NULL, 0) == 0, "K1: nobody to drop");
    CHECK(drive(pred_peer, &px3, NULL, NULL),
          "K1: once eligible, the PEX address is dialed and X3 becomes a peer");
    /* a peer that leaves the sets is dropped */
    g_class[K1_P] = CMT_P2P_PEER_CLASS_NONE;
    dropped = nodus_p2p_host_sets_changed(&N[K1_M].h, NULL, 0);
    CHECK(dropped >= 1, "K1: the peer that left the sets is dropped");
    CHECK(!nodus_p2p_host_has_peer(&N[K1_M].h, N[K1_P].sid), "K1: P is no peer of M");
out:
    return rc;
}

/* ── K2: 45 silent connections from one IP ──────────────────────────── */

static int raw_connect(const char *src, const char *dst, uint16_t port)
{
    struct sockaddr_in a;
    int fd = socket(AF_INET, SOCK_STREAM, 0);

    if (fd < 0) {
        return -1;
    }
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    inet_pton(AF_INET, src, &a.sin_addr);
    if (bind(fd, (struct sockaddr *)&a, sizeof(a)) != 0) {
        close(fd);
        return -1;
    }
    a.sin_port = htons(port);
    inet_pton(AF_INET, dst, &a.sin_addr);
    if (connect(fd, (struct sockaddr *)&a, sizeof(a)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static bool watch_k2(void *ctx)
{
    (void)ctx;
    return N[0].h.t.n_inbound <= 2;          /* one silent place, a member at most */
}

static int run_k2(const char *root, const uint8_t chain[32])
{
    int rc = 0, i, fds[45], nfd = 0;
    spec_t sp;
    pair_t pm = { 0, 1 };

    free_all();
    g_class[1] = CMT_P2P_PEER_CLASS_MEMBER;
    memset(&sp, 0, sizeof(sp));
    sp.ip = "127.0.0.50";
    sp.rows = true;
    CHECK(node_build(0, root, chain, &sp) == 0, "K2: M");
    sp.ip = "127.0.0.51";
    sp.rows = false;
    sp.npersist = 1;
    sp.persist[0] = 0;
    CHECK(node_build(1, root, chain, &sp) == 0, "K2: the member");
    for (i = 0; i < 45; i++) {
        fds[nfd] = raw_connect("127.0.0.60", "127.0.0.50", N[0].port);
        CHECK(fds[nfd] >= 0, "K2: a silent connection");
        nfd++;
    }
    CHECK(spin_ms(400, watch_k2, NULL),
          "K2: 45 silent connections from one IP hold at most one place");
    CHECK(drive(pred_peer, &pm, watch_k2, NULL), "K2: the member still gets in");
out:
    for (i = 0; i < nfd; i++) {
        close(fds[i]);
    }
    return rc;
}

/* ── K3: places full ────────────────────────────────────────────────── */

enum { K3_M = 0, K3_M1, K3_M2, K3_M3, K3_V, K3_M4, K3_TWIN };
static const int K3_MEMBERS[4] = { K3_M1, K3_M2, K3_M3, K3_M4 };
static int64_t g_busy_next;

static int k3_members_connected(void)
{
    int i, n = 0;

    for (i = 0; i < 4; i++) {
        n += nodus_p2p_host_has_peer(&N[K3_M].h, N[K3_MEMBERS[i]].sid) ? 1 : 0;
    }
    return n;
}

/* The members that are connected send M a message every 100 ms; nothing may
 * be closed for room meanwhile. */
static bool watch_k3_busy(void *ctx)
{
    static const uint8_t b = 1;
    int64_t now = mono_ns();
    int i;

    (void)ctx;
    if (now >= g_busy_next) {
        g_busy_next = now + 100LL * 1000 * 1000;
        for (i = 0; i < 4; i++) {
            if (nodus_p2p_host_has_peer(&N[K3_MEMBERS[i]].h, N[K3_M].sid)) {
                (void)nodus_p2p_host_send(&N[K3_MEMBERS[i]].h, N[K3_M].sid, TEST_CH, &b, 1);
            }
        }
    }
    return N[K3_M].h.sw.n_closed_for_room == 0;
}

static bool pred_k3_refused(void *ctx)
{
    (void)ctx;
    return N[K3_M].h.sw.n_refused_places >= 1;
}

static bool pred_k3_closed(void *ctx)
{
    (void)ctx;
    return N[K3_M].h.sw.n_closed_for_room >= 1;
}

static bool pred_k3_twin_refused(void *ctx)
{
    (void)ctx;
    return cmt_p2p_switch_is_reconnecting(&N[K3_TWIN].h.sw, N[K3_M].sid);
}

static bool pred_k3_three(void *ctx)
{
    pair_t pv = { K3_M, K3_V };

    (void)ctx;
    return k3_members_connected() >= 3 && pred_peer(&pv);
}

static int run_k3(const char *root, const uint8_t chain[32])
{
    int rc = 0, i;
    spec_t sp;
    pair_t pv = { K3_M, K3_V };

    free_all();
    for (i = 0; i < 4; i++) {
        g_class[K3_MEMBERS[i]] = CMT_P2P_PEER_CLASS_MEMBER;
    }
    g_class[K3_V] = CMT_P2P_PEER_CLASS_PINNED;
    memset(&sp, 0, sizeof(sp));
    sp.ip = "127.0.0.40";
    sp.rows = true;
    sp.max_inbound = 2;                       /* 2 + 5 eligible, capped at 5 */
    sp.bud.listener_cap = 5;
    sp.bud.member_reserve = 2;                /* 3 member places */
    sp.bud.member_idle_ns = 1000LL * 1000 * 1000;
    CHECK(node_build(K3_M, root, chain, &sp) == 0, "K3: M");
    CHECK(cmt_p2p_transport_max_incoming(&N[K3_M].h.t) == 5, "K3: the ceiling is 5");
    sp.rows = false;
    sp.max_inbound = 0;
    memset(&sp.bud, 0, sizeof(sp.bud));
    sp.npersist = 1;
    sp.persist[0] = K3_M;
    for (i = 0; i < 4; i++) {
        char ipb[24];

        snprintf(ipb, sizeof(ipb), "127.0.0.%d", 41 + i);
        sp.ip = ipb;
        CHECK(node_build(K3_MEMBERS[i], root, chain, &sp) == 0, "K3: a member");
    }
    sp.ip = "127.0.0.45";
    CHECK(node_build(K3_V, root, chain, &sp) == 0, "K3: the pinned peer");
    g_busy_next = 0;
    /* busy members: the fourth is refused, nobody is closed for it */
    CHECK(drive(pred_k3_refused, NULL, watch_k3_busy, NULL),
          "K3: with every member busy, the newcomer is refused and nobody is closed");
    CHECK(k3_members_connected() == 3, "K3: three members stay");
    CHECK(drive(pred_peer, &pv, watch_k3_busy, NULL), "K3: the pinned peer connects");
    CHECK(drive(pred_k3_three, NULL, watch_k3_busy, NULL), "K3: members and pinned peer all in");
    /* idle members: a persistent redial of the refused one finds an idle
     * member to close */
    CHECK(drive(pred_k3_closed, NULL, NULL, NULL),
          "K3: once the members are idle, the one idle longest makes room");
    CHECK(nodus_p2p_host_has_peer(&N[K3_M].h, N[K3_V].sid),
          "K3: the pinned peer was not closed to make room");
    CHECK(k3_members_connected() == 3, "K3: still three members: one out, the newcomer in");
    /* A member that is connected dials again from another address while every
     * member is idle: it is refused as a duplicate and nobody is closed for
     * it. The member without a place goes away first, its own redial would
     * close somebody rightly. */
    {
        int in = 0, closed;

        for (i = 0; i < 4; i++) {
            if (nodus_p2p_host_has_peer(&N[K3_M].h, N[K3_MEMBERS[i]].sid)) {
                in = K3_MEMBERS[i];
            } else {
                node_free(K3_MEMBERS[i]);
            }
        }
        CHECK(spin_ms(1200, NULL, NULL) && k3_members_connected() == 3,
              "K3: three idle members");
        closed = N[K3_M].h.sw.n_closed_for_room;
        sp.ip = "127.0.0.46";
        sp.twin_of = in + 1;
        CHECK(node_build(K3_TWIN, root, chain, &sp) == 0, "K3: the twin");
        CHECK(drive(pred_k3_twin_refused, NULL, NULL, NULL), "K3: the twin is refused");
        CHECK(spin_ms(300, NULL, NULL) && N[K3_M].h.sw.n_closed_for_room == closed &&
              k3_members_connected() == 3,
              "K3: nobody was closed for a peer that is connected already");
    }
out:
    return rc;
}

/* ── K4: the dial list ──────────────────────────────────────────────── */

enum { K4_M = 0, K4_A, K4_B, K4_M2 };

static bool pred_k4_reconnecting_b(void *ctx)
{
    (void)ctx;
    return cmt_p2p_switch_is_reconnecting(&N[K4_M].h.sw, N[K4_B].sid);
}

/* An address nobody listens on: M keeps redialing it while it is listed. */
#define K4_DEAD_ID \
    "00000000000000000000000000000000000000000000000000000000000dead0"

static bool pred_k4_reconnecting_dead(void *ctx)
{
    (void)ctx;
    return cmt_p2p_switch_is_reconnecting(&N[K4_M].h.sw, K4_DEAD_ID);
}

static bool pred_k4_dead_given_up(void *ctx)
{
    return !pred_k4_reconnecting_dead(ctx);
}

static int run_k4(const char *root, const uint8_t chain[32])
{
    int rc = 0, i;
    spec_t sp;
    pair_t ma = { K4_M, K4_A }, mb = { K4_M, K4_B };
    char sa[CMT_P2P_NETADDR_STR_MAX], sb[CMT_P2P_NETADDR_STR_MAX];
    const char *l2[3], *l1[1];
    static char big[150][CMT_P2P_NETADDR_STR_MAX];
    const char *bigp[150];
    cmt_p2p_peer_t *pr;

    free_all();
    memset(&sp, 0, sizeof(sp));
    sp.ip = "127.0.0.71";
    CHECK(node_build(K4_A, root, chain, &sp) == 0, "K4: A");
    sp.ip = "127.0.0.72";
    CHECK(node_build(K4_B, root, chain, &sp) == 0, "K4: B");
    sp.ip = "127.0.0.70";
    CHECK(node_build(K4_M, root, chain, &sp) == 0, "K4: M");
    str_of(K4_A, sa);
    str_of(K4_B, sb);
    l2[0] = sa;
    l2[1] = sb;
    l2[2] = K4_DEAD_ID "@127.0.0.79:9";
    CHECK(nodus_p2p_host_set_dial_list(&N[K4_M].h, l2, 3) == 0, "K4: the list [A, B, a dead address]");
    CHECK(drive(pred_peer, &ma, NULL, NULL) && drive(pred_peer, &mb, NULL, NULL),
          "K4: both are dialed and connected");
    l1[0] = sb;
    /* an entry that is being redialed when it leaves the list (its next dial
     * is at most 8 s away: 5 s and up to 3 s of random time) */
    CHECK(drive(pred_k4_reconnecting_dead, NULL, NULL, NULL), "K4: M keeps redialing the dead address");
    CHECK(nodus_p2p_host_set_dial_list(&N[K4_M].h, l2, 2) == 0, "K4: the list [A, B] without the dead address");
    CHECK(drive(pred_k4_dead_given_up, NULL, NULL, NULL), "K4: the dead address left the list: its redial ends");
    /* A leaves the list first, its connection ends later */
    CHECK(nodus_p2p_host_set_dial_list(&N[K4_M].h, l1, 1) == 0, "K4: the list [B]");
    pr = cmt_p2p_peer_set_get(cmt_p2p_switch_peers(&N[K4_A].h.sw), N[K4_M].sid);
    CHECK(pr != NULL, "K4: A holds M");
    cmt_p2p_switch_stop_peer_gracefully(&N[K4_A].h.sw, pr);
    {
        pair_t gone = { K4_M, K4_A };

        CHECK(drive(pred_no_peer, &gone, NULL, NULL), "K4: M lost A");
    }
    CHECK(spin_ms(300, NULL, NULL), "K4: a moment");
    CHECK(!cmt_p2p_switch_is_reconnecting(&N[K4_M].h.sw, N[K4_A].sid),
          "K4: A left the list: it is not redialed");
    pr = cmt_p2p_peer_set_get(cmt_p2p_switch_peers(&N[K4_B].h.sw), N[K4_M].sid);
    CHECK(pr != NULL, "K4: B holds M");
    cmt_p2p_switch_stop_peer_gracefully(&N[K4_B].h.sw, pr);
    CHECK(drive(pred_k4_reconnecting_b, NULL, NULL, NULL),
          "K4: B stayed on the list: it IS redialed");
    /* sized by the data, bounded by 144 (a host that was not started dials
     * nothing) */
    sp.ip = "127.0.0.73";
    sp.nostart = true;
    CHECK(node_build(K4_M2, root, chain, &sp) == 0, "K4: M2 (not started)");
    for (i = 0; i < 150; i++) {
        snprintf(big[i], sizeof(big[i]), "%064x@127.0.0.9:%d", i + 1, 1000 + i);
        bigp[i] = big[i];
    }
    CHECK(nodus_p2p_host_set_dial_list(&N[K4_M2].h, bigp, 100) == 0 &&
          N[K4_M2].h.sw.n_persistent == 100, "K4: a list of 100, beyond the fixed 64");
    CHECK(nodus_p2p_host_set_dial_list(&N[K4_M2].h, bigp, 145) != 0 &&
          N[K4_M2].h.sw.n_persistent == 100, "K4: 145 is refused, the old list stays");
    CHECK(nodus_p2p_host_set_dial_list(&N[K4_M2].h, bigp, 144) == 0 &&
          N[K4_M2].h.sw.n_persistent == 144, "K4: 144 places");
    CHECK(nodus_p2p_host_set_dial_list(&N[K4_M2].h, NULL, 0) == 0 &&
          N[K4_M2].h.sw.n_persistent == 0, "K4: an empty list");
out:
    return rc;
}

/* ── K5: a member awaiting its key ──────────────────────────────────── */

enum { K5_M = 0, K5_X, K5_Y };

static int make_record(int who, uint64_t seq, const uint8_t chain[32],
                       uint8_t rec[CMT_P2P_ADDR_REC_SIZE])
{
    uint8_t fp[QGP_SHA3_512_DIGEST_LENGTH];
    cmt_p2p_ip_t ip;
    nodus_sig_t sig;

    if (!cmt_p2p_ip_parse("127.0.0.9", 9, &ip) ||
        qgp_sha3_512(N[who].id.pk.bytes, NODUS_PK_BYTES, fp) != 0 ||
        cmt_p2p_addr_rec_payload(chain, fp, &ip, 1000, seq, rec) != CMT_OK ||
        nodus_sign_witness_addr(&sig, rec, CMT_P2P_ADDR_REC_PAYLOAD_SIZE,
                                &N[who].id.sk) != 0) {
        return -1;
    }
    memcpy(rec + CMT_P2P_ADDR_REC_PAYLOAD_SIZE, sig.bytes, CMT_P2P_ADDR_REC_SIG_SIZE);
    return 0;
}

static bool pred_k5_record(void *ctx)
{
    (void)ctx;
    return cmt_p2p_addrbook_record(N[K5_M].h.book, N[K5_X].sid, NULL) != NULL;
}

static int run_k5(const char *root, const uint8_t chain[32])
{
    int rc = 0, arc;
    spec_t sp;
    static uint8_t rec[CMT_P2P_ADDR_REC_SIZE];
    cmt_p2p_netaddr_t nx, ny, src;
    char joined[1][CMT_P2P_ID_CAP];

    free_all();
    memset(&sp, 0, sizeof(sp));
    sp.ip = "127.0.0.81";
    CHECK(node_build(K5_X, root, chain, &sp) == 0, "K5: X");
    sp.ip = "127.0.0.82";
    CHECK(node_build(K5_Y, root, chain, &sp) == 0, "K5: Y");
    sp.ip = "127.0.0.80";
    sp.pex = true;
    sp.rows = true;
    CHECK(node_build(K5_M, root, chain, &sp) == 0, "K5: M (PEX, the member row)");
    nx = addr_of(K5_X);
    ny = addr_of(K5_Y);
    src = addr_of(K5_Y);
    g_member_row[K5_X] = true;                /* a member; its key is not known yet */
    CHECK(cmt_p2p_addrbook_add_address(N[K5_M].h.book, &nx, &src) ==
              CMT_P2P_AB_ERR_UNSIGNED_BONDED,
          "K5: an unsigned address of a member awaiting its key is refused");
    CHECK(make_record(K5_X, 1, chain, rec) == 0, "K5: X's signed record");
    CHECK(cmt_p2p_addrbook_add_signed(N[K5_M].h.book, NULL, &src, rec,
                                      CMT_P2P_ADDR_REC_SIZE, NULL) ==
              CMT_P2P_AB_ERR_NOT_BONDED,
          "K5: its signed record waits until the key is there");
    g_key_known[K5_X] = true;
    arc = cmt_p2p_addrbook_add_signed(N[K5_M].h.book, NULL, &src, rec,
                                      CMT_P2P_ADDR_REC_SIZE, NULL);
    CHECK(arc == CMT_P2P_AB_OK || arc == CMT_P2P_AB_PENDING,
          "K5: with the key the signed record is taken");
    CHECK(drive(pred_k5_record, NULL, NULL, NULL), "K5: the record is in the book");
    /* an id that joins the sets loses its old unsigned entry */
    CHECK(cmt_p2p_addrbook_add_address(N[K5_M].h.book, &ny, &src) == CMT_P2P_AB_OK &&
          cmt_p2p_addrbook_has_address(N[K5_M].h.book, &ny),
          "K5: Y is no member: its unsigned address is taken");
    g_member_row[K5_Y] = true;
    memcpy(joined[0], N[K5_Y].sid, CMT_P2P_ID_CAP);
    (void)nodus_p2p_host_sets_changed(&N[K5_M].h, (const char (*)[CMT_P2P_ID_CAP])joined, 1);
    CHECK(!cmt_p2p_addrbook_has_address(N[K5_M].h.book, &ny),
          "K5: Y joined the sets: its old unsigned entry is gone");
out:
    return rc;
}

/* ── K6: the receive buffers ────────────────────────────────────────── */

#define K6_BUDGET 600000
static bool pred_k6_rx(void *ctx)
{
    (void)ctx;
    return N[0].rx.n >= 1;
}

static bool pred_k6_closed(void *ctx)
{
    (void)ctx;
    return !nodus_p2p_host_has_peer(&N[0].h, N[1].sid) && N[0].h.recv_used == 0;
}

static size_t k6_cap(void)
{
    cmt_p2p_peer_t *p = cmt_p2p_peer_set_get(cmt_p2p_switch_peers(&N[0].h.sw), N[1].sid);
    int i;

    if (p == NULL) {
        return 0;
    }
    for (i = 0; i < p->mconn.n_channels; i++) {
        if (p->mconn.channels[i].desc.id == TEST_CH) {
            return p->mconn.channels[i].recving_cap;
        }
    }
    return 0;
}

static int run_k6(const char *root, const uint8_t chain[32])
{
    int rc = 0;
    spec_t sp;
    pair_t pm = { 0, 1 };
    static uint8_t buf[600000];

    free_all();
    memset(buf, 0x5a, sizeof(buf));
    memset(&sp, 0, sizeof(sp));
    sp.ip = "127.0.0.90";
    sp.bud.recv_budget_bytes = K6_BUDGET;
    sp.bud.recv_budget_channel = TEST_CH;
    CHECK(node_build(0, root, chain, &sp) == 0, "K6: M (receive budget 600 000)");
    memset(&sp.bud, 0, sizeof(sp.bud));
    sp.ip = "127.0.0.91";
    sp.npersist = 1;
    sp.persist[0] = 0;
    CHECK(node_build(1, root, chain, &sp) == 0, "K6: the sender");
    CHECK(drive(pred_peer, &pm, NULL, NULL), "K6: connected");
    CHECK(k6_cap() == TEST_START_CAP, "K6: the buffer starts at its start size");
    CHECK(nodus_p2p_host_send(&N[1].h, N[0].sid, TEST_CH, buf, 300000), "K6: 300 000 queued");
    CHECK(drive(pred_k6_rx, NULL, NULL, NULL), "K6: delivered");
    /* read inside receive(): the whole message may come in one pass, and the
     * buffer is small again before the pass ends */
    CHECK(N[0].rx.used_at_delivery + TEST_START_CAP >= 300000,
          "K6: the buffer had grown when the message was delivered");
    CHECK(k6_cap() == TEST_START_CAP && N[0].h.recv_used == 0,
          "K6: back to the start size after the message, the counter is 0");
    CHECK(nodus_p2p_host_send(&N[1].h, N[0].sid, TEST_CH, buf, 600000), "K6: 600 000 queued");
    CHECK(drive(pred_k6_closed, NULL, NULL, NULL),
          "K6: a message that would pass the budget closes the peer, the counter is 0");
out:
    return rc;
}

/* ── K7: the own address at run time ────────────────────────────────── */

static bool read_seq_file(int i, uint64_t *out)
{
    char path[300];
    FILE *f;
    unsigned long long v = 0;
    int ok;

    snprintf(path, sizeof(path), "%s/nodus.addr_seq", N[i].dir);
    f = fopen(path, "rb");
    if (f == NULL) {
        return false;
    }
    ok = fscanf(f, "%llu", &v) == 1;
    fclose(f);
    *out = v;
    return ok != 0;
}

static int run_k7(const char *root, const uint8_t chain[32])
{
    int rc = 0;
    spec_t sp;
    uint64_t before, filev;
    cmt_p2p_addr_rec_t rr;
    cmt_p2p_ip_t want;
    char path[300], dir[sizeof(N[0].dir)];

    free_all();
    memset(&sp, 0, sizeof(sp));
    sp.ip = "127.0.0.100";
    sp.pex = true;
    CHECK(node_build(0, root, chain, &sp) == 0, "K7: M with its own address");
    CHECK(N[0].h.have_own_rec, "K7: it signed its first record");
    before = N[0].h.own_seq;
    CHECK(nodus_p2p_host_set_own_address(&N[0].h, "x", 4004) != 0 &&
          nodus_p2p_host_set_own_address(&N[0].h, "0.0.0.0", 4004) != 0 &&
          nodus_p2p_host_set_own_address(&N[0].h, "127.0.0.101", 0) != 0 &&
          N[0].h.own_seq == before, "K7: a bad address changes nothing");
    CHECK(nodus_p2p_host_set_own_address(&N[0].h, "127.0.0.101", 4004) == 0,
          "K7: the new address");
    CHECK(N[0].h.own_seq == before + 1, "K7: the sequence number is one higher");
    CHECK(read_seq_file(0, &filev) && filev == N[0].h.own_seq,
          "K7: and it is in the file");
    CHECK(cmt_p2p_addr_rec_parse(N[0].h.own_rec, CMT_P2P_ADDR_REC_SIZE, &rr) == CMT_OK &&
          rr.seq == N[0].h.own_seq && rr.port == 4004 &&
          cmt_p2p_ip_parse("127.0.0.101", 11, &want) && cmt_p2p_ip_equal(&rr.ip, &want),
          "K7: the signed record names the new address and number");
    /* the number cannot be saved: nothing is signed, nothing changes */
    snprintf(path, sizeof(path), "%s/nodus.addr_seq", N[0].dir);
    CHECK(unlink(path) == 0 && mkdir(path, 0700) == 0, "K7: the file is made unwritable");
    before = N[0].h.own_seq;
    CHECK(nodus_p2p_host_set_own_address(&N[0].h, "127.0.0.102", 4004) != 0,
          "K7: refused when the number cannot be saved first");
    CHECK(N[0].h.own_seq == before &&
          cmt_p2p_addr_rec_parse(N[0].h.own_rec, CMT_P2P_ADDR_REC_SIZE, &rr) == CMT_OK &&
          rr.seq == before && rr.port == 4004 && cmt_p2p_ip_equal(&rr.ip, &want),
          "K7: the old record and number stand");
    CHECK(rmdir(path) == 0, "K7: the file is restored");
    CHECK(nodus_p2p_host_set_own_address(&N[0].h, "127.0.0.102", 4004) == 0 &&
          N[0].h.own_seq == before + 1, "K7: and the next address works");
    /* the light node's way: it listens on every address, has no external
     * address and learns its own only while it runs. A new run goes on with
     * the saved number */
    before = N[0].h.own_seq;
    CHECK(before >= 3 && read_seq_file(0, &filev) && filev == before,
          "K7: the first run ends with its number in the file");
    snprintf(dir, sizeof(dir), "%s", N[0].dir);
    free_all();
    memset(&sp, 0, sizeof(sp));
    sp.ip = "0.0.0.0";
    sp.pex = true;
    sp.dir = dir;
    CHECK(node_build(0, root, chain, &sp) == 0 && !N[0].h.have_own_addr &&
          !N[0].h.have_own_rec, "K7: a new run knows no address and has signed nothing");
    CHECK(nodus_p2p_host_set_own_address(&N[0].h, "127.0.0.103", 4004) == 0 &&
          N[0].h.own_seq == before + 1 && read_seq_file(0, &filev) && filev == before + 1,
          "K7: its first record is one higher than the last of the run before");
    CHECK(cmt_p2p_addr_rec_parse(N[0].h.own_rec, CMT_P2P_ADDR_REC_SIZE, &rr) == CMT_OK &&
          rr.seq == before + 1, "K7: and names that number");
    /* a file without a number: nothing is signed, though it could be saved */
    free_all();
    CHECK(truncate(path, 0) == 0, "K7: the file is emptied");
    CHECK(node_build(0, root, chain, &sp) == 0 &&
          nodus_p2p_host_set_own_address(&N[0].h, "127.0.0.103", 4004) != 0 &&
          !N[0].h.have_own_rec && !N[0].h.have_own_addr,
          "K7: refused when the saved number cannot be read");
out:
    return rc;
}

/* ── K8: holder dials ───────────────────────────────────────────────── */

enum { K8_M = 0, K8_H1, K8_H2, K8_H3 };

static bool watch_k8_touch(void *ctx)
{
    static int64_t next;
    int64_t now = mono_ns();

    (void)ctx;
    if (now >= next) {
        next = now + 100LL * 1000 * 1000;
        nodus_p2p_host_holder_touch(&N[K8_M].h, N[K8_H1].sid);
    }
    return true;
}

static bool pred_k8_no_holder(void *ctx)
{
    (void)ctx;
    return N[K8_M].h.n_holders == 0;
}

static int run_k8(const char *root, const uint8_t chain[32])
{
    int rc = 0, i;
    spec_t sp;
    char s1[CMT_P2P_NETADDR_STR_MAX], s2[CMT_P2P_NETADDR_STR_MAX],
         s3[CMT_P2P_NETADDR_STR_MAX];
    const char *one = s1;
    pair_t p1 = { K8_M, K8_H1 }, p2 = { K8_M, K8_H2 }, p3 = { K8_M, K8_H3 };

    free_all();
    for (i = K8_H1; i <= K8_H3; i++) {
        g_class[i] = CMT_P2P_PEER_CLASS_MEMBER;
    }
    memset(&sp, 0, sizeof(sp));
    for (i = K8_H1; i <= K8_H3; i++) {
        char ipb[24];

        snprintf(ipb, sizeof(ipb), "127.0.0.%d", 111 + i);
        sp.ip = ipb;
        CHECK(node_build(i, root, chain, &sp) == 0, "K8: a holder host");
    }
    sp.ip = "127.0.0.110";
    sp.rows = true;
    sp.bud.holder_places = 2;
    sp.bud.holder_idle_ns = 300LL * 1000 * 1000;
    CHECK(node_build(K8_M, root, chain, &sp) == 0, "K8: M");
    str_of(K8_H1, s1);
    str_of(K8_H2, s2);
    str_of(K8_H3, s3);
    CHECK(nodus_p2p_host_holder_dial(&N[K8_M].h, s1) == 0 &&
          nodus_p2p_host_holder_dial(&N[K8_M].h, s2) == 0, "K8: two holder dials");
    CHECK(nodus_p2p_host_holder_dial(&N[K8_M].h, s3) != 0, "K8: the third has no place");
    CHECK(drive(pred_peer, &p1, NULL, NULL) && drive(pred_peer, &p2, NULL, NULL),
          "K8: both connected");
    CHECK(drive(pred_no_peer, &p2, watch_k8_touch, NULL),
          "K8: the holder with no request is closed");
    CHECK(nodus_p2p_host_has_peer(&N[K8_M].h, N[K8_H1].sid),
          "K8: the holder that is asked for stays");
    CHECK(drive(pred_no_peer, &p1, NULL, NULL),
          "K8: and is closed too once nothing is asked");
    CHECK(nodus_p2p_host_holder_dial(&N[K8_M].h, s3) == 0 && drive(pred_peer, &p3, NULL, NULL),
          "K8: a place is free again");
    CHECK(drive(pred_no_peer, &p3, NULL, NULL), "K8: closed as well");
    /* a connection that was not opened for fetching takes no place and stays */
    str_of(K8_M, s1);
    CHECK(nodus_p2p_host_set_dial_list(&N[K8_H3].h, &one, 1) == 0 &&
          drive(pred_peer, &p3, NULL, NULL), "K8: H3 connects by itself");
    CHECK(nodus_p2p_host_holder_dial(&N[K8_M].h, s3) == 0 && N[K8_M].h.n_holders == 0,
          "K8: it is there already: no place is taken");
    CHECK(spin_ms(700, NULL, NULL) && nodus_p2p_host_has_peer(&N[K8_M].h, N[K8_H3].sid),
          "K8: and it is not closed for being idle");
    /* a dial that fails gives its place back, long before the idle time */
    N[K8_M].h.budget.holder_idle_ns = 3600LL * 1000 * 1000 * 1000;
    snprintf(s2, sizeof(s2), "%064x@127.0.0.119:1", 0xdead);
    CHECK(nodus_p2p_host_holder_dial(&N[K8_M].h, s2) == 0 && N[K8_M].h.n_holders == 1,
          "K8: a dial to an address nobody listens on");
    CHECK(drive(pred_k8_no_holder, NULL, NULL, NULL), "K8: its place is free at once");
    /* a persistent peer that a holder dial connected gives its place back and
     * stays connected: a graceful stop would not be followed by a new dial */
    N[K8_M].h.budget.holder_idle_ns = 300LL * 1000 * 1000;
    str_of(K8_H2, s2);
    one = s2;
    CHECK(cmt_p2p_switch_add_persistent_peers(&N[K8_M].h.sw, &one, 1) == CMT_P2P_ERR_NONE &&
          nodus_p2p_host_holder_dial(&N[K8_M].h, s2) == 0 && N[K8_M].h.n_holders == 1,
          "K8: a holder dial to a persistent peer");
    CHECK(drive(pred_peer, &p2, NULL, NULL) && drive(pred_k8_no_holder, NULL, NULL, NULL),
          "K8: connected, and its place is free after the idle time");
    CHECK(spin_ms(700, NULL, NULL) && nodus_p2p_host_has_peer(&N[K8_M].h, N[K8_H2].sid),
          "K8: and the persistent peer is still connected");

    /* the random wait before a dial */
    {
        const int64_t J = 400LL * 1000 * 1000;
        int64_t t0, lo = INT64_MAX, hi = 0;
        nodus_p2p_host_t *m = &N[K8_M].h;

        CHECK(drive(pred_no_peer, &p1, NULL, NULL) && m->n_holders == 0, "K8: H1 is gone");
        m->budget.holder_jitter_ns = J;
        m->budget.holder_idle_ns = 3600LL * 1000 * 1000 * 1000;
        str_of(K8_H1, s1);
        t0 = mono_ns();
        CHECK(nodus_p2p_host_holder_dial(m, s1) == 0 && m->n_holders == 1 &&
              !cmt_p2p_switch_is_dialing(&m->sw, N[K8_H1].sid) &&
              m->holders[0].dial_at_ns > t0 && m->holders[0].dial_at_ns <= mono_ns() + J,
              "K8: the dial has its place and leaves within the wait, not at once");
        CHECK(drive(pred_peer, &p1, NULL, NULL) && m->n_holders == 1 &&
              m->holders[0].dial_at_ns == 0, "K8: then it connects");
        m->budget.holder_idle_ns = 1;
        CHECK(drive(pred_no_peer, &p1, NULL, NULL), "K8: closed again");
        m->budget.holder_idle_ns = 3600LL * 1000 * 1000 * 1000;
        /* 64 drawings: all inside the wait, not all alike (a uniform draw puts
         * 64 of them inside a quarter of it with 64 x 4^-63) */
        for (i = 0; i < 64; i++) {
            int64_t d;

            t0 = mono_ns();
            CHECK(nodus_p2p_host_holder_dial(m, s1) == 0 && m->n_holders == 1, "K8: a drawing");
            d = m->holders[0].dial_at_ns - t0;
            lo = d < lo ? d : lo;
            hi = d > hi ? d : hi;
            m->n_holders = 0;                         /* not dialled: forgotten */
        }
        CHECK(lo > 0 && hi - lo > J / 4, "K8: the waits differ");
        /* the peer connects by itself while the dial waits */
        m->budget.holder_jitter_ns = 3600LL * 1000 * 1000 * 1000;
        CHECK(nodus_p2p_host_holder_dial(m, s1) == 0 && m->n_holders == 1, "K8: a long wait");
        str_of(K8_M, s2);
        one = s2;
        CHECK(nodus_p2p_host_set_dial_list(&N[K8_H1].h, &one, 1) == 0 &&
              drive(pred_peer, &p1, NULL, NULL) && drive(pred_k8_no_holder, NULL, NULL, NULL),
              "K8: it is here already: the place goes back, long before the idle time");
        m->budget.holder_idle_ns = 300LL * 1000 * 1000;
        CHECK(spin_ms(700, NULL, NULL) && nodus_p2p_host_has_peer(m, N[K8_H1].sid),
              "K8: and its connection stays");
    }
out:
    return rc;
}

/* ── K9: a full node as before ──────────────────────────────────────── */

static int run_k9(const char *root, const uint8_t chain[32])
{
    int rc = 0;
    spec_t sp;
    pair_t px = { 0, 1 };

    free_all();
    memset(&sp, 0, sizeof(sp));
    sp.ip = "127.0.0.120";
    CHECK(node_build(0, root, chain, &sp) == 0, "K9: a host with no optional row or budget");
    sp.ip = "127.0.0.121";
    sp.npersist = 1;
    sp.persist[0] = 0;
    CHECK(node_build(1, root, chain, &sp) == 0, "K9: a stranger");
    CHECK(drive(pred_peer, &px, NULL, NULL), "K9: the stranger becomes a peer");
    CHECK(cmt_p2p_transport_max_incoming(&N[0].h.t) == 40, "K9: the ceiling is 40");
    CHECK(N[0].h.sw.peer_class == NULL && N[0].h.sw.member_reserve == 0 &&
          N[0].h.t.cfg.max_incoming_cap == 0 && N[0].h.n_holders == 0,
          "K9: no row, no member places, no cap");
out:
    return rc;
}

/* ── K10: PEX dials no more members than its places ─────────────────── */

enum { K10_M = 0, K10_A, K10_B };

static int k10_peers(void)
{
    return (nodus_p2p_host_has_peer(&N[K10_M].h, N[K10_A].sid) ? 1 : 0) +
           (nodus_p2p_host_has_peer(&N[K10_M].h, N[K10_B].sid) ? 1 : 0);
}

static bool pred_k10_one(void *ctx)
{
    (void)ctx;
    return k10_peers() >= 1;
}

static bool watch_k10(void *ctx)
{
    (void)ctx;
    return k10_peers() <= 1;
}

static int run_k10(const char *root, const uint8_t chain[32])
{
    int rc = 0, i;
    spec_t sp;
    cmt_p2p_netaddr_t src;

    free_all();
    g_class[K10_A] = g_class[K10_B] = CMT_P2P_PEER_CLASS_MEMBER;
    memset(&sp, 0, sizeof(sp));
    sp.ip = "127.0.0.131";
    CHECK(node_build(K10_A, root, chain, &sp) == 0, "K10: A");
    sp.ip = "127.0.0.132";
    CHECK(node_build(K10_B, root, chain, &sp) == 0, "K10: B");
    sp.ip = "127.0.0.130";
    sp.rows = true;
    sp.pex = true;
    sp.max_outbound = 1;
    sp.nuncond = 2;
    sp.uncond[0] = K10_A;
    sp.uncond[1] = K10_B;
    CHECK(node_build(K10_M, root, chain, &sp) == 0, "K10: M (one PEX place)");
    CHECK(cmt_p2p_netaddr_new(N[K10_M].sid, &N[K10_M].ip, N[K10_M].port, &src) == CMT_OK,
          "K10: source address");
    for (i = K10_A; i <= K10_B; i++) {
        cmt_p2p_netaddr_t na = addr_of(i);

        CHECK(cmt_p2p_addrbook_add_address(N[K10_M].h.book, &na, &src) == CMT_P2P_AB_OK,
              "K10: both addresses are in M's book");
        g_key_known[i] = true;               /* bonded from here on */
    }
    CHECK(drive(pred_k10_one, NULL, watch_k10, NULL), "K10: PEX dials one member");
    CHECK(spin_ms(2000, watch_k10, NULL) && k10_peers() == 1,
          "K10: and not the second, though its key is known (ten periods)");
out:
    return rc;
}

int main(void)
{
    int rc = 0;
    static const uint8_t chain[32] = {
        0x6b, 0x6b, 0x6b, 0x6b, 0x6b, 0x6b, 0x6b, 0x6b,
        0x6b, 0x6b, 0x6b, 0x6b, 0x6b, 0x6b, 0x6b, 0x6b,
        0x6b, 0x6b, 0x6b, 0x6b, 0x6b, 0x6b, 0x6b, 0x6b,
        0x6b, 0x6b, 0x6b, 0x6b, 0x6b, 0x6b, 0x6b, 0x6b };
    char root[] = "/tmp/test_p2p_admission_XXXXXX";
    bool have_root = false;

    CHECK(mkdtemp(root) != NULL, "mkdtemp");
    have_root = true;
    CHECK(run_k1(root, chain) == 0, "K1");
    CHECK(run_k2(root, chain) == 0, "K2");
    CHECK(run_k3(root, chain) == 0, "K3");
    CHECK(run_k4(root, chain) == 0, "K4");
    CHECK(run_k5(root, chain) == 0, "K5");
    CHECK(run_k6(root, chain) == 0, "K6");
    CHECK(run_k7(root, chain) == 0, "K7");
    CHECK(run_k8(root, chain) == 0, "K8");
    CHECK(run_k9(root, chain) == 0, "K9");
    CHECK(run_k10(root, chain) == 0, "K10");
    free_all();
    rmrf(root);
    CHECK(rmdir(root) == 0, "the temporary directory is removed");
    have_root = false;
out:
    free_all();
    if (rc == 0) {
        QGP_LOG_INFO(LOG_TAG, "test_p2p_admission: all %d checks passed", g_checks);
    } else {
        QGP_LOG_ERROR(LOG_TAG, "test_p2p_admission: FAILED (%d checks passed "
                      "before the failure; %s left behind)", g_checks,
                      have_root ? root : "nothing");
    }
    return rc;
}
