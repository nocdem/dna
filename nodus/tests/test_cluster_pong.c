/**
 * Nodus — UDP 4000: pong acceptance and ping answer limit (BUGS D-08).
 *
 * What it proves
 *   1. A peer's state and node_id change only by a pong that comes from that
 *      peer's address AND udp port AND echoes the transaction number of our
 *      last ping to it; the number is used once.
 *        - the right number from the right address sets the id and marks the
 *          peer alive (through the real handler nodus_server_udp_message);
 *        - the same pong again (here with another id), a wrong number, a zero
 *          number, the right number from another address, and the right
 *          number from another port change nothing, and a refused pong does
 *          not consume the number;
 *        - a ping from the peer's address changes nothing (it is answered);
 *        - the number is non-zero and is the one that goes out on the wire:
 *          the datagram is read from a real loopback socket;
 *        - a DEAD peer is pinged, and the pong to that ping brings it back.
 *   2. Ping answers are limited per source address (nodus_udp_limit.h):
 *      64 in one second for one address, the 65th not, the next second again;
 *      an address on another counter is not affected, an address on the same
 *      counter shares the limit. The slot layout is fixed with a chosen key and
 *      the second addresses are searched for by slot index, so no run depends
 *      on a random key. Through the handler: 1000 pings from one address get at
 *      least 64 and at most 64 answers for every second the loop touched, and a
 *      ping from another address is still answered. A configured peer's
 *      address and port are outside the limit: 1000 pings under them are all
 *      answered (its address can be forged, and a used-up limit would make the
 *      real peer look dead). Another port of the same address is limited, and
 *      so is a ping without an id, which is shorter than its answer.
 *   3. The leader (lowest id among the alive and self) follows a peer whose id
 *      changes while it is alive.
 *
 * Flags / environment: none. Real UDP sockets on 127.0.0.1-127.0.0.5, kernel
 * chosen ports. Leaves nothing behind.
 *
 * How it can pass falsely
 *   - The handler cases read answers with a bounded poll() for the ones that
 *     must arrive and with MSG_DONTWAIT for the ones that must not; a datagram
 *     delayed beyond the last read would be missed (loopback delivers inside
 *     sendto, so it is not expected).
 *   - "Fresh random number" is not asserted beyond non-zero: two draws collide
 *     with probability 2^-32 and a test must not depend on that. That no ping
 *     is sent when nodus_random fails is not tested (no fault seam).
 *   - The limiter's clock is the argument, so the handler cases cannot show
 *     the one-second restart; the limiter cases do.
 */

#include "consensus/nodus_cluster.h"
#include "server/nodus_server.h"
#include "transport/nodus_udp.h"
#include "transport/nodus_udp_limit.h"
#include "protocol/nodus_tier1.h"
#include "protocol/nodus_wire.h"
#include "crypto/nodus_sign.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define TEST(name) do { printf("  %-66s", name); fflush(stdout); } while (0)
#define PASS()     do { printf("PASS\n"); passed++; } while (0)
#define FAIL(msg)  do { printf("FAIL: %s\n", msg); failed++; } while (0)
#define CHECK(expr, msg) do { if (!(expr)) { FAIL(msg); return; } } while (0)

static int passed = 0;
static int failed = 0;

/* ── A UDP socket standing in for a peer ──────────────────────────── */

typedef struct {
    int      fd;
    uint16_t port;
} peer_sock_t;

static int peer_open(peer_sock_t *p, const char *ip) {
    p->fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (p->fd < 0) return -1;
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = 0;
    if (inet_pton(AF_INET, ip, &a.sin_addr) != 1 ||
        bind(p->fd, (struct sockaddr *)&a, sizeof(a)) != 0) {
        close(p->fd);
        p->fd = -1;
        return -1;
    }
    socklen_t sl = sizeof(a);
    if (getsockname(p->fd, (struct sockaddr *)&a, &sl) != 0) {
        close(p->fd);
        p->fd = -1;
        return -1;
    }
    p->port = ntohs(a.sin_port);
    return 0;
}

/* Receive one datagram, decode the frame and the tier-1 message. wait_ms 0 =
 * only what is already queued. Returns 0 when a message was decoded, -1 when
 * nothing arrived or it did not decode. */
static int peer_recv(const peer_sock_t *p, int wait_ms, nodus_tier1_msg_t *msg) {
    struct pollfd pf = { .fd = p->fd, .events = POLLIN };
    if (poll(&pf, 1, wait_ms) <= 0) return -1;
    uint8_t buf[2048];
    ssize_t n = recv(p->fd, buf, sizeof(buf), MSG_DONTWAIT);
    if (n <= 0) return -1;
    nodus_frame_t fr;
    if (nodus_frame_decode(buf, (size_t)n, &fr) <= 0) return -1;
    return nodus_t1_decode(fr.payload, fr.payload_len, msg);
}

static int peer_drain_count(const peer_sock_t *p) {
    int n = 0;
    uint8_t buf[2048];
    while (recv(p->fd, buf, sizeof(buf), MSG_DONTWAIT) > 0) n++;
    return n;
}

/* ── Server fixture ───────────────────────────────────────────────── */

static const uint8_t LIMIT_KEY[NODUS_UDP_LIMIT_KEY_LEN] = {1, 2, 3, 4, 5, 6, 7, 8};

/* nodus_server_t embeds multi-MB tables — heap only. A real UDP socket on
 * 127.0.0.1 (port chosen by the kernel) is what nodus_udp_send uses. */
static nodus_server_t *make_server(void) {
    nodus_server_t *srv = (nodus_server_t *)calloc(1, sizeof(*srv));
    if (!srv) return NULL;
    memset(srv->identity.node_id.bytes, 0xAB, NODUS_KEY_BYTES);
    nodus_cluster_init(&srv->cluster, srv);
    nodus_udp_limit_init_key(&srv->udp_limit, LIMIT_KEY);
    if (nodus_udp_init(&srv->udp, -1) != 0 ||
        nodus_udp_bind(&srv->udp, "127.0.0.1", 0) != 0) {
        free(srv);
        return NULL;
    }
    return srv;
}

static void free_server(nodus_server_t *srv) {
    nodus_udp_close(&srv->udp);
    free(srv);
}

#define PEER_IP "127.0.0.2"

/* One peer at PEER_IP:sock.port under a placeholder id; its heartbeat is due. */
static void add_peer(nodus_server_t *srv, const peer_sock_t *ps) {
    nodus_key_t ph;
    nodus_cluster_seed_placeholder_id(PEER_IP, ps->port, &ph);
    nodus_cluster_add_peer(&srv->cluster, &ph, PEER_IP, ps->port,
                           (uint16_t)(ps->port + 2));
    srv->cluster.last_tick = 0;
}

static nodus_key_t id_of(uint8_t fill) {
    nodus_key_t k;
    memset(k.bytes, fill, NODUS_KEY_BYTES);
    return k;
}

/* Feed a tier-1 message to the real UDP handler. */
static void feed(nodus_server_t *srv, bool is_pong, uint32_t txn,
                 const nodus_key_t *id, const char *ip, uint16_t port) {
    uint8_t buf[256];
    size_t len = 0;
    if (is_pong) nodus_t1_pong(txn, id, buf, sizeof(buf), &len);
    else         nodus_t1_ping(txn, id, buf, sizeof(buf), &len);
    nodus_server_udp_message(buf, len, ip, port, srv);
}

/* Tick once and read the ping that went to the peer. */
static int tick_and_read_ping(nodus_server_t *srv, const peer_sock_t *ps,
                              nodus_tier1_msg_t *msg) {
    srv->cluster.last_tick = 0;
    nodus_cluster_tick(&srv->cluster);
    return peer_recv(ps, 1000, msg);
}

/* ── Pong cases ───────────────────────────────────────────────────── */

static void test_right_pong_sets_id_once(void) {
    TEST("pong with our ping's number from its address: id set, used once");
    peer_sock_t ps;
    CHECK(peer_open(&ps, PEER_IP) == 0, "peer socket");
    nodus_server_t *srv = make_server();
    CHECK(srv != NULL, "server");
    add_peer(srv, &ps);

    nodus_cluster_peer_t *p = &srv->cluster.peers[0];
    nodus_tier1_msg_t ping;
    if (tick_and_read_ping(srv, &ps, &ping) != 0) { FAIL("no ping arrived"); goto out; }
    if (strcmp(ping.method, "ping") != 0 || ping.txn_id == 0) { FAIL("ping without a number"); goto out; }
    if (ping.txn_id != p->ping_txn) { FAIL("wire number differs from the stored one"); goto out; }
    if (p->state == NODUS_NODE_ALIVE) { FAIL("alive before any pong"); goto out; }

    nodus_key_t real = id_of(0x11);
    feed(srv, true, ping.txn_id, &real, PEER_IP, ps.port);
    if (nodus_key_cmp(&p->node_id, &real) != 0) { FAIL("id not set"); goto out; }
    if (p->state != NODUS_NODE_ALIVE || p->last_seen == 0) { FAIL("not marked alive"); goto out; }
    if (p->ping_txn != 0) { FAIL("number not consumed"); goto out; }

    /* The same pong again, with another id, with the peer pushed back to
     * suspect: nothing may change. */
    nodus_key_t other = id_of(0x22);
    p->state = NODUS_NODE_SUSPECT;
    p->last_seen = 1;
    feed(srv, true, ping.txn_id, &other, PEER_IP, ps.port);
    if (nodus_key_cmp(&p->node_id, &real) != 0) { FAIL("replayed pong changed the id"); goto out; }
    if (p->state != NODUS_NODE_SUSPECT || p->last_seen != 1) { FAIL("replayed pong changed the state"); goto out; }
    PASS();
out:
    free_server(srv);
    close(ps.fd);
}

static void test_refused_pongs_change_nothing(void) {
    TEST("wrong/zero number, other address or port: nothing changes");
    peer_sock_t ps;
    CHECK(peer_open(&ps, PEER_IP) == 0, "peer socket");
    nodus_server_t *srv = make_server();
    CHECK(srv != NULL, "server");
    add_peer(srv, &ps);

    nodus_cluster_peer_t *p = &srv->cluster.peers[0];
    nodus_key_t placeholder = p->node_id;
    nodus_tier1_msg_t ping;
    if (tick_and_read_ping(srv, &ps, &ping) != 0) { FAIL("no ping arrived"); goto out; }
    uint32_t good = ping.txn_id;
    nodus_node_state_t st0 = p->state;
    uint64_t seen0 = p->last_seen;
    nodus_key_t forged = id_of(0x66);

    feed(srv, true, good + 1, &forged, PEER_IP, ps.port);            /* wrong number */
    feed(srv, true, 0, &forged, PEER_IP, ps.port);                   /* zero number */
    feed(srv, true, good, &forged, "127.0.0.3", ps.port);            /* other address */
    feed(srv, true, good, &forged, PEER_IP, (uint16_t)(ps.port + 1)); /* other port */

    if (nodus_key_cmp(&p->node_id, &placeholder) != 0) { FAIL("a refused pong changed the id"); goto out; }
    if (p->state != st0 || p->last_seen != seen0) { FAIL("a refused pong changed the state"); goto out; }
    if (p->ping_txn != good) { FAIL("a refused pong consumed the number"); goto out; }

    /* The genuine one still works afterwards. */
    nodus_key_t real = id_of(0x33);
    feed(srv, true, good, &real, PEER_IP, ps.port);
    if (nodus_key_cmp(&p->node_id, &real) != 0 || p->state != NODUS_NODE_ALIVE) {
        FAIL("the genuine pong did not work after the refused ones");
        goto out;
    }
    PASS();
out:
    free_server(srv);
    close(ps.fd);
}

static void test_ping_from_peer_changes_nothing(void) {
    TEST("a ping from the peer's address is answered and changes nothing");
    peer_sock_t ps;
    CHECK(peer_open(&ps, PEER_IP) == 0, "peer socket");
    nodus_server_t *srv = make_server();
    CHECK(srv != NULL, "server");
    add_peer(srv, &ps);

    nodus_cluster_peer_t *p = &srv->cluster.peers[0];
    nodus_key_t placeholder = p->node_id;
    nodus_tier1_msg_t ping;
    if (tick_and_read_ping(srv, &ps, &ping) != 0) { FAIL("no ping arrived"); goto out; }
    nodus_node_state_t st0 = p->state;
    uint64_t seen0 = p->last_seen;

    /* Also with the outstanding number in the ping's own txn field. */
    nodus_key_t claimed = id_of(0x44);
    feed(srv, false, ping.txn_id, &claimed, PEER_IP, ps.port);
    feed(srv, false, 4242, &claimed, PEER_IP, ps.port);

    if (nodus_key_cmp(&p->node_id, &placeholder) != 0) { FAIL("ping changed the id"); goto out; }
    if (p->state != st0 || p->last_seen != seen0) { FAIL("ping changed the state"); goto out; }
    if (p->ping_txn != ping.txn_id) { FAIL("ping touched the outstanding number"); goto out; }

    /* Both pings were answered with a pong that echoes their number. */
    nodus_tier1_msg_t r1, r2;
    if (peer_recv(&ps, 1000, &r1) != 0 || peer_recv(&ps, 1000, &r2) != 0) { FAIL("no pong to the pings"); goto out; }
    if (strcmp(r1.method, "pong") != 0 || r1.txn_id != ping.txn_id ||
        r2.txn_id != 4242 ||
        nodus_key_cmp(&r1.node_id, &srv->identity.node_id) != 0) { FAIL("pong does not echo the ping"); goto out; }
    PASS();
out:
    free_server(srv);
    close(ps.fd);
}

static void test_dead_peer_is_pinged_and_returns(void) {
    TEST("a DEAD peer is pinged; the pong to that ping brings it back");
    peer_sock_t ps;
    CHECK(peer_open(&ps, PEER_IP) == 0, "peer socket");
    nodus_server_t *srv = make_server();
    CHECK(srv != NULL, "server");
    add_peer(srv, &ps);

    nodus_cluster_peer_t *p = &srv->cluster.peers[0];
    p->state = NODUS_NODE_DEAD;
    p->last_seen = nodus_time_now() - 10 * NODUS_CLUSTER_SUSPECT_SEC;

    nodus_tier1_msg_t ping;
    if (tick_and_read_ping(srv, &ps, &ping) != 0) { FAIL("a dead peer was not pinged"); goto out; }
    if (ping.txn_id == 0 || ping.txn_id != p->ping_txn) { FAIL("dead peer ping without its number"); goto out; }
    if (p->state != NODUS_NODE_DEAD) { FAIL("the tick itself revived the peer"); goto out; }

    nodus_key_t real = id_of(0x55);
    feed(srv, true, ping.txn_id, &real, PEER_IP, ps.port);
    if (p->state != NODUS_NODE_ALIVE) { FAIL("peer not alive after its pong"); goto out; }
    nodus_cluster_tick(&srv->cluster);   /* no ping due; health check only */
    if (p->state != NODUS_NODE_ALIVE) { FAIL("peer fell back after the next tick"); goto out; }
    PASS();
out:
    free_server(srv);
    close(ps.fd);
}

/* ── Limiter cases ────────────────────────────────────────────────── */

/* The first address "10.9.x.y" whose counter is (same) or is not the counter
 * of `base`. Bounded: with 1024 counters either exists long before the end. */
static int find_ip(const nodus_udp_limit_t *l, const char *base, bool same,
                   char *out, size_t cap) {
    unsigned want = nodus_udp_limit_slot(l, base);
    for (int i = 1; i < 60000; i++) {
        snprintf(out, cap, "10.9.%d.%d", i / 250, i % 250 + 1);
        if (strcmp(out, base) == 0) continue;
        if ((nodus_udp_limit_slot(l, out) == want) == same) return 0;
    }
    return -1;
}

static void test_limiter_window(void) {
    TEST("limiter: 64 per second per address, 65th none, next second again");
    nodus_udp_limit_t *l = calloc(1, sizeof(*l));
    CHECK(l != NULL, "alloc");
    nodus_udp_limit_init_key(l, LIMIT_KEY);
    const char *A = "192.0.2.10";
    char B[32];
    if (find_ip(l, A, false, B, sizeof(B)) != 0) { FAIL("no address on another counter"); free(l); return; }

    int ok = 1;
    for (int i = 0; i < NODUS_UDP_LIMIT_PER_SEC; i++)
        if (!nodus_udp_limit_allow(l, A, 100)) ok = 0;
    if (!ok) { FAIL("one of the first 64 was refused"); free(l); return; }
    if (nodus_udp_limit_allow(l, A, 100)) { FAIL("the 65th was answered"); free(l); return; }
    if (nodus_udp_limit_allow(l, A, 100)) { FAIL("the 66th was answered"); free(l); return; }

    /* Another counter is not affected, even while A is exhausted. */
    if (!nodus_udp_limit_allow(l, B, 100)) { FAIL("an address on another counter was limited"); free(l); return; }

    /* The next second starts again at 64. */
    for (int i = 0; i < NODUS_UDP_LIMIT_PER_SEC; i++)
        if (!nodus_udp_limit_allow(l, A, 101)) ok = 0;
    if (!ok) { FAIL("the next second did not restart the count"); free(l); return; }
    if (nodus_udp_limit_allow(l, A, 101)) { FAIL("65th of the next second answered"); free(l); return; }
    free(l);
    PASS();
}

static void test_limiter_shared_counter(void) {
    TEST("limiter: addresses on one counter share its limit");
    nodus_udp_limit_t *l = calloc(1, sizeof(*l));
    CHECK(l != NULL, "alloc");
    nodus_udp_limit_init_key(l, LIMIT_KEY);
    const char *A = "192.0.2.10";
    char C[32];
    if (find_ip(l, A, true, C, sizeof(C)) != 0) { FAIL("no address on the same counter"); free(l); return; }
    for (int i = 0; i < NODUS_UDP_LIMIT_PER_SEC; i++)
        (void)nodus_udp_limit_allow(l, A, 7);
    if (nodus_udp_limit_allow(l, C, 7)) { FAIL("a sharing address was answered"); free(l); return; }
    free(l);
    PASS();
}

static void test_limiter_zero_key(void) {
    TEST("limiter: a zeroed table (no init) still limits");
    nodus_udp_limit_t *l = calloc(1, sizeof(*l));
    CHECK(l != NULL, "alloc");
    int n = 0;
    for (int i = 0; i < 200; i++)
        if (nodus_udp_limit_allow(l, "198.51.100.1", 5)) n++;
    free(l);
    CHECK(n == NODUS_UDP_LIMIT_PER_SEC, "answers in one second differ from 64");
    PASS();
}

static void test_handler_limits_ping_answers(void) {
    TEST("handler: 1000 pings from one address, answers bounded; others served");
    peer_sock_t a, b;
    CHECK(peer_open(&a, "127.0.0.4") == 0, "socket A");
    CHECK(peer_open(&b, "127.0.0.5") == 0, "socket B");
    nodus_server_t *srv = make_server();
    CHECK(srv != NULL, "server");

    nodus_key_t caller = id_of(0x77);
    /* The bound counts the seconds the loop really touched (the handler's own
     * clock, read before and after), so a slow machine cannot fail it. If the
     * loop ever took so long that the bound says nothing, the test says so. */
    enum { PINGS = 1000 };
    int got = 0;
    uint64_t s0 = nodus_time_mono_ms() / 1000;
    for (int i = 0; i < PINGS; i++) {
        feed(srv, false, (uint32_t)(i + 1), &caller, "127.0.0.4", a.port);
        got += peer_drain_count(&a);
    }
    uint64_t seconds = nodus_time_mono_ms() / 1000 - s0 + 1;
    uint64_t most = seconds * NODUS_UDP_LIMIT_PER_SEC;
    if (most >= PINGS) { FAIL("the loop was too slow to show a limit"); goto out; }
    if (got < NODUS_UDP_LIMIT_PER_SEC || (uint64_t)got > most) {
        char msg[80];
        snprintf(msg, sizeof(msg), "%d answers in %llu second(s)", got, (unsigned long long)seconds);
        FAIL(msg);
        goto out;
    }
    feed(srv, false, 9, &caller, "127.0.0.5", b.port);
    nodus_tier1_msg_t r;
    if (peer_recv(&b, 1000, &r) != 0 || r.txn_id != 9 || strcmp(r.method, "pong") != 0) {
        FAIL("another address was not answered");
        goto out;
    }
    PASS();
out:
    free_server(srv);
    close(a.fd);
    close(b.fd);
}

static void test_forged_pings_cannot_silence_a_peer(void) {
    TEST("handler: a configured peer is answered however many pings bear its address");
    peer_sock_t ps, other;
    CHECK(peer_open(&ps, PEER_IP) == 0, "peer socket");
    CHECK(peer_open(&other, PEER_IP) == 0, "second socket on the peer's address");
    nodus_server_t *srv = make_server();
    CHECK(srv != NULL, "server");
    add_peer(srv, &ps);

    nodus_key_t caller = id_of(0x66);
    enum { PINGS = 1000 };
    /* {"q": "ping"}: decodes as a ping, far shorter than the pong. */
    static const uint8_t SHORT_PING[] = {0xA1, 0x61, 'q', 0x64, 'p', 'i', 'n', 'g'};
    int peer_got = 0, other_got = 0, short_got = 0;
    uint64_t s0 = nodus_time_mono_ms() / 1000;
    for (int i = 0; i < PINGS; i++) {
        feed(srv, false, (uint32_t)(i + 1), &caller, PEER_IP, other.port);
        other_got += peer_drain_count(&other);
        feed(srv, false, (uint32_t)(i + 1), &caller, PEER_IP, ps.port);
        peer_got += peer_drain_count(&ps);
    }
    /* A loop of its own with its own bound. Its first second may be the last one
     * above, whose counter is then used up already: fewer answers, never more. */
    uint64_t s1 = nodus_time_mono_ms() / 1000;
    for (int i = 0; i < PINGS; i++) {
        nodus_server_udp_message(SHORT_PING, sizeof(SHORT_PING), PEER_IP, ps.port, srv);
        short_got += peer_drain_count(&ps);
    }
    uint64_t short_most = (nodus_time_mono_ms() / 1000 - s1 + 1) * NODUS_UDP_LIMIT_PER_SEC;
    uint64_t seconds = s1 - s0 + 1;
    uint64_t most = seconds * NODUS_UDP_LIMIT_PER_SEC;
    if (most >= PINGS || short_most >= PINGS) { FAIL("the loop was too slow to show a limit"); goto out; }
    if ((uint64_t)short_got > short_most) { FAIL("short pings under the peer's address are not limited"); goto out; }
    if (peer_got != PINGS) {
        char msg[80];
        snprintf(msg, sizeof(msg), "the peer got %d of %d answers", peer_got, PINGS);
        FAIL(msg);
        goto out;
    }
    if (other_got < NODUS_UDP_LIMIT_PER_SEC || (uint64_t)other_got > most) {
        char msg[80];
        snprintf(msg, sizeof(msg), "another port: %d answers in %llu second(s)", other_got, (unsigned long long)seconds);
        FAIL(msg);
        goto out;
    }
    PASS();
out:
    free_server(srv);
    close(ps.fd);
    close(other.fd);
}

static void test_leader_follows_a_changed_id(void) {
    TEST("leader: an alive peer's changed id elects again");
    peer_sock_t ps;
    CHECK(peer_open(&ps, PEER_IP) == 0, "peer socket");
    nodus_server_t *srv = make_server();          /* own id 0xAB.. */
    CHECK(srv != NULL, "server");
    add_peer(srv, &ps);
    nodus_tier1_msg_t ping;
    nodus_key_t low = id_of(0x10), high = id_of(0xC0);
    if (tick_and_read_ping(srv, &ps, &ping) != 0) { FAIL("no first ping"); goto out; }
    feed(srv, true, ping.txn_id, &low, PEER_IP, ps.port);
    if (srv->cluster.is_leader || nodus_key_cmp(&srv->cluster.leader_id, &low) != 0) { FAIL("the lower id does not lead"); goto out; }
    if (tick_and_read_ping(srv, &ps, &ping) != 0) { FAIL("no second ping"); goto out; }
    feed(srv, true, ping.txn_id, &high, PEER_IP, ps.port);
    if (!srv->cluster.is_leader || nodus_key_cmp(&srv->cluster.leader_id, &srv->identity.node_id) != 0) { FAIL("the old id still leads"); goto out; }
    PASS();
out:
    free_server(srv);
    close(ps.fd);
}

int main(void) {
    printf("\n=== UDP 4000: pong acceptance and ping answer limit (D-08) ===\n\n");

    test_right_pong_sets_id_once();
    test_refused_pongs_change_nothing();
    test_ping_from_peer_changes_nothing();
    test_dead_peer_is_pinged_and_returns();
    test_leader_follows_a_changed_id();
    test_limiter_window();
    test_limiter_shared_counter();
    test_limiter_zero_key();
    test_handler_limits_ping_answers();
    test_forged_pings_cannot_silence_a_peer();

    printf("\n  %d passed, %d failed\n\n", passed, failed);
    return failed == 0 ? 0 : 1;
}
