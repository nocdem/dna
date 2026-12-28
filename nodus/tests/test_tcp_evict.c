/**
 * Nodus — full connection pool: which connection is closed (BUGS D-19).
 *
 * What it proves
 *   Part 1, the choice function nodus_evict_select (no sockets). Expected
 *   values are worked out by hand in each case:
 *     - one address among 13 of another group is never chosen;
 *     - the longest-connected half is never chosen, even when its group is
 *       the largest;
 *     - the largest group wins over a younger one; between groups of equal
 *       size the one with the youngest member wins; the youngest member of
 *       the chosen group is the one closed;
 *     - one candidate (the half rounded down protects nobody), two, none;
 *     - network groups: IPv4 by its first 16 bits, IPv6 by its first 32 bits,
 *       an IPv4-mapped IPv6 address equals its IPv4, a WebSocket bucket maps
 *       to the same group as the address it holds.
 *   Part 2, real sockets on loopback (source addresses 127.a.b.c by bind()).
 *   Transport A has a plain listener, a WebSocket listener and
 *   evict_when_full set (what nodus_server.c sets on the client transport):
 *     - the WebSocket class is filled with 256 open connections, the plain
 *       class with 768 (20 per address), so the pool holds 1024;
 *     - a newcomer over its own address limit is refused and closes nobody;
 *     - a plain newcomer from another group is admitted, the pool stays at
 *       1024, on_disconnect ran exactly once, for the youngest connection of
 *       the largest group among the younger half, and neither the older half
 *       nor any WebSocket connection was touched;
 *     - a WebSocket newcomer is admitted the same way; the victim is chosen
 *       by the REAL client address (X-Forwarded-For; every socket peer is
 *       127.0.0.1) and no plain connection is touched.
 *   Transport B has no WebSocket listener: with the flag off a newcomer at
 *   1024 is refused as before and nobody is closed; with the flag on it is
 *   admitted and the plain class may use all 1024 slots.
 *
 * Flags / environment: none. Listens on 127.0.0.1:0 and 127.0.0.1 ws port 0
 * (kernel-chosen). Holds about 2100 descriptors at once: the soft
 * RLIMIT_NOFILE is raised to what is needed, and the test FAILS (it does not
 * skip) if the hard limit does not allow it. The layout assumes the production
 * NODUS_MAX_CONNS_PER_IP / NODUS_WS_MAX_CONNS_PER_IP of 20 (static asserts).
 * Leaves nothing behind.
 *
 * How it can pass falsely
 *   - Every wait is a bound on nodus_tcp_poll rounds, not time; running out of
 *     rounds FAILS. Refusal and closure of a connection are seen by the client
 *     socket reading EOF/reset, which is also what a reset caused by anything
 *     else would look like; the server-side on_disconnect record (address,
 *     port) and the pool contents are checked alongside.
 *   - The victim is identified by address and peer port taken from the
 *     connection the server closed; the expectation is derived from the
 *     accept order of this test (one connection at a time, accepted before
 *     the next is dialled), not from the library's own bookkeeping.
 *   - Part 2 shows the policy on one layout per class; Part 1 carries the
 *     rule-by-rule coverage.
 */

#include "transport/nodus_tcp.h"
#include "transport/nodus_ws.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>

#define TEST(name) do { printf("  %-70s", name); fflush(stdout); } while (0)
#define PASS()     do { printf("PASS\n"); passed++; } while (0)
#define FAIL(msg)  do { printf("FAIL: %s\n", msg); failed++; } while (0)

static int passed = 0;
static int failed = 0;

_Static_assert(NODUS_MAX_CONNS_PER_IP == 20,
               "the layout below assumes the production per-address limit");
_Static_assert(NODUS_WS_MAX_CONNS_PER_IP == 20,
               "the layout below assumes the production per-address limit");
_Static_assert(NODUS_TCP_MAX_CONNS == 1024 && NODUS_WS_MAX_CONNS == 256,
               "the layout below assumes the production pool sizes");

#define PER_ADDR     NODUS_MAX_CONNS_PER_IP
#define PLAIN_LIMIT  (NODUS_TCP_MAX_CONNS - NODUS_WS_MAX_CONNS)   /* 768 */
#define MAX_ROUNDS   2000

/* ═══ Part 1: the choice function ═══════════════════════════════════ */

static nodus_evict_cand_t cand4(uint8_t a, uint8_t b, uint64_t seq) {
    nodus_evict_cand_t c;
    const uint8_t ip[4] = { a, b, 0, 1 };
    nodus_evict_group_v4(ip, &c.group);
    c.seq = seq;
    return c;
}

static void test_one_address_among_a_big_group(void) {
    TEST("1 address of another group among 13 of one group: never chosen");
    /* Array order: the single address first (seq 14, the youngest of all),
     * then 13 of group 10.1 with seq 1..13. n=14, the oldest 7 (seq 1..7) are
     * protected; of seq 8..14 group 10.1 has 6 and 10.2 has 1, so group 10.1
     * is chosen and its youngest member, seq 13 (index 13), is closed. */
    nodus_evict_cand_t c[14];
    c[0] = cand4(10, 2, 14);
    for (int i = 1; i <= 13; i++) c[i] = cand4(10, 1, (uint64_t)i);
    int k = nodus_evict_select(c, 14);
    if (k == 0) FAIL("the lone address was chosen");
    else if (k != 13) FAIL("expected the youngest member (index 13) of the big group");
    else PASS();
}

static void test_older_half_never_chosen(void) {
    TEST("the longest-connected half is never chosen, even as the largest group");
    /* Group A (seq 1..4) is the largest overall but is exactly the older half
     * of n=8. Remaining: B {5,6} and C {7,8}: equal size, C's youngest (8) is
     * younger than B's (6): C, and its youngest, seq 8. Shuffled on purpose. */
    nodus_evict_cand_t c[8] = {
        cand4(20, 1, 3), cand4(30, 1, 8), cand4(40, 1, 5), cand4(20, 1, 1),
        cand4(30, 1, 7), cand4(40, 1, 6), cand4(20, 1, 4), cand4(20, 1, 2),
    };
    int k = nodus_evict_select(c, 8);
    if (k != 1) FAIL("expected index 1 (seq 8)");
    else PASS();
}

static void test_more_connections_beat_younger_group(void) {
    TEST("the group with more connections wins over a younger single one");
    /* n=8, protected seq 1..4. Remaining 5..8: P {5,6,7} (3), Q {8} (1).
     * P is chosen and its youngest member seq 7 closed (index 6). */
    nodus_evict_cand_t c[8];
    uint64_t seq[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    for (int i = 0; i < 8; i++)
        c[i] = (i < 4) ? cand4((uint8_t)(50 + i), 1, seq[i])
                       : (i < 7) ? cand4(60, 1, seq[i]) : cand4(70, 1, seq[i]);
    int k = nodus_evict_select(c, 8);
    if (k != 6) FAIL("expected index 6 (seq 7)");
    else PASS();
}

static void test_equal_groups_youngest_member_decides(void) {
    TEST("equal group sizes: the group with the youngest member, its youngest");
    /* n=8, protected seq 1..4. Remaining 5..8: P {5,8}, Q {6,7}: both 2. P's
     * youngest is 8, Q's is 7: P, and seq 8 (index 7) is closed. */
    nodus_evict_cand_t c[8];
    for (int i = 0; i < 4; i++) c[i] = cand4((uint8_t)(50 + i), 1, (uint64_t)(i + 1));
    c[4] = cand4(60, 1, 5);
    c[5] = cand4(70, 1, 6);
    c[6] = cand4(70, 1, 7);
    c[7] = cand4(60, 1, 8);
    int k = nodus_evict_select(c, 8);
    if (k != 7) FAIL("expected index 7 (seq 8)");
    else PASS();
}

static void test_small_sets(void) {
    TEST("one candidate is chosen; two: the younger; none: -1");
    nodus_evict_cand_t one[1] = { cand4(1, 1, 99) };
    nodus_evict_cand_t two[2] = { cand4(1, 1, 5), cand4(2, 1, 9) };
    nodus_evict_cand_t two_r[2] = { cand4(1, 1, 9), cand4(2, 1, 5) };
    if (nodus_evict_select(one, 1) != 0) { FAIL("single candidate not chosen"); return; }
    /* n=2 protects the older one: the younger (seq 9) is closed. */
    if (nodus_evict_select(two, 2) != 1) { FAIL("two: expected index 1"); return; }
    if (nodus_evict_select(two_r, 2) != 0) { FAIL("two reversed: expected index 0"); return; }
    if (nodus_evict_select(one, 0) != -1) { FAIL("n=0 not -1"); return; }
    if (nodus_evict_select(NULL, 3) != -1) { FAIL("NULL not -1"); return; }
    PASS();
}

static bool group_eq(const nodus_evict_group_t *a, const nodus_evict_group_t *b) {
    return memcmp(a, b, sizeof(*a)) == 0;
}

static void test_network_groups(void) {
    TEST("groups: IPv4 /16, IPv6 /32, IPv4-mapped = IPv4, buckets agree");
    nodus_evict_group_t g1, g2, g3;

    const uint8_t a[4] = { 1, 2, 3, 4 }, b[4] = { 1, 2, 200, 9 }, c[4] = { 1, 3, 0, 0 };
    nodus_evict_group_v4(a, &g1); nodus_evict_group_v4(b, &g2); nodus_evict_group_v4(c, &g3);
    if (!group_eq(&g1, &g2)) { FAIL("1.2.3.4 and 1.2.200.9 are one /16"); return; }
    if (group_eq(&g1, &g3)) { FAIL("1.2.x.x and 1.3.x.x are two /16"); return; }

    /* ::ffff:1.2.9.9 */
    const uint8_t m[16] = { 0,0,0,0,0,0,0,0,0,0,0xff,0xff, 1,2,9,9 };
    nodus_evict_group_t gm;
    nodus_evict_group_v6(m, &gm);
    if (!group_eq(&gm, &g1)) { FAIL("an IPv4-mapped IPv6 address must equal its IPv4"); return; }

    /* 2001:db8:1::1 and 2001:db8:ffff::2 share the first 32 bits;
     * 2001:db9::1 does not. */
    const uint8_t x[16] = { 0x20,0x01,0x0d,0xb8, 0,1, 0,0, 0,0,0,0, 0,0,0,1 };
    const uint8_t y[16] = { 0x20,0x01,0x0d,0xb8, 0xff,0xff, 0,0, 0,0,0,0, 0,0,0,2 };
    const uint8_t z[16] = { 0x20,0x01,0x0d,0xb9, 0,1, 0,0, 0,0,0,0, 0,0,0,1 };
    nodus_evict_group_t gx, gy, gz;
    nodus_evict_group_v6(x, &gx); nodus_evict_group_v6(y, &gy); nodus_evict_group_v6(z, &gz);
    if (!group_eq(&gx, &gy)) { FAIL("two IPv6 of one /32 must be one group"); return; }
    if (group_eq(&gx, &gz)) { FAIL("IPv6 of two /32 must be two groups"); return; }
    if (group_eq(&gx, &g1)) { FAIL("an IPv6 group equals an IPv4 group"); return; }

    /* The WebSocket bucket: IPv4 = its 4 bytes; IPv6 = its /64, of which the
     * first 32 bits count. */
    const uint8_t k4[8] = { 1, 2, 77, 88, 0, 0, 0, 0 };
    const uint8_t k6[8] = { 0x20,0x01,0x0d,0xb8, 0xaa,0xbb, 0xcc,0xdd };
    nodus_evict_group_t gb4, gb6;
    nodus_evict_group_from_bucket(4, k4, &gb4);
    nodus_evict_group_from_bucket(6, k6, &gb6);
    if (!group_eq(&gb4, &g1)) { FAIL("an IPv4 bucket must map to its /16"); return; }
    if (!group_eq(&gb6, &gx)) { FAIL("an IPv6 bucket must map to its /32"); return; }
    PASS();
}

static void test_mapped_and_v6_in_a_selection(void) {
    TEST("selection counts a mapped IPv6 with its IPv4, two IPv6 of a /32 as one");
    /* n=6, protected seq 1..3. Remaining 4,5,6. IPv4 1.2.0.1 (4) and
     * ::ffff:1.2.0.2 (5) are one group of 2; 9.9.0.1 (6) alone: the pair is
     * chosen, its youngest is seq 5 (index 4). Were the mapped address its own
     * group, the youngest overall (seq 6, index 5) would be closed. */
    nodus_evict_cand_t c[6];
    for (int i = 0; i < 3; i++) c[i] = cand4((uint8_t)(100 + i), 1, (uint64_t)(i + 1));
    c[3] = cand4(1, 2, 4);
    const uint8_t mapped[16] = { 0,0,0,0,0,0,0,0,0,0,0xff,0xff, 1,2,0,2 };
    nodus_evict_group_v6(mapped, &c[4].group); c[4].seq = 5;
    c[5] = cand4(9, 9, 6);
    if (nodus_evict_select(c, 6) != 4) { FAIL("mapped IPv6 not counted with its IPv4"); return; }

    /* Same with IPv6: 2001:db8:1::1 (4) and 2001:db8:ffff::2 (5) vs
     * 2001:db9::1 (6): the pair, youngest seq 5 (index 4). */
    const uint8_t x[16] = { 0x20,0x01,0x0d,0xb8, 0,1, 0,0, 0,0,0,0, 0,0,0,1 };
    const uint8_t y[16] = { 0x20,0x01,0x0d,0xb8, 0xff,0xff, 0,0, 0,0,0,0, 0,0,0,2 };
    const uint8_t z[16] = { 0x20,0x01,0x0d,0xb9, 0,1, 0,0, 0,0,0,0, 0,0,0,1 };
    nodus_evict_group_v6(x, &c[3].group); c[3].seq = 4;
    nodus_evict_group_v6(y, &c[4].group); c[4].seq = 5;
    nodus_evict_group_v6(z, &c[5].group); c[5].seq = 6;
    if (nodus_evict_select(c, 6) != 4) { FAIL("IPv6 /32 not one group"); return; }
    PASS();
}

/* ═══ Part 2: real sockets ══════════════════════════════════════════ */

typedef struct {
    int      accepted;       /* on_accept calls */
    int      disconnected;   /* on_disconnect calls */
    char     last_ip[64];    /* the connection of the last on_disconnect */
    uint16_t last_port;
    bool     last_ws;
} stats_t;

static void on_accept_cb(nodus_tcp_conn_t *conn, void *ctx) {
    (void)conn;
    ((stats_t *)ctx)->accepted++;
}

static void on_disconnect_cb(nodus_tcp_conn_t *conn, void *ctx) {
    stats_t *s = ctx;
    s->disconnected++;
    snprintf(s->last_ip, sizeof(s->last_ip), "%s", conn->ip);
    s->last_port = conn->port;
    s->last_ws = conn->is_ws;
}

static void on_frame_cb(nodus_tcp_conn_t *conn, const uint8_t *payload,
                        size_t len, void *ctx) {
    (void)conn; (void)payload; (void)len; (void)ctx;
}

static int raise_nofile(rlim_t want) {
    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) != 0) return -1;
    if (rl.rlim_cur >= want) return 0;
    if (rl.rlim_max < want) return -1;
    rl.rlim_cur = want;
    return setrlimit(RLIMIT_NOFILE, &rl);
}

/* Connect to 127.0.0.1:port; with src_ip, from that source address (any
 * 127.x.y.z is local on Linux). Returns the fd, local port in *lport. */
static int dial(uint16_t port, const char *src_ip, uint16_t *lport) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in a;
    if (src_ip) {
        memset(&a, 0, sizeof(a));
        a.sin_family = AF_INET;
        if (inet_pton(AF_INET, src_ip, &a.sin_addr) != 1 ||
            bind(fd, (struct sockaddr *)&a, sizeof(a)) != 0) {
            close(fd);
            return -1;
        }
    }
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(fd, (struct sockaddr *)&a, sizeof(a)) != 0) {
        close(fd);
        return -1;
    }
    socklen_t sl = sizeof(a);
    if (getsockname(fd, (struct sockaddr *)&a, &sl) != 0) {
        close(fd);
        return -1;
    }
    if (lport) *lport = ntohs(a.sin_port);
    return fd;
}

/* The server closed this socket (EOF, or a reset when it closed with unread
 * input). Anything it sent before is read away first. */
static bool client_closed(int fd) {
    uint8_t buf[512];
    for (;;) {
        ssize_t r = recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
        if (r > 0) continue;
        if (r == 0) return true;
        if (errno == EINTR) continue;
        return errno == ECONNRESET || errno == EPIPE;
    }
}

static void pump(nodus_tcp_t *tcp, int rounds) {
    for (int i = 0; i < rounds; i++) nodus_tcp_poll(tcp, 5);
}

/* Poll until `*field` reaches `want`; false when the round bound is hit. */
static bool pump_until_accepted(nodus_tcp_t *tcp, const stats_t *st, int want) {
    for (int i = 0; i < MAX_ROUNDS; i++) {
        if (st->accepted >= want) return true;
        nodus_tcp_poll(tcp, 5);
    }
    return st->accepted >= want;
}

static int plain_occupancy(const nodus_tcp_t *tcp) {
    int n = 0;
    for (int i = 0; i < NODUS_TCP_MAX_CONNS; i++) {
        const nodus_tcp_conn_t *c = tcp->pool[i];
        if (c && !c->is_ws && !c->is_unix && c->accept_seq != 0) n++;
    }
    return n;
}

static int ws_open_count(const nodus_tcp_t *tcp) {
    int n = 0;
    for (int i = 0; i < NODUS_TCP_MAX_CONNS; i++) {
        const nodus_tcp_conn_t *c = tcp->pool[i];
        if (c && c->is_ws && c->ws_open) n++;
    }
    return n;
}

static int ws_total_count(const nodus_tcp_t *tcp) {
    int n = 0;
    for (int i = 0; i < NODUS_TCP_MAX_CONNS; i++)
        if (tcp->pool[i] && tcp->pool[i]->is_ws) n++;
    return n;
}

static bool send_all(int fd, const char *s, size_t n) {
    while (n > 0) {
        ssize_t w = send(fd, s, n, MSG_NOSIGNAL);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) return false;
        s += w;
        n -= (size_t)w;
    }
    return true;
}

/* A WebSocket client: connect from 127.0.0.1 (the proxy; only then is
 * X-Forwarded-For believed) and send the Upgrade for the real client `xff`.
 * Returns the fd; the server completes the Upgrade on its next polls. */
static int ws_dial(uint16_t ws_port, const char *xff, uint16_t *lport) {
    int fd = dial(ws_port, NULL, lport);
    if (fd < 0) return -1;
    char req[512];
    int n = snprintf(req, sizeof(req),
        "GET /ws HTTP/1.1\r\n"
        "Host: 127.0.0.1:%u\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "X-Forwarded-For: %s\r\n"
        "\r\n", (unsigned)ws_port, xff);
    if (n <= 0 || !send_all(fd, req, (size_t)n)) {
        close(fd);
        return -1;
    }
    return fd;
}

static int make_transport(nodus_tcp_t *tcp, stats_t *st, bool with_ws, bool evict) {
    if (nodus_tcp_init(tcp, -1) != 0) return -1;
    tcp->on_accept = on_accept_cb;
    tcp->on_disconnect = on_disconnect_cb;
    tcp->on_frame = on_frame_cb;
    tcp->cb_ctx = st;
    tcp->evict_when_full = evict;
    if (nodus_tcp_listen(tcp, "127.0.0.1", 0) != 0) return -1;
    if (with_ws && nodus_tcp_ws_listen(tcp, 0) != 0) return -1;
    return 0;
}

#define ADDR_FMT_MAX 32

/* Source address of the i-th plain connection of transport A, and its group.
 * Older half (i < 384): one address per 20, each its own group 127.100+.
 * Younger half: 240 from group 127.7 (12 addresses), then 144 from groups
 * 127.130+ (one address per 20). */
static void plain_src(int i, char *out) {
    if (i < PLAIN_LIMIT / 2)
        snprintf(out, ADDR_FMT_MAX, "127.%d.0.1", 100 + i / PER_ADDR);
    else if (i < PLAIN_LIMIT / 2 + 12 * PER_ADDR)
        snprintf(out, ADDR_FMT_MAX, "127.7.0.%d", 1 + (i - PLAIN_LIMIT / 2) / PER_ADDR);
    else
        snprintf(out, ADDR_FMT_MAX, "127.%d.0.1",
                 130 + (i - PLAIN_LIMIT / 2 - 12 * PER_ADDR) / PER_ADDR);
}

/* Real client address (X-Forwarded-For) of the i-th WebSocket connection.
 * Older half (i < 128): one address per 20, each its own group 10.20+.
 * Younger half: 100 from group 198.51 (5 addresses), then 20 + 8 from
 * 172.16 and 172.17. */
static void ws_xff(int i, char *out) {
    if (i < NODUS_WS_MAX_CONNS / 2)
        snprintf(out, ADDR_FMT_MAX, "10.%d.0.1", 20 + i / PER_ADDR);
    else if (i < NODUS_WS_MAX_CONNS / 2 + 5 * PER_ADDR)
        snprintf(out, ADDR_FMT_MAX, "198.51.0.%d", 1 + (i - NODUS_WS_MAX_CONNS / 2) / PER_ADDR);
    else
        snprintf(out, ADDR_FMT_MAX, "172.%d.0.1",
                 16 + (i - NODUS_WS_MAX_CONNS / 2 - 5 * PER_ADDR) / PER_ADDR);
}

static int      plain_fd[PLAIN_LIMIT];
static uint16_t plain_lport[PLAIN_LIMIT];
static int      ws_fd[NODUS_WS_MAX_CONNS];
static uint16_t ws_lport[NODUS_WS_MAX_CONNS];
static int      b_fd[NODUS_TCP_MAX_CONNS];
static uint16_t b_lport[NODUS_TCP_MAX_CONNS];

static void close_fds(int *fds, int n) {
    for (int i = 0; i < n; i++)
        if (fds[i] > 0) { close(fds[i]); fds[i] = 0; }
}

static int count_closed(const int *fds, int n) {
    int c = 0;
    for (int i = 0; i < n; i++)
        if (fds[i] > 0 && client_closed(fds[i])) c++;
    return c;
}

static void run_transport_a(void) {
    static nodus_tcp_t tcp;      /* the pool is 8 KiB of pointers; static keeps the stack small */
    static stats_t st;
    int ok = 1;
    int accepted_before_plain = 0;
    int plain_newcomer = -1;
    memset(&st, 0, sizeof(st));
    memset(plain_fd, 0, sizeof(plain_fd));
    memset(ws_fd, 0, sizeof(ws_fd));

    TEST("A: transport with plain + WebSocket listener, evict_when_full");
    if (make_transport(&tcp, &st, true, true) != 0) { FAIL("setup"); return; }
    PASS();

    /* WebSocket class: 256 open connections. */
    TEST("A: fill the WebSocket class (256 open, 20 per real address)");
    for (int i = 0; ok && i < NODUS_WS_MAX_CONNS; i++) {
        char xff[ADDR_FMT_MAX];
        ws_xff(i, xff);
        ws_fd[i] = ws_dial(tcp.ws_port, xff, &ws_lport[i]);
        if (ws_fd[i] < 0) { ok = 0; break; }
        int r = 0;
        while (r++ < MAX_ROUNDS && ws_open_count(&tcp) < i + 1) nodus_tcp_poll(&tcp, 5);
        if (ws_open_count(&tcp) != i + 1) ok = 0;
    }
    if (ok) PASS(); else { FAIL("could not open 256 WebSocket connections"); goto done; }

    /* Plain class: 768 connections. */
    TEST("A: fill the plain class (768, 20 per address)");
    accepted_before_plain = st.accepted;   /* the 256 WebSocket accepts */
    for (int i = 0; ok && i < PLAIN_LIMIT; i++) {
        char src[ADDR_FMT_MAX];
        plain_src(i, src);
        plain_fd[i] = dial(tcp.port, src, &plain_lport[i]);
        if (plain_fd[i] < 0 ||
            !pump_until_accepted(&tcp, &st, accepted_before_plain + i + 1)) ok = 0;
    }
    if (!ok) { FAIL("could not open 768 plain connections"); goto done; }
    if (tcp.count != NODUS_TCP_MAX_CONNS || plain_occupancy(&tcp) != PLAIN_LIMIT ||
        ws_open_count(&tcp) != NODUS_WS_MAX_CONNS) {
        FAIL("pool is not exactly 768 plain + 256 WebSocket");
        goto done;
    }
    PASS();

    /* Over its own address limit, on a full pool: refused, nobody closed. */
    TEST("A: newcomer over its own address limit is refused, nobody closed");
    {
        int acc = st.accepted, disc = st.disconnected;
        uint16_t lp;
        int fd = dial(tcp.port, "127.100.0.1", &lp);   /* 20 held by this address already */
        bool closed = false;
        for (int r = 0; fd >= 0 && r < MAX_ROUNDS && !closed; r++) {
            nodus_tcp_poll(&tcp, 5);
            closed = client_closed(fd);
        }
        if (fd >= 0) close(fd);
        if (fd < 0 || !closed) FAIL("the newcomer was not refused");
        else if (st.accepted != acc || st.disconnected != disc) FAIL("a connection was closed or admitted");
        else if (tcp.count != NODUS_TCP_MAX_CONNS) FAIL("pool size changed");
        else PASS();
    }

    /* Plain newcomer from a new group: one victim, chosen as expected. It stays
     * open to the end: the WebSocket step below expects a full plain class. */
    TEST("A: plain newcomer admitted; youngest of the largest younger group closed");
    {
        int acc = st.accepted, disc = st.disconnected;
        uint16_t lp = 0;
        int fd = dial(tcp.port, "127.200.0.1", &lp);
        bool admitted = fd >= 0 && pump_until_accepted(&tcp, &st, acc + 1);
        /* Expected victim: the younger half is plain index 384..767; group 127.7
         * has 240 of them, every other group at most 20; its youngest member is
         * index 623, address 127.7.0.12. */
        const int victim = PLAIN_LIMIT / 2 + 12 * PER_ADDR - 1;
        if (!admitted) FAIL("the newcomer was not admitted");
        else if (st.disconnected != disc + 1) FAIL("on_disconnect did not run exactly once");
        else if (st.last_ws) FAIL("a WebSocket connection was closed");
        else if (strcmp(st.last_ip, "127.7.0.12") != 0 || st.last_port != plain_lport[victim])
            FAIL("the closed connection is not the expected one");
        else if (tcp.count != NODUS_TCP_MAX_CONNS || plain_occupancy(&tcp) != PLAIN_LIMIT)
            FAIL("the pool is not still 768 plain + 256 WebSocket");
        else PASS();
        plain_newcomer = fd;
    }

    TEST("A: exactly that plain client was closed; older half, WebSocket untouched");
    {
        pump(&tcp, 20);
        int closed_plain = count_closed(plain_fd, PLAIN_LIMIT);
        int closed_old = count_closed(plain_fd, PLAIN_LIMIT / 2);
        int closed_ws = count_closed(ws_fd, NODUS_WS_MAX_CONNS);
        bool victim_closed = client_closed(plain_fd[PLAIN_LIMIT / 2 + 12 * PER_ADDR - 1]);
        if (closed_plain != 1 || !victim_closed) FAIL("not exactly the expected plain client closed");
        else if (closed_old != 0) FAIL("a connection of the older half was closed");
        else if (closed_ws != 0) FAIL("a WebSocket client was closed");
        else PASS();
    }

    /* WebSocket newcomer: the victim is chosen by the real client address. */
    TEST("A: WebSocket newcomer admitted; victim chosen by real address, plain untouched");
    {
        int disc = st.disconnected;
        int plain_closed_before = count_closed(plain_fd, PLAIN_LIMIT);
        uint16_t lp = 0;
        int fd = ws_dial(tcp.ws_port, "203.0.113.9", &lp);
        int r = 0;
        /* The newcomer is open when the open count is back at 256 and the
         * eviction ran. */
        while (fd >= 0 && r++ < MAX_ROUNDS && st.disconnected == disc) nodus_tcp_poll(&tcp, 5);
        pump(&tcp, 20);
        /* Younger half = index 128..255: 198.51 has 100 (index 128..227), 172.16
         * has 20, 172.17 has 8; the youngest of 198.51 is index 227, address
         * 198.51.0.5. Every socket peer is 127.0.0.1, so only the real address
         * can tell them apart. */
        const int victim = NODUS_WS_MAX_CONNS / 2 + 5 * PER_ADDR - 1;
        if (fd < 0 || st.disconnected != disc + 1) FAIL("on_disconnect did not run exactly once");
        else if (!st.last_ws) FAIL("a plain connection was closed");
        else if (strcmp(st.last_ip, "198.51.0.5") != 0 || st.last_port != ws_lport[victim])
            FAIL("the closed WebSocket connection is not the expected one");
        else if (ws_open_count(&tcp) != NODUS_WS_MAX_CONNS || ws_total_count(&tcp) != NODUS_WS_MAX_CONNS)
            FAIL("the WebSocket class is not still 256");
        else if (plain_occupancy(&tcp) != PLAIN_LIMIT || tcp.count != NODUS_TCP_MAX_CONNS)
            FAIL("the plain class changed");
        else if (count_closed(plain_fd, PLAIN_LIMIT) != plain_closed_before)
            FAIL("a plain client was closed");
        else if (count_closed(ws_fd, NODUS_WS_MAX_CONNS) != 1 || !client_closed(ws_fd[victim]))
            FAIL("not exactly the expected WebSocket client closed");
        else PASS();
        if (fd >= 0) close(fd);
    }

done:
    if (plain_newcomer >= 0) close(plain_newcomer);
    close_fds(plain_fd, PLAIN_LIMIT);
    close_fds(ws_fd, NODUS_WS_MAX_CONNS);
    nodus_tcp_close(&tcp);
}

static void run_transport_b(void) {
    static nodus_tcp_t tcp;
    static stats_t st;
    int ok = 1;
    memset(&st, 0, sizeof(st));
    memset(b_fd, 0, sizeof(b_fd));

    TEST("B: plain listener only, flag off: fill to 1024");
    if (make_transport(&tcp, &st, false, false) != 0) { FAIL("setup"); return; }
    for (int i = 0; ok && i < NODUS_TCP_MAX_CONNS; i++) {
        char src[ADDR_FMT_MAX];
        snprintf(src, sizeof(src), "127.%d.0.1", 20 + i / PER_ADDR);
        b_fd[i] = dial(tcp.port, src, &b_lport[i]);
        if (b_fd[i] < 0 || !pump_until_accepted(&tcp, &st, i + 1)) ok = 0;
    }
    if (!ok || tcp.count != NODUS_TCP_MAX_CONNS) { FAIL("could not open 1024 plain connections"); goto done; }
    PASS();

    TEST("B: flag off: a newcomer at 1024 is refused as before, nobody closed");
    {
        int acc = st.accepted, disc = st.disconnected;
        uint16_t lp;
        int fd = dial(tcp.port, "127.250.0.1", &lp);
        bool closed = false;
        for (int r = 0; fd >= 0 && r < MAX_ROUNDS && !closed; r++) {
            nodus_tcp_poll(&tcp, 5);
            closed = client_closed(fd);
        }
        if (fd >= 0) close(fd);
        if (fd < 0 || !closed) FAIL("the newcomer was not refused");
        else if (st.accepted != acc || st.disconnected != disc) FAIL("a connection was closed or admitted");
        else if (tcp.count != NODUS_TCP_MAX_CONNS) FAIL("pool size changed");
        else PASS();
    }

    TEST("B: flag on, no WebSocket listener: all 1024 slots are plain; one evicted");
    {
        tcp.evict_when_full = true;
        int acc = st.accepted, disc = st.disconnected;
        uint16_t lp = 0;
        int fd = dial(tcp.port, "127.250.0.2", &lp);
        bool admitted = fd >= 0 && pump_until_accepted(&tcp, &st, acc + 1);
        /* Younger half = index 512..1023; groups of 20 are 127.46..127.70 (index
         * 520..1019) and 127.71 holds 4; the groups of 20 tie, the one with the
         * youngest member is 127.70, whose youngest is index 1019. */
        const int victim = 1019;
        if (!admitted) FAIL("the newcomer was not admitted");
        else if (st.disconnected != disc + 1) FAIL("on_disconnect did not run exactly once");
        else if (strcmp(st.last_ip, "127.70.0.1") != 0 || st.last_port != b_lport[victim])
            FAIL("the closed connection is not the expected one");
        else if (tcp.count != NODUS_TCP_MAX_CONNS) FAIL("the pool is not still 1024");
        else PASS();
        if (fd >= 0) close(fd);
    }

done:
    close_fds(b_fd, NODUS_TCP_MAX_CONNS);
    nodus_tcp_close(&tcp);
}

int main(void) {
    printf("\n=== Full connection pool: which connection is closed (D-19) ===\n\n");

    test_one_address_among_a_big_group();
    test_older_half_never_chosen();
    test_more_connections_beat_younger_group();
    test_equal_groups_youngest_member_decides();
    test_small_sets();
    test_network_groups();
    test_mapped_and_v6_in_a_selection();

    TEST("descriptor limit allows ~2100 descriptors (soft raised if needed)");
    if (raise_nofile(4096) != 0) {
        FAIL("RLIMIT_NOFILE cannot be raised to 4096 (hard limit too low)");
    } else {
        PASS();
        run_transport_a();
        run_transport_b();
    }

    printf("\n  %d passed, %d failed\n\n", passed, failed);
    return failed == 0 ? 0 : 1;
}
