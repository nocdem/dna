/**
 * Nodus — WebSocket entry end-to-end test
 *
 * Fixture: require peer authentication; the WebSocket assertions below stay
 * unchanged. No extra compile flags/environment; teardown removes the test
 * directory. Init failure fails the test rather than skipping assertions.
 *
 * Starts a real nodus_server with ws_port set and drives its client
 * transport from THIS thread (nodus_tcp_poll on srv.tcp — no server thread),
 * so calling the handshake-timeout sweep with a synthetic clock cannot race
 * the event loop. A plain C client connects over loopback.
 *
 * What it proves (each would be false if it failed):
 *   1. An Upgrade with the wallet site's Origin and an X-Forwarded-For gets 101 with
 *      the correct Sec-WebSocket-Accept and the "binary" subprotocol echo.
 *   2. (4001 plan 4.2) After the Upgrade the connection speaks the secret
 *      connection, not tier-2 hello / auth: an old "hello" nodus frame in a
 *      masked binary WS frame gets no nodus frame back and the connection is
 *      closed (the session itself over WebSocket is test_ws_session.c).
 *      The server's session handshake deadline is frozen (test seam
 *      client_session_now_ms), so connections parked for the per-IP and
 *      total-cap counts are not closed by the 3 s deadline; a false pass or
 *      fail through that clock is therefore not possible, but cases 5-9 no
 *      longer prove the deadline (test_ws_session.c does).
 *   3. ping → pong with the same payload.
 *   4. The Origin is not read: the wallet extension's origin
 *      (chrome-extension://…) also gets 101, and the connection leaves
 *      the pool once the client closes it.
 *   5. The per-real-IP limit counts WS connections by X-Forwarded-For:
 *      20 open connections with one XFF address are served, the 21st is
 *      closed without a 101.
 *   6. An Upgrade that never completes is closed by nodus_tcp_ws_sweep once
 *      NODUS_WS_HANDSHAKE_TIMEOUT_S has passed (clock passed in), and not
 *      before; open connections are never swept.
 *   7. A text frame on an open connection is answered with close 1003 and
 *      the connection is closed (the read-path teardown).
 *   8. IPv6 clients are counted by /64: 20 distinct addresses in
 *      2001:db8:1:2::/64 are served, a 21st address in that /64 is closed
 *      without a 101, an address in 2001:db8:1:3::/64 is served.
 *   9. The WS entry holds at most NODUS_WS_MAX_CONNS (256) connections: with
 *      exactly 256 in the pool (one XFF address each, so the per-IP limit
 *      cannot be what refuses) the 257th is ADMITTED (101) and one open WS
 *      connection is closed to make room — the server sets evict_when_full
 *      on the client transport (BUGS D-19; before that the 257th was closed
 *      at accept). The pool still holds 256. The one closed is the youngest
 *      member of the largest address group among the younger half, here the
 *      last connection of the fill (test_tcp_evict.c has the full rules).
 *
 * Requires: a default build (no compile flags, no environment). Uses the
 * test-unique ports 15300-15305 (see nodus/CMakeLists.txt parallel-safety
 * note) and a /tmp data dir removed at the end. Holds ~520 descriptors at
 * once (item 9): raises RLIMIT_NOFILE's soft limit to its hard limit.
 * Leaves nothing behind.
 * How it can lie: the liveness bound on each wait is a ROUND count of
 * nodus_tcp_poll calls, not a timing claim; if the server never answers,
 * the check fails — it never passes by waiting. Item 9's refusal check
 * only counts when the fill check before it reached exactly 256 (it FAILs
 * otherwise); a hard descriptor limit below ~520 makes the fill FAIL.
 *
 * Test-runner output uses printf like every other nodus unit test.
 */

#include "server/nodus_server.h"
#include "transport/nodus_tcp.h"
#include "transport/nodus_ws.h"
#include "protocol/nodus_wire.h"
#include "protocol/nodus_tier2.h"
#include "crypto/nodus_identity.h"
#include "nodus_test_session.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>

#define TEST(name) do { printf("  %-60s", name); fflush(stdout); } while (0)
#define PASS()     do { printf("PASS\n"); passed++; } while (0)
#define FAIL(msg)  do { printf("FAIL: %s\n", msg); failed++; } while (0)

static int passed = 0;
static int failed = 0;

#define WS_PORT      15305
#define KEY_RFC      "dGhlIHNhbXBsZSBub25jZQ=="
#define ACCEPT_RFC   "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
#define XFF_IP       "198.51.100.7"
#define WALLET_ORIGIN "https://wallet.nodusnetwork.io"
/* Upper bound on nodus_tcp_poll rounds per wait. A liveness bound only:
 * every wait below returns as soon as its condition holds. */
#define MAX_ROUNDS   400

static nodus_server_t g_srv;   /* static: far too large for the stack */
static uint64_t frozen_clock(void *ctx) { (void)ctx; return 1000; }

static void pump_once(void) {
    nodus_tcp_poll(&g_srv.tcp, 5);
}

/* ── Client helpers ──────────────────────────────────────────────── */

static int client_connect(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons(WS_PORT);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(fd, (struct sockaddr *)&a, sizeof(a)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int send_all(int fd, const void *buf, size_t n) {
    const uint8_t *p = buf;
    while (n > 0) {
        ssize_t w = send(fd, p, n, MSG_NOSIGNAL);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) return -1;
        p += w;
        n -= (size_t)w;
    }
    return 0;
}

typedef struct {
    uint8_t buf[65536];
    size_t  len;
    int     eof;       /* peer closed (0-byte read or reset) */
} rx_t;

/* Pull whatever the server has sent, pumping the server between reads. */
static void rx_poll(int fd, rx_t *rx) {
    pump_once();
    for (;;) {
        if (rx->len >= sizeof(rx->buf)) return;
        ssize_t r = recv(fd, rx->buf + rx->len, sizeof(rx->buf) - rx->len,
                         MSG_DONTWAIT);
        if (r > 0) { rx->len += (size_t)r; continue; }
        if (r == 0) { rx->eof = 1; return; }
        if (errno == EINTR) continue;
        if (errno != EAGAIN && errno != EWOULDBLOCK) rx->eof = 1;
        return;
    }
}

static const uint8_t *find_seq(const uint8_t *b, size_t n, const char *s) {
    size_t sl = strlen(s);
    for (size_t i = 0; i + sl <= n; i++)
        if (memcmp(b + i, s, sl) == 0) return b + i;
    return NULL;
}

/* Wait for the end of the HTTP response head (or EOF). */
static int rx_http_head(int fd, rx_t *rx) {
    for (int i = 0; i < MAX_ROUNDS; i++) {
        rx_poll(fd, rx);
        if (find_seq(rx->buf, rx->len, "\r\n\r\n")) return 0;
        if (rx->eof) return -1;
    }
    return -1;
}

/* True when the server has closed this connection (EOF or reset), looking at
 * what is already queued; anything it sent before is read away first. */
static int peer_gone(int fd) {
    uint8_t b[512];
    for (;;) {
        ssize_t r = recv(fd, b, sizeof(b), MSG_DONTWAIT);
        if (r > 0) continue;
        if (r == 0) return 1;
        if (errno == EINTR) continue;
        return errno != EAGAIN && errno != EWOULDBLOCK;
    }
}

/* Wait until the server closes the connection. Returns 1 when it did. */
static int rx_until_eof(int fd, rx_t *rx) {
    for (int i = 0; i < MAX_ROUNDS; i++) {
        rx_poll(fd, rx);
        if (rx->eof) return 1;
    }
    return 0;
}

/* Parse one server→client frame at rx->buf[off]. Returns the total frame
 * size, 0 if incomplete, -1 if it is masked (server frames never are). */
static long server_frame_at(const rx_t *rx, size_t off, uint8_t *opcode,
                            const uint8_t **payload, uint64_t *plen) {
    if (rx->len < off + 2) return 0;
    const uint8_t *b = rx->buf + off;
    if (b[1] & 0x80) return -1;
    uint64_t l = b[1] & 0x7F;
    size_t h = 2;
    if (l == 126) {
        if (rx->len < off + 4) return 0;
        l = ((uint64_t)b[2] << 8) | b[3];
        h = 4;
    } else if (l == 127) {
        if (rx->len < off + 10) return 0;
        l = 0;
        for (int i = 0; i < 8; i++) l = (l << 8) | b[2 + i];
        h = 10;
    }
    if (rx->len < off + h + l) return 0;
    *opcode = b[0] & 0x0F;
    *payload = b + h;
    *plen = l;
    return (long)(h + l);
}

/* Wait for one complete server frame starting at `off`. */
static long rx_frame(int fd, rx_t *rx, size_t off, uint8_t *opcode,
                     const uint8_t **payload, uint64_t *plen) {
    for (int i = 0; i < MAX_ROUNDS; i++) {
        long n = server_frame_at(rx, off, opcode, payload, plen);
        if (n != 0) return n;
        if (rx->eof) return 0;
        rx_poll(fd, rx);
    }
    return 0;
}

/* Masked client frame (RFC 6455 §5.3). */
static size_t client_frame(uint8_t *out, uint8_t first, const uint8_t *p,
                           size_t n) {
    static const uint8_t key[4] = { 0x11, 0x22, 0x33, 0x44 };
    size_t o = 0;
    out[o++] = first;
    if (n < 126) {
        out[o++] = (uint8_t)(0x80 | n);
    } else {
        out[o++] = 0x80 | 126;
        out[o++] = (uint8_t)(n >> 8);
        out[o++] = (uint8_t)n;
    }
    memcpy(out + o, key, 4);
    o += 4;
    for (size_t i = 0; i < n; i++) out[o + i] = (uint8_t)(p[i] ^ key[i & 3]);
    return o + n;
}

static size_t upgrade_request(char *out, size_t cap, const char *origin,
                              const char *xff, int binary) {
    int w = snprintf(out, cap,
        "GET /ws HTTP/1.1\r\n"
        "Host: 127.0.0.1:%d\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Key: " KEY_RFC "\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "Origin: %s\r\n"
        "%s"
        "X-Forwarded-For: %s\r\n"
        "\r\n",
        WS_PORT, origin, binary ? "Sec-WebSocket-Protocol: binary\r\n" : "", xff);
    return (w > 0 && (size_t)w < cap) ? (size_t)w : 0;
}

/* Open a connection and complete the Upgrade. Returns fd, or -1. The 101
 * response is consumed; rx is left empty. */
static int ws_open_conn(const char *xff, rx_t *rx, int *got_101) {
    *got_101 = 0;
    int fd = client_connect();
    if (fd < 0) return -1;
    char req[1024];
    size_t n = upgrade_request(req, sizeof(req), WALLET_ORIGIN,xff, 1);
    memset(rx, 0, sizeof(*rx));
    if (n == 0 || send_all(fd, req, n) != 0 || rx_http_head(fd, rx) != 0)
        return fd;
    if (rx->len >= 12 && memcmp(rx->buf, "HTTP/1.1 101", 12) == 0) {
        *got_101 = 1;
        const uint8_t *end = find_seq(rx->buf, rx->len, "\r\n\r\n");
        size_t head = (size_t)(end - rx->buf) + 4;
        memmove(rx->buf, rx->buf + head, rx->len - head);
        rx->len -= head;
    }
    return fd;
}

/* ── Tests ───────────────────────────────────────────────────────── */

static int  g_open_fds[NODUS_WS_MAX_CONNS_PER_IP + 1];
static int  g_open_count = 0;

static void test_upgrade_and_hello(nodus_identity_t *id) {
    rx_t *rx = calloc(1, sizeof(*rx));
    if (!rx) { TEST("upgrade"); FAIL("alloc"); return; }

    TEST("Upgrade → 101, RFC accept, binary echoed");
    int fd = client_connect();
    char req[1024];
    size_t n = upgrade_request(req, sizeof(req), WALLET_ORIGIN,XFF_IP, 1);
    int ok = fd >= 0 && n > 0 && send_all(fd, req, n) == 0 &&
             rx_http_head(fd, rx) == 0 &&
             rx->len >= 12 && memcmp(rx->buf, "HTTP/1.1 101", 12) == 0 &&
             find_seq(rx->buf, rx->len, "\r\nSec-WebSocket-Accept: " ACCEPT_RFC "\r\n") &&
             find_seq(rx->buf, rx->len, "\r\nSec-WebSocket-Protocol: binary\r\n");
    if (ok) PASS(); else { FAIL("no valid 101"); if (fd >= 0) close(fd); free(rx); return; }

    const uint8_t *end = find_seq(rx->buf, rx->len, "\r\n\r\n");
    size_t head = (size_t)(end - rx->buf) + 4;
    memmove(rx->buf, rx->buf + head, rx->len - head);
    rx->len -= head;

    TEST("conn->ip is the X-Forwarded-For address");
    {
        int found = 0;
        for (int i = 0; i < NODUS_TCP_MAX_CONNS; i++) {
            nodus_tcp_conn_t *c = g_srv.tcp.pool[i];
            if (c && c->is_ws && c->ws_open && strcmp(c->ip, XFF_IP) == 0) found++;
        }
        if (found == 1) PASS(); else FAIL("conn->ip is not the XFF address");
    }

    /* 4001 plan 4.2: the old tier-2 hello is not a 4001 / WebSocket method any
     * more. On its own connection (the machine closes it, so the connection
     * above stays usable for the ping case): a hello in a binary WS frame gets
     * no nodus frame back and the connection is closed. */
    TEST("old tier-2 hello in WS frame → no reply, connection closed");
    uint8_t *t2 = malloc(16384);
    uint8_t *nf = malloc(16384 + NODUS_FRAME_HEADER_SIZE);
    uint8_t *wf = malloc(16384 + NODUS_FRAME_HEADER_SIZE + 16);
    ok = 0;
    rx_t *rxh = calloc(1, sizeof(*rxh));
    int goth = 0;
    int fdh = rxh ? ws_open_conn("198.51.100.99", rxh, &goth) : -1;
    if (t2 && nf && wf && fdh >= 0 && goth) {
        size_t t2_len = 0;
        if (nodus_t2_hello(7, &id->pk, &id->node_id, t2, 16384, &t2_len) == 0) {
            size_t nf_len = nodus_frame_encode(nf, 16384 + NODUS_FRAME_HEADER_SIZE,
                                               t2, (uint32_t)t2_len);
            size_t wf_len = client_frame(wf, 0x82, nf, nf_len);
            if (nf_len > 0 && send_all(fdh, wf, wf_len) == 0) {
                /* closed, and no nodus data frame ever came back */
                if (rx_until_eof(fdh, rxh) == 1) {
                    uint8_t op = 0;
                    const uint8_t *pl = NULL;
                    uint64_t pln = 0;
                    long fl = server_frame_at(rxh, 0, &op, &pl, &pln);
                    if (!(fl > 0 && op == NODUS_WS_OP_BINARY)) ok = 1;
                }
            }
        }
    }
    if (ok) PASS(); else FAIL("the old hello was answered or the connection stayed open");
    if (fdh >= 0) close(fdh);
    free(rxh);
    free(t2); free(nf); free(wf);

    TEST("ping → pong with the same payload");
    uint8_t pf[16];
    size_t pfl = client_frame(pf, 0x89, (const uint8_t *)"hi", 2);
    ok = 0;
    if (send_all(fd, pf, pfl) == 0) {
        uint8_t op = 0;
        const uint8_t *pl = NULL;
        uint64_t pln = 0;
        long fl = rx_frame(fd, rx, 0, &op, &pl, &pln);
        if (fl > 0 && op == NODUS_WS_OP_PONG && pln == 2 && memcmp(pl, "hi", 2) == 0)
            ok = 1;
        if (fl > 0) {
            memmove(rx->buf, rx->buf + fl, rx->len - (size_t)fl);
            rx->len -= (size_t)fl;
        }
    }
    if (ok) PASS(); else FAIL("no pong");

    g_open_fds[g_open_count++] = fd;   /* stays open: counts toward the IP limit */
    free(rx);
}

/* The entry does not read Origin: the wallet extension's origin gets the
 * same 101 as the wallet site. Its own XFF address, and the connection is
 * gone from the pool before the per-IP and total-cap tests run. */
static void test_extension_origin_accepted(void) {
    TEST("extension Origin → 101 (Origin not read)");
    rx_t *rx = calloc(1, sizeof(*rx));
    int fd = client_connect();
    char req[1024];
    size_t n = upgrade_request(req, sizeof(req),
                               "chrome-extension://kengijpmabcdefghijklmnopabcdefgh",
                               "198.51.100.8", 1);
    int ok = rx && fd >= 0 && n > 0 && send_all(fd, req, n) == 0 &&
             rx_http_head(fd, rx) == 0 &&
             rx->len >= 12 && memcmp(rx->buf, "HTTP/1.1 101", 12) == 0;
    if (ok) PASS(); else FAIL("not accepted");
    /* Present in the pool as an open WS connection before the close, so the
     * "leaves" check below cannot pass for a connection that never got in. */
    int present = 0;
    for (int i = 0; ok && i < NODUS_TCP_MAX_CONNS; i++) {
        nodus_tcp_conn_t *c = g_srv.tcp.pool[i];
        if (c && c->is_ws && c->ws_open && strcmp(c->ip, "198.51.100.8") == 0) present++;
    }
    if (fd >= 0) close(fd);
    free(rx);

    TEST("the closed extension connection leaves the pool");
    if (present != 1) { FAIL("not in the pool after the 101"); return; }
    int gone = 0;
    for (int r = 0; r < MAX_ROUNDS && !gone; r++) {
        pump_once();
        gone = 1;
        for (int i = 0; i < NODUS_TCP_MAX_CONNS; i++) {
            nodus_tcp_conn_t *c = g_srv.tcp.pool[i];
            if (c && c->is_ws && strcmp(c->ip, "198.51.100.8") == 0) gone = 0;
        }
    }
    if (gone) PASS(); else FAIL("still in the pool");
}

static void test_per_ip_limit(void) {
    TEST("20 WS conns from one XFF address are served");
    rx_t *rx = calloc(1, sizeof(*rx));
    if (!rx) { FAIL("alloc"); return; }
    int ok = 1;
    while (g_open_count < NODUS_WS_MAX_CONNS_PER_IP) {
        int got = 0;
        int fd = ws_open_conn(XFF_IP, rx, &got);
        if (fd < 0 || !got) { ok = 0; if (fd >= 0) close(fd); break; }
        g_open_fds[g_open_count++] = fd;
    }
    if (ok && g_open_count == NODUS_WS_MAX_CONNS_PER_IP) PASS();
    else FAIL("a connection under the limit was refused");

    TEST("21st WS conn from the same XFF address is closed");
    int got = 0;
    int fd = ws_open_conn(XFF_IP, rx, &got);
    ok = fd >= 0 && !got && rx_until_eof(fd, rx) == 1;
    if (ok) PASS(); else FAIL("limit not enforced");
    if (fd >= 0) close(fd);

    TEST("another XFF address is still served");
    fd = ws_open_conn("198.51.100.8", rx, &got);
    if (fd >= 0 && got) PASS(); else FAIL("other address refused");
    if (fd >= 0) close(fd);
    for (int i = 0; i < 20; i++) pump_once();   /* let the server see the close */
    free(rx);
}

/* Open WebSocket connections the transport currently holds (Upgrade done or
 * not) — what handle_accept_ws compares with NODUS_WS_MAX_CONNS. */
static int pool_ws_count(void) {
    int n = 0;
    for (int i = 0; i < NODUS_TCP_MAX_CONNS; i++) {
        nodus_tcp_conn_t *c = g_srv.tcp.pool[i];
        if (c && c->is_ws) n++;
    }
    return n;
}

/* Kept open until main's cleanup: they count toward the total cap test. */
static int g_v6_fds[NODUS_WS_MAX_CONNS_PER_IP];
static int g_v6_count = 0;

static void test_ipv6_prefix_limit(void) {
    TEST("20 WS conns from one IPv6 /64 (distinct addresses) served");
    rx_t *rx = calloc(1, sizeof(*rx));
    if (!rx) { FAIL("alloc"); return; }
    int ok = 1;
    while (g_v6_count < NODUS_WS_MAX_CONNS_PER_IP) {
        char xff[64];
        /* Only the low 64 bits differ: every address is in 2001:db8:1:2::/64. */
        snprintf(xff, sizeof(xff), "2001:db8:1:2:%x::%x",
                 (unsigned)(0x100 + g_v6_count), (unsigned)(g_v6_count + 1));
        int got = 0;
        int fd = ws_open_conn(xff, rx, &got);
        if (fd < 0 || !got) { ok = 0; if (fd >= 0) close(fd); break; }
        g_v6_fds[g_v6_count++] = fd;
    }
    if (ok && g_v6_count == NODUS_WS_MAX_CONNS_PER_IP) PASS();
    else FAIL("a connection under the limit was refused");

    TEST("21st address in the same /64 is closed without 101");
    int got = 0;
    int fd = ws_open_conn("2001:db8:1:2:ffff:ffff:ffff:ffff", rx, &got);
    ok = fd >= 0 && !got && rx_until_eof(fd, rx) == 1;
    if (ok) PASS(); else FAIL("/64 limit not enforced");
    if (fd >= 0) close(fd);

    TEST("an address in another /64 is still served");
    fd = ws_open_conn("2001:db8:1:3::1", rx, &got);
    if (fd >= 0 && got) PASS(); else FAIL("other /64 refused");
    if (fd >= 0) close(fd);
    for (int i = 0; i < 20; i++) pump_once();   /* let the server see the close */
    free(rx);
}

/* Last test: fills the WS share of the pool. Every other test's connections
 * that are still open count toward it; the fill tops up to exactly
 * NODUS_WS_MAX_CONNS with one distinct XFF address per connection, so the
 * per-IP limit never fires and only the total cap can refuse. */
static void test_total_cap(void) {
    TEST("WS connections fill up to NODUS_WS_MAX_CONNS (256)");
    rx_t *rx = calloc(1, sizeof(*rx));
    int *fds = calloc(NODUS_WS_MAX_CONNS, sizeof(int));
    if (!rx || !fds) { FAIL("alloc"); free(rx); free(fds); return; }
    for (int i = 0; i < 20; i++) pump_once();   /* reap closes of earlier tests */

    int nfds = 0, ok = 1;
    while (ok && pool_ws_count() < NODUS_WS_MAX_CONNS && nfds < NODUS_WS_MAX_CONNS) {
        char xff[64];
        snprintf(xff, sizeof(xff), "198.18.%d.%d", nfds / 250, nfds % 250 + 1);
        int got = 0;
        int fd = ws_open_conn(xff, rx, &got);
        if (fd < 0 || !got) { ok = 0; if (fd >= 0) close(fd); break; }
        fds[nfds++] = fd;
    }
    for (int i = 0; i < 20; i++) pump_once();
    int before = pool_ws_count();
    if (ok && before == NODUS_WS_MAX_CONNS) PASS();
    else {
        char msg[96];
        snprintf(msg, sizeof(msg), "pool holds %d WS conns (opened %d here)",
                 before, nfds);
        FAIL(msg);
    }

    /* Without the full pool above, the next check would pass for any
     * reason a connection can fail; it is only meaningful after a PASS.
     * The server evicts when full (D-19): the 257th is admitted and exactly
     * one of this test's open connections is closed, the last one opened. */
    TEST("257th WS connection is admitted; the youngest of the fill is closed");
    int got = 0;
    int fd = ws_open_conn("198.19.0.1", rx, &got);
    for (int i = 0; i < 20; i++) pump_once();
    int closed_n = 0, last_closed = 0;
    for (int i = 0; i < nfds; i++) {
        if (peer_gone(fds[i])) {
            closed_n++;
            if (i == nfds - 1) last_closed = 1;
        }
    }
    int after = pool_ws_count();
    if (before == NODUS_WS_MAX_CONNS && fd >= 0 && got &&
        closed_n == 1 && last_closed && after == NODUS_WS_MAX_CONNS)
        PASS();
    else
        FAIL("the 257th was refused, or not exactly the youngest connection was closed");
    if (fd >= 0) close(fd);

    for (int i = 0; i < nfds; i++) close(fds[i]);
    for (int i = 0; i < 40; i++) pump_once();
    free(fds);
    free(rx);
}

static void test_handshake_timeout(void) {
    TEST("unfinished Upgrade: not swept before the timeout");
    rx_t *rx = calloc(1, sizeof(*rx));
    int fd = client_connect();
    int ok = rx && fd >= 0 && send_all(fd, "GET /ws HT", 10) == 0;
    for (int i = 0; ok && i < 20; i++) rx_poll(fd, rx);   /* accept + read */
    uint64_t now = nodus_time_now();
    int swept_early = ok ? nodus_tcp_ws_sweep(&g_srv.tcp, now) : -1;
    if (ok && swept_early == 0 && !rx->eof) PASS(); else FAIL("swept early");

    TEST("unfinished Upgrade: closed once the timeout passed");
    int swept = nodus_tcp_ws_sweep(&g_srv.tcp,
                                   now + NODUS_WS_HANDSHAKE_TIMEOUT_S + 1);
    /* Exactly one: the open connections of the earlier tests are never
     * swept, only the unfinished Upgrade. */
    ok = ok && swept == 1 && rx_until_eof(fd, rx) == 1;
    if (ok) PASS(); else FAIL("not closed by the sweep");
    if (fd >= 0) close(fd);
    free(rx);
}

static void test_text_frame_closes(void) {
    TEST("text frame on open conn → close 1003, then closed");
    if (g_open_count == 0) { FAIL("no open connection"); return; }
    rx_t *rx = calloc(1, sizeof(*rx));
    if (!rx) { FAIL("alloc"); return; }
    int fd = g_open_fds[--g_open_count];
    uint8_t tf[16];
    size_t tfl = client_frame(tf, 0x81, (const uint8_t *)"x", 1);
    int ok = 0;
    if (send_all(fd, tf, tfl) == 0) {
        uint8_t op = 0;
        const uint8_t *pl = NULL;
        uint64_t pln = 0;
        long fl = rx_frame(fd, rx, 0, &op, &pl, &pln);
        if (fl > 0 && op == NODUS_WS_OP_CLOSE && pln == 2 &&
            pl[0] == 0x03 && pl[1] == 0xEB && rx_until_eof(fd, rx) == 1)
            ok = 1;
    }
    if (ok) PASS(); else FAIL("no close 1003");
    close(fd);
    free(rx);
}

int main(void) {
    printf("nodus WebSocket entry end-to-end test\n");

    /* The total-cap test holds ~2 x 257 descriptors in this one process
     * (client and server ends). Raise the soft limit to the hard one; if
     * that is still too low the fill fails and the test reports FAIL. */
    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur < rl.rlim_max) {
        rl.rlim_cur = rl.rlim_max;
        if (setrlimit(RLIMIT_NOFILE, &rl) != 0)
            printf("  (could not raise RLIMIT_NOFILE)\n");
    }

    nodus_server_config_t config;
    memset(&config, 0, sizeof(config));
    snprintf(config.bind_ip, sizeof(config.bind_ip), "127.0.0.1");
    config.udp_port     = 15300;
    config.tcp_port     = 15301;
    config.peer_port    = 15302;
    config.ch_port      = 15303;
    config.witness_port = 15304;
    config.require_peer_auth = true;
    config.ws_port      = WS_PORT;
    snprintf(config.data_path, sizeof(config.data_path),
             "/tmp/nodus_ws_server_test_%d", (int)getpid());

    char cmd[320];
    snprintf(cmd, sizeof(cmd), "mkdir -p %s", config.data_path);
    if (system(cmd) != 0) {
        printf("cannot create %s\n", config.data_path);
        return 1;
    }

    /* 4001 plan 4.2: a node without a chain id refuses every session, so the
     * server runs with a backend reporting an open chain and the test chain
     * id. The session module's handshake deadline is frozen: these cases park
     * unauthenticated WebSocket connections (per-IP and total-cap counting)
     * for longer than 3 s of real time, which would otherwise close them. */
    nodus_server_backends_t be;
    nts_fake_chain_be(&be);
    config.client_session_now_ms = frozen_clock;
    if (nodus_server_init_ex(&g_srv, &config, &be) != 0) {
        printf("server init failed\n");
        nodus_server_close(&g_srv);
        snprintf(cmd, sizeof(cmd), "rm -rf %s", config.data_path);
        if (system(cmd) != 0) printf("cleanup of %s failed\n", config.data_path);
        return 1;
    }

    TEST("WS entry listens on 127.0.0.1");
    if (g_srv.tcp.ws_listen_fd >= 0 && g_srv.tcp.ws_port == WS_PORT)
        PASS();
    else
        FAIL("listener");

    nodus_identity_t *id = calloc(1, sizeof(*id));
    if (!id || nodus_identity_generate(id) != 0) {
        printf("identity generation failed\n");
        failed++;
    } else {
        test_upgrade_and_hello(id);
        test_extension_origin_accepted();
        test_per_ip_limit();
        test_ipv6_prefix_limit();
        test_handshake_timeout();
        test_text_frame_closes();
        test_total_cap();                /* last: fills the WS share of the pool */
    }

    for (int i = 0; i < g_open_count; i++) close(g_open_fds[i]);
    for (int i = 0; i < g_v6_count; i++) close(g_v6_fds[i]);
    for (int i = 0; i < 20; i++) pump_once();
    if (id) {
        nodus_identity_clear(id);
        free(id);
    }
    nodus_server_close(&g_srv);
    snprintf(cmd, sizeof(cmd), "rm -rf %s", config.data_path);
    if (system(cmd) != 0) printf("cleanup of %s failed\n", config.data_path);

    printf("\n%d passed, %d failed\n", passed, failed);
    return failed ? 1 : 0;
}
