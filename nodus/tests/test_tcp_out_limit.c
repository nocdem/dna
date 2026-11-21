/**
 * Client-port output limits (BUGS.md D-17; decision
 * docs/plans/decisions/2026-10-14-kurultay-20-summary.md item 4:
 * "disconnect only for failed auth (D-18) and persistently blocked output
 * (D-17)"). nodus_tcp_t.out_pause_bytes / out_ceiling_bytes, the production
 * values NODUS_CLIENT_OUT_PAUSE_BYTES / _CEILING_BYTES set on srv->tcp.
 *
 * What it proves, each in two transports — the PLAIN one (no session module)
 * and the SESSION one, the sealed secret-connection transport the client port
 * 4001 really runs (nodus_server.c; a plain-only test would pass while 4001
 * stayed broken). Test limits are small (pause 64 KiB, ceiling 1 MiB, or
 * pause 64 KiB / ceiling 8 MiB) so the cases are fast; the production values
 * are pinned in section 5.
 *   1. CEILING. A peer that never reads: the node pushes 100 KiB frames to
 *      it. Every accepted frame leaves the connection's unsent bytes (wbuf
 *      not yet written + pending queue) at or below the ceiling; the first
 *      frame past it is refused (send returns -1), the connection is
 *      condemned but NOT closed inside the send; the next nodus_tcp_poll
 *      closes it, on_disconnect runs once, and out_overflow_closed is 1.
 *      Further sends on it fail at once and queue nothing.
 *   1c. CONTROL, limits off (the inter-node / IPC / client-library
 *      transports): the same push is accepted far past the test ceiling and,
 *      once the old queue is full, frames are dropped with the connection
 *      left OPEN — the behaviour the record describes. It pins that the
 *      limits are opt-in and that case 1 would fail without them.
 *   2. BACK-PRESSURE. The peer sends 20 small requests and never reads; the
 *      node answers each with a 1 MiB frame. With the pause limit the node
 *      dispatches at most 2 of the 20 requests (the first answer already
 *      exceeds the pause limit even after the kernel took its share), keeps
 *      the connection open (it is paused, not condemned) and its unsent bytes
 *      stay under the ceiling. When the peer starts reading, the connection
 *      resumes WITHOUT any new bytes from the peer (EPOLLET reports no new
 *      edge; the read list resumes it): all 20 requests are processed and all
 *      20 answers arrive (a failure prints the connection's state).
 *   2c. CONTROL, pause off: all 20 requests are dispatched while the peer
 *      reads nothing (no back-pressure).
 *   3. nodus_tcp_request_close: condemns a healthy connection from outside
 *      the poll; it is closed by the next nodus_tcp_poll, on_disconnect runs
 *      once, a repeat call and a call on the closed connection are no-ops.
 *   3b. A condemned connection refuses sends whatever the ceiling, on a
 *      transport with the limits OFF too. 3 also calls request_close on a
 *      REAL connection already closed inside the poll: a no-op.
 *   3c. The pre-open session queue (a session connection whose handshake never
 *      completes, NODUS_TCP_PENDING_MAX 5 MiB): the 6th 1 MB frame fails; on an
 *      armed transport that condemns the connection and the next poll closes
 *      it, on an unarmed one it stays open as before.
 *   4. A peer that reads normally is neither paused nor closed: 40 answers of
 *      100 KiB to a reading peer all arrive, out_overflow_closed stays 0.
 *   5. The production constants: PAUSE 1 MiB, CEILING 12 MiB, both below the
 *      NODUS_PENDING_MAX_BYTES a connection used to hold (the ceiling covers
 *      PAUSE + one maximal sealed frame: _Static_assert in nodus_tcp.c).
 *
 * Compile flags: none. Environment: none; loopback sockets on kernel-chosen
 * ports, no files. Leaves nothing behind: transports, modules, identities
 * freed. The peer's receive buffer and the node's send buffer are set to
 * 64 KiB (SO_RCVBUF / SO_SNDBUF, the kernel doubles them) so the kernel
 * absorbs a bounded ~256 KiB of a push, below one 1 MiB answer. They are NOT
 * cut to a few KiB: an earlier version with 4 KiB buffers stalled in its
 * read phase (pause held, resume never completed). The suspected cause is the
 * kernel — a receive buffer under two loopback MSS (65 483 bytes) can keep
 * the TCP window closed until zero-window probes — but that was inferred from
 * the code path (the pause and resume branches read correct), not measured;
 * the state line printed on failure is there to settle it.
 * How it can falsely pass: the peer is never polled in cases 1 and 2 before
 * the explicit read phase, so "blocked" is by construction; each wait counts
 * rounds without progress, never wall time. Case 2's upper bound would pass
 * if the requests were lost instead of paused, which is why the read phase
 * then requires all 20 requests processed and all 20 answers received.
 */
#include "server/nodus_inter_session.h"
#include "crypto/nodus_identity.h"
#include "nodus/nodus_types.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { \
    fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); exit(1); \
} } while (0)
#define ROUNDS 2000
#define POLL_MS 1
#define ANSWER 100000u               /* one pushed frame */
#define BIG_ANSWER (1024u * 1024u)   /* one answer in the back-pressure cases */
#define REQUESTS 20u                 /* requests sent in the back-pressure cases */
#define KERNEL_BUF 65536             /* SO_SNDBUF / SO_RCVBUF of the pair (the kernel doubles it) */
#define TEST_PAUSE   ((size_t)64 * 1024)
#define TEST_CEIL    ((size_t)1024 * 1024)
#define BIG_CEIL     ((size_t)8 * 1024 * 1024)

static nodus_identity_t ids[2];
static nodus_identity_t client_identity;   /* ids[0] without any ML-KEM key */
static const uint8_t chain[CMT_P2P_SC_CHAIN_ID_SIZE] = {0x42, 0x19};
static uint64_t progress;

typedef struct {
    nodus_tcp_t tcp;
    nodus_inter_session_module_t *mod;   /* NULL = plain transport */
    nodus_tcp_conn_t *conn;
    unsigned accepts, connects, authenticated, closed, frames, refused_answers;
    size_t answer_len;                   /* != 0: answer every frame with this many bytes */
    bool close_in_frame;                 /* on a frame: disconnect, then request_close the closed conn */
} ep_t;

static void on_accept(nodus_tcp_conn_t *c, void *ctx) { ep_t *e = ctx; e->conn = c; e->accepts++; progress++; }
static void on_connect(nodus_tcp_conn_t *c, void *ctx) { ep_t *e = ctx; e->conn = c; e->connects++; progress++; }
static void on_disconnect(nodus_tcp_conn_t *c, void *ctx) {
    ep_t *e = ctx; if (e->conn == c) e->conn = NULL; e->closed++; progress++;
}
static void on_authed(nodus_tcp_conn_t *c, const nodus_pubkey_t *pk, void *ctx) {
    ep_t *e = ctx; (void)pk;
    e->authenticated++; progress++;
    CHECK(nodus_inter_session_open(c) == 0);
}
static void on_frame(nodus_tcp_conn_t *c, const uint8_t *p, size_t n, void *ctx) {
    ep_t *e = ctx; (void)p; (void)n;
    e->frames++; progress++;
    if (e->close_in_frame) {
        /* the memory of a connection closed inside a poll lives until the
         * poll returns, so a request_close on it is legal — and must be a
         * no-op (not condemn, not count) */
        nodus_tcp_disconnect(&e->tcp, c);
        nodus_tcp_request_close(c);
        return;
    }
    if (e->answer_len) {
        uint8_t *a = calloc(1, e->answer_len); CHECK(a);
        if (nodus_tcp_send(c, a, e->answer_len) != 0) e->refused_answers++;
        free(a);
    }
}

static void ep_init(ep_t *e, bool session, const nodus_identity_t *id, bool initiator_only) {
    memset(e, 0, sizeof(*e));
    CHECK(nodus_tcp_init(&e->tcp, -1) == 0);
    e->tcp.on_accept = on_accept; e->tcp.on_connect = on_connect;
    e->tcp.on_disconnect = on_disconnect; e->tcp.on_frame = on_frame;
    e->tcp.cb_ctx = e;
    if (!session) return;
    nodus_inter_session_config_t cfg = {
        .identity = id, .proto_ver = CMT_P2P_SC_PROTO_VER_4001,
        .initiator_only = initiator_only, .chain_id = chain,
        .inbound_depth = 8, .outbound_depth = 8, .workers = 0,
        .on_authenticated = on_authed, .auth_ctx = e
    };
    e->mod = nodus_inter_session_new(&e->tcp, &cfg);
    CHECK(e->mod != NULL);
}
static void ep_free(ep_t *e) {
    nodus_tcp_close(&e->tcp);
    if (e->mod) nodus_inter_session_free(e->mod);
}

static void run_jobs(ep_t *e) {
    if (!e->mod) return;
    nodus_inter_session_job_t *j;
    while ((j = nodus_inter_session_job_take(e->mod)) != NULL) {
        progress++;
        nodus_inter_session_job_run(j);
        (void)nodus_inter_session_job_done(e->mod, j);
    }
}
static void step(ep_t *a, ep_t *b) {
    CHECK(nodus_tcp_poll(&a->tcp, POLL_MS) >= 0);
    run_jobs(a);
    if (b) { CHECK(nodus_tcp_poll(&b->tcp, POLL_MS) >= 0); run_jobs(b); }
}

typedef struct { uint64_t progress; unsigned idle; } wait_t;
static void wait_observe(wait_t *w) {
    if (w->progress == progress) w->idle++;
    else { w->progress = progress; w->idle = 0; }
}
#define WAIT_WHILE(cond) \
    for (wait_t wait = {.progress = progress}; (cond) && wait.idle < ROUNDS; wait_observe(&wait))

static void small_buffers(nodus_tcp_conn_t *c, int opt) {
    int v = KERNEL_BUF;
    CHECK(setsockopt(c->fd, SOL_SOCKET, opt, &v, sizeof(v)) == 0);
}

/* A connected pair: srv listens (limits as given), cli dials. In session mode
 * the handshake is completed and both sides' gates are open. The node's send
 * buffer and the peer's receive buffer are cut to a few KiB. */
static void open_pair(bool session, size_t pause, size_t ceiling, ep_t *srv, ep_t *cli) {
    ep_init(srv, session, &ids[1], false);
    ep_init(cli, session, &client_identity, true);
    srv->tcp.out_pause_bytes = pause;
    srv->tcp.out_ceiling_bytes = ceiling;
    CHECK(nodus_tcp_listen(&srv->tcp, "127.0.0.1", 0) == 0);
    if (session) {
        nodus_key_t list[1] = {ids[1].node_id};
        cli->conn = nodus_tcp_connect_trusted(&cli->tcp, "127.0.0.1", srv->tcp.port, list, 1);
        CHECK(cli->conn != NULL);
        WAIT_WHILE(!srv->authenticated || !cli->authenticated) step(srv, cli);
        CHECK(srv->authenticated == 1 && cli->authenticated == 1);
    } else {
        cli->conn = nodus_tcp_connect(&cli->tcp, "127.0.0.1", srv->tcp.port);
        CHECK(cli->conn != NULL);
        WAIT_WHILE(!srv->accepts || !cli->connects) step(srv, cli);
        CHECK(srv->accepts == 1 && cli->connects == 1);
    }
    CHECK(srv->conn != NULL && cli->conn != NULL);
    small_buffers(srv->conn, SO_SNDBUF);
    small_buffers(cli->conn, SO_RCVBUF);
}

static size_t unsent(const nodus_tcp_conn_t *c) { return (c->wlen - c->wpos) + c->pending_bytes; }

/* A push of `n` frames of ANSWER bytes from the node; returns the index of
 * the first refused send, or n. Checks the unsent bound after each accepted
 * one when `ceiling` != 0. */
static unsigned push(ep_t *srv, unsigned n, size_t ceiling) {
    uint8_t *a = calloc(1, ANSWER); CHECK(a);
    unsigned i;
    for (i = 0; i < n; i++) {
        if (nodus_tcp_send(srv->conn, a, ANSWER) != 0) break;
        if (ceiling) CHECK(unsent(srv->conn) <= ceiling);
    }
    free(a);
    return i;
}

/* 1: the ceiling closes a connection whose output stays blocked. */
static void ceiling_closes(bool session) {
    ep_t srv, cli;
    open_pair(session, TEST_PAUSE, TEST_CEIL, &srv, &cli);
    nodus_tcp_conn_t *c = srv.conn;
    unsigned ok = push(&srv, 200, TEST_CEIL);
    /* 1 MiB of 100 KiB frames: about ten fit; the refusal comes well before
     * the 200th and after at least one frame. */
    CHECK(ok >= 1 && ok < 40);
    CHECK(c->out_overflow && srv.tcp.out_overflow_count == 1);
    CHECK(srv.closed == 0 && srv.conn == c);          /* flagged, not closed inside the send */
    uint8_t one = 0;
    CHECK(nodus_tcp_send(c, &one, 1) != 0);           /* condemned: nothing more is queued */
    CHECK(unsent(c) <= TEST_CEIL);
    CHECK(nodus_tcp_poll(&srv.tcp, 0) >= 0);          /* the end of this poll closes it */
    CHECK(srv.closed == 1 && srv.conn == NULL);
    CHECK(srv.tcp.out_overflow_closed == 1 && srv.tcp.out_overflow_count == 0);
    CHECK(srv.tcp.count == 0);
    ep_free(&srv); ep_free(&cli);
}

/* 1c: control, limits off. */
static void ceiling_off(bool session) {
    ep_t srv, cli;
    open_pair(session, 0, 0, &srv, &cli);
    unsigned ok = push(&srv, 400, 0);
    CHECK(ok > 40);                                   /* far past the test ceiling (1 MiB = ~10 frames) */
    CHECK(unsent(srv.conn) > TEST_CEIL);
    /* the old queue fills and frames are dropped; the connection is NOT closed */
    CHECK(ok < 400);                                  /* a frame was refused (the silent loss of D-17) */
    CHECK(!srv.conn->out_overflow);
    CHECK(nodus_tcp_poll(&srv.tcp, 0) >= 0);
    CHECK(srv.closed == 0 && srv.conn != NULL && srv.tcp.out_overflow_closed == 0);
    ep_free(&srv); ep_free(&cli);
}

static void client_requests(ep_t *cli, unsigned n) {
    uint8_t req[40]; memset(req, 0x5a, sizeof(req));
    for (unsigned i = 0; i < n; i++) CHECK(nodus_tcp_send(cli->conn, req, sizeof(req)) == 0);
}

/* 2: back-pressure, then resume without new input. */
static void backpressure(bool session) {
    ep_t srv, cli;
    open_pair(session, TEST_PAUSE, BIG_CEIL, &srv, &cli);
    srv.answer_len = BIG_ANSWER;
    client_requests(&cli, REQUESTS);
    WAIT_WHILE(1) step(&srv, NULL);                   /* srv polled only; the peer reads nothing */
    CHECK(srv.frames >= 1 && srv.frames <= 2);        /* paused after the first answer */
    CHECK(srv.closed == 0 && !srv.conn->out_overflow);
    CHECK(unsent(srv.conn) < BIG_CEIL && unsent(srv.conn) >= TEST_PAUSE);
    CHECK(srv.conn->read_paused);
    CHECK(!nodus_tcp_read_pending(&srv.tcp));         /* parked, not spinning on the read list */
    CHECK(srv.refused_answers == 0);
    /* the peer reads now; no new request is sent */
    WAIT_WHILE(srv.frames < REQUESTS || cli.frames < REQUESTS) step(&srv, &cli);
    if (srv.frames != REQUESTS || cli.frames != REQUESTS)
        fprintf(stderr, "resume stalled: session=%d srv.frames=%u cli.frames=%u "
                "unsent=%zu paused=%d overflow=%d read_pending=%d\n", session,
                srv.frames, cli.frames, srv.conn ? unsent(srv.conn) : 0,
                srv.conn ? srv.conn->read_paused : -1,
                srv.conn ? srv.conn->out_overflow : -1,
                (int)nodus_tcp_read_pending(&srv.tcp));
    CHECK(srv.frames == REQUESTS && cli.frames == REQUESTS);
    CHECK(srv.closed == 0 && cli.closed == 0 && srv.refused_answers == 0);
    CHECK(srv.tcp.out_overflow_closed == 0);
    ep_free(&srv); ep_free(&cli);
}

/* 2c: control, pause off. */
static void backpressure_off(bool session) {
    ep_t srv, cli;
    open_pair(session, 0, 0, &srv, &cli);
    srv.answer_len = BIG_ANSWER;
    client_requests(&cli, REQUESTS);
    WAIT_WHILE(srv.frames < REQUESTS) step(&srv, NULL);
    CHECK(srv.frames == REQUESTS);                         /* every request served while nothing is read */
    CHECK(srv.closed == 0);
    ep_free(&srv); ep_free(&cli);
}

/* 3: nodus_tcp_request_close. */
static void request_close(bool session) {
    ep_t srv, cli;
    open_pair(session, TEST_PAUSE, BIG_CEIL, &srv, &cli);
    nodus_tcp_conn_t *c = srv.conn;
    nodus_tcp_request_close(c);
    nodus_tcp_request_close(c);                       /* idempotent */
    CHECK(srv.tcp.out_overflow_count == 1 && srv.closed == 0);
    CHECK(nodus_tcp_poll(&srv.tcp, 0) >= 0);
    CHECK(srv.closed == 1 && srv.conn == NULL && srv.tcp.out_overflow_count == 0);
    nodus_tcp_request_close(NULL);                    /* no-op */
    CHECK(nodus_tcp_poll(&srv.tcp, 0) >= 0);
    CHECK(srv.closed == 1);
    ep_free(&srv); ep_free(&cli);

    /* a REAL closed connection: disconnected inside a poll (its memory is
     * still ours until the poll returns), then request_close on it */
    open_pair(session, TEST_PAUSE, BIG_CEIL, &srv, &cli);
    srv.close_in_frame = true;
    client_requests(&cli, 1);
    WAIT_WHILE(srv.closed == 0) step(&srv, &cli);
    CHECK(srv.closed == 1 && srv.frames == 1);
    CHECK(srv.tcp.out_overflow_count == 0 && srv.tcp.out_overflow_closed == 0);
    CHECK(nodus_tcp_poll(&srv.tcp, 0) >= 0);
    CHECK(srv.closed == 1);                           /* on_disconnect ran once */
    ep_free(&srv); ep_free(&cli);
}

/* 3b: a condemned connection refuses sends whatever the ceiling — also on a
 * transport with the limits OFF (nodus_tcp.h: request_close "takes no
 * further send"). */
static void request_close_unarmed(bool session) {
    ep_t srv, cli;
    open_pair(session, 0, 0, &srv, &cli);
    nodus_tcp_conn_t *c = srv.conn;
    uint8_t one = 0;
    CHECK(nodus_tcp_send(c, &one, 1) == 0);           /* before: accepted */
    nodus_tcp_request_close(c);
    CHECK(nodus_tcp_send(c, &one, 1) != 0);           /* after: refused */
    CHECK(srv.closed == 0 && srv.tcp.out_overflow_count == 1);
    CHECK(nodus_tcp_poll(&srv.tcp, 0) >= 0);
    CHECK(srv.closed == 1 && srv.tcp.out_overflow_count == 0);
    ep_free(&srv); ep_free(&cli);
}

/* 3c: the pre-open queue. A session connection whose handshake never
 * completes holds its frames in the pre-open queue (NODUS_TCP_PENDING_MAX,
 * 5 MiB); a frame it cannot take condemns the connection on an ARMED
 * transport and leaves it open on an unarmed one (the old behaviour). The
 * peer is a plain dialer that never speaks, so the gate never opens. */
static void preopen_queue(bool armed) {
    ep_t srv, cli;
    ep_init(&srv, true, &ids[1], false);
    ep_init(&cli, false, NULL, false);
    if (armed) { srv.tcp.out_pause_bytes = TEST_PAUSE; srv.tcp.out_ceiling_bytes = TEST_CEIL; }
    CHECK(nodus_tcp_listen(&srv.tcp, "127.0.0.1", 0) == 0);
    cli.conn = nodus_tcp_connect(&cli.tcp, "127.0.0.1", srv.tcp.port);
    CHECK(cli.conn != NULL);
    WAIT_WHILE(!srv.accepts || !cli.connects) step(&srv, &cli);
    CHECK(srv.accepts == 1 && srv.conn != NULL);
    nodus_tcp_conn_t *c = srv.conn;
    CHECK(!nodus_inter_session_is_open(c));
    uint8_t *f = calloc(1, 1000000); CHECK(f);
    unsigned ok = 0;
    while (ok < 20 && nodus_tcp_send(c, f, 1000000) == 0) ok++;
    free(f);
    CHECK(ok == 5);                                   /* 5 x 1 000 007 fit 5 MiB, the 6th does not */
    if (armed) {
        CHECK(c->out_overflow && srv.tcp.out_overflow_count == 1 && srv.closed == 0);
        CHECK(nodus_tcp_poll(&srv.tcp, 0) >= 0);
        CHECK(srv.closed == 1 && srv.tcp.out_overflow_closed == 1);
    } else {
        CHECK(!c->out_overflow && srv.tcp.out_overflow_count == 0);
        CHECK(nodus_tcp_poll(&srv.tcp, 0) >= 0);
        CHECK(srv.closed == 0 && srv.conn == c);      /* left open: unchanged */
    }
    ep_free(&srv); ep_free(&cli);
}

/* 4: a peer that reads is not touched. */
static void reader_untouched(bool session) {
    ep_t srv, cli;
    open_pair(session, TEST_PAUSE, TEST_CEIL, &srv, &cli);
    unsigned sent = 0;
    uint8_t *a = calloc(1, ANSWER); CHECK(a);
    WAIT_WHILE(sent < 40 || cli.frames < 40) {
        if (sent < 40 && unsent(srv.conn) < TEST_PAUSE) {   /* a sender that respects the window */
            CHECK(nodus_tcp_send(srv.conn, a, ANSWER) == 0);
            sent++; progress++;
        }
        step(&srv, &cli);
    }
    free(a);
    CHECK(sent == 40 && cli.frames == 40);
    CHECK(srv.closed == 0 && srv.tcp.out_overflow_closed == 0);
    ep_free(&srv); ep_free(&cli);
}

int main(void) {
    for (int i = 0; i < 2; ++i) CHECK(nodus_identity_generate(&ids[i]) == 0);
    client_identity = ids[0];
    memset(client_identity.mlkem_pk, 0, sizeof(client_identity.mlkem_pk));
    memset(client_identity.mlkem_sk, 0, sizeof(client_identity.mlkem_sk));
    client_identity.has_mlkem = false;
    for (int session = 0; session < 2; ++session) {
        ceiling_closes(session);
        ceiling_off(session);
        backpressure(session);
        backpressure_off(session);
        request_close(session);
        request_close_unarmed(session);
        reader_untouched(session);
    }
    preopen_queue(true);
    preopen_queue(false);
    /* 5: the production constants */
    CHECK(NODUS_CLIENT_OUT_PAUSE_BYTES == (size_t)1 * 1024 * 1024);
    CHECK(NODUS_CLIENT_OUT_CEILING_BYTES == (size_t)12 * 1024 * 1024);
    CHECK(NODUS_CLIENT_OUT_CEILING_BYTES < NODUS_PENDING_MAX_BYTES);
    for (int i = 0; i < 2; ++i) nodus_identity_clear(&ids[i]);
    puts("test_tcp_out_limit: all cases passed");
    return 0;
}
