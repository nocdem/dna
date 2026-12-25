/**
 * @file nodus/src/net/nodus_p2p_reach.c
 * @brief The check connection pool and the channel-0x74 service of the 4004
 *        host. Contract and what each part is: nodus_p2p_reach.h; bytes:
 *        nodus_p2p_reach_wire.h.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "net/nodus_p2p_reach.h"

#include "crypto/nodus_sign.h"
#include "crypto/utils/qgp_log.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LOG_TAG "W_P2P_REACH"

#define REACH_EV_CAP    64
#define ASK_CAP         160      /* up to 128 validators + 16 pins + spare   */
#define REC_OPEN_CAP    32
#define TIMES_CAP       128
/* the dial counters of set(H) and set(H - E), 1024 members each */
#define QUOTA_CAP       2048
/* replaced / closed request ids an asker still knows (an honest checker's
 * message for one of them may be on its way) */
#define ASK_OLD_IDS     4
#define REC_OLD_FPS     4
/* Tag of the pool's sockets in the host's shared readiness set: above every
 * slot number of the host's own io. */
#define REACH_TAG_BASE  (1ULL << 40)

/* ══ the pool: entries and windows ═════════════════════════════════════ */

/* Where one check connection is. The asker has no E_DIAL / E_SEND; the
 * checker has no E_HS / E_WAIT_TOKEN / E_SEND_ACK / E_FLUSH_ACK. */
typedef enum {
    E_FREE = 0,
    E_DIAL,          /* checker: connecting / in the handshake                */
    E_HS,            /* asker: accepted, in the handshake                     */
    E_SEND,          /* checker: authenticated, the token is to be sealed     */
    E_WAIT_ACK,      /* checker: token sent, waiting for the acknowledgement  */
    E_WAIT_TOKEN,    /* asker: authenticated as the announced checker         */
    E_SEND_ACK,      /* asker: token matched, the acknowledgement is to go    */
    E_FLUSH_ACK      /* asker: acknowledgement sealed, waiting to be written  */
} estate_t;

typedef struct {
    estate_t                state;
    nodus_p2p_reach_role_t  role;
    int                     slot;
    uint64_t                gen;
    cmt_p2p_conn_t         *c;            /* from authentication on          */
    bool                    claimed;      /* c lives in the HOST's transport */
    int                     win;          /* asker: its window               */
    int64_t                 deadline_ns;
    uint8_t                 token[NODUS_P2P_REACH_TOKEN_LEN];
    cmt_p2p_netaddr_t       addr;         /* checker: the address dialed     */
    char                    peer[CMT_P2P_ID_CAP];  /* asker: the checker's key */
} entry_t;

/* One window of the asker: ONE connection, ONE IP, ONE key, an end time. */
typedef struct {
    bool          open;
    bool          in_use;                 /* a connection is in progress     */
    char          id[CMT_P2P_ID_CAP];     /* the checker's key, as an ID     */
    cmt_p2p_ip_t  ip;
    uint8_t       token[NODUS_P2P_REACH_TOKEN_LEN];
    int64_t       end_ns;
} window_t;

/* ══ the service: asker, checker, queue ═══════════════════════════════ */

/* ASKER: one open request to one checker. */
typedef struct {
    bool          used;
    char          checker[CMT_P2P_ID_CAP];
    uint8_t       id[NODUS_REACH_ID_LEN];
    uint8_t       mode;
    bool          final;          /* the last answer came: no more NOTICE    */
    bool          have_answer;
    uint8_t       code;
    uint8_t       ip[NODUS_REACH_IP_LEN];
    uint16_t      port;
    bool          confirmed;      /* this node's own listener saw it         */
    /* The epoch question (mode 1 from nodus_p2p_reach_epoch_tick), kept per
     * checker apart from the open request (a mode-0 request keeps it as it
     * was): */
    bool          epq;            /* it has been asked at least once         */
    bool          due;            /* asked again: a mode-1 request with a dial
                                     still to come was replaced by a mode-0 one */
    uint64_t      asked_epoch;    /* mode 1: the CHECKER's epoch at the ask  */
    uint64_t      rec_seq;        /* mode 1: this node's record seq at the ask:
                                     a newer one is asked again            */
    bool          redo;           /* answered 6: pushed again, ask when it has
                                     left                                  */
    uint32_t      paid;           /* dial data sent for this request         */
    uint8_t       fails;          /* mode 1: answers 1 and 2 to this request */
    uint64_t      h_at;           /* mode 1: this node's OWN height at the ask
                                     or at the last answer (a checker cannot
                                     stretch the wait with its own)        */
    bool          data_refused;
    uint8_t       seen[NODUS_REACH_IP_LEN];   /* data_refused: the address the
                                     checker says it sees                   */
    bool          closed;         /* no request is open; the ids are kept    */
    uint8_t       old[ASK_OLD_IDS][NODUS_REACH_ID_LEN];  /* earlier ids      */
    int           n_old;          /* how many were ever kept (ring)          */
} ask_t;

typedef enum {
    R_QUEUED = 1,    /* waiting for its turn (a NOTICE)                      */
    R_NOTICED,       /* NOTICE sent, waiting for READY (no dial place used)  */
    R_DATA,          /* DATA_REQUEST sent, waiting for the bytes             */
    R_READY,         /* READY (and data) in: waiting for / holding a place   */
    R_DIALING,       /* the dial is on its way                               */
    R_REPEAT,        /* failed; the next dial waits for a height             */
    R_DONE           /* over: kept until the peer's next REQUEST or its end,
                        so that a READY / DATA still on its way is known     */
} rstage_t;

/* CHECKER: one request. */
typedef struct {
    bool          used;
    bool          superseded;     /* replaced while dialing: no answer       */
    bool          gone;           /* its peer left while dialing             */
    bool          noticed;        /* a NOTICE went out for this id           */
    bool          data_asked;     /* a DATA_REQUEST went out for this id     */
    bool          skip;           /* svc_tick: no place for it in this pass  */
    uint64_t      seq;
    char          peer[CMT_P2P_ID_CAP];
    uint8_t       id[NODUS_REACH_ID_LEN];
    uint8_t       mode;
    bool          member;
    uint64_t      epoch;
    rstage_t      st;
    int64_t       t_ns;           /* stage entry (NOTICED / DATA: its end)   */
    cmt_p2p_ip_t  obs;            /* the IP the checker sees for the asker   */
    cmt_p2p_ip_t  dip;            /* the address to dial                     */
    uint16_t      dport;
    bool          amplify;        /* dip != obs: dial data first             */
    uint32_t      got;
    uint64_t      repeat_at;
    uint64_t      rec_seq;        /* mode 1: seq of the record read at its turn */
    uint64_t      dial_h;         /* committed height when the dial began    */
    bool          dial_h_ok;      /* ... and it could be read                */
} req_t;

typedef struct {
    char    id[CMT_P2P_ID_CAP];
    int64_t t;
} peer_time_t;

/* The dials of one member in one epoch: all of them, and those to each
 * recorded address. An address that comes back after another one keeps its
 * count; there are never more addresses than dials. */
typedef struct {
    cmt_p2p_ip_t  ip;
    uint16_t      port;
    int           cnt;
} quota_addr_t;

typedef struct {
    char          peer[CMT_P2P_ID_CAP];
    uint64_t      epoch;
    int           total;
    quota_addr_t  addr[NODUS_P2P_REACH_DIALS_PER_MEMBER];
    int           n_addr;
    int64_t       used;           /* recency, for replacement                */
    uint8_t       told;           /* bits: UD_* reasons already logged       */
} quota_t;

/* The record requests to one peer: the open one, and those it left without an
 * answer for NODUS_P2P_REACH_RECORD_WAIT_NS (a late answer to one of them is
 * still an answer that was asked for). Kept until the peer goes. */
typedef struct {
    bool     used;
    bool     open;                         /* `fp` waits for its answer       */
    char     peer[CMT_P2P_ID_CAP];
    uint8_t  fp[NODUS_REACH_FP_LEN];
    int64_t  at_ns;
    int      n_old;
    uint8_t  old[REC_OLD_FPS][NODUS_REACH_FP_LEN];
} rec_open_t;

struct nodus_p2p_reach {
    uint64_t              data_paid;      /* asker: dial data sent, all requests */
    nodus_p2p_host_t     *h;
    cmt_p2p_transport_t   rt;
    bool                  rt_init;
    nodus_p2p_io_t        rio;
    bool                  rio_init;
    int                   pool_max;
    int64_t               timeout_ns;
    entry_t               e[NODUS_P2P_REACH_POOL_MAX];
    window_t              win[NODUS_P2P_REACH_POOL_MAX];
    nodus_p2p_reach_event_t ev[REACH_EV_CAP];
    int                   ev_head;
    int                   ev_len;
    int                   ev_dropped;
    int                   last_slot;
    uint64_t              last_gen;
    bool                  test_silent;

    /* the service */
    bool                  svc;             /* channel 0x74 is on             */
    nodus_p2p_reach_cfg_t cfg;
    ask_t                 asks[ASK_CAP];
    req_t                *reqs;
    int                   nreq;            /* used + free slots of reqs      */
    uint64_t              seq;
    peer_time_t           other_last[TIMES_CAP];  /* non-member service times */
    peer_time_t           rec_last[TIMES_CAP];    /* RECORD_REQUEST times     */
    quota_t              *quota;           /* a checker's: QUOTA_CAP entries */
    rec_open_t            recs[REC_OPEN_CAP];
    uint64_t              none_logged_epoch;   /* asker: "no own record" line */
    bool                  none_logged;
};

static int64_t now_ns(void)
{
    return nodus_p2p_mono_ns(NULL);
}

static cmt_p2p_transport_t *tr_of(nodus_p2p_reach_t *r, const entry_t *e)
{
    return e->claimed ? &r->h->t : &r->rt;
}

/* ── the pool transport's host rows ─────────────────────────────────── */

static int64_t r_now(void *ctx)
{
    (void)ctx;
    return now_ns();
}

static int r_dial(void *ctx, int slot, uint64_t gen,
                  const cmt_p2p_netaddr_t *addr, uint64_t *host_handle)
{
    nodus_p2p_reach_t *r = (nodus_p2p_reach_t *)ctx;

    *host_handle = (uint64_t)slot;
    r->last_slot = slot;
    r->last_gen = gen;
    return nodus_p2p_io_dial(&r->rio, slot, gen, addr);
}

static void r_close(void *ctx, int slot, uint64_t gen, uint64_t host_handle)
{
    (void)host_handle;
    nodus_p2p_io_close(&((nodus_p2p_reach_t *)ctx)->rio, slot, gen);
}

static int r_submit(void *ctx, cmt_p2p_hs_job_t *job)
{
    return nodus_p2p_host_submit_reach_job(((nodus_p2p_reach_t *)ctx)->h, job);
}

/* ── small helpers ──────────────────────────────────────────────────── */

static void ip_to16(const cmt_p2p_ip_t *ip, uint8_t out[NODUS_REACH_IP_LEN])
{
    uint8_t v4[4];

    memset(out, 0, NODUS_REACH_IP_LEN);
    if (cmt_p2p_ip_to4(ip, v4)) {
        out[10] = 0xff;
        out[11] = 0xff;
        memcpy(out + 12, v4, 4);
    } else if (ip->len == CMT_P2P_IPV6_LEN) {
        memcpy(out, ip->b, 16);
    }
}

static void id_hex(const uint8_t fp[NODUS_REACH_FP_LEN], char out[CMT_P2P_ID_CAP])
{
    static const char hexd[] = "0123456789abcdef";
    int i;

    for (i = 0; i < 32; i++) {
        out[2 * i] = hexd[fp[i] >> 4];
        out[2 * i + 1] = hexd[fp[i] & 15];
    }
    out[64] = '\0';
}

/* The IP the host sees for the connection to `id`. */
static bool peer_ip(const nodus_p2p_host_t *h, const char *id, cmt_p2p_ip_t *out)
{
    cmt_p2p_peer_t *p = cmt_p2p_peer_set_get(cmt_p2p_switch_peers(&h->sw), id);

    if (p == NULL || p->conn == NULL) {
        return false;
    }
    *out = p->conn->remote.ip;
    return true;
}

static bool svc_send(nodus_p2p_reach_t *r, const char *peer, const uint8_t *b,
                     size_t n)
{
    return nodus_p2p_host_send(r->h, peer, NODUS_REACH_CHANNEL, b, n);
}

/* ── events ─────────────────────────────────────────────────────────── */

static nodus_p2p_reach_event_t *event_slot(nodus_p2p_reach_t *r)
{
    nodus_p2p_reach_event_t *ev;

    if (!r->cfg.events) {
        return NULL;
    }
    if (r->ev_len == REACH_EV_CAP) {
        r->ev_dropped++;                     /* counted, never silent */
        return NULL;
    }
    ev = &r->ev[(r->ev_head + r->ev_len) % REACH_EV_CAP];
    memset(ev, 0, sizeof(*ev));
    r->ev_len++;
    return ev;
}

static void push_event(nodus_p2p_reach_t *r, nodus_p2p_reach_role_t role,
                       nodus_p2p_reach_code_t code, bool timed_out,
                       int transport_err, const char *peer_id)
{
    nodus_p2p_reach_event_t *ev = event_slot(r);

    if (ev == NULL) {
        return;
    }
    ev->kind = NODUS_P2P_REACH_EV_CHECK;
    ev->role = role;
    ev->code = code;
    ev->timed_out = timed_out;
    ev->transport_err = transport_err;
    if (peer_id != NULL) {
        snprintf(ev->peer_id, sizeof(ev->peer_id), "%s", peer_id);
    }
}

/* ── the service: forward declarations of the pool's two reports ────── */

static void svc_checker_done(nodus_p2p_reach_t *r, const cmt_p2p_netaddr_t *addr,
                             nodus_p2p_reach_code_t code);
static void svc_asker_done(nodus_p2p_reach_t *r, const char *checker,
                           const uint8_t token[NODUS_P2P_REACH_TOKEN_LEN],
                           nodus_p2p_reach_code_t code);

/* End an entry: its event, its connection, its place. The asker's window
 * closes with a success and only then (header). */
static void finish(nodus_p2p_reach_t *r, entry_t *e, nodus_p2p_reach_code_t code,
                   bool timed_out, int transport_err, const char *peer_id)
{
    char id[CMT_P2P_ID_CAP];

    id[0] = '\0';
    if (peer_id != NULL) {
        snprintf(id, sizeof(id), "%s", peer_id);
    } else if (e->role == NODUS_P2P_REACH_CHECKER) {
        snprintf(id, sizeof(id), "%s", e->addr.id);
    } else if (e->c != NULL) {
        snprintf(id, sizeof(id), "%s", e->c->remote_id);
    } else {
        snprintf(id, sizeof(id), "%s", e->peer);
    }
    push_event(r, e->role, code, timed_out, transport_err, id);
    if (e->c != NULL) {
        cmt_p2p_transport_discard(tr_of(r, e), e->c);
    }
    if (e->role == NODUS_P2P_REACH_ASKER) {
        window_t *w = e->win >= 0 ? &r->win[e->win] : NULL;

        if (w != NULL) {
            w->in_use = false;
            if (code == NODUS_P2P_REACH_REACHED) {
                w->open = false;
            }
            if (r->svc) {      /* the window's token names the request */
                svc_asker_done(r, e->peer, w->token, code);
            }
        }
    } else if (r->svc) {
        svc_checker_done(r, &e->addr, code);
    }
    memset(e, 0, sizeof(*e));
    e->win = -1;
}

static entry_t *entry_alloc(nodus_p2p_reach_t *r)
{
    int i, used = 0;
    entry_t *free_e = NULL;

    for (i = 0; i < NODUS_P2P_REACH_POOL_MAX; i++) {
        if (r->e[i].state == E_FREE) {
            if (free_e == NULL) {
                free_e = &r->e[i];
            }
        } else {
            used++;
        }
    }
    return used < r->pool_max ? free_e : NULL;
}

static int windows_open(const nodus_p2p_reach_t *r)
{
    int i, n = 0;

    for (i = 0; i < NODUS_P2P_REACH_POOL_MAX; i++) {
        n += r->win[i].open ? 1 : 0;
    }
    return n;
}

/* ── the windows and the accept hook ────────────────────────────────── */

static bool win_usable(const window_t *w, int64_t now)
{
    return w->open && !w->in_use && now < w->end_ns;
}

/* The first usable window for `ip` (-1: none). */
static int win_for_ip(const nodus_p2p_reach_t *r, const cmt_p2p_ip_t *ip,
                      int64_t now)
{
    int i;

    for (i = 0; i < NODUS_P2P_REACH_POOL_MAX; i++) {
        if (win_usable(&r->win[i], now) && cmt_p2p_ip_equal(ip, &r->win[i].ip)) {
            return i;
        }
    }
    return -1;
}

/* The first usable window of the checker with key `id` (-1: none). */
static int win_for_key(const nodus_p2p_reach_t *r, const char *id, int64_t now)
{
    int i;

    for (i = 0; i < NODUS_P2P_REACH_POOL_MAX; i++) {
        if (win_usable(&r->win[i], now) && strcmp(r->win[i].id, id) == 0) {
            return i;
        }
    }
    return -1;
}

static bool r_window(void *ctx)
{
    nodus_p2p_reach_t *r = (nodus_p2p_reach_t *)ctx;
    int64_t now = now_ns();
    int i;

    for (i = 0; i < NODUS_P2P_REACH_POOL_MAX; i++) {
        if (win_usable(&r->win[i], now)) {
            return true;
        }
    }
    return false;
}

/* The host offers every accepted socket here first. Only a connection from
 * a window's IP, while that window is unused and not past its end, is taken;
 * anything else returns false and the ordinary accept path goes on with the
 * socket exactly as it does without a pool. A taken connection that cannot
 * get a place is closed, not handed on. */
static bool r_take(void *ctx, nodus_sock_t fd, const cmt_p2p_ip_t *ip,
                   uint16_t port)
{
    nodus_p2p_reach_t *r = (nodus_p2p_reach_t *)ctx;
    int64_t now = now_ns();
    entry_t *e;
    int w, slot = -1, rc;
    uint64_t gen = 0;

    w = win_for_ip(r, ip, now);
    if (w < 0) {
        return false;
    }
    e = entry_alloc(r);
    rc = e != NULL ? cmt_p2p_transport_accept(&r->rt, ip, port, 0, &slot, &gen)
                   : CMT_P2P_ERR_LIMIT;
    if (rc != CMT_P2P_ERR_NONE) {
        QGP_LOG_DEBUG(LOG_TAG, "check connection refused: %s", cmt_p2p_err_str(rc));
        (void)nodus_net_close(fd);
        return true;
    }
    memset(e, 0, sizeof(*e));
    e->state = E_HS;
    e->role = NODUS_P2P_REACH_ASKER;
    e->slot = slot;
    e->gen = gen;
    e->win = w;
    snprintf(e->peer, sizeof(e->peer), "%s", r->win[w].id);
    e->deadline_ns = now + r->timeout_ns;
    if (r->win[w].end_ns < e->deadline_ns) {
        e->deadline_ns = r->win[w].end_ns;       /* never past the window */
    }
    r->win[w].in_use = true;
    if (nodus_p2p_io_adopt(&r->rio, slot, fd, gen) != 0) {
        (void)nodus_net_close(fd);
        cmt_p2p_transport_conn_failed(&r->rt, slot, gen);
    }
    return true;
}

/* The ordinary transport's `claim_inbound` row: an inbound connection that
 * authenticated from an IP no window names, with the key of a checker whose
 * window is open and unused, becomes that checker's check connection (the
 * transport takes it out of its set and count). */
static bool r_claim(void *ctx, cmt_p2p_conn_t *c)
{
    nodus_p2p_reach_t *r = ((nodus_p2p_host_t *)ctx)->reach;     /* ctx = the host */
    int64_t now = now_ns();
    entry_t *e;
    int w;

    if (r == NULL || (w = win_for_key(r, c->remote_id, now)) < 0 ||
        (e = entry_alloc(r)) == NULL) {
        return false;
    }
    memset(e, 0, sizeof(*e));
    e->state = E_WAIT_TOKEN;
    e->role = NODUS_P2P_REACH_ASKER;
    e->slot = c->slot;
    e->gen = c->gen;
    e->c = c;
    e->claimed = true;
    e->win = w;
    snprintf(e->peer, sizeof(e->peer), "%s", r->win[w].id);
    e->deadline_ns = now + r->timeout_ns;
    if (r->win[w].end_ns < e->deadline_ns) {
        e->deadline_ns = r->win[w].end_ns;
    }
    r->win[w].in_use = true;
    return true;
}

/* ── enable / free ──────────────────────────────────────────────────── */

int nodus_p2p_reach_enable(nodus_p2p_host_t *h, const nodus_p2p_reach_cfg_t *cfg)
{
    nodus_p2p_reach_t *r;
    cmt_p2p_transport_host_t th;
    cmt_p2p_transport_config_t tc;
    cmt_p2p_netaddr_t la;
    cmt_p2p_ip_t lip;
    int pool, i;

    if (h == NULL || !h->init_ok || h->reach != NULL) {
        QGP_LOG_ERROR(LOG_TAG, "reach enable refused: %s",
                      h == NULL ? "no host" : !h->init_ok ? "host not built"
                                                          : "already enabled");
        return -1;
    }
    pool = cfg != NULL && cfg->pool_max > 0 ? cfg->pool_max
                                            : NODUS_P2P_REACH_POOL_MAX;
    if (pool > NODUS_P2P_REACH_POOL_MAX ||
        !cmt_p2p_ip_parse(h->listen_ip, strlen(h->listen_ip), &lip)) {
        QGP_LOG_ERROR(LOG_TAG, "reach enable refused: pool %d / listen address", pool);
        return -1;
    }
    r = (nodus_p2p_reach_t *)calloc(1, sizeof(*r));
    if (r == NULL) {
        return -1;
    }
    r->h = h;
    if (cfg != NULL) {
        r->cfg = *cfg;
    }
    r->svc = h->reach_channel;
    if (r->svc && r->cfg.checker) {
        r->quota = (quota_t *)calloc(QUOTA_CAP, sizeof(*r->quota));
        if (r->quota == NULL) {
            free(r);
            return -1;
        }
    }
    r->pool_max = pool;
    r->timeout_ns = r->cfg.timeout_ns > 0 ? r->cfg.timeout_ns
                                          : NODUS_P2P_REACH_TIMEOUT_NS;
    for (i = 0; i < NODUS_P2P_REACH_POOL_MAX; i++) {
        r->e[i].win = -1;
    }
    /* The pool's sockets live in the host's own readiness set: one wait
     * serves both (tags above every slot of the host's io). */
    if (nodus_p2p_io_init_shared(&r->rio, &h->io.poll, REACH_TAG_BASE) != 0) {
        free(r->quota);
        free(r);
        return -1;
    }
    r->rio_init = true;
    memset(&th, 0, sizeof(th));
    th.ctx = r;
    th.now_ns = r_now;
    th.dial = r_dial;
    th.close = r_close;
    th.submit_job = r_submit;
    memset(&tc, 0, sizeof(tc));
    tc.dsa_pk = h->identity->pk.bytes;
    tc.kem_pk = h->identity->mlkem_pk;
    tc.kem_sk = h->identity->mlkem_sk;
    tc.sc_host.ctx = (void *)h->identity;
    tc.sc_host.sign = nodus_p2p_sc_sign;
    tc.sc_host.verify = nodus_p2p_sc_verify;
    tc.chain_id = h->chain_id;
    tc.node_info = h->ni;
    cmt_p2p_mconn_p2p_default_config(&tc.mconn);
    tc.max_num_inbound_peers = pool;
    /* This transport carries the checks of BOTH directions. Two nodes that
     * check each other at the same time have two connections of one IP here;
     * the reference's filter would end one of them and an open port would be
     * reported closed. One per IP and direction is kept by the pool itself:
     * nodus_p2p_reach_dial (one dial in progress per IP) and the windows (one
     * per IP, used by one connection at a time). */
    tc.allow_duplicate_ip = true;
    tc.handshake_timeout_ns = h->cfg.handshake_timeout_ms * CMT_P2P_MCONN_NS_PER_MS;
    tc.dial_timeout_ns = h->cfg.dial_timeout_ms * CMT_P2P_MCONN_NS_PER_MS;
    tc.reach_mode = true;
    if (cmt_p2p_transport_init(&r->rt, &th, &tc) != CMT_OK) {
        QGP_LOG_ERROR(LOG_TAG, "reach transport init failed");
        nodus_p2p_io_free(&r->rio);
        free(r->quota);
        free(r);
        return -1;
    }
    r->rt_init = true;
    r->rio.t = &r->rt;
    la = cmt_p2p_netaddr_new_ip_port(&lip, h->listen_port);
    memcpy(la.id, h->self_id, sizeof(la.id));
    cmt_p2p_transport_listen(&r->rt, &la);
    if (h->dial_src[0] != '\0' &&
        nodus_p2p_io_set_source(&r->rio, h->dial_src) != 0) {
        cmt_p2p_transport_close(&r->rt);
        cmt_p2p_transport_free(&r->rt);
        nodus_p2p_io_free(&r->rio);
        free(r->quota);
        free(r);
        return -1;
    }
    h->io.reach_ctx = r;
    h->io.reach_window = r_window;
    h->io.reach_take = r_take;
    h->t.host.claim_inbound = r_claim;       /* its ctx is the host (h->t.host.ctx) */
    h->reach = r;
    h->reach_extra = pool;
    return 0;
}

void nodus_p2p_reach_free(nodus_p2p_reach_t *r)
{
    int i;

    if (r == NULL) {
        return;
    }
    /* A connection taken out of the result queue is the pool's to free (a
     * claimed one lives in the host's transport); the ones still in the
     * pool's transport are freed by its close / free. */
    for (i = 0; i < NODUS_P2P_REACH_POOL_MAX; i++) {
        if (r->e[i].c != NULL) {
            cmt_p2p_transport_discard(tr_of(r, &r->e[i]), r->e[i].c);
            r->e[i].c = NULL;
        }
    }
    if (r->rt_init) {
        cmt_p2p_transport_close(&r->rt);
        cmt_p2p_transport_free(&r->rt);     /* closes its sockets: rio still alive */
        r->rt_init = false;
    }
    if (r->rio_init) {
        nodus_p2p_io_free(&r->rio);
        r->rio_init = false;
    }
    free(r->reqs);
    free(r->quota);
    memset(r, 0, sizeof(*r));
    free(r);
}

int nodus_p2p_reach_io_source(nodus_p2p_reach_t *r, const char *ip)
{
    return r != NULL ? nodus_p2p_io_set_source(&r->rio, ip) : -1;
}

int nodus_p2p_reach_set_source(nodus_p2p_host_t *h, const char *ip)
{
    return h != NULL ? nodus_p2p_reach_io_source(h->reach, ip) : -1;
}

void nodus_p2p_reach_test_silent_checker(nodus_p2p_host_t *h, bool silent)
{
    if (h != NULL && h->reach != NULL) {
        h->reach->test_silent = silent;
    }
}

void nodus_p2p_reach_job_done(nodus_p2p_reach_t *r, cmt_p2p_hs_job_t *job)
{
    (void)cmt_p2p_transport_job_done(&r->rt, job);
}

bool nodus_p2p_reach_active(const nodus_p2p_reach_t *r)
{
    int i;

    if (r == NULL) {
        return false;
    }
    for (i = 0; i < NODUS_P2P_REACH_POOL_MAX; i++) {
        if (r->win[i].open || r->e[i].state != E_FREE) {
            return true;
        }
    }
    for (i = 0; i < r->nreq; i++) {
        if (r->reqs[i].used && r->reqs[i].st != R_DONE) {
            return true;
        }
    }
    return false;
}

/* ── the pool's two ends' calls ─────────────────────────────────────── */

int nodus_p2p_reach_expect(nodus_p2p_host_t *h, const char *checker_id,
                           const cmt_p2p_ip_t *checker_ip,
                           const uint8_t token[NODUS_P2P_REACH_TOKEN_LEN],
                           int64_t ttl_ns)
{
    nodus_p2p_reach_t *r = h != NULL ? h->reach : NULL;
    int i, slot = -1;

    if (r == NULL || checker_id == NULL || checker_ip == NULL || token == NULL ||
        cmt_p2p_validate_id(checker_id, strlen(checker_id)) != CMT_P2P_ERR_NONE) {
        return -1;
    }
    for (i = 0; i < NODUS_P2P_REACH_POOL_MAX; i++) {
        const window_t *w = &r->win[i];

        if (!w->open) {
            if (slot < 0) {
                slot = i;
            }
            continue;
        }
        if (strcmp(w->id, checker_id) == 0) {
            if (w->in_use) {
                return -1;               /* the checker's window is busy   */
            }
            slot = i;                    /* replaced                       */
            break;
        }
        if (cmt_p2p_ip_equal(&w->ip, checker_ip)) {
            return -1;                   /* one window per IP              */
        }
    }
    if (slot < 0 || (!r->win[slot].open && windows_open(r) >= r->pool_max)) {
        return -1;
    }
    memset(&r->win[slot], 0, sizeof(r->win[slot]));
    snprintf(r->win[slot].id, sizeof(r->win[slot].id), "%s", checker_id);
    r->win[slot].ip = *checker_ip;
    memcpy(r->win[slot].token, token, NODUS_P2P_REACH_TOKEN_LEN);
    r->win[slot].end_ns = now_ns() + (ttl_ns > 0 ? ttl_ns : NODUS_P2P_REACH_WINDOW_NS);
    r->win[slot].open = true;
    return 0;
}

int nodus_p2p_reach_dial(nodus_p2p_host_t *h, const cmt_p2p_netaddr_t *asker,
                         const uint8_t token[NODUS_P2P_REACH_TOKEN_LEN])
{
    nodus_p2p_reach_t *r = h != NULL ? h->reach : NULL;
    entry_t *e;
    int i;

    if (r == NULL || asker == NULL || token == NULL) {
        return -1;
    }
    for (i = 0; i < NODUS_P2P_REACH_POOL_MAX; i++) {
        if (r->e[i].state != E_FREE && r->e[i].role == NODUS_P2P_REACH_CHECKER &&
            cmt_p2p_ip_equal(&r->e[i].addr.ip, &asker->ip)) {
            return 1;                        /* one in progress per IP */
        }
    }
    e = entry_alloc(r);
    if (e == NULL) {
        return 1;                            /* the pool is full */
    }
    /* The transport refuses an address with no valid ID before anything is
     * allocated: the dial is always pinned to the asker's key. */
    if (cmt_p2p_transport_dial(&r->rt, asker) != CMT_P2P_ERR_NONE) {
        return -1;
    }
    memset(e, 0, sizeof(*e));
    e->state = E_DIAL;
    e->role = NODUS_P2P_REACH_CHECKER;
    e->slot = r->last_slot;
    e->gen = r->last_gen;
    e->win = -1;
    e->addr = *asker;
    memcpy(e->token, token, NODUS_P2P_REACH_TOKEN_LEN);
    e->deadline_ns = now_ns() + r->timeout_ns;
    return 0;
}

bool nodus_p2p_reach_next_event(nodus_p2p_host_t *h, nodus_p2p_reach_event_t *ev)
{
    nodus_p2p_reach_t *r = h != NULL ? h->reach : NULL;

    if (r == NULL || ev == NULL || r->ev_len == 0) {
        return false;
    }
    *ev = r->ev[r->ev_head];
    r->ev_head = (r->ev_head + 1) % REACH_EV_CAP;
    r->ev_len--;
    return true;
}

void nodus_p2p_reach_stats(const nodus_p2p_host_t *h, nodus_p2p_reach_stats_t *st)
{
    const nodus_p2p_reach_t *r = h != NULL ? h->reach : NULL;
    int i;

    if (st == NULL) {
        return;
    }
    memset(st, 0, sizeof(*st));
    if (r == NULL) {
        return;
    }
    for (i = 0; i < NODUS_P2P_REACH_POOL_MAX; i++) {
        if (r->e[i].state != E_FREE) {
            st->entries++;
        }
        if (r->win[i].open) {
            st->windows++;
        }
    }
    for (i = 0; i < r->rt.n_slots; i++) {
        if (r->rt.slots[i] != NULL) {
            st->transport_slots++;
        }
    }
    st->transport_inbound = r->rt.n_inbound;
    for (i = 0; i < r->rio.n_socks; i++) {
        if (r->rio.socks[i].fd != NODUS_SOCK_INVALID) {
            st->open_sockets++;
        }
    }
    st->window_open = st->windows > 0;
    for (i = 0; i < r->nreq; i++) {
        if (r->reqs[i].used && r->reqs[i].st != R_DONE) {
            st->requests++;
            if (r->reqs[i].st == R_DIALING) {
                st->dialing++;
            }
        }
    }
    for (i = 0; i < ASK_CAP; i++) {
        st->asks += r->asks[i].used && !r->asks[i].closed ? 1 : 0;
    }
    st->data_paid = r->data_paid;
    st->events_dropped = r->ev_dropped;
}

/* ── the pass over the pool ─────────────────────────────────────────── */

static entry_t *find_by_conn(nodus_p2p_reach_t *r, const cmt_p2p_conn_t *c,
                             estate_t st)
{
    int i;

    for (i = 0; i < NODUS_P2P_REACH_POOL_MAX; i++) {
        if (r->e[i].state == st && !r->e[i].claimed && r->e[i].slot == c->slot &&
            r->e[i].gen == c->gen) {
            return &r->e[i];
        }
    }
    return NULL;
}

/* A connection of the pool's transport authenticated (it has put it out as
 * UPGRADED). The pool owns it from here (discard / finish frees it). */
static void on_authenticated(nodus_p2p_reach_t *r, cmt_p2p_conn_t *c, bool outbound)
{
    entry_t *e = find_by_conn(r, c, outbound ? E_DIAL : E_HS);

    if (e == NULL) {                 /* no entry wants it */
        cmt_p2p_transport_discard(&r->rt, c);
        return;
    }
    e->c = c;
    if (outbound) {
        e->state = E_SEND;
        return;
    }
    /* The asker's only key check of this connection: it must be the key the
     * window announced. Any other key — an ordinary second connection from
     * the same IP — is closed; the window stays open until its end. */
    if (strcmp(c->remote_id, e->peer) != 0) {
        finish(r, e, NODUS_P2P_REACH_OTHER_IDENTITY, false, 0, c->remote_id);
        return;
    }
    e->state = E_WAIT_TOKEN;
}

/* A handshake ended before authentication. */
static void on_failed(nodus_p2p_reach_t *r, const cmt_p2p_transport_result_t *res)
{
    int i;

    if (res->outbound) {
        char want[CMT_P2P_NETADDR_STR_MAX], got[CMT_P2P_NETADDR_STR_MAX];

        (void)cmt_p2p_netaddr_dial_string(&res->addr, want, sizeof(want));
        for (i = 0; i < NODUS_P2P_REACH_POOL_MAX; i++) {
            entry_t *e = &r->e[i];

            if (e->state != E_DIAL) {
                continue;
            }
            (void)cmt_p2p_netaddr_dial_string(&e->addr, got, sizeof(got));
            if (strcmp(want, got) == 0) {
                /* The pin refused another key (plan 6.3 code 2); any other
                 * failure is "no connection" (code 1). */
                finish(r, e, res->err == CMT_P2P_ERR_REJECTED_OTHER_KEY
                                 ? NODUS_P2P_REACH_OTHER_IDENTITY
                                 : NODUS_P2P_REACH_NO_CONNECTION,
                       false, res->err, NULL);
                return;
            }
        }
        return;
    }
    /* Which incoming one: the transport frees a connection before it queues
     * the failure, so it is the entry whose connection is no longer there. */
    for (i = 0; i < NODUS_P2P_REACH_POOL_MAX; i++) {
        if (r->e[i].state == E_HS &&
            cmt_p2p_transport_conn(&r->rt, r->e[i].slot, r->e[i].gen) == NULL) {
            finish(r, &r->e[i], NODUS_P2P_REACH_NO_CONNECTION, false, res->err, NULL);
            return;
        }
    }
}

/* May plaintext be sealed behind the handshake's own output? The stream
 * order is the counter order: only once every handshake byte is in wbuf
 * (the NodeInfo exchange's rule, cmt_p2p_transport.c step_node_info). */
static bool can_seal(cmt_p2p_conn_t *c)
{
    size_t pending = 0;

    cmt_p2p_conn_take_sc_out(c);
    (void)cmt_p2p_sc_out(c->sc, &pending);
    return pending == 0;
}

static void step_entry(nodus_p2p_reach_t *r, entry_t *e, int64_t now)
{
    cmt_p2p_conn_t *c = e->c;
    window_t *w = e->role == NODUS_P2P_REACH_ASKER && e->win >= 0 ? &r->win[e->win]
                                                                  : NULL;
    size_t taken = 0, len = 0;
    int rc;

    if (e->state == E_FREE) {
        return;
    }
    if (now >= e->deadline_ns &&
        !(r->test_silent && c != NULL && e->state == E_SEND)) {   /* TEST ONLY: below */
        if (c == NULL) {
            if (!cmt_p2p_transport_cancel(&r->rt, e->slot, e->gen)) {
                return;              /* its result is about to arrive */
            }
        }
        finish(r, e, c == NULL ? NODUS_P2P_REACH_NO_CONNECTION
                               : NODUS_P2P_REACH_FAULT, true, 0, NULL);
        return;
    }
    if (c == NULL) {
        return;                      /* still in the handshake */
    }
    if (c->sock_failed && (e->state == E_SEND || e->state == E_SEND_ACK)) {
        finish(r, e, NODUS_P2P_REACH_FAULT, false, 0, NULL);
        return;
    }
    switch (e->state) {
    case E_SEND:
        if (r->test_silent) {
            return;                  /* TEST ONLY: authenticated, then mute, and
                                      * the connection ends by the asker's time-out
                                      * alone (both sides have the same one) */
        }
        if (!can_seal(c)) {
            return;
        }
        rc = cmt_p2p_conn_write_plain(c, e->token, sizeof(e->token), &taken);
        if (rc != CMT_OK) {
            finish(r, e, NODUS_P2P_REACH_FAULT, false, 0, NULL);
        } else if (taken == sizeof(e->token)) {
            e->state = E_WAIT_ACK;
        }
        return;
    case E_WAIT_ACK:
        if (cmt_p2p_conn_fill_plain(c) != CMT_OK) {
            finish(r, e, NODUS_P2P_REACH_FAULT, false, 0, NULL);
        } else if (c->pbuf_len > 0) {
            bool ok = c->pbuf_len == 1 && c->pbuf[0] == NODUS_P2P_REACH_ACK;

            finish(r, e, ok ? NODUS_P2P_REACH_REACHED : NODUS_P2P_REACH_FAULT,
                   false, 0, NULL);
        } else if (c->sock_failed) {
            finish(r, e, NODUS_P2P_REACH_FAULT, false, 0, NULL);
        }
        return;
    case E_WAIT_TOKEN:
        if (w == NULL || cmt_p2p_conn_fill_plain(c) != CMT_OK) {
            finish(r, e, NODUS_P2P_REACH_FAULT, false, 0, NULL);
        } else if (c->pbuf_len > sizeof(w->token) ||
                   (c->pbuf_len == sizeof(w->token) &&
                    memcmp(c->pbuf, w->token, sizeof(w->token)) != 0)) {
            /* more than the announced bytes, or other bytes: closed, the
             * window stays open */
            finish(r, e, NODUS_P2P_REACH_FAULT, false, 0, NULL);
        } else if (c->pbuf_len == sizeof(w->token)) {
            cmt_p2p_conn_pbuf_consume(c, c->pbuf_len);
            e->state = E_SEND_ACK;
        } else if (c->sock_failed) {
            finish(r, e, NODUS_P2P_REACH_FAULT, false, 0, NULL);
        }
        return;
    case E_SEND_ACK: {
        static const uint8_t ack = NODUS_P2P_REACH_ACK;

        if (!can_seal(c)) {
            return;
        }
        rc = cmt_p2p_conn_write_plain(c, &ack, 1, &taken);
        if (rc != CMT_OK) {
            finish(r, e, NODUS_P2P_REACH_FAULT, false, 0, NULL);
        } else if (taken == 1) {
            e->state = E_FLUSH_ACK;
        }
        return;
    }
    case E_FLUSH_ACK:
        /* closed only once the acknowledgement is on the socket */
        (void)cmt_p2p_transport_write_buf(tr_of(r, e), e->slot, e->gen, &len);
        if (len == 0) {
            finish(r, e, NODUS_P2P_REACH_REACHED, false, 0, NULL);
        } else if (c->sock_failed) {
            finish(r, e, NODUS_P2P_REACH_FAULT, false, 0, NULL);
        }
        return;
    default:
        return;
    }
}

/* ══ the service ══════════════════════════════════════════════════════ */

static uint64_t cur_height(const nodus_p2p_reach_t *r)
{
    return r->cfg.policy.height != NULL ? r->cfg.policy.height(r->cfg.policy.ctx) : 0;
}

static uint64_t cur_epoch(const nodus_p2p_reach_t *r)
{
    return r->cfg.epoch_len != 0 ? cur_height(r) / r->cfg.epoch_len : 0;
}

/* The committed height a member's dial is stamped with (policy
 * `check_height`, else `height`). false = it could not be read. */
static bool stamp_height(const nodus_p2p_reach_t *r, uint64_t *h)
{
    if (r->cfg.policy.check_height != NULL) {
        *h = 0;
        return r->cfg.policy.check_height(r->cfg.policy.ctx, h);
    }
    *h = cur_height(r);
    return true;
}

/* floor(E / 4) blocks (plan 5.8: 180 at E = 720, 3 at E = 15); 0 = none. */
static uint64_t repeat_distance(const nodus_p2p_reach_t *r)
{
    return r->cfg.epoch_len / 4;
}

static bool is_member(const nodus_p2p_reach_t *r, const char *id)
{
    return r->cfg.policy.is_member != NULL &&
           r->cfg.policy.is_member(r->cfg.policy.ctx, id);
}

static bool is_checker_id(const nodus_p2p_reach_t *r, const char *id)
{
    return r->cfg.policy.is_checker != NULL &&
           r->cfg.policy.is_checker(r->cfg.policy.ctx, id);
}

/* A small table of times by peer: the entry of `id`, else the oldest slot. */
static peer_time_t *times_slot(peer_time_t *t, const char *id)
{
    int i, oldest = 0;

    for (i = 0; i < TIMES_CAP; i++) {
        if (t[i].id[0] != '\0' && strcmp(t[i].id, id) == 0) {
            return &t[i];
        }
        if (t[i].t < t[oldest].t) {
            oldest = i;
        }
    }
    snprintf(t[oldest].id, sizeof(t[oldest].id), "%s", id);
    t[oldest].t = 0;                     /* never served */
    return &t[oldest];
}

static quota_t *quota_get(nodus_p2p_reach_t *r, const char *peer, uint64_t epoch)
{
    int i, oldest = 0;

    for (i = 0; i < QUOTA_CAP; i++) {
        if (r->quota[i].peer[0] != '\0' && r->quota[i].epoch == epoch &&
            strcmp(r->quota[i].peer, peer) == 0) {
            r->quota[i].used = now_ns();
            return &r->quota[i];
        }
        if (r->quota[i].used < r->quota[oldest].used) {
            oldest = i;
        }
    }
    memset(&r->quota[oldest], 0, sizeof(r->quota[oldest]));
    snprintf(r->quota[oldest].peer, sizeof(r->quota[oldest].peer), "%s", peer);
    r->quota[oldest].epoch = epoch;
    r->quota[oldest].used = now_ns();
    return &r->quota[oldest];
}

static req_t *req_alloc(nodus_p2p_reach_t *r)
{
    int i, used = 0;
    req_t *nr;

    for (i = 0; i < r->nreq; i++) {
        if (!r->reqs[i].used) {
            return &r->reqs[i];
        }
        used++;
    }
    if (used >= NODUS_P2P_REACH_QUEUE_MAX) {
        return NULL;
    }
    nr = (req_t *)realloc(r->reqs, (size_t)(r->nreq + 64) * sizeof(*nr));
    if (nr == NULL) {
        return NULL;
    }
    r->reqs = nr;
    memset(&nr[r->nreq], 0, 64 * sizeof(*nr));
    r->nreq += 64;
    return &r->reqs[r->nreq - 64];
}

static req_t *req_of_peer(nodus_p2p_reach_t *r, const char *peer)
{
    int i;

    for (i = 0; i < r->nreq; i++) {
        if (r->reqs[i].used && !r->reqs[i].superseded &&
            strcmp(r->reqs[i].peer, peer) == 0) {
            return &r->reqs[i];
        }
    }
    return NULL;
}

/* The peer's request with this id, also one that was replaced or is over. */
static req_t *req_by_id(nodus_p2p_reach_t *r, const char *peer,
                        const uint8_t id[NODUS_REACH_ID_LEN])
{
    int i;

    for (i = 0; i < r->nreq; i++) {
        if (r->reqs[i].used && memcmp(r->reqs[i].id, id, NODUS_REACH_ID_LEN) == 0 &&
            strcmp(r->reqs[i].peer, peer) == 0) {
            return &r->reqs[i];
        }
    }
    return NULL;
}

static void send_answer(nodus_p2p_reach_t *r, const req_t *q, uint8_t code,
                        uint16_t port)
{
    uint8_t b[NODUS_REACH_LEN_ANSWER], ip[NODUS_REACH_IP_LEN];

    ip_to16(&q->obs, ip);
    (void)svc_send(r, q->peer, b,
                   nodus_reach_enc_answer(b, q->id, code, ip, port));
}

/* An answer to a REQUEST that is refused before it is queued: only the id
 * and the observed address are known. */
static void send_plain_answer(nodus_p2p_reach_t *r, const char *peer,
                              const uint8_t id[NODUS_REACH_ID_LEN], uint8_t code)
{
    uint8_t b[NODUS_REACH_LEN_ANSWER], ip[NODUS_REACH_IP_LEN];
    cmt_p2p_ip_t obs;

    if (peer_ip(r->h, peer, &obs)) {
        ip_to16(&obs, ip);
    } else {
        memset(ip, 0, sizeof(ip));
    }
    (void)svc_send(r, peer, b, nodus_reach_enc_answer(b, id, code, ip, 0));
}

bool nodus_p2p_reach_routable(const char *peer_id, const cmt_p2p_ip_t *ip,
                              uint16_t port)
{
    cmt_p2p_netaddr_t na;

    if (peer_id == NULL || ip == NULL ||
        strlen(peer_id) >= sizeof(na.id)) {
        return false;
    }
    na = cmt_p2p_netaddr_new_ip_port(ip, port);
    memcpy(na.id, peer_id, strlen(peer_id) + 1u);
    return cmt_p2p_netaddr_routable(&na);
}

static int svc_on_request(nodus_p2p_reach_t *r, cmt_p2p_peer_t *src,
                          const nodus_reach_msg_t *m)
{
    const char *peer = cmt_p2p_peer_id(src);
    int64_t now = now_ns();
    bool member, strict = r->h->cfg.addr_book_strict;
    cmt_p2p_ip_t obs, dip;
    uint16_t dport;
    req_t *q, *old;
    int i, others = 0;
    peer_time_t *pt = NULL;

    if (!r->cfg.checker || !peer_ip(r->h, peer, &obs)) {
        send_plain_answer(r, peer, m->id, NODUS_REACH_CODE_REFUSED);  /* no checker */
        return 0;
    }
    member = is_member(r, peer);
    if (m->mode == NODUS_REACH_MODE_OBSERVED) {
        dip = obs;
        dport = m->port;
        if (strict && (dport != NODUS_P2P_REACH_PORT ||
                       !nodus_p2p_reach_routable(peer, &dip, dport))) {
            send_plain_answer(r, peer, m->id, NODUS_REACH_CODE_REFUSED);
            return 0;
        }
    } else {
        /* Mode 1 is for a member only. Its record is NOT read here: a record
         * the member pushed just before may still be in verification or on its
         * way, and the request would dial an older one. It is read when the
         * request's turn comes (resolve_record). */
        if (!member) {
            send_plain_answer(r, peer, m->id, NODUS_REACH_CODE_NO_RECORD);
            return 0;
        }
        memset(&dip, 0, sizeof(dip));
        dport = 0;
    }
    if (!member) {
        for (i = 0; i < r->nreq; i++) {
            if (r->reqs[i].used && r->reqs[i].st != R_DONE && !r->reqs[i].member &&
                strcmp(r->reqs[i].peer, peer) != 0) {
                others++;
            }
        }
        pt = times_slot(r->other_last, peer);
        if (others >= NODUS_P2P_REACH_PLACES_OTHER ||
            (pt->t != 0 && now - pt->t < NODUS_P2P_REACH_OTHER_INTERVAL_NS)) {
            send_plain_answer(r, peer, m->id, NODUS_REACH_CODE_BUSY);
            return 0;
        }
    }
    old = req_of_peer(r, peer);
    if (old != NULL) {                     /* a new request replaces the old */
        if (old->st == R_DIALING) {
            old->superseded = true;
        } else {
            old->used = false;
        }
    }
    q = req_alloc(r);
    if (q == NULL) {
        QGP_LOG_WARN(LOG_TAG, "request queue full: request of %s dropped", peer);
        if (!member) {
            send_plain_answer(r, peer, m->id, NODUS_REACH_CODE_BUSY);
        }
        return 0;                          /* a member is never answered busy */
    }
    memset(q, 0, sizeof(*q));
    q->used = true;
    q->seq = ++r->seq;
    snprintf(q->peer, sizeof(q->peer), "%s", peer);
    memcpy(q->id, m->id, NODUS_REACH_ID_LEN);
    q->mode = m->mode;
    q->member = member;
    q->epoch = cur_epoch(r);
    q->st = R_QUEUED;
    q->obs = obs;
    q->dip = dip;
    q->dport = dport;
    q->amplify = m->mode == NODUS_REACH_MODE_OBSERVED &&
                 !cmt_p2p_ip_equal(&dip, &obs);     /* mode 1: at its turn */
    if (pt != NULL) {
        pt->t = now;
    }
    return 0;
}

static int svc_on_ready(nodus_p2p_reach_t *r, cmt_p2p_peer_t *src,
                        const nodus_reach_msg_t *m)
{
    req_t *q = req_by_id(r, cmt_p2p_peer_id(src), m->id);
    uint8_t b[NODUS_REACH_LEN_DATA_REQUEST], ip[NODUS_REACH_IP_LEN];

    if (q == NULL || !q->noticed) {
        return -1;                         /* READY without a NOTICE */
    }
    if (q->st != R_NOTICED) {
        return 0;                          /* the answer to a NOTICE that came
                                              late: the request went on */
    }
    if (q->amplify) {
        ip_to16(&q->obs, ip);
        (void)svc_send(r, q->peer, b,
                       nodus_reach_enc_data_request(b, q->id,
                                                    NODUS_P2P_REACH_DATA_BYTES, ip));
        q->st = R_DATA;
        q->data_asked = true;
        q->got = 0;
        q->t_ns = now_ns() + NODUS_P2P_REACH_READY_WAIT_NS;
    } else {
        q->st = R_READY;
        q->t_ns = now_ns();
    }
    return 0;
}

static int svc_on_data(nodus_p2p_reach_t *r, cmt_p2p_peer_t *src,
                       const nodus_reach_msg_t *m)
{
    req_t *q = req_by_id(r, cmt_p2p_peer_id(src), m->id);

    if (q == NULL || !q->data_asked ||
        q->got + m->data_len > NODUS_P2P_REACH_DATA_BYTES) {
        return -1;                         /* DATA out of state, or too much */
    }
    q->got += (uint32_t)m->data_len;
    if (q->st == R_DATA && q->got == NODUS_P2P_REACH_DATA_BYTES) {
        q->st = R_READY;
        q->t_ns = now_ns();
    }
    return 0;
}

static ask_t *ask_of(nodus_p2p_reach_t *r, const char *checker)
{
    int i;

    for (i = 0; i < ASK_CAP; i++) {
        if (r->asks[i].used && strcmp(r->asks[i].checker, checker) == 0) {
            return &r->asks[i];
        }
    }
    return NULL;
}

/* Is `id` an earlier request of this slot (replaced or closed)? Its checker
 * may have sent NOTICE, DATA_REQUEST or ANSWER before it knew: such a
 * message is dropped, it is no fault of the peer. */
static bool ask_was(const ask_t *a, const uint8_t id[NODUS_REACH_ID_LEN])
{
    int i, n = a->n_old < ASK_OLD_IDS ? a->n_old : ASK_OLD_IDS;

    for (i = 0; i < n; i++) {
        if (memcmp(a->old[i], id, NODUS_REACH_ID_LEN) == 0) {
            return true;
        }
    }
    return false;
}

static void ask_retire(ask_t *a)
{
    if (!a->closed) {
        memcpy(a->old[a->n_old % ASK_OLD_IDS], a->id, NODUS_REACH_ID_LEN);
        a->n_old = a->n_old + 1 < 2 * ASK_OLD_IDS ? a->n_old + 1 : ASK_OLD_IDS;
    }
}

/* What a checker's message with `id` is to the asker: 1 = for the open
 * request, 0 = for an earlier one (dropped), -1 = nobody asked for it. */
static int ask_match(const ask_t *a, const uint8_t id[NODUS_REACH_ID_LEN])
{
    if (a == NULL) {
        return -1;
    }
    if (!a->closed && memcmp(a->id, id, NODUS_REACH_ID_LEN) == 0) {
        return a->final ? -1 : 1;
    }
    return ask_was(a, id) ? 0 : -1;
}

static int svc_on_notice(nodus_p2p_reach_t *r, cmt_p2p_peer_t *src,
                         const nodus_reach_msg_t *m)
{
    const char *peer = cmt_p2p_peer_id(src);
    ask_t *a = ask_of(r, peer);
    cmt_p2p_ip_t ip;
    uint8_t tok[NODUS_REACH_DIALBACK_LEN], b[NODUS_REACH_LEN_READY];
    int match = ask_match(a, m->id);

    if (match <= 0) {
        return match;                      /* -1: NOTICE nobody asked for */
    }
    if (!peer_ip(r->h, peer, &ip)) {
        return 0;
    }
    nodus_reach_dialback(tok, a->id);
    /* the window first: READY says it is open */
    if (nodus_p2p_reach_expect(r->h, peer, &ip, tok, 0) != 0) {
        QGP_LOG_WARN(LOG_TAG, "no window for the checker %s: READY not sent", peer);
        return 0;
    }
    (void)svc_send(r, peer, b, nodus_reach_enc_id_only(b, NODUS_REACH_K_READY, a->id));
    return 0;
}

static int svc_on_data_request(nodus_p2p_reach_t *r, cmt_p2p_peer_t *src,
                               const nodus_reach_msg_t *m)
{
    const char *peer = cmt_p2p_peer_id(src);
    ask_t *a = ask_of(r, peer);
    uint8_t buf[NODUS_REACH_LEN_DATA_MAX], zero[NODUS_REACH_DATA_CHUNK_MAX];
    uint32_t left;
    int match = ask_match(a, m->id);

    if (match <= 0) {
        return match;                      /* -1: DATA_REQUEST nobody asked for */
    }
    /* The bound is for the whole request, not for one message: a checker that
     * repeats its dial (3 for one address) asks 3 x 30 000 bytes. */
    if (!r->cfg.pay_data || a->data_refused ||
        m->nbytes > NODUS_P2P_REACH_DATA_ASKER_MAX - a->paid) {
        a->data_refused = true;            /* refused: the checker will end it */
        memcpy(a->seen, m->ip, sizeof(a->seen));
        return 0;
    }
    a->paid += m->nbytes;
    memset(zero, 0, sizeof(zero));
    for (left = m->nbytes; left > 0;) {
        size_t n = left > NODUS_REACH_DATA_CHUNK_MAX ? NODUS_REACH_DATA_CHUNK_MAX
                                                     : left;

        if (!svc_send(r, peer, buf, nodus_reach_enc_data(buf, a->id, zero, n))) {
            a->data_refused = true;
            return 0;
        }
        left -= (uint32_t)n;
        r->data_paid += n;
    }
    return 0;
}

static int svc_on_answer(nodus_p2p_reach_t *r, cmt_p2p_peer_t *src,
                         const nodus_reach_msg_t *m)
{
    const char *peer = cmt_p2p_peer_id(src);
    ask_t *a = ask_of(r, peer);
    nodus_p2p_reach_event_t *ev;
    int match = ask_match(a, m->id);

    if (match <= 0) {
        return match;                      /* -1: ANSWER nobody asked for */
    }
    a->have_answer = true;
    a->code = m->code;
    memcpy(a->ip, m->ip, NODUS_REACH_IP_LEN);
    a->port = m->port;
    /* a failed dial may be repeated (codes 1, 2); anything else is the end */
    a->final = m->code != NODUS_REACH_CODE_NO_CONN &&
               m->code != NODUS_REACH_CODE_OTHER_ID;
    if (a->mode == NODUS_REACH_MODE_RECORD) {
        if (!a->final && a->fails < UINT8_MAX) {
            a->fails++;
        }
        a->h_at = cur_height(r);
    }
    /* Answer 6 to a mode-1 request: the checker holds no record of this node
     * (it has not accepted the pushed one yet, or refused it because it had
     * not yet seen this node in the set). Push the record to that checker once
     * more (the spacing of pushes stays) and ask again when it has left; no
     * other code is asked again (the checker repeats failed dials itself). */
    a->redo = false;
    if (a->mode == NODUS_REACH_MODE_RECORD && m->code == NODUS_REACH_CODE_NO_RECORD &&
        nodus_p2p_host_own_record_state(r->h, peer, NULL) !=
            NODUS_P2P_OWNREC_NO_EXCHANGE) {
        a->redo = true;
        nodus_p2p_host_push_own_record(r->h, peer);
    }
    ev = event_slot(r);
    if (ev != NULL) {
        ev->kind = NODUS_P2P_REACH_EV_ANSWER;
        ev->role = NODUS_P2P_REACH_ASKER;
        ev->code = (nodus_p2p_reach_code_t)m->code;
        snprintf(ev->peer_id, sizeof(ev->peer_id), "%s", peer);
        memcpy(ev->request_id, m->id, NODUS_REACH_ID_LEN);
        memcpy(ev->ip, m->ip, NODUS_REACH_IP_LEN);
        ev->port = m->port;
    }
    return 0;
}

static int svc_on_record_request(nodus_p2p_reach_t *r, cmt_p2p_peer_t *src,
                                 const nodus_reach_msg_t *m)
{
    const char *peer = cmt_p2p_peer_id(src);
    int64_t now = now_ns();
    peer_time_t *pt = times_slot(r->rec_last, peer);
    uint8_t b[NODUS_REACH_LEN_RECORD_ANSWER_FOUND];
    const uint8_t *rec = NULL;
    char id[CMT_P2P_ID_CAP];

    if (pt->t != 0 && now - pt->t < NODUS_P2P_REACH_RECORD_INTERVAL_NS) {
        return 0;                          /* one a second: the rest is dropped */
    }
    pt->t = now;
    id_hex(m->fp, id);
    /* plan 6.3: an eligible peer asks. Anyone else is told "not found", so
     * that it does not wait for an answer. */
    if (r->h->book != NULL && (is_member(r, peer) || is_checker_id(r, peer))) {
        rec = cmt_p2p_addrbook_record(r->h->book, id, NULL);
    }
    (void)svc_send(r, peer, b, nodus_reach_enc_record_answer(b, m->fp, rec));
    return 0;
}

static int svc_on_record_answer(nodus_p2p_reach_t *r, cmt_p2p_peer_t *src,
                                const nodus_reach_msg_t *m)
{
    const char *peer = cmt_p2p_peer_id(src);
    rec_open_t *o = NULL;
    nodus_p2p_reach_event_t *ev;
    int i, late = -1, add = CMT_P2P_AB_ERR_NIL_ADDR;

    for (i = 0; i < REC_OPEN_CAP; i++) {
        if (r->recs[i].used && strcmp(r->recs[i].peer, peer) == 0) {
            o = &r->recs[i];
            break;
        }
    }
    if (o != NULL && (!o->open || memcmp(o->fp, m->fp, NODUS_REACH_FP_LEN) != 0)) {
        for (i = 0; i < o->n_old && late < 0; i++) {
            if (memcmp(o->old[i], m->fp, NODUS_REACH_FP_LEN) == 0) {
                late = i;                  /* asked, and not waited for any more */
            }
        }
        if (late < 0) {
            o = NULL;
        }
    }
    if (o == NULL) {
        return -1;                         /* RECORD_ANSWER nobody asked for */
    }
    if (m->found && r->h->book != NULL) {
        cmt_p2p_addr_rec_t rr;

        /* the record must name the identity that was asked for; everything
         * else (key, chain, sequence, signature) add_signed checks */
        if (cmt_p2p_addr_rec_parse(m->rec, CMT_P2P_ADDR_REC_SIZE, &rr) != CMT_OK ||
            memcmp(rr.pk_fp, m->fp, NODUS_REACH_FP_LEN) != 0) {
            add = CMT_P2P_AB_ERR_RECORD_MISMATCH;
        } else {
            add = cmt_p2p_addrbook_add_signed(r->h->book, NULL, &src->socket_addr,
                                              m->rec, CMT_P2P_ADDR_REC_SIZE, NULL);
        }
    }
    ev = event_slot(r);
    if (ev != NULL) {
        ev->kind = NODUS_P2P_REACH_EV_RECORD;
        snprintf(ev->peer_id, sizeof(ev->peer_id), "%s", peer);
        ev->found = m->found;
        ev->record_result = add;
        memcpy(ev->fp, m->fp, NODUS_REACH_FP_LEN);
    }
    if (late >= 0) {
        o->n_old--;
        memmove(o->old[late], o->old[o->n_old], NODUS_REACH_FP_LEN);
    } else {
        o->open = false;
    }
    return 0;
}

int nodus_p2p_reach_on_message(nodus_p2p_host_t *h, cmt_p2p_peer_t *src,
                               const uint8_t *msg, size_t len)
{
    nodus_p2p_reach_t *r = h != NULL ? h->reach : NULL;
    nodus_reach_msg_t m;

    if (nodus_reach_decode(msg, len, &m) != 0) {
        return -1;
    }
    if (r == NULL || !r->svc) {            /* the channel is listed, the service is off */
        if (m.kind == NODUS_REACH_K_REQUEST) {
            uint8_t b[NODUS_REACH_LEN_ANSWER], ip[NODUS_REACH_IP_LEN];

            memset(ip, 0, sizeof(ip));
            (void)nodus_p2p_host_send(h, cmt_p2p_peer_id(src), NODUS_REACH_CHANNEL, b,
                                      nodus_reach_enc_answer(b, m.id,
                                                             NODUS_REACH_CODE_REFUSED,
                                                             ip, 0));
            return 0;
        }
        return -1;
    }
    switch (m.kind) {
    case NODUS_REACH_K_REQUEST:        return svc_on_request(r, src, &m);
    case NODUS_REACH_K_READY:          return svc_on_ready(r, src, &m);
    case NODUS_REACH_K_DATA:           return svc_on_data(r, src, &m);
    case NODUS_REACH_K_NOTICE:         return svc_on_notice(r, src, &m);
    case NODUS_REACH_K_DATA_REQUEST:   return svc_on_data_request(r, src, &m);
    case NODUS_REACH_K_ANSWER:         return svc_on_answer(r, src, &m);
    case NODUS_REACH_K_RECORD_REQUEST: return svc_on_record_request(r, src, &m);
    case NODUS_REACH_K_RECORD_ANSWER:  return svc_on_record_answer(r, src, &m);
    default:                           return -1;
    }
}

void nodus_p2p_reach_on_peer_gone(nodus_p2p_host_t *h, const char *peer_id)
{
    nodus_p2p_reach_t *r = h != NULL ? h->reach : NULL;
    int i;

    if (r == NULL || peer_id == NULL) {
        return;
    }
    for (i = 0; i < r->nreq; i++) {
        req_t *q = &r->reqs[i];

        if (q->used && strcmp(q->peer, peer_id) == 0) {
            if (q->st == R_DIALING) {
                q->superseded = true;      /* the dial ends on its own */
                q->gone = true;
            } else {
                q->used = false;
            }
        }
    }
    /* No answer can come any more: an unused window would only take this
     * checker's ordinary reconnection for a check connection. */
    for (i = 0; i < NODUS_P2P_REACH_POOL_MAX; i++) {
        if (r->win[i].open && !r->win[i].in_use && strcmp(r->win[i].id, peer_id) == 0) {
            r->win[i].open = false;
        }
    }
    for (i = 0; i < ASK_CAP; i++) {
        if (r->asks[i].used && strcmp(r->asks[i].checker, peer_id) == 0) {
            memset(&r->asks[i], 0, sizeof(r->asks[i]));
        }
    }
    for (i = 0; i < REC_OPEN_CAP; i++) {
        if (r->recs[i].used && strcmp(r->recs[i].peer, peer_id) == 0) {
            memset(&r->recs[i], 0, sizeof(r->recs[i]));
        }
    }
}

/* ── the asker's calls ──────────────────────────────────────────────── */

/* The one place a REQUEST leaves. `epoch` is the epoch the ask is recorded in
 * (the asker's own for a call from outside, the CHECKER's for the epoch tick),
 * `rec_seq` the sequence number of this node's own record the request relies
 * on (0 = none, mode 0). */
static int ask_send(nodus_p2p_host_t *h, const char *checker_id, uint8_t mode,
                    uint16_t port, uint8_t id_out[NODUS_REACH_ID_LEN],
                    uint64_t epoch, uint64_t rec_seq)
{
    nodus_p2p_reach_t *r = h != NULL ? h->reach : NULL;
    uint8_t b[NODUS_REACH_LEN_REQUEST], id[NODUS_REACH_ID_LEN];
    ask_t *a = NULL, prev;
    int i;

    if (r == NULL || !r->svc || checker_id == NULL || mode > NODUS_REACH_MODE_RECORD ||
        !nodus_p2p_host_has_peer(h, checker_id)) {
        return -1;
    }
    a = ask_of(r, checker_id);
    for (i = 0; a == NULL && i < ASK_CAP; i++) {
        if (!r->asks[i].used) {
            a = &r->asks[i];
        }
    }
    if (a == NULL || nodus_random(id, sizeof(id)) != 0) {
        return -1;
    }
    /* a new request replaces the old one; its id stays known */
    prev = *a;
    if (prev.used) {
        ask_retire(&prev);
    }
    memset(a, 0, sizeof(*a));
    memcpy(a->old, prev.old, sizeof(a->old));
    a->n_old = prev.n_old;
    a->used = true;
    snprintf(a->checker, sizeof(a->checker), "%s", checker_id);
    memcpy(a->id, id, sizeof(a->id));
    a->mode = mode;
    /* What the epoch question has asked of this checker (its epoch, the
     * record's number, redo, due) is kept apart from the open request: a mode-0
     * request neither sets nor loses it. */
    a->epq = prev.epq;
    a->asked_epoch = prev.asked_epoch;
    a->rec_seq = prev.rec_seq;
    a->redo = prev.redo;
    a->due = prev.due;
    if (mode == NODUS_REACH_MODE_RECORD) {
        if (prev.epq && prev.redo && epoch == prev.asked_epoch &&
            rec_seq == prev.rec_seq) {
            a->paid = prev.paid;    /* asked again after "no record": the same
                                       question, the same allowance of data */
        }
        a->epq = true;
        a->asked_epoch = epoch;
        a->rec_seq = rec_seq;
        a->redo = false;
        a->due = false;
        a->h_at = cur_height(r);
    } else if (prev.used && prev.mode == NODUS_REACH_MODE_RECORD && !prev.closed &&
               !prev.final) {
        a->due = true;      /* the checker drops the older request, also one
                               whose failed dial it would have repeated: no dial
                               would come; the question is due again */
    }
    if (!nodus_p2p_host_send(h, checker_id, NODUS_REACH_CHANNEL, b,
                             nodus_reach_enc_request(b, a->id, mode,
                                                     mode == NODUS_REACH_MODE_OBSERVED
                                                         ? port : 0))) {
        a->closed = true;                  /* this id was never sent */
        if (mode == NODUS_REACH_MODE_RECORD) {
            a->epq = false;                /* the question went nowhere: ask again */
        }
        return -1;
    }
    if (id_out != NULL) {
        memcpy(id_out, a->id, NODUS_REACH_ID_LEN);
    }
    return 0;
}

int nodus_p2p_reach_ask(nodus_p2p_host_t *h, const char *checker_id,
                        uint8_t mode, uint16_t port,
                        uint8_t id_out[NODUS_REACH_ID_LEN])
{
    nodus_p2p_reach_t *r = h != NULL ? h->reach : NULL;

    return ask_send(h, checker_id, mode, port, id_out,
                    r != NULL ? cur_epoch(r) : 0, 0);
}

void nodus_p2p_reach_ask_close(nodus_p2p_host_t *h, const char *checker_id)
{
    nodus_p2p_reach_t *r = h != NULL ? h->reach : NULL;
    ask_t *a = r != NULL && checker_id != NULL ? ask_of(r, checker_id) : NULL;

    if (a != NULL && !a->closed) {
        ask_retire(a);
        a->closed = true;
    }
}

int nodus_p2p_reach_answers(const nodus_p2p_host_t *h, nodus_reach_answer_t *out,
                            int max)
{
    nodus_p2p_reach_t *r = h != NULL ? h->reach : NULL;
    int i, n = 0;

    if (r == NULL || out == NULL) {
        return 0;
    }
    for (i = 0; i < ASK_CAP && n < max; i++) {
        const ask_t *a = &r->asks[i];

        if (!a->used || a->closed || !a->have_answer) {
            continue;
        }
        memset(&out[n], 0, sizeof(out[n]));
        out[n].eligible = is_checker_id(r, a->checker);
        out[n].confirmed = a->confirmed;
        out[n].code = a->code;
        memcpy(out[n].ip, a->ip, NODUS_REACH_IP_LEN);
        out[n].port = a->port;
        snprintf(out[n].checker, sizeof(out[n].checker), "%s", a->checker);
        n++;
    }
    return n;
}

nodus_reach_verdict_t nodus_p2p_reach_verdict(const nodus_p2p_host_t *h,
                                              const uint8_t ip[NODUS_REACH_IP_LEN],
                                              uint16_t port)
{
    nodus_reach_answer_t a[ASK_CAP];
    int n = nodus_p2p_reach_answers(h, a, ASK_CAP);

    return nodus_reach_verdict(a, n, ip, port);
}

/* The epoch the CHECKER is in, from the height it announced itself (policy
 * `checker_height`); without the row it is this node's own. false = not known
 * yet, or more than one epoch away from this node's own on either side: it is
 * not asked. The height is the checker's own word, and every question may cost
 * this node the dial data: a checker that announces ever higher heights, from
 * wherever it starts, gets at most one question per epoch this node itself goes
 * through, and the three around it at first; not one per message. (A node more
 * than an epoch behind the chain could answer no probe, and a checker that far
 * behind writes no block that could carry its word: it is asked once it has
 * caught up.) */
static bool checker_epoch(const nodus_p2p_reach_t *r, const char *id,
                          uint64_t *epoch)
{
    const uint64_t mine = cur_epoch(r);
    uint64_t ch = 0;

    if (r->cfg.policy.checker_height == NULL) {
        *epoch = mine;
        return true;
    }
    if (!r->cfg.policy.checker_height(r->cfg.policy.ctx, id, &ch)) {
        return false;
    }
    *epoch = r->cfg.epoch_len != 0 ? ch / r->cfg.epoch_len : 0;
    return *epoch <= mine + 1u && *epoch + 1u >= mine;
}

void nodus_p2p_reach_epoch_tick(nodus_p2p_host_t *h)
{
    nodus_p2p_reach_t *r = h != NULL ? h->reach : NULL;
    const cmt_p2p_peer_set_t *ps;
    int i;

    if (r == NULL || !r->svc || r->cfg.policy.is_checker == NULL) {
        return;
    }
    ps = cmt_p2p_switch_peers(&h->sw);
    for (i = 0; i < ps->n; i++) {
        const char *id = cmt_p2p_peer_id(ps->list[i]);
        ask_t *a = ask_of(r, id);
        uint64_t cep = 0, own_seq = 0;
        nodus_p2p_ownrec_t st;
        bool need;

        if (!is_checker_id(r, id) || !checker_epoch(r, id, &cep)) {
            continue;                      /* not a checker, or its height unknown */
        }
        /* The request goes to a checker only after this node's current record
         * has left on THAT connection, so that the byte stream carries the
         * record first (the checker reads it when the request's turn comes). */
        st = nodus_p2p_host_own_record_state(h, id, &own_seq);
        if (st == NODUS_P2P_OWNREC_NONE) {
            uint64_t mine = cur_epoch(r);

            if (!r->none_logged || r->none_logged_epoch != mine) {
                r->none_logged = true;
                r->none_logged_epoch = mine;
                QGP_LOG_WARN(LOG_TAG, "epoch %llu: this node has no signed "
                             "record of its own (not bonded, or no address): "
                             "there is nothing for a checker to dial, nobody "
                             "is asked", (unsigned long long)mine);
            }
            continue;
        }
        if (st == NODUS_P2P_OWNREC_WAITING) {
            continue;                      /* the record has not left yet */
        }
        if (a != NULL && !a->closed && a->mode == NODUS_REACH_MODE_OBSERVED) {
            continue;       /* a mode-0 request is open (answered or not): the
                               embedder closes it when it has its verdict */
        }
        /* `cep > asked`: a height only rises; one that goes back and forth is
         * no new epoch */
        need = a == NULL || !a->epq || cep > a->asked_epoch || a->redo || a->due ||
               (st == NODUS_P2P_OWNREC_LEFT && own_seq > a->rec_seq);
        if (need) {
            (void)ask_send(h, id, NODUS_REACH_MODE_RECORD, 0, NULL, cep, own_seq);
        }
    }
}

bool nodus_p2p_reach_record_pending(const nodus_p2p_host_t *h)
{
    const nodus_p2p_reach_t *r = h != NULL ? h->reach : NULL;
    uint64_t dist, now;
    int i;

    if (r == NULL || !r->svc) {
        return false;
    }
    dist = repeat_distance(r);
    now = cur_height(r);
    for (i = 0; i < ASK_CAP; i++) {
        const ask_t *a = &r->asks[i];

        if (!a->used || a->closed || a->mode != NODUS_REACH_MODE_RECORD ||
            a->final || a->fails >= NODUS_P2P_REACH_DIALS_PER_ADDR ||
            (a->have_answer && dist == 0)) {
            continue;
        }
        /* a repeat is due `dist` blocks after a failed dial, and a full queue is
         * done within as many again (plan 5.8 "Queue and capacity"); a checker
         * that has not dialled by then does not hold this node's timers. By this
         * node's own height: a checker that stands still, or says so, cannot
         * make the wait longer. */
        if (now <= a->h_at + 2u * dist) {
            return true;
        }
    }
    return false;
}

/* A checker that was asked about this node's record and wants dial data because it
 * sees another address than the record's. */
static bool says_other(const nodus_p2p_reach_t *r, const ask_t *a)
{
    return a->used && !a->closed && a->mode == NODUS_REACH_MODE_RECORD &&
           a->data_refused &&
           memcmp(a->seen, r->h->own_ip.b, NODUS_REACH_IP_LEN) != 0 &&
           is_checker_id(r, a->checker);
}

int nodus_p2p_reach_other_address(const nodus_p2p_host_t *h)
{
    const nodus_p2p_reach_t *r = h != NULL ? h->reach : NULL;
    int i, j, best = 0;

    if (r == NULL || !r->svc || !h->have_own_addr) {
        return 0;
    }
    for (i = 0; i < ASK_CAP; i++) {
        int n = 0;

        if (!says_other(r, &r->asks[i])) {
            continue;
        }
        for (j = 0; j < ASK_CAP; j++) {
            n += says_other(r, &r->asks[j]) &&
                 memcmp(r->asks[j].seen, r->asks[i].seen, NODUS_REACH_IP_LEN) == 0;
        }
        best = n > best ? n : best;
    }
    return best;
}

int nodus_p2p_reach_ask_record(nodus_p2p_host_t *h, const char *peer_id,
                               const uint8_t fp[NODUS_REACH_FP_LEN])
{
    nodus_p2p_reach_t *r = h != NULL ? h->reach : NULL;
    uint8_t b[NODUS_REACH_LEN_RECORD_REQUEST];
    rec_open_t *o = NULL;
    int64_t now = now_ns();
    int i;

    if (r == NULL || !r->svc || peer_id == NULL || fp == NULL ||
        !nodus_p2p_host_has_peer(h, peer_id)) {
        return -1;
    }
    for (i = 0; i < REC_OPEN_CAP; i++) {   /* this peer's entry, else a free one: */
        rec_open_t *x = &r->recs[i];       /* never used, or with nothing left to come */

        if (x->used && strcmp(x->peer, peer_id) == 0) {
            o = x;
            break;
        }
        if (o == NULL && (!x->used || (!x->open && x->n_old == 0))) {
            o = x;
        }
    }
    if (o == NULL) {
        return -1;
    }
    if (o->used && strcmp(o->peer, peer_id) == 0) {
        if (o->open && now - o->at_ns < NODUS_P2P_REACH_RECORD_WAIT_NS) {
            return -1;                     /* one open per peer */
        }
        if (o->open && o->n_old >= REC_OLD_FPS) {
            return -1;                     /* it answers nothing: not asked again */
        }
    } else {
        memset(o, 0, sizeof(*o));
    }
    if (!nodus_p2p_host_send(h, peer_id, NODUS_REACH_CHANNEL, b,
                             nodus_reach_enc_record_request(b, fp))) {
        return -1;
    }
    if (o->open) {                         /* given up, its answer may still come */
        memcpy(o->old[o->n_old++], o->fp, NODUS_REACH_FP_LEN);
    }
    o->used = true;
    o->open = true;
    o->at_ns = now;
    snprintf(o->peer, sizeof(o->peer), "%s", peer_id);
    memcpy(o->fp, fp, NODUS_REACH_FP_LEN);
    return 0;
}

/* ── what the pool reports to the service ───────────────────────────── */

/* The asker's own listener saw this checker's connection end. It confirms the
 * request whose id the check carried and no other: the check of a request that
 * was replaced meanwhile says nothing about the new one, which may name
 * another address. */
static void svc_asker_done(nodus_p2p_reach_t *r, const char *checker,
                           const uint8_t token[NODUS_P2P_REACH_TOKEN_LEN],
                           nodus_p2p_reach_code_t code)
{
    ask_t *a = ask_of(r, checker);
    uint8_t own[NODUS_REACH_DIALBACK_LEN];

    if (a == NULL || a->closed || code != NODUS_P2P_REACH_REACHED) {
        return;
    }
    nodus_reach_dialback(own, a->id);
    if (memcmp(own, token, sizeof(own)) == 0) {
        a->confirmed = true;
    }
}

/* The end of a dial for a member's mode-1 request goes to the embedder
 * (header, policy `member_check`): the code, the committed height at its
 * start and now, the record's sequence number. */
static void report_member_check(nodus_p2p_reach_t *r, const req_t *q,
                                nodus_p2p_reach_code_t code)
{
    nodus_p2p_reach_check_t c;

    if (r->cfg.policy.member_check == NULL) {
        return;
    }
    memset(&c, 0, sizeof(c));
    snprintf(c.peer_id, sizeof(c.peer_id), "%s", q->peer);
    c.code = code;
    c.heights_known = q->dial_h_ok && stamp_height(r, &c.end_height);
    if (c.heights_known) {
        c.dial_height = q->dial_h;
    } else {
        c.end_height = 0;
    }
    c.record_seq = q->rec_seq;
    ip_to16(&q->dip, c.ip);
    c.port = q->dport;
    r->cfg.policy.member_check(r->cfg.policy.ctx, &c);
}

/* The count of the request's address, NULL when it was not dialed yet. */
static quota_addr_t *quota_addr(quota_t *qt, const req_t *q)
{
    int i;

    for (i = 0; i < qt->n_addr; i++) {
        if (qt->addr[i].port == q->dport && cmt_p2p_ip_equal(&qt->addr[i].ip, &q->dip)) {
            return &qt->addr[i];
        }
    }
    return NULL;
}

/* May this member's request be dialed (again) in its epoch? Six dials for one
 * member, three for one RECORDED address (plan 5.8). A stranger has no such
 * count: it is served once in 60 s. */
static bool quota_left(quota_t *qt, const req_t *q)
{
    const quota_addr_t *a;

    if (qt == NULL) {
        return true;
    }
    if (qt->total >= NODUS_P2P_REACH_DIALS_PER_MEMBER) {
        return false;
    }
    if (q->mode != NODUS_REACH_MODE_RECORD) {
        return true;
    }
    a = quota_addr(qt, q);
    return a == NULL || a->cnt < NODUS_P2P_REACH_DIALS_PER_ADDR;
}

static void quota_count(quota_t *qt, const req_t *q)
{
    quota_addr_t *a;

    if (qt == NULL) {
        return;
    }
    qt->total++;
    if (q->mode != NODUS_REACH_MODE_RECORD) {
        return;
    }
    a = quota_addr(qt, q);
    if (a == NULL && qt->n_addr < NODUS_P2P_REACH_DIALS_PER_MEMBER) {
        a = &qt->addr[qt->n_addr++];
        a->ip = q->dip;
        a->port = q->dport;
        a->cnt = 0;
    }
    if (a != NULL) {
        a->cnt++;
    }
}

/* A dial of this node ended: the answer goes to the asker; a failed dial
 * may be repeated. */
static void svc_checker_done(nodus_p2p_reach_t *r, const cmt_p2p_netaddr_t *addr,
                             nodus_p2p_reach_code_t code)
{
    int i;

    for (i = 0; i < r->nreq; i++) {
        req_t *q = &r->reqs[i];
        quota_t *qt;

        if (!q->used || q->st != R_DIALING || strcmp(q->peer, addr->id) != 0 ||
            !cmt_p2p_ip_equal(&q->dip, &addr->ip) || q->dport != addr->port) {
            continue;
        }
        if (q->mode == NODUS_REACH_MODE_RECORD && q->member) {
            report_member_check(r, q, code);   /* also if superseded: it was dialed */
        }
        if (q->superseded) {
            if (q->gone || req_of_peer(r, q->peer) != NULL) {
                q->used = false;
            } else {                       /* its epoch ended: still the last id */
                q->superseded = false;
                q->st = R_DONE;
            }
            return;
        }
        send_answer(r, q, (uint8_t)code, q->dport);
        if (q->mode == NODUS_REACH_MODE_RECORD && q->member) {
            /* the line stays; the result itself went to the embedder above
             * (package 9: the payment evidence) */
            QGP_LOG_INFO(LOG_TAG, "mode-1 check of member %s epoch %llu: code %d",
                         q->peer, (unsigned long long)q->epoch, (int)code);
        }
        qt = q->member ? quota_get(r, q->peer, q->epoch) : NULL;
        if (qt != NULL && (code == NODUS_P2P_REACH_NO_CONNECTION ||
             code == NODUS_P2P_REACH_OTHER_IDENTITY) &&
            repeat_distance(r) != 0 && quota_left(qt, q) &&
            q->mode == NODUS_REACH_MODE_RECORD) {
            q->st = R_REPEAT;
            q->repeat_at = cur_height(r) + repeat_distance(r);
        } else {
            q->st = R_DONE;
        }
        return;
    }
}

/* The oldest request in `st` whose class has room by `n` (indexed by
 * member), NULL when there is none. */
static req_t *oldest_in(nodus_p2p_reach_t *r, rstage_t st, const int n[2])
{
    static const int cap[2] = { NODUS_P2P_REACH_PLACES_OTHER,
                                NODUS_P2P_REACH_PLACES_MEMBER };
    req_t *best = NULL;
    int i;

    for (i = 0; i < r->nreq; i++) {
        req_t *q = &r->reqs[i];

        if (q->used && !q->superseded && !q->skip && q->st == st &&
            n[q->member ? 1 : 0] < cap[q->member ? 1 : 0] &&
            (best == NULL || q->seq < best->seq)) {
            best = q;
        }
    }
    return best;
}

/* Why a member's mode-1 request was answered without a dial */
enum { UD_NO_RECORD = 0, UD_ADDRESS, UD_NO_DATA, UD_QUOTA, UD_NOT_STARTED };

/* A request is over without a dial: answer it, and for a member's mode-1
 * request say why, each reason once for a member and epoch however often it
 * asks (a finished dial has its own line, svc_checker_done). */
static void answer_undialed(nodus_p2p_reach_t *r, req_t *q, uint8_t code, int why)
{
    static const char *const text[] = {
        "no address record, or none with an address of the open internet",
        "its address is not one of the open internet",
        ("it did not send the data asked for before dialling another address "
         "than the one it is seen at"),
        "its dials of this epoch are used up",
        "the dial could not be started here",
    };

    send_answer(r, q, code, 0);
    q->st = R_DONE;
    if (q->member && q->mode == NODUS_REACH_MODE_RECORD) {
        quota_t *qt = quota_get(r, q->peer, q->epoch);

        if ((qt->told & (1u << why)) == 0) {
            qt->told |= (uint8_t)(1u << why);
            QGP_LOG_INFO(LOG_TAG, "mode-1 check of member %s epoch %llu: code %d, "
                         "not dialled (%s)", q->peer, (unsigned long long)q->epoch,
                         (int)code, text[why]);
        }
    }
}

/* A mode-1 request's turn has come: read the member's signed record NOW, the
 * address to dial, its sequence number, and apply the rules of the address
 * (strict: routable) and of the dial data (another IP than the observed one).
 * A repeat reads it again at its turn.
 * @return 0 resolved (the NOTICE may go); 1 a record of the member is still in
 * verification: the request waits for a later pass and keeps its place; -1 it
 * was answered (6 no record, 4 refused) and is over. */
static int resolve_record(nodus_p2p_reach_t *r, req_t *q)
{
    const uint8_t *rec = NULL;
    cmt_p2p_addr_rec_t rr;
    uint64_t seq = 0;

    if (r->h->book != NULL) {
        if (cmt_p2p_addrbook_verifying(r->h->book, q->peer)) {
            return 1;
        }
        rec = cmt_p2p_addrbook_record(r->h->book, q->peer, &seq);
    }
    if (rec == NULL ||
        cmt_p2p_addr_rec_parse(rec, CMT_P2P_ADDR_REC_SIZE, &rr) != CMT_OK) {
        answer_undialed(r, q, NODUS_REACH_CODE_NO_RECORD, UD_NO_RECORD);
        return -1;
    }
    if (r->h->cfg.addr_book_strict &&
        !nodus_p2p_reach_routable(q->peer, &rr.ip, rr.port)) {
        answer_undialed(r, q, NODUS_REACH_CODE_REFUSED, UD_ADDRESS);
        return -1;
    }
    q->dip = rr.ip;
    q->dport = rr.port;
    q->rec_seq = seq;
    q->amplify = !cmt_p2p_ip_equal(&q->dip, &q->obs);
    return 0;
}

/* Is a dial for a request of this peer under way (a replaced one counts)? */
static bool dial_of_peer(const nodus_p2p_reach_t *r, const char *peer)
{
    int i;

    for (i = 0; i < r->nreq; i++) {
        if (r->reqs[i].used && r->reqs[i].st == R_DIALING &&
            strcmp(r->reqs[i].peer, peer) == 0) {
            return true;
        }
    }
    return false;
}

static void svc_tick(nodus_p2p_reach_t *r, int64_t now)
{
    uint64_t epoch = cur_epoch(r), height = cur_height(r);
    int dialing[2] = { 0, 0 };       /* [member]: R_DIALING                  */
    int placed[2] = { 0, 0 };        /* + R_READY, R_NOTICED, R_DATA         */
    req_t *q;
    int i;

    for (i = 0; i < r->nreq; i++) {
        q = &r->reqs[i];
        q->skip = false;
        if (!q->used || q->st == R_DONE) {
            continue;
        }
        if (q->superseded) {               /* nobody waits for it, but the dial */
            dialing[q->member ? 1 : 0]++;  /* is on its way: it has its place   */
            placed[q->member ? 1 : 0]++;
            continue;
        }
        /* the epoch ended: a request that had no turn is dropped (the node
         * asks again in the next one) */
        if (q->epoch != epoch) {
            if (q->st == R_DIALING) {
                q->superseded = true;
                dialing[q->member ? 1 : 0]++;
                placed[q->member ? 1 : 0]++;
            } else {
                q->st = R_DONE;
            }
            continue;
        }
        switch (q->st) {
        case R_NOTICED:
            if (now >= q->t_ns) {              /* no READY */
                if (q->member) {               /* the end of the queue */
                    q->st = R_QUEUED;
                    q->seq = ++r->seq;
                } else {
                    /* a silent stranger gives its place back: there are two
                     * for all strangers, and it may ask again after 60 s */
                    send_answer(r, q, NODUS_REACH_CODE_BUSY, 0);
                    q->st = R_DONE;
                }
            }
            break;
        case R_DATA:
            if (now >= q->t_ns) {              /* the asker did not pay: refused */
                answer_undialed(r, q, NODUS_REACH_CODE_REFUSED, UD_NO_DATA);
            }
            break;
        case R_REPEAT:
            if (height >= q->repeat_at) {
                q->st = R_QUEUED;
                q->seq = ++r->seq;
            }
            break;
        case R_READY:
            if (now - q->t_ns >= NODUS_P2P_REACH_WINDOW_NS) {
                /* waited for a place beyond the asker's window */
                if (q->member) {
                    q->st = R_QUEUED;
                    q->seq = ++r->seq;
                } else {
                    send_answer(r, q, NODUS_REACH_CODE_BUSY, 0);
                    q->st = R_DONE;
                }
            }
            break;
        default:
            break;
        }
        if (q->st == R_DIALING) {
            dialing[q->member ? 1 : 0]++;
        }
        if (q->st == R_DIALING || q->st == R_READY || q->st == R_NOTICED ||
            q->st == R_DATA) {
            placed[q->member ? 1 : 0]++;
        }
    }
    /* READY requests take a place and dial, oldest first */
    while ((q = oldest_in(r, R_READY, dialing)) != NULL) {
        quota_t *qt = q->member ? quota_get(r, q->peer, q->epoch) : NULL;
        int cls = q->member ? 1 : 0, rc;
        cmt_p2p_netaddr_t na;
        uint8_t tok[NODUS_REACH_DIALBACK_LEN];

        if (!quota_left(qt, q)) {
            answer_undialed(r, q, NODUS_REACH_CODE_REFUSED, UD_QUOTA);
            placed[cls]--;
            continue;
        }
        na = cmt_p2p_netaddr_new_ip_port(&q->dip, q->dport);
        memcpy(na.id, q->peer, sizeof(na.id));
        nodus_reach_dialback(tok, q->id);
        rc = nodus_p2p_reach_dial(r->h, &na, tok);
        if (rc > 0 && q->member) {
            q->skip = true;        /* the pool is full or this IP is in progress:
                                      a later pass; the others go on */
            continue;
        }
        if (rc != 0) {
            /* a stranger is told there is no place; a dial this machine could
             * not even start (no route, no IPv6) is its own fault, code 5 */
            answer_undialed(r, q, rc > 0 ? NODUS_REACH_CODE_BUSY : NODUS_REACH_CODE_FAULT,
                            UD_NOT_STARTED);
            placed[cls]--;
            continue;
        }
        quota_count(qt, q);
        if (q->mode == NODUS_REACH_MODE_RECORD && q->member) {
            q->dial_h_ok = stamp_height(r, &q->dial_h);   /* only these are reported */
        }
        q->st = R_DIALING;
        dialing[cls]++;
    }
    /* NOTICE the requests whose turn it is: oldest first, while the class
     * has room (READY + DIALING + NOTICED + DATA < its places) */
    while ((q = oldest_in(r, R_QUEUED, placed)) != NULL) {
        uint8_t b[NODUS_REACH_LEN_NOTICE];

        if (dial_of_peer(r, q->peer)) {
            q->skip = true;        /* the dial of its older request is not over:
                                      one at a time for one peer, or a node that
                                      renames its address and asks again would
                                      have several under way */
            continue;
        }
        if (q->mode == NODUS_REACH_MODE_RECORD) {
            int rc = resolve_record(r, q);

            if (rc > 0) {
                q->skip = true;    /* its record is in verification: a later
                                      pass; the others go on, its place stays */
                continue;
            }
            if (rc < 0) {
                continue;          /* answered, over */
            }
        }
        (void)svc_send(r, q->peer, b,
                       nodus_reach_enc_id_only(b, NODUS_REACH_K_NOTICE, q->id));
        q->st = R_NOTICED;
        q->noticed = true;
        q->t_ns = now + NODUS_P2P_REACH_READY_WAIT_NS;
        placed[q->member ? 1 : 0]++;
    }
}

/* ── the pass ───────────────────────────────────────────────────────── */

void nodus_p2p_reach_poll(nodus_p2p_reach_t *r)
{
    cmt_p2p_transport_result_t res;
    int64_t now;
    int i;

    if (r == NULL) {
        return;
    }
    nodus_p2p_io_rearm(&r->rio);
    nodus_p2p_io_pump(&r->rio);
    cmt_p2p_transport_tick(&r->rt);
    while (cmt_p2p_transport_next_result(&r->rt, &res)) {
        if (res.err == CMT_P2P_ERR_NONE && res.conn != NULL) {
            on_authenticated(r, res.conn, res.outbound);
        } else {
            on_failed(r, &res);
        }
    }
    now = now_ns();
    for (i = 0; i < NODUS_P2P_REACH_POOL_MAX; i++) {
        step_entry(r, &r->e[i], now);
    }
    /* A window ends at its time; one still in use ends with its entry
     * (whose own deadline is never past the window's end). */
    for (i = 0; i < NODUS_P2P_REACH_POOL_MAX; i++) {
        window_t *w = &r->win[i];

        if (w->open && !w->in_use && now >= w->end_ns) {
            w->open = false;
            push_event(r, NODUS_P2P_REACH_ASKER, NODUS_P2P_REACH_NO_CONNECTION, true,
                       0, w->id);
        }
    }
    if (r->svc) {
        svc_tick(r, now);
    }
    nodus_p2p_io_flush(&r->rio);
}

void nodus_p2p_reach_flush(nodus_p2p_reach_t *r)
{
    if (r != NULL) {
        nodus_p2p_io_flush(&r->rio);
    }
}
