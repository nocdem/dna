/**
 * @file nodus_witness_ss_bfclient.c
 * @brief State sync AD-6: the joiner's 0x62 request table. Contract:
 *        nodus_witness_ss_bfclient.h.
 */

#include "witness/nodus_witness_ss_bfclient.h"
#include "witness/nodus_witness_p2p.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

enum { S_FREE = 0, S_PARKED, S_SENT, S_ANSWERED, S_GONE };

typedef struct {
    int      state;
    char     peer[NSS_BFC_PEER_CAP];
    uint64_t id;
    int64_t  from, to;
    uint32_t count;
    uint8_t *answer;
    size_t   answer_len;
} slot_t;

struct nss_bf_client {
    pthread_mutex_t mu;
    pthread_cond_t  cv;           /* CLOCK_MONOTONIC */
    bool            stopping;
    uint64_t        next_id;
    slot_t          slots[NSS_BFC_SLOTS];
    char            peers[NSS_BFC_PEERS_MAX][NSS_BFC_PEER_CAP];
    int64_t         peer_hi[NSS_BFC_PEERS_MAX];   /* 0 = none advertised */
    size_t          n_peers;
};

nss_bf_client_t *nss_bf_client_new(void)
{
    nss_bf_client_t *c = calloc(1, sizeof(*c));
    pthread_condattr_t at;
    if (!c) return NULL;
    pthread_mutex_init(&c->mu, NULL);
    pthread_condattr_init(&at);
    pthread_condattr_setclock(&at, CLOCK_MONOTONIC);
    pthread_cond_init(&c->cv, &at);
    pthread_condattr_destroy(&at);
    c->next_id = 1;
    return c;
}

void nss_bf_client_stop(nss_bf_client_t *c)
{
    if (!c) return;
    pthread_mutex_lock(&c->mu);
    c->stopping = true;
    pthread_cond_broadcast(&c->cv);
    pthread_mutex_unlock(&c->mu);
}

void nss_bf_client_free(nss_bf_client_t *c)
{
    if (!c) return;
    for (unsigned i = 0; i < NSS_BFC_SLOTS; i++) free(c->slots[i].answer);
    pthread_cond_destroy(&c->cv);
    pthread_mutex_destroy(&c->mu);
    free(c);
}

nss_bfc_status_t nss_bf_client_request(nss_bf_client_t *c, const char *peer_id,
                                       int64_t from, int64_t to,
                                       uint32_t max_count, int64_t timeout_ns,
                                       uint8_t **msg, size_t *len)
{
    if (!c || !peer_id || !msg || !len || timeout_ns <= 0 ||
        strlen(peer_id) >= NSS_BFC_PEER_CAP || from < 1 || to < from ||
        max_count < 1 || max_count > NSS_BF_M)
        return NSS_BFC_FAULT;
    *msg = NULL;
    *len = 0;
    struct timespec dl;
    clock_gettime(CLOCK_MONOTONIC, &dl);
    dl.tv_sec += timeout_ns / 1000000000LL;
    dl.tv_nsec += timeout_ns % 1000000000LL;
    if (dl.tv_nsec >= 1000000000L) { dl.tv_sec++; dl.tv_nsec -= 1000000000L; }

    pthread_mutex_lock(&c->mu);
    if (c->stopping) { pthread_mutex_unlock(&c->mu); return NSS_BFC_STOPPED; }
    slot_t *s = NULL;
    for (unsigned i = 0; i < NSS_BFC_SLOTS; i++)
        if (c->slots[i].state == S_FREE) { s = &c->slots[i]; break; }
    if (!s) { pthread_mutex_unlock(&c->mu); return NSS_BFC_FULL; }
    memset(s, 0, sizeof(*s));
    snprintf(s->peer, sizeof(s->peer), "%s", peer_id);
    s->id = c->next_id++;
    s->from = from;
    s->to = to;
    s->count = max_count;
    s->state = S_PARKED;

    nss_bfc_status_t st = NSS_BFC_TIMEOUT;
    for (;;) {
        if (s->state == S_ANSWERED) { st = NSS_BFC_OK; break; }
        if (s->state == S_GONE) { st = NSS_BFC_GONE; break; }
        if (c->stopping) { st = NSS_BFC_STOPPED; break; }
        if (pthread_cond_timedwait(&c->cv, &c->mu, &dl) != 0) {
            /* the deadline: a last look, then the slot is released (a late
             * answer finds no slot and is dropped) */
            if (s->state == S_ANSWERED) st = NSS_BFC_OK;
            else if (s->state == S_GONE) st = NSS_BFC_GONE;
            else st = NSS_BFC_TIMEOUT;
            break;
        }
    }
    if (st == NSS_BFC_OK) {
        *msg = s->answer;
        *len = s->answer_len;
        s->answer = NULL;
    }
    free(s->answer);
    memset(s, 0, sizeof(*s));
    pthread_mutex_unlock(&c->mu);
    return st;
}

size_t nss_bf_client_peers(nss_bf_client_t *c, char (*ids)[NSS_BFC_PEER_CAP],
                           size_t cap)
{
    size_t n = 0;
    if (!c || !ids) return 0;
    pthread_mutex_lock(&c->mu);
    for (; n < c->n_peers && n < cap; n++)
        memcpy(ids[n], c->peers[n], NSS_BFC_PEER_CAP);
    pthread_mutex_unlock(&c->mu);
    return n;
}

size_t nss_bf_client_peers_ex(nss_bf_client_t *c,
                              char (*ids)[NSS_BFC_PEER_CAP], int64_t *hi,
                              size_t cap)
{
    size_t n = 0;
    if (!c || !ids || !hi) return 0;
    pthread_mutex_lock(&c->mu);
    for (; n < c->n_peers && n < cap; n++) {
        memcpy(ids[n], c->peers[n], NSS_BFC_PEER_CAP);
        hi[n] = c->peer_hi[n];
    }
    pthread_mutex_unlock(&c->mu);
    return n;
}

size_t nss_bf_client_outstanding(nss_bf_client_t *c)
{
    size_t n = 0;
    if (!c) return 0;
    pthread_mutex_lock(&c->mu);
    for (unsigned i = 0; i < NSS_BFC_SLOTS; i++)
        if (c->slots[i].state != S_FREE) n++;
    pthread_mutex_unlock(&c->mu);
    return n;
}

void nss_bf_client_pump(nss_bf_client_t *c, const nss_bf_io_t *io)
{
    if (!c || !io || !io->send || !io->has_peer || !io->peers) return;
    char ids[NSS_BFC_PEERS_MAX][NSS_BFC_PEER_CAP];
    memset(ids, 0, sizeof(ids));          /* rows are copied whole below */
    size_t n = io->peers(io->ctx, ids, NSS_BFC_PEERS_MAX);
    int64_t hi[NSS_BFC_PEERS_MAX];
    for (size_t i = 0; i < n; i++) {
        int64_t h = 0;
        hi[i] = (io->peer_height && io->peer_height(io->ctx, ids[i], &h) &&
                 h >= 1) ? h : 0;
    }
    pthread_mutex_lock(&c->mu);
    memcpy(c->peers, ids, n * NSS_BFC_PEER_CAP);
    memcpy(c->peer_hi, hi, n * sizeof(hi[0]));
    c->n_peers = n;
    bool woke = false;
    for (unsigned i = 0; i < NSS_BFC_SLOTS; i++) {
        slot_t *s = &c->slots[i];
        if (s->state != S_PARKED && s->state != S_SENT) continue;
        if (!io->has_peer(io->ctx, s->peer)) {
            s->state = S_GONE;
            woke = true;
            continue;
        }
        if (s->state != S_PARKED) continue;
        nss_bf_req_t r;
        uint8_t buf[NSS_BF_REQ_MAX];
        memset(&r, 0, sizeof(r));
        r.request_id = s->id;
        r.from_height = s->from;
        r.to_height = s->to;
        r.max_count = s->count;
        size_t l = nss_bf_req_encode(&r, buf, sizeof(buf));
        if (l == 0 || !io->send(io->ctx, s->peer, buf, l)) {
            s->state = S_GONE;
            woke = true;
        } else {
            s->state = S_SENT;
        }
    }
    if (woke) pthread_cond_broadcast(&c->cv);
    pthread_mutex_unlock(&c->mu);
}

int nss_bf_client_receive(nss_bf_client_t *c, const char *peer_id,
                          const uint8_t *msg, size_t len)
{
    int kind = NSS_BF_KIND_NONE;
    uint64_t id = 0;
    if (!c || !peer_id || nss_bf_peek(msg, len, &kind, &id) != 0 ||
        kind != NSS_BF_KIND_RESPONSE)
        return -1;
    pthread_mutex_lock(&c->mu);
    for (unsigned i = 0; i < NSS_BFC_SLOTS; i++) {
        slot_t *s = &c->slots[i];
        if (s->state != S_SENT || s->id != id || strcmp(s->peer, peer_id) != 0)
            continue;
        uint8_t *copy = malloc(len);
        if (copy) {
            memcpy(copy, msg, len);
            s->answer = copy;
            s->answer_len = len;
            s->state = S_ANSWERED;
            pthread_cond_broadcast(&c->cv);
        }
        break;
    }
    pthread_mutex_unlock(&c->mu);
    return 0;
}

/* ── the witness binding ─────────────────────────────────────────────── */

int nodus_witness_ss_bfclient_receive(nodus_witness_t *w, const char *peer_id,
                                      const uint8_t *msg, size_t len)
{
    int kind = NSS_BF_KIND_NONE;
    uint64_t id = 0;
    if (!w || nss_bf_peek(msg, len, &kind, &id) != 0) return -1;
    if (kind != NSS_BF_KIND_RESPONSE) return -1;
    if (!w->ss_bf_client) return 0;               /* no attempt: dropped */
    return nss_bf_client_receive((nss_bf_client_t *)w->ss_bf_client, peer_id,
                                 msg, len);
}

static bool io_send(void *ctx, const char *peer, const uint8_t *msg, size_t len)
{
    nodus_witness_t *w = ctx;
    return w->p2p &&
           nodus_witness_p2p_send(w->p2p, peer, NODUS_P2P_CH_SSBACKFILL, msg,
                                  len);
}

static bool io_has_peer(void *ctx, const char *peer)
{
    nodus_witness_t *w = ctx;
    return w->p2p && nodus_witness_p2p_has_peer(w->p2p, peer);
}

static size_t io_peers(void *ctx, char (*ids)[NSS_BFC_PEER_CAP], size_t cap)
{
    nodus_witness_t *w = ctx;
    size_t n = 0;
    if (!w->p2p) return 0;
    int total = nodus_witness_p2p_peer_count(w->p2p);
    for (int i = 0; i < total && n < cap; i++) {
        char id[CMT_P2P_ID_CAP];
        if (!nodus_witness_p2p_peer_id_at(w->p2p, i, id)) break;
        if (strlen(id) >= NSS_BFC_PEER_CAP) continue;
        /* a witness is a peer that ANSWERS the range request (plan 4.4 item
         * 1): a node that does not list channel 0x62 can never answer one,
         * and a detector that counted it as a silent witness would end every
         * join of a network with such a node in UNRESOLVED */
        if (!nodus_witness_p2p_peer_has_channel(w->p2p, id,
                                                NODUS_P2P_CH_SSBACKFILL))
            continue;
        memcpy(ids[n++], id, strlen(id) + 1);
    }
    return n;
}

/* the peer's held block-sync status (the loop thread owns the host) */
static bool io_peer_height(void *ctx, const char *peer, int64_t *hi)
{
    nodus_witness_t *w = ctx;
    int64_t h = -1;
    if (!w->p2p || !nodus_witness_p2p_bsync_status_held(w->p2p, peer, &h) ||
        h < 1)
        return false;
    *hi = h;
    return true;
}

void nodus_witness_ss_bfclient_io(nodus_witness_t *w, nss_bf_io_t *io)
{
    if (!io) return;
    memset(io, 0, sizeof(*io));
    io->ctx = w;
    io->send = io_send;
    io->has_peer = io_has_peer;
    io->peers = io_peers;
    io->peer_height = io_peer_height;
}
