/**
 * @file nodus_witness_ss_bffetch.c
 * @brief State sync AD-6 / SS-3: synchronous fetches over the 0x62 request
 *        table. Contract: nodus_witness_ss_bffetch.h.
 */

#include "witness/nodus_witness_ss_bffetch.h"

#include "crypto/utils/qgp_log.h"

#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define LOG_TAG "W_SS_FETCH"

/* the counters are shared by the worker and the prefetch threads */
#define CNT_INC(c) ((void)__atomic_fetch_add(&(c), 1u, __ATOMIC_RELAXED))

#define FETCH_TIMEOUT_NS   (10LL * 1000000000LL)
#define FETCH_BUSY_RETRIES 8u
#define FETCH_BUSY_WAIT_NS (500LL * 1000000LL)

void nss_bf_fetch_init(nss_bf_fetch_t *f, nss_bf_client_t *client,
                       uint64_t block_protocol)
{
    if (!f) return;
    memset(f, 0, sizeof(*f));
    f->client = client;
    f->block_protocol = block_protocol;
    f->timeout_ns = FETCH_TIMEOUT_NS;
    f->busy_retries = FETCH_BUSY_RETRIES;
    f->busy_wait_ns = FETCH_BUSY_WAIT_NS;
    f->n_peers = nss_bf_client_peers_ex(client, f->peers, f->peer_hi,
                                        NSS_BFC_PEERS_MAX);
}

void nss_bf_fetch_refresh_heights(nss_bf_fetch_t *f)
{
    char    ids[NSS_BFC_PEERS_MAX][NSS_BFC_PEER_CAP];
    int64_t hi[NSS_BFC_PEERS_MAX];
    size_t  n, i, k;

    if (!f || !f->client) return;
    n = nss_bf_client_peers_ex(f->client, ids, hi, NSS_BFC_PEERS_MAX);
    for (i = 0; i < f->n_peers; i++) {
        f->peer_hi[i] = 0;                    /* a peer that left: none     */
        for (k = 0; k < n; k++)
            /* the id is a string: the bytes after its NUL are not part of it
             * (the host writes the row from a stack buffer) */
            if (strncmp(f->peers[i], ids[k], NSS_BFC_PEER_CAP) == 0) {
                f->peer_hi[i] = hi[k];
                break;
            }
    }
}

int nss_bf_fetch_range(void *ctx, size_t peer, int64_t *lo, int64_t *hi)
{
    nss_bf_fetch_t *f = ctx;
    if (!f || !lo || !hi || peer >= f->n_peers || f->peer_hi[peer] < 1)
        return CMT_REJECT;
    *lo = 1;
    *hi = f->peer_hi[peer];
    return CMT_OK;
}

static void wait_ns(int64_t ns)
{
    struct timespec ts;
    if (ns <= 0) return;
    ts.tv_sec = ns / 1000000000LL;
    ts.tv_nsec = ns % 1000000000LL;
    nanosleep(&ts, NULL);
}

/* One exchange with retries. 0 = `*msg` is a decodable, non-busy response
 * (the caller frees it); 1 = no usable answer (busy / silent / gone / stopped
 * after the retries); -1 = a local fault or an envelope that is not a
 * response. */
static int exchange(nss_bf_fetch_t *f, size_t idx, int64_t from, int64_t to,
                    uint32_t count, nss_bf_resp_t *resp, uint8_t **msg,
                    size_t *len)
{
    if (!f || !f->client || idx >= f->n_peers) return -1;
    for (unsigned attempt = 0;; attempt++) {
        nss_bfc_status_t st = nss_bf_client_request(
            f->client, f->peers[idx], from, to, count, f->timeout_ns, msg, len);
        CNT_INC(f->requests);
        if (st == NSS_BFC_OK) {
            if (nss_bf_resp_decode(*msg, *len, resp) != 0) {
                CNT_INC(f->undecodable);
                free(*msg);
                *msg = NULL;
                return -1;
            }
            if (!resp->busy) return 0;
            CNT_INC(f->busy_seen);
            free(*msg);
            *msg = NULL;
        } else if (st == NSS_BFC_TIMEOUT) {
            CNT_INC(f->silent);
        } else if (st == NSS_BFC_FULL) {
            /* every slot of the table is in use: our own congestion, wait */
        } else {
            return 1;                       /* gone, stopped, fault */
        }
        if (attempt >= f->busy_retries) return 1;
        wait_ns(f->busy_wait_ns);
    }
}

int nss_bf_fetch_light_block(nss_bf_fetch_t *f, size_t idx, int64_t height,
                             cmt_light_block_buf_t *out,
                             cmt_light_provider_error_t *err)
{
    nss_bf_resp_t r;
    uint8_t *msg = NULL;
    size_t len = 0;
    if (err) { err->code = CMT_LIGHT_PROVIDER_ERR_NONE; err->reason = 0; }
    if (!f || !out || height < 0) return CMT_FAULT;
    if (height == 0) {                       /* AD-5 has no "latest" */
        if (err) err->code = CMT_LIGHT_PROVIDER_ERR_LIGHT_BLOCK_NOT_FOUND;
        return CMT_REJECT;
    }
    int x = exchange(f, idx, height, height, 1, &r, &msg, &len);
    if (x < 0) {
        if (err) err->code = CMT_LIGHT_PROVIDER_ERR_BAD_LIGHT_BLOCK;
        if (err) err->reason = CMT_REJECT;
        return CMT_REJECT;
    }
    if (x > 0) {
        if (err) err->code = CMT_LIGHT_PROVIDER_ERR_NO_RESPONSE;
        return CMT_REJECT;
    }
    int rc = CMT_REJECT;
    if (r.n == 0) {
        if (err) err->code = CMT_LIGHT_PROVIDER_ERR_LIGHT_BLOCK_NOT_FOUND;
    } else if (r.n != 1 ||
               cmt_light_block_decode(r.lb[0], r.lb_len[0], f->block_protocol,
                                      out) != CMT_OK ||
               out->header.height != height) {
        CNT_INC(f->undecodable);
        if (err) { err->code = CMT_LIGHT_PROVIDER_ERR_BAD_LIGHT_BLOCK; err->reason = CMT_REJECT; }
    } else {
        rc = CMT_OK;
    }
    free(msg);
    return rc;
}

int nss_bf_fetch_window(void *ctx, size_t peer, int64_t from, int64_t to,
                        size_t max_count, cmt_light_block_buf_t **out,
                        size_t out_cap, size_t *out_n, bool *more)
{
    nss_bf_fetch_t *f = ctx;
    nss_bf_resp_t r;
    uint8_t *msg = NULL;
    size_t len = 0;
    if (!f || !out || !out_n || !more || max_count == 0 ||
        max_count > NSS_BF_M || out_cap < max_count)
        return CMT_FAULT;
    *out_n = 0;
    *more = false;
    int x = exchange(f, peer, from, to, (uint32_t)max_count, &r, &msg, &len);
    if (x != 0) return CMT_REJECT;       /* no usable answer: not asked again */
    /* more blocks than asked is the walk's BAD_ANSWER (above the count); here
     * it only cannot fit the caller's buffers */
    int rc = CMT_OK;
    if (r.n > out_cap) {
        CNT_INC(f->undecodable);
        rc = CMT_REJECT;
    } else {
        for (size_t i = 0; i < r.n; i++) {
            if (cmt_light_block_decode(r.lb[i], r.lb_len[i], f->block_protocol,
                                       out[i]) != CMT_OK) {
                CNT_INC(f->undecodable);
                rc = CMT_REJECT;
                break;
            }
        }
        if (rc == CMT_OK) {
            *out_n = r.n;
            *more = r.more;
        }
    }
    free(msg);
    return rc;
}

void nss_bf_fetch_reject(void *ctx, size_t peer, int reason, int64_t height)
{
    nss_bf_fetch_t *f = ctx;
    QGP_LOG_WARN(LOG_TAG, "backfill peer %s rejected at height %lld (reason %d)",
                 f && peer < f->n_peers ? f->peers[peer] : "?",
                 (long long)height, reason);
}

/* ══ the bounded prefetch (nodus_witness_ss_bffetch.h) ═════════════════ */

/* FREE = not fetched (or on its way to another peer: `tried` != 0);
 * DONE = the consumer took (or passed) it */
enum { PF_FREE = 0, PF_RUN, PF_READY, PF_FAIL, PF_DONE };

typedef struct {
    int      state;
    uint64_t idx;                 /* the plan position the slot holds       */
    int64_t  from, to;
    size_t   max;
    uint64_t tried;               /* peers asked for this position (mask)   */
    size_t   n;
    bool     more;
    size_t   src;
    cmt_light_block_buf_t *buf[NSS_PF_BLOCKS_MAX];
} pf_slot_t;

struct nss_pf {
    nss_pf_config_t cfg;
    size_t          np;           /* peers used (<= 64)                     */
    bool           *usable;
    unsigned       *inflight;
    pf_slot_t      *slot;         /* ring of `window` slots                 */
    pthread_t      *th;
    unsigned        n_th;
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    bool            stop;
    uint64_t        base;         /* lowest position the consumer may take  */
    uint64_t        end;          /* first position the plan does not have  */
    uint64_t        issued, hits;
    unsigned        cur, peak;
    uint64_t        asked_mask;
    size_t          rr;
};

static void pf_slot_reset(pf_slot_t *s)
{
    s->state = PF_FREE;
    s->tried = 0;
    s->n = 0;
    s->more = false;
}

/* the consumer took position `s` (a hit or a miss): the window slides over
 * the positions that are done, in order. A position the consumer has not
 * reached keeps the window where it is, so an out-of-order take (the light
 * client asks for its target first) costs nothing. Caller holds the lock. */
static void pf_consumed(nss_pf_t *p, pf_slot_t *s)
{
    s->state = PF_DONE;
    for (;;) {
        pf_slot_t *b = &p->slot[p->base % p->cfg.window];

        if (b->idx != p->base || b->state != PF_DONE) break;
        pf_slot_reset(b);
        p->base++;
    }
    pthread_cond_broadcast(&p->cv);
}

static int pf_pick_peer(nss_pf_t *p, const pf_slot_t *s, size_t *out,
                        bool *any_left)
{
    size_t k;

    *any_left = false;
    for (k = 0; k < p->np; k++) {
        size_t pr = (p->rr + k) % p->np;

        if (!p->usable[pr] || ((s->tried >> pr) & 1u)) continue;
        *any_left = true;
        if (p->inflight[pr] < p->cfg.per_peer) {
            *out = pr;
            return 1;
        }
    }
    return 0;
}

/* the request bound is spent (a cheap look; pf_reserve decides) */
static bool pf_spent(const nss_pf_t *p)
{
    if (p->cfg.shared_requests)
        return __atomic_load_n(p->cfg.shared_requests, __ATOMIC_ACQUIRE) >=
               p->cfg.budget;
    return p->issued >= p->cfg.budget;
}

/* count one request about to be sent; false = the bound is spent */
static bool pf_reserve(const nss_pf_t *p)
{
    uint64_t c;

    if (!p->cfg.shared_requests)
        return p->issued < p->cfg.budget;
    c = __atomic_load_n(p->cfg.shared_requests, __ATOMIC_ACQUIRE);
    do {
        if (c >= p->cfg.budget) return false;
    } while (!__atomic_compare_exchange_n(p->cfg.shared_requests, &c, c + 1u,
                                          false, __ATOMIC_ACQ_REL,
                                          __ATOMIC_ACQUIRE));
    return true;
}

static void *pf_main(void *arg)
{
    nss_pf_t *p = arg;

    pthread_mutex_lock(&p->mu);
    while (!p->stop) {
        pf_slot_t *c = NULL;
        size_t     peer = 0;
        uint64_t   i;

        for (i = p->base; i < p->base + p->cfg.window && i < p->end; i++) {
            pf_slot_t *s = &p->slot[i % p->cfg.window];
            bool left = false;

            if (s->state != PF_FREE) continue;
            if (s->idx != i) {                  /* a fresh position        */
                int64_t f = 0, t = 0;
                size_t  m = 0;

                if (!p->cfg.plan(p->cfg.plan_ctx, i, &f, &t, &m) || m == 0u ||
                    m > p->cfg.out_cap) {
                    p->end = i;                 /* the plan ends here      */
                    break;
                }
                pf_slot_reset(s);
                s->idx = i;
                s->from = f;
                s->to = t;
                s->max = m;
            }
            if (pf_spent(p)) {
                s->state = PF_FAIL;             /* the budget is spent     */
                pthread_cond_broadcast(&p->cv);
                continue;
            }
            if (pf_pick_peer(p, s, &peer, &left)) {
                c = s;
                break;
            }
            if (!left) {                        /* every usable peer tried */
                s->state = PF_FAIL;
                pthread_cond_broadcast(&p->cv);
            }
        }
        if (c == NULL) {
            pthread_cond_wait(&p->cv, &p->mu);
            continue;
        }

        if (!pf_reserve(p)) {                   /* the consumer spent the
                                                 * last request meanwhile  */
            c->state = PF_FAIL;
            pthread_cond_broadcast(&p->cv);
            continue;
        }
        c->state = PF_RUN;
        c->tried |= (uint64_t)1u << peer;
        p->inflight[peer]++;
        p->rr = (peer + 1u) % p->np;
        p->issued++;
        p->asked_mask |= (uint64_t)1u << peer;
        p->cur++;
        if (p->cur > p->peak) p->peak = p->cur;
        {
            int      rc;
            size_t   n = 0;
            bool     more = false;
            int64_t  from = c->from, to = c->to;
            size_t   max = c->max;

            pthread_mutex_unlock(&p->mu);
            rc = p->cfg.fetch(p->cfg.fetch_ctx, peer, from, to, max, c->buf,
                              p->cfg.out_cap, &n, &more);
            pthread_mutex_lock(&p->mu);
            p->inflight[peer]--;
            p->cur--;
            if (rc == CMT_OK && n <= max && p->usable[peer]) {
                /* (a peer blamed while this answer was in flight is not
                 * believed: the position goes to another) */
                c->n = n;
                c->more = more;
                c->src = peer;
                c->state = PF_READY;
            } else if (rc == CMT_FAULT) {
                c->state = PF_FAIL;
            } else {
                /* no usable answer: this peer is not asked again, the
                 * position goes to another */
                p->usable[peer] = false;
                c->state = PF_FREE;
            }
            pthread_cond_broadcast(&p->cv);
        }
    }
    pthread_mutex_unlock(&p->mu);
    return NULL;
}

nss_pf_t *nss_pf_new(const nss_pf_config_t *cfg)
{
    nss_pf_t *p;
    unsigned  i, usable_n = 0, want;
    size_t    k;

    if (!cfg || !cfg->fetch || !cfg->plan || cfg->n_peers == 0u ||
        cfg->window == 0u || cfg->window > NSS_PF_WINDOW_MAX ||
        cfg->out_cap == 0u || cfg->out_cap > NSS_PF_BLOCKS_MAX ||
        cfg->budget == 0u)
        return NULL;
    p = calloc(1, sizeof(*p));
    if (!p) return NULL;
    p->cfg = *cfg;
    if (p->cfg.per_peer == 0u) p->cfg.per_peer = NSS_PF_PER_PEER_DEF;
    p->np = cfg->n_peers > 64u ? 64u : cfg->n_peers;
    p->end = UINT64_MAX;
    p->usable = calloc(p->np, sizeof(bool));
    p->inflight = calloc(p->np, sizeof(unsigned));
    p->slot = calloc(cfg->window, sizeof(*p->slot));
    if (!p->usable || !p->inflight || !p->slot) goto fail;
    for (k = 0; k < p->np; k++) {
        p->usable[k] = cfg->usable ? cfg->usable[k] : true;
        if (p->usable[k]) usable_n++;
    }
    if (usable_n == 0u) goto fail;
    for (i = 0; i < cfg->window; i++) {
        size_t b;

        p->slot[i].idx = UINT64_MAX;            /* holds no position yet   */
        for (b = 0; b < cfg->out_cap; b++) {
            p->slot[i].buf[b] = cmt_light_block_buf_new();
            if (!p->slot[i].buf[b]) goto fail;
        }
    }
    pthread_mutex_init(&p->mu, NULL);
    pthread_cond_init(&p->cv, NULL);
    want = usable_n * p->cfg.per_peer;
    if (want > cfg->window) want = cfg->window;
    p->th = calloc(want, sizeof(*p->th));
    if (!p->th) {
        pthread_cond_destroy(&p->cv);
        pthread_mutex_destroy(&p->mu);
        goto fail;
    }
    for (i = 0; i < want; i++)
        if (pthread_create(&p->th[p->n_th], NULL, pf_main, p) == 0)
            p->n_th++;
    if (p->n_th == 0u) {
        pthread_cond_destroy(&p->cv);
        pthread_mutex_destroy(&p->mu);
        goto fail;
    }
    return p;
fail:
    if (p->slot)
        for (i = 0; i < cfg->window; i++) {
            size_t b;
            for (b = 0; b < NSS_PF_BLOCKS_MAX; b++)
                cmt_light_block_buf_free(p->slot[i].buf[b]);
        }
    free(p->th);
    free(p->slot);
    free(p->inflight);
    free(p->usable);
    free(p);
    return NULL;
}

void nss_pf_free(nss_pf_t *p)
{
    unsigned i;

    if (!p) return;
    pthread_mutex_lock(&p->mu);
    p->stop = true;
    pthread_cond_broadcast(&p->cv);
    pthread_mutex_unlock(&p->mu);
    for (i = 0; i < p->n_th; i++) pthread_join(p->th[i], NULL);
    QGP_LOG_DEBUG(LOG_TAG, "prefetch: %llu requests issued, %llu answers "
                  "used, at most %u in flight, %d peers asked",
                  (unsigned long long)p->issued, (unsigned long long)p->hits,
                  p->peak, __builtin_popcountll(p->asked_mask));
    for (i = 0; i < p->cfg.window; i++) {
        size_t b;
        for (b = 0; b < NSS_PF_BLOCKS_MAX; b++)
            cmt_light_block_buf_free(p->slot[i].buf[b]);
    }
    pthread_cond_destroy(&p->cv);
    pthread_mutex_destroy(&p->mu);
    free(p->th);
    free(p->slot);
    free(p->inflight);
    free(p->usable);
    free(p);
}

bool nss_pf_take(nss_pf_t *p, int64_t from, int64_t to,
                 cmt_light_block_buf_t **out, size_t out_cap, size_t *n,
                 bool *more, size_t *src)
{
    uint64_t i;
    bool     hit = false;

    if (!p || !out || out_cap == 0u || out_cap > p->cfg.out_cap || !n ||
        !more || !src)
        return false;
    pthread_mutex_lock(&p->mu);
    for (i = p->base; i < p->base + p->cfg.window; i++) {
        pf_slot_t *s = &p->slot[i % p->cfg.window];
        size_t     b;

        if (s->idx == i) {
            if (s->state == PF_DONE || s->from != from || s->to != to)
                continue;
        } else {
            /* a position of the plan that no worker has picked up yet (the
             * consumer can reach it first): it is still this position's
             * slot until the consumer passes it, so wait for its answer
             * like an issued one. Skipping it would be a timing-dependent
             * miss that also leaves the window stuck at it (it is never
             * consumed) while a worker still fetches it. */
            int64_t f = 0, t = 0;
            size_t  m = 0;

            if (i >= p->end ||
                !p->cfg.plan(p->cfg.plan_ctx, i, &f, &t, &m) ||
                m == 0u || m > p->cfg.out_cap || f != from || t != to)
                continue;
        }
        /* not answered yet (not picked up, in flight, or on its way to
         * another peer): wait until a worker parks an answer or gives up
         * (PF_FAIL: budget spent, every usable peer tried, a fault) */
        while (!p->stop &&
               (s->idx != i || s->state == PF_RUN || s->state == PF_FREE))
            pthread_cond_wait(&p->cv, &p->mu);
        if (s->idx == i && s->state == PF_READY && !p->stop) {
            for (b = 0; b < out_cap; b++) {     /* hand the buffers over   */
                cmt_light_block_buf_t *t = out[b];
                out[b] = s->buf[b];
                s->buf[b] = t;
            }
            *n = s->n;
            *more = s->more;
            *src = s->src;
            p->hits++;
            hit = true;
        }
        pf_consumed(p, s);
        break;
    }
    pthread_mutex_unlock(&p->mu);
    return hit;
}

void nss_pf_blame(nss_pf_t *p, size_t peer)
{
    uint64_t i;

    if (!p || peer >= p->np) return;
    pthread_mutex_lock(&p->mu);
    p->usable[peer] = false;
    for (i = p->base; i < p->base + p->cfg.window; i++) {
        pf_slot_t *s = &p->slot[i % p->cfg.window];

        /* the answers this peer parked are not used: asked again elsewhere */
        if (s->idx == i && s->state == PF_READY && s->src == peer) {
            uint64_t keep = s->idx;
            int64_t  f = s->from, t = s->to;
            size_t   m = s->max;

            pf_slot_reset(s);
            s->idx = keep;
            s->from = f;
            s->to = t;
            s->max = m;
            s->tried = (uint64_t)1u << peer;
        }
    }
    pthread_cond_broadcast(&p->cv);
    pthread_mutex_unlock(&p->mu);
}

void nss_pf_stats(nss_pf_t *p, nss_pf_stats_t *out)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!p) return;
    pthread_mutex_lock(&p->mu);
    out->issued = p->issued;
    out->hits = p->hits;
    out->peak_inflight = p->peak;
    out->peers_asked = (unsigned)__builtin_popcountll(p->asked_mask);
    pthread_mutex_unlock(&p->mu);
}
