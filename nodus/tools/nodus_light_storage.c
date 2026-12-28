/**
 * @file nodus_light_storage.c
 * @brief See nodus_light_storage.h.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "nodus_light_storage.h"

#include <pthread.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    uint8_t fp[64];
    int64_t first_ns, last_ns;
    uint64_t round;           /* 0 = never included in a proof            */
    int      picked;          /* inside nls_askers_pick only               */
    unsigned left_out;        /* proofs in a row that left its row out     */
    uint64_t boundary;        /* the epoch of the current context at its last
                               * request                                   */
    int      unserved;        /* the host found no status of it in the context
                               * that was current; cleared by a proof that
                               * carries its row                           */
    int      quiet;           /* its tries are used up: no refresh because of it
                               * before the next epoch                     */
    uint64_t quiet_boundary;  /* the epoch that was current then           */
} asker_t;

typedef struct {
    uint64_t height;
    int      state;           /* nls_lb_state_t                           */
    int      taken;
    uint8_t *bytes;
    size_t   len;
} lb_t;

typedef struct {
    uint64_t k;
    int      state;           /* nls_lb_state_t                           */
    int      taken;
    int      cancelled;       /* dropped by the host thread while taken   */
    uint8_t *bytes;
    size_t   len;
} hl_t;

struct nls {
    pthread_mutex_t mu;
    nls_ctx_t      *cur;
    uint64_t        latest_trusted;
    uint64_t        conflicts;
    uint64_t        epoch_wanted;
    uint64_t        announced_h;      /* the hint of the host thread           */
    int64_t         announced_ns;     /* monotonic time of its newest answer   */
    int             have_announced;
    asker_t        *askers;
    size_t          n_askers, cap_askers;
    lb_t            lb[NLS_LB_MAX];
    hl_t            hl[NLS_HL_MAX];
    nls_status_t    st;
};

nls_t *nls_new(void) {
    nls_t *h = calloc(1, sizeof(*h));
    if (!h) return NULL;
    if (pthread_mutex_init(&h->mu, NULL) != 0) {
        free(h);
        return NULL;
    }
    return h;
}

/* the reference count of a context is guarded by the hub's mutex; the
 * destructor runs after the mutex is released */
static void ctx_destroy(nls_ctx_t *c) {
    if (c->sa) {
        if (c->free_sa) c->free_sa(c->sa);
        else nodus_sa_ctx_free(c->sa);
    }
    free(c->seats.fp);
    free(c);
}

static void ctx_drop(nls_t *hub, nls_ctx_t *c) {
    int last;
    pthread_mutex_lock(&hub->mu);
    last = (--c->refs == 0);
    pthread_mutex_unlock(&hub->mu);
    if (last) ctx_destroy(c);
}

void nls_free(nls_t *hub) {
    if (!hub) return;
    if (hub->cur) {
        nls_ctx_t *c = hub->cur;
        hub->cur = NULL;
        ctx_drop(hub, c);
    }
    for (size_t i = 0; i < NLS_LB_MAX; i++) free(hub->lb[i].bytes);
    for (size_t i = 0; i < NLS_HL_MAX; i++) free(hub->hl[i].bytes);
    free(hub->askers);
    pthread_mutex_destroy(&hub->mu);
    free(hub);
}

nls_ctx_t *nls_ctx_new(nls_t *hub, nodus_sa_ctx_t *sa, uint64_t h,
                       const uint8_t app_hash[64], int generation,
                       uint64_t boundary, uint64_t epoch_length,
                       const nls_seats_t *seats, int64_t now_ns,
                       nls_sa_free_fn free_sa) {
    nls_ctx_t *c;
    if (!hub || !sa || !app_hash || !seats) return NULL;
    c = calloc(1, sizeof(*c));
    if (!c) return NULL;
    if (seats->known && seats->n) {
        if (!seats->fp || seats->n > SIZE_MAX / 64u) {
            free(c);
            return NULL;
        }
        c->seats.fp = malloc(seats->n * 64u);
        if (!c->seats.fp) {
            free(c);
            return NULL;
        }
        memcpy(c->seats.fp, seats->fp, seats->n * 64u);
    }
    c->seats.known = seats->known;
    c->seats.height = seats->height;
    c->seats.n = seats->known ? seats->n : 0;
    memcpy(c->seats.hash, seats->hash, 64);
    c->sa = sa;
    c->h = h;
    c->header_height = h + 1;
    memcpy(c->app_hash, app_hash, 64);
    c->generation = generation;
    c->boundary = boundary;
    c->epoch_length = epoch_length;
    c->published_ns = now_ns;
    c->refs = 1;
    c->hub = hub;
    c->free_sa = free_sa;
    return c;
}

nls_pub_t nls_publish(nls_t *hub, nls_ctx_t *c) {
    nls_pub_t r = NLS_PUB_REPLACED;
    nls_ctx_t *old = NULL, *drop = NULL;
    pthread_mutex_lock(&hub->mu);
    if (hub->cur) {
        const nls_ctx_t *cur = hub->cur;
        if (c->header_height < cur->header_height) {
            r = NLS_PUB_STALE;
        } else if (c->header_height == cur->header_height &&
                   (memcmp(c->app_hash, cur->app_hash, 64) != 0 ||
                    c->generation != cur->generation)) {
            r = NLS_PUB_CONFLICT;
            hub->conflicts++;
        }
    }
    if (r == NLS_PUB_REPLACED) {
        old = hub->cur;
        hub->cur = c;                   /* the creator's reference is the hub's */
        hub->epoch_wanted = 0;          /* asked once more if still wanted     */
    } else {
        drop = c;
    }
    pthread_mutex_unlock(&hub->mu);
    if (old) ctx_drop(hub, old);
    if (drop) ctx_drop(hub, drop);
    return r;
}

nls_ctx_t *nls_acquire(nls_t *hub) {
    nls_ctx_t *c;
    pthread_mutex_lock(&hub->mu);
    c = hub->cur;
    if (c) c->refs++;
    pthread_mutex_unlock(&hub->mu);
    return c;
}

void nls_ctx_release(nls_ctx_t *c) {
    if (c) ctx_drop(c->hub, c);
}

int nls_note_trusted(nls_t *hub, uint64_t height) {
    int rose = 0;
    pthread_mutex_lock(&hub->mu);
    if (height > hub->latest_trusted) {
        hub->latest_trusted = height;
        rose = 1;
    }
    pthread_mutex_unlock(&hub->mu);
    return rose;
}

uint64_t nls_latest_trusted(nls_t *hub) {
    uint64_t v;
    pthread_mutex_lock(&hub->mu);
    v = hub->latest_trusted;
    pthread_mutex_unlock(&hub->mu);
    return v;
}

uint64_t nls_boundary_of(uint64_t x, uint64_t epoch_length) {
    if (x == 0 || epoch_length == 0) return 0;
    return ((x - 1) / epoch_length) * epoch_length;
}

/* The epoch length a context was verified for; the build's own when a context
 * does not say. */
static uint64_t epoch_of(const nls_ctx_t *c) {
    return c && c->epoch_length ? c->epoch_length : (uint64_t)DNAC_EPOCH_LENGTH;
}

int nls_files_allowed(nls_t *hub, const nls_ctx_t *c) {
    int ok;
    if (!c) return 0;
    pthread_mutex_lock(&hub->mu);
    ok = nls_boundary_of(hub->latest_trusted, epoch_of(c)) <= c->boundary;
    pthread_mutex_unlock(&hub->mu);
    return ok;
}

void nls_note_announced(nls_t *hub, uint64_t height, int64_t newest_ns) {
    pthread_mutex_lock(&hub->mu);
    if (height > 0) hub->announced_h = height;
    if (newest_ns >= 0 && (!hub->have_announced || newest_ns > hub->announced_ns)) {
        hub->announced_ns = newest_ns;
        hub->have_announced = 1;
    }
    pthread_mutex_unlock(&hub->mu);
}

int nls_announced(nls_t *hub, uint64_t *height, int64_t *newest_ns) {
    int have;
    pthread_mutex_lock(&hub->mu);
    have = hub->have_announced;
    if (have) {
        if (height) *height = hub->announced_h;
        if (newest_ns) *newest_ns = hub->announced_ns;
    }
    pthread_mutex_unlock(&hub->mu);
    return have;
}

int nls_idle(nls_t *hub) {
    if (pthread_mutex_trylock(&hub->mu) != 0) return 0;
    pthread_mutex_unlock(&hub->mu);
    return 1;
}

uint64_t nls_conflicts(nls_t *hub) {
    uint64_t v;
    pthread_mutex_lock(&hub->mu);
    v = hub->conflicts;
    pthread_mutex_unlock(&hub->mu);
    return v;
}

/* ── requests ────────────────────────────────────────────────────────── */

void nls_request_epoch(nls_t *hub, uint64_t epoch) {
    if (epoch == 0 || epoch % (uint64_t)DNAC_EPOCH_LENGTH != 0) return;
    pthread_mutex_lock(&hub->mu);
    if (epoch > hub->epoch_wanted &&
        (!hub->cur || hub->cur->boundary < epoch))
        hub->epoch_wanted = epoch;
    pthread_mutex_unlock(&hub->mu);
}

uint64_t nls_epoch_wanted(nls_t *hub) {
    uint64_t v;
    pthread_mutex_lock(&hub->mu);
    v = hub->epoch_wanted;
    if (v && hub->cur && hub->cur->boundary >= v) v = hub->epoch_wanted = 0;
    pthread_mutex_unlock(&hub->mu);
    return v;
}

static asker_t *asker_find(nls_t *hub, const uint8_t fp[64]) {
    for (size_t i = 0; i < hub->n_askers; i++)
        if (memcmp(hub->askers[i].fp, fp, 64) == 0) return &hub->askers[i];
    return NULL;
}

/* The epoch of the current context: what an asker's age is counted in. */
static uint64_t cur_boundary(const nls_t *hub) {
    return hub->cur ? hub->cur->boundary : 0;
}

void nls_request_asker(nls_t *hub, const uint8_t fp[64], int64_t now_ns,
                       const nls_ctx_t *no_status_in) {
    asker_t *a;
    int unserved;
    pthread_mutex_lock(&hub->mu);
    unserved = no_status_in != NULL && no_status_in == hub->cur;
    a = asker_find(hub, fp);
    if (a) {
        a->last_ns = now_ns;
        a->boundary = cur_boundary(hub);
        /* tries used up: quiet until the epoch has changed */
        if (a->quiet && a->quiet_boundary != a->boundary) a->quiet = 0;
        if (unserved && !a->quiet) a->unserved = 1;
    } else {
        if (hub->n_askers == NLS_ASKERS_MAX) {      /* drop the oldest      */
            size_t o = 0;
            for (size_t i = 1; i < hub->n_askers; i++)
                if (hub->askers[i].last_ns < hub->askers[o].last_ns) o = i;
            hub->askers[o] = hub->askers[--hub->n_askers];
        }
        if (hub->n_askers == hub->cap_askers) {
            size_t nc = hub->cap_askers ? hub->cap_askers * 2 : 64;
            asker_t *nv = realloc(hub->askers, nc * sizeof(*nv));
            if (!nv) {
                pthread_mutex_unlock(&hub->mu);
                return;
            }
            hub->askers = nv;
            hub->cap_askers = nc;
        }
        a = &hub->askers[hub->n_askers++];
        memcpy(a->fp, fp, 64);
        a->first_ns = a->last_ns = now_ns;
        a->round = 0;
        a->picked = 0;
        a->left_out = 0;
        a->boundary = cur_boundary(hub);
        a->unserved = unserved != 0;
        a->quiet = 0;
        a->quiet_boundary = 0;
    }
    pthread_mutex_unlock(&hub->mu);
}

/* An asker is remembered for the epoch of its last request and the one after
 * it: it is dropped when it asked neither in the current epoch nor in the one
 * before (counted in epochs, because the chain's pace is not constant). */
static void askers_expire(nls_t *hub) {
    const uint64_t cb = cur_boundary(hub), e = epoch_of(hub->cur);
    size_t w = 0;
    if (!hub->cur) return;
    for (size_t i = 0; i < hub->n_askers; i++)
        if (hub->askers[i].boundary + e >= cb)
            hub->askers[w++] = hub->askers[i];
    hub->n_askers = w;
}

size_t nls_askers_unserved(nls_t *hub, const uint8_t me[64]) {
    size_t n = 0;
    pthread_mutex_lock(&hub->mu);
    askers_expire(hub);
    for (size_t i = 0; i < hub->n_askers; i++)
        if (hub->askers[i].unserved &&
            !(me && memcmp(hub->askers[i].fp, me, 64) == 0))
            n++;
    pthread_mutex_unlock(&hub->mu);
    return n;
}

/* a before b: unserved first, then never included, then left out longest */
static int asker_before(const asker_t *a, const asker_t *b) {
    if (a->unserved != b->unserved) return a->unserved > b->unserved;
    if (a->round != b->round) return a->round < b->round;
    return a->first_ns < b->first_ns;
}

size_t nls_askers_pick(nls_t *hub, const uint8_t me[64], uint8_t (*out)[64],
                       size_t cap) {
    size_t n = 0;
    pthread_mutex_lock(&hub->mu);
    askers_expire(hub);
    while (n < cap) {
        asker_t *best = NULL;
        for (size_t i = 0; i < hub->n_askers; i++) {
            asker_t *a = &hub->askers[i];
            if (a->picked) continue;
            if (me && memcmp(a->fp, me, 64) == 0) continue;
            if (!best || asker_before(a, best)) best = a;
        }
        if (!best) break;
        memcpy(out[n++], best->fp, 64);
        best->picked = 1;
    }
    for (size_t i = 0; i < hub->n_askers; i++) hub->askers[i].picked = 0;
    pthread_mutex_unlock(&hub->mu);
    return n;
}

void nls_askers_included(nls_t *hub, const uint8_t (*fps)[64], size_t n,
                         uint64_t round) {
    pthread_mutex_lock(&hub->mu);
    for (size_t i = 0; i < n; i++) {
        asker_t *a = asker_find(hub, fps[i]);
        if (a) {
            a->round = round;
            a->left_out = 0;
            a->unserved = 0;
            a->quiet = 0;
        }
    }
    pthread_mutex_unlock(&hub->mu);
}

void nls_askers_left_out(nls_t *hub, const uint8_t (*fps)[64], size_t n,
                         uint64_t round) {
    pthread_mutex_lock(&hub->mu);
    for (size_t i = 0; i < n; i++) {
        asker_t *a = asker_find(hub, fps[i]);
        if (a && ++a->left_out >= NLS_ASKER_TRIES) {
            a->round = round;
            a->left_out = 0;
            a->unserved = 0;               /* no refresh again in this epoch  */
            a->quiet = 1;
            a->quiet_boundary = cur_boundary(hub);
        }
    }
    pthread_mutex_unlock(&hub->mu);
}

int nls_lb_request(nls_t *hub, uint64_t height) {
    int rc = -1;
    pthread_mutex_lock(&hub->mu);
    for (size_t i = 0; i < NLS_LB_MAX; i++)
        if (hub->lb[i].state != NLS_LB_NONE && hub->lb[i].height == height) {
            rc = 0;
            goto out;
        }
    for (size_t i = 0; i < NLS_LB_MAX; i++)
        if (hub->lb[i].state == NLS_LB_NONE) {
            memset(&hub->lb[i], 0, sizeof(hub->lb[i]));
            hub->lb[i].height = height;
            hub->lb[i].state = NLS_LB_PENDING;
            rc = 0;
            goto out;
        }
out:
    pthread_mutex_unlock(&hub->mu);
    return rc;
}

nls_lb_state_t nls_lb_result(nls_t *hub, uint64_t height, uint8_t **bytes,
                             size_t *len) {
    nls_lb_state_t s = NLS_LB_NONE;
    pthread_mutex_lock(&hub->mu);
    for (size_t i = 0; i < NLS_LB_MAX; i++) {
        lb_t *e = &hub->lb[i];
        if (e->state == NLS_LB_NONE || e->height != height) continue;
        s = (nls_lb_state_t)e->state;
        if (s == NLS_LB_DONE) {
            if (bytes) *bytes = e->bytes; else free(e->bytes);
            if (len) *len = e->len;
            memset(e, 0, sizeof(*e));
        } else if (s == NLS_LB_FAILED) {
            memset(e, 0, sizeof(*e));
        }
        break;
    }
    pthread_mutex_unlock(&hub->mu);
    return s;
}

int nls_lb_take(nls_t *hub, uint64_t *height) {
    int got = 0;
    pthread_mutex_lock(&hub->mu);
    for (size_t i = 0; i < NLS_LB_MAX; i++)
        if (hub->lb[i].state == NLS_LB_PENDING && !hub->lb[i].taken) {
            hub->lb[i].taken = 1;
            *height = hub->lb[i].height;
            got = 1;
            break;
        }
    pthread_mutex_unlock(&hub->mu);
    return got;
}

void nls_lb_done(nls_t *hub, uint64_t height, uint8_t *bytes, size_t len) {
    int used = 0;
    pthread_mutex_lock(&hub->mu);
    for (size_t i = 0; i < NLS_LB_MAX; i++) {
        lb_t *e = &hub->lb[i];
        if (e->state == NLS_LB_PENDING && e->taken && e->height == height) {
            e->bytes = bytes;
            e->len = len;
            e->state = bytes ? NLS_LB_DONE : NLS_LB_FAILED;
            used = 1;
            break;
        }
    }
    pthread_mutex_unlock(&hub->mu);
    if (!used) free(bytes);
}

/* ── the hash lists (plan 5.4): the same shape as the light blocks ───── */

int nls_hl_request(nls_t *hub, uint64_t k) {
    int rc = -1;
    pthread_mutex_lock(&hub->mu);
    for (size_t i = 0; i < NLS_HL_MAX; i++)
        if (hub->hl[i].state != NLS_LB_NONE && hub->hl[i].k == k) {
            hub->hl[i].cancelled = 0;
            rc = 0;
            goto out;
        }
    for (size_t i = 0; i < NLS_HL_MAX; i++)
        if (hub->hl[i].state == NLS_LB_NONE) {
            memset(&hub->hl[i], 0, sizeof(hub->hl[i]));
            hub->hl[i].k = k;
            hub->hl[i].state = NLS_LB_PENDING;
            rc = 0;
            goto out;
        }
out:
    pthread_mutex_unlock(&hub->mu);
    return rc;
}

nls_lb_state_t nls_hl_result(nls_t *hub, uint64_t k, uint8_t **bytes,
                             size_t *len) {
    nls_lb_state_t s = NLS_LB_NONE;
    pthread_mutex_lock(&hub->mu);
    for (size_t i = 0; i < NLS_HL_MAX; i++) {
        hl_t *e = &hub->hl[i];
        if (e->state == NLS_LB_NONE || e->k != k) continue;
        s = (nls_lb_state_t)e->state;
        if (s == NLS_LB_DONE) {
            if (bytes) *bytes = e->bytes; else free(e->bytes);
            if (len) *len = e->len;
            memset(e, 0, sizeof(*e));
        } else if (s == NLS_LB_FAILED) {
            memset(e, 0, sizeof(*e));
        }
        break;
    }
    pthread_mutex_unlock(&hub->mu);
    return s;
}

void nls_hl_cancel(nls_t *hub, uint64_t k) {
    pthread_mutex_lock(&hub->mu);
    for (size_t i = 0; i < NLS_HL_MAX; i++) {
        hl_t *e = &hub->hl[i];
        if (e->state == NLS_LB_NONE || e->k != k) continue;
        if (e->state == NLS_LB_PENDING && e->taken) {
            e->cancelled = 1;                 /* nls_hl_done drops it        */
        } else {
            free(e->bytes);
            memset(e, 0, sizeof(*e));
        }
        break;
    }
    pthread_mutex_unlock(&hub->mu);
}

int nls_hl_take(nls_t *hub, uint64_t *k) {
    int got = 0;
    pthread_mutex_lock(&hub->mu);
    for (size_t i = 0; i < NLS_HL_MAX; i++)
        if (hub->hl[i].state == NLS_LB_PENDING && !hub->hl[i].taken) {
            hub->hl[i].taken = 1;
            *k = hub->hl[i].k;
            got = 1;
            break;
        }
    pthread_mutex_unlock(&hub->mu);
    return got;
}

int nls_work_pending(nls_t *hub) {
    int any = 0;
    pthread_mutex_lock(&hub->mu);
    for (size_t i = 0; i < NLS_LB_MAX && !any; i++)
        any = hub->lb[i].state == NLS_LB_PENDING && !hub->lb[i].taken;
    for (size_t i = 0; i < NLS_HL_MAX && !any; i++)
        any = hub->hl[i].state == NLS_LB_PENDING && !hub->hl[i].taken;
    pthread_mutex_unlock(&hub->mu);
    return any;
}

void nls_hl_done(nls_t *hub, uint64_t k, uint8_t *bytes, size_t len) {
    int used = 0;
    pthread_mutex_lock(&hub->mu);
    for (size_t i = 0; i < NLS_HL_MAX; i++) {
        hl_t *e = &hub->hl[i];
        if (e->state == NLS_LB_PENDING && e->taken && e->k == k) {
            if (e->cancelled) {
                memset(e, 0, sizeof(*e));     /* nobody wants it any more    */
            } else {
                e->bytes = bytes;
                e->len = len;
                e->state = bytes ? NLS_LB_DONE : NLS_LB_FAILED;
                used = 1;
            }
            break;
        }
    }
    pthread_mutex_unlock(&hub->mu);
    if (!used) free(bytes);
}

/* ── status ──────────────────────────────────────────────────────────── */

const char *nls_state_text(nls_state_t s) {
    switch (s) {
    case NLS_ST_STARTING:        return "starting";
    case NLS_ST_NO_PROOF:        return "no verified assignment yet, retrying";
    case NLS_ST_UPDATE_REQUIRED: return "update required: the chain runs a "
                                        "newer rule set than this program";
    case NLS_ST_EPOCH_DIFFERS:   return "stopped: the chain's epoch length "
                                        "is not the one this program was "
                                        "built for";
    case NLS_ST_ROLE_REFUSED:    return "refused: the chain cannot carry the "
                                        "storage role as proven";
    case NLS_ST_NOT_REGISTERED:  return "not registered";
    case NLS_ST_WAITING:         return "waiting for the next epoch";
    case NLS_ST_ACTIVE:          return "active";
    case NLS_ST_EXITING:         return "exiting";
    case NLS_ST_RELEASED_PREV:   return "released, serving the files of the "
                                        "previous set for one epoch";
    case NLS_ST_RELEASED_OUT:    return "released; the files stay until you "
                                        "remove them";
    case NLS_ST_SKIPPED:         return "skipped, waiting for placement";
    case NLS_ST_STATUS_UNKNOWN:  return "status unknown: a node left the "
                                        "registry row out";
    case NLS_ST_DISK:            return "storage.db cannot be opened";
    case NLS_ST_OTHER_CHAIN:     return "this directory belongs to another "
                                        "chain";
    case NLS_ST_NEWER_DIRECTORY: return "this directory was written by a "
                                        "newer version of this program: "
                                        "update the program";
    case NLS_ST_LOCKED:          return "locked after an attack on the light "
                                        "client";
    case NLS_ST_TRUST_EXPIRED:   return "trusted header older than 48 hours";
    }
    return "?";
}

void nls_status_update(nls_t *hub, const nls_status_t *s) {
    pthread_mutex_lock(&hub->mu);
    hub->st.state = s->state;
    hub->st.h = s->h;
    hub->st.header_height = s->header_height;
    hub->st.boundary = s->boundary;
    hub->st.n_hold = s->n_hold;
    hub->st.n_probe = s->n_probe;
    hub->st.refreshes = s->refreshes;
    hub->st.refresh_failures = s->refresh_failures;
    hub->st.last_refresh_ns = s->last_refresh_ns;
    hub->st.db_failed = s->db_failed;
    memcpy(hub->st.last_refusal, s->last_refusal, sizeof(hub->st.last_refusal));
    hub->st.last_refusal[sizeof(hub->st.last_refusal) - 1] = '\0';
    pthread_mutex_unlock(&hub->mu);
}

void nls_status_set_disk(nls_t *hub, uint32_t on_disk, uint32_t of) {
    pthread_mutex_lock(&hub->mu);
    hub->st.periods_on_disk = on_disk;
    hub->st.periods_of = of;
    pthread_mutex_unlock(&hub->mu);
}

void nls_status_get(nls_t *hub, nls_status_t *out) {
    pthread_mutex_lock(&hub->mu);
    *out = hub->st;
    out->latest_trusted = hub->latest_trusted;
    out->files_paused = hub->cur &&
        nls_boundary_of(hub->latest_trusted, epoch_of(hub->cur)) >
            hub->cur->boundary;
    pthread_mutex_unlock(&hub->mu);
}

/* ── the deletion decision ───────────────────────────────────────────── */

nodus_retain_why_t nls_next_delete(nls_t *hub, const nls_ctx_t *c,
                                   int refresh_verified_this_run,
                                   const uint64_t *on_disk, size_t n_disk,
                                   const uint64_t *busy, size_t n_busy,
                                   const uint8_t me[64], uint64_t *k_out) {
    nodus_retain_in_t in;
    const nodus_sa_ctx_t *sa;
    memset(&in, 0, sizeof(in));
    if (!hub || !c || !c->sa || !me || !k_out) return NODUS_RETAIN_BAD_INPUT;
    sa = c->sa;
    in.refresh_verified = refresh_verified_this_run;
    in.height_unchanged = nls_files_allowed(hub, c);   /* read NOW */
    in.assigned = sa->assigned;
    /* who holds files at the boundary follows the storage rule at that
     * boundary (plan §1.2): the limit of rule_h, the value of chain setting
     * 28, or 3 under the old rule. Never a constant here. */
    in.own_fail_limit = sa->rule_h.fail_limit;
    if (sa->have_set_h) {
        const nodus_sa_set_t *s = &sa->set_h;
        for (size_t i = 0; i < s->n; i++)
            if (memcmp(s->fp[i], me, 64) == 0) {
                in.own_in_set = 1;
                in.own_fail_streak = s->fail_streak[i];
                break;
            }
    }
    in.newest_published = sa->n_seg ? sa->seg[sa->n_seg - 1].k : 0;
    in.hold = sa->hold;
    in.n_hold = sa->n_hold;
    in.on_disk = on_disk;
    in.n_disk = n_disk;
    in.busy = busy;
    in.n_busy = n_busy;
    return nodus_retain_next_delete(&in, k_out);
}
