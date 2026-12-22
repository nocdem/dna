/**
 * Nodus — DHT node lookup
 *
 * Contracts and the governing record: kad_lookup.h.
 */

#include "kad/kad_lookup.h"
#include "kad/kad_record.h"

#include <stdlib.h>
#include <string.h>

#include "crypto/utils/qgp_safe_string.h"   /* unsafe-string poison guard */

typedef enum {
    CAND_HEARD = 0,
    CAND_WAITING,
    CAND_ANSWERED,
    CAND_FAILED
} cand_state_t;

typedef struct {
    nodus_key_t  id;
    kad_addrs_t  named;
    int          tried;         /* so many of them let no session open      */
    cand_state_t state;
    bool         no_session;    /* failed: because no session opened        */
    bool         repeated;      /* waiting: this is the second session      */
    uint64_t     tx;            /* waiting: 0 = the session is being opened */
    uint64_t     deadline;      /* waiting                                  */
    kad_addr_t   proven;        /* port 0 = no session was open yet         */
} cand_t;

typedef struct {
    uint64_t           number;  /* 0 = free                                 */
    nodus_key_t        target;
    bool               refresh;
    bool               ready;   /* complete at its start; ends at next tick */
    bool               lost;    /* a candidate found no place               */
    uint64_t           end;
    kad_lookup_done_fn done;
    void              *ctx;

    cand_t            *cand;    /* KAD_NODES_MAX                            */
    uint16_t          *order;   /* indexes into cand, closest first         */
    int                count;
    int                waiting[KAD_ALPHA];      /* index into cand, or -1   */
    int                asked;
} lookup_t;

struct kad_lookups {
    kad_routing_t *rt;
    int            max;
    uint64_t       last_number;
    cand_t        *cands;
    uint16_t      *orders;
    lookup_t       lookups[KAD_LOOKUPS_MAX];
};

/* ── Candidates ──────────────────────────────────────────────────── */

static cand_t *cand_find(lookup_t *l, const nodus_key_t *id) {
    for (int i = 0; i < l->count; i++)
        if (nodus_key_cmp(&l->cand[i].id, id) == 0)
            return &l->cand[i];
    return NULL;
}

static void cand_add(kad_lookups_t *e, lookup_t *l, const kad_contact_t *node,
                     uint64_t now) {
    if (nodus_key_cmp(&node->id, kad_routing_self(e->rt)) == 0)
        return;

    cand_t *c = cand_find(l, &node->id);
    if (c) {
        if (!kad_addrs_add(&c->named, &node->addr))
            return;
        if (c->state == CAND_FAILED && c->no_session)
            c->state = CAND_HEARD;
        else if (c->state == CAND_WAITING && c->tx == 0)
            kad_routing_connect(e->rt, &c->id, &node->addr, 1, c->deadline,
                                now);
        return;
    }

    if (kad_routing_role(e->rt, &node->id) == KAD_ROLE_NO)
        return;
    if (l->count == KAD_NODES_MAX) {    /* more ids than the role list has  */
        l->lost = true;
        return;
    }
    c = &l->cand[l->count];
    memset(c, 0, sizeof(*c));
    c->id = node->id;
    kad_addrs_add(&c->named, &node->addr);

    int at = l->count;
    while (at > 0 && kad_distance_cmp(&l->target, &c->id,
                                      &l->cand[l->order[at - 1]].id) < 0)
        at--;
    memmove(&l->order[at + 1], &l->order[at],
            (size_t)(l->count - at) * sizeof(l->order[0]));
    l->order[at] = (uint16_t)l->count;
    l->count++;
}

/* ── One request ─────────────────────────────────────────────────── */

/** Bring a waiting candidate forward: open its session, ask it. false: it has
 *  failed. */
static bool cand_go(kad_lookups_t *e, lookup_t *l, cand_t *c, uint64_t now) {
    for (;;) {
        kad_session_t s;

        if (c->proven.port != 0)
            s = kad_routing_connect(e->rt, &c->id, &c->proven, 1,
                                    c->deadline, now);
        else
            s = kad_routing_connect(e->rt, &c->id, &c->named.list[c->tried],
                                    c->named.count - c->tried,
                                    c->deadline, now);
        if (s == KAD_SESSION_DIALING)
            return true;
        if (s == KAD_SESSION_NONE)
            break;

        kad_routing_session(e->rt, &c->id, NULL, &c->proven);
        c->tx = kad_routing_ask(e->rt, &c->id, &l->target, l->number,
                                c->deadline, now);
        if (c->tx != 0)
            return true;
        if (c->repeated)
            break;
        c->repeated = true;
    }
    c->state = CAND_FAILED;
    c->no_session = true;
    c->tried = c->named.count;
    return false;
}

/** Look after a waiting candidate. false: it is waiting no longer. */
static bool cand_check(kad_lookups_t *e, lookup_t *l, cand_t *c,
                       uint64_t now) {
    if (c->state != CAND_WAITING)
        return false;

    kad_role_t role = kad_routing_role(e->rt, &c->id);
    bool broke = c->tx != 0 && now < c->deadline &&
                 !kad_routing_asked(e->rt, c->tx);
    if (role == KAD_ROLE_NO || (broke && c->repeated)) {
        c->state = CAND_FAILED;
        c->no_session = false;
        return false;
    }
    if (broke) {
        c->tx = 0;
        c->repeated = true;
    }
    if (c->tx == 0 && role != KAD_ROLE_YES) {
        c->state = CAND_HEARD;      /* not its failure: chosen again later  */
        return false;
    }
    if (now >= c->deadline) {
        c->state = CAND_FAILED;
        c->no_session = c->tx == 0;
        c->tried = c->named.count;
        return false;
    }
    if (c->tx != 0)
        return true;
    if (broke)
        return cand_go(e, l, c, now);

    switch (kad_routing_session(e->rt, &c->id, NULL, NULL)) {
    case KAD_SESSION_DIALING:
        return true;
    case KAD_SESSION_OPEN:
        return cand_go(e, l, c, now);
    default:
        c->state = CAND_FAILED;
        c->no_session = true;
        c->tried = c->named.count;
        return false;
    }
}

/* ── One lookup ──────────────────────────────────────────────────── */

static void release(kad_lookups_t *e, lookup_t *l) {
    kad_routing_disown(e->rt, l->number);
    l->number = 0;
}

static void closest_add(kad_lookup_result_t *res, const nodus_key_t *id,
                        const kad_addr_t *addr) {
    if (res->count < KAD_K) {
        res->closest[res->count].id = *id;
        res->closest[res->count].addr = *addr;
        res->count++;
    }
}

/** End a lookup and tell its owner. l is free, or used again, afterwards. */
static void finish(kad_lookups_t *e, lookup_t *l, kad_outcome_t outcome,
                   uint64_t now) {
    static const kad_addr_t none = { 0, 0 };
    const nodus_key_t *self = kad_routing_self(e->rt);
    kad_lookup_done_fn done = l->done;
    void *ctx = l->ctx;
    kad_lookup_result_t res;

    memset(&res, 0, sizeof(res));
    res.lookup = l->number;
    res.target = l->target;
    res.outcome = outcome;
    res.self_at = -1;
    res.asked = l->asked;
    bool self_placed = false;
    for (int i = 0; i < l->count; i++) {
        const cand_t *c = &l->cand[l->order[i]];
        if (c->state == CAND_FAILED)
            res.failed++;
        if (c->state != CAND_ANSWERED)
            continue;
        res.answered++;
        if (outcome != KAD_LOOKUP_COMPLETE)
            continue;
        if (!self_placed && kad_distance_cmp(&l->target, self, &c->id) < 0) {
            self_placed = true;
            if (res.count < KAD_K)
                res.self_at = res.count;
            closest_add(&res, self, &none);
        }
        closest_add(&res, &c->id, &c->proven);
    }
    if (outcome == KAD_LOOKUP_COMPLETE) {
        if (!self_placed && res.count < KAD_K) {
            res.self_at = res.count;
            closest_add(&res, self, &none);
        }
        if (!l->refresh)
            kad_routing_note_lookup(e->rt, &l->target, now);
    }

    release(e, l);
    if (done)
        done(ctx, &res);
}

/** Do everything that can be done for one lookup now. starting: it may not end
 *  inside this call. */
static void lookup_step(kad_lookups_t *e, lookup_t *l, bool starting,
                        uint64_t now) {
    if (now >= l->end) {
        finish(e, l, KAD_LOOKUP_CUT, now);
        return;
    }
    l->ready = false;       /* what made it so may have changed since */

    int waiting = 0;
    for (int i = 0; i < KAD_ALPHA; i++) {
        if (l->waiting[i] >= 0 &&
            !cand_check(e, l, &l->cand[l->waiting[i]], now))
            l->waiting[i] = -1;
        if (l->waiting[i] >= 0)
            waiting++;
    }

    for (;;) {
        int near = 0, near_answered = 0, heard = -1;
        /* This node's own id stands for the list: an empty table must not end
         * the lookup as "nobody else is there" when nobody could be judged. */
        bool unreadable = kad_routing_role(e->rt, kad_routing_self(e->rt)) ==
                          KAD_ROLE_UNREADABLE;

        for (int i = 0; i < l->count && (near < KAD_K || heard < 0); i++) {
            cand_t *c = &l->cand[l->order[i]];
            if (c->state == CAND_FAILED)
                continue;
            if (c->state == CAND_ANSWERED && near < KAD_K) {
                kad_role_t role = kad_routing_role(e->rt, &c->id);
                if (role == KAD_ROLE_NO) {
                    c->state = CAND_FAILED;
                    c->no_session = false;
                    continue;
                }
                if (role != KAD_ROLE_YES)
                    unreadable = true;
                near_answered++;
            }
            if (near < KAD_K)
                near++;
            if (heard < 0 && c->state == CAND_HEARD)
                heard = l->order[i];
        }

        bool converged = near == KAD_K && near_answered == KAD_K;
        if (waiting == 0 && !unreadable && !l->lost &&
            (converged || heard < 0)) {
            if (starting)
                l->ready = true;
            else
                finish(e, l, KAD_LOOKUP_COMPLETE, now);
            return;
        }
        if (converged || heard < 0 || waiting == KAD_ALPHA)
            return;

        cand_t *c = &l->cand[heard];
        kad_role_t role = kad_routing_role(e->rt, &c->id);
        if (role == KAD_ROLE_UNREADABLE)
            return;                         /* asked again at the next event */
        if (role == KAD_ROLE_NO) {
            c->state = CAND_FAILED;
            c->no_session = false;
            continue;
        }
        c->state = CAND_WAITING;
        c->no_session = false;
        c->repeated = false;
        c->tx = 0;
        c->deadline = now + KAD_REQUEST_MS;
        l->asked++;
        if (!cand_go(e, l, c, now))
            continue;
        for (int i = 0; i < KAD_ALPHA; i++) {
            if (l->waiting[i] < 0) {
                l->waiting[i] = heard;
                break;
            }
        }
        waiting++;
    }
}

static void step_all(kad_lookups_t *e, uint64_t now) {
    for (int i = 0; i < e->max; i++)
        if (e->lookups[i].number != 0)
            lookup_step(e, &e->lookups[i], false, now);
}

/* ── Engine ──────────────────────────────────────────────────────── */

kad_lookups_t *kad_lookups_new(kad_routing_t *rt, int max) {
    if (!rt || max < 1 || max > KAD_LOOKUPS_MAX)
        return NULL;
    kad_lookups_t *e = calloc(1, sizeof(*e));
    if (!e)
        return NULL;
    size_t places = (size_t)max * KAD_NODES_MAX;
    e->rt = rt;
    e->max = max;
    e->cands = calloc(places, sizeof(e->cands[0]));
    e->orders = calloc(places, sizeof(e->orders[0]));
    if (!e->cands || !e->orders) {
        kad_lookups_free(e);
        return NULL;
    }
    for (int i = 0; i < max; i++) {
        e->lookups[i].cand = e->cands + (size_t)i * KAD_NODES_MAX;
        e->lookups[i].order = e->orders + (size_t)i * KAD_NODES_MAX;
    }
    return e;
}

void kad_lookups_free(kad_lookups_t *e) {
    if (!e)
        return;
    for (int i = 0; i < e->max; i++)
        if (e->lookups[i].number != 0)
            release(e, &e->lookups[i]);
    free(e->cands);
    free(e->orders);
    free(e);
}

uint64_t kad_lookup_start(kad_lookups_t *e, const nodus_key_t *target,
                          bool refresh, kad_lookup_done_fn done, void *ctx,
                          uint64_t now) {
    kad_contact_t seeds[KAD_K];
    lookup_t *l = NULL;

    for (int i = 0; i < e->max && !l; i++)
        if (e->lookups[i].number == 0)
            l = &e->lookups[i];
    if (!l)
        return 0;

    uint64_t number = ++e->last_number;
    l->number = number;
    l->target = *target;
    l->refresh = refresh;
    l->ready = false;
    l->lost = false;
    l->end = now + KAD_LOOKUP_MS;
    l->done = done;
    l->ctx = ctx;
    l->count = 0;
    l->asked = 0;
    for (int i = 0; i < KAD_ALPHA; i++)
        l->waiting[i] = -1;

    size_t n = kad_routing_closest(e->rt, target, NULL, seeds, KAD_K);
    for (size_t i = 0; i < n; i++)
        cand_add(e, l, &seeds[i], now);
    lookup_step(e, l, true, now);
    return number;
}

void kad_lookup_cancel(kad_lookups_t *e, uint64_t lookup) {
    if (lookup == 0)
        return;
    for (int i = 0; i < e->max; i++)
        if (e->lookups[i].number == lookup)
            release(e, &e->lookups[i]);
}

int kad_lookup_running(const kad_lookups_t *e) {
    int n = 0;
    for (int i = 0; i < e->max; i++)
        if (e->lookups[i].number != 0)
            n++;
    return n;
}

/* ── Events ──────────────────────────────────────────────────────── */

void kad_lookup_tick(kad_lookups_t *e, uint64_t now) {
    kad_routing_expire(e->rt, now);
    step_all(e, now);
}

void kad_lookup_on_dial(kad_lookups_t *e, const nodus_key_t *id, uint64_t sid,
                        bool ok, uint64_t now) {
    kad_lookup_tick(e, now);
    kad_routing_on_dial(e->rt, id, sid, ok, now);
    step_all(e, now);
}

void kad_lookup_on_closed(kad_lookups_t *e, const nodus_key_t *id,
                          uint64_t sid, uint64_t now) {
    kad_lookup_tick(e, now);
    kad_routing_on_closed(e->rt, id, sid, now);
    step_all(e, now);
}

/** The waiting candidate of the lookup `owner` that was asked with tx. */
static cand_t *asked_with(kad_lookups_t *e, uint64_t owner, uint64_t tx,
                          lookup_t **l_out) {
    for (int i = 0; owner != 0 && i < e->max; i++) {
        lookup_t *l = &e->lookups[i];
        if (l->number != owner)
            continue;
        for (int j = 0; j < KAD_ALPHA; j++) {
            if (l->waiting[j] >= 0 && l->cand[l->waiting[j]].tx == tx) {
                *l_out = l;
                return &l->cand[l->waiting[j]];
            }
        }
    }
    return NULL;
}

int kad_lookup_on_answer(kad_lookups_t *e, const nodus_key_t *from,
                         uint64_t sid, uint64_t tx,
                         const kad_contact_t *nodes, size_t count,
                         uint64_t now) {
    kad_contact_t kept[KAD_K];
    uint64_t owner = 0;
    lookup_t *l = NULL;

    bool valid = count <= KAD_K;
    for (size_t i = 0; valid && i < count; i++)
        for (size_t j = i + 1; j < count; j++)
            if (nodus_key_cmp(&nodes[i].id, &nodes[j].id) == 0)
                valid = false;
    if (!valid) {
        kad_lookup_on_error(e, from, sid, tx, now);
        return -1;
    }

    kad_lookup_tick(e, now);
    if (!kad_routing_on_reply(e->rt, from, sid, tx, true, now, &owner))
        return 0;
    cand_t *c = asked_with(e, owner, tx, &l);
    if (c) {
        c->state = CAND_ANSWERED;
        if (count > 0)
            memcpy(kept, nodes, count * sizeof(kept[0]));
        count = kad_answer_filter(kept, count);
        for (size_t i = 0; i < count; i++)
            cand_add(e, l, &kept[i], now);
    }
    step_all(e, now);
    return 0;
}

void kad_lookup_on_error(kad_lookups_t *e, const nodus_key_t *from,
                         uint64_t sid, uint64_t tx, uint64_t now) {
    uint64_t owner = 0;
    lookup_t *l = NULL;

    kad_lookup_tick(e, now);
    if (!kad_routing_on_reply(e->rt, from, sid, tx, false, now, &owner))
        return;
    cand_t *c = asked_with(e, owner, tx, &l);
    if (c) {
        c->state = CAND_FAILED;
        c->no_session = false;
    }
    step_all(e, now);
}

void kad_lookup_on_role_list(kad_lookups_t *e, uint64_t now) {
    kad_lookup_tick(e, now);
    kad_routing_role_list_changed(e->rt, now);
    step_all(e, now);
}

uint64_t kad_lookup_next_due(const kad_lookups_t *e) {
    uint64_t due = kad_routing_next_due(e->rt);

    for (int i = 0; i < e->max; i++) {
        const lookup_t *l = &e->lookups[i];
        if (l->number == 0)
            continue;
        if (l->ready)
            return 0;
        if (l->end < due)
            due = l->end;
        for (int j = 0; j < KAD_ALPHA; j++)
            if (l->waiting[j] >= 0 &&
                l->cand[l->waiting[j]].deadline < due)
                due = l->cand[l->waiting[j]].deadline;
    }
    return due;
}
