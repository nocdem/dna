/**
 * Nodus — simulated DHT network (tests only). Contracts: kad_sim.h.
 */

#include "kad_sim.h"

#include "kad/kad_record.h"
#include "crypto/hash/qgp_sha3.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SIM_PORT       4002
#define SIM_STUCK      1000000      /* steps without time moving            */

#define SIM_ASSERT(cond) do {                                               \
    if (!(cond)) {                                                          \
        fprintf(stderr, "FATAL kad_sim %s:%d: %s\n", __func__, __LINE__,    \
                #cond);                                                     \
        abort();                                                            \
    }                                                                       \
} while (0)

typedef enum { NODE_UP = 0, NODE_REFUSES, NODE_GONE } node_state_t;

/** A session, kept at the node that opened it. */
typedef struct {
    bool     used;
    bool     open;
    bool     ended;             /* messages are lost; the opener hears soon */
    uint64_t sid;
    int      target;            /* -1: nobody is at the address             */
    uint32_t target_life;       /* the target's life it was opened in       */
    nodus_key_t pinned;
    uint64_t last_used;
} link_t;

typedef struct {
    kad_sim_t      *sim;
    int             number;
    nodus_key_t     id;
    kad_addr_t      addr;
    node_state_t    state;
    uint32_t        life;       /* counts the starts                        */
    bool            role;
    bool            unreadable;
    kad_sim_mode_t  mode;
    kad_sim_lie_fn  lie;
    void           *lie_ctx;
    uint32_t        setup_ms;

    kad_routing_t  *rt;         /* NULL with ops of the test                */
    kad_lookups_t  *lookups;
    kad_sim_ops_t   ops;

    link_t         *links;
    int             link_count;
    uint64_t        due;
} node_t;

typedef enum { EV_MESSAGE, EV_DIAL, EV_CLOSED, EV_IDLE } event_kind_t;

typedef struct {
    uint64_t      at;
    uint64_t      seq;
    event_kind_t  what;
    uint32_t      life;         /* of the opener: its numbers begin anew    */
    kad_sim_msg_t msg;          /* EV_MESSAGE; opener and sid for all       */
    uint8_t      *data;
} event_t;

struct kad_sim {
    kad_sim_config_t cfg;
    node_t         **nodes;
    int              node_count;
    event_t         *heap;
    size_t           heap_count, heap_cap;
    uint64_t         seq;
    uint64_t         now;
    uint64_t         sent[KAD_SIM_KINDS];
    uint64_t         dials;
    uint64_t         trace;
};

/* Built-in messages. Made without padding: undefined bytes would make the trace
 * differ from run to run. */
typedef struct { uint64_t tx; nodus_key_t target; uint64_t port; } find_t;
typedef struct { nodus_key_t id; uint32_t ip; uint32_t port; } named_t;
typedef struct {
    uint64_t tx;
    uint64_t count;
    named_t  nodes[KAD_SIM_ANSWER_MAX];
} answer_t;
typedef struct { uint64_t tx; } refusal_t;

_Static_assert(sizeof(find_t) == 8 + 64 + 8, "find_t has padding");
_Static_assert(sizeof(named_t) == 64 + 4 + 4, "named_t has padding");
_Static_assert(sizeof(answer_t) == 16 + 72 * KAD_SIM_ANSWER_MAX,
               "answer_t has padding");

static void *grow(void *p, size_t n) {
    void *q = realloc(p, n);
    SIM_ASSERT(q != NULL);
    return q;
}

static node_t *node_at(const kad_sim_t *s, int node) {
    SIM_ASSERT(node >= 0 && node < s->node_count);
    return s->nodes[node];
}

/* ── Queue ───────────────────────────────────────────────────────── */

static bool event_before(const event_t *a, const event_t *b) {
    return a->at != b->at ? a->at < b->at : a->seq < b->seq;
}

static void heap_swap(event_t *a, event_t *b) {
    event_t t = *a;
    *a = *b;
    *b = t;
}

static void push(kad_sim_t *s, event_t ev) {
    if (s->heap_count == s->heap_cap) {
        s->heap_cap = s->heap_cap ? 2 * s->heap_cap : 256;
        s->heap = grow(s->heap, s->heap_cap * sizeof(s->heap[0]));
    }
    ev.seq = s->seq++;
    ev.life = s->nodes[ev.msg.opener]->life;
    size_t i = s->heap_count++;
    s->heap[i] = ev;
    while (i > 0 && event_before(&s->heap[i], &s->heap[(i - 1) / 2])) {
        heap_swap(&s->heap[i], &s->heap[(i - 1) / 2]);
        i = (i - 1) / 2;
    }
}

static event_t pop(kad_sim_t *s) {
    event_t top = s->heap[0];
    s->heap[0] = s->heap[--s->heap_count];
    for (size_t i = 0;;) {
        size_t least = i;
        for (size_t c = 2 * i + 1; c <= 2 * i + 2 && c < s->heap_count; c++)
            if (event_before(&s->heap[c], &s->heap[least]))
                least = c;
        if (least == i)
            break;
        heap_swap(&s->heap[i], &s->heap[least]);
        i = least;
    }
    return top;
}

static void push_link(kad_sim_t *s, event_kind_t what, int opener, uint64_t sid,
                      uint64_t at) {
    event_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.at = at;
    ev.what = what;
    ev.msg.opener = opener;
    ev.msg.sid = sid;
    push(s, ev);
}

static uint64_t latency(const kad_sim_t *s, int a, int b) {
    uint64_t x = (uint64_t)(a < b ? a : b) * 131 + (uint64_t)(a < b ? b : a);
    return s->cfg.latency_ms + (x * 7919) % ((uint64_t)s->cfg.spread_ms + 1);
}

static void trace_bytes(kad_sim_t *s, const void *data, size_t len) {
    const uint8_t *p = data;
    for (size_t i = 0; i < len; i++)            /* FNV-1a                   */
        s->trace = (s->trace ^ p[i]) * 0x100000001b3ull;
}

/* ── Sessions ────────────────────────────────────────────────────── */

static link_t *link_find(const kad_sim_t *s, int opener, uint64_t sid) {
    node_t *n = node_at(s, opener);
    for (int i = 0; i < n->link_count; i++)
        if (n->links[i].used && n->links[i].sid == sid)
            return &n->links[i];
    return NULL;
}

static kad_role_t sim_role(void *ctx, const nodus_key_t *id) {
    const node_t *n = ctx;
    if (n->unreadable)
        return KAD_ROLE_UNREADABLE;
    int i = kad_sim_find(n->sim, id);
    return i >= 0 && n->sim->nodes[i]->role ? KAD_ROLE_YES : KAD_ROLE_NO;
}

static int sim_dial(void *ctx, const kad_contact_t *to, uint64_t sid) {
    node_t *n = ctx;
    kad_sim_t *s = n->sim;
    link_t *l = NULL;

    SIM_ASSERT(n->state == NODE_UP && link_find(s, n->number, sid) == NULL);
    for (int i = 0; i < n->link_count && !l; i++)
        if (!n->links[i].used)
            l = &n->links[i];
    if (!l) {
        n->links = grow(n->links, (size_t)(n->link_count + 1) * sizeof(*l));
        l = &n->links[n->link_count++];
    }
    memset(l, 0, sizeof(*l));
    l->used = true;
    l->sid = sid;
    l->pinned = to->id;
    l->target = -1;
    for (int i = 0; i < s->node_count; i++)
        if (s->nodes[i]->addr.ip == to->addr.ip &&
            s->nodes[i]->addr.port == to->addr.port)
            l->target = i;
    s->dials++;
    if (l->target < 0 && (to->addr.ip >> 24) == (KAD_SIM_BLACKHOLE(0) >> 24))
        return 0;                               /* no outcome, ever         */
    push_link(s, EV_DIAL, n->number, sid,
              s->now + (l->target >= 0 ? s->nodes[l->target]->setup_ms
                                       : s->cfg.setup_ms));
    return 0;
}

static void sim_close(void *ctx, const nodus_key_t *id, uint64_t sid) {
    node_t *n = ctx;
    link_t *l = link_find(n->sim, n->number, sid);
    if (l) {
        SIM_ASSERT(nodus_key_cmp(&l->pinned, id) == 0);
        l->used = false;
    }
}

static int sim_find_node(void *ctx, const nodus_key_t *id, uint64_t sid,
                         uint64_t tx, const nodus_key_t *target) {
    node_t *n = ctx;
    link_t *l = link_find(n->sim, n->number, sid);
    find_t f;

    SIM_ASSERT(!l || nodus_key_cmp(&l->pinned, id) == 0);
    memset(&f, 0, sizeof(f));
    f.tx = tx;
    f.target = *target;
    f.port = n->addr.port;
    return kad_sim_send(n->sim, n->number, n->number, sid, KAD_SIM_FIND, &f,
                        sizeof(f)) ? 0 : -1;
}

bool kad_sim_send(kad_sim_t *s, int from, int opener, uint64_t sid, int kind,
                  const void *data, size_t len) {
    link_t *l = link_find(s, opener, sid);
    event_t ev;

    SIM_ASSERT(kind >= 0 && kind < KAD_SIM_KINDS);
    SIM_ASSERT(node_at(s, from)->state == NODE_UP);
    if (!l || !l->open || (from != opener && from != l->target))
        return false;
    int to = from == opener ? l->target : opener;

    s->sent[kind]++;
    int32_t head[3] = { from, to, kind };
    trace_bytes(s, &s->now, sizeof(s->now));
    trace_bytes(s, head, sizeof(head));
    trace_bytes(s, data, len);
    l->last_used = s->now;
    if (l->ended)
        return true;                            /* sent, and lost           */

    memset(&ev, 0, sizeof(ev));
    ev.at = s->now + latency(s, from, to);
    ev.what = EV_MESSAGE;
    ev.msg.from = from;
    ev.msg.to = to;
    ev.msg.opener = opener;
    ev.msg.sid = sid;
    ev.msg.kind = kind;
    ev.msg.len = len;
    ev.data = grow(NULL, len ? len : 1);
    if (len)
        memcpy(ev.data, data, len);
    push(s, ev);
    return true;
}

/* ── Built-in node logic ─────────────────────────────────────────── */

static void own_message(void *ctx, const kad_sim_msg_t *m, uint64_t now) {
    node_t *n = ctx;
    kad_sim_t *s = n->sim;
    const node_t *from = s->nodes[m->from];

    kad_contact_t nodes[KAD_SIM_ANSWER_MAX];

    if (m->kind == KAD_SIM_FIND) {
        find_t f;
        answer_t a;
        size_t count;

        SIM_ASSERT(m->len == sizeof(f));
        memcpy(&f, m->data, sizeof(f));
        if (n->mode == KAD_SIM_SILENT)
            return;
        kad_routing_on_request(n->rt, &from->id, from->addr.ip,
                               (uint16_t)f.port, now);
        if (n->mode == KAD_SIM_BUSY) {
            refusal_t e = { f.tx };
            kad_sim_send(s, n->number, m->opener, m->sid, KAD_SIM_ERROR, &e,
                         sizeof(e));
            return;
        }
        memset(&a, 0, sizeof(a));
        a.tx = f.tx;
        count = kad_routing_closest(n->rt, &f.target, &from->id, nodes, KAD_K);
        if (n->lie)
            n->lie(n->lie_ctx, s, n->number, m->from, &f.target, nodes,
                   &count);
        SIM_ASSERT(count <= KAD_SIM_ANSWER_MAX);
        a.count = count;
        for (size_t i = 0; i < count; i++) {
            a.nodes[i].id = nodes[i].id;
            a.nodes[i].ip = nodes[i].addr.ip;
            a.nodes[i].port = nodes[i].addr.port;
        }
        kad_sim_send(s, n->number, m->opener, m->sid, KAD_SIM_FIND_ANSWER, &a,
                     sizeof(a));
    } else if (m->kind == KAD_SIM_FIND_ANSWER) {
        answer_t a;
        SIM_ASSERT(m->len == sizeof(a));
        memcpy(&a, m->data, sizeof(a));
        SIM_ASSERT(a.count <= KAD_SIM_ANSWER_MAX);
        for (size_t i = 0; i < a.count; i++) {
            nodes[i].id = a.nodes[i].id;
            nodes[i].addr.ip = a.nodes[i].ip;
            nodes[i].addr.port = (uint16_t)a.nodes[i].port;
        }
        kad_lookup_on_answer(n->lookups, &from->id, m->sid, a.tx, nodes,
                             (size_t)a.count, now);
    } else if (m->kind == KAD_SIM_ERROR) {
        refusal_t e;
        SIM_ASSERT(m->len == sizeof(e));
        memcpy(&e, m->data, sizeof(e));
        kad_lookup_on_error(n->lookups, &from->id, m->sid, e.tx, now);
    }
}

static void own_dialled(void *ctx, const nodus_key_t *id, uint64_t sid, bool ok,
                        uint64_t now) {
    kad_lookup_on_dial(((node_t *)ctx)->lookups, id, sid, ok, now);
}

static void own_closed(void *ctx, const nodus_key_t *id, uint64_t sid,
                       uint64_t now) {
    kad_lookup_on_closed(((node_t *)ctx)->lookups, id, sid, now);
}

static void own_role_list(void *ctx, uint64_t now) {
    kad_lookup_on_role_list(((node_t *)ctx)->lookups, now);
}

static void own_tick(void *ctx, uint64_t now) {
    kad_lookup_tick(((node_t *)ctx)->lookups, now);
}

static uint64_t own_next_due(void *ctx) {
    return kad_lookup_next_due(((node_t *)ctx)->lookups);
}

static void own_free(node_t *n) {
    kad_lookups_free(n->lookups);
    kad_routing_free(n->rt);
    n->lookups = NULL;
    n->rt = NULL;
}

static void own_new(node_t *n) {
    kad_transport_t tp = kad_sim_transport(n->sim, n->number);
    n->rt = kad_routing_new(&n->id, &tp, NULL);
    SIM_ASSERT(n->rt != NULL);
    n->lookups = kad_lookups_new(n->rt, n->sim->cfg.lookups_max);
    SIM_ASSERT(n->lookups != NULL);
}

/* ── Building ────────────────────────────────────────────────────── */

kad_sim_t *kad_sim_new(const kad_sim_config_t *cfg) {
    kad_sim_t *s = calloc(1, sizeof(*s));
    SIM_ASSERT(s != NULL);
    s->cfg = *cfg;
    if (s->cfg.lookups_max == 0)
        s->cfg.lookups_max = 8;
    s->now = 1000;
    s->trace = 0xcbf29ce484222325ull;
    return s;
}

void kad_sim_free(kad_sim_t *s) {
    if (!s)
        return;
    for (int i = 0; i < s->node_count; i++) {
        own_free(s->nodes[i]);
        free(s->nodes[i]->links);
        free(s->nodes[i]);
    }
    for (size_t i = 0; i < s->heap_count; i++)
        free(s->heap[i].data);
    free(s->nodes);
    free(s->heap);
    free(s);
}

int kad_sim_add(kad_sim_t *s) {
    int i = s->node_count;
    uint8_t in[7 + 4 + 4] = "kad-sim";
    node_t *n = calloc(1, sizeof(*n));

    SIM_ASSERT(n != NULL && i < KAD_NODES_MAX);
    for (int b = 0; b < 4; b++) {
        in[7 + b] = (uint8_t)(s->cfg.seed >> (24 - 8 * b));
        in[11 + b] = (uint8_t)((uint32_t)i >> (24 - 8 * b));
    }
    SIM_ASSERT(qgp_sha3_512(in, sizeof(in), n->id.bytes) == 0);
    n->sim = s;
    n->number = i;
    n->addr.ip = ((uint32_t)(80 + i / 250) << 24) |
                 ((uint32_t)(i % 250) << 16) | 1;
    n->addr.port = SIM_PORT;
    n->role = true;
    n->setup_ms = s->cfg.setup_ms;
    n->due = UINT64_MAX;

    s->nodes = grow(s->nodes, (size_t)(i + 1) * sizeof(s->nodes[0]));
    s->nodes[i] = n;
    s->node_count++;

    n->ops.ctx = n;
    n->ops.message = own_message;
    n->ops.dialled = own_dialled;
    n->ops.closed = own_closed;
    n->ops.role_list = own_role_list;
    n->ops.tick = own_tick;
    n->ops.next_due = own_next_due;
    own_new(n);
    return i;
}

int kad_sim_nodes(const kad_sim_t *s) {
    return s->node_count;
}

void kad_sim_set_addr(kad_sim_t *s, int node, uint32_t ip, uint16_t port) {
    node_at(s, node)->addr.ip = ip;
    node_at(s, node)->addr.port = port;
}

void kad_sim_set_ops(kad_sim_t *s, int node, const kad_sim_ops_t *ops) {
    node_t *n = node_at(s, node);
    own_free(n);
    n->ops = *ops;
}

kad_transport_t kad_sim_transport(kad_sim_t *s, int node) {
    kad_transport_t tp;
    tp.ctx = node_at(s, node);
    tp.role = sim_role;
    tp.dial = sim_dial;
    tp.close = sim_close;
    tp.find_node = sim_find_node;
    return tp;
}

/* ── Behaviour ───────────────────────────────────────────────────── */

void kad_sim_set_mode(kad_sim_t *s, int node, kad_sim_mode_t mode) {
    node_at(s, node)->mode = mode;
}

void kad_sim_set_lie(kad_sim_t *s, int node, kad_sim_lie_fn lie, void *ctx) {
    node_at(s, node)->lie = lie;
    node_at(s, node)->lie_ctx = ctx;
}

void kad_sim_set_setup(kad_sim_t *s, int node, uint32_t setup_ms) {
    node_at(s, node)->setup_ms = setup_ms;
}

static void tell_role_list(node_t *n) {
    if (n->state == NODE_UP)
        n->ops.role_list(n->ops.ctx, n->sim->now);
}

void kad_sim_set_role(kad_sim_t *s, int node, bool on) {
    node_at(s, node)->role = on;
    for (int i = 0; i < s->node_count; i++)
        tell_role_list(s->nodes[i]);
}

void kad_sim_set_role_readable(kad_sim_t *s, int node, bool readable) {
    node_at(s, node)->unreadable = !readable;
    if (readable)
        tell_role_list(node_at(s, node));
}

/** The session is over; its opener hears of it after the latency. */
static void link_end(kad_sim_t *s, int opener, link_t *l) {
    if (l->ended)
        return;
    l->ended = true;
    push_link(s, EV_CLOSED, opener, l->sid, s->now + latency(s, opener,
                                                             l->target));
}

void kad_sim_stop(kad_sim_t *s, int node, bool silent) {
    node_t *n = node_at(s, node);

    SIM_ASSERT(n->state == NODE_UP);
    n->state = silent ? NODE_GONE : NODE_REFUSES;
    for (int i = 0; i < n->link_count; i++)
        n->links[i].used = false;
    for (int i = 0; i < s->node_count && !silent; i++) {
        node_t *o = s->nodes[i];
        for (int j = 0; j < o->link_count; j++)
            if (o->links[j].used && o->links[j].open &&
                o->links[j].target == node)
                link_end(s, i, &o->links[j]);
    }
}

void kad_sim_start(kad_sim_t *s, int node) {
    node_t *n = node_at(s, node);

    SIM_ASSERT(n->state != NODE_UP);
    n->state = NODE_UP;
    n->life++;
    if (n->rt) {
        own_free(n);
        own_new(n);
    }
}

bool kad_sim_break(kad_sim_t *s, int opener, int peer) {
    node_t *n = node_at(s, opener);
    for (int i = 0; i < n->link_count; i++) {
        link_t *l = &n->links[i];
        if (l->used && l->open && !l->ended && l->target == peer) {
            link_end(s, opener, l);
            return true;
        }
    }
    return false;
}

/* ── Reading ─────────────────────────────────────────────────────── */

const nodus_key_t *kad_sim_id(const kad_sim_t *s, int node) {
    return &node_at(s, node)->id;
}

kad_contact_t kad_sim_contact(const kad_sim_t *s, int node) {
    kad_contact_t c;
    c.id = node_at(s, node)->id;
    c.addr = node_at(s, node)->addr;
    return c;
}

int kad_sim_find(const kad_sim_t *s, const nodus_key_t *id) {
    for (int i = 0; i < s->node_count; i++)
        if (nodus_key_cmp(&s->nodes[i]->id, id) == 0)
            return i;
    return -1;
}

bool kad_sim_up(const kad_sim_t *s, int node) {
    return node_at(s, node)->state == NODE_UP;
}

kad_routing_t *kad_sim_table(kad_sim_t *s, int node) {
    return node_at(s, node)->rt;
}

kad_lookups_t *kad_sim_engine(kad_sim_t *s, int node) {
    return node_at(s, node)->lookups;
}

uint64_t kad_sim_now(const kad_sim_t *s) {
    return s->now;
}

int kad_sim_closest(const kad_sim_t *s, const nodus_key_t *target, int always,
                    int out[KAD_K]) {
    int count = 0;
    for (int i = 0; i < s->node_count; i++) {
        const node_t *n = s->nodes[i];
        if (i != always &&
            (n->state != NODE_UP || n->mode != KAD_SIM_HONEST || !n->role))
            continue;
        int at = count;
        while (at > 0 && kad_distance_cmp(target, &n->id,
                                          &s->nodes[out[at - 1]]->id) < 0)
            at--;
        if (at == KAD_K)
            continue;
        if (count < KAD_K)
            count++;
        for (int j = count - 1; j > at; j--)
            out[j] = out[j - 1];
        out[at] = i;
    }
    return count;
}

uint64_t kad_sim_sent(const kad_sim_t *s, int kind) {
    SIM_ASSERT(kind >= 0 && kind < KAD_SIM_KINDS);
    return s->sent[kind];
}

uint64_t kad_sim_dials(const kad_sim_t *s) {
    return s->dials;
}

uint64_t kad_sim_trace(const kad_sim_t *s) {
    return s->trace;
}

/* ── Moving time ─────────────────────────────────────────────────── */

static void due_read(node_t *n) {
    n->due = n->state == NODE_UP ? n->ops.next_due(n->ops.ctx) : UINT64_MAX;
}

static void link_opened(kad_sim_t *s, node_t *n, link_t *l) {
    l->open = true;
    l->last_used = s->now;
    if (s->cfg.idle_close_ms)
        push_link(s, EV_IDLE, n->number, l->sid,
                  s->now + s->cfg.idle_close_ms);
}

static void handle(kad_sim_t *s, event_t *ev) {
    node_t *opener = s->nodes[ev->msg.opener];
    link_t *l = link_find(s, ev->msg.opener, ev->msg.sid);
    nodus_key_t id;
    uint64_t sid = ev->msg.sid;

    if (!l || opener->life != ev->life)
        return;                         /* given up or ended meanwhile      */
    id = l->pinned;
    node_t *target = l->target >= 0 ? s->nodes[l->target] : NULL;

    switch (ev->what) {
    case EV_DIAL: {
        if (target && target->state == NODE_GONE)
            return;                     /* hangs                            */
        bool ok = target && target->state == NODE_UP &&
                  nodus_key_cmp(&target->id, &id) == 0 &&
                  sim_role(target, &opener->id) == KAD_ROLE_YES;
        if (ok) {
            l->target_life = target->life;
            link_opened(s, opener, l);
        } else {
            l->used = false;
        }
        opener->ops.dialled(opener->ops.ctx, &id, sid, ok, s->now);
        due_read(opener);
        return;
    }
    case EV_CLOSED:
        l->used = false;
        opener->ops.closed(opener->ops.ctx, &id, sid, s->now);
        due_read(opener);
        return;
    case EV_IDLE:
        if (l->ended)
            return;
        if (s->now - l->last_used >= s->cfg.idle_close_ms)
            link_end(s, ev->msg.opener, l);
        else
            push_link(s, EV_IDLE, ev->msg.opener, sid,
                      l->last_used + s->cfg.idle_close_ms);
        return;
    case EV_MESSAGE: {
        node_t *to = s->nodes[ev->msg.to];
        if (l->ended || to->state != NODE_UP)
            return;
        if (target->life != l->target_life) {
            link_end(s, ev->msg.opener, l);     /* restarted: knows no such */
            return;                             /* session                  */
        }
        ev->msg.data = ev->data;
        to->ops.message(to->ops.ctx, &ev->msg, s->now);
        due_read(to);
        return;
    }
    }
}

/** One step at or before `end`. false: there is none, and now is `end`. */
static bool step(kad_sim_t *s, uint64_t end) {
    uint64_t at = s->heap_count ? s->heap[0].at : UINT64_MAX;
    node_t *due = NULL;

    for (int i = 0; i < s->node_count; i++)
        if (s->nodes[i]->due < at && (!due || s->nodes[i]->due < due->due))
            due = s->nodes[i];
    if (due)
        at = due->due;
    if (at > end) {
        s->now = end;
        return false;
    }
    if (at > s->now)
        s->now = at;
    if (due) {
        due->ops.tick(due->ops.ctx, s->now);
        due_read(due);
    } else {
        event_t ev = pop(s);
        handle(s, &ev);
        free(ev.data);
    }
    return true;
}

static bool run(kad_sim_t *s, const bool *flag, uint64_t ms) {
    uint64_t end = s->now + ms, at = s->now;
    int stuck = 0;

    for (int i = 0; i < s->node_count; i++)
        due_read(s->nodes[i]);
    while (!(flag && *flag)) {
        if (!step(s, end))
            return false;
        stuck = s->now == at ? stuck + 1 : 0;
        at = s->now;
        SIM_ASSERT(stuck < SIM_STUCK);
    }
    return true;
}

void kad_sim_run(kad_sim_t *s, uint64_t ms) {
    run(s, NULL, ms);
}

bool kad_sim_run_flag(kad_sim_t *s, const bool *flag, uint64_t ms) {
    return run(s, flag, ms);
}

/* ── Built-in nodes ──────────────────────────────────────────────── */

void kad_sim_join(kad_sim_t *s, int node, int first) {
    kad_contact_t c = kad_sim_contact(s, first);
    kad_routing_probe(node_at(s, node)->rt, &c, s->now);
}

static void refresh_pump(node_t *n);

static void refresh_done(void *ctx, const kad_lookup_result_t *res) {
    (void)res;
    refresh_pump(ctx);
}

static void refresh_pump(node_t *n) {
    nodus_key_t target;
    int got;

    while (kad_lookup_running(n->lookups) < n->sim->cfg.lookups_max &&
           (got = kad_routing_refresh_next(n->rt, &target)) != 0) {
        SIM_ASSERT(got == 1);
        SIM_ASSERT(kad_lookup_start(n->lookups, &target, true, refresh_done, n,
                                    n->sim->now) != 0);
    }
}

void kad_sim_refresh(kad_sim_t *s, int node) {
    node_t *n = node_at(s, node);
    if (kad_routing_refresh_begin(n->rt, s->now))
        refresh_pump(n);
}

typedef struct {
    bool                done;
    kad_lookup_result_t res;
} lookup_box_t;

static void box_done(void *ctx, const kad_lookup_result_t *res) {
    lookup_box_t *box = ctx;
    box->res = *res;
    box->done = true;
}

kad_lookup_result_t kad_sim_lookup(kad_sim_t *s, int node,
                                   const nodus_key_t *target) {
    lookup_box_t box;
    memset(&box, 0, sizeof(box));
    SIM_ASSERT(kad_lookup_start(node_at(s, node)->lookups, target, false,
                                box_done, &box, s->now) != 0);
    SIM_ASSERT(kad_sim_run_flag(s, &box.done, KAD_LOOKUP_MS));
    return box.res;
}

void kad_sim_converge(kad_sim_t *s, int rounds) {
    for (int i = 1; i < s->node_count; i++) {
        kad_sim_join(s, i, 0);
        kad_sim_run(s, 2000);
    }
    for (int r = 0; r < rounds; r++) {
        for (int i = 0; i < s->node_count; i++)
            if (s->nodes[i]->state == NODE_UP && s->nodes[i]->rt)
                kad_sim_refresh(s, i);
        kad_sim_run(s, KAD_REFRESH_MS);
    }
}
