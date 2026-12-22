/**
 * Nodus — DHT routing table
 *
 * Contracts, choices and the governing record: kad_routing.h.
 */

#include "kad/kad_routing.h"
#include "kad/kad_record.h"

#include "crypto/hash/qgp_sha3.h"

#include <stdlib.h>
#include <string.h>

#include "crypto/utils/qgp_safe_string.h"   /* unsafe-string poison guard */

#define REFRESH_TAG      "nodus.dht.refresh"
#define REFRESH_TAG_LEN  17                 /* the literal's NUL is not hashed */

_Static_assert(sizeof(REFRESH_TAG) - 1 == REFRESH_TAG_LEN,
               "REFRESH_TAG_LEN does not match the tag");
_Static_assert(KAD_BUCKETS == NODUS_KEYSPACE_BITS, "one bucket per id bit");

typedef struct {
    bool          used;
    bool          contact;      /* in the table                             */
    bool          probe;        /* ask one find-node when the dial succeeds */
    bool          redialled;    /* no answer yet since the last redial      */
    nodus_key_t   id;
    int           bucket;
    kad_session_t session;
    uint64_t      sid;
    kad_addr_t    addr;         /* being dialled, or proven                 */
    kad_addrs_t   named;        /* candidate only: its addresses ...        */
    int           tried;        /* ... of which this many have failed       */
    uint64_t      dial_end;     /* the present dial is given up             */
    uint64_t      window_end;   /* the time all its addresses share         */
    uint64_t      redial_at;
    int           timeouts;     /* in a row                                 */
} peer_t;

typedef struct {
    uint64_t    tx;
    uint64_t    owner;          /* lookup; 0 = a probe, or its lookup ended */
    uint64_t    deadline;
    uint64_t    sid;
    nodus_key_t id;
} request_t;

struct kad_routing {
    nodus_key_t          self;
    kad_transport_t      tp;
    kad_routing_events_t ev;
    uint64_t             last_number;

    peer_t               peers[KAD_NODES_MAX];
    int                  peers_hi;          /* no used entry from here on   */
    request_t            reqs[KAD_REQUESTS_MAX];
    int                  req_count;         /* dense                        */

    nodus_key_t          before[KAD_NODES_MAX];     /* kad_entered_t.before */

    bool                 round_begun;
    uint64_t             round_at;
    uint64_t             round;             /* n of the present round       */
    uint64_t             round_next;        /* n of the next one            */
    bool                 own_pending;
    bool                 pending[KAD_BUCKETS];
    int                  pending_from;      /* none pending below           */
    bool                 looked[KAD_BUCKETS];
    uint64_t             looked_at[KAD_BUCKETS];
};

/* ── Addresses ───────────────────────────────────────────────────── */

static bool addr_eq(const kad_addr_t *a, const kad_addr_t *b) {
    return a->ip == b->ip && a->port == b->port;
}

bool kad_addrs_add(kad_addrs_t *addrs, const kad_addr_t *addr) {
    if (addr->ip == 0 || addr->port == 0)
        return false;
    for (int i = 0; i < addrs->count; i++)
        if (addr_eq(&addrs->list[i], addr))
            return false;
    if (addrs->count >= KAD_ADDRS_MAX)
        return false;
    addrs->list[addrs->count++] = *addr;
    return true;
}

bool kad_addr_group(uint32_t ip, uint32_t *group_out) {
    static const uint8_t by_8_bits[] = { 12, 17, 19, 38, 48, 56, 73, 53 };
    uint8_t first = (uint8_t)(ip >> 24);

    if (first == 127 || first == 10 ||
        (ip & 0xfff00000u) == 0xac100000u ||        /* 172.16.0.0/12        */
        (ip & 0xffff0000u) == 0xc0a80000u)          /* 192.168.0.0/16       */
        return false;

    *group_out = ip & 0xffff0000u;
    for (size_t i = 0; i < sizeof(by_8_bits); i++)
        if (first == by_8_bits[i])
            *group_out = ip & 0xff000000u;
    return true;
}

size_t kad_answer_filter(kad_contact_t *nodes, size_t count) {
    size_t kept = 0;
    uint32_t group, other;

    /* Marked first, moved afterwards: a group is counted over the whole
     * answer. A marked node gets port 0, which no candidate can have. */
    for (size_t i = 0; i < count; i++) {
        size_t same = 0;
        if (!kad_addr_group(nodes[i].addr.ip, &group))
            continue;
        for (size_t j = 0; j < count; j++)
            if (kad_addr_group(nodes[j].addr.ip, &other) && other == group)
                same++;
        if (same > KAD_GROUP_TABLE_MAX)
            nodes[i].addr.port = 0;
    }
    for (size_t i = 0; i < count; i++)
        if (nodes[i].addr.port != 0)
            nodes[kept++] = nodes[i];
    return kept;
}

/* ── Peers and requests ──────────────────────────────────────────── */

static peer_t *peer_find(const kad_routing_t *rt, const nodus_key_t *id) {
    for (int i = 0; i < rt->peers_hi; i++)
        if (rt->peers[i].used && nodus_key_cmp(&rt->peers[i].id, id) == 0)
            return (peer_t *)&rt->peers[i];
    return NULL;
}

static void requests_drop(kad_routing_t *rt, const nodus_key_t *id) {
    for (int i = 0; i < rt->req_count; ) {
        if (nodus_key_cmp(&rt->reqs[i].id, id) == 0)
            rt->reqs[i] = rt->reqs[--rt->req_count];
        else
            i++;
    }
}

static bool requests_any(const kad_routing_t *rt, const nodus_key_t *id) {
    for (int i = 0; i < rt->req_count; i++)
        if (nodus_key_cmp(&rt->reqs[i].id, id) == 0)
            return true;
    return false;
}

/** Forget an id: contact, candidate, dial and requests. */
static void peer_remove(kad_routing_t *rt, peer_t *p) {
    requests_drop(rt, &p->id);
    if (p->session != KAD_SESSION_NONE)
        rt->tp.close(rt->tp.ctx, &p->id, p->sid);
    p->used = false;
    while (rt->peers_hi > 0 && !rt->peers[rt->peers_hi - 1].used)
        rt->peers_hi--;
}

static peer_t *peer_new(kad_routing_t *rt, const nodus_key_t *id) {
    int slot = -1;

    for (int pass = 0; pass < 2 && slot < 0; pass++) {
        for (int i = 0; i < KAD_NODES_MAX && slot < 0; i++)
            if (!rt->peers[i].used)
                slot = i;
        /* Full: some of them have left the role list since. */
        for (int i = 0; i < rt->peers_hi && slot < 0 && pass == 0; i++)
            if (rt->peers[i].used &&
                kad_routing_role(rt, &rt->peers[i].id) == KAD_ROLE_NO)
                peer_remove(rt, &rt->peers[i]);
    }
    if (slot < 0)
        return NULL;

    peer_t *p = &rt->peers[slot];
    memset(p, 0, sizeof(*p));
    p->used = true;
    p->id = *id;
    p->bucket = kad_routing_bucket(rt, id);
    if (slot >= rt->peers_hi)
        rt->peers_hi = slot + 1;
    return p;
}

/** Is there room for the id in its bucket and for its address in its group. */
static bool table_has_room(const kad_routing_t *rt, int bucket, uint32_t ip) {
    int in_bucket = 0, group_table = 0, group_bucket = 0;
    uint32_t group = 0, other;
    bool limited = kad_addr_group(ip, &group);

    for (int i = 0; i < rt->peers_hi; i++) {
        const peer_t *p = &rt->peers[i];
        if (!p->used || !p->contact)
            continue;
        if (p->bucket == bucket)
            in_bucket++;
        if (limited && kad_addr_group(p->addr.ip, &other) && other == group) {
            group_table++;
            if (p->bucket == bucket)
                group_bucket++;
        }
    }
    return in_bucket < KAD_K && group_table < KAD_GROUP_TABLE_MAX &&
           group_bucket < KAD_GROUP_BUCKET_MAX;
}

/** The peer answered a find-node on its open session: into the table. */
static void table_enter(kad_routing_t *rt, peer_t *p) {
    kad_entered_t ev;

    if (p->contact || !table_has_room(rt, p->bucket, p->addr.ip))
        return;
    ev.before = rt->before;
    ev.before_count = 0;
    for (int i = 0; i < rt->peers_hi; i++)
        if (rt->peers[i].used && rt->peers[i].contact)
            rt->before[ev.before_count++] = rt->peers[i].id;
    ev.contact.id = p->id;
    ev.contact.addr = p->addr;
    p->contact = true;
    if (rt->ev.entered)
        rt->ev.entered(rt->ev.ctx, &ev);    /* last: it may change the table */
}

/* ── Dialling ────────────────────────────────────────────────────── */

/** Give the present address its equal share of the time left, but never more
 *  than it already had. */
static void dial_share(peer_t *p, uint64_t now) {
    uint64_t left = p->window_end > now ? p->window_end - now : 0;
    uint64_t end = now + left / (uint64_t)(p->named.count - p->tried);
    if (end < p->dial_end)
        p->dial_end = end;
}

static bool dial_start(kad_routing_t *rt, peer_t *p, const kad_addr_t *addr) {
    kad_contact_t to;

    p->addr = *addr;
    p->sid = kad_routing_next_number(rt);
    p->session = KAD_SESSION_DIALING;
    to.id = p->id;
    to.addr = *addr;
    if (rt->tp.dial(rt->tp.ctx, &to, p->sid) == 0)
        return true;
    p->session = KAD_SESSION_NONE;
    return false;
}

/** Dial the next address of a candidate. false: none is left; it is removed. */
static bool dial_next(kad_routing_t *rt, peer_t *p, uint64_t now) {
    for (; p->tried < p->named.count; p->tried++) {
        p->dial_end = UINT64_MAX;
        dial_share(p, now);
        if (dial_start(rt, p, &p->named.list[p->tried]))
            return true;
    }
    peer_remove(rt, p);
    return false;
}

/** The one redial of a contact whose session is gone. false: it is removed. */
static bool redial(kad_routing_t *rt, peer_t *p, uint64_t now) {
    kad_addr_t proven = p->addr;

    p->redialled = true;
    p->redial_at = now;
    p->dial_end = now + KAD_REQUEST_MS;
    if (dial_start(rt, p, &proven))
        return true;
    peer_remove(rt, p);
    return false;
}

/** The present dial failed or ran out of time. */
static void dial_failed(kad_routing_t *rt, peer_t *p, uint64_t now) {
    p->session = KAD_SESSION_NONE;
    if (p->contact) {
        peer_remove(rt, p);
    } else {
        p->tried++;
        dial_next(rt, p, now);
    }
}

static void session_ended(kad_routing_t *rt, peer_t *p, uint64_t now) {
    requests_drop(rt, &p->id);
    p->session = KAD_SESSION_NONE;
    if (!p->contact) {
        peer_remove(rt, p);
        return;
    }
    if (p->redialled && now - p->redial_at < KAD_REQUEST_MS) {
        peer_remove(rt, p);
        return;
    }
    switch (kad_routing_role(rt, &p->id)) {
    case KAD_ROLE_YES:
        redial(rt, p, now);
        break;
    case KAD_ROLE_NO:
        peer_remove(rt, p);
        break;
    default:        /* redialled when the list can be read, or on next use */
        break;
    }
}

static uint64_t ask(kad_routing_t *rt, peer_t *p, const nodus_key_t *target,
                    uint64_t owner, uint64_t deadline, uint64_t now) {
    if (rt->req_count == KAD_REQUESTS_MAX) {
        int oldest = -1;
        for (int i = 0; i < rt->req_count; i++)
            if (rt->reqs[i].owner == 0 &&
                (oldest < 0 || rt->reqs[i].deadline < rt->reqs[oldest].deadline))
                oldest = i;
        if (oldest < 0)
            return 0;
        rt->reqs[oldest] = rt->reqs[--rt->req_count];
    }

    uint64_t tx = kad_routing_next_number(rt);
    if (rt->tp.find_node(rt->tp.ctx, &p->id, p->sid, tx, target) != 0) {
        session_ended(rt, p, now);
        return 0;
    }
    request_t *r = &rt->reqs[rt->req_count++];
    r->tx = tx;
    r->owner = owner;
    r->deadline = deadline;
    r->sid = p->sid;
    r->id = p->id;
    return tx;
}

/** The find-node a node is admitted with: it is asked for its own id. */
static void probe_ask(kad_routing_t *rt, peer_t *p, uint64_t now) {
    nodus_key_t id = p->id;
    p->probe = false;
    if (!requests_any(rt, &id))
        ask(rt, p, &id, 0, now + KAD_REQUEST_MS, now);
}

static void timed_out(kad_routing_t *rt, peer_t *p) {
    if (++p->timeouts < KAD_TIMEOUTS_MAX)
        return;
    if (p->contact && p->session != KAD_SESSION_OPEN) {
        peer_remove(rt, p);
    } else {
        p->contact = false;     /* no longer in the table; the session stays */
        p->timeouts = 0;
    }
}

/* ── Table ───────────────────────────────────────────────────────── */

bool kad_transfer_due(const nodus_key_t *self,
                      const nodus_key_t *before, size_t before_count,
                      const nodus_key_t *newcomer, const nodus_key_t *key) {
    int closer = kad_distance_cmp(key, self, newcomer) < 0 ? 1 : 0;

    for (size_t i = 0; i < before_count; i++) {
        if (kad_distance_cmp(key, &before[i], self) < 0)
            return false;
        if (kad_distance_cmp(key, &before[i], newcomer) < 0)
            closer++;
    }
    return closer < KAD_K;
}

kad_routing_t *kad_routing_new(const nodus_key_t *self,
                               const kad_transport_t *transport,
                               const kad_routing_events_t *events) {
    if (!self || !transport || !transport->role || !transport->dial ||
        !transport->close || !transport->find_node)
        return NULL;
    kad_routing_t *rt = calloc(1, sizeof(*rt));
    if (!rt)
        return NULL;
    rt->self = *self;
    rt->tp = *transport;
    if (events)
        rt->ev = *events;
    return rt;
}

void kad_routing_free(kad_routing_t *rt) {
    free(rt);
}

const nodus_key_t *kad_routing_self(const kad_routing_t *rt) {
    return &rt->self;
}

kad_role_t kad_routing_role(const kad_routing_t *rt, const nodus_key_t *id) {
    return rt->tp.role(rt->tp.ctx, id);
}

int kad_routing_bucket(const kad_routing_t *rt, const nodus_key_t *id) {
    int shared = kad_shared_prefix_len(&rt->self, id);
    return shared < KAD_BUCKETS ? shared : -1;
}

size_t kad_routing_count(const kad_routing_t *rt) {
    size_t n = 0;
    for (int i = 0; i < rt->peers_hi; i++)
        if (rt->peers[i].used && rt->peers[i].contact)
            n++;
    return n;
}

size_t kad_routing_bucket_count(const kad_routing_t *rt, int bucket) {
    size_t n = 0;
    for (int i = 0; i < rt->peers_hi; i++)
        if (rt->peers[i].used && rt->peers[i].contact &&
            rt->peers[i].bucket == bucket)
            n++;
    return n;
}

bool kad_routing_has(const kad_routing_t *rt, const nodus_key_t *id) {
    const peer_t *p = peer_find(rt, id);
    return p && p->contact;
}

size_t kad_routing_closest(const kad_routing_t *rt, const nodus_key_t *target,
                           const nodus_key_t *without,
                           kad_contact_t *out, size_t cap) {
    size_t n = 0;

    for (int i = 0; i < rt->peers_hi; i++) {
        const peer_t *p = &rt->peers[i];
        if (!p->used || !p->contact)
            continue;
        if (without && nodus_key_cmp(&p->id, without) == 0)
            continue;
        size_t at = n;
        while (at > 0 && kad_distance_cmp(target, &p->id, &out[at - 1].id) < 0)
            at--;
        if (at >= cap || kad_routing_role(rt, &p->id) == KAD_ROLE_NO)
            continue;
        if (n < cap)
            n++;
        memmove(&out[at + 1], &out[at], (n - 1 - at) * sizeof(out[0]));
        out[at].id = p->id;
        out[at].addr = p->addr;
    }
    return n;
}

/* ── Learning of a node ──────────────────────────────────────────── */

void kad_routing_probe(kad_routing_t *rt, const kad_contact_t *node,
                       uint64_t now) {
    int bucket = kad_routing_bucket(rt, &node->id);

    if (bucket < 0 || kad_routing_has(rt, &node->id) ||
        !table_has_room(rt, bucket, node->addr.ip))
        return;
    kad_session_t s = kad_routing_connect(rt, &node->id, &node->addr, 1,
                                          now + KAD_REQUEST_MS, now);
    peer_t *p = s == KAD_SESSION_NONE ? NULL : peer_find(rt, &node->id);
    if (!p)
        return;
    if (s == KAD_SESSION_OPEN)
        probe_ask(rt, p, now);
    else
        p->probe = true;
}

void kad_routing_on_request(kad_routing_t *rt, const nodus_key_t *from,
                            uint32_t source_ip, uint16_t listen_port,
                            uint64_t now) {
    kad_contact_t node;
    node.id = *from;
    node.addr.ip = source_ip;
    node.addr.port = listen_port;
    kad_routing_probe(rt, &node, now);
}

/* ── Sessions this node opens ────────────────────────────────────── */

kad_session_t kad_routing_session(const kad_routing_t *rt,
                                  const nodus_key_t *id,
                                  uint64_t *sid_out, kad_addr_t *addr_out) {
    const peer_t *p = peer_find(rt, id);
    if (!p)
        return KAD_SESSION_NONE;
    if (p->session == KAD_SESSION_OPEN) {
        if (sid_out)
            *sid_out = p->sid;
        if (addr_out)
            *addr_out = p->addr;
    }
    return p->session;
}

kad_session_t kad_routing_connect(kad_routing_t *rt, const nodus_key_t *id,
                                  const kad_addr_t *addrs, int addr_count,
                                  uint64_t until, uint64_t now) {
    if (kad_routing_bucket(rt, id) < 0)
        return KAD_SESSION_NONE;

    peer_t *p = peer_find(rt, id);
    kad_role_t role = kad_routing_role(rt, id);
    if (role != KAD_ROLE_YES) {
        if (p && role == KAD_ROLE_NO)
            peer_remove(rt, p);
        return KAD_SESSION_NONE;
    }
    if (p && p->session == KAD_SESSION_OPEN)
        return KAD_SESSION_OPEN;
    if (p && p->contact) {
        if (p->session == KAD_SESSION_NONE && !redial(rt, p, now))
            return KAD_SESSION_NONE;
        return KAD_SESSION_DIALING;
    }

    bool dialing = p != NULL;               /* a candidate exists only then */
    if (!p && !(p = peer_new(rt, id)))
        return KAD_SESSION_NONE;
    for (int i = 0; i < addr_count; i++)
        kad_addrs_add(&p->named, &addrs[i]);
    if (until > p->window_end)
        p->window_end = until;
    if (dialing) {
        dial_share(p, now);
        return KAD_SESSION_DIALING;
    }
    return dial_next(rt, p, now) ? KAD_SESSION_DIALING : KAD_SESSION_NONE;
}

uint64_t kad_routing_next_number(kad_routing_t *rt) {
    return ++rt->last_number;
}

uint64_t kad_routing_ask(kad_routing_t *rt, const nodus_key_t *id,
                         const nodus_key_t *target, uint64_t owner,
                         uint64_t deadline, uint64_t now) {
    peer_t *p = peer_find(rt, id);
    if (!p || p->session != KAD_SESSION_OPEN)
        return 0;
    return ask(rt, p, target, owner, deadline, now);
}

bool kad_routing_asked(const kad_routing_t *rt, uint64_t tx) {
    for (int i = 0; i < rt->req_count; i++)
        if (rt->reqs[i].tx == tx)
            return true;
    return false;
}

void kad_routing_disown(kad_routing_t *rt, uint64_t owner) {
    for (int i = 0; i < rt->req_count; i++)
        if (rt->reqs[i].owner == owner)
            rt->reqs[i].owner = 0;
}

void kad_routing_peer_answered(kad_routing_t *rt, const nodus_key_t *id) {
    peer_t *p = peer_find(rt, id);
    if (p) {
        p->timeouts = 0;
        p->redialled = false;
    }
}

void kad_routing_peer_timed_out(kad_routing_t *rt, const nodus_key_t *id) {
    peer_t *p = peer_find(rt, id);
    if (p)
        timed_out(rt, p);
}

/* ── Events ──────────────────────────────────────────────────────── */

void kad_routing_on_dial(kad_routing_t *rt, const nodus_key_t *id,
                         uint64_t sid, bool ok, uint64_t now) {
    peer_t *p = peer_find(rt, id);
    if (!p || p->session != KAD_SESSION_DIALING || p->sid != sid)
        return;
    if (!ok) {
        dial_failed(rt, p, now);
        return;
    }
    p->session = KAD_SESSION_OPEN;
    kad_role_t role = kad_routing_role(rt, id);
    if (role == KAD_ROLE_NO)
        peer_remove(rt, p);
    else if (role == KAD_ROLE_YES && p->probe)
        probe_ask(rt, p, now);      /* else when the list can be read */
}

void kad_routing_on_closed(kad_routing_t *rt, const nodus_key_t *id,
                           uint64_t sid, uint64_t now) {
    peer_t *p = peer_find(rt, id);
    if (p && p->session == KAD_SESSION_OPEN && p->sid == sid)
        session_ended(rt, p, now);
}

bool kad_routing_on_reply(kad_routing_t *rt, const nodus_key_t *id,
                          uint64_t sid, uint64_t tx, bool answered,
                          uint64_t now, uint64_t *owner_out) {
    int i = 0;
    (void)now;

    while (i < rt->req_count &&
           !(rt->reqs[i].tx == tx && rt->reqs[i].sid == sid &&
             nodus_key_cmp(&rt->reqs[i].id, id) == 0))
        i++;
    if (i == rt->req_count)
        return false;
    *owner_out = rt->reqs[i].owner;
    rt->reqs[i] = rt->reqs[--rt->req_count];

    /* A request lives no longer than its session: the peer is there, open. */
    peer_t *p = peer_find(rt, id);
    p->timeouts = 0;
    p->redialled = false;
    if (answered) {
        kad_role_t role = kad_routing_role(rt, id);
        if (role == KAD_ROLE_NO)
            peer_remove(rt, p);
        else if (role == KAD_ROLE_YES)
            table_enter(rt, p);
    }
    return true;
}

void kad_routing_role_list_changed(kad_routing_t *rt, uint64_t now) {
    for (int i = 0; i < rt->peers_hi; i++) {
        peer_t *p = &rt->peers[i];
        if (!p->used)
            continue;
        kad_role_t role = kad_routing_role(rt, &p->id);
        if (role == KAD_ROLE_NO)
            peer_remove(rt, p);
        else if (role == KAD_ROLE_YES && p->contact &&
                 p->session == KAD_SESSION_NONE)
            redial(rt, p, now);
        else if (role == KAD_ROLE_YES && p->probe &&
                 p->session == KAD_SESSION_OPEN)
            probe_ask(rt, p, now);
    }
}

void kad_routing_expire(kad_routing_t *rt, uint64_t now) {
    for (int i = 0; i < rt->req_count; ) {
        if (rt->reqs[i].deadline > now) {
            i++;
            continue;
        }
        peer_t *p = peer_find(rt, &rt->reqs[i].id);
        rt->reqs[i] = rt->reqs[--rt->req_count];
        if (p)
            timed_out(rt, p);
    }
    for (int i = 0; i < rt->peers_hi; i++) {
        peer_t *p = &rt->peers[i];
        if (!p->used || p->session != KAD_SESSION_DIALING || p->dial_end > now)
            continue;
        rt->tp.close(rt->tp.ctx, &p->id, p->sid);
        dial_failed(rt, p, now);
    }
}

uint64_t kad_routing_next_due(const kad_routing_t *rt) {
    uint64_t due = UINT64_MAX;
    for (int i = 0; i < rt->req_count; i++)
        if (rt->reqs[i].deadline < due)
            due = rt->reqs[i].deadline;
    for (int i = 0; i < rt->peers_hi; i++)
        if (rt->peers[i].used && rt->peers[i].session == KAD_SESSION_DIALING &&
            rt->peers[i].dial_end < due)
            due = rt->peers[i].dial_end;
    return due;
}

/* ── Refresh ─────────────────────────────────────────────────────── */

int kad_refresh_target(const nodus_key_t *self, int bucket, uint64_t round,
                       nodus_key_t *target_out) {
    uint8_t in[REFRESH_TAG_LEN + NODUS_KEY_BYTES + 2 + 8];
    uint8_t *p = in;
    nodus_key_t h;

    if (bucket < 0 || bucket >= KAD_BUCKETS)
        return -1;
    memcpy(p, REFRESH_TAG, REFRESH_TAG_LEN);
    p += REFRESH_TAG_LEN;
    memcpy(p, self->bytes, NODUS_KEY_BYTES);
    p += NODUS_KEY_BYTES;
    *p++ = (uint8_t)(bucket >> 8);
    *p++ = (uint8_t)bucket;
    for (int i = 7; i >= 0; i--)
        *p++ = (uint8_t)(round >> (8 * i));
    if (qgp_sha3_512(in, sizeof(in), h.bytes) != 0)
        return -1;

    /* The id's first `bucket` bits, its next bit inverted, the rest from h. */
    int byte = bucket / 8;
    uint8_t flip = (uint8_t)(0x80 >> (bucket % 8));
    uint8_t rest = (uint8_t)(flip - 1);
    *target_out = h;
    memcpy(target_out->bytes, self->bytes, (size_t)byte);
    target_out->bytes[byte] =
        (uint8_t)(((self->bytes[byte] ^ flip) & (uint8_t)~rest) |
                  (h.bytes[byte] & rest));
    return 0;
}

bool kad_routing_refresh_begin(kad_routing_t *rt, uint64_t now) {
    if (rt->round_begun && now - rt->round_at < KAD_REFRESH_MS)
        return false;
    rt->round_begun = true;
    rt->round_at = now;
    rt->round = rt->round_next++;

    rt->own_pending = true;
    memset(rt->pending, 0, sizeof(rt->pending));
    rt->pending_from = 0;
    for (int i = 0; i < rt->peers_hi; i++) {
        const peer_t *p = &rt->peers[i];
        if (p->used && p->contact &&
            (!rt->looked[p->bucket] ||
             now - rt->looked_at[p->bucket] >= KAD_REFRESH_MS))
            rt->pending[p->bucket] = true;
    }
    return true;
}

int kad_routing_refresh_next(kad_routing_t *rt, nodus_key_t *target_out) {
    if (rt->own_pending) {
        rt->own_pending = false;
        *target_out = rt->self;
        return 1;
    }
    while (rt->pending_from < KAD_BUCKETS) {
        int bucket = rt->pending_from++;
        if (!rt->pending[bucket])
            continue;
        rt->pending[bucket] = false;
        return kad_refresh_target(&rt->self, bucket, rt->round,
                                  target_out) == 0 ? 1 : -1;
    }
    return 0;
}

void kad_routing_note_lookup(kad_routing_t *rt, const nodus_key_t *target,
                             uint64_t now) {
    int bucket = kad_routing_bucket(rt, target);
    if (bucket >= 0) {
        rt->looked[bucket] = true;
        rt->looked_at[bucket] = now;
    }
}
