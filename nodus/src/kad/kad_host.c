/**
 * Nodus — the owner of a DHT node. Contracts and the governing record:
 * kad_host.h.
 *
 * Every public function that reaches the node works between enter() and
 * leave(). What happens to a session of the pool or comes as a chain-name
 * answer meanwhile is only noted; settle() tells the node when nothing of it is
 * running any more, because the node may not be called from its own calls out
 * (kad_node.h). It also ends the client sessions that hold too many answers they
 * have not taken (curb), for the same reason: close_origin can report the end
 * at once.
 */

#include "kad/kad_host.h"

#include "kad/kad_client_wire.h"
#include "server/nodus_inter_session.h"
#include "transport/nodus_tcp.h"
#include "crypto/utils/qgp_log.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "crypto/utils/qgp_safe_string.h"   /* unsafe-string poison guard */

#define LOG_TAG "KAD_HOST"

#define MINUTE_MS     60000u
#define SMALL_FRAME   512u          /* an answer without records             */

/* ── State ───────────────────────────────────────────────────────── */

typedef enum {
    OUT_FREE = 0,
    OUT_DIALING,
    OUT_OPEN,
    OUT_FAILED,                 /* the dial failed: to be told              */
    OUT_ENDED                   /* an open one ended: to be told            */
} out_state_t;

/** A session this node opens. conn->user_data points here. */
typedef struct {
    out_state_t       st;
    uint64_t          sid;
    nodus_key_t       id;
    nodus_tcp_conn_t *conn;
} out_t;

/** A session a peer opened, by core's slot. */
typedef struct {
    uint64_t    gen;
    uint64_t    sid;            /* 0: the node does not know it (yet)       */
    nodus_key_t peer;
} in_t;

typedef struct answer {
    struct answer *next;
    size_t         len;
    uint8_t        frame[];
} answer_t;

/** A client's session, by core's slot. */
typedef struct {
    uint64_t    gen;
    uint64_t    conn;           /* the node's number for it; 0: none yet    */
    uint64_t    window_ms;      /* L18                                      */
    int         puts;
    uint64_t    under_way;      /* bytes of answers to reads, handed over   */
    uint64_t    waiting;        /* and still here                           */
    answer_t   *head, *tail;
    bool        ending;         /* ended for its answers (client_end); the
                                 * host's report of the end has not come    */
    uint64_t    hold;           /* its place in the order in which clients
                                 * began to hold untaken answers; 0: it holds
                                 * none (hold_note)                         */
    uint64_t    hold_ms;        /* the module's clock when it began; for the
                                 * log only                                 */
} client_t;

typedef struct {
    uint8_t    id[CMT_P2P_ID_HEX_LEN / 2];
    kad_addr_t addr;
} first_t;

typedef struct {
    uint64_t   ask;
    kad_name_t name;
} named_t;

struct kad_host {
    nodus_dht_host_t host;
    uint64_t       (*now_ms)(void *ctx);
    void            *now_ctx;

    kad_store_t     *store;
    kad_node_t      *node;

    nodus_tcp_t      pool;
    bool             pool_up;
    nodus_inter_session_module_t *session;
    out_t            out[NODUS_TCP_MAX_CONNS];

    in_t             in[NODUS_MAX_INTER_SESSIONS];
    client_t         client[NODUS_MAX_SESSIONS];
    uint64_t         last_number;       /* of sids of `in` and of conns     */
    uint64_t         held;
    uint64_t         holds;             /* last place given to a client that
                                         * began to hold (client_t.hold)     */

    named_t          named[KAD_NAME_WAITS];
    int              named_count;

    first_t          first[KAD_FIRST_MAX];
    int              first_count;
    bool             roles_seen;
    uint64_t         roles_height;

    int              depth;             /* calls that may have the node     */
};

static kad_now_t now(const kad_host_t *h) {
    kad_now_t t;
    t.ms = h->now_ms ? h->now_ms(h->now_ctx) : nodus_time_mono_ms();
    t.wall = nodus_time_now();
    return t;
}

/* A number that carries the slot it belongs to and is not used again. */
static uint64_t new_number(kad_host_t *h, int slot) {
    return ++h->last_number * NODUS_TCP_MAX_CONNS + (uint64_t)slot;
}

static int slot_of(uint64_t number) {
    return (int)(number % NODUS_TCP_MAX_CONNS);
}

/* ── Sessions this node opens ────────────────────────────────────── */

static out_t *out_find(kad_host_t *h, uint64_t sid) {
    for (int i = 0; i < NODUS_TCP_MAX_CONNS; i++)
        if ((h->out[i].st == OUT_DIALING || h->out[i].st == OUT_OPEN) &&
            h->out[i].sid == sid)
            return &h->out[i];
    return NULL;
}

/* The node gave it up, or is told by a return value: nothing is noted. */
static void out_drop(kad_host_t *h, out_t *o) {
    nodus_tcp_conn_t *conn = o->conn;
    memset(o, 0, sizeof(*o));
    if (conn) {
        conn->user_data = NULL;
        nodus_tcp_disconnect(&h->pool, conn);
    }
}

static void pool_on_disconnect(nodus_tcp_conn_t *conn, void *ctx) {
    out_t *o = conn->user_data;
    (void)ctx;
    if (!o)
        return;
    conn->user_data = NULL;
    o->conn = NULL;
    o->st = o->st == OUT_OPEN ? OUT_ENDED : OUT_FAILED;
}

static void out_opened(kad_host_t *h, out_t *o) {
    kad_now_t t = now(h);
    o->st = OUT_OPEN;
    kad_node_on_dial(h->node, &o->id, o->sid, true, &t);
}

static void pool_on_frame(nodus_tcp_conn_t *conn, const uint8_t *payload,
                          size_t len, void *ctx) {
    kad_host_t *h = ctx;
    out_t *o = conn->user_data;
    kad_session_ref_t ref;

    if (!o || !h->node)
        return;
    h->depth++;
    if (o->st == OUT_DIALING)
        out_opened(h, o);
    if (conn->user_data == o && o->st == OUT_OPEN) {
        kad_now_t t = now(h);
        ref.incoming = false;
        ref.sid = o->sid;
        ref.peer = o->id;
        if (kad_node_on_frame(h->node, &ref, payload, len, &t) ==
            KAD_FRAME_OTHER)
            QGP_LOG_DEBUG(LOG_TAG, "a frame that is not the DHT's on a session "
                          "to %s:%u dropped", conn->ip, (unsigned)conn->port);
    }
    h->depth--;
}

/* Admission of the pool's sessions: the same list the node uses. */
static bool pool_status(void *ctx, uint8_t chain_id[32], uint64_t *height) {
    kad_host_t *h = ctx;
    return h->host.status(h->host.ctx, chain_id, height);
}

static int pool_role(void *ctx, const nodus_key_t *fp, bool *va, bool *st) {
    kad_host_t *h = ctx;
    const nodus_inter_role_list_t *list = h->host.roles(h->host.ctx);
    *va = *st = false;
    if (!list)
        return -1;
    nodus_inter_roles_lookup(list, fp, va, st);
    return 1;
}

/* ── What the node asks of its owner (kad_owner_t) ───────────────── */

static kad_role_t own_role(void *ctx, const nodus_key_t *id) {
    bool va, st;
    if (pool_role(ctx, id, &va, &st) != 1)
        return KAD_ROLE_UNREADABLE;
    return va || st ? KAD_ROLE_YES : KAD_ROLE_NO;
}

static int own_dial(void *ctx, const kad_contact_t *to, uint64_t sid) {
    kad_host_t *h = ctx;
    out_t *o = NULL;
    char ip[INET_ADDRSTRLEN];
    struct in_addr a;

    for (int i = 0; i < NODUS_TCP_MAX_CONNS && !o; i++)
        if (h->out[i].st == OUT_FREE)
            o = &h->out[i];
    a.s_addr = htonl(to->addr.ip);
    if (!o || !nodus_inter_session_chain_ready(h->session) ||
        !inet_ntop(AF_INET, &a, ip, sizeof(ip)))
        return -1;
    nodus_tcp_conn_t *conn = nodus_tcp_connect_pinned(&h->pool, ip,
                                                      to->addr.port, &to->id);
    if (!conn)
        return -1;
    conn->is_nodus = true;
    conn->user_data = o;
    o->st = OUT_DIALING;
    o->sid = sid;
    o->id = to->id;
    o->conn = conn;
    return 0;
}

static nodus_dht_origin_t in_origin(const kad_host_t *h, int slot) {
    nodus_dht_origin_t o = { NODUS_DHT_ORIGIN_INTER, slot, h->in[slot].gen };
    return o;
}

/* End a session a peer opened. It is forgotten first: the host reports its end
 * from inside close_origin, and the node must not hear of it then. */
static void in_drop(kad_host_t *h, int slot) {
    nodus_dht_origin_t o = in_origin(h, slot);
    h->in[slot].sid = 0;
    h->host.close_origin(h->host.ctx, o);
}

static void own_close(void *ctx, const kad_session_ref_t *s) {
    kad_host_t *h = ctx;
    if (s->incoming) {
        if (h->in[slot_of(s->sid)].sid == s->sid)
            in_drop(h, slot_of(s->sid));
        return;
    }
    out_t *o = out_find(h, s->sid);
    if (o)
        out_drop(h, o);
}

static int own_send(void *ctx, const kad_session_ref_t *s, const uint8_t *frame,
                    size_t len) {
    kad_host_t *h = ctx;
    if (s->incoming) {
        int slot = slot_of(s->sid);
        if (h->in[slot].sid != s->sid)
            return -1;
        if (h->host.send_to_origin(h->host.ctx, in_origin(h, slot), frame,
                                   len) == 0)
            return 0;
        if (h->in[slot].sid == s->sid)
            in_drop(h, slot);
        return -1;
    }
    out_t *o = out_find(h, s->sid);
    if (!o || o->st != OUT_OPEN)
        return -1;
    if (nodus_tcp_send(o->conn, frame, len) == 0)
        return 0;
    if (o->st == OUT_OPEN && o->sid == s->sid)
        out_drop(h, o);
    return -1;
}

static int own_ask_name(void *ctx, const nodus_key_t *writer, uint64_t ask) {
    kad_host_t *h = ctx;
    return h->host.ask_name(h->host.ctx, writer, ask);
}

/* ── Answers to clients ──────────────────────────────────────────── */

static client_t *client_of(kad_host_t *h, uint64_t conn) {
    client_t *c = &h->client[slot_of(conn)];
    return conn != 0 && c->conn == conn ? c : NULL;
}

static nodus_dht_origin_t client_origin(const kad_host_t *h, const client_t *c) {
    nodus_dht_origin_t o = { NODUS_DHT_ORIGIN_CLIENT, (int)(c - h->client),
                             c->gen };
    return o;
}

/* An answer without records: put results, refusals, errors. Not counted. */
static void client_send(kad_host_t *h, const client_t *c, const uint8_t *frame,
                        size_t len) {
    if (h->host.send_to_origin(h->host.ctx, client_origin(h, c), frame, len) != 0)
        QGP_LOG_DEBUG(LOG_TAG, "an answer for client slot %d could not be "
                      "handed over", (int)(c - h->client));
}

/* Keep the client's place in the order of holders right after its bytes
 * changed. It gets the next place when it begins to hold (0 to more than 0) and
 * loses it when it holds nothing; taking a part changes nothing. The place is a
 * counter, not a time: the clock may stand still or go back between two
 * answers, and a place is never equal to another. The time is only noted for the
 * log. */
static void hold_note(kad_host_t *h, client_t *c) {
    if (c->under_way + c->waiting == 0) {
        c->hold = 0;
    } else if (c->hold == 0) {
        c->hold = ++h->holds;
        c->hold_ms = now(h).ms;
    }
}

/* What the client has taken since. */
static void client_look(kad_host_t *h, client_t *c) {
    if (c->under_way == 0)
        return;
    uint64_t left = h->host.unsent(h->host.ctx, client_origin(h, c));
    if (left < c->under_way) {
        h->held -= c->under_way - left;
        c->under_way = left;
        hold_note(h, c);
    }
}

/* Hand over what waits, in order, as long as the window has room. One larger
 * than the window goes alone. */
static void client_flow(kad_host_t *h, client_t *c) {
    client_look(h, c);
    while (c->head && (c->under_way == 0 ||
                       c->under_way + c->head->len <= KAD_HOST_WINDOW)) {
        answer_t *a = c->head;
        c->head = a->next;
        if (!c->head)
            c->tail = NULL;
        c->waiting -= a->len;
        if (h->host.send_to_origin(h->host.ctx, client_origin(h, c), a->frame,
                                   a->len) == 0)
            c->under_way += a->len;
        else
            h->held -= a->len;      /* the host ends that session           */
        free(a);
    }
    hold_note(h, c);
}

static void client_reset(kad_host_t *h, client_t *c, uint64_t gen) {
    while (c->head) {
        answer_t *a = c->head;
        c->head = a->next;
        free(a);
    }
    h->held -= c->under_way + c->waiting;
    memset(c, 0, sizeof(*c));
    c->gen = gen;
}

/* End the session of a client for the answers it holds (L25, second half). It
 * is forgotten first, as in_drop does for a peer's: its bytes are released and
 * the node is told it is gone before close_origin, which may report the end at
 * once (both hosts of this module do). Until the report has come `ending` makes
 * this module drop what the session still sends; the report (client_reset)
 * clears it, as does a new session in the slot. */
static void client_end(kad_host_t *h, client_t *c) {
    nodus_dht_origin_t o = client_origin(h, c);
    uint64_t conn = c->conn;
    uint64_t bytes = c->under_way + c->waiting;

    QGP_LOG_WARN(LOG_TAG, "client slot %d is ended: it has held answers it has "
                 "not taken for %llu ms, now %llu bytes", o.slot,
                 (unsigned long long)(now(h).ms - c->hold_ms),
                 (unsigned long long)bytes);
    while (c->head) {
        answer_t *a = c->head;
        c->head = a->next;
        free(a);
    }
    c->tail = NULL;
    h->held -= bytes;
    c->under_way = c->waiting = 0;
    hold_note(h, c);
    c->conn = 0;
    c->ending = true;
    if (conn != 0) {
        kad_now_t t = now(h);
        kad_node_client_gone(h->node, conn, &t);
    }
    h->host.close_origin(h->host.ctx, o);
}

/* The answers clients have not taken, all together, within their half of L25:
 * while they are not, the session that has held untaken answers without a
 * break for the longest time is ended: the lowest place in the order of
 * hold_note. The amount does not choose, so a client that is reading a large
 * page is not ended before the small holders that began earlier. It can still be
 * ended when those are gone, it has not taken everything yet and clients that
 * began after it fill the room. Places are never equal, so no tie rule is
 * needed. Chosen again from the state as it is after every end. true: a session
 * was ended. */
static bool curb(kad_host_t *h) {
    bool ended = false;

    if (h->held <= KAD_HOST_UNTAKEN_ROOM)
        return false;
    for (int i = 0; i < NODUS_MAX_SESSIONS; i++)
        client_look(h, &h->client[i]);      /* what was taken is not counted */
    while (h->held > KAD_HOST_UNTAKEN_ROOM) {
        client_t *oldest = NULL;
        for (int i = 0; i < NODUS_MAX_SESSIONS; i++) {
            client_t *c = &h->client[i];
            if (c->hold != 0 && (!oldest || c->hold < oldest->hold))
                oldest = c;
        }
        if (!oldest)
            break;              /* cannot be: held is the sum of these      */
        client_end(h, oldest);
        ended = true;
    }
    return ended;
}

static void client_put_answer(kad_host_t *h, const client_t *c, uint32_t txn,
                              const kad_put_result_t *res) {
    kad_cw_put_ans_t ans;
    uint8_t buf[SMALL_FRAME];
    size_t len = 0;

    memset(&ans, 0, sizeof(ans));
    ans.txn = txn;
    ans.code = res->code;
    ans.ack = (uint8_t)res->stored;
    ans.asked = (uint8_t)res->asked;
    ans.reason = res->reason;
    ans.has_seq = res->code == KAD_PUT_STALE;
    ans.newer_seq = ans.has_seq ? res->seq : 0;
    if (kad_cw_put_ans_encode(&ans, buf, sizeof(buf), &len) != 0) {
        QGP_LOG_ERROR(LOG_TAG, "a dput answer (code %u, %d of %d nodes, reason "
                      "%u) does not encode", res->code, res->stored, res->asked,
                      res->reason);
        return;
    }
    client_send(h, c, buf, len);
}

static void own_put_done(void *ctx, uint64_t conn, uint64_t req,
                         const kad_put_result_t *res) {
    kad_host_t *h = ctx;
    client_t *c = client_of(h, conn);
    if (c)
        client_put_answer(h, c, (uint32_t)req, res);
}

/* One frame per get, with its position (7.5, M6). NULL: no memory, or it does
 * not encode. */
static answer_t *get_frame(uint32_t txn, uint8_t index,
                           const kad_get_result_t *res) {
    kad_record_t *recs = NULL;
    size_t cap = SMALL_FRAME;
    answer_t *a = NULL;

    if (res->count > 0 && !(recs = malloc(res->count * sizeof(recs[0]))))
        return NULL;
    for (size_t i = 0; i < res->count; i++) {
        recs[i] = *res->recs[i];
        cap += KAD_RECORD_CBOR_OVERHEAD + recs[i].body_len;
    }
    if ((a = malloc(sizeof(*a) + cap)) != NULL) {
        a->next = NULL;
        if (kad_cw_get_ans_encode(txn, index, res->code, (uint8_t)res->usable,
                                  (uint8_t)res->asked, res->reason, recs,
                                  res->count, res->more,
                                  res->more ? &res->next : NULL, a->frame, cap,
                                  &a->len) != 0) {
            QGP_LOG_ERROR(LOG_TAG, "a dget answer (code %u, %zu records, %d of "
                          "%d nodes, reason %u) does not encode", res->code,
                          res->count, res->usable, res->asked, res->reason);
            free(a);
            a = NULL;
        }
    }
    free(recs);
    return a;
}

/* req = txn, then the position in the lowest 3 bits. */
static void own_get_done(void *ctx, uint64_t conn, uint64_t req,
                         const kad_get_result_t *res) {
    kad_host_t *h = ctx;
    client_t *c = client_of(h, conn);
    uint32_t txn = (uint32_t)(req / KAD_CW_MAX_GETS);
    uint8_t index = (uint8_t)(req % KAD_CW_MAX_GETS);

    if (!c)
        return;
    client_look(h, c);      /* a client that took everything begins again   */
    answer_t *a = get_frame(txn, index, res);
    if (!a) {
        kad_get_result_t none;          /* every get is answered            */
        memset(&none, 0, sizeof(none));
        none.code = KAD_GET_UNAVAILABLE;
        none.reason = KAD_REASON_BUSY;
        if (!(a = get_frame(txn, index, &none)))
            return;                     /* the client's own time-out        */
    }
    if (c->tail)
        c->tail->next = a;
    else
        c->head = a;
    c->tail = a;
    c->waiting += a->len;
    h->held += a->len;
    hold_note(h, c);
    client_flow(h, c);
}

/* ── Settling ────────────────────────────────────────────────────── */

static void settle(kad_host_t *h) {
    bool again = h->node != NULL;

    while (again) {
        again = false;
        for (int i = 0; i < NODUS_TCP_MAX_CONNS; i++) {
            out_t *o = &h->out[i];
            if (o->st != OUT_FAILED && o->st != OUT_ENDED)
                continue;
            out_t was = *o;
            kad_now_t t = now(h);
            memset(o, 0, sizeof(*o));
            if (was.st == OUT_FAILED) {
                kad_node_on_dial(h->node, &was.id, was.sid, false, &t);
            } else {
                kad_session_ref_t ref = { false, was.sid, was.id };
                kad_node_on_closed(h->node, &ref, &t);
            }
            again = true;
        }
        for (int i = 0; i < h->named_count; i++) {
            named_t n = h->named[i];
            kad_now_t t = now(h);
            kad_node_on_name(h->node, n.ask, n.name, &t);
            again = true;       /* the list may have grown behind i         */
        }
        h->named_count = 0;
        /* Here and not where the answer was made: that is inside a call of
         * the node, and close_origin may come back into kad_host_session_closed
         * at once. Ending a session notes more (the node's own answers). */
        if (curb(h))
            again = true;
    }
}

static void enter(kad_host_t *h) {
    h->depth++;
}

static void leave(kad_host_t *h) {
    if (h->depth == 1)
        settle(h);
    h->depth--;
}

/* ── First contacts ──────────────────────────────────────────────── */

static void first_add(kad_host_t *h, const char *entry) {
    cmt_p2p_netaddr_t na;
    uint8_t ip[4];
    first_t *f = &h->first[h->first_count];
    size_t n = strlen(entry);

    if (h->first_count == KAD_FIRST_MAX ||
        cmt_p2p_netaddr_new_string(entry, n, &na) != CMT_P2P_ERR_NONE ||
        !cmt_p2p_ip_to4(&na.ip, ip) || na.port <= KAD_HOST_CHAIN_PORT_OFFSET) {
        QGP_LOG_WARN(LOG_TAG, "first contact \"%s\" is not used: it is not "
                     "id@ipv4:port with a chain port, or the list is full",
                     entry);
        return;
    }
    for (size_t i = 0; i < sizeof(f->id); i++) {
        unsigned byte;
        if (sscanf(&na.id[2 * i], "%2x", &byte) != 1)
            return;             /* cannot be: the parser checked the id     */
        f->id[i] = (uint8_t)byte;
    }
    f->addr.ip = (uint32_t)ip[0] << 24 | (uint32_t)ip[1] << 16 |
                 (uint32_t)ip[2] << 8 | ip[3];
    f->addr.port = (uint16_t)(na.port - KAD_HOST_CHAIN_PORT_OFFSET);
    h->first_count++;
}

/* The one id of the list that begins with the 32 bytes. A node may hold both
 * roles: the same id twice is one id. */
static bool first_id(const nodus_inter_role_list_t *list, const first_t *f,
                     nodus_key_t *out) {
    const nodus_key_t *found = NULL;
    size_t n = list->validator_count + list->storage_count;

    for (size_t i = 0; i < n; i++) {
        const nodus_key_t *id = i < list->validator_count
                              ? &list->validators[i]
                              : &list->storage[i - list->validator_count];
        if (memcmp(id->bytes, f->id, sizeof(f->id)) != 0)
            continue;
        if (found && nodus_key_cmp(found, id) != 0)
            return false;
        found = id;
    }
    if (found)
        *out = *found;
    return found != NULL;
}

/* A role list came, or the first one together with the chain id. */
static void look_at_roles(kad_host_t *h) {
    const nodus_inter_role_list_t *list = h->host.roles(h->host.ctx);
    kad_contact_t first[KAD_FIRST_MAX];
    size_t count = 0;

    if (!list || !nodus_inter_session_chain_ready(h->session) ||
        (h->roles_seen && h->roles_height == list->height))
        return;
    h->roles_seen = true;
    h->roles_height = list->height;

    kad_now_t t = now(h);
    kad_node_on_role_list(h->node, &t);
    for (int i = 0; i < h->first_count; i++) {
        if (!first_id(list, &h->first[i], &first[count].id) ||
            nodus_key_cmp(&first[count].id, &h->host.identity->node_id) == 0)
            continue;
        first[count++].addr = h->first[i].addr;
    }
    QGP_LOG_INFO(LOG_TAG, "role list of height %llu: %zu of %d first contacts "
                 "are on it", (unsigned long long)list->height, count,
                 h->first_count);
    kad_node_first_contacts(h->node, first, count, &t);
}

/* ── Life ────────────────────────────────────────────────────────── */

kad_host_t *kad_host_new(const nodus_dht_host_t *host,
                         uint64_t (*now_ms)(void *ctx), void *now_ctx) {
    if (!host || !host->identity || !host->send_to_origin ||
        !host->close_origin || !host->unsent || !host->status || !host->roles ||
        !host->ask_name)
        return NULL;
    kad_host_t *h = calloc(1, sizeof(*h));
    if (!h)
        return NULL;
    h->host = *host;
    h->now_ms = now_ms;
    h->now_ctx = now_ctx;
    return h;
}

static int pool_open(kad_host_t *h) {
    if (nodus_tcp_init(&h->pool, -1) != 0)
        return -1;
    h->pool_up = true;
    h->pool.on_frame = pool_on_frame;
    h->pool.on_disconnect = pool_on_disconnect;
    h->pool.cb_ctx = h;
    h->pool.auth_required = true;
    h->pool.auth_ctx = (void *)h->host.identity;
    nodus_inter_session_config_t cfg = {
        .identity = h->host.identity, .initiator_only = true,
        .inbound_depth = NODUS_INTER_JOB_DEPTH,
        .outbound_depth = NODUS_INTER_JOB_DEPTH,
        .workers = NODUS_INTER_WORKERS,
        .status = pool_status, .role = pool_role, .admission_ctx = h,
        .now_ms = h->now_ms, .now_ctx = h->now_ctx
    };
    h->session = nodus_inter_session_new(&h->pool, &cfg);
    return h->session ? 0 : -1;
}

int kad_host_open(kad_host_t *h, const nodus_dht_open_t *open) {
    char path[1024];
    kad_owner_t owner = { h, own_role, own_dial, own_close, own_send,
                          own_ask_name, own_put_done, own_get_done };

    if (!h || !open || !open->data_path || h->node)
        return -1;
    int n = open->data_path[0]
          ? snprintf(path, sizeof(path), "%s/%s", open->data_path,
                     KAD_HOST_DB_NAME)
          : snprintf(path, sizeof(path), ":memory:");
    if (n < 0 || (size_t)n >= sizeof(path)) {
        QGP_LOG_ERROR(LOG_TAG, "the data path \"%s\" is too long",
                      open->data_path);
        return -1;
    }
    h->store = kad_store_open(path, &h->host.identity->node_id, NULL);
    if (!h->store) {
        QGP_LOG_ERROR(LOG_TAG, "the DHT's store %s could not be opened", path);
        return -1;
    }
    if (pool_open(h) != 0) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "the DHT's 4002 session pool could not be "
                      "made");
        return -1;
    }
    h->node = kad_node_new(&h->host.identity->node_id, open->peer_port,
                           h->store, &owner);
    if (!h->node) {
        QGP_LOG_ERROR(LOG_TAG, "the DHT node could not be made (own port %u)",
                      (unsigned)open->peer_port);
        return -1;
    }
    for (int i = 0; i < open->first_count; i++)
        first_add(h, open->first[i]);
    return 0;
}

void kad_host_free(kad_host_t *h) {
    if (!h)
        return;
    kad_node_free(h->node);
    h->node = NULL;
    if (h->pool_up)
        nodus_tcp_close(&h->pool);      /* without on_disconnect            */
    nodus_inter_session_free(h->session);
    for (int i = 0; i < NODUS_MAX_SESSIONS; i++)
        client_reset(h, &h->client[i], 0);
    kad_store_close(h->store);
    free(h);
}

/* ── The owner's loop ────────────────────────────────────────────── */

void kad_host_poll(kad_host_t *h, int timeout_ms) {
    if (!h || !h->node)
        return;
    enter(h);
    nodus_tcp_poll(&h->pool, timeout_ms);
    for (int i = 0; i < NODUS_TCP_MAX_CONNS; i++)
        if (h->out[i].st == OUT_DIALING &&
            nodus_inter_session_is_open(h->out[i].conn))
            out_opened(h, &h->out[i]);
    leave(h);
}

void kad_host_tick(kad_host_t *h) {
    if (!h || !h->node)
        return;
    enter(h);
    look_at_roles(h);
    uint64_t held = h->held;
    for (int i = 0; held > 0 && i < NODUS_MAX_SESSIONS; i++)
        if (h->client[i].under_way + h->client[i].waiting > 0)
            client_flow(h, &h->client[i]);
    kad_now_t t = now(h);
    if (kad_node_next_due(h->node) <= t.ms)
        kad_node_tick(h->node, &t);
    leave(h);
}

bool kad_host_read_pending(const kad_host_t *h) {
    return h && h->pool_up && nodus_tcp_read_pending(&h->pool);
}

int kad_host_fd(const kad_host_t *h) {
    return h && h->pool_up ? nodus_tcp_epoll_fd(&h->pool) : -1;
}

/* ── From core ───────────────────────────────────────────────────── */

static void client_gone(kad_host_t *h, client_t *c, uint64_t gen) {
    uint64_t conn = c->conn;
    client_reset(h, c, gen);
    if (conn != 0 && h->node) {
        kad_now_t t = now(h);
        kad_node_client_gone(h->node, conn, &t);
    }
}

static void in_gone(kad_host_t *h, int slot, uint64_t gen) {
    in_t was = h->in[slot];
    memset(&h->in[slot], 0, sizeof(h->in[slot]));
    h->in[slot].gen = gen;
    if (was.sid != 0 && h->node) {
        kad_session_ref_t ref = { true, was.sid, was.peer };
        kad_now_t t = now(h);
        kad_node_on_closed(h->node, &ref, &t);
    }
}

/* The slot has another session now, or none (gen 0). */
static void slot_turn(kad_host_t *h, nodus_dht_origin_t origin, uint64_t gen) {
    if (!h || origin.slot < 0 || origin.slot >= NODUS_TCP_MAX_CONNS)
        return;
    enter(h);
    if (origin.kind == NODUS_DHT_ORIGIN_CLIENT)
        client_gone(h, &h->client[origin.slot], gen);
    else
        in_gone(h, origin.slot, gen);
    leave(h);
}

void kad_host_session_opened(kad_host_t *h, nodus_dht_origin_t origin) {
    slot_turn(h, origin, origin.gen);
}

void kad_host_session_closed(kad_host_t *h, nodus_dht_origin_t origin) {
    slot_turn(h, origin, 0);
}

static void client_error(kad_host_t *h, const client_t *c, uint32_t txn,
                         uint32_t code, const char *msg) {
    uint8_t buf[SMALL_FRAME];
    size_t len = 0;
    if (kad_cw_error_encode(txn, code, msg, buf, sizeof(buf), &len) == 0)
        client_send(h, c, buf, len);
}

static bool put_allowed(client_t *c, uint64_t ms) {
    if (ms - c->window_ms >= MINUTE_MS) {
        c->window_ms = ms;
        c->puts = 0;
    }
    if (c->puts >= KAD_HOST_PUTS_PER_MIN)
        return false;
    c->puts++;
    return true;
}

static void client_put(kad_host_t *h, client_t *c, uint32_t txn,
                       const uint8_t *frame, size_t len) {
    kad_now_t t = now(h);
    kad_put_result_t busy;

    memset(&busy, 0, sizeof(busy));
    busy.code = KAD_PUT_NOT_STORED;
    busy.reason = KAD_REASON_BUSY;
    if (!put_allowed(c, t.ms)) {
        client_put_answer(h, c, txn, &busy);
        return;
    }
    kad_cw_put_req_t *req = malloc(sizeof(*req));
    kad_verdict_t v = req ? kad_cw_put_req_decode(frame, len, req) : KAD_FAULT;
    if (v == KAD_OK)
        kad_node_put(h->node, c->conn, txn, &req->rec, &t);
    else if (v == KAD_REFUSED)
        client_error(h, c, txn, NODUS_ERR_PROTOCOL_ERROR, "malformed dput");
    else
        client_put_answer(h, c, txn, &busy);
    free(req);
}

static void client_get(kad_host_t *h, client_t *c, const nodus_key_t *client,
                       uint32_t txn, const uint8_t *frame, size_t len) {
    kad_cw_get_req_t req;
    uint64_t conn = c->conn;

    if (kad_cw_get_req_decode(frame, len, &req) != KAD_OK) {
        client_error(h, c, txn, NODUS_ERR_PROTOCOL_ERROR, "malformed dget");
        return;
    }
    for (size_t i = 0; i < req.n && client_of(h, conn); i++) {
        const kad_cw_get_t *g = &req.gets[i];
        kad_want_t want;
        kad_now_t t = now(h);
        memset(&want, 0, sizeof(want));
        want.kind = g->kind;
        want.key = g->key;
        want.has_writer = g->has_writer;
        want.writer = g->writer;
        want.has_after = g->has_after;
        want.after = g->after;
        want.budget = KAD_STORE_PAGE_BYTES;
        kad_node_get(h->node, conn, client,
                     (uint64_t)txn * KAD_CW_MAX_GETS + i, &want, &t);
    }
}

void kad_host_client_frame(kad_host_t *h, int slot, const nodus_key_t *client,
                           const uint8_t *frame, size_t len) {
    kad_cw_peek_t pk;

    if (!h || !h->node || slot < 0 || slot >= NODUS_MAX_SESSIONS || !client ||
        !frame)
        return;
    client_t *c = &h->client[slot];
    if (c->gen == 0 || c->ending)
        return;                 /* its session has ended, or is being ended */
    if (kad_cw_peek(frame, len, &pk) != KAD_OK || pk.type != 'q' ||
        (!pk.is_put && !pk.is_get)) {
        QGP_LOG_WARN(LOG_TAG, "a client frame that is no dput or dget "
                     "(len=%zu) dropped", len);     /* core asked before    */
        return;
    }
    enter(h);
    if (c->conn == 0)
        c->conn = new_number(h, slot);
    if (pk.is_put)
        client_put(h, c, pk.txn, frame, len);
    else
        client_get(h, c, client, pk.txn, frame, len);
    leave(h);
}

void kad_host_inter_frame(kad_host_t *h, int slot, const nodus_key_t *peer,
                          const char *ip, const uint8_t *frame, size_t len) {
    kad_session_ref_t ref;
    struct in_addr a;

    if (!h || !h->node || slot < 0 || slot >= NODUS_MAX_INTER_SESSIONS ||
        !peer || !frame || h->in[slot].gen == 0)
        return;
    enter(h);
    kad_now_t t = now(h);
    ref.incoming = true;
    ref.peer = *peer;
    ref.sid = h->in[slot].sid;
    if (ref.sid == 0) {
        ref.sid = new_number(h, slot);
        uint32_t from = ip && inet_pton(AF_INET, ip, &a) == 1
                      ? ntohl(a.s_addr) : 0;
        if (kad_node_on_incoming(h->node, &ref, from, &t) != 0) {
            QGP_LOG_WARN(LOG_TAG, "%s", "too many 4002 sessions: one is ended");
            in_drop(h, slot);
            leave(h);
            return;
        }
        h->in[slot].sid = ref.sid;
        h->in[slot].peer = *peer;
    }
    kad_node_on_frame(h->node, &ref, frame, len, &t);
    leave(h);
}

void kad_host_on_name(kad_host_t *h, uint64_t ask, kad_name_t name) {
    if (!h || !h->node)
        return;
    enter(h);
    /* Full: more answers than questions may wait. The node's own time-out ends
     * the wait of one that is lost here. */
    if (h->named_count < KAD_NAME_WAITS) {
        h->named[h->named_count].ask = ask;
        h->named[h->named_count].name = name;
        h->named_count++;
    }
    leave(h);
}

/* ── Reading ─────────────────────────────────────────────────────── */

int kad_host_routing(const kad_host_t *h, nodus_dht_peer_addr_t *out, int max) {
    if (!h || !h->node || !out || max <= 0)
        return 0;
    if (max > KAD_NODES_MAX)
        max = KAD_NODES_MAX;
    kad_contact_t *c = malloc((size_t)max * sizeof(c[0]));
    if (!c)
        return 0;
    size_t n = kad_routing_closest(kad_node_routing(h->node),
                                   &h->host.identity->node_id, NULL, c,
                                   (size_t)max);
    memset(out, 0, n * sizeof(out[0]));
    for (size_t i = 0; i < n; i++) {
        struct in_addr a;
        a.s_addr = htonl(c[i].addr.ip);
        out[i].node_id = c[i].id;
        out[i].tcp_port = c[i].addr.port;
        inet_ntop(AF_INET, &a, out[i].ip, sizeof(out[i].ip));
    }
    free(c);
    return (int)n;
}

uint64_t kad_host_held(const kad_host_t *h) {
    return h ? h->held : 0;
}

kad_node_t *kad_host_node(kad_host_t *h) {
    return h ? h->node : NULL;
}

int kad_host_open_sessions(const kad_host_t *h) {
    int n = 0;
    for (int i = 0; h && i < NODUS_TCP_MAX_CONNS; i++)
        if (h->out[i].st == OUT_OPEN)
            n++;
    return n;
}
