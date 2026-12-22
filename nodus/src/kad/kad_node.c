/**
 * Nodus — DHT node: events, sessions, requests, the holder's side.
 * Contracts and the governing record: kad_node.h; shape: kad_node_internal.h.
 */

#include "kad_node_internal.h"

#include "crypto/utils/qgp_log.h"

#include <stdlib.h>
#include <string.h>

#include "crypto/utils/qgp_safe_string.h"   /* unsafe-string poison guard */

#define LOG_TAG "KAD"

#define PUMP_ROUNDS   8         /* then the owner's loop has its turn       */
#define OLD_LOG_MS    60000u    /* 7.6: one line a minute per session       */

_Static_assert(KAD_CLIENT_LOOKUPS < KAD_LOOKUPS_MAX,
               "L24 leaves lookups for republish, maintenance and refresh");
_Static_assert(KAD_NAME_PEER_ROOM >= KAD_RECORD_FIXED_BYTES + KAD_BODY_MAX &&
               KAD_PUT_CONN_ROOM >= KAD_RECORD_FIXED_BYTES + KAD_BODY_MAX,
               "the largest record fits");

/* ── Records kept ────────────────────────────────────────────────── */

uint64_t node_record_size(const kad_record_t *rec) {
    return KAD_RECORD_FIXED_BYTES + (uint64_t)rec->body_len;
}

held_t *held_new(const kad_record_t *rec, const nodus_key_t *digest) {
    held_t *h = malloc(sizeof(*h) + rec->body_len);
    if (!h)
        return NULL;
    memset(h, 0, sizeof(*h));
    h->rec = *rec;
    h->size = node_record_size(rec);
    if (digest)
        h->digest = *digest;
    if (rec->body_len > 0)
        memcpy(h->body, rec->body, rec->body_len);
    h->rec.body = rec->body_len > 0 ? h->body : NULL;
    return h;
}

/* ── Requests ────────────────────────────────────────────────────── */

static bool client_op(const op_t *op) {
    return op->type == OP_PUT || op->type == OP_GET;
}

static void tell(kad_node_t *n, op_t *op, int slot, const rq_t *rq,
                 const kad_msg_t *msg) {
    if (client_op(op))
        client_answered(n, op, slot, rq, msg);
    else
        keep_answered(n, op, slot, rq, msg);
}

static void rq_end(kad_node_t *n, op_t *op, int slot, rq_t *rq,
                   const kad_msg_t *msg) {
    rq_t ended = *rq;
    rq->st = RQ_FREE;
    op->open--;
    tell(n, op, slot, &ended, msg);
}

/** A session this node opened is gone: its requests are repeated once on a new
 *  one, inside their time. An idle session may be closed just as it is used. */
static void requests_broken(kad_node_t *n, const nodus_key_t *id, uint64_t sid) {
    for (int i = 0; i < n->op_count; i++) {
        op_t *op = n->ops[i];
        if (op->dead || op->open == 0)
            continue;
        for (int s = 0; s < op->cn; s++)
            for (int w = 0; w < KAD_CORRECT_WINDOW; w++) {
                rq_t *rq = &op->slot[s].rq[w];
                if (rq->st != RQ_SENT || rq->sid != sid ||
                    nodus_key_cmp(&op->c[s].id, id) != 0)
                    continue;
                if (rq->repeated) {
                    rq_end(n, op, s, rq, NULL);
                } else {
                    rq->repeated = true;
                    rq->st = RQ_WAITING;
                }
            }
    }
    n->again = true;
}

static void session_over(kad_node_t *n, const nodus_key_t *id, uint64_t sid) {
    requests_broken(n, id, sid);
    kad_lookup_on_closed(n->lookups, id, sid, n->now.ms);
}

static kad_session_ref_t own_session(const nodus_key_t *id, uint64_t sid) {
    kad_session_ref_t ref;
    ref.incoming = false;
    ref.sid = sid;
    ref.peer = *id;
    return ref;
}

void rq_start(op_t *op, int slot, rq_t *rq, kad_method_t method, int arg,
              uint64_t now, uint64_t until) {
    (void)slot;
    memset(rq, 0, sizeof(*rq));
    rq->st = RQ_WAITING;
    rq->method = method;
    rq->arg = arg;
    rq->full = until - now >= KAD_HOLDER_MS;
    rq->deadline = rq->full ? now + KAD_HOLDER_MS : until;
    op->open++;
}

static void rq_send(kad_node_t *n, op_t *op, int slot, rq_t *rq) {
    const kad_contact_t *to = &op->c[slot];

    while (rq->st == RQ_WAITING && n->now.ms < rq->deadline) {
        kad_session_t s = kad_routing_connect(n->rt, &to->id, &to->addr, 1,
                                              rq->deadline, n->now.ms);
        if (s == KAD_SESSION_DIALING)
            return;
        if (s == KAD_SESSION_NONE)
            break;

        uint64_t sid = 0, tx = kad_routing_next_number(n->rt);
        uint8_t *buf = NULL;
        kad_routing_session(n->rt, &to->id, &sid, NULL);
        size_t len = client_op(op) ? client_frame(n, op, slot, rq, tx, &buf)
                                   : keep_frame(n, op, slot, rq, tx, &buf);
        if (len == 0) {
            free(buf);
            break;
        }
        kad_session_ref_t ref = own_session(&to->id, sid);
        int rc = n->owner.send(n->owner.ctx, &ref, buf, len);
        free(buf);
        if (rc == 0) {
            rq->st = RQ_SENT;
            rq->tx = tx;
            rq->sid = sid;
            n->count.sent[rq->method][KAD_REQUEST]++;
            n->count.requests[op->phase == PH_CORRECT ? KAD_FOR_CORRECT
                                                      : op->cause][rq->method]++;
            return;
        }
        session_over(n, &to->id, sid);
        if (rq->repeated)
            break;
        rq->repeated = true;
    }
    if (rq->st == RQ_WAITING)
        rq_end(n, op, slot, rq, NULL);
}

void op_drive(kad_node_t *n, op_t *op) {
    for (int s = 0; s < op->cn && op->open > 0; s++)
        for (int w = 0; w < KAD_CORRECT_WINDOW; w++) {
            rq_t *rq = &op->slot[s].rq[w];
            if (rq->st == RQ_WAITING) {
                rq_send(n, op, s, rq);
            } else if (rq->st == RQ_SENT && n->now.ms >= rq->deadline) {
                if (rq->full)
                    kad_routing_peer_timed_out(n->rt, &op->c[s].id);
                rq_end(n, op, s, rq, NULL);
            }
        }
}

void op_drop_requests(op_t *op) {
    for (int s = 0; s < op->cn; s++)
        for (int w = 0; w < KAD_CORRECT_WINDOW; w++)
            op->slot[s].rq[w].st = RQ_FREE;
    op->open = 0;
}

/** An answer or error of M2 to M4. */
static void on_holder_answer(kad_node_t *n, const kad_session_ref_t *s,
                             const kad_msg_t *msg) {
    for (int i = 0; i < n->op_count; i++) {
        op_t *op = n->ops[i];
        if (op->dead || op->open == 0)
            continue;
        for (int c = 0; c < op->cn; c++)
            for (int w = 0; w < KAD_CORRECT_WINDOW; w++) {
                rq_t *rq = &op->slot[c].rq[w];
                if (rq->st != RQ_SENT || rq->tx != msg->t ||
                    rq->sid != s->sid || rq->method != msg->method ||
                    nodus_key_cmp(&op->c[c].id, &s->peer) != 0)
                    continue;
                kad_routing_peer_answered(n->rt, &s->peer);
                rq_end(n, op, c, rq, msg);
                return;
            }
    }
    n->count.stray_answers++;
}

/* ── Ops ─────────────────────────────────────────────────────────── */

op_t *op_new(kad_node_t *n, op_type_t type, kad_cause_t cause) {
    if (n->op_count == n->op_cap) {
        int cap = n->op_cap ? 2 * n->op_cap : 16;
        op_t **ops = realloc(n->ops, (size_t)cap * sizeof(ops[0]));
        if (!ops)
            return NULL;
        n->ops = ops;
        n->op_cap = cap;
    }
    op_t *op = calloc(1, sizeof(*op));
    if (!op)
        return NULL;
    op->number = ++n->last_op;
    op->type = type;
    op->cause = cause;
    op->self_at = -1;
    n->ops[n->op_count++] = op;
    return op;
}

void op_end(kad_node_t *n, op_t *op) {
    if (op->dead)
        return;
    if (op->lookup != 0) {
        kad_lookup_cancel(n->lookups, op->lookup);
        n->running[op->cause]--;
        op->lookup = 0;
    }
    op_drop_requests(op);
    if (client_op(op))
        client_release(n, op);
    else
        keep_release(n, op);
    op->dead = true;
    n->again = true;
}

static void reap(kad_node_t *n) {
    int kept = 0;
    for (int i = 0; i < n->op_count; i++) {
        if (n->ops[i]->dead)
            free(n->ops[i]);
        else
            n->ops[kept++] = n->ops[i];
    }
    n->op_count = kept;
}

bool node_lookup_free(const kad_node_t *n, kad_cause_t cause) {
    int clients = n->running[KAD_FOR_PUT] + n->running[KAD_FOR_GET];
    int own = n->running[KAD_FOR_REPUBLISH] + n->running[KAD_FOR_MAINTAIN] +
              n->running[KAD_FOR_REFRESH];
    if (cause == KAD_FOR_PUT || cause == KAD_FOR_GET)
        return clients < KAD_CLIENT_LOOKUPS;
    return own < KAD_LOOKUPS_MAX - KAD_CLIENT_LOOKUPS;
}

static void lookup_done(void *ctx, const kad_lookup_result_t *res) {
    kad_node_t *n = ctx;
    kad_cause_t cause = KAD_FOR_REFRESH;        /* the only ones without op */

    for (int i = 0; i < n->op_count; i++) {
        op_t *op = n->ops[i];
        if (op->dead || op->lookup != res->lookup)
            continue;
        op->lookup = 0;
        op->looked = true;
        op->looked_ms = n->now.ms;
        op->res = *res;
        cause = op->cause;
        break;
    }
    n->running[cause]--;
    n->count.lookup_asked[cause] += (uint64_t)res->asked;
    if (res->outcome == KAD_LOOKUP_CUT)
        n->count.lookups_cut++;
    n->again = true;
}

bool op_lookup(kad_node_t *n, op_t *op, const nodus_key_t *key) {
    op->lookup = kad_lookup_start(n->lookups, key, false, lookup_done, n,
                                  n->now.ms);
    if (op->lookup == 0)
        return false;
    op->looked = false;
    op->phase = PH_LOOKUP;
    n->running[op->cause]++;
    n->count.lookups[op->cause]++;
    return true;
}

void node_refresh_lookup(kad_node_t *n, const nodus_key_t *target) {
    if (kad_lookup_start(n->lookups, target, true, lookup_done, n,
                         n->now.ms) != 0) {
        n->running[KAD_FOR_REFRESH]++;
        n->count.lookups[KAD_FOR_REFRESH]++;
    }
}

void op_take_closest(op_t *op) {
    op->looked = false;
    op->complete = op->res.outcome == KAD_LOOKUP_COMPLETE;
    op->cn = op->res.count;
    op->self_at = op->res.self_at;
    memcpy(op->c, op->res.closest, sizeof(op->c));
}

/* ── Admission ───────────────────────────────────────────────────── */

static void send_answer(kad_node_t *n, const kad_session_ref_t *to,
                        const uint8_t *buf, size_t len, kad_method_t method,
                        kad_type_t type);

static void send_error(kad_node_t *n, const kad_session_ref_t *to, uint64_t t,
                       kad_method_t method, uint64_t code, const char *msg) {
    uint8_t buf[256];
    size_t len = kad_wire_error(buf, sizeof(buf), t, method, code, msg);
    send_answer(n, to, buf, len, method, KAD_ERROR);
}

static void answer_store(kad_node_t *n, const origin_t *to,
                         const kad_put_out_t *out) {
    const kad_record_t *newer = NULL;
    uint8_t code = KAD_STORE_STORED;
    size_t cap = KAD_WIRE_SMALL_MAX;

    switch (out->result) {
    case KAD_PUTRES_STORED:
    case KAD_PUTRES_HELD:
        break;
    case KAD_PUTRES_NEWER:
        code = KAD_STORE_NEWER;
        newer = &out->newer.rec;
        cap = kad_wire_records_cap(&newer, 1);
        break;
    case KAD_PUTRES_REFUSED:
        code = KAD_STORE_REFUSED;
        break;
    default:
        send_error(n, &to->session, to->t, KAD_STORE, NODUS_ERR_INTERNAL_ERROR,
                   "store failed");
        return;
    }
    uint8_t *buf = malloc(cap);
    if (!buf)
        return;                 /* the asker's time-out: "no answer"        */
    size_t len = kad_wire_store_answer(buf, cap, to->t, code, out->reason,
                                       newer);
    send_answer(n, &to->session, buf, len, KAD_STORE, KAD_ANSWER);
    free(buf);
}

static void admitted(kad_node_t *n, const origin_t *from,
                     const kad_put_out_t *out) {
    if (from->what == FROM_PEER) {
        answer_store(n, from, out);
        return;
    }
    for (int i = 0; from->what == FROM_OP && i < n->op_count; i++) {
        op_t *op = n->ops[i];
        if (op->number != from->op || op->dead || op->phase != from->phase)
            continue;
        op->open--;
        if (client_op(op))
            client_admitted(n, op, from->slot, out);
        else
            keep_admitted(n, op, from->slot, out);
        return;
    }
}

static kad_name_t name_known(void *ctx, const nodus_key_t *writer) {
    (void)writer;
    return *(const kad_name_t *)ctx;
}

static void admit_with(kad_node_t *n, const kad_record_t *rec, kad_name_t name,
                       const origin_t *from) {
    kad_put_out_t out;
    kad_store_put(n->store, rec, n->now.wall, name_known, &name, &out);
    admitted(n, from, &out);
    kad_put_out_free(&out);
}

static bool wait_room(const kad_node_t *n, const origin_t *from, uint64_t size) {
    uint64_t peer = 0;
    for (int i = 0; from->what == FROM_PEER && i < n->wait_count; i++) {
        const origin_t *o = &n->waits[i].from;
        if (o->what == FROM_PEER && o->session.sid == from->session.sid &&
            o->session.incoming == from->session.incoming)
            peer += n->waits[i].rec->size;
    }
    return n->wait_count < KAD_NAME_WAITS &&
           n->count.name_room + size <= KAD_NAME_ROOM &&
           peer + size <= KAD_NAME_PEER_ROOM;
}

void node_admit(kad_node_t *n, const kad_record_t *rec, const origin_t *from) {
    kad_put_out_t out;
    uint8_t reason = KAD_REASON_NONE;

    /* Without a signature check first: it only says whether the chain would be
     * asked. The store checks everything itself. */
    if (kad_life_check(rec->kind, rec->end, n->now.wall, KAD_NAME_NOT_ASKED,
                       &reason) != KAD_ASK_NAME) {
        admit_with(n, rec, KAD_NAME_UNREADABLE, from);
        return;
    }

    memset(&out, 0, sizeof(out));
    out.result = KAD_PUTRES_REFUSED;
    switch (kad_record_authentic(rec, &out.reason)) {
    case KAD_OK:
        break;
    case KAD_REFUSED:
        admitted(n, from, &out);
        return;
    default:
        out.result = KAD_PUTRES_FAULT;
        admitted(n, from, &out);
        return;
    }

    held_t *copy = wait_room(n, from, node_record_size(rec))
                 ? held_new(rec, NULL) : NULL;
    if (!copy) {
        out.reason = KAD_REASON_BUSY;
        admitted(n, from, &out);
        return;
    }
    uint64_t ask = ++n->last_ask;
    n->count.names_asked++;
    if (n->owner.ask_name(n->owner.ctx, &rec->writer, ask) != 0) {
        free(copy);
        admit_with(n, rec, KAD_NAME_UNREADABLE, from);
        return;
    }
    wait_t *w = &n->waits[n->wait_count++];
    w->ask = ask;
    w->deadline = n->now.ms + KAD_NAME_MS;
    w->from = *from;
    w->rec = copy;
    n->count.name_room += copy->size;
}

/** The order of the others stays. */
static void wait_settle(kad_node_t *n, int i, kad_name_t name) {
    wait_t w = n->waits[i];
    n->wait_count--;
    memmove(&n->waits[i], &n->waits[i + 1],
            (size_t)(n->wait_count - i) * sizeof(n->waits[0]));
    n->count.name_room -= w.rec->size;
    admit_with(n, &w.rec->rec, name, &w.from);
    free(w.rec);
    n->again = true;
}

/* ── The holder's side: M1 to M4 ─────────────────────────────────── */

static incoming_t *incoming_find(const kad_node_t *n,
                                 const kad_session_ref_t *s) {
    for (int i = 0; s->incoming && i < n->incoming_count; i++)
        if (n->incoming[i].ref.sid == s->sid)
            return &n->incoming[i];
    return NULL;
}

/** Forget a session, whoever ended it. */
static void session_gone(kad_node_t *n, const kad_session_ref_t *s) {
    kad_session_ref_t ref = *s;         /* s may stand in what is removed   */

    for (int i = 0; i < n->wait_count; i++) {
        origin_t *o = &n->waits[i].from;
        if (o->what == FROM_PEER && o->session.sid == ref.sid &&
            o->session.incoming == ref.incoming)
            o->what = FROM_NOBODY;      /* the record is judged all the same */
    }
    if (!ref.incoming) {
        session_over(n, &ref.peer, ref.sid);
        return;
    }
    incoming_t *in = incoming_find(n, &ref);
    if (in)
        *in = n->incoming[--n->incoming_count];
}

static void send_answer(kad_node_t *n, const kad_session_ref_t *to,
                        const uint8_t *buf, size_t len, kad_method_t method,
                        kad_type_t type) {
    if (len == 0)
        return;
    if (n->owner.send(n->owner.ctx, to, buf, len) == 0)
        n->count.sent[method][type]++;
    else
        session_gone(n, to);
}

int node_read(kad_node_t *n, const kad_want_t *want, kad_store_page_t *page) {
    if (want->kind == KAD_KIND_OPEN)
        return kad_store_get_page(n->store, &want->key,
                                  want->has_writer ? &want->writer : NULL,
                                  want->has_after ? &want->after : NULL,
                                  want->budget, n->now.wall, page);

    memset(page, 0, sizeof(*page));
    page->recs = calloc(1, sizeof(page->recs[0]));
    if (!page->recs)
        return KAD_HOLDER_UNREADABLE;
    int code = kad_store_get_owned(n->store, &want->key, n->now.wall,
                                   &page->recs[0]);
    if (code == KAD_HOLDER_RECORDS) {
        const nodus_key_t *writer = &page->recs[0].rec.writer;
        page->n = 1;
        if ((want->has_writer && nodus_key_cmp(writer, &want->writer) != 0) ||
            (want->has_after && nodus_key_cmp(writer, &want->after) <= 0))
            code = KAD_HOLDER_NOTHING;
    }
    if (code != KAD_HOLDER_RECORDS)
        kad_store_page_free(page);
    return code;
}

static void answer_find(kad_node_t *n, const kad_session_ref_t *s,
                        const kad_msg_t *msg) {
    uint8_t buf[KAD_WIRE_SMALL_MAX];
    kad_contact_t nodes[KAD_K];
    size_t count = kad_routing_closest(n->rt, &msg->target, &s->peer, nodes,
                                       KAD_K);
    size_t len = kad_wire_find_answer(buf, sizeof(buf), msg->t, nodes, count);
    send_answer(n, s, buf, len, KAD_FIND, KAD_ANSWER);
}

static void answer_get(kad_node_t *n, const kad_session_ref_t *s,
                       const kad_msg_t *msg) {
    kad_store_page_t page;
    int code = node_read(n, &msg->want, &page);
    const kad_record_t **recs = NULL;
    uint8_t *buf = NULL;
    size_t cap = KAD_WIRE_SMALL_MAX;

    if (code == KAD_HOLDER_RECORDS) {
        recs = malloc(page.n * sizeof(recs[0]));
        for (size_t i = 0; recs && i < page.n; i++)
            recs[i] = &page.recs[i].rec;
        if (recs)
            cap = kad_wire_records_cap(recs, page.n);
        else
            code = KAD_HOLDER_UNREADABLE;
    }
    if ((buf = malloc(cap)) != NULL) {
        size_t len = kad_wire_get_answer(buf, cap, msg->t, (uint8_t)code, recs,
                                         page.n, page.more, page.next_size);
        send_answer(n, s, buf, len, KAD_GET, KAD_ANSWER);
    }
    free(buf);
    free(recs);
    kad_store_page_free(&page);
}

static void answer_offer(kad_node_t *n, const kad_session_ref_t *s,
                         const kad_msg_t *msg) {
    uint8_t buf[KAD_WIRE_SMALL_MAX];
    uint8_t ans[KAD_STORE_OFFER_MAX];

    for (size_t i = 0; i < msg->offer_count; i++) {
        const kad_offer_t *o = &msg->offers[i];
        ans[i] = (uint8_t)kad_store_offer_answer(n->store, msg->kind, &msg->key,
                                                 &o->writer, o->seq, o->end,
                                                 &o->digest, n->now.wall);
        /* "Received", for rule (b) of 4.8. The maintenance time stays. */
        if (ans[i] == KAD_OFFER_HAVE)
            kad_store_mark_published(n->store, msg->kind, &msg->key, &o->writer,
                                     &o->digest, n->now.wall);
    }
    size_t len = kad_wire_offer_answer(buf, sizeof(buf), msg->t, ans,
                                       msg->offer_count);
    send_answer(n, s, buf, len, KAD_OFFER, KAD_ANSWER);
}

static void on_request(kad_node_t *n, const kad_session_ref_t *s, uint32_t ip,
                       const kad_msg_t *msg) {
    int in_flight = 0;
    origin_t from;

    /* On the role list now, not only when the session opened (4.4 rule 2). */
    if (n->owner.role(n->owner.ctx, &s->peer) == KAD_ROLE_NO)
        return;
    if (s->incoming)
        kad_routing_on_request(n->rt, &s->peer, ip, msg->port, n->now.ms);

    /* Everything but a store that waits for the chain is answered at once. */
    for (int i = 0; i < n->wait_count; i++) {
        const origin_t *o = &n->waits[i].from;
        if (o->what == FROM_PEER && o->session.sid == s->sid &&
            o->session.incoming == s->incoming)
            in_flight++;
    }
    if (in_flight >= KAD_SESSION_BUSY) {
        n->count.busy_peers++;
        send_error(n, s, msg->t, msg->method, KAD_WIRE_ERR_BUSY, "busy");
        return;
    }

    switch (msg->method) {
    case KAD_FIND:
        answer_find(n, s, msg);
        break;
    case KAD_STORE:
        memset(&from, 0, sizeof(from));
        from.what = FROM_PEER;
        from.session = *s;
        from.t = msg->t;
        node_admit(n, &msg->recs[0], &from);
        break;
    case KAD_GET:
        answer_get(n, s, msg);
        break;
    default:
        answer_offer(n, s, msg);
    }
}

/* ── Frames ──────────────────────────────────────────────────────── */

static void old_frame(kad_node_t *n, const kad_session_ref_t *s) {
    incoming_t *in = incoming_find(n, s);
    bool *logged = in ? &in->old_logged : &n->old_logged;
    uint64_t *at = in ? &in->old_logged_ms : &n->old_logged_ms;

    n->count.old_frames++;
    if (*logged && n->now.ms - *at < OLD_LOG_MS)
        return;
    *logged = true;
    *at = n->now.ms;
    QGP_LOG_INFO(LOG_TAG, "dropped a frame of the old DHT from node "
                 "%02x%02x%02x%02x", s->peer.bytes[0], s->peer.bytes[1],
                 s->peer.bytes[2], s->peer.bytes[3]);
}

static void new_frame(kad_node_t *n, const kad_session_ref_t *s,
                      const uint8_t *frame, size_t len) {
    const incoming_t *in = incoming_find(n, s);
    uint32_t ip = in ? in->ip : 0;
    kad_msg_t msg;

    if (s->incoming && (!in || nodus_key_cmp(&in->ref.peer, &s->peer) != 0))
        return;                         /* no such session was reported     */

    kad_verdict_t v = kad_wire_decode(frame, len, &msg);
    if (v == KAD_REFUSED) {
        n->count.bad_frames++;
        n->owner.close(n->owner.ctx, s);
        session_gone(n, s);
        return;
    }
    if (v != KAD_OK)
        return;

    n->count.received[msg.method][msg.type]++;
    if (msg.type == KAD_REQUEST) {
        on_request(n, s, ip, &msg);
    } else if (s->incoming) {
        n->count.stray_answers++;       /* nothing was asked on it          */
    } else if (msg.method != KAD_FIND) {
        on_holder_answer(n, s, &msg);
    } else {
        if (!kad_routing_asked(n->rt, msg.t))
            n->count.stray_answers++;
        if (msg.type == KAD_ANSWER)
            kad_lookup_on_answer(n->lookups, &s->peer, s->sid, msg.t, msg.nodes,
                                 msg.node_count, n->now.ms);
        else
            kad_lookup_on_error(n->lookups, &s->peer, s->sid, msg.t, n->now.ms);
    }
    kad_msg_free(&msg);
}

/* ── The table's transport ───────────────────────────────────────── */

static kad_role_t tp_role(void *ctx, const nodus_key_t *id) {
    kad_node_t *n = ctx;
    return n->owner.role(n->owner.ctx, id);
}

static int tp_dial(void *ctx, const kad_contact_t *to, uint64_t sid) {
    kad_node_t *n = ctx;
    return n->owner.dial(n->owner.ctx, to, sid);
}

static void tp_close(void *ctx, const nodus_key_t *id, uint64_t sid) {
    kad_node_t *n = ctx;
    kad_session_ref_t ref = own_session(id, sid);
    n->owner.close(n->owner.ctx, &ref);
    requests_broken(n, id, sid);
}

static int tp_find_node(void *ctx, const nodus_key_t *id, uint64_t sid,
                        uint64_t tx, const nodus_key_t *target) {
    kad_node_t *n = ctx;
    kad_session_ref_t ref = own_session(id, sid);
    uint8_t buf[256];
    size_t len = kad_wire_find(buf, sizeof(buf), tx, target, n->port);
    if (len == 0 || n->owner.send(n->owner.ctx, &ref, buf, len) != 0) {
        requests_broken(n, id, sid);
        return -1;
    }
    n->count.sent[KAD_FIND][KAD_REQUEST]++;
    return 0;
}

static void on_entered(void *ctx, const kad_entered_t *ev) {
    keep_entered(ctx, ev);
}

/* ── Work ────────────────────────────────────────────────────────── */

static uint64_t requests_due(const op_t *op) {
    uint64_t due = UINT64_MAX;
    for (int s = 0; s < op->cn && op->open > 0; s++)
        for (int w = 0; w < KAD_CORRECT_WINDOW; w++)
            if (op->slot[s].rq[w].st != RQ_FREE)
                due = earlier(due, op->slot[s].rq[w].deadline);
    return due;
}

static void set_due(kad_node_t *n) {
    uint64_t due = n->again ? n->now.ms : keep_due(n);
    for (int i = 0; i < n->op_count; i++) {
        const op_t *op = n->ops[i];
        due = earlier(due, requests_due(op));
        due = earlier(due, client_op(op) ? client_due(op) : keep_op_due(n, op));
    }
    for (int i = 0; i < n->wait_count; i++)
        due = earlier(due, n->waits[i].deadline);
    n->due = due;
}

static void pump(kad_node_t *n) {
    for (int round = 0; round < PUMP_ROUNDS; round++) {
        n->again = false;
        for (int i = 0; i < n->wait_count; )
            if (n->waits[i].deadline <= n->now.ms)
                wait_settle(n, i, KAD_NAME_UNREADABLE);
            else
                i++;
        client_dispatch(n);
        for (int i = 0; i < n->op_count; i++) {
            op_t *op = n->ops[i];
            if (op->dead)
                continue;
            if (client_op(op))
                client_step(n, op);
            else
                keep_step(n, op);
        }
        keep_start(n);
        reap(n);
        if (!n->again)
            break;
    }
    set_due(n);
}

void node_enter(kad_node_t *n, const kad_now_t *now) {
    uint64_t ms = n->now.ms;
    n->now = *now;
    if (n->now.ms < ms)
        n->now.ms = ms;
    kad_lookup_tick(n->lookups, n->now.ms);
    if (n->due <= n->now.ms)            /* what is late is late already     */
        pump(n);
}

void node_leave(kad_node_t *n) {
    pump(n);
}

/* ── Public ──────────────────────────────────────────────────────── */

kad_node_t *kad_node_new(const nodus_key_t *self, uint16_t port,
                         kad_store_t *store, const kad_owner_t *owner) {
    if (!self || port == 0 || !store || !owner || !owner->role || !owner->dial ||
        !owner->close || !owner->send || !owner->ask_name || !owner->put_done ||
        !owner->get_done)
        return NULL;
    kad_node_t *n = calloc(1, sizeof(*n));
    if (!n)
        return NULL;
    n->self = *self;
    n->port = port;
    n->store = store;
    n->owner = *owner;

    kad_transport_t tp = { n, tp_role, tp_dial, tp_close, tp_find_node };
    kad_routing_events_t ev = { n, on_entered };
    n->rt = kad_routing_new(self, &tp, &ev);
    n->lookups = n->rt ? kad_lookups_new(n->rt, KAD_LOOKUPS_MAX) : NULL;
    n->waits = calloc(KAD_NAME_WAITS, sizeof(n->waits[0]));
    n->incoming = calloc(KAD_CONNS_MAX, sizeof(n->incoming[0]));
    n->conns = calloc(KAD_CONNS_MAX, sizeof(n->conns[0]));
    n->identities = calloc(KAD_IDENTITIES_MAX, sizeof(n->identities[0]));
    if (!n->lookups || !n->waits || !n->incoming || !n->conns ||
        !n->identities || keep_new(n) != 0) {
        kad_node_free(n);
        return NULL;
    }
    return n;
}

void kad_node_free(kad_node_t *n) {
    if (!n)
        return;
    if (n->lookups)
        for (int i = 0; i < n->op_count; i++)
            op_end(n, n->ops[i]);
    reap(n);
    free(n->ops);
    for (int i = 0; i < n->wait_count; i++)
        free(n->waits[i].rec);
    free(n->waits);
    client_free(n);
    keep_free(n);
    free(n->incoming);
    kad_lookups_free(n->lookups);
    kad_routing_free(n->rt);
    free(n);
}

void kad_node_tick(kad_node_t *n, const kad_now_t *now) {
    node_enter(n, now);
    node_leave(n);
}

uint64_t kad_node_next_due(const kad_node_t *n) {
    return earlier(n->due, kad_lookup_next_due(n->lookups));
}

void kad_node_on_dial(kad_node_t *n, const nodus_key_t *id, uint64_t sid,
                      bool ok, const kad_now_t *now) {
    node_enter(n, now);
    kad_lookup_on_dial(n->lookups, id, sid, ok, n->now.ms);
    node_leave(n);
}

int kad_node_on_incoming(kad_node_t *n, const kad_session_ref_t *s, uint32_t ip,
                         const kad_now_t *now) {
    n->now = *now;
    if (!s->incoming || n->incoming_count == KAD_CONNS_MAX ||
        incoming_find(n, s))
        return -1;
    incoming_t *in = &n->incoming[n->incoming_count++];
    memset(in, 0, sizeof(*in));
    in->ref = *s;
    in->ip = ip;
    return 0;
}

void kad_node_on_closed(kad_node_t *n, const kad_session_ref_t *s,
                        const kad_now_t *now) {
    node_enter(n, now);
    session_gone(n, s);
    node_leave(n);
}

kad_frame_t kad_node_on_frame(kad_node_t *n, const kad_session_ref_t *s,
                              const uint8_t *frame, size_t len,
                              const kad_now_t *now) {
    kad_frame_t whose = kad_wire_classify(frame, len);
    if (whose == KAD_FRAME_OTHER)
        return whose;
    node_enter(n, now);
    if (whose == KAD_FRAME_OLD)
        old_frame(n, s);
    else
        new_frame(n, s, frame, len);
    node_leave(n);
    return whose;
}

void kad_node_on_role_list(kad_node_t *n, const kad_now_t *now) {
    node_enter(n, now);
    kad_lookup_on_role_list(n->lookups, n->now.ms);
    node_leave(n);
}

void kad_node_on_name(kad_node_t *n, uint64_t ask, kad_name_t name,
                      const kad_now_t *now) {
    node_enter(n, now);
    if (name != KAD_NAME_HAS && name != KAD_NAME_NONE)
        name = KAD_NAME_UNREADABLE;
    for (int i = 0; i < n->wait_count; i++)
        if (n->waits[i].ask == ask) {
            wait_settle(n, i, name);
            break;
        }
    node_leave(n);
}

void kad_node_counters(const kad_node_t *n, kad_counters_t *out) {
    *out = n->count;
    out->lookups_running = kad_lookup_running(n->lookups);
    out->client_requests = 0;
    out->jobs = 0;
    for (int i = 0; i < n->op_count; i++) {
        if (client_op(n->ops[i]))
            out->client_requests++;
        else
            out->jobs++;
    }
}

const kad_routing_t *kad_node_routing(const kad_node_t *n) {
    return n->rt;
}
