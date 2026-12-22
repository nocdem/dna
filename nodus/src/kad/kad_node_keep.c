/**
 * Nodus — DHT node: keeping the copies (4.8), refresh (4.4 rule 5) and first
 * contacts (4.9).
 * Contracts and the governing record: kad_node.h; shape: kad_node_internal.h.
 *
 * One run (OP_KEEP) serves one key: a lookup, then its due entries, up to 64 at a
 * time, are offered to the closest set; entry by entry the record goes to those
 * that want it, a newer version is fetched from one that has it, and the outcome
 * is drawn (entry_settle). Republish and maintenance differ in what starts them
 * and in the time the end of the run sets. A transfer (OP_TRANSFER) is the same
 * without the lookup, with the new contact as the only holder.
 */

#include "kad_node_internal.h"

#include <stdlib.h>
#include <string.h>

#include "crypto/utils/qgp_safe_string.h"   /* unsafe-string poison guard */

#define CHECK_SEC       60      /* a due list is looked at this far ahead   */
#define CHECK_MS        60000u
#define SWEEP_STEP      256     /* ended records deleted in one step        */
#define WALK_STEP       64      /* rows of a due list passed in one step    */
#define TRANSFER_STEP   64      /* rows looked at for a contact in one step */

/* ── Unfinished maintenance ──────────────────────────────────────── */

static size_t bucket_of(const nodus_key_t *key, const nodus_key_t *writer) {
    return ((size_t)(key->bytes[0] ^ writer->bytes[0]) << 8 |
            (size_t)(key->bytes[1] ^ writer->bytes[1])) % UNFINISHED_BUCKETS;
}

/** The place that points to the record's item, or to the NULL behind the last. */
static unfinished_t **unfinished_find(kad_node_t *n, uint8_t kind,
                                      const nodus_key_t *key,
                                      const nodus_key_t *writer) {
    unfinished_t **p = &n->unfinished[bucket_of(key, writer)];
    while (*p && ((*p)->kind != kind || nodus_key_cmp(&(*p)->key, key) != 0 ||
                  nodus_key_cmp(&(*p)->writer, writer) != 0))
        p = &(*p)->next;
    return p;
}

static void unfinished_drop(kad_node_t *n, unfinished_t **p) {
    unfinished_t *u = *p;
    if (u) {
        *p = u->next;
        free(u);
        n->unfinished_count--;
    }
}

/** Repeat the maintenance of this record at its next hourly republish time. */
static void unfinished_set(kad_node_t *n, uint8_t kind, const nodus_key_t *key,
                           const nodus_key_t *writer) {
    uint32_t offset = 0;
    unfinished_t **p = unfinished_find(n, kind, key, writer);

    if (!*p) {
        unfinished_t *u = n->unfinished_count < KAD_STORE_DEFAULT_NODE_RECORDS
                        ? calloc(1, sizeof(*u)) : NULL;
        if (!u) {
            /* Cannot be remembered: go through the whole list again. */
            n->walks[1].started = false;
            n->walks[1].check_ms = n->now.ms + 1000ull * KAD_STORE_REPUBLISH_SEC;
            return;
        }
        u->kind = kind;
        u->key = *key;
        u->writer = *writer;
        *p = u;
        n->unfinished_count++;
    }
    kad_store_offset(&n->self, key, &offset);
    (*p)->retry_wall = n->now.wall + KAD_STORE_REPUBLISH_SEC + offset;
}

/* ── Room ────────────────────────────────────────────────────────── */

static void body_release(kad_node_t *n, op_t *op) {
    kad_store_rec_free(&op->body);
    n->count.keep_room -= op->keep_room;
    if (op->keep_room > 0)
        n->again = true;
    op->keep_room = 0;
}

/** One entry always gets through, however large it is. */
static bool body_room(kad_node_t *n, op_t *op, uint64_t bytes) {
    if (n->count.keep_room > 0 && n->count.keep_room + bytes > KAD_KEEP_ROOM)
        return false;
    n->count.keep_room += bytes;
    op->keep_room = bytes;
    return true;
}

/* ── One run ─────────────────────────────────────────────────────── */

static int others(const op_t *op) {
    return op->cn - (op->self_at >= 0 ? 1 : 0);
}

/** The database failed. The rows are still due: walk to them again later. */
static void walks_again(kad_node_t *n) {
    for (int i = 0; i < 2; i++) {
        n->walks[i].started = false;
        n->walks[i].check_ms = n->now.ms + CHECK_MS;
    }
}

static void store_failed(kad_node_t *n, op_t *op) {
    walks_again(n);
    op_end(n, op);
}

static void mark_offered(kad_node_t *n, const op_t *op,
                         const kad_store_entry_t *e) {
    if (kad_store_mark_published(n->store, op->kind, &op->key, &e->writer,
                                 &e->digest, n->now.wall) < 0)
        walks_again(n);
}

/** The key is through. */
static void run_done(kad_node_t *n, op_t *op) {
    if (op->type == OP_KEEP && op->rerun) {
        op->rerun = false;
        op->walking = false;
        op->phase = PH_LOOK_AGAIN;
        return;
    }
    op_end(n, op);
}

/** Take the next due entries of the key, one step. */
static void entries_load(kad_node_t *n, op_t *op) {
    kad_store_entry_t found[KAD_STORE_OFFER_MAX];
    size_t got = 0;

    op->entries = 0;
    op->cur = 0;
    if (kad_store_key_entries(n->store, op->kind, &op->key,
                              op->walking ? &op->walk : NULL, n->now.wall,
                              found, KAD_STORE_OFFER_MAX, &got,
                              &op->walk_more) != 0) {
        store_failed(n, op);
        return;
    }
    for (size_t i = 0; i < got; i++) {
        kad_store_times_t t;
        int rc = kad_store_times(n->store, op->kind, &op->key, &found[i].writer,
                                 n->now.wall, &t);
        if (rc < 0) {
            store_failed(n, op);
            return;
        }
        bool maintain = t.maintain_at <= n->now.wall;
        if (rc == 0 || (!maintain && t.republish_at > n->now.wall))
            continue;
        if (!op->complete) {
            /* Cut: nothing may be concluded; both come again in an hour. */
            mark_offered(n, op, &found[i]);
            if (maintain)
                unfinished_set(n, op->kind, &op->key, &found[i].writer);
            continue;
        }
        op->entry[op->entries] = found[i];
        op->maintain[op->entries] = maintain;
        op->entries++;
    }
    if (got > 0) {
        op->walking = true;
        op->walk = found[got - 1].writer;
    }
}

static void offer_begin(kad_node_t *n, op_t *op) {
    op->phase = PH_OFFER;
    for (int i = 0; i < op->entries; i++)
        mark_offered(n, op, &op->entry[i]);
    for (int s = 0; s < op->cn; s++) {
        memset(op->slot[s].at, AT_NONE, sizeof(op->slot[s].at));
        if (s != op->self_at)
            rq_start(op, s, &op->slot[s].rq[0], KAD_OFFER, 0, n->now.ms,
                     n->now.ms + KAD_HOLDER_MS);
    }
}

static int count_at(const op_t *op, uint8_t state) {
    int count = 0;
    for (int s = 0; s < op->cn; s++)
        if (s != op->self_at && op->slot[s].at[op->cur] == state)
            count++;
    return count;
}

/** The record of the current entry, if it is still the version offered. */
static bool body_load(kad_node_t *n, op_t *op) {
    const kad_store_entry_t *e = &op->entry[op->cur];
    kad_want_t want;
    kad_store_page_t page;
    nodus_key_t digest;
    bool same = false;

    memset(&want, 0, sizeof(want));
    want.kind = op->kind;
    want.key = op->key;
    want.has_writer = true;
    want.writer = e->writer;
    want.budget = KAD_STORE_PAGE_BYTES;
    if (node_read(n, &want, &page) == KAD_HOLDER_RECORDS &&
        kad_record_digest(&page.recs[0].rec, &digest) == 0 &&
        nodus_key_cmp(&digest, &e->digest) == 0) {
        op->body = page.recs[0];
        memset(&page.recs[0], 0, sizeof(page.recs[0]));
        same = true;
    }
    kad_store_page_free(&page);
    return same;
}

/** false: no room for the bodies yet. */
static bool send_begin(kad_node_t *n, op_t *op) {
    int wanted = count_at(op, AT_WANT);
    if (wanted == 0)
        return true;
    if (!body_room(n, op, (uint64_t)wanted * op->entry[op->cur].size))
        return false;
    bool have = body_load(n, op);
    for (int s = 0; s < op->cn; s++) {
        slot_t *sl = &op->slot[s];
        if (s == op->self_at || sl->at[op->cur] != AT_WANT)
            continue;
        sl->at[op->cur] = AT_NONE;
        if (have)
            rq_start(op, s, &sl->rq[0], KAD_STORE, op->cur, n->now.ms,
                     n->now.ms + KAD_HOLDER_MS);
    }
    return true;
}

/** Ask one holder for its newer version. false: there is none to ask. */
static bool fetch_begin(kad_node_t *n, op_t *op) {
    for (int s = 0; s < op->cn; s++) {
        slot_t *sl = &op->slot[s];
        if (s == op->self_at || sl->at[op->cur] != AT_NEWER)
            continue;
        if (op->adopted) {
            /* One was adopted; the next run offers it and meets the others. */
            sl->at[op->cur] = AT_HANDLED;
            continue;
        }
        sl->at[op->cur] = AT_NONE;
        rq_start(op, s, &sl->rq[0], KAD_GET, op->cur, n->now.ms,
                 n->now.ms + KAD_HOLDER_MS);
        return true;
    }
    return false;
}

/** A holder's newer version arrived: check it and let the store decide. */
static void adopt(kad_node_t *n, op_t *op, int slot, const kad_record_t *rec) {
    slot_t *sl = &op->slot[slot];
    kad_request_t asked;
    origin_t from;

    memset(&asked, 0, sizeof(asked));
    asked.kind = op->kind;
    asked.key = op->key;
    asked.writer = &op->entry[op->cur].writer;
    if (kad_record_check_read(rec, &asked, n->now.wall) != KAD_READ_OK ||
        kad_record_digest(rec, &sl->newer) != 0)
        return;                         /* as if it had not answered        */
    sl->at[op->cur] = AT_HANDLED;
    memset(&from, 0, sizeof(from));
    from.what = FROM_OP;
    from.op = op->number;
    from.phase = op->phase;
    from.slot = slot;
    op->open++;
    node_admit(n, rec, &from);
}

/** What the answers for the current entry mean (4.8 rules 3 and 3a). */
static void entry_settle(kad_node_t *n, op_t *op) {
    const kad_store_entry_t *e = &op->entry[op->cur];
    int holding = count_at(op, AT_HAVE) + count_at(op, AT_STORED);
    bool answered = holding + count_at(op, AT_HANDLED) +
                    count_at(op, AT_REFUSED) == others(op);

    if (op->type == OP_TRANSFER)
        return;
    if (op->self_at < 0 && op->cn == KAD_K && holding == KAD_K &&
        !op->adopted &&
        kad_store_remove_if(n->store, op->kind, &op->key, &e->writer,
                            &e->digest) == 1) {
        n->count.handed_off++;
        unfinished_drop(n, unfinished_find(n, op->kind, &op->key, &e->writer));
        return;
    }
    if (!op->maintain[op->cur])
        return;
    if (answered &&
        kad_store_own_maintenance_finished(n->store, op->kind, &op->key,
                                           &e->writer, &e->digest,
                                           n->now.wall) == 1) {
        n->count.maintained++;
        unfinished_drop(n, unfinished_find(n, op->kind, &op->key, &e->writer));
    } else {
        unfinished_set(n, op->kind, &op->key, &e->writer);
    }
}

void keep_step(kad_node_t *n, op_t *op) {
    if (op->phase == PH_LOOKUP) {
        if (!op->looked)
            return;
        op_take_closest(op);
        op->phase = PH_LOAD;
    }
    if (op->phase == PH_LOOK_AGAIN) {
        if (!node_lookup_free(n, op->cause) || !op_lookup(n, op, &op->key))
            return;
        n->again = true;
        return;
    }
    if (op->phase == PH_LOAD) {
        if (op->looked_ms + KAD_REFRESH_MS <= n->now.ms && op->type == OP_KEEP) {
            op->phase = PH_LOOK_AGAIN;          /* the closest set is old   */
            n->again = true;
            return;
        }
        entries_load(n, op);
        if (op->dead)
            return;
        if (op->entries == 0) {
            if (!op->walk_more)
                run_done(n, op);
            n->again = true;
            return;
        }
        offer_begin(n, op);
    }

    for (;;) {
        op_drive(n, op);
        if (op->open > 0)
            return;
        switch (op->phase) {
        case PH_OFFER:
            op->phase = PH_ENTRY;
            op->cur = 0;
            op->adopted = false;
            continue;
        case PH_ENTRY:
            if (!send_begin(n, op))
                return;                         /* tried again at next step */
            op->phase = PH_SEND;
            continue;
        case PH_SEND:
            body_release(n, op);
            op->phase = PH_FETCH;
            continue;
        case PH_FETCH:
            if (fetch_begin(n, op))
                continue;
            entry_settle(n, op);
            if (op->cur + 1 < op->entries) {
                op->cur++;
                op->adopted = false;
                op->phase = PH_ENTRY;
                continue;
            }
            if (op->type == OP_KEEP && op->walk_more) {
                op->phase = PH_LOAD;
                n->again = true;
                return;
            }
            run_done(n, op);
            n->again = true;
            return;
        default:
            return;
        }
    }
}

uint64_t keep_op_due(const kad_node_t *n, const op_t *op) {
    return op->phase == PH_LOAD ? n->now.ms : UINT64_MAX;
}

size_t keep_frame(kad_node_t *n, op_t *op, int slot, const rq_t *rq, uint64_t tx,
                  uint8_t **buf) {
    size_t cap = KAD_WIRE_SMALL_MAX;
    const kad_record_t *rec = &op->body.rec;

    (void)slot;
    if (rq->method == KAD_STORE)
        cap = kad_wire_records_cap(&rec, 1);
    *buf = malloc(cap);
    if (!*buf)
        return 0;
    if (rq->method == KAD_STORE)
        return kad_wire_store(*buf, cap, tx, rec, n->port);
    if (rq->method == KAD_GET) {
        kad_want_t want;
        memset(&want, 0, sizeof(want));
        want.kind = op->kind;
        want.key = op->key;
        want.has_writer = true;
        want.writer = op->entry[rq->arg].writer;
        want.budget = KAD_STORE_PAGE_BYTES;
        return kad_wire_get(*buf, cap, tx, &want, n->port);
    }
    kad_offer_t offers[KAD_STORE_OFFER_MAX];
    for (int i = 0; i < op->entries; i++) {
        offers[i].writer = op->entry[i].writer;
        offers[i].seq = op->entry[i].seq;
        offers[i].end = op->entry[i].end;
        offers[i].digest = op->entry[i].digest;
    }
    return kad_wire_offer(*buf, cap, tx, op->kind, &op->key, offers,
                          (size_t)op->entries, n->port);
}

void keep_answered(kad_node_t *n, op_t *op, int slot, const rq_t *rq,
                   const kad_msg_t *msg) {
    slot_t *sl = &op->slot[slot];

    if (!msg)
        return;                                 /* AT_NONE stays            */
    if (msg->type == KAD_ERROR) {
        /* L20: "busy" on a store is REFUSED, on an offer or get no answer. */
        if (rq->method == KAD_STORE && msg->code == KAD_WIRE_ERR_BUSY)
            sl->at[op->cur] = AT_REFUSED;
        return;
    }
    switch (rq->method) {
    case KAD_OFFER:
        if (msg->ans_count != (size_t)op->entries)
            return;
        for (int i = 0; i < op->entries; i++)
            sl->at[i] = msg->ans[i] == KAD_OFFER_UNREADABLE ? AT_NONE
                                                            : msg->ans[i];
        return;
    case KAD_STORE:
        if (msg->code == KAD_STORE_STORED)
            sl->at[op->cur] = AT_STORED;
        else if (msg->code == KAD_STORE_REFUSED)
            sl->at[op->cur] = AT_REFUSED;
        else
            adopt(n, op, slot, &msg->recs[0]);
        return;
    default:
        /* Anything but the version it claimed is as if it had not answered. */
        if (msg->code == KAD_HOLDER_RECORDS && msg->rec_count == 1)
            adopt(n, op, slot, &msg->recs[0]);
    }
}

void keep_admitted(kad_node_t *n, op_t *op, int slot, const kad_put_out_t *out) {
    (void)n;
    if (out->result == KAD_PUTRES_STORED) {
        op->adopted = true;
        op->entry[op->cur].digest = op->slot[slot].newer;
    }
}

void keep_release(kad_node_t *n, op_t *op) {
    body_release(n, op);
}

/* ── What is due (rules 1 and 3a) ────────────────────────────────── */

static int jobs(const kad_node_t *n, op_type_t type) {
    int count = 0;
    for (int i = 0; i < n->op_count; i++)
        if (!n->ops[i]->dead && n->ops[i]->type == type)
            count++;
    return count;
}

static bool may_run(const kad_node_t *n) {
    return node_lookup_free(n, KAD_FOR_REPUBLISH) &&
           kad_lookup_running(n->lookups) < KAD_LOOKUPS_MAX &&
           jobs(n, OP_KEEP) < KAD_KEEP_JOBS;
}

/** Have the due entries of a key looked after. false: not possible now. */
static bool run_start(kad_node_t *n, kad_cause_t cause, uint8_t kind,
                      const nodus_key_t *key, const nodus_key_t *writer) {
    for (int i = 0; i < n->op_count; i++) {
        op_t *op = n->ops[i];
        if (op->dead || op->type != OP_KEEP || op->kind != kind ||
            nodus_key_cmp(&op->key, key) != 0)
            continue;
        if (op->walking && nodus_key_cmp(writer, &op->walk) <= 0)
            op->rerun = true;                   /* the run is past it       */
        return true;
    }
    op_t *op = op_new(n, OP_KEEP, cause);
    if (!op)
        return false;
    op->kind = kind;
    op->key = *key;
    if (!op_lookup(n, op, key)) {
        op_end(n, op);
        return false;
    }
    return true;
}

/** One step along a due list. false: nothing more to do now. */
static bool walk_step(kad_node_t *n, due_walk_t *w) {
    kad_store_entry_t e;
    size_t got = 0;
    bool more = false;

    if (n->now.ms < w->check_ms)
        return false;
    /* What was passed was due then. If it is not due yet, the wall clock was
     * set back, and new due times may lie behind the cursor. */
    if (w->started && w->pos.due > n->now.wall)
        w->started = false;
    /* Asked a little ahead, so that the next one is met at its second and the
     * list is not read at every event meanwhile. */
    if (kad_store_iter(n->store, w->which, n->now.wall + CHECK_SEC,
                       w->started ? &w->pos : NULL, &e, 1, &got, &more) != 0 ||
        got == 0) {
        w->check_ms = n->now.ms + CHECK_MS;
        return false;
    }
    if (e.due > n->now.wall) {
        w->check_ms = n->now.ms + 1000 * (e.due - n->now.wall);
        return false;
    }
    unfinished_t *u = w->cause == KAD_FOR_MAINTAIN
                    ? *unfinished_find(n, e.kind, &e.key, &e.writer) : NULL;
    if (!(u && u->retry_wall > n->now.wall) &&
        !run_start(n, w->cause, e.kind, &e.key, &e.writer)) {
        w->check_ms = n->now.ms + 1000;
        return false;
    }
    w->started = true;
    w->pos.due = e.due;
    w->pos.kind = e.kind;
    w->pos.key = e.key;
    w->pos.writer = e.writer;
    return true;
}

/** The two lists in turn, so that neither can hold up the other. */
static void walks_run(kad_node_t *n) {
    int idle = 0;
    for (int i = 0; i < WALK_STEP && idle < 2 && may_run(n); i++) {
        n->walk_turn ^= 1;
        idle = walk_step(n, &n->walks[n->walk_turn]) ? 0 : idle + 1;
    }
}

static void unfinished_run(kad_node_t *n) {
    if (n->unfinished_count == 0 || n->now.ms < n->unfinished_ms)
        return;
    for (; n->unfinished_at < UNFINISHED_BUCKETS; n->unfinished_at++) {
        unfinished_t **p = &n->unfinished[n->unfinished_at];
        while (*p) {
            unfinished_t *u = *p;
            kad_store_times_t t;
            if (u->retry_wall > n->now.wall) {
                p = &u->next;
                continue;
            }
            if (!may_run(n))
                return;                 /* goes on here                     */
            int rc = kad_store_times(n->store, u->kind, &u->key, &u->writer,
                                     n->now.wall, &t);
            if (rc == 0 || (rc == 1 && t.maintain_at > n->now.wall)) {
                unfinished_drop(n, p);
                continue;
            }
            if (!run_start(n, KAD_FOR_MAINTAIN, u->kind, &u->key, &u->writer))
                return;
            u->retry_wall = n->now.wall + KAD_STORE_REPUBLISH_SEC;
        }
    }
    n->unfinished_at = 0;
    n->unfinished_ms = n->now.ms + CHECK_MS;
}

/* ── New contacts (rule 2) ───────────────────────────────────────── */

void keep_entered(kad_node_t *n, const kad_entered_t *ev) {
    size_t size = sizeof(newcomer_t) + ev->before_count * sizeof(nodus_key_t);
    newcomer_t *c = NULL;

    if (n->newcomer_count == n->newcomer_cap) {
        int cap = n->newcomer_cap ? 2 * n->newcomer_cap : 16;
        newcomer_t **list = realloc(n->newcomers, (size_t)cap * sizeof(list[0]));
        if (list) {
            n->newcomers = list;
            n->newcomer_cap = cap;
        }
    }
    if (n->newcomer_count < n->newcomer_cap &&
        n->newcomer_room + size <= KAD_NEWCOMER_ROOM)
        c = calloc(1, size);
    n->again = true;
    if (!c) {
        n->count.transfers_lost++;      /* republish and maintenance do it  */
        return;
    }
    c->contact = ev->contact;
    c->before_count = ev->before_count;
    if (ev->before_count > 0)
        memcpy(c->before, ev->before, ev->before_count * sizeof(nodus_key_t));
    n->newcomers[n->newcomer_count++] = c;
    n->newcomer_room += size;
}

static void newcomer_done(kad_node_t *n) {
    newcomer_t *c = n->newcomers[0];
    n->newcomer_room -= sizeof(*c) + c->before_count * sizeof(nodus_key_t);
    free(c);
    n->newcomer_count--;
    memmove(&n->newcomers[0], &n->newcomers[1],
            (size_t)n->newcomer_count * sizeof(n->newcomers[0]));
}

static op_t *transfer_new(kad_node_t *n, const newcomer_t *c,
                          const kad_store_entry_t *e) {
    op_t *op = op_new(n, OP_TRANSFER, KAD_FOR_TRANSFER);
    if (!op)
        return NULL;
    op->kind = e->kind;
    op->key = e->key;
    op->complete = true;
    op->cn = 1;
    op->c[0] = c->contact;
    op->phase = PH_OFFER;
    return op;
}

/** Go through the records for the first new contact, one step. */
static void newcomers_run(kad_node_t *n) {
    kad_store_entry_t e[TRANSFER_STEP];
    op_t *op = NULL;
    size_t got = 0;
    bool more = false;

    if (n->newcomer_count == 0 || jobs(n, OP_TRANSFER) >= KAD_TRANSFER_JOBS)
        return;
    newcomer_t *c = n->newcomers[0];
    n->again = true;
    if (!kad_routing_has(n->rt, &c->contact.id) ||
        kad_store_iter(n->store, KAD_ITER_ALL, n->now.wall,
                       c->started ? &c->pos : NULL, e, TRANSFER_STEP, &got,
                       &more) != 0) {
        newcomer_done(n);
        return;
    }
    size_t i = 0;
    for (; i < got; i++) {
        if (kad_transfer_due(&n->self, c->before, c->before_count,
                             &c->contact.id, &e[i].key)) {
            if (op && (op->kind != e[i].kind ||
                       nodus_key_cmp(&op->key, &e[i].key) != 0)) {
                offer_begin(n, op);
                op = NULL;
                if (jobs(n, OP_TRANSFER) >= KAD_TRANSFER_JOBS)
                    break;
            }
            if (!op && !(op = transfer_new(n, c, &e[i])))
                break;
            op->entry[op->entries++] = e[i];
        }
        c->started = true;
        c->pos.kind = e[i].kind;
        c->pos.key = e[i].key;
        c->pos.writer = e[i].writer;
    }
    if (op)
        offer_begin(n, op);
    if (i == got && !more)
        newcomer_done(n);
}

/* ── Refresh and first contacts ──────────────────────────────────── */

static void first_dial(kad_node_t *n) {
    n->first_ms = n->now.ms + KAD_REFRESH_MS;
    if (kad_routing_count(n->rt) >= KAD_K)
        return;
    for (size_t i = 0; i < n->first_count; i++)
        kad_routing_probe(n->rt, &n->first[i], n->now.ms);
}

static void refresh_run(kad_node_t *n) {
    if (kad_routing_count(n->rt) > 0 &&
        (!n->refreshed || n->now.ms - n->refresh_ms >= KAD_REFRESH_MS) &&
        kad_routing_refresh_begin(n->rt, n->now.ms)) {
        n->refreshed = true;
        n->refresh_ms = n->now.ms;
        n->refreshing = true;
    }
    while (n->refreshing && node_lookup_free(n, KAD_FOR_REFRESH) &&
           kad_lookup_running(n->lookups) < KAD_LOOKUPS_MAX) {
        nodus_key_t target;
        int got = kad_routing_refresh_next(n->rt, &target);
        if (got == 0)
            n->refreshing = false;
        else if (got == 1)
            node_refresh_lookup(n, &target);
    }
}

/* ── Called by kad_node.c ────────────────────────────────────────── */

static bool member(const kad_node_t *n) {
    return n->owner.role(n->owner.ctx, &n->self) == KAD_ROLE_YES;
}

/** Start what is due, in bounded steps. */
void keep_start(kad_node_t *n) {
    if (n->now.ms >= n->sweep_ms) {
        size_t removed = 0;
        bool more = false;
        if (kad_store_sweep(n->store, n->now.wall, SWEEP_STEP, &removed,
                            &more) != 0 || !more)
            n->sweep_ms = n->now.ms + KAD_SWEEP_MS;
        n->count.swept += removed;
    }
    /* Off the role list, or while it cannot be read, nobody can be asked. */
    if (!member(n))
        return;
    if (n->now.ms >= n->first_ms)
        first_dial(n);
    refresh_run(n);
    unfinished_run(n);
    walks_run(n);
    newcomers_run(n);
}

uint64_t keep_due(const kad_node_t *n) {
    uint64_t due = n->sweep_ms;

    if (!member(n))
        return due;
    due = earlier(due, n->first_ms);
    if (kad_routing_count(n->rt) > 0)
        due = earlier(due, n->refreshed ? n->refresh_ms + KAD_REFRESH_MS
                                        : n->now.ms);
    /* When no run can be started now, an ending one brings the next step. */
    if (may_run(n)) {
        due = earlier(due, earlier(n->walks[0].check_ms, n->walks[1].check_ms));
        if (n->unfinished_count > 0)
            due = earlier(due, n->unfinished_ms);
    }
    return due;
}

int keep_new(kad_node_t *n) {
    n->walks[0].which = KAD_ITER_REPUBLISH;
    n->walks[0].cause = KAD_FOR_REPUBLISH;
    n->walks[1].which = KAD_ITER_MAINTAIN;
    n->walks[1].cause = KAD_FOR_MAINTAIN;
    n->unfinished = calloc(UNFINISHED_BUCKETS, sizeof(n->unfinished[0]));
    return n->unfinished ? 0 : -1;
}

void keep_free(kad_node_t *n) {
    for (int i = 0; n->unfinished && i < UNFINISHED_BUCKETS; i++)
        while (n->unfinished[i])
            unfinished_drop(n, &n->unfinished[i]);
    free(n->unfinished);
    for (int i = 0; i < n->newcomer_count; i++)
        free(n->newcomers[i]);
    free(n->newcomers);
}

void kad_node_first_contacts(kad_node_t *n, const kad_contact_t *list,
                             size_t count, const kad_now_t *now) {
    node_enter(n, now);
    if (count > KAD_FIRST_MAX)
        count = KAD_FIRST_MAX;
    if (count > 0)
        memcpy(n->first, list, count * sizeof(n->first[0]));
    n->first_count = count;
    n->first_ms = n->now.ms;
    node_leave(n);
}
