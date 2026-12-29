/**
 * Nodus — DHT node: the coordinator, a client's store (4.6) and read (4.7), with
 * the limits L23, L24, L25, L28.
 * Contracts and the governing record: kad_node.h; shape: kad_node_internal.h.
 */

#include "kad_node_internal.h"

#include <stdlib.h>
#include <string.h>

#ifdef QGP_FAULT_INJECT
#include "crypto/utils/qgp_log.h"
#endif
#include "crypto/utils/qgp_safe_string.h"   /* unsafe-string poison guard */

#define MINUTE_MS 60000u

/* ── Room for answers (L25) ──────────────────────────────────────── */

/** Answers the owner holds for clients that have not taken them are not counted
 *  here: they have their own half of L25 (kad_host.h) and never keep a read from
 *  starting. */
static bool room_has(const kad_node_t *n, uint64_t bytes) {
    return n->count.read_room + bytes <= KAD_READ_ROOM;
}

static bool room_take(kad_node_t *n, op_t *op, uint64_t bytes) {
    if (!room_has(n, bytes))
        return false;
    n->count.read_room += bytes;
    op->reserved += bytes;
    if (n->count.read_room > n->count.read_room_max)
        n->count.read_room_max = n->count.read_room;
    return true;
}

/** Give back what is reserved beyond `keep`. */
static void room_give(kad_node_t *n, op_t *op, uint64_t keep) {
    if (op->reserved > keep) {
        n->count.read_room -= op->reserved - keep;
        op->reserved = keep;
        n->again = true;
    }
}

/** Keep one more version. false: no room or no memory. */
static bool held_add(kad_node_t *n, op_t *op, const kad_record_t *rec,
                     const nodus_key_t *digest, uint32_t have) {
    uint64_t used = op->used + node_record_size(rec);

    if (op->held_count == op->held_cap) {
        int cap = op->held_cap ? 2 * op->held_cap : 8;
        held_t **held = realloc(op->held, (size_t)cap * sizeof(held[0]));
        if (!held)
            return false;
        op->held = held;
        op->held_cap = cap;
    }
    if (used > op->reserved && !room_take(n, op, used - op->reserved))
        return false;
    held_t *h = held_new(rec, digest);
    if (!h)
        return false;
    h->have = have;
    op->held[op->held_count++] = h;
    op->used = used;
    return true;
}

/** Put a version in the place of the only one kept. It needs room for itself
 *  alone, so that the arrival order does not decide which one stays. */
static bool held_replace(kad_node_t *n, op_t *op, const kad_record_t *rec,
                         const nodus_key_t *digest, uint32_t have) {
    uint64_t size = node_record_size(rec);

    if (size > op->reserved && !room_take(n, op, size - op->reserved))
        return false;
    held_t *h = held_new(rec, digest);
    if (!h)
        return false;
    h->have = have;
    free(op->held[0]);
    op->held[0] = h;
    op->used = size;
    return true;
}

/** Free the versions nobody has and nobody lacks; the order of the rest stays. */
static void held_tidy(op_t *op) {
    int kept = 0;
    for (int i = 0; i < op->held_count; i++) {
        held_t *h = op->held[i];
        if (h->have != 0 || h->lack != 0) {
            op->held[kept++] = h;
        } else {
            op->used -= h->size;
            free(h);
        }
    }
    op->held_count = kept;
}

/* ── Connections and identities (L23) ────────────────────────────── */

static conn_t *conn_get(kad_node_t *n, uint64_t number) {
    for (int i = 0; i < n->conn_count; i++)
        if (n->conns[i]->number == number)
            return n->conns[i];
    if (n->conn_count == KAD_CONNS_MAX)
        return NULL;
    conn_t *c = calloc(1, sizeof(*c));
    if (!c)
        return NULL;
    c->number = number;
    c->window_ms = n->now.ms;
    return n->conns[n->conn_count++] = c;
}

/** The count of an identity goes on over its connections. When the table is
 *  full the oldest minute makes room: nobody is refused for others' sake. */
static identity_t *identity_get(kad_node_t *n, const nodus_key_t *id) {
    identity_t *oldest = &n->identities[0];
    for (int i = 0; i < KAD_IDENTITIES_MAX; i++) {
        identity_t *e = &n->identities[i];
        if (e->used && nodus_key_cmp(&e->identity, id) == 0)
            return e;
        if (oldest->used && (!e->used || e->window_ms < oldest->window_ms))
            oldest = e;
    }
    memset(oldest, 0, sizeof(*oldest));
    oldest->used = true;
    oldest->identity = *id;
    oldest->window_ms = n->now.ms;
    return oldest;
}

static void window_turn(uint64_t *begun, int *gets, uint64_t now) {
    if (now - *begun >= MINUTE_MS) {
        *begun = now;
        *gets = 0;
    }
}

static bool gets_allowed(kad_node_t *n, conn_t *c, const nodus_key_t *id) {
    identity_t *e = identity_get(n, id);
    window_turn(&c->window_ms, &c->window_gets, n->now.ms);
    window_turn(&e->window_ms, &e->gets, n->now.ms);
    if (c->gets >= KAD_CONN_GETS || c->window_gets >= KAD_GETS_PER_MIN ||
        e->gets >= KAD_GETS_PER_MIN)
        return false;
    c->window_gets++;
    e->gets++;
    return true;
}

static int client_ops(const kad_node_t *n) {
    int count = 0;
    for (int i = 0; i < n->op_count; i++)
        if (!n->ops[i]->dead &&
            (n->ops[i]->type == OP_PUT || n->ops[i]->type == OP_GET))
            count++;
    return count;
}

/* ── Common to both ──────────────────────────────────────────────── */

static uint32_t bit(int slot) {
    return 1u << slot;
}

/** From here on the op only corrects entries, or is over. */
static void to_correction(kad_node_t *n, op_t *op) {
    bool any = false;

    op_drop_requests(op);
    for (int i = 0; i < op->held_count; i++) {
        op->held[i]->have = 0;
        any = any || op->held[i]->lack != 0;
    }
    if (!any) {
        op_end(n, op);
        return;
    }
    held_tidy(op);
    room_give(n, op, op->used);
    for (int s = 0; s < op->cn; s++)
        op->slot[s].next = 0;
    op->phase = PH_CORRECT;
    op->correct_end = n->now.ms + KAD_CORRECT_MS;
    n->again = true;                    /* it begins in the next round      */
}

/** Send every version to the nodes that lack it, a few at a time to each. */
static void correct_step(kad_node_t *n, op_t *op) {
    if (n->now.ms >= op->correct_end) {
        op_end(n, op);
        return;
    }
    bool left;
    int open;
    do {
        left = false;
        for (int s = 0; s < op->cn; s++) {
            slot_t *sl = &op->slot[s];
            for (int w = 0; w < KAD_CORRECT_WINDOW; w++) {
                while (sl->next < op->held_count &&
                       !(op->held[sl->next]->lack & bit(s)))
                    sl->next++;
                if (sl->next >= op->held_count || sl->rq[w].st != RQ_FREE)
                    continue;
                int i = sl->next++;
                if (s == op->self_at) {
                    origin_t nobody;
                    memset(&nobody, 0, sizeof(nobody));
                    node_admit(n, &op->held[i]->rec, &nobody);
                } else {
                    rq_start(op, s, &sl->rq[w], KAD_STORE, i, n->now.ms,
                             op->correct_end);
                }
            }
            left = left || sl->next < op->held_count;
        }
        open = op->open;
        op_drive(n, op);
    } while (left && op->open < open);
    if (!left && op->open == 0)
        op_end(n, op);
}

/* ── Store: the outcome (4.6 step 6) ─────────────────────────────── */

static void put_answer(kad_node_t *n, op_t *op, kad_put_result_t *res) {
    conn_t *c = op->conn;
    if (c) {
        c->put_room -= op->rec->size;
        op->conn = NULL;
        if (res->code == KAD_PUT_NOT_STORED && res->reason == KAD_REASON_BUSY)
            n->count.busy_clients++;
        n->owner.put_done(n->owner.ctx, c->number, op->req, res);
    }
    n->count.put_room -= op->rec->size;
    free(op->rec);
    op->rec = NULL;
    n->again = true;
}

/** late: L28 has passed. */
static void put_finish(kad_node_t *n, op_t *op, bool late) {
    kad_put_result_t res;
    held_t *best = op->held_count > 0 ? op->held[0] : NULL;
    uint8_t reason = KAD_REASON_NONE;

    memset(&res, 0, sizeof(res));
    res.asked = op->cn;
    for (int s = 0; s < op->cn; s++) {
        const slot_t *sl = &op->slot[s];
        if (sl->code == KAD_STORE_STORED)
            res.stored++;
        if (sl->code == KAD_STORE_REFUSED &&
            (reason == KAD_REASON_NONE || sl->reason < reason))
            reason = sl->reason;
        /* "The rest of C": whoever did not show this very version. */
        if (best && !(sl->code == KAD_STORE_NEWER &&
                      nodus_key_cmp(&sl->newer, &best->digest) == 0))
            best->lack |= bit(s);
    }
    if (best) {
        res.code = KAD_PUT_STALE;
        res.seq = best->rec.seq;
    } else if (res.stored > 0) {
        res.code = KAD_PUT_STORED;
    } else {
        res.code = KAD_PUT_NOT_STORED;
        res.reason = late || reason == KAD_REASON_NONE ? KAD_REASON_BUSY
                                                       : reason;
    }
    put_answer(n, op, &res);
    to_correction(n, op);
}

static void put_nowhere(kad_node_t *n, op_t *op, uint8_t reason) {
    kad_put_result_t res;
    memset(&res, 0, sizeof(res));
    res.code = KAD_PUT_NOT_STORED;
    res.reason = reason;
    put_answer(n, op, &res);
    op_end(n, op);
}

/** A holder claims a newer version: it counts only when it is one (step 5). */
static void put_newer(kad_node_t *n, op_t *op, int slot,
                      const kad_record_t *rec) {
    slot_t *sl = &op->slot[slot];
    kad_request_t asked;

    memset(&asked, 0, sizeof(asked));
    asked.kind = op->rec->rec.kind;
    asked.key = op->rec->rec.key;
    asked.writer = &op->rec->rec.writer;
    if (kad_record_check_read(rec, &asked, n->now.wall) != KAD_READ_OK ||
        kad_record_cmp(rec, &op->rec->rec) <= 0 ||
        kad_record_digest(rec, &sl->newer) != 0)
        return;
    if (op->held_count == 0) {
        if (!held_add(n, op, rec, &sl->newer, bit(slot)))
            return;
    } else if (kad_record_cmp(rec, &op->held[0]->rec) > 0) {
        if (!held_replace(n, op, rec, &sl->newer, bit(slot)))
            return;
    }
    sl->code = KAD_STORE_NEWER;
}

static void put_begin(kad_node_t *n, op_t *op) {
    op->phase = PH_HOLDERS;
    for (int s = 0; s < op->cn; s++) {
        if (s != op->self_at) {
            rq_start(op, s, &op->slot[s].rq[0], KAD_STORE, 0, n->now.ms,
                     op->end);
            continue;
        }
        origin_t from;
        memset(&from, 0, sizeof(from));
        from.what = FROM_OP;
        from.op = op->number;
        from.phase = op->phase;
        from.slot = s;
        op->open++;
        node_admit(n, &op->rec->rec, &from);
    }
}

static void put_step(kad_node_t *n, op_t *op) {
    if (op->phase == PH_LOOKUP && op->looked) {
        op_take_closest(op);
        if (!op->complete) {
            put_nowhere(n, op, KAD_REASON_LOOKUP_CUT);
            return;
        }
        put_begin(n, op);
    }
    if (op->phase != PH_HOLDERS)
        return;
    op_drive(n, op);
    if (op->open == 0)
        put_finish(n, op, false);
}

/* ── Read: one holder's answer ───────────────────────────────────── */

/** Nothing this holder said counts for this page. */
static void spoil(op_t *op, int slot) {
    op->slot[slot].usable = false;
    for (int i = 0; i < op->held_count; i++)
        op->held[i]->have &= ~bit(slot);
    held_tidy(op);
}

static held_t *held_find(op_t *op, const nodus_key_t *writer,
                         const nodus_key_t *digest) {
    for (int i = 0; i < op->held_count; i++)
        if (nodus_key_cmp(&op->held[i]->digest, digest) == 0 &&
            nodus_key_cmp(&op->held[i]->rec.writer, writer) == 0)
            return op->held[i];
    return NULL;
}

/**
 * The checks of 4.7 on one answer, then its records are kept. `after`: the cursor
 * it was asked with. false: it is unusable.
 */
static bool page_take(kad_node_t *n, op_t *op, int slot,
                      const nodus_key_t *after, const kad_record_t *const *recs,
                      size_t count, bool more, uint64_t next_size) {
    slot_t *sl = &op->slot[slot];
    uint64_t bytes = 0;
    kad_request_t asked;

    if (count == 0 || (op->single && (more || count > 1)))
        return false;

    /* What costs little comes first: the form of the page. */
    for (size_t i = 0; i < count; i++) {
        const nodus_key_t *before = i > 0 ? &recs[i - 1]->writer : after;
        if (before && nodus_key_cmp(&recs[i]->writer, before) <= 0)
            return false;
        bytes += node_record_size(recs[i]);
    }
    if (count > 1 && bytes > KAD_STORE_PAGE_BYTES)
        return false;
    if (more && (next_size > KAD_RECORD_FIXED_BYTES + KAD_BODY_MAX ||
                 bytes + next_size <= KAD_STORE_PAGE_BYTES))
        return false;
    if (sl->continued > 0 && node_record_size(recs[0]) != sl->next_size)
        return false;

    memset(&asked, 0, sizeof(asked));
    asked.kind = op->want.kind;
    asked.key = op->want.key;
    asked.writer = op->want.has_writer ? &op->want.writer : NULL;
    asked.after = after;
    for (size_t i = 0; i < count; i++) {
        nodus_key_t digest;
        if (kad_record_digest(recs[i], &digest) != 0)
            return false;
        /* The same bytes from another holder were checked already; the cursor
         * was compared above. */
        held_t *h = held_find(op, &recs[i]->writer, &digest);
        if (h) {
            h->have |= bit(slot);
            continue;
        }
        switch (kad_record_check_read(recs[i], &asked, n->now.wall)) {
        case KAD_READ_OK:
            if (!held_add(n, op, recs[i], &digest, bit(slot)))
                return false;
            break;
        case KAD_READ_EXPIRED:
            break;                      /* it alone is left out             */
        default:
            return false;
        }
    }
    sl->all = !more;
    sl->cover = recs[count - 1]->writer;
    sl->next_size = next_size;
    return true;
}

static void get_take(kad_node_t *n, op_t *op, int slot, uint64_t code,
                     const kad_record_t *const *recs, size_t count, bool more,
                     uint64_t next_size) {
    slot_t *sl = &op->slot[slot];
    const nodus_key_t *after = op->want.has_after ? &op->want.after : NULL;
    nodus_key_t cover = sl->cover;
    bool ok = false;

    if (sl->continued > 0)
        after = &cover;
    if (code == KAD_HOLDER_NOTHING && sl->continued == 0) {
        sl->all = true;
        ok = true;
    } else if (code == KAD_HOLDER_RECORDS) {
        ok = page_take(n, op, slot, after, recs, count, more, next_size);
    }
    if (ok)
        sl->usable = true;
    else
        spoil(op, slot);
}

/** What a holder is asked: the page, or the rest of it. */
static kad_want_t slot_want(const op_t *op, int slot) {
    kad_want_t want = op->want;
    if (op->slot[slot].continued > 0) {
        want.has_after = true;
        want.after = op->slot[slot].cover;
    }
    want.budget = KAD_STORE_PAGE_BYTES;
    return want;
}

static void get_ask(kad_node_t *n, op_t *op, int slot, uint64_t until) {
    if (slot != op->self_at) {
        rq_start(op, slot, &op->slot[slot].rq[0], KAD_GET, 0, n->now.ms, until);
        return;
    }
    kad_want_t want = slot_want(op, slot);
    kad_store_page_t page;
    int code = node_read(n, &want, &page);
    const kad_record_t **recs = calloc(page.n + 1, sizeof(recs[0]));
    for (size_t i = 0; recs && i < page.n; i++)
        recs[i] = &page.recs[i].rec;
    get_take(n, op, slot, recs ? (uint64_t)code : KAD_HOLDER_UNREADABLE, recs,
             page.n, page.more, page.next_size);
    free(recs);
    kad_store_page_free(&page);
}

/* ── Read: the merge (4.7, Reading) ──────────────────────────────── */

static int usable_count(const op_t *op) {
    int count = 0;
    for (int s = 0; s < op->cn; s++)
        if (op->slot[s].usable)
            count++;
    return count;
}

/** Does the slot cover less than the border. */
static bool short_of_border(const op_t *op, int slot) {
    const slot_t *sl = &op->slot[slot];
    return !sl->all && (op->border_all ||
                        nodus_key_cmp(&sl->cover, &op->border) < 0);
}

static void border_pull(op_t *op, const slot_t *to) {
    if (to->all)
        return;
    if (op->border_all || nodus_key_cmp(&to->cover, &op->border) < 0) {
        op->border_all = false;
        op->border = to->cover;
    }
}

/** Set the border: the furthest writer that at least Q usable holders cover. It
 *  never moves on while the page is worked on. */
static void border_set(op_t *op) {
    if (!op->bordered) {
        op->bordered = true;
        op->border_all = true;
    }
    for (int s = 0; s < op->cn; s++) {
        const slot_t *sl = &op->slot[s];
        int reach = 0;                  /* holders that cover what it covers */
        if (!sl->usable || sl->all)
            continue;
        for (int o = 0; o < op->cn; o++)
            if (op->slot[o].usable &&
                (op->slot[o].all ||
                 nodus_key_cmp(&op->slot[o].cover, &sl->cover) > 0))
                reach++;
        /* Fewer than Q go further than this one: the Q-th furthest is here or
         * nearer. */
        if (reach < KAD_Q)
            border_pull(op, sl);
    }
}

static int held_order(const void *a, const void *b) {
    const held_t *x = *(held_t *const *)a, *y = *(held_t *const *)b;
    int c = nodus_key_cmp(&x->rec.writer, &y->rec.writer);
    return c != 0 ? c : -kad_record_cmp(&x->rec, &y->rec);
}

static void get_answer(kad_node_t *n, op_t *op, kad_get_result_t *res) {
    conn_t *c = op->conn;
    if (!c)
        return;
    res->usable = usable_count(op);
    res->asked = op->cn;
    c->gets--;
    op->conn = NULL;
    if (res->reason == KAD_REASON_BUSY)
        n->count.busy_clients++;
    n->owner.get_done(n->owner.ctx, c->number, op->req, res);
}

static void get_unavailable(kad_node_t *n, op_t *op, uint8_t reason) {
    kad_get_result_t res;
    memset(&res, 0, sizeof(res));
    res.code = KAD_GET_UNAVAILABLE;
    res.reason = reason;
    get_answer(n, op, &res);
    op_end(n, op);
}

#ifdef QGP_FAULT_INJECT
/** TEST ONLY (-DQGP_FAULT_INJECT=ON, never a Release build): the lie "norecord"
 *  of NODUS_FAULT_LIE (the list: nodus_witness_handlers.c). A record this node
 *  found is answered "does not exist"; stores are taken honestly. */
static void lie_norecord(kad_get_result_t *res) {
    const char *e = getenv("NODUS_FAULT_LIE");
    if (res->code != KAD_GET_FOUND || !e || !strstr(e, "norecord"))
        return;
    QGP_LOG_WARN("KAD_NODE", "QGP_FAULT_INJECT lie=norecord: %d record(s) "
                 "answered as not there", (int)res->count);
    res->code = KAD_GET_EMPTY;
    res->count = 0;
    res->recs = NULL;
    res->more = false;
}
#endif

/** Every holder has answered as far as it will: choose, answer, correct. */
static void get_finish(kad_node_t *n, op_t *op) {
    kad_get_result_t res;
    uint32_t usable = 0;
    bool all = true;

    memset(&res, 0, sizeof(res));
    for (int s = 0; s < op->cn; s++)
        if (op->slot[s].usable) {
            usable |= bit(s);
            all = all && op->slot[s].all;
        }

    if (op->held_count > 0)
        qsort(op->held, (size_t)op->held_count, sizeof(op->held[0]),
              held_order);
    const kad_record_t **recs = calloc((size_t)op->held_count + 1,
                                       sizeof(recs[0]));
    if (!recs) {
        get_unavailable(n, op, KAD_REASON_BUSY);
        return;
    }

    /* The best version of each writer up to the border, as many as fit. */
    uint64_t bytes = 0;
    bool left_out = false;
    for (int i = 0; i < op->held_count; i++) {
        held_t *h = op->held[i];
        if (i > 0 && nodus_key_cmp(&op->held[i - 1]->rec.writer,
                                   &h->rec.writer) == 0)
            continue;
        if (left_out ||
            (!op->single && !op->border_all &&
             nodus_key_cmp(&h->rec.writer, &op->border) > 0) ||
            (res.count > 0 && bytes + h->size > KAD_STORE_PAGE_BYTES)) {
            left_out = true;
            continue;
        }
        bytes += h->size;
        recs[res.count++] = &h->rec;
        h->lack = usable & ~h->have;
    }

    if (res.count > 0) {
        res.code = KAD_GET_FOUND;
        res.recs = recs;
        res.more = !op->single && (left_out || !all);
        if (res.more)
            res.next = recs[res.count - 1]->writer;
    } else if (usable_count(op) >= KAD_Q && all && !left_out) {
        res.code = KAD_GET_EMPTY;
    } else {
        res.code = KAD_GET_UNAVAILABLE;
    }
#ifdef QGP_FAULT_INJECT
    lie_norecord(&res);
#endif
    get_answer(n, op, &res);
    free(recs);
    to_correction(n, op);
}

/** Has the slot given an entry that has not ended. */
static bool gave_live(const op_t *op, int slot) {
    for (int i = 0; i < op->held_count; i++)
        if (op->held[i]->have & bit(slot))
            return true;
    return false;
}

/** Holders that were asked on as often as L26 allows and still end before the
 *  border: the border comes back to them, for they gave entries of this page. One
 *  that gave none but ended entries would leave the page empty at every repetition;
 *  its answer is unusable. true: there was such a one. */
static bool continue_over(op_t *op) {
    bool spoiled = false;
    for (int s = 0; s < op->cn; s++)
        if (op->slot[s].usable && op->slot[s].continued == KAD_CONTINUE_MAX &&
            gave_live(op, s))
            border_pull(op, &op->slot[s]);
    for (int s = 0; s < op->cn; s++)
        if (op->slot[s].usable && op->slot[s].continued == KAD_CONTINUE_MAX &&
            short_of_border(op, s)) {
            spoil(op, s);
            spoiled = true;
        }
    return spoiled;
}

/** All answers of this round are in. */
static void get_settle(kad_node_t *n, op_t *op) {
    while (op->open == 0) {
        bool asked = false;

        if (op->single) {
            get_finish(n, op);
            return;
        }
        if (usable_count(op) < KAD_Q) {
            get_unavailable(n, op, KAD_REASON_NONE);
            return;
        }
        border_set(op);
        if (continue_over(op))
            continue;                   /* fewer holders: count them again  */
        for (int s = 0; s < op->cn; s++) {
            if (!op->slot[s].usable || !short_of_border(op, s))
                continue;
            if (op->continue_end == 0) {
                op->continue_end = n->now.ms + KAD_CONTINUE_MS;
                if (op->continue_end > op->end)
                    op->continue_end = op->end;
            }
            op->slot[s].continued++;
            get_ask(n, op, s, op->continue_end);
            asked = true;
        }
        if (!asked) {
            get_finish(n, op);
            return;
        }
        op_drive(n, op);
    }
}

static void get_step(kad_node_t *n, op_t *op) {
    if (op->phase == PH_LOOKUP && op->looked) {
        op_take_closest(op);
        if (!op->complete) {
            op->cn = 0;
            get_unavailable(n, op, KAD_REASON_LOOKUP_CUT);
            return;
        }
        op->phase = PH_HOLDERS;
        for (int s = 0; s < op->cn; s++)
            get_ask(n, op, s, op->end);
    }
    if (op->phase != PH_HOLDERS)
        return;
    op_drive(n, op);
    get_settle(n, op);
}

/* ── Called by kad_node.c ────────────────────────────────────────── */

void client_step(kad_node_t *n, op_t *op) {
    if (op->phase == PH_CORRECT) {
        correct_step(n, op);
        return;
    }
    if (n->now.ms >= op->end) {                 /* L28                      */
        if (op->type == OP_PUT)
            put_finish(n, op, true);
        else
            get_unavailable(n, op, KAD_REASON_BUSY);
        return;
    }
    if (op->type == OP_PUT)
        put_step(n, op);
    else
        get_step(n, op);
}

uint64_t client_due(const op_t *op) {
    return op->phase == PH_CORRECT ? op->correct_end : op->end;
}

static uint64_t turn(const op_t *op) {
    return op->conn ? op->conn->served : op->served;
}

/** Waiting requests get their lookups in turn, one per connection (L24). */
void client_dispatch(kad_node_t *n) {
    while (node_lookup_free(n, KAD_FOR_GET)) {
        op_t *next = NULL;
        for (int i = 0; i < n->op_count; i++) {
            op_t *op = n->ops[i];
            if (op->dead || op->phase != PH_QUEUED ||
                (op->type == OP_GET && !room_has(n, KAD_READ_RESERVE)))
                continue;
            if (!next || turn(op) < turn(next))
                next = op;
        }
        if (!next || !op_lookup(n, next, next->type == OP_PUT
                                         ? &next->rec->rec.key
                                         : &next->want.key))
            return;
        n->served++;
        if (next->conn)
            next->conn->served = n->served;
        if (next->type == OP_GET)
            room_take(n, next, KAD_READ_RESERVE);
    }
}

size_t client_frame(kad_node_t *n, op_t *op, int slot, const rq_t *rq,
                    uint64_t tx, uint8_t **buf) {
    if (rq->method == KAD_GET) {
        kad_want_t want = slot_want(op, slot);
        *buf = malloc(KAD_WIRE_SMALL_MAX);
        return *buf ? kad_wire_get(*buf, KAD_WIRE_SMALL_MAX, tx, &want, n->port)
                    : 0;
    }
    const kad_record_t *rec = op->phase == PH_CORRECT ? &op->held[rq->arg]->rec
                                                      : &op->rec->rec;
    size_t cap = kad_wire_records_cap(&rec, 1);
    *buf = malloc(cap);
    return *buf ? kad_wire_store(*buf, cap, tx, rec, n->port) : 0;
}

void client_answered(kad_node_t *n, op_t *op, int slot, const rq_t *rq,
                     const kad_msg_t *msg) {
    slot_t *sl = &op->slot[slot];
    bool answer = msg && msg->type == KAD_ANSWER;

    (void)rq;
    if (op->phase == PH_CORRECT) {
        if (!msg)
            sl->next = op->held_count;          /* it is not there          */
        return;
    }
    if (op->type == OP_GET) {
        if (!answer) {
            spoil(op, slot);
            return;
        }
        const kad_record_t **recs = calloc(msg->rec_count + 1, sizeof(recs[0]));
        for (size_t i = 0; recs && i < msg->rec_count; i++)
            recs[i] = &msg->recs[i];
        get_take(n, op, slot, recs ? msg->code : KAD_HOLDER_UNREADABLE, recs,
                 msg->rec_count, msg->more, msg->next_size);
        free(recs);
        return;
    }
    if (!msg)
        return;
    if (!answer) {
        if (msg->code == KAD_WIRE_ERR_BUSY) {   /* L20                      */
            sl->code = KAD_STORE_REFUSED;
            sl->reason = KAD_REASON_BUSY;
        }
    } else if (msg->code == KAD_STORE_NEWER) {
        put_newer(n, op, slot, &msg->recs[0]);
    } else {
        sl->code = (uint8_t)msg->code;
        sl->reason = msg->reason;
    }
}

void client_admitted(kad_node_t *n, op_t *op, int slot,
                     const kad_put_out_t *out) {
    slot_t *sl = &op->slot[slot];
    switch (out->result) {
    case KAD_PUTRES_STORED:
    case KAD_PUTRES_HELD:
        sl->code = KAD_STORE_STORED;
        break;
    case KAD_PUTRES_NEWER:
        put_newer(n, op, slot, &out->newer.rec);
        break;
    case KAD_PUTRES_REFUSED:
        sl->code = KAD_STORE_REFUSED;
        sl->reason = out->reason;
        break;
    default:
        break;                                  /* no answer                */
    }
}

void client_release(kad_node_t *n, op_t *op) {
    if (op->conn && op->type == OP_GET)
        op->conn->gets--;
    if (op->rec) {
        if (op->conn)
            op->conn->put_room -= op->rec->size;
        n->count.put_room -= op->rec->size;
        free(op->rec);
        op->rec = NULL;
    }
    op->conn = NULL;
    for (int i = 0; i < op->held_count; i++)
        free(op->held[i]);
    free(op->held);
    op->held = NULL;
    op->held_count = op->held_cap = 0;
    op->used = 0;
    room_give(n, op, 0);
}

void client_free(kad_node_t *n) {
    for (int i = 0; n->conns && i < n->conn_count; i++)
        free(n->conns[i]);
    free(n->conns);
    free(n->identities);
}

/* ── Public ──────────────────────────────────────────────────────── */

static void put_refuse(kad_node_t *n, uint64_t conn, uint64_t req, uint8_t code,
                       uint8_t reason) {
    kad_put_result_t res;
    memset(&res, 0, sizeof(res));
    res.code = code;
    res.reason = reason;
    if (reason == KAD_REASON_BUSY)
        n->count.busy_clients++;
    n->owner.put_done(n->owner.ctx, conn, req, &res);
}

static void put_new(kad_node_t *n, uint64_t conn, uint64_t req,
                    const kad_record_t *rec) {
    uint64_t size = rec->body_len <= KAD_BODY_MAX ? node_record_size(rec) : 0;
    uint8_t reason = KAD_REASON_NONE;
    conn_t *c = conn_get(n, conn);

    /* Room first: it costs nothing to find out. */
    if (!c || client_ops(n) >= KAD_CLIENT_REQUESTS ||
        n->count.put_room + size > KAD_PUT_ROOM ||
        c->put_room + size > KAD_PUT_CONN_ROOM) {
        put_refuse(n, conn, req, KAD_PUT_NOT_STORED, KAD_REASON_BUSY);
        return;
    }
    kad_verdict_t v = kad_record_authentic(rec, &reason);
    /* Whether the writer has a chain name is each holder's own question. */
    if (v == KAD_OK)
        v = kad_life_check(rec->kind, rec->end, n->now.wall, KAD_NAME_NOT_ASKED,
                           &reason);
    if (v == KAD_ASK_NAME)
        v = KAD_OK;
    if (v != KAD_OK) {
        if (v == KAD_REFUSED)
            put_refuse(n, conn, req, KAD_PUT_REFUSED, reason);
        else
            put_refuse(n, conn, req, KAD_PUT_NOT_STORED, KAD_REASON_BUSY);
        return;
    }
    if (n->owner.role(n->owner.ctx, &n->self) == KAD_ROLE_NO) {
        put_refuse(n, conn, req, KAD_PUT_NOT_STORED, KAD_REASON_LOOKUP_CUT);
        return;
    }
    held_t *copy = held_new(rec, NULL);
    op_t *op = copy ? op_new(n, OP_PUT, KAD_FOR_PUT) : NULL;
    if (!op) {
        free(copy);
        put_refuse(n, conn, req, KAD_PUT_NOT_STORED, KAD_REASON_BUSY);
        return;
    }
    op->rec = copy;
    op->conn = c;
    op->req = req;
    op->end = n->now.ms + KAD_PUT_MS;
    c->put_room += size;
    n->count.put_room += size;
}

void kad_node_put(kad_node_t *n, uint64_t conn, uint64_t req,
                  const kad_record_t *rec, const kad_now_t *now) {
    node_enter(n, now);
    put_new(n, conn, req, rec);
    node_leave(n);
}

static void get_refuse(kad_node_t *n, uint64_t conn, uint64_t req,
                       uint8_t reason) {
    kad_get_result_t res;
    memset(&res, 0, sizeof(res));
    res.code = KAD_GET_UNAVAILABLE;
    res.reason = reason;
    if (reason == KAD_REASON_BUSY)
        n->count.busy_clients++;
    n->owner.get_done(n->owner.ctx, conn, req, &res);
}

static void get_new(kad_node_t *n, uint64_t conn, const nodus_key_t *identity,
                    uint64_t req, const kad_want_t *want) {
    conn_t *c = conn_get(n, conn);

    if (!c || client_ops(n) >= KAD_CLIENT_REQUESTS ||
        !gets_allowed(n, c, identity)) {
        get_refuse(n, conn, req, KAD_REASON_BUSY);
        return;
    }
    if (n->owner.role(n->owner.ctx, &n->self) == KAD_ROLE_NO) {
        get_refuse(n, conn, req, KAD_REASON_LOOKUP_CUT);
        return;
    }
    op_t *op = op_new(n, OP_GET, KAD_FOR_GET);
    if (!op) {
        get_refuse(n, conn, req, KAD_REASON_BUSY);
        return;
    }
    op->want = *want;
    op->single = want->kind == KAD_KIND_OWNED || want->has_writer;
    op->conn = c;
    op->req = req;
    op->end = n->now.ms + KAD_GET_MS;
    c->gets++;
}

void kad_node_get(kad_node_t *n, uint64_t conn, const nodus_key_t *identity,
                  uint64_t req, const kad_want_t *want, const kad_now_t *now) {
    node_enter(n, now);
    get_new(n, conn, identity, req, want);
    node_leave(n);
}

void kad_node_client_gone(kad_node_t *n, uint64_t conn, const kad_now_t *now) {
    int at = 0;

    node_enter(n, now);
    while (at < n->conn_count && n->conns[at]->number != conn)
        at++;
    if (at < n->conn_count) {
        conn_t *c = n->conns[at];
        for (int i = 0; i < n->op_count; i++) {
            op_t *op = n->ops[i];
            if (op->dead || op->conn != c)
                continue;
            if (op->type == OP_GET) {
                op_end(n, op);
                continue;
            }
            op->served = c->served;     /* the store goes on, nobody is told */
            op->conn = NULL;
        }
        n->conns[at] = n->conns[--n->conn_count];
        free(c);
    }
    node_leave(n);
}
