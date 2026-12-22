/**
 * Nodus — DHT node, private to kad_node.c, kad_node_client.c, kad_node_keep.c
 *
 * ── Shape ──────────────────────────────────────────────────────────────
 * Everything that takes longer than one call is an op: a client's store or read
 * (kad_node_client.c), or a run of republish, maintenance or transfer
 * (kad_node_keep.c). An op looks up a key, then talks to the nodes of the closest
 * set, one slot each, through requests (rq_t) that kad_node.c sends, matches,
 * repeats once on a new session and times out.
 *
 * An event only changes the state of slots and requests. pump() then goes over the
 * ops and lets each do what it can (its step function); it is the only place where
 * an op is freed. So no function here has to fear that the op it holds is gone.
 *
 * op->open counts what the present phase waits for: requests, and records of this
 * node's own store that wait for a chain name.
 */

#ifndef KAD_NODE_INTERNAL_H
#define KAD_NODE_INTERNAL_H

#include "kad/kad_node.h"

/* ── Records kept ────────────────────────────────────────────────── */

/** A version kept beyond the call it came in; one allocation with its body. */
typedef struct {
    kad_record_t rec;
    nodus_key_t  digest;
    uint64_t     size;          /* of R                                     */
    uint32_t     have;          /* slots that returned it, one bit each     */
    uint32_t     lack;          /* slots it is to be sent to                */
    uint8_t      body[];
} held_t;

/* ── Requests ────────────────────────────────────────────────────── */

typedef enum { RQ_FREE = 0, RQ_WAITING, RQ_SENT } rq_state_t;

typedef struct {
    rq_state_t   st;
    kad_method_t method;
    bool         repeated;      /* on a second session                      */
    bool         full;          /* it has the whole KAD_HOLDER_MS, so that
                                 * running out of it is the peer's time-out */
    int          arg;           /* which record or entry, the op knows      */
    uint64_t     tx;
    uint64_t     sid;
    uint64_t     deadline;
} rq_t;

/* ── Ops ─────────────────────────────────────────────────────────── */

typedef enum { OP_PUT, OP_GET, OP_KEEP, OP_TRANSFER } op_type_t;

typedef enum {
    PH_QUEUED,                  /* client: waits for its turn               */
    PH_LOOKUP,
    PH_HOLDERS,                 /* client: stores or gets are out           */
    PH_CORRECT,                 /* client: answered, entry correction       */
    PH_LOOK_AGAIN,              /* keep: waits for a place for a lookup     */
    PH_LOAD,                    /* keep: next entries of the key            */
    PH_OFFER,                   /* keep: offers are out                     */
    PH_ENTRY,                   /* keep: entry `cur` begins, or awaits room */
    PH_SEND,                    /* keep: entry `cur`, to those that want it */
    PH_FETCH                    /* keep: entry `cur`, from one with a newer */
} op_phase_t;

/** How a holder stands to one offered entry. The first four are 7.5's. */
enum {
    AT_NONE    = 0,             /* no answer                                */
    AT_HAVE    = KAD_OFFER_HAVE,
    AT_WANT    = KAD_OFFER_WANT,
    AT_NEWER   = KAD_OFFER_NEWER,
    AT_STORED  = 0x10,
    AT_REFUSED = 0x11,
    AT_HANDLED = 0x12           /* its newer version was fetched            */
};

typedef struct {
    rq_t        rq[KAD_CORRECT_WINDOW];     /* [0] only, except to correct  */
    nodus_key_t newer;          /* store, keep: digest of its newer version */

    /* OP_PUT */
    uint8_t     code;           /* KAD_STORE_*; 0 = no answer               */
    uint8_t     reason;

    /* OP_GET */
    bool        usable;
    bool        all;            /* covers every writer                      */
    nodus_key_t cover;          /* else up to this one                      */
    uint64_t    next_size;
    int         continued;

    int         next;           /* PH_CORRECT: next record to look at       */

    uint8_t     at[KAD_STORE_OFFER_MAX];    /* OP_KEEP, OP_TRANSFER         */
} slot_t;

typedef struct {
    uint64_t    number;
    uint64_t    window_ms;      /* gets of one minute (L23)                 */
    int         window_gets;
    int         gets;           /* being worked on                          */
    uint64_t    put_room;
    uint64_t    served;         /* turn of L24                              */
} conn_t;

typedef struct {
    uint64_t            number;
    op_type_t           type;
    op_phase_t          phase;
    kad_cause_t         cause;
    bool                dead;
    int                 open;

    uint64_t            lookup;         /* running, or 0                    */
    bool                looked;
    uint64_t            looked_ms;
    kad_lookup_result_t res;
    int                 cn;             /* the closest set                  */
    int                 self_at;
    kad_contact_t       c[KAD_K];
    slot_t              slot[KAD_K];

    /* clients */
    conn_t             *conn;           /* NULL: nobody waits any more      */
    uint64_t            served;         /* then: the turn conn had          */
    uint64_t            req;
    uint64_t            end;            /* L28                              */
    uint64_t            correct_end;
    held_t             *rec;            /* OP_PUT: the client's             */
    kad_want_t          want;           /* OP_GET                           */
    bool                single;         /* OP_GET: one entry, not a page    */
    bool                bordered;
    bool                border_all;
    nodus_key_t         border;
    uint64_t            continue_end;   /* 0: none was asked on yet         */
    held_t            **held;           /* OP_GET: versions; OP_PUT: [0] is
                                         * the best newer one               */
    int                 held_count;
    int                 held_cap;
    uint64_t            used;           /* their bytes                      */
    uint64_t            reserved;       /* of KAD_READ_ROOM                 */

    /* keep, transfer */
    uint8_t             kind;
    nodus_key_t         key;
    bool                complete;       /* the lookup was                   */
    bool                walking;
    nodus_key_t         walk;           /* last writer loaded               */
    bool                walk_more;
    bool                rerun;          /* an entry behind it fell due      */
    kad_store_entry_t   entry[KAD_STORE_OFFER_MAX];
    bool                maintain[KAD_STORE_OFFER_MAX];
    int                 entries;
    int                 cur;
    bool                adopted;        /* a newer version of `cur`         */
    kad_store_rec_t     body;           /* of `cur`, while it is sent       */
    uint64_t            keep_room;
} op_t;

/* ── Admission to this node's store ──────────────────────────────── */

typedef enum { FROM_NOBODY = 0, FROM_PEER, FROM_OP } from_t;

/** Who is told the outcome of an admission. */
typedef struct {
    from_t            what;
    kad_session_ref_t session;          /* FROM_PEER                        */
    uint64_t          t;
    uint64_t          op;               /* FROM_OP: told only while the op  */
    op_phase_t        phase;            /* is still in this phase           */
    int               slot;
} origin_t;

typedef struct {
    uint64_t ask;
    uint64_t deadline;
    origin_t from;
    held_t  *rec;
} wait_t;

/* ── Keeping ─────────────────────────────────────────────────────── */

/** The walk over a due list of the store. It only moves forward in due time: a
 *  row it has passed was handled, and is due again later than the cursor. */
typedef struct {
    kad_iter_t      which;
    kad_cause_t     cause;
    bool            started;
    kad_store_pos_t pos;
    uint64_t        check_ms;           /* nothing is due before            */
} due_walk_t;

/** A record whose maintenance run did not finish. */
typedef struct unfinished {
    struct unfinished *next;
    uint8_t            kind;
    nodus_key_t        key;
    nodus_key_t        writer;
    uint64_t           retry_wall;
} unfinished_t;

#define UNFINISHED_BUCKETS 4096

/** A contact that entered the table and has not been gone through yet. */
typedef struct {
    kad_contact_t   contact;
    bool            started;
    kad_store_pos_t pos;
    size_t          before_count;
    nodus_key_t     before[];
} newcomer_t;

typedef struct {
    kad_session_ref_t ref;
    uint32_t          ip;
    bool              old_logged;       /* 7.6: one line a minute           */
    uint64_t          old_logged_ms;
} incoming_t;

typedef struct {
    bool        used;
    nodus_key_t identity;
    uint64_t    window_ms;
    int         gets;
} identity_t;

/* ── The node ────────────────────────────────────────────────────── */

struct kad_node {
    nodus_key_t    self;
    uint16_t       port;
    kad_store_t   *store;
    kad_owner_t    owner;
    uint64_t     (*held)(void *ctx);    /* kad_node_count_held, or NULL     */
    void          *held_ctx;
    kad_routing_t *rt;
    kad_lookups_t *lookups;
    kad_now_t      now;
    uint64_t       due;                 /* without the engine's             */
    bool           again;               /* pump: something came free        */
    kad_counters_t count;

    op_t         **ops;                 /* by rising number                 */
    int            op_count, op_cap;
    uint64_t       last_op;
    int            running[KAD_CAUSES]; /* lookups                          */

    wait_t        *waits;
    int            wait_count;
    uint64_t       last_ask;

    incoming_t    *incoming;
    int            incoming_count;
    bool           old_logged;          /* on sessions this node opened     */
    uint64_t       old_logged_ms;

    conn_t       **conns;
    int            conn_count;
    uint64_t       served;
    identity_t    *identities;          /* KAD_IDENTITIES_MAX               */

    kad_contact_t  first[KAD_FIRST_MAX];
    size_t         first_count;
    uint64_t       first_ms;            /* dialled again at                 */
    bool           refreshed;
    uint64_t       refresh_ms;          /* the last round began             */
    bool           refreshing;          /* it has targets left              */
    uint64_t       sweep_ms;
    due_walk_t     walks[2];
    int            walk_turn;
    unfinished_t **unfinished;          /* UNFINISHED_BUCKETS               */
    size_t         unfinished_count;
    int            unfinished_at;       /* bucket the search has reached    */
    uint64_t       unfinished_ms;       /* the next search begins           */
    newcomer_t   **newcomers;
    int            newcomer_count, newcomer_cap;
    uint64_t       newcomer_room;
};

static inline uint64_t earlier(uint64_t a, uint64_t b) {
    return a < b ? a : b;
}

/* ── kad_node.c ──────────────────────────────────────────────────── */

uint64_t node_record_size(const kad_record_t *rec);

/** digest may be NULL: it is not needed. NULL: no memory. */
held_t *held_new(const kad_record_t *rec, const nodus_key_t *digest);

/** NULL: no memory. */
op_t *op_new(kad_node_t *n, op_type_t type, kad_cause_t cause);
/** Done: gives back everything but the memory, which pump() frees. */
void  op_end(kad_node_t *n, op_t *op);
/** Is there a place for a lookup of this cause (L19, L24). */
bool  node_lookup_free(const kad_node_t *n, kad_cause_t cause);
bool  op_lookup(kad_node_t *n, op_t *op, const nodus_key_t *key);
/** A lookup of a refresh round has no op: what it is for is what it does to the
 *  table. The caller has asked node_lookup_free. */
void  node_refresh_lookup(kad_node_t *n, const nodus_key_t *target);
/** Take the closest set of the finished lookup. */
void  op_take_closest(op_t *op);

/** Start a request to a slot; it is sent by op_drive. */
void  rq_start(op_t *op, int slot, rq_t *rq, kad_method_t method, int arg,
               uint64_t now, uint64_t until);
/** Send what can be sent, end what is over its time. */
void  op_drive(kad_node_t *n, op_t *op);
/** Give up all requests without telling the op. */
void  op_drop_requests(op_t *op);

/** Put a record into this node's own store. The outcome goes to `from`, at once
 *  or when the chain has answered; for FROM_OP op->open counts it meanwhile. */
void  node_admit(kad_node_t *n, const kad_record_t *rec, const origin_t *from);

/** This node's own answer to a get. KAD_HOLDER_*; free the page. */
int   node_read(kad_node_t *n, const kad_want_t *want, kad_store_page_t *page);

/** Begin and end every public function. */
void  node_enter(kad_node_t *n, const kad_now_t *now);
void  node_leave(kad_node_t *n);

/* ── kad_node_client.c ───────────────────────────────────────────── */

void     client_dispatch(kad_node_t *n);
void     client_step(kad_node_t *n, op_t *op);
uint64_t client_due(const op_t *op);
/** The frame of a request, 0 = it cannot be made; free *buf. */
size_t   client_frame(kad_node_t *n, op_t *op, int slot, const rq_t *rq,
                      uint64_t tx, uint8_t **buf);
/** msg: the answer or error; NULL: none came. */
void     client_answered(kad_node_t *n, op_t *op, int slot, const rq_t *rq,
                         const kad_msg_t *msg);
void     client_admitted(kad_node_t *n, op_t *op, int slot,
                         const kad_put_out_t *out);
void     client_release(kad_node_t *n, op_t *op);
void     client_free(kad_node_t *n);

/* ── kad_node_keep.c ─────────────────────────────────────────────── */

int      keep_new(kad_node_t *n);
void     keep_start(kad_node_t *n);
void     keep_step(kad_node_t *n, op_t *op);
uint64_t keep_op_due(const kad_node_t *n, const op_t *op);
uint64_t keep_due(const kad_node_t *n);
size_t   keep_frame(kad_node_t *n, op_t *op, int slot, const rq_t *rq,
                    uint64_t tx, uint8_t **buf);
void     keep_answered(kad_node_t *n, op_t *op, int slot, const rq_t *rq,
                       const kad_msg_t *msg);
void     keep_admitted(kad_node_t *n, op_t *op, int slot,
                       const kad_put_out_t *out);
void     keep_release(kad_node_t *n, op_t *op);
void     keep_entered(kad_node_t *n, const kad_entered_t *ev);
void     keep_free(kad_node_t *n);

#endif /* KAD_NODE_INTERNAL_H */
