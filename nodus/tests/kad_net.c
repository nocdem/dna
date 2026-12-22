/**
 * Nodus — whole DHT nodes on the simulated network (tests only).
 * Contracts: kad_net.h.
 */

#include "kad_net.h"

#include "crypto/sign/qgp_dilithium.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define IDENTITIES 1024
#define DIR_PREFIX "/tmp/kad_net_"

#define NET_ASSERT(cond) do {                                               \
    if (!(cond)) {                                                          \
        fprintf(stderr, "FATAL kad_net %s:%d: %s\n", __func__, __LINE__,    \
                #cond);                                                     \
        abort();                                                            \
    }                                                                       \
} while (0)

/** A session a peer opened, as this node sees it. */
typedef struct {
    int      opener;
    uint64_t opener_sid;
    uint32_t opener_life;
    uint64_t number;
} in_t;

typedef struct {
    kad_net_t      *net;
    int             number;
    uint32_t        life;
    int             file;               /* number of its store file         */
    kad_store_t    *store;
    kad_node_t     *node;
    int64_t         skew;
    kad_net_chain_t chain;
    uint32_t        chain_ms;
    kad_net_hook_fn hook;
    void           *hook_ctx;
    in_t           *ins;
    int             in_count;
    uint64_t        last_in;
    int             others;
} peer_t;

typedef struct {
    int        node;
    uint32_t   life;
    uint64_t   ask;
    uint64_t   at;
    kad_name_t answer;
} name_t;

struct kad_net {
    kad_sim_t         *sim;
    peer_t           **peers;
    int                count;
    kad_store_limits_t limits;
    char               dir[64];
    int                files;
    name_t            *names;
    int                name_count, name_cap;
};

static void *grow(void *p, size_t n) {
    void *q = realloc(p, n ? n : 1);
    NET_ASSERT(q != NULL);
    return q;
}

static peer_t *peer(const kad_net_t *net, int node) {
    NET_ASSERT(node >= 0 && node < net->count);
    return net->peers[node];
}

/* ── Records ─────────────────────────────────────────────────────── */

typedef struct {
    nodus_pubkey_t pk;
    nodus_seckey_t sk;
    nodus_key_t    fp;
} identity_t;

static identity_t *identities[IDENTITIES];

static const identity_t *identity(int i) {
    NET_ASSERT(i >= 0 && i < IDENTITIES);
    if (!identities[i]) {
        uint8_t seed[32];
        identity_t *id = grow(NULL, sizeof(*id));
        memset(seed, 0x5a, sizeof(seed));
        seed[0] = (uint8_t)(i >> 8);
        seed[1] = (uint8_t)i;
        NET_ASSERT(qgp_dsa87_keypair_derand(id->pk.bytes, id->sk.bytes,
                                            seed) == 0);
        NET_ASSERT(kad_writer_fp(&id->pk, &id->fp) == 0);
        identities[i] = id;             /* kept until the process ends      */
    }
    return identities[i];
}

const nodus_key_t *kad_net_identity(int i) {
    return &identity(i)->fp;
}

static void label_fill(uint32_t label, uint8_t out[KAD_LABEL_BYTES]) {
    for (int i = 0; i < KAD_LABEL_BYTES; i++)
        out[i] = (uint8_t)(label >> (8 * (i % 4)));
}

nodus_key_t kad_net_key(int id, uint8_t kind, uint32_t label) {
    uint8_t bytes[KAD_LABEL_BYTES];
    nodus_key_t key;
    label_fill(label, bytes);
    NET_ASSERT(kad_key_derive(kind, &identity(id)->fp, bytes, &key) == 0);
    return key;
}

krec_t *krec_new(int id, uint8_t kind, uint32_t label, uint64_t seq,
                 uint64_t end, size_t body_len) {
    const identity_t *who = identity(id);
    krec_t *r = grow(NULL, sizeof(*r));

    memset(r, 0, sizeof(*r));
    r->body = grow(NULL, body_len);
    for (size_t i = 0; i < body_len; i++)
        r->body[i] = (uint8_t)(label + 7 * (uint32_t)id + 13 * (uint32_t)seq +
                               31 * i + (i >> 8));
    r->rec.kind = kind;
    label_fill(label, r->rec.label);
    r->rec.pk = who->pk;
    r->rec.seq = seq;
    r->rec.end = end;
    r->rec.body = body_len ? r->body : NULL;
    r->rec.body_len = body_len;
    NET_ASSERT(kad_record_sign(&r->rec, &who->sk) == 0);
    NET_ASSERT(kad_record_digest(&r->rec, &r->digest) == 0);
    return r;
}

void krec_free(krec_t *r) {
    if (!r)
        return;
    free(r->body);
    free(r);
}

/* ── Time ────────────────────────────────────────────────────────── */

uint64_t kad_net_wall(kad_net_t *net, int node) {
    return (uint64_t)((int64_t)(KAD_NET_WALL + kad_sim_now(net->sim) / 1000) +
                      peer(net, node)->skew);
}

static kad_now_t now_of(kad_net_t *net, int node) {
    kad_now_t t;
    t.ms = kad_sim_now(net->sim);
    t.wall = kad_net_wall(net, node);
    return t;
}

/* ── The owner of a node ─────────────────────────────────────────── */

static kad_role_t own_role(void *ctx, const nodus_key_t *id) {
    peer_t *p = ctx;
    kad_transport_t tp = kad_sim_transport(p->net->sim, p->number);
    return tp.role(tp.ctx, id);
}

static int own_dial(void *ctx, const kad_contact_t *to, uint64_t sid) {
    peer_t *p = ctx;
    kad_transport_t tp = kad_sim_transport(p->net->sim, p->number);
    return tp.dial(tp.ctx, to, sid);
}

static in_t *in_find(peer_t *p, uint64_t number) {
    for (int i = 0; i < p->in_count; i++)
        if (p->ins[i].number == number)
            return &p->ins[i];
    return NULL;
}

static void own_close(void *ctx, const kad_session_ref_t *s) {
    peer_t *p = ctx;
    if (!s->incoming) {
        kad_transport_t tp = kad_sim_transport(p->net->sim, p->number);
        tp.close(tp.ctx, &s->peer, s->sid);
        return;
    }
    in_t *in = in_find(p, s->sid);
    if (in) {
        kad_sim_break(p->net->sim, in->opener, p->number);
        *in = p->ins[--p->in_count];
    }
}

static int send_as(peer_t *p, const kad_session_ref_t *s, int kind,
                   const uint8_t *frame, size_t len) {
    int opener = p->number;
    uint64_t sid = s->sid;

    if (s->incoming) {
        in_t *in = in_find(p, s->sid);
        if (!in || peer(p->net, in->opener)->life != in->opener_life)
            return -1;
        opener = in->opener;
        sid = in->opener_sid;
    }
    return kad_sim_send(p->net->sim, p->number, opener, sid, kind, frame, len)
         ? 0 : -1;
}

/** What a node sends is one of the DHT's frames and decodes. */
static int own_send(void *ctx, const kad_session_ref_t *s, const uint8_t *frame,
                    size_t len) {
    kad_msg_t *msg = grow(NULL, sizeof(*msg));

    NET_ASSERT(len > 0 && len <= NODUS_MAX_FRAME_TCP);
    NET_ASSERT(kad_wire_classify(frame, len) == KAD_FRAME_NEW);
    NET_ASSERT(kad_wire_decode(frame, len, msg) == KAD_OK);
    int kind = KAD_NET_KIND(msg->method, msg->type);
    kad_msg_free(msg);
    free(msg);
    return send_as(ctx, s, kind, frame, len);
}

static int own_ask_name(void *ctx, const nodus_key_t *writer, uint64_t ask) {
    peer_t *p = ctx;
    kad_net_t *net = p->net;
    (void)writer;

    if (p->chain == KAD_NET_CHAIN_UNREADABLE)
        return -1;
    if (p->chain == KAD_NET_CHAIN_SILENT)
        return 0;
    if (net->name_count == net->name_cap) {
        net->name_cap = net->name_cap ? 2 * net->name_cap : 64;
        net->names = grow(net->names,
                          (size_t)net->name_cap * sizeof(net->names[0]));
    }
    name_t *a = &net->names[net->name_count++];
    a->node = p->number;
    a->life = p->life;
    a->ask = ask;
    a->at = kad_sim_now(net->sim) + p->chain_ms;
    a->answer = p->chain == KAD_NET_NAMED ? KAD_NAME_HAS : KAD_NAME_NONE;
    return 0;
}

static void own_put_done(void *ctx, uint64_t conn, uint64_t req,
                         const kad_put_result_t *res) {
    peer_t *p = ctx;
    kad_call_t *c = (kad_call_t *)(uintptr_t)req;
    (void)conn;
    c->put = *res;
    c->answers++;
    c->done = true;
    c->ended = kad_sim_now(p->net->sim);
}

static void own_get_done(void *ctx, uint64_t conn, uint64_t req,
                         const kad_get_result_t *res) {
    peer_t *p = ctx;
    kad_call_t *c = (kad_call_t *)(uintptr_t)req;
    (void)conn;
    c->get = *res;
    c->get.recs = NULL;
    c->got = grow(c->got, res->count * sizeof(c->got[0]));
    for (size_t i = 0; i < res->count; i++) {
        const kad_record_t *r = res->recs[i];
        c->got[i].writer = r->writer;
        c->got[i].seq = r->seq;
        c->got[i].end = r->end;
        c->got[i].size = KAD_RECORD_FIXED_BYTES + r->body_len;
        NET_ASSERT(kad_record_digest(r, &c->got[i].digest) == 0);
    }
    c->answers++;
    c->done = true;
    c->ended = kad_sim_now(p->net->sim);
}

/* ── Events of the simulated network ─────────────────────────────── */

/** The peer's end of a session: known, or reported to the node now. */
static in_t *in_get(peer_t *p, const kad_sim_msg_t *m) {
    kad_net_t *net = p->net;
    uint32_t life = peer(net, m->opener)->life;
    kad_session_ref_t ref;
    kad_now_t now = now_of(net, p->number);

    memset(&ref, 0, sizeof(ref));
    ref.incoming = true;
    ref.peer = *kad_sim_id(net->sim, m->opener);
    for (int i = 0; i < p->in_count; i++) {
        in_t *in = &p->ins[i];
        if (in->opener != m->opener)
            continue;
        if (in->opener_sid == m->sid && in->opener_life == life)
            return in;
        /* A node has one session open to another: this one is over. */
        ref.sid = in->number;
        *in = p->ins[--p->in_count];
        kad_node_on_closed(p->node, &ref, &now);
        break;
    }
    p->ins = grow(p->ins, (size_t)(p->in_count + 1) * sizeof(p->ins[0]));
    in_t *in = &p->ins[p->in_count++];
    in->opener = m->opener;
    in->opener_sid = m->sid;
    in->opener_life = life;
    in->number = ++p->last_in;
    ref.sid = in->number;
    NET_ASSERT(kad_node_on_incoming(p->node, &ref,
                                    kad_sim_contact(net->sim,
                                                    m->opener).addr.ip,
                                    &now) == 0);
    return in;
}

static void on_message(void *ctx, const kad_sim_msg_t *m, uint64_t ms) {
    peer_t *p = ctx;
    kad_session_ref_t ref;
    kad_now_t now = now_of(p->net, p->number);

    (void)ms;
    memset(&ref, 0, sizeof(ref));
    ref.peer = *kad_sim_id(p->net->sim, m->from);
    ref.incoming = m->opener == m->from;
    ref.sid = ref.incoming ? in_get(p, m)->number : m->sid;

    /* A copy of exactly this size: a read past its end is seen by ASan, and so
     * is one after the call. */
    uint8_t *frame = grow(NULL, m->len);
    memcpy(frame, m->data, m->len);
    bool taken = false;
    if (p->hook && ref.incoming &&
        kad_wire_classify(frame, m->len) == KAD_FRAME_NEW) {
        kad_msg_t *msg = grow(NULL, sizeof(*msg));
        if (kad_wire_decode(frame, m->len, msg) == KAD_OK &&
            msg->type == KAD_REQUEST)
            taken = p->hook(p->hook_ctx, p->net, p->number, m->from, &ref, msg);
        kad_msg_free(msg);
        free(msg);
    }
    if (!taken && kad_node_on_frame(p->node, &ref, frame, m->len, &now) ==
                      KAD_FRAME_OTHER)
        p->others++;
    free(frame);
}

static void on_dialled(void *ctx, const nodus_key_t *id, uint64_t sid, bool ok,
                       uint64_t ms) {
    peer_t *p = ctx;
    kad_now_t now = now_of(p->net, p->number);
    (void)ms;
    kad_node_on_dial(p->node, id, sid, ok, &now);
}

static void on_closed(void *ctx, const nodus_key_t *id, uint64_t sid,
                      uint64_t ms) {
    peer_t *p = ctx;
    kad_now_t now = now_of(p->net, p->number);
    kad_session_ref_t ref;
    (void)ms;
    memset(&ref, 0, sizeof(ref));
    ref.sid = sid;
    ref.peer = *id;
    kad_node_on_closed(p->node, &ref, &now);
}

static void on_role_list(void *ctx, uint64_t ms) {
    peer_t *p = ctx;
    kad_now_t now = now_of(p->net, p->number);
    (void)ms;
    kad_node_on_role_list(p->node, &now);
}

static void on_tick(void *ctx, uint64_t ms) {
    peer_t *p = ctx;
    kad_net_t *net = p->net;
    kad_now_t now = now_of(net, p->number);

    for (int i = 0; i < net->name_count; ) {
        name_t a = net->names[i];
        if (a.node != p->number || (a.at > ms && a.life == p->life)) {
            i++;
            continue;
        }
        net->name_count--;
        memmove(&net->names[i], &net->names[i + 1],
                (size_t)(net->name_count - i) * sizeof(net->names[0]));
        if (a.life == p->life)
            kad_node_on_name(p->node, a.ask, a.answer, &now);
    }
    kad_node_tick(p->node, &now);
}

static uint64_t on_next_due(void *ctx) {
    peer_t *p = ctx;
    uint64_t due = kad_node_next_due(p->node);
    for (int i = 0; i < p->net->name_count; i++)
        if (p->net->names[i].node == p->number && p->net->names[i].at < due)
            due = p->net->names[i].at;
    return due;
}

/* ── Building ────────────────────────────────────────────────────── */

static void store_path(const kad_net_t *net, int file, const char *suffix,
                       char *out, size_t cap) {
    snprintf(out, cap, "%s/dht%d.db%s", net->dir, file, suffix);
}

static void store_unlink(const kad_net_t *net, int file) {
    static const char *const suffix[] = { "", "-wal", "-shm" };
    char path[128];
    for (int i = 0; i < 3; i++) {
        store_path(net, file, suffix[i], path, sizeof(path));
        (void)unlink(path);
    }
}

static void peer_begin(peer_t *p) {
    kad_net_t *net = p->net;
    kad_owner_t owner = { p, own_role, own_dial, own_close, own_send,
                          own_ask_name, own_put_done, own_get_done };
    char path[128];

    store_path(net, p->file, "", path, sizeof(path));
    p->store = kad_store_open(path, kad_sim_id(net->sim, p->number),
                              &net->limits);
    NET_ASSERT(p->store != NULL);
    p->node = kad_node_new(kad_sim_id(net->sim, p->number),
                           kad_sim_contact(net->sim, p->number).addr.port,
                           p->store, &owner);
    NET_ASSERT(p->node != NULL);
}

static void peer_end(peer_t *p) {
    kad_node_free(p->node);
    kad_store_close(p->store);
    p->node = NULL;
    p->store = NULL;
    p->in_count = 0;
}

kad_net_t *kad_net_new(int nodes, uint32_t seed,
                       const kad_store_limits_t *limits) {
    kad_net_t *net = grow(NULL, sizeof(*net));
    kad_sim_config_t cfg;

    memset(net, 0, sizeof(*net));
    memset(&cfg, 0, sizeof(cfg));
    cfg.seed = seed;
    cfg.latency_ms = 20;
    cfg.spread_ms = 30;
    cfg.setup_ms = 60;
    cfg.lookups_max = 1;                /* of the built-in nodes, not used  */
    net->sim = kad_sim_new(&cfg);
    if (limits)
        net->limits = *limits;
    else
        kad_store_limits_default(&net->limits);
    snprintf(net->dir, sizeof(net->dir), DIR_PREFIX "XXXXXX");
    NET_ASSERT(mkdtemp(net->dir) != NULL);
    for (int i = 0; i < nodes; i++)
        kad_net_add(net);
    return net;
}

void kad_net_free(kad_net_t *net) {
    if (!net)
        return;
    for (int i = 0; i < net->count; i++) {
        peer_end(net->peers[i]);
        free(net->peers[i]->ins);
        free(net->peers[i]);
    }
    if (strncmp(net->dir, DIR_PREFIX, strlen(DIR_PREFIX)) == 0 &&
        strstr(net->dir, "..") == NULL) {
        for (int i = 0; i < net->files; i++)
            store_unlink(net, i);
        (void)rmdir(net->dir);
    }
    kad_sim_free(net->sim);
    free(net->peers);
    free(net->names);
    free(net);
}

int kad_net_add(kad_net_t *net) {
    int i = kad_sim_add(net->sim);
    kad_sim_ops_t ops;
    peer_t *p = grow(NULL, sizeof(*p));

    NET_ASSERT(i == net->count);
    memset(p, 0, sizeof(*p));
    p->net = net;
    p->number = i;
    p->file = net->files++;
    p->chain_ms = 50;
    net->peers = grow(net->peers, (size_t)(i + 1) * sizeof(net->peers[0]));
    net->peers[i] = p;
    net->count++;
    peer_begin(p);

    ops.ctx = p;
    ops.message = on_message;
    ops.dialled = on_dialled;
    ops.closed = on_closed;
    ops.role_list = on_role_list;
    ops.tick = on_tick;
    ops.next_due = on_next_due;
    kad_sim_set_ops(net->sim, i, &ops);
    return i;
}

void kad_net_join(kad_net_t *net, int node, int first) {
    kad_contact_t c = kad_sim_contact(net->sim, first);
    kad_now_t now = now_of(net, node);
    kad_node_first_contacts(peer(net, node)->node, &c, 1, &now);
}

void kad_net_converge(kad_net_t *net) {
    for (int i = 1; i < net->count; i++) {
        kad_net_join(net, i, 0);
        kad_net_run(net, 2000);
    }
    kad_net_run(net, 31 * 60 * 1000);
}

kad_sim_t *kad_net_sim(kad_net_t *net) {
    return net->sim;
}

kad_node_t *kad_net_node(kad_net_t *net, int node) {
    return peer(net, node)->node;
}

kad_store_t *kad_net_store(kad_net_t *net, int node) {
    return peer(net, node)->store;
}

void kad_net_counters(kad_net_t *net, int node, kad_counters_t *out) {
    kad_node_counters(peer(net, node)->node, out);
}

void kad_net_run(kad_net_t *net, uint64_t ms) {
    kad_sim_run(net->sim, ms);
}

void kad_net_skew(kad_net_t *net, int node, int64_t seconds) {
    peer(net, node)->skew = seconds;
}

void kad_net_stop(kad_net_t *net, int node, bool silent) {
    kad_sim_stop(net->sim, node, silent);
}

void kad_net_start(kad_net_t *net, int node, bool empty_store, int first) {
    peer_t *p = peer(net, node);
    peer_end(p);
    if (empty_store) {
        store_unlink(net, p->file);
        p->file = net->files++;
    }
    p->life++;
    peer_begin(p);
    kad_sim_start(net->sim, node);
    kad_net_join(net, node, first);
}

void kad_net_chain(kad_net_t *net, int node, kad_net_chain_t chain,
                   uint32_t delay_ms) {
    peer(net, node)->chain = chain;
    peer(net, node)->chain_ms = delay_ms;
}

/* ── Lying nodes ─────────────────────────────────────────────────── */

void kad_net_hook(kad_net_t *net, int node, kad_net_hook_fn hook, void *ctx) {
    peer(net, node)->hook = hook;
    peer(net, node)->hook_ctx = ctx;
}

void kad_net_reply(kad_net_t *net, int node, const kad_session_ref_t *s,
                   const uint8_t *frame, size_t len) {
    NET_ASSERT(len > 0);
    (void)own_send(peer(net, node), s, frame, len);
}

void kad_net_reply_raw(kad_net_t *net, int node, const kad_session_ref_t *s,
                       const uint8_t *frame, size_t len) {
    (void)send_as(peer(net, node), s, KAD_NET_KIND_RAW, frame, len);
}

bool kad_net_raw(kad_net_t *net, int from, int to, const uint8_t *frame,
                 size_t len) {
    uint64_t sid = 0;
    if (kad_routing_session(kad_node_routing(peer(net, from)->node),
                            kad_sim_id(net->sim, to), &sid, NULL) !=
        KAD_SESSION_OPEN)
        return false;
    return kad_sim_send(net->sim, from, from, sid, KAD_NET_KIND_RAW, frame, len);
}

bool kad_net_open(kad_net_t *net, int from, int to) {
    return kad_routing_session(kad_node_routing(peer(net, from)->node),
                               kad_sim_id(net->sim, to), NULL, NULL) ==
           KAD_SESSION_OPEN;
}

int kad_net_hub(kad_net_t *net) {
    for (int i = 0; i < net->count; i++) {
        bool all = true;
        for (int j = 0; j < net->count; j++)
            all = all && (j == i || kad_net_open(net, i, j));
        if (all)
            return i;
    }
    NET_ASSERT(!"a node with sessions to all others");
    return -1;
}

int kad_net_others(const kad_net_t *net, int node) {
    return peer(net, node)->others;
}

/* ── Clients ─────────────────────────────────────────────────────── */

static kad_call_t *call_new(kad_net_t *net) {
    kad_call_t *c = grow(NULL, sizeof(*c));
    memset(c, 0, sizeof(*c));
    c->began = kad_sim_now(net->sim);
    return c;
}

kad_call_t *kad_net_put_begin(kad_net_t *net, int node, uint64_t conn,
                              const krec_t *rec) {
    kad_call_t *c = call_new(net);
    kad_now_t now = now_of(net, node);
    kad_node_put(peer(net, node)->node, conn, (uint64_t)(uintptr_t)c, &rec->rec,
                 &now);
    return c;
}

kad_call_t *kad_net_get_begin(kad_net_t *net, int node, uint64_t conn,
                              const nodus_key_t *id, const kad_want_t *want) {
    kad_call_t *c = call_new(net);
    kad_now_t now = now_of(net, node);
    kad_node_get(peer(net, node)->node, conn, id, (uint64_t)(uintptr_t)c, want,
                 &now);
    return c;
}

void kad_call_free(kad_call_t *c) {
    if (!c)
        return;
    free(c->got);
    free(c);
}

/** A connection of its own for every call, so that L23 is not met by chance. */
static uint64_t next_conn = 1000000;

static void call_run(kad_net_t *net, int node, uint64_t conn, kad_call_t *c) {
    NET_ASSERT(kad_sim_run_flag(net->sim, &c->done, KAD_GET_MS + 1000));
    kad_now_t now = now_of(net, node);
    kad_node_client_gone(peer(net, node)->node, conn, &now);
    NET_ASSERT(c->answers == 1);
}

kad_put_result_t kad_net_put(kad_net_t *net, int node, const krec_t *rec) {
    uint64_t conn = next_conn++;
    kad_call_t *c = kad_net_put_begin(net, node, conn, rec);
    call_run(net, node, conn, c);
    kad_put_result_t res = c->put;
    kad_call_free(c);
    return res;
}

kad_call_t *kad_net_get(kad_net_t *net, int node, const kad_want_t *want) {
    uint64_t conn = next_conn++;
    nodus_key_t id;
    memset(&id, 0, sizeof(id));
    memcpy(id.bytes, &conn, sizeof(conn));
    kad_call_t *c = kad_net_get_begin(net, node, conn, &id, want);
    call_run(net, node, conn, c);
    return c;
}

kad_want_t kad_want(uint8_t kind, const nodus_key_t *key,
                    const nodus_key_t *writer, const nodus_key_t *after) {
    kad_want_t w;
    memset(&w, 0, sizeof(w));
    w.kind = kind;
    w.key = *key;
    if ((w.has_writer = writer != NULL))
        w.writer = *writer;
    if ((w.has_after = after != NULL))
        w.after = *after;
    w.budget = KAD_STORE_PAGE_BYTES;
    return w;
}

/* ── Stores ──────────────────────────────────────────────────────── */

static kad_name_t everybody_named(void *ctx, const nodus_key_t *writer) {
    (void)ctx;
    (void)writer;
    return KAD_NAME_HAS;
}

void kad_net_seed(kad_net_t *net, int node, const krec_t *rec) {
    kad_put_out_t out;
    kad_putres_t r = kad_store_put(peer(net, node)->store, &rec->rec,
                                   kad_net_wall(net, node), everybody_named,
                                   NULL, &out);
    NET_ASSERT(r == KAD_PUTRES_STORED || r == KAD_PUTRES_HELD);
    kad_put_out_free(&out);
}

bool kad_net_holds(kad_net_t *net, int node, const krec_t *rec) {
    int a = kad_store_offer_answer(peer(net, node)->store, rec->rec.kind,
                                   &rec->rec.key, &rec->rec.writer,
                                   rec->rec.seq, rec->rec.end, &rec->digest,
                                   kad_net_wall(net, node));
    NET_ASSERT(a != KAD_OFFER_UNREADABLE);
    return a == KAD_OFFER_HAVE;
}

int kad_net_closest(kad_net_t *net, const nodus_key_t *key, int out[KAD_K]) {
    return kad_sim_closest(net->sim, key, -1, out);
}

bool kad_net_placed(kad_net_t *net, const krec_t *rec) {
    int want[KAD_K];
    int n = kad_net_closest(net, &rec->rec.key, want);
    bool ok = n > 0;

    for (int i = 0; i < net->count; i++) {
        bool in = false;
        for (int j = 0; j < n; j++)
            in = in || want[j] == i;
        if (kad_net_holds(net, i, rec) != in && (in || kad_sim_up(net->sim, i)))
            ok = false;
    }
    return ok;
}
