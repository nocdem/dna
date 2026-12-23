/**
 * Nodus — the DHT behind the storage program's boundary
 *
 * Governing records: docs/plans/approved/2026-12-22-new-dht-kademlia.md (4.7,
 * 4.12; 7.4 L18, L20, L23, L25; 7.5 M5, M6; 7.6; tests T8 and T13) and
 * docs/plans/decisions/2026-10-01-nodus-component-split.md (items 17, 19, 29,
 * 31, 32). The storage side is the real one: the nodus-storage runtime
 * (dht/nodus_dht_ipc.c) with a DHT and its dht.db in a mkdtemp directory. The
 * core side is core's own IPC backend (server/nodus_dht_backend_ipc.c) over a
 * real storage.sock; behind it stand callbacks that record what core would
 * write to a session and answer for the chain. The order of two connections is
 * controlled with raw connections of the test's own. The DHT is alone on its
 * network here: it is the one node of every closest set. Two real nodes with
 * real 4002 sessions: test_inter_layout (test_circuit_cross_live.c).
 *
 * Proves
 *   frames     every control frame of the socket round-trips; a missing, extra
 *              or repeated key, a trailing byte, another version and values out
 *              of range are refused;
 *   client     dput comes back STORED with both counts, addressed to (CLIENT,
 *              slot, generation); a dget of 8 is answered by 8 frames that name
 *              their positions, the stored record unchanged; a frame that does
 *              not decode gets an error for its number and the session stays;
 *   name       a record without an end asks core once for the writer's chain
 *              name; has one, has none, cannot be read, could not be asked, and
 *              no answer in time stay apart in what the client is told; one
 *              that ends soon asks nothing;
 *   limits     the 61st store of a minute and the 121st get of a minute are
 *              answered "busy", and a minute later they are not;
 *   gone       a client that leaves while its store waits for the chain: the
 *              answer reaches neither it nor the next client in its slot, and
 *              the record is stored;
 *   slow       a client that takes nothing gets at most KAD_HOST_WINDOW bytes;
 *              the rest waits, is counted, and comes in order when it reads. The
 *              answers that clients have not taken never keep a read from
 *              starting: a client that reads is served all the time while slow
 *              ones hold more than KAD_HOST_UNTAKEN_ROOM together. The session
 *              that has held untaken answers without a break for the longest
 *              time is ended, whatever it holds now, one at a time, and the sum
 *              is within the half after every pass; a client that took only a
 *              part keeps its place in that order, one that took everything and
 *              asks again is the youngest, and a client that began last and
 *              holds the most (and then reads) is not ended; the slot of an
 *              ended session takes a new session that works. With four
 *              sessions of one identity and with sessions of several identities
 *              (T13). The same body runs through the storage program's IPC
 *              (close_origin closes the session's connection to core, and core
 *              ends the client's session when it sees that) and through a
 *              kad_host of the test's own without any connection
 *              (`slow, in process`). In both close_origin reports the end to
 *              kad_host at once; a host that reports it later is not covered;
 *   nodes      requests of another node on a session it opened are answered on
 *              that session; frames of the removed methods and of unknown ones
 *              are dropped and the session stays; one of the new methods that
 *              does not decode ends that session; while 32 stores of one session
 *              wait, the 33rd request is answered "busy" and a p_sync on the
 *              same session is still taken (through core's own dispatcher);
 *   storage    away: a client is told at once and nothing is dialled; its open
 *              sessions are ended; back: the records are there again;
 *   storage: name  the storage program starts again while core still holds a
 *              chain-name question of the one before: the late answer settles
 *              no question of the new one;
 *   carriers   per-kind caps; the two queue bounds; a slot's newer session takes
 *              it, an older one is refused, a late end of the old one changes
 *              nothing; a core with another boot id ends the old core's
 *              sessions; a control frame on an origin connection closes it, on
 *              either side, and core then ends that session;
 *   chain      core's question to the witness program over a real witness.sock:
 *              the three answers, each to its own question, and "cannot be read"
 *              for those open when the witness goes away; and the witness's own
 *              read of the committed names: a row, no row, a name that is none,
 *              no such table and no database (a table of the two columns it
 *              reads, not the chain's schema).
 *
 * Flags, environment: none; also for ASan/UBSan. No network port. Leaves
 * nothing: one mkdtemp directory under /tmp, removed. About 130 MB of memory in
 * the case `slow`.
 *
 * How it could pass falsely: every wait is bounded and its end fails the test.
 * Something that must NOT happen is looked at after 30 passes, and each such
 * check has a positive one on the same path beside it. The clock of the DHT is
 * the real one plus a skew the test adds, so the minutes of `limits` and `slow`
 * are not waited for. In `slow` the amounts a session holds are staged in whole
 * frames of 8 answers whose size is measured from the host's own count, and the
 * premise that 5 frames are within the half and 6 are not is checked; a session
 * that was wrongly ended, or one that was not, or the wrong one of the holders,
 * changes which slot is reported ended and the sum left, both of which are
 * compared exactly. The order of holders is the host's counter, so two holders
 * are never equal and no test of an equal case exists. What `slow, in process` does not cover: the real wiring of
 * server/nodus_dht_backend_inproc.c and core's own close_origin (a test of the
 * combined server with a client that takes nothing is not in this file).
 */

#define _DEFAULT_SOURCE 1   /* mkdtemp under -std=c11 */

#include "server/nodus_dht_backend.h"
#include "server/nodus_server.h"
#include "dht/nodus_dht_ipc.h"
#include "kad/kad_client_wire.h"
#include "kad/kad_wire.h"
#include "witness/nodus_witness.h"
#include "witness/nodus_witness_ipc.h"
#include "protocol/nodus_cbor.h"
#include "protocol/nodus_tier2.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, \
                                          __LINE__, #c); exit(1); } } while (0)
/** Passes until it holds; the bound is a count, its end a failure. */
#define UNTIL(c) do { int left_ = 4000; \
                      while (!(c) && left_-- > 0) { pump(); } \
                      CHECK(c); } while (0)

static char g_dir[64];
static char g_sock[NODUS_TCP_UNIX_PATH_MAX];
static nodus_identity_t g_node;     /* the DHT's                            */
static nodus_identity_t g_writer;   /* the records'                         */
static nodus_identity_t g_peer;     /* another node's                       */

static nodus_dht_ipc_t     *S;      /* the storage program                  */
static nodus_dht_backend_t *B;      /* core's door to it                    */
static kad_host_t          *g_inproc;   /* not NULL: the clients below talk to
                                         * this host of the test's own, whose
                                         * close_origin reports an end at once */
static uint64_t g_skew;

static uint64_t clock_ms(void *ctx) {
    (void)ctx;
    return nodus_time_mono_ms() + g_skew;
}

/* ── Core ────────────────────────────────────────────────────────── */

typedef enum { GOT_OTHER, GOT_PUT, GOT_GET, GOT_ERROR, GOT_NODE } got_kind_t;

/** One frame core was given for a session. */
typedef struct {
    nodus_dht_origin_t o;
    got_kind_t         kind;
    size_t             len;
    uint64_t           txn;
    uint8_t            index, code, reason, stored, asked;
    size_t             records;
    nodus_key_t        digest;      /* of the first record                  */
    kad_method_t       method;      /* GOT_NODE                             */
    kad_type_t         type;
    uint64_t           node_code;
} got_t;

#define GOT_MAX 4096
static got_t g_got[GOT_MAX];
static int   g_got_n;

static bool     g_slow[NODUS_MAX_SESSIONS];     /* takes nothing            */
static uint64_t g_given[NODUS_MAX_SESSIONS];    /* since it is slow         */

static nodus_dht_origin_t g_ended[256];
static int                g_ended_n;

typedef enum { SAY_HAS, SAY_NONE, SAY_UNREADABLE, SAY_NOT_ASKED, SAY_LATER } say_t;
static say_t       g_say;
static uint64_t    g_asks[KAD_NAME_WAITS];
static nodus_key_t g_asked_fp;
static int         g_asks_n;        /* since it was last set to 0           */

static void note_records(got_t *g, const uint8_t *frame, size_t len) {
    kad_cw_get_ans_t *a = malloc(sizeof(*a));
    kad_record_t *r = malloc(sizeof(*r));
    CHECK(a && r && kad_cw_get_ans_decode(frame, len, a) == KAD_OK);
    g->index = a->index;
    g->code = a->code;
    g->reason = a->reason;
    g->stored = a->ok;
    g->asked = a->asked;
    g->records = a->rec_count;
    if (a->rec_count > 0) {
        CHECK(kad_cw_recs_next(&a->recs, r) == 1);
        CHECK(kad_record_authentic(r, NULL) == KAD_OK);
        CHECK(kad_record_digest(r, &g->digest) == 0);
    }
    free(r);
    free(a);
}

static int core_send(void *ctx, nodus_dht_origin_t o, const uint8_t *frame,
                     size_t len) {
    kad_cw_peek_t pk;
    uint32_t txn, code;
    const char *msg;
    size_t msg_len;
    (void)ctx;
    CHECK(g_got_n < GOT_MAX);
    got_t *g = &g_got[g_got_n++];
    memset(g, 0, sizeof(*g));
    g->o = o;
    g->len = len;
    if (o.kind == NODUS_DHT_ORIGIN_INTER) {
        kad_msg_t m;
        CHECK(kad_wire_decode(frame, len, &m) == KAD_OK);
        g->kind = GOT_NODE;
        g->txn = m.t;
        g->method = m.method;
        g->type = m.type;
        g->node_code = m.code;
        g->code = m.ans_count ? m.ans[0] : 0;
        g->records = m.rec_count;
        kad_msg_free(&m);
        return 0;
    }
    if (g_slow[o.slot])
        g_given[o.slot] += len;
    if (kad_cw_error_decode(frame, len, &txn, &code, &msg, &msg_len) == KAD_OK) {
        g->kind = GOT_ERROR;
        g->txn = txn;
        g->code = (uint8_t)code;
    } else if (kad_cw_peek(frame, len, &pk) == KAD_OK && pk.is_put) {
        kad_cw_put_ans_t a;
        CHECK(kad_cw_put_ans_decode(frame, len, &a) == KAD_OK);
        g->kind = GOT_PUT;
        g->txn = a.txn;
        g->code = a.code;
        g->reason = a.reason;
        g->stored = a.ack;
        g->asked = a.asked;
    } else {
        CHECK(pk.is_get);
        g->kind = GOT_GET;
        g->txn = pk.txn;
        note_records(g, frame, len);
    }
    return 0;
}

static void core_close(void *ctx, nodus_dht_origin_t o) {
    (void)ctx;
    CHECK(g_ended_n < 256);
    g_ended[g_ended_n++] = o;
    if (B)
        B->ops->session_closed(B, o);       /* as core's on_disconnect does */
}

static uint64_t core_unsent(void *ctx, nodus_dht_origin_t o) {
    (void)ctx;
    return g_slow[o.slot] ? g_given[o.slot] : 0;
}

static bool core_status(void *ctx, uint8_t ci[32], uint64_t *height, bool *here) {
    (void)ctx;
    memset(ci, 0x42, 32);
    *height = 1;
    *here = true;
    return true;
}

static int core_roles(void *ctx, nodus_inter_role_list_t *out) {
    (void)ctx;
    memset(out, 0, sizeof(*out));
    out->height = 1;
    out->validators[out->validator_count++] = g_node.node_id;
    out->storage[out->storage_count++] = g_peer.node_id;
    return 1;
}

static int core_ask_name(void *ctx, const nodus_key_t *fp, uint64_t ask) {
    (void)ctx;
    CHECK(g_asks_n < KAD_NAME_WAITS);
    g_asks[g_asks_n++] = ask;
    g_asked_fp = *fp;
    switch (g_say) {
    case SAY_HAS:        B->ops->name_answer(B, ask, KAD_NAME_HAS); break;
    case SAY_NONE:       B->ops->name_answer(B, ask, KAD_NAME_NONE); break;
    case SAY_UNREADABLE: B->ops->name_answer(B, ask, KAD_NAME_UNREADABLE); break;
    case SAY_NOT_ASKED:  return -1;
    case SAY_LATER:      break;
    }
    return 0;
}

/* ── Both programs ───────────────────────────────────────────────── */

static void storage_start(void) {
    nodus_dht_open_t open_with = { .data_path = g_dir, .peer_port = 4002 };
    S = nodus_dht_ipc_new_clock(&g_node, clock_ms, NULL);
    CHECK(S && nodus_dht_ipc_open(S, &open_with) == 0);
    CHECK(nodus_dht_ipc_listen(S, g_sock) == 0);
}

static void storage_stop(void) {
    nodus_dht_ipc_free(S);
    S = NULL;
}

static void core_start(void) {
    nodus_dht_ipc_core_t core = {
        .send_to_origin = core_send, .close_origin = core_close,
        .unsent = core_unsent, .status = core_status, .roles = core_roles,
        .ask_name = core_ask_name
    };
    CHECK(nodus_dht_backend_ipc_open(g_dir, &core, &B) == 0);
}

/** L25 after every pass: the reads being worked on within their half, the
 *  answers clients have not taken within theirs, so the 128 MiB in all. */
static void check_room(kad_host_t *dht) {
    kad_counters_t c;
    kad_node_counters(kad_host_node(dht), &c);
    CHECK(c.read_room <= KAD_READ_ROOM);
    CHECK(kad_host_held(dht) <= KAD_HOST_UNTAKEN_ROOM);
    CHECK(c.read_room + kad_host_held(dht) <=
          KAD_READ_ROOM + KAD_HOST_UNTAKEN_ROOM);
}

static void pump_storage(void) {
    if (!S)
        return;
    nodus_dht_ipc_poll(S, 1);
    nodus_dht_ipc_tick(S);
    check_room(nodus_dht_ipc_kad(S));
}

static void pump(void) {
    if (g_inproc) {
        kad_host_poll(g_inproc, 1);
        kad_host_tick(g_inproc);
        check_room(g_inproc);
        return;
    }
    B->ops->tick(B);
    pump_storage();
    B->ops->tick(B);
}

static void pumps(int n) {
    while (n-- > 0)
        pump();
}

/** Connected, and the DHT has the role list: it answers for itself. */
static void ready(void) {
    UNTIL(nodus_dht_backend_ipc_ready(B));
    pumps(30);
}

/* ── Clients ─────────────────────────────────────────────────────── */

static uint64_t g_gen;
static uint64_t g_slot_gen[NODUS_MAX_SESSIONS];
static uint32_t g_txn;

static void client_open(int slot) {
    nodus_dht_origin_t o = { NODUS_DHT_ORIGIN_CLIENT, slot, ++g_gen };
    g_slot_gen[slot] = o.gen;
    g_slow[slot] = false;
    g_given[slot] = 0;
    if (g_inproc)
        kad_host_session_opened(g_inproc, o);
    else
        B->ops->session_opened(B, o);
}

static void client_close(int slot) {
    nodus_dht_origin_t o = { NODUS_DHT_ORIGIN_CLIENT, slot, g_slot_gen[slot] };
    if (g_inproc)
        kad_host_session_closed(g_inproc, o);
    else
        B->ops->session_closed(B, o);
    g_slow[slot] = false;
}

/** The identity number of a slot's client, when it is not the slot's own: the
 *  sessions of one client. 0: its own. */
static int g_alias[NODUS_MAX_SESSIONS];

/** Every slot is another identity, unless g_alias says otherwise. */
static nodus_key_t client_id(int slot) {
    int who = slot < NODUS_MAX_SESSIONS && g_alias[slot] ? g_alias[slot] : slot;
    nodus_key_t k;
    memset(&k, 0x30, sizeof(k));
    k.bytes[0] = (uint8_t)who;
    k.bytes[1] = (uint8_t)(who >> 8);
    return k;
}

static void client_say(int slot, uint32_t txn, const uint8_t *frame, size_t len) {
    nodus_key_t id = client_id(slot);
    if (g_inproc)
        kad_host_client_frame(g_inproc, slot, &id, frame, len);
    else
        B->ops->client_frame(B, slot, &id, frame, len, txn);
}

/** A signed record of the writer; the label is the number. */
static kad_record_t *record(uint32_t label, uint8_t kind, uint64_t end,
                            size_t body_len) {
    kad_record_t *r = calloc(1, sizeof(*r));
    uint8_t *body = malloc(body_len + 1);
    CHECK(r && body);
    memset(body, (int)(label & 0xff), body_len);
    r->kind = kind;
    memcpy(r->label, &label, sizeof(label));
    r->pk = g_writer.pk;
    r->seq = 7;
    r->end = end;
    r->body = body;
    r->body_len = body_len;
    CHECK(kad_record_sign(r, &g_writer.sk) == 0);
    return r;
}

static void record_free(kad_record_t *r) {
    free((void *)r->body);
    free(r);
}

static uint64_t in_a_day(void) {
    return nodus_time_now() + 86400;
}

static uint32_t client_put(int slot, const kad_record_t *r) {
    size_t cap = KAD_RECORD_CBOR_OVERHEAD + r->body_len + 512, len = 0;
    uint8_t *buf = malloc(cap);
    uint32_t txn = ++g_txn;
    CHECK(buf && kad_cw_put_req_encode(txn, NULL, r, buf, cap, &len) == 0);
    client_say(slot, txn, buf, len);
    free(buf);
    return txn;
}

/** With the request number the caller names. */
static uint32_t client_get_as(int slot, uint32_t txn, const nodus_key_t *keys,
                              int n) {
    kad_cw_get_t gets[KAD_CW_MAX_GETS];
    uint8_t buf[4096];
    size_t len = 0;
    memset(gets, 0, sizeof(gets));
    for (int i = 0; i < n; i++) {
        gets[i].kind = KAD_KIND_OWNED;
        gets[i].key = keys[i];
    }
    CHECK(kad_cw_get_req_encode(txn, NULL, gets, (size_t)n, buf, sizeof(buf),
                                &len) == 0);
    client_say(slot, txn, buf, len);
    return txn;
}

static uint32_t client_get(int slot, const nodus_key_t *keys, int n) {
    return client_get_as(slot, ++g_txn, keys, n);
}

/** The answer number `nth` to a request, addressed to the slot's present
 *  session; NULL: not there. */
static const got_t *answer(int slot, uint64_t txn, int nth) {
    for (int i = 0; i < g_got_n; i++)
        if (g_got[i].o.kind == NODUS_DHT_ORIGIN_CLIENT &&
            g_got[i].o.slot == slot && g_got[i].txn == txn && nth-- == 0) {
            CHECK(g_got[i].o.gen == g_slot_gen[slot]);
            return &g_got[i];
        }
    return NULL;
}

static got_t put_wait(int slot, const kad_record_t *r) {
    uint32_t txn = client_put(slot, r);
    UNTIL(answer(slot, txn, 0));
    CHECK(answer(slot, txn, 0)->kind == GOT_PUT && !answer(slot, txn, 1));
    return *answer(slot, txn, 0);
}

static got_t get_wait(int slot, const nodus_key_t *key) {
    uint32_t txn = client_get(slot, key, 1);
    UNTIL(answer(slot, txn, 0));
    CHECK(answer(slot, txn, 0)->kind == GOT_GET && !answer(slot, txn, 1));
    return *answer(slot, txn, 0);
}

static int ended(nodus_dht_origin_kind_t kind, int slot, uint64_t gen) {
    int n = 0;
    for (int i = 0; i < g_ended_n; i++)
        n += g_ended[i].kind == kind && g_ended[i].slot == slot &&
             g_ended[i].gen == gen;
    return n;
}

/* ── frames ──────────────────────────────────────────────────────── */

static nodus_dht_ipc_msg_t g_msg;

/** It decodes; cut, with a byte behind it, with a larger map and with one more,
 *  unknown member it does not. `buf` has 5 bytes behind the frame. */
static void frame_strict(uint8_t *buf, size_t len, nodus_dht_ipc_msg_type_t type,
                         nodus_dht_peer_addr_t *rt, int rt_max) {
    CHECK(len > 0 && nodus_dht_ipc_is_control(buf, len));
    buf[len] = 0;
    CHECK(nodus_dht_ipc_decode(buf, len + 1, &g_msg, rt, rt_max) == -1);
    CHECK(nodus_dht_ipc_decode(buf, len - 1, &g_msg, rt, rt_max) == -1);
    buf[0]++;
    CHECK(nodus_dht_ipc_decode(buf, len, &g_msg, rt, rt_max) == -1);
    static const uint8_t MORE[4] = { 0x62, 'z', 'z', 0x00 };    /* "zz": 0  */
    memcpy(buf + len, MORE, sizeof(MORE));
    CHECK(nodus_dht_ipc_decode(buf, len + sizeof(MORE), &g_msg, rt, rt_max) == -1);
    buf[0]--;
    CHECK(nodus_dht_ipc_decode(buf, len, &g_msg, rt, rt_max) == 0);
    CHECK(g_msg.type == type);
}

static void case_frames(void) {
    uint8_t buf[NODUS_DHT_IPC_FRAME_MAX + 5];
    uint8_t boot[NODUS_DHT_IPC_BOOT_LEN] = { 1, 2, 3 };
    nodus_dht_peer_addr_t rt[3], back[3];
    size_t n;

    nodus_dht_ipc_preface_t pf;
    memset(&pf, 0, sizeof(pf));
    pf.origin = (nodus_dht_origin_t){ NODUS_DHT_ORIGIN_INTER, 9, 77 };
    memcpy(pf.boot, boot, sizeof(boot));
    pf.fp = g_peer.node_id;
    snprintf(pf.ip, sizeof(pf.ip), "10.1.2.3");
    n = nodus_dht_ipc_encode_origin(&pf, buf, NODUS_DHT_IPC_FRAME_MAX);
    frame_strict(buf, n, NODUS_DHT_IPC_MSG_ORIGIN, NULL, 0);
    CHECK(g_msg.preface.origin.kind == NODUS_DHT_ORIGIN_INTER &&
          g_msg.preface.origin.slot == 9 && g_msg.preface.origin.gen == 77 &&
          strcmp(g_msg.preface.ip, "10.1.2.3") == 0 &&
          nodus_key_cmp(&g_msg.preface.fp, &g_peer.node_id) == 0 &&
          memcmp(g_msg.preface.boot, boot, sizeof(boot)) == 0);
    pf.origin.kind = NODUS_DHT_ORIGIN_CLIENT;
    n = nodus_dht_ipc_encode_origin(&pf, buf, NODUS_DHT_IPC_FRAME_MAX);
    frame_strict(buf, n, NODUS_DHT_IPC_MSG_ORIGIN, NULL, 0);
    CHECK(g_msg.preface.origin.kind == NODUS_DHT_ORIGIN_CLIENT &&
          g_msg.preface.ip[0] == '\0');
    pf.origin.gen = 0;
    n = nodus_dht_ipc_encode_origin(&pf, buf, NODUS_DHT_IPC_FRAME_MAX);
    CHECK(n && nodus_dht_ipc_decode(buf, n, &g_msg, NULL, 0) == -1);

    n = nodus_dht_ipc_encode_ctl(boot, buf, NODUS_DHT_IPC_FRAME_MAX);
    frame_strict(buf, n, NODUS_DHT_IPC_MSG_CTL, NULL, 0);
    uint8_t *v = memchr(buf, 'v', n);       /* the version of the old DHT   */
    CHECK(v && v[1] == NODUS_DHT_IPC_VERSION);
    v[1] = 1;
    CHECK(nodus_dht_ipc_decode(buf, n, &g_msg, NULL, 0) == -1);

    n = nodus_dht_ipc_encode_name_query(UINT64_MAX, &g_peer.node_id, buf,
                                        NODUS_DHT_IPC_FRAME_MAX);
    frame_strict(buf, n, NODUS_DHT_IPC_MSG_NAME, NULL, 0);
    CHECK(!g_msg.answer && g_msg.ask == UINT64_MAX &&
          nodus_key_cmp(&g_msg.fp, &g_peer.node_id) == 0);
    for (int name = KAD_NAME_HAS; name <= KAD_NAME_UNREADABLE; name++) {
        n = nodus_dht_ipc_encode_name(5, (kad_name_t)name, buf,
                                      NODUS_DHT_IPC_FRAME_MAX);
        frame_strict(buf, n, NODUS_DHT_IPC_MSG_NAME, NULL, 0);
        CHECK(g_msg.answer && g_msg.ask == 5 && (int)g_msg.name == name);
    }
    buf[n - 1] = 4;
    CHECK(nodus_dht_ipc_decode(buf, n, &g_msg, NULL, 0) == -1);
    CHECK(nodus_dht_ipc_encode_name(5, KAD_NAME_NOT_ASKED, buf, 64) == 0);

    n = nodus_dht_ipc_encode_ack(3, 8, 1u << 30, buf, NODUS_DHT_IPC_FRAME_MAX);
    frame_strict(buf, n, NODUS_DHT_IPC_MSG_ACK, NULL, 0);
    CHECK(g_msg.slot == 3 && g_msg.gen == 8 && g_msg.bytes == 1u << 30);
    n = nodus_dht_ipc_encode_ack(NODUS_MAX_SESSIONS, 8, 1, buf, 64);
    CHECK(n && nodus_dht_ipc_decode(buf, n, &g_msg, NULL, 0) == -1);

    memset(rt, 0, sizeof(rt));
    for (int i = 0; i < 3; i++) {
        rt[i].node_id = client_id(i);
        snprintf(rt[i].ip, sizeof(rt[i].ip), "10.0.0.%d", i);
        rt[i].tcp_port = (uint16_t)(4000 + i);
    }
    n = nodus_dht_ipc_encode_routing(rt, 3, buf, NODUS_DHT_IPC_FRAME_MAX);
    frame_strict(buf, n, NODUS_DHT_IPC_MSG_ROUTING, back, 3);
    CHECK(g_msg.routing_count == 3 && memcmp(rt, back, sizeof(rt)) == 0);
    CHECK(nodus_dht_ipc_decode(buf, n, &g_msg, back, 2) == -1);

    /* A key twice. */
    cbor_encoder_t e;
    cbor_encoder_init(&e, buf, sizeof(buf));
    cbor_encode_map(&e, 4);
    cbor_encode_cstr(&e, "q"); cbor_encode_cstr(&e, NODUS_DHT_IPC_Q_NAME);
    cbor_encode_cstr(&e, "t"); cbor_encode_uint(&e, 1);
    cbor_encode_cstr(&e, "t"); cbor_encode_uint(&e, 1);
    cbor_encode_cstr(&e, "n"); cbor_encode_uint(&e, 1);
    CHECK(nodus_dht_ipc_decode(buf, cbor_encoder_len(&e), &g_msg, NULL, 0) == -1);
}

/* ── client, name, limits, gone ──────────────────────────────────── */

static void case_client(void) {
    kad_record_t *r = record(1, KAD_KIND_OWNED, in_a_day(), 1000);
    nodus_key_t keys[KAD_CW_MAX_GETS], digest;
    CHECK(kad_record_digest(r, &digest) == 0);

    g_asks_n = 0;
    client_open(0);
    got_t p = put_wait(0, r);
    CHECK(p.code == KAD_PUT_STORED && p.stored == 1 && p.asked == 1);
    CHECK(g_asks_n == 0);                   /* it ends within 30 days       */

    for (int i = 0; i < KAD_CW_MAX_GETS; i++) {
        keys[i] = r->key;
        keys[i].bytes[5] ^= (uint8_t)(i == 3 ? 0 : i + 1);
    }
    uint32_t txn = client_get(0, keys, KAD_CW_MAX_GETS);
    UNTIL(answer(0, txn, KAD_CW_MAX_GETS - 1));
    unsigned seen = 0;
    for (int i = 0; i < KAD_CW_MAX_GETS; i++) {
        const got_t *g = answer(0, txn, i);
        CHECK(g->kind == GOT_GET && !(seen & 1u << g->index));
        seen |= 1u << g->index;
        CHECK(g->stored == 1 && g->asked == 1);
        if (g->index == 3)
            CHECK(g->code == KAD_GET_FOUND && g->records == 1 &&
                  nodus_key_cmp(&g->digest, &digest) == 0);
        else        /* one usable answer is not the 5 that "empty" needs    */
            CHECK(g->code == KAD_GET_UNAVAILABLE && g->reason == 0);
    }
    CHECK(seen == 0xff);

    /* A record without its body's field: the envelope is good, the rest not. */
    uint8_t buf[256];
    size_t len = 0;
    cbor_encoder_t e;
    cbor_encoder_init(&e, buf, sizeof(buf));
    cbor_encode_map(&e, 5);
    cbor_encode_cstr(&e, "t"); cbor_encode_uint(&e, ++g_txn);
    cbor_encode_cstr(&e, "y"); cbor_encode_cstr(&e, "q");
    cbor_encode_cstr(&e, "q"); cbor_encode_cstr(&e, KAD_CW_METHOD_PUT);
    cbor_encode_cstr(&e, "tok"); cbor_encode_bstr(&e, buf, 0);
    cbor_encode_cstr(&e, "a"); cbor_encode_map(&e, 1);
    cbor_encode_cstr(&e, "rec"); cbor_encode_uint(&e, 1);
    len = cbor_encoder_len(&e);
    CHECK(len > 0);
    txn = g_txn;
    client_say(0, txn, buf, len);
    UNTIL(answer(0, txn, 0));
    CHECK(answer(0, txn, 0)->kind == GOT_ERROR &&
          answer(0, txn, 0)->code == NODUS_ERR_PROTOCOL_ERROR);
    CHECK(get_wait(0, &r->key).code == KAD_GET_FOUND);  /* the session stays */
    CHECK(ended(NODUS_DHT_ORIGIN_CLIENT, 0, g_slot_gen[0]) == 0);
    client_close(0);
    record_free(r);
}

static void case_name(void) {
    static const struct { say_t say; uint8_t code, reason; } T[] = {
        { SAY_NONE,       KAD_PUT_NOT_STORED, KAD_REASON_LIFE_TOO_LONG },
        { SAY_UNREADABLE, KAD_PUT_NOT_STORED, KAD_REASON_CHAIN_UNREADABLE },
        { SAY_NOT_ASKED,  KAD_PUT_NOT_STORED, KAD_REASON_CHAIN_UNREADABLE },
        { SAY_LATER,      KAD_PUT_NOT_STORED, KAD_REASON_CHAIN_UNREADABLE },
        { SAY_HAS,        KAD_PUT_STORED,     0 },
    };
    kad_record_t *r = record(2, KAD_KIND_OWNED, 0, 100);
    client_open(0);
    for (size_t i = 0; i < sizeof(T) / sizeof(T[0]); i++) {
        g_say = T[i].say;
        g_asks_n = 0;
        uint32_t txn = client_put(0, r);
        if (g_say == SAY_LATER) {           /* never: its 5 s pass          */
            UNTIL(g_asks_n == 1);
            pumps(30);
            CHECK(!answer(0, txn, 0));
            g_skew += KAD_NAME_MS;
        }
        UNTIL(answer(0, txn, 0));
        CHECK(answer(0, txn, 0)->code == T[i].code &&
              answer(0, txn, 0)->reason == T[i].reason);
        CHECK(g_asks_n == 1 &&
              nodus_key_cmp(&g_asked_fp, &r->writer) == 0);
    }
    client_close(0);
    record_free(r);
}

static void case_limits(void) {
    kad_record_t *r = record(3, KAD_KIND_OWNED, in_a_day(), 10);
    client_open(1);
    for (int i = 0; i < KAD_HOST_PUTS_PER_MIN; i++)
        CHECK(put_wait(1, r).code == KAD_PUT_STORED);
    got_t p = put_wait(1, r);
    CHECK(p.code == KAD_PUT_NOT_STORED && p.reason == KAD_REASON_BUSY &&
          p.asked == 0);
    client_open(2);                         /* counted by connection        */
    CHECK(put_wait(2, r).code == KAD_PUT_STORED);

    for (int i = 0; i < KAD_GETS_PER_MIN; i++)
        CHECK(get_wait(1, &r->key).code == KAD_GET_FOUND);
    got_t g = get_wait(1, &r->key);
    CHECK(g.code == KAD_GET_UNAVAILABLE && g.reason == KAD_REASON_BUSY &&
          g.asked == 0);
    CHECK(get_wait(2, &r->key).code == KAD_GET_FOUND);

    g_skew += 60000;
    CHECK(put_wait(1, r).code == KAD_PUT_STORED);
    CHECK(get_wait(1, &r->key).code == KAD_GET_FOUND);
    client_close(1);
    client_close(2);
    record_free(r);
}

static void case_gone(void) {
    kad_record_t *r = record(4, KAD_KIND_OWNED, 0, 100);
    g_say = SAY_LATER;
    g_asks_n = 0;
    client_open(3);
    uint32_t txn = client_put(3, r);
    UNTIL(g_asks_n == 1);
    client_close(3);
    client_open(3);
    /* The new client has talked: its session is open on the other side. */
    CHECK(get_wait(3, &r->key).code == KAD_GET_UNAVAILABLE);
    B->ops->name_answer(B, g_asks[0], KAD_NAME_HAS);
    pumps(30);
    for (int i = 0; i < g_got_n; i++)
        CHECK(g_got[i].txn != txn || g_got[i].kind != GOT_PUT);
    CHECK(get_wait(3, &r->key).code == KAD_GET_FOUND);
    client_close(3);
    record_free(r);
}

/* ── slow (T13) ──────────────────────────────────────────────────── */

#define BIG_BODY  1572864u
#define READER    6             /* the client that reads all the time          */
#define ONE_ID    4000          /* an identity number that no slot has         */

static uint64_t g_frame;        /* bytes the host holds for one frame of 8
                                 * answers, measured from its own count        */
static uint32_t g_feed_txn = 1000;  /* request numbers of the slow clients, all
                                     * of one CBOR width: every frame is the
                                     * same size                               */
static int g_ends;              /* sessions of clients the host has ended, as
                                 * far as this body has looked                 */

static kad_host_t *dht_of(void) {
    return g_inproc ? g_inproc : nodus_dht_ipc_kad(S);
}

static int client_ends(void) {
    int n = 0;
    for (int i = 0; i < g_ended_n; i++)
        n += g_ended[i].kind == NODUS_DHT_ORIGIN_CLIENT;
    return n;
}

/** The `k`th session of a client the host ended, from 0. */
static nodus_dht_origin_t client_end_nth(int k) {
    for (int i = 0; i < g_ended_n; i++)
        if (g_ended[i].kind == NODUS_DHT_ORIGIN_CLIENT && k-- == 0)
            return g_ended[i];
    CHECK(!"no such end");
    return g_ended[0];
}

/** The 8 gets of the frame and the reader's one are through: the node started 9
 *  more reads, and has none open. */
static bool reads_through(uint64_t started_before) {
    kad_counters_t c;
    kad_node_counters(kad_host_node(dht_of()), &c);
    return c.lookups[KAD_FOR_GET] >= started_before + KAD_CW_MAX_GETS + 1 &&
           c.client_requests == 0;
}

/** The client on `slot`, which takes nothing, asks 8 gets; the reader asks one
 *  at the same time and must get its FOUND answer whatever the others hold.
 *  Returns when every answer is made and what the reader took is not counted. */
static uint32_t slow_feed(int slot, const nodus_key_t *keys) {
    kad_counters_t c;
    kad_node_counters(kad_host_node(dht_of()), &c);
    uint64_t started = c.lookups[KAD_FOR_GET];
    uint32_t reader = client_get(READER, keys, 1);
    uint32_t frame = client_get_as(slot, ++g_feed_txn, keys, KAD_CW_MAX_GETS);
    UNTIL(reads_through(started));
    UNTIL(answer(READER, reader, 0));
    CHECK(answer(READER, reader, 0)->kind == GOT_GET &&
          answer(READER, reader, 0)->code == KAD_GET_FOUND);
    pumps(10);
    return frame;
}

/** A feed after which the host holds exactly `frames` frames of answers, and has
 *  ended no session. The first call measures the frame. */
static uint32_t slow_hold(int slot, const nodus_key_t *keys, int frames) {
    kad_host_t *dht = dht_of();
    uint32_t frame = slow_feed(slot, keys);
    if (g_frame == 0) {
        CHECK(frames == 1 && kad_host_held(dht) > KAD_CW_MAX_GETS *
                                                      (uint64_t)BIG_BODY);
        g_frame = kad_host_held(dht);
        /* The staging below: 5 frames and a reader's answer are within the
         * half, 6 frames are not. */
        CHECK(5 * g_frame + BIG_BODY + 65536 <= KAD_HOST_UNTAKEN_ROOM &&
              6 * g_frame > KAD_HOST_UNTAKEN_ROOM);
    }
    CHECK(kad_host_held(dht) == (uint64_t)frames * g_frame);
    CHECK(client_ends() == g_ends);
    return frame;
}

/** The feed before this put the sum past the half: exactly the session on `slot`
 *  is ended, and the host then holds `frames` frames. */
static void slow_ends(int slot, int frames) {
    UNTIL(ended(NODUS_DHT_ORIGIN_CLIENT, slot, g_slot_gen[slot]) == 1);
    pumps(60);
    CHECK(client_ends() == g_ends + 1);
    nodus_dht_origin_t o = client_end_nth(g_ends);
    CHECK(o.slot == slot && o.gen == g_slot_gen[slot]);
    CHECK(kad_host_held(dht_of()) == (uint64_t)frames * g_frame);
    g_ends++;
}

static void slow_body(void) {
    kad_host_t *dht = dht_of();
    nodus_key_t keys[KAD_CW_MAX_GETS];

    client_open(5);
    for (uint32_t i = 0; i < KAD_CW_MAX_GETS; i++) {
        kad_record_t *r = record(100 + i, KAD_KIND_OWNED, in_a_day(), BIG_BODY);
        CHECK(put_wait(5, r).code == KAD_PUT_STORED);
        keys[i] = r->key;
        record_free(r);
    }

    /* One client that takes nothing: 3 of the 8 answers go out, 5 wait. */
    g_slow[5] = true;
    uint32_t txn = client_get(5, keys, KAD_CW_MAX_GETS);
    UNTIL(answer(5, txn, 2));
    pumps(30);
    CHECK(!answer(5, txn, 3));
    CHECK(g_given[5] > 3 * (uint64_t)BIG_BODY && g_given[5] <= KAD_HOST_WINDOW);
    CHECK(kad_host_held(dht) > KAD_CW_MAX_GETS * (uint64_t)BIG_BODY);

    /* It takes one: one more comes, and no more than that. */
    g_given[5] -= answer(5, txn, 0)->len;
    UNTIL(answer(5, txn, 3));
    pumps(30);
    CHECK(!answer(5, txn, 4) && g_given[5] <= KAD_HOST_WINDOW);
    CHECK(kad_host_held(dht) < KAD_CW_MAX_GETS * (uint64_t)BIG_BODY);

    /* It reads: all come, in the order they were made. */
    g_slow[5] = false;
    UNTIL(answer(5, txn, KAD_CW_MAX_GETS - 1));
    for (int i = 0; i < KAD_CW_MAX_GETS; i++)
        CHECK(answer(5, txn, i)->code == KAD_GET_FOUND &&
              answer(5, txn, i)->index == i);
    UNTIL(kad_host_held(dht) == 0);
    client_close(5);

    /* Slow clients that pass the half. The reader on READER asks with every
     * frame and is answered FOUND each time: untaken answers do not keep a read
     * from starting. check_room (every pass) holds the sum within the half. */
    client_open(READER);
    g_ends = client_ends();

    /* Four sessions of one identity. Frames of 8 answers, F bytes each; the
     * half is more than 5 F and less than 6 F. */
    for (int s = 20; s < 24; s++) {
        g_alias[s] = ONE_ID;
        client_open(s);
        g_slow[s] = true;
    }
    slow_hold(20, keys, 1);
    slow_hold(20, keys, 2);
    slow_hold(21, keys, 3);
    slow_hold(21, keys, 4);
    slow_hold(22, keys, 5);             /* 20: 2 F, 21: 2 F, 22: 1 F         */
    slow_feed(23, keys);                /* past the half                     */
    slow_ends(20, 4);                   /* began first (20 and 21 hold 2 F)  */
    /* Its slot takes a new session of the same client, and that works. */
    client_open(20);
    CHECK(get_wait(20, &keys[0]).code == KAD_GET_FOUND);
    g_slow[20] = true;
    slow_hold(21, keys, 5);             /* 21: 3 F, 22: 1 F, 23: 1 F         */
    slow_feed(20, keys);                /* past the half again               */
    slow_ends(21, 3);                   /* began before 22, 23 and the new 20 */
    client_close(20);
    client_close(22);
    client_close(23);
    UNTIL(kad_host_held(dht) == 0);
    for (int s = 20; s < 24; s++)
        g_alias[s] = 0;

    /* Sessions of seven identities. */
    for (int s = 30; s < 37; s++) {
        client_open(s);
        g_slow[s] = true;
    }
    for (int s = 30; s < 35; s++)
        slow_hold(s, keys, s - 29);     /* 5 F: one frame each               */
    slow_feed(33, keys);                /* 33 holds 2 F, the others 1 F      */
    slow_ends(30, 5);                   /* began first, though 33 holds more */
    slow_feed(35, keys);
    slow_ends(31, 5);
    slow_feed(36, keys);
    slow_ends(32, 5);                   /* 33 (2 F) and 34, 35, 36 are left  */
    client_open(30);                    /* an ended slot takes a new session */
    CHECK(get_wait(30, &keys[0]).code == KAD_GET_FOUND);
    for (int s = 33; s < 37; s++)       /* 30 is the new one; 31, 32 ended   */
        client_close(s);
    client_close(30);
    UNTIL(kad_host_held(dht) == 0);

    /* The order of holders. 50, 51, 52 begin in that order with 1 F each. 50
     * takes one answer (a part): it stays the oldest. 51 takes everything and
     * asks again: it is the youngest of the three. Then 53, which begins last,
     * comes to hold the most (3 F against about 1 F each) when the half is
     * passed: the one ended is 50, not 53. The next time it is 52: not 51, which
     * began again, and not 53, which holds more. 53 is never ended, and reads. */
    for (int s = 50; s < 54; s++) {
        client_open(s);
        g_slow[s] = true;
    }
    uint32_t t50 = slow_hold(50, keys, 1);
    slow_hold(51, keys, 2);
    slow_hold(52, keys, 3);
    uint64_t part = answer(50, t50, 0)->len;
    g_given[50] -= part;
    pumps(30);
    CHECK(kad_host_held(dht) == 3 * g_frame - part);
    g_slow[51] = false;
    pumps(60);
    CHECK(kad_host_held(dht) == 2 * g_frame - part);
    g_slow[51] = true;
    g_given[51] = 0;
    slow_feed(51, keys);
    CHECK(kad_host_held(dht) == 3 * g_frame - part);
    slow_feed(53, keys);
    CHECK(kad_host_held(dht) == 4 * g_frame - part);
    slow_feed(53, keys);
    CHECK(kad_host_held(dht) == 5 * g_frame - part);
    CHECK(client_ends() == g_ends);
    slow_feed(53, keys);                /* past the half: 53 holds 3 F       */
    slow_ends(50, 5);                   /* the oldest, which gave back a part */
    slow_feed(53, keys);                /* past it again                     */
    slow_ends(52, 5);                   /* 51 (1 F, began again) is left      */
    g_slow[53] = false;                 /* 53 reads: all its answers come    */
    CHECK(get_wait(53, &keys[0]).code == KAD_GET_FOUND);
    pumps(60);
    CHECK(kad_host_held(dht) == g_frame);
    client_close(51);
    client_close(53);
    UNTIL(kad_host_held(dht) == 0);
    CHECK(g_ends == 7);
    client_close(READER);
}

static void case_slow(void) {
    slow_body();
}

/* ── slow, in process ────────────────────────────────────────────── */

static nodus_inter_role_list_t g_roles;

static bool inproc_status(void *ctx, uint8_t ci[32], uint64_t *height) {
    (void)ctx;
    memset(ci, 0x42, 32);
    *height = 1;
    return true;
}

static const nodus_inter_role_list_t *inproc_roles(void *ctx) {
    (void)ctx;
    return &g_roles;
}

static int inproc_ask_name(void *ctx, const nodus_key_t *fp, uint64_t ask) {
    (void)ctx; (void)fp; (void)ask;
    return -1;                          /* the records here end within a day */
}

/** As core's own does in the combined server: the session ends, and the end is
 *  reported to the DHT before this returns. */
static void inproc_close_origin(void *ctx, nodus_dht_origin_t o) {
    (void)ctx;
    CHECK(g_ended_n < 256);
    g_ended[g_ended_n++] = o;
    kad_host_session_closed(g_inproc, o);
}

/** The same body on a kad_host of the test's own: nothing between it and the
 *  clients, and close_origin comes back into kad_host_session_closed at once. */
static void case_slow_inproc(void) {
    nodus_dht_host_t host;
    nodus_dht_open_t open_with = { .data_path = "", .peer_port = 4003 };

    memset(&host, 0, sizeof(host));
    host.identity = &g_node;
    host.send_to_origin = core_send;
    host.close_origin = inproc_close_origin;
    host.unsent = core_unsent;
    host.status = inproc_status;
    host.roles = inproc_roles;
    host.ask_name = inproc_ask_name;
    memset(&g_roles, 0, sizeof(g_roles));
    g_roles.height = 1;
    g_roles.validators[g_roles.validator_count++] = g_node.node_id;
    g_roles.storage[g_roles.storage_count++] = g_peer.node_id;

    g_inproc = kad_host_new(&host, clock_ms, NULL);
    CHECK(g_inproc && kad_host_open(g_inproc, &open_with) == 0);
    pumps(60);                          /* it has the role list                */
    slow_body();
    kad_host_free(g_inproc);
    g_inproc = NULL;
}

/* ── nodes: frames of a 4002 session, through core's dispatcher ──── */

static nodus_server_t       *g_srv;
static nodus_inter_session_t *g_isess;
static uint64_t              g_t = 1000;

static void node_open(int slot) {
    nodus_dht_origin_t o = { NODUS_DHT_ORIGIN_INTER, slot, ++g_gen };
    g_isess = &g_srv->inter_sessions[slot];
    g_isess->conn->slot = slot;
    g_isess->dht_gen = o.gen;
    g_isess->client_fp = g_peer.node_id;
    g_isess->authenticated = true;
    B->ops->session_opened(B, o);
}

static void node_say(const uint8_t *frame, size_t len) {
    CHECK(len > 0);
    nodus_server_dispatch_inter_frame(g_srv, g_isess, frame, len);
}

static const got_t *node_answer(uint64_t t) {
    for (int i = 0; i < g_got_n; i++)
        if (g_got[i].kind == GOT_NODE && g_got[i].txn == t) {
            CHECK(g_got[i].o.slot == g_isess->conn->slot &&
                  g_got[i].o.gen == g_isess->dht_gen);
            return &g_got[i];
        }
    return NULL;
}

static uint64_t node_store(const kad_record_t *r) {
    size_t cap = kad_wire_records_cap(&r, 1);
    uint8_t *buf = malloc(cap);
    CHECK(buf);
    node_say(buf, kad_wire_store(buf, cap, ++g_t, r, 4002));
    free(buf);
    return g_t;
}

static void node_sync(uint8_t who) {
    nodus_key_t fp;
    uint8_t buf[256];
    size_t len = 0;
    memset(&fp, who, sizeof(fp));
    int before = g_srv->presence.count;
    CHECK(nodus_t2_presence_sync(0, &fp, 1, buf, sizeof(buf), &len) == 0);
    node_say(buf, len);
    CHECK(g_srv->presence.count == before + 1);
}

/** {"t":1,"y":"q","q":method,"a":{}} */
static size_t bare(uint8_t *buf, size_t cap, const char *method) {
    cbor_encoder_t e;
    cbor_encoder_init(&e, buf, cap);
    cbor_encode_map(&e, 4);
    cbor_encode_cstr(&e, "t"); cbor_encode_uint(&e, 1);
    cbor_encode_cstr(&e, "y"); cbor_encode_cstr(&e, "q");
    cbor_encode_cstr(&e, "q"); cbor_encode_cstr(&e, method);
    cbor_encode_cstr(&e, "a"); cbor_encode_map(&e, 0);
    return cbor_encoder_len(&e);
}

static void case_nodes(void) {
    static const char *const DROPPED[] = {
        "fv", "sv", "m_sv", "get_batch", "sub", "unsub", "ntf", "nobody_knows"
    };
    static const char *const NEW[] = { "kfn", "kst", "kgt", "kof" };
    uint8_t buf[KAD_WIRE_SMALL_MAX];
    nodus_tcp_conn_t conn;
    kad_record_t *r = record(6, KAD_KIND_OWNED, in_a_day(), 500);
    kad_want_t want;

    memset(&conn, 0, sizeof(conn));
    conn.fd = -1;
    snprintf(conn.ip, sizeof(conn.ip), "10.1.2.3");
    g_srv = calloc(1, sizeof(*g_srv));
    CHECK(g_srv);
    g_srv->dht = B;
    for (int i = 7; i <= 11; i++)
        g_srv->inter_sessions[i].conn = &conn;

    node_open(7);
    node_say(buf, kad_wire_find(buf, sizeof(buf), ++g_t, &r->key, 4002));
    UNTIL(node_answer(g_t));
    CHECK(node_answer(g_t)->method == KAD_FIND &&
          node_answer(g_t)->type == KAD_ANSWER);
    node_store(r);
    UNTIL(node_answer(g_t));
    CHECK(node_answer(g_t)->type == KAD_ANSWER &&
          node_answer(g_t)->node_code == KAD_STORE_STORED);

    memset(&want, 0, sizeof(want));
    want.kind = KAD_KIND_OWNED;
    want.key = r->key;
    want.budget = KAD_STORE_PAGE_BYTES;
    node_say(buf, kad_wire_get(buf, sizeof(buf), ++g_t, &want, 4002));
    UNTIL(node_answer(g_t));
    CHECK(node_answer(g_t)->node_code == KAD_HOLDER_RECORDS &&
          node_answer(g_t)->records == 1);

    kad_offer_t offer = { .writer = r->writer, .seq = r->seq, .end = r->end };
    CHECK(kad_record_digest(r, &offer.digest) == 0);
    node_say(buf, kad_wire_offer(buf, sizeof(buf), ++g_t, r->kind, &r->key,
                                 &offer, 1, 4002));
    UNTIL(node_answer(g_t));
    CHECK(node_answer(g_t)->code == KAD_OFFER_HAVE);

    /* Dropped, and the session goes on. */
    uint64_t gen = g_isess->dht_gen;
    int before = g_got_n;
    for (size_t i = 0; i < sizeof(DROPPED) / sizeof(DROPPED[0]); i++)
        node_say(buf, bare(buf, sizeof(buf), DROPPED[i]));
    pumps(30);
    CHECK(g_got_n == before && ended(NODUS_DHT_ORIGIN_INTER, 7, gen) == 0);
    node_say(buf, kad_wire_find(buf, sizeof(buf), ++g_t, &r->key, 4002));
    UNTIL(node_answer(g_t));

    /* 32 stores wait for the chain; the 33rd request is told "busy" at once,
     * and p_sync goes on. */
    g_say = SAY_LATER;
    g_asks_n = 0;
    uint64_t first = g_t + 1;
    for (uint32_t i = 0; i < KAD_SESSION_BUSY; i++) {
        kad_record_t *w = record(200 + i, KAD_KIND_OWNED, 0, 10);
        node_store(w);
        record_free(w);
    }
    UNTIL(g_asks_n == KAD_SESSION_BUSY);
    node_sync(0x61);
    node_store(r);
    UNTIL(node_answer(g_t));
    CHECK(node_answer(g_t)->type == KAD_ERROR &&
          node_answer(g_t)->node_code == KAD_WIRE_ERR_BUSY);
    CHECK(!node_answer(first));
    node_sync(0x62);
    for (int i = 0; i < KAD_SESSION_BUSY; i++)
        B->ops->name_answer(B, g_asks[i], KAD_NAME_HAS);
    for (uint64_t t = first; t < first + KAD_SESSION_BUSY; t++) {
        UNTIL(node_answer(t));
        CHECK(node_answer(t)->type == KAD_ANSWER &&
              node_answer(t)->node_code == KAD_STORE_STORED);
    }
    CHECK(ended(NODUS_DHT_ORIGIN_INTER, 7, gen) == 0);

    /* One of the new methods that does not decode ends the session. */
    for (int i = 0; i < 4; i++) {
        node_open(8 + i);
        gen = g_isess->dht_gen;
        node_say(buf, bare(buf, sizeof(buf), NEW[i]));
        UNTIL(ended(NODUS_DHT_ORIGIN_INTER, 8 + i, gen) == 1);
        pumps(30);
        CHECK(ended(NODUS_DHT_ORIGIN_INTER, 8 + i, gen) == 1);
    }

    nodus_dht_origin_t o = { NODUS_DHT_ORIGIN_INTER, 7, 0 };
    B->ops->session_closed(B, o);
    free(g_srv);
    record_free(r);
}

/* ── storage: away and back ──────────────────────────────────────── */

static void case_storage(void) {
    kad_record_t *r = record(7, KAD_KIND_OWNED, in_a_day(), 50);
    client_open(0);
    CHECK(put_wait(0, r).code == KAD_PUT_STORED);
    uint64_t gen = g_slot_gen[0];
    storage_stop();
    UNTIL(ended(NODUS_DHT_ORIGIN_CLIENT, 0, gen) == 1);
    CHECK(!nodus_dht_backend_ipc_ready(B));

    client_open(0);
    int before = g_got_n;
    uint32_t txn = client_get(0, &r->key, 1);
    CHECK(g_got_n == before + 1);           /* at once: no pass was made    */
    CHECK(answer(0, txn, 0)->kind == GOT_ERROR &&
          answer(0, txn, 0)->code == NODUS_ERR_UNAVAILABLE);

    storage_start();
    ready();
    CHECK(get_wait(0, &r->key).code == KAD_GET_FOUND);
    client_close(0);
    record_free(r);
}

/** The storage program starts again while a chain-name question of the one
 *  before it is open: the late answer settles nothing of the new one. */
static void case_storage_name(void) {
    kad_record_t *a = record(10, KAD_KIND_OWNED, 0, 50);    /* no end        */
    kad_record_t *b = record(11, KAD_KIND_OWNED, 0, 50);
    g_say = SAY_LATER;
    g_asks_n = 0;
    client_open(0);
    uint64_t gen = g_slot_gen[0];
    (void)client_put(0, a);
    UNTIL(g_asks_n == 1);
    storage_stop();
    UNTIL(ended(NODUS_DHT_ORIGIN_CLIENT, 0, gen) == 1);
    storage_start();
    ready();
    client_open(0);
    uint32_t txn = client_put(0, b);
    UNTIL(g_asks_n == 2);
    CHECK(nodus_key_cmp(&g_asked_fp, &b->writer) == 0);

    B->ops->name_answer(B, g_asks[0], KAD_NAME_HAS);        /* a's writer   */
    pumps(30);
    CHECK(!answer(0, txn, 0));
    B->ops->name_answer(B, g_asks[1], KAD_NAME_NONE);       /* b's writer   */
    UNTIL(answer(0, txn, 0));
    CHECK(answer(0, txn, 0)->code == KAD_PUT_NOT_STORED &&
          answer(0, txn, 0)->reason == KAD_REASON_LIFE_TOO_LONG);
    client_close(0);
    record_free(a);
    record_free(b);
}

/* ── carriers ────────────────────────────────────────────────────── */

static void case_caps(void) {
    kad_record_t *r = record(8, KAD_KIND_OWNED, in_a_day(), 50);
    nodus_dht_backend_ipc_test_set_caps(B, 1, 1);
    client_open(0);
    client_open(1);
    CHECK(put_wait(0, r).code == KAD_PUT_STORED);
    int before = g_got_n;
    uint32_t txn = client_get(1, &r->key, 1);
    CHECK(g_got_n == before + 1 && answer(1, txn, 0)->kind == GOT_ERROR);

    /* The other kind has its own room, and the same end. */
    uint8_t buf[512];
    nodus_dht_origin_t o[2] = { { NODUS_DHT_ORIGIN_INTER, 1, ++g_gen },
                                { NODUS_DHT_ORIGIN_INTER, 2, ++g_gen } };
    for (int i = 0; i < 2; i++) {
        B->ops->session_opened(B, o[i]);
        size_t n = kad_wire_find(buf, sizeof(buf), 5000 + (uint64_t)i, &r->key,
                                 4002);
        B->ops->inter_frame(B, o[i].slot, &g_peer.node_id, "10.1.2.3", buf, n);
    }
    pumps(30);
    int first = 0, second = 0;
    for (int i = before; i < g_got_n; i++) {
        first += g_got[i].kind == GOT_NODE && g_got[i].txn == 5000;
        second += g_got[i].kind == GOT_NODE && g_got[i].txn == 5001;
    }
    CHECK(first == 1 && second == 0);
    B->ops->session_closed(B, o[0]);
    B->ops->session_closed(B, o[1]);
    client_close(0);
    CHECK(get_wait(1, &r->key).code == KAD_GET_FOUND);  /* its place is free */
    client_close(1);
    nodus_dht_backend_ipc_test_set_caps(B, NODUS_DHT_IPC_MAX_CLIENT_ORIGINS,
                                        NODUS_DHT_IPC_MAX_INTER_ORIGINS);
    record_free(r);
}

/** Storage does not read: core refuses at its bound and loses nothing. */
static void case_core_bound(void) {
    kad_record_t *r = record(9, KAD_KIND_OWNED, in_a_day(), BIG_BODY);
    uint32_t txn[16];
    int n = 0;
    client_open(0);
    CHECK(get_wait(0, &r->key).code == KAD_GET_UNAVAILABLE);
    do {
        CHECK(n < 16);
        txn[n] = client_put(0, r);
    } while (!answer(0, txn[n++], 0));
    n--;
    CHECK(n >= 2 && answer(0, txn[n], 0)->kind == GOT_ERROR &&
          answer(0, txn[n], 0)->code == NODUS_ERR_UNAVAILABLE);
    for (int i = 0; i < n; i++) {
        UNTIL(answer(0, txn[i], 0));
        CHECK(answer(0, txn[i], 0)->code == KAD_PUT_STORED);
    }
    CHECK(ended(NODUS_DHT_ORIGIN_CLIENT, 0, g_slot_gen[0]) == 0);
    client_close(0);
    record_free(r);
}

/* The test's own core: connections it holds and reads when it likes. */
static nodus_tcp_t g_raw;
static int         g_raw_frames[NODUS_TCP_MAX_CONNS];
static bool        g_raw_ended[NODUS_TCP_MAX_CONNS];

static void raw_frame(nodus_tcp_conn_t *c, const uint8_t *p, size_t len, void *ctx) {
    (void)ctx;
    if (!nodus_dht_ipc_is_control(p, len)) {
        g_raw_frames[c->slot]++;
        return;
    }
    CHECK(nodus_dht_ipc_decode(p, len, &g_msg, NULL, 0) == 0 ||
          g_msg.type == NODUS_DHT_IPC_MSG_INVALID);     /* a routing table  */
    g_raw_frames[c->slot]++;
}

static void raw_end(nodus_tcp_conn_t *c, void *ctx) {
    (void)ctx;
    g_raw_ended[c->slot] = true;
}

static int raw_connect(const uint8_t *preface, size_t len) {
    nodus_tcp_conn_t *c = nodus_tcp_unix_connect(&g_raw, g_sock,
                                                 NODUS_TCP_UNIX_UID_SELF);
    CHECK(c);
    g_raw_frames[c->slot] = 0;
    g_raw_ended[c->slot] = false;
    CHECK(len > 0 && nodus_tcp_send(c, preface, len) == 0);
    return c->slot;
}

static void raw_pumps(int n) {
    while (n-- > 0) {
        nodus_tcp_poll(&g_raw, 0);
        pump_storage();
    }
}

#define RAW_UNTIL(c) do { int left_ = 4000; \
                          while (!(c) && left_-- > 0) { raw_pumps(1); } \
                          CHECK(c); } while (0)

static int raw_ctl(uint8_t boot_byte) {
    uint8_t buf[NODUS_DHT_IPC_FRAME_MAX], boot[NODUS_DHT_IPC_BOOT_LEN];
    memset(boot, boot_byte, sizeof(boot));
    int c = raw_connect(buf, nodus_dht_ipc_encode_ctl(boot, buf, sizeof(buf)));
    RAW_UNTIL(g_raw_frames[c] > 0);         /* it has answered: confirmed   */
    return c;
}

static int raw_origin(nodus_dht_origin_kind_t kind, int slot, uint64_t gen,
                      uint8_t boot_byte) {
    uint8_t buf[NODUS_DHT_IPC_FRAME_MAX];
    nodus_dht_ipc_preface_t pf;
    memset(&pf, 0, sizeof(pf));
    pf.origin = (nodus_dht_origin_t){ kind, slot, gen };
    memset(pf.boot, boot_byte, sizeof(pf.boot));
    pf.fp = kind == NODUS_DHT_ORIGIN_INTER ? g_peer.node_id : client_id(slot);
    snprintf(pf.ip, sizeof(pf.ip), "10.1.2.3");
    return raw_connect(buf, nodus_dht_ipc_encode_origin(&pf, buf, sizeof(buf)));
}

/** A dget of one key on a raw client connection. */
static void raw_get(int c, const nodus_key_t *key) {
    kad_cw_get_t g;
    uint8_t buf[512];
    size_t len = 0;
    memset(&g, 0, sizeof(g));
    g.kind = KAD_KIND_OWNED;
    g.key = *key;
    CHECK(kad_cw_get_req_encode(1, NULL, &g, 1, buf, sizeof(buf), &len) == 0);
    CHECK(nodus_tcp_send(g_raw.pool[c], buf, len) == 0);
}

static bool raw_serves(int c, const nodus_key_t *key) {
    int before = g_raw_frames[c];
    raw_get(c, key);
    /* The raw core answers no question about the chain, so the role list is
     * unknown and the read ends when its lookup is cut. */
    raw_pumps(30);
    g_skew += KAD_LOOKUP_MS;
    for (int i = 0; i < 4000 && g_raw_frames[c] == before && !g_raw_ended[c]; i++)
        raw_pumps(1);
    return !g_raw_ended[c] && g_raw_frames[c] == before + 1;
}

static void case_carriers(void) {
    nodus_key_t key = client_id(1);
    uint8_t buf[KAD_WIRE_SMALL_MAX];

    CHECK(nodus_tcp_init(&g_raw, -1) == 0);
    g_raw.on_frame = raw_frame;
    g_raw.on_disconnect = raw_end;

    /* An origin before its core has a control connection is refused. */
    int c = raw_origin(NODUS_DHT_ORIGIN_CLIENT, 40, 1, 0xA1);
    RAW_UNTIL(g_raw_ended[c]);
    raw_ctl(0xA1);

    /* The slot's newer session takes it; the older one's frames are dropped and
     * its end changes nothing. */
    int old = raw_origin(NODUS_DHT_ORIGIN_CLIENT, 40, 5, 0xA1);
    CHECK(raw_serves(old, &key));
    int newer = raw_origin(NODUS_DHT_ORIGIN_CLIENT, 40, 6, 0xA1);
    CHECK(raw_serves(newer, &key));
    int before = g_raw_frames[old];
    raw_get(old, &key);
    raw_pumps(30);
    CHECK(g_raw_frames[old] == before && !g_raw_ended[old]);
    nodus_tcp_disconnect(&g_raw, g_raw.pool[old]);
    raw_pumps(30);
    CHECK(raw_serves(newer, &key));
    c = raw_origin(NODUS_DHT_ORIGIN_CLIENT, 40, 5, 0xA1);
    RAW_UNTIL(g_raw_ended[c]);
    CHECK(raw_serves(newer, &key));

    /* A control frame on an origin connection. */
    c = raw_origin(NODUS_DHT_ORIGIN_CLIENT, 41, 7, 0xA1);
    CHECK(raw_serves(c, &key));
    size_t n = nodus_dht_ipc_encode_status(NULL, buf, sizeof(buf));
    CHECK(n && nodus_tcp_send(g_raw.pool[c], buf, n) == 0);
    RAW_UNTIL(g_raw_ended[c]);

    /* Core does not read a node's answers: the storage side ends it. */
    nodus_tcp_conn_t *ic;
    kad_want_t want;
    kad_record_t *r = record(100, KAD_KIND_OWNED, 1, 0);    /* for its key  */
    memset(&want, 0, sizeof(want));
    want.kind = KAD_KIND_OWNED;
    want.key = r->key;                      /* stored by case_slow          */
    want.budget = KAD_STORE_PAGE_BYTES;
    c = raw_origin(NODUS_DHT_ORIGIN_INTER, 3, 8, 0xA1);
    ic = g_raw.pool[c];
    for (uint64_t t = 1; t <= 20; t++) {
        n = kad_wire_get(buf, sizeof(buf), t, &want, 4002);
        CHECK(n && nodus_tcp_send(ic, buf, n) == 0);
    }
    for (int i = 0; i < 100; i++)
        pump_storage();                     /* 20 answers of 1.5 MiB        */
    RAW_UNTIL(g_raw_ended[c]);
    CHECK(g_raw_frames[c] < 20);
    record_free(r);

    /* A core with another boot id: the old one's sessions are over, and its
     * generations begin again. */
    raw_ctl(0xB2);
    RAW_UNTIL(g_raw_ended[newer]);
    c = raw_origin(NODUS_DHT_ORIGIN_CLIENT, 40, 1, 0xB2);
    CHECK(raw_serves(c, &key));
    c = raw_origin(NODUS_DHT_ORIGIN_CLIENT, 42, 9, 0xA1);
    RAW_UNTIL(g_raw_ended[c]);
    nodus_tcp_close(&g_raw);
    raw_pumps(0);
    ready();                                /* core's own backend is back   */
}

/* The test's own storage program, for what the real one never does: it answers a
 * session's request with a control question on that session's connection. */
static nodus_tcp_t g_fake;

static void fake_frame(nodus_tcp_conn_t *c, const uint8_t *p, size_t len, void *ctx) {
    const int *which = ctx;
    uint8_t buf[NODUS_DHT_IPC_FRAME_MAX];
    size_t n = 0;
    if (!nodus_dht_ipc_is_control(p, len)) {
        n = *which ? nodus_dht_ipc_encode_status(NULL, buf, sizeof(buf))
                   : nodus_dht_ipc_encode_roles(NULL, true, buf, sizeof(buf));
    } else {
        CHECK(nodus_dht_ipc_decode(p, len, &g_msg, NULL, 0) == 0);
        if (g_msg.type != NODUS_DHT_IPC_MSG_CTL)
            return;                         /* a preface, or core's answer  */
        n = nodus_dht_ipc_encode_status(NULL, buf, sizeof(buf));
    }
    CHECK(n && nodus_tcp_send(c, buf, n) == 0);
}

static void case_core_origin(void) {
    nodus_dht_ipc_core_t core = {
        .send_to_origin = core_send, .close_origin = core_close,
        .unsent = core_unsent, .status = core_status, .roles = core_roles,
        .ask_name = core_ask_name
    };
    nodus_dht_backend_t *before = B;
    char dir[96], sock[NODUS_TCP_UNIX_PATH_MAX];
    nodus_key_t key = client_id(1);
    int which = 0;

    snprintf(dir, sizeof(dir), "%s/fake", g_dir);
    CHECK(mkdir(dir, 0700) == 0);
    CHECK(nodus_dht_ipc_sock_path(dir, sock, sizeof(sock)) == 0);
    CHECK(nodus_tcp_init(&g_fake, -1) == 0);
    g_fake.on_frame = fake_frame;
    g_fake.cb_ctx = &which;
    CHECK(nodus_tcp_unix_listen(&g_fake, sock, NODUS_TCP_UNIX_UID_SELF) == 0);
    B = NULL;
    CHECK(nodus_dht_backend_ipc_open(dir, &core, &B) == 0);
#define FAKE_UNTIL(c) do { int left_ = 4000; \
                           while (!(c) && left_-- > 0) { \
                               B->ops->tick(B); nodus_tcp_poll(&g_fake, 1); } \
                           CHECK(c); } while (0)
    FAKE_UNTIL(nodus_dht_backend_ipc_ready(B));
    for (which = 0; which < 2; which++) {
        client_open(which);
        int said = g_got_n;
        client_get(which, &key, 1);
        FAKE_UNTIL(ended(NODUS_DHT_ORIGIN_CLIENT, which, g_slot_gen[which]) == 1);
        CHECK(g_got_n == said);             /* the client was given nothing */
    }
#undef FAKE_UNTIL
    B->ops->stop(B);
    B->ops->close(B);
    B = before;
    nodus_tcp_close(&g_fake);
}

/* ── chain: core's question to the witness program ───────────────── */

static int        g_w_asked;
static struct { uint64_t ask; kad_name_t name; } g_w_said[8];
static int        g_w_said_n;

static kad_name_t w_name(void *ctx, const nodus_key_t *fp) {
    (void)ctx;
    g_w_asked++;
    return (kad_name_t)fp->bytes[0];
}
static void w_dispatch(void *ctx, nodus_tcp_conn_t *c, const uint8_t *p, size_t n,
                       const char *method, uint32_t txn) {
    (void)ctx; (void)c; (void)p; (void)n; (void)method; (void)txn;
}
static void w_collect(void *ctx, nodus_tcp_conn_t *c,
                      const uint8_t pk[NODUS_PK_BYTES],
                      const uint8_t token[NODUS_SESSION_TOKEN_LEN],
                      const uint8_t *p, size_t n, uint32_t txn) {
    (void)ctx; (void)c; (void)pk; (void)token; (void)p; (void)n; (void)txn;
}
static void w_status(void *ctx, nodus_witness_ipc_status_t *st) {
    (void)ctx;
    memset(st, 0, sizeof(*st));
}

static void w_said(void *ctx, uint64_t ask, kad_name_t name) {
    CHECK(ctx == &g_w_said && g_w_said_n < 8);
    g_w_said[g_w_said_n].ask = ask;
    g_w_said[g_w_said_n++].name = name;
}

static void case_chain(void) {
    nodus_witness_ipc_handlers_t h = {
        .dispatch_dnac = w_dispatch, .cc_collect = w_collect,
        .status = w_status, .name = w_name
    };
    char sock[NODUS_TCP_UNIX_PATH_MAX];
    nodus_chain_backend_t *cb = NULL;
    nodus_key_t fp;
    memset(&fp, 0, sizeof(fp));
    CHECK(nodus_witness_ipc_sock_path(g_dir, sock, sizeof(sock)) == 0);
    CHECK(nodus_chain_backend_ipc_open(g_dir, &cb) == 0);

    fp.bytes[0] = KAD_NAME_HAS;             /* no witness: told at once     */
    cb->ops->name(cb, &fp, 70, w_said, &g_w_said);
    CHECK(g_w_said_n == 1 && g_w_said[0].ask == 70 &&
          g_w_said[0].name == KAD_NAME_UNREADABLE);

    nodus_witness_ipc_t *w = nodus_witness_ipc_new(&h);
    CHECK(w && nodus_witness_ipc_listen(w, sock) == 0);
    cb->ops->tick(cb);                      /* dials                        */
    g_w_said_n = 0;
    for (uint8_t i = 0; i < 3; i++) {
        fp.bytes[0] = (uint8_t)(KAD_NAME_UNREADABLE - i);
        cb->ops->name(cb, &fp, 80u + i, w_said, &g_w_said);
    }
    CHECK(g_w_said_n == 0);
    for (int i = 0; i < 4000 && g_w_said_n < 3; i++) {
        nodus_witness_ipc_poll(w, 1);
        cb->ops->tick(cb);
    }
    CHECK(g_w_said_n == 3 && g_w_asked == 3);
    for (int i = 0; i < 3; i++)
        CHECK(g_w_said[i].ask == 80u + (unsigned)i &&
              (int)g_w_said[i].name == KAD_NAME_UNREADABLE - i);

    g_w_said_n = 0;
    fp.bytes[0] = KAD_NAME_HAS;
    cb->ops->name(cb, &fp, 90, w_said, &g_w_said);
    cb->ops->name(cb, &fp, 91, w_said, &g_w_said);
    nodus_witness_ipc_free(w);              /* it goes away unanswered      */
    for (int i = 0; i < 4000 && g_w_said_n < 2; i++)
        cb->ops->tick(cb);
    CHECK(g_w_said_n == 2 && g_w_asked == 3);
    for (int i = 0; i < 2; i++)
        CHECK(g_w_said[i].ask == 90u + (unsigned)i &&
              g_w_said[i].name == KAD_NAME_UNREADABLE);
    cb->ops->close(cb);
}

static void case_names(void) {
    nodus_witness_t *w = calloc(1, sizeof(*w));
    sqlite3_stmt *st = NULL;
    static const struct { const char *name; kad_name_t want; } ROWS[] = {
        { "alice", KAD_NAME_HAS }, { "", KAD_NAME_UNREADABLE }
    };
    CHECK(w && nodus_witness_name_known(w, &g_peer.node_id) == KAD_NAME_UNREADABLE);
    CHECK(sqlite3_open(":memory:", &w->db) == SQLITE_OK);
    CHECK(nodus_witness_name_known(w, &g_peer.node_id) == KAD_NAME_UNREADABLE);
    CHECK(sqlite3_exec(w->db, "CREATE TABLE v2_names(name BLOB, owner BLOB)",
                       NULL, NULL, NULL) == SQLITE_OK);
    for (size_t i = 0; i < sizeof(ROWS) / sizeof(ROWS[0]); i++) {
        CHECK(nodus_witness_name_known(w, &g_peer.node_id) == KAD_NAME_NONE);
        CHECK(sqlite3_prepare_v2(w->db, "INSERT INTO v2_names VALUES(?1,?2)", -1,
                                 &st, NULL) == SQLITE_OK);
        sqlite3_bind_blob(st, 1, ROWS[i].name, (int)strlen(ROWS[i].name),
                          SQLITE_STATIC);
        sqlite3_bind_blob(st, 2, g_peer.node_id.bytes, NODUS_KEY_BYTES,
                          SQLITE_STATIC);
        CHECK(sqlite3_step(st) == SQLITE_DONE);
        sqlite3_finalize(st);
        CHECK(nodus_witness_name_known(w, &g_peer.node_id) == ROWS[i].want);
        CHECK(nodus_witness_name_known(w, &g_writer.node_id) == KAD_NAME_NONE);
        CHECK(sqlite3_exec(w->db, "DELETE FROM v2_names", NULL, NULL, NULL) ==
              SQLITE_OK);
    }
    sqlite3_close(w->db);
    free(w);
}

/* ── ─────────────────────────────────────────────────────────────── */

static void run(const char *name, void (*fn)(void)) {
    g_got_n = 0;
    g_ended_n = 0;
    g_say = SAY_HAS;
    fn();
    printf("ok: %s\n", name);
    fflush(stdout);
}

int main(void) {
    static const uint8_t seed[2][32] = { { 1 }, { 2 } };
    snprintf(g_dir, sizeof(g_dir), "/tmp/nodus_kad_ipc_XXXXXX");
    CHECK(mkdtemp(g_dir));
    CHECK(nodus_dht_ipc_sock_path(g_dir, g_sock, sizeof(g_sock)) == 0);
    CHECK(nodus_identity_generate(&g_node) == 0);
    CHECK(nodus_identity_from_seed(seed[0], &g_writer) == 0);
    CHECK(nodus_identity_from_seed(seed[1], &g_peer) == 0);

    run("frames", case_frames);
    storage_start();
    core_start();
    ready();
    run("client", case_client);
    run("name", case_name);
    run("limits", case_limits);
    run("gone", case_gone);
    run("slow", case_slow);
    run("slow, in process", case_slow_inproc);
    run("nodes", case_nodes);
    run("storage", case_storage);
    run("storage: name", case_storage_name);
    run("carriers: caps", case_caps);
    run("carriers: core's bound", case_core_bound);
    run("carriers", case_carriers);
    run("carriers: core's side", case_core_origin);
    run("chain", case_chain);
    run("chain: names", case_names);

    B->ops->stop(B);
    B->ops->close(B);
    storage_stop();
    nodus_identity_clear(&g_node);
    nodus_identity_clear(&g_writer);
    nodus_identity_clear(&g_peer);
    char cmd[128];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", g_dir);
    CHECK(system(cmd) == 0);
    return 0;
}
