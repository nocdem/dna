/**
 * Nodus — cometbft C port (pin v0.38.27), state sync: the reactor of
 * `shared/dnac/cmt_ss_reactor.c` (statesync/reactor.go) over a MOCK HOST
 * (recording p2p, scripted ABCI rows, a fake monotonic clock).
 *
 * ── WHAT IT PROVES ─────────────────────────────────────────────────────
 *   · channels (reactor.go:64-81): 0x60 priority 5 queue 10 cap 4 000 000,
 *     0x61 priority 3 queue 10 cap 16 000 000;
 *   · init refuses a chunk-count cap that does not fit the snapshots
 *     message (the reference default 100 000 and 62 500, SS2-D4) and
 *     accepts 4 096; a NULL serving row is a fault;
 *   · T-WIRE, DV-7: a serving node with NO sync in progress receives every
 *     message kind without touching a missing syncer — a snapshot above the
 *     chunk-count cap stops the peer (reason EXCEEDS_MAX_CHUNKS) and
 *     nothing crashes; a snapshot / chunk response with no sync is ignored;
 *     add_peer / remove_peer are no-ops;
 *   · T-WIRE: a chunk message of 16 000 001 bytes is refused BEFORE it is
 *     decoded and stops the peer (OVERSIZE); a message of exactly
 *     16 000 000 bytes passes the size gate; 4 000 001 bytes on 0x60 is
 *     refused; the same two on the other channel are not (the caps are per
 *     channel);
 *   · T-WIRE, chunk count above cap: 4 097 chunks at the 4 096 cap, with and
 *     without a sync running (with one, the sender's adverts are removed
 *     from the pool and it cannot advertise again);
 *   · an undecodable message, an empty Message, height 0, a nil chunk each
 *     stop the peer for their reason; nothing is stopped for a valid one;
 *   · serving: SnapshotsRequest answers the best 10 snapshots, height desc
 *     then format desc, each a valid SnapshotsResponse on 0x60; ChunkRequest
 *     answers the chunk, or `missing`; a failed row answers nothing; a
 *     height-0 request never reaches the app; an app chunk too large for
 *     the channel is not sent (SS2-D5);
 *   · a message of the wrong kind for its channel is ignored (no stop);
 *     a stopped reactor ignores everything;
 *   · a whole sync through the reactor: start_sync broadcasts the request,
 *     add_peer asks the peer, responses fed through `receive` reach the
 *     syncer, tick drives it to DONE, the outcome is taken once and the
 *     syncer is dropped (the node serves with no syncer again, DV-7);
 *     a second start_sync while one runs is refused.
 *
 * ── WHAT IT REQUIRES ───────────────────────────────────────────────────
 * COMPILE FLAGS: none. ENVIRONMENT: a writable $TMPDIR for the chunk queue
 * of the end-to-end case. No network, no real clock. Safe under `ctest -j`.
 *
 * ── WHAT IT LEAVES BEHIND ──────────────────────────────────────────────
 * Nothing on success (the queue's temporary directory is removed).
 *
 * ── HOW IT CAN LIE ─────────────────────────────────────────────────────
 *  1. The 16 000 001-byte inputs are allocated here; the real connection
 *     layer would also have refused them at the transport, so this proves
 *     the reactor's own gate, not that the transport reads no more bytes.
 *  2. The mock app is a script: the serving rows answer what the test
 *     decides, not what SS-1's snapshot producer will.
 *
 * @file test_cmt_ss_reactor.c
 */

#include "dnac/cmt_ss_reactor.h"

#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
        return 1; \
    } \
} while (0)

static int g_checks = 0;
#define OK() do { g_checks++; } while (0)

#define SEC CMT_SS_NS_PER_S

/* ══ mock host ════════════════════════════════════════════════════════ */

#define MAXSENT 64
#define MAXSTOP 16

typedef struct {
    char              peer[CMT_P2P_ID_CAP];
    uint8_t           channel;
    cmt_ss_msg_kind_t kind;
    uint64_t          height;
    uint32_t          format;
    uint32_t          chunks;
    uint32_t          index;
    bool              missing;
    bool              has_chunk;
    size_t            chunk_len;
    uint8_t           first_byte;
} sent_t;

static struct {
    int64_t now;
    sent_t  sent[MAXSENT];
    size_t  nsent;
    size_t  nbroadcast;
    struct { char peer[CMT_P2P_ID_CAP]; int reason; } stop[MAXSTOP];
    size_t  nstop;
    /* serving app */
    cmt_ss_snapshot_t list[16];
    size_t            nlist;
    bool              list_error;
    size_t            list_calls;
    bool              chunk_found;
    bool              chunk_error;
    uint8_t          *chunk_buf;
    size_t            chunk_len;
    size_t            chunk_calls;
    uint64_t          chunk_req_height;
    /* restoring app (end-to-end) */
    int               released;
    size_t            offered;
    size_t            applied;
    int               state_obj, commit_obj;
} M;

static void mock_reset(void)
{
    free(M.chunk_buf);
    memset(&M, 0, sizeof(M));
    M.now = 500 * SEC;
}

static int h_mono(void *c, int64_t *o) { (void)c; *o = M.now; return CMT_OK; }

static bool h_send(void *ctx, const char *peer, uint8_t ch, const uint8_t *msg, size_t len)
{
    cmt_ss_msg_t m;
    sent_t      *r;

    (void)ctx;
    if (M.nsent == MAXSENT || cmt_ss_msg_unmarshal(msg, len, &m) != CMT_OK) {
        return false;
    }
    r = &M.sent[M.nsent++];
    memset(r, 0, sizeof(*r));
    snprintf(r->peer, sizeof(r->peer), "%s", peer);
    r->channel   = ch;
    r->kind      = m.kind;
    r->height    = m.height;
    r->format    = m.format;
    r->chunks    = m.chunks;
    r->index     = m.index;
    r->missing   = m.missing;
    r->has_chunk = m.has_chunk;
    r->chunk_len = m.chunk_len;
    r->first_byte = m.chunk_len != 0 ? m.chunk[0] : 0;
    return true;
}

static void h_broadcast(void *ctx, uint8_t ch, const uint8_t *msg, size_t len)
{
    cmt_ss_msg_t m;

    (void)ctx; (void)ch;
    if (cmt_ss_msg_unmarshal(msg, len, &m) == CMT_OK && m.kind == CMT_SS_MSG_SNAPSHOTS_REQUEST) {
        M.nbroadcast++;
    }
}

static void h_stop(void *ctx, const char *peer, int reason)
{
    (void)ctx;
    if (M.nstop < MAXSTOP) {
        snprintf(M.stop[M.nstop].peer, sizeof(M.stop[M.nstop].peer), "%s", peer);
        M.stop[M.nstop].reason = reason;
    }
    M.nstop++;
}

static int h_list(void *ctx, const cmt_ss_snapshot_t **out, size_t *n)
{
    (void)ctx;
    M.list_calls++;
    if (M.list_error) {
        return CMT_FAULT;
    }
    *out = M.list;
    *n   = M.nlist;
    return CMT_OK;
}

static int h_load(void *ctx, uint64_t h, uint32_t f, uint32_t i, const uint8_t **chunk,
                  size_t *len, bool *found)
{
    (void)ctx; (void)f; (void)i;
    M.chunk_calls++;
    M.chunk_req_height = h;
    if (M.chunk_error) {
        return CMT_FAULT;
    }
    *found = M.chunk_found;
    *chunk = M.chunk_buf;
    *len   = M.chunk_len;
    return CMT_OK;
}

static int h_offer(void *ctx, const cmt_ss_snapshot_t *s, int *result)
{
    (void)ctx; (void)s;
    M.offered++;
    *result = CMT_SS_OFFER_ACCEPT;
    return CMT_OK;
}

static int h_apply(void *ctx, uint32_t i, const uint8_t *c, size_t l, const char *snd,
                   cmt_ss_apply_resp_t *resp)
{
    (void)ctx; (void)i; (void)c; (void)l; (void)snd;
    M.applied++;
    memset(resp, 0, sizeof(*resp));
    resp->result = CMT_SS_APPLY_ACCEPT;
    return CMT_OK;
}

static int h_info(void *ctx, cmt_ss_info_t *out)
{
    (void)ctx;
    memset(out, 0, sizeof(*out));
    out->app_version = 3;
    out->last_block_height = 4;
    memcpy(out->last_block_app_hash, "ah", 2);
    out->last_block_app_hash_len = 2;
    return CMT_OK;
}

static int h_app_hash(void *ctx, uint64_t h, uint8_t out[CMT_TMHASH_SIZE], size_t *len)
{
    (void)ctx; (void)h;
    memcpy(out, "ah", 2);
    *len = 2;
    return CMT_OK;
}

static int h_state(void *ctx, uint64_t h, void **handle, uint64_t *v)
{
    (void)ctx; (void)h;
    *handle = &M.state_obj;
    *v = 3;
    return CMT_OK;
}

static int h_commit(void *ctx, uint64_t h, void **handle)
{
    (void)ctx; (void)h;
    *handle = &M.commit_obj;
    return CMT_OK;
}

static void h_release(void *ctx, void *handle) { (void)ctx; (void)handle; M.released++; }

static cmt_ss_host_t host(bool with_restore_rows)
{
    cmt_ss_host_t h;

    memset(&h, 0, sizeof(h));
    h.send                = h_send;
    h.broadcast           = h_broadcast;
    h.stop_peer_for_error = h_stop;
    h.list_snapshots      = h_list;
    h.load_snapshot_chunk = h_load;
    if (with_restore_rows) {
        h.offer_snapshot       = h_offer;
        h.apply_snapshot_chunk = h_apply;
        h.info                 = h_info;
        h.app_hash             = h_app_hash;
        h.state                = h_state;
        h.commit               = h_commit;
        h.release_handle       = h_release;
        h.mono                 = h_mono;
    }
    return h;
}

static int mk(cmt_ss_reactor_t *r, bool restore_rows)
{
    cmt_ss_config_t cfg;
    cmt_ss_host_t   h = host(restore_rows);

    cmt_ss_config_default(&cfg);
    cfg.discovery_time_ns = 0;
    CHECK(cmt_ss_reactor_init(r, &cfg, &h) == CMT_OK, "init"); OK();
    CHECK(cmt_ss_reactor_start(r) == CMT_OK, "start"); OK();
    return 0;
}

/* Marshals `m` into a malloc'ed buffer. */
static uint8_t *encode(const cmt_ss_msg_t *m, size_t *n)
{
    size_t   size = cmt_ss_msg_size(m);
    uint8_t *b = (uint8_t *)malloc(size + 1u);

    if (b == NULL || cmt_ss_msg_marshal(m, b, size, n) != CMT_OK) {
        free(b);
        return NULL;
    }
    return b;
}

static int feed(cmt_ss_reactor_t *r, uint8_t ch, const char *peer, const cmt_ss_msg_t *m)
{
    size_t   n = 0;
    uint8_t *b = encode(m, &n);
    int      rc;

    if (b == NULL) {
        return CMT_FAULT - 100;
    }
    rc = cmt_ss_reactor_receive(r, ch, peer, b, n);
    free(b);
    return rc;
}

static cmt_ss_msg_t snap_resp(uint64_t h, uint32_t f, uint32_t c)
{
    static const uint8_t HASH[] = { 1, 2, 3 };
    cmt_ss_msg_t m;

    cmt_ss_msg_init(&m);
    m.kind = CMT_SS_MSG_SNAPSHOTS_RESPONSE;
    m.height = h; m.format = f; m.chunks = c;
    m.hash = HASH; m.hash_len = sizeof(HASH);
    return m;
}

/* ══ cases ════════════════════════════════════════════════════════════ */

static int t_channels_and_init(void)
{
    cmt_ss_channel_desc_t d[2];
    cmt_ss_reactor_t      r;
    cmt_ss_config_t       cfg;
    cmt_ss_host_t         h = host(false);

    cmt_ss_reactor_get_channels(d);
    CHECK(d[0].id == 0x60 && d[0].priority == 5 && d[0].send_queue_capacity == 10 &&
          d[0].recv_message_capacity == 4000000u, "0x60 (reactor.go:67-73)"); OK();
    CHECK(d[1].id == 0x61 && d[1].priority == 3 && d[1].send_queue_capacity == 10 &&
          d[1].recv_message_capacity == 16000000u, "0x61 (reactor.go:74-80)"); OK();

    cmt_ss_config_default(&cfg);
    CHECK(cmt_ss_reactor_init(&r, &cfg, &h) == CMT_OK, "4096 is accepted"); OK();
    cmt_ss_reactor_free(&r);
    cfg.max_snapshot_chunks = 100000;
    CHECK(cmt_ss_reactor_init(&r, &cfg, &h) == CMT_REJECT, "the reference default cannot fit"); OK();
    cfg.max_snapshot_chunks = 62500;
    CHECK(cmt_ss_reactor_init(&r, &cfg, &h) == CMT_REJECT, "62 500 cannot either"); OK();
    cfg.max_snapshot_chunks = 62498;
    CHECK(cmt_ss_reactor_init(&r, &cfg, &h) == CMT_OK, "62 498 is the largest that fits"); OK();
    cmt_ss_reactor_free(&r);
    cmt_ss_config_default(&cfg);
    h.load_snapshot_chunk = NULL;
    CHECK(cmt_ss_reactor_init(&r, &cfg, &h) == CMT_FAULT, "a NULL serving row"); OK();
    return 0;
}

/* DV-7 and the caps, on a serving node with no sync (T-WIRE). */
static int t_serving_node_no_sync(void)
{
    cmt_ss_reactor_t r;
    cmt_ss_msg_t     m;
    uint8_t         *big;
    size_t           n;

    mock_reset();
    if (mk(&r, false) != 0) return 1;
    CHECK(cmt_ss_reactor_syncer(&r) == NULL && !cmt_ss_reactor_syncing(&r), "no syncer"); OK();

    /* add / remove peer with no syncer: nothing happens, nothing crashes */
    CHECK(cmt_ss_reactor_add_peer(&r, "p") == CMT_OK, "add_peer"); OK();
    cmt_ss_reactor_remove_peer(&r, "p");
    CHECK(M.nsent == 0, "no SnapshotsRequest without a sync"); OK();

    /* chunk count above the cap: stop the peer, no nil syncer is touched (DV-7) */
    m = snap_resp(5, 1, 4097);
    CHECK(feed(&r, 0x60, "p", &m) == CMT_REJECT, "4097 chunks"); OK();
    CHECK(M.nstop == 1 && strcmp(M.stop[0].peer, "p") == 0 &&
          M.stop[0].reason == CMT_SS_STOP_EXCEEDS_MAX_CHUNKS, "stopped for the chunk count"); OK();
    m = snap_resp(5, 1, 4096);
    CHECK(feed(&r, 0x60, "p", &m) == CMT_OK && M.nstop == 1, "4096 is within the cap"); OK();

    /* a snapshot and a chunk with no sync are ignored */
    CHECK(feed(&r, 0x60, "p", &m) == CMT_OK, "snapshot response ignored"); OK();
    cmt_ss_msg_init(&m);
    m.kind = CMT_SS_MSG_CHUNK_RESPONSE; m.height = 5; m.format = 1; m.index = 0;
    m.chunk = (const uint8_t *)"x"; m.chunk_len = 1; m.has_chunk = true;
    CHECK(feed(&r, 0x61, "p", &m) == CMT_OK && M.nstop == 1, "chunk response ignored"); OK();

    /* invalid messages stop the peer, with their reasons */
    cmt_ss_msg_init(&m);
    m.kind = CMT_SS_MSG_CHUNK_REQUEST;                       /* height 0 */
    CHECK(feed(&r, 0x61, "q", &m) == CMT_REJECT && M.nstop == 2 &&
          M.stop[1].reason == CMT_SS_STOP_INVALID_MSG && M.chunk_calls == 0,
          "height 0 never reaches the app"); OK();
    cmt_ss_msg_init(&m);
    m.kind = CMT_SS_MSG_CHUNK_RESPONSE; m.height = 5;        /* nil chunk, not missing */
    CHECK(feed(&r, 0x61, "q", &m) == CMT_REJECT && M.nstop == 3 &&
          M.stop[2].reason == CMT_SS_STOP_INVALID_MSG, "nil chunk"); OK();
    {
        static const uint8_t junk[] = { 0x1a, 0x09, 0x08 };

        CHECK(cmt_ss_reactor_receive(&r, 0x61, "q", junk, sizeof(junk)) == CMT_REJECT &&
              M.nstop == 4 && M.stop[3].reason == CMT_SS_STOP_UNDECODABLE, "undecodable"); OK();
    }
    CHECK(cmt_ss_reactor_receive(&r, 0x60, "q", NULL, 0) == CMT_REJECT &&
          M.nstop == 5 && M.stop[4].reason == CMT_SS_STOP_INVALID_MSG, "an empty Message"); OK();

    /* a message of the wrong kind for its channel: ignored, no stop */
    cmt_ss_msg_init(&m);
    m.kind = CMT_SS_MSG_CHUNK_REQUEST; m.height = 1;
    CHECK(feed(&r, 0x60, "q", &m) == CMT_OK && M.nstop == 5 && M.chunk_calls == 0,
          "chunk request on the snapshot channel"); OK();
    m = snap_resp(5, 1, 1);
    CHECK(feed(&r, 0x61, "q", &m) == CMT_OK && M.nstop == 5, "snapshot response on the chunk channel"); OK();
    CHECK(cmt_ss_reactor_receive(&r, 0x42, "q", NULL, 0) == CMT_OK && M.nstop == 5, "unknown channel"); OK();

    /* the channel caps: 16 000 001 bytes is refused before decoding */
    big = (uint8_t *)calloc(16000001u, 1);
    CHECK(big != NULL, "alloc"); OK();
    CHECK(cmt_ss_reactor_receive(&r, 0x61, "big", big, 16000001u) == CMT_REJECT &&
          M.nstop == 6 && M.stop[5].reason == CMT_SS_STOP_OVERSIZE, "16 000 001 bytes on 0x61"); OK();
    CHECK(cmt_ss_reactor_receive(&r, 0x60, "big", big, 4000001u) == CMT_REJECT &&
          M.nstop == 7 && M.stop[6].reason == CMT_SS_STOP_OVERSIZE, "4 000 001 bytes on 0x60"); OK();
    /* the same sizes pass the gate on the other channel (they are then
     * undecodable zeros: stopped for THAT reason, not OVERSIZE) */
    CHECK(cmt_ss_reactor_receive(&r, 0x61, "big", big, 4000001u) == CMT_REJECT &&
          M.nstop == 8 && M.stop[7].reason == CMT_SS_STOP_UNDECODABLE, "4 000 001 on 0x61 is under its cap"); OK();
    free(big);

    /* a real ChunkResponse of exactly 16 000 000 bytes passes the gate */
    {
        cmt_ss_msg_t c;
        uint8_t     *chunk = (uint8_t *)malloc(16000000u);
        size_t       l = 15999980u;

        CHECK(chunk != NULL, "alloc"); OK();
        memset(chunk, 7, 16000000u);
        cmt_ss_msg_init(&c);
        c.kind = CMT_SS_MSG_CHUNK_RESPONSE; c.height = 1; c.format = 1; c.index = 1;
        c.chunk = chunk; c.has_chunk = true;
        for (;;) {
            c.chunk_len = l;
            n = cmt_ss_msg_size(&c);
            if (n == 16000000u) break;
            CHECK(n < 16000000u && l < 16000000u, "search for the size");
            l += 16000000u - n;
        }
        CHECK(feed(&r, 0x61, "ok", &c) == CMT_OK && M.nstop == 8, "exactly 16 000 000 bytes: accepted"); OK();
        c.chunk_len = l + 1u;
        CHECK(cmt_ss_msg_size(&c) > 16000000u, "one more byte is over"); OK();
        free(chunk);
    }
    cmt_ss_reactor_free(&r);

    /* a stopped reactor ignores everything (reactor.go:108-110) */
    mock_reset();
    if (mk(&r, false) != 0) return 1;
    cmt_ss_reactor_stop(&r);
    m = snap_resp(5, 1, 4097);
    CHECK(feed(&r, 0x60, "p", &m) == CMT_OK && M.nstop == 0, "not running"); OK();
    cmt_ss_reactor_free(&r);
    return 0;
}

static int t_serving(void)
{
    cmt_ss_reactor_t r;
    cmt_ss_msg_t     m;
    size_t           i;
    static const uint8_t H[] = { 9 };

    /* SnapshotsRequest: the best 10 of 12, height desc then format desc */
    mock_reset();
    if (mk(&r, false) != 0) return 1;
    for (i = 0; i < 12; i++) {
        cmt_ss_snapshot_init(&M.list[i]);
        M.list[i].height   = 10 + (i % 6);           /* 10..15, twice */
        M.list[i].format   = (uint32_t)(i / 6) + 1;   /* 1 then 2      */
        M.list[i].chunks   = 3;
        M.list[i].hash     = H;
        M.list[i].hash_len = 1;
    }
    M.nlist = 12;
    cmt_ss_msg_init(&m);
    m.kind = CMT_SS_MSG_SNAPSHOTS_REQUEST;
    CHECK(feed(&r, 0x60, "asker", &m) == CMT_OK, "request"); OK();
    CHECK(M.nsent == 10, "exactly recentSnapshots answers"); OK();
    for (i = 0; i < 10; i++) {
        uint64_t eh = 15 - (i / 2);
        uint32_t ef = (i % 2 == 0) ? 2 : 1;

        CHECK(M.sent[i].channel == 0x60 && M.sent[i].kind == CMT_SS_MSG_SNAPSHOTS_RESPONSE &&
              strcmp(M.sent[i].peer, "asker") == 0, "to the asker on 0x60");
        CHECK(M.sent[i].height == eh && M.sent[i].format == ef && M.sent[i].chunks == 3,
              "ranked height desc, format desc"); OK();
    }
    /* a failing ListSnapshots answers nothing (reactor.go:127-130) */
    M.nsent = 0;
    M.list_error = true;
    CHECK(feed(&r, 0x60, "asker", &m) == CMT_OK && M.nsent == 0, "app error: no answer"); OK();
    cmt_ss_reactor_free(&r);

    /* ChunkRequest: found, missing, error, oversize chunk */
    mock_reset();
    if (mk(&r, false) != 0) return 1;
    M.chunk_buf = (uint8_t *)malloc(5);
    memcpy(M.chunk_buf, "\x05\x06\x07\x08\x09", 5);
    M.chunk_len = 5;
    M.chunk_found = true;
    cmt_ss_msg_init(&m);
    m.kind = CMT_SS_MSG_CHUNK_REQUEST; m.height = 7; m.format = 2; m.index = 3;
    CHECK(feed(&r, 0x61, "c", &m) == CMT_OK && M.nsent == 1, "chunk request"); OK();
    CHECK(M.sent[0].channel == 0x61 && M.sent[0].kind == CMT_SS_MSG_CHUNK_RESPONSE &&
          M.sent[0].height == 7 && M.sent[0].format == 2 && M.sent[0].index == 3 &&
          M.sent[0].has_chunk && !M.sent[0].missing && M.sent[0].chunk_len == 5 &&
          M.sent[0].first_byte == 5 && M.chunk_req_height == 7, "the chunk"); OK();
    M.chunk_found = false;
    CHECK(feed(&r, 0x61, "c", &m) == CMT_OK && M.nsent == 2, "request for an absent chunk"); OK();
    CHECK(M.sent[1].missing && !M.sent[1].has_chunk && M.sent[1].chunk_len == 0, "missing, no chunk"); OK();
    M.chunk_error = true;
    CHECK(feed(&r, 0x61, "c", &m) == CMT_OK && M.nsent == 2, "app error: no answer (reactor.go:182-186)"); OK();
    M.chunk_error = false;
    free(M.chunk_buf);
    M.chunk_buf = (uint8_t *)calloc(16000000u, 1);        /* too large for 0x61 with framing */
    M.chunk_len = 16000000u;
    M.chunk_found = true;
    CHECK(feed(&r, 0x61, "c", &m) == CMT_OK && M.nsent == 2, "a chunk above the cap is not sent (SS2-D5)"); OK();
    cmt_ss_reactor_free(&r);
    return 0;
}

/* A whole sync through the reactor, and the over-cap advert during a sync. */
static int t_sync_through_reactor(void)
{
    cmt_ss_reactor_t r;
    cmt_ss_msg_t     m;
    cmt_ss_result_t  res;
    cmt_ss_host_t    h = host(true);
    int64_t          dl = 0;
    uint8_t          c[3] = { 1, 1, 0 };
    size_t           i;

    mock_reset();
    if (mk(&r, true) != 0) return 1;
    CHECK(cmt_ss_reactor_take_result(&r, &res) == CMT_REJECT, "no outcome yet"); OK();
    CHECK(cmt_ss_reactor_start_sync(&r) == CMT_OK, "start_sync"); OK();
    CHECK(cmt_ss_reactor_syncing(&r) && M.nbroadcast == 1, "SnapshotsRequest broadcast"); OK();
    CHECK(cmt_ss_reactor_start_sync(&r) == CMT_REJECT, "a second sync is refused"); OK();
    CHECK(cmt_ss_reactor_add_peer(&r, "peer1") == CMT_OK && M.nsent == 1 &&
          M.sent[0].channel == 0x60 && M.sent[0].kind == CMT_SS_MSG_SNAPSHOTS_REQUEST &&
          strcmp(M.sent[0].peer, "peer1") == 0, "add_peer asks the peer"); OK();
    M.nsent = 0;

    /* peer1 advertises: a valid snapshot (height 4, 2 chunks) and a chunk
     * count above the cap */
    m = snap_resp(4, 1, 2);
    CHECK(feed(&r, 0x60, "peer1", &m) == CMT_OK && cmt_ss_pool_count(cmt_ss_syncer_pool(cmt_ss_reactor_syncer(&r))) == 1,
          "snapshot reaches the syncer"); OK();
    m = snap_resp(9, 1, 4097);
    CHECK(feed(&r, 0x60, "peer2", &m) == CMT_REJECT && M.nstop == 1, "over the cap during a sync"); OK();
    m = snap_resp(4, 1, 2);
    CHECK(feed(&r, 0x60, "peer2", &m) == CMT_OK, "peer2 now advertises the real one"); OK();
    CHECK(cmt_ss_pool_count(cmt_ss_syncer_pool(cmt_ss_reactor_syncer(&r))) == 1, "same snapshot"); OK();
    m = snap_resp(4, 1, 2);
    CHECK(feed(&r, 0x60, "peer2", &m) == CMT_OK, "again"); OK();
    {
        /* peer2 was rejected from the pool at the over-cap message: it cannot advertise */
        cmt_ss_snapshot_t s;
        char              id[CMT_P2P_ID_CAP];

        cmt_ss_snapshot_init(&s);
        s.height = 4; s.format = 1; s.chunks = 2;
        { static const uint8_t HASH[] = { 1, 2, 3 }; s.hash = HASH; s.hash_len = 3; }
        CHECK(cmt_ss_pool_peer_count(cmt_ss_syncer_pool(cmt_ss_reactor_syncer(&r)), &s) == 1 &&
              cmt_ss_pool_peer_at(cmt_ss_syncer_pool(cmt_ss_reactor_syncer(&r)), &s, 0, id) &&
              strcmp(id, "peer1") == 0, "only peer1 holds the snapshot"); OK();
    }

    CHECK(cmt_ss_reactor_tick(&r, &dl) == CMT_OK, "tick: offered, chunks requested"); OK();
    CHECK(M.offered == 1, "offered"); OK();
    /* the two chunk requests went to peer1 on 0x61; answer them through receive */
    CHECK(M.nsent == 2 && M.sent[0].channel == 0x61 && M.sent[1].channel == 0x61, "chunk requests"); OK();
    for (i = 0; i < 2; i++) {
        cmt_ss_msg_init(&m);
        m.kind = CMT_SS_MSG_CHUNK_RESPONSE; m.height = 4; m.format = 1; m.index = (uint32_t)i;
        c[2] = (uint8_t)i;
        m.chunk = c; m.chunk_len = 3; m.has_chunk = true;
        CHECK(feed(&r, 0x61, "peer1", &m) == CMT_OK, "chunk response"); OK();
    }
    CHECK(cmt_ss_reactor_tick(&r, &dl) == CMT_OK, "tick: applied"); OK();
    CHECK(!cmt_ss_reactor_syncing(&r) && cmt_ss_reactor_syncer(&r) == NULL && dl == INT64_MAX,
          "the sync ended and the syncer is dropped (DV-7)"); OK();
    CHECK(M.applied == 2, "both chunks applied"); OK();
    CHECK(cmt_ss_reactor_take_result(&r, &res) == CMT_OK && res.status == CMT_SS_SYNC_DONE &&
          res.state == &M.state_obj && res.commit == &M.commit_obj && res.snapshot.height == 4,
          "outcome"); OK();
    cmt_ss_result_release(&res, &h);
    CHECK(cmt_ss_reactor_take_result(&r, &res) == CMT_REJECT, "taken once"); OK();

    /* serving again with no syncer: a stray response and an over-cap advert */
    m = snap_resp(4, 1, 2);
    CHECK(feed(&r, 0x60, "peer1", &m) == CMT_OK, "ignored"); OK();
    m = snap_resp(4, 1, 4097);
    CHECK(feed(&r, 0x60, "peer1", &m) == CMT_REJECT, "over the cap on a node with no syncer (DV-7)"); OK();

    /* a second sync can start and be cancelled */
    CHECK(cmt_ss_reactor_start_sync(&r) == CMT_OK, "start again"); OK();
    cmt_ss_reactor_cancel_sync(&r);
    CHECK(!cmt_ss_reactor_syncing(&r), "cancelled"); OK();
    CHECK(cmt_ss_reactor_take_result(&r, &res) == CMT_OK && res.fail == CMT_SS_FAIL_CANCELED, "reason"); OK();
    cmt_ss_result_release(&res, &h);
    cmt_ss_reactor_free(&r);

    /* start_sync without the restoring rows is a fault */
    mock_reset();
    if (mk(&r, false) != 0) return 1;
    CHECK(cmt_ss_reactor_start_sync(&r) == CMT_FAULT && !cmt_ss_reactor_syncing(&r), "no restoring rows"); OK();
    cmt_ss_reactor_free(&r);
    return 0;
}

typedef struct {
    const char *name;
    int (*fn)(void);
} s_case_t;

int main(void)
{
    static const s_case_t cases[] = {
        { "channels and init (reactor.go:64-81, SS2-D4)",       t_channels_and_init },
        { "serving node with no sync: caps and DV-7 (T-WIRE)",  t_serving_node_no_sync },
        { "serving snapshots and chunks (:125-198)",            t_serving },
        { "a sync through the reactor (:267-296)",              t_sync_through_reactor },
    };
    size_t i;
    size_t failed = 0u;

    for (i = 0u; i < sizeof(cases) / sizeof(cases[0]); i++) {
        if (cases[i].fn() != 0) {
            fprintf(stderr, "FAIL %s\n", cases[i].name);
            failed++;
        } else {
            printf("ok   %s\n", cases[i].name);
        }
    }
    free(M.chunk_buf);
    printf("%d checks, %zu case(s) failed\n", g_checks, failed);
    return failed == 0u ? 0 : 1;
}
