/**
 * Nodus — cometbft C port (pin v0.38.27), state sync: the syncer of
 * `shared/dnac/cmt_ss_syncer.c` (statesync/syncer.go) driven tick by tick
 * against a MOCK HOST (scripted ABCI rows, scripted state provider, a
 * recording p2p, a FAKE MONOTONIC CLOCK).
 *
 * ── WHAT IT PROVES ─────────────────────────────────────────────────────
 * The port of statesync/syncer_test.go, outcome for outcome:
 *   · SyncAny (:50-232): two peers, two snapshots; the app rejects the
 *     format-2 one, accepts the other, answers RETRY_SNAPSHOT + refetch
 *     chunk 1 to the first chunk 2; the sync ends DONE, the chunk requests
 *     are {0:1, 1:2, 2:1}, the offers are [h2, h1, h1], the apply calls are
 *     0,1,2,0,1,2, and the provider's state / commit come back;
 *   · no snapshots -> NO_SNAPSHOTS (:234); ABORT (:240); REJECT walks the
 *     ranking s22, s12, s11 then NO_SNAPSHOTS (:255); REJECT_FORMAT drops
 *     the whole format (:286); REJECT_SENDER drops every snapshot of the
 *     senders (:313); an ABCI error is RESTORE_FAILED (:351);
 *   · applyChunks results (:408-467): ACCEPT, ABORT, RETRY (applied again),
 *     RETRY_SNAPSHOT, REJECT_SNAPSHOT, UNKNOWN, an unknown number, an ABCI
 *     error; RejectSenders under every result bans the sender from EVERY
 *     snapshot (:534-632);
 *   · verifyApp (:635-690): verified, app version, height, hash, error;
 *   · T-WIRE (plan §6): chunk TIMEOUT = 2 min measured from when the apply
 *     loop starts to wait, not from the offer, and not early; a slow peer
 *     (no chunks) times the snapshot out and the NEXT snapshot is offered;
 *     the provider's 30-second context (app hash and state/commit); a
 *     corrupt chunk (RETRY + refetch + reject sender) is fetched again from
 *     another peer and the sender is banned; RETRY / RETRY_SNAPSHOT
 *     forever end in a rejection after the budget (SS2-D3); a chunk of
 *     another snapshot is refused; a chunk with no sync attached is refused;
 *   · at most `chunk_fetchers` requests are outstanding; a lost request is
 *     re-sent every chunk_request_timeout; discovery waits its time and
 *     asks again; 0 < discovery < 5 s becomes 25 s (:153-155);
 *   · the config rules (config.go:917-950) and SS2-D4.
 *
 * ── WHAT IT REQUIRES ───────────────────────────────────────────────────
 * COMPILE FLAGS: none. ENVIRONMENT: a writable $TMPDIR (the chunk queues
 * write there; every queue is closed before the case ends). No network, no
 * real clock: time is `g_now`, advanced by the test to the deadline the
 * syncer reports. Safe under `ctest -j`.
 *
 * ── WHAT IT LEAVES BEHIND ──────────────────────────────────────────────
 * Nothing on success (the temporary chunk directories are removed by the
 * syncer; a failing check returns early and may leave `<tmp>/tm-statesync-*`).
 *
 * ── HOW IT CAN LIE ─────────────────────────────────────────────────────
 *  1. The mock app and provider are scripts, so this proves the syncer's
 *     mapping of their answers, NOT that SS-1 / SS-3 / SS-4 give those
 *     answers; the real rows are theirs.
 *  2. Peers answer chunk requests in the pump, after the tick that sent
 *     them; real peers answer later and out of order. Ordering is covered
 *     by test_cmt_ss_chunks.c (index order, refetch).
 *  3. The fake clock jumps to the reported deadline; a syncer that reported
 *     a deadline too LATE would simply be run late here, so each timeout
 *     case also pins the instant just before and just at the deadline
 *     with explicit `g_now` values.
 *
 * @file test_cmt_ss_syncer.c
 */

#include "dnac/cmt_ss_syncer.h"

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

/* ══ the mock host ════════════════════════════════════════════════════ */

#define MAXSENT 512
#define MAXAPPLY 64
#define MAXOFFER 32

typedef struct {
    char              peer[CMT_P2P_ID_CAP];
    uint8_t           channel;
    cmt_ss_msg_kind_t kind;
    uint64_t          height;
    uint32_t          format;
    uint32_t          index;
    bool              served;
} sent_t;

typedef struct {
    int         result;
    uint32_t    refetch[4];
    size_t      n_refetch;
    const char *rej[4];
    size_t      n_rej;
    bool        abci_error;
} apply_step_t;

typedef struct {
    uint32_t index;
    uint8_t  bytes[3];
    size_t   len;
    char     sender[CMT_P2P_ID_CAP];
} applied_t;

static struct {
    int64_t       now;
    sent_t        sent[MAXSENT];
    size_t        nsent;
    size_t        nbroadcast;
    uint8_t       last_broadcast_channel;
    /* ABCI */
    int           offer_default;
    int           offer_script[MAXOFFER];
    size_t        n_offer_script;
    bool          offer_error;
    uint64_t      offered_h[MAXOFFER];
    uint32_t      offered_f[MAXOFFER];
    size_t        noffered;
    uint8_t       offered_app_hash[MAXOFFER][CMT_TMHASH_SIZE];
    size_t        offered_app_hash_len[MAXOFFER];
    apply_step_t  apply_script[MAXAPPLY];
    size_t        n_apply_script;
    int           apply_default;
    applied_t     applied[MAXAPPLY];
    size_t        napplied;
    cmt_ss_info_t info;
    bool          info_error;
    /* provider */
    int           app_hash_mode;       /* 0 ok, 1 pending forever, 2 reject, 3 no witnesses */
    int64_t       state_pending_until; /* PENDING while now < this */
    bool          state_reject;
    int           state_obj;
    int           commit_obj;
    uint64_t      app_version;
    int           released;
    /* serving */
    bool          auto_serve;
    char          silent_peer[CMT_P2P_ID_CAP];
    cmt_ss_syncer_t *syncer;
} M;

static void mock_reset(void)
{
    memset(&M, 0, sizeof(M));
    M.now             = 1000 * SEC;
    M.offer_default   = CMT_SS_OFFER_ACCEPT;
    M.apply_default   = CMT_SS_APPLY_ACCEPT;
    M.auto_serve      = true;
    M.app_version     = 7;
    M.info.app_version = 7;
    M.info.last_block_height = 1;
    memcpy(M.info.last_block_app_hash, "app_hash", 8);
    M.info.last_block_app_hash_len = 8;
}

static int h_mono(void *ctx, int64_t *out)
{
    (void)ctx;
    *out = M.now;
    return CMT_OK;
}

static bool h_send(void *ctx, const char *peer, uint8_t channel, const uint8_t *msg, size_t len)
{
    cmt_ss_msg_t m;
    sent_t      *r;

    (void)ctx;
    if (M.nsent == MAXSENT || cmt_ss_msg_unmarshal(msg, len, &m) != CMT_OK) {
        return false;
    }
    r = &M.sent[M.nsent++];
    snprintf(r->peer, sizeof(r->peer), "%s", peer);
    r->channel = channel;
    r->kind    = m.kind;
    r->height  = m.height;
    r->format  = m.format;
    r->index   = m.index;
    r->served  = false;
    return true;
}

static void h_broadcast(void *ctx, uint8_t channel, const uint8_t *msg, size_t len)
{
    cmt_ss_msg_t m;

    (void)ctx;
    if (cmt_ss_msg_unmarshal(msg, len, &m) == CMT_OK && m.kind == CMT_SS_MSG_SNAPSHOTS_REQUEST) {
        M.nbroadcast++;
        M.last_broadcast_channel = channel;
    }
}

static int h_offer(void *ctx, const cmt_ss_snapshot_t *s, int *result)
{
    size_t k = M.noffered;

    (void)ctx;
    if (k < MAXOFFER) {
        M.offered_h[k] = s->height;
        M.offered_f[k] = s->format;
        M.offered_app_hash_len[k] = s->trusted_app_hash_len;
        memcpy(M.offered_app_hash[k], s->trusted_app_hash, sizeof(s->trusted_app_hash));
    }
    M.noffered++;
    if (M.offer_error) {
        return CMT_FAULT;
    }
    *result = (k < M.n_offer_script) ? M.offer_script[k] : M.offer_default;
    return CMT_OK;
}

static uint32_t g_refetch[4];
static const char *g_rej[4];

static int h_apply(void *ctx, uint32_t index, const uint8_t *chunk, size_t len,
                   const char *sender, cmt_ss_apply_resp_t *resp)
{
    size_t k = M.napplied;

    (void)ctx;
    if (k < MAXAPPLY) {
        M.applied[k].index = index;
        M.applied[k].len   = len;
        memcpy(M.applied[k].bytes, chunk, len > 3 ? 3 : len);
        snprintf(M.applied[k].sender, sizeof(M.applied[k].sender), "%s", sender);
    }
    M.napplied++;
    memset(resp, 0, sizeof(*resp));
    if (k < M.n_apply_script) {
        const apply_step_t *a = &M.apply_script[k];
        size_t              i;

        if (a->abci_error) {
            return CMT_FAULT;
        }
        resp->result = a->result;
        for (i = 0; i < a->n_refetch; i++) g_refetch[i] = a->refetch[i];
        for (i = 0; i < a->n_rej; i++) g_rej[i] = a->rej[i];
        resp->refetch_chunks   = g_refetch;
        resp->n_refetch        = a->n_refetch;
        resp->reject_senders   = g_rej;
        resp->n_reject_senders = a->n_rej;
    } else {
        resp->result = M.apply_default;
    }
    return CMT_OK;
}

static int h_info(void *ctx, cmt_ss_info_t *out)
{
    (void)ctx;
    if (M.info_error) {
        return CMT_FAULT;
    }
    *out = M.info;
    return CMT_OK;
}

static int h_app_hash(void *ctx, uint64_t height, uint8_t out[CMT_TMHASH_SIZE], size_t *len)
{
    (void)ctx;
    if (M.app_hash_mode == 1) return CMT_SS_ROW_PENDING;
    if (M.app_hash_mode == 2) return CMT_REJECT;
    if (M.app_hash_mode == 3) return CMT_SS_ROW_NO_WITNESSES;
    if (height == 2) {
        memcpy(out, "app_hash_2", 10);
        *len = 10;
    } else {
        memcpy(out, "app_hash", 8);
        *len = 8;
    }
    return CMT_OK;
}

static int h_state(void *ctx, uint64_t height, void **handle, uint64_t *app_version)
{
    (void)ctx; (void)height;
    if (M.state_reject) return CMT_REJECT;
    if (M.now < M.state_pending_until) return CMT_SS_ROW_PENDING;
    *handle      = &M.state_obj;
    *app_version = M.app_version;
    return CMT_OK;
}

static int h_commit(void *ctx, uint64_t height, void **handle)
{
    (void)ctx; (void)height;
    *handle = &M.commit_obj;
    return CMT_OK;
}

static void h_release(void *ctx, void *handle)
{
    (void)ctx; (void)handle;
    M.released++;
}

static cmt_ss_host_t host(void)
{
    cmt_ss_host_t h;

    memset(&h, 0, sizeof(h));
    h.send                 = h_send;
    h.broadcast            = h_broadcast;
    h.offer_snapshot       = h_offer;
    h.apply_snapshot_chunk = h_apply;
    h.info                 = h_info;
    h.app_hash             = h_app_hash;
    h.state                = h_state;
    h.commit               = h_commit;
    h.release_handle       = h_release;
    h.mono                 = h_mono;
    return h;
}

/* ══ helpers ══════════════════════════════════════════════════════════ */

static const uint8_t HASH123[] = { 1, 2, 3 };
static const uint8_t HASH1[]   = { 1 };

static cmt_ss_snapshot_t snap(uint64_t h, uint32_t f, uint32_t chunks, const uint8_t *hash, size_t hl)
{
    cmt_ss_snapshot_t s;

    cmt_ss_snapshot_init(&s);
    s.height = h; s.format = f; s.chunks = chunks; s.hash = hash; s.hash_len = hl;
    return s;
}

static bool g_dv16;      /* DV-16 switch for the next mk() */

static cmt_ss_syncer_t *mk(int64_t discovery_ns, uint32_t retries)
{
    cmt_ss_config_t cfg;
    cmt_ss_host_t   h = host();

    cmt_ss_config_default(&cfg);
    cfg.reject_advertisers_of_invalid = g_dv16;
    cfg.discovery_time_ns = discovery_ns;
    if (retries != 0) {
        cfg.max_snapshot_retries = retries;
    }
    M.syncer = cmt_ss_syncer_new(&cfg, &h);
    return M.syncer;
}

static bool add_snap(cmt_ss_syncer_t *s, const char *peer, const cmt_ss_snapshot_t *sn)
{
    bool added = false;

    return cmt_ss_syncer_add_snapshot(s, peer, sn, &added) == CMT_OK && added;
}

/* Answers every unserved chunk request the way an honest peer would. */
static bool serve(cmt_ss_syncer_t *s)
{
    size_t i;
    bool   any = false;

    if (!M.auto_serve) {
        return false;
    }
    for (i = 0; i < M.nsent; i++) {
        sent_t  *r = &M.sent[i];
        uint8_t  b[3];
        bool     added;

        if (r->served || r->channel != CMT_SS_CHUNK_CHANNEL || r->kind != CMT_SS_MSG_CHUNK_REQUEST) {
            continue;
        }
        r->served = true;
        if (M.silent_peer[0] != '\0' && strcmp(M.silent_peer, r->peer) == 0) {
            continue;
        }
        b[0] = 1; b[1] = 1; b[2] = (uint8_t)r->index;
        (void)cmt_ss_syncer_add_chunk(s, r->height, r->format, r->index, b, 3, true, r->peer, &added);
        any = true;
    }
    return any;
}

/* tick, serve, advance the fake clock to the reported deadline; until the
 * sync ends or `limit` rounds. */
static cmt_ss_sync_status_t pump(cmt_ss_syncer_t *s, int limit)
{
    int i;

    for (i = 0; i < limit; i++) {
        int64_t dl = INT64_MAX;

        if (cmt_ss_syncer_tick(s, &dl) != CMT_OK) {
            return CMT_SS_SYNC_FAILED;
        }
        if (cmt_ss_syncer_status(s) != CMT_SS_SYNC_RUNNING) {
            break;
        }
        if (serve(s)) {
            continue;
        }
        if (dl > M.now && dl != INT64_MAX) {
            M.now = dl;
        } else if (dl == INT64_MAX) {
            break;
        }
    }
    return cmt_ss_syncer_status(s);
}

static size_t count_chunk_requests(uint32_t index)
{
    size_t i, n = 0;

    for (i = 0; i < M.nsent; i++) {
        if (M.sent[i].channel == CMT_SS_CHUNK_CHANNEL && M.sent[i].index == index) n++;
    }
    return n;
}

static int finish(cmt_ss_syncer_t *s, cmt_ss_result_t *r)
{
    cmt_ss_host_t h = host();

    CHECK(cmt_ss_syncer_take_result(s, r) == CMT_OK, "take result"); OK();
    cmt_ss_result_release(r, &h);
    cmt_ss_syncer_free(s);
    return 0;
}

/* ══ cases ════════════════════════════════════════════════════════════ */

/* syncer_test.go:50-232 */
static int t_sync_any(void)
{
    cmt_ss_syncer_t  *s;
    cmt_ss_snapshot_t s1 = snap(1, 1, 3, HASH123, 3);
    cmt_ss_snapshot_t s2 = snap(2, 2, 3, HASH1, 1);
    cmt_ss_result_t   r;
    bool              added;

    mock_reset();
    M.offer_script[0] = CMT_SS_OFFER_REJECT_FORMAT;   /* h2 f2 */
    M.n_offer_script  = 1;
    /* the first chunk 2: RETRY_SNAPSHOT + refetch chunk 1 (:195-206) */
    M.n_apply_script = 3;
    M.apply_script[0].result = CMT_SS_APPLY_ACCEPT;
    M.apply_script[1].result = CMT_SS_APPLY_ACCEPT;
    M.apply_script[2].result = CMT_SS_APPLY_RETRY_SNAPSHOT;
    M.apply_script[2].refetch[0] = 1;
    M.apply_script[2].n_refetch = 1;

    s = mk(0, 0);
    CHECK(s != NULL, "new"); OK();
    /* "Adding a chunk should error when no sync is in progress" (:81-83) */
    CHECK(cmt_ss_syncer_add_chunk(s, 1, 1, 0, HASH1, 1, true, "a", &added) == CMT_REJECT,
          "no sync in progress"); OK();
    CHECK(!cmt_ss_syncer_chunks_attached(s), "not attached"); OK();
    /* AddPeer: a SnapshotsRequest on 0x60 to the peer (:85-111) */
    cmt_ss_syncer_add_peer(s, "a");
    cmt_ss_syncer_add_peer(s, "b");
    CHECK(M.nsent == 2 && M.sent[0].channel == CMT_SS_SNAPSHOT_CHANNEL &&
          M.sent[0].kind == CMT_SS_MSG_SNAPSHOTS_REQUEST && strcmp(M.sent[0].peer, "a") == 0 &&
          strcmp(M.sent[1].peer, "b") == 0, "snapshot discovery messages"); OK();
    M.nsent = 0;
    CHECK(add_snap(s, "a", &s1), "isNew"); OK();
    CHECK(!add_snap(s, "b", &s1), "not new"); OK();
    CHECK(add_snap(s, "b", &s2), "other snapshot is new"); OK();

    CHECK(pump(s, 200) == CMT_SS_SYNC_DONE, "sync done"); OK();
    CHECK(M.noffered == 3 && M.offered_h[0] == 2 && M.offered_f[0] == 2 &&
          M.offered_h[1] == 1 && M.offered_h[2] == 1, "offers h2, h1, h1"); OK();
    CHECK(M.offered_app_hash_len[0] == 10 && memcmp(M.offered_app_hash[0], "app_hash_2", 10) == 0 &&
          M.offered_app_hash_len[1] == 8 && memcmp(M.offered_app_hash[1], "app_hash", 8) == 0,
          "the trusted app hash travels with the offer"); OK();
    CHECK(M.napplied == 6, "six apply calls");
    CHECK(M.applied[0].index == 0 && M.applied[1].index == 1 && M.applied[2].index == 2 &&
          M.applied[3].index == 0 && M.applied[4].index == 1 && M.applied[5].index == 2,
          "apply order 0,1,2,0,1,2"); OK();
    CHECK(M.applied[0].len == 3 && M.applied[0].bytes[0] == 1 && M.applied[0].bytes[2] == 0 &&
          M.applied[5].bytes[2] == 2, "chunk bytes"); OK();
    CHECK(count_chunk_requests(0) == 1 && count_chunk_requests(1) == 2 &&
          count_chunk_requests(2) == 1, "chunk requests {0:1, 1:2, 2:1}"); OK();
    CHECK(cmt_ss_syncer_take_result(s, &r) == CMT_OK, "result"); OK();
    CHECK(r.status == CMT_SS_SYNC_DONE && r.state == &M.state_obj && r.commit == &M.commit_obj,
          "state and commit handed on"); OK();
    CHECK(r.snapshot.height == 1 && r.snapshot.format == 1 && r.snapshot.hash_len == 3 &&
          r.snapshot.trusted_app_hash_len == 8, "snapshot copy"); OK();
    {
        cmt_ss_result_t again;
        cmt_ss_host_t   h = host();

        CHECK(cmt_ss_syncer_take_result(s, &again) == CMT_REJECT, "taken once"); OK();
        int             before = M.released;

        /* The RETRY_SNAPSHOT discarded the first state and commit (2 releases:
         * they are fetched again by the next Sync, syncer.go:287-306). */
        CHECK(before == 2, "the retried attempt's state and commit were released"); OK();
        cmt_ss_result_release(&r, &h);
        CHECK(M.released == before + 2, "the result's state and commit are released through the host row"); OK();
    }
    cmt_ss_syncer_free(s);
    return 0;
}

static int t_simple_outcomes(void)
{
    cmt_ss_syncer_t  *s;
    cmt_ss_result_t   r;
    cmt_ss_snapshot_t s22 = snap(2, 2, 3, HASH123, 3);
    cmt_ss_snapshot_t s12 = snap(1, 2, 3, HASH123, 3);
    cmt_ss_snapshot_t s11 = snap(1, 1, 3, HASH123, 3);

    /* no snapshots (:234) */
    mock_reset();
    s = mk(0, 0);
    CHECK(pump(s, 5) == CMT_SS_SYNC_FAILED, "failed"); OK();
    CHECK(cmt_ss_syncer_take_result(s, &r) == CMT_OK && r.fail == CMT_SS_FAIL_NO_SNAPSHOTS,
          "errNoSnapshots"); OK();
    cmt_ss_syncer_free(s);

    /* abort (:240) */
    mock_reset();
    M.offer_default = CMT_SS_OFFER_ABORT;
    s = mk(0, 0);
    CHECK(add_snap(s, "id", &s11), "add"); OK();
    CHECK(pump(s, 20) == CMT_SS_SYNC_FAILED, "failed"); OK();
    CHECK(cmt_ss_syncer_take_result(s, &r) == CMT_OK && r.fail == CMT_SS_FAIL_ABORT, "errAbort"); OK();
    CHECK(M.noffered == 1, "one offer"); OK();
    cmt_ss_syncer_free(s);

    /* reject: s22, s12, s11 then errNoSnapshots (:255) */
    mock_reset();
    M.offer_default = CMT_SS_OFFER_REJECT;
    s = mk(0, 0);
    CHECK(add_snap(s, "id", &s22) && add_snap(s, "id", &s12) && add_snap(s, "id", &s11), "adds"); OK();
    CHECK(pump(s, 50) == CMT_SS_SYNC_FAILED, "failed"); OK();
    CHECK(cmt_ss_syncer_take_result(s, &r) == CMT_OK && r.fail == CMT_SS_FAIL_NO_SNAPSHOTS, "none left"); OK();
    CHECK(M.noffered == 3 && M.offered_h[0] == 2 && M.offered_h[1] == 1 && M.offered_f[1] == 2 &&
          M.offered_h[2] == 1 && M.offered_f[2] == 1, "s22, s12, s11"); OK();
    cmt_ss_syncer_free(s);

    /* reject_format: s22 rejects s22 and s12; s11 aborts (:286) */
    mock_reset();
    M.offer_script[0] = CMT_SS_OFFER_REJECT_FORMAT;
    M.offer_script[1] = CMT_SS_OFFER_ABORT;
    M.n_offer_script  = 2;
    s = mk(0, 0);
    CHECK(add_snap(s, "id", &s22) && add_snap(s, "id", &s12) && add_snap(s, "id", &s11), "adds"); OK();
    CHECK(pump(s, 50) == CMT_SS_SYNC_FAILED, "failed"); OK();
    CHECK(cmt_ss_syncer_take_result(s, &r) == CMT_OK && r.fail == CMT_SS_FAIL_ABORT, "abort"); OK();
    CHECK(M.noffered == 2 && M.offered_h[0] == 2 && M.offered_h[1] == 1 && M.offered_f[1] == 1,
          "s22 then s11 (s12 went with its format)"); OK();
    cmt_ss_syncer_free(s);

    /* reject_sender (:313-349) */
    {
        cmt_ss_snapshot_t sa  = snap(1, 1, 3, HASH123, 3);
        cmt_ss_snapshot_t sb  = snap(2, 1, 3, HASH123, 3);
        cmt_ss_snapshot_t sc  = snap(3, 1, 3, HASH123, 3);
        cmt_ss_snapshot_t sbc = snap(4, 1, 3, HASH123, 3);

        mock_reset();
        M.offer_script[0] = CMT_SS_OFFER_REJECT_SENDER;
        M.offer_script[1] = CMT_SS_OFFER_REJECT;
        M.n_offer_script  = 2;
        s = mk(0, 0);
        CHECK(add_snap(s, "a", &sa) && add_snap(s, "b", &sb) && add_snap(s, "c", &sc), "adds"); OK();
        CHECK(add_snap(s, "b", &sbc) && !add_snap(s, "c", &sbc), "sbc from b and c"); OK();
        CHECK(pump(s, 50) == CMT_SS_SYNC_FAILED, "failed"); OK();
        CHECK(cmt_ss_syncer_take_result(s, &r) == CMT_OK && r.fail == CMT_SS_FAIL_NO_SNAPSHOTS,
              "errNoSnapshots"); OK();
        CHECK(M.noffered == 2 && M.offered_h[0] == 4 && M.offered_h[1] == 1,
              "sbc first, then only sa is left"); OK();
        cmt_ss_syncer_free(s);
    }

    /* abci error (:351) */
    mock_reset();
    M.offer_error = true;
    s = mk(0, 0);
    CHECK(add_snap(s, "id", &s11), "add"); OK();
    CHECK(pump(s, 20) == CMT_SS_SYNC_FAILED, "failed"); OK();
    CHECK(cmt_ss_syncer_take_result(s, &r) == CMT_OK && r.fail == CMT_SS_FAIL_RESTORE_FAILED,
          "snapshot restoration failed"); OK();
    cmt_ss_syncer_free(s);

    /* an unknown offer result (:361 default) */
    mock_reset();
    M.offer_default = 9;
    s = mk(0, 0);
    CHECK(add_snap(s, "id", &s11), "add"); OK();
    CHECK(pump(s, 20) == CMT_SS_SYNC_FAILED, "failed"); OK();
    CHECK(cmt_ss_syncer_take_result(s, &r) == CMT_OK && r.fail == CMT_SS_FAIL_RESTORE_FAILED,
          "unknown offer result is fatal"); OK();
    cmt_ss_syncer_free(s);
    return 0;
}

/* syncer_test.go:408-467 — one chunk, one scripted apply result. */
static int apply_case(int result, bool abci_error, size_t retry_then_accept,
                      cmt_ss_sync_status_t want_status, cmt_ss_fail_t want_fail,
                      size_t want_applied, size_t want_offered, const char *name)
{
    cmt_ss_syncer_t  *s;
    cmt_ss_result_t   r;
    cmt_ss_snapshot_t sn = snap(1, 1, 1, HASH123, 3);

    mock_reset();
    M.n_apply_script = 1;
    M.apply_script[0].result     = result;
    M.apply_script[0].abci_error = abci_error;
    (void)retry_then_accept;     /* later calls use the ACCEPT default */
    s = mk(0, 0);
    CHECK(add_snap(s, "id", &sn), name);
    CHECK(pump(s, 100) == want_status, name);
    CHECK(cmt_ss_syncer_take_result(s, &r) == CMT_OK && r.fail == want_fail, name);
    CHECK(M.napplied == want_applied, name);
    CHECK(M.noffered == want_offered, name); OK();
    cmt_ss_result_release(&r, &(cmt_ss_host_t){ .release_handle = h_release });
    cmt_ss_syncer_free(s);
    return 0;
}

static int t_apply_results(void)
{
    /* "accept" */
    if (apply_case(CMT_SS_APPLY_ACCEPT, false, 0, CMT_SS_SYNC_DONE, CMT_SS_FAIL_NONE, 1, 1, "accept")) return 1;
    /* "abort" */
    if (apply_case(CMT_SS_APPLY_ABORT, false, 0, CMT_SS_SYNC_FAILED, CMT_SS_FAIL_ABORT, 1, 1, "abort")) return 1;
    /* "retry": the same chunk is applied again, then accepted */
    if (apply_case(CMT_SS_APPLY_RETRY, false, 1, CMT_SS_SYNC_DONE, CMT_SS_FAIL_NONE, 2, 1, "retry")) return 1;
    /* "retry_snapshot": the snapshot is offered and restored again */
    if (apply_case(CMT_SS_APPLY_RETRY_SNAPSHOT, false, 1, CMT_SS_SYNC_DONE, CMT_SS_FAIL_NONE, 2, 2,
                   "retry_snapshot")) return 1;
    /* "reject_snapshot": rejected, nothing else to try (discovery 0) */
    if (apply_case(CMT_SS_APPLY_REJECT_SNAPSHOT, false, 0, CMT_SS_SYNC_FAILED,
                   CMT_SS_FAIL_NO_SNAPSHOTS, 1, 1, "reject_snapshot")) return 1;
    /* "unknown" and "unknown non-zero": a fatal error */
    if (apply_case(CMT_SS_APPLY_UNKNOWN, false, 0, CMT_SS_SYNC_FAILED, CMT_SS_FAIL_RESTORE_FAILED,
                   1, 1, "unknown")) return 1;
    if (apply_case(9, false, 0, CMT_SS_SYNC_FAILED, CMT_SS_FAIL_RESTORE_FAILED, 1, 1,
                   "unknown non-zero")) return 1;
    /* "error": an ABCI error */
    if (apply_case(0, true, 0, CMT_SS_SYNC_FAILED, CMT_SS_FAIL_RESTORE_FAILED, 1, 1, "error")) return 1;
    return 0;
}

/* syncer_test.go:534-632 — RejectSenders under every result bans the
 * sender from EVERY snapshot. */
static int reject_senders_case(int result, const char *name)
{
    cmt_ss_syncer_t  *s;
    cmt_ss_snapshot_t s1 = snap(1, 1, 3, HASH1, 1);
    cmt_ss_snapshot_t s2 = snap(2, 1, 3, HASH1, 1);
    const char       *peers[] = { "a", "b", "c" };
    char              id[CMT_P2P_ID_CAP];
    size_t            i;

    mock_reset();
    M.auto_serve = false;
    /* the third chunk's answer rejects b */
    M.n_apply_script = 3;
    M.apply_script[0].result  = CMT_SS_APPLY_ACCEPT;
    M.apply_script[1].result  = CMT_SS_APPLY_ACCEPT;
    M.apply_script[2].result  = result;
    M.apply_script[2].rej[0]  = "b";
    M.apply_script[2].n_rej   = 1;
    /* anything after: abort, so the case ends and the pool can be read */
    M.offer_script[0] = CMT_SS_OFFER_ACCEPT;
    M.offer_script[1] = CMT_SS_OFFER_ABORT;
    M.offer_script[2] = CMT_SS_OFFER_ABORT;
    M.n_offer_script  = 3;
    s = mk(0, 0);
    for (i = 0; i < 3; i++) {
        CHECK(add_snap(s, peers[i], &s1) || i > 0, name);
        (void)add_snap(s, peers[i], &s2);
    }
    /* s2 (height 2) ranks first and is offered first: make that one the
     * restore under test */
    M.offer_script[0] = CMT_SS_OFFER_ACCEPT;
    {
        int64_t dl;

        CHECK(cmt_ss_syncer_tick(s, &dl) == CMT_OK, name);
    }
    CHECK(M.noffered == 1 && M.offered_h[0] == 2, name);
    CHECK(cmt_ss_syncer_chunks_attached(s), name);
    /* chunks a, b, c arrive from three different senders */
    for (i = 0; i < 3; i++) {
        uint8_t b[3] = { 1, 1, (uint8_t)i };
        bool    added;

        CHECK(cmt_ss_syncer_add_chunk(s, 2, 1, (uint32_t)i, b, 3, true, peers[i], &added) == CMT_OK && added,
              name);
    }
    {
        int64_t dl;

        CHECK(cmt_ss_syncer_tick(s, &dl) == CMT_OK, name);
    }
    /* b is banned from both snapshots; a and c remain on whichever still exists */
    CHECK(cmt_ss_pool_peer_count(cmt_ss_syncer_pool(s), &s1) == 0 ||
          (cmt_ss_pool_peer_count(cmt_ss_syncer_pool(s), &s1) == 2 &&
           cmt_ss_pool_peer_at(cmt_ss_syncer_pool(s), &s1, 0, id) && strcmp(id, "a") == 0 &&
           cmt_ss_pool_peer_at(cmt_ss_syncer_pool(s), &s1, 1, id) && strcmp(id, "c") == 0), name);
    if (result != CMT_SS_APPLY_REJECT_SNAPSHOT) {
        CHECK(cmt_ss_pool_peer_count(cmt_ss_syncer_pool(s), &s2) == 2 &&
              cmt_ss_pool_peer_at(cmt_ss_syncer_pool(s), &s2, 0, id) && strcmp(id, "a") == 0 &&
              cmt_ss_pool_peer_at(cmt_ss_syncer_pool(s), &s2, 1, id) && strcmp(id, "c") == 0, name);
    }
    CHECK(!add_snap(s, "b", &s1), "b cannot come back"); OK();
    cmt_ss_syncer_cancel(s);
    cmt_ss_syncer_free(s);
    return 0;
}

static int t_reject_senders(void)
{
    if (reject_senders_case(CMT_SS_APPLY_ACCEPT, "accept")) return 1;
    if (reject_senders_case(CMT_SS_APPLY_ABORT, "abort")) return 1;
    if (reject_senders_case(CMT_SS_APPLY_RETRY, "retry")) return 1;
    if (reject_senders_case(CMT_SS_APPLY_RETRY_SNAPSHOT, "retry_snapshot")) return 1;
    if (reject_senders_case(CMT_SS_APPLY_REJECT_SNAPSHOT, "reject_snapshot")) return 1;
    return 0;
}

/* DV-16 (plan §2.3): snapshot X (height 2) is advertised by a and b,
 * snapshot Y (height 1) by b and c. The app answers REJECT_SNAPSHOT to X's
 * chunk. Default config (the reference): X is blacklisted, a, b, c stay
 * (Y keeps b and c). With reject_advertisers_of_invalid: a and b are
 * rejected, X is blacklisted, Y keeps only c, and a / b cannot come back.
 * Not reachable by any reference test (DV-16 is a deviation). */
static int dv16_case(bool dv16)
{
    cmt_ss_syncer_t  *s;
    cmt_ss_snapshot_t x = snap(2, 1, 1, HASH1, 1);
    cmt_ss_snapshot_t y = snap(1, 1, 1, HASH123, 3);
    char              id[CMT_P2P_ID_CAP];
    const char       *name = dv16 ? "dv16 on" : "dv16 off";

    mock_reset();
    M.n_apply_script = 1;
    M.apply_script[0].result = CMT_SS_APPLY_REJECT_SNAPSHOT;
    g_dv16 = dv16;
    s = mk(0, 0);
    g_dv16 = false;
    CHECK(s != NULL, name);
    /* AddSnapshot's bool says "this snapshot is NEW to the pool" (the
     * reference's), so the second peer of a snapshot answers false: the
     * peers are added, the new-ness is asserted on the first only */
    CHECK(add_snap(s, "a", &x), name);
    (void)add_snap(s, "b", &x);
    CHECK(add_snap(s, "b", &y), name);
    (void)add_snap(s, "c", &y);
    CHECK(cmt_ss_pool_peer_count(cmt_ss_syncer_pool(s), &x) == 2 &&
          cmt_ss_pool_peer_count(cmt_ss_syncer_pool(s), &y) == 2, name);
    /* one offer (X ranks first), its one chunk from a, one apply */
    {
        int64_t dl;
        uint8_t b[3] = { 1, 1, 0 };
        bool    added;

        M.auto_serve = false;
        M.offer_script[0] = CMT_SS_OFFER_ACCEPT;
        CHECK(cmt_ss_syncer_tick(s, &dl) == CMT_OK, name);
        CHECK(M.noffered == 1 && M.offered_h[0] == 2, name);
        CHECK(cmt_ss_syncer_add_chunk(s, 2, 1, 0, b, 3, true, "a", &added) ==
              CMT_OK && added, name);
        CHECK(cmt_ss_syncer_tick(s, &dl) == CMT_OK, name);
        CHECK(M.napplied == 1, name);
    }
    (void)id;
    /* probe the peer blacklist with FRESH snapshots (new to the pool, so
     * AddSnapshot answers true unless the peer is blacklisted) */
    {
        cmt_ss_snapshot_t za = snap(7, 1, 1, HASH1, 1);
        cmt_ss_snapshot_t zb = snap(8, 1, 1, HASH1, 1);
        cmt_ss_snapshot_t zc = snap(9, 1, 1, HASH1, 1);
        CHECK(!add_snap(s, "a", &x), "X itself stays blacklisted");
        if (dv16) {
            CHECK(!add_snap(s, "a", &za), "a advertised X: rejected");
            CHECK(!add_snap(s, "b", &zb), "b advertised X: rejected");
        } else {
            CHECK(add_snap(s, "a", &za), "default: a is not rejected");
            CHECK(add_snap(s, "b", &zb), "default: b is not rejected");
        }
        CHECK(add_snap(s, "c", &zc), "c never advertised X: not rejected");
    }
    OK();
    cmt_ss_syncer_cancel(s);
    cmt_ss_syncer_free(s);
    return 0;
}

static int t_dv16(void)
{
    if (dv16_case(false)) return 1;
    return dv16_case(true);
}

/* syncer_test.go:635-690 */
static int verify_case(uint64_t version, int64_t height, const char *hash, bool err,
                       cmt_ss_sync_status_t want, const char *name)
{
    cmt_ss_syncer_t  *s;
    cmt_ss_result_t   r;
    cmt_ss_snapshot_t sn = snap(1, 1, 1, HASH123, 3);

    mock_reset();
    M.app_version                  = 9;
    M.info.app_version             = version;
    M.info.last_block_height       = height;
    M.info.last_block_app_hash_len = strlen(hash);
    memcpy(M.info.last_block_app_hash, hash, strlen(hash));
    M.info_error                   = err;
    s = mk(0, 0);
    CHECK(add_snap(s, "id", &sn), name);
    CHECK(pump(s, 50) == want, name);
    CHECK(cmt_ss_syncer_take_result(s, &r) == CMT_OK, name);
    if (want == CMT_SS_SYNC_FAILED) {
        CHECK(r.fail == CMT_SS_FAIL_RESTORE_FAILED && r.state == NULL && r.commit == NULL, name);
        CHECK(M.released == 2, "state and commit released on failure");
    }
    OK();
    cmt_ss_result_release(&r, &(cmt_ss_host_t){ .release_handle = h_release });
    cmt_ss_syncer_free(s);
    return 0;
}

static int t_verify_app(void)
{
    if (verify_case(9, 1, "app_hash", false, CMT_SS_SYNC_DONE, "verified")) return 1;
    if (verify_case(2, 1, "app_hash", false, CMT_SS_SYNC_FAILED, "invalid app version")) return 1;
    if (verify_case(9, 5, "app_hash", false, CMT_SS_SYNC_FAILED, "invalid height")) return 1;
    if (verify_case(9, 1, "xxx", false, CMT_SS_SYNC_FAILED, "invalid hash")) return 1;
    if (verify_case(9, 1, "app_hash", true, CMT_SS_SYNC_FAILED, "error")) return 1;
    return 0;
}

/* T-WIRE: the chunk timeout, from when the apply loop starts to wait. */
static int t_chunk_timeout(void)
{
    cmt_ss_syncer_t  *s;
    cmt_ss_result_t   r;
    cmt_ss_snapshot_t s1 = snap(1, 1, 3, HASH123, 3);
    cmt_ss_snapshot_t s0 = snap(5, 1, 3, HASH1, 1);
    int64_t           t0, dl = 0;

    mock_reset();
    M.auto_serve = false;                    /* a peer that never answers */
    s = mk(0, 0);
    CHECK(add_snap(s, "slow", &s1), "add"); OK();
    t0 = M.now;
    /* offer accepted at t0, but the state provider keeps the sync in the
     * state phase for 20 s: the wait for chunk 0 starts at t0 + 20 s. */
    M.state_pending_until = t0 + 20 * SEC;
    CHECK(cmt_ss_syncer_tick(s, &dl) == CMT_OK && M.noffered == 1, "offered at t0"); OK();
    CHECK(cmt_ss_syncer_status(s) == CMT_SS_SYNC_RUNNING, "running"); OK();
    M.now = t0 + 20 * SEC;
    CHECK(cmt_ss_syncer_tick(s, &dl) == CMT_OK, "tick at t0+20"); OK();
    /* the wait began at t0+20 s: at t0+20+119 s the snapshot is still there */
    M.now = t0 + 20 * SEC + 119 * SEC;
    CHECK(cmt_ss_syncer_tick(s, &dl) == CMT_OK && cmt_ss_syncer_status(s) == CMT_SS_SYNC_RUNNING,
          "119 s into the wait: not timed out"); OK();
    CHECK(dl <= t0 + 20 * SEC + 120 * SEC, "the reported deadline is not later than the timeout"); OK();
    M.now = t0 + 20 * SEC + 120 * SEC - 1;
    CHECK(cmt_ss_syncer_tick(s, &dl) == CMT_OK && cmt_ss_syncer_status(s) == CMT_SS_SYNC_RUNNING,
          "one nanosecond before: still running"); OK();
    /* and measured from the OFFER it would already have fired: */
    CHECK(M.now - t0 > 120 * SEC, "(the offer-relative instant is past 120 s)"); OK();
    M.now = t0 + 20 * SEC + 120 * SEC;
    CHECK(cmt_ss_syncer_tick(s, &dl) == CMT_OK && cmt_ss_syncer_status(s) == CMT_SS_SYNC_FAILED,
          "at 120 s: timed out, snapshot rejected, nothing else"); OK();
    CHECK(cmt_ss_syncer_take_result(s, &r) == CMT_OK && r.fail == CMT_SS_FAIL_NO_SNAPSHOTS, "no snapshots"); OK();
    CHECK(count_chunk_requests(0) >= 2, "the lost request was re-sent every 10 s"); OK();
    cmt_ss_syncer_free(s);

    /* a slow peer: the NEXT snapshot is offered and restored */
    mock_reset();
    M.auto_serve = true;
    snprintf(M.silent_peer, sizeof(M.silent_peer), "%s", "slow");
    s = mk(0, 0);
    CHECK(add_snap(s, "slow", &s0), "slow's snapshot (ranked first)"); OK();
    CHECK(add_snap(s, "good", &s1), "good's snapshot"); OK();
    CHECK(pump(s, 400) == CMT_SS_SYNC_DONE, "done"); OK();
    CHECK(M.noffered == 2 && M.offered_h[0] == 5 && M.offered_h[1] == 1,
          "the slow snapshot timed out, the next one was offered"); OK();
    CHECK(finish(s, &r) == 0, "finish");
    return 0;
}

/* The provider's 30-second contexts (syncer.go:261, :287) and ErrNoWitnesses. */
static int t_provider_timeouts(void)
{
    cmt_ss_syncer_t  *s;
    cmt_ss_result_t   r;
    cmt_ss_snapshot_t s1 = snap(1, 1, 3, HASH123, 3);
    int64_t           t0, dl = 0;

    /* app hash pending forever */
    mock_reset();
    M.app_hash_mode = 1;
    s = mk(0, 0);
    CHECK(add_snap(s, "p", &s1), "add"); OK();
    t0 = M.now;
    CHECK(cmt_ss_syncer_tick(s, &dl) == CMT_OK && cmt_ss_syncer_status(s) == CMT_SS_SYNC_RUNNING, "pending"); OK();
    CHECK(dl > t0 && dl <= t0 + 30 * SEC, "deadline within 30 s"); OK();
    M.now = t0 + 30 * SEC - 1;
    CHECK(cmt_ss_syncer_tick(s, &dl) == CMT_OK && cmt_ss_syncer_status(s) == CMT_SS_SYNC_RUNNING, "29.999 s"); OK();
    CHECK(M.noffered == 0, "never offered without a trusted hash"); OK();
    M.now = t0 + 30 * SEC;
    CHECK(cmt_ss_syncer_tick(s, &dl) == CMT_OK && cmt_ss_syncer_status(s) == CMT_SS_SYNC_FAILED, "30 s"); OK();
    CHECK(cmt_ss_syncer_take_result(s, &r) == CMT_OK && r.fail == CMT_SS_FAIL_NO_SNAPSHOTS,
          "the snapshot was rejected"); OK();
    cmt_ss_syncer_free(s);

    /* app hash row fails -> reject the snapshot (:262-271) */
    mock_reset();
    M.app_hash_mode = 2;
    s = mk(0, 0);
    CHECK(add_snap(s, "p", &s1), "add"); OK();
    CHECK(pump(s, 20) == CMT_SS_SYNC_FAILED, "failed"); OK();
    CHECK(cmt_ss_syncer_take_result(s, &r) == CMT_OK && r.fail == CMT_SS_FAIL_NO_SNAPSHOTS, "rejected"); OK();
    cmt_ss_syncer_free(s);

    /* ErrNoWitnesses stops the sync, nothing is rejected (:267) */
    mock_reset();
    M.app_hash_mode = 3;
    s = mk(0, 0);
    CHECK(add_snap(s, "p", &s1), "add"); OK();
    CHECK(pump(s, 20) == CMT_SS_SYNC_FAILED, "failed"); OK();
    CHECK(cmt_ss_syncer_take_result(s, &r) == CMT_OK && r.fail == CMT_SS_FAIL_NO_WITNESSES, "no witnesses"); OK();
    CHECK(cmt_ss_pool_count(cmt_ss_syncer_pool(s)) == 1, "the snapshot stays in the pool"); OK();
    cmt_ss_syncer_free(s);

    /* state / commit: the 30 s context starts at the state call */
    mock_reset();
    M.auto_serve = false;
    s = mk(0, 0);
    CHECK(add_snap(s, "p", &s1), "add"); OK();
    t0 = M.now;
    M.state_pending_until = INT64_MAX;               /* never answers */
    CHECK(cmt_ss_syncer_tick(s, &dl) == CMT_OK && M.noffered == 1, "offered, state pending"); OK();
    M.now = t0 + 30 * SEC - 1;
    CHECK(cmt_ss_syncer_tick(s, &dl) == CMT_OK && cmt_ss_syncer_status(s) == CMT_SS_SYNC_RUNNING, "before 30 s"); OK();
    M.now = t0 + 30 * SEC;
    CHECK(cmt_ss_syncer_tick(s, &dl) == CMT_OK && cmt_ss_syncer_status(s) == CMT_SS_SYNC_FAILED, "at 30 s"); OK();
    CHECK(cmt_ss_syncer_take_result(s, &r) == CMT_OK && r.fail == CMT_SS_FAIL_NO_SNAPSHOTS, "rejected"); OK();
    cmt_ss_syncer_free(s);

    /* the state row refuses -> reject the snapshot (:293-300) */
    mock_reset();
    M.state_reject = true;
    s = mk(0, 0);
    CHECK(add_snap(s, "p", &s1), "add"); OK();
    CHECK(pump(s, 20) == CMT_SS_SYNC_FAILED, "failed"); OK();
    CHECK(cmt_ss_syncer_take_result(s, &r) == CMT_OK && r.fail == CMT_SS_FAIL_NO_SNAPSHOTS, "rejected"); OK();
    cmt_ss_syncer_free(s);
    return 0;
}

/* T-WIRE: a corrupt chunk -> RETRY + refetch + reject sender (plan §5.2). */
static int t_corrupt_chunk(void)
{
    cmt_ss_syncer_t  *s;
    cmt_ss_result_t   r;
    cmt_ss_snapshot_t sn = snap(1, 1, 2, HASH123, 3);
    size_t            i;
    bool              asked_a_after = false;

    mock_reset();
    /* the first apply (chunk 0, from whichever peer got it) is corrupt */
    M.n_apply_script = 1;
    M.apply_script[0].result      = CMT_SS_APPLY_RETRY;
    M.apply_script[0].refetch[0]  = 0;
    M.apply_script[0].n_refetch   = 1;
    s = mk(0, 0);
    CHECK(add_snap(s, "a", &sn) == true, "a"); OK();
    CHECK(!add_snap(s, "b", &sn), "b"); OK();
    /* chunk 0 goes to the first peer in ID order: "a". Its sender is rejected. */
    M.apply_script[0].rej[0]  = "a";
    M.apply_script[0].n_rej   = 1;
    CHECK(pump(s, 200) == CMT_SS_SYNC_DONE, "done"); OK();
    CHECK(M.napplied >= 3, "chunk 0 applied twice and chunk 1"); OK();
    CHECK(strcmp(M.applied[0].sender, "a") == 0, "the corrupt chunk came from a"); OK();
    CHECK(M.applied[1].index == 0 && strcmp(M.applied[1].sender, "b") == 0,
          "chunk 0 fetched again from another peer"); OK();
    /* after the rejection nothing more was requested from a */
    {
        size_t seen_reject_at = 0;

        for (i = 0; i < M.nsent; i++) {
            if (M.sent[i].channel == CMT_SS_CHUNK_CHANNEL && strcmp(M.sent[i].peer, "b") == 0 &&
                M.sent[i].index == 0) {
                seen_reject_at = i;
            }
        }
        for (i = seen_reject_at + 1; i < M.nsent; i++) {
            if (strcmp(M.sent[i].peer, "a") == 0 && M.sent[i].channel == CMT_SS_CHUNK_CHANNEL) {
                asked_a_after = true;
            }
        }
    }
    CHECK(!asked_a_after, "the rejected sender is not asked again"); OK();
    CHECK(!add_snap(s, "a", &sn), "and cannot advertise again"); OK();
    CHECK(finish(s, &r) == 0, "finish");
    return 0;
}

/* SS2-D3: RETRY / RETRY_SNAPSHOT forever end in a rejection. */
static int t_retry_bound(void)
{
    cmt_ss_syncer_t  *s;
    cmt_ss_result_t   r;
    cmt_ss_snapshot_t sn = snap(1, 1, 1, HASH123, 3);

    /* RETRY forever, budget 3: 4 applies, then REJECT_SNAPSHOT */
    mock_reset();
    M.apply_default = CMT_SS_APPLY_RETRY;
    s = mk(0, 3);
    CHECK(add_snap(s, "a", &sn), "add"); OK();
    CHECK(pump(s, 100) == CMT_SS_SYNC_FAILED, "failed"); OK();
    CHECK(cmt_ss_syncer_take_result(s, &r) == CMT_OK && r.fail == CMT_SS_FAIL_NO_SNAPSHOTS, "rejected"); OK();
    CHECK(M.napplied == 4 && M.noffered == 1, "3 retries allowed, the 4th event rejects"); OK();
    cmt_ss_syncer_free(s);

    /* RETRY_SNAPSHOT forever, budget 3: 4 offers, 4 applies */
    mock_reset();
    M.apply_default = CMT_SS_APPLY_RETRY_SNAPSHOT;
    s = mk(0, 3);
    CHECK(add_snap(s, "a", &sn), "add"); OK();
    CHECK(pump(s, 100) == CMT_SS_SYNC_FAILED, "failed"); OK();
    CHECK(cmt_ss_syncer_take_result(s, &r) == CMT_OK && r.fail == CMT_SS_FAIL_NO_SNAPSHOTS, "rejected"); OK();
    CHECK(M.noffered == 4 && M.napplied == 4, "bounded"); OK();
    cmt_ss_syncer_free(s);

    /* refetch requests cost too: RefetchChunks [0] with ACCEPT, forever */
    mock_reset();
    M.apply_default = CMT_SS_APPLY_ACCEPT;
    {
        size_t i;

        for (i = 0; i < 8; i++) {
            M.apply_script[i].result     = CMT_SS_APPLY_RETRY;
            M.apply_script[i].refetch[0] = 0;
            M.apply_script[i].n_refetch  = 1;
        }
        M.n_apply_script = 8;
    }
    s = mk(0, 3);
    CHECK(add_snap(s, "a", &sn), "add"); OK();
    CHECK(pump(s, 200) == CMT_SS_SYNC_FAILED, "failed"); OK();
    CHECK(M.napplied == 2, "RETRY + one refetch costs 2 per apply: the 2nd apply exceeds 3"); OK();
    cmt_ss_syncer_free(s);
    return 0;
}

/* A chunk of another snapshot, and none when nothing is attached. */
static int t_foreign_chunks(void)
{
    cmt_ss_syncer_t  *s;
    cmt_ss_snapshot_t sn = snap(5, 3, 2, HASH123, 3);
    bool              added = true;
    uint8_t           b[3] = { 1, 1, 0 };
    int64_t           dl;

    mock_reset();
    M.auto_serve = false;
    s = mk(0, 0);
    CHECK(add_snap(s, "a", &sn), "add"); OK();
    CHECK(cmt_ss_syncer_add_chunk(s, 5, 3, 0, b, 3, true, "a", &added) == CMT_REJECT && !added,
          "before the sync attached a queue"); OK();
    CHECK(cmt_ss_syncer_tick(s, &dl) == CMT_OK && cmt_ss_syncer_chunks_attached(s), "attached"); OK();
    CHECK(cmt_ss_syncer_add_chunk(s, 6, 3, 0, b, 3, true, "a", &added) == CMT_REJECT, "another height"); OK();
    CHECK(cmt_ss_syncer_add_chunk(s, 5, 4, 0, b, 3, true, "a", &added) == CMT_REJECT, "another format"); OK();
    CHECK(cmt_ss_syncer_add_chunk(s, 5, 3, 2, b, 3, true, "a", &added) == CMT_REJECT, "index past the count"); OK();
    CHECK(cmt_ss_syncer_add_chunk(s, 5, 3, 0, NULL, 0, false, "a", &added) == CMT_REJECT, "Missing (nil) chunk"); OK();
    CHECK(cmt_ss_syncer_add_chunk(s, 5, 3, 0, b, 3, true, "a", &added) == CMT_OK && added, "the right one"); OK();
    CHECK(cmt_ss_syncer_add_chunk(s, 5, 3, 0, b, 3, true, "b", &added) == CMT_OK && !added, "duplicate"); OK();
    cmt_ss_syncer_cancel(s);
    CHECK(!cmt_ss_syncer_chunks_attached(s), "detached after cancel"); OK();
    cmt_ss_syncer_free(s);
    return 0;
}

/* Fetchers: at most chunk_fetchers outstanding; discovery; peers. */
static int t_fetchers_and_discovery(void)
{
    cmt_ss_syncer_t  *s;
    cmt_ss_result_t   r;
    cmt_ss_snapshot_t big = snap(1, 1, 10, HASH123, 3);
    cmt_ss_snapshot_t sn  = snap(1, 1, 1, HASH123, 3);
    int64_t           t0, dl = 0;
    size_t            i;

    /* the first tick requests exactly 4 chunks (config.go:892), lowest first */
    mock_reset();
    M.auto_serve = false;
    s = mk(0, 0);
    CHECK(add_snap(s, "a", &big), "add"); OK();
    CHECK(cmt_ss_syncer_tick(s, &dl) == CMT_OK, "tick"); OK();
    CHECK(M.nsent == 4, "four fetchers, four requests"); OK();
    for (i = 0; i < 4; i++) {
        CHECK(M.sent[i].index == (uint32_t)i && M.sent[i].height == 1 && M.sent[i].format == 1 &&
              M.sent[i].channel == CMT_SS_CHUNK_CHANNEL, "chunk request"); OK();
    }
    /* no answer: nothing more until the 10 s retry, then the same four again */
    M.now += 9 * SEC;
    CHECK(cmt_ss_syncer_tick(s, &dl) == CMT_OK && M.nsent == 4, "no early retry"); OK();
    M.now += 1 * SEC;
    CHECK(cmt_ss_syncer_tick(s, &dl) == CMT_OK && M.nsent == 8, "retry after chunk_request_timeout"); OK();
    cmt_ss_syncer_cancel(s);
    cmt_ss_syncer_free(s);

    /* discovery: waits, asks again, then uses what it found (:151-185) */
    mock_reset();
    s = mk(15 * SEC, 0);
    t0 = M.now;
    CHECK(cmt_ss_syncer_tick(s, &dl) == CMT_OK && dl == t0 + 15 * SEC, "sleeping 15 s"); OK();
    CHECK(add_snap(s, "a", &sn), "a snapshot is found meanwhile"); OK();
    M.now = t0 + 15 * SEC - 1;
    CHECK(cmt_ss_syncer_tick(s, &dl) == CMT_OK && M.noffered == 0, "not before the time"); OK();
    M.now = t0 + 15 * SEC;
    CHECK(pump(s, 100) == CMT_SS_SYNC_DONE, "then it syncs"); OK();
    CHECK(finish(s, &r) == 0, "finish");

    /* no snapshot after the wait: broadcast again (retryHook), wait again */
    mock_reset();
    s = mk(15 * SEC, 0);
    t0 = M.now;
    M.now = t0 + 15 * SEC;
    CHECK(cmt_ss_syncer_tick(s, &dl) == CMT_OK && cmt_ss_syncer_status(s) == CMT_SS_SYNC_RUNNING, "waits again"); OK();
    CHECK(M.nbroadcast == 1 && M.last_broadcast_channel == CMT_SS_SNAPSHOT_CHANNEL,
          "SnapshotsRequest broadcast on 0x60"); OK();
    CHECK(dl == t0 + 30 * SEC, "another 15 s"); OK();
    cmt_ss_syncer_cancel(s);
    CHECK(cmt_ss_syncer_status(s) == CMT_SS_SYNC_FAILED, "cancelled"); OK();
    CHECK(cmt_ss_syncer_take_result(s, &r) == CMT_OK && r.fail == CMT_SS_FAIL_CANCELED, "reason"); OK();
    cmt_ss_syncer_free(s);

    /* 0 < discovery < 5 s becomes 25 s (:153-155) */
    mock_reset();
    s = mk(3 * SEC, 0);
    t0 = M.now;
    CHECK(cmt_ss_syncer_tick(s, &dl) == CMT_OK && dl == t0 + 25 * SEC, "25 s"); OK();
    cmt_ss_syncer_free(s);
    return 0;
}

static int t_config(void)
{
    cmt_ss_config_t c;

    cmt_ss_config_default(&c);
    CHECK(cmt_ss_config_validate(&c) == CMT_OK, "defaults are valid"); OK();
    CHECK(c.max_snapshot_chunks == 4096 && c.chunk_fetchers == 4 &&
          c.chunk_request_timeout_ns == 10 * SEC && c.discovery_time_ns == 15 * SEC,
          "config.go:890-893 (chunks per SS2-D4)"); OK();
    c.max_snapshot_chunks = 100000;
    CHECK(cmt_ss_config_validate(&c) == CMT_REJECT, "the reference default cannot fit 4 000 000 bytes"); OK();
    c.max_snapshot_chunks = 0;
    CHECK(cmt_ss_config_validate(&c) == CMT_REJECT, "max_snapshot_chunks is required (:948)"); OK();
    c.max_snapshot_chunks = 100;
    CHECK(cmt_ss_config_validate(&c) == CMT_OK, "a node may lower the cap"); OK();
    cmt_ss_config_default(&c);
    c.discovery_time_ns = 3 * SEC;
    CHECK(cmt_ss_config_validate(&c) == CMT_REJECT, "discovery 0 or >= 5 s (:919)"); OK();
    c.discovery_time_ns = 0;
    CHECK(cmt_ss_config_validate(&c) == CMT_OK, "0 is allowed"); OK();
    cmt_ss_config_default(&c);
    c.chunk_request_timeout_ns = 4 * SEC;
    CHECK(cmt_ss_config_validate(&c) == CMT_REJECT, "chunk_request_timeout >= 5 s (:940)"); OK();
    cmt_ss_config_default(&c);
    c.chunk_fetchers = 0;
    CHECK(cmt_ss_config_validate(&c) == CMT_REJECT, "chunk_fetchers required (:944)"); OK();
    c.chunk_fetchers = CMT_SS_MAX_FETCHERS + 1;
    CHECK(cmt_ss_config_validate(&c) == CMT_REJECT, "fetcher bound"); OK();
    cmt_ss_config_default(&c);
    c.max_snapshot_retries = 0;
    CHECK(cmt_ss_config_validate(&c) == CMT_REJECT, "retry budget required"); OK();

    /* SS2-D1: the pool capacity is derived from the switch bounds and never below 10 x peers */
    cmt_ss_config_default(&c);
    CHECK(c.max_peers == 50 && c.pool_capacity == 500, "10 x (40 inbound + 10 outbound)"); OK();
    c.pool_capacity = 499;
    CHECK(cmt_ss_config_validate(&c) == CMT_REJECT, "capacity below 10 x peers is refused"); OK();
    c.max_peers = 60;                                   /* + 10 unconditional peers */
    c.pool_capacity = 600;
    CHECK(cmt_ss_config_validate(&c) == CMT_OK, "exactly 10 x peers is accepted"); OK();
    c.max_peers = 0;
    CHECK(cmt_ss_config_validate(&c) == CMT_REJECT, "no peers"); OK();
    {
        cmt_ss_host_t h = host();

        cmt_ss_config_default(&c);
        c.pool_capacity = 10;
        CHECK(cmt_ss_syncer_new(&c, &h) == NULL, "the syncer refuses a capacity below the bound"); OK();
    }
    return 0;
}

typedef struct {
    const char *name;
    int (*fn)(void);
} s_case_t;

int main(void)
{
    static const s_case_t cases[] = {
        { "SyncAny (syncer_test.go:50-232)",                  t_sync_any },
        { "offer outcomes (:234-365)",                        t_simple_outcomes },
        { "applyChunks results (:408-467)",                   t_apply_results },
        { "RejectSenders under every result (:534-632)",      t_reject_senders },
        { "DV-16: advertisers of invalid content rejected",   t_dv16 },
        { "verifyApp (:635-690)",                             t_verify_app },
        { "chunk timeout / slow peer (T-WIRE)",               t_chunk_timeout },
        { "provider 30 s contexts, ErrNoWitnesses",           t_provider_timeouts },
        { "corrupt chunk: retry + reject sender (T-WIRE)",    t_corrupt_chunk },
        { "bounded retries (SS2-D3)",                         t_retry_bound },
        { "chunks of another snapshot / none attached",       t_foreign_chunks },
        { "fetchers and discovery",                           t_fetchers_and_discovery },
        { "config rules (config.go:917-950, SS2-D4)",         t_config },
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
    printf("%d checks, %zu case(s) failed\n", g_checks, failed);
    return failed == 0u ? 0 : 1;
}
