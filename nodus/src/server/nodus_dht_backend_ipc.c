/**
 * Nodus — DHT backend, IPC implementation (split S5b)
 *
 * The DHT is the separate `nodus-storage` process (decision
 * docs/plans/decisions/2026-10-01-nodus-component-split.md items 7, 16, 17,
 * 19, 29, 31, 32); this server reaches it over the Unix socket
 * <data_path>/storage.sock. Frame formats and the storage side:
 * dht/nodus_dht_ipc.h, dht/nodus_dht_ipc.c.
 *
 * Its own nodus_tcp_t (never the client or the inter-node pool), polled
 * with a 0 ms wait from `tick`, i.e. once per server loop pass; while it
 * has connections on its pending-read list (`read_pending`) the server's
 * own polls wait 0 ms too.
 *
 *  - Origin connections (item 19): a session's first DHT frame dials one
 *    connection and sends the ds_origin preface (kind, slot, the session's
 *    generation, this backend's boot id, the session's identity and a 4002
 *    peer's address); every later DHT frame of that session goes down the same
 *    connection, unchanged, and every frame the storage process writes on it
 *    goes to the session through core's send_to_origin (generation-checked,
 *    item 29). Session open and close travel on this connection ONLY:
 *    `session_opened` sends nothing — it records the generation and closes a
 *    connection left from the slot's previous session; `session_closed` closes
 *    the connection (its EOF is the storage side's "session closed").
 *  - Decision 31: with no CONFIRMED control connection (storage not
 *    reachable, or it has not answered on a new one yet — F6), past its
 *    kind's cap (NODUS_DHT_IPC_MAX_CLIENT_ORIGINS /
 *    NODUS_DHT_IPC_MAX_INTER_ORIGINS), or with the session's queue at
 *    NODUS_DHT_IPC_QUEUE_MAX, a client DHT request is answered AT ONCE with
 *    NODUS_ERR_UNAVAILABLE / NODUS_DHT_NO_STORAGE_MSG and nothing is
 *    dialled or queued. A 4002 DHT frame in the same state is dropped (a
 *    rate-limited WARN): its sender has a time-out.
 *  - Decision 32: when the storage process closes an origin connection (or
 *    goes away), core ends that session (close_origin) — never a silent
 *    re-dial.
 *  - The control connection: dialled on the first tick, re-dialled with a
 *    bounded backoff; it counts as up (CONFIRMED) only when the storage's
 *    first frame has arrived on it; the backoff is reset only then, and one
 *    that closes before that is a failed dial (F6). It answers the storage
 *    process's questions about the chain (status, role list, chain names),
 *    receives the routing snapshot (item 17) that `routing_snapshot` answers
 *    from — the last one received, kept while storage is away — and tells how
 *    much of the answers has left for each client (ds_ack, L25). Never closed
 *    for a bound.
 *
 * Clock: nodus_time_mono_ms only schedules this node's own dialling; nothing
 * here is a consensus input.
 *
 * @file nodus_dht_backend_ipc.c
 */

#include "server/nodus_dht_backend.h"
#include "dht/nodus_dht_ipc.h"
#include "witness/nodus_witness_ipc.h"     /* role-list answer bound */
#include "transport/nodus_tcp.h"
#include "protocol/nodus_tier2.h"
#include "crypto/nodus_sign.h"            /* nodus_random */
#include "crypto/utils/qgp_log.h"

#include <stdlib.h>
#include <string.h>

#define LOG_TAG "DHT_IPC"

#define OB_DIAL_BACKOFF_MIN   250     /* control re-dial, first wait (ms) */
#define OB_DIAL_BACKOFF_MAX   5000    /* control re-dial, longest wait (ms) */
#define OB_DROP_LOG_MS        10000   /* rate of the "dropped" WARNs */

/* by_ipc values other than an origin (kind * NODUS_TCP_MAX_CONNS + slot) */
#define OB_FREE   (-1)
#define OB_CTL    (-2)

typedef struct {
    nodus_tcp_conn_t *ipc;      /* the origin connection, or NULL */
    uint64_t          gen;      /* the session's generation (0 = none) */
    /* Of the frames that came back on `ipc` (client sessions): the bytes
     * handed to the session, and those the storage process was told are gone. */
    uint64_t          given;
    uint64_t          acked;
} ob_origin_t;

typedef struct {
    nodus_dht_backend_t     base;          /* first member: ops */
    nodus_tcp_t             tcp;
    char                    path[NODUS_TCP_UNIX_PATH_MAX];
    nodus_dht_ipc_core_t    core;
    uint8_t                 boot[NODUS_DHT_IPC_BOOT_LEN];

    ob_origin_t             client[NODUS_MAX_SESSIONS];
    ob_origin_t             inter[NODUS_MAX_INTER_SESSIONS];
    /* Indexed by the IPC connection's slot (this backend's pool). */
    int                     by_ipc[NODUS_TCP_MAX_CONNS];
    /* Open origin connections and their caps, per kind (lowered only by the
     * test hook nodus_dht_backend_ipc_test_set_caps). */
    int                     n_origins[2];
    int                     cap[2];
    bool                    cap_logged[2];
    /* A disconnect this backend started: its on_disconnect must not end
     * the session (decision 32 is for closes storage made). */
    bool                    closing;

    nodus_tcp_conn_t       *ctl;
    /* F6: the control connection counts as up only once a frame from
     * storage has arrived on it (storage answers a new control connection
     * with its routing snapshot). Until then no origin is dialled (client
     * requests get the decision-31 error) and the backoff is not reset; a
     * control connection that closes before confirming is a failed dial. */
    bool                    ctl_confirmed;
    uint64_t                ctl_next_dial_ms;
    uint64_t                ctl_backoff_ms;
    bool                    ctl_down_logged;
    /* Control frames core could not hand to the transport. */
    uint64_t                ctl_lost;
    uint64_t                ctl_lost_logged_ms;

    /* Routing snapshot (item 17): the last one storage pushed. */
    nodus_dht_peer_addr_t  *rt;
    int                     rt_n;
    bool                    rt_logged;   /* since this control connection */
    /* Decode scratch for control frames (allocated once). */
    nodus_dht_peer_addr_t  *rt_scratch;
    nodus_dht_ipc_msg_t    *msg_scratch;

    uint64_t                drop_logged_ms;
    uint64_t                drops;
} ipc_be_t;

static ipc_be_t *ipc_be(nodus_dht_backend_t *b) {
    return (ipc_be_t *)b;
}

static size_t ob_queued(const nodus_tcp_conn_t *c) {
    return (c->wlen - c->wpos) + c->pending_bytes;
}

static ob_origin_t *ob_origin(ipc_be_t *ib, nodus_dht_origin_kind_t kind,
                              int slot) {
    if (slot < 0) return NULL;
    if (kind == NODUS_DHT_ORIGIN_CLIENT)
        return slot < NODUS_MAX_SESSIONS ? &ib->client[slot] : NULL;
    return slot < NODUS_MAX_INTER_SESSIONS ? &ib->inter[slot] : NULL;
}

/* A dropped 4002 frame, logged at most every OB_DROP_LOG_MS. */
static void ob_drop(ipc_be_t *ib) {
    ib->drops++;
    uint64_t now = nodus_time_mono_ms();
    if (now - ib->drop_logged_ms < OB_DROP_LOG_MS) return;
    ib->drop_logged_ms = now;
    QGP_LOG_WARN(LOG_TAG, "4002 DHT frame dropped — nodus-storage %s (%llu "
                 "dropped so far)", ib->ctl ? "is not taking it"
                                            : "is not reachable",
                 (unsigned long long)ib->drops);
}

/* ── Origin connections ──────────────────────────────────────────── */

/* Close an origin connection this backend decided to close. */
static void ob_close(ipc_be_t *ib, ob_origin_t *o) {
    if (!o->ipc) return;
    ib->closing = true;
    /* ob_on_disconnect clears o->ipc. */
    nodus_tcp_disconnect(&ib->tcp, o->ipc);
    ib->closing = false;
}

/* The origin connection of (kind, slot), dialling it (and sending the
 * preface) on the session's first DHT frame. NULL: storage cannot be
 * reached (no control connection — no dial is attempted), the cap is
 * reached, or the dial / preface failed. */
static nodus_tcp_conn_t *ob_origin_conn(ipc_be_t *ib,
                                        nodus_dht_origin_kind_t kind, int slot,
                                        const nodus_key_t *fp, const char *ip) {
    ob_origin_t *o = ob_origin(ib, kind, slot);
    if (!o) return NULL;
    if (o->ipc) return o->ipc;
    /* The control connection's backoff is the one re-dial driver: a
     * stopped storage costs no connect attempt per request. F6: and only a
     * CONFIRMED control connection counts (storage has answered on it). */
    if (!ib->ctl || !ib->ctl_confirmed || o->gen == 0) return NULL;
    int k = kind == NODUS_DHT_ORIGIN_CLIENT ? 0 : 1;
    if (ib->n_origins[k] >= ib->cap[k]) {
        if (!ib->cap_logged[k]) {
            QGP_LOG_WARN(LOG_TAG, "%d %s sessions already hold a storage "
                         "connection (the cap) — further %s", ib->cap[k],
                         k == 0 ? "client" : "4002",
                         k == 0 ? "client DHT requests are answered \""
                                  NODUS_DHT_NO_STORAGE_MSG "\""
                                : "4002 DHT frames are dropped");
            ib->cap_logged[k] = true;
        }
        return NULL;
    }

    nodus_dht_ipc_preface_t pf;
    uint8_t buf[NODUS_DHT_IPC_FRAME_MAX];
    memset(&pf, 0, sizeof(pf));
    pf.origin.kind = kind;
    pf.origin.slot = slot;
    pf.origin.gen = o->gen;
    memcpy(pf.boot, ib->boot, NODUS_DHT_IPC_BOOT_LEN);
    if (fp) pf.fp = *fp;
    snprintf(pf.ip, sizeof(pf.ip), "%s", ip ? ip : "");
    size_t n = nodus_dht_ipc_encode_origin(&pf, buf, sizeof(buf));

    nodus_tcp_conn_t *c = n ? nodus_tcp_unix_connect(&ib->tcp, ib->path,
                                                     NODUS_TCP_UNIX_UID_SELF)
                            : NULL;
    if (!c) return NULL;
    if (nodus_tcp_send(c, buf, n) != 0) {
        ib->closing = true;
        nodus_tcp_disconnect(&ib->tcp, c);
        ib->closing = false;
        return NULL;
    }
    o->ipc = c;
    o->given = 0;
    o->acked = 0;
    ib->by_ipc[c->slot] = (int)kind * NODUS_TCP_MAX_CONNS + slot;
    ib->n_origins[k]++;
    return c;
}

/* Decision 31: the client's DHT request, answered at once. */
static void ob_no_storage(ipc_be_t *ib, nodus_dht_origin_t origin,
                          uint32_t txn_id) {
    uint8_t buf[256];
    size_t rlen = 0;
    if (nodus_t2_error(txn_id, NODUS_ERR_UNAVAILABLE, NODUS_DHT_NO_STORAGE_MSG,
                       buf, sizeof(buf), &rlen) == 0)
        ib->core.send_to_origin(ib->core.ctx, origin, buf, rlen);
}

/* A send fault on an origin connection (allocation, peer gone): the
 * connection is useless, and with it the session's open requests — end the
 * session (decision 32). */
static void ob_fault(ipc_be_t *ib, nodus_dht_origin_t origin) {
    ob_origin_t *o = ob_origin(ib, origin.kind, origin.slot);
    if (!o) return;
    QGP_LOG_WARN(LOG_TAG, "send to nodus-storage failed for %s slot=%d — "
                 "ending that session (decision 32)",
                 origin.kind == NODUS_DHT_ORIGIN_CLIENT ? "client" : "4002",
                 origin.slot);
    ob_close(ib, o);
    ib->core.close_origin(ib->core.ctx, origin);
}

/* Forward one frame of (kind, slot). @return 0 forwarded; -1 not (the
 * caller answers / drops); -2 the session was ended. */
static int ob_forward(ipc_be_t *ib, nodus_dht_origin_kind_t kind, int slot,
                      const nodus_key_t *fp, const char *ip,
                      const uint8_t *payload, size_t len) {
    ob_origin_t *o = ob_origin(ib, kind, slot);
    if (!o) return -1;
    nodus_tcp_conn_t *c = ob_origin_conn(ib, kind, slot, fp, ip);
    if (!c) return -1;
    /* Per-origin bound (NODUS_DHT_IPC_QUEUE_MAX): storage is not taking
     * this session's frames as fast as they come. Refuse this one; the
     * connection and what it already carries stay. */
    if (ob_queued(c) >= NODUS_DHT_IPC_QUEUE_MAX) return -1;
    if (nodus_tcp_send(c, payload, len) != 0) {
        nodus_dht_origin_t origin = { kind, slot, o->gen };
        ob_fault(ib, origin);
        return -2;
    }
    return 0;
}

/* ── Control connection ──────────────────────────────────────────── */

static void ob_ctl_tick(ipc_be_t *ib, uint64_t now) {
    if (ib->ctl) return;
    if (now < ib->ctl_next_dial_ms) return;
    nodus_tcp_conn_t *c = nodus_tcp_unix_connect(&ib->tcp, ib->path,
                                                 NODUS_TCP_UNIX_UID_SELF);
    if (!c) {
        if (!ib->ctl_down_logged) {
            QGP_LOG_WARN(LOG_TAG, "nodus-storage is not reachable at %s — "
                         "client DHT requests are answered \""
                         NODUS_DHT_NO_STORAGE_MSG "\" until it is", ib->path);
            ib->ctl_down_logged = true;
        }
        ib->ctl_next_dial_ms = now + ib->ctl_backoff_ms;
        ib->ctl_backoff_ms *= 2;
        if (ib->ctl_backoff_ms > OB_DIAL_BACKOFF_MAX)
            ib->ctl_backoff_ms = OB_DIAL_BACKOFF_MAX;
        return;
    }
    uint8_t buf[64];
    size_t n = nodus_dht_ipc_encode_ctl(ib->boot, buf, sizeof(buf));
    if (n == 0 || nodus_tcp_send(c, buf, n) != 0) {
        ib->closing = true;
        nodus_tcp_disconnect(&ib->tcp, c);
        ib->closing = false;
        ib->ctl_next_dial_ms = now + ib->ctl_backoff_ms;
        return;
    }
    ib->ctl = c;
    ib->ctl_confirmed = false;
    ib->by_ipc[c->slot] = OB_CTL;
    ib->rt_logged = false;
    /* What was told on the last one may be lost: it is told again. The
     * backoff is NOT reset here (F6): a socket that accepts and closes at
     * once must not be re-dialled at the minimum delay forever. */
    for (int i = 0; i < NODUS_MAX_SESSIONS; i++) ib->client[i].acked = 0;
}

/* F6: the first frame from storage on a new control connection. */
static void ob_ctl_confirm(ipc_be_t *ib) {
    if (ib->ctl_confirmed) return;
    ib->ctl_confirmed = true;
    ib->ctl_backoff_ms = OB_DIAL_BACKOFF_MIN;
    ib->ctl_down_logged = false;
    QGP_LOG_INFO(LOG_TAG, "control connection to nodus-storage up (%s)",
                 ib->path);
}

/* A control frame the transport refused, or reported lost, is never silent. */
static void ob_ctl_lost(ipc_be_t *ib) {
    ib->ctl_lost++;
    uint64_t now = nodus_time_mono_ms();
    if (now - ib->ctl_lost_logged_ms < OB_DROP_LOG_MS) return;
    ib->ctl_lost_logged_ms = now;
    QGP_LOG_WARN(LOG_TAG, "a control frame for nodus-storage could not be sent "
                 "(%llu lost so far)", (unsigned long long)ib->ctl_lost);
}

/* @return 0 handed to the transport, -1 not. */
static int ob_ctl_send(ipc_be_t *ib, const uint8_t *p, size_t n) {
    if (!ib->ctl) return -1;
    if (n > 0 && ob_queued(ib->ctl) < NODUS_DHT_IPC_CTL_QUEUE_MAX &&
        nodus_tcp_send(ib->ctl, p, n) == 0)
        return 0;
    ob_ctl_lost(ib);
    return -1;
}

/* How much of the answers each client has taken since (L25). A client that
 * reads nothing makes no frame here: only progress is told. */
static void ob_ack_tick(ipc_be_t *ib) {
    if (!ib->ctl || !ib->ctl_confirmed) return;
    for (int i = 0; i < NODUS_MAX_SESSIONS; i++) {
        ob_origin_t *o = &ib->client[i];
        if (!o->ipc || o->acked == o->given) continue;
        nodus_dht_origin_t origin = { NODUS_DHT_ORIGIN_CLIENT, i, o->gen };
        /* The connection may hold other bytes too: then too little is told,
         * never too much. */
        uint64_t held = ib->core.unsent(ib->core.ctx, origin);
        uint64_t gone = held < o->given ? o->given - held : 0;
        if (gone <= o->acked) continue;
        uint8_t buf[NODUS_DHT_IPC_FRAME_MAX];
        size_t n = nodus_dht_ipc_encode_ack(i, o->gen, gone, buf, sizeof(buf));
        if (ob_ctl_send(ib, buf, n) != 0) return;   /* again next pass */
        o->acked = gone;
    }
}

/* ── Transport callbacks ─────────────────────────────────────────── */

/* The IPC transport could neither buffer nor queue a frame (its pending FIFO
 * is full) and the frame is LOST although the send reported 0. Neither kind of
 * connection gets there by construction: both are refused at 4 MiB queued,
 * below the write buffer's one-frame ceiling. Logged if one ever does; a lost
 * acknowledgement is told again. */
static void ob_on_pending_full(nodus_tcp_conn_t *conn, const uint8_t *payload,
                               size_t len, void *ctx) {
    ipc_be_t *ib = (ipc_be_t *)ctx;
    (void)payload;
    if (!ib || !conn) return;
    if (conn != ib->ctl) {
        QGP_LOG_WARN(LOG_TAG, "a frame for nodus-storage on an origin "
                     "connection was lost (transport queue full, len=%zu)",
                     len);
        return;
    }
    for (int i = 0; i < NODUS_MAX_SESSIONS; i++) ib->client[i].acked = 0;
    ob_ctl_lost(ib);
}

static void ob_answer_status(ipc_be_t *ib) {
    nodus_dht_ipc_msg_t *a = ib->msg_scratch;
    uint8_t buf[NODUS_DHT_IPC_FRAME_MAX];
    memset(a, 0, sizeof(*a));
    if (ib->core.status)
        a->chain_open = ib->core.status(ib->core.ctx, a->chain_id, &a->height,
                                        &a->chain_here);
    size_t n = nodus_dht_ipc_encode_status(a, buf, sizeof(buf));
    (void)ob_ctl_send(ib, buf, n);
}

static void ob_answer_roles(ipc_be_t *ib) {
    nodus_inter_role_list_t list = {0};
    int rc = ib->core.roles ? ib->core.roles(ib->core.ctx, &list) : -1;
    bool ok = rc == 1 && list.validator_count <= DNAC_MAX_VALIDATORS &&
              list.storage_count <= DNA_V2_STORAGE_SET_CAP;
    if (!ok)
        QGP_LOG_ERROR(LOG_TAG, "%s", "ds_roles chain backend read failed or "
                      "list exceeds bound");
    uint8_t buf[NODUS_WITNESS_IPC_ROLES_FRAME_MAX];
    size_t n = nodus_dht_ipc_encode_roles(&list, ok, buf, sizeof(buf));
    (void)ob_ctl_send(ib, buf, n);
}

static void ob_send_name(ipc_be_t *ib, uint64_t ask, kad_name_t name) {
    uint8_t buf[NODUS_DHT_IPC_FRAME_MAX];
    size_t n = nodus_dht_ipc_encode_name(ask, name, buf, sizeof(buf));
    (void)ob_ctl_send(ib, buf, n);
}

static void ob_on_ctl_frame(ipc_be_t *ib, const uint8_t *payload, size_t len) {
    nodus_dht_ipc_msg_t *msg = ib->msg_scratch;
    nodus_dht_peer_addr_t *rt = ib->rt_scratch;
    if (nodus_dht_ipc_decode(payload, len, msg, rt,
                             NODUS_DHT_IPC_ROUTING_MAX) != 0) {
        QGP_LOG_WARN(LOG_TAG, "malformed control frame from nodus-storage "
                     "(len=%zu) — dropped", len);
    } else if (msg->type == NODUS_DHT_IPC_MSG_STATUS && !msg->answer) {
        ob_answer_status(ib);
    } else if (msg->type == NODUS_DHT_IPC_MSG_ROLES && !msg->answer) {
        ob_answer_roles(ib);
    } else if (msg->type == NODUS_DHT_IPC_MSG_NAME && !msg->answer) {
        uint64_t ask = msg->ask;
        nodus_key_t fp = msg->fp;
        if (!ib->core.ask_name ||
            ib->core.ask_name(ib->core.ctx, &fp, ask) != 0)
            ob_send_name(ib, ask, KAD_NAME_UNREADABLE);
    } else if (msg->type == NODUS_DHT_IPC_MSG_ROUTING) {
        /* Logged on the first snapshot of a control connection and when
         * the count changes — the harness's evidence that the routing table
         * of nodus-storage came to core (stagef splits / mixeds bring-up). */
        if (!ib->rt_logged || msg->routing_count != ib->rt_n)
            QGP_LOG_INFO(LOG_TAG, "routing snapshot from nodus-storage: %d "
                         "peer(s)", msg->routing_count);
        ib->rt_logged = true;
        memcpy(ib->rt, rt, (size_t)msg->routing_count * sizeof(*rt));
        ib->rt_n = msg->routing_count;
    } else {
        QGP_LOG_WARN(LOG_TAG, "control frame of a kind nodus-storage does not "
                     "send (type=%d) — dropped", (int)msg->type);
    }
}

static void ob_on_frame(nodus_tcp_conn_t *conn, const uint8_t *payload,
                        size_t len, void *ctx) {
    ipc_be_t *ib = (ipc_be_t *)ctx;
    if (conn->slot < 0 || conn->slot >= NODUS_TCP_MAX_CONNS) return;
    int idx = ib->by_ipc[conn->slot];
    if (idx == OB_CTL && conn == ib->ctl) {
        ob_ctl_confirm(ib);
        ob_on_ctl_frame(ib, payload, len);
        return;
    }
    if (idx < 0) return;
    nodus_dht_origin_kind_t kind = (nodus_dht_origin_kind_t)(idx / NODUS_TCP_MAX_CONNS);
    int slot = idx % NODUS_TCP_MAX_CONNS;
    ob_origin_t *o = ob_origin(ib, kind, slot);
    if (!o || o->ipc != conn) return;
    if (nodus_dht_ipc_is_control(payload, len)) {
        /* Not storage's to ask here: the connection is closed and, as for any
         * close not made by this backend, its session ended. */
        nodus_tcp_disconnect(&ib->tcp, conn);
        return;
    }
    /* An answer for the session — to it unchanged, only while it is the
     * session of this generation (core's send_to_origin checks). */
    nodus_dht_origin_t origin = { kind, slot, o->gen };
    o->given += len;
    ib->core.send_to_origin(ib->core.ctx, origin, payload, len);
}

static void ob_on_disconnect(nodus_tcp_conn_t *conn, void *ctx) {
    ipc_be_t *ib = (ipc_be_t *)ctx;
    if (conn->slot < 0 || conn->slot >= NODUS_TCP_MAX_CONNS) return;
    int idx = ib->by_ipc[conn->slot];
    ib->by_ipc[conn->slot] = OB_FREE;

    if (idx == OB_CTL && conn == ib->ctl) {
        bool was_confirmed = ib->ctl_confirmed;
        ib->ctl = NULL;
        ib->ctl_confirmed = false;
        ib->ctl_next_dial_ms = nodus_time_mono_ms() + ib->ctl_backoff_ms;
        if (!was_confirmed) {
            /* F6: closed before storage ever answered — a failed dial. */
            ib->ctl_backoff_ms *= 2;
            if (ib->ctl_backoff_ms > OB_DIAL_BACKOFF_MAX)
                ib->ctl_backoff_ms = OB_DIAL_BACKOFF_MAX;
            if (!ib->ctl_down_logged) {
                QGP_LOG_WARN(LOG_TAG, "the control connection to %s closed "
                             "before nodus-storage answered — client DHT "
                             "requests are answered \"" NODUS_DHT_NO_STORAGE_MSG
                             "\" until it does", ib->path);
                ib->ctl_down_logged = true;
            }
            return;
        }
        QGP_LOG_WARN(LOG_TAG, "control connection to nodus-storage lost (%s) "
                     "— client DHT requests are answered \""
                     NODUS_DHT_NO_STORAGE_MSG "\" until it is back", ib->path);
        return;
    }
    if (idx < 0) return;
    nodus_dht_origin_kind_t kind = (nodus_dht_origin_kind_t)(idx / NODUS_TCP_MAX_CONNS);
    int slot = idx % NODUS_TCP_MAX_CONNS;
    ob_origin_t *o = ob_origin(ib, kind, slot);
    if (!o || o->ipc != conn) return;
    o->ipc = NULL;
    int k = kind == NODUS_DHT_ORIGIN_CLIENT ? 0 : 1;
    ib->n_origins[k]--;
    if (ib->n_origins[k] < ib->cap[k])
        ib->cap_logged[k] = false;
    if (!ib->closing) {
        /* Decision 32: storage closed it (or went away) — its open requests
         * are gone; the session is ended, not re-dialled. */
        nodus_dht_origin_t origin = { kind, slot, o->gen };
        QGP_LOG_WARN(LOG_TAG, "nodus-storage closed the %s session slot=%d "
                     "gen=%llu — ending that session (decision 32)",
                     kind == NODUS_DHT_ORIGIN_CLIENT ? "client" : "4002",
                     slot, (unsigned long long)o->gen);
        ib->core.close_origin(ib->core.ctx, origin);
    }
}

/* ── Ops ─────────────────────────────────────────────────────────── */

static void ipcd_client_frame(nodus_dht_backend_t *b, int slot,
                              const nodus_key_t *client_fp,
                              const uint8_t *payload, size_t len,
                              uint32_t txn_id) {
    ipc_be_t *ib = ipc_be(b);
    ob_origin_t *o = ob_origin(ib, NODUS_DHT_ORIGIN_CLIENT, slot);
    if (!o) return;
    nodus_dht_origin_t origin = { NODUS_DHT_ORIGIN_CLIENT, slot, o->gen };
    if (ob_forward(ib, NODUS_DHT_ORIGIN_CLIENT, slot, client_fp, NULL, payload,
                   len) == -1)
        ob_no_storage(ib, origin, txn_id);
}

static void ipcd_inter_frame(nodus_dht_backend_t *b, int slot,
                             const nodus_key_t *peer_fp, const char *peer_ip,
                             const uint8_t *payload, size_t len) {
    ipc_be_t *ib = ipc_be(b);
    if (ob_forward(ib, NODUS_DHT_ORIGIN_INTER, slot, peer_fp, peer_ip, payload,
                   len) == -1)
        ob_drop(ib);
}

static void ipcd_session_opened(nodus_dht_backend_t *b,
                                nodus_dht_origin_t origin) {
    ipc_be_t *ib = ipc_be(b);
    ob_origin_t *o = ob_origin(ib, origin.kind, origin.slot);
    if (!o) return;
    /* A connection left from this slot's previous session is not this
     * session's (its EOF tells storage that session ended). Nothing is
     * sent: the preface of this session's first DHT frame opens it. */
    ob_close(ib, o);
    o->gen = origin.gen;
}

static void ipcd_session_closed(nodus_dht_backend_t *b,
                                nodus_dht_origin_t origin) {
    ipc_be_t *ib = ipc_be(b);
    ob_origin_t *o = ob_origin(ib, origin.kind, origin.slot);
    if (!o) return;
    ob_close(ib, o);
    o->gen = 0;
}

static void ipcd_name_answer(nodus_dht_backend_t *b, uint64_t ask,
                             kad_name_t name) {
    ob_send_name(ipc_be(b), ask, name);
}

static int ipcd_routing_snapshot(nodus_dht_backend_t *b,
                                 nodus_dht_peer_addr_t *out, int max) {
    ipc_be_t *ib = ipc_be(b);
    if (!out || max <= 0) return 0;
    int n = ib->rt_n < max ? ib->rt_n : max;
    memcpy(out, ib->rt, (size_t)n * sizeof(*out));
    return n;
}

static bool ipcd_read_pending(nodus_dht_backend_t *b) {
    return nodus_tcp_read_pending(&ipc_be(b)->tcp);
}

static void ipcd_tick(nodus_dht_backend_t *b) {
    ipc_be_t *ib = ipc_be(b);
    ob_ctl_tick(ib, nodus_time_mono_ms());
    nodus_tcp_poll(&ib->tcp, 0);
    ob_ack_tick(ib);
}

static void ipcd_stop(nodus_dht_backend_t *b) {
    (void)b;   /* nothing in flight on this side */
}

static void ipcd_close(nodus_dht_backend_t *b) {
    ipc_be_t *ib = ipc_be(b);
    /* nodus_tcp_close frees the connections without on_disconnect. */
    nodus_tcp_close(&ib->tcp);
    free(ib->rt);
    free(ib->rt_scratch);
    free(ib->msg_scratch);
    free(ib);
}

static void ipcd_peer_seen(nodus_dht_backend_t *b, nodus_dht_peer_seen_t kind,
                           const nodus_key_t *node_id, const char *ip,
                           uint16_t udp_port, uint16_t tcp_port) {
    (void)b; (void)kind; (void)node_id; (void)ip; (void)udp_port; (void)tcp_port;
}

static void ipcd_peer_dead(nodus_dht_backend_t *b, const nodus_key_t *node_id) {
    (void)b; (void)node_id;
}

static const nodus_dht_backend_ops_t ipc_ops = {
    .client_frame     = ipcd_client_frame,
    .inter_frame      = ipcd_inter_frame,
    .session_opened   = ipcd_session_opened,
    .session_closed   = ipcd_session_closed,
    .name_answer      = ipcd_name_answer,
    .routing_snapshot = ipcd_routing_snapshot,
    .read_pending     = ipcd_read_pending,
    .tick             = ipcd_tick,
    .stop             = ipcd_stop,
    .close            = ipcd_close,
    .peer_seen        = ipcd_peer_seen,
    .peer_dead        = ipcd_peer_dead,
};

void nodus_dht_backend_ipc_test_set_caps(nodus_dht_backend_t *b,
                                         int client_cap, int inter_cap) {
    if (!b) return;
    ipc_be_t *ib = ipc_be(b);
    if (client_cap >= 0 && client_cap <= NODUS_DHT_IPC_MAX_CLIENT_ORIGINS)
        ib->cap[0] = client_cap;
    if (inter_cap >= 0 && inter_cap <= NODUS_DHT_IPC_MAX_INTER_ORIGINS)
        ib->cap[1] = inter_cap;
}

bool nodus_dht_backend_ipc_ready(nodus_dht_backend_t *b) {
    if (!b) return false;
    ipc_be_t *ib = ipc_be(b);
    return ib->ctl != NULL && ib->ctl_confirmed;
}

int nodus_dht_backend_ipc_open(const char *data_path,
                               const nodus_dht_ipc_core_t *core,
                               nodus_dht_backend_t **out) {
    if (!out) return -1;
    *out = NULL;
    if (!data_path || !core || !core->send_to_origin || !core->close_origin ||
        !core->unsent)
        return -1;

    ipc_be_t *ib = calloc(1, sizeof(*ib));
    if (!ib) return -2;
    if (nodus_dht_ipc_sock_path(data_path, ib->path, sizeof(ib->path)) != 0) {
        QGP_LOG_ERROR(LOG_TAG, "storage socket path under \"%s\" does not fit "
                      "%d bytes", data_path, NODUS_TCP_UNIX_PATH_MAX - 1);
        free(ib);
        return -1;
    }
    ib->rt = calloc(NODUS_DHT_IPC_ROUTING_MAX, sizeof(*ib->rt));
    ib->rt_scratch = calloc(NODUS_DHT_IPC_ROUTING_MAX, sizeof(*ib->rt_scratch));
    ib->msg_scratch = malloc(sizeof(*ib->msg_scratch));
    if (!ib->rt || !ib->rt_scratch || !ib->msg_scratch ||
        nodus_tcp_init(&ib->tcp, -1) != 0) {
        free(ib->rt);
        free(ib->rt_scratch);
        free(ib->msg_scratch);
        free(ib);
        return -2;
    }
    ib->base.ops = &ipc_ops;
    ib->core = *core;
    ib->tcp.on_frame      = ob_on_frame;
    ib->tcp.on_disconnect = ob_on_disconnect;
    ib->tcp.cb_ctx        = ib;
    ib->tcp.on_pending_full  = ob_on_pending_full;
    ib->tcp.pending_full_ctx = ib;
    for (int i = 0; i < NODUS_TCP_MAX_CONNS; i++)
        ib->by_ipc[i] = OB_FREE;
    ib->cap[0] = NODUS_DHT_IPC_MAX_CLIENT_ORIGINS;
    ib->cap[1] = NODUS_DHT_IPC_MAX_INTER_ORIGINS;
    nodus_random(ib->boot, NODUS_DHT_IPC_BOOT_LEN);
    ib->ctl_backoff_ms = OB_DIAL_BACKOFF_MIN;
    ib->ctl_next_dial_ms = 0;           /* the first tick dials */
    *out = &ib->base;
    return 0;
}
