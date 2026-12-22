/**
 * Nodus — DHT IPC, the storage side (the nodus-storage process)
 *
 * Component split S5b. The listener of <data_path>/storage.sock with the
 * origins and the control connection, and the DHT behind it (kad/kad_host.h),
 * which dials other nodes' 4002 from its own pool. Frame formats and
 * connection kinds: dht/nodus_dht_ipc.h; the core side is
 * server/nodus_dht_backend_ipc.c.
 *
 *  - Origins (decision item 19): ONE carrier for a session's lifetime. A
 *    preface opens the session towards the DHT and maps (kind, slot) → this
 *    connection; the connection's EOF closes it only while the slot still maps
 *    to THIS connection. A preface for a slot that is mapped to another live
 *    connection replaces it when its generation is larger — core closed the
 *    old session and the old connection's EOF is still in flight; an older one
 *    is refused (closed). Frames on a connection the slot no longer maps to
 *    belong to an ended session and are dropped.
 *  - The DHT's answers go to the connection the origin maps to, only when its
 *    generation matches (item 29). A connection whose queue toward core is at
 *    NODUS_DHT_IPC_REPLY_QUEUE_MAX gets nothing more and is closed at the end
 *    of the pass (nodus_dht_ipc_tick); core then ends that session (item 32).
 *  - The control connection: status, role list, chain names and
 *    acknowledgements in; the questions and the routing snapshot out. Never
 *    closed for a bound.
 *
 * Clock: nodus_time_mono_ms only schedules this process's own work; nothing
 * here is a consensus input.
 *
 * Includes no server header but the shared session module's, the chain
 * backend's and the start-up check's (no server object):
 * tests/storage_linked.cmake checks the linked nodus-storage binary.
 *
 * @file nodus_dht_ipc.c
 */

#include "dht/nodus_dht_ipc.h"
#include "server/nodus_inter_session.h"
#include "server/nodus_chain_backend.h"
#include "server/nodus_partial_wipe.h"   /* the start-up check (decision 9) */
#include "transport/nodus_tcp.h"
#include "crypto/nodus_sign.h"            /* nodus_random */
#include "crypto/utils/qgp_log.h"

#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LOG_TAG "DHT_IPC"

typedef enum {
    DIPC_NONE = 0,     /* accepted, preface not seen yet */
    DIPC_ORIGIN,       /* ds_origin: one core session */
    DIPC_CTL           /* ds_ctl: core's control connection */
} dipc_kind_t;

typedef struct {
    dipc_kind_t             kind;
    nodus_dht_ipc_preface_t pf;          /* DIPC_ORIGIN */
    bool                    overflow;    /* reply bound hit: close at tick */
    uint64_t                sent;        /* bytes of frames for the session */
    uint64_t                acked;       /* of them: gone to the client     */
} dipc_slot_t;

struct nodus_dht_ipc {
    nodus_tcp_t             tcp;         /* storage.sock */
    kad_host_t             *dht;

    /* Indexed by the IPC connection's slot (tcp pool index). */
    dipc_slot_t             slots[NODUS_TCP_MAX_CONNS];
    /* (kind, slot) → the IPC connection's slot, or -1. */
    int                     client_map[NODUS_MAX_SESSIONS];
    int                     inter_map[NODUS_MAX_INTER_SESSIONS];
    bool                    overflow_any;

    nodus_tcp_conn_t       *ctl;
    uint8_t                 ctl_boot[NODUS_DHT_IPC_BOOT_LEN];
    bool                    boot_have;   /* ctl_boot is set (dipc_boot_seen) */
    uint64_t                ask_base;    /* random: this process's question
                                          * numbers on the socket start here */

    nodus_chain_backend_t  *witness;
    char data_path[NODUS_TCP_UNIX_PATH_MAX];
    bool status_have, chain_open, chain_here;
    uint8_t chain_id[32];
    uint64_t height, status_query_ms;
    bool roles_have;
    nodus_inter_role_list_t roles;

    /* The routing snapshot last pushed (decision item 17). */
    nodus_dht_peer_addr_t  *rt_last;
    int                     rt_last_n;
    nodus_dht_peer_addr_t  *rt_scratch;
    uint8_t                *rt_buf;
    nodus_dht_ipc_msg_t    *msg_scratch;   /* control-frame decode */
    bool                    rt_force;   /* push even when unchanged */
    bool                    rt_now;     /* ... and without waiting a check */
    uint64_t                rt_pushed_ms;
    uint64_t                rt_checked_ms;
};

/* ── Small helpers ───────────────────────────────────────────────── */

static size_t dipc_queued(const nodus_tcp_conn_t *c) {
    return (c->wlen - c->wpos) + c->pending_bytes;
}

static int *dipc_map(nodus_dht_ipc_t *ipc, nodus_dht_origin_kind_t kind,
                     int slot) {
    if (slot < 0) return NULL;
    if (kind == NODUS_DHT_ORIGIN_CLIENT)
        return slot < NODUS_MAX_SESSIONS ? &ipc->client_map[slot] : NULL;
    return slot < NODUS_MAX_INTER_SESSIONS ? &ipc->inter_map[slot] : NULL;
}

/* The live IPC connection `origin` maps to, with that generation. */
static nodus_tcp_conn_t *dipc_origin_conn(nodus_dht_ipc_t *ipc,
                                          nodus_dht_origin_t origin) {
    int *m = dipc_map(ipc, origin.kind, origin.slot);
    if (!m || *m < 0) return NULL;
    nodus_tcp_conn_t *c = ipc->tcp.pool[*m];
    const dipc_slot_t *s = &ipc->slots[*m];
    if (!c || c->close_pending || s->kind != DIPC_ORIGIN ||
        s->pf.origin.gen != origin.gen)
        return NULL;
    return c;
}

/* The CURRENT core boot id is set by a control connection's preface only —
 * core dials an origin only after its control connection is confirmed (this
 * side has answered on it), so an origin of a live core always arrives after
 * its boot id is known here. A control preface of ANOTHER boot id means core
 * restarted: every session of the old core is gone, and generations start at 1
 * again — so an answer for (slot, gen) of the old core could match a new
 * session of the same slot and generation. Before any new session opens, every
 * old one is closed towards the DHT and unmapped (its EOF then changes
 * nothing). */
static void dipc_boot_seen(nodus_dht_ipc_t *ipc,
                           const uint8_t boot[NODUS_DHT_IPC_BOOT_LEN]) {
    bool changed = ipc->boot_have &&
                   memcmp(ipc->ctl_boot, boot, NODUS_DHT_IPC_BOOT_LEN) != 0;
    memcpy(ipc->ctl_boot, boot, NODUS_DHT_IPC_BOOT_LEN);
    ipc->boot_have = true;
    if (!changed) return;

    QGP_LOG_WARN(LOG_TAG, "%s", "a core with another boot id connected — the "
                 "previous core's sessions are dropped");
    for (int k = 0; k < 2; k++) {
        int *map = k == 0 ? ipc->client_map : ipc->inter_map;
        int n = k == 0 ? NODUS_MAX_SESSIONS : NODUS_MAX_INTER_SESSIONS;
        for (int slot = 0; slot < n; slot++) {
            if (map[slot] < 0) continue;
            int cs = map[slot];
            dipc_slot_t *s = &ipc->slots[cs];
            map[slot] = -1;
            if (s->kind == DIPC_ORIGIN)
                kad_host_session_closed(ipc->dht, s->pf.origin);
            /* Its core is gone (or, with two cores on one socket — a
             * misconfiguration — it is told at once, decision 32). */
            nodus_tcp_conn_t *c = ipc->tcp.pool[cs];
            if (c && !c->close_pending)
                nodus_tcp_disconnect(&ipc->tcp, c);
        }
    }
}

/* ── The DHT's host view (nodus_dht_host_t) ─────────────────────── */

/* An origin connection lost (or would lose) a frame for its session: mark
 * it — closed at the end of the pass by nodus_dht_ipc_tick, never under
 * the DHT function that was sending — so core ends that session (decision
 * 32) instead of the answer silently missing. */
static void dipc_origin_overflow(nodus_dht_ipc_t *ipc, nodus_tcp_conn_t *c,
                                 const char *why) {
    if (!c || c->slot < 0 || c->slot >= NODUS_TCP_MAX_CONNS) return;
    dipc_slot_t *s = &ipc->slots[c->slot];
    if (s->kind != DIPC_ORIGIN || s->overflow) return;
    QGP_LOG_WARN(LOG_TAG, "origin %s slot=%d gen=%llu: %s — closing it",
                 s->pf.origin.kind == NODUS_DHT_ORIGIN_CLIENT ? "client" : "inter",
                 s->pf.origin.slot, (unsigned long long)s->pf.origin.gen, why);
    s->overflow = true;
    ipc->overflow_any = true;
}

static int dipc_send_to_origin(void *ctx, nodus_dht_origin_t origin,
                               const uint8_t *frame, size_t len) {
    nodus_dht_ipc_t *ipc = (nodus_dht_ipc_t *)ctx;
    nodus_tcp_conn_t *c = dipc_origin_conn(ipc, origin);
    if (!c) return -1;
    dipc_slot_t *s = &ipc->slots[c->slot];
    if (s->overflow) return -1;
    if (dipc_queued(c) >= NODUS_DHT_IPC_REPLY_QUEUE_MAX) {
        /* Core is not reading this origin's answers. */
        dipc_origin_overflow(ipc, c, "queue to core is over "
                             "NODUS_DHT_IPC_REPLY_QUEUE_MAX");
        return -1;
    }
    if (nodus_tcp_send(c, frame, len) != 0) {
        /* A frame the transport could neither buffer nor queue comes back
         * through dipc_on_pending_full instead, with the send reporting 0. */
        dipc_origin_overflow(ipc, c, "an answer could not be queued");
        return -1;
    }
    s->sent += len;
    return s->overflow ? -1 : 0;
}

static void dipc_close_origin(void *ctx, nodus_dht_origin_t origin) {
    nodus_dht_ipc_t *ipc = (nodus_dht_ipc_t *)ctx;
    nodus_tcp_conn_t *c = dipc_origin_conn(ipc, origin);
    if (c) nodus_tcp_disconnect(&ipc->tcp, c);   /* core ends the session */
}

static uint64_t dipc_unsent(void *ctx, nodus_dht_origin_t origin) {
    nodus_dht_ipc_t *ipc = (nodus_dht_ipc_t *)ctx;
    nodus_tcp_conn_t *c = dipc_origin_conn(ipc, origin);
    if (!c) return 0;
    const dipc_slot_t *s = &ipc->slots[c->slot];
    return s->sent - s->acked;
}

/* Status chooses the authority solely from the latest ds_status answer.
 * No answer or control connection means no chain and no 4002 dial. */
static bool dipc_status(void *ctx, uint8_t ci[32], uint64_t *height) {
    nodus_dht_ipc_t *ipc=ctx;
    if (!ipc->ctl || !ipc->status_have || !ipc->chain_open) return false;
    if (!ipc->chain_here) {
        if (!ipc->witness || !ipc->witness->ops->chain_open(ipc->witness)) return false;
        nodus_t2_status_info_t st={0};
        ipc->witness->ops->status(ipc->witness,&st);
        /* A3 "chain_id as on 4004": no such id (no v3 chain, no joiner pin)
         * means no 4002 session, as for a node with no chain. */
        if (!st.chain_id_v3_valid) return false;
        memcpy(ci,st.chain_id_v3,32); *height=st.block_height;
    } else {
        memcpy(ci,ipc->chain_id,32); *height=ipc->height;
    }
    return true;
}

/* A reconnecting control connection keeps the last installed list, but the
 * list is not used while core has not said that the chain is open. */
static const nodus_inter_role_list_t *dipc_roles(void *ctx) {
    nodus_dht_ipc_t *ipc=ctx;
    if (!ipc->ctl || !ipc->status_have || !ipc->chain_open) return NULL;
    return ipc->roles_have ? &ipc->roles : NULL;
}

/* Control-connection send (never closed for a bound). @return 0 queued, -1 not
 * (no control connection, or over the bound). */
static int dipc_ctl_send(nodus_dht_ipc_t *ipc, const uint8_t *p, size_t n) {
    if (!ipc->ctl || n == 0) return -1;
    if (dipc_queued(ipc->ctl) >= NODUS_DHT_IPC_CTL_QUEUE_MAX) return -1;
    return nodus_tcp_send(ipc->ctl, p, n);
}

/* A question whose answer is lost with the control connection ends by the
 * DHT's own time-out: "cannot be read now". The DHT counts its questions from 1
 * after every start; core may still hold one of the process before. */
static int dipc_ask_name(void *ctx, const nodus_key_t *fp, uint64_t ask) {
    nodus_dht_ipc_t *ipc = ctx;
    uint8_t buf[NODUS_DHT_IPC_FRAME_MAX];
    size_t n = nodus_dht_ipc_encode_name_query(ipc->ask_base + ask, fp, buf,
                                               sizeof(buf));
    return dipc_ctl_send(ipc, buf, n);
}

/* The IPC transport's pending-full hook: a frame for core that neither the
 * write buffer nor the pending FIFO could take is LOST. On an origin
 * connection that ends the session (decision 32); on the control connection it
 * is a WARN — the routing table is sent again at the next check. */
static void dipc_on_pending_full(nodus_tcp_conn_t *conn, const uint8_t *payload,
                                 size_t len, void *ctx) {
    (void)payload;
    nodus_dht_ipc_t *ipc = (nodus_dht_ipc_t *)ctx;
    if (!ipc || !conn) return;
    if (conn == ipc->ctl) {
        QGP_LOG_WARN(LOG_TAG, "control frame to core dropped (len=%zu): the "
                     "transport queue is full — routing re-sent in full at "
                     "the next check", len);
        ipc->rt_force = true;
        return;
    }
    dipc_origin_overflow(ipc, conn, "the transport queue to core is full (a "
                         "frame was lost)");
}

/* ── Origins ─────────────────────────────────────────────────────── */

static void dipc_refuse(nodus_dht_ipc_t *ipc, nodus_tcp_conn_t *conn,
                        const char *why) {
    QGP_LOG_WARN(LOG_TAG, "closing IPC connection slot=%d: %s", conn->slot, why);
    nodus_tcp_disconnect(&ipc->tcp, conn);
}

static void dipc_on_preface(nodus_dht_ipc_t *ipc, nodus_tcp_conn_t *conn,
                            const nodus_dht_ipc_preface_t *pf) {
    dipc_slot_t *s = &ipc->slots[conn->slot];
    int *m = dipc_map(ipc, pf->origin.kind, pf->origin.slot);
    if (!m) {
        dipc_refuse(ipc, conn, "preface slot out of range");
        return;
    }
    /* Only the current core's sessions (dipc_boot_seen): a late preface of
     * a core that has since restarted, or one before any control
     * connection, is refused. */
    if (!ipc->boot_have ||
        memcmp(pf->boot, ipc->ctl_boot, NODUS_DHT_IPC_BOOT_LEN) != 0) {
        dipc_refuse(ipc, conn, "preface of a core boot id that is not the "
                    "current control connection's");
        return;
    }
    if (*m >= 0 && *m != conn->slot) {
        const dipc_slot_t *prev = &ipc->slots[*m];
        nodus_tcp_conn_t *pc = ipc->tcp.pool[*m];
        if (pc && !pc->close_pending && prev->kind == DIPC_ORIGIN &&
            pf->origin.gen <= prev->pf.origin.gen) {
            /* An older (or the same) session for a slot a newer one holds:
             * its EOF and frames would only race the live one. */
            dipc_refuse(ipc, conn, "preface older than the slot's session");
            return;
        }
        /* The previous connection's session has ended (core closed it); its
         * EOF, still in flight, will find the slot mapped elsewhere. */
    }
    memset(s, 0, sizeof(*s));
    s->kind = DIPC_ORIGIN;
    s->pf = *pf;
    *m = conn->slot;
    kad_host_session_opened(ipc->dht, pf->origin);
}

static void dipc_on_origin_frame(nodus_dht_ipc_t *ipc, nodus_tcp_conn_t *conn,
                                 const uint8_t *payload, size_t len) {
    dipc_slot_t *s = &ipc->slots[conn->slot];
    int *m = dipc_map(ipc, s->pf.origin.kind, s->pf.origin.slot);
    /* A connection the slot no longer maps to carries an ended session. */
    if (!m || *m != conn->slot || s->overflow) return;

    if (s->pf.origin.kind == NODUS_DHT_ORIGIN_CLIENT)
        kad_host_client_frame(ipc->dht, s->pf.origin.slot, &s->pf.fp, payload,
                              len);
    else
        kad_host_inter_frame(ipc->dht, s->pf.origin.slot, &s->pf.fp, s->pf.ip,
                             payload, len);
}

/* ── Control connection ─────────────────────────────────────────── */

static void dipc_on_ack(nodus_dht_ipc_t *ipc, const nodus_dht_ipc_msg_t *msg) {
    nodus_dht_origin_t o = { NODUS_DHT_ORIGIN_CLIENT, msg->slot, msg->gen };
    nodus_tcp_conn_t *c = dipc_origin_conn(ipc, o);
    if (!c) return;                         /* that session has ended */
    dipc_slot_t *s = &ipc->slots[c->slot];
    uint64_t n = msg->bytes < s->sent ? msg->bytes : s->sent;
    if (n > s->acked) s->acked = n;
}

static void dipc_on_ctl_frame(nodus_dht_ipc_t *ipc, const uint8_t *payload,
                              size_t len) {
    nodus_dht_ipc_msg_t *msg = ipc->msg_scratch;
    if (nodus_dht_ipc_decode(payload, len, msg, NULL, 0) != 0) {
        QGP_LOG_WARN(LOG_TAG, "malformed control frame (len=%zu) — dropped",
                     len);
        return;
    }
    if (msg->type == NODUS_DHT_IPC_MSG_STATUS && msg->answer) {
        ipc->status_have=true; ipc->chain_open=msg->chain_open;
        ipc->chain_here=msg->chain_here; ipc->height=msg->height;
        memcpy(ipc->chain_id,msg->chain_id,32);
        if (ipc->chain_here && ipc->chain_open && (!ipc->roles_have ||
            ipc->height/DNAC_EPOCH_LENGTH > ipc->roles.height/DNAC_EPOCH_LENGTH)) {
            uint8_t buf[NODUS_DHT_IPC_FRAME_MAX];
            size_t n=nodus_dht_ipc_encode_roles(NULL,true,buf,sizeof(buf));
            (void)dipc_ctl_send(ipc,buf,n);     /* the next status asks again */
        }
    } else if (msg->type == NODUS_DHT_IPC_MSG_ROLES && msg->answer) {
        if (msg->ok) { ipc->roles=msg->roles; ipc->roles_have=true; }
        else QGP_LOG_ERROR(LOG_TAG,"%s","ds_roles backend read failed");
    } else if (msg->type == NODUS_DHT_IPC_MSG_NAME && msg->answer) {
        kad_host_on_name(ipc->dht, msg->ask - ipc->ask_base, msg->name);
    } else if (msg->type == NODUS_DHT_IPC_MSG_ACK) {
        dipc_on_ack(ipc, msg);
    } else {
        QGP_LOG_WARN(LOG_TAG, "control frame of a kind core does not send "
                     "(type=%d) — dropped", (int)msg->type);
    }
}

/* ── IPC transport callbacks ─────────────────────────────────────── */

static void dipc_on_accept(nodus_tcp_conn_t *conn, void *ctx) {
    nodus_dht_ipc_t *ipc = (nodus_dht_ipc_t *)ctx;
    if (conn->slot >= 0 && conn->slot < NODUS_TCP_MAX_CONNS)
        memset(&ipc->slots[conn->slot], 0, sizeof(ipc->slots[0]));
}

static void dipc_on_disconnect(nodus_tcp_conn_t *conn, void *ctx) {
    nodus_dht_ipc_t *ipc = (nodus_dht_ipc_t *)ctx;
    if (conn->slot < 0 || conn->slot >= NODUS_TCP_MAX_CONNS) return;
    dipc_slot_t *s = &ipc->slots[conn->slot];
    dipc_slot_t was = *s;
    memset(s, 0, sizeof(*s));

    if (was.kind == DIPC_CTL && conn == ipc->ctl) {
        ipc->ctl = NULL;
        ipc->status_have = false;
        QGP_LOG_WARN(LOG_TAG, "%s", "control connection from core lost — the "
                     "DHT opens no session and asks no chain name until it is "
                     "back");
    } else if (was.kind == DIPC_ORIGIN) {
        int *m = dipc_map(ipc, was.pf.origin.kind, was.pf.origin.slot);
        /* EOF = session closed, but only for the session this connection
         * opened: a newer preface may own the slot already. */
        if (m && *m == conn->slot) {
            *m = -1;
            kad_host_session_closed(ipc->dht, was.pf.origin);
        }
    }
}

static void dipc_on_frame(nodus_tcp_conn_t *conn, const uint8_t *payload,
                          size_t len, void *ctx) {
    nodus_dht_ipc_t *ipc = (nodus_dht_ipc_t *)ctx;
    if (conn->slot < 0 || conn->slot >= NODUS_TCP_MAX_CONNS) return;
    dipc_slot_t *s = &ipc->slots[conn->slot];

    switch (s->kind) {
    case DIPC_NONE: {
        nodus_dht_ipc_msg_t *msg = ipc->msg_scratch;
        if (nodus_dht_ipc_decode(payload, len, msg, NULL, 0) != 0) {
            dipc_refuse(ipc, conn, "first frame is not a storage IPC preface "
                        "of this version");
            return;
        }
        if (msg->type == NODUS_DHT_IPC_MSG_ORIGIN) {
            nodus_dht_ipc_preface_t pf = msg->preface;
            dipc_on_preface(ipc, conn, &pf);
        } else if (msg->type == NODUS_DHT_IPC_MSG_CTL) {
            /* One control connection: a new one (core restarted, or
             * reconnected) replaces the old; this side then re-pushes its
             * routing snapshot in full. */
            uint8_t boot[NODUS_DHT_IPC_BOOT_LEN];
            memcpy(boot, msg->boot, sizeof(boot));
            if (ipc->ctl && ipc->ctl != conn) {
                nodus_tcp_conn_t *old = ipc->ctl;
                ipc->ctl = NULL;
                dipc_refuse(ipc, old, "replaced by a new control connection");
            }
            s->kind = DIPC_CTL;
            ipc->ctl = conn;
            ipc->status_have=false; ipc->status_query_ms=0;
            dipc_boot_seen(ipc, boot);
            ipc->rt_force = true;
            ipc->rt_now = true;
            QGP_LOG_INFO(LOG_TAG, "%s", "control connection from core up");
        } else {
            dipc_refuse(ipc, conn, "first frame is neither ds_origin nor ds_ctl");
        }
        return;
    }
    case DIPC_ORIGIN:
        if (nodus_dht_ipc_is_control(payload, len)) {
            dipc_refuse(ipc, conn, "control frame on an origin connection");
            return;
        }
        dipc_on_origin_frame(ipc, conn, payload, len);
        return;
    case DIPC_CTL:
        dipc_on_ctl_frame(ipc, payload, len);
        return;
    }
}

/* ── Periodic work ───────────────────────────────────────────────── */

/* Decision 17: push the routing snapshot when the set (node id, ip, tcp port)
 * changed, at least every NODUS_DHT_IPC_SNAPSHOT_MAX_SEC, and in full on a new
 * control connection. Looked at every NODUS_DHT_IPC_SNAPSHOT_CHECK_MS. */
static void dipc_routing_tick(nodus_dht_ipc_t *ipc, uint64_t now_ms) {
    if (!ipc->ctl) return;
    /* A new control connection is served at once (rt_now); a retry after a
     * failed or lost push (rt_force alone) waits for the next check. */
    if (!ipc->rt_now &&
        now_ms - ipc->rt_checked_ms < NODUS_DHT_IPC_SNAPSHOT_CHECK_MS)
        return;
    ipc->rt_checked_ms = now_ms;
    ipc->rt_now = false;

    int n = kad_host_routing(ipc->dht, ipc->rt_scratch,
                             NODUS_DHT_IPC_ROUTING_MAX);
    bool changed = n != ipc->rt_last_n ||
                   (n > 0 && memcmp(ipc->rt_scratch, ipc->rt_last,
                                    (size_t)n * sizeof(*ipc->rt_last)) != 0);
    bool due = now_ms - ipc->rt_pushed_ms >=
               (uint64_t)NODUS_DHT_IPC_SNAPSHOT_MAX_SEC * 1000;
    if (!changed && !due && !ipc->rt_force) return;

    size_t len = nodus_dht_ipc_encode_routing(ipc->rt_scratch, n, ipc->rt_buf,
                                              NODUS_DHT_IPC_ROUTING_FRAME_MAX);
    /* Cleared BEFORE the send: the transport's pending-full hook
     * (dipc_on_pending_full) sets it again when the frame was lost. */
    ipc->rt_force = false;
    if (dipc_ctl_send(ipc, ipc->rt_buf, len) != 0) {
        /* Over the control bound: try again at the next check — never by
         * closing the control connection. */
        ipc->rt_force = true;
        return;
    }
    memcpy(ipc->rt_last, ipc->rt_scratch, (size_t)n * sizeof(*ipc->rt_last));
    ipc->rt_last_n = n;
    ipc->rt_pushed_ms = now_ms;
}

/* The chain through this process's own witness.sock connection, when core does
 * not hold it (ds_status "ch" false). */
static void dipc_witness_tick(nodus_dht_ipc_t *ipc) {
    if (!ipc->ctl || !ipc->status_have || ipc->chain_here) return;
    if (!ipc->witness && nodus_chain_backend_ipc_open(ipc->data_path,&ipc->witness)!=0)
        QGP_LOG_ERROR(LOG_TAG,"%s","cannot create storage witness control connection");
    if (!ipc->witness) return;
    ipc->witness->ops->tick(ipc->witness);
    if (!ipc->roles_have || ipc->height/DNAC_EPOCH_LENGTH >
                            ipc->roles.height/DNAC_EPOCH_LENGTH) {
        nodus_inter_role_list_t list;
        if (ipc->witness->ops->roles(ipc->witness,&list)==1)
            { ipc->roles=list; ipc->roles_have=true; }
    }
}

void nodus_dht_ipc_tick(nodus_dht_ipc_t *ipc) {
    if (!ipc) return;

    /* Origins over their reply bound (marked in send_to_origin), slot
     * order. */
    if (ipc->overflow_any) {
        ipc->overflow_any = false;
        for (int i = 0; i < NODUS_TCP_MAX_CONNS; i++) {
            nodus_tcp_conn_t *c = ipc->tcp.pool[i];
            if (c && ipc->slots[i].kind == DIPC_ORIGIN && ipc->slots[i].overflow)
                nodus_tcp_disconnect(&ipc->tcp, c);
        }
    }

    uint64_t mono=nodus_time_mono_ms();
    if (ipc->ctl && (!ipc->status_query_ms || mono-ipc->status_query_ms>=1000)) {
        uint8_t buf[NODUS_DHT_IPC_FRAME_MAX];
        size_t n=nodus_dht_ipc_encode_status(NULL,buf,sizeof(buf));
        (void)dipc_ctl_send(ipc,buf,n);
        ipc->status_query_ms=mono;
    }
    dipc_witness_tick(ipc);
    dipc_routing_tick(ipc, mono);
    kad_host_tick(ipc->dht);
}

/* ── Lifecycle ───────────────────────────────────────────────────── */

nodus_dht_ipc_t *nodus_dht_ipc_new(const nodus_identity_t *identity) {
    return nodus_dht_ipc_new_clock(identity, NULL, NULL);
}

nodus_dht_ipc_t *nodus_dht_ipc_new_clock(const nodus_identity_t *identity,
                                         uint64_t (*now_ms)(void *),
                                         void *now_ctx) {
    if (!identity) return NULL;
    nodus_dht_ipc_t *ipc = calloc(1, sizeof(*ipc));
    if (!ipc) return NULL;
    nodus_dht_host_t host = {
        .identity = identity, .ctx = ipc,
        .send_to_origin = dipc_send_to_origin,
        .close_origin = dipc_close_origin, .unsent = dipc_unsent,
        .status = dipc_status, .roles = dipc_roles, .ask_name = dipc_ask_name
    };
    ipc->rt_last    = calloc(NODUS_DHT_IPC_ROUTING_MAX, sizeof(*ipc->rt_last));
    ipc->rt_scratch = calloc(NODUS_DHT_IPC_ROUTING_MAX, sizeof(*ipc->rt_scratch));
    ipc->rt_buf     = malloc(NODUS_DHT_IPC_ROUTING_FRAME_MAX);
    ipc->msg_scratch = malloc(sizeof(*ipc->msg_scratch));
    ipc->dht        = kad_host_new(&host, now_ms, now_ctx);
    if (!ipc->rt_last || !ipc->rt_scratch || !ipc->rt_buf ||
        !ipc->msg_scratch || !ipc->dht ||
        nodus_random((uint8_t *)&ipc->ask_base, sizeof(ipc->ask_base)) != 0 ||
        nodus_tcp_init(&ipc->tcp, -1) != 0) {
        kad_host_free(ipc->dht);
        free(ipc->rt_last);
        free(ipc->rt_scratch);
        free(ipc->rt_buf);
        free(ipc->msg_scratch);
        free(ipc);
        return NULL;
    }
    for (int i = 0; i < NODUS_MAX_SESSIONS; i++) ipc->client_map[i] = -1;
    for (int i = 0; i < NODUS_MAX_INTER_SESSIONS; i++) ipc->inter_map[i] = -1;

    ipc->tcp.on_accept     = dipc_on_accept;
    ipc->tcp.on_frame      = dipc_on_frame;
    ipc->tcp.on_disconnect = dipc_on_disconnect;
    ipc->tcp.cb_ctx        = ipc;
    ipc->tcp.on_pending_full  = dipc_on_pending_full;
    ipc->tcp.pending_full_ctx = ipc;
    return ipc;
}

int nodus_dht_ipc_open(nodus_dht_ipc_t *ipc, const nodus_dht_open_t *open) {
    if (!ipc || !open || !open->data_path) return -1;
    if (open->data_path[0] != '\0' &&
        nodus_server_check_partial_wipe(open->data_path) != 0)
        return -2;
    return kad_host_open(ipc->dht, open);
}

int nodus_dht_ipc_listen(nodus_dht_ipc_t *ipc, const char *path) {
    if (!ipc || !path) return -1;
    size_t n=strlen(path), suffix=strlen(NODUS_DHT_IPC_SOCK_NAME);
    if (n<=suffix || n-suffix-1>=sizeof(ipc->data_path)) return -1;
    memcpy(ipc->data_path,path,n-suffix-1); ipc->data_path[n-suffix-1]='\0';
    return nodus_tcp_unix_listen(&ipc->tcp, path, NODUS_TCP_UNIX_UID_SELF);
}

void nodus_dht_ipc_poll(nodus_dht_ipc_t *ipc, int timeout_ms) {
    if (!ipc) return;
    if (timeout_ms > 0 && !nodus_tcp_read_pending(&ipc->tcp) &&
        !kad_host_read_pending(ipc->dht)) {
        /* Two transports, each with an epoll of its own: wait on both. A
         * failed wait only means a pass without one. */
        struct pollfd fds[2] = {
            { .fd = nodus_tcp_epoll_fd(&ipc->tcp), .events = POLLIN },
            { .fd = kad_host_fd(ipc->dht), .events = POLLIN }
        };
        (void)poll(fds, 2, timeout_ms);
    }
    nodus_tcp_poll(&ipc->tcp, 0);
    kad_host_poll(ipc->dht, 0);
}

void nodus_dht_ipc_free(nodus_dht_ipc_t *ipc) {
    if (!ipc) return;
    /* nodus_tcp_close frees the connections without on_disconnect. */
    nodus_tcp_close(&ipc->tcp);
    kad_host_free(ipc->dht);
    if (ipc->witness) ipc->witness->ops->close(ipc->witness);
    free(ipc->rt_last);
    free(ipc->rt_scratch);
    free(ipc->rt_buf);
    free(ipc->msg_scratch);
    free(ipc);
}

kad_host_t *nodus_dht_ipc_kad(nodus_dht_ipc_t *ipc) {
    return ipc ? ipc->dht : NULL;
}
