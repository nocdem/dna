/**
 * Nodus — Client SDK Implementation
 *
 * Provides connect/auth/DHT/channel operations with multi-server
 * failover and auto-reconnect (exponential backoff 1s-30s).
 *
 * @file nodus_client.c
 */

#include "nodus/nodus.h"
#include "nodus/nodus_client_gov.h"   /* HF-11: dnac_gov_proposals, dnac_upgrade_gauge */
#include "transport/nodus_tcp.h"
#include "server/nodus_inter_session.h"   /* the 4001 secret-connection module */
#include "protocol/nodus_tier2.h"
#include "protocol/nodus_cbor.h"
#include "protocol/nodus_wire.h"
#include "protocol/nodus_tier3.h"     /* NODUS_T3_CC_APPR_E_MAX (dnac_cc_collect) */
#include "crypto/nodus_sign.h"
#include "crypto/nodus_channel_crypto.h"
#include "crypto/enc/qgp_kyber.h"
#include "crypto/enc/qgp_mlkem.h"
#include "crypto/nodus_identity.h"
#include "core/nodus_value.h"
#include "client/nodus_client_strict.h"
#include "dnac/dnac.h"                /* HF-4: dnac_name_bytes_ok         */
#include "crypto/hash/qgp_sha3.h"     /* Nodus EVM §18: the receipt digest */

#include <limits.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
  #include <winsock2.h>
#else
  #include <unistd.h>
  #include <sys/socket.h>
#endif
#ifdef __EMSCRIPTEN__
  #include <emscripten.h>
#endif

#include "crypto/utils/qgp_log.h"

#include "crypto/utils/qgp_safe_string.h"   /* Phase 03: unsafe-string poison guard */
#define LOG_TAG "NODUS_CLIENT"

/* ── Internal state ─────────────────────────────────────────────── */

/* Buffer sizes for building protocol messages.
 * CLIENT_BUF_SIZE: used for most operations (auth, get, listen, etc.)
 * CLIENT_BUF_SIZE_PUT: used for PUT — must accommodate max value (1MB) + sig + CBOR.
 * Previous 256KB CLIENT_BUF_SIZE was too small for PUT with >245KB data. */
#define CLIENT_BUF_SIZE       (256 * 1024)
#define CLIENT_BUF_SIZE_PUT   (NODUS_MAX_VALUE_SIZE + 65536)

extern void qgp_secure_memzero(void *ptr, size_t len);

/* ── Forward declarations ───────────────────────────────────────── */

static void client_on_frame(nodus_tcp_conn_t *conn, const uint8_t *payload,
                             size_t len, void *ctx);
static void client_on_disconnect(nodus_tcp_conn_t *conn, void *ctx);
static void client_on_connect(nodus_tcp_conn_t *conn, void *ctx);
static uint64_t now_ms(void);
static nodus_pending_t *alloc_pending(nodus_client_t *client, uint32_t txn);
static void free_pending(nodus_client_t *client, nodus_pending_t *p);
static int send_request(nodus_client_t *client, const uint8_t *buf, size_t len);
static int send_request_progress(nodus_client_t *client, const uint8_t *buf, size_t len,
                                  nodus_tcp_progress_cb progress_cb, void *user_data);
static void set_state(nodus_client_t *client, nodus_client_state_t new_state);
static int  do_connect_one(nodus_client_t *client, int server_idx);
static void client_on_authenticated(nodus_tcp_conn_t *conn, const nodus_pubkey_t *pk,
                                    void *ctx);
static int  tool_hello(nodus_client_t *client);
static bool wait_response(nodus_client_t *client, nodus_pending_t *req, int timeout_ms);
static int  send_request(nodus_client_t *client, const uint8_t *payload, size_t len);
static int  resubscribe_all(nodus_client_t *client);
static int  try_reconnect(nodus_client_t *client);
static int  find_response_map(const uint8_t *raw, size_t raw_len,
                              cbor_decoder_t *dec, size_t *map_count);
static int  envelope_strict(const uint8_t *raw, size_t raw_len);

/* ── Cross-platform millisecond sleep ──────────────────────────── */

static void sleep_ms(int ms) {
#ifdef _WIN32
    Sleep(ms);
#elif defined(__EMSCRIPTEN__)
    /* Browser: give control back to the event loop (nanosleep would spin
     * the only thread and SOCKFS would never deliver a byte). */
    emscripten_sleep((unsigned int)ms);
#else
    struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };
    nanosleep(&ts, NULL);
#endif
}

#ifdef __EMSCRIPTEN__
/* Browser build (design 2026-09-25 rev 2 §0a.3 (c1)): there is no read
 * thread, and nodus_tcp_poll never waits (nodus_tcp.c, __EMSCRIPTEN__
 * poll loop). Every thread-less poll loop in this file calls this after
 * each poll so the browser can run its event loop — SOCKFS delivers
 * received bytes only when control returns to it (spike S0: a loop without
 * the yield receives 0 bytes). Needs ASYNCIFY or JSPI at link time. */
#define CLIENT_WASM_YIELD_MS 10
static void client_yield(void) {
    emscripten_sleep(CLIENT_WASM_YIELD_MS);
}
#endif

/* Keepalive ping every 60 s so the server's idle sweep (180 s for an
 * authenticated client) never closes a live session. Caller holds
 * poll_mutex. Run by the read thread, or by nodus_client_tick where there
 * is no read thread (browser build). */
static void keepalive_if_due(nodus_client_t *client) {
    if (client->state != NODUS_CLIENT_READY) return;
    uint64_t now = now_ms();
    if (now - client->last_ping_ms < 60000) return;
    client->last_ping_ms = now;
    uint8_t ping_buf[128];
    size_t ping_len = 0;
    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    if (nodus_t2_ping(txn, client->token, ping_buf, sizeof(ping_buf), &ping_len) == 0 &&
        send_request(client, ping_buf, ping_len) == 0) {
        /* no pending slot waits for the pong: client_on_frame knows it by
         * this id instead of writing it as a late reply */
        client->keepalive_txn = txn;
        client->keepalive_open = true;
    }
}

/* ── Internal read thread ──────────────────────────────────────── */

/* Lock poll_mutex from any thread but the read thread. The waiter is counted
 * for the whole wait so the read thread can hand the lock over (see
 * poll_unlock_handover): read_thread_fn holds poll_mutex across every 100 ms
 * poll and a plain lock could starve behind its back-to-back re-lock. */
static void poll_lock(nodus_client_t *client) {
    atomic_fetch_add(&client->poll_waiters, 1);
    pthread_mutex_lock(&client->poll_mutex);
    atomic_fetch_sub(&client->poll_waiters, 1);
}

#ifndef __EMSCRIPTEN__   /* the browser build has no read thread */
/* The read thread's unlock: while a thread is counted as waiting in poll_lock
 * and the thread is not being stopped, stay off the mutex so the waiter takes
 * it. The wait ends when the waiter has the lock (it decrements after
 * locking), so it lasts one wake-up of that thread, not a timeout. */
static void poll_unlock_handover(nodus_client_t *client) {
    pthread_mutex_unlock(&client->poll_mutex);
    while (atomic_load(&client->poll_waiters) > 0 &&
           !atomic_load(&client->read_thread_stop))
        sleep_ms(1);
}

static void *read_thread_fn(void *arg) {
    nodus_client_t *client = (nodus_client_t *)arg;
    QGP_LOG_INFO(LOG_TAG, "Read thread started");

    while (!atomic_load(&client->read_thread_stop)) {
        pthread_mutex_lock(&client->poll_mutex);

        /* Handle reconnect */
        if (client->state == NODUS_CLIENT_RECONNECTING) {
            if (atomic_load(&client->suspended)) {
                /* App in background — don't reconnect, just idle */
                poll_unlock_handover(client);
                sleep_ms(500);
                continue;
            }
            try_reconnect(client);
            if (client->state != NODUS_CLIENT_READY && client->tcp) {
                nodus_tcp_t *tcp = (nodus_tcp_t *)client->tcp;
                nodus_tcp_poll(tcp, 100);
            }
            poll_unlock_handover(client);
            continue;
        }

        if (!client->conn || !client->tcp) {
            poll_unlock_handover(client);
            sleep_ms(100);
            continue;
        }

        nodus_tcp_t *tcp = (nodus_tcp_t *)client->tcp;
        int rc = nodus_tcp_poll(tcp, 100);

        /* Keepalive ping every 60s to prevent server idle sweep */
        keepalive_if_due(client);

        poll_unlock_handover(client);

        if (rc < 0 && atomic_load(&client->read_thread_stop))
            break;
        if (client->state == NODUS_CLIENT_DISCONNECTED)
            sleep_ms(100);
    }

    QGP_LOG_INFO(LOG_TAG, "Read thread stopped");
    return NULL;
}
#endif /* !__EMSCRIPTEN__ */

static void start_read_thread(nodus_client_t *client) {
#ifdef __EMSCRIPTEN__
    /* Browser build: one thread (decision 2026-09-25-web-wallet-nodus-
     * send-transport.md "Çalışma modeli"). Requests poll directly in
     * wait_response; the page drives keepalive + reconnect through
     * nodus_client_tick. */
    (void)client;
#else
    if (atomic_load(&client->read_thread_running)) return;
    atomic_store(&client->read_thread_stop, false);
    if (pthread_create(&client->read_thread, NULL, read_thread_fn, client) == 0) {
        atomic_store(&client->read_thread_running, true);
        QGP_LOG_INFO(LOG_TAG, "Read thread launched");
    } else {
        QGP_LOG_ERROR(LOG_TAG, "Failed to create read thread");
    }
#endif
}

static void stop_read_thread(nodus_client_t *client) {
    if (!atomic_load(&client->read_thread_running)) return;
    atomic_store(&client->read_thread_stop, true);
    pthread_join(client->read_thread, NULL);
    atomic_store(&client->read_thread_running, false);
    QGP_LOG_INFO(LOG_TAG, "Read thread joined");
}

/* ── Helpers ────────────────────────────────────────────────────── */

/* Monotonic milliseconds: every client wait, timeout, backoff and keepalive
 * interval is measured with this, so a wall-clock step cannot stretch or cut
 * one short. Never compare it with a unix timestamp (nodus_time_now*). */
static uint64_t now_ms(void) {
    return nodus_time_mono_ms();
}

/* Milliseconds from `start` (a now_ms() value) until now. */
static uint64_t elapsed_since(uint64_t start) {
    uint64_t now = now_ms();
    return now > start ? now - start : 0;
}

/* true when at least `limit_ms` have passed since `start`. A limit <= 0 has
 * always passed (it must never turn into a huge unsigned wait). */
static bool deadline_passed(uint64_t start, int limit_ms) {
    if (limit_ms <= 0) return true;
    return elapsed_since(start) >= (uint64_t)limit_ms;
}

static void set_state(nodus_client_t *client, nodus_client_state_t new_state) {
    if (client->state == new_state) return;
    nodus_client_state_t old = client->state;
    client->state = new_state;
    if (client->config.on_state_change)
        client->config.on_state_change(old, new_state, client->config.callback_data);
}

/* The transport's write lock (nodus_tcp_set_write_lock): ctx is the
 * owner's wbuf_mutex. Taken by the transport only, never by this file. */
static void client_wbuf_lock(void *ctx, bool lock) {
    pthread_mutex_t *m = (pthread_mutex_t *)ctx;
    if (lock) pthread_mutex_lock(m);
    else      pthread_mutex_unlock(m);
}

/* Every write of client->conn goes through here. A sender reads client->conn
 * only under send_mutex (send_request, send_request_progress,
 * send_progress_release), so a pointer it holds cannot be cleared and freed
 * by a teardown (client_on_disconnect, suspend, close) between its read and
 * its nodus_tcp_send. */
static void client_set_conn(nodus_client_t *client, nodus_tcp_conn_t *conn) {
    pthread_mutex_lock(&client->send_mutex);
    client->conn = conn;
    pthread_mutex_unlock(&client->send_mutex);
}

int nodus_client_endpoint(nodus_client_t *client, char *ip_out, size_t ip_cap,
                          uint16_t *port_out) {
    if (!client || !ip_out || ip_cap == 0 || !port_out)
        return -1;
    int rc = -1;
    pthread_mutex_lock(&client->send_mutex);        /* see client_set_conn */
    const nodus_tcp_conn_t *conn = (const nodus_tcp_conn_t *)client->conn;
    if (conn && conn->ip[0] && conn->port > 0) {
        snprintf(ip_out, ip_cap, "%s", conn->ip);
        *port_out = conn->port;
        rc = 0;
    }
    pthread_mutex_unlock(&client->send_mutex);
    return rc;
}

static int send_request(nodus_client_t *client, const uint8_t *payload, size_t len) {
    pthread_mutex_lock(&client->send_mutex);
    nodus_tcp_conn_t *conn = (nodus_tcp_conn_t *)client->conn;
    int rc = conn ? nodus_tcp_send(conn, payload, len) : -1;
    pthread_mutex_unlock(&client->send_mutex);
    return rc;
}

static int send_request_progress(nodus_client_t *client, const uint8_t *payload, size_t len,
                                  nodus_tcp_progress_cb progress_cb, void *user_data) {
    pthread_mutex_lock(&client->send_mutex);
    nodus_tcp_conn_t *conn = (nodus_tcp_conn_t *)client->conn;
    int rc = conn ? nodus_tcp_send_progress(conn, payload, len, progress_cb, user_data) : -1;
    pthread_mutex_unlock(&client->send_mutex);
    return rc;
}

/* After send_request_progress: the connection may still hold progress_cb /
 * user_data (session transport: the owner thread reports while it writes the
 * frame). The caller's user_data dies when its function returns, so every exit
 * of it calls this first; no callback runs after it returns (nodus_tcp.h). */
static void send_progress_release(nodus_client_t *client, nodus_tcp_progress_cb progress_cb,
                                  void *user_data) {
    if (!progress_cb) return;
    pthread_mutex_lock(&client->send_mutex);
    nodus_tcp_conn_t *conn = (nodus_tcp_conn_t *)client->conn;
    if (conn) nodus_tcp_progress_cancel((nodus_tcp_t *)client->tcp, conn, progress_cb, user_data);
    pthread_mutex_unlock(&client->send_mutex);
}

/* Tear down an inbound circuit we are not accepting. Sent when the application
 * registered no circuit-inbound handler (default-deny) or the per-session
 * circuit table is full — so the originator stops forwarding data against a
 * cid we never established, rather than us silently black-holing its frames. */
static void circuit_reject(nodus_client_t *client, uint64_t cid) {
    uint8_t buf[256];
    size_t  len = 0;
    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    if (nodus_t2_circ_close(txn, client->token, cid, buf, sizeof(buf), &len) == 0) {
        send_request(client, buf, len);
    }
}

/* ── Pending slot management ───────────────────────────────────── */

/* O15C-D — the request/result correlation rule, in one place.
 *
 * A response is matched to a pending entry ONLY when that entry is
 * in_use AND its txn is exactly the response's txn_id. Two properties
 * follow, and together they are why the late "unknown txn" warnings are
 * an attribution gap rather than a delivery defect:
 *
 *   - No misdelivery. A response can only ever reach the entry holding
 *     its own txn; there is no positional or fallback match.
 *   - No capture after release. free_pending clears in_use but leaves
 *     txn set, so a reply that arrives after the caller gave up matches
 *     nothing — including the case where the slot has since been reused
 *     for a different request.
 *
 * Ids cannot collide within a session: next_txn is monotonic and is
 * only ever reset in nodus_client_init.
 *
 * Caller holds pending_mutex. */
nodus_pending_t *nodus_client_pending_find(nodus_client_t *client,
                                             uint32_t txn) {
    if (!client) return NULL;
    for (int i = 0; i < NODUS_MAX_PENDING; i++) {
        if (client->pending[i].in_use && client->pending[i].txn == txn)
            return &client->pending[i];
    }
    return NULL;
}

static nodus_pending_t *alloc_pending(nodus_client_t *client, uint32_t txn) {
    /* Retry with exponential backoff if all slots are busy (startup burst) */
    const int max_retries = 5;
    int backoff_ms = 10;

    for (int attempt = 0; attempt <= max_retries; attempt++) {
        pthread_mutex_lock(&client->pending_mutex);
        for (int i = 0; i < NODUS_MAX_PENDING; i++) {
            if (!client->pending[i].in_use) {
                nodus_pending_t *p = &client->pending[i];
                memset(p, 0, sizeof(*p));
                p->txn = txn;
                p->response = calloc(1, sizeof(nodus_tier2_msg_t));
                if (!p->response) {
                    /* Out of memory: the slot stays free (zeroed above) and
                     * is never published with a NULL response that
                     * client_on_frame would write through. */
                    pthread_mutex_unlock(&client->pending_mutex);
                    QGP_LOG_ERROR(LOG_TAG, "Pending slot: response allocation failed");
                    return NULL;
                }
                p->in_use = true;
                pthread_mutex_unlock(&client->pending_mutex);
                if (attempt > 0) {
                    QGP_LOG_DEBUG(LOG_TAG, "Pending slot acquired after %d retries", attempt);
                }
                return p;
            }
        }
        pthread_mutex_unlock(&client->pending_mutex);

        if (attempt < max_retries) {
            QGP_LOG_WARN(LOG_TAG, "All %d pending slots busy, retry %d/%d in %dms",
                         NODUS_MAX_PENDING, attempt + 1, max_retries, backoff_ms);
            struct timespec ts = { .tv_sec = 0, .tv_nsec = backoff_ms * 1000000L };
            nanosleep(&ts, NULL);
            backoff_ms *= 2;  /* 10, 20, 40, 80, 160ms */
        }
    }

    QGP_LOG_ERROR(LOG_TAG, "No pending slots available (max %d) after %d retries",
                  NODUS_MAX_PENDING, max_retries);
    return NULL;
}

static void free_pending(nodus_client_t *client, nodus_pending_t *p) {
    if (!p) return;
    pthread_mutex_lock(&client->pending_mutex);
    if (p->response) {
        nodus_t2_msg_free((nodus_tier2_msg_t *)p->response);
        free(p->response);
    }
    free(p->raw_response);
    /* frames of a dput / dget slot that nobody took (a call that gave up) */
    for (int i = 0; i < KAD_CW_MAX_GETS; i++) {
        free(p->kad_frame[i]);
        p->kad_frame[i] = NULL;
        p->kad_frame_len[i] = 0;
    }
    p->kad_kind = 0;
    p->in_use = false;
    pthread_mutex_unlock(&client->pending_mutex);
}

static bool wait_response(nodus_client_t *client, nodus_pending_t *req, int timeout_ms) {
    /* The limit is measured on the monotonic clock, not by counting loop
     * turns: nodus_tcp_poll returns early whenever an event arrives, so a
     * turn is not 50 ms (RT1 L3 F8). */
    uint64_t start = now_ms();

    while (!atomic_load(&req->ready) && !deadline_passed(start, timeout_ms)) {
        if (!client->conn && client->state != NODUS_CLIENT_RECONNECTING)
            return false;

        if (atomic_load(&client->read_thread_running) &&
            !pthread_equal(pthread_self(), client->read_thread)) {
            /* Read thread handles TCP — just wait for ready flag */
            sleep_ms(10);
        } else {
            /* We ARE the read thread (reconnect path), or no thread — poll directly */
            nodus_tcp_t *tcp = (nodus_tcp_t *)client->tcp;
            if (tcp) nodus_tcp_poll(tcp, 50);
            else sleep_ms(10);
#ifdef __EMSCRIPTEN__
            if (tcp) client_yield();
#endif
        }
    }
    int elapsed = (int)elapsed_since(start);
    /* O15C-D — terminal reason for the pending entry, so a later
     * "unknown txn" warning is attributable to the request that gave up
     * rather than left unexplained. One line per abandoned request. */
    if (!atomic_load(&req->ready)) {
        QGP_LOG_WARN(LOG_TAG,
                     "Pending txn %u abandoned: reason=%s after %dms "
                     "(limit %dms) — a later reply will log as unknown txn",
                     req->txn,
                     (!client->conn &&
                      client->state != NODUS_CLIENT_RECONNECTING)
                         ? "disconnected" : "timeout",
                     elapsed, timeout_ms);
        return false;
    }
    return true;
}

/* ── TCP Callbacks ──────────────────────────────────────────────── */

/* The frames of nodus_client_dput and nodus_client_dget (M5, M6).
 *
 * They are NOT decoded by the Tier-2 decoder below: an answer of M6 carries
 * "next" as the 64-byte last writer, where the Tier-2 decoder reads a paged
 * get_all cursor (a map) and refuses the whole frame, and one dget gets one
 * frame per position under ONE txn, which a single-response slot cannot hold.
 * So this runs first, on the raw bytes, and decides by the slot: a frame
 * belongs to a dput / dget slot (nodus_pending_t.kad_kind) or it is not this
 * function's. The read thread only copies the frame into its position; the
 * decoding and the signature checks run in the thread that called dput /
 * dget, after it has taken the frames.
 *
 *   - answer ('r') of dput / dget: stored in the slot of its txn when that
 *     slot is the matching kind and not yet complete, at its position (dput:
 *     0; dget: "i"), each position once. A repeated position, a position the
 *     call did not ask for, a frame for a slot that is complete or of another
 *     kind, and a frame for no slot are dropped. The slot is complete when
 *     every asked position holds a frame: then `ready` is set, and a frame
 *     arriving after that is dropped here (the C-04 rule, for these slots).
 *   - error frame ('e') for such a slot: its code is kept and the slot is
 *     complete. An error frame for any other txn is the ordinary path's.
 *   - everything else returns false, untouched: every other request keeps the
 *     one-response rule of the code below, byte for byte.
 * Returns true when the frame was this function's (stored or dropped). */
static bool client_on_kad_frame(nodus_client_t *client, const uint8_t *payload,
                                size_t len) {
    kad_cw_peek_t pk;
    if (kad_cw_peek(payload, len, &pk) != KAD_OK)
        return false;
    bool answer = pk.type == 'r' && (pk.is_put || pk.is_get);
    if (!answer && pk.type != 'e')
        return false;

    int err_code = 0;
    if (pk.type == 'e') {
        uint32_t etxn, ecode;
        const char *emsg;
        size_t emsg_len;
        if (kad_cw_error_decode(payload, len, &etxn, &ecode, &emsg,
                                &emsg_len) != KAD_OK)
            return false;                       /* the ordinary path decides */
        err_code = (ecode > 0 && ecode <= (uint32_t)INT_MAX)
                       ? (int)ecode : NODUS_ERR_PROTOCOL_ERROR;
    }

    uint8_t *copy = NULL;
    if (answer) {
        copy = malloc(len);
        if (!copy) {
            QGP_LOG_ERROR(LOG_TAG, "DHT answer dropped: out of memory (%zu bytes)", len);
            return true;
        }
        memcpy(copy, payload, len);
    }

    pthread_mutex_lock(&client->pending_mutex);
    nodus_pending_t *slot = nodus_client_pending_find(client, pk.txn);
    bool kad_slot = slot && slot->kad_kind != 0;
    if (pk.type == 'e' && !kad_slot) {
        pthread_mutex_unlock(&client->pending_mutex);
        return false;
    }

    bool stored = false;
    if (kad_slot && !atomic_load(&slot->ready)) {
        if (pk.type == 'e') {
            slot->kad_err = err_code;
            atomic_store(&slot->ready, true);
            stored = true;
        } else if ((pk.is_put && slot->kad_kind == KAD_CW_PUT) ||
                   (pk.is_get && slot->kad_kind == KAD_CW_GET)) {
            unsigned pos = pk.is_put ? 0u : (pk.has_index ? pk.index : 8u);
            if (pos < slot->kad_expect && !(slot->kad_have & (1u << pos))) {
                slot->kad_frame[pos] = copy;
                slot->kad_frame_len[pos] = len;
                slot->kad_have |= (uint8_t)(1u << pos);
                stored = true;
                if (slot->kad_have == (uint8_t)((1u << slot->kad_expect) - 1u))
                    atomic_store(&slot->ready, true);
            }
        }
    }
    pthread_mutex_unlock(&client->pending_mutex);

    if (!stored) {
        free(copy);
        QGP_LOG_WARN(LOG_TAG,
                     "DHT frame for txn %u dropped (%s): type=%c",
                     pk.txn,
                     !slot ? "no pending slot, or the call already returned"
                           : !kad_slot ? "not a dput/dget slot"
                                       : "slot complete, other kind, or its position taken or not asked",
                     pk.type);
    }
    return true;
}

static void client_on_frame(nodus_tcp_conn_t *conn, const uint8_t *payload,
                             size_t len, void *ctx) {
    (void)conn;
    nodus_client_t *client = (nodus_client_t *)ctx;

    /* Decode into a temporary struct first to check if it's a push notification.
     * Push notifications must NOT clobber the pending_response — multiple frames
     * can arrive in a single TCP read, and a push following a synchronous response
     * would zero the response data before the caller reads it. */
    nodus_tier2_msg_t tmp;
    memset(&tmp, 0, sizeof(tmp));
    /* A frame from the node is read only when its outer map is well formed
     * (text keys, "r" once, every declared pair present, nothing after it):
     * the Tier-2 decoder's own outer walk accepts a container key (its
     * children are read as pairs), a short map and trailing bytes, and this
     * frame's decoded fields are what the waiting caller reads (C-09, C-10).
     * Applied to the client's response path only: nodus_t2_decode also
     * parses the node's REQUESTS, whose acceptance is not changed here. */
    if (envelope_strict(payload, len) != 0) {
        QGP_LOG_WARN(LOG_TAG, "frame with a malformed envelope dropped (%zu bytes)", len);
        return;
    }
    /* answers of dput / dget are the raw-frame path's (client_on_kad_frame) */
    if (client_on_kad_frame(client, payload, len))
        return;
    if (nodus_t2_decode(payload, len, &tmp) != 0) {
        /* nodus_t2_decode() already freed a refused frame; this keeps the
         * server's "free after every decode" pattern and is a no-op. */
        nodus_t2_msg_free(&tmp);
        return;
    }

    /* Push notifications (async — not a response to a request) */
    if (strcmp(tmp.method, "value_changed") == 0) {
        if (client->config.on_value_changed && tmp.value)
            client->config.on_value_changed(&tmp.key, tmp.value,
                                             client->config.callback_data);
        nodus_t2_msg_free(&tmp);
        return;
    }

    if (strcmp(tmp.method, "ch_ntf") == 0) {
        if (client->config.on_ch_post) {
            /* ch_ntf encodes post fields individually in args, not as posts array.
             * Construct a temporary post from decoded fields. */
            nodus_channel_post_t post;
            memset(&post, 0, sizeof(post));
            memcpy(post.channel_uuid, tmp.channel_uuid, NODUS_UUID_BYTES);
            memcpy(post.post_uuid, tmp.post_uuid_ch, NODUS_UUID_BYTES);
            post.author_fp = tmp.fp;
            post.timestamp = tmp.ch_timestamp;
            post.received_at = tmp.ch_received_at;
            post.signature = tmp.sig;
            post.body = (char *)tmp.data;
            post.body_len = tmp.data_len;
            client->config.on_ch_post(tmp.channel_uuid, &post,
                                       client->config.callback_data);
        }
        nodus_t2_msg_free(&tmp);
        return;
    }

    /* Circuit push notifications (Faz 1) */
    if (strcmp(tmp.method, "circ_inbound") == 0 && tmp.has_circ) {
        /* G2 default-deny: an application that registered no circuit-inbound
         * handler does not accept circuits. Never allocate a slot (this closes
         * the slot-exhaustion DoS vector) and never establish E2E crypto — tell
         * the originator to tear the circuit down at once. */
        if (!client->on_circuit_inbound) {
            circuit_reject(client, tmp.circ_cid);
            nodus_t2_msg_free(&tmp);
            return;
        }
        pthread_mutex_lock(&client->circuits_mutex);
        nodus_circuit_handle_t *h = NULL;
        for (int i = 0; i < NODUS_CLIENT_MAX_CIRCUITS; i++) {
            if (!client->circuits[i].in_use) {
                h = &client->circuits[i];
                memset(h, 0, sizeof(*h));
                h->client = client;
                h->cid = tmp.circ_cid;
                h->in_use = true;
                break;
            }
        }
        pthread_mutex_unlock(&client->circuits_mutex);
        /* Circuit table full — reject rather than silently drop the frames the
         * originator will send against a cid we never accepted. */
        if (!h) {
            circuit_reject(client, tmp.circ_cid);
            nodus_t2_msg_free(&tmp);
            return;
        }
        /* E2E: if circ_inbound has e2e_ct, decapsulate and init per-circuit
         * crypto. e2e_alg (Faz 1 KEM migration) selects the algorithm the
         * ORIGINATOR encapsulated with — it was relayed opaquely by the
         * server, so it must match here.
         *
         * D4 (N1 delta 1) — FAIL CLOSED, never plaintext: if e2e_ct is
         * present but this identity has no matching key, OR decapsulation
         * fails, the circuit is REFUSED (same circuit_reject() path as the
         * "no handler" / "table full" refusals above), never delivered to
         * on_circuit_inbound with e2e_active left false. Before this fix,
         * that fall-through case reached on_circuit_inbound() with
         * e2e_active=false, and nodus_circuit_send()'s encrypt gate
         * (`if (h->e2e_active)`) only skips encryption — it never blocks
         * sending — so the responder's own replies on that "E2E" circuit
         * would go out as PLAINTEXT. Pre-existing for a missing Kyber key;
         * Faz 1 makes it the common case once a peer starts sending
         * e2e_alg=1 to a client that has no ML-KEM identity yet. */
        bool e2e_refuse = false;
        if (tmp.has_e2e_ct) {
            bool e2e_have_key = (tmp.e2e_alg == 1) ? client->identity.has_mlkem
                                                     : client->identity.has_kyber;
            if (!e2e_have_key) {
                e2e_refuse = true;
            } else {
                uint8_t e2e_ss[NODUS_KYBER_SS_BYTES];
                int dec_rc = (tmp.e2e_alg == 1)
                    ? qgp_mlkem1024_decapsulate(e2e_ss, tmp.e2e_ct, client->identity.mlkem_sk)
                    : qgp_kem1024_decapsulate(e2e_ss, tmp.e2e_ct, client->identity.kyber_sk);
                if (dec_rc == 0) {
                    uint8_t nc[32], ns[32];
                    memcpy(nc, tmp.circ_peer_fp.bytes, 32);  /* src = peer */
                    memcpy(ns, client->identity.node_id.bytes, 32);  /* dst = us */
                    /* We ACCEPTED this circuit (circ_inbound) → responder. */
                    nodus_channel_crypto_init(&h->e2e_crypto, e2e_ss, nc, ns,
                                              NODUS_CHANNEL_ROLE_RESPONDER);
                    h->e2e_active = true;
                    QGP_LOG_INFO(LOG_TAG, "Circuit E2E: inbound onion layer active (cid=%llu)",
                                 (unsigned long long)h->cid);
                } else {
                    e2e_refuse = true;
                }
                qgp_secure_memzero(e2e_ss, sizeof(e2e_ss));
            }
        }

        if (e2e_refuse) {
            QGP_LOG_ERROR(LOG_TAG,
                          "Circuit E2E: inbound e2e_ct present (alg=%u) but no "
                          "matching local key or decapsulation failed (cid=%llu) "
                          "— refusing (never falling back to plaintext)",
                          (unsigned)tmp.e2e_alg, (unsigned long long)h->cid);
            pthread_mutex_lock(&client->circuits_mutex);
            h->in_use = false;
            pthread_mutex_unlock(&client->circuits_mutex);
            circuit_reject(client, tmp.circ_cid);
            nodus_t2_msg_free(&tmp);
            return;
        }

        if (h && client->on_circuit_inbound) {
            client->on_circuit_inbound(client, &tmp.circ_peer_fp, h,
                                        client->circuit_inbound_user);
        }
        nodus_t2_msg_free(&tmp);
        return;
    }
    if (strcmp(tmp.method, "circ_data") == 0 && tmp.has_circ) {
        pthread_mutex_lock(&client->circuits_mutex);
        nodus_circuit_handle_t *h = NULL;
        for (int i = 0; i < NODUS_CLIENT_MAX_CIRCUITS; i++) {
            if (client->circuits[i].in_use && client->circuits[i].cid == tmp.circ_cid) {
                h = &client->circuits[i];
                break;
            }
        }
        nodus_circuit_data_cb cb = h ? h->on_data : NULL;
        void *user = h ? h->user : NULL;
        bool e2e = h ? h->e2e_active : false;

        /* H11/RX-lock: the AEAD decrypt runs HERE, still holding circuits_mutex.
         * It used to run after the unlock, reading &h->e2e_crypto unlocked —
         * which raced nodus_circuit_close() wiping the key (H11) and
         * nodus_circuit_open() memset-recycling the fixed-array slot under the
         * decrypting thread, i.e. a torn key read. Holding the lock across the
         * decrypt is safe: it is a few microseconds of AES-GCM and takes no
         * other lock. What must NEVER happen under this mutex is invoking the
         * app CALLBACK — that re-enters nodus_circuit_close/open and would
         * self-deadlock the non-recursive mutex — so the callback is deferred to
         * after the unlock below.
         *
         * CRIT-3 — AEAD completeness: gate on (cb && e2e) FIRST so an e2e-active
         * circuit can never fall through to the raw delivery path; a short frame,
         * an alloc failure or a decrypt failure DROPS. Boundary is
         * '>= NODUS_CHANNEL_OVERHEAD' (28 B == valid empty AEAD frame, see
         * tests/test_channel_crypto_aead_complete.c). The non-e2e passthrough
         * stays length-agnostic: plain circuits legitimately carry raw bytes of
         * any length. */
        uint8_t *pt = NULL;
        size_t pt_len = 0;
        bool deliver_pt = false;

        if (cb && e2e) {
            if (!tmp.circ_data || tmp.circ_data_len < NODUS_CHANNEL_OVERHEAD) {
                QGP_LOG_WARN(LOG_TAG,
                             "Circuit e2e short frame dropped (cid=%llu len=%zu < overhead=%u)",
                             (unsigned long long)h->cid,
                             tmp.circ_data ? tmp.circ_data_len : (size_t)0,
                             (unsigned)NODUS_CHANNEL_OVERHEAD);
            } else {
                /* Safe: length checked above, subtraction cannot underflow. */
                size_t pt_cap = tmp.circ_data_len - NODUS_CHANNEL_OVERHEAD;
                pt = malloc(pt_cap > 0 ? pt_cap : 1);
                if (!pt) {
                    QGP_LOG_ERROR(LOG_TAG,
                                  "Circuit e2e alloc failed, frame dropped (cid=%llu)",
                                  (unsigned long long)h->cid);
                } else if (nodus_channel_decrypt(&h->e2e_crypto,
                                                 tmp.circ_data, tmp.circ_data_len,
                                                 pt, pt_cap, &pt_len) == 0) {
                    deliver_pt = true;
                } else {
                    QGP_LOG_ERROR(LOG_TAG, "Circuit E2E decrypt failed (cid=%llu)",
                                 (unsigned long long)h->cid);
                    free(pt);
                    pt = NULL;
                }
            }
        }
        pthread_mutex_unlock(&client->circuits_mutex);

        /* Callbacks are invoked OUTSIDE circuits_mutex (they re-enter the
         * circuit API). */
        if (deliver_pt) {
            cb(h, pt, pt_len, user);
        } else if (cb && !e2e) {
            cb(h, tmp.circ_data, tmp.circ_data_len, user);
        }
        free(pt);
        nodus_t2_msg_free(&tmp);
        return;
    }
    if (strcmp(tmp.method, "circ_close") == 0 && tmp.has_circ) {
        pthread_mutex_lock(&client->circuits_mutex);
        nodus_circuit_handle_t *h = NULL;
        nodus_circuit_close_cb cb = NULL;
        void *user = NULL;
        for (int i = 0; i < NODUS_CLIENT_MAX_CIRCUITS; i++) {
            if (client->circuits[i].in_use && client->circuits[i].cid == tmp.circ_cid) {
                h = &client->circuits[i];
                cb = h->on_close;
                user = h->user;
                h->closed = true;
                /* H11: same wipe on the peer-initiated close path — the key must
                 * not outlive the circuit here either. Under the lock, before the
                 * slot is released; the callback runs after the unlock. */
                nodus_channel_crypto_clear(&h->e2e_crypto);
                h->e2e_active = false;
                h->in_use = false;
                break;
            }
        }
        pthread_mutex_unlock(&client->circuits_mutex);
        if (cb) cb(h, 0, user);
        nodus_t2_msg_free(&tmp);
        return;
    }

    /* Find pending slot by txn ID */
    pthread_mutex_lock(&client->pending_mutex);
    nodus_pending_t *slot = nodus_client_pending_find(client, tmp.txn_id);
    if (!slot) {
        pthread_mutex_unlock(&client->pending_mutex);
        /* the pong of the keepalive ping (keepalive_if_due), which no
         * pending slot waits for: expected, not a late reply */
        if (client->keepalive_open && tmp.txn_id == client->keepalive_txn &&
            !strcmp(tmp.method, "pong")) {
            client->keepalive_open = false;
            nodus_t2_msg_free(&tmp);
            return;
        }
        /* O15C-D — correlation itself is sound: next_txn is monotonic per
         * client (only reset in nodus_client_init) and the match above
         * also requires in_use, so a response can never be delivered to
         * the WRONG request. What was missing was attribution: with only
         * the txn id, a late post-timeout response was indistinguishable
         * from a deliberate fire-and-forget reply (resubscribe_all sends
         * LISTEN / CH_SUBSCRIBE with no pending slot by design) or from a
         * server-side correlation bug. Log the method, the response type
         * and the highest txn allocated so far — bounded, no payload, no
         * secret material. next_txn > txn_id means we DID issue it and
         * gave up on it; next_txn <= txn_id means the id is not ours. */
        QGP_LOG_WARN(LOG_TAG,
                     "Response for unknown txn %u (no pending slot): "
                     "method=%s type=%c next_txn=%u — %s",
                     tmp.txn_id,
                     tmp.method[0] ? tmp.method : "(none)",
                     tmp.type ? tmp.type : '?',
                     (unsigned)atomic_load(&client->next_txn),
                     (tmp.txn_id < (uint32_t)atomic_load(&client->next_txn))
                         ? "late reply to a request we already abandoned"
                         : "txn id never issued by this client");
        nodus_t2_msg_free(&tmp);
        return;
    }

    /* A dput / dget slot takes its frames only through client_on_kad_frame:
     * what reaches this point for such a slot (a frame that does not decode
     * as one of the DHT frames, a request-typed frame) is dropped. */
    if (slot->kad_kind != 0) {
        pthread_mutex_unlock(&client->pending_mutex);
        QGP_LOG_WARN(LOG_TAG,
                     "frame for a dput/dget txn %u dropped (not a DHT answer): "
                     "method=%s type=%c",
                     tmp.txn_id,
                     tmp.method[0] ? tmp.method : "(none)",
                     tmp.type ? tmp.type : '?');
        nodus_t2_msg_free(&tmp);
        return;
    }

    /* C-04 — a slot takes ONE response. Once ready is set the waiting (or
     * already-returned) caller reads slot->response / raw_response without
     * pending_mutex, so a second frame carrying the same txn (a duplicating
     * or hostile server) must not free or overwrite them. Drop it. */
    if (atomic_load(&slot->ready)) {
        pthread_mutex_unlock(&client->pending_mutex);
        QGP_LOG_WARN(LOG_TAG,
                     "Duplicate response for txn %u dropped (slot already answered): "
                     "method=%s type=%c",
                     tmp.txn_id,
                     tmp.method[0] ? tmp.method : "(none)",
                     tmp.type ? tmp.type : '?');
        nodus_t2_msg_free(&tmp);
        return;
    }

    /* Save raw payload for DNAC-specific CBOR decoding */
    free(slot->raw_response);
    slot->raw_response = malloc(len);
    if (slot->raw_response) {
        memcpy(slot->raw_response, payload, len);
        slot->raw_response_len = len;
    } else {
        slot->raw_response_len = 0;
    }

    /* Move decoded response into slot */
    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)slot->response;
    nodus_t2_msg_free(resp);
    *resp = tmp;  /* Transfer ownership (shallow copy, no double-free) */
    slot->ready = true;
    pthread_mutex_unlock(&client->pending_mutex);
}

static void client_on_disconnect(nodus_tcp_conn_t *conn, void *ctx) {
    nodus_client_t *client = (nodus_client_t *)ctx;
    int sock_err = 0;
#ifdef _WIN32
    int elen = sizeof(sock_err);
    if (conn && conn->fd >= 0)
        getsockopt(conn->fd, SOL_SOCKET, SO_ERROR, (char *)&sock_err, &elen);
#else
    socklen_t elen = sizeof(sock_err);
    if (conn && conn->fd >= 0)
        getsockopt(conn->fd, SOL_SOCKET, SO_ERROR, &sock_err, &elen);
#endif
    QGP_LOG_WARN(LOG_TAG, "[DISCONNECT] server=%s:%d sock_err=%d idle=%lums",
                 conn && conn->ip[0] ? conn->ip : "?",
                 conn ? conn->port : 0,
                 sock_err,
                 /* last_activity is the transport's unix-seconds stamp
                  * (nodus_time_now), so this stays on the wall clock —
                  * now_ms() is monotonic and not comparable with it. */
                 (conn && conn->last_activity > 0)
                     ? (unsigned long)(nodus_time_now_ms() - conn->last_activity * 1000)
                     : 0UL);
    client_set_conn(client, NULL);

    if (client->state == NODUS_CLIENT_READY ||
        client->state == NODUS_CLIENT_AUTHENTICATING) {
        if (client->config.auto_reconnect) {
            set_state(client, NODUS_CLIENT_RECONNECTING);
            client->backoff_ms = client->config.reconnect_min_ms;
            client->reconnect_at = now_ms() + client->backoff_ms;
        } else {
            set_state(client, NODUS_CLIENT_DISCONNECTED);
        }
    }
}

static void client_on_connect(nodus_tcp_conn_t *conn, void *ctx) {
    (void)conn; (void)ctx;
}

/* ── Lifecycle ──────────────────────────────────────────────────── */

int nodus_client_init(nodus_client_t *client,
                       const nodus_client_config_t *config,
                       const nodus_identity_t *identity) {
    if (!client || !config || !identity) return -1;
    const bool tool_mode = config->local_tool_sock && config->local_tool_sock[0];
    if (!tool_mode &&
        (config->server_count <= 0 || config->server_count > NODUS_CLIENT_MAX_SERVERS))
        return -1;
    if (tool_mode && (config->server_count < 0 || config->server_count > NODUS_CLIENT_MAX_SERVERS))
        return -1;
    /* Trusted list and chain id are REQUIRED (design D4, A3): a client
     * without them could only run unauthenticated. Refused at init, before
     * any socket. The local-tool mode talks to the node's own socket and
     * needs neither. */
    if (!tool_mode &&
        (config->pinned_server_fp_count <= 0 || !config->pinned_server_fps)) {
        QGP_LOG_ERROR(LOG_TAG, "init: a trusted node list is required (count=%d, list=%s)",
                      config->pinned_server_fp_count,
                      config->pinned_server_fps ? "set" : "NULL");
        return -1;
    }
    if (!tool_mode && !config->has_chain_id) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "init: a 32-byte chain id is required");
        return -1;
    }

    memset(client, 0, sizeof(*client));
    client->config = *config;
    client->identity = *identity;
    client->state = NODUS_CLIENT_DISCONNECTED;
    atomic_store(&client->next_txn, 1);
    client->server_idx = 0;

    /* Local-tool mode has no server list: one attempt at the tool socket. */
    if (tool_mode && client->config.server_count == 0)
        client->config.server_count = 1;

    /* Apply defaults */
    if (client->config.connect_timeout_ms <= 0)
        client->config.connect_timeout_ms = 5000;
    if (client->config.request_timeout_ms <= 0)
        client->config.request_timeout_ms = 10000;
    if (client->config.reconnect_min_ms <= 0)
        client->config.reconnect_min_ms = 1000;
    if (client->config.reconnect_max_ms <= 0)
        client->config.reconnect_max_ms = 30000;
    /* auto_reconnect defaults to false since memset zeroed it — caller must opt in */

    /* Initialize concurrency primitives */
    pthread_mutex_init(&client->pending_mutex, NULL);
    pthread_mutex_init(&client->send_mutex, NULL);
    pthread_mutex_init(&client->poll_mutex, NULL);
    pthread_mutex_init(&client->wbuf_mutex, NULL);
    pthread_mutex_init(&client->circuits_mutex, NULL);

    /* Initialize circuit state (Faz 1) */
    memset(client->circuits, 0, sizeof(client->circuits));
    client->on_circuit_inbound = NULL;
    client->circuit_inbound_user = NULL;
    atomic_store(&client->next_client_cid, 1);
    atomic_store(&client->read_thread_running, false);
    atomic_store(&client->read_thread_stop, false);

    /* Initialize TCP transport */
    nodus_tcp_t *tcp = calloc(1, sizeof(nodus_tcp_t));
    if (!tcp) {
        pthread_mutex_destroy(&client->pending_mutex);
        pthread_mutex_destroy(&client->send_mutex);
        pthread_mutex_destroy(&client->poll_mutex);
        pthread_mutex_destroy(&client->wbuf_mutex);
        pthread_mutex_destroy(&client->circuits_mutex);
        /* C-12: the secret keys were copied in above; the failed init must
         * not leave them behind in the caller's client struct. */
        nodus_identity_clear(&client->identity);
        return -1;
    }
    /* C-14: nodus_tcp_init fails when the epoll descriptor cannot be
     * created (descriptor table full). Reporting success here would leave
     * the client with a transport that can never connect. On failure it
     * has opened nothing (memset, then the one failing epoll_create1). */
    if (nodus_tcp_init(tcp, -1) != 0) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "init: the transport could not be opened");
        free(tcp);
        pthread_mutex_destroy(&client->pending_mutex);
        pthread_mutex_destroy(&client->send_mutex);
        pthread_mutex_destroy(&client->poll_mutex);
        pthread_mutex_destroy(&client->wbuf_mutex);
        pthread_mutex_destroy(&client->circuits_mutex);
        nodus_identity_clear(&client->identity);
        return -1;
    }
    tcp->on_frame = client_on_frame;
    tcp->on_disconnect = client_on_disconnect;
    tcp->on_connect = client_on_connect;
    tcp->cb_ctx = client;
    /* Callers send on their own thread while the read thread polls: both
     * touch the connection's write buffer, so the transport serialises
     * them on wbuf_mutex. Without it one PUT left the socket twice. */
    nodus_tcp_set_write_lock(tcp, client_wbuf_lock, &client->wbuf_mutex);
    client->tcp = tcp;

    if (tool_mode) return 0;   /* no secret connection on the node's own socket */

    /* The 4001 secret connection, as initiator only (design 3.1: the client
     * needs no ML-KEM key). One connection holds one machine job at a time and
     * the client holds one connection (plus one stale one while it
     * reconnects): the queue depth of 4 is a client-local sizing, not a node
     * number. workers 0 with run_jobs_inline: the owner's own poll runs the
     * jobs (the read thread, the connect loop, or the browser's one thread);
     * sends from other threads only queue and wake that owner. */
    nodus_inter_session_config_t scfg = {
        .identity = &client->identity,
        .proto_ver = CMT_P2P_SC_PROTO_VER_4001,
        .initiator_only = true,
        .chain_id = client->config.chain_id,
        .inbound_depth = 4,
        .outbound_depth = 4,
        .workers = 0,
        .run_jobs_inline = true,
        .on_authenticated = client_on_authenticated,
        .auth_ctx = client,
    };
    nodus_inter_session_module_t *mod = nodus_inter_session_new(tcp, &scfg);
    if (!mod) {
        QGP_LOG_ERROR(LOG_TAG, "%s", "init: the secret-connection module could not start");
        nodus_tcp_close(tcp);
        free(tcp);
        client->tcp = NULL;
        pthread_mutex_destroy(&client->pending_mutex);
        pthread_mutex_destroy(&client->send_mutex);
        pthread_mutex_destroy(&client->poll_mutex);
        pthread_mutex_destroy(&client->wbuf_mutex);
        pthread_mutex_destroy(&client->circuits_mutex);
        nodus_identity_clear(&client->identity);
        return -1;
    }
    client->session_mod = mod;
    return 0;
}

uint64_t nodus_client_conn_generation(const nodus_client_t *client) {
    return client ? atomic_load(&client->conn_generation) : 0;
}

int nodus_client_connect(nodus_client_t *client) {
    if (!client || !client->tcp) return -1;

    /* Try each server in order */
    for (int i = 0; i < client->config.server_count; i++) {
        int idx = (client->server_idx + i) % client->config.server_count;
        if (do_connect_one(client, idx) == 0) {
            client->server_idx = idx;
            client->backoff_ms = client->config.reconnect_min_ms;
            /* Start internal read thread for continuous TCP reading */
            start_read_thread(client);
            return 0;
        }
    }

    set_state(client, NODUS_CLIENT_DISCONNECTED);
    return -1;
}

static int do_connect_one(nodus_client_t *client, int server_idx) {
    nodus_tcp_t *tcp = (nodus_tcp_t *)client->tcp;
    nodus_server_endpoint_t *ep = &client->config.servers[server_idx];

    QGP_LOG_INFO(LOG_TAG, "Connecting to %s:%d ...", ep->ip, ep->port);
    fprintf(stderr, "[NODUS_CLIENT] Connecting to %s:%d ...\n", ep->ip, ep->port);
    set_state(client, NODUS_CLIENT_CONNECTING);

    /* Local-tool mode: the node's own witness socket, no secret connection. */
    if (client->config.local_tool_sock && client->config.local_tool_sock[0]) {
        nodus_tcp_conn_t *tc = nodus_tcp_unix_connect(tcp, client->config.local_tool_sock,
                                                      NODUS_TCP_UNIX_UID_SELF);
        if (!tc) {
            QGP_LOG_ERROR(LOG_TAG, "tool socket connect failed: %s",
                          client->config.local_tool_sock);
            return -1;
        }
        client_set_conn(client, tc);
        if (tool_hello(client) != 0) {
            nodus_tcp_disconnect(tcp, tc);
            client_set_conn(client, NULL);
            return -1;
        }
        client->last_ping_ms = now_ms();
        client->keepalive_open = false;   /* a new connection: no ping out */
        set_state(client, NODUS_CLIENT_READY);
        return 0;
    }

    /* The session starts with the dial: the trusted list is installed before
     * the connect can complete or any byte is written, and the module
     * refuses an empty one. */
    client->session_open = false;
    atomic_store(&client->conn_generation, 0);
    nodus_tcp_conn_t *conn = nodus_tcp_connect_trusted(
        tcp, ep->ip, ep->port, client->config.pinned_server_fps,
        (size_t)client->config.pinned_server_fp_count);
    if (!conn) {
        QGP_LOG_ERROR(LOG_TAG, "TCP connect failed to %s:%d (socket error)", ep->ip, ep->port);
        fprintf(stderr, "[NODUS_CLIENT] TCP connect failed to %s:%d (socket error)\n", ep->ip, ep->port);
        return -1;
    }
    client_set_conn(client, conn);

    /* Wait for TCP connection to establish.
     * Note: nodus_tcp_poll() may free conn via on_disconnect callback
     * (which sets client->conn = NULL), so check client->conn after
     * each poll iteration to avoid use-after-free on the local ptr. */
    uint64_t start = now_ms();
    while (client->conn && conn->state == NODUS_CONN_CONNECTING &&
           !deadline_passed(start, client->config.connect_timeout_ms)) {
        nodus_tcp_poll(tcp, 50);
#ifdef __EMSCRIPTEN__
        client_yield();
#endif
        conn = (nodus_tcp_conn_t *)client->conn;  /* re-read (may be NULL) */
        if (!conn) break;
    }
    int elapsed = (int)elapsed_since(start);

    if (!client->conn || conn == NULL || conn->state != NODUS_CONN_CONNECTED) {
        QGP_LOG_ERROR(LOG_TAG, "TCP connect to %s:%d failed after %dms (state=%d)",
                      ep->ip, ep->port, elapsed,
                      conn ? (int)conn->state : -1);
        fprintf(stderr, "[NODUS_CLIENT] TCP connect to %s:%d FAILED after %dms (state=%d)\n",
                ep->ip, ep->port, elapsed, conn ? (int)conn->state : -1);
        if (client->conn) {
            nodus_tcp_disconnect(tcp, (nodus_tcp_conn_t *)client->conn);
            client_set_conn(client, NULL);
        }
        return -1;
    }

    QGP_LOG_INFO(LOG_TAG, "TCP connected to %s:%d, authenticating...", ep->ip, ep->port);
    fprintf(stderr, "[NODUS_CLIENT] TCP connected to %s:%d, authenticating...\n", ep->ip, ep->port);

    /* Authenticate: the secret-connection handshake runs inside the polls
     * below (the module runs its jobs on this loop). The session opens in
     * client_on_authenticated once the responder's key hashed to a trusted
     * entry; the node's own 3 s deadline bounds the handshake, this wait is
     * bounded by connect_timeout_ms. */
    set_state(client, NODUS_CLIENT_AUTHENTICATING);
    uint64_t hs_start = now_ms();
    while (client->conn && !client->session_open &&
           !deadline_passed(hs_start, client->config.connect_timeout_ms)) {
        nodus_tcp_poll(tcp, 50);
#ifdef __EMSCRIPTEN__
        client_yield();
#endif
    }
    if (!client->conn || !client->session_open) {
        QGP_LOG_ERROR(LOG_TAG, "Auth failed to %s:%d", ep->ip, ep->port);
        fprintf(stderr, "[NODUS_CLIENT] Auth FAILED to %s:%d\n", ep->ip, ep->port);
        if (client->conn) {
            nodus_tcp_disconnect(tcp, (nodus_tcp_conn_t *)client->conn);
            client_set_conn(client, NULL);
        }
        return -1;
    }

    client->last_ping_ms = now_ms();
    client->keepalive_open = false;   /* a new connection: no ping out */
    set_state(client, NODUS_CLIENT_READY);

    /* Re-subscribe after reconnect */
    resubscribe_all(client);
    return 0;
}

/* The secret-connection module's on_authenticated for the client (owner
 * thread, after the trusted-list check and reject-self): open the session
 * and record who answered and which connection this is. */
static void client_on_authenticated(nodus_tcp_conn_t *conn, const nodus_pubkey_t *pk,
                                    void *ctx) {
    nodus_client_t *client = (nodus_client_t *)ctx;
    if (nodus_inter_session_open(conn) != 0) return;   /* the module closed it */
    client->server_dil_pk = *pk;
    client->has_server_dil_pk = true;
    atomic_store(&client->conn_generation, conn->generation);
    client->session_open = true;
}

/* Local-tool mode (design D9, A12): the client's first frame on the node's
 * own witness socket names the request kind. */
static int tool_hello(nodus_client_t *client) {
    uint8_t buf[64];
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, sizeof(buf));
    cbor_encode_map(&enc, 1);
    cbor_encode_cstr(&enc, "q");
    cbor_encode_cstr(&enc, "ipc_tool");
    size_t n = cbor_encoder_len(&enc);
    if (n == 0) return -1;
    return send_request(client, buf, n);
}

static int resubscribe_all(nodus_client_t *client) {
    uint8_t *buf = malloc(CLIENT_BUF_SIZE);
    if (!buf) return -1;

    /* Fire-and-forget: send all LISTEN/CH_SUBSCRIBE requests without waiting.
     * Previous implementation blocked 2s per listener (wait_response), which
     * stalled the read thread during reconnect — notifications were delayed.
     * Server processes them async; if any fail, ping timeout will re-trigger. */

    /* Re-subscribe DHT listeners */
    for (int i = 0; i < client->listen_count; i++) {
        size_t len = 0;
        uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
        nodus_t2_listen(txn, client->token, &client->listen_keys[i],
                         buf, CLIENT_BUF_SIZE, &len);
        send_request(client, buf, len);
        /* No wait — server will send listen_ok which read thread discards
         * (no pending slot → "unknown txn" warning, harmless) */
    }

    /* Re-subscribe channels */
    for (int i = 0; i < client->ch_sub_count; i++) {
        size_t len = 0;
        uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
        nodus_t2_ch_subscribe(txn, client->token, client->ch_subs[i],
                               buf, CLIENT_BUF_SIZE, &len);
        send_request(client, buf, len);
    }

    QGP_LOG_INFO(LOG_TAG, "Re-subscribed %d listeners + %d channels (fire-and-forget)",
                 client->listen_count, client->ch_sub_count);

    free(buf);
    return 0;
}

static int try_reconnect(nodus_client_t *client) {
    if (client->state != NODUS_CLIENT_RECONNECTING) return -1;
    if (now_ms() < client->reconnect_at) return -1;

    /* Try next server in rotation */
    int start_idx = (client->server_idx + 1) % client->config.server_count;
    for (int i = 0; i < client->config.server_count; i++) {
        int idx = (start_idx + i) % client->config.server_count;
        if (do_connect_one(client, idx) == 0) {
            client->server_idx = idx;
            client->backoff_ms = client->config.reconnect_min_ms;
            return 0;
        }
    }

    /* Exponential backoff */
    client->backoff_ms *= 2;
    if (client->backoff_ms > client->config.reconnect_max_ms)
        client->backoff_ms = client->config.reconnect_max_ms;
    client->reconnect_at = now_ms() + client->backoff_ms;
    set_state(client, NODUS_CLIENT_RECONNECTING);

    return -1;
}

int nodus_client_poll(nodus_client_t *client, int timeout_ms) {
    if (!client || !client->tcp) return -1;

    /* Read thread handles all TCP reading — external callers are no-ops */
    if (atomic_load(&client->read_thread_running))
        return 0;

    poll_lock(client);

    /* Handle reconnect */
    if (client->state == NODUS_CLIENT_RECONNECTING) {
        try_reconnect(client);
        if (client->state != NODUS_CLIENT_READY) {
            nodus_tcp_t *tcp = (nodus_tcp_t *)client->tcp;
            int wait_ms = timeout_ms < 100 ? timeout_ms : 100;
            int rc = nodus_tcp_poll(tcp, wait_ms);
#ifdef __EMSCRIPTEN__
            /* nodus_tcp_poll does not wait in the browser build — the wait
             * the caller asked for is a yield to the event loop. */
            if (wait_ms > 0) emscripten_sleep((unsigned int)wait_ms);
#endif
            pthread_mutex_unlock(&client->poll_mutex);
            return rc;
        }
    }

    if (!client->conn) {
        pthread_mutex_unlock(&client->poll_mutex);
        return 0;
    }

    nodus_tcp_t *tcp = (nodus_tcp_t *)client->tcp;
    int rc = nodus_tcp_poll(tcp, timeout_ms);
#ifdef __EMSCRIPTEN__
    if (timeout_ms > 0) emscripten_sleep((unsigned int)timeout_ms);   /* see above */
#endif
    pthread_mutex_unlock(&client->poll_mutex);
    return rc;
}

#ifdef __EMSCRIPTEN__
EMSCRIPTEN_KEEPALIVE
#endif
int nodus_client_tick(nodus_client_t *client) {
    if (!client || !client->tcp) return -1;

    /* A read thread already sends the keepalive and runs reconnect. */
    if (atomic_load(&client->read_thread_running))
        return 0;

    poll_lock(client);
    keepalive_if_due(client);
    pthread_mutex_unlock(&client->poll_mutex);

    /* timeout 0: no wait of its own. A due reconnect still runs the full
     * connect + handshake, which yields (client_yield) while it waits — so
     * in the browser build this export must be called the async way
     * (Asyncify/JSPI), like every other export that can reach the network. */
    return nodus_client_poll(client, 0);
}

bool nodus_client_is_ready(const nodus_client_t *client) {
    return client && client->state == NODUS_CLIENT_READY;
}

nodus_client_state_t nodus_client_state(const nodus_client_t *client) {
    return client ? client->state : NODUS_CLIENT_DISCONNECTED;
}

void nodus_client_suspend(nodus_client_t *client) {
    if (!client) return;
    atomic_store(&client->suspended, true);
    QGP_LOG_INFO(LOG_TAG, "Suspended (app background) — closing TCP, no auto-reconnect");

    /* Gracefully close the connection — read thread stays alive but idle */
    poll_lock(client);
    if (client->conn && client->tcp) {
        nodus_tcp_disconnect((nodus_tcp_t *)client->tcp,
                              (nodus_tcp_conn_t *)client->conn);
        client_set_conn(client, NULL);
    }
    client->state = NODUS_CLIENT_DISCONNECTED;
    pthread_mutex_unlock(&client->poll_mutex);
}

void nodus_client_resume(nodus_client_t *client) {
    if (!client) return;
    atomic_store(&client->suspended, false);
    QGP_LOG_INFO(LOG_TAG, "Resumed (app foreground) — triggering reconnect");

    if (client->state == NODUS_CLIENT_DISCONNECTED ||
        client->state == NODUS_CLIENT_RECONNECTING) {
        client->state = NODUS_CLIENT_RECONNECTING;
        client->backoff_ms = client->config.reconnect_min_ms;
        client->reconnect_at = now_ms(); /* Immediate */
    }
}

void nodus_client_force_disconnect(nodus_client_t *client) {
    if (!client) return;
    /* Signal read thread to stop */
    atomic_store(&client->read_thread_stop, true);
    /* The state is set before the socket is woken: the read thread may see
     * the shutdown below as an end of stream and run client_on_disconnect,
     * and with the state already DISCONNECTED that callback neither
     * schedules a reconnect nor reports a state change for this deliberate
     * close. */
    client->state = NODUS_CLIENT_DISCONNECTED;

#ifndef __EMSCRIPTEN__
    /* Wake the read thread out of its wait: shutdown only, never close — the
     * descriptor stays owned by the transport until the connection object is
     * released below, so its number cannot be handed to another socket while
     * the transport still lists it. The connection is read only under
     * poll_mutex (the lock every release of it runs under); when the read
     * thread holds that lock it is inside a poll that ends within its own
     * 100 ms bound and sees the stop flag, so a failed trylock only means
     * the join below waits that long. */
    if (pthread_mutex_trylock(&client->poll_mutex) == 0) {
        nodus_tcp_conn_t *c = (nodus_tcp_conn_t *)client->conn;
        if (c && c->fd >= 0) {
#ifdef _WIN32
            shutdown(c->fd, SD_BOTH);
#else
            shutdown(c->fd, SHUT_RDWR);
#endif
        }
        pthread_mutex_unlock(&client->poll_mutex);
    }
    stop_read_thread(client);
    poll_lock(client);
#endif
    /* Browser build: no read thread to wait for, and no wait here — an async
     * export may be suspended holding poll_mutex (nsw_lock aborts the whole
     * instance right after this returns), so the lock is not taken there. */

    /* Tear the connection down through the transport — the same call
     * nodus_client_suspend / nodus_client_close make — so the pool slot and
     * the poll registration are released (the state is already DISCONNECTED,
     * set above). */
    if (client->conn && client->tcp) {
        nodus_tcp_disconnect((nodus_tcp_t *)client->tcp,
                              (nodus_tcp_conn_t *)client->conn);
    }
    client_set_conn(client, NULL);
#ifndef __EMSCRIPTEN__
    pthread_mutex_unlock(&client->poll_mutex);
#endif
}

void nodus_client_close(nodus_client_t *client) {
    if (!client) return;

    /* Stop read thread before tearing down TCP */
    stop_read_thread(client);

    if (client->conn && client->tcp) {
        nodus_tcp_disconnect((nodus_tcp_t *)client->tcp,
                              (nodus_tcp_conn_t *)client->conn);
        client_set_conn(client, NULL);
    }

    if (client->tcp) {
        nodus_tcp_close((nodus_tcp_t *)client->tcp);
        /* The module reads the transport: free it after the close, before
         * the transport itself goes. */
        nodus_inter_session_free((nodus_inter_session_module_t *)client->session_mod);
        client->session_mod = NULL;
        free(client->tcp);
        client->tcp = NULL;
    }

    /* Free all pending slots */
    for (int i = 0; i < NODUS_MAX_PENDING; i++) {
        nodus_pending_t *p = &client->pending[i];
        if (p->in_use) {
            if (p->response) {
                nodus_t2_msg_free((nodus_tier2_msg_t *)p->response);
                free(p->response);
            }
            free(p->raw_response);
            p->in_use = false;
        }
    }

    pthread_mutex_destroy(&client->pending_mutex);
    pthread_mutex_destroy(&client->send_mutex);
    pthread_mutex_destroy(&client->poll_mutex);
    pthread_mutex_destroy(&client->wbuf_mutex);
    pthread_mutex_destroy(&client->circuits_mutex);

    client->state = NODUS_CLIENT_DISCONNECTED;
    client->listen_count = 0;
    client->ch_sub_count = 0;
    nodus_identity_clear(&client->identity);
}

/* ── DHT Operations ─────────────────────────────────────────────── */

int nodus_client_put_ex(nodus_client_t *client,
                         const nodus_key_t *key,
                         const uint8_t *data, size_t data_len,
                         nodus_value_type_t type, uint32_t ttl,
                         uint64_t vid, uint64_t seq,
                         const nodus_sig_t *sig,
                         int timeout_ms) {
    if (!nodus_client_is_ready(client)) return -1;

    if (timeout_ms <= 0) timeout_ms = client->config.request_timeout_ms;

    uint8_t *buf = malloc(CLIENT_BUF_SIZE_PUT);
    if (!buf) return -1;
    size_t len = 0;
    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    nodus_pending_t *req = alloc_pending(client, txn);
    if (!req) { free(buf); return -1; }

    if (nodus_t2_put(txn, client->token, key, data, data_len,
                      type, ttl, vid, seq, sig,
                      buf, CLIENT_BUF_SIZE_PUT, &len) != 0) {
        QGP_LOG_ERROR(LOG_TAG, "PUT encode failed (data_len=%zu, buf=%d)", data_len, CLIENT_BUF_SIZE_PUT);
        free_pending(client, req); free(buf); return -1;
    }
    if (send_request(client, buf, len) != 0) { free_pending(client, req); free(buf); return -1; }
    free(buf);

    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    if (!wait_response(client, req, timeout_ms)) { free_pending(client, req); return NODUS_ERR_TIMEOUT; }
    int rc = (resp->type == 'e') ? resp->error_code : 0;
    free_pending(client, req);
    return rc;
}

int nodus_client_put(nodus_client_t *client,
                      const nodus_key_t *key,
                      const uint8_t *data, size_t data_len,
                      nodus_value_type_t type, uint32_t ttl,
                      uint64_t vid, uint64_t seq,
                      const nodus_sig_t *sig) {
    return nodus_client_put_ex(client, key, data, data_len,
                                type, ttl, vid, seq, sig, 0);
}

/* The answer for an error frame ('e') in the Package A reply handlers and
 * the strict getters. The decoder leaves error_code 0 when "code" is absent
 * or not a uint, and a uint past INT_MAX lands negative: neither is a code,
 * and returning it would read as success with no value (rev 2 item 19). */
static int client_error_rc(const nodus_tier2_msg_t *resp) {
    if (resp->error_code > 0) return resp->error_code;
    QGP_LOG_WARN(LOG_TAG, "error reply without a valid code (%d) — "
                 "reported as a protocol error", resp->error_code);
    return NODUS_ERR_PROTOCOL_ERROR;
}

/* Error frame of nodus_client_get / get_all (lenient: the code as decoded,
 * unchanged for the frozen app) and of their strict variants (rev 3 R-h:
 * client_error_rc — never 0 / negative). */
static int client_reply_error_rc(const nodus_tier2_msg_t *resp, bool strict) {
    return strict ? client_error_rc(resp) : resp->error_code;
}

/* Shared by nodus_client_get and nodus_client_get_strict. `strict` only
 * changes the answer when no value decoded, or when an error frame carries
 * no valid code (client_reply_error_rc): the lenient path returns
 * NODUS_ERR_NOT_FOUND as it always has; the strict path first checks, in the
 * raw reply the pending slot kept (client_on_frame), whether the node sent a
 * "val" at all (nodus_client_strict.h). */
static int client_get_impl(nodus_client_t *client, const nodus_key_t *key,
                           nodus_value_t **val_out, bool strict) {
    if (!nodus_client_is_ready(client) || !val_out) return -1;
    *val_out = NULL;

    uint8_t *buf = malloc(CLIENT_BUF_SIZE);
    if (!buf) return -1;
    size_t len = 0;
    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    nodus_pending_t *req = alloc_pending(client, txn);
    if (!req) { free(buf); return -1; }

    nodus_t2_get(txn, client->token, key,
                  buf, CLIENT_BUF_SIZE, &len);
    if (send_request(client, buf, len) != 0) { free_pending(client, req); free(buf); return -1; }
    free(buf);

    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    if (!wait_response(client, req, client->config.request_timeout_ms)) { free_pending(client, req); return NODUS_ERR_TIMEOUT; }
    if (resp->type == 'e') {
        int rc = client_reply_error_rc(resp, strict);
        free_pending(client, req);
        return rc;
    }

    if (resp->value) {
        *val_out = resp->value;
        resp->value = NULL;
    } else {
        int rc = NODUS_ERR_NOT_FOUND;
        if (strict) {
            nodus_reply_value_shape_t shape;
            if (!req->raw_response ||
                nodus_client_reply_value_shape(req->raw_response,
                                               req->raw_response_len,
                                               &shape) != 0 ||
                shape.has_val) {
                QGP_LOG_WARN(LOG_TAG, "GET: the node sent a value that did "
                             "not decode (or the reply was not kept) — "
                             "reported as a protocol error, not as absent");
                rc = NODUS_ERR_PROTOCOL_ERROR;
            }
        }
        free_pending(client, req);
        return rc;
    }
    free_pending(client, req);
    return 0;
}

int nodus_client_get(nodus_client_t *client,
                      const nodus_key_t *key,
                      nodus_value_t **val_out) {
    return client_get_impl(client, key, val_out, false);
}

int nodus_client_get_strict(nodus_client_t *client,
                            const nodus_key_t *key,
                            nodus_value_t **val_out) {
    return client_get_impl(client, key, val_out, true);
}

/* Shared by nodus_client_get_all and nodus_client_get_all_strict.
 * `undecodable_out` NULL = the lenient path (unchanged behaviour). */
static int client_get_all_impl(nodus_client_t *client, const nodus_key_t *key,
                               nodus_value_t ***vals_out, size_t *count_out,
                               size_t *undecodable_out) {
    if (!nodus_client_is_ready(client) || !vals_out || !count_out) return -1;
    *vals_out = NULL;
    *count_out = 0;
    if (undecodable_out) *undecodable_out = 0;

    uint8_t *buf = malloc(CLIENT_BUF_SIZE);
    if (!buf) return -1;
    size_t len = 0;
    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    nodus_pending_t *req = alloc_pending(client, txn);
    if (!req) { free(buf); return -1; }

    nodus_t2_get_all(txn, client->token, key,
                      buf, CLIENT_BUF_SIZE, &len);
    if (send_request(client, buf, len) != 0) { free_pending(client, req); free(buf); return -1; }
    free(buf);

    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    if (!wait_response(client, req, client->config.request_timeout_ms)) { free_pending(client, req); return NODUS_ERR_TIMEOUT; }
    if (resp->type == 'e') {
        /* undecodable_out set = the strict path (nodus_client_get_all_strict) */
        int rc = client_reply_error_rc(resp, undecodable_out != NULL);
        free_pending(client, req);
        return rc;
    }

    if (undecodable_out) {
        /* Everything the node put in "vals" that is not among the decoded
         * values: non-bstr items, refused values, items past the cap. */
        nodus_reply_value_shape_t shape;
        if (!req->raw_response ||
            nodus_client_reply_value_shape(req->raw_response,
                                           req->raw_response_len,
                                           &shape) != 0) {
            free_pending(client, req);
            return NODUS_ERR_PROTOCOL_ERROR;
        }
        size_t decoded = resp->values ? resp->value_count : 0;
        *undecodable_out = shape.vals_total > decoded
                               ? shape.vals_total - decoded : 0;
    }

    if (resp->values && resp->value_count > 0) {
        /* Transfer ownership */
        *vals_out = resp->values;
        *count_out = resp->value_count;
        resp->values = NULL;
        resp->value_count = 0;
    }
    free_pending(client, req);
    return 0;
}

int nodus_client_get_all(nodus_client_t *client,
                          const nodus_key_t *key,
                          nodus_value_t ***vals_out,
                          size_t *count_out) {
    return client_get_all_impl(client, key, vals_out, count_out, NULL);
}

int nodus_client_get_all_strict(nodus_client_t *client,
                                const nodus_key_t *key,
                                nodus_value_t ***vals_out,
                                size_t *count_out,
                                size_t *undecodable_out) {
    if (!undecodable_out) return -1;
    return client_get_all_impl(client, key, vals_out, count_out,
                               undecodable_out);
}

/* ── DHT Package A: owner-filtered get + paged get_all (client) ────
 *
 * New entry points only; nodus_client_get / get_all / get_batch above keep
 * their frames and answers (docs/plans/decisions/2026-09-29-dna-connect-
 * frozen.md). Wire: protocol/nodus_tier2.h "DHT Package A".
 *
 * ROLLING DEPLOY: a node that predates Package A skips "own", "pg" and
 * "after" and answers as before. The reply handling below therefore
 * re-applies every filter the request asked for:
 *   - a get_all reply without "more" is a LEGACY reply: its completeness is
 *     unknown (the old node may have capped it, or failed to look and
 *     answered empty), so it is flagged legacy, never reported as complete,
 *     and a legacy reply with no row left after filtering is
 *     NODUS_ERR_UNAVAILABLE (rev 2 item 18);
 *   - rows whose key_hash is not the asked key are dropped;
 *   - with an owner filter, rows of other owners are dropped;
 *   - with a cursor, rows at or before it (signed PK order) are dropped;
 *   - with more = true, rows past "next" are dropped (they come back on the
 *     next page; the node trims to "next" itself, nodus_dht_page_finish).
 * The reply handlers are pure functions of the decoded reply — no clock, no
 * I/O — and are fed crafted replies by test_client_get_owner_page.c through
 * the NODUS_CLIENT_TEST_SEAM wrappers below. */

/* Storage primary-key order: owner_fp bytewise, then value_id as SIGNED
 * int64 (SQLite INTEGER). Mirrors nodus_dht_pk_cmp (nodus_server.c), which
 * the client library cannot link. */
static int client_pk_cmp(const nodus_key_t *a_owner, uint64_t a_vid,
                         const nodus_key_t *b_owner, uint64_t b_vid) {
    int c = memcmp(a_owner->bytes, b_owner->bytes, NODUS_KEY_BYTES);
    if (c != 0) return c;
    int64_t a = (int64_t)a_vid;
    int64_t b = (int64_t)b_vid;
    return (a > b) - (a < b);
}

/* Single owner-filtered GET reply. Takes the decoded value out of resp on
 * success. A row of another owner means the node ignored "own" (it predates
 * Package A): the owner's row may still exist, so this is NOT "not found" —
 * it is NODUS_ERR_UNAVAILABLE (the node could not answer the question). */
static int client_owner_result(nodus_tier2_msg_t *resp, const nodus_key_t *key,
                               const nodus_key_t *own, nodus_value_t **val_out) {
    *val_out = NULL;
    if (resp->type == 'e') return client_error_rc(resp);
    if (!resp->value) return NODUS_ERR_NOT_FOUND;

    if (nodus_key_cmp(&resp->value->key_hash, key) != 0) {
        QGP_LOG_WARN(LOG_TAG, "GET(owner): the node returned a row of another "
                     "key — reported as a protocol error");
        return NODUS_ERR_PROTOCOL_ERROR;
    }
    if (nodus_key_cmp(&resp->value->owner_fp, own) != 0) {
        QGP_LOG_WARN(LOG_TAG, "GET(owner): the node returned a row of another "
                     "owner (it ignores the owner filter) — reported as "
                     "unavailable, not as absent");
        return NODUS_ERR_UNAVAILABLE;
    }
    *val_out = resp->value;
    resp->value = NULL;
    return 0;
}

/* Paged GET_ALL reply. On success takes the kept rows out of resp (the
 * dropped ones are freed) and sets more / next / legacy; on failure every
 * output stays empty (legacy false, undecodable 0).
 *
 * strict = false: nodus_client_get_all_page (rules in the block comment
 * above). strict = true: nodus_client_get_all_page_strict — rows of another
 * key or owner are KEPT (the caller classifies them), only rows outside the
 * page bounds are dropped and each counts into *undecodable_out, together
 * with the "vals" items of `raw` that did not decode (as client_get_all_impl
 * counts them); a legacy reply with no row is returned as rc 0, count 0,
 * legacy true — the caller decides what it means. */
static int client_page_result_impl(nodus_tier2_msg_t *resp,
                                   const nodus_key_t *key,
                                   const nodus_key_t *own,
                                   const nodus_dht_page_cursor_t *after,
                                   bool strict,
                                   const uint8_t *raw, size_t raw_len,
                                   nodus_value_t ***vals_out, size_t *count_out,
                                   bool *more_out,
                                   nodus_dht_page_cursor_t *cursor_out,
                                   bool *legacy_out, size_t *undecodable_out) {
    *vals_out = NULL;
    *count_out = 0;
    *more_out = false;
    *legacy_out = false;
    memset(cursor_out, 0, sizeof(*cursor_out));
    if (undecodable_out) *undecodable_out = 0;
    if (resp->type == 'e') return client_error_rc(resp);

    /* No "more" = a node that predates Package A: a legacy get_all whose
     * completeness is unknown. Never "complete" (rev 2 item 18). */
    bool legacy = !resp->has_more;
    bool more = resp->has_more && resp->more;
    if (resp->has_next && !more) {
        /* A paging node sends "next" only with more = true. */
        QGP_LOG_WARN(LOG_TAG, "GET_ALL(page): next cursor without more=true "
                     "— protocol error");
        return NODUS_ERR_PROTOCOL_ERROR;
    }
    if (more && !resp->has_next) {
        QGP_LOG_WARN(LOG_TAG, "GET_ALL(page): more=true without a next "
                     "cursor — protocol error");
        return NODUS_ERR_PROTOCOL_ERROR;
    }
    if (more && after &&
        client_pk_cmp(&resp->next.owner, resp->next.vid,
                      &after->owner_fp, after->value_id) <= 0) {
        /* A cursor that does not advance would page forever. */
        QGP_LOG_WARN(LOG_TAG, "GET_ALL(page): next cursor does not advance "
                     "past the request cursor — protocol error");
        return NODUS_ERR_PROTOCOL_ERROR;
    }

    size_t n = resp->values ? resp->value_count : 0;
    size_t not_decoded = 0;
    if (strict) {
        /* Everything the node put in "vals" that is not among the decoded
         * values (same count as client_get_all_impl's strict path). */
        nodus_reply_value_shape_t shape;
        if (!raw || nodus_client_reply_value_shape(raw, raw_len, &shape) != 0) {
            QGP_LOG_WARN(LOG_TAG, "GET_ALL(page, strict): the raw reply was "
                         "not kept or did not walk — protocol error");
            return NODUS_ERR_PROTOCOL_ERROR;
        }
        not_decoded = shape.vals_total > n ? shape.vals_total - n : 0;
    }

    size_t kept = 0, dropped = 0;
    for (size_t i = 0; i < n; i++) {
        nodus_value_t *v = resp->values[i];
        resp->values[i] = NULL;
        if (!v) continue;
        bool out_of_page =
            (after && client_pk_cmp(&v->owner_fp, v->value_id,
                                    &after->owner_fp, after->value_id) <= 0) ||
            (more && client_pk_cmp(&v->owner_fp, v->value_id,
                                   &resp->next.owner, resp->next.vid) > 0);
        bool drop = out_of_page ||
            (!strict && (nodus_key_cmp(&v->key_hash, key) != 0 ||
                         (own && nodus_key_cmp(&v->owner_fp, own) != 0)));
        if (drop) {
            nodus_value_free(v);
            dropped++;
            continue;
        }
        resp->values[kept++] = v;
    }
    resp->value_count = kept;
    if (dropped > 0)
        QGP_LOG_DEBUG(LOG_TAG, "GET_ALL(page): dropped %zu row(s) outside "
                      "the asked %s", dropped,
                      strict ? "page" : "key / owner / page");

    if (strict) {
        /* A row outside the page bounds is a protocol anomaly: the caller
         * counts it with the undecodable items, never as absent. */
        *undecodable_out = not_decoded + dropped;
    } else if (legacy && kept == 0) {
        /* An old node answers empty both when the key is empty and when it
         * could not look; with a filter it may also have sent only rows the
         * client dropped. Nothing usable came back: not "empty". */
        QGP_LOG_WARN(LOG_TAG, "GET_ALL(page): legacy reply (no \"more\") "
                     "with no row of the asked page — reported as "
                     "unavailable, not as empty");
        return NODUS_ERR_UNAVAILABLE;
    }

    if (kept > 0) {
        /* Transfer ownership */
        *vals_out = resp->values;
        *count_out = kept;
        resp->values = NULL;
        resp->value_count = 0;
    }
    *more_out = more;
    *legacy_out = legacy;
    if (more) {
        cursor_out->owner_fp = resp->next.owner;
        cursor_out->value_id = resp->next.vid;
    }
    return 0;
}

int nodus_client_get_owner(nodus_client_t *client,
                            const nodus_key_t *key,
                            const nodus_key_t *owner_fp,
                            nodus_value_t **val_out) {
    if (!nodus_client_is_ready(client) || !key || !owner_fp || !val_out) return -1;
    *val_out = NULL;

    uint8_t *buf = malloc(CLIENT_BUF_SIZE);
    if (!buf) return -1;
    size_t len = 0;
    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    nodus_pending_t *req = alloc_pending(client, txn);
    if (!req) { free(buf); return -1; }

    if (nodus_t2_get_owner(txn, client->token, key, owner_fp,
                            buf, CLIENT_BUF_SIZE, &len) != 0) {
        free_pending(client, req); free(buf); return -1;
    }
    if (send_request(client, buf, len) != 0) { free_pending(client, req); free(buf); return -1; }
    free(buf);

    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    if (!wait_response(client, req, client->config.request_timeout_ms)) { free_pending(client, req); return NODUS_ERR_TIMEOUT; }
    int rc = client_owner_result(resp, key, owner_fp, val_out);
    free_pending(client, req);
    return rc;
}

/* The request half of one paged GET_ALL ("pg", plus "after" / "own"): a
 * pending slot, the frame, the send. Shared by client_get_all_page_impl and
 * nodus_client_get_all_page_strict_many, so both send the same frame.
 * Returns 0 with *req_out set (the caller waits on it and frees it), or -1
 * with nothing held (no slot, encode failure, send failure). */
static int client_page_send(nodus_client_t *client,
                            const nodus_key_t *key,
                            const nodus_key_t *owner_fp,
                            const nodus_dht_page_cursor_t *after,
                            nodus_pending_t **req_out) {
    *req_out = NULL;
    nodus_t2_cursor_t t2_after;
    nodus_t2_read_opts_t opts;
    memset(&opts, 0, sizeof(opts));
    opts.own = owner_fp;
    opts.page = true;
    if (after) {
        t2_after.owner = after->owner_fp;
        t2_after.vid = after->value_id;
        opts.after = &t2_after;
    }

    uint8_t *buf = malloc(CLIENT_BUF_SIZE);
    if (!buf) return -1;
    size_t len = 0;
    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    nodus_pending_t *req = alloc_pending(client, txn);
    if (!req) { free(buf); return -1; }

    if (nodus_t2_get_all_ex(txn, client->token, key, &opts,
                             buf, CLIENT_BUF_SIZE, &len) != 0) {
        free_pending(client, req); free(buf); return -1;
    }
    if (send_request(client, buf, len) != 0) { free_pending(client, req); free(buf); return -1; }
    free(buf);
    *req_out = req;
    return 0;
}

/* The reply half: wait for `req` at most `timeout_ms`, then the one reply
 * handler (client_page_result_impl) on the decoded reply and the raw bytes
 * client_on_frame kept. Always frees `req`. Outputs initialised by the
 * caller. */
static int client_page_reply(nodus_client_t *client, nodus_pending_t *req,
                             int timeout_ms,
                             const nodus_key_t *key,
                             const nodus_key_t *owner_fp,
                             const nodus_dht_page_cursor_t *after,
                             nodus_value_t ***vals_out,
                             size_t *count_out,
                             bool *more_out,
                             nodus_dht_page_cursor_t *cursor_out,
                             bool *legacy_out,
                             size_t *undecodable_out) {
    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    if (!wait_response(client, req, timeout_ms)) { free_pending(client, req); return NODUS_ERR_TIMEOUT; }
    int rc = client_page_result_impl(resp, key, owner_fp, after,
                                     undecodable_out != NULL,
                                     req->raw_response, req->raw_response_len,
                                     vals_out, count_out, more_out, cursor_out,
                                     legacy_out, undecodable_out);
    free_pending(client, req);
    return rc;
}

/* Shared by nodus_client_get_all_page and nodus_client_get_all_page_strict:
 * one request (client_page_send), one reply handler (client_page_reply ->
 * client_page_result_impl). `undecodable_out` NULL = the non-strict path. */
static int client_get_all_page_impl(nodus_client_t *client,
                                    const nodus_key_t *key,
                                    const nodus_key_t *owner_fp,
                                    const nodus_dht_page_cursor_t *after,
                                    nodus_value_t ***vals_out,
                                    size_t *count_out,
                                    bool *more_out,
                                    nodus_dht_page_cursor_t *cursor_out,
                                    bool *legacy_out,
                                    size_t *undecodable_out) {
    if (!nodus_client_is_ready(client) || !key || !vals_out || !count_out ||
        !more_out || !cursor_out || !legacy_out)
        return -1;
    *vals_out = NULL;
    *count_out = 0;
    *more_out = false;
    *legacy_out = false;
    memset(cursor_out, 0, sizeof(*cursor_out));
    if (undecodable_out) *undecodable_out = 0;

    nodus_pending_t *req = NULL;
    if (client_page_send(client, key, owner_fp, after, &req) != 0) return -1;
    return client_page_reply(client, req, client->config.request_timeout_ms,
                             key, owner_fp, after, vals_out, count_out,
                             more_out, cursor_out, legacy_out,
                             undecodable_out);
}

int nodus_client_get_all_page(nodus_client_t *client,
                               const nodus_key_t *key,
                               const nodus_key_t *owner_fp,
                               const nodus_dht_page_cursor_t *after,
                               nodus_value_t ***vals_out,
                               size_t *count_out,
                               bool *more_out,
                               nodus_dht_page_cursor_t *cursor_out,
                               bool *legacy_out) {
    return client_get_all_page_impl(client, key, owner_fp, after, vals_out,
                                    count_out, more_out, cursor_out,
                                    legacy_out, NULL);
}

int nodus_client_get_all_page_strict(nodus_client_t *client,
                                     const nodus_key_t *key,
                                     const nodus_key_t *owner_fp,
                                     const nodus_dht_page_cursor_t *after,
                                     nodus_value_t ***vals_out,
                                     size_t *count_out,
                                     bool *more_out,
                                     nodus_dht_page_cursor_t *cursor_out,
                                     bool *legacy_out,
                                     size_t *undecodable_out) {
    if (!undecodable_out) return -1;
    return client_get_all_page_impl(client, key, owner_fp, after, vals_out,
                                    count_out, more_out, cursor_out,
                                    legacy_out, undecodable_out);
}

/* Up to NODUS_CLIENT_PAGE_PIPELINE_MAX strict page requests in flight on the
 * one session: every frame is sent first (client_page_send — the frame
 * nodus_client_get_all_page_strict sends), then each reply is awaited and
 * handled in request order (client_page_reply — the same wait and the same
 * client_page_result_impl, strict). Replies are matched by txn only
 * (client_on_frame -> nodus_client_pending_find), so a reply that arrives
 * while an earlier request is awaited is stored in its own pending slot:
 * by the read thread natively, by the transport poll inside wait_response
 * in the browser build (no read thread). Each request keeps the single
 * call's limit measured from its own send, so the whole call is bounded by
 * about one request timeout. */
int nodus_client_get_all_page_strict_many(nodus_client_t *client,
                                          nodus_page_req_t *reqs, size_t n) {
    if (!reqs || n == 0 || n > NODUS_CLIENT_PAGE_PIPELINE_MAX) return -1;
    for (size_t i = 0; i < n; i++) {
        nodus_page_req_t *r = &reqs[i];
        r->rc = -1;
        r->vals = NULL;
        r->count = 0;
        r->more = false;
        memset(&r->cursor, 0, sizeof(r->cursor));
        r->legacy = false;
        r->undecodable = 0;
    }
    for (size_t i = 0; i < n; i++)
        if (!reqs[i].key) return -1;
    /* Not ready: every item answers -1, as the single call does. */
    if (!nodus_client_is_ready(client)) return 0;

    nodus_pending_t *pend[NODUS_CLIENT_PAGE_PIPELINE_MAX];
    uint64_t sent_at[NODUS_CLIENT_PAGE_PIPELINE_MAX];
    for (size_t i = 0; i < n; i++) {
        /* A send that fails leaves that item at -1 (the single call's
         * answer); the others go on. */
        if (client_page_send(client, reqs[i].key, reqs[i].owner_fp,
                             reqs[i].after, &pend[i]) != 0)
            pend[i] = NULL;
        sent_at[i] = now_ms();
    }

    int limit = client->config.request_timeout_ms;
    for (size_t i = 0; i < n; i++) {
        if (!pend[i]) continue;
        uint64_t spent = elapsed_since(sent_at[i]);
        int left = (limit <= 0 || spent >= (uint64_t)limit)
                       ? 0 : limit - (int)spent;
        nodus_page_req_t *r = &reqs[i];
        r->rc = client_page_reply(client, pend[i], left, r->key, r->owner_fp,
                                  r->after, &r->vals, &r->count, &r->more,
                                  &r->cursor, &r->legacy, &r->undecodable);
    }
    return 0;
}

/* get_batch reply with the per-key could-not-look marker "u" (rev 2 items
 * 15/20). Same result building as nodus_client_get_batch, plus:
 * unavail_out (key_count entries, caller-owned) is zeroed and then set per
 * result position from "u"; a reply carrying more entries than were asked
 * is refused (it would index past unavail_out); an error frame without a
 * valid code is a protocol error; a local allocation failure is -1 (not
 * "0 results, nothing unavailable"). On any non-zero return no result is
 * handed out. */
static int client_batch_ex_result(nodus_tier2_msg_t *resp,
                                  const nodus_key_t *keys, int key_count,
                                  nodus_batch_result_t **results_out,
                                  int *result_count_out, bool *unavail_out) {
    *results_out = NULL;
    *result_count_out = 0;
    /* A negative count is a caller error (the request functions accept
     * 1..NODUS_MAX_BATCH_KEYS): refused before any size_t conversion of it
     * or of n, which equals it below. */
    if (key_count < 0) return -1;
    memset(unavail_out, 0, (size_t)key_count * sizeof(bool));
    if (resp->type == 'e') return client_error_rc(resp);

    /* Rev 3 R-h: a node answers every asked key, in the asked order
     * (nodus_t2_result_get_batch_ex writes one entry per key). Fewer or
     * more entries, or an entry for another key at a position, cannot be
     * matched to the caller's keys: refused. */
    int n = resp->batch_keys ? resp->batch_key_count : 0;
    if (n != key_count) {
        QGP_LOG_WARN(LOG_TAG, "GET_BATCH(ex): %d entries for %d keys asked "
                     "— protocol error", n, key_count);
        return NODUS_ERR_PROTOCOL_ERROR;
    }
    for (int i = 0; i < n; i++) {
        if (nodus_key_cmp(&resp->batch_keys[i], &keys[i]) != 0) {
            QGP_LOG_WARN(LOG_TAG, "GET_BATCH(ex): entry %d is not the key asked "
                         "at that position — protocol error", i);
            return NODUS_ERR_PROTOCOL_ERROR;
        }
    }
    nodus_batch_result_t *results = calloc((size_t)n, sizeof(nodus_batch_result_t));
    if (!results) return -1;
    for (int i = 0; i < n; i++) {
        memcpy(&results[i].key, &resp->batch_keys[i], sizeof(nodus_key_t));
        results[i].vals = resp->batch_vals ? resp->batch_vals[i] : NULL;
        results[i].count = resp->batch_val_counts ? resp->batch_val_counts[i] : 0;
        /* Transfer ownership */
        if (resp->batch_vals) resp->batch_vals[i] = NULL;
        if (resp->batch_val_counts) resp->batch_val_counts[i] = 0;
        unavail_out[i] = resp->batch_unavail ? resp->batch_unavail[i] : false;
    }
    *results_out = results;
    *result_count_out = n;
    return 0;
}

#ifdef NODUS_CLIENT_TEST_SEAM
/* Test-only entry points to the three reply handlers above
 * (tests/test_client_get_owner_page.c). Same arrangement as the DNAC decoder
 * seam further down: compiled ONLY when a test target builds this TU itself
 * with NODUS_CLIENT_TEST_SEAM=1, never into libnodus. They decode the reply
 * bytes exactly as client_on_frame does (nodus_t2_decode) and run the same
 * handler the request function runs; they bypass nothing. A reply that does
 * not decode is NODUS_ERR_PROTOCOL_ERROR here (the live client drops such a
 * frame and the request times out). */
int nodus_client_test_owner_reply(const uint8_t *raw, size_t raw_len,
                                  const nodus_key_t *key,
                                  const nodus_key_t *owner_fp,
                                  nodus_value_t **val_out);
int nodus_client_test_page_reply(const uint8_t *raw, size_t raw_len,
                                 const nodus_key_t *key,
                                 const nodus_key_t *owner_fp,
                                 const nodus_dht_page_cursor_t *after,
                                 nodus_value_t ***vals_out, size_t *count_out,
                                 bool *more_out,
                                 nodus_dht_page_cursor_t *cursor_out,
                                 bool *legacy_out);
int nodus_client_test_page_reply_strict(const uint8_t *raw, size_t raw_len,
                                        const nodus_key_t *key,
                                        const nodus_key_t *owner_fp,
                                        const nodus_dht_page_cursor_t *after,
                                        nodus_value_t ***vals_out,
                                        size_t *count_out, bool *more_out,
                                        nodus_dht_page_cursor_t *cursor_out,
                                        bool *legacy_out,
                                        size_t *undecodable_out);
int nodus_client_test_batch_reply(const uint8_t *raw, size_t raw_len,
                                  const nodus_key_t *keys, int key_count,
                                  nodus_batch_result_t **results_out,
                                  int *result_count_out, bool *unavail_out);
int nodus_client_test_get_error_rc(const uint8_t *raw, size_t raw_len,
                                   bool strict, int *rc_out);

/* Rev 3 R-h: the answer client_get_impl / client_get_all_impl give for an
 * error frame (strict = the *_strict getters). @return 0 when raw decoded
 * as an 'e' frame (*rc_out set), -1 otherwise. */
int nodus_client_test_get_error_rc(const uint8_t *raw, size_t raw_len,
                                   bool strict, int *rc_out) {
    nodus_tier2_msg_t msg;
    memset(&msg, 0, sizeof(msg));
    int ok = -1;
    if (nodus_t2_decode(raw, raw_len, &msg) == 0 && msg.type == 'e') {
        *rc_out = client_reply_error_rc(&msg, strict);
        ok = 0;
    }
    nodus_t2_msg_free(&msg);
    return ok;
}

int nodus_client_test_owner_reply(const uint8_t *raw, size_t raw_len,
                                  const nodus_key_t *key,
                                  const nodus_key_t *owner_fp,
                                  nodus_value_t **val_out) {
    *val_out = NULL;
    nodus_tier2_msg_t msg;
    memset(&msg, 0, sizeof(msg));
    if (nodus_t2_decode(raw, raw_len, &msg) != 0) {
        nodus_t2_msg_free(&msg);
        return NODUS_ERR_PROTOCOL_ERROR;
    }
    int rc = client_owner_result(&msg, key, owner_fp, val_out);
    nodus_t2_msg_free(&msg);
    return rc;
}

int nodus_client_test_page_reply(const uint8_t *raw, size_t raw_len,
                                 const nodus_key_t *key,
                                 const nodus_key_t *owner_fp,
                                 const nodus_dht_page_cursor_t *after,
                                 nodus_value_t ***vals_out, size_t *count_out,
                                 bool *more_out,
                                 nodus_dht_page_cursor_t *cursor_out,
                                 bool *legacy_out) {
    *vals_out = NULL;
    *count_out = 0;
    *more_out = false;
    *legacy_out = false;
    memset(cursor_out, 0, sizeof(*cursor_out));
    nodus_tier2_msg_t msg;
    memset(&msg, 0, sizeof(msg));
    if (nodus_t2_decode(raw, raw_len, &msg) != 0) {
        nodus_t2_msg_free(&msg);
        return NODUS_ERR_PROTOCOL_ERROR;
    }
    int rc = client_page_result_impl(&msg, key, owner_fp, after, false,
                                     NULL, 0, vals_out, count_out, more_out,
                                     cursor_out, legacy_out, NULL);
    nodus_t2_msg_free(&msg);
    return rc;
}

/* The strict page handler on raw (it is also the raw reply the live client
 * keeps in nodus_pending_t.raw_response). */
int nodus_client_test_page_reply_strict(const uint8_t *raw, size_t raw_len,
                                        const nodus_key_t *key,
                                        const nodus_key_t *owner_fp,
                                        const nodus_dht_page_cursor_t *after,
                                        nodus_value_t ***vals_out,
                                        size_t *count_out, bool *more_out,
                                        nodus_dht_page_cursor_t *cursor_out,
                                        bool *legacy_out,
                                        size_t *undecodable_out) {
    *vals_out = NULL;
    *count_out = 0;
    *more_out = false;
    *legacy_out = false;
    *undecodable_out = 0;
    memset(cursor_out, 0, sizeof(*cursor_out));
    nodus_tier2_msg_t msg;
    memset(&msg, 0, sizeof(msg));
    if (nodus_t2_decode(raw, raw_len, &msg) != 0) {
        nodus_t2_msg_free(&msg);
        return NODUS_ERR_PROTOCOL_ERROR;
    }
    int rc = client_page_result_impl(&msg, key, owner_fp, after, true,
                                     raw, raw_len, vals_out, count_out,
                                     more_out, cursor_out, legacy_out,
                                     undecodable_out);
    nodus_t2_msg_free(&msg);
    return rc;
}

int nodus_client_test_batch_reply(const uint8_t *raw, size_t raw_len,
                                  const nodus_key_t *keys, int key_count,
                                  nodus_batch_result_t **results_out,
                                  int *result_count_out, bool *unavail_out) {
    *results_out = NULL;
    *result_count_out = 0;
    if (key_count < 0) return -1;
    memset(unavail_out, 0, (size_t)key_count * sizeof(bool));
    nodus_tier2_msg_t msg;
    memset(&msg, 0, sizeof(msg));
    if (nodus_t2_decode(raw, raw_len, &msg) != 0) {
        nodus_t2_msg_free(&msg);
        return NODUS_ERR_PROTOCOL_ERROR;
    }
    int rc = client_batch_ex_result(&msg, keys, key_count, results_out,
                                    result_count_out, unavail_out);
    nodus_t2_msg_free(&msg);
    return rc;
}
#endif /* NODUS_CLIENT_TEST_SEAM */

/* ── Batch DHT Operations ──────────────────────────────────────── */

int nodus_client_get_batch(nodus_client_t *client,
                            const nodus_key_t *keys, int key_count,
                            nodus_batch_result_t **results_out,
                            int *result_count_out) {
    if (!nodus_client_is_ready(client) || !keys || !results_out || !result_count_out)
        return -1;
    if (key_count < 1 || key_count > NODUS_MAX_BATCH_KEYS) return -1;
    *results_out = NULL;
    *result_count_out = 0;

    uint8_t *buf = malloc(CLIENT_BUF_SIZE);
    if (!buf) return -1;
    size_t len = 0;
    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    nodus_pending_t *req = alloc_pending(client, txn);
    if (!req) { free(buf); return -1; }

    nodus_t2_get_batch(txn, client->token, keys, key_count,
                        buf, CLIENT_BUF_SIZE, &len);
    if (send_request(client, buf, len) != 0) { free_pending(client, req); free(buf); return -1; }
    free(buf);

    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    if (!wait_response(client, req, client->config.request_timeout_ms)) { free_pending(client, req); return NODUS_ERR_TIMEOUT; }
    if (resp->type == 'e') { int rc = resp->error_code; free_pending(client, req); return rc; }

    if (resp->batch_keys && resp->batch_key_count > 0) {
        int n = resp->batch_key_count;
        nodus_batch_result_t *results = calloc((size_t)n, sizeof(nodus_batch_result_t));
        if (results) {
            for (int i = 0; i < n; i++) {
                memcpy(&results[i].key, &resp->batch_keys[i], sizeof(nodus_key_t));
                results[i].vals = resp->batch_vals ? resp->batch_vals[i] : NULL;
                results[i].count = resp->batch_val_counts ? resp->batch_val_counts[i] : 0;
                /* Transfer ownership */
                if (resp->batch_vals) resp->batch_vals[i] = NULL;
                if (resp->batch_val_counts) resp->batch_val_counts[i] = 0;
            }
            *results_out = results;
            *result_count_out = n;
        }
    }
    free_pending(client, req);
    return 0;
}

int nodus_client_get_batch_ex(nodus_client_t *client,
                               const nodus_key_t *keys, int key_count,
                               nodus_batch_result_t **results_out,
                               int *result_count_out,
                               bool *unavail_out) {
    if (!nodus_client_is_ready(client) || !keys || !results_out ||
        !result_count_out || !unavail_out)
        return -1;
    if (key_count < 1 || key_count > NODUS_MAX_BATCH_KEYS) return -1;
    *results_out = NULL;
    *result_count_out = 0;
    memset(unavail_out, 0, (size_t)key_count * sizeof(bool));

    uint8_t *buf = malloc(CLIENT_BUF_SIZE);
    if (!buf) return -1;
    size_t len = 0;
    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    nodus_pending_t *req = alloc_pending(client, txn);
    if (!req) { free(buf); return -1; }

    /* The request frame is nodus_client_get_batch's, byte for byte: "u" is
     * reply-only and a node that predates it simply never sends it. */
    if (nodus_t2_get_batch(txn, client->token, keys, key_count,
                            buf, CLIENT_BUF_SIZE, &len) != 0) {
        free_pending(client, req); free(buf); return -1;
    }
    if (send_request(client, buf, len) != 0) { free_pending(client, req); free(buf); return -1; }
    free(buf);

    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    if (!wait_response(client, req, client->config.request_timeout_ms)) { free_pending(client, req); return NODUS_ERR_TIMEOUT; }
    int rc = client_batch_ex_result(resp, keys, key_count, results_out,
                                    result_count_out, unavail_out);
    free_pending(client, req);
    return rc;
}

int nodus_client_count_batch(nodus_client_t *client,
                              const nodus_key_t *keys, int key_count,
                              const nodus_key_t *my_fp,
                              nodus_count_result_t **results_out,
                              int *result_count_out) {
    if (!nodus_client_is_ready(client) || !keys || !results_out || !result_count_out)
        return -1;
    if (key_count < 1 || key_count > NODUS_MAX_BATCH_KEYS) return -1;
    *results_out = NULL;
    *result_count_out = 0;

    uint8_t *buf = malloc(CLIENT_BUF_SIZE);
    if (!buf) return -1;
    size_t len = 0;
    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    nodus_pending_t *req = alloc_pending(client, txn);
    if (!req) { free(buf); return -1; }

    nodus_t2_count_batch(txn, client->token, keys, key_count, my_fp,
                          buf, CLIENT_BUF_SIZE, &len);
    if (send_request(client, buf, len) != 0) { free_pending(client, req); free(buf); return -1; }
    free(buf);

    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    if (!wait_response(client, req, client->config.request_timeout_ms)) { free_pending(client, req); return NODUS_ERR_TIMEOUT; }
    if (resp->type == 'e') { int rc = resp->error_code; free_pending(client, req); return rc; }

    if (resp->batch_keys && resp->batch_key_count > 0) {
        int n = resp->batch_key_count;
        nodus_count_result_t *results = calloc((size_t)n, sizeof(nodus_count_result_t));
        if (results) {
            for (int i = 0; i < n; i++) {
                memcpy(&results[i].key, &resp->batch_keys[i], sizeof(nodus_key_t));
                results[i].count = resp->batch_counts ? resp->batch_counts[i] : 0;
                results[i].has_mine = resp->batch_has_mine ? resp->batch_has_mine[i] : false;
            }
            *results_out = results;
            *result_count_out = n;
        }
    }
    free_pending(client, req);
    return 0;
}

void nodus_client_free_batch_result(nodus_batch_result_t *results, int count) {
    if (!results) return;
    for (int i = 0; i < count; i++) {
        if (results[i].vals) {
            for (size_t j = 0; j < results[i].count; j++)
                nodus_value_free(results[i].vals[j]);
            free(results[i].vals);
        }
    }
    free(results);
}

void nodus_client_free_count_result(nodus_count_result_t *results, int count) {
    (void)count;
    free(results);
}

/* ── New DHT: dput and dget (M5, M6) ────────────────────────────── */

/* Mark a freshly allocated slot as a dput / dget slot BEFORE its request is
 * sent, so the read thread routes the answer frames to it
 * (client_on_kad_frame). */
static void kad_slot_arm(nodus_client_t *client, nodus_pending_t *req,
                         uint8_t kind, uint8_t expect) {
    pthread_mutex_lock(&client->pending_mutex);
    req->kad_kind = kind;
    req->kad_expect = expect;
    pthread_mutex_unlock(&client->pending_mutex);
}

/* End the collection of a dput / dget slot, whether it completed or the wait
 * gave up: under ONE hold of pending_mutex the frames are detached from the
 * slot and every position is marked taken, so a frame the read thread
 * receives from now on is dropped (client_on_kad_frame) and nothing the
 * caller holds is written again. Returns the error frame's code, or 0. The
 * caller owns the returned frames and calls free_pending on the slot. */
static int kad_slot_take(nodus_client_t *client, nodus_pending_t *req,
                         uint8_t *frame[KAD_CW_MAX_GETS],
                         size_t frame_len[KAD_CW_MAX_GETS]) {
    pthread_mutex_lock(&client->pending_mutex);
    for (int i = 0; i < KAD_CW_MAX_GETS; i++) {
        frame[i] = req->kad_frame[i];
        frame_len[i] = req->kad_frame_len[i];
        req->kad_frame[i] = NULL;
        req->kad_frame_len[i] = 0;
    }
    int err = req->kad_err;
    req->kad_have = 0xFF;
    atomic_store(&req->ready, true);
    pthread_mutex_unlock(&client->pending_mutex);
    return err;
}

int nodus_client_dput(nodus_client_t *client, const kad_record_t *rec,
                      int timeout_ms, nodus_dput_result_t *out) {
    if (!out)
        return -1;
    memset(out, 0, sizeof(*out));
    if (!client || !rec || !nodus_client_is_ready(client))
        return -1;
    /* A record that is not authentic is a caller's mistake and would only
     * spend one of the node's stores of the minute (L18): never sent. */
    if (kad_record_authentic(rec, NULL) != KAD_OK) {
        QGP_LOG_ERROR(LOG_TAG, "DPUT: the record is not authentic - not sent");
        return -1;
    }
    if (timeout_ms <= 0)
        timeout_ms = NODUS_DPUT_TIMEOUT_MS;

    /* the record's map, its body, and the envelope with its token */
    size_t cap = (size_t)KAD_RECORD_CBOR_OVERHEAD + rec->body_len + 512;
    uint8_t *buf = malloc(cap);
    if (!buf)
        return -1;
    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    nodus_pending_t *req = alloc_pending(client, txn);
    if (!req) { free(buf); return -1; }
    kad_slot_arm(client, req, KAD_CW_PUT, 1);

    size_t len = 0;
    if (kad_cw_put_req_encode(txn, client->token, rec, buf, cap, &len) != 0) {
        QGP_LOG_ERROR(LOG_TAG, "DPUT encode failed (body_len=%zu)", rec->body_len);
        free_pending(client, req); free(buf); return -1;
    }
    if (send_request(client, buf, len) != 0) {
        free_pending(client, req); free(buf); return -1;
    }
    free(buf);

    (void)wait_response(client, req, timeout_ms);
    uint8_t *frame[KAD_CW_MAX_GETS];
    size_t frame_len[KAD_CW_MAX_GETS];
    int err = kad_slot_take(client, req, frame, frame_len);
    free_pending(client, req);

    int rc = NODUS_ERR_TIMEOUT;          /* no frame, no error frame: no answer */
    if (frame[0]) {
        kad_cw_put_ans_t ans;
        if (kad_cw_put_ans_decode(frame[0], frame_len[0], &ans) == KAD_OK) {
            out->outcome = (nodus_dput_outcome_t)ans.code;
            out->stored_by = ans.ack;
            out->asked = ans.asked;
            out->reason = ans.reason;
            out->has_newer_seq = ans.has_seq;
            out->newer_seq = ans.newer_seq;
            rc = 0;
        } else {
            QGP_LOG_WARN(LOG_TAG, "DPUT: the answer does not decode");
            rc = NODUS_ERR_PROTOCOL_ERROR;
        }
    } else if (err > 0) {
        out->node_error = err;
        rc = err;
    }
    for (int i = 0; i < KAD_CW_MAX_GETS; i++)
        free(frame[i]);
    return rc;
}

/* Turn one answer frame into the result of its get. Takes the frame: it is
 * either kept in res->frame (the bodies of res->recs point into it) or freed.
 * On any failure res stays zero: COULD NOT.
 *
 * Everything the plan puts on the client (4.7, Reading) is here, in this
 * order: the frame decodes; it is the answer to this position; the answer
 * does not contradict itself (FOUND needs one usable answer, EMPTY needs
 * Q); then every record passes kad_record_check_read against THIS get: a
 * record that is not authentic or not what was asked for makes the whole
 * answer COULD NOT, a record that has only expired is left out alone; last,
 * the page: "more" is refused for a read of one writer, and the cursor must
 * move past the one asked from. The signature checks run here, in the
 * caller's thread, never on the read thread. */
static void dget_classify(const nodus_dget_req_t *rq, unsigned index,
                          uint8_t *frame, size_t frame_len, uint64_t now,
                          nodus_dget_result_t *res) {
    kad_cw_get_ans_t ans;
    kad_record_t *scratch = NULL;
    kad_record_t *recs = NULL;
    size_t kept = 0, expired = 0;

    if (kad_cw_get_ans_decode(frame, frame_len, &ans) != KAD_OK ||
        ans.index != index) {
        QGP_LOG_WARN(LOG_TAG, "DGET %u: the answer does not decode", index);
        goto could_not;
    }
    if ((ans.code == KAD_GET_FOUND && ans.ok < 1) ||
        (ans.code == KAD_GET_EMPTY && ans.ok < KAD_CW_EMPTY_QUORUM)) {
        QGP_LOG_WARN(LOG_TAG, "DGET %u: the answer contradicts its own counts "
                     "(code %u, usable %u)", index, (unsigned)ans.code,
                     (unsigned)ans.ok);
        goto could_not;
    }
    if (ans.more && (rq->writer ||
                     (rq->after && nodus_key_cmp(&ans.next, rq->after) <= 0))) {
        QGP_LOG_WARN(LOG_TAG, "DGET %u: a page that does not move the cursor "
                     "forward is refused", index);
        goto could_not;
    }

    if (ans.rec_count > 0) {
        kad_request_t kr;
        memset(&kr, 0, sizeof(kr));
        kr.kind = rq->kind;
        kr.key = rq->key;
        kr.writer = rq->writer;
        kr.after = rq->after;

        scratch = malloc(sizeof(*scratch));
        recs = calloc(ans.rec_count, sizeof(*recs));
        if (!scratch || !recs)
            goto could_not;
        for (;;) {
            int r = kad_cw_recs_next(&ans.recs, scratch);
            if (r < 0)
                goto could_not;
            if (r == 0)
                break;
            switch (kad_record_check_read(scratch, &kr, now)) {
            case KAD_READ_OK:
                recs[kept++] = *scratch;
                break;
            case KAD_READ_EXPIRED:
                expired++;
                break;
            default:
                QGP_LOG_WARN(LOG_TAG, "DGET %u: a record is not authentic or "
                             "not what was asked for - answer refused", index);
                goto could_not;
            }
        }
    }

    res->outcome = (nodus_dget_outcome_t)ans.code;
    res->usable = ans.ok;
    res->asked = ans.asked;
    res->reason = ans.reason;
    res->more = ans.more;
    if (ans.more)
        res->next = ans.next;
    res->expired = expired;
    res->count = kept;
    if (kept > 0) {
        res->recs = recs;
        res->frame = frame;
        recs = NULL;
        frame = NULL;
    }
    free(scratch);
    free(recs);
    free(frame);
    return;

could_not:
    free(scratch);
    free(recs);
    free(frame);
    memset(res, 0, sizeof(*res));
}

int nodus_client_dget(nodus_client_t *client, const nodus_dget_req_t *reqs,
                      size_t n, uint64_t now, int timeout_ms,
                      nodus_dget_result_t *out) {
    if (!out || n < 1 || n > KAD_CW_MAX_GETS)
        return -1;
    memset(out, 0, n * sizeof(*out));
    if (!client || !reqs || !nodus_client_is_ready(client))
        return -1;

    kad_cw_get_t gets[KAD_CW_MAX_GETS];
    memset(gets, 0, sizeof(gets));
    for (size_t i = 0; i < n; i++) {
        if (reqs[i].kind != KAD_KIND_OWNED && reqs[i].kind != KAD_KIND_OPEN)
            return -1;
        gets[i].kind = reqs[i].kind;
        gets[i].key = reqs[i].key;
        if (reqs[i].writer) {
            gets[i].has_writer = true;
            gets[i].writer = *reqs[i].writer;
        }
        if (reqs[i].after) {
            gets[i].has_after = true;
            gets[i].after = *reqs[i].after;
        }
    }
    if (timeout_ms <= 0)
        timeout_ms = NODUS_DGET_TIMEOUT_MS;

    uint8_t buf[4096];                   /* 8 gets of at most about 240 bytes */
    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    size_t len = 0;
    if (kad_cw_get_req_encode(txn, client->token, gets, n, buf, sizeof(buf),
                              &len) != 0) {
        QGP_LOG_ERROR(LOG_TAG, "DGET encode failed (%zu gets)", n);
        return -1;
    }
    nodus_pending_t *req = alloc_pending(client, txn);
    if (!req)
        return -1;
    kad_slot_arm(client, req, KAD_CW_GET, (uint8_t)n);
    if (send_request(client, buf, len) != 0) {
        free_pending(client, req);
        return -1;
    }

    (void)wait_response(client, req, timeout_ms);
    uint8_t *frame[KAD_CW_MAX_GETS];
    size_t frame_len[KAD_CW_MAX_GETS];
    int err = kad_slot_take(client, req, frame, frame_len);
    free_pending(client, req);
    if (now == 0)
        now = nodus_time_now();          /* the time of the check, not of the ask */

    int rc = 0;
    for (size_t i = 0; i < n; i++) {
        if (frame[i]) {
            dget_classify(&reqs[i], (unsigned)i, frame[i], frame_len[i], now,
                          &out[i]);
            frame[i] = NULL;             /* taken by dget_classify */
        } else {
            out[i].node_error = err;
            rc = err > 0 ? err : NODUS_ERR_TIMEOUT;
        }
    }
    for (int i = (int)n; i < KAD_CW_MAX_GETS; i++)
        free(frame[i]);                  /* positions that were not asked */
    return rc;
}

void nodus_dget_results_free(nodus_dget_result_t *out, size_t n) {
    if (!out)
        return;
    for (size_t i = 0; i < n; i++) {
        free(out[i].recs);
        free(out[i].frame);
        memset(&out[i], 0, sizeof(out[i]));
    }
}

/* Track subscription in client->listen_keys[] so resubscribe_all() retries
 * it after reconnect. Safe to call from both success and timeout paths. */
static void track_listen_key(nodus_client_t *client, const nodus_key_t *key) {
    if (client->listen_count >= NODUS_CLIENT_MAX_LISTENS) return;
    for (int i = 0; i < client->listen_count; i++) {
        if (nodus_key_cmp(&client->listen_keys[i], key) == 0) return;
    }
    client->listen_keys[client->listen_count++] = *key;
}

int nodus_client_listen(nodus_client_t *client, const nodus_key_t *key) {
    if (!nodus_client_is_ready(client) || !key) return -1;

    uint8_t *buf = malloc(CLIENT_BUF_SIZE);
    if (!buf) return -1;
    size_t len = 0;
    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    nodus_pending_t *req = alloc_pending(client, txn);
    if (!req) { free(buf); return -1; }

    nodus_t2_listen(txn, client->token, key,
                     buf, CLIENT_BUF_SIZE, &len);
    if (send_request(client, buf, len) != 0) { free_pending(client, req); free(buf); return -1; }
    free(buf);

    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    if (!wait_response(client, req, client->config.request_timeout_ms)) {
        /* Timeout: the LISTEN may or may not have been processed by the
         * server. Track the key anyway so (a) push events that arrive
         * before listen_ok are dispatched correctly, and (b) the next
         * reconnect resubscribes via resubscribe_all(). The alternative
         * is silent push loss until the caller retries by some other
         * code path. */
        track_listen_key(client, key);
        free_pending(client, req);
        return NODUS_ERR_TIMEOUT;
    }
    if (resp->type == 'e') {
        /* Server actively rejected — do NOT track. */
        int rc = resp->error_code;
        free_pending(client, req);
        return rc;
    }

    track_listen_key(client, key);
    free_pending(client, req);
    return 0;
}

int nodus_client_unlisten(nodus_client_t *client, const nodus_key_t *key) {
    if (!nodus_client_is_ready(client) || !key) return -1;

    uint8_t *buf = malloc(CLIENT_BUF_SIZE);
    if (!buf) return -1;
    size_t len = 0;
    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    nodus_pending_t *req = alloc_pending(client, txn);
    if (!req) { free(buf); return -1; }

    nodus_t2_unlisten(txn, client->token, key,
                       buf, CLIENT_BUF_SIZE, &len);
    if (send_request(client, buf, len) != 0) { free_pending(client, req); free(buf); return -1; }
    free(buf);

    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    if (!wait_response(client, req, client->config.request_timeout_ms)) { free_pending(client, req); return NODUS_ERR_TIMEOUT; }
    if (resp->type == 'e') { int rc = resp->error_code; free_pending(client, req); return rc; }

    /* Remove from tracking */
    for (int i = 0; i < client->listen_count; i++) {
        if (nodus_key_cmp(&client->listen_keys[i], key) == 0) {
            client->listen_keys[i] = client->listen_keys[--client->listen_count];
            break;
        }
    }
    free_pending(client, req);
    return 0;
}

int nodus_client_get_servers(nodus_client_t *client,
                              nodus_server_endpoint_t *endpoints_out,
                              int max_count, int *count_out) {
    if (!nodus_client_is_ready(client) || !endpoints_out || !count_out) return -1;
    *count_out = 0;

    uint8_t *buf = malloc(CLIENT_BUF_SIZE);
    if (!buf) return -1;
    size_t len = 0;
    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    nodus_pending_t *req = alloc_pending(client, txn);
    if (!req) { free(buf); return -1; }

    nodus_t2_servers(txn, client->token,
                      buf, CLIENT_BUF_SIZE, &len);
    if (send_request(client, buf, len) != 0) { free_pending(client, req); free(buf); return -1; }
    free(buf);

    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    if (!wait_response(client, req, client->config.request_timeout_ms)) { free_pending(client, req); return NODUS_ERR_TIMEOUT; }
    if (resp->type == 'e') { int rc = resp->error_code; free_pending(client, req); return rc; }

    int n = resp->server_count < max_count ? resp->server_count : max_count;
    for (int i = 0; i < n; i++) {
        memset(&endpoints_out[i], 0, sizeof(endpoints_out[i]));
        strncpy(endpoints_out[i].ip, resp->servers[i].ip,
                sizeof(endpoints_out[i].ip) - 1);
        endpoints_out[i].port = resp->servers[i].tcp_port;
    }
    *count_out = n;
    free_pending(client, req);
    return 0;
}

/* ── Channel Operations ─────────────────────────────────────────── */

int nodus_client_ch_create(nodus_client_t *client,
                            const uint8_t uuid[NODUS_UUID_BYTES]) {
    if (!nodus_client_is_ready(client) || !uuid) return -1;

    uint8_t *buf = malloc(CLIENT_BUF_SIZE);
    if (!buf) return -1;
    size_t len = 0;
    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    nodus_pending_t *req = alloc_pending(client, txn);
    if (!req) { free(buf); return -1; }

    nodus_t2_ch_create(txn, client->token, uuid, false,
                        NULL, NULL, false,
                        buf, CLIENT_BUF_SIZE, &len);
    if (send_request(client, buf, len) != 0) { free_pending(client, req); free(buf); return -1; }
    free(buf);

    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    if (!wait_response(client, req, client->config.request_timeout_ms)) { free_pending(client, req); return NODUS_ERR_TIMEOUT; }
    if (resp->type == 'e') { int rc = resp->error_code; free_pending(client, req); return rc; }
    free_pending(client, req);
    return 0;
}

int nodus_client_ch_get(nodus_client_t *client,
                         const uint8_t uuid[NODUS_UUID_BYTES],
                         nodus_channel_meta_t *meta_out) {
    if (!nodus_client_is_ready(client) || !uuid || !meta_out) return -1;
    memset(meta_out, 0, sizeof(*meta_out));

    uint8_t *buf = malloc(CLIENT_BUF_SIZE);
    if (!buf) return -1;
    size_t len = 0;
    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    nodus_pending_t *req = alloc_pending(client, txn);
    if (!req) { free(buf); return -1; }

    nodus_t2_ch_get(txn, client->token, uuid,
                     buf, CLIENT_BUF_SIZE, &len);
    if (send_request(client, buf, len) != 0) { free_pending(client, req); free(buf); return -1; }
    free(buf);

    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    if (!wait_response(client, req, client->config.request_timeout_ms)) { free_pending(client, req); return NODUS_ERR_TIMEOUT; }
    if (resp->type == 'e') { int rc = resp->error_code; free_pending(client, req); return rc; }

    /* Response uses ch_list_ok format with count=1 */
    if (resp->ch_metas && resp->ch_meta_count > 0) {
        *meta_out = resp->ch_metas[0];
        free(resp->ch_metas);
        resp->ch_metas = NULL;
        resp->ch_meta_count = 0;
    } else {
        free_pending(client, req);
        return NODUS_ERR_NOT_FOUND;
    }

    free_pending(client, req);
    return 0;
}

int nodus_client_ch_list(nodus_client_t *client,
                          int offset, int limit,
                          nodus_channel_meta_t **metas_out,
                          size_t *count_out) {
    if (!nodus_client_is_ready(client) || !metas_out || !count_out) return -1;
    *metas_out = NULL;
    *count_out = 0;

    uint8_t *buf = malloc(CLIENT_BUF_SIZE);
    if (!buf) return -1;
    size_t len = 0;
    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    nodus_pending_t *req = alloc_pending(client, txn);
    if (!req) { free(buf); return -1; }

    nodus_t2_ch_list(txn, client->token, offset, limit,
                      buf, CLIENT_BUF_SIZE, &len);
    if (send_request(client, buf, len) != 0) { free_pending(client, req); free(buf); return -1; }
    free(buf);

    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    if (!wait_response(client, req, client->config.request_timeout_ms)) { free_pending(client, req); return NODUS_ERR_TIMEOUT; }
    if (resp->type == 'e') { int rc = resp->error_code; free_pending(client, req); return rc; }

    /* Transfer ownership of metas array to caller */
    if (resp->ch_metas && resp->ch_meta_count > 0) {
        *metas_out = resp->ch_metas;
        *count_out = resp->ch_meta_count;
        resp->ch_metas = NULL;  /* Prevent msg_free from freeing */
        resp->ch_meta_count = 0;
    }

    free_pending(client, req);
    return 0;
}

int nodus_client_ch_search(nodus_client_t *client,
                            const char *query,
                            int offset, int limit,
                            nodus_channel_meta_t **metas_out,
                            size_t *count_out) {
    if (!nodus_client_is_ready(client) || !query || !metas_out || !count_out) return -1;
    *metas_out = NULL;
    *count_out = 0;

    uint8_t *buf = malloc(CLIENT_BUF_SIZE);
    if (!buf) return -1;
    size_t len = 0;
    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    nodus_pending_t *req = alloc_pending(client, txn);
    if (!req) { free(buf); return -1; }

    nodus_t2_ch_search(txn, client->token, query, offset, limit,
                        buf, CLIENT_BUF_SIZE, &len);
    if (send_request(client, buf, len) != 0) { free_pending(client, req); free(buf); return -1; }
    free(buf);

    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    if (!wait_response(client, req, client->config.request_timeout_ms)) { free_pending(client, req); return NODUS_ERR_TIMEOUT; }
    if (resp->type == 'e') { int rc = resp->error_code; free_pending(client, req); return rc; }

    /* Transfer ownership of metas array to caller */
    if (resp->ch_metas && resp->ch_meta_count > 0) {
        *metas_out = resp->ch_metas;
        *count_out = resp->ch_meta_count;
        resp->ch_metas = NULL;
        resp->ch_meta_count = 0;
    }

    free_pending(client, req);
    return 0;
}

int nodus_client_ch_post(nodus_client_t *client,
                          const uint8_t ch_uuid[NODUS_UUID_BYTES],
                          const uint8_t post_uuid[NODUS_UUID_BYTES],
                          const uint8_t *body, size_t body_len,
                          uint64_t timestamp, const nodus_sig_t *sig,
                          uint64_t *received_at_out) {
    if (!nodus_client_is_ready(client) || !ch_uuid || !body) return -1;

    uint8_t *buf = malloc(CLIENT_BUF_SIZE);
    if (!buf) return -1;
    size_t len = 0;
    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    nodus_pending_t *req = alloc_pending(client, txn);
    if (!req) { free(buf); return -1; }

    nodus_t2_ch_post(txn, client->token, ch_uuid, post_uuid,
                      body, body_len, timestamp, sig,
                      buf, CLIENT_BUF_SIZE, &len);
    if (send_request(client, buf, len) != 0) { free_pending(client, req); free(buf); return -1; }
    free(buf);

    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    if (!wait_response(client, req, client->config.request_timeout_ms)) { free_pending(client, req); return NODUS_ERR_TIMEOUT; }
    if (resp->type == 'e') { int rc = resp->error_code; free_pending(client, req); return rc; }

    if (received_at_out) *received_at_out = resp->ch_received_at;
    free_pending(client, req);
    return 0;
}

int nodus_client_ch_get_posts(nodus_client_t *client,
                               const uint8_t uuid[NODUS_UUID_BYTES],
                               uint64_t since_received_at, int max_count,
                               nodus_channel_post_t **posts_out,
                               size_t *count_out) {
    if (!nodus_client_is_ready(client) || !uuid || !posts_out || !count_out)
        return -1;
    *posts_out = NULL;
    *count_out = 0;

    uint8_t *buf = malloc(CLIENT_BUF_SIZE);
    if (!buf) return -1;
    size_t len = 0;
    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    nodus_pending_t *req = alloc_pending(client, txn);
    if (!req) { free(buf); return -1; }

    nodus_t2_ch_get_posts(txn, client->token, uuid, since_received_at, max_count,
                           buf, CLIENT_BUF_SIZE, &len);
    if (send_request(client, buf, len) != 0) { free_pending(client, req); free(buf); return -1; }
    free(buf);

    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    if (!wait_response(client, req, client->config.request_timeout_ms)) { free_pending(client, req); return NODUS_ERR_TIMEOUT; }
    if (resp->type == 'e') { int rc = resp->error_code; free_pending(client, req); return rc; }

    if (resp->ch_posts && resp->ch_post_count > 0) {
        /* Transfer ownership */
        *posts_out = resp->ch_posts;
        *count_out = resp->ch_post_count;
        resp->ch_posts = NULL;
        resp->ch_post_count = 0;
    }
    free_pending(client, req);
    return 0;
}

int nodus_client_ch_subscribe(nodus_client_t *client,
                               const uint8_t uuid[NODUS_UUID_BYTES]) {
    if (!nodus_client_is_ready(client) || !uuid) return -1;

    uint8_t *buf = malloc(CLIENT_BUF_SIZE);
    if (!buf) return -1;
    size_t len = 0;
    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    nodus_pending_t *req = alloc_pending(client, txn);
    if (!req) { free(buf); return -1; }

    nodus_t2_ch_subscribe(txn, client->token, uuid,
                           buf, CLIENT_BUF_SIZE, &len);
    if (send_request(client, buf, len) != 0) { free_pending(client, req); free(buf); return -1; }
    free(buf);

    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    if (!wait_response(client, req, client->config.request_timeout_ms)) { free_pending(client, req); return NODUS_ERR_TIMEOUT; }
    if (resp->type == 'e') { int rc = resp->error_code; free_pending(client, req); return rc; }

    /* Track for re-subscribe on reconnect */
    if (client->ch_sub_count < NODUS_CLIENT_MAX_CH_SUBS) {
        bool found = false;
        for (int i = 0; i < client->ch_sub_count; i++) {
            if (memcmp(client->ch_subs[i], uuid, NODUS_UUID_BYTES) == 0) {
                found = true;
                break;
            }
        }
        if (!found) {
            memcpy(client->ch_subs[client->ch_sub_count], uuid, NODUS_UUID_BYTES);
            client->ch_sub_count++;
        }
    }
    free_pending(client, req);
    return 0;
}

int nodus_client_ch_unsubscribe(nodus_client_t *client,
                                 const uint8_t uuid[NODUS_UUID_BYTES]) {
    if (!nodus_client_is_ready(client) || !uuid) return -1;

    uint8_t *buf = malloc(CLIENT_BUF_SIZE);
    if (!buf) return -1;
    size_t len = 0;
    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    nodus_pending_t *req = alloc_pending(client, txn);
    if (!req) { free(buf); return -1; }

    nodus_t2_ch_unsubscribe(txn, client->token, uuid,
                              buf, CLIENT_BUF_SIZE, &len);
    if (send_request(client, buf, len) != 0) { free_pending(client, req); free(buf); return -1; }
    free(buf);

    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    if (!wait_response(client, req, client->config.request_timeout_ms)) { free_pending(client, req); return NODUS_ERR_TIMEOUT; }
    if (resp->type == 'e') { int rc = resp->error_code; free_pending(client, req); return rc; }

    /* Remove from tracking */
    for (int i = 0; i < client->ch_sub_count; i++) {
        if (memcmp(client->ch_subs[i], uuid, NODUS_UUID_BYTES) == 0) {
            memcpy(client->ch_subs[i], client->ch_subs[--client->ch_sub_count],
                   NODUS_UUID_BYTES);
            break;
        }
    }
    free_pending(client, req);
    return 0;
}

/* ── Utility ────────────────────────────────────────────────────── */

const char *nodus_client_fingerprint(const nodus_client_t *client) {
    return client ? client->identity.fingerprint : NULL;
}

void nodus_client_free_posts(nodus_channel_post_t *posts, size_t count) {
    if (!posts) return;
    for (size_t i = 0; i < count; i++)
        free(posts[i].body);
    free(posts);
}

/* ── Presence Operations ─────────────────────────────────────────── */

int nodus_client_presence_query(nodus_client_t *client,
                                  const nodus_key_t *fps, int count,
                                  nodus_presence_result_t *result) {
    if (!nodus_client_is_ready(client) || !fps || !result || count <= 0)
        return -1;
    if (count > NODUS_PRESENCE_MAX_QUERY)
        count = NODUS_PRESENCE_MAX_QUERY;

    memset(result, 0, sizeof(*result));
    result->total_queried = count;

    /* Encode pq request using T2 encoder */
    uint8_t *buf = malloc(CLIENT_BUF_SIZE);
    if (!buf) return -1;
    size_t buf_len = 0;
    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    nodus_pending_t *req = alloc_pending(client, txn);
    if (!req) { free(buf); return -1; }

    if (nodus_t2_presence_query(txn, client->token,
                                  fps, count, buf, CLIENT_BUF_SIZE, &buf_len) != 0) {
        free_pending(client, req); free(buf); return -1;
    }

    if (send_request(client, buf, buf_len) != 0) {
        free_pending(client, req); free(buf); return -1;
    }
    free(buf);

    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    if (!wait_response(client, req, 10000)) { free_pending(client, req); return NODUS_ERR_TIMEOUT; }
    if (resp->type == 'e') { int rc = resp->error_code; free_pending(client, req); return rc; }

    /* Parse result from T2-decoded fields */
    if (resp->pq_fps && resp->pq_count > 0) {
        result->online_count = resp->pq_count;
        result->entries = calloc((size_t)resp->pq_count,
                                   sizeof(nodus_presence_entry_result_t));
        if (result->entries) {
            for (int i = 0; i < resp->pq_count; i++) {
                result->entries[i].fp = resp->pq_fps[i];
                result->entries[i].online = resp->pq_online ? resp->pq_online[i] : true;
                result->entries[i].peer_index = resp->pq_peers ? resp->pq_peers[i] : 0;
                result->entries[i].last_seen = resp->pq_last_seen ? resp->pq_last_seen[i] : 0;
            }
        }
    }

    /* Parse offline-seen entries */
    if (resp->os_fps && resp->os_count > 0) {
        result->offline_seen_count = resp->os_count;
        result->offline_seen = calloc((size_t)resp->os_count,
                                        sizeof(nodus_presence_entry_result_t));
        if (result->offline_seen) {
            for (int i = 0; i < resp->os_count; i++) {
                result->offline_seen[i].fp = resp->os_fps[i];
                result->offline_seen[i].online = false;
                result->offline_seen[i].last_seen = resp->os_last_seen ? resp->os_last_seen[i] : 0;
            }
        }
    }

    free_pending(client, req);
    return 0;
}

void nodus_client_free_presence_result(nodus_presence_result_t *result) {
    if (!result) return;
    free(result->entries);
    result->entries = NULL;
    result->online_count = 0;
    free(result->offline_seen);
    result->offline_seen = NULL;
    result->offline_seen_count = 0;
}

/* ── Media Operations ──────────────────────────────────────────────── */

int nodus_client_media_put(nodus_client_t *client,
                           const uint8_t content_hash[64],
                           uint32_t chunk_index, uint32_t chunk_count,
                           uint64_t total_size, uint8_t media_type,
                           bool encrypted, uint32_t ttl,
                           const uint8_t *data, size_t data_len,
                           const nodus_sig_t *sig,
                           bool *complete_out,
                           nodus_media_progress_cb progress_cb,
                           void *progress_user_data) {
    if (!nodus_client_is_ready(client)) {
        QGP_LOG_ERROR(LOG_TAG, "media_put: client not ready");
        return -1;
    }
    if (!content_hash || !data || !sig) {
        QGP_LOG_ERROR(LOG_TAG, "media_put: NULL param (hash=%p, data=%p, sig=%p)",
                      (void*)content_hash, (void*)data, (void*)sig);
        return -1;
    }
    if (complete_out) *complete_out = false;

    uint8_t *buf = malloc(CLIENT_BUF_SIZE_PUT);
    if (!buf) {
        QGP_LOG_ERROR(LOG_TAG, "media_put: malloc failed (%d bytes)", CLIENT_BUF_SIZE_PUT);
        return -1;
    }
    size_t len = 0;
    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    nodus_pending_t *req = alloc_pending(client, txn);
    if (!req) {
        QGP_LOG_ERROR(LOG_TAG, "media_put: alloc_pending failed (all slots busy)");
        free(buf); return -1;
    }

    if (nodus_t2_media_put(txn, client->token, content_hash,
                           chunk_index, chunk_count, total_size,
                           media_type, ttl, encrypted,
                           data, data_len, sig,
                           buf, CLIENT_BUF_SIZE_PUT, &len) != 0) {
        QGP_LOG_ERROR(LOG_TAG, "media_put encode failed (chunk=%u, data_len=%zu)",
                      chunk_index, data_len);
        free_pending(client, req); free(buf); return -1;
    }
    QGP_LOG_DEBUG(LOG_TAG, "media_put: encoded %zu bytes for chunk %u/%u",
                  len, chunk_index, chunk_count);
    if (send_request_progress(client, buf, len,
                              (nodus_tcp_progress_cb)progress_cb,
                              progress_user_data) != 0) {
        QGP_LOG_ERROR(LOG_TAG, "media_put: send failed (chunk=%u, encoded_len=%zu)",
                      chunk_index, len);
        send_progress_release(client, (nodus_tcp_progress_cb)progress_cb, progress_user_data);
        free_pending(client, req); free(buf); return -1;
    }
    free(buf);

    /* Dynamic timeout: base 30s + ~20KB/s for data payload */
    int media_timeout = client->config.request_timeout_ms;
    if (media_timeout < 30000) media_timeout = 30000;
    media_timeout += (int)(data_len / 50);  /* +20ms per KB */
    QGP_LOG_DEBUG(LOG_TAG, "media_put: waiting for response (timeout=%dms, data_len=%zu)",
                  media_timeout, data_len);

    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    const bool answered = wait_response(client, req, media_timeout);
    /* progress_user_data is the caller's (a stack context): from here on no
     * report may reach it, whatever the outcome below. */
    send_progress_release(client, (nodus_tcp_progress_cb)progress_cb, progress_user_data);
    if (!answered) {
        QGP_LOG_ERROR(LOG_TAG, "media_put: client timeout after %dms (chunk=%u)",
                      media_timeout, chunk_index);
        free_pending(client, req); return NODUS_ERR_TIMEOUT;
    }
    if (resp->type == 'e') {
        int rc = resp->error_code;
        QGP_LOG_ERROR(LOG_TAG, "media_put: server error %d for chunk %u", rc, chunk_index);
        free_pending(client, req); return rc;
    }
    if (complete_out) *complete_out = resp->media_complete;
    free_pending(client, req);
    return 0;
}

int nodus_client_media_get_meta(nodus_client_t *client,
                                const uint8_t content_hash[64],
                                nodus_media_meta_t *meta_out) {
    if (!nodus_client_is_ready(client) || !content_hash || !meta_out)
        return -1;
    memset(meta_out, 0, sizeof(*meta_out));

    uint8_t *buf = malloc(CLIENT_BUF_SIZE);
    if (!buf) return -1;
    size_t len = 0;
    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    nodus_pending_t *req = alloc_pending(client, txn);
    if (!req) { free(buf); return -1; }

    if (nodus_t2_media_get_meta(txn, client->token, content_hash,
                                buf, CLIENT_BUF_SIZE, &len) != 0) {
        QGP_LOG_ERROR(LOG_TAG, "media_get_meta encode failed");
        free_pending(client, req); free(buf); return -1;
    }
    if (send_request(client, buf, len) != 0) { free_pending(client, req); free(buf); return -1; }
    free(buf);

    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    if (!wait_response(client, req, client->config.request_timeout_ms)) {
        free_pending(client, req); return NODUS_ERR_TIMEOUT;
    }
    if (resp->type == 'e') {
        int rc = resp->error_code;
        free_pending(client, req); return rc;
    }

    memcpy(meta_out->content_hash, resp->media_hash, 64);
    meta_out->media_type   = resp->media_type;
    meta_out->total_size   = resp->media_total_size;
    meta_out->chunk_count  = resp->media_chunk_count;
    meta_out->encrypted    = resp->media_encrypted;
    meta_out->ttl          = resp->ttl;
    meta_out->complete     = resp->media_complete;

    free_pending(client, req);
    return 0;
}

int nodus_client_media_get_chunk(nodus_client_t *client,
                                 const uint8_t content_hash[64],
                                 uint32_t chunk_index,
                                 uint8_t **data_out, size_t *data_len_out) {
    if (!nodus_client_is_ready(client) || !content_hash || !data_out || !data_len_out)
        return -1;
    *data_out = NULL;
    *data_len_out = 0;

    uint8_t *buf = malloc(CLIENT_BUF_SIZE);
    if (!buf) return -1;
    size_t len = 0;
    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    nodus_pending_t *req = alloc_pending(client, txn);
    if (!req) { free(buf); return -1; }

    if (nodus_t2_media_get_chunk(txn, client->token, content_hash, chunk_index,
                                 buf, CLIENT_BUF_SIZE, &len) != 0) {
        QGP_LOG_ERROR(LOG_TAG, "media_get_chunk encode failed (chunk=%u)", chunk_index);
        free_pending(client, req); free(buf); return -1;
    }
    if (send_request(client, buf, len) != 0) { free_pending(client, req); free(buf); return -1; }
    free(buf);

    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    if (!wait_response(client, req, client->config.request_timeout_ms)) {
        free_pending(client, req); return NODUS_ERR_TIMEOUT;
    }
    if (resp->type == 'e') {
        int rc = resp->error_code;
        free_pending(client, req); return rc;
    }

    /* Copy data before freeing response (resp->data freed by nodus_t2_msg_free) */
    if (resp->data && resp->data_len > 0) {
        *data_out = malloc(resp->data_len);
        if (!*data_out) { free_pending(client, req); return -1; }
        memcpy(*data_out, resp->data, resp->data_len);
        *data_len_out = resp->data_len;
    } else {
        free_pending(client, req);
        return NODUS_ERR_NOT_FOUND;
    }

    free_pending(client, req);
    return 0;
}

int nodus_client_media_exists(nodus_client_t *client,
                              const uint8_t content_hash[64],
                              bool *exists_out) {
    if (!client || !content_hash || !exists_out) return -1;
    *exists_out = false;

    nodus_media_meta_t meta;
    int rc = nodus_client_media_get_meta(client, content_hash, &meta);
    if (rc == 0) {
        *exists_out = true;
        return 0;
    }
    if (rc == NODUS_ERR_NOT_FOUND) {
        *exists_out = false;
        return 0;
    }
    return rc;
}

/* ── DNAC Operations ─────────────────────────────────────────────── */

/**
 * Helper: find the "r" response map in raw CBOR payload.
 * On success, decoder is positioned at first entry of "r" map.
 * Returns 0 on success, -1 if "r" not found or not a map.
 */
/* The reply envelope, checked whole before any field is read from it (C-09,
 * C-10): the outer map must be well formed from its first byte to its last.
 *   - every key is a text string (a container key would otherwise be read as
 *     a header only, and its children taken for further envelope pairs: a
 *     nested "r" could then shadow the real one);
 *   - "r" appears once;
 *   - every value is stepped over whole (negative integers included, as the
 *     skip below allows them: an honest reply may carry one in an unknown
 *     key), and the declared pairs are all present: END where a key or a
 *     value is owed is an error;
 *   - nothing follows the outer map.
 * The decoder limit is raised to the largest any reply decoder uses (the
 * dnac_state_proof reply carries more than the default item count); a raised
 * decoder also turns END inside a value into an error. Returns 0 or -1. */
static int envelope_strict(const uint8_t *raw, size_t raw_len) {
    cbor_decoder_t dec;
    cbor_decoder_init(&dec, raw, raw_len);
    cbor_decoder_set_max_items(&dec, NODUS_CBOR_MAX_ITEMS_STATE_PROOF);

    cbor_item_t top = cbor_decode_next(&dec);
    if (top.type != CBOR_ITEM_MAP) return -1;

    bool seen_r = false;
    for (size_t i = 0; i < top.count; i++) {
        cbor_item_t key = cbor_decode_next(&dec);
        if (key.type != CBOR_ITEM_TSTR) return -1;
        if (key.tstr.len == 1 && key.tstr.ptr[0] == 'r') {
            if (seen_r) return -1;
            seen_r = true;
        }
        cbor_decode_skip_signed(&dec, NULL);
        if (dec.error) return -1;
    }
    if (dec.error || dec.pos != dec.len) return -1;
    return 0;
}

static int find_response_map(const uint8_t *raw, size_t raw_len,
                              cbor_decoder_t *dec, size_t *map_count) {
    if (envelope_strict(raw, raw_len) != 0) return -1;

    cbor_decoder_init(dec, raw, raw_len);
    cbor_item_t top = cbor_decode_next(dec);
    if (top.type != CBOR_ITEM_MAP) return -1;

    for (size_t i = 0; i < top.count; i++) {
        cbor_item_t key = cbor_decode_next(dec);
        if (key.type == CBOR_ITEM_TSTR &&
            key.tstr.len == 1 && key.tstr.ptr[0] == 'r') {
            cbor_item_t rmap = cbor_decode_next(dec);
            if (rmap.type != CBOR_ITEM_MAP) return -1;
            *map_count = rmap.count;
            return 0;
        }
        cbor_decode_skip_signed(dec, NULL);
    }
    return -1;
}

int nodus_client_reply_value_shape(const uint8_t *raw, size_t raw_len,
                                   nodus_reply_value_shape_t *out) {
    if (!raw || !out) return -1;
    memset(out, 0, sizeof(*out));

    cbor_decoder_t top_dec;
    cbor_decoder_init(&top_dec, raw, raw_len);
    if (cbor_decode_peek(&top_dec) != CBOR_ITEM_MAP) return -1;
    /* find_response_map answers -1 for a malformed envelope too, which
     * below reads as "a map without r: no result" — a malformed envelope is
     * an error, not an empty result. */
    if (envelope_strict(raw, raw_len) != 0) return -1;

    cbor_decoder_t dec;
    size_t n = 0;
    if (find_response_map(raw, raw_len, &dec, &n) != 0)
        return 0;                           /* a map without "r": no result */
    out->has_r = true;

    for (size_t i = 0; i < n; i++) {
        cbor_item_t k = cbor_decode_next(&dec);
        if (k.type == CBOR_ITEM_ERROR || k.type == CBOR_ITEM_END) return -1;
        if (k.type == CBOR_ITEM_TSTR && k.tstr.len == 3 &&
            memcmp(k.tstr.ptr, "val", 3) == 0) {
            out->has_val = true;
            cbor_item_type_t t = cbor_decode_peek(&dec);
            if (t == CBOR_ITEM_BSTR) {
                out->val_is_bstr = true;
                cbor_decode_next(&dec);
            } else if (t == CBOR_ITEM_ERROR || t == CBOR_ITEM_END) {
                return -1;
            } else {
                cbor_decode_skip(&dec);
            }
        } else if (k.type == CBOR_ITEM_TSTR && k.tstr.len == 4 &&
                   memcmp(k.tstr.ptr, "vals", 4) == 0) {
            if (cbor_decode_peek(&dec) != CBOR_ITEM_ARRAY) {
                cbor_decode_skip(&dec);
                continue;
            }
            cbor_item_t arr = cbor_decode_next(&dec);
            out->has_vals = true;
            out->vals_total = arr.count;
            for (size_t j = 0; j < arr.count; j++) {
                cbor_item_type_t t = cbor_decode_peek(&dec);
                if (t == CBOR_ITEM_ERROR || t == CBOR_ITEM_END) return -1;
                if (t == CBOR_ITEM_BSTR) {
                    out->vals_bstr++;
                    cbor_decode_next(&dec);
                } else {
                    cbor_decode_skip(&dec);
                }
            }
        } else {
            cbor_decode_skip(&dec);
        }
    }
    return 0;
}

/** Helper: encode DNAC query header + token + args map start */
static void enc_dnac_query(cbor_encoder_t *enc, uint32_t txn,
                            const uint8_t *token, const char *method,
                            size_t args_count) {
    cbor_encode_map(enc, 5);  /* t, y, q, tok, a */
    cbor_encode_cstr(enc, "t");   cbor_encode_uint(enc, txn);
    cbor_encode_cstr(enc, "y");   cbor_encode_cstr(enc, "q");
    cbor_encode_cstr(enc, "q");   cbor_encode_cstr(enc, method);
    cbor_encode_cstr(enc, "tok"); cbor_encode_bstr(enc, token, NODUS_SESSION_TOKEN_LEN);
    cbor_encode_cstr(enc, "a");   cbor_encode_map(enc, args_count);
}

int nodus_client_dnac_spend(nodus_client_t *client,
                              const uint8_t *tx_hash,
                              const uint8_t *tx_data, uint32_t tx_len,
                              const nodus_pubkey_t *sender_pk,
                              const nodus_sig_t *sender_sig,
                              uint64_t fee,
                              nodus_dnac_spend_result_t *result_out) {
    return nodus_client_dnac_spend_ex(client, tx_hash, tx_data, tx_len,
                                      sender_pk, sender_sig, fee,
                                      result_out, NULL, 0);
}

int nodus_client_dnac_spend_ex(nodus_client_t *client,
                                 const uint8_t *tx_hash,
                                 const uint8_t *tx_data, uint32_t tx_len,
                                 const nodus_pubkey_t *sender_pk,
                                 const nodus_sig_t *sender_sig,
                                 uint64_t fee,
                                 nodus_dnac_spend_result_t *result_out,
                                 char *err_msg, size_t err_cap) {
    if (err_msg && err_cap > 0) err_msg[0] = '\0';
    if (!nodus_client_is_ready(client) || !tx_hash || !tx_data ||
        !sender_pk || !sender_sig || !result_out)
        return -1;

    memset(result_out, 0, sizeof(*result_out));

    uint8_t *buf = malloc(CLIENT_BUF_SIZE);
    if (!buf) return -1;
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, CLIENT_BUF_SIZE);
    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    nodus_pending_t *req = alloc_pending(client, txn);
    if (!req) { free(buf); return -1; }

    enc_dnac_query(&enc, txn, client->token, "dnac_spend", 5);

    cbor_encode_cstr(&enc, "tx");
    cbor_encode_bstr(&enc, tx_data, tx_len);
    cbor_encode_cstr(&enc, "hash");
    cbor_encode_bstr(&enc, tx_hash, NODUS_T3_TX_HASH_LEN);
    cbor_encode_cstr(&enc, "pk");
    cbor_encode_bstr(&enc, sender_pk->bytes, NODUS_PK_BYTES);
    cbor_encode_cstr(&enc, "sig");
    cbor_encode_bstr(&enc, sender_sig->bytes, NODUS_SIG_BYTES);
    cbor_encode_cstr(&enc, "fee");
    cbor_encode_uint(&enc, fee);

    size_t len = cbor_encoder_len(&enc);
    if (len == 0) { free_pending(client, req); free(buf); return -1; }
    if (send_request(client, buf, len) != 0) { free_pending(client, req); free(buf); return -1; }
    free(buf);

    /* Mempool block timer (5s) + BFT round + mesh stabilization */
    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    if (!wait_response(client, req, 60000)) { free_pending(client, req); return NODUS_ERR_TIMEOUT; }
    if (resp->type == 'e') {
        /* the node's own text (a CheckTx refusal reads "CheckTx code N",
         * nodus_witness_handlers.c handle_dnac_spend) — copied before the
         * pending slot that owns `resp` is freed */
        if (err_msg && err_cap > 0)
            snprintf(err_msg, err_cap, "%s", resp->error_msg);
        int rc = client_error_rc(resp);
        free_pending(client, req);
        return rc;
    }

    /* Decode spend result from raw response */
    cbor_decoder_t dec;
    size_t mc;
    if (find_response_map(req->raw_response, req->raw_response_len,
                           &dec, &mc) != 0) {
        free_pending(client, req);
        return NODUS_ERR_PROTOCOL_ERROR;
    }

    /* status 0 is APPROVED and result_out is zeroed above, so a reply
     * without a readable "status" must not read as acceptance. */
    bool has_status = false;
    for (size_t i = 0; i < mc; i++) {
        cbor_item_t key = cbor_decode_next(&dec);
        if (key.type != CBOR_ITEM_TSTR) { cbor_decode_skip(&dec); continue; }

        if (key.tstr.len == 6 && memcmp(key.tstr.ptr, "status", 6) == 0) {
            cbor_item_t v = cbor_decode_next(&dec);
            if (v.type == CBOR_ITEM_UINT) {
                result_out->status = (nodus_dnac_status_t)v.uint_val;
                has_status = true;
            }
        } else if (key.tstr.len == 3 && memcmp(key.tstr.ptr, "wid", 3) == 0) {
            cbor_item_t v = cbor_decode_next(&dec);
            if (v.type == CBOR_ITEM_BSTR && v.bstr.len == NODUS_T3_WITNESS_ID_LEN)
                memcpy(result_out->witness_id, v.bstr.ptr, NODUS_T3_WITNESS_ID_LEN);
        } else if (key.tstr.len == 3 && memcmp(key.tstr.ptr, "wpk", 3) == 0) {
            cbor_item_t v = cbor_decode_next(&dec);
            if (v.type == CBOR_ITEM_BSTR && v.bstr.len == NODUS_PK_BYTES)
                memcpy(result_out->witness_pubkey, v.bstr.ptr, NODUS_PK_BYTES);
        } else if (key.tstr.len == 2 && memcmp(key.tstr.ptr, "ts", 2) == 0) {
            cbor_item_t v = cbor_decode_next(&dec);
            if (v.type == CBOR_ITEM_UINT)
                result_out->timestamp = v.uint_val;
        } else if (key.tstr.len == 4 && memcmp(key.tstr.ptr, "wsig", 4) == 0) {
            cbor_item_t v = cbor_decode_next(&dec);
            if (v.type == CBOR_ITEM_BSTR && v.bstr.len == NODUS_SIG_BYTES)
                memcpy(result_out->signature, v.bstr.ptr, NODUS_SIG_BYTES);
        } else if (key.tstr.len == 3 && memcmp(key.tstr.ptr, "bnr", 3) == 0) {
            /* Phase 13 / Task 13.2 — block_height the TX committed at */
            cbor_item_t v = cbor_decode_next(&dec);
            if (v.type == CBOR_ITEM_UINT)
                result_out->block_height = v.uint_val;
        } else if (key.tstr.len == 2 && memcmp(key.tstr.ptr, "ti", 2) == 0) {
            /* Phase 13 / Task 13.2 — tx_index within the block */
            cbor_item_t v = cbor_decode_next(&dec);
            if (v.type == CBOR_ITEM_UINT)
                result_out->tx_index = (uint32_t)v.uint_val;
        } else if (key.tstr.len == 3 && memcmp(key.tstr.ptr, "cid", 3) == 0) {
            /* Phase 13 / Task 13.2 — chain_id binding */
            cbor_item_t v = cbor_decode_next(&dec);
            if (v.type == CBOR_ITEM_BSTR && v.bstr.len == 32)
                memcpy(result_out->chain_id, v.bstr.ptr, 32);
        } else {
            cbor_decode_skip(&dec);
        }
    }

    free_pending(client, req);
    if (!has_status) return NODUS_ERR_PROTOCOL_ERROR;
    return 0;
}

int nodus_client_dnac_supply(nodus_client_t *client,
                               nodus_dnac_supply_result_t *result_out) {
    if (!nodus_client_is_ready(client) || !result_out)
        return -1;

    memset(result_out, 0, sizeof(*result_out));

    uint8_t *buf = malloc(CLIENT_BUF_SIZE);
    if (!buf) return -1;
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, CLIENT_BUF_SIZE);
    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    nodus_pending_t *req = alloc_pending(client, txn);
    if (!req) { free(buf); return -1; }

    enc_dnac_query(&enc, txn, client->token, "dnac_supply", 0);

    size_t len = cbor_encoder_len(&enc);
    if (len == 0) { free_pending(client, req); free(buf); return -1; }
    if (send_request(client, buf, len) != 0) { free_pending(client, req); free(buf); return -1; }
    free(buf);

    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    if (!wait_response(client, req, client->config.request_timeout_ms)) { free_pending(client, req); return NODUS_ERR_TIMEOUT; }
    if (resp->type == 'e') { int rc = client_error_rc(resp); free_pending(client, req); return rc; }

    cbor_decoder_t dec;
    size_t mc;
    if (find_response_map(req->raw_response, req->raw_response_len,
                           &dec, &mc) != 0) {
        free_pending(client, req);
        return NODUS_ERR_PROTOCOL_ERROR;
    }

    for (size_t i = 0; i < mc; i++) {
        cbor_item_t key = cbor_decode_next(&dec);
        if (key.type != CBOR_ITEM_TSTR) { cbor_decode_skip(&dec); continue; }

        if (key.tstr.len == 7 && memcmp(key.tstr.ptr, "genesis", 7) == 0) {
            cbor_item_t v = cbor_decode_next(&dec);
            if (v.type == CBOR_ITEM_UINT)
                result_out->genesis_supply = v.uint_val;
        } else if (key.tstr.len == 6 && memcmp(key.tstr.ptr, "burned", 6) == 0) {
            cbor_item_t v = cbor_decode_next(&dec);
            if (v.type == CBOR_ITEM_UINT)
                result_out->total_burned = v.uint_val;
        } else if (key.tstr.len == 7 && memcmp(key.tstr.ptr, "current", 7) == 0) {
            cbor_item_t v = cbor_decode_next(&dec);
            if (v.type == CBOR_ITEM_UINT)
                result_out->current_supply = v.uint_val;
        } else if (key.tstr.len == 8 && memcmp(key.tstr.ptr, "last_seq", 8) == 0) {
            cbor_item_t v = cbor_decode_next(&dec);
            if (v.type == CBOR_ITEM_UINT)
                result_out->last_sequence = v.uint_val;
        } else if (key.tstr.len == 8 && memcmp(key.tstr.ptr, "chain_id", 8) == 0) {
            cbor_item_t v = cbor_decode_next(&dec);
            if (v.type == CBOR_ITEM_BSTR && v.bstr.len == 32)
                memcpy(result_out->chain_id, v.bstr.ptr, 32);
        } else {
            cbor_decode_skip(&dec);
        }
    }

    free_pending(client, req);
    return 0;
}

int nodus_client_dnac_chain_id32(nodus_client_t *client, bool *has_out,
                                 uint8_t chain_id32_out[32]) {
    if (!nodus_client_is_ready(client) || !has_out || !chain_id32_out)
        return -1;
    *has_out = false;

    uint8_t *buf = malloc(CLIENT_BUF_SIZE);
    if (!buf) return -1;
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, CLIENT_BUF_SIZE);
    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    nodus_pending_t *req = alloc_pending(client, txn);
    if (!req) { free(buf); return -1; }

    /* SAME request as nodus_client_dnac_supply — the additive key rides
     * the existing dnac_supply reply (nodus_witness_handlers.c
     * handle_dnac_supply); this accessor just reads a different key out
     * of it, without touching that call's result struct. */
    enc_dnac_query(&enc, txn, client->token, "dnac_supply", 0);

    size_t len = cbor_encoder_len(&enc);
    if (len == 0) { free_pending(client, req); free(buf); return -1; }
    if (send_request(client, buf, len) != 0) { free_pending(client, req); free(buf); return -1; }
    free(buf);

    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    if (!wait_response(client, req, client->config.request_timeout_ms)) { free_pending(client, req); return NODUS_ERR_TIMEOUT; }
    if (resp->type == 'e') { int rc = client_error_rc(resp); free_pending(client, req); return rc; }

    cbor_decoder_t dec;
    size_t mc;
    if (find_response_map(req->raw_response, req->raw_response_len,
                           &dec, &mc) != 0) {
        free_pending(client, req);
        return NODUS_ERR_PROTOCOL_ERROR;
    }

    for (size_t i = 0; i < mc; i++) {
        cbor_item_t key = cbor_decode_next(&dec);
        if (key.type != CBOR_ITEM_TSTR) { cbor_decode_skip(&dec); continue; }

        if (key.tstr.len == 10 && memcmp(key.tstr.ptr, "chain_id32", 10) == 0) {
            cbor_item_t v = cbor_decode_next(&dec);
            if (v.type == CBOR_ITEM_BSTR && v.bstr.len == 32) {
                memcpy(chain_id32_out, v.bstr.ptr, 32);
                *has_out = true;
            }
        } else {
            cbor_decode_skip(&dec);
        }
    }

    free_pending(client, req);
    return 0;
}

int nodus_client_dnac_fee_info(nodus_client_t *client,
                                nodus_dnac_fee_info_t *result_out) {
    return nodus_client_dnac_fee_info_ex(client, result_out, NULL);
}

int nodus_client_dnac_fee_info_ex(nodus_client_t *client,
                                  nodus_dnac_fee_info_t *result_out,
                                  bool *has_gas_price_out) {
    if (has_gas_price_out) *has_gas_price_out = false;
    if (!nodus_client_is_ready(client) || !result_out)
        return -1;

    memset(result_out, 0, sizeof(*result_out));

    uint8_t *buf = malloc(CLIENT_BUF_SIZE);
    if (!buf) return -1;
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, CLIENT_BUF_SIZE);
    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    nodus_pending_t *req = alloc_pending(client, txn);
    if (!req) { free(buf); return -1; }

    enc_dnac_query(&enc, txn, client->token, "dnac_fee_info", 0);

    size_t len = cbor_encoder_len(&enc);
    if (len == 0) { free_pending(client, req); free(buf); return -1; }
    if (send_request(client, buf, len) != 0) { free_pending(client, req); free(buf); return -1; }
    free(buf);

    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    if (!wait_response(client, req, client->config.request_timeout_ms)) { free_pending(client, req); return NODUS_ERR_TIMEOUT; }
    if (resp->type == 'e') { int rc = client_error_rc(resp); free_pending(client, req); return rc; }

    int drc = nodus_dnac_fee_info_decode_ex(req->raw_response,
                                            req->raw_response_len, result_out,
                                            has_gas_price_out);
    free_pending(client, req);
    return drc == 0 ? 0 : NODUS_ERR_PROTOCOL_ERROR;
}

/* The dnac_fee_info reply decoder (contract: nodus.h). Moved out of
 * nodus_client_dnac_fee_info unchanged (HF-6 slice 8a) so a crafted reply
 * can be decoded without a network; the three HF-6 keys are added. Lenient
 * as before: a key whose value is not an unsigned integer leaves its field
 * 0, an unknown key is skipped. One addition: a reply the CBOR decoder
 * could not walk (truncated, malformed) is refused (-1) instead of being
 * answered with partially zeroed fields — a 0 gas_price or bond would
 * otherwise read as "rule off" / "not reported". */
int nodus_dnac_fee_info_decode(const uint8_t *raw, size_t raw_len,
                               nodus_dnac_fee_info_t *result_out) {
    return nodus_dnac_fee_info_decode_ex(raw, raw_len, result_out, NULL);
}

/* The same decode, additionally reporting whether the reply CARRIED an
 * unsigned "gas_price" exactly once (nodus.h). The struct field reads 0 for
 * both "price 0 = rule off" and "key absent / wrong type"; a caller that
 * must tell them apart (the faucet: an unknown price must stop it, never be
 * read as zero) takes the flag. */
/* Read ONE whole value of the result map: a scalar, or a container with all
 * its children consumed (so the next read is the next key, never a nested
 * one). false on END / ERROR / a depth or count the decoder refuses. */
static bool fee_value(cbor_decoder_t *dec, cbor_item_t *item) {
    cbor_decoder_t save = *dec;
    *item = cbor_decode_next(dec);
    if (dec->error || item->type == CBOR_ITEM_ERROR || item->type == CBOR_ITEM_END)
        return false;
    if (item->type == CBOR_ITEM_MAP || item->type == CBOR_ITEM_ARRAY) {
        *dec = save;                       /* re-read it, children included */
        cbor_decode_skip(dec);
        if (dec->error || dec->pos == save.pos) return false;
    }
    return true;
}

/* The STRUCTURAL walk behind the presence flag (has_gas_price_out != NULL):
 * every key must be a text string, every value is consumed whole (a nested
 * container never leaks its keys into the top level), a repeated known key
 * refuses the reply, and only the TOP-LEVEL "gas_price" counts. A reply the
 * walk cannot finish (END / ERROR where a key or value is declared) is -1. */
static int fee_info_decode_presence(const uint8_t *raw, size_t raw_len,
                                    nodus_dnac_fee_info_t *result_out,
                                    bool *has_gas_price_out) {
    cbor_decoder_t dec;
    size_t mc;
    if (find_response_map(raw, raw_len, &dec, &mc) != 0) return -1;

    unsigned seen = 0;
    bool gas_uint = false;
    for (size_t i = 0; i < mc; i++) {
        cbor_item_t key = cbor_decode_next(&dec);
        if (dec.error || key.type != CBOR_ITEM_TSTR) return -1;
        cbor_item_t v;
        if (!fee_value(&dec, &v)) return -1;

        static const struct { const char *name; size_t len; } known[] = {
            { "base_fee", 8 }, { "mempool", 7 }, { "min_fee", 7 },
            { "gas_price", 9 }, { "token_create_fee", 16 },
            { "stake_min", 9 }, { "storage_bond", 12 }, { "power_cap_bps", 13 },
        };
        int k = -1;
        for (int j = 0; j < 8; j++)
            if (key.tstr.len == known[j].len &&
                memcmp(key.tstr.ptr, known[j].name, known[j].len) == 0) { k = j; break; }
        if (k < 0) continue;                           /* unknown: consumed   */
        if (seen & (1u << k)) return -1;               /* repeated key        */
        seen |= 1u << k;
        if (v.type != CBOR_ITEM_UINT) continue;        /* field stays 0       */
        switch (k) {
        case 0: result_out->base_fee = v.uint_val; break;
        case 1: result_out->mempool_count = v.uint_val; break;
        case 2: result_out->min_fee = v.uint_val; break;
        case 3: result_out->gas_price = v.uint_val; gas_uint = true; break;
        case 4: result_out->token_create_fee = v.uint_val; break;
        case 5: result_out->stake_min = v.uint_val; break;
        case 6: result_out->storage_bond = v.uint_val; break;
        case 7: result_out->power_cap_bps = v.uint_val; break;
        }
    }
    if (dec.error) return -1;
    *has_gas_price_out = gas_uint;
    return 0;
}

int nodus_dnac_fee_info_decode_ex(const uint8_t *raw, size_t raw_len,
                                  nodus_dnac_fee_info_t *result_out,
                                  bool *has_gas_price_out) {
    if (has_gas_price_out) *has_gas_price_out = false;
    if (!raw || !result_out) return -1;
    memset(result_out, 0, sizeof(*result_out));
    if (has_gas_price_out) {
        int prc = fee_info_decode_presence(raw, raw_len, result_out, has_gas_price_out);
        if (prc != 0) {                      /* refused: nothing half-filled */
            memset(result_out, 0, sizeof(*result_out));
            *has_gas_price_out = false;
        }
        return prc;
    }

    cbor_decoder_t dec;
    size_t mc;
    if (find_response_map(raw, raw_len, &dec, &mc) != 0) return -1;

    for (size_t i = 0; i < mc; i++) {
        cbor_item_t key = cbor_decode_next(&dec);
        if (key.type != CBOR_ITEM_TSTR) { cbor_decode_skip(&dec); continue; }

        if (key.tstr.len == 8 && memcmp(key.tstr.ptr, "base_fee", 8) == 0) {
            cbor_item_t v = cbor_decode_next(&dec);
            if (v.type == CBOR_ITEM_UINT) result_out->base_fee = v.uint_val;
        } else if (key.tstr.len == 7 && memcmp(key.tstr.ptr, "mempool", 7) == 0) {
            cbor_item_t v = cbor_decode_next(&dec);
            if (v.type == CBOR_ITEM_UINT) result_out->mempool_count = v.uint_val;
        } else if (key.tstr.len == 7 && memcmp(key.tstr.ptr, "min_fee", 7) == 0) {
            cbor_item_t v = cbor_decode_next(&dec);
            if (v.type == CBOR_ITEM_UINT) result_out->min_fee = v.uint_val;
        } else if (key.tstr.len == 9 && memcmp(key.tstr.ptr, "gas_price", 9) == 0) {
            /* HF-1: absent on an older server -> stays 0 (memset above),
             * which means "the price rule is off". */
            cbor_item_t v = cbor_decode_next(&dec);
            if (v.type == CBOR_ITEM_UINT) result_out->gas_price = v.uint_val;
        } else if (key.tstr.len == 16 &&
                   memcmp(key.tstr.ptr, "token_create_fee", 16) == 0) {
            /* W-C: absent on an older server -> stays 0 (memset above);
             * the caller then falls back to NODUS_W_TOKEN_CREATE_FEE. */
            cbor_item_t v = cbor_decode_next(&dec);
            if (v.type == CBOR_ITEM_UINT)
                result_out->token_create_fee = v.uint_val;
        } else if (key.tstr.len == 9 &&
                   memcmp(key.tstr.ptr, "stake_min", 9) == 0) {
            /* HF-6 slice 8a: absent on an older server -> stays 0 */
            cbor_item_t v = cbor_decode_next(&dec);
            if (v.type == CBOR_ITEM_UINT) result_out->stake_min = v.uint_val;
        } else if (key.tstr.len == 12 &&
                   memcmp(key.tstr.ptr, "storage_bond", 12) == 0) {
            cbor_item_t v = cbor_decode_next(&dec);
            if (v.type == CBOR_ITEM_UINT)
                result_out->storage_bond = v.uint_val;
        } else if (key.tstr.len == 13 &&
                   memcmp(key.tstr.ptr, "power_cap_bps", 13) == 0) {
            cbor_item_t v = cbor_decode_next(&dec);
            if (v.type == CBOR_ITEM_UINT)
                result_out->power_cap_bps = v.uint_val;
        } else {
            cbor_decode_skip(&dec);
        }
    }
    if (dec.error) return -1;
    return 0;
}

/* Response decoders split from their request functions so the decode can be
 * fed a crafted reply without a network (test_client_dup_array.c, through
 * the NODUS_CLIENT_TEST_SEAM wrappers at the end of the DNAC section). */
static int dnac_utxo_parse(const uint8_t *raw, size_t raw_len,
                           nodus_dnac_utxo_result_t *result_out,
                           bool *trunc_out, uint64_t *nul_out);
static int dnac_utxo_parse_ex(const uint8_t *raw, size_t raw_len,
                              nodus_dnac_utxo_result_t *result_out,
                              bool *trunc_out, uint64_t *nul_out,
                              bool *trunc_seen);

/* After a token-filtered dnac_utxo reply is decoded: refuse it, and free
 * it, if any coin is of another token. A node that predates "tok" skips
 * the unknown key and answers every token — this is what catches it. */
static int dnac_utxo_token_only(nodus_dnac_utxo_result_t *r,
                                const uint8_t token_id[64]) {
    for (int i = 0; i < r->count; i++) {
        if (memcmp(r->entries[i].token_id, token_id, 64) != 0) {
            QGP_LOG_WARN(LOG_TAG, "dnac_utxo: token-filtered reply holds a "
                         "coin of another token — node predates \"tok\"");
            nodus_client_free_utxo_result(r);
            return NODUS_CLIENT_ERR_TOKEN_FILTER_IGNORED;
        }
    }
    return 0;
}

static int dnac_utxo_request(nodus_client_t *client, const char *owner,
                             const uint8_t *token_id, int max_results,
                             nodus_dnac_utxo_result_t *result_out,
                             bool *sp_trunc_out);

int nodus_client_dnac_utxo(nodus_client_t *client,
                             const char *owner,
                             int max_results,
                             nodus_dnac_utxo_result_t *result_out) {
    return dnac_utxo_request(client, owner, NULL, max_results, result_out,
                             NULL);
}

int nodus_client_dnac_utxo_spendable(nodus_client_t *client,
                                     const char *owner,
                                     const uint8_t *token_id,
                                     int max_results,
                                     nodus_dnac_utxo_result_t *result_out,
                                     bool *trunc_out) {
    if (!trunc_out) return -1;
    *trunc_out = false;
    return dnac_utxo_request(client, owner, token_id, max_results,
                             result_out, trunc_out);
}

int nodus_client_dnac_utxo_token(nodus_client_t *client,
                                 const char *owner,
                                 const uint8_t token_id[64],
                                 int max_results,
                                 nodus_dnac_utxo_result_t *result_out) {
    if (!token_id) return -1;
    return dnac_utxo_request(client, owner, token_id, max_results,
                             result_out, NULL);
}

/* The reply of an "sp" request: "trunc" as sent, or — from a node that
 * predates "sp" and sent none — true when the list may have been cut: it
 * reached the request's page, or that node's own 100-row cap. */
static bool dnac_utxo_sp_trunc(bool seen, bool trunc, int count,
                               int max_results) {
    if (seen) return trunc;
    return count >= max_results || count >= 100;
}

/* token_id NULL = the plain dnac_utxo request (bytes unchanged); non-NULL
 * adds "tok" (bstr 64) and checks the reply is of that token only.
 * sp_trunc_out non-NULL adds "sp" true (nodus_client_dnac_utxo_spendable)
 * and receives the reply's truncation. */
static int dnac_utxo_request(nodus_client_t *client, const char *owner,
                             const uint8_t *token_id, int max_results,
                             nodus_dnac_utxo_result_t *result_out,
                             bool *sp_trunc_out) {
    if (!nodus_client_is_ready(client) || !owner || !result_out) {
        QGP_LOG_ERROR(LOG_TAG, "dnac_utxo: precondition fail: ready=%d owner=%p result=%p",
                client ? nodus_client_is_ready(client) : 0, (void*)owner, (void*)result_out);
        return -1;
    }

    size_t olen = strlen(owner);
    QGP_LOG_DEBUG(LOG_TAG, "dnac_utxo: owner_start=%.8s owner_end=%.8s len=%zu max=%d",
                  owner, olen > 8 ? owner + olen - 8 : owner, olen, max_results);

    memset(result_out, 0, sizeof(*result_out));
    if (max_results <= 0) max_results = NODUS_DNAC_MAX_UTXO_RESULTS;
    if (max_results > NODUS_DNAC_MAX_UTXO_RESULTS)
        max_results = NODUS_DNAC_MAX_UTXO_RESULTS;

    uint8_t *buf = malloc(CLIENT_BUF_SIZE);
    if (!buf) return -1;
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, CLIENT_BUF_SIZE);
    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    nodus_pending_t *req = alloc_pending(client, txn);
    if (!req) { free(buf); return -1; }

    enc_dnac_query(&enc, txn, client->token, "dnac_utxo",
                   2u + (token_id ? 1u : 0u) + (sp_trunc_out ? 1u : 0u));

    cbor_encode_cstr(&enc, "owner");
    cbor_encode_cstr(&enc, owner);
    cbor_encode_cstr(&enc, "max");
    cbor_encode_uint(&enc, (uint64_t)max_results);
    if (token_id) {
        cbor_encode_cstr(&enc, "tok");
        cbor_encode_bstr(&enc, token_id, 64);
    }
    if (sp_trunc_out) {
        cbor_encode_cstr(&enc, "sp");
        cbor_encode_bool(&enc, true);
    }

    size_t len = cbor_encoder_len(&enc);
    if (len == 0) { free_pending(client, req); free(buf); return -1; }
    if (send_request(client, buf, len) != 0) { free_pending(client, req); free(buf); return -1; }
    free(buf);

    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    if (!wait_response(client, req, client->config.request_timeout_ms)) { free_pending(client, req); return NODUS_ERR_TIMEOUT; }
    if (resp->type == 'e') {
        QGP_LOG_ERROR(LOG_TAG, "dnac_utxo: error response code=%d", resp->error_code);
        /* An error frame without a positive code must not read as success
         * with an empty result (C-10): client_error_rc maps it to a
         * protocol error. */
        int rc = client_error_rc(resp); free_pending(client, req); return rc;
    }

    QGP_LOG_DEBUG(LOG_TAG, "dnac_utxo: got response raw_len=%zu", req->raw_response_len);

    bool trunc = false, seen = false;
    int prc = sp_trunc_out
        ? dnac_utxo_parse_ex(req->raw_response, req->raw_response_len,
                             result_out, &trunc, NULL, &seen)
        : dnac_utxo_parse(req->raw_response, req->raw_response_len,
                          result_out, NULL, NULL);
    free_pending(client, req);
    if (prc == 0 && token_id)
        prc = dnac_utxo_token_only(result_out, token_id);
    if (prc == 0 && sp_trunc_out)
        *sp_trunc_out = dnac_utxo_sp_trunc(seen, trunc, result_out->count,
                                           max_results);
    return prc;
}

#ifdef NODUS_CLIENT_TEST_SEAM
/* tests/test_dnac_utxo_token.c — decode + the token-only check of
 * nodus_client_dnac_utxo_token, over raw reply bytes. Bypasses nothing. */
int nodus_client_test_parse_utxo_token(const uint8_t *raw, size_t raw_len,
                                       const uint8_t token_id[64],
                                       nodus_dnac_utxo_result_t *out);

int nodus_client_test_parse_utxo_token(const uint8_t *raw, size_t raw_len,
                                       const uint8_t token_id[64],
                                       nodus_dnac_utxo_result_t *out) {
    memset(out, 0, sizeof(*out));
    int rc = dnac_utxo_parse(raw, raw_len, out, NULL, NULL);
    if (rc == 0) rc = dnac_utxo_token_only(out, token_id);
    return rc;
}
#endif /* NODUS_CLIENT_TEST_SEAM */

/* Decode a dnac_utxo reply ("r": {"count", "block_height", "utxos"}).
 * Returns 0, NODUS_ERR_PROTOCOL_ERROR (malformed: missing "r", a repeated
 * key, a bad entry — see the strictness block below) or NODUS_ERR_INTERNAL_ERROR (allocation); on any error no heap
 * array is left behind (nodus_client_free_utxo_result: entries NULL, count
 * 0 — scalar fields may hold what was decoded). P0-B (2026-09-28): a second "utxos" used to re-calloc
 * entries without resetting count and write at entries[count] — a heap
 * overflow driven by any server the client talks to. Every key of the
 * response map is now accepted once, and each entry write is bounded by the
 * capacity actually allocated.
 *
 * `trunc_out` NULL = the dnac_utxo reply: a "trunc" key is an unknown key
 * (skipped), exactly as before. Non-NULL = the dnac_msig_utxo reply (the
 * same keys plus "trunc"): "trunc" is REQUIRED and must be a bool, else
 * NODUS_ERR_PROTOCOL_ERROR.
 *
 * `nul_out` NULL = a "nul" key is an unknown key (skipped). Non-NULL =
 * the reply to a dnac_msig_utxo "nul" request (nodus_client_dnac_msig_
 * utxo_nuls): "nul" is REQUIRED and must be a uint (requires trunc_out),
 * else NODUS_ERR_PROTOCOL_ERROR — its absence means the node did not
 * honour the list.
 *
 * Strictness (C-11, one decode for every caller — the unfiltered and the
 * token-filtered dnac_utxo, the msig forms): every utxo entry must carry
 * exactly one "tid", a bstr of exactly 64 bytes, and no key of any kind may
 * repeat inside an entry; a recognized entry key of the wrong type / size, a
 * non-text key, a truncated map/array, a missing "utxos" array or a "count"
 * that is not the list length refuses the whole reply. A short / mistyped /
 * absent "tid" would leave the entry's token id zero = a native coin, and a
 * repeated "tid" would let the last one win; the server always sends "tid"
 * (nodus_witness_handlers.c, dnac_utxo and dnac_msig_utxo replies). */

/* Strict-decode helper, used at the response-map level and
 * inside each entry. The cbor decoder reports end-of-buffer as an item of
 * type CBOR_ITEM_END WITHOUT setting dec->error, and cbor_decode_skip returns
 * on it, so a map or array that declares more children than the buffer holds
 * would otherwise pass. These two read one item and fail on anything else:
 *  - utxo_strict_skip consumes one whole item (children included); false when
 *    the buffer ends or errors while any declared part is outstanding.
 *  - utxo_strict_want reads one item that must be of `type`; false on END,
 *    ERROR, a decoder error or any other type (a container is only its
 *    header here: the caller reads the declared children itself). */
static bool utxo_strict_skip(cbor_decoder_t *dec) {
    cbor_item_t it = cbor_decode_next(dec);
    if (dec->error || it.type == CBOR_ITEM_END || it.type == CBOR_ITEM_ERROR)
        return false;
    if (it.type == CBOR_ITEM_MAP || it.type == CBOR_ITEM_ARRAY) {
        if (dec->depth >= CBOR_MAX_DEPTH) { dec->error = true; return false; }
        size_t n = it.type == CBOR_ITEM_MAP ? it.count * 2 : it.count;
        dec->depth++;
        for (size_t i = 0; i < n; i++) {
            if (!utxo_strict_skip(dec)) { dec->depth--; return false; }
        }
        dec->depth--;
    }
    return true;
}

static bool utxo_strict_want(cbor_decoder_t *dec, cbor_item_type_t type,
                             cbor_item_t *out) {
    *out = cbor_decode_next(dec);
    return !dec->error && out->type == type;
}

static int dnac_utxo_parse(const uint8_t *raw, size_t raw_len,
                           nodus_dnac_utxo_result_t *result_out,
                           bool *trunc_out, uint64_t *nul_out) {
    return dnac_utxo_parse_ex(raw, raw_len, result_out, trunc_out, nul_out,
                              NULL);
}

/* `trunc_seen` NULL = dnac_utxo_parse. Non-NULL (the "sp" listing, needs
 * trunc_out): "trunc" is OPTIONAL — an older node does not send it — and
 * *trunc_seen says whether it was there; present, it must be a bool. */
static int dnac_utxo_parse_ex(const uint8_t *raw, size_t raw_len,
                              nodus_dnac_utxo_result_t *result_out,
                              bool *trunc_out, uint64_t *nul_out,
                              bool *trunc_seen) {
    cbor_decoder_t dec;
    size_t mc;
    bool have_trunc = false, have_nul = false;
    if (nul_out && !trunc_out) return NODUS_ERR_PROTOCOL_ERROR;
    if (trunc_seen && (!trunc_out || nul_out)) return NODUS_ERR_PROTOCOL_ERROR;
    if (trunc_seen) *trunc_seen = false;
    if (find_response_map(raw, raw_len, &dec, &mc) != 0) {
        QGP_LOG_ERROR(LOG_TAG, "dnac_utxo: find_response_map failed");
        return NODUS_ERR_PROTOCOL_ERROR;
    }

    QGP_LOG_DEBUG(LOG_TAG, "dnac_utxo: response map entries=%zu", mc);

    nodus_map_keys_t ks;
    memset(&ks, 0, sizeof(ks));
    int count = 0;
    bool have_count = false, have_utxos = false;
    uint64_t count_val = 0;
    for (size_t i = 0; i < mc; i++) {
        cbor_item_t key = cbor_decode_next(&dec);
        if (key.type != CBOR_ITEM_TSTR) {
            QGP_LOG_WARN(LOG_TAG, "dnac_utxo: non-text key in the "
                         "response — refused");
            nodus_client_free_utxo_result(result_out);
            return NODUS_ERR_PROTOCOL_ERROR;
        }
        if (nodus_map_key_once(&ks, key.tstr.ptr, key.tstr.len) != 0) {
            QGP_LOG_WARN(LOG_TAG, "dnac_utxo: repeated key in response — refused");
            nodus_client_free_utxo_result(result_out);
            return NODUS_ERR_PROTOCOL_ERROR;
        }

        if (key.tstr.len == 5 && memcmp(key.tstr.ptr, "count", 5) == 0) {
            cbor_item_t v;
            if (!utxo_strict_want(&dec, CBOR_ITEM_UINT, &v)) {
                QGP_LOG_WARN(LOG_TAG, "dnac_utxo: \"count\" is not a "
                             "uint — refused");
                nodus_client_free_utxo_result(result_out);
                return NODUS_ERR_PROTOCOL_ERROR;
            }
            have_count = true;
            count_val = v.uint_val;
            count = (int)v.uint_val;
        } else if (key.tstr.len == 12 &&
                   memcmp(key.tstr.ptr, "block_height", 12) == 0) {
            /* Phase 7 / Task 38: latest committed block_height — anchor
             * target for each UTXO's state_root proof. Pre-Phase 7
             * witnesses omit this; result_out->block_height stays 0. */
            cbor_item_t v;
            if (!utxo_strict_want(&dec, CBOR_ITEM_UINT, &v)) {
                QGP_LOG_WARN(LOG_TAG, "dnac_utxo: \"block_height\" is "
                             "not a uint — refused");
                nodus_client_free_utxo_result(result_out);
                return NODUS_ERR_PROTOCOL_ERROR;
            }
            result_out->block_height = v.uint_val;
        } else if (key.tstr.len == 5 && memcmp(key.tstr.ptr, "utxos", 5) == 0) {
            cbor_item_t arr = cbor_decode_next(&dec);
            if (dec.error || arr.type != CBOR_ITEM_ARRAY ||
                arr.count > dec.len - dec.pos) {
                /* every entry takes at least one byte: a larger declared
                 * count cannot be true, and is not allocated */
                QGP_LOG_WARN(LOG_TAG, "dnac_utxo: \"utxos\" is not an array "
                             "that fits the reply — refused");
                nodus_client_free_utxo_result(result_out);
                return NODUS_ERR_PROTOCOL_ERROR;
            }
            have_utxos = true;

            size_t cap = arr.count;
            if (cap > 0) {
                result_out->entries = calloc(cap,
                                              sizeof(nodus_dnac_utxo_entry_t));
                if (!result_out->entries) return NODUS_ERR_INTERNAL_ERROR;
            }

            for (size_t j = 0; j < arr.count; j++) {
                cbor_item_t emap = cbor_decode_next(&dec);
                if (emap.type != CBOR_ITEM_MAP) {
                    QGP_LOG_WARN(LOG_TAG, "dnac_utxo: utxo entry is not "
                                 "a map — refused");
                    nodus_client_free_utxo_result(result_out);
                    return NODUS_ERR_PROTOCOL_ERROR;
                }
                if ((size_t)result_out->count >= cap) {
                    nodus_client_free_utxo_result(result_out);
                    return NODUS_ERR_PROTOCOL_ERROR;
                }

                nodus_dnac_utxo_entry_t *e =
                    &result_out->entries[result_out->count];
                memset(e, 0, sizeof(*e));

                nodus_map_keys_t eks;
                memset(&eks, 0, sizeof(eks));
                bool tid_ok = false;

                for (size_t k = 0; k < emap.count; k++) {
                    cbor_item_t ek = cbor_decode_next(&dec);
                    /* a key that is not text, or a recognized key
                     * whose value has the wrong type / size, refuses the
                     * whole answer. A wrong-typed container value would
                     * otherwise leave its children to be read as this
                     * entry's next keys. */
                    bool bad = false;
                    if (ek.type != CBOR_ITEM_TSTR) {
                        QGP_LOG_WARN(LOG_TAG, "dnac_utxo: non-text key "
                                     "in a utxo entry — refused");
                        nodus_client_free_utxo_result(result_out);
                        return NODUS_ERR_PROTOCOL_ERROR;
                    }
                    if (nodus_map_key_once(&eks, ek.tstr.ptr,
                                           ek.tstr.len) != 0) {
                        QGP_LOG_WARN(LOG_TAG, "dnac_utxo: repeated key in a "
                                     "utxo entry — refused");
                        nodus_client_free_utxo_result(result_out);
                        return NODUS_ERR_PROTOCOL_ERROR;
                    }

                    if (ek.tstr.len == 1 && ek.tstr.ptr[0] == 'n') {
                        cbor_item_t v = cbor_decode_next(&dec);
                        if (v.type == CBOR_ITEM_BSTR &&
                            v.bstr.len == NODUS_T3_NULLIFIER_LEN)
                            memcpy(e->nullifier, v.bstr.ptr,
                                   NODUS_T3_NULLIFIER_LEN);
                        else bad = true;
                    } else if (ek.tstr.len == 5 &&
                               memcmp(ek.tstr.ptr, "owner", 5) == 0) {
                        cbor_item_t v = cbor_decode_next(&dec);
                        if (v.type == CBOR_ITEM_TSTR) {
                            size_t cl = v.tstr.len < sizeof(e->owner) - 1 ?
                                        v.tstr.len : sizeof(e->owner) - 1;
                            memcpy(e->owner, v.tstr.ptr, cl);
                            e->owner[cl] = '\0';
                        } else bad = true;
                    } else if (ek.tstr.len == 6 &&
                               memcmp(ek.tstr.ptr, "amount", 6) == 0) {
                        cbor_item_t v = cbor_decode_next(&dec);
                        if (v.type == CBOR_ITEM_UINT)
                            e->amount = v.uint_val;
                        else bad = true;
                    } else if (ek.tstr.len == 4 &&
                               memcmp(ek.tstr.ptr, "hash", 4) == 0) {
                        cbor_item_t v = cbor_decode_next(&dec);
                        if (v.type == CBOR_ITEM_BSTR &&
                            v.bstr.len == NODUS_T3_TX_HASH_LEN)
                            memcpy(e->tx_hash, v.bstr.ptr,
                                   NODUS_T3_TX_HASH_LEN);
                        else bad = true;
                    } else if (ek.tstr.len == 3 &&
                               memcmp(ek.tstr.ptr, "tid", 3) == 0) {
                        cbor_item_t v = cbor_decode_next(&dec);
                        if (v.type == CBOR_ITEM_BSTR && v.bstr.len == 64) {
                            memcpy(e->token_id, v.bstr.ptr, 64);
                            tid_ok = true;
                        } else bad = true;
                    } else if (ek.tstr.len == 3 &&
                               memcmp(ek.tstr.ptr, "idx", 3) == 0) {
                        cbor_item_t v = cbor_decode_next(&dec);
                        if (v.type == CBOR_ITEM_UINT)
                            e->output_index = (uint32_t)v.uint_val;
                        else bad = true;
                    } else if (ek.tstr.len == 2 &&
                               memcmp(ek.tstr.ptr, "bh", 2) == 0) {
                        cbor_item_t v = cbor_decode_next(&dec);
                        if (v.type == CBOR_ITEM_UINT)
                            e->block_height = v.uint_val;
                        else bad = true;
                    } else if (ek.tstr.len == 2 &&
                               memcmp(ek.tstr.ptr, "ub", 2) == 0) {
                        /* O15B §7 — cooldown lock height. Absent from a
                         * pre-O15B witness, in which case the memset above
                         * leaves it 0; see nodus_types.h for why 0 is the
                         * right default and what it does and does not mean. */
                        cbor_item_t v = cbor_decode_next(&dec);
                        if (v.type == CBOR_ITEM_UINT)
                            e->unlock_block = v.uint_val;
                        else bad = true;
                    } else if (ek.tstr.len == 4 &&
                               memcmp(ek.tstr.ptr, "pr_s", 4) == 0) {
                        /* Phase 7 / Task 38: flat sibling buffer
                         * (depth * 64 bytes). Capped at struct capacity
                         * — oversize payloads are treated as missing. */
                        cbor_item_t v = cbor_decode_next(&dec);
                        if (v.type == CBOR_ITEM_BSTR &&
                            v.bstr.len <= sizeof(e->proof_siblings)) {
                            memcpy(e->proof_siblings, v.bstr.ptr, v.bstr.len);
                        } else bad = true;
                    } else if (ek.tstr.len == 4 &&
                               memcmp(ek.tstr.ptr, "pr_p", 4) == 0) {
                        cbor_item_t v = cbor_decode_next(&dec);
                        if (v.type == CBOR_ITEM_UINT)
                            e->proof_positions = (uint32_t)v.uint_val;
                        else bad = true;
                    } else if (ek.tstr.len == 4 &&
                               memcmp(ek.tstr.ptr, "pr_d", 4) == 0) {
                        cbor_item_t v = cbor_decode_next(&dec);
                        if (v.type == CBOR_ITEM_UINT &&
                            v.uint_val <= NODUS_DNAC_PROOF_MAX_DEPTH)
                            e->proof_depth = (uint32_t)v.uint_val;
                        else bad = true;
                    } else if (ek.tstr.len == 2 &&
                               memcmp(ek.tstr.ptr, "sr", 2) == 0) {
                        cbor_item_t v = cbor_decode_next(&dec);
                        if (v.type == CBOR_ITEM_BSTR &&
                            v.bstr.len == NODUS_DNAC_PROOF_HASH_LEN)
                            memcpy(e->proof_root, v.bstr.ptr,
                                   NODUS_DNAC_PROOF_HASH_LEN);
                        else bad = true;
                    } else {
                        /* an unknown value is consumed whole, and a buffer
                         * that ends inside it refuses the entry */
                        if (!utxo_strict_skip(&dec)) bad = true;
                    }
                    if (bad) {
                        QGP_LOG_WARN(LOG_TAG, "dnac_utxo: a utxo entry value "
                                     "of the wrong type or size — refused");
                        nodus_client_free_utxo_result(result_out);
                        return NODUS_ERR_PROTOCOL_ERROR;
                    }
                }
                if (dec.error) {
                    QGP_LOG_WARN(LOG_TAG, "dnac_utxo: undecodable utxo "
                                 "entry — refused");
                    nodus_client_free_utxo_result(result_out);
                    return NODUS_ERR_PROTOCOL_ERROR;
                }
                /* the server always sends "tid"; a missing one would leave
                 * the id zero = a native coin. */
                if (!tid_ok) {
                    QGP_LOG_WARN(LOG_TAG, "dnac_utxo: utxo entry without a "
                                 "64-byte \"tid\" — refused");
                    nodus_client_free_utxo_result(result_out);
                    return NODUS_ERR_PROTOCOL_ERROR;
                }
                result_out->count++;
            }
        } else if (trunc_out && key.tstr.len == 5 &&
                   memcmp(key.tstr.ptr, "trunc", 5) == 0) {
            cbor_item_t v = cbor_decode_next(&dec);
            if (v.type != CBOR_ITEM_BOOL) {
                nodus_client_free_utxo_result(result_out);
                return NODUS_ERR_PROTOCOL_ERROR;
            }
            *trunc_out = v.bool_val;
            have_trunc = true;
        } else if (nul_out && key.tstr.len == 3 &&
                   memcmp(key.tstr.ptr, "nul", 3) == 0) {
            cbor_item_t v = cbor_decode_next(&dec);
            if (v.type != CBOR_ITEM_UINT) {
                nodus_client_free_utxo_result(result_out);
                return NODUS_ERR_PROTOCOL_ERROR;
            }
            *nul_out = v.uint_val;
            have_nul = true;
        } else {
            if (!utxo_strict_skip(&dec)) {
                QGP_LOG_WARN(LOG_TAG, "dnac_utxo: truncated response value "
                             "— refused");
                nodus_client_free_utxo_result(result_out);
                return NODUS_ERR_PROTOCOL_ERROR;
            }
        }
    }

    /* "count" is REQUIRED and must equal the list length: every server reply
     * that uses this decoder sends it (nodus_witness_handlers.c, the shared
     * dnac_utxo / dnac_msig_utxo encoder), and a reply without it could be a
     * list cut short with nothing to prove it whole. */
    if (dec.error || !have_utxos || !have_count ||
        count_val != (uint64_t)result_out->count) {
        QGP_LOG_WARN(LOG_TAG, "dnac_utxo: reply without a complete \"utxos\" "
                     "list, without \"count\", or with a \"count\" that is "
                     "not its length — refused");
        nodus_client_free_utxo_result(result_out);
        return NODUS_ERR_PROTOCOL_ERROR;
    }

    if (trunc_seen) {
        *trunc_seen = have_trunc;
    } else if (trunc_out && (!have_trunc || dec.error)) {
        QGP_LOG_WARN(LOG_TAG, "dnac_msig_utxo: reply without a valid "
                     "\"trunc\" — refused");
        nodus_client_free_utxo_result(result_out);
        return NODUS_ERR_PROTOCOL_ERROR;
    }
    if (nul_out && !have_nul) {
        QGP_LOG_WARN(LOG_TAG, "dnac_msig_utxo: reply without the \"nul\" "
                     "marker — the node did not honour the list; refused");
        nodus_client_free_utxo_result(result_out);
        return NODUS_ERR_PROTOCOL_ERROR;
    }

    QGP_LOG_DEBUG(LOG_TAG, "dnac_utxo: parsed server_count=%d result_count=%d",
                  count, result_out->count);

    (void)count;  /* Server count for cross-check, not used */
    return 0;
}

/* The reply to a dnac_msig_* request was an error: the node's code, or
 * NODUS_CLIENT_ERR_METHOD_UNSUPPORTED when the node does not have the
 * method (PROTOCOL_ERROR + NODUS_DNAC_UNKNOWN_METHOD_MSG, nodus.h). A
 * code that is not a positive NODUS_ERR_* is PROTOCOL_ERROR, never 0. */
static int dnac_msig_error_rc(const nodus_tier2_msg_t *resp) {
    if (resp->error_code == NODUS_ERR_PROTOCOL_ERROR &&
        strcmp(resp->error_msg, NODUS_DNAC_UNKNOWN_METHOD_MSG) == 0)
        return NODUS_CLIENT_ERR_METHOD_UNSUPPORTED;
    return resp->error_code > 0 ? resp->error_code : NODUS_ERR_PROTOCOL_ERROR;
}

/* The two dnac_msig_* calls refuse before a round trip what the node
 * refuses: an owner that is not 128 lowercase hex, a descriptor outside
 * 1..NODUS_DNAC_MSIG_MAX_DESC_LEN. @return true = sendable. */
static bool dnac_msig_args_ok(const char *owner_hex, const uint8_t *msig,
                              size_t msig_len) {
    if (!owner_hex || !msig || msig_len < 1 ||
        msig_len > NODUS_DNAC_MSIG_MAX_DESC_LEN)
        return false;
    if (strnlen(owner_hex, 129) != 128) return false;
    for (size_t i = 0; i < 128; i++) {
        char ch = owner_hex[i];
        if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')))
            return false;
    }
    return true;
}

static int dnac_msig_utxo_request(nodus_client_t *client,
                                  const char *owner_hex,
                                  const uint8_t *msig, size_t msig_len,
                                  const uint8_t *token_id, int max_results,
                                  nodus_dnac_utxo_result_t *result_out,
                                  bool *trunc_out);

int nodus_client_dnac_msig_utxo(nodus_client_t *client,
                                const char *owner_hex,
                                const uint8_t *msig, size_t msig_len,
                                int max_results,
                                nodus_dnac_utxo_result_t *result_out,
                                bool *trunc_out) {
    return dnac_msig_utxo_request(client, owner_hex, msig, msig_len, NULL,
                                  max_results, result_out, trunc_out);
}

int nodus_client_dnac_msig_utxo_token(nodus_client_t *client,
                                      const char *owner_hex,
                                      const uint8_t *msig, size_t msig_len,
                                      const uint8_t token_id[64],
                                      int max_results,
                                      nodus_dnac_utxo_result_t *result_out,
                                      bool *trunc_out) {
    if (!token_id) {
        if (result_out) memset(result_out, 0, sizeof(*result_out));
        if (trunc_out) *trunc_out = false;
        return -1;
    }
    return dnac_msig_utxo_request(client, owner_hex, msig, msig_len,
                                  token_id, max_results, result_out,
                                  trunc_out);
}

/* token_id NULL = the plain dnac_msig_utxo page (request bytes unchanged);
 * non-NULL adds "tok" (bstr 64) and checks the reply is of that token
 * only (dnac_utxo_token_only, the dnac_utxo "tok" check). */
static int dnac_msig_utxo_request(nodus_client_t *client,
                                  const char *owner_hex,
                                  const uint8_t *msig, size_t msig_len,
                                  const uint8_t *token_id, int max_results,
                                  nodus_dnac_utxo_result_t *result_out,
                                  bool *trunc_out) {
    bool trunc = false;

    if (!nodus_client_is_ready(client) || !result_out) return -1;
    memset(result_out, 0, sizeof(*result_out));
    if (trunc_out) *trunc_out = false;
    if (!dnac_msig_args_ok(owner_hex, msig, msig_len)) return -1;
    if (max_results <= 0 || max_results > NODUS_DNAC_MAX_UTXO_RESULTS)
        max_results = NODUS_DNAC_MAX_UTXO_RESULTS;

    uint8_t *buf = malloc(CLIENT_BUF_SIZE);
    if (!buf) return -1;
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, CLIENT_BUF_SIZE);
    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    nodus_pending_t *req = alloc_pending(client, txn);
    if (!req) { free(buf); return -1; }

    enc_dnac_query(&enc, txn, client->token, "dnac_msig_utxo",
                   token_id ? 4 : 3);
    cbor_encode_cstr(&enc, "owner");
    cbor_encode_tstr(&enc, owner_hex, 128);
    cbor_encode_cstr(&enc, "msig");
    cbor_encode_bstr(&enc, msig, msig_len);
    cbor_encode_cstr(&enc, "max");
    cbor_encode_uint(&enc, (uint64_t)max_results);
    if (token_id) {
        cbor_encode_cstr(&enc, "tok");
        cbor_encode_bstr(&enc, token_id, 64);
    }

    size_t len = cbor_encoder_len(&enc);
    if (len == 0) { free_pending(client, req); free(buf); return -1; }
    if (send_request(client, buf, len) != 0) {
        free_pending(client, req); free(buf); return -1;
    }
    free(buf);

    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    if (!wait_response(client, req, client->config.request_timeout_ms)) {
        free_pending(client, req); return NODUS_ERR_TIMEOUT;
    }
    if (resp->type == 'e') {
        int rc = dnac_msig_error_rc(resp);
        QGP_LOG_WARN(LOG_TAG, "dnac_msig_utxo: error response code=%d "
                     "(rc %d)", resp->error_code, rc);
        free_pending(client, req);
        return rc;
    }
    int prc = dnac_utxo_parse(req->raw_response, req->raw_response_len,
                              result_out, &trunc, NULL);
    free_pending(client, req);
    if (prc == 0 && token_id)
        prc = dnac_utxo_token_only(result_out, token_id);
    if (prc == 0 && trunc_out) *trunc_out = trunc;
    return prc;
}

/* The checks nodus_client_dnac_msig_utxo_nuls applies to a decoded "nul"
 * reply (nodus.h): the marker equals the count asked, "trunc" is false, at
 * most n entries, every entry's nullifier is one of the asked ones and
 * none repeats. Shared with the test seam. @return 0 / -1. */
static int dnac_msig_nuls_reply_ok(const nodus_dnac_utxo_result_t *r,
                                   bool trunc, uint64_t marker,
                                   const uint8_t (*nuls)[64],
                                   uint32_t n_nuls) {
    if (marker != (uint64_t)n_nuls || trunc) return -1;
    if (r->count < 0 || (uint32_t)r->count > n_nuls) return -1;
    for (int i = 0; i < r->count; i++) {
        bool asked = false;
        for (uint32_t j = 0; j < n_nuls && !asked; j++)
            asked = memcmp(r->entries[i].nullifier, nuls[j], 64) == 0;
        if (!asked) return -1;
        for (int k = 0; k < i; k++)
            if (memcmp(r->entries[k].nullifier, r->entries[i].nullifier,
                       64) == 0)
                return -1;
    }
    return 0;
}

int nodus_client_dnac_msig_utxo_nuls(nodus_client_t *client,
                                     const char *owner_hex,
                                     const uint8_t *msig, size_t msig_len,
                                     const uint8_t (*nuls)[64],
                                     uint32_t n_nuls,
                                     nodus_dnac_utxo_result_t *result_out) {
    bool trunc = false;
    uint64_t marker = 0;

    if (!nodus_client_is_ready(client) || !result_out) return -1;
    memset(result_out, 0, sizeof(*result_out));
    if (!dnac_msig_args_ok(owner_hex, msig, msig_len)) return -1;
    if (!nuls || n_nuls < 1 || n_nuls > NODUS_DNAC_MSIG_MAX_NULS) return -1;
    for (uint32_t j = 1; j < n_nuls; j++)
        if (memcmp(nuls[j - 1], nuls[j], 64) >= 0) return -1;  /* the node
                                          * refuses an unordered list   */

    uint8_t *buf = malloc(CLIENT_BUF_SIZE);
    if (!buf) return -1;
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, CLIENT_BUF_SIZE);
    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    nodus_pending_t *req = alloc_pending(client, txn);
    if (!req) { free(buf); return -1; }

    enc_dnac_query(&enc, txn, client->token, "dnac_msig_utxo", 3);
    cbor_encode_cstr(&enc, "owner");
    cbor_encode_tstr(&enc, owner_hex, 128);
    cbor_encode_cstr(&enc, "msig");
    cbor_encode_bstr(&enc, msig, msig_len);
    cbor_encode_cstr(&enc, "nul");
    cbor_encode_array(&enc, n_nuls);
    for (uint32_t j = 0; j < n_nuls; j++)
        cbor_encode_bstr(&enc, nuls[j], 64);

    size_t len = cbor_encoder_len(&enc);
    if (len == 0) { free_pending(client, req); free(buf); return -1; }
    if (send_request(client, buf, len) != 0) {
        free_pending(client, req); free(buf); return -1;
    }
    free(buf);

    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    if (!wait_response(client, req, client->config.request_timeout_ms)) {
        free_pending(client, req); return NODUS_ERR_TIMEOUT;
    }
    if (resp->type == 'e') {
        int rc = dnac_msig_error_rc(resp);
        QGP_LOG_WARN(LOG_TAG, "dnac_msig_utxo (nul): error response code=%d "
                     "(rc %d)", resp->error_code, rc);
        free_pending(client, req);
        return rc;
    }
    int prc = dnac_utxo_parse(req->raw_response, req->raw_response_len,
                              result_out, &trunc, &marker);
    free_pending(client, req);
    if (prc != 0) return prc;
    if (dnac_msig_nuls_reply_ok(result_out, trunc, marker, nuls,
                                n_nuls) != 0) {
        QGP_LOG_WARN(LOG_TAG, "dnac_msig_utxo (nul): the reply does not "
                     "answer the named coins — refused");
        nodus_client_free_utxo_result(result_out);
        return NODUS_ERR_PROTOCOL_ERROR;
    }
    return 0;
}

int nodus_client_dnac_msig_addr_history(nodus_client_t *client,
                                        const char *owner_hex,
                                        const uint8_t *msig, size_t msig_len,
                                        const nodus_dnac_addr_history_cursor_t *before,
                                        uint32_t limit,
                                        nodus_dnac_addr_history_result_t *result_out) {
    if (!nodus_client_is_ready(client) || !result_out) return -1;
    memset(result_out, 0, sizeof(*result_out));
    if (!dnac_msig_args_ok(owner_hex, msig, msig_len)) return -1;
    if (limit < 1 || limit > NODUS_DNAC_ADDR_HISTORY_MAX_LIMIT) return -1;

    uint8_t *buf = malloc(CLIENT_BUF_SIZE);
    if (!buf) return -1;
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, CLIENT_BUF_SIZE);
    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    nodus_pending_t *req = alloc_pending(client, txn);
    if (!req) { free(buf); return -1; }

    enc_dnac_query(&enc, txn, client->token, "dnac_msig_addr_history",
                   before ? 6 : 3);
    cbor_encode_cstr(&enc, "owner");
    cbor_encode_tstr(&enc, owner_hex, 128);
    cbor_encode_cstr(&enc, "msig");
    cbor_encode_bstr(&enc, msig, msig_len);
    cbor_encode_cstr(&enc, "limit");
    cbor_encode_uint(&enc, limit);
    if (before) {
        cbor_encode_cstr(&enc, "before");
        cbor_encode_uint(&enc, before->h);
        cbor_encode_cstr(&enc, "bi");
        cbor_encode_uint(&enc, before->i);
        cbor_encode_cstr(&enc, "bq");
        cbor_encode_uint(&enc, before->q);
    }

    size_t len = cbor_encoder_len(&enc);
    if (len == 0) { free_pending(client, req); free(buf); return -1; }
    if (send_request(client, buf, len) != 0) {
        free_pending(client, req); free(buf); return -1;
    }
    free(buf);

    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    if (!wait_response(client, req, client->config.request_timeout_ms)) {
        free_pending(client, req); return NODUS_ERR_TIMEOUT;
    }
    if (resp->type == 'e') {
        int rc = dnac_msig_error_rc(resp);
        free_pending(client, req);
        return rc;
    }
    /* the dnac_addr_history decoder: it reads only "r", never "q" */
    int drc = nodus_dnac_addr_history_decode(req->raw_response,
                                             req->raw_response_len,
                                             result_out);
    free_pending(client, req);
    return drc == 0 ? 0 : NODUS_ERR_PROTOCOL_ERROR;
}

int nodus_client_dnac_roster(nodus_client_t *client,
                               nodus_dnac_roster_result_t *result_out) {
    if (!nodus_client_is_ready(client) || !result_out)
        return -1;

    memset(result_out, 0, sizeof(*result_out));

    uint8_t *buf = malloc(CLIENT_BUF_SIZE);
    if (!buf) return -1;
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, CLIENT_BUF_SIZE);
    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    nodus_pending_t *req = alloc_pending(client, txn);
    if (!req) { free(buf); return -1; }

    enc_dnac_query(&enc, txn, client->token, "dnac_roster", 0);

    size_t len = cbor_encoder_len(&enc);
    if (len == 0) { free_pending(client, req); free(buf); return -1; }
    if (send_request(client, buf, len) != 0) { free_pending(client, req); free(buf); return -1; }
    free(buf);

    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    if (!wait_response(client, req, client->config.request_timeout_ms)) { free_pending(client, req); return NODUS_ERR_TIMEOUT; }
    if (resp->type == 'e') { int rc = client_error_rc(resp); free_pending(client, req); return rc; }

    cbor_decoder_t dec;
    size_t mc;
    if (find_response_map(req->raw_response, req->raw_response_len,
                           &dec, &mc) != 0) {
        free_pending(client, req);
        return NODUS_ERR_PROTOCOL_ERROR;
    }

    /* P0-B (2026-09-28): every response key once; "count" is informational
     * — a server "count" after "witnesses" used to overwrite the decoded
     * count and send callers past entries[NODUS_T3_MAX_WITNESSES]. */
    nodus_map_keys_t ks;
    memset(&ks, 0, sizeof(ks));
    for (size_t i = 0; i < mc; i++) {
        cbor_item_t key = cbor_decode_next(&dec);
        if (key.type != CBOR_ITEM_TSTR) { cbor_decode_skip(&dec); continue; }
        if (nodus_map_key_once(&ks, key.tstr.ptr, key.tstr.len) != 0) {
            QGP_LOG_WARN(LOG_TAG, "dnac_roster: repeated key in response — refused");
            memset(result_out, 0, sizeof(*result_out));
            free_pending(client, req);
            return NODUS_ERR_PROTOCOL_ERROR;
        }

        if (key.tstr.len == 7 && memcmp(key.tstr.ptr, "version", 7) == 0) {
            cbor_item_t v = cbor_decode_next(&dec);
            if (v.type == CBOR_ITEM_UINT)
                result_out->version = (uint32_t)v.uint_val;
        } else if (key.tstr.len == 5 &&
                   memcmp(key.tstr.ptr, "count", 5) == 0) {
            cbor_item_t v = cbor_decode_next(&dec);
            (void)v;   /* informational — the count is the decoded length */
        } else if (key.tstr.len == 9 &&
                   memcmp(key.tstr.ptr, "witnesses", 9) == 0) {
            cbor_item_t arr = cbor_decode_next(&dec);
            if (arr.type != CBOR_ITEM_ARRAY) continue;

            result_out->count = 0;
            for (size_t j = 0;
                 j < arr.count && result_out->count < NODUS_T3_MAX_WITNESSES;
                 j++) {
                cbor_item_t wmap = cbor_decode_next(&dec);
                if (wmap.type != CBOR_ITEM_MAP) continue;

                nodus_dnac_roster_entry_t *e =
                    &result_out->entries[result_out->count];
                memset(e, 0, sizeof(*e));

                for (size_t k = 0; k < wmap.count; k++) {
                    cbor_item_t wk = cbor_decode_next(&dec);
                    if (wk.type != CBOR_ITEM_TSTR) {
                        cbor_decode_skip(&dec); continue;
                    }

                    if (wk.tstr.len == 3 &&
                        memcmp(wk.tstr.ptr, "wid", 3) == 0) {
                        cbor_item_t v = cbor_decode_next(&dec);
                        if (v.type == CBOR_ITEM_BSTR &&
                            v.bstr.len == NODUS_T3_WITNESS_ID_LEN)
                            memcpy(e->witness_id, v.bstr.ptr,
                                   NODUS_T3_WITNESS_ID_LEN);
                    } else if (wk.tstr.len == 2 &&
                               memcmp(wk.tstr.ptr, "pk", 2) == 0) {
                        cbor_item_t v = cbor_decode_next(&dec);
                        if (v.type == CBOR_ITEM_BSTR &&
                            v.bstr.len == NODUS_PK_BYTES)
                            memcpy(e->pubkey, v.bstr.ptr, NODUS_PK_BYTES);
                    } else if (wk.tstr.len == 4 &&
                               memcmp(wk.tstr.ptr, "addr", 4) == 0) {
                        cbor_item_t v = cbor_decode_next(&dec);
                        if (v.type == CBOR_ITEM_TSTR) {
                            size_t cl = v.tstr.len < sizeof(e->address) - 1 ?
                                        v.tstr.len : sizeof(e->address) - 1;
                            memcpy(e->address, v.tstr.ptr, cl);
                            e->address[cl] = '\0';
                        }
                    } else if (wk.tstr.len == 6 &&
                               memcmp(wk.tstr.ptr, "active", 6) == 0) {
                        cbor_item_t v = cbor_decode_next(&dec);
                        if (v.type == CBOR_ITEM_BOOL)
                            e->active = v.bool_val;
                    } else {
                        cbor_decode_skip(&dec);
                    }
                }
                result_out->count++;
            }
        } else {
            cbor_decode_skip(&dec);
        }
    }

    free_pending(client, req);
    return 0;
}

void nodus_client_free_utxo_result(nodus_dnac_utxo_result_t *result) {
    if (!result) return;
    free(result->entries);
    result->entries = NULL;
    result->count = 0;
}

/* ── My Delegations Query (stake-delegation v1) ─────────────────── */

void nodus_client_free_delegations_result(nodus_dnac_delegations_result_t *result) {
    if (!result) return;
    free(result->entries);
    result->entries = NULL;
    result->count = 0;
}

int nodus_client_dnac_delegations(nodus_client_t *client,
                                    const uint8_t *delegator_pubkey,
                                    size_t pubkey_len,
                                    int max_results,
                                    nodus_dnac_delegations_result_t *result_out) {
    if (!nodus_client_is_ready(client) || !delegator_pubkey || !result_out)
        return -1;
    /* Pubkey size is a protocol invariant — fail fast on any mismatch
     * rather than shipping a malformed frame that would be rejected
     * server-side with a less actionable error. */
    if (pubkey_len != NODUS_PK_BYTES)
        return -1;

    memset(result_out, 0, sizeof(*result_out));
    if (max_results <= 0) max_results = NODUS_DNAC_MAX_DELEGATIONS_RESULTS;
    if (max_results > NODUS_DNAC_MAX_DELEGATIONS_RESULTS)
        max_results = NODUS_DNAC_MAX_DELEGATIONS_RESULTS;

    uint8_t *buf = malloc(CLIENT_BUF_SIZE);
    if (!buf) return -1;
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, CLIENT_BUF_SIZE);
    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    nodus_pending_t *req = alloc_pending(client, txn);
    if (!req) { free(buf); return -1; }

    enc_dnac_query(&enc, txn, client->token, "dnac_delegations", 2);

    cbor_encode_cstr(&enc, "pubkey");
    cbor_encode_bstr(&enc, delegator_pubkey, pubkey_len);
    cbor_encode_cstr(&enc, "limit");
    cbor_encode_uint(&enc, (uint64_t)max_results);

    size_t len = cbor_encoder_len(&enc);
    if (len == 0) { free_pending(client, req); free(buf); return -1; }
    if (send_request(client, buf, len) != 0) {
        free_pending(client, req); free(buf); return -1;
    }
    free(buf);

    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    if (!wait_response(client, req, client->config.request_timeout_ms)) {
        free_pending(client, req); return NODUS_ERR_TIMEOUT;
    }
    if (resp->type == 'e') {
        int rc = client_error_rc(resp); free_pending(client, req); return rc;
    }

    cbor_decoder_t dec;
    size_t mc;
    if (find_response_map(req->raw_response, req->raw_response_len,
                           &dec, &mc) != 0) {
        free_pending(client, req);
        return NODUS_ERR_PROTOCOL_ERROR;
    }

    /* P0-B (2026-09-28): every response key once; entry writes bounded by
     * the capacity allocated. */
    nodus_map_keys_t ks;
    memset(&ks, 0, sizeof(ks));
    for (size_t i = 0; i < mc; i++) {
        cbor_item_t key = cbor_decode_next(&dec);
        if (key.type != CBOR_ITEM_TSTR) { cbor_decode_skip(&dec); continue; }
        if (nodus_map_key_once(&ks, key.tstr.ptr, key.tstr.len) != 0) {
            QGP_LOG_WARN(LOG_TAG, "dnac_delegations: repeated key in response — refused");
            nodus_client_free_delegations_result(result_out);
            free_pending(client, req);
            return NODUS_ERR_PROTOCOL_ERROR;
        }

        if (key.tstr.len == 5 && memcmp(key.tstr.ptr, "count", 5) == 0) {
            cbor_item_t v = cbor_decode_next(&dec);
            (void)v; /* informational — real count comes from array len below */
        } else if (key.tstr.len == 7 && memcmp(key.tstr.ptr, "entries", 7) == 0) {
            cbor_item_t arr = cbor_decode_next(&dec);
            if (arr.type != CBOR_ITEM_ARRAY) continue;

            size_t cap = arr.count;
            if (cap > 0) {
                result_out->entries = calloc(cap,
                                              sizeof(nodus_dnac_delegation_entry_t));
                if (!result_out->entries) {
                    free_pending(client, req);
                    return NODUS_ERR_INTERNAL_ERROR;
                }
            }

            for (size_t j = 0; j < arr.count; j++) {
                cbor_item_t emap = cbor_decode_next(&dec);
                if (emap.type != CBOR_ITEM_MAP) continue;
                if ((size_t)result_out->count >= cap) {
                    nodus_client_free_delegations_result(result_out);
                    free_pending(client, req);
                    return NODUS_ERR_PROTOCOL_ERROR;
                }

                nodus_dnac_delegation_entry_t *e =
                    &result_out->entries[result_out->count];
                memset(e, 0, sizeof(*e));

                for (size_t k = 0; k < emap.count; k++) {
                    cbor_item_t ek = cbor_decode_next(&dec);
                    if (ek.type != CBOR_ITEM_TSTR) {
                        cbor_decode_skip(&dec); continue;
                    }
                    if (ek.tstr.len == 9 &&
                        memcmp(ek.tstr.ptr, "validator", 9) == 0) {
                        cbor_item_t ev = cbor_decode_next(&dec);
                        if (ev.type == CBOR_ITEM_TSTR && ev.tstr.len < 129) {
                            memcpy(e->validator_fp, ev.tstr.ptr, ev.tstr.len);
                            e->validator_fp[ev.tstr.len] = '\0';
                        }
                    } else if (ek.tstr.len == 6 &&
                               memcmp(ek.tstr.ptr, "amount", 6) == 0) {
                        cbor_item_t ev = cbor_decode_next(&dec);
                        if (ev.type == CBOR_ITEM_UINT) e->amount = ev.uint_val;
                    } else if (ek.tstr.len == 5 &&
                               memcmp(ek.tstr.ptr, "block", 5) == 0) {
                        cbor_item_t ev = cbor_decode_next(&dec);
                        if (ev.type == CBOR_ITEM_UINT)
                            e->delegated_at_block = ev.uint_val;
                    } else {
                        cbor_decode_skip(&dec);
                    }
                }
                result_out->count++;
            }
        } else {
            cbor_decode_skip(&dec);
        }
    }

    free_pending(client, req);
    return 0;
}

/* ── Token query functions ───────────────────────────────────────── */

int nodus_client_dnac_token_list(nodus_client_t *client,
                                   nodus_dnac_token_list_result_t *result_out) {
    if (!nodus_client_is_ready(client) || !result_out)
        return -1;

    memset(result_out, 0, sizeof(*result_out));

    uint8_t *buf = malloc(CLIENT_BUF_SIZE);
    if (!buf) return -1;
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, CLIENT_BUF_SIZE);
    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    nodus_pending_t *req = alloc_pending(client, txn);
    if (!req) { free(buf); return -1; }

    enc_dnac_query(&enc, txn, client->token, "dnac_token_list", 0);

    size_t len = cbor_encoder_len(&enc);
    if (len == 0) { free_pending(client, req); free(buf); return -1; }
    if (send_request(client, buf, len) != 0) { free_pending(client, req); free(buf); return -1; }
    free(buf);

    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    if (!wait_response(client, req, client->config.request_timeout_ms)) { free_pending(client, req); return NODUS_ERR_TIMEOUT; }
    if (resp->type == 'e') {
        int rc = client_error_rc(resp); free_pending(client, req); return rc;
    }

    cbor_decoder_t dec;
    size_t mc;
    if (find_response_map(req->raw_response, req->raw_response_len,
                           &dec, &mc) != 0) {
        free_pending(client, req);
        return NODUS_ERR_PROTOCOL_ERROR;
    }

    /* P0-B (2026-09-28): every response key once; token writes bounded by
     * the capacity allocated. */
    nodus_map_keys_t ks;
    memset(&ks, 0, sizeof(ks));
    for (size_t i = 0; i < mc; i++) {
        cbor_item_t key = cbor_decode_next(&dec);
        if (key.type != CBOR_ITEM_TSTR) { cbor_decode_skip(&dec); continue; }
        if (nodus_map_key_once(&ks, key.tstr.ptr, key.tstr.len) != 0) {
            QGP_LOG_WARN(LOG_TAG, "dnac_token_list: repeated key in response — refused");
            nodus_client_free_token_list_result(result_out);
            free_pending(client, req);
            return NODUS_ERR_PROTOCOL_ERROR;
        }

        if (key.tstr.len == 6 && memcmp(key.tstr.ptr, "tokens", 6) == 0) {
            cbor_item_t arr = cbor_decode_next(&dec);
            if (arr.type != CBOR_ITEM_ARRAY) continue;

            size_t cap = arr.count;
            if (cap > 0) {
                result_out->tokens = calloc(cap,
                                              sizeof(nodus_dnac_token_info_t));
                if (!result_out->tokens) { free_pending(client, req); return NODUS_ERR_INTERNAL_ERROR; }
            }

            for (size_t j = 0; j < arr.count; j++) {
                cbor_item_t emap = cbor_decode_next(&dec);
                if (emap.type != CBOR_ITEM_MAP) continue;
                if ((size_t)result_out->count >= cap) {
                    nodus_client_free_token_list_result(result_out);
                    free_pending(client, req);
                    return NODUS_ERR_PROTOCOL_ERROR;
                }

                nodus_dnac_token_info_t *t =
                    &result_out->tokens[result_out->count];
                memset(t, 0, sizeof(*t));

                for (size_t k = 0; k < emap.count; k++) {
                    cbor_item_t ek = cbor_decode_next(&dec);
                    if (ek.type != CBOR_ITEM_TSTR) {
                        cbor_decode_skip(&dec); continue;
                    }

                    if (ek.tstr.len == 3 && memcmp(ek.tstr.ptr, "tid", 3) == 0) {
                        cbor_item_t v = cbor_decode_next(&dec);
                        if (v.type == CBOR_ITEM_BSTR && v.bstr.len == 64)
                            memcpy(t->token_id, v.bstr.ptr, 64);
                    } else if (ek.tstr.len == 4 && memcmp(ek.tstr.ptr, "name", 4) == 0) {
                        cbor_item_t v = cbor_decode_next(&dec);
                        if (v.type == CBOR_ITEM_TSTR) {
                            size_t cl = v.tstr.len < sizeof(t->name) - 1 ?
                                        v.tstr.len : sizeof(t->name) - 1;
                            memcpy(t->name, v.tstr.ptr, cl);
                        }
                    } else if (ek.tstr.len == 3 && memcmp(ek.tstr.ptr, "sym", 3) == 0) {
                        cbor_item_t v = cbor_decode_next(&dec);
                        if (v.type == CBOR_ITEM_TSTR) {
                            size_t cl = v.tstr.len < sizeof(t->symbol) - 1 ?
                                        v.tstr.len : sizeof(t->symbol) - 1;
                            memcpy(t->symbol, v.tstr.ptr, cl);
                        }
                    } else if (ek.tstr.len == 3 && memcmp(ek.tstr.ptr, "dec", 3) == 0) {
                        cbor_item_t v = cbor_decode_next(&dec);
                        if (v.type == CBOR_ITEM_UINT)
                            t->decimals = (uint8_t)v.uint_val;
                    } else if (ek.tstr.len == 6 && memcmp(ek.tstr.ptr, "supply", 6) == 0) {
                        cbor_item_t v = cbor_decode_next(&dec);
                        if (v.type == CBOR_ITEM_UINT)
                            t->supply = v.uint_val;
                    } else if (ek.tstr.len == 7 && memcmp(ek.tstr.ptr, "creator", 7) == 0) {
                        cbor_item_t v = cbor_decode_next(&dec);
                        if (v.type == CBOR_ITEM_TSTR) {
                            size_t cl = v.tstr.len < sizeof(t->creator_fp) - 1 ?
                                        v.tstr.len : sizeof(t->creator_fp) - 1;
                            memcpy(t->creator_fp, v.tstr.ptr, cl);
                        }
                    } else {
                        cbor_decode_skip(&dec);
                    }
                }
                result_out->count++;
            }
        } else {
            cbor_decode_skip(&dec);
        }
    }

    free_pending(client, req);
    return 0;
}

/* Decode a dnac_token_info reply ("r": {tid, name, sym, dec, supply,
 * creator}) strictly: every field present exactly once with its own type,
 * name <= 32 / symbol <= 8 / creator < sizeof(creator_fp) bytes with no
 * embedded NUL (checked on the WIRE length, before anything is copied),
 * decimals <= 18 checked BEFORE the narrowing to uint8_t, the returned token
 * id equal to the one asked, and no decoder error / truncation. Anything else
 * is NODUS_ERR_PROTOCOL_ERROR and *out is zeroed: a lossy copy ("Test
 * USDT\0x" -> "Test USDT", decimals 262 -> 6) must never pass as the token
 * the caller pinned. */
#define KEY_IS(k, s) \
    ((k).tstr.len == (sizeof(s) - 1) && \
     memcmp((k).tstr.ptr, (s), sizeof(s) - 1) == 0)

static int dnac_token_info_decode(const uint8_t *raw, size_t raw_len,
                                  const uint8_t *queried,
                                  nodus_dnac_token_info_t *out) {
    enum { F_TID = 1, F_NAME = 2, F_SYM = 4, F_DEC = 8, F_SUPPLY = 16,
           F_CREATOR = 32, F_ALL = 63 };
    cbor_decoder_t dec;
    size_t mc;
    unsigned seen = 0;
    nodus_dnac_token_info_t t;
    memset(&t, 0, sizeof(t));
    memset(out, 0, sizeof(*out));

    if (find_response_map(raw, raw_len, &dec, &mc) != 0)
        return NODUS_ERR_PROTOCOL_ERROR;

    nodus_map_keys_t ks;
    memset(&ks, 0, sizeof(ks));
    for (size_t i = 0; i < mc; i++) {
        cbor_item_t key = cbor_decode_next(&dec);
        if (dec.error || key.type != CBOR_ITEM_TSTR)
            return NODUS_ERR_PROTOCOL_ERROR;
        if (nodus_map_key_once(&ks, key.tstr.ptr, key.tstr.len) != 0)
            return NODUS_ERR_PROTOCOL_ERROR;

        cbor_item_t v;
        if (KEY_IS(key, "tid")) {
            if (!utxo_strict_want(&dec, CBOR_ITEM_BSTR, &v) ||
                v.bstr.len != 64) return NODUS_ERR_PROTOCOL_ERROR;
            memcpy(t.token_id, v.bstr.ptr, 64);
            seen |= F_TID;
        } else if (KEY_IS(key, "name")) {
            if (!utxo_strict_want(&dec, CBOR_ITEM_TSTR, &v) ||
                v.tstr.len > 32 || memchr(v.tstr.ptr, 0, v.tstr.len))
                return NODUS_ERR_PROTOCOL_ERROR;
            memcpy(t.name, v.tstr.ptr, v.tstr.len);
            seen |= F_NAME;
        } else if (KEY_IS(key, "sym")) {
            if (!utxo_strict_want(&dec, CBOR_ITEM_TSTR, &v) ||
                v.tstr.len > 8 || memchr(v.tstr.ptr, 0, v.tstr.len))
                return NODUS_ERR_PROTOCOL_ERROR;
            memcpy(t.symbol, v.tstr.ptr, v.tstr.len);
            seen |= F_SYM;
        } else if (KEY_IS(key, "dec")) {
            if (!utxo_strict_want(&dec, CBOR_ITEM_UINT, &v) ||
                v.uint_val > 18) return NODUS_ERR_PROTOCOL_ERROR;
            t.decimals = (uint8_t)v.uint_val;
            seen |= F_DEC;
        } else if (KEY_IS(key, "supply")) {
            if (!utxo_strict_want(&dec, CBOR_ITEM_UINT, &v))
                return NODUS_ERR_PROTOCOL_ERROR;
            t.supply = v.uint_val;
            seen |= F_SUPPLY;
        } else if (KEY_IS(key, "creator")) {
            if (!utxo_strict_want(&dec, CBOR_ITEM_TSTR, &v) ||
                v.tstr.len >= sizeof(t.creator_fp) ||
                memchr(v.tstr.ptr, 0, v.tstr.len))
                return NODUS_ERR_PROTOCOL_ERROR;
            memcpy(t.creator_fp, v.tstr.ptr, v.tstr.len);
            seen |= F_CREATOR;
        } else if (!utxo_strict_skip(&dec)) {
            return NODUS_ERR_PROTOCOL_ERROR;
        }
    }
    if (dec.error || seen != F_ALL ||
        memcmp(t.token_id, queried, 64) != 0)
        return NODUS_ERR_PROTOCOL_ERROR;

    *out = t;
    return 0;
}
#undef KEY_IS

int nodus_client_dnac_token_info(nodus_client_t *client,
                                   const uint8_t *token_id,
                                   nodus_dnac_token_info_t *result_out) {
    if (!nodus_client_is_ready(client) || !token_id || !result_out)
        return -1;

    memset(result_out, 0, sizeof(*result_out));

    uint8_t *buf = malloc(CLIENT_BUF_SIZE);
    if (!buf) return -1;
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, CLIENT_BUF_SIZE);
    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    nodus_pending_t *req = alloc_pending(client, txn);
    if (!req) { free(buf); return -1; }

    enc_dnac_query(&enc, txn, client->token, "dnac_token_info", 1);

    cbor_encode_cstr(&enc, "tid");
    cbor_encode_bstr(&enc, token_id, 64);

    size_t len = cbor_encoder_len(&enc);
    if (len == 0) { free_pending(client, req); free(buf); return -1; }
    if (send_request(client, buf, len) != 0) { free_pending(client, req); free(buf); return -1; }
    free(buf);

    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    if (!wait_response(client, req, client->config.request_timeout_ms)) { free_pending(client, req); return NODUS_ERR_TIMEOUT; }
    if (resp->type == 'e') {
        int rc = client_error_rc(resp); free_pending(client, req); return rc;
    }

    int prc = dnac_token_info_decode(req->raw_response, req->raw_response_len,
                                     token_id, result_out);
    free_pending(client, req);
    return prc;
}

#ifdef NODUS_CLIENT_TEST_SEAM
/* tests/test_token_info_decode.c — the dnac_token_info decode over raw reply
 * bytes. Bypasses nothing. */
int nodus_client_test_parse_token_info(const uint8_t *raw, size_t raw_len,
                                       const uint8_t token_id[64],
                                       nodus_dnac_token_info_t *out);

int nodus_client_test_parse_token_info(const uint8_t *raw, size_t raw_len,
                                       const uint8_t token_id[64],
                                       nodus_dnac_token_info_t *out) {
    memset(out, 0, sizeof(*out));
    return dnac_token_info_decode(raw, raw_len, token_id, out);
}
#endif /* NODUS_CLIENT_TEST_SEAM */

void nodus_client_free_token_list_result(nodus_dnac_token_list_result_t *result) {
    if (!result) return;
    free(result->tokens);
    result->tokens = NULL;
    result->count = 0;
}

/* ── Phase 14 / stake-delegation v1 RPCs (Task 64) ────────────────── */

/* CBOR key-string match helper, mirrors roster-query pattern. */
#define KEY_EQ(k, s) \
    ((k).tstr.len == (sizeof(s) - 1) && \
     memcmp((k).tstr.ptr, (s), sizeof(s) - 1) == 0)

/* v0.16: nodus_client_dnac_pending_rewards +
 * nodus_client_free_pending_rewards_result removed with the
 * dnac_pending_rewards_query RPC. Settlement distributes rewards as
 * UTXOs so the client has no pending balance to query. */

/* One body for both request forms: `h` NULL = "a": {} (the next block's
 * committee), else "a": {"h": *h} (BUGS.md Z-13; contract in nodus.h). */
static int dnac_committee_req(nodus_client_t *client, const uint64_t *h,
                              nodus_dnac_committee_result_t *result_out) {
    if (!nodus_client_is_ready(client) || !result_out) return -1;

    memset(result_out, 0, sizeof(*result_out));

    uint8_t *buf = malloc(CLIENT_BUF_SIZE);
    if (!buf) return -1;
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, CLIENT_BUF_SIZE);
    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    nodus_pending_t *req = alloc_pending(client, txn);
    if (!req) { free(buf); return -1; }

    enc_dnac_query(&enc, txn, client->token, "dnac_committee_query",
                   h ? 1 : 0);
    if (h) {
        cbor_encode_cstr(&enc, "h");
        cbor_encode_uint(&enc, *h);
    }

    size_t len = cbor_encoder_len(&enc);
    if (len == 0) { free_pending(client, req); free(buf); return -1; }
    if (send_request(client, buf, len) != 0) {
        free_pending(client, req); free(buf); return -1;
    }
    free(buf);

    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    if (!wait_response(client, req, client->config.request_timeout_ms)) {
        free_pending(client, req); return NODUS_ERR_TIMEOUT;
    }
    if (resp->type == 'e') {
        int rc = client_error_rc(resp); free_pending(client, req); return rc;
    }

    int drc = nodus_dnac_committee_decode(req->raw_response,
                                          req->raw_response_len, result_out);
    free_pending(client, req);
    return drc == 0 ? 0 : NODUS_ERR_PROTOCOL_ERROR;
}

int nodus_client_dnac_committee(nodus_client_t *client,
                                  nodus_dnac_committee_result_t *result_out) {
    return dnac_committee_req(client, NULL, result_out);
}

int nodus_client_dnac_committee_at(nodus_client_t *client, uint64_t height,
                                   nodus_dnac_committee_result_t *result_out) {
    return dnac_committee_req(client, &height, result_out);
}

int nodus_dnac_committee_decode(const uint8_t *raw, size_t raw_len,
                                nodus_dnac_committee_result_t *result_out) {
    if (!raw || !result_out) return -1;
    memset(result_out, 0, sizeof(*result_out));

    cbor_decoder_t dec;
    size_t mc;
    if (find_response_map(raw, raw_len, &dec, &mc) != 0) return -1;

    /* P0-B (2026-09-28): every response key once. The entry writes are
     * already bounded by the fixed entries[] capacity below. */
    nodus_map_keys_t ks;
    memset(&ks, 0, sizeof(ks));
    for (size_t i = 0; i < mc; i++) {
        cbor_item_t key = cbor_decode_next(&dec);
        if (key.type != CBOR_ITEM_TSTR) { cbor_decode_skip(&dec); continue; }
        if (nodus_map_key_once(&ks, key.tstr.ptr, key.tstr.len) != 0) {
            QGP_LOG_WARN(LOG_TAG, "dnac_committee: repeated key in response — refused");
            memset(result_out, 0, sizeof(*result_out));
            return -1;
        }

        if (KEY_EQ(key, "block_height")) {
            cbor_item_t v = cbor_decode_next(&dec);
            if (v.type == CBOR_ITEM_UINT) result_out->block_height = v.uint_val;
        } else if (KEY_EQ(key, "epoch_start")) {
            cbor_item_t v = cbor_decode_next(&dec);
            if (v.type == CBOR_ITEM_UINT) result_out->epoch_start = v.uint_val;
        } else if (KEY_EQ(key, "committee")) {
            cbor_item_t arr = cbor_decode_next(&dec);
            if (arr.type != CBOR_ITEM_ARRAY) continue;
            size_t cap = sizeof(result_out->entries) /
                          sizeof(result_out->entries[0]);
            for (size_t j = 0; j < arr.count && result_out->count < (int)cap; j++) {
                cbor_item_t emap = cbor_decode_next(&dec);
                if (emap.type != CBOR_ITEM_MAP) continue;
                nodus_dnac_committee_entry_t *e =
                    &result_out->entries[result_out->count];
                memset(e, 0, sizeof(*e));
                for (size_t k = 0; k < emap.count; k++) {
                    cbor_item_t ek = cbor_decode_next(&dec);
                    if (ek.type != CBOR_ITEM_TSTR) {
                        cbor_decode_skip(&dec); continue;
                    }
                    if (KEY_EQ(ek, "pk")) {
                        cbor_item_t v = cbor_decode_next(&dec);
                        if (v.type == CBOR_ITEM_BSTR &&
                            v.bstr.len == NODUS_PK_BYTES) {
                            memcpy(e->pubkey, v.bstr.ptr, NODUS_PK_BYTES);
                        }
                    } else if (KEY_EQ(ek, "stake")) {
                        cbor_item_t v = cbor_decode_next(&dec);
                        if (v.type == CBOR_ITEM_UINT) e->total_stake = v.uint_val;
                    } else if (KEY_EQ(ek, "comm")) {
                        cbor_item_t v = cbor_decode_next(&dec);
                        if (v.type == CBOR_ITEM_UINT)
                            e->commission_bps = (uint16_t)v.uint_val;
                    } else if (KEY_EQ(ek, "status")) {
                        cbor_item_t v = cbor_decode_next(&dec);
                        if (v.type == CBOR_ITEM_UINT)
                            e->status = (uint8_t)v.uint_val;
                    } else if (KEY_EQ(ek, "addr")) {
                        cbor_item_t v = cbor_decode_next(&dec);
                        if (v.type == CBOR_ITEM_TSTR) {
                            size_t cl = v.tstr.len < sizeof(e->address) - 1 ?
                                        v.tstr.len : sizeof(e->address) - 1;
                            memcpy(e->address, v.tstr.ptr, cl);
                            e->address[cl] = '\0';
                        }
                    } else if (KEY_EQ(ek, "power")) {
                        /* HF-6 red-team round 1 close-out; an older node
                         * omits it (has_power stays 0) */
                        cbor_item_t v = cbor_decode_next(&dec);
                        if (v.type == CBOR_ITEM_UINT) {
                            e->power = v.uint_val;
                            e->has_power = 1;
                        }
                    } else {
                        cbor_decode_skip(&dec);
                    }
                }
                result_out->count++;
            }
        } else {
            cbor_decode_skip(&dec);
        }
    }

    return 0;
}

/* ── dnac_cc_collect (decision 2026-09-26-cc-approval-via-own-node.md) ── */

int nodus_dnac_cc_collect_decode(const uint8_t *raw, size_t raw_len,
                                 nodus_dnac_cc_collect_result_t *result_out) {
    if (!raw || !result_out) return -1;
    memset(result_out, 0, sizeof(*result_out));

    cbor_decoder_t dec;
    size_t mc;
    if (find_response_map(raw, raw_len, &dec, &mc) != 0) return -1;

    bool have_res = false;
    for (size_t i = 0; i < mc; i++) {
        cbor_item_t key = cbor_decode_next(&dec);
        /* cbor_decode_next reports running off the buffer as
         * CBOR_ITEM_END WITHOUT setting dec.error (nodus_cbor.c:195-197),
         * so a map short of its claimed pairs must be caught here. */
        if (key.type == CBOR_ITEM_END || key.type == CBOR_ITEM_ERROR)
            return -1;
        if (key.type != CBOR_ITEM_TSTR || !KEY_EQ(key, "res")) {
            cbor_decode_skip(&dec);
            continue;
        }
        /* One "res" key only. A second one would append its entries after
         * the first's (`count` runs on across both) and index past
         * `entries[]` — the node's encoder writes exactly one (no
         * reference counterpart: a nodus 4001 reply). */
        if (have_res) return -1;
        cbor_item_t arr = cbor_decode_next(&dec);
        size_t cap = sizeof(result_out->entries) / sizeof(result_out->entries[0]);
        if (arr.type != CBOR_ITEM_ARRAY || arr.count > cap) return -1;
        for (size_t j = 0; j < arr.count; j++) {
            cbor_item_t emap = cbor_decode_next(&dec);
            if (emap.type != CBOR_ITEM_MAP) return -1;
            nodus_dnac_cc_collect_entry_t *e = &result_out->entries[j];
            bool have_i = false, have_st = false;
            for (size_t k = 0; k < emap.count; k++) {
                cbor_item_t ek = cbor_decode_next(&dec);
                if (ek.type == CBOR_ITEM_END || ek.type == CBOR_ITEM_ERROR)
                    return -1;
                if (ek.type != CBOR_ITEM_TSTR) {
                    cbor_decode_skip(&dec);
                    continue;
                }
                cbor_item_t v = cbor_decode_next(&dec);
                if (v.type == CBOR_ITEM_END) return -1;
                if (KEY_EQ(ek, "i") && v.type == CBOR_ITEM_UINT &&
                    v.uint_val <= UINT16_MAX) {
                    e->seat = (uint16_t)v.uint_val;
                    have_i = true;
                } else if (KEY_EQ(ek, "st") && v.type == CBOR_ITEM_UINT &&
                           v.uint_val <= UINT8_MAX) {
                    e->status = (uint8_t)v.uint_val;
                    have_st = true;
                } else if (KEY_EQ(ek, "ok") && v.type == CBOR_ITEM_BOOL) {
                    e->ok = v.bool_val;
                } else if (KEY_EQ(ek, "rs") && v.type == CBOR_ITEM_UINT &&
                           v.uint_val <= UINT16_MAX) {
                    e->rsp_seat = (uint16_t)v.uint_val;
                } else if (KEY_EQ(ek, "s") && v.type == CBOR_ITEM_BSTR &&
                           v.bstr.len == NODUS_SIG_BYTES) {
                    memcpy(e->sig, v.bstr.ptr, NODUS_SIG_BYTES);
                } else if (KEY_EQ(ek, "sh") && v.type == CBOR_ITEM_BSTR &&
                           v.bstr.len == 64) {
                    memcpy(e->set_hash, v.bstr.ptr, 64);
                } else if (KEY_EQ(ek, "ep") && v.type == CBOR_ITEM_UINT) {
                    e->epoch = v.uint_val;
                } else if (KEY_EQ(ek, "r") && v.type == CBOR_ITEM_TSTR) {
                    size_t cl = v.tstr.len < sizeof(e->reason) - 1 ?
                                v.tstr.len : sizeof(e->reason) - 1;
                    memcpy(e->reason, v.tstr.ptr, cl);
                    e->reason[cl] = '\0';
                } else if (v.type == CBOR_ITEM_ARRAY || v.type == CBOR_ITEM_MAP ||
                           v.type == CBOR_ITEM_ERROR) {
                    return -1;     /* no entry value is a container */
                }
            }
            if (!have_i || !have_st) return -1;
            result_out->count++;
        }
        have_res = true;
    }
    /* A truncated argument or payload sets the decoder's sticky flag;
     * running off the END of the buffer does not (CBOR_ITEM_END, checked
     * at each key read above) — ORCHESTRATOR repair, test_cc_collect
     * decode_hardening RED on the first cut. */
    if (dec.error) return -1;
    return have_res ? 0 : -1;
}

int nodus_client_dnac_cc_collect(nodus_client_t *client,
                                 const uint8_t *env_bytes, size_t env_len,
                                 nodus_dnac_cc_collect_result_t *result_out) {
    if (!nodus_client_is_ready(client) || !env_bytes || env_len == 0 ||
        env_len > NODUS_T3_CC_APPR_E_MAX || !result_out)
        return -1;

    memset(result_out, 0, sizeof(*result_out));

    /* Sized to the envelope — an approval envelope for a large committee
     * exceeds CLIENT_BUF_SIZE. 512 bytes cover the header, the token and
     * the key. */
    size_t cap = env_len + 512;
    uint8_t *buf = malloc(cap);
    if (!buf) return -1;
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, cap);
    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    nodus_pending_t *req = alloc_pending(client, txn);
    if (!req) { free(buf); return -1; }

    enc_dnac_query(&enc, txn, client->token, "dnac_cc_collect", 1);
    cbor_encode_cstr(&enc, "e");
    cbor_encode_bstr(&enc, env_bytes, env_len);

    size_t len = cbor_encoder_len(&enc);
    if (len == 0) { free_pending(client, req); free(buf); return -1; }
    if (send_request(client, buf, len) != 0) {
        free_pending(client, req); free(buf); return -1;
    }
    free(buf);

    /* The node answers when every asked seat answered or its own
     * collection deadline passed — never sooner than it can; wait past
     * that deadline (NODUS_DNAC_CC_COLLECT_TIMEOUT_MS). */
    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    int wait_ms = client->config.request_timeout_ms > NODUS_DNAC_CC_COLLECT_TIMEOUT_MS
                  ? client->config.request_timeout_ms
                  : NODUS_DNAC_CC_COLLECT_TIMEOUT_MS;
    if (!wait_response(client, req, wait_ms)) {
        free_pending(client, req); return NODUS_ERR_TIMEOUT;
    }
    if (resp->type == 'e') {
        QGP_LOG_WARN(LOG_TAG, "dnac_cc_collect refused by the node: %s",
                     resp->error_msg);
        int rc = client_error_rc(resp); free_pending(client, req); return rc;
    }
    int drc = nodus_dnac_cc_collect_decode(req->raw_response,
                                           req->raw_response_len, result_out);
    free_pending(client, req);
    return drc == 0 ? 0 : NODUS_ERR_PROTOCOL_ERROR;
}

/* ── dnac_v3_block (scan-v3; wire: nodus.h) ───────────────────────────
 *
 * The decoder treats the reply as HOSTILE (design G4): every read checks
 * CBOR_ITEM_END / CBOR_ITEM_ERROR (nodus_cbor.c reports running off the
 * buffer as END WITHOUT setting dec.error — the nodus_dnac_cc_collect_
 * decode lesson), every container count is bounded against the bytes
 * left BEFORE it is walked, every map refuses a duplicate key, unknown
 * keys are skipped by a walker that itself refuses truncation, and
 * dec.error is checked at the end. */

/** Keys seen in one map — a duplicate (or more than V3D_MAX_KEYS keys)
 *  refuses the reply. */
#define V3D_MAX_KEYS 32
typedef struct {
    const char *p[V3D_MAX_KEYS];
    size_t      l[V3D_MAX_KEYS];
    size_t      n;
} v3d_keys_t;

static int v3d_key_add(v3d_keys_t *ks, const cbor_item_t *k)
{
    for (size_t j = 0; j < ks->n; j++)
        if (ks->l[j] == k->tstr.len &&
            memcmp(ks->p[j], k->tstr.ptr, k->tstr.len) == 0)
            return -1;                           /* duplicate key       */
    if (ks->n >= V3D_MAX_KEYS) return -1;
    ks->p[ks->n] = k->tstr.ptr;
    ks->l[ks->n] = k->tstr.len;
    ks->n++;
    return 0;
}

static size_t v3d_left(const cbor_decoder_t *d)
{
    return d->pos < d->len ? d->len - d->pos : 0;
}

static int v3d_next(cbor_decoder_t *d, cbor_item_t *it)
{
    *it = cbor_decode_next(d);
    if (it->type == CBOR_ITEM_END || it->type == CBOR_ITEM_ERROR || d->error)
        return -1;
    /* a container can never claim more elements than bytes remain */
    if (it->type == CBOR_ITEM_ARRAY && it->count > v3d_left(d)) return -1;
    if (it->type == CBOR_ITEM_MAP && it->count > v3d_left(d) / 2) return -1;
    return 0;
}

/** Skip one value, refusing truncation anywhere inside it. */
static int v3d_skip(cbor_decoder_t *d, int depth)
{
    cbor_item_t it;
    if (depth > 8 || v3d_next(d, &it) != 0) return -1;
    if (it.type == CBOR_ITEM_ARRAY) {
        for (size_t j = 0; j < it.count; j++)
            if (v3d_skip(d, depth + 1) != 0) return -1;
    } else if (it.type == CBOR_ITEM_MAP) {
        for (size_t j = 0; j < it.count * 2; j++)
            if (v3d_skip(d, depth + 1) != 0) return -1;
    }
    return 0;
}

/** The next map KEY: a text string, not seen before in this map. */
static int v3d_key(cbor_decoder_t *d, v3d_keys_t *ks, cbor_item_t *k)
{
    if (v3d_next(d, k) != 0 || k->type != CBOR_ITEM_TSTR) return -1;
    return v3d_key_add(ks, k);
}

static int v3d_u64(cbor_decoder_t *d, uint64_t max, uint64_t *out)
{
    cbor_item_t v;
    if (v3d_next(d, &v) != 0 || v.type != CBOR_ITEM_UINT ||
        v.uint_val > max)
        return -1;
    *out = v.uint_val;
    return 0;
}

static int v3d_b64(cbor_decoder_t *d, uint8_t out[64])
{
    cbor_item_t v;
    if (v3d_next(d, &v) != 0 || v.type != CBOR_ITEM_BSTR ||
        v.bstr.len != 64)
        return -1;
    memcpy(out, v.bstr.ptr, 64);
    return 0;
}

/** A fingerprint: exactly 128 lowercase hex characters. */
static int v3d_hex128(cbor_decoder_t *d, char out[129])
{
    cbor_item_t v;
    if (v3d_next(d, &v) != 0 || v.type != CBOR_ITEM_TSTR ||
        v.tstr.len != 128)
        return -1;
    for (size_t j = 0; j < 128; j++) {
        char ch = v.tstr.ptr[j];
        if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')))
            return -1;
    }
    memcpy(out, v.tstr.ptr, 128);
    out[128] = '\0';
    return 0;
}

static int v3d_coin(cbor_decoder_t *d, nodus_dnac_v3_coin_t *c)
{
    cbor_item_t m, k;
    v3d_keys_t  ks;
    unsigned    have = 0;

    memset(&ks, 0, sizeof(ks));
    if (v3d_next(d, &m) != 0 || m.type != CBOR_ITEM_MAP) return -1;
    for (size_t j = 0; j < m.count; j++) {
        if (v3d_key(d, &ks, &k) != 0) return -1;
        if (KEY_EQ(k, "id")) {
            if (v3d_b64(d, c->id) != 0) return -1;
            have |= 1u;
        } else if (KEY_EQ(k, "o")) {
            if (v3d_hex128(d, c->owner) != 0) return -1;
            have |= 2u;
        } else if (KEY_EQ(k, "a")) {
            if (v3d_u64(d, UINT64_MAX, &c->amount) != 0) return -1;
            have |= 4u;
        } else if (KEY_EQ(k, "t")) {
            if (v3d_b64(d, c->token_id) != 0) return -1;
            have |= 8u;
        } else if (KEY_EQ(k, "u")) {
            if (v3d_u64(d, UINT64_MAX, &c->unlock_block) != 0) return -1;
            have |= 16u;
        } else if (v3d_skip(d, 0) != 0) {
            return -1;
        }
    }
    return have == 31u ? 0 : -1;
}

static int v3d_record(cbor_decoder_t *d, nodus_dnac_v3_item_t *it)
{
    cbor_item_t m, k;
    v3d_keys_t  ks;
    uint64_t    v;

    memset(&ks, 0, sizeof(ks));
    if (v3d_next(d, &m) != 0 || m.type != CBOR_ITEM_MAP) return -1;
    for (size_t j = 0; j < m.count; j++) {
        if (v3d_key(d, &ks, &k) != 0) return -1;
        if (KEY_EQ(k, "k")) {
            if (v3d_u64(d, NODUS_DNAC_V3_REC_CHAIN_CONFIG, &v) != 0 ||
                v == NODUS_DNAC_V3_REC_NONE)
                return -1;
            it->rec_kind = (uint8_t)v;
        } else if (KEY_EQ(k, "v")) {
            if (v3d_hex128(d, it->rec_validator_fp) != 0) return -1;
        } else if (KEY_EQ(k, "d")) {
            if (v3d_hex128(d, it->rec_delegator_fp) != 0) return -1;
        } else if (KEY_EQ(k, "ds")) {
            if (v3d_hex128(d, it->rec_dest_fp) != 0) return -1;
        } else if (KEY_EQ(k, "a")) {
            if (v3d_u64(d, UINT64_MAX, &it->rec_amount) != 0) return -1;
        } else if (KEY_EQ(k, "cm")) {
            if (v3d_u64(d, UINT16_MAX, &v) != 0) return -1;
            it->rec_commission_bps = (uint16_t)v;
        } else if (KEY_EQ(k, "p")) {
            if (v3d_u64(d, UINT8_MAX, &v) != 0) return -1;
            it->cc_param_id = (uint8_t)v;
        } else if (KEY_EQ(k, "nv")) {
            if (v3d_u64(d, UINT64_MAX, &it->cc_new_value) != 0) return -1;
        } else if (KEY_EQ(k, "ef")) {
            if (v3d_u64(d, UINT64_MAX, &it->cc_effective) != 0) return -1;
        } else if (v3d_skip(d, 0) != 0) {
            return -1;
        }
    }
    return it->rec_kind != NODUS_DNAC_V3_REC_NONE ? 0 : -1;
}

static int v3d_b32(cbor_decoder_t *d, uint8_t out[32])
{
    cbor_item_t v;
    if (v3d_next(d, &v) != 0 || v.type != CBOR_ITEM_BSTR ||
        v.bstr.len != 32)
        return -1;
    memcpy(out, v.bstr.ptr, 32);
    return 0;
}

/* Nodus EVM "ev" (nodus.h): s, gu, fr, nl, wd, dg required; "ca" only with
 * s = 1; "tk" at most NODUS_DNAC_V3_EVM_MAX_TICKETS; "tkm" only true and
 * only beside a FULL "tk". */
static int v3d_evm(cbor_decoder_t *d, nodus_dnac_v3_item_t *it)
{
    cbor_item_t m, k, a;
    v3d_keys_t  ks;
    uint64_t    v;
    unsigned    have = 0;            /* 1 s, 2 gu, 4 fr, 8 nl, 16 wd, 32 dg */

    memset(&ks, 0, sizeof(ks));
    if (v3d_next(d, &m) != 0 || m.type != CBOR_ITEM_MAP) return -1;
    for (size_t j = 0; j < m.count; j++) {
        if (v3d_key(d, &ks, &k) != 0) return -1;
        if (KEY_EQ(k, "s")) {
            if (v3d_u64(d, 1, &v) != 0) return -1;
            it->evm_status = (uint8_t)v;
            have |= 1u;
        } else if (KEY_EQ(k, "gu")) {
            if (v3d_u64(d, UINT64_MAX, &it->evm_gas_used) != 0) return -1;
            have |= 2u;
        } else if (KEY_EQ(k, "fr")) {
            if (v3d_b32(d, it->evm_from) != 0) return -1;
            have |= 4u;
        } else if (KEY_EQ(k, "to")) {
            if (v3d_b32(d, it->evm_to) != 0) return -1;
            it->evm_has_to = true;
        } else if (KEY_EQ(k, "ca")) {
            if (v3d_b32(d, it->evm_created) != 0) return -1;
            it->evm_has_created = true;
        } else if (KEY_EQ(k, "v")) {
            if (v3d_b32(d, it->evm_value) != 0) return -1;
            it->evm_has_value = true;
        } else if (KEY_EQ(k, "dst")) {
            if (v3d_b64(d, it->evm_dest) != 0) return -1;
            it->evm_has_dest = true;
        } else if (KEY_EQ(k, "nl")) {
            if (v3d_u64(d, UINT32_MAX, &v) != 0) return -1;
            it->evm_n_logs = (uint32_t)v;
            have |= 8u;
        } else if (KEY_EQ(k, "tk")) {
            if (v3d_next(d, &a) != 0 || a.type != CBOR_ITEM_ARRAY ||
                a.count == 0 || a.count > NODUS_DNAC_V3_EVM_MAX_TICKETS)
                return -1;
            for (size_t c = 0; c < a.count; c++)
                if (v3d_b64(d, it->evm_tickets[c]) != 0) return -1;
            it->evm_n_tickets = (uint8_t)a.count;
        } else if (KEY_EQ(k, "tkm")) {
            cbor_item_t b;
            if (v3d_next(d, &b) != 0 || b.type != CBOR_ITEM_BOOL ||
                !b.bool_val)
                return -1;
            it->evm_tickets_more = true;
        } else if (KEY_EQ(k, "wd")) {
            if (v3d_b32(d, it->evm_wei_destroyed) != 0) return -1;
            have |= 16u;
        } else if (KEY_EQ(k, "dg")) {
            if (v3d_b64(d, it->evm_digest) != 0) return -1;
            have |= 32u;
        } else if (v3d_skip(d, 0) != 0) {
            return -1;
        }
    }
    if (have != 63u) return -1;
    if (it->evm_has_created && it->evm_status != 1) return -1;
    if (it->evm_tickets_more &&
        it->evm_n_tickets != NODUS_DNAC_V3_EVM_MAX_TICKETS)
        return -1;
    it->has_evm = true;
    return 0;
}

static int v3d_item(cbor_decoder_t *d, nodus_dnac_v3_item_t *it)
{
    cbor_item_t m, k, a;
    v3d_keys_t  ks;
    uint64_t    v;
    unsigned    have = 0;                /* 1 i, 2 k, 4 c, 8 sp, 16 cr   */

    memset(&ks, 0, sizeof(ks));
    if (v3d_next(d, &m) != 0 || m.type != CBOR_ITEM_MAP) return -1;
    for (size_t j = 0; j < m.count; j++) {
        if (v3d_key(d, &ks, &k) != 0) return -1;
        if (KEY_EQ(k, "i")) {
            if (v3d_u64(d, UINT32_MAX, &v) != 0) return -1;
            it->index = (uint32_t)v;
            have |= 1u;
        } else if (KEY_EQ(k, "k")) {
            if (v3d_u64(d, NODUS_DNAC_V3_KIND_CLAIM, &v) != 0) return -1;
            it->kind = (uint8_t)v;
            have |= 2u;
        } else if (KEY_EQ(k, "c")) {
            if (v3d_u64(d, UINT32_MAX, &v) != 0) return -1;
            it->code = (uint32_t)v;
            have |= 4u;
        } else if (KEY_EQ(k, "w")) {
            if (v3d_b64(d, it->wire_id) != 0) return -1;
            it->has_wire_id = true;
        } else if (KEY_EQ(k, "in")) {
            if (v3d_b64(d, it->intent_id) != 0) return -1;
            it->has_intent_id = true;
        } else if (KEY_EQ(k, "f")) {
            if (v3d_u64(d, UINT64_MAX, &it->fee) != 0) return -1;
            it->has_fee = true;
        } else if (KEY_EQ(k, "op")) {
            cbor_item_t s;
            if (v3d_next(d, &s) != 0 || s.type != CBOR_ITEM_TSTR ||
                s.tstr.len == 0 || s.tstr.len > NODUS_DNAC_V3_OP_MAX)
                return -1;
            for (size_t c = 0; c < s.tstr.len; c++) {
                char ch = s.tstr.ptr[c];
                if (!((ch >= 'a' && ch <= 'z') || ch == '_')) return -1;
            }
            memcpy(it->op, s.tstr.ptr, s.tstr.len);
            it->op[s.tstr.len] = '\0';
        } else if (KEY_EQ(k, "sp")) {
            if (v3d_next(d, &a) != 0 || a.type != CBOR_ITEM_ARRAY ||
                a.count > NODUS_DNAC_V3_ITEM_MAX_IN)
                return -1;
            for (size_t c = 0; c < a.count; c++)
                if (v3d_b64(d, it->consumed[c]) != 0) return -1;
            it->n_consumed = (uint8_t)a.count;
            have |= 8u;
        } else if (KEY_EQ(k, "cr")) {
            if (v3d_next(d, &a) != 0 || a.type != CBOR_ITEM_ARRAY ||
                a.count > NODUS_DNAC_V3_ITEM_MAX_OUT)
                return -1;
            for (size_t c = 0; c < a.count; c++)
                if (v3d_coin(d, &it->created[c]) != 0) return -1;
            it->n_created = (uint8_t)a.count;
            have |= 16u;
        } else if (KEY_EQ(k, "bu")) {
            if (v3d_u64(d, UINT64_MAX, &it->burned) != 0) return -1;
        } else if (KEY_EQ(k, "nm")) {
            /* HF-4: the registered name — 3..36 of a-z0-9 */
            cbor_item_t s;
            if (v3d_next(d, &s) != 0 || s.type != CBOR_ITEM_TSTR ||
                s.tstr.len < 3 || s.tstr.len > 36)
                return -1;
            for (size_t c = 0; c < s.tstr.len; c++) {
                char ch = s.tstr.ptr[c];
                if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9')))
                    return -1;
            }
            memcpy(it->name, s.tstr.ptr, s.tstr.len);
            it->name[s.tstr.len] = '\0';
            have |= 32u;
        } else if (KEY_EQ(k, "pr")) {
            if (v3d_u64(d, UINT64_MAX, &it->name_price) != 0) return -1;
            have |= 64u;
        } else if (KEY_EQ(k, "rc")) {
            if (v3d_record(d, it) != 0) return -1;
        } else if (KEY_EQ(k, "ri")) {
            /* Nodus EVM: present only when non-zero */
            if (v3d_u64(d, UINT64_MAX, &it->reserve_in) != 0 ||
                it->reserve_in == 0)
                return -1;
        } else if (KEY_EQ(k, "ro")) {
            if (v3d_u64(d, UINT64_MAX, &it->reserve_out) != 0 ||
                it->reserve_out == 0)
                return -1;
        } else if (KEY_EQ(k, "ev")) {
            if (v3d_evm(d, it) != 0) return -1;
        } else if (v3d_skip(d, 0) != 0) {
            return -1;
        }
    }
    if ((have & 7u) != 7u) return -1;          /* i, k, c are required  */
    /* effects come as a pair, and only on an applied item */
    it->has_effects = (have & 24u) == 24u;
    if ((have & 24u) != 0 && (!it->has_effects || it->code != 0))
        return -1;
    if (!it->has_effects &&
        (it->burned != 0 || it->rec_kind != NODUS_DNAC_V3_REC_NONE ||
         it->reserve_in != 0 || it->reserve_out != 0 || it->has_evm))
        return -1;                     /* Nodus EVM keys: applied items only */
    if (it->reserve_in != 0 && it->reserve_out != 0)
        return -1;                     /* one reserve direction per item */
    /* HF-4: "nm" and "pr" come as a pair, and only on an applied item */
    if ((have & 96u) != 0 && ((have & 96u) != 96u || !it->has_effects))
        return -1;
    return 0;
}

void nodus_client_free_v3_block_result(nodus_dnac_v3_block_result_t *result)
{
    if (!result) return;
    free(result->items);
    memset(result, 0, sizeof(*result));
}

int nodus_dnac_v3_block_decode(const uint8_t *raw, size_t raw_len,
                               nodus_dnac_v3_block_result_t *result_out)
{
    cbor_decoder_t dec;
    size_t         mc;
    v3d_keys_t     ks;
    cbor_item_t    k;
    uint64_t       v;
    unsigned       have = 0;
    bool           have_items = false;

    if (!raw || !result_out) return -1;
    memset(result_out, 0, sizeof(*result_out));
    memset(&ks, 0, sizeof(ks));
    if (find_response_map(raw, raw_len, &dec, &mc) != 0) return -1;
    if (mc > V3D_MAX_KEYS || mc > v3d_left(&dec) / 2) return -1;

    for (size_t i = 0; i < mc; i++) {
        if (v3d_key(&dec, &ks, &k) != 0) goto bad;
        if (KEY_EQ(k, "h")) {
            if (v3d_u64(&dec, UINT64_MAX, &result_out->height) != 0) goto bad;
            have |= 1u;
        } else if (KEY_EQ(k, "bid")) {
            if (v3d_b64(&dec, result_out->block_id) != 0) goto bad;
            have |= 2u;
        } else if (KEY_EQ(k, "pb")) {
            if (v3d_b64(&dec, result_out->prev_block_id) != 0) goto bad;
            have |= 4u;
        } else if (KEY_EQ(k, "tm")) {
            if (v3d_u64(&dec, UINT64_MAX, &result_out->time_ms) != 0) goto bad;
            have |= 8u;
        } else if (KEY_EQ(k, "pa")) {
            cbor_item_t b;
            if (v3d_next(&dec, &b) != 0 || b.type != CBOR_ITEM_BSTR ||
                b.bstr.len == 0 || b.bstr.len > sizeof(result_out->proposer))
                goto bad;
            memcpy(result_out->proposer, b.bstr.ptr, b.bstr.len);
            result_out->proposer_len = b.bstr.len;
            have |= 16u;
        } else if (KEY_EQ(k, "gr")) {
            if (v3d_b64(&dec, result_out->global_root) != 0) goto bad;
            have |= 32u;
        } else if (KEY_EQ(k, "ac")) {
            if (v3d_u64(&dec, UINT64_MAX, &result_out->applied_count) != 0)
                goto bad;
            have |= 64u;
        } else if (KEY_EQ(k, "n")) {
            if (v3d_u64(&dec, UINT32_MAX, &v) != 0) goto bad;
            result_out->total_items = (uint32_t)v;
            have |= 128u;
        } else if (KEY_EQ(k, "tip")) {
            if (v3d_u64(&dec, UINT64_MAX, &result_out->tip) != 0) goto bad;
            have |= 256u;
        } else if (KEY_EQ(k, "nx")) {
            if (v3d_u64(&dec, UINT32_MAX, &v) != 0) goto bad;
            result_out->next_index = (uint32_t)v;
            result_out->has_next = true;
        } else if (KEY_EQ(k, "it")) {
            cbor_item_t a;
            if (v3d_next(&dec, &a) != 0 || a.type != CBOR_ITEM_ARRAY ||
                a.count > NODUS_DNAC_V3_BLOCK_PAGE_MAX_ITEMS)
                goto bad;
            result_out->items = calloc(a.count ? a.count : 1,
                                       sizeof(*result_out->items));
            if (!result_out->items) goto bad;
            for (size_t j = 0; j < a.count; j++) {
                if (v3d_item(&dec, &result_out->items[j]) != 0) goto bad;
                result_out->count = j + 1;
            }
            have_items = true;
        } else if (v3d_skip(&dec, 0) != 0) {
            goto bad;
        }
    }
    if (dec.error || have != 511u || !have_items) goto bad;

    /* consistency: a page is a contiguous, ascending run of the block's
     * items; "nx" names the item right after it; no "nx" = the block's
     * last item is on this page */
    if (result_out->height == 0 || result_out->tip < result_out->height)
        goto bad;
    for (size_t j = 0; j < result_out->count; j++) {
        uint32_t idx = result_out->items[j].index;
        if (idx >= result_out->total_items) goto bad;
        if (j > 0 && idx != result_out->items[j - 1].index + 1) goto bad;
    }
    if (result_out->count == 0) {
        if (result_out->total_items != 0 || result_out->has_next) goto bad;
    } else {
        uint32_t last = result_out->items[result_out->count - 1].index;
        if (result_out->has_next) {
            if (result_out->next_index != last + 1 ||
                result_out->next_index >= result_out->total_items)
                goto bad;
        } else if (last + 1 != result_out->total_items) {
            goto bad;
        }
    }
    return 0;

bad:
    nodus_client_free_v3_block_result(result_out);
    return -1;
}

int nodus_client_dnac_v3_block(nodus_client_t *client, uint64_t height,
                               uint32_t from_index, uint32_t budget,
                               nodus_dnac_v3_block_result_t *result_out)
{
    if (!nodus_client_is_ready(client) || !result_out || height == 0)
        return -1;

    memset(result_out, 0, sizeof(*result_out));

    uint8_t *buf = malloc(CLIENT_BUF_SIZE);
    if (!buf) return -1;
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, CLIENT_BUF_SIZE);
    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    nodus_pending_t *req = alloc_pending(client, txn);
    if (!req) { free(buf); return -1; }

    enc_dnac_query(&enc, txn, client->token, "dnac_v3_block", 3);
    cbor_encode_cstr(&enc, "h");
    cbor_encode_uint(&enc, height);
    cbor_encode_cstr(&enc, "i");
    cbor_encode_uint(&enc, from_index);
    cbor_encode_cstr(&enc, "b");
    cbor_encode_uint(&enc, budget);

    size_t len = cbor_encoder_len(&enc);
    if (len == 0) { free_pending(client, req); free(buf); return -1; }
    if (send_request(client, buf, len) != 0) {
        free_pending(client, req); free(buf); return -1;
    }
    free(buf);

    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    if (!wait_response(client, req, client->config.request_timeout_ms)) {
        free_pending(client, req); return NODUS_ERR_TIMEOUT;
    }
    if (resp->type == 'e') {
        int rc = client_error_rc(resp); free_pending(client, req); return rc;
    }
    int drc = nodus_dnac_v3_block_decode(req->raw_response,
                                         req->raw_response_len, result_out);
    free_pending(client, req);
    if (drc != 0) return NODUS_ERR_PROTOCOL_ERROR;
    /* the node answers the height it was asked for, never another */
    if (result_out->height != height ||
        (result_out->count > 0 && result_out->items[0].index != from_index)) {
        nodus_client_free_v3_block_result(result_out);
        return NODUS_ERR_PROTOCOL_ERROR;
    }
    return 0;
}

/* ── dnac_light_block (light client; wire: nodus.h) ───────────────────
 *
 * The v3d_* hostile-reply discipline above: every read checks END /
 * ERROR, a container never claims more entries than bytes remain, a
 * duplicate key refuses the reply, unknown keys are skipped by a walker
 * that refuses truncation, and the "lb" length is bounded BEFORE it is
 * used. The bytes inside "lb" are NOT decoded here — the light provider
 * decodes them (nodus_light_provider.c) and the light client verifies
 * them. */

int nodus_dnac_light_block_request_encode(uint32_t txn,
                                          const uint8_t token[NODUS_SESSION_TOKEN_LEN],
                                          uint64_t height,
                                          uint8_t *buf, size_t cap,
                                          size_t *len_out)
{
    cbor_encoder_t enc;
    size_t         len;

    if (len_out) *len_out = 0;
    if (!token || !buf || cap == 0 || !len_out) return -1;
    cbor_encoder_init(&enc, buf, cap);
    enc_dnac_query(&enc, txn, token, "dnac_light_block", 1);
    cbor_encode_cstr(&enc, "h");
    cbor_encode_uint(&enc, height);
    len = cbor_encoder_len(&enc);
    if (len == 0) return -1;
    *len_out = len;
    return 0;
}

int nodus_dnac_light_block_decode(const uint8_t *raw, size_t raw_len,
                                  uint64_t *height_out,
                                  const uint8_t **lb_out, size_t *lb_len_out)
{
    cbor_decoder_t dec;
    size_t         mc;
    v3d_keys_t     ks;
    cbor_item_t    k;
    uint64_t       h = 0;
    const uint8_t *lb = NULL;
    size_t         lb_len = 0;
    unsigned       have = 0;

    if (height_out) *height_out = 0;
    if (lb_out) *lb_out = NULL;
    if (lb_len_out) *lb_len_out = 0;
    if (!raw || !height_out || !lb_out || !lb_len_out) return -1;
    memset(&ks, 0, sizeof(ks));
    if (find_response_map(raw, raw_len, &dec, &mc) != 0) return -1;
    if (mc > V3D_MAX_KEYS || mc > v3d_left(&dec) / 2) return -1;

    for (size_t i = 0; i < mc; i++) {
        if (v3d_key(&dec, &ks, &k) != 0) return -1;
        if (KEY_EQ(k, "h")) {
            if (v3d_u64(&dec, UINT64_MAX, &h) != 0 || h == 0) return -1;
            have |= 1u;
        } else if (KEY_EQ(k, "lb")) {
            cbor_item_t b;
            if (v3d_next(&dec, &b) != 0 || b.type != CBOR_ITEM_BSTR ||
                b.bstr.len == 0 ||
                b.bstr.len > NODUS_DNAC_LIGHT_BLOCK_MAX_BYTES ||
                b.bstr.len > raw_len)
                return -1;
            lb = b.bstr.ptr;
            lb_len = b.bstr.len;
            have |= 2u;
        } else if (v3d_skip(&dec, 0) != 0) {
            return -1;
        }
    }
    if (dec.error || have != 3u) return -1;
    *height_out = h;
    *lb_out = lb;
    *lb_len_out = lb_len;
    return 0;
}

int nodus_client_dnac_light_block(nodus_client_t *client, uint64_t height,
                                  uint64_t *height_out,
                                  uint8_t **lb_out, size_t *lb_len_out,
                                  int *server_err_out)
{
    if (server_err_out) *server_err_out = 0;
    if (height_out) *height_out = 0;
    if (lb_out) *lb_out = NULL;
    if (lb_len_out) *lb_len_out = 0;
    if (!nodus_client_is_ready(client) || !height_out || !lb_out ||
        !lb_len_out)
        return -1;

    uint8_t *buf = malloc(CLIENT_BUF_SIZE);
    if (!buf) return -1;
    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    nodus_pending_t *req = alloc_pending(client, txn);
    if (!req) { free(buf); return -1; }

    size_t len = 0;
    if (nodus_dnac_light_block_request_encode(txn, client->token, height,
                                              buf, CLIENT_BUF_SIZE,
                                              &len) != 0) {
        free_pending(client, req); free(buf); return -1;
    }
    if (send_request(client, buf, len) != 0) {
        free_pending(client, req); free(buf); return -1;
    }
    free(buf);

    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    if (!wait_response(client, req, client->config.request_timeout_ms)) {
        free_pending(client, req); return NODUS_ERR_TIMEOUT;
    }
    if (resp->type == 'e') {
        int rc = client_error_rc(resp);
        free_pending(client, req);
        if (server_err_out) *server_err_out = rc;
        return rc;
    }

    uint64_t       h = 0;
    const uint8_t *lb = NULL;
    size_t         lb_len = 0;
    if (nodus_dnac_light_block_decode(req->raw_response,
                                      req->raw_response_len,
                                      &h, &lb, &lb_len) != 0 ||
        (height != 0 && h != height)) {
        /* malformed, or not the height asked for (http.go:70-74) */
        free_pending(client, req);
        return NODUS_ERR_PROTOCOL_ERROR;
    }
    uint8_t *copy = malloc(lb_len);
    if (!copy) { free_pending(client, req); return -1; }
    memcpy(copy, lb, lb_len);
    free_pending(client, req);
    *height_out = h;
    *lb_out = copy;
    *lb_len_out = lb_len;
    return 0;
}

/* ── dnac_hf9_shadow (HF-9 WP5; wire: nodus.h) - the v3d_* hostile-reply
 *    discipline: every read checks END / ERROR, a duplicate key refuses the
 *    reply, each root is exactly 64 bytes, unknown keys are skipped by a
 *    walker that refuses truncation ──────────────────────────────────── */

int nodus_dnac_hf9_shadow_request_encode(uint32_t txn,
                                         const uint8_t token[NODUS_SESSION_TOKEN_LEN],
                                         uint64_t height,
                                         uint8_t *buf, size_t cap,
                                         size_t *len_out)
{
    cbor_encoder_t enc;
    size_t         len;

    if (len_out) *len_out = 0;
    if (!token || !buf || cap == 0 || !len_out) return -1;
    cbor_encoder_init(&enc, buf, cap);
    enc_dnac_query(&enc, txn, token, "dnac_hf9_shadow", 1);
    cbor_encode_cstr(&enc, "h");
    cbor_encode_uint(&enc, height);
    len = cbor_encoder_len(&enc);
    if (len == 0) return -1;
    *len_out = len;
    return 0;
}

int nodus_dnac_hf9_shadow_decode(const uint8_t *raw, size_t raw_len,
                                 nodus_dnac_hf9_shadow_t *out)
{
    static const char *const LEG_KEY[8] = {
        "l1", "l2", "l3", "l4", "l5", "l6", "l7", "l8"
    };
    cbor_decoder_t dec;
    size_t         mc;
    v3d_keys_t     ks;
    cbor_item_t    k, it;
    unsigned       have = 0;

    if (!raw || !out) return -1;
    memset(out, 0, sizeof(*out));
    memset(&ks, 0, sizeof(ks));
    if (find_response_map(raw, raw_len, &dec, &mc) != 0) return -1;
    if (mc > V3D_MAX_KEYS || mc > v3d_left(&dec) / 2) goto bad;
    for (size_t i = 0; i < mc; i++) {
        int matched = 0;
        if (v3d_key(&dec, &ks, &k) != 0) goto bad;
        if (KEY_EQ(k, "st")) {
            if (v3d_u64(&dec, UINT64_MAX, &out->status) != 0) goto bad;
            have |= 1u;
            continue;
        }
        if (KEY_EQ(k, "found")) {
            if (v3d_next(&dec, &it) != 0 || it.type != CBOR_ITEM_BOOL)
                goto bad;
            out->found = it.bool_val;
            have |= 2u;
            continue;
        }
        if (KEY_EQ(k, "h")) {
            if (v3d_u64(&dec, UINT64_MAX, &out->height) != 0 ||
                out->height == 0) goto bad;
            have |= 4u;
            continue;
        }
        for (int l = 0; l < 8 && !matched; l++) {
            if (k.tstr.len == 2 && memcmp(k.tstr.ptr, LEG_KEY[l], 2) == 0) {
                if (v3d_b64(&dec, out->leg[l]) != 0) goto bad;
                have |= 8u << l;                       /* bits 3..10 */
                matched = 1;
            }
        }
        if (matched) continue;
        if (KEY_EQ(k, "core")) {
            if (v3d_b64(&dec, out->core) != 0) goto bad;
            have |= 1u << 11;
        } else if (KEY_EQ(k, "stor")) {
            if (v3d_b64(&dec, out->stor) != 0) goto bad;
            have |= 1u << 12;
        } else if (KEY_EQ(k, "sys")) {
            if (v3d_b64(&dec, out->sys) != 0) goto bad;
            have |= 1u << 13;
        } else if (KEY_EQ(k, "glob")) {
            if (v3d_b64(&dec, out->glob) != 0) goto bad;
            have |= 1u << 14;
        } else if (v3d_skip(&dec, 0) != 0) {
            goto bad;
        }
    }
    if (dec.error || (have & 3u) != 3u) goto bad;
    /* found: all fifteen keys; not found: only st and found */
    if (out->found ? have != 0x7FFFu : have != 3u) goto bad;
    return 0;
bad:
    memset(out, 0, sizeof(*out));
    return -1;
}

int nodus_client_dnac_hf9_shadow(nodus_client_t *client, uint64_t height,
                                 nodus_dnac_hf9_shadow_t *out)
{
    if (!nodus_client_is_ready(client) || !out) return -1;
    memset(out, 0, sizeof(*out));

    uint8_t *buf = malloc(CLIENT_BUF_SIZE);
    if (!buf) return -1;
    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    nodus_pending_t *req = alloc_pending(client, txn);
    if (!req) { free(buf); return -1; }

    size_t len = 0;
    if (nodus_dnac_hf9_shadow_request_encode(txn, client->token, height,
                                             buf, CLIENT_BUF_SIZE,
                                             &len) != 0) {
        free_pending(client, req); free(buf); return -1;
    }
    if (send_request(client, buf, len) != 0) {
        free_pending(client, req); free(buf); return -1;
    }
    free(buf);

    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    if (!wait_response(client, req, client->config.request_timeout_ms)) {
        free_pending(client, req); return NODUS_ERR_TIMEOUT;
    }
    if (resp->type == 'e') {
        int rc = client_error_rc(resp);
        free_pending(client, req);
        return rc;
    }
    int drc = nodus_dnac_hf9_shadow_decode(req->raw_response,
                                           req->raw_response_len, out);
    free_pending(client, req);
    if (drc != 0) return NODUS_ERR_PROTOCOL_ERROR;
    /* a found row is the height asked for (0 = the newest: any) */
    if (out->found && height != 0 && out->height != height) {
        memset(out, 0, sizeof(*out));
        return NODUS_ERR_PROTOCOL_ERROR;
    }
    return 0;
}

/* ── dnac_state_proof (HF-9 WP6; wire: nodus.h) - the v3d_* hostile-reply
 *    discipline: every read checks END / ERROR, a container never claims more
 *    entries than bytes remain, every bound is checked BEFORE the value is
 *    used, a duplicate key refuses the reply, unknown keys are skipped by a
 *    walker that refuses truncation. Nothing here verifies the proof. ───── */

int nodus_dnac_state_proof_request_encode(uint32_t txn,
                                          const uint8_t token[NODUS_SESSION_TOKEN_LEN],
                                          int leg, const uint8_t *const *keys,
                                          const size_t *key_lens,
                                          size_t n_keys, uint8_t *buf,
                                          size_t cap, size_t *len_out)
{
    cbor_encoder_t enc;
    size_t         len;

    if (len_out) *len_out = 0;
    if (!token || !keys || !key_lens || !buf || cap == 0 || !len_out ||
        leg < 1 || leg > 8 || n_keys < 1 ||
        n_keys > NODUS_DNAC_STATE_PROOF_MAX_KEYS)
        return -1;
    for (size_t i = 0; i < n_keys; i++)
        if (!keys[i] || key_lens[i] == 0 || key_lens[i] > 64) return -1;
    cbor_encoder_init(&enc, buf, cap);
    enc_dnac_query(&enc, txn, token, "dnac_state_proof", 2);
    cbor_encode_cstr(&enc, "leg");
    cbor_encode_uint(&enc, (uint64_t)leg);
    cbor_encode_cstr(&enc, "keys");
    cbor_encode_array(&enc, n_keys);
    for (size_t i = 0; i < n_keys; i++)
        cbor_encode_bstr(&enc, keys[i], key_lens[i]);
    len = cbor_encoder_len(&enc);
    if (len == 0) return -1;
    *len_out = len;
    return 0;
}

/* one "cp" step: the shape of its kind exactly (plan §10.3 table) */
static int spd_step(cbor_decoder_t *d, nodus_dnac_state_proof_step_t *s)
{
    cbor_item_t it, k;
    v3d_keys_t  ks;
    unsigned    have = 0;
    uint64_t    u = 0;

    memset(s, 0, sizeof(*s));
    memset(&ks, 0, sizeof(ks));
    if (v3d_next(d, &it) != 0 || it.type != CBOR_ITEM_MAP || it.count == 0 ||
        it.count > 8)
        return -1;
    for (size_t j = 0; j < it.count; j++) {
        if (v3d_key(d, &ks, &k) != 0) return -1;
        if (KEY_EQ(k, "t")) {
            if (v3d_u64(d, 3, &u) != 0 || u < 1) return -1;
            s->t = (uint32_t)u; have |= 1u;
        } else if (KEY_EQ(k, "tag")) {
            cbor_item_t b;
            if (v3d_next(d, &b) != 0 || b.type != CBOR_ITEM_BSTR ||
                b.bstr.len != 16)
                return -1;
            memcpy(s->tag, b.bstr.ptr, 16); have |= 2u;
        } else if (KEY_EQ(k, "legs")) {
            cbor_item_t a;
            if (v3d_next(d, &a) != 0 || a.type != CBOR_ITEM_ARRAY ||
                a.count < 1 || a.count > NODUS_DNAC_STATE_PROOF_MAX_LEGS)
                return -1;
            for (size_t m = 0; m < a.count; m++)
                if (v3d_b64(d, s->legs[m]) != 0) return -1;
            s->n_legs = (uint32_t)a.count; have |= 4u;
        } else if (KEY_EQ(k, "i")) {
            if (v3d_u64(d, UINT64_MAX, &s->i) != 0) return -1;
            have |= 8u;
        } else if (KEY_EQ(k, "head")) {
            cbor_item_t b;
            if (v3d_next(d, &b) != 0 || b.type != CBOR_ITEM_BSTR ||
                b.bstr.len != 89)
                return -1;
            memcpy(s->head, b.bstr.ptr, 89); have |= 16u;
        } else if (KEY_EQ(k, "luh")) {
            if (v3d_b64(d, s->luh) != 0) return -1;
            have |= 32u;
        } else if (KEY_EQ(k, "n")) {
            if (v3d_u64(d, UINT64_MAX, &s->n) != 0) return -1;
            have |= 64u;
        } else if (KEY_EQ(k, "sib")) {
            cbor_item_t a;
            if (v3d_next(d, &a) != 0 || a.type != CBOR_ITEM_ARRAY ||
                a.count > NODUS_DNAC_STATE_PROOF_MAX_SIB)
                return -1;
            for (size_t m = 0; m < a.count; m++)
                if (v3d_b64(d, s->sib[m]) != 0) return -1;
            s->n_sib = (uint32_t)a.count; have |= 128u;
        } else if (v3d_skip(d, 0) != 0) {
            return -1;
        }
    }
    if (d->error) return -1;
    if (s->t == 1) return have == (1u | 2u | 4u | 8u) ? 0 : -1;
    if (s->t == 2) return have == (1u | 16u | 32u) ? 0 : -1;
    if (s->t == 3) return have == (1u | 2u | 8u | 64u | 128u) ? 0 : -1;
    return -1;
}

_Static_assert(NODUS_CBOR_MAX_ITEMS_STATE_PROOF ==
                   NODUS_DNAC_STATE_PROOF_MAX_NODES,
               "the receive path's limit for the reply is the wire contract's "
               "node ceiling (plan §10.2, 128 x 131)");

/* An array header read with the count bound of THIS reply (the plan's
 * 128 x 131 node ceiling), not with the generic decoder's
 * NODUS_CBOR_MAX_ITEMS (4,096), which stays for every other decoder
 * (nodus_cbor.c:238). The count can never exceed the bytes that remain (each
 * element is at least one byte). */
static int spd_array_header(cbor_decoder_t *d, size_t max, size_t *count)
{
    if (d->error || d->pos >= d->len) return -1;
    const uint8_t ib = d->buf[d->pos];
    const unsigned ai = ib & 0x1fu;
    size_t   p = d->pos + 1, extra = 0;
    uint64_t n = 0;
    if ((ib >> 5) != 4) return -1;                  /* major type 4: array */
    if (ai < 24) n = ai;
    else if (ai == 24) extra = 1;
    else if (ai == 25) extra = 2;
    else if (ai == 26) extra = 4;
    else if (ai == 27) extra = 8;
    else return -1;
    if (extra) {
        if (extra > d->len - p) return -1;
        for (size_t i = 0; i < extra; i++) n = (n << 8) | d->buf[p + i];
        p += extra;
    }
    if (n > max || n > d->len - p) return -1;
    d->pos = p;
    *count = (size_t)n;
    return 0;
}

void nodus_dnac_state_proof_free(nodus_dnac_state_proof_t *p)
{
    if (!p) return;
    free(p->nodes);
    free(p->node_lens);
    memset(p, 0, sizeof(*p));
}

int nodus_dnac_state_proof_decode(const uint8_t *raw, size_t raw_len,
                                  size_t expect_keys,
                                  nodus_dnac_state_proof_t *out)
{
    cbor_decoder_t dec;
    size_t         mc;
    v3d_keys_t     ks;
    cbor_item_t    k, it;
    unsigned       have = 0;

    if (!out) return -1;
    memset(out, 0, sizeof(*out));
    if (!raw || expect_keys < 1 || expect_keys > NODUS_DNAC_STATE_PROOF_MAX_KEYS)
        return -1;
    memset(&ks, 0, sizeof(ks));
    if (find_response_map(raw, raw_len, &dec, &mc) != 0) return -1;
    if (mc > V3D_MAX_KEYS || mc > v3d_left(&dec) / 2) return -1;
    for (size_t i = 0; i < mc; i++) {
        if (v3d_key(&dec, &ks, &k) != 0) goto bad;
        if (KEY_EQ(k, "h")) {
            if (v3d_u64(&dec, UINT64_MAX, &out->height) != 0) goto bad;
            have |= 1u;
        } else if (KEY_EQ(k, "lr")) {
            if (v3d_b64(&dec, out->lr) != 0) goto bad;
            have |= 2u;
        } else if (KEY_EQ(k, "nodes")) {
            size_t nn = 0;
            if (spd_array_header(&dec, NODUS_DNAC_STATE_PROOF_MAX_NODES,
                                 &nn) != 0)
                goto bad;
            it.count = nn;
            out->nodes = calloc(it.count + 1, sizeof(*out->nodes));
            out->node_lens = calloc(it.count + 1, sizeof(*out->node_lens));
            if (!out->nodes || !out->node_lens) goto bad;
            for (size_t m = 0; m < it.count; m++) {
                cbor_item_t b;
                if (v3d_next(&dec, &b) != 0 || b.type != CBOR_ITEM_BSTR ||
                    b.bstr.len == 0 ||
                    b.bstr.len > NODUS_DNAC_STATE_PROOF_NODE_MAX)
                    goto bad;
                out->nodes[m] = b.bstr.ptr;
                out->node_lens[m] = b.bstr.len;
            }
            out->n_nodes = it.count;
            have |= 4u;
        } else if (KEY_EQ(k, "res")) {
            if (v3d_next(&dec, &it) != 0 || it.type != CBOR_ITEM_ARRAY ||
                it.count != expect_keys)
                goto bad;
            for (size_t m = 0; m < it.count; m++) {
                cbor_item_t mp, rk, fv;
                v3d_keys_t  rks;
                int have_f = 0, have_v = 0, f = 0;
                memset(&rks, 0, sizeof(rks));
                if (v3d_next(&dec, &mp) != 0 || mp.type != CBOR_ITEM_MAP ||
                    mp.count < 1 || mp.count > 4)
                    goto bad;
                for (size_t q = 0; q < mp.count; q++) {
                    if (v3d_key(&dec, &rks, &rk) != 0) goto bad;
                    if (KEY_EQ(rk, "f")) {
                        if (v3d_next(&dec, &fv) != 0 ||
                            fv.type != CBOR_ITEM_BOOL)
                            goto bad;
                        f = fv.bool_val ? 1 : 0;
                        have_f = 1;
                    } else if (KEY_EQ(rk, "v")) {
                        if (v3d_b64(&dec, out->val[m]) != 0) goto bad;
                        have_v = 1;
                    } else if (v3d_skip(&dec, 0) != 0) {
                        goto bad;
                    }
                }
                /* f = false with a "v" is refused; f = true needs exactly
                 * one 64-byte "v" (A10 / F-22) */
                if (!have_f || (f && !have_v) || (!f && have_v)) goto bad;
                out->found[m] = (uint8_t)f;
            }
            out->n_res = it.count;
            have |= 8u;
        } else if (KEY_EQ(k, "cp")) {
            if (v3d_next(&dec, &it) != 0 || it.type != CBOR_ITEM_ARRAY ||
                it.count < 1 || it.count > NODUS_DNAC_STATE_PROOF_MAX_STEPS)
                goto bad;
            for (size_t m = 0; m < it.count; m++)
                if (spd_step(&dec, &out->cp[m]) != 0) goto bad;
            out->n_cp = it.count;
            have |= 16u;
        } else if (v3d_skip(&dec, 0) != 0) {
            goto bad;
        }
    }
    if (dec.error || have != 31u) goto bad;
    return 0;
bad:
    nodus_dnac_state_proof_free(out);
    return -1;
}

int nodus_client_dnac_state_proof(nodus_client_t *client, int leg,
                                  const uint8_t *const *keys,
                                  const size_t *key_lens, size_t n_keys,
                                  nodus_dnac_state_proof_t *out,
                                  uint8_t **raw_out, int *server_err_out)
{
    if (server_err_out) *server_err_out = 0;
    if (raw_out) *raw_out = NULL;
    if (out) memset(out, 0, sizeof(*out));
    if (!nodus_client_is_ready(client) || !out || !raw_out) return -1;

    uint8_t *buf = malloc(CLIENT_BUF_SIZE);
    if (!buf) return -1;
    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    nodus_pending_t *req = alloc_pending(client, txn);
    if (!req) { free(buf); return -1; }

    size_t len = 0;
    if (nodus_dnac_state_proof_request_encode(txn, client->token, leg, keys,
                                              key_lens, n_keys, buf,
                                              CLIENT_BUF_SIZE, &len) != 0) {
        free_pending(client, req); free(buf); return -1;
    }
    if (send_request(client, buf, len) != 0) {
        free_pending(client, req); free(buf); return -1;
    }
    free(buf);

    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    if (!wait_response(client, req, client->config.request_timeout_ms)) {
        free_pending(client, req); return NODUS_ERR_TIMEOUT;
    }
    if (resp->type == 'e') {
        int rc = client_error_rc(resp);
        free_pending(client, req);
        if (server_err_out) *server_err_out = rc;
        return rc;
    }
    /* the decoded node pointers point into a private copy of the reply */
    uint8_t *copy = malloc(req->raw_response_len ? req->raw_response_len : 1);
    if (!copy) { free_pending(client, req); return -1; }
    memcpy(copy, req->raw_response, req->raw_response_len);
    size_t clen = req->raw_response_len;
    free_pending(client, req);
    if (nodus_dnac_state_proof_decode(copy, clen, n_keys, out) != 0) {
        free(copy);
        return NODUS_ERR_PROTOCOL_ERROR;
    }
    *raw_out = copy;
    return 0;
}

/* ── HF-4 queries (wire: nodus.h) — the v3d_* hostile-reply discipline:
 *    duplicate keys, truncation and wrong types refuse the reply ─────── */

int nodus_dnac_ruleset_info_decode(const uint8_t *raw, size_t raw_len,
                                   nodus_dnac_ruleset_info_t *out)
{
    cbor_decoder_t dec;
    size_t         mc;
    v3d_keys_t     ks;
    cbor_item_t    k;
    uint64_t       v;
    unsigned       have = 0;

    if (!raw || !out) return -1;
    memset(out, 0, sizeof(*out));
    memset(&ks, 0, sizeof(ks));
    if (find_response_map(raw, raw_len, &dec, &mc) != 0) return -1;
    if (mc > V3D_MAX_KEYS || mc > v3d_left(&dec) / 2) return -1;
    for (size_t i = 0; i < mc; i++) {
        if (v3d_key(&dec, &ks, &k) != 0) return -1;
        if (KEY_EQ(k, "tip")) {
            if (v3d_u64(&dec, UINT64_MAX, &out->tip) != 0) return -1;
            have |= 1u;
        } else if (KEY_EQ(k, "gen")) {
            if (v3d_u64(&dec, UINT32_MAX, &v) != 0 || v == 0) return -1;
            out->generation = (uint32_t)v;
            have |= 2u;
        } else if (KEY_EQ(k, "sv")) {
            if (v3d_u64(&dec, UINT32_MAX, &v) != 0) return -1;
            out->sys_version = (uint32_t)v;
            have |= 4u;
        } else if (KEY_EQ(k, "sh")) {
            if (v3d_b64(&dec, out->sys_hash) != 0) return -1;
            have |= 8u;
        } else if (KEY_EQ(k, "cv")) {
            if (v3d_u64(&dec, UINT32_MAX, &v) != 0) return -1;
            out->core_version = (uint32_t)v;
            have |= 16u;
        } else if (KEY_EQ(k, "ch")) {
            if (v3d_b64(&dec, out->core_hash) != 0) return -1;
            have |= 32u;
        } else if (KEY_EQ(k, "pd")) {
            if (v3d_b64(&dec, out->policy_digest) != 0) return -1;
            have |= 64u;
        } else if (KEY_EQ(k, "H")) {
            if (v3d_u64(&dec, UINT64_MAX, &out->gen2_height) != 0) return -1;
            have |= 128u;
        } else if (KEY_EQ(k, "d2")) {
            if (v3d_u64(&dec, UINT64_MAX, &out->d2) != 0) return -1;
            have |= 256u;
        } else if (KEY_EQ(k, "ng")) {
            /* OPTIONAL (an older node sends neither ng nor nh): no `have`
             * bit; absent = 0. A duplicate is refused by v3d_key. */
            if (v3d_u64(&dec, UINT32_MAX, &v) != 0) return -1;
            out->next_generation = (uint32_t)v;
        } else if (KEY_EQ(k, "nh")) {
            if (v3d_u64(&dec, UINT64_MAX, &out->next_height) != 0) return -1;
        } else if (v3d_skip(&dec, 0) != 0) {
            return -1;
        }
    }
    if (have != 511u || dec.error) return -1;   /* the nine keys required */
    return 0;
}

int nodus_ruleset_compat(const nodus_dnac_ruleset_info_t *ri,
                         uint32_t max_generation_supported,
                         char *msg, size_t msg_len)
{
    if (msg && msg_len > 0) msg[0] = '\0';
    if (!ri) return -1;
    if (ri->generation > max_generation_supported) {
        if (msg && msg_len > 0)
            snprintf(msg, msg_len,
                     "Update required: the Nodus network runs rule-set "
                     "generation %u; this version supports up to %u. "
                     "Install the current release.",
                     (unsigned)ri->generation,
                     (unsigned)max_generation_supported);
        return 2;
    }
    if (ri->next_generation > max_generation_supported &&
        ri->next_height > ri->tip) {
        const uint64_t left = ri->next_height - ri->tip;   /* ≥ 1 */
        if (msg && msg_len > 0)
            snprintf(msg, msg_len,
                     "Update soon: the Nodus network switches to rule-set "
                     "generation %u at block %llu (in %llu %s); this "
                     "version supports up to %u and will stop building "
                     "transactions then. Install the current release.",
                     (unsigned)ri->next_generation,
                     (unsigned long long)ri->next_height,
                     (unsigned long long)left,
                     left == 1u ? "block" : "blocks",
                     (unsigned)max_generation_supported);
        return 1;
    }
    return 0;
}

int nodus_dnac_name_result_decode(const uint8_t *raw, size_t raw_len,
                                  int is_name_of,
                                  nodus_dnac_name_result_t *out)
{
    cbor_decoder_t dec;
    size_t         mc;
    v3d_keys_t     ks;
    cbor_item_t    k, it;
    unsigned       have = 0;

    if (!raw || !out) return -1;
    memset(out, 0, sizeof(*out));
    memset(&ks, 0, sizeof(ks));
    if (find_response_map(raw, raw_len, &dec, &mc) != 0) return -1;
    if (mc > V3D_MAX_KEYS || mc > v3d_left(&dec) / 2) return -1;
    for (size_t i = 0; i < mc; i++) {
        if (v3d_key(&dec, &ks, &k) != 0) return -1;
        if (KEY_EQ(k, "found")) {
            if (v3d_next(&dec, &it) != 0 || it.type != CBOR_ITEM_BOOL)
                return -1;
            out->found = it.bool_val;
            have |= 1u;
        } else if (KEY_EQ(k, "ch")) {
            if (v3d_u64(&dec, UINT64_MAX, &out->committed_height) != 0)
                return -1;
            have |= 2u;
        } else if (KEY_EQ(k, "rh")) {
            if (v3d_u64(&dec, UINT64_MAX, &out->registered_height) != 0 ||
                out->registered_height == 0)
                return -1;
            have |= 4u;
        } else if (!is_name_of && KEY_EQ(k, "owner")) {
            if (v3d_hex128(&dec, out->owner) != 0) return -1;
            have |= 8u;
        } else if (is_name_of && KEY_EQ(k, "name")) {
            if (v3d_next(&dec, &it) != 0 || it.type != CBOR_ITEM_TSTR ||
                !dnac_name_bytes_ok((const uint8_t *)it.tstr.ptr,
                                    it.tstr.len))
                return -1;
            memcpy(out->name, it.tstr.ptr, it.tstr.len);
            out->name[it.tstr.len] = '\0';
            have |= 8u;
        } else if (v3d_skip(&dec, 0) != 0) {
            return -1;
        }
    }
    if (dec.error || (have & 3u) != 3u) return -1;
    /* found ⇔ the answer carries the row */
    if (out->found != ((have & 12u) == 12u)) return -1;
    if (!out->found && (have & 12u) != 0) return -1;
    return 0;
}

int nodus_dnac_name_prices_decode(const uint8_t *raw, size_t raw_len,
                                  nodus_dnac_name_prices_t *out)
{
    cbor_decoder_t dec;
    size_t         mc;
    v3d_keys_t     ks;
    cbor_item_t    k, a, m;
    unsigned       have = 0;

    if (!raw || !out) return -1;
    memset(out, 0, sizeof(*out));
    memset(&ks, 0, sizeof(ks));
    if (find_response_map(raw, raw_len, &dec, &mc) != 0) return -1;
    if (mc > V3D_MAX_KEYS || mc > v3d_left(&dec) / 2) return -1;
    for (size_t i = 0; i < mc; i++) {
        if (v3d_key(&dec, &ks, &k) != 0) return -1;
        if (KEY_EQ(k, "np")) {
            if (v3d_next(&dec, &a) != 0 || a.type != CBOR_ITEM_ARRAY ||
                a.count != 4)
                return -1;
            for (size_t j = 0; j < 4; j++)
                if (v3d_u64(&dec, UINT64_MAX, &out->price[j]) != 0 ||
                    out->price[j] == 0)
                    return -1;
            have |= 1u;
        } else if (KEY_EQ(k, "ns")) {
            if (v3d_next(&dec, &a) != 0 || a.type != CBOR_ITEM_ARRAY ||
                a.count > NODUS_DNAC_NAME_SCHED_MAX)
                return -1;
            for (size_t j = 0; j < a.count; j++) {
                v3d_keys_t es;
                cbor_item_t ek;
                unsigned eh = 0;
                uint64_t pv = 0;
                memset(&es, 0, sizeof(es));
                if (v3d_next(&dec, &m) != 0 || m.type != CBOR_ITEM_MAP ||
                    m.count != 3)
                    return -1;
                for (size_t q = 0; q < 3; q++) {
                    if (v3d_key(&dec, &es, &ek) != 0) return -1;
                    if (KEY_EQ(ek, "p")) {
                        if (v3d_u64(&dec, 255, &pv) != 0) return -1;
                        out->sched[j].param_id = (uint8_t)pv;
                        eh |= 1u;
                    } else if (KEY_EQ(ek, "v")) {
                        if (v3d_u64(&dec, UINT64_MAX,
                                    &out->sched[j].value) != 0)
                            return -1;
                        eh |= 2u;
                    } else if (KEY_EQ(ek, "e")) {
                        if (v3d_u64(&dec, UINT64_MAX,
                                    &out->sched[j].effective) != 0)
                            return -1;
                        eh |= 4u;
                    } else {
                        return -1;
                    }
                }
                if (eh != 7u) return -1;
            }
            out->n_sched = a.count;
            have |= 2u;
        } else if (v3d_skip(&dec, 0) != 0) {
            return -1;
        }
    }
    if (dec.error || have != 3u) return -1;     /* older node: no "np"  */
    return 0;
}

/* HF-8 — dnac_fee_info's "delegate_name_required" (contract: nodus.h).
 * The v3d_* discipline of the name-price decoder above over the same
 * reply: duplicates, truncation and a wrong type refuse; every other key
 * is skipped. The one key may be absent (a server that predates it) and
 * is then UNKNOWN — the rule may be in force there or not, so a client
 * must not read the absence as "off". Present, it is exactly 0 or 1 (the
 * server refuses to answer any other stored value). */
int nodus_dnac_delegate_name_rule_decode(const uint8_t *raw, size_t raw_len,
                                         int *state_out)
{
    cbor_decoder_t dec;
    size_t         mc;
    v3d_keys_t     ks;
    cbor_item_t    k;
    uint64_t       v = 0;
    int            state = NODUS_DLG_NAME_RULE_UNKNOWN;

    if (!raw || !state_out) return -1;
    memset(&ks, 0, sizeof(ks));
    if (find_response_map(raw, raw_len, &dec, &mc) != 0) return -1;
    if (mc > V3D_MAX_KEYS || mc > v3d_left(&dec) / 2) return -1;
    for (size_t i = 0; i < mc; i++) {
        if (v3d_key(&dec, &ks, &k) != 0) return -1;
        if (KEY_EQ(k, "delegate_name_required")) {
            if (v3d_u64(&dec, 1, &v) != 0) return -1;
            state = v ? NODUS_DLG_NAME_RULE_ON : NODUS_DLG_NAME_RULE_OFF;
        } else if (v3d_skip(&dec, 0) != 0) {
            return -1;
        }
    }
    if (dec.error) return -1;
    *state_out = state;
    return 0;
}

/* Storage reward v1, package B2b-CLI — dnac_storage_status (wire and
 * rules: nodus.h). The v3d_* discipline: duplicate keys, truncation and
 * wrong types refuse; unknown keys are skipped.
 *
 * st_status_map decodes ONE status map of `mc` pairs (the reply's "r",
 * or — HF-6 slice 7a — one dnac_storage_by_owner "nodes" entry) into
 * `out` (zeroed by the caller). `fp_out` NULL = the single-node reply (an
 * "fp" key is unknown and skipped); non-NULL = a list entry, whose "fp"
 * (128 lowercase hex) is REQUIRED and written there. @return 0 / -1. */
static int st_status_map(cbor_decoder_t *d, size_t mc,
                         nodus_dnac_storage_status_t *out, char *fp_out)
{
    cbor_decoder_t dec = *d;            /* walked here, written back      */
    v3d_keys_t     ks;
    cbor_item_t    k, it;
    uint64_t       v;
    unsigned       have = 0;            /* the 8 keys of every reply      */
    unsigned       row = 0;             /* the 7 keys of a found row      */
    int            have_fp = 0;

    memset(&ks, 0, sizeof(ks));
    if (mc > V3D_MAX_KEYS || mc > v3d_left(&dec) / 2) return -1;
    for (size_t i = 0; i < mc; i++) {
        if (v3d_key(&dec, &ks, &k) != 0) return -1;
        if (fp_out && KEY_EQ(k, "fp")) {
            if (v3d_hex128(&dec, fp_out) != 0) return -1;
            have_fp = 1;
        } else if (KEY_EQ(k, "ch")) {
            if (v3d_u64(&dec, UINT64_MAX, &out->committed_height) != 0)
                goto bad;
            have |= 1u;
        } else if (KEY_EQ(k, "es")) {
            if (v3d_u64(&dec, UINT64_MAX, &out->epoch_start) != 0) goto bad;
            have |= 2u;
        } else if (KEY_EQ(k, "found")) {
            if (v3d_next(&dec, &it) != 0 || it.type != CBOR_ITEM_BOOL)
                goto bad;
            out->found = it.bool_val;
            have |= 4u;
        } else if (KEY_EQ(k, "set")) {
            if (v3d_next(&dec, &it) != 0 || it.type != CBOR_ITEM_BOOL)
                goto bad;
            out->set_exists = it.bool_val;
            have |= 8u;
        } else if (KEY_EQ(k, "sc")) {
            if (v3d_u64(&dec, NODUS_DNAC_STORAGE_SET_MAX, &v) != 0) goto bad;
            out->set_count = (uint32_t)v;
            have |= 16u;
        } else if (KEY_EQ(k, "mem")) {
            if (v3d_next(&dec, &it) != 0 || it.type != CBOR_ITEM_BOOL)
                goto bad;
            out->member = it.bool_val;
            have |= 32u;
        } else if (KEY_EQ(k, "ns")) {
            if (v3d_u64(&dec, UINT64_MAX, &out->n_segments) != 0) goto bad;
            have |= 64u;
        } else if (KEY_EQ(k, "segs")) {
            if (v3d_next(&dec, &it) != 0 || it.type != CBOR_ITEM_ARRAY ||
                it.count > NODUS_DNAC_STORAGE_SEG_MAX)
                goto bad;
            for (size_t j = 0; j < it.count; j++) {
                if (v3d_u64(&dec, UINT64_MAX, &out->segments[j]) != 0 ||
                    out->segments[j] == 0)
                    goto bad;
                if (j > 0 && out->segments[j - 1] >= out->segments[j])
                    goto bad;                    /* strictly ascending  */
            }
            out->n_listed = it.count;
            have |= 128u;
        } else if (KEY_EQ(k, "st")) {
            if (v3d_u64(&dec, 3, &v) != 0 || v == 0) goto bad;
            out->status = (uint8_t)v;
            row |= 1u;
        } else if (KEY_EQ(k, "bond")) {
            if (v3d_u64(&dec, UINT64_MAX, &out->bond) != 0) goto bad;
            row |= 2u;
        } else if (KEY_EQ(k, "fs")) {
            if (v3d_u64(&dec, UINT32_MAX, &v) != 0) goto bad;
            out->fail_streak = (uint32_t)v;
            row |= 4u;
        } else if (KEY_EQ(k, "gu")) {
            if (v3d_u64(&dec, UINT64_MAX, &out->grace_until) != 0) goto bad;
            row |= 64u;
        } else if (KEY_EQ(k, "rh")) {
            if (v3d_u64(&dec, UINT64_MAX, &out->registered_height) != 0 ||
                out->registered_height == 0)
                goto bad;
            row |= 8u;
        } else if (KEY_EQ(k, "xh")) {
            if (v3d_u64(&dec, UINT64_MAX, &out->exit_height) != 0) goto bad;
            row |= 16u;
        } else if (KEY_EQ(k, "payee")) {
            if (v3d_hex128(&dec, out->payee) != 0) goto bad;
            row |= 32u;
        } else if (v3d_skip(&dec, 0) != 0) {
            goto bad;
        }
    }
    if (dec.error || have != 255u) goto bad;    /* every key is required */
    if (fp_out && !have_fp) goto bad;           /* a list entry names it */
    /* found ⇔ the reply carries the whole row */
    if (out->found ? row != 127u : row != 0u) goto bad;
    if (out->epoch_start > out->committed_height) goto bad;
    if (!out->set_exists && (out->set_count != 0 || out->member)) goto bad;
    if (out->member && !out->found) goto bad;   /* rows never vanish     */
    if (!out->member && out->n_segments != 0) goto bad;
    if (out->n_listed != (out->n_segments < NODUS_DNAC_STORAGE_SEG_MAX
                          ? (size_t)out->n_segments
                          : (size_t)NODUS_DNAC_STORAGE_SEG_MAX))
        goto bad;
    *d = dec;
    return 0;
bad:
    return -1;
}

int nodus_dnac_storage_status_decode(const uint8_t *raw, size_t raw_len,
                                     nodus_dnac_storage_status_t *out)
{
    cbor_decoder_t dec;
    size_t         mc;

    if (!raw || !out) return -1;
    memset(out, 0, sizeof(*out));
    if (find_response_map(raw, raw_len, &dec, &mc) != 0 ||
        st_status_map(&dec, mc, out, NULL) != 0) {
        memset(out, 0, sizeof(*out));
        return -1;
    }
    return 0;
}

void nodus_dnac_storage_by_owner_free(nodus_dnac_storage_by_owner_t *r)
{
    if (!r) return;
    free(r->nodes);
    memset(r, 0, sizeof(*r));
}

/* HF-6 slice 7a — dnac_storage_by_owner (wire and rules: nodus.h). Each
 * "nodes" entry goes through st_status_map — the dnac_storage_status
 * rules — with its "fp" required; the list rules are checked here. */
int nodus_dnac_storage_by_owner_decode(const uint8_t *raw, size_t raw_len,
                                       const char *owner_hex,
                                       nodus_dnac_storage_by_owner_t *out)
{
    cbor_decoder_t dec;
    size_t         mc;
    v3d_keys_t     ks;
    cbor_item_t    k, it;
    unsigned       have = 0;            /* "ch" | "total" | "nodes"       */

    if (!raw || !out) return -1;
    memset(out, 0, sizeof(*out));
    memset(&ks, 0, sizeof(ks));
    if (find_response_map(raw, raw_len, &dec, &mc) != 0) goto bad;
    if (mc > V3D_MAX_KEYS || mc > v3d_left(&dec) / 2) goto bad;
    for (size_t i = 0; i < mc; i++) {
        if (v3d_key(&dec, &ks, &k) != 0) goto bad;
        if (KEY_EQ(k, "ch")) {
            if (v3d_u64(&dec, UINT64_MAX, &out->committed_height) != 0)
                goto bad;
            have |= 1u;
        } else if (KEY_EQ(k, "total")) {
            if (v3d_u64(&dec, UINT64_MAX, &out->total) != 0) goto bad;
            have |= 2u;
        } else if (KEY_EQ(k, "nodes")) {
            /* the count is bounded BEFORE anything is allocated */
            if (v3d_next(&dec, &it) != 0 || it.type != CBOR_ITEM_ARRAY ||
                it.count > NODUS_DNAC_STORAGE_SET_MAX)
                goto bad;
            if (it.count > 0) {
                out->nodes = calloc(it.count, sizeof(*out->nodes));
                if (!out->nodes) goto bad;
            }
            out->count = it.count;
            for (size_t j = 0; j < out->count; j++) {
                nodus_dnac_storage_node_t *n = &out->nodes[j];
                cbor_item_t em;
                if (v3d_next(&dec, &em) != 0 || em.type != CBOR_ITEM_MAP ||
                    st_status_map(&dec, em.count, &n->st, n->node_fp) != 0)
                    goto bad;
                /* node_fp strictly ascending: lowercase hex orders as
                 * the bytes do */
                if (j > 0 && strcmp(out->nodes[j - 1].node_fp,
                                    n->node_fp) >= 0)
                    goto bad;
            }
            have |= 4u;
        } else if (v3d_skip(&dec, 0) != 0) {
            goto bad;
        }
    }
    if (dec.error || have != 7u) goto bad;      /* every key is required */
    if ((uint64_t)out->count != (out->total < NODUS_DNAC_STORAGE_SET_MAX
                                 ? out->total
                                 : (uint64_t)NODUS_DNAC_STORAGE_SET_MAX))
        goto bad;
    for (size_t j = 0; j < out->count; j++) {
        const nodus_dnac_storage_status_t *s = &out->nodes[j].st;
        const nodus_dnac_storage_status_t *f = &out->nodes[0].st;
        if (!s->found) goto bad;                /* a listed row exists   */
        if (s->committed_height != out->committed_height) goto bad;
        if (s->epoch_start != f->epoch_start ||
            s->set_exists != f->set_exists || s->set_count != f->set_count)
            goto bad;                           /* one storage_set(H)    */
        if (owner_hex && strcmp(s->payee, owner_hex) != 0) goto bad;
    }
    return 0;
bad:
    nodus_dnac_storage_by_owner_free(out);
    return -1;
}

/* dnac_node_duties (wire and rules: nodus.h). The v3d_* discipline:
 * duplicate keys, truncation and wrong types refuse; unknown keys are
 * skipped. Every key is required except "why", which is required exactly
 * when the state is UNKNOWN. */
static int nd_bool(cbor_decoder_t *d, bool *out)
{
    cbor_item_t it;
    if (v3d_next(d, &it) != 0 || it.type != CBOR_ITEM_BOOL) return -1;
    *out = it.bool_val;
    return 0;
}

/* One "bl" array: <= BL_MAX maps {"c","eh"}, "c" strictly ascending in
 * 1..NODUS_DNAC_DUTY_MAX, "eh" 0 only for the two "registered" codes. */
static int nd_blockers(cbor_decoder_t *d, nodus_dnac_node_duties_t *out)
{
    cbor_item_t arr;
    if (v3d_next(d, &arr) != 0 || arr.type != CBOR_ITEM_ARRAY ||
        arr.count > NODUS_DNAC_DUTIES_BL_MAX)
        return -1;
    for (size_t j = 0; j < arr.count; j++) {
        cbor_item_t m, k;
        v3d_keys_t  ks;
        unsigned    have = 0;
        uint64_t    c = 0, eh = 0;
        memset(&ks, 0, sizeof(ks));
        if (v3d_next(d, &m) != 0 || m.type != CBOR_ITEM_MAP || m.count != 2)
            return -1;
        for (size_t i = 0; i < 2; i++) {
            if (v3d_key(d, &ks, &k) != 0) return -1;
            if (KEY_EQ(k, "c")) {
                if (v3d_u64(d, NODUS_DNAC_DUTY_MAX, &c) != 0 || c == 0)
                    return -1;
                have |= 1u;
            } else if (KEY_EQ(k, "eh")) {
                if (v3d_u64(d, UINT64_MAX, &eh) != 0) return -1;
                have |= 2u;
            } else {
                return -1;                       /* exactly these two   */
            }
        }
        if (have != 3u) return -1;
        if (j > 0 && out->blockers[j - 1].code >= c) return -1;  /* asc */
        if (eh == 0 && c != NODUS_DNAC_DUTY_WITNESS_REGISTERED &&
            c != NODUS_DNAC_DUTY_STORAGE_REGISTERED)
            return -1;
        out->blockers[j].code = (uint8_t)c;
        out->blockers[j].end_height = eh;
    }
    out->n_blockers = arr.count;
    return 0;
}

int nodus_dnac_node_duties_decode(const uint8_t *raw, size_t raw_len,
                                  nodus_dnac_node_duties_t *out)
{
    cbor_decoder_t dec;
    size_t         mc;
    v3d_keys_t     ks;
    cbor_item_t    k, it;
    uint64_t       v;
    unsigned       have = 0;            /* the 11 required keys           */
    int            have_why = 0;

    if (!raw || !out) return -1;
    memset(out, 0, sizeof(*out));
    memset(&ks, 0, sizeof(ks));
    if (find_response_map(raw, raw_len, &dec, &mc) != 0) goto bad;
    if (mc > V3D_MAX_KEYS || mc > v3d_left(&dec) / 2) goto bad;
    for (size_t i = 0; i < mc; i++) {
        if (v3d_key(&dec, &ks, &k) != 0) goto bad;
        if (KEY_EQ(k, "ch")) {
            /* < UINT64_MAX: "ch" + 1 is formed below */
            if (v3d_u64(&dec, UINT64_MAX - 1u, &out->committed_height) != 0)
                goto bad;
            have |= 1u;
        } else if (KEY_EQ(k, "cid")) {
            if (v3d_b32(&dec, out->chain_id) != 0) goto bad;
            have |= 2u;
        } else if (KEY_EQ(k, "bh")) {
            if (v3d_b64(&dec, out->block_hash) != 0) goto bad;
            have |= 4u;
        } else if (KEY_EQ(k, "fresh")) {
            if (nd_bool(&dec, &out->fresh) != 0) goto bad;
            have |= 8u;
        } else if (KEY_EQ(k, "ws")) {
            if (nd_bool(&dec, &out->wait_sync) != 0) goto bad;
            have |= 16u;
        } else if (KEY_EQ(k, "cs")) {
            if (nd_bool(&dec, &out->cs_started) != 0) goto bad;
            have |= 32u;
        } else if (KEY_EQ(k, "np")) {
            if (v3d_u64(&dec, 65535u, &v) != 0) goto bad;
            out->n_peers = (uint32_t)v;
            have |= 64u;
        } else if (KEY_EQ(k, "mph")) {
            if (v3d_u64(&dec, UINT64_MAX, &out->max_peer_height) != 0)
                goto bad;
            have |= 128u;
        } else if (KEY_EQ(k, "state")) {
            if (v3d_u64(&dec, NODUS_DNAC_DUTIES_UNKNOWN, &v) != 0) goto bad;
            out->state = (uint8_t)v;
            have |= 256u;
        } else if (KEY_EQ(k, "bl")) {
            if (nd_blockers(&dec, out) != 0) goto bad;
            have |= 512u;
        } else if (KEY_EQ(k, "own")) {
            if (v3d_next(&dec, &it) != 0 || it.type != CBOR_ITEM_ARRAY ||
                it.count > NODUS_DNAC_DUTIES_OWNERS_MAX)
                goto bad;
            for (size_t j = 0; j < it.count; j++) {
                if (v3d_hex128(&dec, out->owners[j]) != 0) goto bad;
                if (j > 0 && strcmp(out->owners[j - 1], out->owners[j]) >= 0)
                    goto bad;                    /* strictly ascending  */
            }
            out->n_owners = it.count;
            have |= 1024u;
        } else if (KEY_EQ(k, "why")) {
            if (v3d_next(&dec, &it) != 0 || it.type != CBOR_ITEM_TSTR ||
                it.tstr.len == 0 || it.tstr.len > NODUS_DNAC_DUTIES_WHY_MAX)
                goto bad;
            memcpy(out->why, it.tstr.ptr, it.tstr.len);
            out->why[it.tstr.len] = '\0';
            have_why = 1;
        } else if (v3d_skip(&dec, 0) != 0) {
            goto bad;
        }
    }
    if (dec.error || have != 2047u) goto bad;   /* every key is required */
    /* an end height, when given, lies past the tip it was computed at */
    for (size_t j = 0; j < out->n_blockers; j++)
        if (out->blockers[j].end_height != 0 &&
            out->blockers[j].end_height <= out->committed_height)
            goto bad;
    /* the state / list rules */
    if (out->state == NODUS_DNAC_DUTIES_CLEAR &&
        (out->n_blockers != 0 || out->n_owners != 0))
        goto bad;
    if (out->state == NODUS_DNAC_DUTIES_BLOCKED && out->n_blockers == 0)
        goto bad;
    if (out->state == NODUS_DNAC_DUTIES_UNKNOWN
            ? (out->n_blockers != 0 || out->n_owners != 0 || !have_why)
            : have_why)
        goto bad;
    /* the peer facts, and "fresh" = exactly their conjunction */
    if ((out->n_peers == 0) != (out->max_peer_height == 0)) goto bad;
    if (out->fresh != (!out->wait_sync && out->cs_started &&
                       out->n_peers >= 1 &&
                       out->committed_height + 1u >= out->max_peer_height))
        goto bad;
    return 0;
bad:
    memset(out, 0, sizeof(*out));
    return -1;
}

/* One HF-4 request: `method` with zero or one text argument; the raw
 * reply is handed to `decode`. @return 0 / NODUS_ERR_* / -1.
 * `strict_err`: an error frame with no code, or a code <= 0, is
 * NODUS_ERR_PROTOCOL_ERROR (client_error_rc) instead of the code as
 * decoded — which may be 0 and would read as success. Only
 * dnac_node_duties asks for it; the other HF-4 queries are unchanged. */
static int hf4_query_x(nodus_client_t *client, const char *method,
                       const char *arg_key, const char *arg_val,
                       int (*decode)(const uint8_t *, size_t, void *),
                       void *out, bool strict_err)
{
    uint8_t *buf = malloc(CLIENT_BUF_SIZE);
    if (!buf) return -1;
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, CLIENT_BUF_SIZE);
    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    nodus_pending_t *req = alloc_pending(client, txn);
    if (!req) { free(buf); return -1; }
    enc_dnac_query(&enc, txn, client->token, method, arg_key ? 1 : 0);
    if (arg_key) {
        cbor_encode_cstr(&enc, arg_key);
        cbor_encode_cstr(&enc, arg_val);
    }
    size_t len = cbor_encoder_len(&enc);
    if (len == 0) { free_pending(client, req); free(buf); return -1; }
    if (send_request(client, buf, len) != 0) {
        free_pending(client, req); free(buf); return -1;
    }
    free(buf);
    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    if (!wait_response(client, req, client->config.request_timeout_ms)) {
        free_pending(client, req); return NODUS_ERR_TIMEOUT;
    }
    if (resp->type == 'e') {
        int rc = strict_err ? client_error_rc(resp) : resp->error_code;
        free_pending(client, req); return rc;
    }
    int drc = decode(req->raw_response, req->raw_response_len, out);
    free_pending(client, req);
    return drc == 0 ? 0 : NODUS_ERR_PROTOCOL_ERROR;
}

static int hf4_query(nodus_client_t *client, const char *method,
                     const char *arg_key, const char *arg_val,
                     int (*decode)(const uint8_t *, size_t, void *),
                     void *out)
{
    return hf4_query_x(client, method, arg_key, arg_val, decode, out, false);
}

static int hf4_dec_ruleset(const uint8_t *r, size_t l, void *o) {
    return nodus_dnac_ruleset_info_decode(r, l,
                                          (nodus_dnac_ruleset_info_t *)o);
}
static int hf4_dec_lookup(const uint8_t *r, size_t l, void *o) {
    return nodus_dnac_name_result_decode(r, l, 0,
                                         (nodus_dnac_name_result_t *)o);
}
static int hf4_dec_name_of(const uint8_t *r, size_t l, void *o) {
    return nodus_dnac_name_result_decode(r, l, 1,
                                         (nodus_dnac_name_result_t *)o);
}
static int hf4_dec_prices(const uint8_t *r, size_t l, void *o) {
    return nodus_dnac_name_prices_decode(r, l,
                                         (nodus_dnac_name_prices_t *)o);
}
static int st_dec_status(const uint8_t *r, size_t l, void *o) {
    return nodus_dnac_storage_status_decode(r, l,
                                            (nodus_dnac_storage_status_t *)o);
}
/* dnac_storage_by_owner: the decoder needs the requested owner too */
typedef struct {
    const char                    *owner_hex;
    nodus_dnac_storage_by_owner_t *out;
} st_by_owner_ctx_t;
static int st_dec_by_owner(const uint8_t *r, size_t l, void *o) {
    const st_by_owner_ctx_t *c = (const st_by_owner_ctx_t *)o;
    return nodus_dnac_storage_by_owner_decode(r, l, c->owner_hex, c->out);
}

int nodus_client_dnac_ruleset_info(nodus_client_t *client,
                                   nodus_dnac_ruleset_info_t *out)
{
    if (!nodus_client_is_ready(client) || !out) return -1;
    memset(out, 0, sizeof(*out));
    return hf4_query(client, "dnac_ruleset_info", NULL, NULL,
                     hf4_dec_ruleset, out);
}

/* ── HF-11 governance call bytes (nodus_client_gov.h) ─────────────────── */

static void gov_put64(uint8_t *p, uint64_t v)
{
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (56 - 8 * i));
}

static void gov_put32(uint8_t *p, uint32_t v)
{
    for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (24 - 8 * i));
}

void nodus_cc_call_encode(uint8_t out[NODUS_CC_CALL_LEN], uint8_t param_id,
                          uint64_t new_value, uint64_t effective,
                          uint64_t nonce, uint64_t signed_at,
                          uint64_t valid_before)
{
    out[0] = param_id;
    gov_put64(out + 1, new_value);
    gov_put64(out + 9, effective);
    gov_put64(out + 17, nonce);
    gov_put64(out + 25, signed_at);
    gov_put64(out + 33, valid_before);
}

void nodus_gov_propose_call(uint8_t out[NODUS_GOV_PROPOSE_CALL_LEN],
                            uint8_t param_id, uint64_t new_value,
                            uint64_t effective, uint64_t nonce,
                            uint64_t signed_at, uint64_t valid_before,
                            uint32_t seat)
{
    nodus_cc_call_encode(out, param_id, new_value, effective, nonce,
                         signed_at, valid_before);
    gov_put32(out + NODUS_CC_CALL_LEN, seat);
}

void nodus_gov_vote_call(uint8_t out[NODUS_GOV_VOTE_CALL_LEN],
                         uint32_t param_id, uint64_t effective,
                         uint8_t option, uint32_t seat)
{
    gov_put32(out, param_id);
    gov_put64(out + 4, effective);
    out[12] = option;
    gov_put32(out + 13, seat);
}

/* ── HF-11 governance reads: dnac_gov_proposals, dnac_upgrade_gauge ──────
 * (include/nodus/nodus_client_gov.h; wire in nodus_witness_handlers.c).
 * Strict like every v3d_* decoder: every key exactly once, every value in
 * its stated range, truncation refused, dec.error checked at the end. */

/** A printable-ASCII text of at most cap - 1 characters (no NUL). */
static int v3d_tstr_cap(cbor_decoder_t *d, size_t cap, char *out)
{
    cbor_item_t v;
    if (v3d_next(d, &v) != 0 || v.type != CBOR_ITEM_TSTR ||
        v.tstr.len >= cap)
        return -1;
    for (size_t j = 0; j < v.tstr.len; j++)
        if ((uint8_t)v.tstr.ptr[j] < 32u || (uint8_t)v.tstr.ptr[j] > 126u)
            return -1;
    memcpy(out, v.tstr.ptr, v.tstr.len);
    out[v.tstr.len] = '\0';
    return 0;
}

/** One proposal map: exactly the 15 keys. */
static int gov_dec_proposal(cbor_decoder_t *d, nodus_gov_proposal_t *p)
{
    cbor_item_t m, k;
    v3d_keys_t ks;
    uint64_t v;
    unsigned have = 0;
    memset(&ks, 0, sizeof(ks));
    if (v3d_next(d, &m) != 0 || m.type != CBOR_ITEM_MAP || m.count != 15)
        return -1;
    for (size_t i = 0; i < m.count; i++) {
        if (v3d_key(d, &ks, &k) != 0) return -1;
        if (KEY_EQ(k, "pid")) {
            if (v3d_u64(d, 255, &v) != 0) return -1;
            p->param_id = (uint32_t)v; have |= 1u << 0;
        } else if (KEY_EQ(k, "eff")) {
            if (v3d_u64(d, UINT64_MAX, &p->effective) != 0) return -1;
            have |= 1u << 1;
        } else if (KEY_EQ(k, "nv")) {
            if (v3d_u64(d, UINT64_MAX, &p->new_value) != 0) return -1;
            have |= 1u << 2;
        } else if (KEY_EQ(k, "ph")) {
            if (v3d_u64(d, UINT64_MAX, &p->proposal_height) != 0) return -1;
            have |= 1u << 3;
        } else if (KEY_EQ(k, "t")) {
            if (v3d_u64(d, UINT64_MAX, &p->tally_height) != 0) return -1;
            have |= 1u << 4;
        } else if (KEY_EQ(k, "nc")) {
            if (v3d_u64(d, UINT64_MAX, &p->nonce) != 0) return -1;
            have |= 1u << 5;
        } else if (KEY_EQ(k, "pr")) {
            if (v3d_b64(d, p->proposer) != 0) return -1;
            have |= 1u << 6;
        } else if (KEY_EQ(k, "st")) {
            if (v3d_u64(d, 5, &v) != 0 || v < 2) return -1;
            p->status = (uint8_t)v; have |= 1u << 7;
        } else if (KEY_EQ(k, "nvt")) {
            if (v3d_u64(d, UINT32_MAX, &v) != 0) return -1;
            p->votes = (uint32_t)v; have |= 1u << 8;
        } else if (KEY_EQ(k, "src")) {
            if (v3d_u64(d, 2, &v) != 0) return -1;
            p->weighed = (uint8_t)v; have |= 1u << 9;
        } else if (KEY_EQ(k, "y")) {
            if (v3d_u64(d, UINT64_MAX, &p->yes) != 0) return -1;
            have |= 1u << 10;
        } else if (KEY_EQ(k, "n")) {
            if (v3d_u64(d, UINT64_MAX, &p->no) != 0) return -1;
            have |= 1u << 11;
        } else if (KEY_EQ(k, "a")) {
            if (v3d_u64(d, UINT64_MAX, &p->abstain) != 0) return -1;
            have |= 1u << 12;
        } else if (KEY_EQ(k, "v")) {
            if (v3d_u64(d, UINT64_MAX, &p->veto) != 0) return -1;
            have |= 1u << 13;
        } else if (KEY_EQ(k, "tot")) {
            if (v3d_u64(d, UINT64_MAX, &p->total_power) != 0) return -1;
            have |= 1u << 14;
        } else {
            return -1;                  /* exactly these 15 keys           */
        }
    }
    return have == 0x7FFFu ? 0 : -1;
}

int nodus_gov_proposals_decode(const uint8_t *raw, size_t raw_len,
                               nodus_gov_proposals_t *out)
{
    cbor_decoder_t dec;
    size_t         mc;
    v3d_keys_t     ks;
    cbor_item_t    k, arr;
    uint64_t       v;
    unsigned       have = 0;

    if (!raw || !out) return -1;
    memset(out, 0, sizeof(*out));
    memset(&ks, 0, sizeof(ks));
    if (find_response_map(raw, raw_len, &dec, &mc) != 0) goto bad;
    if (mc > V3D_MAX_KEYS || mc > v3d_left(&dec) / 2) goto bad;
    for (size_t i = 0; i < mc; i++) {
        if (v3d_key(&dec, &ks, &k) != 0) goto bad;
        if (KEY_EQ(k, "tip")) {
            if (v3d_u64(&dec, UINT64_MAX, &out->tip) != 0) goto bad;
            have |= 1u;
        } else if (KEY_EQ(k, "tb")) {
            if (v3d_u64(&dec, 1, &v) != 0) goto bad;
            out->tables = (uint8_t)v; have |= 2u;
        } else if (KEY_EQ(k, "tp")) {
            if (v3d_u64(&dec, UINT64_MAX, &out->total_power) != 0) goto bad;
            have |= 4u;
        } else if (KEY_EQ(k, "more")) {
            cbor_item_t mb;                 /* a CBOR bool, as the node sends */
            if (v3d_next(&dec, &mb) != 0 || mb.type != CBOR_ITEM_BOOL)
                goto bad;
            out->more = mb.bool_val ? 1u : 0u; have |= 8u;
        } else if (KEY_EQ(k, "props")) {
            if (v3d_next(&dec, &arr) != 0 || arr.type != CBOR_ITEM_ARRAY ||
                arr.count > NODUS_GOV_PROPOSALS_MAX)
                goto bad;
            for (size_t j = 0; j < arr.count; j++)
                if (gov_dec_proposal(&dec, &out->props[j]) != 0) goto bad;
            out->count = (uint32_t)arr.count;
            have |= 16u;
        } else if (v3d_skip(&dec, 0) != 0) {
            goto bad;
        }
    }
    if (have != 31u || dec.error) goto bad;
    /* no governance tables = nothing to list; a list needs the tables */
    if (!out->tables && out->count != 0) goto bad;
    return 0;
bad:
    memset(out, 0, sizeof(*out));
    return -1;
}

/** One request with up to two optional uint arguments ("st", "p"), the
 *  rest as hf4_query_x. */
static int gov_query(nodus_client_t *client, const char *method,
                     int st, int p,
                     int (*decode)(const uint8_t *, size_t, void *),
                     void *out)
{
    uint8_t *buf = malloc(CLIENT_BUF_SIZE);
    if (!buf) return -1;
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, CLIENT_BUF_SIZE);
    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    nodus_pending_t *req = alloc_pending(client, txn);
    if (!req) { free(buf); return -1; }
    enc_dnac_query(&enc, txn, client->token, method,
                   (size_t)((st >= 0) + (p >= 0)));
    if (st >= 0) { cbor_encode_cstr(&enc, "st"); cbor_encode_uint(&enc, (uint64_t)st); }
    if (p >= 0)  { cbor_encode_cstr(&enc, "p");  cbor_encode_uint(&enc, (uint64_t)p); }
    size_t len = cbor_encoder_len(&enc);
    if (len == 0) { free_pending(client, req); free(buf); return -1; }
    if (send_request(client, buf, len) != 0) {
        free_pending(client, req); free(buf); return -1;
    }
    free(buf);
    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    if (!wait_response(client, req, client->config.request_timeout_ms)) {
        free_pending(client, req); return NODUS_ERR_TIMEOUT;
    }
    if (resp->type == 'e') {
        int rc = client_error_rc(resp);
        free_pending(client, req); return rc;
    }
    int drc = decode(req->raw_response, req->raw_response_len, out);
    free_pending(client, req);
    return drc == 0 ? 0 : NODUS_ERR_PROTOCOL_ERROR;
}

static int gov_dec_proposals(const uint8_t *r, size_t l, void *o) {
    return nodus_gov_proposals_decode(r, l, (nodus_gov_proposals_t *)o);
}
static int gov_dec_gauge(const uint8_t *r, size_t l, void *o) {
    return nodus_upgrade_gauge_decode(r, l, (nodus_upgrade_gauge_t *)o);
}

int nodus_client_dnac_gov_proposals(nodus_client_t *client, int status,
                                    int param_id,
                                    nodus_gov_proposals_t *out)
{
    if (!nodus_client_is_ready(client) || !out) return -1;
    if (status > 5 || (status >= 0 && status < 2) || param_id > 255) return -1;
    memset(out, 0, sizeof(*out));
    return gov_query(client, "dnac_gov_proposals", status, param_id,
                     gov_dec_proposals, out);
}

static int gauge_dec_seat(cbor_decoder_t *d, nodus_gauge_seat_t *s)
{
    cbor_item_t m, k;
    v3d_keys_t ks;
    uint64_t v;
    unsigned have = 0;
    memset(&ks, 0, sizeof(ks));
    if (v3d_next(d, &m) != 0 || m.type != CBOR_ITEM_MAP || m.count != 5)
        return -1;
    for (size_t i = 0; i < m.count; i++) {
        if (v3d_key(d, &ks, &k) != 0) return -1;
        if (KEY_EQ(k, "fp")) {
            if (v3d_b64(d, s->fingerprint) != 0) return -1;
            have |= 1u;
        } else if (KEY_EQ(k, "pw")) {
            if (v3d_u64(d, UINT64_MAX, &s->power) != 0) return -1;
            have |= 2u;
        } else if (KEY_EQ(k, "st")) {
            if (v3d_u64(d, NODUS_GAUGE_SEAT_UNKNOWN, &v) != 0) return -1;
            s->state = (uint8_t)v; have |= 4u;
        } else if (KEY_EQ(k, "ver")) {
            if (v3d_tstr_cap(d, NODUS_GAUGE_VER_CAP, s->version) != 0)
                return -1;
            have |= 8u;
        } else if (KEY_EQ(k, "app")) {
            if (v3d_u64(d, UINT64_MAX, &s->app) != 0) return -1;
            have |= 16u;
        } else {
            return -1;
        }
    }
    if (have != 31u) return -1;
    /* an unknown seat announced nothing */
    if (s->state == NODUS_GAUGE_SEAT_UNKNOWN &&
        (s->version[0] != '\0' || s->app != 0))
        return -1;
    return 0;
}

static int gauge_dec_build(cbor_decoder_t *d, nodus_gauge_build_t *b)
{
    cbor_item_t m, k;
    v3d_keys_t ks;
    uint64_t v;
    unsigned have = 0;
    memset(&ks, 0, sizeof(ks));
    if (v3d_next(d, &m) != 0 || m.type != CBOR_ITEM_MAP || m.count != 4)
        return -1;
    for (size_t i = 0; i < m.count; i++) {
        if (v3d_key(d, &ks, &k) != 0) return -1;
        if (KEY_EQ(k, "ver")) {
            if (v3d_tstr_cap(d, NODUS_GAUGE_VER_CAP, b->version) != 0)
                return -1;
            have |= 1u;
        } else if (KEY_EQ(k, "app")) {
            if (v3d_u64(d, UINT64_MAX, &b->app) != 0) return -1;
            have |= 2u;
        } else if (KEY_EQ(k, "pw")) {
            if (v3d_u64(d, UINT64_MAX, &b->power) != 0) return -1;
            have |= 4u;
        } else if (KEY_EQ(k, "n")) {
            if (v3d_u64(d, UINT32_MAX, &v) != 0) return -1;
            b->seats = (uint32_t)v; have |= 8u;
        } else {
            return -1;
        }
    }
    return have == 15u ? 0 : -1;
}

int nodus_upgrade_gauge_decode(const uint8_t *raw, size_t raw_len,
                               nodus_upgrade_gauge_t *out)
{
    cbor_decoder_t dec;
    size_t         mc;
    v3d_keys_t     ks;
    cbor_item_t    k, arr, um;
    uint64_t       v;
    unsigned       have = 0;

    if (!raw || !out) return -1;
    memset(out, 0, sizeof(*out));
    memset(&ks, 0, sizeof(ks));
    if (find_response_map(raw, raw_len, &dec, &mc) != 0) goto bad;
    if (mc > V3D_MAX_KEYS || mc > v3d_left(&dec) / 2) goto bad;
    for (size_t i = 0; i < mc; i++) {
        if (v3d_key(&dec, &ks, &k) != 0) goto bad;
        if (KEY_EQ(k, "tip")) {
            if (v3d_u64(&dec, UINT64_MAX, &out->tip) != 0) goto bad;
            have |= 1u;
        } else if (KEY_EQ(k, "tp")) {
            if (v3d_u64(&dec, UINT64_MAX, &out->total_power) != 0) goto bad;
            have |= 2u;
        } else if (KEY_EQ(k, "seats")) {
            if (v3d_next(&dec, &arr) != 0 || arr.type != CBOR_ITEM_ARRAY ||
                arr.count > NODUS_GAUGE_SEATS_MAX)
                goto bad;
            for (size_t j = 0; j < arr.count; j++)
                if (gauge_dec_seat(&dec, &out->seats[j]) != 0) goto bad;
            out->n_seats = (uint32_t)arr.count;
            have |= 4u;
        } else if (KEY_EQ(k, "vers")) {
            if (v3d_next(&dec, &arr) != 0 || arr.type != CBOR_ITEM_ARRAY ||
                arr.count > NODUS_GAUGE_SEATS_MAX)
                goto bad;
            for (size_t j = 0; j < arr.count; j++)
                if (gauge_dec_build(&dec, &out->builds[j]) != 0) goto bad;
            out->n_builds = (uint32_t)arr.count;
            have |= 8u;
        } else if (KEY_EQ(k, "unk")) {
            v3d_keys_t uks;
            unsigned uh = 0;
            memset(&uks, 0, sizeof(uks));
            if (v3d_next(&dec, &um) != 0 || um.type != CBOR_ITEM_MAP ||
                um.count != 2)
                goto bad;
            for (size_t j = 0; j < 2; j++) {
                cbor_item_t uk;
                if (v3d_key(&dec, &uks, &uk) != 0) goto bad;
                if (KEY_EQ(uk, "pw")) {
                    if (v3d_u64(&dec, UINT64_MAX, &out->unknown_power) != 0)
                        goto bad;
                    uh |= 1u;
                } else if (KEY_EQ(uk, "n")) {
                    if (v3d_u64(&dec, UINT32_MAX, &v) != 0) goto bad;
                    out->unknown_seats = (uint32_t)v; uh |= 2u;
                } else {
                    goto bad;
                }
            }
            if (uh != 3u) goto bad;
            have |= 16u;
        } else if (v3d_skip(&dec, 0) != 0) {
            goto bad;
        }
    }
    if (have != 31u || dec.error) goto bad;

    /* The per-build rows must be exactly the seat rows grouped: ascending
     * (version, app) with no repeat, each row's seats and power the sum of
     * the connected / self seats that announced it, and every seat in one
     * build row or in the unknown row. A reply that disagrees with itself
     * is refused. */
    {
        uint64_t sum_pw = 0, unk_pw = 0, b_seats = 0;
        uint32_t unk_n = 0;
        for (uint32_t i = 0; i < out->n_seats; i++) {
            const nodus_gauge_seat_t *s = &out->seats[i];
            if (sum_pw + s->power < sum_pw) goto bad;
            sum_pw += s->power;
            if (s->state == NODUS_GAUGE_SEAT_UNKNOWN) {
                if (unk_pw + s->power < unk_pw) goto bad;
                unk_pw += s->power;
                unk_n++;
            }
        }
        if (sum_pw != out->total_power) goto bad;
        if (unk_pw != out->unknown_power || unk_n != out->unknown_seats)
            goto bad;
        for (uint32_t j = 0; j < out->n_builds; j++) {
            const nodus_gauge_build_t *b = &out->builds[j];
            uint64_t pw = 0;
            uint32_t n = 0;
            if (j > 0) {
                const nodus_gauge_build_t *a = &out->builds[j - 1];
                const int c = strcmp(a->version, b->version);
                if (c > 0 || (c == 0 && a->app >= b->app)) goto bad;
            }
            for (uint32_t i = 0; i < out->n_seats; i++) {
                const nodus_gauge_seat_t *s = &out->seats[i];
                if (s->state == NODUS_GAUGE_SEAT_UNKNOWN ||
                    s->app != b->app || strcmp(s->version, b->version) != 0)
                    continue;
                if (pw + s->power < pw) goto bad;
                pw += s->power;
                n++;
            }
            if (pw != b->power || n != b->seats || n == 0) goto bad;
            b_seats += n;
        }
        if (b_seats + out->unknown_seats != out->n_seats) goto bad;
    }
    return 0;
bad:
    memset(out, 0, sizeof(*out));
    return -1;
}

int nodus_client_dnac_upgrade_gauge(nodus_client_t *client,
                                    nodus_upgrade_gauge_t *out)
{
    if (!nodus_client_is_ready(client) || !out) return -1;
    memset(out, 0, sizeof(*out));
    return gov_query(client, "dnac_upgrade_gauge", -1, -1, gov_dec_gauge,
                     out);
}

int nodus_client_dnac_name_lookup(nodus_client_t *client, const char *name,
                                  nodus_dnac_name_result_t *out)
{
    if (!nodus_client_is_ready(client) || !name || !out) return -1;
    if (!dnac_name_bytes_ok((const uint8_t *)name, strlen(name))) return -1;
    memset(out, 0, sizeof(*out));
    return hf4_query(client, "dnac_name_lookup", "name", name,
                     hf4_dec_lookup, out);
}

int nodus_client_dnac_name_of(nodus_client_t *client, const char *owner_hex,
                              nodus_dnac_name_result_t *out)
{
    if (!nodus_client_is_ready(client) || !owner_hex || !out) return -1;
    if (strlen(owner_hex) != 128) return -1;
    memset(out, 0, sizeof(*out));
    return hf4_query(client, "dnac_name_of", "owner", owner_hex,
                     hf4_dec_name_of, out);
}

int nodus_client_dnac_name_prices(nodus_client_t *client,
                                  nodus_dnac_name_prices_t *out)
{
    if (!nodus_client_is_ready(client) || !out) return -1;
    memset(out, 0, sizeof(*out));
    return hf4_query(client, "dnac_fee_info", NULL, NULL, hf4_dec_prices,
                     out);
}

static int hf8_dec_dlg_name(const uint8_t *r, size_t l, void *o) {
    return nodus_dnac_delegate_name_rule_decode(r, l, (int *)o);
}

int nodus_client_dnac_delegate_name_rule(nodus_client_t *client,
                                         int *state_out)
{
    if (!nodus_client_is_ready(client) || !state_out) return -1;
    *state_out = NODUS_DLG_NAME_RULE_UNKNOWN;
    return hf4_query(client, "dnac_fee_info", NULL, NULL, hf8_dec_dlg_name,
                     state_out);
}

int nodus_client_dnac_storage_status(nodus_client_t *client,
                                     const char *node_fp_hex,
                                     nodus_dnac_storage_status_t *out)
{
    if (!nodus_client_is_ready(client) || !node_fp_hex || !out) return -1;
    if (strlen(node_fp_hex) != 128) return -1;
    for (size_t i = 0; i < 128; i++) {
        const char c = node_fp_hex[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return -1;
    }
    memset(out, 0, sizeof(*out));
    return hf4_query(client, "dnac_storage_status", "fp", node_fp_hex,
                     st_dec_status, out);
}

int nodus_client_dnac_storage_by_owner(nodus_client_t *client,
                                       const char *owner_hex,
                                       nodus_dnac_storage_by_owner_t *out)
{
    if (!nodus_client_is_ready(client) || !owner_hex || !out) return -1;
    if (strlen(owner_hex) != 128) return -1;
    for (size_t i = 0; i < 128; i++) {
        const char c = owner_hex[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return -1;
    }
    memset(out, 0, sizeof(*out));
    st_by_owner_ctx_t ctx = { owner_hex, out };
    return hf4_query(client, "dnac_storage_by_owner", "owner", owner_hex,
                     st_dec_by_owner, &ctx);
}

static int nd_dec_duties(const uint8_t *r, size_t l, void *o) {
    return nodus_dnac_node_duties_decode(r, l,
                                         (nodus_dnac_node_duties_t *)o);
}

int nodus_client_dnac_node_duties(nodus_client_t *client,
                                  nodus_dnac_node_duties_t *out)
{
    if (!out) return -1;
    /* A failed call must never leave the zero value, which is CLEAR (the
     * state that lets a witness be stopped): UNKNOWN, not fresh. The
     * decoder zeroes `out` on a bad reply, so this is re-applied after. */
    memset(out, 0, sizeof(*out));
    out->state = NODUS_DNAC_DUTIES_UNKNOWN;
    if (!nodus_client_is_ready(client)) return -1;
    const int rc = hf4_query_x(client, "dnac_node_duties", NULL, NULL,
                               nd_dec_duties, out, true);
    if (rc != 0) {
        memset(out, 0, sizeof(*out));
        out->state = NODUS_DNAC_DUTIES_UNKNOWN;
        out->fresh = false;
    }
    return rc;
}

int nodus_client_dnac_supply_tip(nodus_client_t *client, bool *has_out,
                                 uint64_t *tip_out)
{
    if (!nodus_client_is_ready(client) || !has_out || !tip_out)
        return -1;
    *has_out = false;

    uint8_t *buf = malloc(CLIENT_BUF_SIZE);
    if (!buf) return -1;
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, CLIENT_BUF_SIZE);
    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    nodus_pending_t *req = alloc_pending(client, txn);
    if (!req) { free(buf); return -1; }

    /* SAME request as nodus_client_dnac_supply — the additive key rides
     * the existing dnac_supply reply (nodus_witness_handlers.c
     * handle_dnac_supply); nodus_client_dnac_chain_id32's pattern. */
    enc_dnac_query(&enc, txn, client->token, "dnac_supply", 0);

    size_t len = cbor_encoder_len(&enc);
    if (len == 0) { free_pending(client, req); free(buf); return -1; }
    if (send_request(client, buf, len) != 0) { free_pending(client, req); free(buf); return -1; }
    free(buf);

    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    if (!wait_response(client, req, client->config.request_timeout_ms)) { free_pending(client, req); return NODUS_ERR_TIMEOUT; }
    if (resp->type == 'e') { int rc = client_error_rc(resp); free_pending(client, req); return rc; }

    cbor_decoder_t dec;
    size_t mc;
    if (find_response_map(req->raw_response, req->raw_response_len,
                           &dec, &mc) != 0) {
        free_pending(client, req);
        return NODUS_ERR_PROTOCOL_ERROR;
    }

    for (size_t i = 0; i < mc; i++) {
        cbor_item_t key = cbor_decode_next(&dec);
        if (key.type == CBOR_ITEM_END || key.type == CBOR_ITEM_ERROR) {
            *has_out = false;
            free_pending(client, req);
            return NODUS_ERR_PROTOCOL_ERROR;
        }
        if (key.type != CBOR_ITEM_TSTR) { cbor_decode_skip(&dec); continue; }

        if (KEY_EQ(key, "tip")) {
            cbor_item_t v = cbor_decode_next(&dec);
            if (v.type == CBOR_ITEM_UINT) {
                *tip_out = v.uint_val;
                *has_out = true;
            }
        } else {
            cbor_decode_skip(&dec);
        }
    }
    if (dec.error) {
        *has_out = false;
        free_pending(client, req);
        return NODUS_ERR_PROTOCOL_ERROR;
    }

    free_pending(client, req);
    return 0;
}

/* ── dnac_supply buckets (decision 2026-09-30-scan-supply-buckets.md;
 * wire: nodus.h) — on the v3d_* readers above (END/ERROR, duplicate-key
 * and truncation discipline). */

int nodus_dnac_supply_buckets_decode(const uint8_t *raw, size_t raw_len,
                                     nodus_dnac_supply_buckets_t *out)
{
    cbor_decoder_t dec;
    size_t         mc;
    v3d_keys_t     ks;
    cbor_item_t    k;
    bool           have_cur = false, have_rp = false, have_tr = false,
                   have_un = false;

    if (!raw || !out) return -1;
    memset(out, 0, sizeof(*out));
    memset(&ks, 0, sizeof(ks));
    if (find_response_map(raw, raw_len, &dec, &mc) != 0) return -1;
    if (mc > V3D_MAX_KEYS || mc > v3d_left(&dec) / 2) return -1;

    for (size_t i = 0; i < mc; i++) {
        if (v3d_key(&dec, &ks, &k) != 0) goto bad;
        if (KEY_EQ(k, "current")) {
            if (v3d_u64(&dec, UINT64_MAX, &out->current_supply) != 0)
                goto bad;
            have_cur = true;
        } else if (KEY_EQ(k, "reward_pool")) {
            if (v3d_u64(&dec, UINT64_MAX, &out->reward_pool) != 0) goto bad;
            have_rp = true;
        } else if (KEY_EQ(k, "treasury")) {
            cbor_item_t a;
            if (v3d_next(&dec, &a) != 0 || a.type != CBOR_ITEM_ARRAY ||
                a.count != NODUS_DNAC_TREASURY_POOLS)
                goto bad;
            for (size_t j = 0; j < NODUS_DNAC_TREASURY_POOLS; j++)
                if (v3d_u64(&dec, UINT64_MAX, &out->treasury[j]) != 0)
                    goto bad;
            have_tr = true;
        } else if (KEY_EQ(k, "unclaimed")) {
            if (v3d_u64(&dec, UINT64_MAX, &out->unclaimed) != 0) goto bad;
            have_un = true;
        } else if (v3d_skip(&dec, 0) != 0) {
            goto bad;
        }
    }
    if (dec.error || !have_cur) goto bad;
    /* all three or none: a reply with some of them is no node's */
    if (have_rp != have_tr || have_rp != have_un) goto bad;
    if (!have_rp) {
        memset(out, 0, sizeof(*out));
        return 0;                              /* an older node */
    }
    out->has = true;
    return 0;

bad:
    memset(out, 0, sizeof(*out));
    return -1;
}

int nodus_client_dnac_supply_buckets(nodus_client_t *client,
                                     nodus_dnac_supply_buckets_t *out)
{
    if (!nodus_client_is_ready(client) || !out)
        return -1;
    memset(out, 0, sizeof(*out));

    uint8_t *buf = malloc(CLIENT_BUF_SIZE);
    if (!buf) return -1;
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, CLIENT_BUF_SIZE);
    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    nodus_pending_t *req = alloc_pending(client, txn);
    if (!req) { free(buf); return -1; }

    /* SAME request as nodus_client_dnac_supply — the additive keys ride
     * the existing dnac_supply reply (nodus_witness_handlers.c
     * handle_dnac_supply); nodus_client_dnac_chain_id32's pattern. */
    enc_dnac_query(&enc, txn, client->token, "dnac_supply", 0);

    size_t len = cbor_encoder_len(&enc);
    if (len == 0) { free_pending(client, req); free(buf); return -1; }
    if (send_request(client, buf, len) != 0) { free_pending(client, req); free(buf); return -1; }
    free(buf);

    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    if (!wait_response(client, req, client->config.request_timeout_ms)) { free_pending(client, req); return NODUS_ERR_TIMEOUT; }
    if (resp->type == 'e') { int rc = client_error_rc(resp); free_pending(client, req); return rc; }

    int drc = nodus_dnac_supply_buckets_decode(req->raw_response,
                                               req->raw_response_len, out);
    free_pending(client, req);
    return drc == 0 ? 0 : NODUS_ERR_PROTOCOL_ERROR;
}

/* ── dnac_balance (scan-v3; wire: nodus.h) ────────────────────────────
 * Hostile-reply decoder on the v3d_* readers above (the same END/ERROR,
 * container-count, duplicate-key and truncation discipline). */

static int bald_token(cbor_decoder_t *d, nodus_dnac_balance_token_t *t)
{
    cbor_item_t m, k;
    v3d_keys_t  ks;
    unsigned    have = 0;

    memset(&ks, 0, sizeof(ks));
    if (v3d_next(d, &m) != 0 || m.type != CBOR_ITEM_MAP ||
        m.count > V3D_MAX_KEYS)
        return -1;
    for (size_t j = 0; j < m.count; j++) {
        if (v3d_key(d, &ks, &k) != 0) return -1;
        if (KEY_EQ(k, "t")) {
            if (v3d_b64(d, t->token_id) != 0) return -1;
            have |= 1u;
        } else if (KEY_EQ(k, "a")) {
            if (v3d_u64(d, UINT64_MAX, &t->total) != 0) return -1;
            have |= 2u;
        } else if (KEY_EQ(k, "s")) {
            if (v3d_u64(d, UINT64_MAX, &t->spendable) != 0) return -1;
            have |= 4u;
        } else if (KEY_EQ(k, "c")) {
            if (v3d_u64(d, UINT64_MAX, &t->coins) != 0) return -1;
            have |= 8u;
        } else if (v3d_skip(d, 0) != 0) {
            return -1;
        }
    }
    if (have != 15u) return -1;
    if (t->spendable > t->total || t->coins == 0) return -1;
    return 0;
}

void nodus_client_free_balance_result(nodus_dnac_balance_result_t *result)
{
    if (!result) return;
    free(result->tokens);
    memset(result, 0, sizeof(*result));
}

int nodus_dnac_balance_decode(const uint8_t *raw, size_t raw_len,
                              nodus_dnac_balance_result_t *result_out)
{
    cbor_decoder_t dec;
    size_t         mc;
    v3d_keys_t     ks;
    cbor_item_t    k;
    bool           have_tip = false, have_tk = false;

    if (!raw || !result_out) return -1;
    memset(result_out, 0, sizeof(*result_out));
    memset(&ks, 0, sizeof(ks));
    if (find_response_map(raw, raw_len, &dec, &mc) != 0) return -1;
    if (mc > V3D_MAX_KEYS || mc > v3d_left(&dec) / 2) return -1;

    for (size_t i = 0; i < mc; i++) {
        if (v3d_key(&dec, &ks, &k) != 0) goto bad;
        if (KEY_EQ(k, "tip")) {
            if (v3d_u64(&dec, UINT64_MAX, &result_out->tip) != 0) goto bad;
            have_tip = true;
        } else if (KEY_EQ(k, "tk")) {
            cbor_item_t a;
            if (v3d_next(&dec, &a) != 0 || a.type != CBOR_ITEM_ARRAY ||
                a.count > NODUS_DNAC_BALANCE_MAX_TOKENS)
                goto bad;
            if (a.count > 0) {
                result_out->tokens = calloc(a.count,
                                            sizeof(*result_out->tokens));
                if (!result_out->tokens) goto bad;
            }
            for (size_t j = 0; j < a.count; j++) {
                nodus_dnac_balance_token_t *t = &result_out->tokens[j];
                if (bald_token(&dec, t) != 0) goto bad;
                /* strictly ascending token ids: one entry per token, in
                 * the node's ORDER BY token_id */
                if (j > 0 &&
                    memcmp(result_out->tokens[j - 1].token_id,
                           t->token_id, 64) >= 0)
                    goto bad;
                result_out->count = j + 1;
            }
            have_tk = true;
        } else if (v3d_skip(&dec, 0) != 0) {
            goto bad;
        }
    }
    if (dec.error || !have_tip || !have_tk) goto bad;
    return 0;

bad:
    nodus_client_free_balance_result(result_out);
    return -1;
}

int nodus_client_dnac_balance(nodus_client_t *client, const char *owner_hex,
                              nodus_dnac_balance_result_t *result_out)
{
    if (!nodus_client_is_ready(client) || !owner_hex || !result_out)
        return -1;
    memset(result_out, 0, sizeof(*result_out));

    /* the node refuses anything but 128 lowercase hex — refuse it here
     * first, before a round trip */
    size_t olen = strnlen(owner_hex, 129);
    if (olen != 128) return -1;
    for (size_t i = 0; i < 128; i++) {
        char ch = owner_hex[i];
        if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')))
            return -1;
    }

    uint8_t *buf = malloc(CLIENT_BUF_SIZE);
    if (!buf) return -1;
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, CLIENT_BUF_SIZE);
    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    nodus_pending_t *req = alloc_pending(client, txn);
    if (!req) { free(buf); return -1; }

    enc_dnac_query(&enc, txn, client->token, "dnac_balance", 1);
    cbor_encode_cstr(&enc, "owner");
    cbor_encode_cstr(&enc, owner_hex);

    size_t len = cbor_encoder_len(&enc);
    if (len == 0) { free_pending(client, req); free(buf); return -1; }
    if (send_request(client, buf, len) != 0) {
        free_pending(client, req); free(buf); return -1;
    }
    free(buf);

    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    if (!wait_response(client, req, client->config.request_timeout_ms)) {
        free_pending(client, req); return NODUS_ERR_TIMEOUT;
    }
    if (resp->type == 'e') {
        int rc = client_error_rc(resp); free_pending(client, req); return rc;
    }
    int drc = nodus_dnac_balance_decode(req->raw_response,
                                        req->raw_response_len, result_out);
    free_pending(client, req);
    return drc == 0 ? 0 : NODUS_ERR_PROTOCOL_ERROR;
}

/* ── dnac_addr_history (node-local address index; wire: nodus.h) ──────
 * Hostile-reply decoder on the v3d_* readers above (the same END/ERROR,
 * container-count, duplicate-key and truncation discipline). */

static const char *const AHD_KINDS[] = {
    "spend_out", "spend_in", "burn", "token_create", "claim", "stake",
    "delegate", "undelegate", "unstake", "validator_update", "payout",
    "release", "fee",
    "name",         /* HF-4: a NAME_REGISTER, amount = the price */
    "evm_deposit"   /* Nodus EVM DEPOSIT, amount = the reserve lock */
};

/* (a) strictly after (b) in the newest-first order, i.e. a < b. */
static bool ahd_older(const nodus_dnac_addr_history_entry_t *a,
                      const nodus_dnac_addr_history_entry_t *b)
{
    if (a->h != b->h) return a->h < b->h;
    if (a->i != b->i) return a->i < b->i;
    return a->q < b->q;
}

static int ahd_entry(cbor_decoder_t *d, nodus_dnac_addr_history_entry_t *e)
{
    cbor_item_t m, k, v;
    v3d_keys_t  ks;
    unsigned    have = 0;
    uint64_t    u;

    memset(&ks, 0, sizeof(ks));
    if (v3d_next(d, &m) != 0 || m.type != CBOR_ITEM_MAP ||
        m.count > V3D_MAX_KEYS)
        return -1;
    for (size_t j = 0; j < m.count; j++) {
        if (v3d_key(d, &ks, &k) != 0) return -1;
        if (KEY_EQ(k, "h")) {
            if (v3d_u64(d, UINT64_MAX, &e->h) != 0) return -1;
            have |= 1u;
        } else if (KEY_EQ(k, "i")) {
            if (v3d_u64(d, UINT32_MAX, &u) != 0) return -1;
            e->i = (uint32_t)u;
            have |= 2u;
        } else if (KEY_EQ(k, "q")) {
            if (v3d_u64(d, UINT32_MAX, &u) != 0) return -1;
            e->q = (uint32_t)u;
            have |= 4u;
        } else if (KEY_EQ(k, "kind")) {
            bool known = false;
            if (v3d_next(d, &v) != 0 || v.type != CBOR_ITEM_TSTR ||
                v.tstr.len == 0 || v.tstr.len >= sizeof(e->kind))
                return -1;
            for (size_t n = 0;
                 n < sizeof(AHD_KINDS) / sizeof(AHD_KINDS[0]); n++) {
                if (strlen(AHD_KINDS[n]) == v.tstr.len &&
                    memcmp(AHD_KINDS[n], v.tstr.ptr, v.tstr.len) == 0) {
                    known = true;
                    break;
                }
            }
            if (!known) return -1;
            memcpy(e->kind, v.tstr.ptr, v.tstr.len);
            e->kind[v.tstr.len] = '\0';
            have |= 8u;
        } else if (KEY_EQ(k, "amount")) {
            if (v3d_u64(d, UINT64_MAX, &e->amount) != 0) return -1;
            have |= 16u;
        } else if (KEY_EQ(k, "token")) {
            if (v3d_b64(d, e->token_id) != 0) return -1;
            have |= 32u;
        } else if (KEY_EQ(k, "fee")) {
            if (v3d_u64(d, UINT64_MAX, &e->fee) != 0) return -1;
            have |= 64u;
        } else if (KEY_EQ(k, "peer")) {
            if (v3d_next(d, &v) != 0 || v.type != CBOR_ITEM_TSTR) return -1;
            if (v.tstr.len == 0) {
                e->peer[0] = '\0';
            } else {
                if (v.tstr.len != 128) return -1;
                for (size_t n = 0; n < 128; n++) {
                    char ch = v.tstr.ptr[n];
                    if (!((ch >= '0' && ch <= '9') ||
                          (ch >= 'a' && ch <= 'f')))
                        return -1;
                }
                memcpy(e->peer, v.tstr.ptr, 128);
                e->peer[128] = '\0';
            }
            have |= 128u;
        } else if (KEY_EQ(k, "wire")) {
            if (v3d_next(d, &v) != 0 || v.type != CBOR_ITEM_BSTR) return -1;
            if (v.bstr.len == 64) {
                memcpy(e->wire_id, v.bstr.ptr, 64);
                e->has_wire = true;
            } else if (v.bstr.len != 0) {
                return -1;
            }
            have |= 256u;
        } else if (KEY_EQ(k, "ts")) {
            if (v3d_u64(d, UINT64_MAX, &e->ts) != 0) return -1;
            have |= 512u;
        } else if (v3d_skip(d, 0) != 0) {
            return -1;
        }
    }
    return have == 1023u ? 0 : -1;
}

void nodus_client_free_addr_history_result(nodus_dnac_addr_history_result_t *result)
{
    if (!result) return;
    free(result->entries);
    memset(result, 0, sizeof(*result));
}

int nodus_dnac_addr_history_decode(const uint8_t *raw, size_t raw_len,
                                   nodus_dnac_addr_history_result_t *result_out)
{
    cbor_decoder_t dec;
    size_t         mc;
    v3d_keys_t     ks;
    cbor_item_t    k, v;
    uint64_t       count = 0;
    bool           have_count = false, have_en = false, have_from = false,
                   have_ent = false;

    if (!raw || !result_out) return -1;
    memset(result_out, 0, sizeof(*result_out));
    memset(&ks, 0, sizeof(ks));
    if (find_response_map(raw, raw_len, &dec, &mc) != 0) return -1;
    if (mc > V3D_MAX_KEYS || mc > v3d_left(&dec) / 2) return -1;

    for (size_t i = 0; i < mc; i++) {
        if (v3d_key(&dec, &ks, &k) != 0) goto bad;
        if (KEY_EQ(k, "count")) {
            if (v3d_u64(&dec, NODUS_DNAC_ADDR_HISTORY_MAX_LIMIT, &count) != 0)
                goto bad;
            have_count = true;
        } else if (KEY_EQ(k, "enabled")) {
            if (v3d_next(&dec, &v) != 0 || v.type != CBOR_ITEM_BOOL)
                goto bad;
            result_out->enabled = v.bool_val;
            have_en = true;
        } else if (KEY_EQ(k, "from_height")) {
            if (v3d_u64(&dec, UINT64_MAX, &result_out->from_height) != 0)
                goto bad;
            have_from = true;
        } else if (KEY_EQ(k, "entries")) {
            cbor_item_t a;
            if (v3d_next(&dec, &a) != 0 || a.type != CBOR_ITEM_ARRAY ||
                a.count > NODUS_DNAC_ADDR_HISTORY_MAX_LIMIT)
                goto bad;
            if (a.count > 0) {
                result_out->entries = calloc(a.count,
                                             sizeof(*result_out->entries));
                if (!result_out->entries) goto bad;
            }
            for (size_t j = 0; j < a.count; j++) {
                nodus_dnac_addr_history_entry_t *e = &result_out->entries[j];
                if (ahd_entry(&dec, e) != 0) goto bad;
                if (j > 0 && !ahd_older(e, &result_out->entries[j - 1]))
                    goto bad;
                result_out->count = j + 1;
            }
            have_ent = true;
        } else if (v3d_skip(&dec, 0) != 0) {
            goto bad;
        }
    }
    if (dec.error || !have_count || !have_en || !have_from || !have_ent ||
        count != result_out->count)
        goto bad;
    return 0;

bad:
    nodus_client_free_addr_history_result(result_out);
    return -1;
}

int nodus_client_dnac_addr_history(nodus_client_t *client,
                                   const char *owner_hex,
                                   const nodus_dnac_addr_history_cursor_t *before,
                                   uint32_t limit,
                                   nodus_dnac_addr_history_result_t *result_out)
{
    if (!nodus_client_is_ready(client) || !owner_hex || !result_out)
        return -1;
    memset(result_out, 0, sizeof(*result_out));
    if (limit < 1 || limit > NODUS_DNAC_ADDR_HISTORY_MAX_LIMIT) return -1;

    /* the node refuses anything but 128 lowercase hex — refuse it here
     * first, before a round trip */
    size_t olen = strnlen(owner_hex, 129);
    if (olen != 128) return -1;
    for (size_t i = 0; i < 128; i++) {
        char ch = owner_hex[i];
        if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')))
            return -1;
    }

    uint8_t *buf = malloc(CLIENT_BUF_SIZE);
    if (!buf) return -1;
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, CLIENT_BUF_SIZE);
    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    nodus_pending_t *req = alloc_pending(client, txn);
    if (!req) { free(buf); return -1; }

    enc_dnac_query(&enc, txn, client->token, "dnac_addr_history",
                   before ? 5 : 2);
    cbor_encode_cstr(&enc, "owner");
    cbor_encode_cstr(&enc, owner_hex);
    cbor_encode_cstr(&enc, "limit");
    cbor_encode_uint(&enc, limit);
    if (before) {
        cbor_encode_cstr(&enc, "before");
        cbor_encode_uint(&enc, before->h);
        cbor_encode_cstr(&enc, "bi");
        cbor_encode_uint(&enc, before->i);
        cbor_encode_cstr(&enc, "bq");
        cbor_encode_uint(&enc, before->q);
    }

    size_t len = cbor_encoder_len(&enc);
    if (len == 0) { free_pending(client, req); free(buf); return -1; }
    if (send_request(client, buf, len) != 0) {
        free_pending(client, req); free(buf); return -1;
    }
    free(buf);

    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    if (!wait_response(client, req, client->config.request_timeout_ms)) {
        free_pending(client, req); return NODUS_ERR_TIMEOUT;
    }
    if (resp->type == 'e') {
        int rc = client_error_rc(resp); free_pending(client, req); return rc;
    }
    int drc = nodus_dnac_addr_history_decode(req->raw_response,
                                             req->raw_response_len,
                                             result_out);
    free_pending(client, req);
    return drc == 0 ? 0 : NODUS_ERR_PROTOCOL_ERROR;
}

static int dnac_validator_list_parse(const uint8_t *raw, size_t raw_len,
                                     nodus_dnac_validator_list_result_t *result_out);

int nodus_client_dnac_validator_list(nodus_client_t *client,
                                       int filter_status,
                                       int offset,
                                       int limit,
                                       nodus_dnac_validator_list_result_t *result_out) {
    if (!nodus_client_is_ready(client) || !result_out) return -1;

    memset(result_out, 0, sizeof(*result_out));

    uint8_t *buf = malloc(CLIENT_BUF_SIZE);
    if (!buf) return -1;
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, CLIENT_BUF_SIZE);
    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    nodus_pending_t *req = alloc_pending(client, txn);
    if (!req) { free(buf); return -1; }

    /* status encoded as UINT when specific; omitted to mean "all". */
    int args_count = 2; /* limit, offset always present */
    if (filter_status >= 0) args_count = 3;
    enc_dnac_query(&enc, txn, client->token,
                    "dnac_validator_list_query", (size_t)args_count);
    if (filter_status >= 0) {
        cbor_encode_cstr(&enc, "status");
        cbor_encode_uint(&enc, (uint64_t)filter_status);
    }
    cbor_encode_cstr(&enc, "limit");
    cbor_encode_uint(&enc, (uint64_t)(limit > 0 ? limit : 100));
    cbor_encode_cstr(&enc, "offset");
    cbor_encode_uint(&enc, (uint64_t)(offset > 0 ? offset : 0));

    size_t len = cbor_encoder_len(&enc);
    if (len == 0) { free_pending(client, req); free(buf); return -1; }
    if (send_request(client, buf, len) != 0) {
        free_pending(client, req); free(buf); return -1;
    }
    free(buf);

    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    if (!wait_response(client, req, client->config.request_timeout_ms)) {
        free_pending(client, req); return NODUS_ERR_TIMEOUT;
    }
    if (resp->type == 'e') {
        int rc = client_error_rc(resp); free_pending(client, req); return rc;
    }

    int prc = dnac_validator_list_parse(req->raw_response,
                                        req->raw_response_len, result_out);
    free_pending(client, req);
    return prc;
}

/* The dnac_validator_list_query reply decoder (split out of the request
 * function so tests/test_client_validator_list.c can drive it through the
 * NODUS_CLIENT_TEST_SEAM wrapper below). result_out is zeroed by the
 * caller. On a refusal result_out is freed (entries NULL, count 0).
 *
 * Per entry, the optional "dlg" key (the validator's delegator count,
 * nodus_witness_handlers.c handle_dnac_validator_list_query) sets
 * has_delegator_count = 1 and delegator_count. Absent (a node that
 * predates the key) leaves has_delegator_count 0 = unknown. A "dlg" that
 * is not a uint, exceeds UINT32_MAX, or appears twice in one entry
 * refuses the whole reply — a malformed count is never shown as a count
 * and never silently folded into "unknown".
 * HF-6 slice 7a: the optional per-entry "vid" / "owner" (bstr(64) each,
 * validator_id / owner_fp — handle_dnac_validator_list_query under
 * generation 4) fill validator_id / owner_fp and set has_v2 = 1 when BOTH
 * are present; neither (an older node) leaves has_v2 0. A value that is
 * not a 64-byte bstr, a key repeated in one entry, or one key without the
 * other refuses the whole reply. Every other entry key keeps its existing
 * lenient handling.
 * @return 0 / NODUS_ERR_PROTOCOL_ERROR / NODUS_ERR_INTERNAL_ERROR. */
static int dnac_validator_list_parse(const uint8_t *raw, size_t raw_len,
                                     nodus_dnac_validator_list_result_t *result_out) {
    cbor_decoder_t dec;
    size_t mc;
    if (find_response_map(raw, raw_len, &dec, &mc) != 0)
        return NODUS_ERR_PROTOCOL_ERROR;

    /* P0-B (2026-09-28): every response key once; entry writes bounded by
     * the capacity allocated. */
    nodus_map_keys_t ks;
    memset(&ks, 0, sizeof(ks));
    for (size_t i = 0; i < mc; i++) {
        cbor_item_t key = cbor_decode_next(&dec);
        if (key.type != CBOR_ITEM_TSTR) { cbor_decode_skip(&dec); continue; }
        if (nodus_map_key_once(&ks, key.tstr.ptr, key.tstr.len) != 0) {
            QGP_LOG_WARN(LOG_TAG, "dnac_validator_list: repeated key in response — refused");
            nodus_client_free_validator_list_result(result_out);
            return NODUS_ERR_PROTOCOL_ERROR;
        }

        if (KEY_EQ(key, "count")) {
            cbor_item_t v = cbor_decode_next(&dec);
            /* parsed per-array below — consume and continue */
            (void)v;
        } else if (KEY_EQ(key, "total")) {
            cbor_item_t v = cbor_decode_next(&dec);
            if (v.type == CBOR_ITEM_UINT) result_out->total = (int)v.uint_val;
        } else if (KEY_EQ(key, "validators")) {
            cbor_item_t arr = cbor_decode_next(&dec);
            if (arr.type != CBOR_ITEM_ARRAY) continue;
            size_t cap = arr.count;
            if (cap > 0) {
                result_out->entries =
                    calloc(cap, sizeof(nodus_dnac_validator_list_entry_t));
                if (!result_out->entries)
                    return NODUS_ERR_INTERNAL_ERROR;
            }
            for (size_t j = 0; j < arr.count; j++) {
                cbor_item_t emap = cbor_decode_next(&dec);
                if (emap.type != CBOR_ITEM_MAP) continue;
                if ((size_t)result_out->count >= cap) {
                    nodus_client_free_validator_list_result(result_out);
                    return NODUS_ERR_PROTOCOL_ERROR;
                }
                nodus_dnac_validator_list_entry_t *e =
                    &result_out->entries[result_out->count];
                memset(e, 0, sizeof(*e));
                int seen_vid = 0, seen_owner = 0;
                for (size_t k = 0; k < emap.count; k++) {
                    cbor_item_t ek = cbor_decode_next(&dec);
                    if (ek.type != CBOR_ITEM_TSTR) {
                        cbor_decode_skip(&dec); continue;
                    }
                    if (KEY_EQ(ek, "pk")) {
                        cbor_item_t v = cbor_decode_next(&dec);
                        if (v.type == CBOR_ITEM_BSTR &&
                            v.bstr.len == NODUS_PK_BYTES)
                            memcpy(e->pubkey, v.bstr.ptr, NODUS_PK_BYTES);
                    } else if (KEY_EQ(ek, "self")) {
                        cbor_item_t v = cbor_decode_next(&dec);
                        if (v.type == CBOR_ITEM_UINT) e->self_stake = v.uint_val;
                    } else if (KEY_EQ(ek, "total")) {
                        cbor_item_t v = cbor_decode_next(&dec);
                        if (v.type == CBOR_ITEM_UINT) e->total_delegated = v.uint_val;
                    } else if (KEY_EQ(ek, "ext")) {
                        cbor_item_t v = cbor_decode_next(&dec);
                        if (v.type == CBOR_ITEM_UINT) e->external_delegated = v.uint_val;
                    } else if (KEY_EQ(ek, "comm")) {
                        cbor_item_t v = cbor_decode_next(&dec);
                        if (v.type == CBOR_ITEM_UINT)
                            e->commission_bps = (uint16_t)v.uint_val;
                    } else if (KEY_EQ(ek, "status")) {
                        cbor_item_t v = cbor_decode_next(&dec);
                        if (v.type == CBOR_ITEM_UINT)
                            e->status = (uint8_t)v.uint_val;
                    } else if (KEY_EQ(ek, "since")) {
                        cbor_item_t v = cbor_decode_next(&dec);
                        if (v.type == CBOR_ITEM_UINT) e->active_since_block = v.uint_val;
                    } else if (KEY_EQ(ek, "dlg")) {
                        cbor_item_t v = cbor_decode_next(&dec);
                        if (e->has_delegator_count ||
                            v.type != CBOR_ITEM_UINT ||
                            v.uint_val > UINT32_MAX) {
                            QGP_LOG_WARN(LOG_TAG, "dnac_validator_list: "
                                         "malformed or repeated \"dlg\" — refused");
                            nodus_client_free_validator_list_result(result_out);
                            return NODUS_ERR_PROTOCOL_ERROR;
                        }
                        e->delegator_count     = (uint32_t)v.uint_val;
                        e->has_delegator_count = 1;
                    } else if (KEY_EQ(ek, "vid") || KEY_EQ(ek, "owner")) {
                        const int is_vid = KEY_EQ(ek, "vid");
                        cbor_item_t v = cbor_decode_next(&dec);
                        if ((is_vid ? seen_vid : seen_owner) ||
                            v.type != CBOR_ITEM_BSTR || v.bstr.len != 64) {
                            QGP_LOG_WARN(LOG_TAG, "dnac_validator_list: "
                                         "malformed or repeated \"%s\" — refused",
                                         is_vid ? "vid" : "owner");
                            nodus_client_free_validator_list_result(result_out);
                            return NODUS_ERR_PROTOCOL_ERROR;
                        }
                        memcpy(is_vid ? e->validator_id : e->owner_fp,
                               v.bstr.ptr, 64);
                        if (is_vid) seen_vid = 1;
                        else        seen_owner = 1;
                    } else {
                        cbor_decode_skip(&dec);
                    }
                }
                if (seen_vid != seen_owner) {
                    /* a generation-4 node sends both or neither */
                    QGP_LOG_WARN(LOG_TAG, "dnac_validator_list: \"vid\" "
                                 "without \"owner\" (or the reverse) — refused");
                    nodus_client_free_validator_list_result(result_out);
                    return NODUS_ERR_PROTOCOL_ERROR;
                }
                e->has_v2 = (uint8_t)(seen_vid && seen_owner);
                result_out->count++;
            }
        } else {
            cbor_decode_skip(&dec);
        }
    }

    return 0;
}

void nodus_client_free_validator_list_result(nodus_dnac_validator_list_result_t *result) {
    if (!result) return;
    free(result->entries);
    result->entries = NULL;
    result->count = 0;
    result->total = 0;
}

#ifdef NODUS_CLIENT_TEST_SEAM
/* Test-only entry points to the split response decoders above
 * (tests/test_client_dup_array.c). Compiled ONLY when a test target builds
 * this TU itself with NODUS_CLIENT_TEST_SEAM=1 — never into libnodus — the
 * arrangement nodus/CMakeLists.txt uses for NODUS_V2_TEST_SUPPLY: libnodus
 * is static, so the test's own object satisfies every symbol and the
 * archive member is never pulled. These only decode bytes; they bypass
 * nothing. The request functions zero result_out before decoding; so do
 * these. */
int nodus_client_test_parse_utxo(const uint8_t *raw, size_t raw_len,
                                 nodus_dnac_utxo_result_t *out);

int nodus_client_test_parse_utxo(const uint8_t *raw, size_t raw_len,
                                 nodus_dnac_utxo_result_t *out) {
    memset(out, 0, sizeof(*out));
    return dnac_utxo_parse(raw, raw_len, out, NULL, NULL);
}

/* tests/test_msig_query.c — the "sp" reply path of
 * nodus_client_dnac_utxo_spendable over raw reply bytes: the decode with
 * "trunc" optional, the token-only check (token_id non-NULL) and the
 * truncation rule, for a request with page `max_results`. */
int nodus_client_test_parse_utxo_sp(const uint8_t *raw, size_t raw_len,
                                    const uint8_t *token_id, int max_results,
                                    nodus_dnac_utxo_result_t *out,
                                    bool *trunc_out);

int nodus_client_test_parse_utxo_sp(const uint8_t *raw, size_t raw_len,
                                    const uint8_t *token_id, int max_results,
                                    nodus_dnac_utxo_result_t *out,
                                    bool *trunc_out) {
    bool trunc = false, seen = false;
    memset(out, 0, sizeof(*out));
    *trunc_out = false;
    int rc = dnac_utxo_parse_ex(raw, raw_len, out, &trunc, NULL, &seen);
    if (rc == 0 && token_id) rc = dnac_utxo_token_only(out, token_id);
    if (rc == 0)
        *trunc_out = dnac_utxo_sp_trunc(seen, trunc, out->count, max_results);
    return rc;
}

/* tests/test_msig_query.c — the dnac_msig_utxo reply decode (the
 * dnac_utxo decoder with "trunc" required) and the dnac_msig_* error
 * mapping, over raw reply bytes as client_on_frame receives them. */
int nodus_client_test_parse_msig_utxo(const uint8_t *raw, size_t raw_len,
                                      nodus_dnac_utxo_result_t *out,
                                      bool *trunc_out);
int nodus_client_test_msig_error_rc(const uint8_t *raw, size_t raw_len);

int nodus_client_test_parse_msig_utxo(const uint8_t *raw, size_t raw_len,
                                      nodus_dnac_utxo_result_t *out,
                                      bool *trunc_out) {
    memset(out, 0, sizeof(*out));
    *trunc_out = false;
    return dnac_utxo_parse(raw, raw_len, out, trunc_out, NULL);
}

/* tests/test_msig_query.c — decode + the token-only check of
 * nodus_client_dnac_msig_utxo_token, over raw reply bytes. */
int nodus_client_test_parse_msig_utxo_token(const uint8_t *raw,
                                            size_t raw_len,
                                            const uint8_t token_id[64],
                                            nodus_dnac_utxo_result_t *out,
                                            bool *trunc_out);

int nodus_client_test_parse_msig_utxo_token(const uint8_t *raw,
                                            size_t raw_len,
                                            const uint8_t token_id[64],
                                            nodus_dnac_utxo_result_t *out,
                                            bool *trunc_out) {
    bool trunc = false;
    memset(out, 0, sizeof(*out));
    *trunc_out = false;
    int rc = dnac_utxo_parse(raw, raw_len, out, &trunc, NULL);
    if (rc == 0) rc = dnac_utxo_token_only(out, token_id);
    if (rc == 0) *trunc_out = trunc;
    return rc;
}

/* tests/test_msig_query.c — the dnac_msig_utxo "nul" reply decode and the
 * named-coin checks nodus_client_dnac_msig_utxo_nuls applies, over raw
 * reply bytes. @return 0 (out filled) / NODUS_ERR_PROTOCOL_ERROR (out
 * empty). */
int nodus_client_test_parse_msig_utxo_nuls(const uint8_t *raw,
                                           size_t raw_len,
                                           const uint8_t (*nuls)[64],
                                           uint32_t n_nuls,
                                           nodus_dnac_utxo_result_t *out);

int nodus_client_test_parse_msig_utxo_nuls(const uint8_t *raw,
                                           size_t raw_len,
                                           const uint8_t (*nuls)[64],
                                           uint32_t n_nuls,
                                           nodus_dnac_utxo_result_t *out) {
    bool trunc = false;
    uint64_t marker = 0;
    memset(out, 0, sizeof(*out));
    int rc = dnac_utxo_parse(raw, raw_len, out, &trunc, &marker);
    if (rc != 0) return rc;
    if (dnac_msig_nuls_reply_ok(out, trunc, marker, nuls, n_nuls) != 0) {
        nodus_client_free_utxo_result(out);
        return NODUS_ERR_PROTOCOL_ERROR;
    }
    return 0;
}

/* @return the mapped code of an error reply; NODUS_ERR_PROTOCOL_ERROR
 * when the bytes do not decode or are not an error reply. */
int nodus_client_test_msig_error_rc(const uint8_t *raw, size_t raw_len) {
    nodus_tier2_msg_t msg;
    int rc;

    memset(&msg, 0, sizeof(msg));
    if (nodus_t2_decode(raw, raw_len, &msg) != 0 || msg.type != 'e') {
        nodus_t2_msg_free(&msg);
        return NODUS_ERR_PROTOCOL_ERROR;
    }
    rc = dnac_msig_error_rc(&msg);
    nodus_t2_msg_free(&msg);
    return rc;
}

/* tests/test_client_validator_list.c */
int nodus_client_test_parse_validator_list(const uint8_t *raw, size_t raw_len,
                                           nodus_dnac_validator_list_result_t *out);

int nodus_client_test_parse_validator_list(const uint8_t *raw, size_t raw_len,
                                           nodus_dnac_validator_list_result_t *out) {
    memset(out, 0, sizeof(*out));
    return dnac_validator_list_parse(raw, raw_len, out);
}
#endif /* NODUS_CLIENT_TEST_SEAM */

/* ── Nodus EVM §18 — the EVM read RPC (wire: nodus.h; the node:
 *    nodus_witness_handlers.c "Nodus EVM §18"). The v3d hostile-reply
 *    discipline: every documented key required and typed, a duplicate key
 *    refused, unknown keys skipped by a walker that refuses truncation. ─ */

/* The bytes of the response frame's "r" value (one complete CBOR map),
 * copied to the heap. @return 0 / -1. */
static int evm_reply_map(const uint8_t *raw, size_t raw_len, uint8_t **out,
                         size_t *out_len) {
    cbor_decoder_t d;
    cbor_item_t top, k;
    size_t r_start = 0, r_len = 0;
    bool have_r = false;
    cbor_decoder_init(&d, raw, raw_len);
    if (v3d_next(&d, &top) != 0 || top.type != CBOR_ITEM_MAP) return -1;
    /* The WHOLE envelope is walked (C-09, C-10), not just up to "r": every
     * key a text string (a container key would otherwise be read as a header
     * and its children taken for pairs), "r" once and a map, every value
     * skipped whole, and nothing after the outer map. Bounded by bytes only
     * (the v3d helpers), as the reply decoders of this RPC are. */
    for (size_t i = 0; i < top.count; i++) {
        if (v3d_next(&d, &k) != 0 || k.type != CBOR_ITEM_TSTR) return -1;
        if (k.tstr.len == 1 && k.tstr.ptr[0] == 'r') {
            if (have_r) return -1;                       /* repeated "r" */
            r_start = d.pos;
            if (r_start >= raw_len || (raw[r_start] >> 5) != 5)  /* a map */
                return -1;
            if (v3d_skip(&d, 0) != 0 || d.error) return -1;
            r_len = d.pos - r_start;
            have_r = true;
        } else if (v3d_skip(&d, 0) != 0) {
            return -1;
        }
    }
    if (!have_r || d.error || d.pos != raw_len) return -1;
    uint8_t *c = malloc(r_len ? r_len : 1);
    if (!c) return -1;
    memcpy(c, raw + r_start, r_len);
    *out = c;
    *out_len = r_len;
    return 0;
}

int nodus_client_dnac_query_raw(nodus_client_t *client, const char *method,
                                const uint8_t *args, size_t args_len,
                                size_t n_args, uint8_t **reply_out,
                                size_t *reply_len_out) {
    if (!reply_out || !reply_len_out) return -1;
    *reply_out = NULL;
    *reply_len_out = 0;
    if (!nodus_client_is_ready(client) || !method || strlen(method) >= 64 ||
        (args_len && !args) || args_len > SIZE_MAX - 512)
        return -1;
    const size_t cap = args_len + 512;
    uint8_t *buf = malloc(cap);
    if (!buf) return -1;
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, cap);
    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    nodus_pending_t *req = alloc_pending(client, txn);
    if (!req) { free(buf); return -1; }
    enc_dnac_query(&enc, txn, client->token, method, n_args);
    size_t len = cbor_encoder_len(&enc);
    if (len == 0 || cap - len < args_len) {
        free_pending(client, req); free(buf); return -1;
    }
    if (args_len) memcpy(buf + len, args, args_len);   /* the map entries */
    len += args_len;
    if (send_request(client, buf, len) != 0) {
        free_pending(client, req); free(buf); return -1;
    }
    free(buf);
    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    if (!wait_response(client, req, client->config.request_timeout_ms)) {
        free_pending(client, req); return NODUS_ERR_TIMEOUT;
    }
    if (resp->type == 'e') {
        int rc = client_error_rc(resp); free_pending(client, req); return rc;
    }
    int drc = evm_reply_map(req->raw_response, req->raw_response_len,
                            reply_out, reply_len_out);
    free_pending(client, req);
    return drc == 0 ? 0 : NODUS_ERR_PROTOCOL_ERROR;
}

static int evm_b32(cbor_decoder_t *d, uint8_t out[32]) {
    cbor_item_t v;
    if (v3d_next(d, &v) != 0 || v.type != CBOR_ITEM_BSTR || v.bstr.len != 32)
        return -1;
    memcpy(out, v.bstr.ptr, 32);
    return 0;
}

/* A byte string of any length, copied to the heap (NULL when empty). */
static int evm_bvar(cbor_decoder_t *d, uint8_t **out, size_t *len) {
    cbor_item_t v;
    if (v3d_next(d, &v) != 0 || v.type != CBOR_ITEM_BSTR) return -1;
    *out = NULL;
    *len = 0;
    if (v.bstr.len) {
        *out = malloc(v.bstr.len);
        if (!*out) return -1;
        memcpy(*out, v.bstr.ptr, v.bstr.len);
        *len = v.bstr.len;
    }
    return 0;
}

/* Open the reply map. @return its entry count, or -1. */
static long evm_open(cbor_decoder_t *d, const uint8_t *r, size_t rl) {
    cbor_item_t m;
    cbor_decoder_init(d, r, rl);
    if (v3d_next(d, &m) != 0 || m.type != CBOR_ITEM_MAP ||
        m.count > V3D_MAX_KEYS)
        return -1;
    return (long)m.count;
}

/* Run one typed §18 query: `args` holds n_args encoded entries. The reply
 * map is decoded by `decode`; a decode refusal is PROTOCOL_ERROR. */
static int evm_typed(nodus_client_t *client, const char *method,
                     const cbor_encoder_t *args, size_t n_args,
                     int (*decode)(const uint8_t *, size_t, void *),
                     void *out) {
    size_t al = cbor_encoder_len(args);
    if (n_args && al == 0) return -1;
    uint8_t *r = NULL;
    size_t rl = 0;
    int rc = nodus_client_dnac_query_raw(client, method, args->buf, al,
                                         n_args, &r, &rl);
    if (rc != 0) return rc;
    int drc = decode(r, rl, out);
    free(r);
    return drc == 0 ? 0 : NODUS_ERR_PROTOCOL_ERROR;
}

static int evm_dec_account(const uint8_t *r, size_t rl, void *o) {
    nodus_evm_account_t *a = (nodus_evm_account_t *)o;
    cbor_decoder_t d;
    v3d_keys_t ks;
    cbor_item_t k;
    uint64_t v;
    unsigned have = 0;
    memset(&ks, 0, sizeof(ks));
    long n = evm_open(&d, r, rl);
    if (n < 0) return -1;
    for (long i = 0; i < n; i++) {
        if (v3d_key(&d, &ks, &k) != 0) return -1;
        if (KEY_EQ(k, "n")) {
            if (v3d_u64(&d, UINT64_MAX, &a->nonce) != 0) return -1;
            have |= 1u;
        } else if (KEY_EQ(k, "b")) {
            if (evm_b32(&d, a->balance_wei) != 0) return -1;
            have |= 2u;
        } else if (KEY_EQ(k, "ch")) {
            if (evm_b32(&d, a->code_hash) != 0) return -1;
            have |= 4u;
        } else if (KEY_EQ(k, "cs")) {
            if (v3d_u64(&d, UINT32_MAX, &v) != 0) return -1;
            a->code_size = (uint32_t)v;
            have |= 8u;
        } else if (KEY_EQ(k, "h")) {
            if (v3d_u64(&d, UINT64_MAX, &a->height) != 0) return -1;
            have |= 16u;
        } else if (v3d_skip(&d, 0) != 0) {
            return -1;
        }
    }
    return (have == 31u && !d.error) ? 0 : -1;
}

int nodus_client_evm_account(nodus_client_t *client, const uint8_t addr[32],
                             nodus_evm_account_t *out) {
    if (!addr || !out) return -1;
    memset(out, 0, sizeof(*out));
    uint8_t ab[64];
    cbor_encoder_t a;
    cbor_encoder_init(&a, ab, sizeof(ab));
    cbor_encode_cstr(&a, "a"); cbor_encode_bstr(&a, addr, 32);
    return evm_typed(client, "evm_account", &a, 1, evm_dec_account, out);
}

typedef struct { uint8_t **code; size_t *len; uint64_t *h; } evm_code_out_t;

static int evm_dec_code(const uint8_t *r, size_t rl, void *o) {
    evm_code_out_t *c = (evm_code_out_t *)o;
    cbor_decoder_t d;
    v3d_keys_t ks;
    cbor_item_t k;
    unsigned have = 0;
    memset(&ks, 0, sizeof(ks));
    long n = evm_open(&d, r, rl);
    if (n < 0) return -1;
    for (long i = 0; i < n; i++) {
        if (v3d_key(&d, &ks, &k) != 0) goto bad;
        if (KEY_EQ(k, "c")) {
            if (evm_bvar(&d, c->code, c->len) != 0) goto bad;
            have |= 1u;
        } else if (KEY_EQ(k, "h")) {
            if (v3d_u64(&d, UINT64_MAX, c->h) != 0) goto bad;
            have |= 2u;
        } else if (v3d_skip(&d, 0) != 0) {
            goto bad;
        }
    }
    if (have == 3u && !d.error) return 0;
bad:
    free(*c->code);
    *c->code = NULL;
    *c->len = 0;
    return -1;
}

int nodus_client_evm_code(nodus_client_t *client, const uint8_t addr[32],
                          uint8_t **code_out, size_t *code_len_out,
                          uint64_t *height_out) {
    if (!addr || !code_out || !code_len_out || !height_out) return -1;
    *code_out = NULL;
    *code_len_out = 0;
    *height_out = 0;
    uint8_t ab[64];
    cbor_encoder_t a;
    cbor_encoder_init(&a, ab, sizeof(ab));
    cbor_encode_cstr(&a, "a"); cbor_encode_bstr(&a, addr, 32);
    evm_code_out_t o = { code_out, code_len_out, height_out };
    return evm_typed(client, "evm_code", &a, 1, evm_dec_code, &o);
}

typedef struct { uint8_t *v; uint64_t *h; } evm_storage_out_t;

static int evm_dec_storage(const uint8_t *r, size_t rl, void *o) {
    evm_storage_out_t *s = (evm_storage_out_t *)o;
    cbor_decoder_t d;
    v3d_keys_t ks;
    cbor_item_t k;
    unsigned have = 0;
    memset(&ks, 0, sizeof(ks));
    long n = evm_open(&d, r, rl);
    if (n < 0) return -1;
    for (long i = 0; i < n; i++) {
        if (v3d_key(&d, &ks, &k) != 0) return -1;
        if (KEY_EQ(k, "v")) {
            if (evm_b32(&d, s->v) != 0) return -1;
            have |= 1u;
        } else if (KEY_EQ(k, "h")) {
            if (v3d_u64(&d, UINT64_MAX, s->h) != 0) return -1;
            have |= 2u;
        } else if (v3d_skip(&d, 0) != 0) {
            return -1;
        }
    }
    return (have == 3u && !d.error) ? 0 : -1;
}

int nodus_client_evm_storage(nodus_client_t *client, const uint8_t addr[32],
                             const uint8_t key[32], uint8_t value_out[32],
                             uint64_t *height_out) {
    if (!addr || !key || !value_out || !height_out) return -1;
    memset(value_out, 0, 32);
    *height_out = 0;
    uint8_t ab[128];
    cbor_encoder_t a;
    cbor_encoder_init(&a, ab, sizeof(ab));
    cbor_encode_cstr(&a, "a"); cbor_encode_bstr(&a, addr, 32);
    cbor_encode_cstr(&a, "k"); cbor_encode_bstr(&a, key, 32);
    evm_storage_out_t o = { value_out, height_out };
    return evm_typed(client, "evm_storage", &a, 2, evm_dec_storage, &o);
}

void nodus_evm_call_res_free(nodus_evm_call_res_t *r) {
    if (!r) return;
    free(r->output);
    memset(r, 0, sizeof(*r));
}

typedef struct { nodus_evm_call_res_t *r; int estimate; } evm_call_out_t;

static int evm_dec_call(const uint8_t *raw, size_t rl, void *o) {
    evm_call_out_t *co = (evm_call_out_t *)o;
    nodus_evm_call_res_t *r = co->r;
    cbor_decoder_t d;
    v3d_keys_t ks;
    cbor_item_t k;
    uint64_t v;
    unsigned have = 0;
    memset(&ks, 0, sizeof(ks));
    long n = evm_open(&d, raw, rl);
    if (n < 0) return -1;
    for (long i = 0; i < n; i++) {
        if (v3d_key(&d, &ks, &k) != 0) goto bad;
        if (KEY_EQ(k, "s")) {
            if (v3d_u64(&d, 1, &v) != 0) goto bad;
            r->success = (int)v;
            have |= 1u;
        } else if (KEY_EQ(k, "o")) {
            if (evm_bvar(&d, &r->output, &r->output_len) != 0) goto bad;
            have |= 2u;
        } else if (KEY_EQ(k, "gu")) {
            if (v3d_u64(&d, UINT64_MAX, &r->gas_used) != 0) goto bad;
            have |= 4u;
        } else if (KEY_EQ(k, "h")) {
            if (v3d_u64(&d, UINT64_MAX, &r->height) != 0) goto bad;
            have |= 8u;
        } else if (co->estimate && KEY_EQ(k, "ge")) {
            if (v3d_u64(&d, UINT64_MAX, &r->gas_limit) != 0) goto bad;
            have |= 16u;
        } else if (co->estimate && KEY_EQ(k, "ue")) {
            if (v3d_u64(&d, UINT64_MAX, &r->units) != 0) goto bad;
            have |= 32u;
        } else if (co->estimate && KEY_EQ(k, "fe")) {
            if (v3d_u64(&d, UINT64_MAX, &r->fee) != 0) goto bad;
            have |= 64u;
        } else if (v3d_skip(&d, 0) != 0) {
            goto bad;
        }
    }
    if (have == (co->estimate ? 127u : 15u) && !d.error) return 0;
bad:
    nodus_evm_call_res_free(r);
    return -1;
}

static int evm_call_common(nodus_client_t *client,
                           const nodus_evm_call_req_t *q,
                           nodus_evm_call_res_t *out, int estimate) {
    if (!q || !out || !q->from || (q->data_len && !q->data) ||
        q->data_len > SIZE_MAX - 512)
        return -1;
    memset(out, 0, sizeof(*out));
    const size_t cap = q->data_len + 256;
    uint8_t *ab = malloc(cap);
    if (!ab) return -1;
    cbor_encoder_t a;
    cbor_encoder_init(&a, ab, cap);
    size_t n = 2;
    cbor_encode_cstr(&a, "f"); cbor_encode_bstr(&a, q->from, 32);
    if (q->to)    { cbor_encode_cstr(&a, "t"); cbor_encode_bstr(&a, q->to, 32); n++; }
    if (q->value) { cbor_encode_cstr(&a, "v"); cbor_encode_bstr(&a, q->value, 32); n++; }
    cbor_encode_cstr(&a, "d"); cbor_encode_bstr(&a, q->data, q->data_len);
    if (q->gas)   { cbor_encode_cstr(&a, "g"); cbor_encode_uint(&a, q->gas); n++; }
    evm_call_out_t o = { out, estimate };
    int rc = evm_typed(client, estimate ? "evm_estimate" : "evm_call", &a, n,
                       evm_dec_call, &o);
    free(ab);
    return rc;
}

int nodus_client_evm_call(nodus_client_t *client,
                          const nodus_evm_call_req_t *req,
                          nodus_evm_call_res_t *out) {
    return evm_call_common(client, req, out, 0);
}

int nodus_client_evm_estimate(nodus_client_t *client,
                              const nodus_evm_call_req_t *req,
                              nodus_evm_call_res_t *out) {
    return evm_call_common(client, req, out, 1);
}

static void evm_logs_array_free(nodus_evm_log_t *l, size_t n) {
    if (!l) return;
    for (size_t i = 0; i < n; i++) free(l[i].data);
    free(l);
}

/* One log map: {a, t, d} (+ {h, x, li, i} when `full`). */
static int evm_dec_log(cbor_decoder_t *d, nodus_evm_log_t *l, int full) {
    cbor_item_t m, k, arr;
    v3d_keys_t ks;
    uint64_t v;
    unsigned have = 0;
    memset(&ks, 0, sizeof(ks));
    if (v3d_next(d, &m) != 0 || m.type != CBOR_ITEM_MAP ||
        m.count > V3D_MAX_KEYS)
        return -1;
    for (size_t i = 0; i < m.count; i++) {
        if (v3d_key(d, &ks, &k) != 0) return -1;
        if (KEY_EQ(k, "a")) {
            if (evm_b32(d, l->addr) != 0) return -1;
            have |= 1u;
        } else if (KEY_EQ(k, "t")) {
            if (v3d_next(d, &arr) != 0 || arr.type != CBOR_ITEM_ARRAY ||
                arr.count > 4)
                return -1;
            l->n_topics = (uint8_t)arr.count;
            for (size_t t = 0; t < arr.count; t++)
                if (evm_b32(d, l->topics[t]) != 0) return -1;
            have |= 2u;
        } else if (KEY_EQ(k, "d")) {
            if (evm_bvar(d, &l->data, &l->data_len) != 0) return -1;
            have |= 4u;
        } else if (full && KEY_EQ(k, "h")) {
            if (v3d_u64(d, UINT64_MAX, &l->height) != 0) return -1;
            have |= 8u;
        } else if (full && KEY_EQ(k, "x")) {
            if (v3d_u64(d, UINT32_MAX, &v) != 0) return -1;
            l->item = (uint32_t)v;
            have |= 16u;
        } else if (full && KEY_EQ(k, "li")) {
            if (v3d_u64(d, UINT32_MAX, &v) != 0) return -1;
            l->log_index = (uint32_t)v;
            have |= 32u;
        } else if (full && KEY_EQ(k, "i")) {
            if (v3d_b64(d, l->intent_id) != 0) return -1;
            have |= 64u;
        } else if (v3d_skip(d, 0) != 0) {
            return -1;
        }
    }
    return have == (full ? 127u : 7u) ? 0 : -1;
}

void nodus_evm_receipt_free(nodus_evm_receipt_t *r) {
    if (!r) return;
    free(r->output);
    evm_logs_array_free(r->logs, r->n_logs);
    free(r->tickets);
    memset(r, 0, sizeof(*r));
}

/* The §7 canonical receipt bytes re-encoded from a decoded receipt, and
 * their SHA3-512 compared with "dg" (rpc.js receiptDigest, the same
 * check): proves the fields and the digest agree. @return 0 / -1. */
static int evm_rcpt_digest_ok(const nodus_evm_receipt_t *r) {
    static const uint8_t tag[16] = {
        'N', 'D', 'S', '.', 'E', 'V', 'M', 'R', 'C', 'P', 'T', '.', 'v', '1',
        0, 0
    };
    static const uint8_t zero32[32] = { 0 };
    size_t n = 16 + 1 + 1 + 8 + 32 + 4 + r->output_len + 4 + 32 + 2 +
               r->n_tickets * 64;
    for (size_t i = 0; i < r->n_logs; i++)
        n += 32 + 1 + (size_t)r->logs[i].n_topics * 32 + 4 +
             r->logs[i].data_len;
    if (r->output_len > UINT32_MAX || r->n_logs > UINT32_MAX ||
        r->n_tickets > 0xFFFF)
        return -1;
    uint8_t *b = malloc(n);
    if (!b) return -1;
    size_t o = 0;
    memcpy(b + o, tag, 16); o += 16;
    b[o++] = r->status;
    b[o++] = r->op;
    for (int i = 7; i >= 0; i--) b[o++] = (uint8_t)(r->gas_used >> (8 * i));
    memcpy(b + o, r->has_created ? r->created : zero32, 32); o += 32;
    for (int i = 3; i >= 0; i--)
        b[o++] = (uint8_t)((uint32_t)r->output_len >> (8 * i));
    if (r->output_len) memcpy(b + o, r->output, r->output_len);
    o += r->output_len;
    for (int i = 3; i >= 0; i--)
        b[o++] = (uint8_t)((uint32_t)r->n_logs >> (8 * i));
    for (size_t l = 0; l < r->n_logs; l++) {
        const nodus_evm_log_t *g = &r->logs[l];
        memcpy(b + o, g->addr, 32); o += 32;
        b[o++] = g->n_topics;
        for (uint8_t t = 0; t < g->n_topics; t++) {
            memcpy(b + o, g->topics[t], 32);
            o += 32;
        }
        for (int i = 3; i >= 0; i--)
            b[o++] = (uint8_t)((uint32_t)g->data_len >> (8 * i));
        if (g->data_len) memcpy(b + o, g->data, g->data_len);
        o += g->data_len;
    }
    memcpy(b + o, r->wei_destroyed, 32); o += 32;
    b[o++] = (uint8_t)(r->n_tickets >> 8);
    b[o++] = (uint8_t)r->n_tickets;
    for (size_t t = 0; t < r->n_tickets; t++) {
        memcpy(b + o, r->tickets[t], 64);
        o += 64;
    }
    uint8_t d[64];
    int ok = o == n && qgp_sha3_512(b, n, d) == 0 &&
             memcmp(d, r->digest, 64) == 0;
    free(b);
    return ok ? 0 : -1;
}

static int evm_dec_receipt(const uint8_t *raw, size_t rl, void *o) {
    nodus_evm_receipt_t *r = (nodus_evm_receipt_t *)o;
    cbor_decoder_t d;
    v3d_keys_t ks;
    cbor_item_t k, arr;
    uint64_t v;
    unsigned have = 0;
    memset(&ks, 0, sizeof(ks));
    long n = evm_open(&d, raw, rl);
    if (n < 0) return -1;
    if (n == 0) {                        /* {}: no receipt on this node */
        r->found = false;
        return d.error ? -1 : 0;
    }
    for (long i = 0; i < n; i++) {
        if (v3d_key(&d, &ks, &k) != 0) goto bad;
        if (KEY_EQ(k, "h")) {
            if (v3d_u64(&d, UINT64_MAX, &r->height) != 0) goto bad;
            have |= 1u;
        } else if (KEY_EQ(k, "x")) {
            if (v3d_u64(&d, UINT32_MAX, &v) != 0) goto bad;
            r->item = (uint32_t)v;
            have |= 2u;
        } else if (KEY_EQ(k, "s")) {
            if (v3d_u64(&d, 1, &v) != 0) goto bad;
            r->status = (uint8_t)v;
            have |= 4u;
        } else if (KEY_EQ(k, "op")) {
            if (v3d_u64(&d, 5, &v) != 0 || v == 0) goto bad;
            r->op = (uint8_t)v;
            have |= 8u;
        } else if (KEY_EQ(k, "gu")) {
            if (v3d_u64(&d, UINT64_MAX, &r->gas_used) != 0) goto bad;
            have |= 16u;
        } else if (KEY_EQ(k, "cr")) {
            if (evm_b32(&d, r->created) != 0) goto bad;
            r->has_created = true;
        } else if (KEY_EQ(k, "o")) {
            if (evm_bvar(&d, &r->output, &r->output_len) != 0) goto bad;
            have |= 32u;
        } else if (KEY_EQ(k, "logs")) {
            if (v3d_next(&d, &arr) != 0 || arr.type != CBOR_ITEM_ARRAY)
                goto bad;
            if (arr.count) {
                r->logs = calloc(arr.count, sizeof(*r->logs));
                if (!r->logs) goto bad;
            }
            for (size_t l = 0; l < arr.count; l++) {
                r->n_logs = l + 1;
                if (evm_dec_log(&d, &r->logs[l], 0) != 0) goto bad;
            }
            have |= 64u;
        } else if (KEY_EQ(k, "wd")) {
            if (evm_b32(&d, r->wei_destroyed) != 0) goto bad;
            have |= 128u;
        } else if (KEY_EQ(k, "tk")) {
            if (v3d_next(&d, &arr) != 0 || arr.type != CBOR_ITEM_ARRAY ||
                arr.count > 0xFFFF)
                goto bad;
            if (arr.count) {
                r->tickets = calloc(arr.count, 64);
                if (!r->tickets) goto bad;
            }
            for (size_t t = 0; t < arr.count; t++) {
                r->n_tickets = t + 1;
                if (v3d_b64(&d, r->tickets[t]) != 0) goto bad;
            }
            have |= 256u;
        } else if (KEY_EQ(k, "dg")) {
            if (v3d_b64(&d, r->digest) != 0) goto bad;
            have |= 512u;
        } else if (v3d_skip(&d, 0) != 0) {
            goto bad;
        }
    }
    /* "cr" only on a successful CREATE (rpc.js parseReceipt, the same) */
    if (have != 1023u || d.error ||
        (r->has_created && !(r->status == 1 && r->op == 2)))
        goto bad;
    r->found = true;
    if (evm_rcpt_digest_ok(r) != 0) goto bad;
    return 0;
bad:
    nodus_evm_receipt_free(r);
    return -1;
}

int nodus_client_evm_receipt(nodus_client_t *client,
                             const uint8_t intent_id[64],
                             nodus_evm_receipt_t *out) {
    if (!intent_id || !out) return -1;
    memset(out, 0, sizeof(*out));
    uint8_t ab[96];
    cbor_encoder_t a;
    cbor_encoder_init(&a, ab, sizeof(ab));
    cbor_encode_cstr(&a, "i"); cbor_encode_bstr(&a, intent_id, 64);
    return evm_typed(client, "evm_receipt", &a, 1, evm_dec_receipt, out);
}

void nodus_evm_logs_free(nodus_evm_logs_res_t *r) {
    if (!r) return;
    evm_logs_array_free(r->logs, r->n);
    memset(r, 0, sizeof(*r));
}

static int evm_dec_logs(const uint8_t *raw, size_t rl, void *o) {
    nodus_evm_logs_res_t *r = (nodus_evm_logs_res_t *)o;
    cbor_decoder_t d;
    v3d_keys_t ks;
    cbor_item_t k, arr;
    unsigned have = 0;
    memset(&ks, 0, sizeof(ks));
    long n = evm_open(&d, raw, rl);
    if (n < 0) return -1;
    for (long i = 0; i < n; i++) {
        if (v3d_key(&d, &ks, &k) != 0) goto bad;
        if (KEY_EQ(k, "logs")) {
            if (v3d_next(&d, &arr) != 0 || arr.type != CBOR_ITEM_ARRAY ||
                arr.count > NODUS_EVM_LOGS_MAX_LIMIT)
                goto bad;
            if (arr.count) {
                r->logs = calloc(arr.count, sizeof(*r->logs));
                if (!r->logs) goto bad;
            }
            for (size_t l = 0; l < arr.count; l++) {
                r->n = l + 1;
                if (evm_dec_log(&d, &r->logs[l], 1) != 0) goto bad;
            }
            have |= 1u;
        } else if (KEY_EQ(k, "more")) {
            cbor_item_t b;
            if (v3d_next(&d, &b) != 0 || b.type != CBOR_ITEM_BOOL) goto bad;
            r->more = b.bool_val;
            have |= 2u;
        } else if (KEY_EQ(k, "c")) {
            /* the cursor: exactly [h, x, li] */
            uint64_t *slot[3] = { &r->cursor.height, &r->cursor.item,
                                  &r->cursor.log_index };
            if (v3d_next(&d, &arr) != 0 || arr.type != CBOR_ITEM_ARRAY ||
                arr.count != 3)
                goto bad;
            if (v3d_u64(&d, UINT64_MAX, slot[0]) != 0 ||
                v3d_u64(&d, NODUS_EVM_LOGS_CURSOR_POS_MAX, slot[1]) != 0 ||
                v3d_u64(&d, NODUS_EVM_LOGS_CURSOR_POS_MAX, slot[2]) != 0)
                goto bad;
            r->has_cursor = true;
            have |= 4u;
        } else if (v3d_skip(&d, 0) != 0) {
            goto bad;
        }
    }
    /* "c" exactly when more */
    if ((have & 3u) == 3u && r->has_cursor == r->more && !d.error) return 0;
bad:
    nodus_evm_logs_free(r);
    return -1;
}

/* (h, x, li) order: <0 / 0 / >0. */
static int evm_log_pos_cmp(uint64_t ah, uint64_t ax, uint64_t al,
                           uint64_t bh, uint64_t bx, uint64_t bl) {
    if (ah != bh) return ah < bh ? -1 : 1;
    if (ax != bx) return ax < bx ? -1 : 1;
    if (al != bl) return al < bl ? -1 : 1;
    return 0;
}

/* The page against its request (nodus.h nodus_client_evm_logs: the
 * paging invariants). @return 0 / -1. */
static int evm_logs_page_check(const nodus_evm_logs_req_t *q,
                               const nodus_evm_logs_res_t *r) {
    uint64_t sh = q->cursor ? q->cursor->height : q->from_height;
    uint64_t sx = q->cursor ? q->cursor->item : 0;
    uint64_t sl = q->cursor ? q->cursor->log_index : 0;
    if (r->n > q->limit) return -1;
    for (size_t i = 0; i < r->n; i++) {
        const nodus_evm_log_t *g = &r->logs[i];
        if (g->height < q->from_height || g->height > q->to_height) return -1;
        if (evm_log_pos_cmp(g->height, g->item, g->log_index,
                            sh, sx, sl) < 0)
            return -1;
        if (i > 0) {
            const nodus_evm_log_t *p = &r->logs[i - 1];
            if (evm_log_pos_cmp(p->height, p->item, p->log_index,
                                g->height, g->item, g->log_index) >= 0)
                return -1;
        }
    }
    if (r->has_cursor) {
        const nodus_evm_logs_cursor_t *c = &r->cursor;
        if (c->height < q->from_height || c->height > q->to_height)
            return -1;
        /* never behind the start; past every returned log */
        if (evm_log_pos_cmp(c->height, c->item, c->log_index,
                            sh, sx, sl) < 0)
            return -1;
        if (r->n > 0) {
            const nodus_evm_log_t *g = &r->logs[r->n - 1];
            if (evm_log_pos_cmp(g->height, g->item, g->log_index,
                                c->height, c->item, c->log_index) >= 0)
                return -1;
        }
    }
    return 0;
}

int nodus_client_evm_logs(nodus_client_t *client,
                          const nodus_evm_logs_req_t *req,
                          nodus_evm_logs_res_t *out) {
    if (!req || !out || req->to_height < req->from_height ||
        req->to_height - req->from_height >= NODUS_EVM_LOGS_MAX_SPAN ||
        req->limit < 1 || req->limit > NODUS_EVM_LOGS_MAX_LIMIT ||
        (req->cursor &&
         (req->cursor->height < req->from_height ||
          req->cursor->height > req->to_height ||
          req->cursor->item > NODUS_EVM_LOGS_CURSOR_POS_MAX ||
          req->cursor->log_index > NODUS_EVM_LOGS_CURSOR_POS_MAX)))
        return -1;
    memset(out, 0, sizeof(*out));
    uint8_t ab[512];
    cbor_encoder_t a;
    cbor_encoder_init(&a, ab, sizeof(ab));
    size_t n = 3;
    static const char *const tk[4] = { "t0", "t1", "t2", "t3" };
    cbor_encode_cstr(&a, "fh");  cbor_encode_uint(&a, req->from_height);
    cbor_encode_cstr(&a, "th");  cbor_encode_uint(&a, req->to_height);
    cbor_encode_cstr(&a, "lim"); cbor_encode_uint(&a, req->limit);
    if (req->addr) {
        cbor_encode_cstr(&a, "a"); cbor_encode_bstr(&a, req->addr, 32);
        n++;
    }
    for (int t = 0; t < 4; t++)
        if (req->topic[t]) {
            cbor_encode_cstr(&a, tk[t]);
            cbor_encode_bstr(&a, req->topic[t], 32);
            n++;
        }
    if (req->cursor) {
        cbor_encode_cstr(&a, "c");
        cbor_encode_array(&a, 3);
        cbor_encode_uint(&a, req->cursor->height);
        cbor_encode_uint(&a, req->cursor->item);
        cbor_encode_uint(&a, req->cursor->log_index);
        n++;
    }
    int rc = evm_typed(client, "evm_logs", &a, n, evm_dec_logs, out);
    if (rc == 0 && evm_logs_page_check(req, out) != 0) {
        nodus_evm_logs_free(out);
        return NODUS_ERR_PROTOCOL_ERROR;
    }
    return rc;
}

static int evm_dec_ticket(const uint8_t *raw, size_t rl, void *o) {
    nodus_evm_ticket_t *t = (nodus_evm_ticket_t *)o;
    cbor_decoder_t d;
    v3d_keys_t ks;
    cbor_item_t k, b;
    unsigned have = 0;
    memset(&ks, 0, sizeof(ks));
    long n = evm_open(&d, raw, rl);
    if (n < 0) return -1;
    for (long i = 0; i < n; i++) {
        if (v3d_key(&d, &ks, &k) != 0) return -1;
        if (KEY_EQ(k, "p")) {
            if (v3d_next(&d, &b) != 0 || b.type != CBOR_ITEM_BOOL) return -1;
            t->pending = b.bool_val;
            have |= 1u;
        } else if (KEY_EQ(k, "amt")) {
            if (v3d_u64(&d, UINT64_MAX, &t->amount_raw) != 0) return -1;
            have |= 2u;
        } else if (KEY_EQ(k, "dst")) {
            if (v3d_b64(&d, t->dest_fp) != 0) return -1;
            have |= 4u;
        } else if (v3d_skip(&d, 0) != 0) {
            return -1;
        }
    }
    return (have == 7u && !d.error) ? 0 : -1;
}

int nodus_client_evm_ticket(nodus_client_t *client, const uint8_t id[64],
                            nodus_evm_ticket_t *out) {
    if (!id || !out) return -1;
    memset(out, 0, sizeof(*out));
    uint8_t ab[96];
    cbor_encoder_t a;
    cbor_encoder_init(&a, ab, sizeof(ab));
    cbor_encode_cstr(&a, "id"); cbor_encode_bstr(&a, id, 64);
    return evm_typed(client, "evm_ticket", &a, 1, evm_dec_ticket, out);
}

#undef KEY_EQ

/* ── Channel Connection (TCP 4003) Implementation ──────────────── */

#define LOG_TAG_CH  "NODUS_CH_CONN"
#define CH_CONN_BUF_SIZE  (256 * 1024)
#define CH_CONN_CONNECT_TIMEOUT  5000
#define CH_CONN_REQUEST_TIMEOUT  10000

/* ── ch_conn helpers ───────────────────────────────────────────── */

static nodus_ch_pending_t *ch_conn_alloc_pending(nodus_ch_conn_t *ch, uint32_t txn) {
    const int max_retries = 5;
    int backoff_ms = 10;

    for (int attempt = 0; attempt <= max_retries; attempt++) {
        pthread_mutex_lock(&ch->pending_mutex);
        for (int i = 0; i < NODUS_CH_MAX_PENDING; i++) {
            if (!ch->pending[i].in_use) {
                nodus_ch_pending_t *p = &ch->pending[i];
                memset(p, 0, sizeof(*p));
                p->txn = txn;
                p->response = calloc(1, sizeof(nodus_tier2_msg_t));
                if (!p->response) {
                    /* Out of memory: leave the slot free, never publish it. */
                    pthread_mutex_unlock(&ch->pending_mutex);
                    QGP_LOG_ERROR(LOG_TAG_CH, "Pending slot: response allocation failed");
                    return NULL;
                }
                p->in_use = true;
                pthread_mutex_unlock(&ch->pending_mutex);
                return p;
            }
        }
        pthread_mutex_unlock(&ch->pending_mutex);

        if (attempt < max_retries) {
            QGP_LOG_WARN(LOG_TAG_CH, "All %d pending slots busy, retry %d/%d in %dms",
                         NODUS_CH_MAX_PENDING, attempt + 1, max_retries, backoff_ms);
            struct timespec ts = { .tv_sec = 0, .tv_nsec = backoff_ms * 1000000L };
            nanosleep(&ts, NULL);
            backoff_ms *= 2;
        }
    }

    QGP_LOG_ERROR(LOG_TAG_CH, "No pending slots available (max %d)", NODUS_CH_MAX_PENDING);
    return NULL;
}

static void ch_conn_free_pending(nodus_ch_conn_t *ch, nodus_ch_pending_t *p) {
    if (!p) return;
    pthread_mutex_lock(&ch->pending_mutex);
    if (p->response) {
        nodus_t2_msg_free((nodus_tier2_msg_t *)p->response);
        free(p->response);
        p->response = NULL;
    }
    p->in_use = false;
    pthread_mutex_unlock(&ch->pending_mutex);
}

/* Every write of ch->conn goes through here; ch_conn_send reads it only under
 * send_mutex, so a sender cannot hold a pointer that the teardown
 * (ch_conn_on_disconnect, reconnect failure, close) cleared and the transport
 * freed (same defect as client_set_conn, BUGS.md C-02). Callers hold no
 * send_mutex: the transport never runs on_disconnect from inside a send. */
static void ch_conn_set_conn(nodus_ch_conn_t *ch, nodus_tcp_conn_t *conn) {
    pthread_mutex_lock(&ch->send_mutex);
    ch->conn = conn;
    pthread_mutex_unlock(&ch->send_mutex);
}

static int ch_conn_send(nodus_ch_conn_t *ch, const uint8_t *payload, size_t len) {
    pthread_mutex_lock(&ch->send_mutex);
    nodus_tcp_conn_t *conn = (nodus_tcp_conn_t *)ch->conn;
    int rc = conn ? nodus_tcp_send(conn, payload, len) : -1;
    pthread_mutex_unlock(&ch->send_mutex);
    return rc;
}

static bool ch_conn_wait_response(nodus_ch_conn_t *ch, nodus_ch_pending_t *req, int timeout_ms) {
    /* Monotonic deadline, not a count of loop turns (see wait_response). */
    uint64_t start = now_ms();

    while (!atomic_load(&req->ready) && !deadline_passed(start, timeout_ms)) {
        if (!ch->conn)
            return false;

        if (atomic_load(&ch->read_thread_running) &&
            !pthread_equal(pthread_self(), ch->read_thread)) {
            /* Read thread handles TCP — just wait for ready flag */
            sleep_ms(10);
        } else {
            /* We ARE the read thread (auth path), or no thread — poll directly */
            nodus_tcp_t *tcp = (nodus_tcp_t *)ch->tcp;
            if (tcp) nodus_tcp_poll(tcp, 50);
            else sleep_ms(10);
        }
    }
    return atomic_load(&req->ready);
}

/* ── ch_conn TCP callbacks ─────────────────────────────────────── */

static void ch_conn_on_frame(nodus_tcp_conn_t *conn, const uint8_t *payload,
                              size_t len, void *ctx) {
    (void)conn;
    nodus_ch_conn_t *ch = (nodus_ch_conn_t *)ctx;

    nodus_tier2_msg_t tmp;
    memset(&tmp, 0, sizeof(tmp));
    if (envelope_strict(payload, len) != 0) {      /* as client_on_frame */
        QGP_LOG_WARN(LOG_TAG_CH, "frame with a malformed envelope dropped (%zu bytes)", len);
        return;
    }
    if (nodus_t2_decode(payload, len, &tmp) != 0) {
        nodus_t2_msg_free(&tmp);   /* no-op: the decoder freed it already */
        return;
    }

    /* Push notification: channel post notify */
    if (strcmp(tmp.method, "ch_ntf") == 0) {
        if (ch->on_ch_post) {
            nodus_channel_post_t post;
            memset(&post, 0, sizeof(post));
            memcpy(post.channel_uuid, tmp.channel_uuid, NODUS_UUID_BYTES);
            memcpy(post.post_uuid, tmp.post_uuid_ch, NODUS_UUID_BYTES);
            post.author_fp = tmp.fp;
            post.timestamp = tmp.ch_timestamp;
            post.received_at = tmp.ch_received_at;
            post.signature = tmp.sig;
            post.body = (char *)tmp.data;
            post.body_len = tmp.data_len;
            ch->on_ch_post(tmp.channel_uuid, &post, ch->cb_data);
        }
        nodus_t2_msg_free(&tmp);
        return;
    }

    /* Push notification: ring changed — client should reconnect */
    if (strcmp(tmp.method, "ch_ring") == 0) {
        if (ch->on_ring_changed) {
            ch->on_ring_changed(tmp.channel_uuid, tmp.ring_version, ch->ring_changed_data);
        }
        nodus_t2_msg_free(&tmp);
        return;
    }

    /* Find pending slot by txn ID */
    pthread_mutex_lock(&ch->pending_mutex);
    nodus_ch_pending_t *slot = NULL;
    for (int i = 0; i < NODUS_CH_MAX_PENDING; i++) {
        if (ch->pending[i].in_use && ch->pending[i].txn == tmp.txn_id) {
            slot = &ch->pending[i];
            break;
        }
    }
    if (!slot) {
        pthread_mutex_unlock(&ch->pending_mutex);
        QGP_LOG_WARN(LOG_TAG_CH, "Response for unknown txn %u", tmp.txn_id);
        nodus_t2_msg_free(&tmp);
        return;
    }

    /* A second reply for a txn that is already answered (peer retry or
     * hostile server) must not free or overwrite the first one: the waiter
     * may be reading it unlocked. Drop it (same rule as client_on_frame). */
    if (atomic_load(&slot->ready)) {
        pthread_mutex_unlock(&ch->pending_mutex);
        QGP_LOG_WARN(LOG_TAG_CH,
                     "Duplicate response for txn %u dropped (slot already answered)",
                     tmp.txn_id);
        nodus_t2_msg_free(&tmp);
        return;
    }

    /* Move decoded response into slot */
    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)slot->response;
    nodus_t2_msg_free(resp);
    *resp = tmp;
    atomic_store(&slot->ready, true);
    pthread_mutex_unlock(&ch->pending_mutex);
}

static void ch_conn_on_disconnect(nodus_tcp_conn_t *conn, void *ctx) {
    (void)conn;
    nodus_ch_conn_t *ch = (nodus_ch_conn_t *)ctx;
    ch_conn_set_conn(ch, NULL);
    /* If we had subscriptions, enter reconnecting state to auto-recover */
    if (ch->ch_sub_count > 0 && !atomic_load(&ch->read_thread_stop)) {
        ch->backoff_ms = 2000;  /* Initial 2s backoff */
        ch->reconnect_at = now_ms() + ch->backoff_ms;
        ch->state = NODUS_CH_RECONNECTING;
        QGP_LOG_WARN(LOG_TAG_CH, "Disconnected from %s:%d — will reconnect in %ums",
                     ch->host, ch->port, ch->backoff_ms);
    } else {
        ch->state = NODUS_CH_DISCONNECTED;
        QGP_LOG_WARN(LOG_TAG_CH, "Disconnected from %s:%d", ch->host, ch->port);
    }
}

static void ch_conn_on_connect(nodus_tcp_conn_t *conn, void *ctx) {
    (void)conn; (void)ctx;
}

/* Forward declaration for reconnect */
static int ch_conn_do_auth(nodus_ch_conn_t *ch);

/* ── ch_conn reconnect ─────────────────────────────────────────── */

#define CH_CONN_RECONNECT_MIN_MS  2000
#define CH_CONN_RECONNECT_MAX_MS  30000

/**
 * Re-subscribe all tracked channel subscriptions after reconnect.
 * Fire-and-forget (same pattern as main client's resubscribe_all).
 */
static int ch_conn_resubscribe_all(nodus_ch_conn_t *ch) {
    if (ch->ch_sub_count == 0) return 0;

    uint8_t *buf = malloc(CH_CONN_BUF_SIZE);
    if (!buf) return -1;

    for (int i = 0; i < ch->ch_sub_count; i++) {
        size_t len = 0;
        uint32_t txn = atomic_fetch_add(&ch->next_txn, 1);
        nodus_t2_ch_subscribe(txn, ch->token, ch->ch_subs[i],
                               buf, CH_CONN_BUF_SIZE, &len);
        ch_conn_send(ch, buf, len);
    }

    QGP_LOG_INFO(LOG_TAG_CH, "Re-subscribed %d channel(s) after reconnect",
                 ch->ch_sub_count);
    free(buf);
    return 0;
}

/**
 * Attempt to reconnect a channel connection.
 * Called from read thread when in RECONNECTING state.
 * @return 0 on success, -1 on failure (will retry with backoff)
 */
static int ch_conn_try_reconnect(nodus_ch_conn_t *ch) {
    if (ch->state != NODUS_CH_RECONNECTING) return -1;
    if (now_ms() < ch->reconnect_at) return -1;

    nodus_tcp_t *tcp = (nodus_tcp_t *)ch->tcp;
    if (!tcp) return -1;

    QGP_LOG_INFO(LOG_TAG_CH, "Reconnecting to %s:%d ...", ch->host, ch->port);
    ch->state = NODUS_CH_CONNECTING;

    nodus_tcp_conn_t *conn = nodus_tcp_connect(tcp, ch->host, ch->port);
    if (!conn) {
        QGP_LOG_WARN(LOG_TAG_CH, "Reconnect TCP failed to %s:%d", ch->host, ch->port);
        goto fail;
    }
    ch_conn_set_conn(ch, conn);

    /* Wait for TCP connection */
    uint64_t start = now_ms();
    while (ch->conn && conn->state == NODUS_CONN_CONNECTING &&
           !deadline_passed(start, CH_CONN_CONNECT_TIMEOUT)) {
        nodus_tcp_poll(tcp, 50);
        conn = (nodus_tcp_conn_t *)ch->conn;
        if (!conn) break;
    }

    if (!ch->conn || conn == NULL || conn->state != NODUS_CONN_CONNECTED) {
        QGP_LOG_WARN(LOG_TAG_CH, "Reconnect handshake failed to %s:%d", ch->host, ch->port);
        if (ch->conn) {
            nodus_tcp_disconnect(tcp, (nodus_tcp_conn_t *)ch->conn);
            ch_conn_set_conn(ch, NULL);
        }
        goto fail;
    }

    /* Authenticate */
    ch->state = NODUS_CH_AUTHENTICATING;
    if (ch_conn_do_auth(ch) != 0) {
        QGP_LOG_WARN(LOG_TAG_CH, "Reconnect auth failed to %s:%d", ch->host, ch->port);
        if (ch->conn) {
            nodus_tcp_disconnect(tcp, (nodus_tcp_conn_t *)ch->conn);
            ch_conn_set_conn(ch, NULL);
        }
        goto fail;
    }

    ch->state = NODUS_CH_READY;
    ch->backoff_ms = CH_CONN_RECONNECT_MIN_MS;

    /* Re-subscribe all tracked channels */
    ch_conn_resubscribe_all(ch);

    QGP_LOG_INFO(LOG_TAG_CH, "Reconnected to %s:%d successfully", ch->host, ch->port);
    return 0;

fail:
    /* Exponential backoff */
    ch->backoff_ms *= 2;
    if (ch->backoff_ms > CH_CONN_RECONNECT_MAX_MS)
        ch->backoff_ms = CH_CONN_RECONNECT_MAX_MS;
    ch->reconnect_at = now_ms() + ch->backoff_ms;
    ch->state = NODUS_CH_RECONNECTING;
    QGP_LOG_INFO(LOG_TAG_CH, "Reconnect failed — retry in %ums", ch->backoff_ms);
    return -1;
}

/* ── ch_conn read thread ───────────────────────────────────────── */

static void *ch_conn_read_thread_fn(void *arg) {
    nodus_ch_conn_t *ch = (nodus_ch_conn_t *)arg;
    QGP_LOG_INFO(LOG_TAG_CH, "Read thread started for %s:%d", ch->host, ch->port);

    while (!atomic_load(&ch->read_thread_stop)) {
        /* Handle reconnect attempts */
        if (ch->state == NODUS_CH_RECONNECTING) {
            ch_conn_try_reconnect(ch);
            if (ch->state != NODUS_CH_READY) {
                sleep_ms(200);
                continue;
            }
        }

        if (ch->state == NODUS_CH_DISCONNECTED) {
            sleep_ms(200);
            continue;
        }

        if (!ch->conn || !ch->tcp) {
            sleep_ms(100);
            continue;
        }

        nodus_tcp_t *tcp = (nodus_tcp_t *)ch->tcp;
        int rc = nodus_tcp_poll(tcp, 100);

        if (rc < 0 && atomic_load(&ch->read_thread_stop))
            break;
    }

    QGP_LOG_INFO(LOG_TAG_CH, "Read thread stopped for %s:%d", ch->host, ch->port);
    return NULL;
}

static void ch_conn_start_read_thread(nodus_ch_conn_t *ch) {
    if (atomic_load(&ch->read_thread_running)) return;
    atomic_store(&ch->read_thread_stop, false);
    if (pthread_create(&ch->read_thread, NULL, ch_conn_read_thread_fn, ch) == 0) {
        atomic_store(&ch->read_thread_running, true);
        QGP_LOG_INFO(LOG_TAG_CH, "Read thread launched for %s:%d", ch->host, ch->port);
    } else {
        QGP_LOG_ERROR(LOG_TAG_CH, "Failed to create read thread");
    }
}

static void ch_conn_stop_read_thread(nodus_ch_conn_t *ch) {
    if (!atomic_load(&ch->read_thread_running)) return;
    atomic_store(&ch->read_thread_stop, true);
    pthread_join(ch->read_thread, NULL);
    atomic_store(&ch->read_thread_running, false);
    QGP_LOG_INFO(LOG_TAG_CH, "Read thread joined for %s:%d", ch->host, ch->port);
}

/* ── ch_conn auth ──────────────────────────────────────────────── */

static int ch_conn_do_auth(nodus_ch_conn_t *ch) {
    uint8_t *buf = malloc(CH_CONN_BUF_SIZE);
    if (!buf) return -1;

    /* Step 1: HELLO */
    size_t len = 0;
    uint32_t txn = atomic_fetch_add(&ch->next_txn, 1);
    nodus_ch_pending_t *req = ch_conn_alloc_pending(ch, txn);
    if (!req) { free(buf); return -1; }

    nodus_t2_hello(txn, &ch->identity.pk, &ch->identity.node_id,
                    buf, CH_CONN_BUF_SIZE, &len);
    if (ch_conn_send(ch, buf, len) != 0) {
        QGP_LOG_ERROR(LOG_TAG_CH, "Auth: HELLO send failed");
        ch_conn_free_pending(ch, req);
        free(buf);
        return -1;
    }

    if (!ch_conn_wait_response(ch, req, CH_CONN_CONNECT_TIMEOUT)) {
        QGP_LOG_ERROR(LOG_TAG_CH, "Auth: no response to HELLO");
        ch_conn_free_pending(ch, req);
        free(buf);
        return -1;
    }

    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    if (strcmp(resp->method, "challenge") != 0) {
        QGP_LOG_ERROR(LOG_TAG_CH, "Auth: expected 'challenge', got '%s'", resp->method);
        ch_conn_free_pending(ch, req);
        free(buf);
        return -1;
    }

    /* Step 2: sign the nonce and send AUTH (the channel client is always
     * the outbound side). Purpose AUTH_CHALLENGE (0x01) is not in the
     * strict set (nodus_sign_purpose_is_strict), so nodus_sign_tagged
     * signs the raw nonce WITHOUT the NDS1 domain tag. */
    nodus_sig_t sig;
    nodus_sign_auth_challenge(&sig, resp->nonce, &ch->identity.sk);
    ch_conn_free_pending(ch, req);

    len = 0;
    txn = atomic_fetch_add(&ch->next_txn, 1);
    req = ch_conn_alloc_pending(ch, txn);
    if (!req) { free(buf); return -1; }

    nodus_t2_auth(txn, &sig, buf, CH_CONN_BUF_SIZE, &len);
    if (ch_conn_send(ch, buf, len) != 0) {
        QGP_LOG_ERROR(LOG_TAG_CH, "Auth: AUTH send failed");
        ch_conn_free_pending(ch, req);
        free(buf);
        return -1;
    }

    if (!ch_conn_wait_response(ch, req, CH_CONN_CONNECT_TIMEOUT)) {
        QGP_LOG_ERROR(LOG_TAG_CH, "Auth: no response to AUTH");
        ch_conn_free_pending(ch, req);
        free(buf);
        return -1;
    }

    resp = (nodus_tier2_msg_t *)req->response;
    if (strcmp(resp->method, "auth_ok") != 0) {
        QGP_LOG_ERROR(LOG_TAG_CH, "Auth: expected 'auth_ok', got '%s'", resp->method);
        ch_conn_free_pending(ch, req);
        free(buf);
        return -1;
    }

    QGP_LOG_INFO(LOG_TAG_CH, "Auth: success on %s:%d", ch->host, ch->port);
    memcpy(ch->token, resp->token, NODUS_SESSION_TOKEN_LEN);

    ch_conn_free_pending(ch, req);
    free(buf);
    return 0;
}

/* ── Public API: Channel Connection ────────────────────────────── */

int nodus_channel_init(nodus_ch_conn_t *ch,
                       const char *host, uint16_t port,
                       const nodus_identity_t *identity,
                       nodus_on_ch_post_fn on_post, void *cb_data) {
    if (!ch || !host || !identity) return -1;

    memset(ch, 0, sizeof(*ch));
    strncpy(ch->host, host, sizeof(ch->host) - 1);
    ch->port = port;
    ch->state = NODUS_CH_DISCONNECTED;
    ch->identity = *identity;
    ch->on_ch_post = on_post;
    ch->cb_data = cb_data;
    ch->on_ring_changed = NULL;
    ch->ring_changed_data = NULL;
    atomic_store(&ch->next_txn, 1);

    pthread_mutex_init(&ch->pending_mutex, NULL);
    pthread_mutex_init(&ch->send_mutex, NULL);
    pthread_mutex_init(&ch->wbuf_mutex, NULL);
    atomic_store(&ch->read_thread_running, false);
    atomic_store(&ch->read_thread_stop, false);

    /* Initialize TCP transport */
    nodus_tcp_t *tcp = calloc(1, sizeof(nodus_tcp_t));
    if (!tcp) {
        pthread_mutex_destroy(&ch->pending_mutex);
        pthread_mutex_destroy(&ch->send_mutex);
        pthread_mutex_destroy(&ch->wbuf_mutex);
        nodus_identity_clear(&ch->identity);   /* secret keys copied above */
        return -1;
    }
    /* C-14: same as nodus_client_init — a failed transport open is an
     * init failure, not a usable channel. */
    if (nodus_tcp_init(tcp, -1) != 0) {
        QGP_LOG_ERROR(LOG_TAG_CH, "%s", "init: the transport could not be opened");
        free(tcp);
        pthread_mutex_destroy(&ch->pending_mutex);
        pthread_mutex_destroy(&ch->send_mutex);
        pthread_mutex_destroy(&ch->wbuf_mutex);
        nodus_identity_clear(&ch->identity);   /* secret keys copied above */
        return -1;
    }
    tcp->on_frame = ch_conn_on_frame;
    tcp->on_disconnect = ch_conn_on_disconnect;
    tcp->on_connect = ch_conn_on_connect;
    tcp->cb_ctx = ch;
    /* Same two-thread shape as nodus_client_t: see nodus_client_init. */
    nodus_tcp_set_write_lock(tcp, client_wbuf_lock, &ch->wbuf_mutex);
    ch->tcp = tcp;

    return 0;
}

int nodus_channel_connect(nodus_ch_conn_t *ch) {
    if (!ch || !ch->tcp) return -1;

    nodus_tcp_t *tcp = (nodus_tcp_t *)ch->tcp;

    QGP_LOG_INFO(LOG_TAG_CH, "Connecting to %s:%d ...", ch->host, ch->port);
    ch->state = NODUS_CH_CONNECTING;

    nodus_tcp_conn_t *conn = nodus_tcp_connect(tcp, ch->host, ch->port);
    if (!conn) {
        QGP_LOG_ERROR(LOG_TAG_CH, "TCP connect failed to %s:%d", ch->host, ch->port);
        ch->state = NODUS_CH_DISCONNECTED;
        return -1;
    }
    ch_conn_set_conn(ch, conn);

    /* Wait for TCP connection to establish */
    uint64_t start = now_ms();
    while (ch->conn && conn->state == NODUS_CONN_CONNECTING &&
           !deadline_passed(start, CH_CONN_CONNECT_TIMEOUT)) {
        nodus_tcp_poll(tcp, 50);
        conn = (nodus_tcp_conn_t *)ch->conn;
        if (!conn) break;
    }
    int elapsed = (int)elapsed_since(start);

    if (!ch->conn || conn == NULL || conn->state != NODUS_CONN_CONNECTED) {
        QGP_LOG_ERROR(LOG_TAG_CH, "TCP connect to %s:%d failed after %dms",
                      ch->host, ch->port, elapsed);
        if (ch->conn) {
            nodus_tcp_disconnect(tcp, (nodus_tcp_conn_t *)ch->conn);
            ch_conn_set_conn(ch, NULL);
        }
        ch->state = NODUS_CH_DISCONNECTED;
        return -1;
    }

    QGP_LOG_INFO(LOG_TAG_CH, "TCP connected to %s:%d, authenticating...", ch->host, ch->port);

    /* Authenticate */
    ch->state = NODUS_CH_AUTHENTICATING;
    if (ch_conn_do_auth(ch) != 0) {
        QGP_LOG_ERROR(LOG_TAG_CH, "Auth failed to %s:%d", ch->host, ch->port);
        if (ch->conn) {
            nodus_tcp_disconnect(tcp, (nodus_tcp_conn_t *)ch->conn);
            ch_conn_set_conn(ch, NULL);
        }
        ch->state = NODUS_CH_DISCONNECTED;
        return -1;
    }

    ch->state = NODUS_CH_READY;

    /* Start read thread for push notifications */
    ch_conn_start_read_thread(ch);
    return 0;
}

bool nodus_channel_is_ready(const nodus_ch_conn_t *ch) {
    return ch && ch->state == NODUS_CH_READY;
}

void nodus_channel_close(nodus_ch_conn_t *ch) {
    if (!ch) return;

    /* Stop read thread before tearing down TCP */
    ch_conn_stop_read_thread(ch);

    if (ch->conn && ch->tcp) {
        nodus_tcp_disconnect((nodus_tcp_t *)ch->tcp,
                              (nodus_tcp_conn_t *)ch->conn);
        ch_conn_set_conn(ch, NULL);
    }

    if (ch->tcp) {
        nodus_tcp_close((nodus_tcp_t *)ch->tcp);
        free(ch->tcp);
        ch->tcp = NULL;
    }

    /* Free all pending slots */
    for (int i = 0; i < NODUS_CH_MAX_PENDING; i++) {
        nodus_ch_pending_t *p = &ch->pending[i];
        if (p->in_use) {
            if (p->response) {
                nodus_t2_msg_free((nodus_tier2_msg_t *)p->response);
                free(p->response);
            }
            p->in_use = false;
        }
    }

    pthread_mutex_destroy(&ch->pending_mutex);
    pthread_mutex_destroy(&ch->send_mutex);
    pthread_mutex_destroy(&ch->wbuf_mutex);

    ch->state = NODUS_CH_DISCONNECTED;
    ch->ch_sub_count = 0;

    nodus_identity_clear(&ch->identity);
}

int nodus_ch_conn_create(nodus_ch_conn_t *ch,
                         const uint8_t uuid[NODUS_UUID_BYTES]) {
    if (!nodus_channel_is_ready(ch) || !uuid) return -1;

    uint8_t *buf = malloc(CH_CONN_BUF_SIZE);
    if (!buf) return -1;
    size_t len = 0;
    uint32_t txn = atomic_fetch_add(&ch->next_txn, 1);
    nodus_ch_pending_t *req = ch_conn_alloc_pending(ch, txn);
    if (!req) { free(buf); return -1; }

    nodus_t2_ch_create(txn, ch->token, uuid, false,
                        NULL, NULL, false,
                        buf, CH_CONN_BUF_SIZE, &len);
    if (ch_conn_send(ch, buf, len) != 0) { ch_conn_free_pending(ch, req); free(buf); return -1; }
    free(buf);

    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    if (!ch_conn_wait_response(ch, req, CH_CONN_REQUEST_TIMEOUT)) { ch_conn_free_pending(ch, req); return NODUS_ERR_TIMEOUT; }
    if (resp->type == 'e') { int rc = resp->error_code; ch_conn_free_pending(ch, req); return rc; }
    ch_conn_free_pending(ch, req);
    return 0;
}

int nodus_ch_conn_post(nodus_ch_conn_t *ch,
                       const uint8_t ch_uuid[NODUS_UUID_BYTES],
                       const uint8_t post_uuid[NODUS_UUID_BYTES],
                       const uint8_t *body, size_t body_len,
                       uint64_t timestamp, const nodus_sig_t *sig,
                       uint64_t *received_at_out) {
    if (!nodus_channel_is_ready(ch) || !ch_uuid || !body) return -1;

    uint8_t *buf = malloc(CH_CONN_BUF_SIZE);
    if (!buf) return -1;
    size_t len = 0;
    uint32_t txn = atomic_fetch_add(&ch->next_txn, 1);
    nodus_ch_pending_t *req = ch_conn_alloc_pending(ch, txn);
    if (!req) { free(buf); return -1; }

    nodus_t2_ch_post(txn, ch->token, ch_uuid, post_uuid,
                      body, body_len, timestamp, sig,
                      buf, CH_CONN_BUF_SIZE, &len);
    if (ch_conn_send(ch, buf, len) != 0) { ch_conn_free_pending(ch, req); free(buf); return -1; }
    free(buf);

    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    if (!ch_conn_wait_response(ch, req, CH_CONN_REQUEST_TIMEOUT)) { ch_conn_free_pending(ch, req); return NODUS_ERR_TIMEOUT; }
    if (resp->type == 'e') { int rc = resp->error_code; ch_conn_free_pending(ch, req); return rc; }

    if (received_at_out) *received_at_out = resp->ch_received_at;
    ch_conn_free_pending(ch, req);
    return 0;
}

int nodus_ch_conn_get_posts(nodus_ch_conn_t *ch,
                            const uint8_t uuid[NODUS_UUID_BYTES],
                            uint64_t since_received_at, int max_count,
                            nodus_channel_post_t **posts_out,
                            size_t *count_out) {
    if (!nodus_channel_is_ready(ch) || !uuid || !posts_out || !count_out)
        return -1;
    *posts_out = NULL;
    *count_out = 0;

    uint8_t *buf = malloc(CH_CONN_BUF_SIZE);
    if (!buf) return -1;
    size_t len = 0;
    uint32_t txn = atomic_fetch_add(&ch->next_txn, 1);
    nodus_ch_pending_t *req = ch_conn_alloc_pending(ch, txn);
    if (!req) { free(buf); return -1; }

    nodus_t2_ch_get_posts(txn, ch->token, uuid, since_received_at, max_count,
                           buf, CH_CONN_BUF_SIZE, &len);
    if (ch_conn_send(ch, buf, len) != 0) { ch_conn_free_pending(ch, req); free(buf); return -1; }
    free(buf);

    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    if (!ch_conn_wait_response(ch, req, CH_CONN_REQUEST_TIMEOUT)) { ch_conn_free_pending(ch, req); return NODUS_ERR_TIMEOUT; }
    if (resp->type == 'e') { int rc = resp->error_code; ch_conn_free_pending(ch, req); return rc; }

    if (resp->ch_posts && resp->ch_post_count > 0) {
        *posts_out = resp->ch_posts;
        *count_out = resp->ch_post_count;
        resp->ch_posts = NULL;
        resp->ch_post_count = 0;
    }
    ch_conn_free_pending(ch, req);
    return 0;
}

int nodus_ch_conn_subscribe(nodus_ch_conn_t *ch,
                            const uint8_t uuid[NODUS_UUID_BYTES]) {
    if (!nodus_channel_is_ready(ch) || !uuid) return -1;

    uint8_t *buf = malloc(CH_CONN_BUF_SIZE);
    if (!buf) return -1;
    size_t len = 0;
    uint32_t txn = atomic_fetch_add(&ch->next_txn, 1);
    nodus_ch_pending_t *req = ch_conn_alloc_pending(ch, txn);
    if (!req) { free(buf); return -1; }

    nodus_t2_ch_subscribe(txn, ch->token, uuid,
                           buf, CH_CONN_BUF_SIZE, &len);
    if (ch_conn_send(ch, buf, len) != 0) { ch_conn_free_pending(ch, req); free(buf); return -1; }
    free(buf);

    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    if (!ch_conn_wait_response(ch, req, CH_CONN_REQUEST_TIMEOUT)) { ch_conn_free_pending(ch, req); return NODUS_ERR_TIMEOUT; }
    if (resp->type == 'e') { int rc = resp->error_code; ch_conn_free_pending(ch, req); return rc; }

    /* Track for potential re-subscribe */
    if (ch->ch_sub_count < NODUS_CH_CONN_MAX_SUBS) {
        bool found = false;
        for (int i = 0; i < ch->ch_sub_count; i++) {
            if (memcmp(ch->ch_subs[i], uuid, NODUS_UUID_BYTES) == 0) {
                found = true;
                break;
            }
        }
        if (!found) {
            memcpy(ch->ch_subs[ch->ch_sub_count], uuid, NODUS_UUID_BYTES);
            ch->ch_sub_count++;
        }
    }
    ch_conn_free_pending(ch, req);
    return 0;
}

int nodus_ch_conn_unsubscribe(nodus_ch_conn_t *ch,
                              const uint8_t uuid[NODUS_UUID_BYTES]) {
    if (!nodus_channel_is_ready(ch) || !uuid) return -1;

    uint8_t *buf = malloc(CH_CONN_BUF_SIZE);
    if (!buf) return -1;
    size_t len = 0;
    uint32_t txn = atomic_fetch_add(&ch->next_txn, 1);
    nodus_ch_pending_t *req = ch_conn_alloc_pending(ch, txn);
    if (!req) { free(buf); return -1; }

    nodus_t2_ch_unsubscribe(txn, ch->token, uuid,
                              buf, CH_CONN_BUF_SIZE, &len);
    if (ch_conn_send(ch, buf, len) != 0) { ch_conn_free_pending(ch, req); free(buf); return -1; }
    free(buf);

    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    if (!ch_conn_wait_response(ch, req, CH_CONN_REQUEST_TIMEOUT)) { ch_conn_free_pending(ch, req); return NODUS_ERR_TIMEOUT; }
    if (resp->type == 'e') { int rc = resp->error_code; ch_conn_free_pending(ch, req); return rc; }

    /* Remove from tracking */
    for (int i = 0; i < ch->ch_sub_count; i++) {
        if (memcmp(ch->ch_subs[i], uuid, NODUS_UUID_BYTES) == 0) {
            memcpy(ch->ch_subs[i], ch->ch_subs[--ch->ch_sub_count],
                   NODUS_UUID_BYTES);
            break;
        }
    }
    ch_conn_free_pending(ch, req);
    return 0;
}

/* ── Circuit operations (Faz 1) ─────────────────────────────────── */

/* Shared body for plain and keyed circuit open. k_call != NULL enables the
 * per-circuit E2E channel crypto using that externally-agreed 32-byte secret
 * (from call signaling, Faz A) — no in-circuit Kyber handshake; a plain
 * circ_open is sent and every circ_data payload is transparently AES-256-GCM
 * encrypted. k_call == NULL is a plaintext relay (relay sees cleartext). */
static int circuit_open_impl(nodus_client_t *client, const nodus_key_t *peer_fp,
                             const uint8_t *k_call,
                             nodus_circuit_data_cb on_data,
                             nodus_circuit_close_cb on_close,
                             void *user,
                             nodus_circuit_handle_t **out) {
    if (!client || !peer_fp || !out) return -1;
    if (!nodus_client_is_ready(client)) return -1;

    /* Allocate handle */
    uint64_t cid = (uint64_t)atomic_fetch_add(&client->next_client_cid, 1);
    pthread_mutex_lock(&client->circuits_mutex);
    nodus_circuit_handle_t *h = NULL;
    for (int i = 0; i < NODUS_CLIENT_MAX_CIRCUITS; i++) {
        if (!client->circuits[i].in_use) {
            h = &client->circuits[i];
            memset(h, 0, sizeof(*h));
            h->client = client;
            h->cid = cid;
            h->in_use = true;
            break;
        }
    }
    pthread_mutex_unlock(&client->circuits_mutex);
    if (!h) return NODUS_ERR_CIRCUIT_LIMIT;
    h->on_data = on_data;
    h->on_close = on_close;
    h->user = user;

    /* Keyed E2E: derive the per-circuit channel key from the pre-agreed K_call.
     * Nonces = (caller_fp, callee_fp), matching the inbound side (see
     * nodus_circuit_attach_keyed and the circ_inbound e2e path). */
    if (k_call) {
        uint8_t nc[32], ns[32];
        memcpy(nc, client->identity.node_id.bytes, 32);  /* own = caller */
        memcpy(ns, peer_fp->bytes, 32);                    /* peer = callee */
        /* We OPENED this circuit → initiator. */
        if (nodus_channel_crypto_init(&h->e2e_crypto, k_call, nc, ns,
                                       NODUS_CHANNEL_ROLE_INITIATOR) != 0) {
            pthread_mutex_lock(&client->circuits_mutex);
            h->in_use = false;
            pthread_mutex_unlock(&client->circuits_mutex);
            return -1;
        }
        h->e2e_active = true;
    }

    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    nodus_pending_t *req = alloc_pending(client, txn);
    if (!req) {
        pthread_mutex_lock(&client->circuits_mutex);
        h->in_use = false;
        pthread_mutex_unlock(&client->circuits_mutex);
        return -1;
    }

    uint8_t buf[4096]; size_t blen = 0;
    if (nodus_t2_circ_open(txn, client->token, cid, peer_fp,
                            buf, sizeof(buf), &blen) != 0) {
        free_pending(client, req);
        pthread_mutex_lock(&client->circuits_mutex);
        h->in_use = false;
        pthread_mutex_unlock(&client->circuits_mutex);
        return -1;
    }
    if (send_request(client, buf, blen) != 0) {
        free_pending(client, req);
        pthread_mutex_lock(&client->circuits_mutex);
        h->in_use = false;
        pthread_mutex_unlock(&client->circuits_mutex);
        return -1;
    }

    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    /* Circuit open uses a shorter bounded timeout than request_timeout_ms:
     * a slow/malicious peer nodus could otherwise hold the pending slot for
     * the full request_timeout_ms (potentially 60s). */
    int timeout_ms = NODUS_CIRCUIT_OPEN_TIMEOUT_MS;
    if (client->config.request_timeout_ms > 0 &&
        client->config.request_timeout_ms < timeout_ms) {
        timeout_ms = client->config.request_timeout_ms;
    }
    if (!wait_response(client, req, timeout_ms)) {
        free_pending(client, req);
        pthread_mutex_lock(&client->circuits_mutex);
        h->in_use = false;
        pthread_mutex_unlock(&client->circuits_mutex);
        return NODUS_ERR_TIMEOUT;
    }

    int rc = 0;
    if (strcmp(resp->method, "circ_open_err") == 0) {
        rc = resp->circ_err_code ? resp->circ_err_code : NODUS_ERR_INTERNAL_ERROR;
    } else if (strcmp(resp->method, "circ_open") != 0) {
        rc = NODUS_ERR_PROTOCOL_ERROR;
    }
    free_pending(client, req);

    if (rc != 0) {
        pthread_mutex_lock(&client->circuits_mutex);
        h->in_use = false;
        pthread_mutex_unlock(&client->circuits_mutex);
        return rc;
    }

    *out = h;
    return 0;
}

int nodus_circuit_open(nodus_client_t *client, const nodus_key_t *peer_fp,
                        nodus_circuit_data_cb on_data,
                        nodus_circuit_close_cb on_close,
                        void *user,
                        nodus_circuit_handle_t **out) {
    return circuit_open_impl(client, peer_fp, NULL, on_data, on_close, user, out);
}

int nodus_circuit_open_keyed(nodus_client_t *client, const nodus_key_t *peer_fp,
                             const uint8_t k_call[32],
                             nodus_circuit_data_cb on_data,
                             nodus_circuit_close_cb on_close,
                             void *user,
                             nodus_circuit_handle_t **out) {
    if (!k_call) return -1;
    return circuit_open_impl(client, peer_fp, k_call, on_data, on_close, user, out);
}

int nodus_circuit_open_e2e_alg(nodus_client_t *client, const nodus_key_t *peer_fp,
                                const uint8_t *peer_pk, uint8_t peer_alg,
                                nodus_circuit_data_cb on_data,
                                nodus_circuit_close_cb on_close,
                                void *user,
                                nodus_circuit_handle_t **out) {
    if (!client || !peer_fp || !peer_pk || !out) return -1;
    if (!nodus_client_is_ready(client)) return -1;

    /* KEM encapsulate → per-circuit shared secret. Ciphertext and
     * shared-secret sizes are byte-identical between the two KEMs
     * (NODUS_KYBER_* == NODUS_MLKEM_* today), so one buffer pair serves
     * both (Faz 1 KEM migration). */
    uint8_t e2e_ct[NODUS_KYBER_CT_BYTES];
    uint8_t e2e_ss[NODUS_KYBER_SS_BYTES];
    int enc_rc = (peer_alg == 1)
        ? qgp_mlkem1024_encapsulate(e2e_ct, e2e_ss, peer_pk)
        : qgp_kem1024_encapsulate(e2e_ct, e2e_ss, peer_pk);
    if (enc_rc != 0)
        return -1;

    /* Allocate handle */
    uint64_t cid = (uint64_t)atomic_fetch_add(&client->next_client_cid, 1);
    pthread_mutex_lock(&client->circuits_mutex);
    nodus_circuit_handle_t *h = NULL;
    for (int i = 0; i < NODUS_CLIENT_MAX_CIRCUITS; i++) {
        if (!client->circuits[i].in_use) {
            h = &client->circuits[i];
            memset(h, 0, sizeof(*h));
            h->client = client;
            h->cid = cid;
            h->in_use = true;
            break;
        }
    }
    pthread_mutex_unlock(&client->circuits_mutex);
    if (!h) {
        qgp_secure_memzero(e2e_ss, sizeof(e2e_ss));
        return NODUS_ERR_CIRCUIT_LIMIT;
    }
    h->on_data = on_data;
    h->on_close = on_close;
    h->user = user;

    /* Init per-circuit E2E crypto — use src_fp||dst_fp as nonces (deterministic) */
    uint8_t nc[32], ns[32];
    memcpy(nc, client->identity.node_id.bytes, 32);
    memcpy(ns, peer_fp->bytes, 32);
    /* We OPENED this circuit → initiator. */
    if (nodus_channel_crypto_init(&h->e2e_crypto, e2e_ss, nc, ns,
                                   NODUS_CHANNEL_ROLE_INITIATOR) != 0) {
        qgp_secure_memzero(e2e_ss, sizeof(e2e_ss));
        pthread_mutex_lock(&client->circuits_mutex);
        h->in_use = false;
        pthread_mutex_unlock(&client->circuits_mutex);
        return -1;
    }
    h->e2e_active = true;
    qgp_secure_memzero(e2e_ss, sizeof(e2e_ss));

    /* Send circ_open with e2e_ct */
    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    nodus_pending_t *req = alloc_pending(client, txn);
    if (!req) {
        pthread_mutex_lock(&client->circuits_mutex);
        h->in_use = false;
        pthread_mutex_unlock(&client->circuits_mutex);
        return -1;
    }

    uint8_t buf[4096]; size_t blen = 0;
    if (nodus_t2_circ_open_e2e(txn, client->token, cid, peer_fp, e2e_ct, peer_alg,
                                buf, sizeof(buf), &blen) != 0) {
        free_pending(client, req);
        pthread_mutex_lock(&client->circuits_mutex);
        h->in_use = false;
        pthread_mutex_unlock(&client->circuits_mutex);
        return -1;
    }
    if (send_request(client, buf, blen) != 0) {
        free_pending(client, req);
        pthread_mutex_lock(&client->circuits_mutex);
        h->in_use = false;
        pthread_mutex_unlock(&client->circuits_mutex);
        return -1;
    }

    int timeout_ms = NODUS_CIRCUIT_OPEN_TIMEOUT_MS;
    if (client->config.request_timeout_ms > 0 &&
        client->config.request_timeout_ms < timeout_ms) {
        timeout_ms = client->config.request_timeout_ms;
    }
    if (!wait_response(client, req, timeout_ms)) {
        free_pending(client, req);
        pthread_mutex_lock(&client->circuits_mutex);
        h->in_use = false;
        pthread_mutex_unlock(&client->circuits_mutex);
        return NODUS_ERR_TIMEOUT;
    }

    nodus_tier2_msg_t *resp = (nodus_tier2_msg_t *)req->response;
    int rc = 0;
    if (strcmp(resp->method, "circ_open_err") == 0) {
        rc = resp->circ_err_code ? resp->circ_err_code : NODUS_ERR_INTERNAL_ERROR;
    } else if (strcmp(resp->method, "circ_open") != 0) {
        rc = NODUS_ERR_PROTOCOL_ERROR;
    }
    free_pending(client, req);

    if (rc != 0) {
        pthread_mutex_lock(&client->circuits_mutex);
        h->in_use = false;
        pthread_mutex_unlock(&client->circuits_mutex);
        return rc;
    }

    *out = h;
    QGP_LOG_INFO(LOG_TAG, "Circuit E2E opened (cid=%llu, onion layer active)",
                 (unsigned long long)cid);
    return 0;
}

int nodus_circuit_open_e2e(nodus_client_t *client, const nodus_key_t *peer_fp,
                            const uint8_t *peer_kyber_pk,
                            nodus_circuit_data_cb on_data,
                            nodus_circuit_close_cb on_close,
                            void *user,
                            nodus_circuit_handle_t **out) {
    /* Faz 1 KEM migration: unchanged behaviour, always Kyber round-3
     * (alg 0). Existing callers (nodus/tools/nodus-circ.c and three tests)
     * are untouched by this dispatch. */
    return nodus_circuit_open_e2e_alg(client, peer_fp, peer_kyber_pk, 0,
                                       on_data, on_close, user, out);
}

void nodus_circuit_set_inbound_cb(nodus_client_t *client,
                                    nodus_circuit_inbound_cb cb, void *user) {
    if (!client) return;
    client->on_circuit_inbound = cb;
    client->circuit_inbound_user = user;
}

int nodus_circuit_attach(nodus_circuit_handle_t *h,
                          nodus_circuit_data_cb on_data,
                          nodus_circuit_close_cb on_close,
                          void *user) {
    if (!h || !h->in_use) return -1;
    h->on_data = on_data;
    h->on_close = on_close;
    h->user = user;
    return 0;
}

int nodus_circuit_attach_keyed(nodus_circuit_handle_t *h,
                               const nodus_key_t *caller_fp,
                               const uint8_t k_call[32],
                               nodus_circuit_data_cb on_data,
                               nodus_circuit_close_cb on_close,
                               void *user) {
    if (!h || !h->in_use || !caller_fp || !k_call || !h->client) return -1;
    /* Callee side: use the pre-agreed K_call (from signaling) as the per-circuit
     * channel secret. Nonces = (caller_fp, callee_fp) — same order the caller's
     * nodus_circuit_open_keyed uses, so both ends derive the identical key. */
    uint8_t nc[32], ns[32];
    memcpy(nc, caller_fp->bytes, 32);                          /* caller */
    memcpy(ns, h->client->identity.node_id.bytes, 32);         /* us = callee */
    /* C1 re-init guard (callsite-owned — init() cannot tell a live channel from
     * uninitialised memory). This is a public API and a handle is long-lived and
     * zeroed at claim, so a second attach on an already-keyed circuit would
     * re-key it in place and reset tx_counter to 0 under a key that may repeat —
     * an immediate (key, nonce) reuse. Fail closed; the caller must close the
     * circuit and open a fresh one. */
    if (h->e2e_crypto.established) {
        QGP_LOG_ERROR(LOG_TAG,
                      "attach_keyed: circuit already keyed (cid=%llu) — refusing "
                      "to re-key in place",
                      (unsigned long long)h->cid);
        return -1;
    }

    /* We ATTACHED to an inbound circuit → responder. */
    if (nodus_channel_crypto_init(&h->e2e_crypto, k_call, nc, ns,
                                   NODUS_CHANNEL_ROLE_RESPONDER) != 0) return -1;
    h->e2e_active = true;
    h->on_data = on_data;
    h->on_close = on_close;
    h->user = user;
    return 0;
}

int nodus_circuit_send(nodus_circuit_handle_t *h, const uint8_t *data, size_t len) {
    if (!h || !h->in_use || h->closed) return -1;
    if (len > NODUS_MAX_CIRCUIT_PAYLOAD) return NODUS_ERR_TOO_LARGE;
    nodus_client_t *client = h->client;
    if (!client) return -1;

    const uint8_t *send_data = data;
    size_t send_len = len;
    uint8_t *enc_data = NULL;

    /* E2E encrypt if onion layer active.
     *
     * H2/C1: nodus_channel_encrypt does an unsynchronised tx_counter++ and
     * derives the nonce from it. send_request's send_mutex only serialises the
     * TCP write — it is taken AFTER this, so two threads sending on the same
     * handle (e.g. VoIP media + control) could both read tx_counter=N, both
     * build nonce N, and both encrypt under (key, nonce N): the exact
     * same-direction (key, nonce) reuse the role-in-nonce fix exists to prevent.
     * The role byte does NOT help here — both frames carry OUR role.
     *
     * So read+increment+encrypt must be atomic. circuits_mutex is reused rather
     * than a per-handle mutex because handles are memset(0) on claim, which
     * would zero an embedded pthread_mutex_t. The critical section is a few
     * microseconds of AES-GCM and takes no other lock; the network I/O
     * (send_request) stays OUTSIDE it, so no lock-order inversion with
     * send_mutex and no I/O under circuits_mutex. */
    if (h->e2e_active) {
        size_t enc_cap = len + NODUS_CHANNEL_OVERHEAD;
        enc_data = malloc(enc_cap);
        if (!enc_data) return -1;
        size_t enc_out = 0;
        pthread_mutex_lock(&client->circuits_mutex);
        int erc = nodus_channel_encrypt(&h->e2e_crypto, data, len,
                                        enc_data, enc_cap, &enc_out);
        pthread_mutex_unlock(&client->circuits_mutex);
        if (erc != 0) {
            free(enc_data);
            return -1;
        }
        send_data = enc_data;
        send_len = enc_out;
    }

    uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
    size_t cap = send_len + 256;
    uint8_t *buf = malloc(cap);
    if (!buf) { free(enc_data); return -1; }
    size_t blen = 0;
    int rc = nodus_t2_circ_data(txn, client->token, h->cid, send_data, send_len,
                                  buf, cap, &blen);
    if (rc == 0) {
        rc = send_request(client, buf, blen);
    }
    free(buf);
    free(enc_data);
    return rc;
}

int nodus_circuit_close(nodus_circuit_handle_t *h) {
    if (!h || !h->in_use) return -1;
    nodus_client_t *client = h->client;
    if (client && !h->closed) {
        uint32_t txn = atomic_fetch_add(&client->next_txn, 1);
        uint8_t buf[256]; size_t blen = 0;
        if (nodus_t2_circ_close(txn, client->token, h->cid,
                                 buf, sizeof(buf), &blen) == 0) {
            send_request(client, buf, blen);
        }
        h->closed = true;
    }
    if (client) {
        pthread_mutex_lock(&client->circuits_mutex);
        /* H11: wipe the per-circuit AES key + counters before releasing the slot.
         * Closing only cleared in_use, so the key lingered in the fixed-array
         * slot until some later open() happened to memset it — key material must
         * never outlive the circuit. Safe to do under the lock now that the RX
         * decrypt also runs under it (it used to race this wipe and tear the key
         * mid-read); nodus_channel_crypto_clear takes no lock and no callback is
         * invoked here. */
        nodus_channel_crypto_clear(&h->e2e_crypto);
        h->e2e_active = false;
        h->in_use = false;
        pthread_mutex_unlock(&client->circuits_mutex);
    } else {
        nodus_channel_crypto_clear(&h->e2e_crypto);
        h->e2e_active = false;
        h->in_use = false;
    }
    return 0;
}

#ifdef NODUS_CLIENT_TEST_SEAM
/* tests/test_client_alloc_dup.c — the two pending-slot allocators (static
 * above), called directly so an allocation failure can be injected. They
 * allocate and publish exactly as the request functions do; compiled only
 * when a test target builds this TU itself. */
nodus_pending_t *nodus_client_test_alloc_pending(nodus_client_t *client,
                                                 uint32_t txn);
nodus_ch_pending_t *nodus_client_test_ch_alloc_pending(nodus_ch_conn_t *ch,
                                                       uint32_t txn);

nodus_pending_t *nodus_client_test_alloc_pending(nodus_client_t *client,
                                                 uint32_t txn) {
    return alloc_pending(client, txn);
}

nodus_ch_pending_t *nodus_client_test_ch_alloc_pending(nodus_ch_conn_t *ch,
                                                       uint32_t txn) {
    return ch_conn_alloc_pending(ch, txn);
}
#endif /* NODUS_CLIENT_TEST_SEAM */

#ifdef NODUS_CLIENT_TEST_SEAM
/* tests/test_client_dup_array.c — the EVM reply envelope walk over raw bytes. */
int nodus_client_test_evm_reply_map(const uint8_t *raw, size_t raw_len,
                                    uint8_t **out, size_t *out_len);

int nodus_client_test_evm_reply_map(const uint8_t *raw, size_t raw_len,
                                    uint8_t **out, size_t *out_len) {
    return evm_reply_map(raw, raw_len, out, out_len);
}
#endif /* NODUS_CLIENT_TEST_SEAM */
