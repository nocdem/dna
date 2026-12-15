/**
 * @file shared/dnac/cmt_ss_reactor.c
 * @brief cometbft @v0.38.27 statesync reactor in C — see cmt_ss_reactor.h
 *        for the receive order and the deviations DV-7 and SS2-D5.
 *
 * Reads no clock (the syncer reads the host's monotonic row); draws no
 * randomness.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "dnac/cmt_ss_reactor.h"

#include "crypto/utils/qgp_log.h"

#include <stdlib.h>
#include <string.h>

#define LOG_TAG "CMT_SS"

/* ══ construction ═════════════════════════════════════════════════════ */

void cmt_ss_reactor_get_channels(cmt_ss_channel_desc_t out[2])
{
    if (out == NULL) {
        return;
    }
    out[0].id                    = CMT_SS_SNAPSHOT_CHANNEL;      /* :67-73 */
    out[0].priority              = 5;
    out[0].send_queue_capacity   = 10;
    out[0].recv_message_capacity = CMT_SS_SNAPSHOT_MSG_SIZE;
    out[1].id                    = CMT_SS_CHUNK_CHANNEL;         /* :74-80 */
    out[1].priority              = 3;
    out[1].send_queue_capacity   = 10;
    out[1].recv_message_capacity = CMT_SS_CHUNK_MSG_SIZE;
}

int cmt_ss_reactor_init(cmt_ss_reactor_t *r, const cmt_ss_config_t *cfg,
                        const cmt_ss_host_t *host)
{
    if (r == NULL || cfg == NULL || host == NULL || host->send == NULL ||
        host->broadcast == NULL || host->stop_peer_for_error == NULL ||
        host->list_snapshots == NULL || host->load_snapshot_chunk == NULL) {
        return CMT_FAULT;
    }
    if (cmt_ss_config_validate(cfg) != CMT_OK) {
        return CMT_REJECT;
    }
    memset(r, 0, sizeof(*r));
    r->cfg  = *cfg;
    r->host = *host;
    return CMT_OK;
}

void cmt_ss_reactor_free(cmt_ss_reactor_t *r)
{
    if (r == NULL) {
        return;
    }
    cmt_ss_syncer_free(r->syncer);
    cmt_ss_result_release(&r->result, &r->host);
    memset(r, 0, sizeof(*r));
}

int cmt_ss_reactor_start(cmt_ss_reactor_t *r)
{
    if (r == NULL) {
        return CMT_FAULT;
    }
    r->running = true;
    return CMT_OK;
}

void cmt_ss_reactor_stop(cmt_ss_reactor_t *r)
{
    if (r != NULL) {
        r->running = false;
    }
}

int cmt_ss_reactor_add_peer(cmt_ss_reactor_t *r, const char *peer_id)
{
    if (r == NULL || peer_id == NULL) {
        return CMT_FAULT;
    }
    if (r->syncer != NULL) {                                         /* :92-94 */
        cmt_ss_syncer_add_peer(r->syncer, peer_id);
    }
    return CMT_OK;
}

void cmt_ss_reactor_remove_peer(cmt_ss_reactor_t *r, const char *peer_id)
{
    if (r != NULL && peer_id != NULL && r->syncer != NULL) {         /* :101-103 */
        cmt_ss_syncer_remove_peer(r->syncer, peer_id);
    }
}

/* ══ Receive (reactor.go:107-229) ═════════════════════════════════════ */

static void stop_peer(cmt_ss_reactor_t *r, const char *peer_id, int reason)
{
    r->host.stop_peer_for_error(r->host.ctx, peer_id, reason);       /* :118 */
}

/* Marshals `m` into a fresh heap buffer for `channel`; a message above the
 * channel's cap yields none (SS2-D5). Pure: no host row, no shared state, so
 * a serving worker thread may call it (cmt_ss_reactor_set_serve). On success
 * `out` owns the buffer. */
static bool build_msg(uint8_t channel, const cmt_ss_msg_t *m, size_t cap,
                      cmt_ss_out_msg_t *out)
{
    size_t   size = cmt_ss_msg_size(m);
    size_t   n = 0;
    uint8_t *buf;

    if (size == 0 || size > cap) {
        QGP_LOG_ERROR(LOG_TAG, "not sending a message above the channel cap "
                      "channel=%02x size=%zu", (unsigned)channel, size);   /* SS2-D5 */
        return false;
    }
    buf = (uint8_t *)malloc(size);
    if (buf == NULL) {
        QGP_LOG_ERROR(LOG_TAG, "out of memory sending a state sync message");
        return false;
    }
    if (cmt_ss_msg_marshal(m, buf, size, &n) != CMT_OK) {
        free(buf);
        return false;
    }
    out->channel = channel;
    out->bytes   = buf;
    out->len     = n;
    return true;
}

/* `a` is advertised before `b` (:236-244: height desc, then format desc). */
static bool advertised_before(const cmt_ss_snapshot_t *a, const cmt_ss_snapshot_t *b)
{
    return a->height > b->height || (a->height == b->height && a->format > b->format);
}

/* The SnapshotsResponses of :125-145: the best `recentSnapshots` of the
 * app's snapshots (:231-263), each as one message. */
size_t cmt_ss_build_snapshot_responses(const cmt_ss_snapshot_t *list, size_t n,
                                       cmt_ss_out_msg_t out[CMT_SS_RECENT_SNAPSHOTS])
{
    size_t chosen[CMT_SS_RECENT_SNAPSHOTS];
    size_t nchosen = 0;
    size_t nout = 0;
    size_t k;

    if (list == NULL || out == NULL) {
        return 0;
    }
    /* The `sort.Slice` of :234-246 is a stable selection here, so equal
     * (height, format) keep the app's order. */
    for (k = 0; k < CMT_SS_RECENT_SNAPSHOTS && nchosen < n; k++) {    /* :251-253 */
        size_t i;
        size_t best = (size_t)-1;

        for (i = 0; i < n; i++) {
            size_t j;
            bool   taken = false;

            for (j = 0; j < nchosen; j++) {
                if (chosen[j] == i) {
                    taken = true;
                }
            }
            if (!taken && (best == (size_t)-1 || advertised_before(&list[i], &list[best]))) {
                best = i;
            }
        }
        chosen[nchosen++] = best;
    }
    for (k = 0; k < nchosen; k++) {
        const cmt_ss_snapshot_t *s = &list[chosen[k]];
        cmt_ss_msg_t             m;

        cmt_ss_msg_init(&m);
        m.kind         = CMT_SS_MSG_SNAPSHOTS_RESPONSE;
        m.height       = s->height;
        m.format       = s->format;
        m.chunks       = s->chunks;
        m.hash         = s->hash;
        m.hash_len     = s->hash_len;
        m.metadata     = s->metadata;
        m.metadata_len = s->metadata_len;
        QGP_LOG_DEBUG(LOG_TAG, "Advertising snapshot height=%llu format=%u",
                      (unsigned long long)s->height, (unsigned)s->format);   /* :133-134 */
        if (build_msg(CMT_SS_SNAPSHOT_CHANNEL, &m, CMT_SS_SNAPSHOT_MSG_SIZE,
                      &out[nout])) {
            nout++;
        }
    }
    return nout;
}

/* The ChunkResponse of :174-198 for a loaded (or absent) chunk. */
bool cmt_ss_build_chunk_response(uint64_t height, uint32_t format, uint32_t index,
                                 const uint8_t *chunk, size_t len, bool found,
                                 cmt_ss_out_msg_t *out)
{
    cmt_ss_msg_t m;

    if (out == NULL) {
        return false;
    }
    cmt_ss_msg_init(&m);
    m.kind      = CMT_SS_MSG_CHUNK_RESPONSE;
    m.height    = height;
    m.format    = format;
    m.index     = index;
    m.chunk     = found ? chunk : NULL;
    m.chunk_len = found ? len : 0;
    m.has_chunk = found;
    m.missing   = !found;                                             /* :196 */
    return build_msg(CMT_SS_CHUNK_CHANNEL, &m, CMT_SS_CHUNK_MSG_SIZE, out);
}

/* Sends and releases the built messages. */
static void send_built(cmt_ss_reactor_t *r, const char *peer_id,
                       cmt_ss_out_msg_t *msgs, size_t n)
{
    size_t k;

    for (k = 0; k < n; k++) {
        (void)r->host.send(r->host.ctx, peer_id, msgs[k].channel, msgs[k].bytes,
                           msgs[k].len);
        free(msgs[k].bytes);
        msgs[k].bytes = NULL;
    }
}

void cmt_ss_reactor_set_serve(cmt_ss_reactor_t *r, cmt_ss_serve_fn fn, void *ctx)
{
    if (r != NULL) {
        r->serve     = fn;
        r->serve_ctx = ctx;
    }
}

/* `SnapshotsRequest` on 0x60 (:125-145). With a serve row the host answers
 * off this thread (cmt_ss_reactor_set_serve); a request it refuses is
 * dropped, as an unsendable response is. */
static void serve_snapshots(cmt_ss_reactor_t *r, const char *peer_id)
{
    const cmt_ss_snapshot_t *list = NULL;
    size_t                   n = 0;
    cmt_ss_out_msg_t         out[CMT_SS_RECENT_SNAPSHOTS];
    size_t                   nout;

    if (r->serve != NULL) {
        if (r->serve(r->serve_ctx, peer_id, CMT_SS_SNAPSHOT_CHANNEL, 0, 0, 0) != CMT_OK) {
            QGP_LOG_DEBUG(LOG_TAG, "snapshots request not taken: dropped");
        }
        return;
    }
    if (r->host.list_snapshots(r->host.ctx, &list, &n) != CMT_OK) {
        QGP_LOG_ERROR(LOG_TAG, "Failed to fetch snapshots");          /* :127-130 */
        return;
    }
    nout = cmt_ss_build_snapshot_responses(list, n, out);
    send_built(r, peer_id, out, nout);
}

/* `ChunkRequest` on 0x61 (:174-198). */
static void serve_chunk(cmt_ss_reactor_t *r, const char *peer_id, const cmt_ss_msg_t *req)
{
    const uint8_t   *chunk = NULL;
    size_t           len = 0;
    bool             found = false;
    cmt_ss_out_msg_t out;

    QGP_LOG_DEBUG(LOG_TAG, "Received chunk request height=%llu format=%u chunk=%u",
                  (unsigned long long)req->height, (unsigned)req->format, (unsigned)req->index);
    if (r->serve != NULL) {
        if (r->serve(r->serve_ctx, peer_id, CMT_SS_CHUNK_CHANNEL, req->height,
                     req->format, req->index) != CMT_OK) {
            QGP_LOG_DEBUG(LOG_TAG, "chunk request not taken: dropped");
        }
        return;
    }
    if (r->host.load_snapshot_chunk(r->host.ctx, req->height, req->format, req->index,
                                    &chunk, &len, &found) != CMT_OK) {
        QGP_LOG_ERROR(LOG_TAG, "Failed to load chunk height=%llu format=%u chunk=%u",
                      (unsigned long long)req->height, (unsigned)req->format,
                      (unsigned)req->index);                          /* :182-186 */
        return;
    }
    if (cmt_ss_build_chunk_response(req->height, req->format, req->index, chunk, len,
                                    found, &out)) {
        send_built(r, peer_id, &out, 1u);
    }
}

int cmt_ss_reactor_receive(cmt_ss_reactor_t *r, uint8_t channel,
                           const char *peer_id, const uint8_t *bytes, size_t len)
{
    cmt_ss_msg_t     m;
    cmt_ss_msg_err_t err = CMT_SS_MSG_ERR_NONE;
    size_t           cap;

    if (r == NULL || peer_id == NULL || (bytes == NULL && len != 0) ||
        strlen(peer_id) >= (size_t)CMT_P2P_ID_CAP) {
        return CMT_FAULT;
    }
    if (!r->running) {
        return CMT_OK;                                                /* :108-110 */
    }
    if (channel == CMT_SS_SNAPSHOT_CHANNEL) {
        cap = CMT_SS_SNAPSHOT_MSG_SIZE;
    } else if (channel == CMT_SS_CHUNK_CHANNEL) {
        cap = CMT_SS_CHUNK_MSG_SIZE;
    } else {
        QGP_LOG_ERROR(LOG_TAG, "Received message on invalid channel %02x", (unsigned)channel);
        return CMT_OK;                                                /* :226-228 */
    }
    if (len > cap) {                                   /* RecvMessageCapacity (:64-81) */
        QGP_LOG_ERROR(LOG_TAG, "Message above the channel cap channel=%02x len=%zu",
                      (unsigned)channel, len);
        stop_peer(r, peer_id, CMT_SS_STOP_OVERSIZE);
        return CMT_REJECT;
    }
    if (cmt_ss_msg_unmarshal(bytes, len, &m) != CMT_OK) {
        QGP_LOG_ERROR(LOG_TAG, "Undecodable message channel=%02x", (unsigned)channel);
        stop_peer(r, peer_id, CMT_SS_STOP_UNDECODABLE);
        return CMT_REJECT;
    }
    if (cmt_ss_msg_validate(&m, r->cfg.max_snapshot_chunks, &err) != CMT_OK) {   /* :112 */
        if (err == CMT_SS_MSG_ERR_EXCEEDS_MAX_CHUNKS) {
            if (r->syncer != NULL) {                   /* DV-7: guarded (:114-116) */
                cmt_ss_syncer_reject_peer(r->syncer, peer_id);
            }
        }
        QGP_LOG_ERROR(LOG_TAG, "Invalid message channel=%02x reason=%d",
                      (unsigned)channel, (int)err);               /* :117 */
        stop_peer(r, peer_id, err == CMT_SS_MSG_ERR_EXCEEDS_MAX_CHUNKS
                                  ? CMT_SS_STOP_EXCEEDS_MAX_CHUNKS
                                  : CMT_SS_STOP_INVALID_MSG);
        return CMT_REJECT;
    }

    if (channel == CMT_SS_SNAPSHOT_CHANNEL) {                         /* :123-171 */
        if (m.kind == CMT_SS_MSG_SNAPSHOTS_REQUEST) {
            serve_snapshots(r, peer_id);
        } else if (m.kind == CMT_SS_MSG_SNAPSHOTS_RESPONSE) {
            cmt_ss_snapshot_t s;

            if (r->syncer == NULL) {                                  /* :149-152 */
                QGP_LOG_DEBUG(LOG_TAG, "Received unexpected snapshot, no state sync in progress");
                return CMT_OK;
            }
            QGP_LOG_DEBUG(LOG_TAG, "Received snapshot height=%llu format=%u",
                          (unsigned long long)m.height, (unsigned)m.format);
            cmt_ss_snapshot_init(&s);
            s.height       = m.height;
            s.format       = m.format;
            s.chunks       = m.chunks;
            s.hash         = m.hash;
            s.hash_len     = m.hash_len;
            s.metadata     = m.metadata;
            s.metadata_len = m.metadata_len;
            if (cmt_ss_syncer_add_snapshot(r->syncer, peer_id, &s, NULL) != CMT_OK) {
                QGP_LOG_ERROR(LOG_TAG, "Failed to add snapshot height=%llu format=%u",
                              (unsigned long long)m.height, (unsigned)m.format);   /* :158-163 */
            }
        } else {
            QGP_LOG_ERROR(LOG_TAG, "Received unknown message on the snapshot channel");   /* :168-170 */
        }
        return CMT_OK;
    }

    /* channel == CMT_SS_CHUNK_CHANNEL                                   :172-225 */
    if (m.kind == CMT_SS_MSG_CHUNK_REQUEST) {
        serve_chunk(r, peer_id, &m);
    } else if (m.kind == CMT_SS_MSG_CHUNK_RESPONSE) {
        if (r->syncer == NULL) {                                      /* :203-206 */
            QGP_LOG_DEBUG(LOG_TAG, "Received unexpected chunk, no state sync in progress");
            return CMT_OK;
        }
        QGP_LOG_DEBUG(LOG_TAG, "Received chunk, adding to sync height=%llu format=%u chunk=%u",
                      (unsigned long long)m.height, (unsigned)m.format, (unsigned)m.index);
        /* `Chunk: msg.Chunk` — nil is "no chunk field" (Missing), non-nil
         * (even empty) is stored (header, "Reference quirk kept"). */
        if (cmt_ss_syncer_add_chunk(r->syncer, m.height, m.format, m.index, m.chunk,
                                    m.chunk_len, m.has_chunk, peer_id, NULL) != CMT_OK) {
            QGP_LOG_ERROR(LOG_TAG, "Failed to add chunk height=%llu format=%u chunk=%u",
                          (unsigned long long)m.height, (unsigned)m.format,
                          (unsigned)m.index);                          /* :216-221 */
        }
    } else {
        QGP_LOG_ERROR(LOG_TAG, "Received unknown message on the chunk channel");     /* :222-224 */
    }
    return CMT_OK;
}

/* ══ Sync (reactor.go:267-296) ════════════════════════════════════════ */

static void broadcast_snapshots_request(cmt_ss_reactor_t *r)
{
    cmt_ss_msg_t m;
    uint8_t      buf[8];
    size_t       n = 0;

    cmt_ss_msg_init(&m);
    m.kind = CMT_SS_MSG_SNAPSHOTS_REQUEST;
    if (cmt_ss_msg_marshal(&m, buf, sizeof(buf), &n) == CMT_OK) {
        QGP_LOG_DEBUG(LOG_TAG, "Requesting snapshots from known peers");     /* :278 */
        r->host.broadcast(r->host.ctx, CMT_SS_SNAPSHOT_CHANNEL, buf, n);     /* :281-284 */
    }
}

int cmt_ss_reactor_start_sync(cmt_ss_reactor_t *r)
{
    if (r == NULL) {
        return CMT_FAULT;
    }
    if (r->syncer != NULL) {
        return CMT_REJECT;                         /* :269-272 "already in progress" */
    }
    r->syncer = cmt_ss_syncer_new(&r->cfg, &r->host);                         /* :274 */
    if (r->syncer == NULL) {
        return CMT_FAULT;
    }
    cmt_ss_result_release(&r->result, &r->host);   /* an untaken outcome is replaced */
    r->have_result = false;
    broadcast_snapshots_request(r);                                           /* :287 */
    return CMT_OK;
}

int cmt_ss_reactor_tick(cmt_ss_reactor_t *r, int64_t *out_deadline_ns)
{
    int64_t dl = INT64_MAX;

    if (r == NULL) {
        return CMT_FAULT;
    }
    if (r->syncer != NULL) {
        if (cmt_ss_syncer_tick(r->syncer, &dl) != CMT_OK) {
            return CMT_FAULT;
        }
        if (cmt_ss_syncer_status(r->syncer) != CMT_SS_SYNC_RUNNING) {
            /* SyncAny returned: keep the outcome, `r.syncer = nil` (:291-294). */
            if (cmt_ss_syncer_take_result(r->syncer, &r->result) == CMT_OK) {
                r->have_result = true;
            }
            cmt_ss_syncer_free(r->syncer);
            r->syncer = NULL;
            dl = INT64_MAX;
        }
    }
    if (out_deadline_ns != NULL) {
        *out_deadline_ns = dl;
    }
    return CMT_OK;
}

bool cmt_ss_reactor_syncing(const cmt_ss_reactor_t *r)
{
    return r != NULL && r->syncer != NULL;
}

int cmt_ss_reactor_take_result(cmt_ss_reactor_t *r, cmt_ss_result_t *out)
{
    if (r == NULL || out == NULL) {
        return CMT_FAULT;
    }
    if (!r->have_result) {
        return CMT_REJECT;
    }
    *out = r->result;
    memset(&r->result, 0, sizeof(r->result));
    r->have_result = false;
    return CMT_OK;
}

void cmt_ss_reactor_cancel_sync(cmt_ss_reactor_t *r)
{
    int64_t dl;

    if (r == NULL || r->syncer == NULL) {
        return;
    }
    cmt_ss_syncer_cancel(r->syncer);
    (void)cmt_ss_reactor_tick(r, &dl);          /* moves the outcome, drops the syncer */
}

cmt_ss_syncer_t *cmt_ss_reactor_syncer(cmt_ss_reactor_t *r)
{
    return r == NULL ? NULL : r->syncer;
}
