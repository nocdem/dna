/**
 * @file nodus_witness_ss_bffetch.c
 * @brief State sync AD-6 / SS-3: synchronous fetches over the 0x62 request
 *        table. Contract: nodus_witness_ss_bffetch.h.
 */

#include "witness/nodus_witness_ss_bffetch.h"

#include "crypto/utils/qgp_log.h"

#include <stdlib.h>
#include <string.h>
#include <time.h>

#define LOG_TAG "W_SS_FETCH"

#define FETCH_TIMEOUT_NS   (10LL * 1000000000LL)
#define FETCH_BUSY_RETRIES 8u
#define FETCH_BUSY_WAIT_NS (500LL * 1000000LL)

void nss_bf_fetch_init(nss_bf_fetch_t *f, nss_bf_client_t *client,
                       uint64_t block_protocol)
{
    if (!f) return;
    memset(f, 0, sizeof(*f));
    f->client = client;
    f->block_protocol = block_protocol;
    f->timeout_ns = FETCH_TIMEOUT_NS;
    f->busy_retries = FETCH_BUSY_RETRIES;
    f->busy_wait_ns = FETCH_BUSY_WAIT_NS;
    f->n_peers = nss_bf_client_peers_ex(client, f->peers, f->peer_hi,
                                        NSS_BFC_PEERS_MAX);
}

void nss_bf_fetch_refresh_heights(nss_bf_fetch_t *f)
{
    char    ids[NSS_BFC_PEERS_MAX][NSS_BFC_PEER_CAP];
    int64_t hi[NSS_BFC_PEERS_MAX];
    size_t  n, i, k;

    if (!f || !f->client) return;
    n = nss_bf_client_peers_ex(f->client, ids, hi, NSS_BFC_PEERS_MAX);
    for (i = 0; i < f->n_peers; i++) {
        f->peer_hi[i] = 0;                    /* a peer that left: none     */
        for (k = 0; k < n; k++)
            /* the id is a string: the bytes after its NUL are not part of it
             * (the host writes the row from a stack buffer) */
            if (strncmp(f->peers[i], ids[k], NSS_BFC_PEER_CAP) == 0) {
                f->peer_hi[i] = hi[k];
                break;
            }
    }
}

int nss_bf_fetch_range(void *ctx, size_t peer, int64_t *lo, int64_t *hi)
{
    nss_bf_fetch_t *f = ctx;
    if (!f || !lo || !hi || peer >= f->n_peers || f->peer_hi[peer] < 1)
        return CMT_REJECT;
    *lo = 1;
    *hi = f->peer_hi[peer];
    return CMT_OK;
}

static void wait_ns(int64_t ns)
{
    struct timespec ts;
    if (ns <= 0) return;
    ts.tv_sec = ns / 1000000000LL;
    ts.tv_nsec = ns % 1000000000LL;
    nanosleep(&ts, NULL);
}

/* One exchange with retries. 0 = `*msg` is a decodable, non-busy response
 * (the caller frees it); 1 = no usable answer (busy / silent / gone / stopped
 * after the retries); -1 = a local fault or an envelope that is not a
 * response. */
static int exchange(nss_bf_fetch_t *f, size_t idx, int64_t from, int64_t to,
                    uint32_t count, nss_bf_resp_t *resp, uint8_t **msg,
                    size_t *len)
{
    if (!f || !f->client || idx >= f->n_peers) return -1;
    for (unsigned attempt = 0;; attempt++) {
        nss_bfc_status_t st = nss_bf_client_request(
            f->client, f->peers[idx], from, to, count, f->timeout_ns, msg, len);
        f->requests++;
        if (st == NSS_BFC_OK) {
            if (nss_bf_resp_decode(*msg, *len, resp) != 0) {
                f->undecodable++;
                free(*msg);
                *msg = NULL;
                return -1;
            }
            if (!resp->busy) return 0;
            f->busy_seen++;
            free(*msg);
            *msg = NULL;
        } else if (st == NSS_BFC_TIMEOUT) {
            f->silent++;
        } else if (st == NSS_BFC_FULL) {
            /* every slot of the table is in use: our own congestion, wait */
        } else {
            return 1;                       /* gone, stopped, fault */
        }
        if (attempt >= f->busy_retries) return 1;
        wait_ns(f->busy_wait_ns);
    }
}

int nss_bf_fetch_light_block(nss_bf_fetch_t *f, size_t idx, int64_t height,
                             cmt_light_block_buf_t *out,
                             cmt_light_provider_error_t *err)
{
    nss_bf_resp_t r;
    uint8_t *msg = NULL;
    size_t len = 0;
    if (err) { err->code = CMT_LIGHT_PROVIDER_ERR_NONE; err->reason = 0; }
    if (!f || !out || height < 0) return CMT_FAULT;
    if (height == 0) {                       /* AD-5 has no "latest" */
        if (err) err->code = CMT_LIGHT_PROVIDER_ERR_LIGHT_BLOCK_NOT_FOUND;
        return CMT_REJECT;
    }
    int x = exchange(f, idx, height, height, 1, &r, &msg, &len);
    if (x < 0) {
        if (err) err->code = CMT_LIGHT_PROVIDER_ERR_BAD_LIGHT_BLOCK;
        if (err) err->reason = CMT_REJECT;
        return CMT_REJECT;
    }
    if (x > 0) {
        if (err) err->code = CMT_LIGHT_PROVIDER_ERR_NO_RESPONSE;
        return CMT_REJECT;
    }
    int rc = CMT_REJECT;
    if (r.n == 0) {
        if (err) err->code = CMT_LIGHT_PROVIDER_ERR_LIGHT_BLOCK_NOT_FOUND;
    } else if (r.n != 1 ||
               cmt_light_block_decode(r.lb[0], r.lb_len[0], f->block_protocol,
                                      out) != CMT_OK ||
               out->header.height != height) {
        f->undecodable++;
        if (err) { err->code = CMT_LIGHT_PROVIDER_ERR_BAD_LIGHT_BLOCK; err->reason = CMT_REJECT; }
    } else {
        rc = CMT_OK;
    }
    free(msg);
    return rc;
}

int nss_bf_fetch_window(void *ctx, size_t peer, int64_t from, int64_t to,
                        size_t max_count, cmt_light_block_buf_t **out,
                        size_t out_cap, size_t *out_n, bool *more)
{
    nss_bf_fetch_t *f = ctx;
    nss_bf_resp_t r;
    uint8_t *msg = NULL;
    size_t len = 0;
    if (!f || !out || !out_n || !more || max_count == 0 ||
        max_count > NSS_BF_M || out_cap < max_count)
        return CMT_FAULT;
    *out_n = 0;
    *more = false;
    int x = exchange(f, peer, from, to, (uint32_t)max_count, &r, &msg, &len);
    if (x != 0) return CMT_REJECT;       /* no usable answer: not asked again */
    /* more blocks than asked is the walk's BAD_ANSWER (above the count); here
     * it only cannot fit the caller's buffers */
    int rc = CMT_OK;
    if (r.n > out_cap) {
        f->undecodable++;
        rc = CMT_REJECT;
    } else {
        for (size_t i = 0; i < r.n; i++) {
            if (cmt_light_block_decode(r.lb[i], r.lb_len[i], f->block_protocol,
                                       out[i]) != CMT_OK) {
                f->undecodable++;
                rc = CMT_REJECT;
                break;
            }
        }
        if (rc == CMT_OK) {
            *out_n = r.n;
            *more = r.more;
        }
    }
    free(msg);
    return rc;
}

void nss_bf_fetch_reject(void *ctx, size_t peer, int reason, int64_t height)
{
    nss_bf_fetch_t *f = ctx;
    QGP_LOG_WARN(LOG_TAG, "backfill peer %s rejected at height %lld (reason %d)",
                 f && peer < f->n_peers ? f->peers[peer] : "?",
                 (long long)height, reason);
}
