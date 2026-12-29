/**
 * @file nodus/src/client/nodus_light_provider.c
 * @brief The light client's pinned provider over `dnac_light_block` —
 *        see nodus_light_provider.h for the contract, the error mapping
 *        and the deviations.
 *
 * Reference @v0.38.26: light/provider/provider.go:9-29,
 * light/provider/errors.go:1-29, light/provider/http/http.go (the shape
 * this replaces: ChainID :59-62, LightBlock :66-98, the error regexps
 * :18-21 and their mapping :148-152 / :194-198).
 * Governing records: docs/plans/decisions/2026-10-16-dnac-light-block-
 * rpc.md (APPROVED), docs/plans/decisions/2026-10-16-kurultay-25-
 * summary.md items 2 and 8, pin decision docs/plans/decisions/
 * 2026-09-30-cometbft-pin-v0.38.26.md.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "client/nodus_light_provider.h"

#include "dnac/cmt_light_block.h"
#include "protocol/nodus_cbor.h"
#include "crypto/utils/qgp_log.h"

#include <stdlib.h>
#include <string.h>

#define LOG_TAG "LIGHT-PROVIDER"

bool nodus_light_provider_config_pinned(const nodus_client_config_t *cfg)
{
    if (cfg == NULL) {
        return false;
    }
    /* a key per address (server_pins) is pinned by itself: nodus_client_init
     * accepts it without the general list, and every dial passes only the
     * key of its own address */
    if (cfg->server_pins != NULL && cfg->server_count > 0) {
        return true;
    }
    return cfg->pinned_server_fps != NULL && cfg->pinned_server_fp_count > 0;
}

/* ── D4 memory (nodus_light_provider.h, MEMORY) ──────────────────────── */

void nodus_light_provider_release(nodus_light_provider_t *p)
{
    if (p == NULL) {
        return;
    }
    free(p->mem);
    p->mem        = NULL;
    p->mem_len    = 0;
    p->mem_height = 0;
    memset(&p->mem_node, 0, sizeof(p->mem_node));
}

bool nodus_light_provider_set_memory(nodus_light_provider_t *p, bool on)
{
    if (p == NULL) {
        return false;
    }
    if (!on) {
        nodus_light_provider_release(p);
    }
    p->remember = on;
    return true;
}

/* Keep the block just received at the stated height `height`, for the node
 * the client is connected to. `gen0` is the connection generation read
 * BEFORE the request: a different value now (or no session) means a
 * reconnect happened in between and the bytes may not be from the node whose
 * key is read below, so nothing is kept. The key hash is read between two
 * reads of the generation for the same reason. A failure here only means
 * "not remembered": the block itself was already decoded and is returned. */
static void lp_remember(nodus_light_provider_t *p, int64_t height,
                        const uint8_t *lb, size_t lb_len, uint64_t gen0)
{
    nodus_key_t fp;
    uint8_t    *copy;

    if (gen0 == 0 || lb == NULL || lb_len == 0) {
        return;
    }
    if (nodus_client_conn_generation(p->client) != gen0 ||
        nodus_client_server_fp(p->client, &fp) != 0 ||
        nodus_client_conn_generation(p->client) != gen0) {
        return;
    }
    copy = malloc(lb_len);
    if (copy == NULL) {
        return;                         /* no memory: asked again next time */
    }
    memcpy(copy, lb, lb_len);
    nodus_light_provider_release(p);
    p->mem        = copy;
    p->mem_len    = lb_len;
    p->mem_height = height;
    p->mem_node   = fp;
}

/* The answer from memory: true and `*rc` set (CMT_OK with `out` filled) when
 * the memory holds exactly this stated height from the node the client is
 * connected to now. A stored copy that no longer decodes is dropped and the
 * request goes to the node. */
static bool lp_from_memory(nodus_light_provider_t *p, int64_t height,
                           cmt_light_block_buf_t *out, int *rc)
{
    nodus_key_t fp;

    if (!p->remember || p->mem == NULL || height <= 0 ||
        p->mem_height != height) {
        return false;
    }
    if (nodus_client_server_fp(p->client, &fp) != 0 ||
        memcmp(fp.bytes, p->mem_node.bytes, sizeof(fp.bytes)) != 0) {
        return false;                   /* another node (or none): ask */
    }
    if (cmt_light_block_decode(p->mem, p->mem_len, p->block_protocol,
                               out) != CMT_OK) {
        nodus_light_provider_release(p);
        (void)cmt_light_block_buf_reset(out);
        return false;
    }
    p->mem_hits++;
    *rc = CMT_OK;
    return true;
}

int nodus_light_provider_map_error(int rc, int server_err,
                                   cmt_light_provider_error_t *err)
{
    int code;

    if (err) {
        err->code   = CMT_LIGHT_PROVIDER_ERR_NONE;
        err->reason = CMT_OK;
    }
    if (rc == 0) {
        return CMT_OK;
    }
    if (server_err == NODUS_ERR_NOT_FOUND) {
        code = CMT_LIGHT_PROVIDER_ERR_LIGHT_BLOCK_NOT_FOUND; /* errors.go:12-15 */
    } else if (server_err == NODUS_ERR_HEIGHT_TOO_HIGH) {
        code = CMT_LIGHT_PROVIDER_ERR_HEIGHT_TOO_HIGH;       /* errors.go:9-11  */
    } else if (server_err == NODUS_ERR_RATE_LIMITED) {
        /* DEVIATION (header): a busy node's refusal is the benign class —
         * the reference's only transient-refusal path, the timed-out retry
         * loop, ends in ErrNoResponse (http.go:200-210, errors.go:16-18) */
        code = CMT_LIGHT_PROVIDER_ERR_NO_RESPONSE;
    } else if (server_err != 0) {
        code = CMT_LIGHT_PROVIDER_ERR_NONE;      /* the node refused: unnamed */
    } else if (rc == NODUS_ERR_TIMEOUT || rc == -1) {
        /* errors.go:16-18; rc == -1 here is a DEVIATION (header) */
        code = CMT_LIGHT_PROVIDER_ERR_NO_RESPONSE;
    } else if (rc == NODUS_ERR_PROTOCOL_ERROR) {
        code = CMT_LIGHT_PROVIDER_ERR_BAD_LIGHT_BLOCK;       /* errors.go:21-29 */
    } else {
        code = CMT_LIGHT_PROVIDER_ERR_NONE;
    }
    if (err) {
        err->code = code;
        if (code == CMT_LIGHT_PROVIDER_ERR_BAD_LIGHT_BLOCK) {
            err->reason = CMT_REJECT;
        }
    }
    return CMT_REJECT;
}

/* provider.go:12-13 — ChainID(): the configured value (http.go:59-62). */
static int lp_chain_id(void *ctx, const uint8_t **out, size_t *out_len)
{
    const nodus_light_provider_t *p = (const nodus_light_provider_t *)ctx;

    if (p == NULL || out == NULL || out_len == NULL) {
        return CMT_FAULT;
    }
    *out     = p->chain_id;
    *out_len = p->chain_id_len;
    return CMT_OK;
}

/* provider.go:15-25 — LightBlock(height): "0 - the latest". */
static int lp_light_block(void *ctx, int64_t height,
                          cmt_light_block_buf_t *out,
                          cmt_light_provider_error_t *err)
{
    nodus_light_provider_t *p = (nodus_light_provider_t *)ctx;
    uint64_t                h = 0;
    uint8_t                *lb = NULL;
    size_t                  lb_len = 0;
    int                     server_err = 0;
    uint64_t                gen0;
    int                     rc;

    if (err) {
        err->code   = CMT_LIGHT_PROVIDER_ERR_NONE;
        err->reason = CMT_OK;
    }
    if (p == NULL || p->client == NULL || out == NULL || height < 0) {
        return CMT_FAULT;           /* "height must be >= 0" — caller error */
    }
    if (cmt_light_block_buf_reset(out) != CMT_OK) {
        return CMT_FAULT;
    }
    /* Kurultay #25 item 8 — checked at init, held on every call */
    if (!nodus_light_provider_config_pinned(&p->client->config)) {
        QGP_LOG_ERROR(LOG_TAG, "light_block: the client is not pinned");
        return CMT_FAULT;
    }

    /* D4: the second request for the same stated height, from the same
     * node, is answered from the copy of the first */
    {
        int mrc = CMT_OK;
        if (lp_from_memory(p, height, out, &mrc)) {
            return mrc;
        }
    }

    gen0 = nodus_client_conn_generation(p->client);
    rc = nodus_client_dnac_light_block(p->client, (uint64_t)height, &h,
                                       &lb, &lb_len, &server_err);
    if (rc != 0) {
        QGP_LOG_DEBUG(LOG_TAG, "light_block h=%lld: rc=%d node=%d",
                      (long long)height, rc, server_err);
        if (server_err == NODUS_ERR_HEIGHT_TOO_HIGH) p->too_high = height;
        return nodus_light_provider_map_error(rc, server_err, err);
    }

    rc = cmt_light_block_decode(lb, lb_len, p->block_protocol, out);
    /* only a block that decoded, at the height that was stated (never "the
     * newest", height 0), is kept */
    if (rc == CMT_OK && p->remember && height > 0 &&
        h == (uint64_t)height) {
        lp_remember(p, height, lb, lb_len, gen0);
    }
    free(lb);
    if (rc == CMT_REJECT) {
        QGP_LOG_DEBUG(LOG_TAG, "light_block h=%llu: the light block does "
                      "not decode", (unsigned long long)h);
        if (err) {
            err->code   = CMT_LIGHT_PROVIDER_ERR_BAD_LIGHT_BLOCK;
            err->reason = CMT_REJECT;
        }
        return CMT_REJECT;
    }
    if (rc != CMT_OK) {
        cmt_light_block_buf_reset(out);
        return CMT_FAULT;
    }
    return CMT_OK;
}

/* The reply of dnac_light_evidence: ONE map holding "st" (a uint). Strict:
 * a map, "st" present exactly once and a uint, nothing refused to walk, and
 * nothing after the map (a trailing byte is a malformed reply). */
bool nodus_light_provider_evidence_reply_ok(const uint8_t *r, size_t rl,
                                            uint64_t *st)
{
    cbor_decoder_t dec;
    cbor_item_t    m;
    bool           have = false;

    cbor_decoder_init(&dec, r, rl);
    m = cbor_decode_next(&dec);
    if (m.type != CBOR_ITEM_MAP || m.count > 16u) {
        return false;
    }
    for (size_t i = 0; i < m.count; i++) {
        cbor_item_t k = cbor_decode_next(&dec);
        if (k.type != CBOR_ITEM_TSTR) {
            return false;
        }
        if (k.tstr.len == 2u && memcmp(k.tstr.ptr, "st", 2) == 0) {
            cbor_item_t v = cbor_decode_next(&dec);
            if (v.type != CBOR_ITEM_UINT || have) {
                return false;
            }
            *st = v.uint_val;
            have = true;
        } else {
            cbor_decode_skip(&dec);
        }
    }
    return have && !dec.error && dec.pos == rl;
}

/* HF-10 (operator 2026-12-07) — what settles an evidence on a node: the node
 * answered "st" 0 (held / already known / not in force) or 1 (provably
 * invalid). 2 (not judgeable now), an error frame (a rate limit is one), a
 * transport failure and a malformed reply leave the evidence unsettled. */
bool nodus_light_provider_evidence_settled(int rc, const uint8_t *reply,
                                           size_t reply_len)
{
    uint64_t st = 0;

    if (rc != 0 || reply == NULL ||
        !nodus_light_provider_evidence_reply_ok(reply, reply_len, &st)) {
        return false;
    }
    return st <= 1u;
}

/* HF-10 §5.4 — send one light-client-attack evidence over THIS provider's
 * pinned session. @return true when the node SETTLED it (st 0 or 1,
 * nodus_light_provider_evidence_settled); everything else is false. */
static bool lp_send_evidence(nodus_light_provider_t *p, const uint8_t *body,
                             size_t body_len)
{
    uint8_t *args = NULL;
    uint8_t *reply = NULL;
    size_t   reply_len = 0, args_len;
    uint64_t st = 0;
    bool     settled;
    int      rc;
    cbor_encoder_t enc;

    if (!nodus_light_provider_config_pinned(&p->client->config)) {
        QGP_LOG_ERROR(LOG_TAG, "evidence: the client is not pinned — not sent");
        return false;
    }
    args = malloc(body_len + 16u);                 /* "ev" key + bstr head */
    if (args == NULL) {
        QGP_LOG_WARN(LOG_TAG, "evidence: out of memory — not sent");
        return false;
    }
    cbor_encoder_init(&enc, args, body_len + 16u);
    cbor_encode_cstr(&enc, "ev");
    cbor_encode_bstr(&enc, body, body_len);
    args_len = cbor_encoder_len(&enc);
    if (args_len == 0u) {
        QGP_LOG_WARN(LOG_TAG, "evidence: request does not encode — not sent");
        free(args);
        return false;
    }
    p->evidence_sent++;
    rc = nodus_client_dnac_query_raw(p->client, "dnac_light_evidence", args,
                                     args_len, 1u, &reply, &reply_len);
    free(args);
    if (rc != 0) {
        QGP_LOG_WARN(LOG_TAG, "evidence not delivered (rc=%d)", rc);
        free(reply);
        return false;
    }
    if (!nodus_light_provider_evidence_reply_ok(reply, reply_len, &st)) {
        QGP_LOG_WARN(LOG_TAG, "evidence: the node's reply is malformed");
        free(reply);
        return false;
    }
    settled = nodus_light_provider_evidence_settled(rc, reply, reply_len);
    free(reply);
    p->evidence_acked++;
    QGP_LOG_INFO(LOG_TAG, "evidence answered (node st=%llu, %s)",
                 (unsigned long long)st,
                 settled ? "settled" : "not settled — resent on the "
                 "client's next locked call");
    return settled;
}

/* A send applies to a light-client-attack evidence with a body, over a
 * connected client. */
static bool lp_sendable(const nodus_light_provider_t *p,
                        const cmt_pb_evidence_t *ev)
{
    return ev->has_light_client_attack_evidence && p->client != NULL &&
           ev->light_client_attack_evidence.data != NULL &&
           ev->light_client_attack_evidence.len > 0u &&
           nodus_client_is_ready(p->client);
}

/* The LOCAL RECORD of ReportEvidence (Kurultay #25 item 2), alone. */
static int lp_record_evidence(void *ctx, const cmt_pb_evidence_t *ev)
{
    nodus_light_provider_t *p = (nodus_light_provider_t *)ctx;

    if (p == NULL || ev == NULL) {
        return CMT_FAULT;
    }
    p->evidence_recorded++;
    QGP_LOG_WARN(LOG_TAG, "evidence reported (local record #%llu, "
                 "duplicate-vote=%d, light-client-attack=%d)",
                 (unsigned long long)p->evidence_recorded,
                 ev->has_duplicate_vote_evidence ? 1 : 0,
                 ev->has_light_client_attack_evidence ? 1 : 0);
    return CMT_OK;
}

/* HF-10 resend row: ONE send, `*settled` as the node answered. */
static int lp_send_evidence_row(void *ctx, const cmt_pb_evidence_t *ev,
                                bool *settled)
{
    nodus_light_provider_t *p = (nodus_light_provider_t *)ctx;

    if (p == NULL || ev == NULL || settled == NULL) {
        return CMT_FAULT;
    }
    *settled = false;
    if (lp_sendable(p, ev)) {
        *settled = lp_send_evidence(p, ev->light_client_attack_evidence.data,
                                    ev->light_client_attack_evidence.len);
    }
    return CMT_OK;
}

/* provider.go:27-28 — ReportEvidence: the LOCAL RECORD (Kurultay #25 item 2,
 * unchanged), then — HF-10 §5.4 — ONE best-effort send of a light-client-
 * attack evidence over the pinned session. A failed send changes nothing.
 * The light client itself uses the two rows above instead (record once,
 * resend until settled); this row keeps its contract for every other
 * caller. */
static int lp_report_evidence(void *ctx, const cmt_pb_evidence_t *ev)
{
    nodus_light_provider_t *p = (nodus_light_provider_t *)ctx;
    bool                    settled = false;

    if (lp_record_evidence(ctx, ev) != CMT_OK) {
        return CMT_FAULT;
    }
    (void)lp_send_evidence_row(p, ev, &settled);
    return CMT_OK;
}

int nodus_light_provider_init(nodus_light_provider_t *p,
                              nodus_client_t *client,
                              const uint8_t *chain_id, size_t chain_id_len,
                              uint64_t block_protocol,
                              cmt_light_provider_t *table)
{
    if (p == NULL || client == NULL || table == NULL ||
        (chain_id == NULL && chain_id_len != 0)) {
        return CMT_FAULT;
    }
    memset(p, 0, sizeof(*p));
    memset(table, 0, sizeof(*table));
    if (!nodus_light_provider_config_pinned(&client->config)) {
        QGP_LOG_ERROR(LOG_TAG, "init: refused — the client has no server "
                      "key pin (a light provider is pinned only)");
        return CMT_REJECT;
    }
    if (chain_id_len == 0 || chain_id_len > sizeof(p->chain_id)) {
        QGP_LOG_ERROR(LOG_TAG, "init: chain id length %llu out of range",
                      (unsigned long long)chain_id_len);
        return CMT_REJECT;
    }
    p->client         = client;
    memcpy(p->chain_id, chain_id, chain_id_len);
    p->chain_id_len   = chain_id_len;
    p->block_protocol = block_protocol;

    table->ctx             = p;
    table->chain_id        = lp_chain_id;
    table->light_block     = lp_light_block;
    table->report_evidence = lp_report_evidence;
    table->record_evidence = lp_record_evidence;
    table->send_evidence   = lp_send_evidence_row;
    return CMT_OK;
}
