/* Nodus Connect thin core — R2, contact requests (design rev 5 §1.4 R2 and
 * §6.4 F3 / F5 / F6).
 *
 * Wire bytes: messenger/codec/contact_request_codec.c compiled verbatim
 * (dht_serialize_contact_request, dht_deserialize_contact_request,
 * dht_verify_contact_request, dht_generate_requests_inbox_key,
 * dht_fingerprint_to_value_id, dht_contact_request_signing_preimage).
 *
 * THE SIGNING PREIMAGE (NC-1b). The app's send path and the codec's verify
 * both call dht_contact_request_signing_preimage
 * (messenger/codec/contact_request_codec.h); nc_request_build signs the
 * bytes that function returns — the app's own preimage, not a
 * reconstruction. It checks the final bytes with the codec's deserialize
 * and the codec verify's steps except the expiry comparison, which reads
 * the wall clock: the builder set expiry = now + TTL itself. The inbox
 * read still runs dht_verify_contact_request.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "nc_core.h"

#include "dht/shared/dht_contact_request.h"
#include "codec/contact_request_codec.h"
#include "crypto/hash/qgp_sha3.h"
#include "crypto/utils/qgp_log.h"

#include <stdlib.h>
#include <string.h>

#define LOG_TAG "NC_REQUEST"

/* The old value_id (F6) and the double-hashed inbox key are gone: the entry
 * belongs to its writer by the record itself, one entry per writer
 * (plan 4.7), and the label is SHA3-512("<fp>:requests") taken once
 * (nc_addr_requests). dht_generate_requests_inbox_key stays in the codec for
 * the messenger. */

int nc_request_build(const nc_keys_t *keys, const char *recipient_fp,
                     const char *message, const uint8_t *salt, uint64_t now,
                     uint8_t **out, size_t *out_len) {
    if (!keys || !out || !out_len || now == 0) return NC_ERR_ARG;
    *out = NULL;
    *out_len = 0;
    nodus_key_t chk_fp;
    if (nc_fp_parse(recipient_fp, &chk_fp) != 0) return NC_ERR_ARG;
    if (message && strnlen(message, 256) > 255) return NC_ERR_ARG;

    dht_contact_request_t *req = calloc(1, sizeof(*req));
    dht_contact_request_t *chk = calloc(1, sizeof(*chk));
    uint8_t *pre = NULL;
    size_t pre_len = 0;
    uint8_t *chk_pre = NULL;
    size_t chk_pre_len = 0;
    int rc = NC_ERR_INTERNAL;
    if (!req || !chk) goto done;

    /* The fields of dht_send_contact_request (dht_contact_request.c:62-97). */
    req->magic = DHT_CONTACT_REQUEST_MAGIC;
    req->timestamp = now;                         /* the caller's clock (nc_ctx_t now) */
    req->expiry = req->timestamp + DHT_CONTACT_REQUEST_DEFAULT_TTL;
    if (salt) {
        req->version = DHT_CONTACT_REQUEST_VERSION_SALT;
        memcpy(req->dht_salt, salt, DHT_CONTACT_SALT_SIZE_CR);
        req->has_dht_salt = true;
    } else {
        req->version = DHT_CONTACT_REQUEST_VERSION;
    }
    memcpy(req->sender_fingerprint, keys->fp, NC_FP_HEX_LEN);
    req->sender_fingerprint[NC_FP_HEX_LEN] = '\0';
    req->sender_name[0] = '\0';                 /* the web registers no name */
    memcpy(req->sender_dilithium_pubkey, keys->id.pk.bytes,
           DHT_DILITHIUM5_PUBKEY_SIZE);
    if (message) memcpy(req->message, message, strlen(message));

    /* The app's signing preimage (dht_send_contact_request signs exactly
     * these bytes, dht_verify_contact_request checks them). */
    if (dht_contact_request_signing_preimage(req, &pre, &pre_len) != 0)
        goto done;
    size_t sig_len = DHT_DILITHIUM5_SIG_MAX_SIZE;
    if (qgp_dsa87_sign(req->signature, &sig_len, pre, pre_len,
                       keys->id.sk.bytes) != 0)
        goto done;
    req->signature_len = sig_len;
    if (dht_serialize_contact_request(req, out, out_len) != 0) goto done;

    /* Check the final bytes with the codec's deserialize and verify steps,
     * except the expiry comparison, which reads the wall clock: this builder
     * set expiry = now + TTL itself. The inbox read still runs
     * dht_verify_contact_request. */
    char fp[NC_FP_HEX_LEN + 1];
    if (dht_deserialize_contact_request(*out, *out_len, chk) != 0 ||
        chk->magic != DHT_CONTACT_REQUEST_MAGIC ||
        chk->version < DHT_CONTACT_REQUEST_VERSION ||
        chk->version > DHT_CONTACT_REQUEST_VERSION_SALT ||
        qgp_sha3_512_fingerprint(chk->sender_dilithium_pubkey,
                                 DHT_DILITHIUM5_PUBKEY_SIZE, fp) != 0 ||
        strcmp(fp, chk->sender_fingerprint) != 0 ||
        dht_contact_request_signing_preimage(chk, &chk_pre, &chk_pre_len) != 0 ||
        qgp_dsa87_verify(chk->signature, chk->signature_len,
                         chk_pre, chk_pre_len, chk->sender_dilithium_pubkey) != 0 ||
        strcmp(chk->sender_fingerprint, keys->fp) != 0 ||
        chk->version != req->version ||
        strcmp(chk->message, req->message) != 0 ||
        (salt && memcmp(chk->dht_salt, salt, DHT_CONTACT_SALT_SIZE_CR) != 0)) {
        QGP_LOG_ERROR(LOG_TAG, "built request does not verify with the "
                      "codec — not published");
        free(*out);
        *out = NULL;
        *out_len = 0;
        goto done;
    }
    rc = NC_OK;

done:
    free(chk_pre);
    free(pre);
    free(req);
    free(chk);
    return rc;
}

/* The request is the own entry of the OPEN request box of the recipient
 * (nc_addr_requests): it ends 7 days from now, as the request's own expiry
 * does (plan 7.3). */
static int request_put(const nc_ctx_t *ctx, const char *recipient_fp,
                       const char *message, const uint8_t *salt, nc_put_t *put) {
    if (!ctx || !ctx->keys) return NC_ERR_ARG;
    uint8_t *bytes = NULL;
    size_t len = 0;
    nc_addr_t addr;
    if (nc_addr_requests(recipient_fp, NULL, &addr) != 0) return NC_ERR_ARG;
    int rc = nc_request_build(ctx->keys, recipient_fp, message, salt, ctx->now,
                              &bytes, &len);
    if (rc != NC_OK) return rc;
    nc_put_t local;
    if (!put) put = &local;
    rc = nc_put_blind(ctx, &addr, bytes, len, ctx->now + NC_LIFE_WEEK_SEC, put);
    free(bytes);
    if (rc == 0 && put->outcome != NODUS_DPUT_STORED) rc = NC_ERR_NOT_STORED;
    return rc;
}

int nc_request_send(const nc_ctx_t *ctx, const char *recipient_fp,
                    const char *message, const uint8_t *salt, nc_put_t *put) {
    return request_put(ctx, recipient_fp, message, salt, put);
}

int nc_request_accept(const nc_ctx_t *ctx, const char *requester_fp,
                      const uint8_t *salt_or_null, nc_put_t *put) {
    return request_put(ctx, requester_fp, NC_CONTACT_ACCEPTED_MSG,
                       salt_or_null, put);
}

int nc_request_cancel(const nc_ctx_t *ctx, const char *recipient_fp,
                      nc_put_t *put) {
    if (!ctx || !ctx->keys) return NC_ERR_ARG;
    nc_addr_t addr;
    if (nc_addr_requests(recipient_fp, NULL, &addr) != 0) return NC_ERR_ARG;
    bool nothing = false;
    int rc = nc_withdraw(ctx, &addr, &nothing, put);
    if (rc == 0 && !nothing && put && put->outcome != NODUS_DPUT_STORED)
        rc = NC_ERR_NOT_STORED;
    return rc;
}

void nc_requests_clear(nc_requests_t *r) {
    if (!r) return;
    free(r->items);
    r->items = NULL;
    r->count = 0;
}

/* One page of the box: every entry is checked and folded in; the page is
 * borrowed, so nothing of it is kept. */
typedef struct {
    nc_requests_t *out;
    size_t         cap;
    dht_contact_request_t *r;
    bool           failed;
} fold_t;

static int fold_page(void *user, const nc_row_t *rows, size_t n) {
    fold_t *f = user;
    nc_requests_t *out = f->out;
    for (size_t i = 0; i < n; i++) {
        const nc_row_t *v = &rows[i];
        /* a withdrawn entry has an empty body (plan 4.7) */
        if (v->data_len == 0) { out->cancelled++; continue; }
        dht_contact_request_t *r = f->r;
        memset(r, 0, sizeof(*r));
        nodus_key_t sender;
        if (dht_deserialize_contact_request(v->data, v->data_len, r) != 0 ||
            dht_verify_contact_request(r) != 0 ||
            nc_fp_parse(r->sender_fingerprint, &sender) != 0 ||
            memcmp(sender.bytes, v->owner_fp.bytes, NODUS_KEY_BYTES) != 0) {
            out->bad_request++;
            continue;
        }
        /* One entry per sender: the newest timestamp, the first read on a
         * tie (the order of a key's entries is by writer, so this is the
         * same on every device). */
        nc_request_t *slot = NULL;
        bool skip = false;
        for (size_t j = 0; j < out->count; j++) {
            if (strcmp(out->items[j].sender_fp, r->sender_fingerprint) == 0) {
                if (r->timestamp > out->items[j].timestamp) slot = &out->items[j];
                else skip = true;
                break;
            }
        }
        if (skip) continue;
        if (!slot) {
            if (out->count == f->cap) {
                size_t ncap = f->cap ? f->cap * 2 : 16;
                nc_request_t *grown = realloc(out->items, ncap * sizeof(*grown));
                if (!grown) { f->failed = true; return 1; }
                out->items = grown;
                f->cap = ncap;
            }
            slot = &out->items[out->count++];
        }
        memset(slot, 0, sizeof(*slot));
        memcpy(slot->sender_fp, r->sender_fingerprint, NC_FP_HEX_LEN);
        memcpy(slot->sender_name, r->sender_name, sizeof(slot->sender_name));
        slot->sender_name[sizeof(slot->sender_name) - 1] = '\0';
        memcpy(slot->message, r->message, sizeof(slot->message));
        slot->message[sizeof(slot->message) - 1] = '\0';
        slot->timestamp = r->timestamp;
        slot->expiry = r->expiry;
        slot->has_salt = r->has_dht_salt;
        if (r->has_dht_salt) memcpy(slot->salt, r->dht_salt, NC_SALT_LEN);
        slot->is_acceptance = strcmp(slot->message, NC_CONTACT_ACCEPTED_MSG) == 0;
    }
    return 0;
}

int nc_requests_fetch(const nc_ctx_t *ctx, nc_requests_t *out) {
    return nc_requests_fetch_from(ctx, NULL, out);
}

int nc_requests_fetch_from(const nc_ctx_t *ctx, const nodus_key_t *after,
                           nc_requests_t *out) {
    if (!out) return NC_ERR_ARG;
    memset(out, 0, sizeof(*out));
    if (!ctx || !ctx->keys) return NC_ERR_ARG;

    nc_addr_t addr;
    if (nc_addr_requests(ctx->keys->fp, NULL, &addr) != 0) return NC_ERR_ARG;
    fold_t f = { .out = out, .cap = 0, .r = calloc(1, sizeof(dht_contact_request_t)),
                 .failed = false };
    if (!f.r) return NC_ERR_INTERNAL;
    /* 9.3a: one step of the box, a page at a time, from `after`; the caller
     * keeps out->read.next and continues the box with it until out->read.more
     * is false. The memory held is the folded list, never the pages. */
    nc_read_open(ctx, &addr, fold_page, &f, after, &out->read);
    free(f.r);
    if (f.failed) {
        nc_requests_clear(out);
        return NC_ERR_INTERNAL;
    }
    /* UNREADABLE: a cut-short read is not "no requests"; what the pages read
     * held stays in the list (nc_core.h). */
    return NC_OK;
}
