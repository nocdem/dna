/**
 * Nodus — Tier 1 Protocol (Nodus-Nodus, UDP 4000)
 *
 * CBOR encode/decode of the cluster heartbeat: ping, pong.
 */

#include "protocol/nodus_tier1.h"
#include "protocol/nodus_cbor.h"
#include "core/nodus_map_keys.h"

#include <string.h>

#include "crypto/utils/qgp_safe_string.h"   /* Phase 03: unsafe-string poison guard */

/* ── Encode functions ────────────────────────────────────────────── */

/* {"t": txn, "y": type, "q": method, "a" or "r": {"id": node id}} */
static int encode_id(uint32_t txn, char type, const char *method,
                     const char *body, const nodus_key_t *node_id,
                     uint8_t *buf, size_t cap, size_t *out_len) {
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, cap);
    cbor_encode_map(&enc, 4);
    cbor_encode_cstr(&enc, "t");  cbor_encode_uint(&enc, txn);
    cbor_encode_cstr(&enc, "y");  cbor_encode_tstr(&enc, &type, 1);
    cbor_encode_cstr(&enc, "q");  cbor_encode_cstr(&enc, method);
    cbor_encode_cstr(&enc, body);
    cbor_encode_map(&enc, 1);
    cbor_encode_cstr(&enc, "id");
    cbor_encode_bstr(&enc, node_id->bytes, NODUS_KEY_BYTES);
    size_t len = cbor_encoder_len(&enc);
    if (len == 0) return -1;
    *out_len = len;
    return 0;
}

int nodus_t1_ping(uint32_t txn, const nodus_key_t *node_id,
                   uint8_t *buf, size_t cap, size_t *out_len) {
    return encode_id(txn, 'q', "ping", "a", node_id, buf, cap, out_len);
}

int nodus_t1_pong(uint32_t txn, const nodus_key_t *node_id,
                   uint8_t *buf, size_t cap, size_t *out_len) {
    return encode_id(txn, 'r', "pong", "r", node_id, buf, cap, out_len);
}

/* ── Decode ──────────────────────────────────────────────────────── */

/* The map of "a" or "r": its "id", every other field skipped. */
static int decode_id(cbor_decoder_t *dec, nodus_tier1_msg_t *msg) {
    cbor_item_t map = cbor_decode_next(dec);
    if (map.type != CBOR_ITEM_MAP) return 0;
    nodus_map_keys_t ks;
    memset(&ks, 0, sizeof(ks));
    for (size_t i = 0; i < map.count; i++) {
        cbor_item_t key = cbor_decode_next(dec);
        if (key.type != CBOR_ITEM_TSTR) { cbor_decode_skip(dec); continue; }
        if (nodus_map_key_once(&ks, key.tstr.ptr, key.tstr.len) != 0)
            return -1;
        if (key.tstr.len == 2 && memcmp(key.tstr.ptr, "id", 2) == 0) {
            cbor_item_t val = cbor_decode_next(dec);
            if (val.type == CBOR_ITEM_BSTR && val.bstr.len == NODUS_KEY_BYTES)
                memcpy(msg->node_id.bytes, val.bstr.ptr, NODUS_KEY_BYTES);
        } else {
            cbor_decode_skip(dec);
        }
    }
    return 0;
}

/* Duplicate keys (P0-A, 2026-09-28): every map refuses a repeated text key
 * (nodus_map_key_once). No encoder in this file repeats a key. */
static int t1_decode_body(const uint8_t *buf, size_t len, nodus_tier1_msg_t *msg) {
    cbor_decoder_t dec;
    cbor_decoder_init(&dec, buf, len);

    cbor_item_t top = cbor_decode_next(&dec);
    if (top.type != CBOR_ITEM_MAP) return -1;
    nodus_map_keys_t ks;
    memset(&ks, 0, sizeof(ks));

    for (size_t i = 0; i < top.count; i++) {
        cbor_item_t key = cbor_decode_next(&dec);
        if (key.type != CBOR_ITEM_TSTR) { cbor_decode_skip(&dec); continue; }
        if (nodus_map_key_once(&ks, key.tstr.ptr, key.tstr.len) != 0)
            return -1;
        char k = key.tstr.len == 1 ? key.tstr.ptr[0] : '\0';

        if (k == 't') {
            cbor_item_t val = cbor_decode_next(&dec);
            if (val.type == CBOR_ITEM_UINT)
                msg->txn_id = (uint32_t)val.uint_val;
        } else if (k == 'y') {
            cbor_item_t val = cbor_decode_next(&dec);
            if (val.type == CBOR_ITEM_TSTR && val.tstr.len >= 1)
                msg->type = val.tstr.ptr[0];
        } else if (k == 'q') {
            cbor_item_t val = cbor_decode_next(&dec);
            if (val.type == CBOR_ITEM_TSTR) {
                size_t clen = val.tstr.len < sizeof(msg->method) - 1 ?
                              val.tstr.len : sizeof(msg->method) - 1;
                memcpy(msg->method, val.tstr.ptr, clen);
                msg->method[clen] = '\0';
            }
        } else if (k == 'a' || k == 'r') {
            if (decode_id(&dec, msg) != 0) return -1;
        } else {
            cbor_decode_skip(&dec);
        }
    }

    return dec.error ? -1 : 0;
}

int nodus_t1_decode(const uint8_t *buf, size_t len, nodus_tier1_msg_t *msg) {
    if (!buf || !msg) return -1;
    memset(msg, 0, sizeof(*msg));
    if (t1_decode_body(buf, len, msg) != 0) {
        memset(msg, 0, sizeof(*msg));
        return -1;
    }
    return 0;
}
