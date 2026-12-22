/**
 * Nodus — DHT IPC frames (component split S5b)
 *
 * The encoders and the ONE strict decoder of the storage.sock control
 * plane (prefaces and control messages), linked by both ends: core's IPC
 * DHT backend (server/nodus_dht_backend_ipc.c) and the nodus-storage
 * runtime (dht/nodus_dht_ipc.c). Pure functions of their arguments — no
 * state, no I/O, no clock. Formats: dht/nodus_dht_ipc.h.
 *
 * @file nodus_dht_ipc_wire.c
 */

#include "dht/nodus_dht_ipc.h"
#include "protocol/nodus_cbor.h"

#include <string.h>

/* ── Encoders ────────────────────────────────────────────────────── */

static size_t enc_done(const cbor_encoder_t *enc) {
    return enc->error ? 0 : cbor_encoder_len(enc);
}

size_t nodus_dht_ipc_encode_origin(const nodus_dht_ipc_preface_t *pf,
                                   uint8_t *buf, size_t cap) {
    if (!pf || !buf) return 0;
    bool client = pf->origin.kind == NODUS_DHT_ORIGIN_CLIENT;
    if (pf->origin.slot < 0) return 0;
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, cap);
    cbor_encode_map(&enc, client ? 7 : 8);
    cbor_encode_cstr(&enc, "q");  cbor_encode_cstr(&enc, NODUS_DHT_IPC_Q_ORIGIN);
    cbor_encode_cstr(&enc, "v");  cbor_encode_uint(&enc, NODUS_DHT_IPC_VERSION);
    cbor_encode_cstr(&enc, "k");  cbor_encode_uint(&enc, client ? 0 : 1);
    cbor_encode_cstr(&enc, "s");  cbor_encode_uint(&enc, (uint64_t)pf->origin.slot);
    cbor_encode_cstr(&enc, "g");  cbor_encode_uint(&enc, pf->origin.gen);
    cbor_encode_cstr(&enc, "b");  cbor_encode_bstr(&enc, pf->boot, NODUS_DHT_IPC_BOOT_LEN);
    cbor_encode_cstr(&enc, "fp"); cbor_encode_bstr(&enc, pf->fp.bytes, NODUS_KEY_BYTES);
    if (!client) {
        cbor_encode_cstr(&enc, "ip");
        cbor_encode_cstr(&enc, pf->ip);
    }
    return enc_done(&enc);
}

size_t nodus_dht_ipc_encode_ctl(const uint8_t boot[NODUS_DHT_IPC_BOOT_LEN],
                                uint8_t *buf, size_t cap) {
    if (!boot || !buf) return 0;
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, cap);
    cbor_encode_map(&enc, 3);
    cbor_encode_cstr(&enc, "q"); cbor_encode_cstr(&enc, NODUS_DHT_IPC_Q_CTL);
    cbor_encode_cstr(&enc, "v"); cbor_encode_uint(&enc, NODUS_DHT_IPC_VERSION);
    cbor_encode_cstr(&enc, "b"); cbor_encode_bstr(&enc, boot, NODUS_DHT_IPC_BOOT_LEN);
    return enc_done(&enc);
}

size_t nodus_dht_ipc_encode_routing(const nodus_dht_peer_addr_t *r, int n,
                                    uint8_t *buf, size_t cap) {
    if (!buf || n < 0 || n > NODUS_DHT_IPC_ROUTING_MAX || (n > 0 && !r))
        return 0;
    cbor_encoder_t enc;
    cbor_encoder_init(&enc, buf, cap);
    cbor_encode_map(&enc, 2);
    cbor_encode_cstr(&enc, "q"); cbor_encode_cstr(&enc, NODUS_DHT_IPC_Q_ROUTING);
    cbor_encode_cstr(&enc, "r");
    cbor_encode_array(&enc, (size_t)n);
    for (int i = 0; i < n; i++) {
        if (strnlen(r[i].ip, sizeof(r[i].ip)) >= sizeof(r[i].ip)) return 0;
        cbor_encode_array(&enc, 3);
        cbor_encode_bstr(&enc, r[i].node_id.bytes, NODUS_KEY_BYTES);
        cbor_encode_cstr(&enc, r[i].ip);
        cbor_encode_uint(&enc, r[i].tcp_port);
    }
    return enc_done(&enc);
}

size_t nodus_dht_ipc_encode_roles(const nodus_inter_role_list_t *a,
                                  bool ok, uint8_t *buf, size_t cap) {
    if (a) return nodus_inter_roles_encode(NODUS_DHT_IPC_Q_ROLES,a,ok,buf,cap);
    if (!buf) return 0;
    cbor_encoder_t e; cbor_encoder_init(&e, buf, cap);
    cbor_encode_map(&e, 1);
    cbor_encode_cstr(&e, "q"); cbor_encode_cstr(&e, NODUS_DHT_IPC_Q_ROLES);
    return enc_done(&e);
}

size_t nodus_dht_ipc_encode_status(const nodus_dht_ipc_msg_t *a,
                                   uint8_t *buf, size_t cap) {
    if (!buf) return 0;
    cbor_encoder_t e; cbor_encoder_init(&e, buf, cap);
    cbor_encode_map(&e, a ? 5 : 1);
    cbor_encode_cstr(&e, "q"); cbor_encode_cstr(&e, NODUS_DHT_IPC_Q_STATUS);
    if (a) {
        cbor_encode_cstr(&e, "co"); cbor_encode_bool(&e, a->chain_open);
        cbor_encode_cstr(&e, "h"); cbor_encode_uint(&e, a->height);
        cbor_encode_cstr(&e, "ci"); cbor_encode_bstr(&e, a->chain_id, 32);
        cbor_encode_cstr(&e, "ch"); cbor_encode_bool(&e, a->chain_here);
    }
    return enc_done(&e);
}

size_t nodus_dht_ipc_encode_name_query(uint64_t ask, const nodus_key_t *fp,
                                       uint8_t *buf, size_t cap) {
    if (!fp || !buf) return 0;
    cbor_encoder_t e; cbor_encoder_init(&e, buf, cap);
    cbor_encode_map(&e, 3);
    cbor_encode_cstr(&e, "q"); cbor_encode_cstr(&e, NODUS_DHT_IPC_Q_NAME);
    cbor_encode_cstr(&e, "t"); cbor_encode_uint(&e, ask);
    cbor_encode_cstr(&e, "fp"); cbor_encode_bstr(&e, fp->bytes, NODUS_KEY_BYTES);
    return enc_done(&e);
}

static bool name_ok(uint64_t v) {
    return v == KAD_NAME_HAS || v == KAD_NAME_NONE || v == KAD_NAME_UNREADABLE;
}

size_t nodus_dht_ipc_encode_name(uint64_t ask, kad_name_t name,
                                 uint8_t *buf, size_t cap) {
    if (!buf || !name_ok((uint64_t)name)) return 0;
    cbor_encoder_t e; cbor_encoder_init(&e, buf, cap);
    cbor_encode_map(&e, 3);
    cbor_encode_cstr(&e, "q"); cbor_encode_cstr(&e, NODUS_DHT_IPC_Q_NAME);
    cbor_encode_cstr(&e, "t"); cbor_encode_uint(&e, ask);
    cbor_encode_cstr(&e, "n"); cbor_encode_uint(&e, (uint64_t)name);
    return enc_done(&e);
}

size_t nodus_dht_ipc_encode_ack(int slot, uint64_t gen, uint64_t bytes,
                                uint8_t *buf, size_t cap) {
    if (!buf || slot < 0) return 0;
    cbor_encoder_t e; cbor_encoder_init(&e, buf, cap);
    cbor_encode_map(&e, 4);
    cbor_encode_cstr(&e, "q"); cbor_encode_cstr(&e, NODUS_DHT_IPC_Q_ACK);
    cbor_encode_cstr(&e, "s"); cbor_encode_uint(&e, (uint64_t)slot);
    cbor_encode_cstr(&e, "g"); cbor_encode_uint(&e, gen);
    cbor_encode_cstr(&e, "n"); cbor_encode_uint(&e, bytes);
    return enc_done(&e);
}

/* ── The decoder ─────────────────────────────────────────────────── */

/* Keys, one bit each. */
enum {
    K_Q  = 1u << 0,  K_V  = 1u << 1,  K_K  = 1u << 2,  K_S  = 1u << 3,
    K_G  = 1u << 4,  K_B  = 1u << 5,  K_FP = 1u << 6,  K_IP = 1u << 7,
    K_R  = 1u << 8,  K_OK = 1u << 9,  K_VA = 1u << 10, K_ST = 1u << 11,
    K_CO = 1u << 12, K_H  = 1u << 13, K_CI = 1u << 14, K_CH = 1u << 15,
    K_T  = 1u << 16, K_N  = 1u << 17
};

static bool key_is(const cbor_item_t *k, const char *s) {
    size_t n = strlen(s);
    return k->tstr.len == n && memcmp(k->tstr.ptr, s, n) == 0;
}

static bool copy_tstr(const cbor_item_t *v, char *out, size_t cap) {
    if (v->type != CBOR_ITEM_TSTR || v->tstr.len >= cap) return false;
    /* No NUL inside: it is used as a C string. */
    if (memchr(v->tstr.ptr, '\0', v->tstr.len) != NULL) return false;
    memcpy(out, v->tstr.ptr, v->tstr.len);
    out[v->tstr.len] = '\0';
    return true;
}

static bool copy_bstr(const cbor_item_t *v, uint8_t *out, size_t len) {
    if (v->type != CBOR_ITEM_BSTR || v->bstr.len != len) return false;
    memcpy(out, v->bstr.ptr, len);
    return true;
}

static bool get_uint(const cbor_item_t *v, uint64_t *out) {
    if (v->type != CBOR_ITEM_UINT) return false;
    *out = v->uint_val;
    return true;
}

static bool get_bool(const cbor_item_t *v, bool *out) {
    if (v->type != CBOR_ITEM_BOOL) return false;
    *out = v->bool_val;
    return true;
}

static int decode_fps(cbor_decoder_t *dec, nodus_key_t *out, size_t max,
                      size_t *count) {
    cbor_item_t arr = cbor_decode_next(dec);
    if (arr.type != CBOR_ITEM_ARRAY || arr.count > max) return -1;
    for (size_t i = 0; i < arr.count; i++) {
        cbor_item_t e = cbor_decode_next(dec);
        if (!copy_bstr(&e, out[i].bytes, NODUS_KEY_BYTES)) return -1;
    }
    *count = arr.count;
    return 0;
}

static int decode_routing(cbor_decoder_t *dec, nodus_dht_ipc_msg_t *out,
                          nodus_dht_peer_addr_t *rt, int rt_max) {
    cbor_item_t arr = cbor_decode_next(dec);
    if (arr.type != CBOR_ITEM_ARRAY || !rt || rt_max < 0 ||
        arr.count > (size_t)rt_max || arr.count > NODUS_DHT_IPC_ROUTING_MAX)
        return -1;
    for (size_t i = 0; i < arr.count; i++) {
        cbor_item_t e = cbor_decode_next(dec);
        if (e.type != CBOR_ITEM_ARRAY || e.count != 3) return -1;
        cbor_item_t id = cbor_decode_next(dec);
        cbor_item_t ip = cbor_decode_next(dec);
        cbor_item_t tp = cbor_decode_next(dec);
        memset(&rt[i], 0, sizeof(rt[i]));
        if (!copy_bstr(&id, rt[i].node_id.bytes, NODUS_KEY_BYTES) ||
            !copy_tstr(&ip, rt[i].ip, sizeof(rt[i].ip)) ||
            tp.type != CBOR_ITEM_UINT || tp.uint_val > UINT16_MAX)
            return -1;
        rt[i].tcp_port = (uint16_t)tp.uint_val;
    }
    out->routing_count = (int)arr.count;
    return 0;
}

bool nodus_dht_ipc_is_control(const uint8_t *p, size_t len) {
    cbor_decoder_t dec;
    if (!p) return false;
    cbor_decoder_init(&dec, p, len);
    cbor_item_t m = cbor_decode_next(&dec);
    if (m.type != CBOR_ITEM_MAP) return false;
    for (size_t i = 0; i < m.count && !dec.error; i++) {
        cbor_item_t k = cbor_decode_next(&dec);
        if (k.type == CBOR_ITEM_TSTR && key_is(&k, "q")) {
            cbor_item_t v = cbor_decode_next(&dec);
            return v.type == CBOR_ITEM_TSTR && v.tstr.len >= 3 &&
                   memcmp(v.tstr.ptr, "ds_", 3) == 0;
        }
        cbor_decode_skip(&dec);
    }
    return false;
}

int nodus_dht_ipc_decode(const uint8_t *p, size_t len, nodus_dht_ipc_msg_t *out,
                         nodus_dht_peer_addr_t *rt, int rt_max) {
    if (!out) return -1;
    memset(out, 0, sizeof(*out));
    if (!p || len == 0) return -1;

    cbor_decoder_t dec;
    cbor_decoder_init(&dec, p, len);
    cbor_item_t m = cbor_decode_next(&dec);
    if (m.type != CBOR_ITEM_MAP || m.count == 0 || m.count > 8) return -1;

    unsigned seen = 0;
    char q[16] = {0};
    uint64_t v_ver = 0, v_kind = 0, v_slot = 0, v_gen = 0, v_n = 0;
    nodus_dht_ipc_msg_t tmp;
    memset(&tmp, 0, sizeof(tmp));

    for (size_t i = 0; i < m.count; i++) {
        cbor_item_t k = cbor_decode_next(&dec);
        if (k.type != CBOR_ITEM_TSTR) return -1;
        unsigned bit = key_is(&k, "va") ? K_VA : key_is(&k, "st") ? K_ST
                     : key_is(&k, "r") ? K_R : 0;
        if (bit) {
            /* The array is decoded in place (it is the value). */
            int rc;
            if (seen & bit) return -1;
            if (bit == K_VA)
                rc = decode_fps(&dec, tmp.roles.validators, DNAC_MAX_VALIDATORS,
                                &tmp.roles.validator_count);
            else if (bit == K_ST)
                rc = decode_fps(&dec, tmp.roles.storage, DNA_V2_STORAGE_SET_CAP,
                                &tmp.roles.storage_count);
            else
                rc = decode_routing(&dec, &tmp, rt, rt_max);
            if (rc != 0) return -1;
            seen |= bit;
            continue;
        }
        cbor_item_t v = cbor_decode_next(&dec);
        bool ok;
        if (key_is(&k, "q")) {
            bit = K_Q;  ok = copy_tstr(&v, q, sizeof(q));
        } else if (key_is(&k, "v")) {
            bit = K_V;  ok = get_uint(&v, &v_ver);
        } else if (key_is(&k, "k")) {
            bit = K_K;  ok = get_uint(&v, &v_kind);
        } else if (key_is(&k, "s")) {
            bit = K_S;  ok = get_uint(&v, &v_slot);
        } else if (key_is(&k, "g")) {
            bit = K_G;  ok = get_uint(&v, &v_gen);
        } else if (key_is(&k, "t")) {
            bit = K_T;  ok = get_uint(&v, &tmp.ask);
        } else if (key_is(&k, "n")) {
            bit = K_N;  ok = get_uint(&v, &v_n);
        } else if (key_is(&k, "b")) {
            bit = K_B;  ok = copy_bstr(&v, tmp.boot, NODUS_DHT_IPC_BOOT_LEN);
        } else if (key_is(&k, "fp")) {
            bit = K_FP; ok = copy_bstr(&v, tmp.fp.bytes, NODUS_KEY_BYTES);
        } else if (key_is(&k, "ip")) {
            bit = K_IP; ok = copy_tstr(&v, tmp.preface.ip, sizeof(tmp.preface.ip));
        } else if (key_is(&k, "ok")) {
            bit = K_OK; ok = get_bool(&v, &tmp.ok);
        } else if (key_is(&k, "co")) {
            bit = K_CO; ok = get_bool(&v, &tmp.chain_open);
        } else if (key_is(&k, "ch")) {
            bit = K_CH; ok = get_bool(&v, &tmp.chain_here);
        } else if (key_is(&k, "h")) {
            bit = K_H;  ok = get_uint(&v, &tmp.height);
        } else if (key_is(&k, "ci")) {
            bit = K_CI; ok = copy_bstr(&v, tmp.chain_id, sizeof(tmp.chain_id));
        } else {
            return -1;
        }
        if (!ok || (seen & bit)) return -1;
        seen |= bit;
    }
    if (dec.error || dec.pos != len || !(seen & K_Q)) return -1;

    if (strcmp(q, NODUS_DHT_IPC_Q_ROLES) == 0) {
        if (seen != K_Q && seen != (K_Q | K_H | K_OK | K_VA | K_ST)) return -1;
        tmp.type = NODUS_DHT_IPC_MSG_ROLES;
        tmp.answer = (seen & K_OK) != 0;
        tmp.roles.height = tmp.height;
        if (tmp.answer && !tmp.ok &&
            (tmp.roles.validator_count || tmp.roles.storage_count))
            return -1;
    } else if (strcmp(q, NODUS_DHT_IPC_Q_STATUS) == 0) {
        if (seen != K_Q && seen != (K_Q | K_CO | K_H | K_CI | K_CH)) return -1;
        tmp.type = NODUS_DHT_IPC_MSG_STATUS;
        tmp.answer = (seen & K_CH) != 0;
    } else if (strcmp(q, NODUS_DHT_IPC_Q_NAME) == 0) {
        if (seen != (K_Q | K_T | K_FP) && seen != (K_Q | K_T | K_N)) return -1;
        tmp.type = NODUS_DHT_IPC_MSG_NAME;
        tmp.answer = (seen & K_N) != 0;
        if (tmp.answer && !name_ok(v_n)) return -1;
        tmp.name = (kad_name_t)v_n;
    } else if (strcmp(q, NODUS_DHT_IPC_Q_ACK) == 0) {
        if (seen != (K_Q | K_S | K_G | K_N) || v_slot >= NODUS_MAX_SESSIONS)
            return -1;
        tmp.type = NODUS_DHT_IPC_MSG_ACK;
        tmp.slot = (int)v_slot;
        tmp.gen = v_gen;
        tmp.bytes = v_n;
    } else if (strcmp(q, NODUS_DHT_IPC_Q_ORIGIN) == 0) {
        unsigned common = K_Q | K_V | K_K | K_S | K_G | K_B | K_FP;
        if (v_ver != NODUS_DHT_IPC_VERSION) return -1;
        if (v_kind == 0) {
            if (seen != common || v_slot >= NODUS_MAX_SESSIONS) return -1;
            tmp.preface.origin.kind = NODUS_DHT_ORIGIN_CLIENT;
        } else if (v_kind == 1) {
            if (seen != (common | K_IP) || v_slot >= NODUS_MAX_INTER_SESSIONS)
                return -1;
            tmp.preface.origin.kind = NODUS_DHT_ORIGIN_INTER;
        } else {
            return -1;
        }
        if (v_gen == 0) return -1;   /* 0 = a cleared slot, never a session */
        tmp.preface.origin.slot = (int)v_slot;
        tmp.preface.origin.gen = v_gen;
        tmp.preface.fp = tmp.fp;
        memcpy(tmp.preface.boot, tmp.boot, NODUS_DHT_IPC_BOOT_LEN);
        tmp.type = NODUS_DHT_IPC_MSG_ORIGIN;
    } else if (strcmp(q, NODUS_DHT_IPC_Q_CTL) == 0) {
        if (seen != (K_Q | K_V | K_B) || v_ver != NODUS_DHT_IPC_VERSION)
            return -1;
        tmp.type = NODUS_DHT_IPC_MSG_CTL;
    } else if (strcmp(q, NODUS_DHT_IPC_Q_ROUTING) == 0) {
        if (seen != (K_Q | K_R)) return -1;
        tmp.type = NODUS_DHT_IPC_MSG_ROUTING;
    } else {
        return -1;
    }
    *out = tmp;
    return 0;
}
