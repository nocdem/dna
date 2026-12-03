/* Nodus Connect thin core — R5, the 1:1 outbox (daily bucket) and the ACK
 * (design rev 5 §1.4 R5, §5 G10 / G11).
 *
 * Wire bytes: messenger/codec/seal_multi_codec.c (2-recipient Seal),
 * messenger/codec/offline_queue_codec.c (day blob, ACK key, ACK value),
 * messenger/codec/dm_outbox_codec.c (bucket key), messenger/dna_api.c
 * (Seal decode, authorship) — all compiled verbatim.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "nc_core.h"

#include "codec/seal_multi_codec.h"
#include "codec/offline_queue_codec.h"
#include "dht/shared/dht_dm_outbox.h"
#include "dht/shared/dht_offline_queue.h"
#include "dna_api.h"
#include "crypto/hash/qgp_sha3.h"           /* qgp_sha3_256: blob hash */
#include "crypto/utils/qgp_types.h"
#include "crypto/utils/qgp_log.h"
#include "crypto/utils/qgp_platform.h"      /* qgp_secure_memzero */
#include "crypto/nodus_identity.h"

#include <json-c/json.h>
#include <stdlib.h>
#include <string.h>

#define LOG_TAG "NC_OUTBOX"

/* SHA3-512 of the bucket key string (nodus_ops_put_str / _get_str). */
static int outbox_key(const char *sender_fp, const char *recipient_fp,
                      uint64_t day, const uint8_t salt[NC_SALT_LEN],
                      nodus_key_t *key) {
    char s[512];
    if (dht_dm_outbox_make_key(sender_fp, recipient_fp, day, salt, s,
                               sizeof(s)) != 0)
        return -1;
    nc_key_str(s, key);
    return 0;
}

int nc_outbox_build(const nc_keys_t *keys, const nc_peer_t *peer,
                    const nc_outmsg_t *msgs, size_t n,
                    uint8_t **blob, size_t *blob_len, uint8_t *alg_out) {
    if (!keys || !peer || !blob || !blob_len || (n > 0 && !msgs))
        return NC_ERR_ARG;
    *blob = NULL;
    *blob_len = 0;
    if (n == 0 || n > NC_OUTBOX_MAX_MESSAGES) return NC_ERR_ARG;

    /* All-or-nothing algorithm (messages.c:411-446): this identity always
     * has an ML-KEM key; ML-KEM is used only if the peer's record has one. */
    uint8_t alg = peer->has_mlkem ? (uint8_t)QGP_KEY_TYPE_MLKEM1024
                                  : (uint8_t)QGP_KEY_TYPE_KEM1024;
    uint8_t *pubkeys[2];
    if (alg == QGP_KEY_TYPE_MLKEM1024) {
        pubkeys[0] = (uint8_t *)keys->mlkem_pk;      /* sender first */
        pubkeys[1] = (uint8_t *)peer->mlkem_pk;
    } else {
        pubkeys[0] = (uint8_t *)keys->kyber_pk;
        pubkeys[1] = (uint8_t *)peer->kyber_pk;
    }
    if (alg_out) *alg_out = alg;

    /* The encoder takes a qgp_key_t; it reads public_key and private_key
     * (seal_multi_codec.c). The key bytes stay in nc_keys_t. */
    qgp_key_t sign_key;
    memset(&sign_key, 0, sizeof(sign_key));
    sign_key.type = QGP_KEY_TYPE_DSA87;
    sign_key.public_key = (uint8_t *)keys->id.pk.bytes;
    sign_key.public_key_size = QGP_DSA87_PUBLICKEYBYTES;
    sign_key.private_key = (uint8_t *)keys->id.sk.bytes;
    sign_key.private_key_size = QGP_DSA87_SECRETKEYBYTES;

    dht_offline_message_t *om = calloc(n, sizeof(*om));
    if (!om) return NC_ERR_INTERNAL;
    int rc = NC_ERR_INTERNAL;
    size_t built = 0;
    for (size_t i = 0; i < n; i++) {
        if (!msgs[i].text) { rc = NC_ERR_ARG; goto done; }
        uint8_t *ct = NULL;
        size_t ct_len = 0;
        if (messenger_encrypt_multi_recipient(msgs[i].text,
                                              strlen(msgs[i].text), pubkeys, 2,
                                              &sign_key, msgs[i].timestamp,
                                              alg, &ct, &ct_len) != 0) {
            /* native skips a message it cannot seal (messages.c:475-478);
             * the web refuses the whole blob instead, so the caller never
             * believes a message went out that did not. */
            goto done;
        }
        om[built].seq_num = msgs[i].seq;
        om[built].timestamp = msgs[i].timestamp;
        om[built].expiry = msgs[i].timestamp + DNA_DM_OUTBOX_TTL;
        om[built].sender = strdup(keys->fp);
        om[built].recipient = strdup(peer->fp);
        om[built].ciphertext = ct;
        om[built].ciphertext_len = ct_len;
        built++;
        if (!om[built - 1].sender || !om[built - 1].recipient) goto done;
    }
    if (dht_serialize_messages(om, built, blob, blob_len) != 0) goto done;
    rc = NC_OK;

done:
    dht_offline_messages_free(om, built);
    memset(&sign_key, 0, sizeof(sign_key));
    return rc;
}

int nc_outbox_publish(const nc_ctx_t *ctx, const nc_peer_t *peer,
                      const uint8_t salt[NC_SALT_LEN], uint64_t day,
                      const nc_outmsg_t *msgs, size_t n, uint8_t *alg_out) {
    if (!ctx || !ctx->keys || !peer || !salt) return NC_ERR_ARG;
    /* CORE-04: no salt, no send (messages.c:517-529) — `salt` is required
     * by the signature above; dht_dm_outbox_make_key refuses NULL too. */
    nodus_key_t key;
    if (outbox_key(ctx->keys->fp, peer->fp, day, salt, &key) != 0)
        return NC_ERR_ARG;
    uint8_t *blob = NULL;
    size_t len = 0;
    int rc = nc_outbox_build(ctx->keys, peer, msgs, n, &blob, &len, alg_out);
    if (rc != NC_OK) return rc;
    rc = nc_put(ctx, &key, blob, len, NODUS_VALUE_EPHEMERAL, DNA_DM_OUTBOX_TTL,
                nodus_identity_value_id(&ctx->keys->id));
    free(blob);
    return rc;
}

/* messenger/src/reaction/reaction_json.c dna_reaction_parse_target /
 * dna_reaction_parse_op, mirrored (that file is not in this build): the
 * value after `"<name>":"` up to the next '"'. */
static int reaction_field(const char *s, const char *prefix, size_t min_out,
                          char *out, size_t out_len) {
    if (out_len < min_out) return -1;
    const char *p = strstr(s, prefix);
    if (!p) return -1;
    p += strlen(prefix);
    const char *end = strchr(p, '"');
    if (!end) return -1;
    size_t len = (size_t)(end - p);
    if (len >= out_len) return -1;
    memcpy(out, p, len);
    out[len] = '\0';
    return 0;
}

/* messenger_transport.c:741-748 */
static bool is_reaction(const char *s) {
    char target[65], op[8];
    if (reaction_field(s, "\"target\":\"", 65, target, sizeof(target)) != 0 ||
        strlen(target) != 64)                  /* reaction_json.c :15 */
        return false;
    for (int i = 0; i < 64; i++) {
        char c = target[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
              (c >= 'A' && c <= 'F')))
            return false;
    }
    if (reaction_field(s, "\"op\":\"", 8, op, sizeof(op)) != 0) return false;
    return strcmp(op, "add") == 0 || strcmp(op, "remove") == 0;
}

int nc_plaintext_is_chat(const uint8_t *pt, size_t len) {
    int kind = nc_plaintext_kind(pt, len);
    return kind == NC_MSG_CHAT ? 1 : kind < 0 ? -1 : 0;
}

int nc_plaintext_kind(const uint8_t *pt, size_t len) {
    if (!pt || len == 0) return -1;
    char *s = malloc(len + 1);                 /* the app's NUL, :727-732 */
    if (!s) return -1;                         /* unknown: counted dropped */
    memcpy(s, pt, len);
    s[len] = '\0';
    /* The app sniffs a reaction first (messenger_transport.c:741-748), then
     * reads "type" anyway (:751): a delete returns early (:809), a call
     * signal is routed away (:760) and a group invite overrides the type
     * (:772) — so those win over the sniff, as here. */
    int kind = is_reaction(s) ? NC_MSG_REACTION : NC_MSG_CHAT;
    json_object *j = json_tokener_parse(s);
    json_object *jt = NULL;
    if (j && json_object_object_get_ex(j, "type", &jt)) {
        const char *t = json_object_get_string(jt);
        if (t && strcmp(t, "delete") == 0)
            kind = NC_MSG_DELETE;
        else if (t && (strcmp(t, "call_signal") == 0 ||
                       strcmp(t, "group_invite") == 0 ||
                       strcmp(t, "groupinvite") == 0))
            kind = 0;
        /* the chat screen's cards (chat_screen.dart:2012-2046): an object
         * whose "type" is exactly that string, on a chat message */
        else if (kind == NC_MSG_CHAT &&
                 json_object_is_type(jt, json_type_string) &&
                 strcmp(t, "token_transfer") == 0)
            kind = NC_MSG_TRANSFER;              /* web 0.1.90: a payment card */
        else if (kind == NC_MSG_CHAT &&
                 json_object_is_type(jt, json_type_string) &&
                 (strcmp(t, "media_ref") == 0 ||
                  strcmp(t, "image_attachment") == 0))
            kind = 0;
    }
    if (j) json_object_put(j);
    qgp_secure_memzero(s, len);
    free(s);
    return kind;
}

void nc_inbox_clear(nc_inbox_t *in) {
    if (!in) return;
    nc_read_clear(&in->read);
    for (size_t i = 0; i < in->count; i++) free(in->items[i].plaintext);
    free(in->items);
    in->items = NULL;
    in->count = 0;
}

/* The key of one day bucket of `peer`'s outbox to this identity and its
 * owner (the peer is the sender, this identity the recipient —
 * dht_dm_outbox_sync_day). 0 / -1. */
static int outbox_day_key(const nc_ctx_t *ctx, const nc_peer_t *peer,
                          const uint8_t salt[NC_SALT_LEN], uint64_t day,
                          nodus_key_t *key, nodus_key_t *owner) {
    if (outbox_key(peer->fp, ctx->keys->fp, day, salt, key) != 0 ||
        nc_fp_parse(peer->fp, owner) != 0)
        return -1;
    return 0;
}

static int outbox_day_finish(const nc_ctx_t *ctx, const nc_peer_t *peer,
                             const uint8_t *skip_blob, nc_inbox_t *out);

int nc_outbox_fetch_day(const nc_ctx_t *ctx, const nc_peer_t *peer,
                        const uint8_t salt[NC_SALT_LEN], uint64_t day,
                        const uint8_t *skip_blob, nc_inbox_t *out) {
    if (!out) return NC_ERR_ARG;
    memset(out, 0, sizeof(*out));
    if (!ctx || !ctx->keys || !peer || !salt) return NC_ERR_ARG;

    nodus_key_t key, owner;
    if (outbox_day_key(ctx, peer, salt, day, &key, &owner) != 0)
        return NC_ERR_ARG;
    nc_read_one(ctx, &key, &owner, &out->read);
    return outbox_day_finish(ctx, peer, skip_blob, out);
}

int nc_outbox_fetch_days(const nc_ctx_t *ctx, const nc_peer_t *peer,
                         const uint8_t salt[NC_SALT_LEN],
                         const nc_outbox_day_req_t *days, size_t n,
                         nc_inbox_t *outs, int *rcs) {
    if (!outs || !rcs || !days || n == 0 || n > NC_READ_MANY_MAX)
        return NC_ERR_ARG;
    memset(outs, 0, n * sizeof(*outs));
    for (size_t i = 0; i < n; i++) rcs[i] = NC_ERR_ARG;
    if (!ctx || !ctx->keys || !peer || !salt) return NC_ERR_ARG;

    /* The days whose key derives (the single call answers NC_ERR_ARG for
     * the others without reading), compacted for one pipelined read. */
    nodus_key_t keys[NC_READ_MANY_MAX], owners[NC_READ_MANY_MAX];
    nc_read_t reads[NC_READ_MANY_MAX];
    size_t at[NC_READ_MANY_MAX], m = 0;
    for (size_t i = 0; i < n; i++) {
        if (outbox_day_key(ctx, peer, salt, days[i].day, &keys[m],
                           &owners[m]) != 0)
            continue;
        at[m++] = i;
    }
    if (m > 0 && nc_read_owner_many(ctx, keys, owners, m, reads) != NC_OK)
        return NC_ERR_INTERNAL;           /* m is within 1..NC_READ_MANY_MAX */
    for (size_t j = 0; j < m; j++) {
        nc_inbox_t *out = &outs[at[j]];
        out->read = reads[j];
        rcs[at[j]] = outbox_day_finish(ctx, peer, days[at[j]].skip_blob, out);
    }
    return NC_OK;
}

/* Everything nc_outbox_fetch_day does after its read (out->read set): the
 * blob hash, the skip, the codec, and per message the decrypt, the
 * authorship gate and the chat / other / dropped split. Shared by
 * nc_outbox_fetch_day and nc_outbox_fetch_days. */
static int outbox_day_finish(const nc_ctx_t *ctx, const nc_peer_t *peer,
                             const uint8_t *skip_blob, nc_inbox_t *out) {
    if (out->read.outcome != NC_FOUND) return NC_OK;

    dht_offline_message_t *msgs = NULL;
    size_t count = 0;
    const nodus_value_t *v = out->read.value;
    if (qgp_sha3_256(v->data, v->data_len, out->blob) != 0) {
        nc_read_clear(&out->read);
        out->read.outcome = NC_UNREADABLE;
        out->read.why = NC_WHY_BAD_RECORD;
        return NC_OK;
    }
    if (skip_blob && memcmp(skip_blob, out->blob, sizeof(out->blob)) == 0) {
        nc_read_clear(&out->read);            /* outcome FOUND is kept */
        out->unchanged = true;
        return NC_OK;
    }
    if (dht_deserialize_messages(v->data, v->data_len, &msgs, &count) != 0) {
        nc_read_clear(&out->read);
        out->read.outcome = NC_UNREADABLE;
        out->read.why = NC_WHY_BAD_RECORD;
        return NC_OK;
    }
    nc_read_clear(&out->read);                /* outcome FOUND is kept */
    uint8_t peer_fp_bin[64];
    {
        nodus_key_t k;
        nc_fp_parse(peer->fp, &k);
        memcpy(peer_fp_bin, k.bytes, sizeof(peer_fp_bin));
    }
    out->items = count ? calloc(count, sizeof(nc_inmsg_t)) : NULL;
    if (count && !out->items) {
        dht_offline_messages_free(msgs, count);
        return NC_ERR_INTERNAL;
    }
    dna_context_t *dctx = dna_context_new();
    if (!dctx) {
        dht_offline_messages_free(msgs, count);
        nc_inbox_clear(out);
        return NC_ERR_INTERNAL;
    }
    for (size_t i = 0; i < count; i++) {
        uint8_t *pt = NULL, *claimed = NULL, *sig = NULL;
        size_t pt_len = 0, claimed_len = 0, sig_len = 0;
        uint64_t ts = 0;
        int ok = dna_decrypt_message_raw_alg(dctx, msgs[i].ciphertext,
                                             msgs[i].ciphertext_len,
                                             ctx->keys->kyber_sk,
                                             ctx->keys->mlkem_sk,
                                             &pt, &pt_len, &claimed,
                                             &claimed_len, &sig, &sig_len,
                                             &ts) == DNA_OK &&
                 pt && pt_len > 0;
        /* Authorship gate (messenger_transport.c:645-716): the claimed
         * sender must be the peer whose outbox this is, and the signature
         * must verify under the peer's verified ML-DSA key. */
        ok = ok && claimed && claimed_len == 64 && sig && sig_len > 0 &&
             memcmp(claimed, peer_fp_bin, 64) == 0 &&
             dna_verify_seal_authorship(pt, pt_len, sig, sig_len,
                                        peer->dsa_pk, sizeof(peer->dsa_pk),
                                        claimed, NULL) == DNA_OK;
        int kind = ok ? nc_plaintext_kind(pt, pt_len) : -1;
        if (kind == 0) {
            /* authentic, but a control payload / card the page does not
             * handle: not text for the UI */
            out->other++;
            qgp_secure_memzero(pt, pt_len);
        } else if (kind > 0) {
            /* chat text, a reaction, a delete notice (web 0.1.89) or a
             * payment card (0.1.90) */
            nc_inmsg_t *m = &out->items[out->count++];
            m->seq = msgs[i].seq_num;
            m->sender_timestamp = ts;
            m->plaintext = pt;
            m->plaintext_len = pt_len;
            m->kind = kind;
            pt = NULL;
        } else {
            out->dropped++;
            if (pt) qgp_secure_memzero(pt, pt_len);
        }
        free(pt);
        free(claimed);
        free(sig);
    }
    dna_context_free(dctx);
    dht_offline_messages_free(msgs, count);
    return NC_OK;
}

/* SHA3-512(dht_generate_ack_key(...)): the codec hashes the base string,
 * nodus_ops_put / _get hash those 64 bytes again (nodus_ops.c:116-126). */
static int ack_key(const char *recipient, const char *sender,
                   const uint8_t salt[NC_SALT_LEN], nodus_key_t *key) {
    uint8_t k64[64];
    if (dht_generate_ack_key(recipient, sender, salt, k64) != 0) return -1;
    nc_key_bytes(k64, sizeof(k64), key);
    return 0;
}

int nc_ack_publish(const nc_ctx_t *ctx, const char *peer_fp,
                   const uint8_t salt[NC_SALT_LEN], uint64_t ack_ts) {
    if (!ctx || !ctx->keys || !peer_fp || !salt || ack_ts == 0)
        return NC_ERR_ARG;
    nodus_key_t chk, key;
    if (nc_fp_parse(peer_fp, &chk) != 0) return NC_ERR_ARG;
    /* I am the recipient (ACK owner), the peer the sender (:136-138). */
    if (ack_key(ctx->keys->fp, peer_fp, salt, &key) != 0) return NC_ERR_ARG;
    /* The value: 8 bytes big-endian unix seconds — dht_ack_value_encode,
     * the function dht_publish_ack calls (NC-1b). The app puts its clock
     * there (dht_offline_queue.c:148); the web puts the newest sender
     * timestamp it has stored (nc_core.h), which the app's sender reads the
     * same way (a newer value marks its pending messages received,
     * dna_engine_listeners.c:866-895). */
    uint8_t value[8];
    dht_ack_value_encode(ack_ts, value);
    return nc_put(ctx, &key, value, sizeof(value), NODUS_VALUE_EPHEMERAL,
                  DHT_ACK_TTL, 1 /* value_id 1, :160-163 */);
}

/* The key of `peer`'s ACK for this identity's messages and its owner (the
 * peer: it is the recipient of those messages, :136-138). 0 / -1. */
static int ack_read_key(const nc_ctx_t *ctx, const char *peer_fp,
                        const uint8_t salt[NC_SALT_LEN],
                        nodus_key_t *key, nodus_key_t *owner) {
    if (!ctx || !ctx->keys || !salt || nc_fp_parse(peer_fp, owner) != 0 ||
        ack_key(peer_fp, ctx->keys->fp, salt, key) != 0)
        return -1;
    return 0;
}

static void ack_finish(nc_read_t *raw, uint64_t *ack_ts);

void nc_ack_read(const nc_ctx_t *ctx, const char *peer_fp,
                 const uint8_t salt[NC_SALT_LEN], nc_read_t *raw,
                 uint64_t *ack_ts) {
    if (ack_ts) *ack_ts = 0;
    if (!raw) return;
    memset(raw, 0, sizeof(*raw));
    nodus_key_t owner, key;
    if (ack_read_key(ctx, peer_fp, salt, &key, &owner) != 0) {
        raw->outcome = NC_UNREADABLE;
        raw->why = NC_WHY_BAD_RECORD;
        return;
    }
    nc_read_one(ctx, &key, &owner, raw);
    ack_finish(raw, ack_ts);
}

/* Everything nc_ack_read does after its read (raw set): the 8-byte value
 * and its decode. Shared by nc_ack_read and nc_contact_reads_many. */
static void ack_finish(nc_read_t *raw, uint64_t *ack_ts) {
    if (raw->outcome != NC_FOUND) return;
    const nodus_value_t *v = raw->value;
    if (v->data_len != 8) {                     /* ack_listen_callback */
        nc_read_clear(raw);
        raw->outcome = NC_UNREADABLE;
        raw->why = NC_WHY_BAD_RECORD;
        return;
    }
    /* dht_ack_value_decode — what the app's ACK listener calls (NC-1b). */
    uint64_t t = dht_ack_value_decode(v->data);
    if (ack_ts) *ack_ts = t;
    nc_read_clear(raw);
}

/* One read of an nc_contact_reads_many call: whose, and which (day < 0 =
 * the ACK, else the index into that contact's days). */
typedef struct {
    size_t contact;
    int    day;
} reads_slot_t;

int nc_contact_reads_many(const nc_ctx_t *ctx, nc_contact_reads_t *c,
                          size_t n) {
    if (!c || n == 0 || n > NC_CONTACT_READS_MAX) return NC_ERR_ARG;
    for (size_t i = 0; i < n; i++)
        if (!c[i].days || !c[i].outs || !c[i].rcs || c[i].n_days == 0 ||
            c[i].n_days > NC_READ_MANY_MAX)
            return NC_ERR_ARG;
    for (size_t i = 0; i < n; i++) {
        c[i].rc = NC_OK;
        memset(&c[i].ack, 0, sizeof(c[i].ack));
        c[i].ack_ts = 0;
        memset(c[i].outs, 0, c[i].n_days * sizeof(*c[i].outs));
        for (size_t d = 0; d < c[i].n_days; d++) c[i].rcs[d] = NC_ERR_ARG;
    }
    if (!ctx || !ctx->keys) return NC_ERR_ARG;

    /* Every key of every contact, in order — [ACK, day 0, day 1, ...] per
     * contact — each with its owner, the peer (the same key and owner
     * nc_ack_read / nc_outbox_fetch_day derive). A key that does not
     * derive is answered as the single call answers it, without a read:
     * the ACK UNREADABLE(BAD_RECORD), a day NC_ERR_ARG. */
    nodus_key_t  *keys   = calloc(NC_CONTACT_READS_KEYS, sizeof(*keys));
    nodus_key_t  *owners = calloc(NC_CONTACT_READS_KEYS, sizeof(*owners));
    nc_read_t    *reads  = calloc(NC_CONTACT_READS_KEYS, sizeof(*reads));
    reads_slot_t *slots  = calloc(NC_CONTACT_READS_KEYS, sizeof(*slots));
    if (!keys || !owners || !reads || !slots) {
        free(keys); free(owners); free(reads); free(slots);
        return NC_ERR_INTERNAL;
    }
    size_t m = 0;
    for (size_t i = 0; i < n; i++) {
        if (!c[i].peer || !c[i].salt) {
            /* nc_outbox_fetch_days refuses the whole contact; nc_ack_read
             * answers UNREADABLE(BAD_RECORD) without a read. */
            c[i].rc = NC_ERR_ARG;
            c[i].ack.outcome = NC_UNREADABLE;
            c[i].ack.why = NC_WHY_BAD_RECORD;
            continue;
        }
        if (ack_read_key(ctx, c[i].peer->fp, c[i].salt, &keys[m],
                         &owners[m]) == 0) {
            slots[m].contact = i;
            slots[m].day = -1;
            m++;
        } else {
            c[i].ack.outcome = NC_UNREADABLE;
            c[i].ack.why = NC_WHY_BAD_RECORD;
        }
        for (size_t d = 0; d < c[i].n_days; d++) {
            if (outbox_day_key(ctx, c[i].peer, c[i].salt, c[i].days[d].day,
                               &keys[m], &owners[m]) != 0)
                continue;
            slots[m].contact = i;
            slots[m].day = (int)d;
            m++;
        }
    }

    /* The reads, NC_READ_MANY_MAX keys per nc_read_owner_many call (its
     * first pages pipelined NC_READ_PIPELINE at once, each key read exactly
     * as nc_read_one reads it); each answer is finished at once by the code
     * the single calls run, so at most one call's raw rows are held. */
    int rc = NC_OK;
    for (size_t w = 0; w < m; w += NC_READ_MANY_MAX) {
        size_t k = m - w < NC_READ_MANY_MAX ? m - w : NC_READ_MANY_MAX;
        if (nc_read_owner_many(ctx, &keys[w], &owners[w], k, &reads[w]) != NC_OK) {
            rc = NC_ERR_INTERNAL;        /* k is within 1..NC_READ_MANY_MAX */
            break;
        }
        for (size_t j = w; j < w + k; j++) {
            nc_contact_reads_t *e = &c[slots[j].contact];
            if (slots[j].day < 0) {
                e->ack = reads[j];
                ack_finish(&e->ack, &e->ack_ts);
            } else {
                size_t d = (size_t)slots[j].day;
                e->outs[d].read = reads[j];
                e->rcs[d] = outbox_day_finish(ctx, e->peer,
                                              e->days[d].skip_blob,
                                              &e->outs[d]);
            }
        }
    }
    free(keys); free(owners); free(reads); free(slots);
    return rc;               /* every outs[d] is the caller's to clear     */
}
