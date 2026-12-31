/* Nodus Connect thin core — R4, the own contact list ("<fp>:contactlist"),
 * design rev 5 §1.4 R4; thin-core decision S3/S5 (UNREADABLE never leads to
 * a write) and Q1 (only words generated in this session create a record).
 *
 * Every byte is the app's code, compiled verbatim:
 *   messenger/codec/contactlist_codec.c  JSON v2 (serialize / parse) and
 *                                         the CLST blob (encode / parse,
 *                                         moved out of dht_contactlist.c
 *                                         by NC-1b)
 *   messenger/dna_api.c                  self-Seal (dna_encrypt_message_raw_alg,
 *                                         method 3 = ML-KEM-1024), decode,
 *                                         authorship
 * What is new here is only the orchestration: read in the same call as the
 * write, merge-only (never fewer entries; the desktop defect of an empty
 * local list overwriting the DHT list, messenger/BUGS.md:38, is not
 * carried), and the Q1 gate for the first list.
 *
 * Nodus Connect has no round-3 Kyber path (decision
 * 2026-12-31-connect-mlkem-only.md): the list is written with method 3 and
 * opened with method 3 only. A valid record whose Seal header says method 2
 * is recognised (nc_contactlist_t old_format) and never opened; the contacts
 * of the device are written again in the new format by nc_contactlist_add.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "nc_core.h"

#include "codec/contactlist_codec.h"
#include "dht/client/dht_contactlist.h"
#include "dna_api.h"
#include "crypto/utils/qgp_log.h"
#include "crypto/utils/qgp_types.h"
#include "crypto/nodus_identity.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LOG_TAG "NC_CLIST"

/* The Seal header (dna_api.c dna_enc_header_t, packed): magic[8], version,
 * enc_key_type, recipient_count, message_type, encrypted_size[4],
 * signature_size[4] = 20 bytes. Byte 9 is the method of the Seal: 2 = round-3
 * Kyber1024, 3 = ML-KEM-1024. Only the magic and that byte are read here. */
#define SEAL_HEADER_LEN 20
#define SEAL_METHOD_AT   9

/* true: `enc` is a Seal whose header says method 2. It is only recognised,
 * never opened. */
static bool seal_is_old_method(const uint8_t *enc, size_t len) {
    return len >= SEAL_HEADER_LEN && memcmp(enc, "PQSIGENC", 8) == 0 &&
           enc[SEAL_METHOD_AT] == (uint8_t)QGP_KEY_TYPE_KEM1024;
}

/* The list is the OWNED record of the table K2 label "contactlist"
 * (nc_addr_contactlist, plan 7.3). */

void nc_contactlist_clear(nc_contactlist_t *l) {
    if (!l) return;
    nc_read_clear(&l->read);
    if (l->items) {
        memset(l->items, 0, l->count * sizeof(*l->items));
        free(l->items);
    }
    l->items = NULL;
    l->count = 0;
    l->invalid = 0;
    l->timestamp = 0;
    l->old_format = false;
}

static void free_parsed(char **contacts, uint8_t **salts, size_t count) {
    for (size_t i = 0; i < count; i++) {
        if (contacts) free(contacts[i]);
        if (salts && salts[i]) { memset(salts[i], 0, NC_SALT_LEN); free(salts[i]); }
    }
    free(contacts);
    free(salts);
}

/* dht_contactlist_fetch steps 3-6 on `blob`, keys = the own identity.
 * 0 and `out` filled (items, count, invalid, timestamp); 1 when the blob
 * parses and its Seal says method 2 (out->old_format set, nothing opened);
 * or -1. */
static int decode_blob(const nc_keys_t *keys, const uint8_t *blob, size_t len,
                       nc_contactlist_t *out) {
    const uint8_t *enc = NULL;
    uint32_t enc_len = 0;
    if (dht_contactlist_blob_parse(blob, len, NULL, NULL, &enc, &enc_len) != 0)
        return -1;
    if (seal_is_old_method(enc, enc_len)) {
        out->old_format = true;
        return 1;
    }

    dna_context_t *dctx = dna_context_new();
    if (!dctx) return -1;
    uint8_t *pt = NULL, *sender = NULL, *sig = NULL;
    size_t pt_len = 0, sender_len = 0, sig_len = 0;
    uint64_t seal_ts = 0;
    /* method 3 only: no round-3 key is passed (a method 2 Seal is refused) */
    dna_error_t drc = dna_decrypt_message_raw_alg(dctx, enc, enc_len, NULL,
                                                  keys->mlkem_sk,
                                                  &pt, &pt_len, &sender, &sender_len,
                                                  &sig, &sig_len, &seal_ts);
    dna_context_free(dctx);
    int rc = -1;
    char *json = NULL;
    char **contacts = NULL;
    uint8_t **salts = NULL;
    size_t count = 0;
    uint64_t ts = 0;
    if (drc != DNA_OK) goto done;
    /* Self-sealed by the own key (dht_contactlist_fetch "Step 5"). */
    if (sender_len != 64 || !sig || sig_len == 0 ||
        dna_verify_seal_authorship(pt, pt_len, sig, sig_len, keys->id.pk.bytes,
                                   DHT_CONTACTLIST_DILITHIUM_PUBKEY_SIZE,
                                   sender, NULL) != DNA_OK)
        goto done;
    json = malloc(pt_len + 1);
    if (!json) goto done;
    memcpy(json, pt, pt_len);
    json[pt_len] = '\0';
    if (dht_contactlist_deserialize_from_json(json, &contacts, &count, &salts, &ts) != 0)
        goto done;

    out->items = calloc(count ? count : 1, sizeof(*out->items));
    if (!out->items) goto done;
    out->count = 0;
    out->invalid = 0;
    for (size_t i = 0; i < count; i++) {
        nodus_key_t chk;
        if (!contacts[i] || nc_fp_parse(contacts[i], &chk) != 0) {
            out->invalid++;
            continue;
        }
        nc_contact_t *c = &out->items[out->count++];
        memcpy(c->fp, contacts[i], NC_FP_HEX_LEN);
        c->fp[NC_FP_HEX_LEN] = '\0';
        c->has_salt = salts && salts[i];
        if (c->has_salt) memcpy(c->salt, salts[i], NC_SALT_LEN);
    }
    out->timestamp = ts;
    rc = 0;

done:
    free_parsed(contacts, salts, count);
    if (json) { memset(json, 0, pt_len); free(json); }
    if (pt) { memset(pt, 0, pt_len); free(pt); }
    free(sender);
    free(sig);
    return rc;
}

void nc_contactlist_read(const nc_ctx_t *ctx, nc_contactlist_t *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    nc_addr_t addr;
    if (!ctx || !ctx->keys || nc_addr_contactlist(ctx->keys->fp, &addr) != 0) {
        out->read.outcome = NC_UNREADABLE;
        out->read.why = NC_WHY_BAD_RECORD;
        return;
    }
    nc_read_one(ctx, &addr, &out->read);
    if (out->read.outcome != NC_FOUND) return;
    const nc_row_t *v = out->read.value;
    out->seq = v->seq;
    out->end = v->end;
    int rc = decode_blob(ctx->keys, v->data, v->data_len, out);
    nc_read_clear(&out->read);
    if (rc == 1) {
        /* old method: recognised, not opened. FOUND with no items, seq and
         * end of the record filled; the caller writes the new format. */
        out->read.outcome = NC_FOUND;
        return;
    }
    if (rc != 0) {
        free(out->items);
        out->items = NULL;
        out->count = 0;
        out->invalid = 0;
        out->read.outcome = NC_UNREADABLE;
        out->read.why = NC_WHY_BAD_RECORD;
        return;
    }
    out->read.outcome = NC_FOUND;
}

int nc_contactlist_build(const nc_keys_t *keys, const nc_contact_t *items,
                         size_t count, uint64_t timestamp,
                         uint8_t **out, size_t *out_len) {
    if (!keys || !out || !out_len || (count > 0 && !items)) return NC_ERR_ARG;
    *out = NULL;
    *out_len = 0;

    const char **fps = calloc(count ? count : 1, sizeof(*fps));
    const uint8_t **salts = calloc(count ? count : 1, sizeof(*salts));
    if (!fps || !salts) { free(fps); free(salts); return NC_ERR_INTERNAL; }
    for (size_t i = 0; i < count; i++) {
        fps[i] = items[i].fp;
        salts[i] = items[i].has_salt ? items[i].salt : NULL;
    }

    int rc = NC_ERR_INTERNAL;
    uint8_t sig[DHT_CONTACTLIST_DILITHIUM_SIGNATURE_SIZE];
    size_t sig_len = sizeof(sig);
    uint8_t *enc = NULL, *blob = NULL;
    size_t enc_len = 0, blob_len = 0, json_len = 0;
    dna_context_t *dctx = NULL;
    dna_error_t erc;
    nc_contactlist_t back;
    memset(&back, 0, sizeof(back));

    /* dht_contactlist_publish steps 1-4. */
    char *json = dht_contactlist_serialize_to_json(keys->fp, fps, salts, count, timestamp);
    if (!json) goto done;
    json_len = strlen(json);
    if (qgp_dsa87_sign(sig, &sig_len, (const uint8_t *)json, json_len,
                       keys->id.sk.bytes) != 0)
        goto done;
    dctx = dna_context_new();
    if (!dctx) goto done;
    erc = dna_encrypt_message_raw_alg(dctx, (const uint8_t *)json, json_len,
                                      keys->mlkem_pk, keys->id.pk.bytes,
                                      keys->id.sk.bytes, timestamp,
                                      (uint8_t)QGP_KEY_TYPE_MLKEM1024,
                                      &enc, &enc_len);
    dna_context_free(dctx);
    if (erc != DNA_OK) goto done;
    if (dht_contactlist_blob_encode(timestamp, timestamp + DHT_CONTACTLIST_DEFAULT_TTL,
                                    enc, enc_len, sig, sig_len, &blob, &blob_len) != 0)
        goto done;

    /* The reader's path on the bytes that would be published: the same
     * entries must come back. */
    if (decode_blob(keys, blob, blob_len, &back) != 0 || back.count != count ||
        back.invalid != 0 || back.timestamp != timestamp) {
        QGP_LOG_ERROR(LOG_TAG, "built contact list does not read back — not published");
        goto done;
    }
    for (size_t i = 0; i < count; i++) {
        if (strcmp(back.items[i].fp, items[i].fp) != 0 ||
            back.items[i].has_salt != items[i].has_salt ||
            (items[i].has_salt &&
             memcmp(back.items[i].salt, items[i].salt, NC_SALT_LEN) != 0)) {
            QGP_LOG_ERROR(LOG_TAG, "built contact list reads back different entries");
            goto done;
        }
    }
    *out = blob;
    *out_len = blob_len;
    blob = NULL;
    rc = NC_OK;

done:
    nc_contactlist_clear(&back);
    if (json) { memset(json, 0, json_len); free(json); }
    free(enc);
    free(blob);
    free(fps);
    free(salts);
    return rc;
}

/* One pass: read, union, store. *stale is set when the store answered STALE
 * (the caller runs the pass once more from a fresh read). `beaten` != 0: that
 * second pass; the list read must be the newer version that beat the store
 * numbered `beaten`, never an older one. */
static int add_once(const nc_ctx_t *ctx, const nc_contact_t *add, size_t n_add,
                    uint64_t beaten, nc_list_result_t *res, bool *stale) {
    *stale = false;
    memset(res, 0, sizeof(*res));

    /* The base of the write is a read made in this same call. */
    nc_contactlist_t cur;
    nc_contactlist_read(ctx, &cur);
    res->read_outcome = cur.read.outcome;
    res->read_why = cur.read.why;
    res->read_seq = cur.read.outcome == NC_FOUND ? cur.seq : 0;
    uint64_t base_end = cur.end;
    if (cur.read.outcome == NC_EMPTY && ctx->fresh) {
        res->created = true;
    } else if (cur.read.outcome != NC_FOUND) {
        /* UNREADABLE, or EMPTY for a restored identity (Q1): no write. */
        nc_contactlist_clear(&cur);
        res->status = NC_LIST_WAIT;
        return NC_OK;
    } else if (cur.end == 0 && !ctx->named) {
        /* the list read has "no end": a replacement never ends before the
         * version it replaces (4.7), and this call has no name to sign it */
        nc_contactlist_clear(&cur);
        res->status = NC_LIST_WAIT;
        return NC_OK;
    } else if (beaten != 0 && cur.seq < beaten) {
        nc_contactlist_clear(&cur);
        res->status = NC_LIST_FAILED;
        return NC_OK;
    } else if (cur.invalid > 0) {
        /* Rewriting would drop entries this core cannot carry over. */
        nc_contactlist_clear(&cur);
        res->status = NC_LIST_REFUSED;
        return NC_OK;
    }
    res->count_before = cur.count;

    const size_t cap = cur.count + n_add;
    uint8_t *blob = NULL;
    size_t blob_len = 0;
    nc_contact_t *merged = calloc(cap ? cap : 1, sizeof(*merged));
    if (!merged) { nc_contactlist_clear(&cur); return NC_ERR_INTERNAL; }
    size_t n = 0;
    /* an old-format list is never opened: writing the new format is a change
     * whatever else there is */
    bool changed = res->created || ctx->store_again || cur.old_format ||
                   (ctx->renew_list && cur.end != 0);
    for (size_t i = 0; i < cur.count; i++) merged[n++] = cur.items[i];
    for (size_t i = 0; i < n_add; i++) {
        size_t j;
        for (j = 0; j < n; j++)
            if (strcmp(merged[j].fp, add[i].fp) == 0) break;
        if (j == n) {
            merged[n++] = add[i];
            changed = true;
        } else if (!merged[j].has_salt && add[i].has_salt) {
            merged[j].has_salt = true;
            memcpy(merged[j].salt, add[i].salt, NC_SALT_LEN);
            changed = true;
        } else if (merged[j].has_salt && add[i].has_salt &&
                   memcmp(merged[j].salt, add[i].salt, NC_SALT_LEN) != 0) {
            res->salt_kept++;
        }
    }
    nc_contactlist_clear(&cur);

    int rc = NC_OK;
    if (!changed) {
        res->status = NC_LIST_UNCHANGED;
        res->count_after = n;
        goto done;
    }
    rc = nc_contactlist_build(ctx->keys, merged, n, ctx->now,   /* the caller's clock */
                              &blob, &blob_len);
    if (rc != NC_OK) goto done;
    nc_addr_t addr;
    if (nc_addr_contactlist(ctx->keys->fp, &addr) != 0) { rc = NC_ERR_ARG; goto done; }
    /* "no end" only with a chain name; else 30 days minus 1 hour (L9); never
     * before the end of the version it replaces */
    uint64_t end = ctx->named ? 0 : ctx->now + NC_LIFE_LIMIT_SEC;
    if (end != 0 && end < base_end) end = base_end;
    rc = nc_put(ctx, &addr, blob, blob_len, end, res->read_seq, &res->put);
    res->count_after = n;
    if (rc == NC_ERR_CANCELLED) goto done;
    if (rc == 0 && res->put.outcome == NODUS_DPUT_STALE) {
        *stale = true;
        res->status = NC_LIST_FAILED;
    } else if (rc == 0 && res->put.outcome == NODUS_DPUT_STORED) {
        res->status = NC_LIST_PUBLISHED;
    } else {
        res->status = NC_LIST_FAILED;
    }
    rc = NC_OK;

done:
    free(blob);
    memset(merged, 0, cap * sizeof(*merged));
    free(merged);
    return rc;
}

int nc_contactlist_add(const nc_ctx_t *ctx, const nc_contact_t *add,
                       size_t n_add, nc_list_result_t *res) {
    if (!res) return NC_ERR_ARG;
    memset(res, 0, sizeof(*res));
    if (!ctx || !ctx->keys || ctx->now == 0) return NC_ERR_ARG;

    /* The input: 128 lowercase hex each, no duplicates; none only to renew. */
    if ((!add && n_add > 0) || (n_add == 0 && !ctx->renew_list)) {
        res->status = NC_LIST_REFUSED;
        return NC_OK;
    }
    for (size_t i = 0; i < n_add; i++) {
        nodus_key_t chk;
        if (nc_fp_parse(add[i].fp, &chk) != 0) { res->status = NC_LIST_REFUSED; return NC_OK; }
        for (size_t j = 0; j < i; j++)
            if (strcmp(add[i].fp, add[j].fp) == 0) { res->status = NC_LIST_REFUSED; return NC_OK; }
    }

    /* STALE (4.10, PROPOSAL): read again, apply the change to that version,
     * sign above its number. One more pass; the number in the answer is never
     * used. */
    bool stale = false;
    int rc = add_once(ctx, add, n_add, 0, res, &stale);
    if (rc == NC_OK && stale) {
        QGP_LOG_INFO(LOG_TAG, "contact list store was STALE: reading it again");
        const nc_put_t first = res->put;
        rc = add_once(ctx, add, n_add, first.seq, res, &stale);
        if (res->put.seq == 0) res->put = first;     /* nothing was sent again */
        else res->put.retried = true;
    }
    return rc;
}
