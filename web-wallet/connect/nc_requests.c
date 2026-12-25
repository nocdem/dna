/* Nodus Connect thin core — R2, contact requests (design rev 5 §1.4 R2 and
 * §6.4 F3 / F5 / F6; the format: docs/plans/approved/2026-12-23-contact-
 * request-privacy.md sections 4 and 5).
 *
 * The body of an entry in a request box is an HPKE seal (nc_hpke.h) of a
 * constant 329-byte plaintext, 1,929 bytes in all; nc_core.h has the byte
 * tables. Only the recipient can open it. The sender is the record's checked
 * writer, never a field of the body: it is part of `info`, so a body copied
 * into another writer's entry does not open. The old codec
 * (messenger/codec/contact_request_codec.c) is not in this unit's build; it
 * stays unchanged for the old app. Of the old format only its length and its
 * first bytes ("DNAR") are known here, to count and report it (plan 4.3).
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "nc_core.h"
#include "nc_hpke.h"

#include "crypto/utils/qgp_log.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LOG_TAG "NC_REQUEST"

extern void qgp_secure_memzero(void *ptr, size_t len);

/* ── plaintext (plan 5.3) ────────────────────────────────────────────── */

#define P_KIND     0
#define P_TIME     1
#define P_SALT     9
#define P_ANSWERS  41
#define P_NOTELEN  73
#define P_NOTE     74

static bool all_zero(const uint8_t *s, size_t n) {
    for (size_t i = 0; i < n; i++) if (s[i]) return false;
    return true;
}

/* Strict UTF-8 (no overlong form, no surrogate, nothing above U+10FFFF: the
 * same rule as the strict check of nc_jsjson.c) without a zero byte, exactly
 * `n` bytes. */
static bool utf8_valid_no_nul(const uint8_t *s, size_t n) {
    size_t i = 0;
    while (i < n) {
        uint8_t c = s[i];
        if (c == 0) return false;
        if (c < 0x80) { i++; continue; }
        size_t len;
        uint32_t cp, min;
        if ((c & 0xe0) == 0xc0)      { len = 2; cp = c & 0x1f; min = 0x80; }
        else if ((c & 0xf0) == 0xe0) { len = 3; cp = c & 0x0f; min = 0x800; }
        else if ((c & 0xf8) == 0xf0) { len = 4; cp = c & 0x07; min = 0x10000; }
        else return false;
        if (i + len > n) return false;
        for (size_t k = 1; k < len; k++) {
            if ((s[i + k] & 0xc0) != 0x80) return false;
            cp = (cp << 6) | (s[i + k] & 0x3f);
        }
        if (cp < min || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) return false;
        i += len;
    }
    return true;
}

/* raw 64-byte fingerprint of a hex string */
static int fp_raw(const char *hex, uint8_t raw[NC_HPKE_FP_LEN]) {
    nodus_key_t k;
    if (!hex || nc_fp_parse(hex, &k) != 0) return -1;
    memcpy(raw, k.bytes, NC_HPKE_FP_LEN);
    return 0;
}

int nc_request_build(const nc_keys_t *keys, const char *recipient_fp,
                     const uint8_t recipient_mlkem_pk[QGP_MLKEM1024_PUBLICKEYBYTES],
                     uint8_t kind, const char *note, const uint8_t salt[NC_SALT_LEN],
                     const uint8_t *answers, uint64_t now,
                     uint8_t **out, size_t *out_len) {
    if (!out || !out_len) return NC_ERR_ARG;
    *out = NULL;
    *out_len = 0;
    if (!keys || !recipient_mlkem_pk || !salt || now == 0) return NC_ERR_ARG;
    if (kind != NC_REQ_KIND_REQUEST && kind != NC_REQ_KIND_ACCEPT) return NC_ERR_ARG;
    if (all_zero(salt, NC_SALT_LEN)) return NC_ERR_ARG;
    if (kind == NC_REQ_KIND_REQUEST && answers) return NC_ERR_ARG;
    if (kind == NC_REQ_KIND_ACCEPT && (!answers || all_zero(answers, NC_SALT_LEN) || (note && note[0])))
        return NC_ERR_ARG;
    size_t n = note ? strnlen(note, NC_NOTE_MAX + 1) : 0;
    if (n > NC_NOTE_MAX || (n && !utf8_valid_no_nul((const uint8_t *)note, n))) return NC_ERR_ARG;
    uint8_t sender[NC_HPKE_FP_LEN], recipient[NC_HPKE_FP_LEN];
    if (fp_raw(keys->fp, sender) != 0 || fp_raw(recipient_fp, recipient) != 0) return NC_ERR_ARG;

    uint8_t plain[NC_REQ_PLAIN_LEN];
    memset(plain, 0, sizeof(plain));
    plain[P_KIND] = kind;
    for (int i = 0; i < 8; i++) plain[P_TIME + i] = (uint8_t)(now >> (56 - 8 * i));
    memcpy(plain + P_SALT, salt, NC_SALT_LEN);
    if (answers) memcpy(plain + P_ANSWERS, answers, NC_SALT_LEN);
    plain[P_NOTELEN] = (uint8_t)n;
    if (n) memcpy(plain + P_NOTE, note, n);

    uint8_t info[NC_HPKE_INFO_MAX];
    size_t info_len = nc_hpke_make_info(NC_HPKE_TAG_CREQ, sender, recipient, NULL, info);
    uint8_t *body = malloc(NC_REQ_BODY_LEN);
    int rc = NC_ERR_INTERNAL;
    if (!body) goto done;
    memcpy(body, NC_HPKE_TAG_CREQ, NC_HPKE_TAG_BYTES);
    if (nc_hpke_seal(recipient_mlkem_pk, info, info_len, plain, sizeof(plain),
                     body + NC_HPKE_TAG_BYTES) != 0) {
        free(body);
        goto done;
    }
    *out = body;
    *out_len = NC_REQ_BODY_LEN;
    rc = NC_OK;
done:
    qgp_secure_memzero(plain, sizeof(plain));
    return rc;
}

#ifdef NC_HPKE_TEST
/* Test only: a body whose plaintext is the caller's (a plaintext that breaks a
 * rule of 5.3 can then be sealed correctly with the right key). */
int nc_request_test_seal_plain(const nc_keys_t *keys, const char *recipient_fp,
                               const uint8_t recipient_mlkem_pk[QGP_MLKEM1024_PUBLICKEYBYTES],
                               const uint8_t plain[NC_REQ_PLAIN_LEN], uint8_t **out) {
    uint8_t sender[NC_HPKE_FP_LEN], recipient[NC_HPKE_FP_LEN], info[NC_HPKE_INFO_MAX];
    if (fp_raw(keys->fp, sender) != 0 || fp_raw(recipient_fp, recipient) != 0) return -1;
    size_t info_len = nc_hpke_make_info(NC_HPKE_TAG_CREQ, sender, recipient, NULL, info);
    uint8_t *body = malloc(NC_REQ_BODY_LEN);
    if (!body) return -1;
    memcpy(body, NC_HPKE_TAG_CREQ, NC_HPKE_TAG_BYTES);
    if (nc_hpke_seal(recipient_mlkem_pk, info, info_len, plain, NC_REQ_PLAIN_LEN,
                     body + NC_HPKE_TAG_BYTES) != 0) { free(body); return -1; }
    *out = body;
    return 0;
}
#endif

/* ── reading (plan 4.3, 5.4) ─────────────────────────────────────────── */

static bool is_old_format(const uint8_t *d, size_t n) {
    return (n == NC_REQ_OLD_LEN_V1 || n == NC_REQ_OLD_LEN_V2) && n >= 4 &&
           d[0] == 0x44 && d[1] == 0x4e && d[2] == 0x41 && d[3] == 0x52;
}

static void hex_of(const nodus_key_t *k, char out[NC_FP_HEX_LEN + 1]) {
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < NODUS_KEY_BYTES; i++) {
        out[2 * i] = hex[k->bytes[i] >> 4];
        out[2 * i + 1] = hex[k->bytes[i] & 15];
    }
    out[NC_FP_HEX_LEN] = '\0';
}

nc_req_open_t nc_request_open(const nc_keys_t *keys, const nodus_key_t *writer,
                              const uint8_t *body, size_t len, nc_request_t *out) {
    if (!keys || !writer || !out) return NC_REQ_OPEN_LOCAL;
    if (len == 0) return NC_REQ_OPEN_WITHDRAWN;
    if (!body) return NC_REQ_OPEN_LOCAL;
    if (is_old_format(body, len)) return NC_REQ_OPEN_OLD;
    if (len != NC_REQ_BODY_LEN || memcmp(body, NC_HPKE_TAG_CREQ, NC_HPKE_TAG_BYTES) != 0)
        return NC_REQ_OPEN_REFUSED;
    uint8_t own[NC_HPKE_FP_LEN], info[NC_HPKE_INFO_MAX];
    if (fp_raw(keys->fp, own) != 0) return NC_REQ_OPEN_LOCAL;
    size_t info_len = nc_hpke_make_info(NC_HPKE_TAG_CREQ, writer->bytes, own, NULL, info);
    uint8_t p[NC_REQ_PLAIN_LEN];
    nc_hpke_result_t r = nc_hpke_open(keys->mlkem_sk, body + NC_HPKE_TAG_BYTES,
                                      len - NC_HPKE_TAG_BYTES, info, info_len, p, sizeof(p));
    if (r == NC_HPKE_LOCAL) return NC_REQ_OPEN_LOCAL;
    if (r != NC_HPKE_OPENED) return NC_REQ_OPEN_REFUSED;

    nc_req_open_t rc = NC_REQ_OPEN_BAD_RULE;
    uint8_t kind = p[P_KIND];
    uint64_t t = 0;
    for (int i = 0; i < 8; i++) t = (t << 8) | p[P_TIME + i];
    size_t n = p[P_NOTELEN];
    bool zero_after = true;
    for (size_t i = n; i < NC_NOTE_MAX; i++) if (p[P_NOTE + i]) { zero_after = false; break; }
    bool ok = (kind == NC_REQ_KIND_REQUEST || kind == NC_REQ_KIND_ACCEPT) && t != 0 &&
              !all_zero(p + P_SALT, NC_SALT_LEN) && n <= NC_NOTE_MAX && zero_after &&
              utf8_valid_no_nul(p + P_NOTE, n);
    if (ok && kind == NC_REQ_KIND_REQUEST) ok = all_zero(p + P_ANSWERS, NC_SALT_LEN);
    if (ok && kind == NC_REQ_KIND_ACCEPT) ok = !all_zero(p + P_ANSWERS, NC_SALT_LEN) && n == 0;
    if (ok) {
        memset(out, 0, sizeof(*out));
        hex_of(writer, out->sender_fp);
        out->timestamp = t;
        out->has_salt = true;
        memcpy(out->salt, p + P_SALT, NC_SALT_LEN);
        out->is_acceptance = kind == NC_REQ_KIND_ACCEPT;
        if (out->is_acceptance) {
            out->has_answers = true;
            memcpy(out->answers, p + P_ANSWERS, NC_SALT_LEN);
            snprintf(out->message, sizeof(out->message), "%s", NC_CONTACT_ACCEPTED_MSG);
        } else {
            memcpy(out->message, p + P_NOTE, n);
            out->message[n] = '\0';
        }
        rc = NC_REQ_OPEN_OK;
    }
    qgp_secure_memzero(p, sizeof(p));
    return rc;
}

/* ── sending (plan 4.2, 4.4) ─────────────────────────────────────────── */

const char *nc_req_status_str(nc_req_status_t s) {
    static const char *const T[] = { "sent", "no_key", "busy", "unreadable", "clock",
                                     "not_sent", "not_confirmed" };
    return (unsigned)s < sizeof(T) / sizeof(T[0]) ? T[s] : "not_confirmed";
}

bool nc_request_key(const nc_ctx_t *ctx, const char *fp, const nc_peer_t *held_or_null,
                    nc_req_result_t *res, const uint8_t **pk_out) {
    *pk_out = NULL;
    if (held_or_null && held_or_null->has_mlkem && strcmp(held_or_null->fp, fp) == 0) {
        *pk_out = held_or_null->mlkem_pk;
        return true;
    }
    nc_read_t raw;
    dna_unified_identity_t *id = NULL;
    nc_profile_read(ctx, fp, &raw, &id, &res->peer);
    res->looked_up = true;
    res->key_outcome = raw.outcome;
    res->key_why = raw.why;
    nc_outcome_t o = raw.outcome;
    nc_why_t why = raw.why;
    nc_read_clear(&raw);
    dna_identity_free(id);
    if (o == NC_FOUND && res->peer.has_mlkem) {
        res->peer_valid = true;
        *pk_out = res->peer.mlkem_pk;
        return true;
    }
    if (o == NC_UNREADABLE) res->status = why == NC_WHY_BUSY ? NC_REQ_BUSY : NC_REQ_UNREADABLE;
    else res->status = NC_REQ_NO_KEY;     /* EMPTY, or FOUND without a usable key */
    return false;
}

/* The store's outcome as a status (plan 4.2 step 5). */
static nc_req_status_t status_of_put(int rc, const nc_put_t *p) {
    if (rc == 0 && p->outcome == NODUS_DPUT_STORED) return NC_REQ_SENT;
    if (p->rc == NODUS_ERR_RATE_LIMITED ||
        (p->outcome == NODUS_DPUT_NOT_STORED && p->reason == KAD_REASON_BUSY))
        return NC_REQ_BUSY;
    if ((p->outcome == NODUS_DPUT_REFUSED || p->outcome == NODUS_DPUT_NOT_STORED) &&
        p->reason == KAD_REASON_LIFE_TOO_LONG && p->end != 0)
        return NC_REQ_CLOCK;
    /* "Nothing was sent" only when this was the first store of the call: a
     * second one (STALE, then once more) follows one that did leave the device. */
    if (p->outcome == NODUS_DPUT_COULD_NOT && !p->retried &&
        (p->rc == -1 || p->rc == NC_ERR_CANCELLED || p->rc == NC_ERR_ARG || p->rc == NC_ERR_INTERNAL))
        return NC_REQ_NOT_SENT;
    return NC_REQ_NOT_CONFIRMED;
}

/* One request body for `recipient_fp` into its OPEN box (it ends 7 days from
 * now, as the request's own life does). */
static int request_put(const nc_ctx_t *ctx, const char *recipient_fp, uint8_t kind,
                       const char *note, const uint8_t salt[NC_SALT_LEN],
                       const uint8_t *answers, const nc_peer_t *held, nc_req_result_t *res) {
    if (!res) return NC_ERR_ARG;
    memset(res, 0, sizeof(*res));
    if (!ctx || !ctx->keys || !salt) return NC_ERR_ARG;
    nc_addr_t addr;
    if (nc_addr_requests(recipient_fp, NULL, &addr) != 0) return NC_ERR_ARG;
    /* bad input is refused before anything is read */
    uint8_t probe[NC_HPKE_FP_LEN];
    size_t n = note ? strnlen(note, NC_NOTE_MAX + 1) : 0;
    if (fp_raw(recipient_fp, probe) != 0 || all_zero(salt, NC_SALT_LEN) || n > NC_NOTE_MAX ||
        (n && !utf8_valid_no_nul((const uint8_t *)note, n)) ||
        (kind == NC_REQ_KIND_ACCEPT && (!answers || all_zero(answers, NC_SALT_LEN))))
        return NC_ERR_ARG;

    const uint8_t *pk = NULL;
    if (!nc_request_key(ctx, recipient_fp, held, res, &pk)) return NC_OK;
    uint8_t *bytes = NULL;
    size_t len = 0;
    int rc = nc_request_build(ctx->keys, recipient_fp, pk, kind, note, salt, answers, ctx->now,
                              &bytes, &len);
    if (rc != NC_OK) {
        res->status = NC_REQ_NOT_SENT;
        return rc == NC_ERR_ARG ? NC_ERR_ARG : NC_OK;
    }
    res->store_tried = true;
    rc = nc_put_blind(ctx, &addr, bytes, len, ctx->now + NC_LIFE_WEEK_SEC, &res->put);
    free(bytes);
    res->status = status_of_put(rc, &res->put);
    return NC_OK;
}

int nc_request_send(const nc_ctx_t *ctx, const char *recipient_fp, const char *note,
                    const uint8_t salt[NC_SALT_LEN], const nc_peer_t *held_or_null,
                    nc_req_result_t *res) {
    return request_put(ctx, recipient_fp, NC_REQ_KIND_REQUEST, note, salt, NULL, held_or_null, res);
}

int nc_request_accept(const nc_ctx_t *ctx, const char *requester_fp,
                      const uint8_t salt[NC_SALT_LEN], const uint8_t answers[NC_SALT_LEN],
                      const nc_peer_t *held_or_null, nc_req_result_t *res) {
    return request_put(ctx, requester_fp, NC_REQ_KIND_ACCEPT, NULL, salt, answers, held_or_null, res);
}

int nc_request_cancel(const nc_ctx_t *ctx, const char *recipient_fp, nc_req_result_t *res) {
    if (!res) return NC_ERR_ARG;
    memset(res, 0, sizeof(*res));
    if (!ctx || !ctx->keys) return NC_ERR_ARG;
    nc_addr_t addr;
    if (nc_addr_requests(recipient_fp, NULL, &addr) != 0) return NC_ERR_ARG;
    int rc = nc_withdraw(ctx, &addr, &res->nothing, &res->put);
    if (rc == NC_ERR_UNREADABLE) { res->status = NC_REQ_UNREADABLE; return NC_OK; }
    res->store_tried = !res->nothing;
    res->status = res->nothing ? NC_REQ_SENT : status_of_put(rc, &res->put);
    return NC_OK;
}

int nc_request_own_read(const nc_ctx_t *ctx, const char *recipient_fp, nc_req_own_t *out) {
    if (!out) return NC_ERR_ARG;
    memset(out, 0, sizeof(*out));
    if (!ctx || !ctx->keys) return NC_ERR_ARG;
    nc_addr_t addr;
    if (nc_addr_requests(recipient_fp, ctx->keys->fp, &addr) != 0) return NC_ERR_ARG;
    nc_read_one(ctx, &addr, &out->read);
    if (out->read.outcome == NC_FOUND && out->read.value && out->read.value->data_len > 0) {
        out->present = true;
        out->old_format = is_old_format(out->read.value->data, out->read.value->data_len);
    }
    return NC_OK;
}

void nc_req_own_clear(nc_req_own_t *o) {
    if (!o) return;
    nc_read_clear(&o->read);
    memset(o, 0, sizeof(*o));
}

void nc_requests_clear(nc_requests_t *r) {
    if (!r) return;
    /* the notes and salts of the requests */
    if (r->items) qgp_secure_memzero(r->items, r->count * sizeof(*r->items));
    free(r->items);
    free(r->old_senders);
    r->items = NULL;
    r->old_senders = NULL;
    r->count = 0;
    r->n_old_senders = 0;
}

/* One page of the box: every entry is checked and folded in; the page is
 * borrowed, so nothing of it is kept. */
typedef struct {
    nc_requests_t   *out;
    size_t           cap;
    size_t           old_cap;
    const nc_keys_t *keys;
    bool             failed;
} fold_t;

static int fold_page(void *user, const nc_row_t *rows, size_t n) {
    fold_t *f = user;
    nc_requests_t *out = f->out;
    for (size_t i = 0; i < n; i++) {
        const nc_row_t *v = &rows[i];
        nc_request_t one;
        /* the writer is the record's, checked by the client; never the body */
        nc_req_open_t r = nc_request_open(f->keys, &v->owner_fp, v->data, v->data_len, &one);
        if (r == NC_REQ_OPEN_WITHDRAWN) { out->cancelled++; continue; }
        if (r == NC_REQ_OPEN_LOCAL) { f->failed = true; return 1; }
        if (r == NC_REQ_OPEN_OLD) {
            out->old_format++;
            char fp[NC_FP_HEX_LEN + 1];
            hex_of(&v->owner_fp, fp);
            bool seen = false;
            for (size_t j = 0; j < out->n_old_senders; j++)
                if (strcmp(out->old_senders[j].fp, fp) == 0) { seen = true; break; }
            if (!seen) {
                if (out->n_old_senders == f->old_cap) {
                    size_t ncap = f->old_cap ? f->old_cap * 2 : 8;
                    nc_old_sender_t *g = realloc(out->old_senders, ncap * sizeof(*g));
                    if (!g) { f->failed = true; return 1; }
                    out->old_senders = g;
                    f->old_cap = ncap;
                }
                memcpy(out->old_senders[out->n_old_senders++].fp, fp, sizeof(fp));
            }
            continue;
        }
        if (r != NC_REQ_OPEN_OK) { out->bad_request++; continue; }
        one.expiry = v->end;
        /* One entry per sender: the newest timestamp, the first read on a
         * tie (the order of a key's entries is by writer, so this is the
         * same on every device). */
        nc_request_t *slot = NULL;
        bool skip = false;
        for (size_t j = 0; j < out->count; j++) {
            if (strcmp(out->items[j].sender_fp, one.sender_fp) == 0) {
                if (one.timestamp > out->items[j].timestamp) slot = &out->items[j];
                else skip = true;
                break;
            }
        }
        if (!skip && !slot) {
            if (out->count == f->cap) {
                /* not realloc: the block it leaves behind would keep the notes
                 * and salts */
                size_t ncap = f->cap ? f->cap * 2 : 16;
                nc_request_t *grown = malloc(ncap * sizeof(*grown));
                if (!grown) {
                    qgp_secure_memzero(&one, sizeof(one));
                    f->failed = true;
                    return 1;
                }
                if (out->items) {
                    memcpy(grown, out->items, out->count * sizeof(*grown));
                    qgp_secure_memzero(out->items, out->count * sizeof(*out->items));
                    free(out->items);
                }
                out->items = grown;
                f->cap = ncap;
            }
            slot = &out->items[out->count++];
        }
        if (!skip) *slot = one;
        qgp_secure_memzero(&one, sizeof(one));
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
    fold_t f = { .out = out, .cap = 0, .old_cap = 0, .keys = ctx->keys, .failed = false };
    /* 9.3a: one step of the box, a page at a time, from `after`; the caller
     * keeps out->read.next and continues the box with it until out->read.more
     * is false. The memory held is the folded list, never the pages. */
    nc_read_open(ctx, &addr, fold_page, &f, after, &out->read);
    if (f.failed) {
        /* a local failure (memory, the crypto library, the own key's check) is
         * never "no requests" and never "a bad request" (plan 4.3 step 4) */
        nc_requests_clear(out);
        return NC_ERR_INTERNAL;
    }
    /* UNREADABLE: a cut-short read is not "no requests"; what the pages read
     * held stays in the list (nc_core.h). */
    return NC_OK;
}
