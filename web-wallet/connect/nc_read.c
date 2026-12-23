/* Nodus Connect thin core — R0, the three-outcome read, and the one signed
 * store, on the records of the new DHT (design rev 5 §1.4 R0 / R7, §2.1;
 * docs/plans/approved/2026-12-22-new-dht-kademlia.md 4.6, 4.7, 4.10, 7.3).
 *
 * Nothing here builds, signs or checks a record a second time: kad_record.c
 * builds and signs it, nodus_client_dput / nodus_client_dget (kad_client_wire)
 * send it and apply the three checks of 4.7 (authentic, what was asked for,
 * live) to every record that comes back. This file only maps those results
 * to the three outcomes of Connect (FOUND, EMPTY, UNREADABLE), derives the
 * labels of table K2, and decides the sequence number and the end time of
 * what Connect signs.
 *
 * The classifiers are pure functions of the answer (design §4 D4): no clock,
 * no retry, no I/O. Retries are the caller's schedule; a retry never turns
 * UNREADABLE into a write.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "nc_core.h"
#include "nc_memory.h"

#include "crypto/nodus_sign.h"
#include "crypto/utils/qgp_log.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LOG_TAG "NC_READ"

const char *nc_why_str(nc_why_t why) {
    switch (why) {
    case NC_WHY_NONE:          return "none";
    case NC_WHY_CANCELLED:     return "cancelled";
    case NC_WHY_NOT_CONNECTED: return "not_connected";
    case NC_WHY_TIMEOUT:       return "timeout";
    case NC_WHY_NODE_ERROR:    return "node_error";
    case NC_WHY_UNDECODABLE:   return "undecodable";
    case NC_WHY_BAD_RECORD:    return "bad_record";
    case NC_WHY_TOO_LARGE:     return "too_large";
    case NC_WHY_UNAVAILABLE:   return "unavailable";
    case NC_WHY_BUSY:          return "busy";
    case NC_WHY_LOOKUP_CUT:    return "lookup_cut";
    case NC_WHY_EXPIRED_HERE:  return "expired_here";
    case NC_WHY_STALE_COPY:    return "stale_copy";
    case NC_WHY_LOCAL:         return "local";
    }
    return "unknown";
}

const char *nc_outcome_str(nc_outcome_t o) {
    switch (o) {
    case NC_FOUND:      return "found";
    case NC_EMPTY:      return "empty";
    case NC_UNREADABLE: return "unreadable";
    }
    return "unknown";
}

int nc_fp_parse(const char *hex, nodus_key_t *out) {
    if (!hex || !out || strnlen(hex, NC_FP_HEX_LEN + 1) != NC_FP_HEX_LEN)
        return -1;
    for (size_t i = 0; i < NODUS_KEY_BYTES; i++) {
        int v[2];
        for (int j = 0; j < 2; j++) {
            char c = hex[2 * i + (size_t)j];
            v[j] = (c >= '0' && c <= '9') ? c - '0'
                 : (c >= 'a' && c <= 'f') ? c - 'a' + 10 : -1;
            if (v[j] < 0) return -1;
        }
        out->bytes[i] = (uint8_t)(v[0] << 4 | v[1]);
    }
    return 0;
}

/* ── rows ─────────────────────────────────────────────────────────── */

void nc_row_free(nc_row_t *row) {
    if (!row) return;
    memset(row, 0, sizeof(*row));
    free(row);
}

void nc_read_clear(nc_read_t *r) {
    if (!r) return;
    nc_row_free(r->value);
    r->value = NULL;
}

/* One allocation: the row, then the body. */
static nc_row_t *row_copy(const kad_record_t *rec) {
    nc_row_t *row = malloc(sizeof(*row) + rec->body_len);
    if (!row) return NULL;
    row->owner_fp = rec->writer;
    row->seq = rec->seq;
    row->end = rec->end;
    row->data_len = rec->body_len;
    uint8_t *body = (uint8_t *)(row + 1);
    if (rec->body_len) memcpy(body, rec->body, rec->body_len);
    row->data = body;
    return row;
}

/* ── addresses: the labels of table K2 (plan 7.3, Errata) ──────────── */

/* A label is SHA3-512 of a string (SHA3-512 taken once). */
static int label_of(const char *s, uint8_t label[KAD_LABEL_BYTES]) {
    nodus_key_t h;
    if (nodus_hash((const uint8_t *)s, strlen(s), &h) != 0) return -1;
    memcpy(label, h.bytes, KAD_LABEL_BYTES);
    memset(&h, 0, sizeof(h));
    return 0;
}

static void addr_init(nc_addr_t *a, uint8_t kind) {
    memset(a, 0, sizeof(*a));
    a->kind = kind;
}

static int addr_who(nc_addr_t *a, const char *fp) {
    if (nc_fp_parse(fp, &a->who) != 0) return -1;
    a->has_who = true;
    return 0;
}

int nc_addr_key(const nc_addr_t *a, nodus_key_t *key_out) {
    if (!a || !key_out) return -1;
    if (a->kind == KAD_KIND_OWNED && !a->has_who) return -1;
    return kad_key_derive(a->kind, a->has_who ? &a->who : NULL, a->label,
                          key_out);
}

int nc_addr_profile(const char *fp, nc_addr_t *a) {
    if (!a) return -1;
    addr_init(a, KAD_KIND_OWNED);
    if (addr_who(a, fp) != 0 || label_of("profile", a->label) != 0) goto bad;
    return 0;
bad:
    memset(a, 0, sizeof(*a));
    return -1;
}

int nc_addr_contactlist(const char *fp, nc_addr_t *a) {
    if (!a) return -1;
    addr_init(a, KAD_KIND_OWNED);
    if (addr_who(a, fp) != 0 || label_of("contactlist", a->label) != 0) goto bad;
    return 0;
bad:
    memset(a, 0, sizeof(*a));
    return -1;
}

int nc_addr_requests(const char *recipient_fp, const char *writer_fp,
                     nc_addr_t *a) {
    nodus_key_t chk;
    char s[NC_FP_HEX_LEN + 16];
    if (!a) return -1;
    addr_init(a, KAD_KIND_OPEN);
    if (nc_fp_parse(recipient_fp, &chk) != 0) goto bad;
    snprintf(s, sizeof(s), "%s:requests", recipient_fp);
    if (label_of(s, a->label) != 0) goto bad;
    if (writer_fp && addr_who(a, writer_fp) != 0) goto bad;
    return 0;
bad:
    memset(a, 0, sizeof(*a));
    return -1;
}

int nc_addr_salt(const char *fp_a, const char *fp_b, const char *writer_fp,
                 nc_addr_t *a) {
    nodus_key_t chk;
    char s[2 * NC_FP_HEX_LEN + 24];
    if (!a) return -1;
    addr_init(a, KAD_KIND_OPEN);
    if (nc_fp_parse(fp_a, &chk) != 0 || nc_fp_parse(fp_b, &chk) != 0) goto bad;
    /* the two fingerprints ordered as strings */
    const char *lo = strcmp(fp_a, fp_b) <= 0 ? fp_a : fp_b;
    const char *hi = lo == fp_a ? fp_b : fp_a;
    snprintf(s, sizeof(s), "%s:%s:salt_agreement", lo, hi);
    if (label_of(s, a->label) != 0) goto bad;
    if (writer_fp && addr_who(a, writer_fp) != 0) goto bad;
    return 0;
bad:
    memset(a, 0, sizeof(*a));
    return -1;
}

static void salt_hex(const uint8_t salt[NC_SALT_LEN], char out[2 * NC_SALT_LEN + 1]) {
    static const char H[] = "0123456789abcdef";
    for (size_t i = 0; i < NC_SALT_LEN; i++) {
        out[2 * i] = H[salt[i] >> 4];
        out[2 * i + 1] = H[salt[i] & 15];
    }
    out[2 * NC_SALT_LEN] = '\0';
}

int nc_addr_outbox(const char *sender_fp, const char *recipient_fp,
                   uint64_t day, const uint8_t salt[NC_SALT_LEN],
                   nc_addr_t *a) {
    nodus_key_t chk;
    char sh[2 * NC_SALT_LEN + 1];
    char s[NC_FP_HEX_LEN + 128];
    if (!a) return -1;
    addr_init(a, KAD_KIND_OWNED);
    /* CORE-04: no salt, no key (dht_dm_outbox_make_key refuses it too) */
    if (!salt || nc_fp_parse(recipient_fp, &chk) != 0 ||
        addr_who(a, sender_fp) != 0)
        goto bad;
    salt_hex(salt, sh);
    snprintf(s, sizeof(s), "outbox:%s:%llu:%s", recipient_fp,
             (unsigned long long)day, sh);
    if (label_of(s, a->label) != 0) goto bad;
    return 0;
bad:
    memset(a, 0, sizeof(*a));
    return -1;
}

int nc_addr_ack(const char *recipient_fp, const char *sender_fp,
                const uint8_t salt[NC_SALT_LEN], nc_addr_t *a) {
    nodus_key_t chk;
    char sh[2 * NC_SALT_LEN + 1];
    char s[NC_FP_HEX_LEN + 96];
    if (!a) return -1;
    addr_init(a, KAD_KIND_OWNED);
    if (!salt || nc_fp_parse(sender_fp, &chk) != 0 ||
        addr_who(a, recipient_fp) != 0)
        goto bad;
    salt_hex(salt, sh);
    snprintf(s, sizeof(s), "ack:%s:%s", sender_fp, sh);
    if (label_of(s, a->label) != 0) goto bad;
    return 0;
bad:
    memset(a, 0, sizeof(*a));
    return -1;
}

int nc_addr_group_owned(const uint8_t label[KAD_LABEL_BYTES],
                        const nodus_key_t *owner, nc_addr_t *a) {
    if (!a) return -1;
    addr_init(a, KAD_KIND_OWNED);
    if (!label || !owner) return -1;
    memcpy(a->label, label, KAD_LABEL_BYTES);
    a->who = *owner;
    a->has_who = true;
    return 0;
}

int nc_addr_group_bucket(const uint8_t label[KAD_LABEL_BYTES],
                         const nodus_key_t *writer, nc_addr_t *a) {
    if (!a) return -1;
    addr_init(a, KAD_KIND_OPEN);
    if (!label) return -1;
    memcpy(a->label, label, KAD_LABEL_BYTES);
    if (writer) {
        a->who = *writer;
        a->has_who = true;
    }
    return 0;
}

/* ── the classifier ───────────────────────────────────────────────── */

/* Why a get that came back COULD NOT did, from the call's return code. */
static nc_why_t why_from_rc(int rc, int node_error) {
    if (rc == NODUS_ERR_TIMEOUT)        return NC_WHY_TIMEOUT;
    if (rc == NC_ERR_CANCELLED)         return NC_WHY_CANCELLED;
    if (rc == -1)                       return NC_WHY_NOT_CONNECTED;
    if (node_error != 0 || rc > 0 )     return rc == NODUS_ERR_PROTOCOL_ERROR
                                               ? NC_WHY_UNDECODABLE
                                               : NC_WHY_NODE_ERROR;
    /* rc 0: an answer that did not decode, or a record in it that was not
     * authentic or not the one asked for (the library says only "could not") */
    return NC_WHY_UNDECODABLE;
}

void nc_classify_get(int rc, const nodus_dget_result_t *r, nc_read_t *out) {
    memset(out, 0, sizeof(*out));
    out->node_rc = rc;
    out->outcome = NC_UNREADABLE;
    if (!r) {
        out->why = why_from_rc(rc, 0);
        if (out->why == NC_WHY_UNDECODABLE && rc == 0)
            out->why = NC_WHY_NOT_CONNECTED;
        return;
    }
    out->usable = r->usable;
    out->asked = r->asked;
    switch (r->outcome) {
    case NODUS_DGET_FOUND: {
        if (r->count == 0 || !r->recs) {
            /* every record had expired by this clock: neither EMPTY nor
             * "absent" (nodus.h, nodus_dget_result_t) */
            out->why = NC_WHY_EXPIRED_HERE;
            return;
        }
        /* a key of one writer has one record; if a node sent several, the
         * selection rule picks the same one on every device */
        size_t best = 0;
        for (size_t i = 1; i < r->count; i++)
            if (kad_record_cmp(&r->recs[i], &r->recs[best]) > 0) best = i;
        out->value = row_copy(&r->recs[best]);
        if (!out->value) {
            out->why = NC_WHY_NODE_ERROR;
            return;
        }
        out->outcome = NC_FOUND;
        return;
    }
    case NODUS_DGET_EMPTY:
        out->outcome = NC_EMPTY;
        return;
    case NODUS_DGET_UNAVAILABLE:
        out->why = r->reason == KAD_REASON_BUSY       ? NC_WHY_BUSY
                 : r->reason == KAD_REASON_LOOKUP_CUT ? NC_WHY_LOOKUP_CUT
                                                      : NC_WHY_UNAVAILABLE;
        return;
    case NODUS_DGET_COULD_NOT:
    default:
        out->why = why_from_rc(rc, r->node_error);
        return;
    }
}

/* ── reads ────────────────────────────────────────────────────────── */

static void fail_read(nc_read_t *out, nc_why_t why, int rc) {
    memset(out, 0, sizeof(*out));
    out->outcome = NC_UNREADABLE;
    out->why = why;
    out->node_rc = rc;
}

/* The get of one address. 0, or -1 (the address is not readable as it is). */
static int req_of(const nc_addr_t *a, nodus_dget_req_t *req) {
    memset(req, 0, sizeof(*req));
    req->kind = a->kind;
    if (nc_addr_key(a, &req->key) != 0) return -1;
    /* OWNED: the owner is in the key, no filter. OPEN: "only this writer". */
    req->writer = (a->kind == KAD_KIND_OPEN && a->has_who) ? &a->who : NULL;
    req->after = NULL;
    return 0;
}

void nc_read_one(const nc_ctx_t *ctx, const nc_addr_t *a, nc_read_t *out) {
    if (!out) return;
    if (!ctx || !ctx->client || !a) { fail_read(out, NC_WHY_NOT_CONNECTED, -1); return; }
    if (ctx->cancel && *ctx->cancel) { fail_read(out, NC_WHY_CANCELLED, NC_ERR_CANCELLED); return; }
    nodus_dget_req_t req;
    /* a single OPEN entry is asked for by its writer; the whole key is
     * nc_read_open's */
    if (req_of(a, &req) != 0 || (a->kind == KAD_KIND_OPEN && !a->has_who)) {
        fail_read(out, NC_WHY_BAD_RECORD, NC_ERR_ARG);
        return;
    }
    nodus_dget_result_t res;
    memset(&res, 0, sizeof(res));
    int rc = nodus_client_dget(ctx->client, &req, 1, ctx->now, 0, &res);
    nc_classify_get(rc, &res, out);
    nodus_dget_results_free(&res, 1);
    if (out->outcome == NC_UNREADABLE)
        QGP_LOG_INFO(LOG_TAG, "GET unreadable: %s (rc=%d)", nc_why_str(out->why), rc);
}

int nc_read_owner_many(const nc_ctx_t *ctx, const nc_addr_t *addrs, size_t n,
                       nc_read_t *outs) {
    if (!addrs || !outs || n == 0 || n > NC_READ_MANY_MAX) return NC_ERR_ARG;
    memset(outs, 0, n * sizeof(*outs));
    if (!ctx || !ctx->client) {
        for (size_t i = 0; i < n; i++) fail_read(&outs[i], NC_WHY_NOT_CONNECTED, -1);
        return NC_OK;
    }
    if (ctx->cancel && *ctx->cancel) {
        for (size_t i = 0; i < n; i++) fail_read(&outs[i], NC_WHY_CANCELLED, NC_ERR_CANCELLED);
        return NC_OK;
    }
    /* The addresses that can be asked for go in one frame; the others are
     * answered as nc_read_one answers them, without a read. */
    nodus_dget_req_t reqs[NC_READ_MANY_MAX];
    size_t at[NC_READ_MANY_MAX], m = 0;
    for (size_t i = 0; i < n; i++) {
        if (req_of(&addrs[i], &reqs[m]) != 0 ||
            (addrs[i].kind == KAD_KIND_OPEN && !addrs[i].has_who)) {
            fail_read(&outs[i], NC_WHY_BAD_RECORD, NC_ERR_ARG);
            continue;
        }
        at[m++] = i;
    }
    if (m == 0) return NC_OK;
    nodus_dget_result_t res[NC_READ_MANY_MAX];
    memset(res, 0, sizeof(res));
    int rc = nodus_client_dget(ctx->client, reqs, m, ctx->now, 0, res);
    for (size_t j = 0; j < m; j++) nc_classify_get(rc, &res[j], &outs[at[j]]);
    nodus_dget_results_free(res, m);
    return NC_OK;
}

void nc_read_open(const nc_ctx_t *ctx, const nc_addr_t *a, nc_page_fn fn,
                  void *user, const nodus_key_t *after, nc_open_t *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->outcome = NC_UNREADABLE;
    /* Until the end of the key is reached the read is "cut short", and the
     * place to go on is the one given (none = the beginning); each page that
     * is read whole moves it on. */
    out->more = true;
    if (after) {
        out->has_next = true;
        out->next = *after;
    }
    if (!ctx || !ctx->client || !a || !fn || a->kind != KAD_KIND_OPEN) {
        out->why = ctx && ctx->client ? NC_WHY_BAD_RECORD : NC_WHY_NOT_CONNECTED;
        out->node_rc = ctx && ctx->client ? NC_ERR_ARG : -1;
        return;
    }
    nodus_dget_req_t req;
    if (req_of(a, &req) != 0) {
        out->why = NC_WHY_BAD_RECORD;
        out->node_rc = NC_ERR_ARG;
        return;
    }
    nodus_key_t cursor;
    bool have_cursor = false, first_empty = false, last_page = false;
    if (after) {
        cursor = *after;
        have_cursor = true;
    }
    for (size_t page = 0; page < NC_READ_MAX_PAGES; page++) {
        if (ctx->cancel && *ctx->cancel) {
            out->why = NC_WHY_CANCELLED;
            out->node_rc = NC_ERR_CANCELLED;
            return;
        }
        req.after = have_cursor ? &cursor : NULL;
        nodus_dget_result_t res;
        memset(&res, 0, sizeof(res));
        int rc = nodus_client_dget(ctx->client, &req, 1, ctx->now, 0, &res);
        out->pages = page + 1;
        out->node_rc = rc;
        if (res.outcome == NODUS_DGET_EMPTY) {
            /* the first answer: nothing under the key. A later one: nothing
             * after the cursor any more — the end of the key. */
            if (page == 0) first_empty = true;
            nodus_dget_results_free(&res, 1);
            last_page = true;
            break;
        }
        if (res.outcome != NODUS_DGET_FOUND) {
            nc_read_t why;
            nc_classify_get(rc, &res, &why);
            out->why = why.why;
            nodus_dget_results_free(&res, 1);
            QGP_LOG_INFO(LOG_TAG, "OPEN page %zu unreadable: %s — cut short",
                         page, nc_why_str(out->why));
            return;                       /* cut short: never "absent"      */
        }
        out->expired += res.expired;
        bool more = res.more;
        if (res.count > 0) {
            nc_row_t *rows = malloc(res.count * sizeof(*rows));
            if (!rows) {
                nodus_dget_results_free(&res, 1);
                out->why = NC_WHY_NODE_ERROR;
                return;
            }
            for (size_t i = 0; i < res.count; i++) {
                rows[i].owner_fp = res.recs[i].writer;
                rows[i].seq = res.recs[i].seq;
                rows[i].end = res.recs[i].end;
                rows[i].data = res.recs[i].body;
                rows[i].data_len = res.recs[i].body_len;
            }
            int stop = fn(user, rows, res.count);
            out->rows += res.count;
            free(rows);
            if (stop != 0) {
                nodus_dget_results_free(&res, 1);
                out->stopped = true;
                out->why = NC_WHY_CANCELLED;
                return;
            }
        }
        if (more) {
            /* this page was read whole: the next call goes on after it */
            cursor = res.next;
            have_cursor = true;
            out->next = cursor;
            out->has_next = true;
        }
        nodus_dget_results_free(&res, 1);
        if (!more) { last_page = true; break; }
    }
    if (!last_page) {
        /* pages remain after the bound: cut short, never "absent" (9.3a);
         * out->next names where the next call goes on */
        out->why = NC_WHY_TOO_LARGE;
        return;
    }
    /* the end of the key was reached: nothing to continue */
    out->more = false;
    out->has_next = false;
    memset(&out->next, 0, sizeof(out->next));
    if (out->rows > 0) {
        out->outcome = NC_FOUND;
    } else if (first_empty) {
        out->outcome = NC_EMPTY;
    } else if (out->expired > 0) {
        out->why = NC_WHY_EXPIRED_HERE;    /* all expired by this clock       */
    } else {
        out->outcome = NC_EMPTY;           /* the quorum said nothing after
                                            * the cursor and nothing before   */
    }
}

/* ── writes ───────────────────────────────────────────────────────── */

static const nodus_key_t *seqmem_find(const nc_seqmem_t *m, const nodus_key_t *k,
                                      uint64_t *seq) {
    if (!m) return NULL;
    for (size_t i = 0; i < m->used; i++)
        if (memcmp(m->key[i].bytes, k->bytes, NODUS_KEY_BYTES) == 0) {
            *seq = m->seq[i];
            return &m->key[i];
        }
    return NULL;
}

static void seqmem_note(nc_seqmem_t *m, const nodus_key_t *k, uint64_t seq) {
    if (!m) return;
    for (size_t i = 0; i < m->used; i++)
        if (memcmp(m->key[i].bytes, k->bytes, NODUS_KEY_BYTES) == 0) {
            if (seq > m->seq[i]) m->seq[i] = seq;
            return;
        }
    size_t at = m->used < NC_SEQMEM_SLOTS ? m->used++ : m->next;
    m->key[at] = *k;
    m->seq[at] = seq;
    if (at == m->next) m->next = (m->next + 1) % NC_SEQMEM_SLOTS;
}

int nc_put(const nc_ctx_t *ctx, const nc_addr_t *a, const uint8_t *body,
           size_t body_len, uint64_t end, uint64_t base_seq, nc_put_t *res) {
    nc_put_t dummy;
    if (!res) res = &dummy;
    memset(res, 0, sizeof(*res));
    res->outcome = NODUS_DPUT_COULD_NOT;
    res->rc = NC_ERR_ARG;
    if (!ctx || !ctx->client || !ctx->keys || !a || ctx->now == 0 ||
        (!body && body_len > 0) || body_len > KAD_BODY_MAX || base_seq == UINT64_MAX)
        return res->rc;
    /* what is written is the own record: OWNED under the own fingerprint, or
     * the own entry of an OPEN key */
    if (a->kind == KAD_KIND_OWNED &&
        (!a->has_who || memcmp(a->who.bytes, ctx->keys->id.node_id.bytes, NODUS_KEY_BYTES) != 0))
        return res->rc;
    if (ctx->cancel && *ctx->cancel) { res->rc = NC_ERR_CANCELLED; return res->rc; }
    if (!nodus_client_is_ready(ctx->client)) { res->rc = -1; return res->rc; }
    /* memory was lost in this call: `body` may be short, nothing is stored */
    if (nc_memory_failures() != ctx->mem_failures) { res->rc = NC_ERR_INTERNAL; return res->rc; }

    kad_record_t *rec = calloc(1, sizeof(*rec));
    if (!rec) { res->rc = NC_ERR_INTERNAL; return res->rc; }
    rec->kind = a->kind;
    memcpy(rec->label, a->label, KAD_LABEL_BYTES);
    rec->pk = ctx->keys->id.pk;
    rec->end = end;
    rec->body = body;
    rec->body_len = body_len;
    /* the greater of the clock, the base record's number + 1 and the highest
     * number this library signed for this key + 1 (4.10, PROPOSAL) */
    uint64_t seq = ctx->now;
    if (base_seq != 0 && base_seq + 1 > seq) seq = base_seq + 1;
    nodus_key_t key;
    if (kad_key_derive(a->kind, a->kind == KAD_KIND_OWNED ? &ctx->keys->id.node_id : NULL,
                       a->label, &key) != 0) {
        free(rec);
        res->rc = NC_ERR_ARG;
        return res->rc;
    }
    uint64_t mem = 0;
    if (seqmem_find(ctx->seqmem, &key, &mem) && mem != UINT64_MAX && mem + 1 > seq)
        seq = mem + 1;
    rec->seq = seq;
    if (kad_record_sign(rec, &ctx->keys->id.sk) != 0) {
        memset(rec, 0, sizeof(*rec));
        free(rec);
        res->rc = NC_ERR_INTERNAL;
        return res->rc;
    }
    nodus_dput_result_t pr;
    memset(&pr, 0, sizeof(pr));
    int rc = nodus_client_dput(ctx->client, rec, 0, &pr);
    memset(rec, 0, sizeof(*rec));
    free(rec);
    res->rc = rc;
    res->outcome = pr.outcome;
    res->stored_by = pr.stored_by;
    res->asked = pr.asked;
    res->reason = pr.reason;
    res->seq = seq;
    res->end = end;
    /* sent (whether or not an answer came): the next write of this key is
     * numbered above it */
    if (rc != -1) seqmem_note(ctx->seqmem, &key, seq);
    if (rc != 0 || pr.outcome != NODUS_DPUT_STORED)
        QGP_LOG_INFO(LOG_TAG, "PUT not stored: rc=%d outcome=%d reason=%u ack=%u/%u",
                     rc, (int)pr.outcome, (unsigned)pr.reason,
                     (unsigned)pr.stored_by, (unsigned)pr.asked);
    return res->rc;
}

/* The own address of `a`: OWNED is already; an OPEN key is read for the own
 * entry only. */
static void own_addr(const nc_ctx_t *ctx, const nc_addr_t *a, nc_addr_t *own) {
    *own = *a;
    if (a->kind == KAD_KIND_OPEN) {
        own->who = ctx->keys->id.node_id;
        own->has_who = true;
    }
}

int nc_put_blind(const nc_ctx_t *ctx, const nc_addr_t *a, const uint8_t *body,
                 size_t body_len, uint64_t end, nc_put_t *res) {
    nc_put_t dummy;
    if (!res) res = &dummy;
    int rc = nc_put(ctx, a, body, body_len, end, 0, res);
    if (rc != 0 || res->outcome != NODUS_DPUT_STALE) return rc;
    /* STALE: a newer version exists. Read it again, check it (the library
     * does), and sign above ITS number — the number in the STALE answer is
     * never used (a lying node could make a device sign the largest number). */
    nc_addr_t own;
    nc_read_t rd;
    own_addr(ctx, a, &own);
    nc_read_one(ctx, &own, &rd);
    if (rd.outcome != NC_FOUND || !rd.value) {
        nc_read_clear(&rd);
        return rc;                         /* still STALE: the caller reports */
    }
    uint64_t base = rd.value->seq, base_end = rd.value->end;
    nc_read_clear(&rd);
    /* a replacement never ends before the version it replaces (4.7) */
    if (end != 0 && (base_end == 0 || base_end > end)) end = base_end;
    nc_put_t again;
    rc = nc_put(ctx, a, body, body_len, end, base, &again);
    again.retried = true;
    *res = again;
    return rc;
}

int nc_withdraw(const nc_ctx_t *ctx, const nc_addr_t *a, bool *nothing,
                nc_put_t *res) {
    nc_put_t dummy;
    if (!res) res = &dummy;
    memset(res, 0, sizeof(*res));
    if (nothing) *nothing = false;
    if (!ctx || !ctx->keys || !a || a->kind != KAD_KIND_OPEN) {
        res->rc = NC_ERR_ARG;
        return res->rc;
    }
    nc_addr_t own;
    own_addr(ctx, a, &own);
    /* STALE: the version read was not the newest; once more from the read, as
     * in nc_put_blind (4.10) */
    for (int attempt = 0;; attempt++) {
        nc_read_t rd;
        nc_read_one(ctx, &own, &rd);
        if (rd.outcome == NC_EMPTY ||
            (rd.outcome == NC_FOUND && rd.value && rd.value->data_len == 0)) {
            /* nothing there, or already withdrawn */
            nc_read_clear(&rd);
            if (nothing) *nothing = true;
            return NC_OK;
        }
        if (rd.outcome != NC_FOUND || !rd.value) {
            res->rc = NC_ERR_UNREADABLE;
            nc_read_clear(&rd);
            return res->rc;
        }
        /* an empty body, the same end time, a number above the version it
         * withdraws (4.7: never a replacement that ends before the one it
         * replaces) */
        uint64_t end = rd.value->end, base = rd.value->seq;
        nc_read_clear(&rd);
        int rc = nc_put(ctx, a, NULL, 0, end, base, res);
        res->retried = attempt > 0;
        if (rc != 0 || res->outcome != NODUS_DPUT_STALE || attempt > 0) return rc;
    }
}
