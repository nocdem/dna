/**
 * @file nodus_witness_ss_bfwire.c
 * @brief State sync AD-5 / AD-6 wire codec. Contract: nodus_witness_ss_bfwire.h.
 */

#include "witness/nodus_witness_ss_bfwire.h"

#include "dnac/cmt_pb.h"
#include "dnac/cmt_tmhash.h"

#include <string.h>

#define WT_VARINT 0u
#define WT_BYTES  2u

/* ── writing ──────────────────────────────────────────────────────────── */

typedef struct {
    uint8_t *p;
    size_t   cap, off;
    int      bad;
} wr_t;

static void w_uv(wr_t *w, uint64_t v) {
    if (w->bad) return;
    if (cmt_pb_put_uvarint(w->p, w->cap, &w->off, v) != CMT_OK) w->bad = 1;
}
static void w_tag(wr_t *w, unsigned field, unsigned wt) {
    w_uv(w, ((uint64_t)field << 3) | wt);
}
static void w_bytes(wr_t *w, const uint8_t *b, size_t n) {
    if (w->bad) return;
    if (n > w->cap - w->off) { w->bad = 1; return; }
    if (n) memcpy(w->p + w->off, b, n);
    w->off += n;
}

/* ── reading ──────────────────────────────────────────────────────────── */

typedef struct {
    const uint8_t *p;
    size_t         len, off;
} rd_t;

static int r_uv(rd_t *r, uint64_t *v) {
    return cmt_pb_get_uvarint(r->p, r->len, &r->off, v) == CMT_OK ? 0 : -1;
}
static int r_tag(rd_t *r, unsigned *field, unsigned *wt) {
    uint64_t t;
    if (r_uv(r, &t) != 0 || (t >> 3) == 0 || (t >> 3) > 0xFFFF) return -1;
    *field = (unsigned)(t >> 3);
    *wt = (unsigned)(t & 7u);
    return 0;
}
/* a length-delimited view; the length must fit what is left */
static int r_bytes(rd_t *r, const uint8_t **b, size_t *n) {
    uint64_t l;
    if (r_uv(r, &l) != 0 || l > (uint64_t)(r->len - r->off)) return -1;
    *b = r->p + r->off;
    *n = (size_t)l;
    r->off += (size_t)l;
    return 0;
}

/* the outer frame: exactly one member, the whole input */
static int open_message(const uint8_t *msg, size_t len, int *kind,
                        const uint8_t **body, size_t *blen) {
    rd_t r = { msg, len, 0 };
    unsigned f, wt;
    if (!msg || len == 0 || r_tag(&r, &f, &wt) != 0 || wt != WT_BYTES ||
        (f != 1u && f != 2u))
        return -1;
    if (r_bytes(&r, body, blen) != 0 || r.off != len) return -1;
    *kind = f == 1u ? NSS_BF_KIND_REQUEST : NSS_BF_KIND_RESPONSE;
    return 0;
}

int nss_bf_peek(const uint8_t *msg, size_t len, int *kind,
                uint64_t *request_id) {
    const uint8_t *body;
    size_t blen;
    int k;
    if (!kind || !request_id ||
        open_message(msg, len, &k, &body, &blen) != 0) return -1;
    *kind = k;
    *request_id = 0;
    /* request_id is field 1 and is written first; an absent field is 0 */
    if (blen > 0) {
        rd_t r = { body, blen, 0 };
        unsigned f, wt;
        if (r_tag(&r, &f, &wt) == 0 && f == 1u && wt == WT_VARINT) {
            if (r_uv(&r, request_id) != 0) return -1;
        }
    }
    return 0;
}

/* ── request ──────────────────────────────────────────────────────────── */

static int req_ok(const nss_bf_req_t *r) {
    return r && r->from_height >= 1 && r->to_height >= r->from_height &&
           r->max_count >= 1u && r->max_count <= NSS_BF_M;
}

size_t nss_bf_req_encode(const nss_bf_req_t *r, uint8_t *out, size_t cap) {
    if (!req_ok(r) || !out) return 0;
    uint8_t body[NSS_BF_REQ_MAX];
    wr_t b = { body, sizeof(body), 0, 0 };
    if (r->request_id) { w_tag(&b, 1, WT_VARINT); w_uv(&b, r->request_id); }
    w_tag(&b, 2, WT_VARINT); w_uv(&b, (uint64_t)r->from_height);
    w_tag(&b, 3, WT_VARINT); w_uv(&b, (uint64_t)r->to_height);
    w_tag(&b, 4, WT_VARINT); w_uv(&b, r->max_count);
    if (b.bad) return 0;
    wr_t w = { out, cap, 0, 0 };
    w_tag(&w, 1, WT_BYTES);
    w_uv(&w, b.off);
    w_bytes(&w, body, b.off);
    return w.bad ? 0 : w.off;
}

int nss_bf_req_decode(const uint8_t *msg, size_t len, nss_bf_req_t *out) {
    const uint8_t *body;
    size_t blen;
    int kind;
    if (!out || open_message(msg, len, &kind, &body, &blen) != 0 ||
        kind != NSS_BF_KIND_REQUEST)
        return -1;
    nss_bf_req_t q;
    memset(&q, 0, sizeof(q));
    unsigned seen = 0;
    rd_t r = { body, blen, 0 };
    while (r.off < r.len) {
        unsigned f, wt;
        uint64_t v;
        if (r_tag(&r, &f, &wt) != 0 || wt != WT_VARINT || f < 1u || f > 4u)
            return -1;
        if (seen & (1u << f)) return -1;               /* once each */
        seen |= 1u << f;
        if (r_uv(&r, &v) != 0) return -1;
        switch (f) {
        case 1: q.request_id = v; break;
        case 2:
            if (v > (uint64_t)INT64_MAX) return -1;
            q.from_height = (int64_t)v;
            break;
        case 3:
            if (v > (uint64_t)INT64_MAX) return -1;
            q.to_height = (int64_t)v;
            break;
        default:
            if (v > NSS_BF_M) return -1;
            q.max_count = (uint32_t)v;
            break;
        }
    }
    if (!req_ok(&q)) return -1;
    *out = q;
    return 0;
}

/* ── response ─────────────────────────────────────────────────────────── */

static int resp_ok(const nss_bf_resp_t *r) {
    if (!r || r->n > NSS_BF_M) return 0;
    if (r->busy && r->n != 0) return 0;
    for (size_t i = 0; i < r->n; i++)
        if (!r->lb[i] || r->lb_len[i] == 0 || r->lb_len[i] > NSS_BF_LB_BOUND)
            return 0;
    return 1;
}

static size_t resp_body_len(const nss_bf_resp_t *r) {
    size_t n = 0;
    if (r->request_id) n += 1u + cmt_pb_uvarint_size(r->request_id);
    for (size_t i = 0; i < r->n; i++)
        n += 1u + cmt_pb_uvarint_size(r->lb_len[i]) + r->lb_len[i];
    if (r->more) n += 2u;
    if (r->busy) n += 2u;
    return n;
}

size_t nss_bf_resp_encoded_len(const nss_bf_resp_t *r) {
    if (!resp_ok(r)) return 0;
    size_t b = resp_body_len(r);
    return 1u + cmt_pb_uvarint_size(b) + b;
}

size_t nss_bf_resp_encode(const nss_bf_resp_t *r, uint8_t *out, size_t cap) {
    if (!resp_ok(r) || !out) return 0;
    size_t b = resp_body_len(r);
    wr_t w = { out, cap, 0, 0 };
    w_tag(&w, 2, WT_BYTES);
    w_uv(&w, b);
    if (r->request_id) { w_tag(&w, 1, WT_VARINT); w_uv(&w, r->request_id); }
    for (size_t i = 0; i < r->n; i++) {
        w_tag(&w, 2, WT_BYTES);
        w_uv(&w, r->lb_len[i]);
        w_bytes(&w, r->lb[i], r->lb_len[i]);
    }
    if (r->more) { w_tag(&w, 3, WT_VARINT); w_uv(&w, 1); }
    if (r->busy) { w_tag(&w, 4, WT_VARINT); w_uv(&w, 1); }
    return w.bad ? 0 : w.off;
}

int nss_bf_resp_decode(const uint8_t *msg, size_t len, nss_bf_resp_t *out) {
    const uint8_t *body;
    size_t blen;
    int kind;
    if (!out || open_message(msg, len, &kind, &body, &blen) != 0 ||
        kind != NSS_BF_KIND_RESPONSE)
        return -1;
    nss_bf_resp_t q;
    memset(&q, 0, sizeof(q));
    unsigned seen = 0;
    rd_t r = { body, blen, 0 };
    while (r.off < r.len) {
        unsigned f, wt;
        uint64_t v;
        if (r_tag(&r, &f, &wt) != 0) return -1;
        if (f == 2u) {
            const uint8_t *b;
            size_t n;
            if (wt != WT_BYTES || q.n >= NSS_BF_M || r_bytes(&r, &b, &n) != 0 ||
                n == 0 || n > NSS_BF_LB_BOUND)
                return -1;
            q.lb[q.n] = b;
            q.lb_len[q.n] = n;
            q.n++;
            continue;
        }
        if (f != 1u && f != 3u && f != 4u) return -1;
        if (wt != WT_VARINT || (seen & (1u << f))) return -1;
        seen |= 1u << f;
        if (r_uv(&r, &v) != 0) return -1;
        if (f == 1u) q.request_id = v;
        else if (v > 1u) return -1;                    /* a bool */
        else if (f == 3u) q.more = v == 1u;
        else q.busy = v == 1u;
    }
    if (!resp_ok(&q)) return -1;
    *out = q;
    return 0;
}
