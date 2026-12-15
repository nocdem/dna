/**
 * @file shared/dnac/cmt_ss_messages.c
 * @brief cometbft @v0.38.27 state sync messages in C — see
 *        cmt_ss_messages.h for the wire rules and the one deviation.
 *
 * NOTHING HERE READS A CLOCK, DRAWS RANDOMNESS, ITERATES A MAP OR
 * ALLOCATES.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "dnac/cmt_ss_messages.h"
#include "dnac/cmt_pb_wire.h"

#include <string.h>

void cmt_ss_msg_init(cmt_ss_msg_t *m)
{
    if (m != NULL) {
        memset(m, 0, sizeof(*m));
        m->kind = CMT_SS_MSG_NONE;
    }
}

/* ══ Size ═════════════════════════════════════════════════════════════ */

/* sovTypes of a scalar field: tag + varint, nothing for zero
 * (types.pb.go:788-860: `if m.F != 0 { n += 1 + sovTypes(uint64(m.F)) }`). */
static size_t scalar_size(uint64_t v)
{
    return v == 0 ? 0u : 1u + cmt_pb_uvarint_size(v);
}

/* A bytes field: nothing when empty (`l = len(m.F); if l > 0`). */
static size_t bytes_size(size_t n)
{
    return n == 0 ? 0u : 1u + cmt_pb_uvarint_size((uint64_t)n) + n;
}

/* The body size of the member `m->kind` (types.pb.go:779-861). */
static size_t body_size(const cmt_ss_msg_t *m)
{
    switch (m->kind) {
    case CMT_SS_MSG_SNAPSHOTS_REQUEST:                          /* :779-786 */
        return 0;
    case CMT_SS_MSG_SNAPSHOTS_RESPONSE:                         /* :788-812 */
        return scalar_size(m->height) + scalar_size(m->format) +
               scalar_size(m->chunks) + bytes_size(m->hash_len) +
               bytes_size(m->metadata_len);
    case CMT_SS_MSG_CHUNK_REQUEST:                              /* :814-830 */
        return scalar_size(m->height) + scalar_size(m->format) +
               scalar_size(m->index);
    case CMT_SS_MSG_CHUNK_RESPONSE:                             /* :832-861 */
        return scalar_size(m->height) + scalar_size(m->format) +
               scalar_size(m->index) + bytes_size(m->chunk_len) +
               (m->missing ? 2u : 0u);
    default:
        return 0;
    }
}

size_t cmt_ss_msg_size(const cmt_ss_msg_t *m)
{
    size_t l;

    if (m == NULL || m->kind < CMT_SS_MSG_SNAPSHOTS_REQUEST ||
        m->kind > CMT_SS_MSG_CHUNK_RESPONSE) {
        return 0;                                            /* Sum nil */
    }
    l = body_size(m);
    return 1u + cmt_pb_uvarint_size((uint64_t)l) + l;
}

/* ══ Marshal ══════════════════════════════════════════════════════════ */

/* types.pb.go:439-718 — Message.Marshal() and the member writers. The
 * generated writers run BACKWARD, field 5 first (:578-718). */
int cmt_ss_msg_marshal(const cmt_ss_msg_t *m, uint8_t *out, size_t cap,
                       size_t *out_len)
{
    pb_w_t w;
    size_t before;

    if (m == NULL || out_len == NULL || (out == NULL && cap != 0)) {
        return CMT_FAULT;
    }
    w_init(&w, out, cap);
    if (m->kind == CMT_SS_MSG_NONE) {
        return w_finish(&w, out_len);                        /* Sum nil */
    }
    before = w.i;
    switch (m->kind) {
    case CMT_SS_MSG_SNAPSHOTS_REQUEST:                       /* :555-576 */
        wf_close_msg(&w, 1, before);                              /* 0x0a */
        break;
    case CMT_SS_MSG_SNAPSHOTS_RESPONSE:                      /* :578-629 */
        wf_bytes(&w, 5, m->metadata, m->metadata_len);
        wf_bytes(&w, 4, m->hash, m->hash_len);
        wf_varint(&w, 3, m->chunks);
        wf_varint(&w, 2, m->format);
        wf_varint(&w, 1, m->height);
        wf_close_msg(&w, 2, before);                              /* 0x12 */
        break;
    case CMT_SS_MSG_CHUNK_REQUEST:                           /* :630-667 */
        wf_varint(&w, 3, m->index);
        wf_varint(&w, 2, m->format);
        wf_varint(&w, 1, m->height);
        wf_close_msg(&w, 3, before);                              /* 0x1a */
        break;
    case CMT_SS_MSG_CHUNK_RESPONSE:                          /* :668-718 */
        if (m->missing) {                                    /* :673-676 */
            wf_varint(&w, 5, 1);
        }
        wf_bytes(&w, 4, m->chunk, m->chunk_len);             /* :683     */
        wf_varint(&w, 3, m->index);
        wf_varint(&w, 2, m->format);
        wf_varint(&w, 1, m->height);
        wf_close_msg(&w, 4, before);                              /* 0x22 */
        break;
    default:
        return CMT_FAULT;
    }
    return w_finish(&w, out_len);
}

/* ══ Unmarshal ════════════════════════════════════════════════════════ */

/* One varint field value, wire type 0 only (types.pb.go:1132-1188 etc.). */
static int read_varint(const uint8_t *in, size_t len, size_t *off,
                       uint32_t wt, uint64_t *v)
{
    if (wt != 0u) {
        return CMT_REJECT;                     /* "wrong wireType = %d" */
    }
    return cmt_pb_get_uvarint(in, len, off, v) == CMT_OK ? CMT_OK : CMT_REJECT;
}

/* One bytes field value, wire type 2 only (:1189-1222). */
static int read_bytes(const uint8_t *in, size_t len, size_t *off, uint32_t wt,
                      const uint8_t **p, size_t *n)
{
    if (wt != 2u) {
        return CMT_REJECT;
    }
    return r_ld(in, len, off, p, n) == CMT_OK ? CMT_OK : CMT_REJECT;
}

/* The body of the member `m->kind`: the fields of that member (header) are
 * stored into `m`, every other field is skipped (:1535-1544); a known field
 * with the wrong wire type is refused. The last occurrence wins. */
static int unmarshal_body(const uint8_t *in, size_t len, cmt_ss_msg_t *m)
{
    size_t off = 0;

    while (off < len) {
        size_t   pre = off;
        int32_t  fn;
        uint32_t wt;
        uint64_t v = 0;

        if (r_tag(in, len, &off, &fn, &wt) != CMT_OK) {
            return CMT_REJECT;                 /* wire type 4, field <= 0, EOF */
        }
        switch (m->kind) {
        case CMT_SS_MSG_SNAPSHOTS_RESPONSE:
            if (fn >= 1 && fn <= 3) {
                if (read_varint(in, len, &off, wt, &v) != CMT_OK) {
                    return CMT_REJECT;
                }
                if (fn == 1) {
                    m->height = v;                         /* :1132-1150 */
                } else if (fn == 2) {
                    m->format = (uint32_t)v;               /* :1151-1169 */
                } else {
                    m->chunks = (uint32_t)v;               /* :1170-1188 */
                }
                continue;
            }
            if (fn == 4 || fn == 5) {
                const uint8_t *p;
                size_t         n;

                if (read_bytes(in, len, &off, wt, &p, &n) != CMT_OK) {
                    return CMT_REJECT;
                }
                if (fn == 4) {
                    m->hash     = p;                       /* :1189-1222 */
                    m->hash_len = n;
                } else {
                    m->metadata     = p;                   /* :1223-1256 */
                    m->metadata_len = n;
                }
                continue;
            }
            break;
        case CMT_SS_MSG_CHUNK_REQUEST:
            if (fn >= 1 && fn <= 3) {
                if (read_varint(in, len, &off, wt, &v) != CMT_OK) {
                    return CMT_REJECT;
                }
                if (fn == 1) {
                    m->height = v;                         /* :1307-1325 */
                } else if (fn == 2) {
                    m->format = (uint32_t)v;               /* :1326-1344 */
                } else {
                    m->index = (uint32_t)v;                /* :1345-1363 */
                }
                continue;
            }
            break;
        case CMT_SS_MSG_CHUNK_RESPONSE:
            if (fn >= 1 && fn <= 3) {
                if (read_varint(in, len, &off, wt, &v) != CMT_OK) {
                    return CMT_REJECT;
                }
                if (fn == 1) {
                    m->height = v;                         /* :1414-1432 */
                } else if (fn == 2) {
                    m->format = (uint32_t)v;               /* :1433-1451 */
                } else {
                    m->index = (uint32_t)v;                /* :1452-1470 */
                }
                continue;
            }
            if (fn == 4) {
                const uint8_t *p;
                size_t         n;

                if (read_bytes(in, len, &off, wt, &p, &n) != CMT_OK) {
                    return CMT_REJECT;
                }
                m->chunk     = p;                          /* :1471-1504 */
                m->chunk_len = n;
                m->has_chunk = true;                       /* :1501-1503 */
                continue;
            }
            if (fn == 5) {
                if (read_varint(in, len, &off, wt, &v) != CMT_OK) {
                    return CMT_REJECT;
                }
                m->missing = (v != 0);                     /* :1505-1524 */
                continue;
            }
            break;
        default:                                           /* SnapshotsRequest */
            break;
        }
        off = pre;                                         /* :1535-1544 */
        if (pb_skip(in, len, &off) != CMT_OK) {
            return CMT_REJECT;
        }
    }
    return CMT_OK;
}

/* types.pb.go:863-1052 — Message.Unmarshal() */
int cmt_ss_msg_unmarshal(const uint8_t *in, size_t len, cmt_ss_msg_t *out)
{
    size_t off = 0;

    if (out == NULL || (in == NULL && len != 0)) {
        return CMT_FAULT;
    }
    cmt_ss_msg_init(out);
    while (off < len) {
        size_t         pre = off;
        int32_t        fn;
        uint32_t       wt;
        const uint8_t *p;
        size_t         n;

        if (r_tag(in, len, &off, &fn, &wt) != CMT_OK) {
            goto fail;
        }
        if (fn < 1 || fn > 4) {
            off = pre;
            if (pb_skip(in, len, &off) != CMT_OK) {
                goto fail;
            }
            continue;
        }
        if (wt != 2u) {
            goto fail;                         /* :896, :931, :966, :1001 */
        }
        if (r_ld(in, len, &off, &p, &n) != CMT_OK) {
            goto fail;
        }
        /* `v := &X{}` then `m.Sum = &Message_X{v}` — a FRESH member each
         * time, replacing whatever the Sum held (last wins). */
        cmt_ss_msg_init(out);
        out->kind = (cmt_ss_msg_kind_t)fn;
        if (unmarshal_body(p, n, out) != CMT_OK) {
            goto fail;
        }
    }
    return CMT_OK;
fail:
    cmt_ss_msg_init(out);
    return CMT_REJECT;
}

/* ══ validateMsg (messages.go:24-61) ═══════════════════════════════════ */

int cmt_ss_msg_validate(const cmt_ss_msg_t *m, uint32_t max_chunks,
                        cmt_ss_msg_err_t *err)
{
    cmt_ss_msg_err_t e = CMT_SS_MSG_ERR_NONE;
    int              rc = CMT_OK;

    if (m == NULL) {
        e  = CMT_SS_MSG_ERR_NIL_MESSAGE;                       /* :25-27 */
        rc = CMT_FAULT;
        goto done;
    }
    switch (m->kind) {
    case CMT_SS_MSG_CHUNK_REQUEST:                             /* :29-32 */
        if (m->height == 0) {
            e = CMT_SS_MSG_ERR_HEIGHT_ZERO;
        }
        break;
    case CMT_SS_MSG_CHUNK_RESPONSE:                            /* :33-42 */
        if (m->height == 0) {
            e = CMT_SS_MSG_ERR_HEIGHT_ZERO;
        } else if (m->missing && m->chunk_len > 0) {
            e = CMT_SS_MSG_ERR_MISSING_HAS_CONTENT;
        } else if (!m->missing && !m->has_chunk) {
            e = CMT_SS_MSG_ERR_CHUNK_NIL;
        }
        break;
    case CMT_SS_MSG_SNAPSHOTS_REQUEST:                         /* :43 */
        break;
    case CMT_SS_MSG_SNAPSHOTS_RESPONSE:                        /* :44-56 */
        if (m->height == 0) {
            e = CMT_SS_MSG_ERR_HEIGHT_ZERO;
        } else if (m->hash_len == 0) {
            e = CMT_SS_MSG_ERR_NO_HASH;
        } else if (m->chunks == 0) {
            e = CMT_SS_MSG_ERR_NO_CHUNKS;
        } else if (m->chunks > max_chunks) {
            e = CMT_SS_MSG_ERR_EXCEEDS_MAX_CHUNKS;
        }
        break;
    default:                                                   /* :57-59 */
        e = CMT_SS_MSG_ERR_UNKNOWN_TYPE;
        break;
    }
    if (e != CMT_SS_MSG_ERR_NONE) {
        rc = CMT_REJECT;
    }
done:
    if (err != NULL) {
        *err = e;
    }
    return rc;
}

/* ══ SS2-D4 — the chunk-count cap against the channel cap ═════════════ */

size_t cmt_ss_snapshots_response_max_size(uint32_t max_chunks)
{
    cmt_ss_msg_t m;

    cmt_ss_msg_init(&m);
    m.kind         = CMT_SS_MSG_SNAPSHOTS_RESPONSE;
    m.height       = UINT64_MAX;                       /* 10-byte varint */
    m.format       = UINT32_MAX;                       /* 5-byte varint  */
    m.chunks       = UINT32_MAX;                       /* 5-byte varint  */
    m.hash_len     = CMT_SS_HASH_SIZE;                 /* AD-3 / AD-4    */
    m.metadata_len = 4u + (size_t)CMT_SS_HASH_SIZE * (size_t)max_chunks;
    return cmt_ss_msg_size(&m);
}

bool cmt_ss_max_chunks_fit(uint32_t max_chunks)
{
    return max_chunks != 0 &&
           cmt_ss_snapshots_response_max_size(max_chunks) <= CMT_SS_SNAPSHOT_MSG_SIZE;
}
