/**
 * @file nodus_witness_ss_r1mem.c
 * @brief The in-memory retained-pair store. See the header.
 *
 * Copyright (c) 2026 nocdem - SPDX-License-Identifier: Apache-2.0
 */

#include "witness/nodus_witness_ss_r1mem.h"

#include <stdlib.h>
#include <string.h>

#include "dnac/cmt_tmhash.h"

typedef struct {
    int64_t  height;
    uint8_t *bytes;
    size_t   len;
} mem_row_t;

struct nss_r1_mem {
    uint64_t   block_protocol;
    mem_row_t *rows;
    size_t     n, cap;
};

nss_r1_mem_t *nss_r1_mem_new(uint64_t block_protocol)
{
    nss_r1_mem_t *m = (nss_r1_mem_t *)calloc(1, sizeof(*m));

    if (m != NULL) {
        m->block_protocol = block_protocol;
    }
    return m;
}

void nss_r1_mem_free(nss_r1_mem_t *m)
{
    size_t i;

    if (m == NULL) {
        return;
    }
    for (i = 0; i < m->n; i++) {
        free(m->rows[i].bytes);
    }
    free(m->rows);
    free(m);
}

/* index of the first row with height >= h (n when none) */
static size_t lower_bound(const nss_r1_mem_t *m, int64_t h)
{
    size_t lo = 0, hi = m->n;

    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;

        if (m->rows[mid].height < h) {
            lo = mid + 1u;
        } else {
            hi = mid;
        }
    }
    return lo;
}

int nss_r1_mem_put(nss_r1_mem_t *m, const cmt_light_block_t *lb)
{
    uint8_t *bytes = NULL;
    size_t   len = 0, at;
    int64_t  h;

    if (m == NULL || lb == NULL || lb->signed_header == NULL ||
        lb->signed_header->header == NULL) {
        return CMT_FAULT;
    }
    h = lb->signed_header->header->height;
    if (cmt_light_block_encode(lb, &bytes, &len) != CMT_OK) {
        return CMT_FAULT;
    }
    at = lower_bound(m, h);
    if (at < m->n && m->rows[at].height == h) {
        free(m->rows[at].bytes);
        m->rows[at].bytes = bytes;
        m->rows[at].len   = len;
        return CMT_OK;
    }
    if (m->n == m->cap) {
        size_t     ncap = m->cap == 0u ? 8u : m->cap * 2u;
        mem_row_t *nr   = (mem_row_t *)realloc(m->rows, ncap * sizeof(*nr));

        if (nr == NULL) {
            free(bytes);
            return CMT_FAULT;
        }
        m->rows = nr;
        m->cap  = ncap;
    }
    memmove(&m->rows[at + 1u], &m->rows[at], (m->n - at) * sizeof(*m->rows));
    m->rows[at].height = h;
    m->rows[at].bytes  = bytes;
    m->rows[at].len    = len;
    m->n++;
    return CMT_OK;
}

int nss_r1_mem_floor(nss_r1_mem_t *m, int64_t height,
                     cmt_light_block_buf_t *out, bool *found)
{
    size_t at;

    if (m == NULL || out == NULL || found == NULL) {
        return CMT_FAULT;
    }
    *found = false;
    at = lower_bound(m, height);
    if (at < m->n && m->rows[at].height == height) {
        /* exact */
    } else if (at == 0u) {
        return CMT_OK;
    } else {
        at--;
    }
    if (cmt_light_block_decode(m->rows[at].bytes, m->rows[at].len,
                               m->block_protocol, out) != CMT_OK) {
        return CMT_FAULT;
    }
    *found = true;
    return CMT_OK;
}

size_t nss_r1_mem_count(const nss_r1_mem_t *m)
{
    return m != NULL ? m->n : 0u;
}

int64_t nss_r1_mem_height_at(const nss_r1_mem_t *m, size_t i)
{
    return (m != NULL && i < m->n) ? m->rows[i].height : 0;
}

int nss_r1_mem_put_row(void *ctx, const cmt_light_block_t *lb)
{
    return nss_r1_mem_put((nss_r1_mem_t *)ctx, lb);
}

int nss_r1_mem_floor_row(void *ctx, int64_t height,
                         cmt_light_block_buf_t *out, bool *found)
{
    return nss_r1_mem_floor((nss_r1_mem_t *)ctx, height, out, found);
}
