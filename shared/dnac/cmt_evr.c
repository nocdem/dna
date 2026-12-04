/**
 * @file shared/dnac/cmt_evr.c
 * @brief The evidence reactor's message rules — see cmt_evr.h.
 *
 * Nothing here reads a clock or draws randomness; the per-tick waits of the
 * reference (`time.After`) are the caller's event-loop form.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "dnac/cmt_evr.h"
#include "dnac/cmt_pb_wire.h"

#include <stdlib.h>
#include <string.h>

/* reactor.go:188-205 */
int cmt_evr_send_rule(int64_t peer_height, int64_t ev_height,
                      int64_t max_age_blocks)
{
    if (peer_height <= ev_height) {
        return CMT_EVR_WAIT;                                    /* :192 */
    }
    if (peer_height - ev_height > max_age_blocks) {
        return CMT_EVR_TOO_OLD;                                 /* :194 */
    }
    return CMT_EVR_SEND;                                        /* :208 */
}

/* reactor.go:217-231 */
int cmt_evr_encode(const cmt_pb_evidence_t *ev, uint8_t *out, size_t cap,
                   size_t *out_len)
{
    cmt_pb_evidence_list_t l;

    if (ev == NULL || out == NULL || out_len == NULL) {
        return CMT_FAULT;
    }
    l.evidence     = ev;
    l.evidence_len = 1;
    return cmt_pb_evidence_list_marshal(&l, out, cap, out_len);
}

/* reactor.go:72-97, :233-250 */
int cmt_evr_receive(cmt_evpool_t *pool, const uint8_t *msg, size_t len,
                    cmt_pb_evidence_t *items, size_t items_cap,
                    cmt_pb_arena_t *arena)
{
    size_t i = 0, n = 0, k;

    if (pool == NULL || items == NULL || arena == NULL ||
        (msg == NULL && len != 0u)) {
        return CMT_FAULT;
    }
    if (len > CMT_EVR_MAX_MSG_BYTES) {
        return CMT_REJECT;                         /* RecvMessageCapacity */
    }
    while (i < len) {                              /* EvidenceList.Unmarshal */
        int32_t        fieldnum;
        uint32_t       wt;
        size_t         start = i;
        const uint8_t *p;
        size_t         plen;

        if (r_tag(msg, len, &i, &fieldnum, &wt) != CMT_OK) {
            return CMT_REJECT;
        }
        if (fieldnum == 1) {
            if (wt != 2u || r_ld(msg, len, &i, &p, &plen) != CMT_OK ||
                n >= items_cap ||
                cmt_pb_evidence_unmarshal(p, plen, &items[n], arena) != CMT_OK) {
                return CMT_REJECT;
            }
            n++;
        } else {
            i = start;
            if (pb_skip(msg, len, &i) != CMT_OK) {
                return CMT_REJECT;
            }
        }
    }
    for (k = 0; k < n; k++) {                      /* ValidateBasic, all first */
        int rc = cmt_evidence_item_validate(&items[k]);

        if (rc == CMT_FAULT) {
            return CMT_FAULT;
        }
        if (rc != CMT_OK) {
            return CMT_REJECT;
        }
    }
    for (k = 0; k < n; k++) {
        int result = CMT_EVPOOL_ADD_DEFER;
        int rc = cmt_evpool_add_evidence(pool, &items[k], &result);

        if (rc != CMT_OK) {
            return rc;
        }
        if (result == CMT_EVPOOL_ADD_INVALID) {
            return CMT_REJECT;                     /* StopPeerForError :88 */
        }
        /* ADD_OK, ADD_DEFER: continue with the next item (:93-95) */
    }
    return CMT_OK;
}

/* reactor.go:115-165 broadcastEvidenceRoutine + :172-215 prepareEvidenceMessage */
int cmt_evr_broadcast(cmt_evpool_t *pool, int64_t max_age_blocks,
                      const int64_t *peer_heights, size_t n_peers,
                      cmt_evr_send_fn send, void *send_ctx)
{
    bool     active = false, have_cursor = false;
    int64_t  ch = 0;
    uint8_t  chash[CMT_TMHASH_SIZE];
    size_t   cap = (size_t)CMT_EVR_MAX_MSG_BYTES;
    uint8_t *buf, *msg;
    uint8_t *abuf;
    int      rc = CMT_OK;

    if (pool == NULL || send == NULL || (peer_heights == NULL && n_peers != 0u)) {
        return CMT_FAULT;
    }
    if (pool->env.active == NULL ||
        pool->env.active(pool->env.ctx, &active) != CMT_OK || !active) {
        return CMT_OK;                       /* inert: nothing is sent */
    }
    buf  = (uint8_t *)malloc(cap);
    msg  = (uint8_t *)malloc(cap + 64u);
    abuf = (uint8_t *)malloc(cap);
    if (buf == NULL || msg == NULL || abuf == NULL) {
        free(buf); free(msg); free(abuf);
        return CMT_FAULT;
    }
    for (;;) {
        int64_t           he;
        uint8_t           hash[CMT_TMHASH_SIZE];
        size_t            len = 0, mlen = 0, i;
        bool              found = false;
        cmt_pb_evidence_t item;
        cmt_pb_arena_t    ar;
        int               r;

        r = pool->store.next(pool->store.ctx, have_cursor, ch, chash, &he, hash,
                             buf, cap, &len, &found);
        if ((r != CMT_OK && r != CMT_REJECT) || !found) {
            break;                           /* end, or a read failure */
        }
        have_cursor = true;
        ch = he;
        memcpy(chash, hash, CMT_TMHASH_SIZE);
        if (r == CMT_REJECT) {
            continue;                        /* longer than any message */
        }
        ar.buf = abuf; ar.cap = cap; ar.used = 0;
        if (cmt_pb_evidence_unmarshal(buf, len, &item, &ar) != CMT_OK ||
            cmt_evr_encode(&item, msg, cap + 64u, &mlen) != CMT_OK) {
            continue;
        }
        for (i = 0; i < n_peers; i++) {
            if (peer_heights[i] < 0 ||
                cmt_evr_send_rule(peer_heights[i], he, max_age_blocks)
                != CMT_EVR_SEND) {
                continue;
            }
            (void)send(send_ctx, i, msg, mlen);
        }
    }
    free(buf); free(msg); free(abuf);
    return rc;
}
