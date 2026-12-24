/**
 * @file nodus_seg_fetch_p2p.c
 * @brief The fetch client's dial / record / used rows over one 4004 host —
 *        contract in nodus_seg_fetch_p2p.h.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "storage/nodus_seg_fetch_p2p.h"

#include "dnac/cmt_p2p_addrbook.h"
#include "dnac/cmt_p2p_netaddr.h"
#include "crypto/utils/qgp_log.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LOG_TAG "SEG_FETCH_P2P"

typedef struct {
    int      used;
    uint8_t  fp[64];
    int      n_tried;
    char     tried[NODUS_SEG_FETCH_P2P_ASK_PEERS][CMT_P2P_ID_CAP];
    char     cur[CMT_P2P_ID_CAP];          /* the peer a question is open to   */
    bool     waiting;                       /* a question to `cur` is open      */
    bool     verifying;                     /* a record came, its signature is
                                               still being checked              */
    int64_t  cur_at;
    int64_t  started_at;
    uint64_t seq0;                          /* the record held at the start, 0
                                               none: only a newer one answers  */
    unsigned start;                         /* the first place asked            */
} lookup_t;

typedef struct {
    char    id[CMT_P2P_ID_CAP];
    int64_t at;
    int     used;
} gap_t;

struct nodus_seg_fetch_p2p {
    nodus_p2p_host_t *host;
    void             *ctx;
    bool            (*is_asked)(void *ctx, const char *peer_id);
    unsigned          rr;                   /* lookups started so far           */
    uint64_t          questions;
    uint64_t          dials;
    lookup_t          look[NODUS_SEG_FETCH_P2P_ASKS_CAP];
    gap_t             gap[NODUS_SEG_FETCH_P2P_GAPS_CAP];
};

nodus_seg_fetch_p2p_t *nodus_seg_fetch_p2p_new(const nodus_seg_fetch_p2p_cfg_t *cfg) {
    nodus_seg_fetch_p2p_t *a;
    if (!cfg || !cfg->host) return NULL;
    a = calloc(1, sizeof(*a));
    if (!a) return NULL;
    a->host = cfg->host;
    a->ctx = cfg->ctx;
    a->is_asked = cfg->is_asked;
    return a;
}

void nodus_seg_fetch_p2p_free(nodus_seg_fetch_p2p_t *a) {
    free(a);
}

static void fp_to_id(const uint8_t fp[64], char out[CMT_P2P_ID_CAP]) {
    static const char hexd[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        out[2 * i] = hexd[fp[i] >> 4];
        out[2 * i + 1] = hexd[fp[i] & 0x0F];
    }
    out[64] = '\0';
}

/* ── dial ────────────────────────────────────────────────────────────── */

int nodus_seg_fetch_p2p_dial(void *self, const uint8_t fp[64], int64_t now_ms) {
    nodus_seg_fetch_p2p_t *a = self;
    char id[CMT_P2P_ID_CAP];
    const uint8_t *rec;
    cmt_p2p_addr_rec_t rr;
    cmt_p2p_netaddr_t na;
    char addr[CMT_P2P_NETADDR_STR_MAX];
    int rc;
    (void)now_ms;
    if (!a || !fp) return NODUS_SEG_FETCH_DIAL_CANNOT;
    if (!a->host->book) return NODUS_SEG_FETCH_DIAL_NO_ADDRESS;
    fp_to_id(fp, id);
    /* only a SIGNED record is believed: the book returns one only after
     * cmt_p2p_addrbook_add_signed accepted it; an unsigned entry is invisible
     * here */
    rec = cmt_p2p_addrbook_record(a->host->book, id, NULL);
    if (!rec ||
        cmt_p2p_addr_rec_parse(rec, CMT_P2P_ADDR_REC_SIZE, &rr) != CMT_OK ||
        memcmp(rr.pk_fp, fp, 64) != 0 || rr.port == 0 ||
        cmt_p2p_ip_is_unspecified(&rr.ip) ||
        cmt_p2p_netaddr_new(id, &rr.ip, rr.port, &na) != CMT_OK ||
        cmt_p2p_netaddr_string(&na, addr, sizeof(addr)) == 0)
        return NODUS_SEG_FETCH_DIAL_NO_ADDRESS;
    rc = nodus_p2p_host_holder_dial(a->host, addr);
    if (rc == 0) {
        a->dials++;
        return NODUS_SEG_FETCH_DIAL_UNDERWAY;
    }
    if (rc == NODUS_P2P_HOLDER_FULL) return NODUS_SEG_FETCH_DIAL_FULL;
    return NODUS_SEG_FETCH_DIAL_CANNOT;
}

void nodus_seg_fetch_p2p_used(void *self, const char *id, int64_t now_ms) {
    nodus_seg_fetch_p2p_t *a = self;
    (void)now_ms;                       /* the host reads its own clock */
    if (a && id) nodus_p2p_host_holder_touch(a->host, id);
}

/* ── the lookups ─────────────────────────────────────────────────────── */

static bool gap_ok(const nodus_seg_fetch_p2p_t *a, const char *id, int64_t now) {
    for (int i = 0; i < NODUS_SEG_FETCH_P2P_GAPS_CAP; i++)
        if (a->gap[i].used && strcmp(a->gap[i].id, id) == 0)
            return now - a->gap[i].at >= NODUS_SEG_FETCH_P2P_ASK_GAP_MS;
    return true;
}

static void gap_set(nodus_seg_fetch_p2p_t *a, const char *id, int64_t now) {
    gap_t *slot = NULL, *oldest = &a->gap[0];
    for (int i = 0; i < NODUS_SEG_FETCH_P2P_GAPS_CAP; i++) {
        gap_t *g = &a->gap[i];
        if (g->used && strcmp(g->id, id) == 0) { slot = g; break; }
        if (!g->used) { if (!slot) slot = g; }
        else if (!oldest->used || g->at < oldest->at) oldest = g;
    }
    if (!slot) slot = oldest;                /* every place used: the oldest goes */
    snprintf(slot->id, sizeof(slot->id), "%s", id);
    slot->at = now;
    slot->used = 1;
}

static bool tried(const lookup_t *e, const char *id) {
    for (int i = 0; i < e->n_tried; i++)
        if (strcmp(e->tried[i], id) == 0) return true;
    return false;
}

/* Ask the next peer of lookup `e`. @return 1 a question left; 0 nobody is
 * left to ask (all four asked, or no eligible peer); -1 a candidate exists but
 * cannot be asked now (an open request of its own, too soon after the last
 * question to it): tried again at the next pass while the lookup lasts. */
static int ask_next(nodus_seg_fetch_p2p_t *a, lookup_t *e, int64_t now) {
    char ids[64][CMT_P2P_ID_CAP];
    int n = 0, np, blocked = 0;
    uint8_t fp64[NODUS_REACH_FP_LEN];
    _Static_assert(NODUS_REACH_FP_LEN == 64, "the record request names a 64-byte fingerprint");
    e->waiting = false;
    if (e->n_tried >= NODUS_SEG_FETCH_P2P_ASK_PEERS) return 0;
    if (!a->is_asked) return 0;
    np = nodus_p2p_host_peer_count(a->host);
    for (int i = 0; i < np && n < 64; i++) {
        char id[CMT_P2P_ID_CAP];
        if (!nodus_p2p_host_peer_id_at(a->host, i, id)) continue;
        if (!a->is_asked(a->ctx, id)) continue;
        memcpy(ids[n++], id, CMT_P2P_ID_CAP);
    }
    if (n == 0) return 0;
    memcpy(fp64, e->fp, sizeof(fp64));
    for (int j = 0; j < n; j++) {
        const char *id = ids[(e->start + (unsigned)j) % (unsigned)n];
        if (tried(e, id)) continue;
        if (!gap_ok(a, id, now)) { blocked = 1; continue; }
        if (nodus_p2p_reach_ask_record(a->host, id, fp64) != 0) {
            blocked = 1;                    /* its own earlier request is open */
            continue;
        }
        snprintf(e->tried[e->n_tried++], CMT_P2P_ID_CAP, "%s", id);
        snprintf(e->cur, sizeof(e->cur), "%s", id);
        e->cur_at = now;
        e->waiting = true;
        gap_set(a, id, now);
        a->questions++;
        return 1;
    }
    return blocked ? -1 : 0;
}

int nodus_seg_fetch_p2p_ask_record(void *self, const uint8_t fp[64], int64_t now_ms) {
    nodus_seg_fetch_p2p_t *a = self;
    lookup_t *e = NULL;
    int r;
    if (!a || !fp) return 0;
    for (int i = 0; i < NODUS_SEG_FETCH_P2P_ASKS_CAP; i++) {
        lookup_t *x = &a->look[i];
        if (x->used && now_ms - x->started_at >= NODUS_SEG_FETCH_DIAL_WAIT_MS)
            x->used = 0;                    /* past the client's wait          */
        if (x->used && memcmp(x->fp, fp, 64) == 0) return 1;     /* open already */
        if (!x->used && !e) e = x;
    }
    if (!e) return 0;
    memset(e, 0, sizeof(*e));
    e->used = 1;
    memcpy(e->fp, fp, 64);
    e->started_at = now_ms;
    e->start = a->rr++;
    if (a->host->book) {
        char id[CMT_P2P_ID_CAP];
        uint64_t seq = 0;
        fp_to_id(fp, id);
        if (cmt_p2p_addrbook_record(a->host->book, id, &seq)) e->seq0 = seq;
    }
    r = ask_next(a, e, now_ms);
    if (r == 0) { e->used = 0; return 0; }
    return 1;
}

void nodus_seg_fetch_p2p_on_event(nodus_seg_fetch_p2p_t *a,
                                  const nodus_p2p_reach_event_t *ev, int64_t now_ms) {
    if (!a || !ev || ev->kind != NODUS_P2P_REACH_EV_RECORD) return;
    for (int i = 0; i < NODUS_SEG_FETCH_P2P_ASKS_CAP; i++) {
        lookup_t *e = &a->look[i];
        int r;
        if (!e->used || memcmp(e->fp, ev->fp, 64) != 0) continue;
        if (ev->found && ev->record_result == CMT_P2P_AB_OK) {
            e->used = 0;                    /* the book has it */
            return;
        }
        if (ev->found && ev->record_result == CMT_P2P_AB_PENDING) {
            e->verifying = true;            /* the poll looks what became of it */
            return;
        }
        if (!e->waiting || strcmp(ev->peer_id, e->cur) != 0) return;   /* a late one */
        r = ask_next(a, e, now_ms);
        if (r == 0) e->used = 0;
        return;
    }
}

void nodus_seg_fetch_p2p_poll(nodus_seg_fetch_p2p_t *a, int64_t now_ms) {
    if (!a) return;
    for (int i = 0; i < NODUS_SEG_FETCH_P2P_ASKS_CAP; i++) {
        lookup_t *e = &a->look[i];
        if (!e->used) continue;
        if (now_ms - e->started_at >= NODUS_SEG_FETCH_DIAL_WAIT_MS) { e->used = 0; continue; }
        if (e->verifying) {
            char id[CMT_P2P_ID_CAP];
            uint64_t seq = 0;
            fp_to_id(e->fp, id);
            if (!a->host->book || cmt_p2p_addrbook_verifying(a->host->book, id)) continue;
            e->verifying = false;
            if (cmt_p2p_addrbook_record(a->host->book, id, &seq) && seq > e->seq0) {
                e->used = 0;
                continue;
            }
            e->waiting = false;             /* the signature is wrong: that peer
                                               has given its answer, the next one */
        }
        if (e->waiting && now_ms - e->cur_at < NODUS_SEG_FETCH_P2P_ASK_MS) continue;
        if (ask_next(a, e, now_ms) == 0) e->used = 0;
    }
}

int nodus_seg_fetch_p2p_lookups(const nodus_seg_fetch_p2p_t *a) {
    int n = 0;
    if (!a) return 0;
    for (int i = 0; i < NODUS_SEG_FETCH_P2P_ASKS_CAP; i++) n += a->look[i].used ? 1 : 0;
    return n;
}

uint64_t nodus_seg_fetch_p2p_questions(const nodus_seg_fetch_p2p_t *a) {
    return a ? a->questions : 0;
}

uint64_t nodus_seg_fetch_p2p_dials(const nodus_seg_fetch_p2p_t *a) {
    return a ? a->dials : 0;
}

void nodus_seg_fetch_p2p_attach(nodus_seg_fetch_p2p_t *a, nodus_seg_fetch_t *f) {
    nodus_seg_fetch_set_optional_rows(f, a, nodus_seg_fetch_p2p_dial,
                                      nodus_seg_fetch_p2p_ask_record,
                                      nodus_seg_fetch_p2p_used);
}

void nodus_seg_fetch_p2p_detach(nodus_seg_fetch_t *f) {
    nodus_seg_fetch_set_optional_rows(f, NULL, NULL, NULL, NULL);
}
