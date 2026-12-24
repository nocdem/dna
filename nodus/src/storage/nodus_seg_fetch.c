/**
 * @file nodus_seg_fetch.c
 * @brief The fetch client of the published segment files as a portable
 *        module, the hash list from one answer, the file already on disk —
 *        contract in nodus_seg_fetch.h. The client's logic is that of
 *        nodus_witness_storage_holder.c "THE FETCH CLIENT" (fetch_send,
 *        candidate, rotate, take_answer, the time-out, the retry, the split
 *        of faults), moved here word for word where the embedder's rows are
 *        not involved, so that the full node's requests, time-outs, waits
 *        and files stay what they were (test_holder_trace.c).
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "storage/nodus_seg_fetch.h"

#include "dnac/ledger_roots_v2.h"
#include "crypto/utils/qgp_log.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LOG_TAG "SEG_FETCH"

/* the candidates of one send: two lists of the holders' capacity plus the
 * connected-peer tail (the size the holder's own list had) */
#define LIST_CAP  (2u * NODUS_SEG_FETCH_HOLDERS_CAP + 64u)
#define DIALS_CAP 64u

typedef enum { D_IDLE = 0, D_DIALLING, D_RECORD, D_REDIAL, D_FAILED, D_OURS } dstate_t;

typedef struct {
    uint8_t  fp[64];
    int      used;
    dstate_t st;
    int64_t  since;
    bool     fresh;             /* our dial brought it, and it was not asked yet */
} dial_t;

/* Peers counted one by one in a build's closing log line. */
#define FROM_CAP 16

struct nodus_seg_fetch {
    nodus_seg_fetch_host_t host;
    uint8_t                me[64];
    nodus_seg_build_t     *b;

    bool                   out;
    char                   peer[NODUS_SEG_FETCH_PEER_ID_CAP];
    uint8_t                rq[64];
    nodus_stfetch_req_t    req;
    int64_t                deadline_ms;
    size_t                 cand;
    bool                   progressed;
    int64_t                retry_at_ms;

    int64_t                now_ms;       /* the last time handed in           */
    int64_t                full_at_ms;   /* a holder passed over because no
                                          * place for fetching was free; 0 = no */
    dial_t                 dial[DIALS_CAP];

    /* who gave the pieces of this build, for one log line at its end */
    struct {
        char               id[NODUS_SEG_FETCH_PEER_ID_CAP];
        uint64_t           pieces;
    }                      from[FROM_CAP];
    int                    n_from;
    uint64_t               from_others;  /* of peers beyond the table        */
};

typedef struct {
    char    id[NODUS_SEG_FETCH_PEER_ID_CAP];
    uint8_t fp[64];
    int     holder;           /* 1: a holder (its fp is known)            */
    int     conn;
} cand_t;

static void fp_to_id(const uint8_t fp[64], char out[NODUS_SEG_FETCH_PEER_ID_CAP]) {
    static const char hexd[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        out[2 * i] = hexd[fp[i] >> 4];
        out[2 * i + 1] = hexd[fp[i] & 0x0F];
    }
    out[64] = '\0';
}

nodus_seg_fetch_t *nodus_seg_fetch_new(const nodus_seg_fetch_host_t *host,
                                       const uint8_t me[64]) {
    nodus_seg_fetch_t *f;
    if (!host || !me || !host->holders || !host->peer_count || !host->peer_id ||
        !host->connected || !host->send)
        return NULL;
    f = calloc(1, sizeof(*f));
    if (!f) return NULL;
    f->host = *host;
    memcpy(f->me, me, 64);
    return f;
}

void nodus_seg_fetch_free(nodus_seg_fetch_t *f) {
    free(f);
}

void nodus_seg_fetch_set_optional_rows(nodus_seg_fetch_t *f, void *opt_ctx,
                                       int (*dial)(void *, const uint8_t[64], int64_t),
                                       int (*ask_record)(void *, const uint8_t[64], int64_t),
                                       void (*used)(void *, const char *, int64_t)) {
    if (!f) return;
    f->host.opt_ctx = opt_ctx;
    f->host.dial = dial;
    f->host.ask_record = ask_record;
    f->host.used = used;
}

void nodus_seg_fetch_bind(nodus_seg_fetch_t *f, nodus_seg_build_t *b) {
    if (!f) return;
    f->b = b;
    f->out = false;
    f->cand = 0;
    f->progressed = false;
    f->retry_at_ms = 0;
    f->n_from = 0;
    f->from_others = 0;
}

/* A verified piece of `f->peer` was written. */
static void from_count(nodus_seg_fetch_t *f) {
    int i = 0;
    while (i < f->n_from && strcmp(f->from[i].id, f->peer) != 0) i++;
    if (i == FROM_CAP) {
        f->from_others++;
        return;
    }
    if (i == f->n_from) {
        memcpy(f->from[i].id, f->peer, sizeof(f->from[i].id));
        f->from[i].pieces = 0;
        f->n_from++;
    }
    f->from[i].pieces++;
}

/* The build has every piece: how many came from whom since it was opened (what
 * a file on disk already had is in none of them). */
static nodus_seg_fetch_ev_t complete(const nodus_seg_fetch_t *f) {
    const uint64_t k = nodus_seg_build_k(f->b);
    if (f->n_from == 0)
        QGP_LOG_INFO(LOG_TAG, "segment %" PRIu64 ": complete, no piece fetched", k);
    for (int i = 0; i < f->n_from; i++)
        QGP_LOG_INFO(LOG_TAG, "segment %" PRIu64 ": complete, %" PRIu64
                     " pieces from %s", k, f->from[i].pieces, f->from[i].id);
    if (f->from_others)
        QGP_LOG_INFO(LOG_TAG, "segment %" PRIu64 ": complete, %" PRIu64
                     " pieces from other peers", k, f->from_others);
    return NODUS_SEG_FETCH_EV_COMPLETE;
}

void nodus_seg_fetch_unbind(nodus_seg_fetch_t *f) {
    nodus_seg_fetch_bind(f, NULL);
}

bool nodus_seg_fetch_outstanding(const nodus_seg_fetch_t *f) {
    return f && f->out;
}

/* ── the dials ───────────────────────────────────────────────────────── */

/* A dial that ended in a connection: one of ours from now on. */
static void dial_connected(dial_t *d, int64_t now) {
    d->st = D_OURS;
    d->since = now;
    d->fresh = true;
}

/* A connection of ours (D_OURS) that is gone, or that no request went to for
 * NODUS_SEG_FETCH_IDLE_MS (the rule the host applies to its places), is no
 * longer counted: it goes back to idle. A dial whose holder is in no list any
 * more (its segment is done) is looked at by nobody else: when it ended in a
 * connection, that is one of ours too. */
static void ours_refresh(nodus_seg_fetch_t *f, dial_t *d, int64_t now) {
    char id[NODUS_SEG_FETCH_PEER_ID_CAP];
    const bool dialling = d->st == D_DIALLING || d->st == D_REDIAL;
    if (d->st != D_OURS && !dialling) return;
    fp_to_id(d->fp, id);
    if (dialling) {
        if (f->host.connected(f->host.ctx, id)) dial_connected(d, now);
        return;
    }
    if (!f->host.connected(f->host.ctx, id) || now - d->since >= NODUS_SEG_FETCH_IDLE_MS)
        d->st = D_IDLE;
}

/* The entry of this holder, or a free slot for it. A slot is free when it was
 * never used, is idle, is a failure that has served its wait, or is a
 * connection of ours that has gone; when there is none, a dial or a record
 * request that nobody has looked at for NODUS_STFETCH_RETRY_MS: the table
 * never fills up with the holders of old segments. NULL only when 64 holders
 * are in a live state at once. */
static dial_t *dial_get(nodus_seg_fetch_t *f, const uint8_t fp[64], int64_t now) {
    dial_t *free_slot = NULL, *stale = NULL;
    for (size_t i = 0; i < DIALS_CAP; i++) {
        dial_t *d = &f->dial[i];
        if (d->used && memcmp(d->fp, fp, 64) == 0) return d;
        if (!d->used) { if (!free_slot) free_slot = d; continue; }
        ours_refresh(f, d, now);
        if (d->st == D_FAILED && now - d->since >= NODUS_STFETCH_RETRY_MS) d->st = D_IDLE;
        if (!free_slot && d->st == D_IDLE) free_slot = d;
        if (!stale && now - d->since >= NODUS_STFETCH_RETRY_MS &&
            (d->st == D_DIALLING || d->st == D_RECORD || d->st == D_REDIAL))
            stale = d;
    }
    if (!free_slot) free_slot = stale;
    if (!free_slot) return NULL;
    memset(free_slot, 0, sizeof(*free_slot));
    memcpy(free_slot->fp, fp, 64);
    free_slot->used = 1;
    return free_slot;
}

/* The connections this module opened and counts: a dial within its bounded
 * wait, or one that ended in a connection that is still there and was used
 * lately. A connection that went (the host's idle close) frees its place, and
 * so does a dial whose wait is over: its state may stay for ever when its
 * holder is in no list any more. */
static size_t dials_open(nodus_seg_fetch_t *f, int64_t now) {
    size_t n = 0;
    for (size_t i = 0; i < DIALS_CAP; i++) {
        dial_t *d = &f->dial[i];
        if (!d->used) continue;
        ours_refresh(f, d, now);
        if (d->st == D_OURS ||
            ((d->st == D_DIALLING || d->st == D_REDIAL) &&
             now - d->since < NODUS_SEG_FETCH_DIAL_WAIT_MS))
            n++;
    }
    return n;
}

size_t nodus_seg_fetch_dials_open(const nodus_seg_fetch_t *f) {
    return f ? dials_open((nodus_seg_fetch_t *)f, f->now_ms) : 0;
}

static void dial_ask_record(nodus_seg_fetch_t *f, dial_t *d, int64_t now) {
    if (f->host.ask_record &&
        f->host.ask_record(f->host.opt_ctx, d->fp, now) == 1) {
        d->st = D_RECORD;
    } else {
        d->st = D_FAILED;
    }
    d->since = now;
}

static void dial_start(nodus_seg_fetch_t *f, dial_t *d, int64_t now, int second) {
    int r = f->host.dial(f->host.opt_ctx, d->fp, now);
    d->since = now;
    if (r == NODUS_SEG_FETCH_DIAL_UNDERWAY) {
        d->st = second ? D_REDIAL : D_DIALLING;
    } else if (r == NODUS_SEG_FETCH_DIAL_FULL) {
        d->st = D_IDLE;                   /* no place: the address is fine   */
        f->full_at_ms = now;
    } else if (second) {
        d->st = D_FAILED;                 /* no address, or cannot, again  */
    } else {
        dial_ask_record(f, d, now);       /* no address / cannot: by name  */
    }
}

/* Whether a dial or a record request is still inside its bounded wait (or a
 * holder was passed over for want of a place): the next look at the list is
 * then due after that wait. */
static bool dial_pending(const nodus_seg_fetch_t *f, int64_t now) {
    if (f->full_at_ms != 0 && now - f->full_at_ms < NODUS_SEG_FETCH_DIAL_WAIT_MS)
        return true;
    for (size_t i = 0; i < DIALS_CAP; i++) {
        const dial_t *d = &f->dial[i];
        if (d->used && (d->st == D_DIALLING || d->st == D_RECORD || d->st == D_REDIAL) &&
            now - d->since < NODUS_SEG_FETCH_DIAL_WAIT_MS)
            return true;
    }
    return false;
}

/* A holder that is not connected, met by the cursor. Never waits. */
static void dial_service(nodus_seg_fetch_t *f, const uint8_t fp[64], int64_t now) {
    dial_t *d = dial_get(f, fp, now);
    if (!d) { f->full_at_ms = now; return; }     /* 64 live holders: passed over */
    switch (d->st) {
    case D_OURS:
        d->st = D_IDLE;                   /* it closed: nothing to wait for */
        /* fall through */
    case D_IDLE:
        if (dials_open(f, now) >= NODUS_SEG_FETCH_MAX_DIALS) {    /* passed over:   */
            f->full_at_ms = now;                                   /* no place, not  */
            return;                                                /* a bad address  */
        }
        dial_start(f, d, now, 0);
        return;
    case D_DIALLING:
        if (now - d->since < NODUS_SEG_FETCH_DIAL_WAIT_MS) return;
        dial_ask_record(f, d, now);       /* the dial did not end in a link */
        return;
    case D_RECORD:
        if (now - d->since < NODUS_SEG_FETCH_DIAL_WAIT_MS) return;
        if (dials_open(f, now) >= NODUS_SEG_FETCH_MAX_DIALS) {
            f->full_at_ms = now;
            return;
        }
        dial_start(f, d, now, 1);
        return;
    case D_REDIAL:
        if (now - d->since < NODUS_SEG_FETCH_DIAL_WAIT_MS) return;
        d->st = D_FAILED;
        d->since = now;
        return;
    case D_FAILED:
        if (now - d->since >= NODUS_STFETCH_RETRY_MS) d->st = D_IDLE;
        return;
    }
}

/* A holder that is connected: if this module dialled it, it is one of ours. */
static dial_t *dial_find(nodus_seg_fetch_t *f, const uint8_t fp[64]) {
    for (size_t i = 0; i < DIALS_CAP; i++)
        if (f->dial[i].used && memcmp(f->dial[i].fp, fp, 64) == 0) return &f->dial[i];
    return NULL;
}

static void dial_note_connected(nodus_seg_fetch_t *f, const uint8_t fp[64], int64_t now) {
    dial_t *d = dial_find(f, fp);
    if (!d) return;
    if (d->st == D_DIALLING || d->st == D_REDIAL) dial_connected(d, now);
    else if (d->st == D_RECORD || d->st == D_FAILED) d->st = D_IDLE;
}

/* At the end of a round: whether a holder of the list has something to do NOW
 * that the cursor could not see when it passed it: its dial brought a
 * connection it was not asked over yet, or its bounded wait (dial, record,
 * second dial) is over and the next step is due. A silent peer in the list
 * takes 10 s, longer than a dial; the holder must not wait another round's 30 s
 * for it. Every such step changes the holder's state (dial_service, the
 * request), so this is true a bounded number of times. */
static bool dial_due(nodus_seg_fetch_t *f, const cand_t *L, size_t n, int64_t now) {
    for (size_t j = 0; j < n; j++) {
        const dial_t *d = L[j].holder ? dial_find(f, L[j].fp) : NULL;
        if (!d) continue;
        if (L[j].conn) {
            if (d->fresh) return true;
            continue;
        }
        if (now - d->since < NODUS_SEG_FETCH_DIAL_WAIT_MS) continue;
        if (d->st == D_DIALLING || d->st == D_REDIAL) return true;
        if (d->st == D_RECORD && dials_open(f, now) < NODUS_SEG_FETCH_MAX_DIALS)
            return true;
    }
    return false;
}

/* ── the candidates ──────────────────────────────────────────────────── */

/* header "ONE REQUEST IN FLIGHT, THE CANDIDATE ORDER". @return 0 / -1 (the
 * embedder's own state is not readable: nothing is sent this time). */
static int build_list(nodus_seg_fetch_t *f, int64_t now, uint64_t k, cand_t *L,
                      size_t *n_out) {
    size_t n = 0;
    for (int pass = 0; pass < 2; pass++) {
        uint8_t hf[NODUS_SEG_FETCH_HOLDERS_CAP][64];
        size_t nh = 0;
        if (f->host.holders(f->host.ctx, k, pass, hf, NODUS_SEG_FETCH_HOLDERS_CAP, &nh) != 0)
            return -1;
        if (nh > NODUS_SEG_FETCH_HOLDERS_CAP) nh = NODUS_SEG_FETCH_HOLDERS_CAP;
        for (size_t j = 0; j < nh; j++) {
            char id[NODUS_SEG_FETCH_PEER_ID_CAP];
            int conn;
            bool dup = false;
            if (memcmp(hf[j], f->me, 64) == 0) continue;
            fp_to_id(hf[j], id);
            conn = f->host.connected(f->host.ctx, id) ? 1 : 0;
            if (!conn && !f->host.dial) continue;      /* the full node of before */
            for (size_t q = 0; q < n && !dup; q++) dup = strcmp(L[q].id, id) == 0;
            if (dup || n >= LIST_CAP) continue;
            memcpy(L[n].id, id, sizeof(L[n].id));
            memcpy(L[n].fp, hf[j], 64);
            L[n].holder = 1;
            L[n].conn = conn;
            if (conn) dial_note_connected(f, hf[j], now);
            n++;
        }
    }
    {
        const int np = f->host.peer_count(f->host.ctx);
        for (int p = 0; p < np && n < LIST_CAP; p++) {
            char id[NODUS_SEG_FETCH_PEER_ID_CAP];
            bool dup = false;
            if (!f->host.peer_id(f->host.ctx, p, id)) continue;
            for (size_t q = 0; q < n && !dup; q++) dup = strcmp(L[q].id, id) == 0;
            if (dup) continue;
            memcpy(L[n].id, id, sizeof(L[n].id));
            memset(L[n].fp, 0, 64);
            L[n].holder = 0;
            L[n].conn = 1;
            n++;
        }
    }
    *n_out = n;
    return 0;
}

/* The next peer: candidate `cand` (wrapping). */
static void rotate(nodus_seg_fetch_t *f, const char *why) {
    QGP_LOG_INFO(LOG_TAG, "segment %" PRIu64 ": fetch from %.16s.. %s — "
                 "next peer", nodus_seg_build_k(f->b), f->peer, why);
    f->out = false;
    f->cand++;
}

/* Send the next request of the build. @return true sent / false nothing
 * sent this time. */
static bool fetch_send(nodus_seg_fetch_t *f, int64_t now) {
    uint64_t h = 0;
    uint32_t part = 0;
    bool need_hdr = false;
    cand_t L[LIST_CAP];
    size_t n = 0;
    uint64_t k;
    uint8_t msg[NODUS_STFETCH_REQ_MSG_LEN];
    if (!f->b || nodus_seg_build_next(f->b, &h, &part, &need_hdr) != 0)
        return false;
    k = nodus_seg_build_k(f->b);
    f->now_ms = now;
    if (build_list(f, now, k, L, &n) != 0) return false;
    (void)dials_open(f, now);                  /* free the places of closed links */
    for (;;) {
        if (f->cand >= n) {
            /* past the end of the list (the cursor only moves on a
             * failure): a round with progress starts over at once; a round
             * without any, or nobody to ask, waits first */
            const bool progressed = f->progressed;
            f->cand = 0;
            f->progressed = false;
            if ((!progressed && !dial_due(f, L, n, now)) || n == 0) {
                const int wait = dial_pending(f, now) ? NODUS_SEG_FETCH_DIAL_WAIT_MS
                                                      : NODUS_STFETCH_RETRY_MS;
                QGP_LOG_WARN(LOG_TAG, "segment %" PRIu64 ": no peer served a "
                             "whole round — retry in %d s", k, wait / 1000);
                f->retry_at_ms = now + wait;
                return false;
            }
        }
        if (!L[f->cand].conn) {
            /* a holder that is not connected: dialled, and passed over — the
             * request goes to the next candidate at once (header) */
            dial_service(f, L[f->cand].fp, now);
            f->cand++;
            continue;
        }
        break;
    }
    if (L[f->cand].holder) {
        dial_t *d = dial_find(f, L[f->cand].fp);
        if (d) d->fresh = false;               /* asked now, whatever comes of it */
    }
    memcpy(f->peer, L[f->cand].id, sizeof(f->peer));
    f->req.k = k;
    f->req.h = h;
    f->req.part = part;
    f->req.cont = need_hdr ? NODUS_STFETCH_CONT_FIRST
                           : NODUS_STFETCH_CONT_HAVE_HDR;
    if (nodus_stfetch_req_encode(&f->req, msg) != 0 ||
        nodus_stfetch_req_id(&f->req, f->rq) != 0)
        return false;
    if (!f->host.send(f->host.ctx, f->peer, msg, sizeof(msg))) {
        rotate(f, "not reachable on 0x73");
        return false;
    }
    f->out = true;
    f->deadline_ms = now + NODUS_STFETCH_TIMEOUT_MS;
    if (f->host.used) f->host.used(f->host.opt_ctx, f->peer, now);
    if (L[f->cand].holder) {                   /* a connection of ours is used:  */
        dial_t *d = dial_find(f, L[f->cand].fp);   /* its idle time starts over  */
        if (d && d->st == D_OURS) d->since = now;
    }
    return true;
}

/* An answer to the outstanding request. */
static void take_answer(nodus_seg_fetch_t *f, const nodus_stfetch_ans_view_t *a,
                        int64_t now, nodus_seg_fetch_ev_t *ev) {
    if (a->code != NODUS_STFETCH_OK) {
        char why[32];
        snprintf(why, sizeof(why), "refused (code %u)", (unsigned)a->code);
        rotate(f, why);
        return;
    }
    if (!nodus_stfetch_ans_shape_ok(&f->req, a)) {
        rotate(f, "answered another shape");
        return;
    }
    nodus_seg_v_t v = NODUS_SEG_V_OK;
    if (a->hdr_len > 0)
        v = nodus_seg_build_put_header(f->b, f->req.h, a->hdr, a->hdr_len);
    if (v == NODUS_SEG_V_OK) {
        if (f->req.part == NODUS_SEG_PART_VALSET) {
            v = nodus_seg_build_put_valset(f->b, a->body, a->body_len);
        } else if (f->req.part == NODUS_SEG_PART_COMMIT) {
            v = nodus_seg_build_put_commit(f->b, a->body, a->body_len);
        } else {
            v = nodus_seg_build_put_part(f->b, f->req.h, f->req.part,
                                         a->body, a->body_len, a->proof,
                                         a->proof_len);
        }
    }
    if (v == NODUS_SEG_V_IO || v == NODUS_SEG_V_FAULT ||
        v == NODUS_SEG_V_NO_LEDGER || v == NODUS_SEG_V_ORDER) {
        /* this node, not the peer (its disk, its ledger): the caller closes
         * the build — the partial file stays — and backs off. A validator
         * set or commit that does not verify (K8a) is the PEER's: next peer,
         * below. */
        QGP_LOG_ERROR(LOG_TAG, "segment %" PRIu64 ": %s while writing a "
                      "fetched piece — build closed, resumed later",
                      nodus_seg_build_k(f->b), nodus_seg_v_str(v));
        *ev = NODUS_SEG_FETCH_EV_FAULT;
        return;
    }
    if (v != NODUS_SEG_V_OK) {
        QGP_LOG_WARN(LOG_TAG, "segment %" PRIu64 ": piece from %.16s.. "
                     "refused at height %" PRIu64 " (%s)",
                     nodus_seg_build_k(f->b), f->peer, f->req.h,
                     nodus_seg_v_str(v));
        rotate(f, "sent a piece that does not verify");
        return;
    }
    f->out = false;
    f->progressed = true;
    from_count(f);
    {
        uint64_t h = 0;
        uint32_t p = 0;
        bool nh = false;
        if (nodus_seg_build_next(f->b, &h, &p, &nh) == 1) {
            *ev = complete(f);
            return;
        }
    }
    (void)fetch_send(f, now);
}

nodus_seg_fetch_ev_t nodus_seg_fetch_tick(nodus_seg_fetch_t *f, int64_t now_ms) {
    uint64_t h = 0;
    uint32_t p = 0;
    bool nh = false;
    if (!f) return NODUS_SEG_FETCH_EV_NONE;
    f->now_ms = now_ms;
    if (!f->b) return NODUS_SEG_FETCH_EV_NONE;
    if (f->out && now_ms > f->deadline_ms) rotate(f, "timed out");
    if (f->out) return NODUS_SEG_FETCH_EV_NONE;
    if (f->retry_at_ms != 0) {
        if (now_ms < f->retry_at_ms) return NODUS_SEG_FETCH_EV_NONE;
        f->retry_at_ms = 0;
    }
    if (nodus_seg_build_next(f->b, &h, &p, &nh) == 1)
        return complete(f);
    (void)fetch_send(f, now_ms);
    return NODUS_SEG_FETCH_EV_NONE;
}

int nodus_seg_fetch_on_message(nodus_seg_fetch_t *f, const char *peer_id,
                               const uint8_t *msg, size_t len, int64_t now_ms,
                               nodus_seg_fetch_ev_t *ev) {
    nodus_stfetch_ans_view_t a;
    nodus_seg_fetch_ev_t e = NODUS_SEG_FETCH_EV_NONE;
    if (ev) *ev = NODUS_SEG_FETCH_EV_NONE;
    if (!f || !peer_id || !msg || len == 0 ||
        msg[0] != NODUS_STFETCH_KIND_ANS ||
        nodus_stfetch_ans_decode(msg, len, &a) != 0)
        return -1;
    if (!f->b || !f->out || strcmp(f->peer, peer_id) != 0 ||
        memcmp(f->rq, a.rq, 64) != 0) {
        QGP_LOG_DEBUG(LOG_TAG, "unsolicited fetch answer from %s dropped",
                      peer_id);
        return 0;
    }
    take_answer(f, &a, now_ms, &e);
    if (ev) *ev = e;
    return 0;
}

/* ── the hash list from one answer ───────────────────────────────────── */

#define HL_P  ((size_t)DNA_V2_SEGMENT_BLOCKS)

struct nodus_seg_hashlist {
    uint64_t        k;
    uint8_t        *rows;                   /* P × 64                        */
    uint8_t         next[64];               /* the hash of height k·P + 1    */
    nodus_hl_next_t origin;
};

nodus_hl_rc_t nodus_seg_hashlist_new(uint64_t k, const uint8_t *rows, size_t len,
                                     const uint8_t root[64],
                                     const uint8_t next_hash[64],
                                     nodus_hl_next_t origin,
                                     nodus_seg_hashlist_t **out) {
    uint8_t calc[64];
    nodus_seg_hashlist_t *l;
    if (!out) return NODUS_HL_ARGUMENT;
    *out = NULL;
    if (!rows || !root || !next_hash || k == 0 ||
        (origin != NODUS_HL_NEXT_LIST && origin != NODUS_HL_NEXT_DOWNLOADER))
        return NODUS_HL_ARGUMENT;
    if (len != HL_P * 64u) return NODUS_HL_LENGTH;
    if (dna_v2_segment_root(k, (const uint8_t (*)[64])rows, calc) != 0)
        return NODUS_HL_ARGUMENT;                /* k out of range, hash backend */
    if (memcmp(calc, root, 64) != 0) return NODUS_HL_ROOT;
    l = calloc(1, sizeof(*l));
    if (!l) return NODUS_HL_NOMEM;
    l->rows = malloc(len);
    if (!l->rows) { free(l); return NODUS_HL_NOMEM; }
    memcpy(l->rows, rows, len);
    memcpy(l->next, next_hash, 64);
    l->k = k;
    l->origin = origin;
    *out = l;
    return NODUS_HL_OK;
}

nodus_hl_rc_t nodus_seg_hashlist_new_after(uint64_t k, const uint8_t *rows,
                                           size_t len, const uint8_t root[64],
                                           const nodus_seg_hashlist_t *next,
                                           nodus_seg_hashlist_t **out) {
    uint64_t nk = 0;
    uint8_t first[64];
    if (out) *out = NULL;
    if (!next || nodus_seg_hashlist_first(next, &nk, first) != 0 || nk != k + 1)
        return NODUS_HL_NEXT;
    return nodus_seg_hashlist_new(k, rows, len, root, first, NODUS_HL_NEXT_LIST,
                                  out);
}

int nodus_seg_hashlist_first(const nodus_seg_hashlist_t *l, uint64_t *k_out,
                             uint8_t out[64]) {
    if (!l || !out) return -1;
    if (k_out) *k_out = l->k;
    memcpy(out, l->rows, 64);
    return 0;
}

nodus_hl_next_t nodus_seg_hashlist_origin(const nodus_seg_hashlist_t *l) {
    return l ? l->origin : (nodus_hl_next_t)0;
}

void nodus_seg_hashlist_free(nodus_seg_hashlist_t *l) {
    if (!l) return;
    free(l->rows);
    free(l);
}

/* 0 found, 1 absent, -1 fault — the contract of the segment build's source. */
static int hl_hash_at(void *ctx, uint64_t h, uint8_t out[64]) {
    const nodus_seg_hashlist_t *l = ctx;
    uint64_t first, last;
    if (!l) return -1;
    first = (l->k - 1u) * (uint64_t)HL_P + 1u;
    last = l->k * (uint64_t)HL_P;
    if (h >= first && h <= last) {
        memcpy(out, l->rows + (size_t)(h - first) * 64u, 64);
        return 0;
    }
    if (h == last + 1u) {
        memcpy(out, l->next, 64);
        return 0;
    }
    return 1;
}

nodus_seg_hash_src_t nodus_seg_hashlist_src(nodus_seg_hashlist_t *l) {
    nodus_seg_hash_src_t s;
    s.ctx = l;
    s.hash_at = hl_hash_at;
    return s;
}

/* ── a file already on disk ──────────────────────────────────────────── */

nodus_seg_filestate_t nodus_seg_file_use(int held, int recorded,
                                         const uint8_t recorded_root[64],
                                         const uint8_t *expected_root) {
    if (held != 1) return NODUS_SEG_FILE_ABSENT;
    if (recorded && recorded_root && expected_root &&
        memcmp(recorded_root, expected_root, 64) == 0)
        return NODUS_SEG_FILE_USE;
    return NODUS_SEG_FILE_CHECK;
}

int nodus_seg_open_checked(const char *dir, uint64_t k,
                           const nodus_seg_hash_src_t *src,
                           nodus_seg_build_t **out) {
    int held;
    if (!dir || !src || !out) return -1;
    *out = NULL;
    held = nodus_seg_held(dir, k);
    if (held < 0) return -1;
    if (held == 1 && nodus_seg_unpublish(dir, k) != 0) return -1;
    return nodus_seg_build_open_src(dir, k, src, out);
}
