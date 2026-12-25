/**
 * @file nodus_light_storage_files.c
 * @brief See nodus_light_storage_files.h.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "nodus_light_storage_files.h"

#include "crypto/utils/qgp_log.h"
#include "dnac/ledger_roots_v2.h"

#include <inttypes.h>
#include <stdlib.h>
#include <string.h>

#define LOG_TAG "LS_FILES"

#define NLSF_CH_STFETCH 0x73

typedef enum {
    S_IDLE = 0,
    S_NEXT,        /* the hash of height k*P + 1                            */
    S_LIST,        /* the hash list of k                                    */
    S_SCAN,        /* the resume scan of the open build                     */
    S_FETCH        /* the pieces                                            */
} nlsf_state_t;

typedef struct {
    uint64_t k;
    int      check;                /* held, not recorded: open_checked        */
    int64_t  not_before_ns;
} todo_t;

typedef struct {
    uint64_t k;
    uint8_t  root[64];
} reject_t;

struct nlsf {
    nlsf_cfg_t              cfg;
    char                    dir[512];
    nodus_seg_fetch_t      *fetch;
    nodus_seg_fetch_p2p_t  *p2p;
    const nls_ctx_t        *cur;          /* borrowed from the host             */
    uint64_t                plan_hh;      /* header height the plan is for      */
    int                     plan_valid;
    size_t                  plan_pos;     /* next hold index to look at         */
    todo_t                 *todo;
    size_t                  n_todo, cap_todo;
    nlsf_state_t            st;
    uint64_t                k;            /* the file in work, 0 = none         */
    int                     check;
    uint8_t                 root[64];     /* Root(k) the list was checked with  */
    uint8_t                 next[64];
    nodus_hl_next_t         origin;
    int                     have_next;
    int                     own_list_req, next_list_req;
    int64_t                 list_retry_ns;
    int64_t                 next_retry_ns;/* after a list of k + 1 that failed  */
    nodus_seg_hashlist_t   *hl;
    nodus_seg_build_t      *b;
    nodus_seg_fetch_ev_t    pending_ev;
    reject_t                rej[NLSF_REJECT_MAX];
    size_t                  n_rej;
    int                     err;
    nlsf_stats_t            stats;
};

/* ── the rows of the fetch client over the host ──────────────────────── */

static int row_holders(void *u, uint64_t k, int prev, uint8_t (*fp)[64],
                       size_t cap, size_t *n_out) {
    nlsf_t *f = u;
    const uint8_t *hs[DNA_V2_STORAGE_HOLDERS_CAP];
    size_t n = 0, idx = 0;
    int found = 0;
    *n_out = 0;
    if (!f->cur || !f->cur->sa) return -1;
    for (size_t i = 0; i < f->cur->sa->n_seg && !found; i++)
        if (f->cur->sa->seg[i].k == k) { idx = i; found = 1; }
    if (!found) return 0;
    if (nodus_sa_holders(f->cur->sa, idx, prev, hs, &n) != 0) return 0;
    if (n > cap) n = cap;
    for (size_t i = 0; i < n; i++) memcpy(fp[i], hs[i], 64);
    *n_out = n;
    return 0;
}

static int row_peer_count(void *u) {
    return nodus_p2p_host_peer_count(((nlsf_t *)u)->cfg.host);
}

static int row_peer_id(void *u, int i, char out[NODUS_SEG_FETCH_PEER_ID_CAP]) {
    _Static_assert(NODUS_SEG_FETCH_PEER_ID_CAP == CMT_P2P_ID_CAP,
                   "a p2p ID is the hex of SHA3-512(pk)[0..31]");
    return nodus_p2p_host_peer_id_at(((nlsf_t *)u)->cfg.host, i, out) ? 1 : 0;
}

static int row_connected(void *u, const char *id) {
    return nodus_p2p_host_has_peer(((nlsf_t *)u)->cfg.host, id) ? 1 : 0;
}

/* The request goes into the channel's queue. The queue holds one message that
 * may wait and a second place (the descriptor's capacity 2) that only a request
 * of this client uses, so an answer the host just queued to the same peer does
 * not turn a request away. */
static int row_send(void *u, const char *id, const uint8_t *msg, size_t len) {
    nlsf_t *f = u;
    if (nodus_p2p_host_send_now(f->cfg.host, id, NLSF_CH_STFETCH, msg, len)) {
        f->stats.requests_sent++;
        return 1;
    }
    f->stats.requests_refused++;
    return 0;
}

static bool row_is_asked(void *u, const char *id) {
    nlsf_t *f = u;
    return f->cfg.is_asked && f->cfg.is_asked(f->cfg.is_asked_ctx, id);
}

nlsf_t *nlsf_new(const nlsf_cfg_t *cfg) {
    nlsf_t *f;
    nodus_seg_fetch_host_t rows;
    nodus_seg_fetch_p2p_cfg_t pc;
    if (!cfg || !cfg->host || !cfg->hub || !cfg->seg_dir ||
        strlen(cfg->seg_dir) >= sizeof(f->dir))
        return NULL;
    f = calloc(1, sizeof(*f));
    if (!f) return NULL;
    f->cfg = *cfg;
    snprintf(f->dir, sizeof(f->dir), "%s", cfg->seg_dir);
    f->cfg.seg_dir = f->dir;
    memset(&rows, 0, sizeof(rows));
    rows.ctx = f;
    rows.holders = row_holders;
    rows.peer_count = row_peer_count;
    rows.peer_id = row_peer_id;
    rows.connected = row_connected;
    rows.send = row_send;
    f->fetch = nodus_seg_fetch_new(&rows, cfg->me);
    if (!f->fetch) { free(f); return NULL; }
    memset(&pc, 0, sizeof(pc));
    pc.host = cfg->host;
    pc.ctx = f;
    pc.is_asked = row_is_asked;
    f->p2p = nodus_seg_fetch_p2p_new(&pc);
    if (!f->p2p) { nodus_seg_fetch_free(f->fetch); free(f); return NULL; }
    nodus_seg_fetch_p2p_attach(f->p2p, f->fetch);
    return f;
}

/* ── closing ─────────────────────────────────────────────────────────── */

static void drop_work(nlsf_t *f) {
    if (f->k) {
        nls_hl_cancel(f->cfg.hub, f->k);
        nls_hl_cancel(f->cfg.hub, f->k + 1);
    }
    nodus_seg_hashlist_free(f->hl);
    f->hl = NULL;
    f->k = 0;
    f->check = 0;
    f->have_next = 0;
    f->own_list_req = f->next_list_req = 0;
    f->pending_ev = NODUS_SEG_FETCH_EV_NONE;
    f->st = S_IDLE;
}

/* The fetch client is unbound first (it holds the build), then the build is
 * freed (the file stays and is resumed), then what the build read from. */
void nlsf_close_build(nlsf_t *f) {
    if (!f) return;
    nodus_seg_fetch_unbind(f->fetch);
    if (f->b) {
        nodus_seg_build_free(f->b);
        f->b = NULL;
        f->stats.closed_early++;
    }
    drop_work(f);
}

void nlsf_free(nlsf_t *f) {
    if (!f) return;
    nlsf_close_build(f);
    nodus_seg_fetch_p2p_detach(f->fetch);     /* before the host it borrows    */
    nodus_seg_fetch_free(f->fetch);
    nodus_seg_fetch_p2p_free(f->p2p);
    free(f->todo);
    free(f);
}

uint64_t nlsf_open_k(const nlsf_t *f) {
    return f && f->b ? f->k : 0;
}

int nlsf_write_error(const nlsf_t *f) { return f && f->err; }
void nlsf_clear_error(nlsf_t *f) { if (f) f->err = 0; }

void nlsf_stats(const nlsf_t *f, nlsf_stats_t *out) {
    memset(out, 0, sizeof(*out));
    if (!f) return;
    *out = f->stats;
    out->open_k = f->b ? f->k : 0;
    out->state = (int)f->st;
    out->dials = nodus_seg_fetch_p2p_dials(f->p2p);
}

/* This node's fault: the build is closed (its file stays), building stops until
 * the host clears it: with a new context, or a minute after it was set. */
static void fault(nlsf_t *f, const char *what) {
    QGP_LOG_ERROR(LOG_TAG, "segment %" PRIu64 ": %s - building stops for a "
                  "minute, or until the next context", f->k, what);
    f->err = 1;
    f->stats.write_errors++;
    nlsf_close_build(f);
}

/* ── the context ─────────────────────────────────────────────────────── */

static const nodus_sa_segment_t *seg_of(const nls_ctx_t *c, uint64_t k) {
    if (!c || !c->sa) return NULL;
    for (size_t i = 0; i < c->sa->n_seg; i++)
        if (c->sa->seg[i].k == k) return &c->sa->seg[i];
    return NULL;
}

static int in_hold(const nls_ctx_t *c, uint64_t k) {
    size_t lo = 0, hi;
    if (!c || !c->sa || !c->sa->assigned) return 0;
    hi = c->sa->n_hold;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (c->sa->hold[mid] == k) return 1;
        if (c->sa->hold[mid] < k) lo = mid + 1;
        else hi = mid;
    }
    return 0;
}

void nlsf_set_context(nlsf_t *f, const nls_ctx_t *c) {
    if (!f) return;
    f->cur = c;
    /* a build of a k that is no longer assigned or published, or whose proven
     * root is no longer the one its list was checked with, is closed first */
    if (f->k && f->b) {
        const nodus_sa_segment_t *g = seg_of(c, f->k);
        if (!c || !in_hold(c, f->k) || !g || memcmp(g->root, f->root, 64) != 0) {
            QGP_LOG_INFO(LOG_TAG, "segment %" PRIu64 " is no longer assigned or "
                         "its root changed: the build is closed", f->k);
            nlsf_close_build(f);
        }
    } else if (f->k && !f->b) {
        const nodus_sa_segment_t *g = seg_of(c, f->k);
        if (!c || !in_hold(c, f->k) || !g) drop_work(f);
    }
    f->plan_valid = 0;       /* the list of work is made again, a few per pass */
}

/* ── the list of work ────────────────────────────────────────────────── */

static int add_todo(nlsf_t *f, uint64_t k, int check) {
    if (f->n_todo == f->cap_todo) {
        size_t nc = f->cap_todo ? f->cap_todo * 2 : 16;
        todo_t *t = realloc(f->todo, nc * sizeof(*t));
        if (!t) return -1;
        f->todo = t;
        f->cap_todo = nc;
    }
    f->todo[f->n_todo].k = k;
    f->todo[f->n_todo].check = check;
    f->todo[f->n_todo].not_before_ns = 0;
    f->n_todo++;
    return 0;
}

static int rejected(const nlsf_t *f, uint64_t k, const uint8_t root[64]) {
    for (size_t i = 0; i < f->n_rej; i++)
        if (f->rej[i].k == k && memcmp(f->rej[i].root, root, 64) == 0) return 1;
    return 0;
}

static void reject(nlsf_t *f, uint64_t k, const uint8_t root[64]) {
    size_t i;
    for (i = 0; i < f->n_rej; i++)
        if (f->rej[i].k == k) break;
    if (i == f->n_rej) {
        if (f->n_rej == NLSF_REJECT_MAX) i = 0;            /* the oldest goes */
        else f->n_rej++;
    }
    f->rej[i].k = k;
    memcpy(f->rej[i].root, root, 64);
}

/* storage.db: the root this program recorded for k. @return 1 recorded. */
static int recorded_root(nlsf_t *f, uint64_t k, uint8_t root[64]) {
    nodus_sdb_rc_t rc;
    if (!f->cfg.db) return 0;
    if (f->cfg.db_lock) f->cfg.db_lock(f->cfg.db_ctx);
    rc = nodus_sdb_get_file(f->cfg.db, k, root);
    if (f->cfg.db_unlock) f->cfg.db_unlock(f->cfg.db_ctx);
    return rc == NODUS_SDB_OK;
}

/* What the disk and storage.db say about k right now, against the root the
 * chain proved for it. The one question plan_step and start_next both ask. */
static nodus_seg_filestate_t file_state(nlsf_t *f, uint64_t k,
                                        const uint8_t root[64]) {
    uint8_t rec[64];
    const int recorded = recorded_root(f, k, rec);
    return nodus_seg_file_use(nodus_seg_held(f->dir, k), recorded, rec, root);
}

/* One slice of the planning: up to NLSF_PLAN_STEP files of the hold list. The
 * CHECK ones are put in front of the absent ones when the list is complete. */
static void plan_step(nlsf_t *f) {
    const nls_ctx_t *c = f->cur;
    size_t done = 0;
    if (!f->plan_valid) {
        f->plan_valid = 1;
        f->plan_pos = 0;
        f->n_todo = 0;
        f->plan_hh = c->header_height;
    }
    while (f->plan_pos < c->sa->n_hold && done < NLSF_PLAN_STEP) {
        const uint64_t k = c->sa->hold[f->plan_pos++];
        const nodus_sa_segment_t *g = seg_of(c, k);
        nodus_seg_filestate_t fs;
        done++;
        if (!g || k == f->k) continue;
        if (rejected(f, k, g->root)) continue;
        fs = file_state(f, k, g->root);
        if (fs == NODUS_SEG_FILE_USE) continue;
        /* a claimed k stays in the list: start_next skips it while the claim
         * lasts and takes it up when the claim ends */
        if (add_todo(f, k, fs == NODUS_SEG_FILE_CHECK) != 0) return;
    }
    if (f->plan_pos >= c->sa->n_hold) {
        /* the checks first, each group ascending (the hold list is ascending
         * and the entries were added in its order) */
        size_t w = 0;
        todo_t *t = f->todo;
        todo_t *tmp = f->n_todo ? malloc(f->n_todo * sizeof(*tmp)) : NULL;
        if (!tmp && f->n_todo) return;
        for (size_t i = 0; i < f->n_todo; i++)
            if (t[i].check) tmp[w++] = t[i];
        for (size_t i = 0; i < f->n_todo; i++)
            if (!t[i].check) tmp[w++] = t[i];
        if (w) memcpy(t, tmp, w * sizeof(*t));
        free(tmp);
        f->plan_pos = c->sa->n_hold + 1;                  /* planned           */
    }
}

static int planned(const nlsf_t *f) {
    return f->cur && f->cur->sa && f->plan_valid &&
           f->plan_pos > f->cur->sa->n_hold;
}

/* ── one file ────────────────────────────────────────────────────────── */

static void defer_k(nlsf_t *f, int64_t now, int64_t ns) {
    for (size_t i = 0; i < f->n_todo; i++)
        if (f->todo[i].k == f->k) f->todo[i].not_before_ns = now + ns;
    drop_work(f);
}

static void finish_todo(nlsf_t *f, uint64_t k) {
    for (size_t i = 0; i < f->n_todo; i++)
        if (f->todo[i].k == k) {
            memmove(&f->todo[i], &f->todo[i + 1],
                    (f->n_todo - i - 1) * sizeof(*f->todo));
            f->n_todo--;
            return;
        }
}

static void start_next(nlsf_t *f, int64_t now) {
    for (size_t i = 0; i < f->n_todo; i++) {
        const nodus_sa_segment_t *g;
        if (f->todo[i].not_before_ns > now) continue;
        g = seg_of(f->cur, f->todo[i].k);
        if (!g || !in_hold(f->cur, f->todo[i].k)) {      /* left meanwhile    */
            finish_todo(f, f->todo[i].k);
            return;
        }
        if (f->cfg.claimed && f->cfg.claimed(f->cfg.claimed_ctx, f->todo[i].k))
            continue;
        /* the list was made some passes ago: the disk is asked again. A file
         * that is held and recorded with the proven root needs nothing. One
         * that was planned as absent and is held now was built by the
         * fresh-block module, which records it in the host's next pass: the
         * entry becomes a check and waits once for that record (NLSF_DEFER_NS);
         * if the file is still not recorded then, the check goes on. */
        switch (file_state(f, f->todo[i].k, g->root)) {
        case NODUS_SEG_FILE_USE:
            finish_todo(f, f->todo[i].k);
            return;
        case NODUS_SEG_FILE_CHECK:
            if (!f->todo[i].check) {
                f->todo[i].check = 1;
                f->todo[i].not_before_ns = now + NLSF_DEFER_NS;
                continue;
            }
            break;
        default:
            break;
        }
        f->k = f->todo[i].k;
        f->check = f->todo[i].check;
        memcpy(f->root, g->root, 64);
        f->have_next = 0;
        f->own_list_req = f->next_list_req = 0;
        f->st = S_NEXT;
        return;
    }
}

/* The hash of height k*P + 1: storage.db, else the list of k + 1.
 * @return 1 got it, 0 not yet, -1 this node's fault. */
static int get_next(nlsf_t *f, int64_t now) {
    /* (the list of k + 1 is fetched whole for its first hash and fetched again
     * when the build of k + 1 comes: one more 1.1 MB per segment, the price of
     * not keeping a list for a build that may never run) */
    const uint64_t h = f->k * (uint64_t)DNA_V2_SEGMENT_BLOCKS + 1u;
    nodus_sdb_rc_t rc;
    const nodus_sa_segment_t *g1;
    if (!f->cfg.db) return -1;
    if (f->next_list_req) {
        rc = NODUS_SDB_NONE;                /* the list is on its way: wait    */
    } else {
        if (f->cfg.db_lock) f->cfg.db_lock(f->cfg.db_ctx);
        rc = nodus_sdb_hash_at(f->cfg.db, h, f->next);
        if (f->cfg.db_unlock) f->cfg.db_unlock(f->cfg.db_ctx);
    }
    if (rc == NODUS_SDB_OK) {
        f->origin = NODUS_HL_NEXT_DOWNLOADER;
        f->have_next = 1;
        if (f->next_list_req) nls_hl_cancel(f->cfg.hub, f->k + 1);
        f->next_list_req = 0;
        return 1;
    }
    if (rc != NODUS_SDB_NONE) return -1;
    g1 = seg_of(f->cur, f->k + 1);
    if (!g1) return 0;                    /* the newest: the downloader's hash */
    if (!f->next_list_req) {
        if (nls_hl_request(f->cfg.hub, f->k + 1) != 0) return 0;
        f->next_list_req = 1;
        f->stats.lists_requested++;
        return 0;
    }
    {
        uint8_t *bytes = NULL, calc[64];
        size_t len = 0;
        nls_lb_state_t s = nls_hl_result(f->cfg.hub, f->k + 1, &bytes, &len);
        if (s == NLS_LB_PENDING) return 0;
        f->next_list_req = 0;                 /* DONE, FAILED or gone: closed  */
        if (s == NLS_LB_DONE) {
            const int ok = len == (size_t)DNA_V2_SEGMENT_BLOCKS * 64u &&
                dna_v2_segment_root(f->k + 1, (const uint8_t (*)[64])bytes,
                                    calc) == 0 &&
                memcmp(calc, g1->root, 64) == 0;
            if (ok) {
                memcpy(f->next, bytes, 64);
                f->origin = NODUS_HL_NEXT_LIST;
                f->have_next = 1;
            } else {
                f->stats.lists_bad++;
                f->next_retry_ns = now + NLSF_LIST_RETRY_NS;
                QGP_LOG_WARN(LOG_TAG, "the list of segment %" PRIu64 " is not "
                             "its proven one", f->k + 1);
            }
            free(bytes);
            return f->have_next;
        }
        /* every node wrong or silent: a list is 1.1 MB from each node and table
         * 6 has a node-wide limit, so not again before the list retry time */
        f->next_retry_ns = now + NLSF_LIST_RETRY_NS;
        free(bytes);
        return 0;
    }
}

static void open_build(nlsf_t *f, int64_t now) {
    nodus_seg_hash_src_t src = nodus_seg_hashlist_src(f->hl);
    int rc;
    if (f->check) {
        rc = nodus_seg_open_checked(f->dir, f->k, &src, &f->b);
        f->stats.checks_opened++;
    } else {
        rc = nodus_seg_build_open_src(f->dir, f->k, &src, &f->b);
    }
    (void)now;
    if (rc != 0 || !f->b) {
        f->b = NULL;
        fault(f, "the build cannot be opened");
        return;
    }
    f->stats.builds_opened++;
    f->st = S_SCAN;
}

/* The list of k: request, wait, check, then open the build. */
static void list_step(nlsf_t *f, int64_t now) {
    uint8_t *bytes = NULL;
    size_t len = 0;
    nls_lb_state_t s;
    nodus_hl_rc_t hr;
    if (now < f->list_retry_ns) return;
    if (!f->own_list_req) {
        if (nls_hl_request(f->cfg.hub, f->k) != 0) return;   /* the queue is full */
        f->own_list_req = 1;
        f->stats.lists_requested++;
        return;
    }
    s = nls_hl_result(f->cfg.hub, f->k, &bytes, &len);
    if (s == NLS_LB_PENDING) return;
    f->own_list_req = 0;
    if (s != NLS_LB_DONE) {                /* every node wrong or silent: later */
        f->stats.lists_bad++;
        f->list_retry_ns = now + NLSF_LIST_RETRY_NS;
        return;
    }
    hr = nodus_seg_hashlist_new(f->k, bytes, len, f->root, f->next, f->origin,
                                &f->hl);
    free(bytes);
    if (hr != NODUS_HL_OK) {               /* the next ask starts at another node */
        f->stats.lists_bad++;
        QGP_LOG_WARN(LOG_TAG, "the list of segment %" PRIu64 " was refused (%d)",
                     f->k, (int)hr);
        f->hl = NULL;
        f->list_retry_ns = now + NLSF_LIST_RETRY_NS;
        if (hr == NODUS_HL_NOMEM) fault(f, "out of memory");
        return;
    }
    open_build(f, now);
}

/* A complete build: publish, compare, record. */
static void finish_build(nlsf_t *f, int64_t now) {
    const uint64_t k = f->k;
    const nodus_sa_segment_t *g;
    uint8_t root[64];
    nodus_sdb_rc_t rc;
    (void)now;
    nodus_seg_fetch_unbind(f->fetch);
    if (nodus_seg_build_finish(f->b) != 0) {
        fault(f, "the segment could not be published");
        return;
    }
    f->b = NULL;                           /* freed by the publication         */
    memcpy(root, f->root, 64);
    g = seg_of(f->cur, k);
    if (!g || memcmp(g->root, root, 64) != 0) {
        /* the root of the CURRENT context is not the one the list proved: the
         * file does not count and is not served */
        QGP_LOG_ERROR(LOG_TAG, "segment %" PRIu64 ": the root of the finished "
                      "file is not the proven Root(k) of the current context - "
                      "the file does not count and is not served", k);
        f->stats.files_rejected++;
        if (g) reject(f, k, g->root);
        finish_todo(f, k);
        drop_work(f);
        return;
    }
    if (f->cfg.db_lock) f->cfg.db_lock(f->cfg.db_ctx);
    rc = nodus_sdb_put_file(f->cfg.db, k, root);
    if (f->cfg.db_unlock) f->cfg.db_unlock(f->cfg.db_ctx);
    if (rc != NODUS_SDB_OK) {
        /* complete, published, not recorded: not served until it is checked
         * and recorded by the next try */
        fault(f, "storage.db did not take the row of the finished file");
        return;
    }
    QGP_LOG_INFO(LOG_TAG, "segment %" PRIu64 " is complete and recorded", k);
    f->stats.files_done++;
    finish_todo(f, k);
    drop_work(f);
}

void nlsf_poll(nlsf_t *f, int build, int64_t now_ns) {
    const int64_t now_ms = now_ns / 1000000;
    if (!f) return;
    nodus_seg_fetch_p2p_poll(f->p2p, now_ms);
    if (!f->cur || !f->cur->sa || !f->cur->sa->assigned || !build || f->err ||
        !f->cfg.db) {
        /* caps.build is 0, no assignment, or a fault of ours: whatever is open
         * is closed in order (the file stays and is resumed) */
        if (f->b || f->k) nlsf_close_build(f);
        return;
    }
    /* the fresh-block module took the file: its spool is theirs */
    if (f->k && f->cfg.claimed && f->cfg.claimed(f->cfg.claimed_ctx, f->k)) {
        nlsf_close_build(f);
        return;
    }
    if (f->pending_ev == NODUS_SEG_FETCH_EV_FAULT) {
        fault(f, "a piece could not be written");
        return;
    }
    switch (f->st) {
    case S_IDLE:
        if (!planned(f)) { plan_step(f); return; }
        start_next(f, now_ns);
        return;
    case S_NEXT: {
        int r = get_next(f, now_ns);
        if (r < 0) { fault(f, "storage.db could not be read"); return; }
        if (r == 0) {
            if (!f->next_list_req)         /* waiting for the downloader's hash,
                                            * or after a list that failed       */
                defer_k(f, now_ns, f->next_retry_ns > now_ns ? NLSF_LIST_RETRY_NS
                                                             : NLSF_DEFER_NS);
            return;
        }
        f->st = S_LIST;
        return;
    }
    case S_LIST:
        list_step(f, now_ns);
        return;
    case S_SCAN: {
        int rc = nodus_seg_build_resume_step(f->b, NLSF_SCAN_HEIGHTS);
        if (rc < 0) { fault(f, "the resume scan failed"); return; }
        if (rc == 0) return;
        nodus_seg_fetch_bind(f->fetch, f->b);
        f->st = S_FETCH;
        return;
    }
    case S_FETCH: {
        nodus_seg_fetch_ev_t ev = f->pending_ev;
        f->pending_ev = NODUS_SEG_FETCH_EV_NONE;
        if (ev == NODUS_SEG_FETCH_EV_NONE) ev = nodus_seg_fetch_tick(f->fetch, now_ms);
        if (ev == NODUS_SEG_FETCH_EV_COMPLETE) finish_build(f, now_ns);
        else if (ev == NODUS_SEG_FETCH_EV_FAULT) fault(f, "a piece could not be written");
        return;
    }
    }
}

int nlsf_on_message(nlsf_t *f, const char *peer_id, const uint8_t *msg,
                    size_t len, int64_t now_ns) {
    nodus_seg_fetch_ev_t ev = NODUS_SEG_FETCH_EV_NONE;
    int rc;
    if (!f) return 0;
    /* a build of a k the fresh-block module claims is never written into: its
     * .dat.tmp is theirs from the claim on (the pass closes the build) */
    if (f->k && f->cfg.claimed && f->cfg.claimed(f->cfg.claimed_ctx, f->k))
        return 0;
    rc = nodus_seg_fetch_on_message(f->fetch, peer_id, msg, len,
                                    now_ns / 1000000, &ev);
    /* a complete or a faulted build is handled in the next step of the pass,
     * not inside the message callback */
    if (ev != NODUS_SEG_FETCH_EV_NONE) f->pending_ev = ev;
    return rc;
}

void nlsf_on_event(nlsf_t *f, const nodus_p2p_reach_event_t *ev, int64_t now_ns) {
    if (f && ev) nodus_seg_fetch_p2p_on_event(f->p2p, ev, now_ns / 1000000);
}
