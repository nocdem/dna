/**
 * @file nodus_light_storage_fresh.c
 * @brief The driver of the downloader of fresh blocks — contract in
 *        nodus_light_storage_fresh.h.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "nodus_light_storage_fresh.h"

#include "storage/nodus_fs.h"
#include "witness/nodus_witness_storage_segment.h"

#include "dnac/cmt_light_block.h"
#include "dnac/cmt_p2p_netaddr.h"
#include "dnac/cmt_pb.h"
#include "crypto/utils/qgp_log.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LOG_TAG "LS_FRESH"

#define PER   ((uint64_t)DNA_V2_SEGMENT_BLOCKS)      /* P: one segment        */
#define EPOCH ((uint64_t)DNAC_EPOCH_LENGTH)          /* E: one epoch          */
#define WINDOW ((uint64_t)NODUS_SPAN_RETAIN_PERIODS) /* the 7 newest periods  */

_Static_assert(NLSB_PEER_ID_MAX >= CMT_P2P_ID_CAP,
               "a p2p id must fit the id buffer of the rows");

typedef struct { uint32_t num; char id[NLSB_PEER_ID_MAX]; } peer_ent_t;
typedef struct { char id[NLSB_PEER_ID_MAX]; int64_t until_ns; } ban_t;
typedef struct { uint64_t k; uint8_t root[64]; } built_t;
typedef struct { uint64_t low, high; } range_t;
typedef struct { uint64_t k, to; } reach_t;  /* the spool has (k-1)P + 1 … to */
typedef struct { uint64_t k; uint32_t n; } tries_t;

#define ORPHANS_MAX 4u
#define READY_MAX   NLSB_BUILT_MAX
#define REC_MAX     16u

struct nlsb {
    nlsb_cfg_t   c;
    char         seg_dir[NODUS_SEG_PATH_MAX];
    int64_t      now;
    uint64_t     cur_hdr;             /* header height of the newest context   */
    uint64_t     cur_k0;              /* its newest published segment, 0 none  */
    int          have_ctx;

    /* peers: numbered here, never renumbered */
    peer_ent_t  *peers;
    size_t       n_peers;
    uint32_t     next_num;
    uint64_t     sig;
    int          have_sig;
    char       (*idbuf)[NLSB_PEER_ID_MAX];
    ban_t        ban[NLSB_BAN_MAX];
    size_t       n_ban;

    /* the span */
    nodus_span_t *span;
    uint64_t     span_low, span_high;
    uint64_t     span_acc;            /* blocks it had accepted when last seen */
    int64_t      progress_ns;         /* the last progress of the span         */
    int64_t      late_until_ns;       /* answers to a closed span may arrive   */
    int          started;             /* the first listing of the spool is done */
    range_t      q[NLSB_QUEUE_MAX];
    size_t       nq, qi;
    int          c_valid;
    uint64_t     c_cache;             /* highest complete height, when valid   */
    int64_t      plan_next_ns;

    /* the period writer */
    nodus_spanw_t *w;
    nodus_spool_t *wsp;               /* the spool index the writer reads      */
    uint64_t     wk;
    int64_t      lb_next_ns;
    uint64_t     lb_h;                /* a light-block request nobody has read
                                       * yet (0 = none)                        */
    uint64_t     store_bad_h;         /* the host's store gave a set that the
                                       * build refused: ask the hub instead    */
    int64_t      store_next_ns;       /* the store is read again not before    */
    int          cap_build, cap_fresh;/* the caps of the last pass             */
    int          scan_due;
    uint64_t     ready[READY_MAX];    /* periods whose blocks are all in spool */
    size_t       n_ready;
    reach_t      reach[NODUS_SPAN_RETAIN_PERIODS]; /* the unbuilt periods of the
                                       * window, from the last scan          */
    size_t       n_reach;
    int          scanned;             /* the first scan is done; from then on
                                       * a complete span moves reach[] itself  */
    uint64_t     announced;           /* ready since an earlier pass: the
                                       * fetch of assigned files let go of it */
    int64_t      w_progress_ns;       /* the last progress of the build      */
    built_t      built[NLSB_BUILT_MAX];
    size_t       n_built;
    int          gc_due;              /* a period was recorded or refused      */
    uint64_t     refused[NLSB_REFUSED_MAX];
    size_t       n_refused;
    tries_t      tries[NLSB_REFUSED_MAX];
    size_t       n_tries;
    uint64_t     rec[REC_MAX];        /* recorded periods of the window        */
    size_t       n_rec;
    uint64_t     orphan[ORPHANS_MAX]; /* light-block requests nobody reads now */
    size_t       n_orphan;

    int          failed;
    uint64_t     failed_hdr;
    int64_t      failed_ns;           /* f->now when it failed; -1 = before the
                                       * first call that told the time, stamped
                                       * by the next nlsb_pass                 */
    int          have_now;            /* f->now is a time that was given       */

    nlsb_stats_t st;
};

/* ── small things ────────────────────────────────────────────────────── */

static void db_lock(nlsb_t *f) {
    if (f->c.db_lock) f->c.db_lock(f->c.db_ctx);
}
static void db_unlock(nlsb_t *f) {
    if (f->c.db_unlock) f->c.db_unlock(f->c.db_ctx);
}

static uint64_t id_hash(const char *s) {
    uint64_t h = 1469598103934665603ull;
    for (; *s; s++) {
        h ^= (uint8_t)*s;
        h *= 1099511628211ull;
    }
    return h;
}

static int in_list(const uint64_t *a, size_t n, uint64_t k) {
    for (size_t i = 0; i < n; i++)
        if (a[i] == k) return 1;
    return 0;
}

static int built_idx(const nlsb_t *f, uint64_t k) {
    for (size_t i = 0; i < f->n_built; i++)
        if (f->built[i].k == k) return (int)i;
    return -1;
}

/* The 7 newest periods including the one that is not published yet (the one
 * the newest span fills): [kfloor, ktop]. */
static uint64_t ktop_of(uint64_t k0) { return k0 + 1u; }
static uint64_t kfloor_of(uint64_t k0) {
    const uint64_t t = ktop_of(k0);
    return t > WINDOW - 1u ? t - (WINDOW - 1u) : 1u;
}

static void report(nlsb_t *f, nlsb_rep_t what, uint64_t height) {
    f->st.errors++;
    if (f->c.rows.report) f->c.rows.report(f->c.rows.user, what, height);
}

/* ── the light block: the top header and the validator set ───────────── */

/* The light block of a verified height from the host's rows, decoded, or NULL
 * with *why: NLSB_LB_NONE = the light client does not have it (or it does not
 * decode: logged), NLSB_LB_LATER = not known yet (or no memory). */
static cmt_light_block_buf_t *row_lb(nlsb_t *f, uint64_t height, int *why) {
    uint8_t *bytes = NULL;
    size_t len = 0;
    cmt_light_block_buf_t *b;
    int rc;
    *why = NLSB_LB_NONE;
    if (!f->c.rows.light_block) return NULL;
    rc = f->c.rows.light_block(f->c.rows.user, height, &bytes, &len);
    if (rc == NLSB_LB_LATER) *why = NLSB_LB_LATER;
    if (rc != NLSB_LB_FOUND || !bytes) return NULL;
    b = cmt_light_block_buf_new();
    if (!b) { free(bytes); *why = NLSB_LB_LATER; return NULL; }
    if (cmt_light_block_decode(bytes, len, CMT_BLOCK_PROTOCOL, b) != CMT_OK) {
        QGP_LOG_WARN(LOG_TAG, "the light block of %" PRIu64 " does not decode",
                     height);
        cmt_light_block_buf_free(b);
        free(bytes);
        return NULL;
    }
    free(bytes);
    return b;
}

static cmt_light_block_buf_t *bytes_lb(const uint8_t *bytes, size_t len) {
    cmt_light_block_buf_t *b = cmt_light_block_buf_new();
    if (!b) return NULL;
    if (cmt_light_block_decode(bytes, len, CMT_BLOCK_PROTOCOL, b) != CMT_OK) {
        cmt_light_block_buf_free(b);
        return NULL;
    }
    return b;
}

/* The top of a span from the signed header of the block: nodus_span_top_from_
 * signed refuses a commit that does not belong to the header. 0 / -1. */
static int lb_top(const cmt_light_block_buf_t *b, uint64_t height,
                  nodus_span_top_t *top) {
    const cmt_signed_header_t *sh = b->lb.signed_header;
    if (!sh || !sh->header || !sh->commit) return -1;
    if (sh->header->height <= 0 || (uint64_t)sh->header->height != height)
        return -1;
    return nodus_span_top_from_signed(sh, top);
}

/* The ValidatorSet proto of the validators of `height`, in the form a full
 * node's block store gives (cmt_validator_set_to_proto, then marshal): the
 * bytes go into the segment file as they are. 0 (*out malloc'd) / -1. */
static int lb_valset(const cmt_light_block_buf_t *b, uint64_t height,
                     uint8_t **out, size_t *len) {
    const cmt_signed_header_t *sh = b->lb.signed_header;
    cmt_pb_validator_set_t *pb = NULL;
    cmt_pb_validator_t *pv = NULL;
    uint8_t *buf = NULL;
    size_t n = 0;
    int ret = -1;
    *out = NULL;
    *len = 0;
    if (!sh || !sh->header || sh->header->height <= 0 ||
        (uint64_t)sh->header->height != height || !b->lb.validator_set)
        return -1;
    pb = calloc(1, sizeof(*pb));
    pv = calloc(CMT_VALSET_MAX, sizeof(*pv));
    buf = malloc(NODUS_SEG_VALSET_MAX);
    if (!pb || !pv || !buf) goto done;
    pb->validators = pv;
    pb->validators_cap = CMT_VALSET_MAX;
    if (cmt_validator_set_to_proto(b->lb.validator_set, pb) != CMT_OK ||
        cmt_pb_validator_set_marshal(pb, buf, NODUS_SEG_VALSET_MAX, &n) != CMT_OK)
        goto done;
    *out = buf;
    *len = n;
    buf = NULL;
    ret = 0;
done:
    free(buf);
    free(pv);
    free(pb);
    return ret;
}

/* The top of a span of `high` from the host's light store: NLSB_LB_*. */
static int top_at(nlsb_t *f, uint64_t high, nodus_span_top_t *top) {
    int why;
    cmt_light_block_buf_t *b = row_lb(f, high, &why);
    int rc;
    if (!b) return why;
    rc = lb_top(b, high, top);
    cmt_light_block_buf_free(b);
    return rc == 0 ? NLSB_LB_FOUND : NLSB_LB_NONE;
}

/* ── storage.db ──────────────────────────────────────────────────────── */

static nodus_sdb_rc_t db_put_hashes(nlsb_t *f, uint64_t first,
                                    const uint8_t (*hs)[64], size_t n) {
    nodus_sdb_rc_t rc;
    db_lock(f);
    rc = nodus_sdb_begin(f->c.db);
    if (rc == NODUS_SDB_OK) {
        rc = nodus_sdb_put_hashes(f->c.db, first, hs, n);
        if (rc == NODUS_SDB_OK) rc = nodus_sdb_commit(f->c.db);
        else nodus_sdb_rollback(f->c.db);
    }
    db_unlock(f);
    return rc;
}

static nodus_sdb_rc_t db_put_file(nlsb_t *f, uint64_t k, const uint8_t root[64]) {
    nodus_sdb_rc_t rc;
    db_lock(f);
    rc = nodus_sdb_put_file(f->c.db, k, root);
    db_unlock(f);
    return rc;
}

/* The recorded periods of the window, for nlsb_claims and the pins. */
static void refresh_recorded(nlsb_t *f) {
    const uint64_t k0 = f->cur_k0, lo = kfloor_of(k0), hi = ktop_of(k0);
    uint8_t root[64];
    f->n_rec = 0;
    if (!f->c.db) return;
    db_lock(f);
    for (uint64_t k = lo; k <= hi && f->n_rec < REC_MAX; k++)
        if (nodus_sdb_get_file(f->c.db, k, root) == NODUS_SDB_OK)
            f->rec[f->n_rec++] = k;
    db_unlock(f);
}

/* ── peers ───────────────────────────────────────────────────────────── */

static const char *id_of(const nlsb_t *f, uint32_t num) {
    for (size_t i = 0; i < f->n_peers; i++)
        if (f->peers[i].num == num) return f->peers[i].id;
    return NULL;
}

static peer_ent_t *peer_by_id(const nlsb_t *f, const char *id) {
    for (size_t i = 0; i < f->n_peers; i++)
        if (strcmp(f->peers[i].id, id) == 0) return &f->peers[i];
    return NULL;
}

static int banned(nlsb_t *f, const char *id) {
    size_t w = 0;
    int hit = 0;
    for (size_t i = 0; i < f->n_ban; i++) {          /* forget the old ones */
        if (f->ban[i].until_ns <= f->now) continue;
        if (strcmp(f->ban[i].id, id) == 0) hit = 1;
        f->ban[w++] = f->ban[i];
    }
    f->n_ban = w;
    return hit;
}

static void ban_add(nlsb_t *f, const char *id) {
    if (f->n_ban == NLSB_BAN_MAX) {
        memmove(&f->ban[0], &f->ban[1], (NLSB_BAN_MAX - 1u) * sizeof(f->ban[0]));
        f->n_ban--;
    }
    snprintf(f->ban[f->n_ban].id, sizeof(f->ban[f->n_ban].id), "%s", id);
    f->ban[f->n_ban].until_ns = f->now + NLSB_BAN_NS;
    f->n_ban++;
}

static void peer_drop(nlsb_t *f, size_t i) {
    if (f->span) nodus_span_peer_gone(f->span, f->peers[i].num);
    f->peers[i] = f->peers[--f->n_peers];
}

/* The host's list against the table: numbers for new peers, `gone` for the
 * ones that left. A list that did not change (same ids, any order) costs one
 * pass over it. */
static void peers_sync(nlsb_t *f) {
    size_t n = 0;
    uint64_t sig = 0;
    if (f->c.rows.peers)
        n = f->c.rows.peers(f->c.rows.user, f->idbuf, NODUS_SPAN_MAX_PEERS);
    if (n > NODUS_SPAN_MAX_PEERS) n = NODUS_SPAN_MAX_PEERS;
    for (size_t i = 0; i < n; i++) {
        f->idbuf[i][NLSB_PEER_ID_MAX - 1u] = '\0';
        sig += id_hash(f->idbuf[i]);
    }
    sig += n;
    if (f->have_sig && sig == f->sig && f->n_ban == 0) return;
    f->sig = sig;
    f->have_sig = 1;
    for (size_t i = 0; i < f->n_peers;) {            /* gone */
        int listed = 0;
        for (size_t j = 0; j < n && !listed; j++)
            listed = strcmp(f->peers[i].id, f->idbuf[j]) == 0;
        if (listed) i++;
        else peer_drop(f, i);
    }
    for (size_t j = 0; j < n; j++) {                  /* new */
        peer_ent_t *p;
        if (peer_by_id(f, f->idbuf[j]) || banned(f, f->idbuf[j])) continue;
        if (f->n_peers >= NODUS_SPAN_MAX_PEERS) break;
        p = &f->peers[f->n_peers++];
        p->num = f->next_num++;
        snprintf(p->id, sizeof(p->id), "%s", f->idbuf[j]);
        if (f->span && nodus_span_state(f->span) != NODUS_SPAN_REPLAYING)
            (void)nodus_span_peer_add(f->span, p->num, f->now);
    }
    f->st.peers = f->n_peers;
}

/* ── the span ────────────────────────────────────────────────────────── */

/* The span file goes to the front of the queue: it is opened again when the
 * work is allowed again (a re-check in slices, then the rest of its blocks). */
static void requeue_front(nlsb_t *f, uint64_t low, uint64_t high) {
    for (size_t i = f->qi; i < f->nq; i++)
        if (f->q[i].low == low && f->q[i].high == high) return;
    if (f->qi > 0) {
        f->q[--f->qi].low = low;
        f->q[f->qi].high = high;
        return;
    }
    if (f->nq == NLSB_QUEUE_MAX) return;
    memmove(&f->q[1], &f->q[0], f->nq * sizeof(f->q[0]));
    f->q[0].low = low;
    f->q[0].high = high;
    f->nq++;
}

/* Close the span; its file stays. `requeue`: the span is not finished and its
 * work is to be taken up again. */
static void span_stop(nlsb_t *f, int requeue) {
    nodus_span_stats_t st;
    if (!f->span) return;
    if (requeue) requeue_front(f, f->span_low, f->span_high);
    nodus_span_stats(f->span, &st);
    /* a request that is still out may be answered later: that answer must not
     * reach a new span as an unsolicited block (the peers would be closed for
     * it); the longest an honest peer takes is the machine's own time-out */
    if (st.in_flight > 0 && nodus_span_state(f->span) == NODUS_SPAN_ACTIVE)
        f->late_until_ns = f->now + NODUS_SPAN_TIMEOUT_NS;
    nodus_span_free(f->span);
    f->span = NULL;
    f->st.span_open = 0;
    f->st.span_replaying = 0;
}

/* A request for a validator set that nobody reads any more is taken out of
 * the hub's table when its answer is there. */
static void orphan_add(nlsb_t *f, uint64_t h) {
    if (in_list(f->orphan, f->n_orphan, h)) return;
    if (f->n_orphan == ORPHANS_MAX) {
        memmove(&f->orphan[0], &f->orphan[1], (ORPHANS_MAX - 1u) * sizeof(f->orphan[0]));
        f->n_orphan--;
    }
    f->orphan[f->n_orphan++] = h;
}

static void orphan_del(nlsb_t *f, uint64_t h) {
    for (size_t i = 0; i < f->n_orphan; i++)
        if (f->orphan[i] == h) {
            f->orphan[i] = f->orphan[--f->n_orphan];
            return;
        }
}

static void orphans_drain(nlsb_t *f) {
    for (size_t i = 0; i < f->n_orphan;) {
        uint8_t *bytes = NULL;
        size_t len = 0;
        const nls_lb_state_t s = nls_lb_result(f->c.hub, f->orphan[i], &bytes, &len);
        if (s == NLS_LB_PENDING) { i++; continue; }
        if (s == NLS_LB_DONE) free(bytes);
        f->orphan[i] = f->orphan[--f->n_orphan];
    }
}

static void writer_stop(nlsb_t *f, int discard_temp) {
    if (f->lb_h) {
        orphan_add(f, f->lb_h);
        f->lb_h = 0;
    }
    if (f->w) {
        if (discard_temp) nodus_spanw_discard(f->w);
        else nodus_spanw_free(f->w);
        f->w = NULL;
    }
    if (f->wsp) {
        nodus_spool_close(f->wsp);
        f->wsp = NULL;
    }
    f->wk = 0;
    f->announced = 0;
}

/* Something failed that stops the work until the next context, or until
 * NLSB_FAILED_RETRY_NS after it (a context comes once per epoch): what is on
 * disk stays resumable, nothing more is asked for. */
static void fail(nlsb_t *f, nlsb_rep_t what, uint64_t height) {
    f->failed = 1;
    f->failed_hdr = f->cur_hdr;
    f->failed_ns = f->have_now ? f->now : -1;
    f->st.failed = 1;
    span_stop(f, 1);
    writer_stop(f, 0);
    report(f, what, height);
}

static void span_attach(nlsb_t *f, uint64_t low, uint64_t high) {
    f->span_low = low;
    f->span_high = high;
    f->span_acc = 0;
    f->progress_ns = f->now;
    f->st.span_open = 1;
    f->st.span_low = low;
    f->st.span_high = high;
    f->st.spans_opened++;
    f->st.span_replaying = nodus_span_state(f->span) == NODUS_SPAN_REPLAYING;
    if (nodus_span_state(f->span) == NODUS_SPAN_ACTIVE)
        for (size_t i = 0; i < f->n_peers; i++)
            (void)nodus_span_peer_add(f->span, f->peers[i].num, f->now);
}

/* What the machine returns: sends, closes, events. The answers it makes to a
 * peer's own questions are dropped: the host answers those. */
static void pump(nlsb_t *f) {
    nodus_span_out_t o;
    while (f->span && nodus_span_take(f->span, &o)) {
        const char *id = o.kind == NODUS_SPAN_OUT_EVENT ? NULL : id_of(f, o.peer);
        switch (o.kind) {
        case NODUS_SPAN_OUT_SEND:
            if (o.answer) { f->st.answers_dropped++; break; }
            if (id && f->c.rows.send)
                (void)f->c.rows.send(f->c.rows.user, id, o.msg, o.msg_len);
            break;
        case NODUS_SPAN_OUT_CLOSE:
            f->st.closes++;
            if (id) {
                char copy[NLSB_PEER_ID_MAX];
                snprintf(copy, sizeof(copy), "%s", id);
                QGP_LOG_WARN(LOG_TAG, "closing peer %s (reason %d, detail %d, "
                             "height %" PRIu64 ")", copy, o.code, o.detail,
                             o.height);
                if (f->c.rows.close_peer)
                    f->c.rows.close_peer(f->c.rows.user, copy, o.code, o.detail,
                                         o.height);
                ban_add(f, copy);
                for (size_t i = 0; i < f->n_peers; i++)
                    if (f->peers[i].num == o.peer) {
                        f->peers[i] = f->peers[--f->n_peers];
                        break;
                    }
            }
            break;
        case NODUS_SPAN_OUT_EVENT:
            if (o.code == NODUS_SPAN_EV_STOPPED_IO) {
                QGP_LOG_ERROR(LOG_TAG, "a write to the span file failed at %"
                              PRIu64, o.height);
                fail(f, NLSB_REP_SPAN_WRITE, o.height);
                return;
            }
            break;
        }
    }
    if (f->span && nodus_span_state(f->span) == NODUS_SPAN_STOPPED) {
        fail(f, NLSB_REP_SPAN_WRITE, 0);
    }
}

void nlsb_on_message(nlsb_t *f, const char *peer_id, const uint8_t *msg,
                     size_t len, int64_t now_ns) {
    const peer_ent_t *p;
    if (!f || !peer_id) return;
    f->now = now_ns;
    f->have_now = 1;
    p = peer_by_id(f, peer_id);
    if (!p) return;
    /* a block with no span to read it (before the first one, after a
     * stop): dropped unread, never a reason to close a peer */
    if (!f->span || nodus_span_state(f->span) == NODUS_SPAN_REPLAYING ||
        nodus_span_state(f->span) == NODUS_SPAN_STOPPED) {
        f->st.messages_dropped++;
        return;
    }
    nodus_span_on_message(f->span, p->num, msg, len, now_ns);
    pump(f);
}

/* ── the hashes of a complete span (step 5) ──────────────────────────── */

static int span_done(nlsb_t *f) {
    uint64_t first = 0;
    size_t n = 0;
    const uint8_t (*hs)[64] = nodus_span_hashes(f->span, &first, &n);
    nodus_sdb_rc_t rc;
    if (!hs) return -1;
    rc = db_put_hashes(f, first, hs, n);
    if (rc != NODUS_SDB_OK) {
        QGP_LOG_ERROR(LOG_TAG, "the hashes of heights %" PRIu64 " … %" PRIu64
                      " could not be stored: %s", first, first + n - 1u,
                      nodus_sdb_rc_name(rc));
        fail(f, rc == NODUS_SDB_ERR_CONFLICT ? NLSB_REP_DB_CONFLICT : NLSB_REP_DB,
             first);
        return -1;
    }
    f->st.hashes_stored++;
    f->st.spans_completed++;
    for (size_t i = 0; i < f->n_reach; i++)       /* until the next scan */
        if (f->span_low <= f->reach[i].to && f->span_high > f->reach[i].to)
            f->reach[i].to = f->span_high;
    span_stop(f, 0);
    f->c_valid = 0;
    f->scan_due = 1;
    f->plan_next_ns = 0;
    return 0;
}

/* ── opening spans (steps 2 and 3) ───────────────────────────────────── */

static nodus_span_cfg_t span_cfg(const nlsb_t *f) { return f->c.span; }

/* Open (low, high] on its file; the state may be REPLAYING. */
static nodus_span_rc_t span_open(nlsb_t *f, const nodus_span_top_t *top,
                                 uint64_t low) {
    nodus_span_cfg_t cfg = span_cfg(f);
    nodus_span_t *s = NULL;
    nodus_span_rc_t rc = nodus_span_open_begin(&cfg, f->seg_dir, top, low, NULL,
                                               &s);
    if (rc != NODUS_SPAN_OK) return rc;
    f->span = s;
    span_attach(f, low, top->height);
    return NODUS_SPAN_OK;
}

/* The first listing of the spool at a start (plan 6.4, header "step 2"). */
static void start_scan(nlsb_t *f) {
    const uint64_t k0 = f->cur_k0;
    const uint64_t first_needed = (kfloor_of(k0) - 1u) * PER + 1u;
    nodus_spool_t *sp = NULL;
    nodus_span_info_t *info = NULL;
    size_t n;
    int gc = nodus_span_gc(f->seg_dir, first_needed);
    if (gc > 0) f->st.spans_discarded += (uint64_t)gc;
    if (gc < 0 || nodus_spool_open(f->seg_dir, &sp) != 0) {
        QGP_LOG_WARN(LOG_TAG, "the span files could not be listed; again later");
        f->plan_next_ns = f->now + NLSB_PLAN_GAP_NS;
        return;
    }
    n = nodus_spool_files(sp, NULL, 0);
    if (n > 0) {
        info = calloc(n, sizeof(*info));
        if (!info) { nodus_spool_close(sp); return; }
        (void)nodus_spool_files(sp, info, n);
    }
    nodus_spool_close(sp);            /* before anything is opened or deleted */
    f->nq = f->qi = 0;
    for (size_t i = 0; i < n; i++) {
        const int complete = info[i].lowest == info[i].low + 1u;
        if (!complete && info[i].high <= k0 * PER) {
            /* entirely inside published periods: the fetch of assigned files
             * brings those; finishing it could wedge every newer span */
            QGP_LOG_WARN(LOG_TAG, "span file %" PRIu64 "-%" PRIu64 " is "
                         "incomplete and below the published periods: removed",
                         info[i].low, info[i].high);
            (void)nodus_span_discard(f->seg_dir, info[i].low, info[i].high);
            f->st.spans_discarded++;
            continue;
        }
        if (f->nq < NLSB_QUEUE_MAX) {
            f->q[f->nq].low = info[i].low;
            f->q[f->nq].high = info[i].high;
            f->nq++;
        }
    }
    free(info);
    f->started = 1;
    f->scan_due = 1;
    f->c_valid = 0;
    refresh_recorded(f);
    f->st.queue_left = f->nq;
}

/* The next file of the queue (an existing file: no build may be open). */
static void resume_next(nlsb_t *f) {
    if (f->w) return;
    while (f->qi < f->nq) {
        const range_t r = f->q[f->qi];
        nodus_span_top_t top;
        nodus_span_rc_t rc;
        const int have = top_at(f, r.high, &top);
        if (have == NLSB_LB_LATER) break;         /* the host looks it up    */
        if (have != NLSB_LB_FOUND) {              /* nothing binds its blocks */
            QGP_LOG_WARN(LOG_TAG, "span file %" PRIu64 "-%" PRIu64 ": the light "
                         "store has no header at %" PRIu64 ": removed", r.low,
                         r.high, r.high);
            (void)nodus_span_discard(f->seg_dir, r.low, r.high);
            f->st.spans_discarded++;
            f->qi++;
            continue;
        }
        rc = span_open(f, &top, r.low);
        if (rc == NODUS_SPAN_OK) { f->qi++; break; }
        if (rc == NODUS_SPAN_ERR_OVERLAP || rc == NODUS_SPAN_ERR_ARGUMENT) {
            QGP_LOG_WARN(LOG_TAG, "span file %" PRIu64 "-%" PRIu64 " cannot be "
                         "resumed (%d); removed", r.low, r.high, (int)rc);
            (void)nodus_span_discard(f->seg_dir, r.low, r.high);
            f->st.spans_discarded++;
            f->qi++;
            continue;
        }
        fail(f, NLSB_REP_SPAN_WRITE, r.high);     /* memory or I/O: next context */
        break;
    }
    f->st.queue_left = f->nq - f->qi;
    if (f->qi >= f->nq) { f->nq = f->qi = 0; f->c_valid = 0; f->scan_due = 1; }
}

/* The first block of the epoch that block x belongs to (0 for 0). */
static uint64_t boundary_of(uint64_t x) {
    return x ? ((x - 1u) / EPOCH) * EPOCH : 0;
}

/* Is a span (c, T] due? The epoch of the context's header starts at or above the
 * highest complete height c: boundary_of(T) >= c, and T above c. A context's
 * header lies a few blocks after its boundary, and the one before it may have
 * lain a few blocks later, so T - c can be just under E and "E above" would wait
 * a whole epoch; and when c is itself a multiple of E (the span before ended at
 * the last block of its epoch) boundary_of(T) = c is the first context of the
 * next epoch, which opens one. Never two in one epoch: the span that opened ends
 * at T, so for the next T of the same epoch boundary_of(T') < c' = T. (T >= c + E
 * is contained: then boundary_of(T) >= T - E >= c.) */
static int span_due(uint64_t T, uint64_t c) {
    return T > c && boundary_of(T) >= c;
}

/* A new span (c, T] when span_due (one span per epoch). */
static void plan_span(nlsb_t *f) {
    const uint64_t base = f->cur_k0 * PER, T = f->cur_hdr;
    nodus_spool_t *sp = NULL;
    nodus_span_info_t *info = NULL;
    nodus_span_top_t top;
    nodus_span_rc_t rc;
    uint64_t c;
    size_t n;
    if (f->now < f->plan_next_ns || f->now < f->late_until_ns) return;
    c = f->c_cache > base ? f->c_cache : base;
    if (f->c_valid && !span_due(T, c)) return;

    if (nodus_spool_open(f->seg_dir, &sp) != 0) {
        f->plan_next_ns = f->now + NLSB_PLAN_GAP_NS;
        return;
    }
    c = nodus_spool_complete_to(sp, base);
    n = nodus_spool_files(sp, NULL, 0);
    if (n > 0) {
        info = calloc(n, sizeof(*info));
        if (info) (void)nodus_spool_files(sp, info, n);
    }
    nodus_spool_close(sp);
    f->c_cache = c;
    f->c_valid = 1;
    if (!span_due(T, c)) { free(info); return; }
    if (T - c > NODUS_SPAN_MAX_BLOCKS) {
        QGP_LOG_WARN(LOG_TAG, "the gap %" PRIu64 " … %" PRIu64 " is longer than "
                     "a span can be", c, T);
        free(info);
        f->plan_next_ns = f->now + NLSB_PLAN_GAP_NS;
        return;
    }
    /* a file above the highest complete height lies beyond a hole: it would
     * overlap the new span (nodus_span_open refuses that); its blocks come
     * again with the span */
    for (size_t i = 0; info && i < n; i++)
        if (info[i].high > c) {
            QGP_LOG_WARN(LOG_TAG, "span file %" PRIu64 "-%" PRIu64 " lies beyond "
                         "a gap (complete only to %" PRIu64 "): removed",
                         info[i].low, info[i].high, c);
            (void)nodus_span_discard(f->seg_dir, info[i].low, info[i].high);
            f->st.spans_discarded++;
        }
    free(info);
    {
        const int have = top_at(f, T, &top);
        if (have != NLSB_LB_FOUND) {       /* the light store has none yet */
            f->plan_next_ns = f->now + (have == NLSB_LB_LATER
                                            ? NLSB_LATER_NS : NLSB_PLAN_GAP_NS);
            return;
        }
    }
    rc = span_open(f, &top, c);
    if (rc == NODUS_SPAN_OK) return;
    QGP_LOG_WARN(LOG_TAG, "span %" PRIu64 " … %" PRIu64 " could not be opened "
                 "(%d)", c, T, (int)rc);
    f->c_valid = 0;
    f->plan_next_ns = f->now + NLSB_PLAN_GAP_NS;
}

/* ── periods (step 6) ────────────────────────────────────────────────── */

static int period_held(nlsb_t *f, uint64_t k) {
    return nodus_seg_held(f->seg_dir, k) == 1;
}

/* The first height that a period not yet built (and that has blocks here)
 * still needs: nothing below it is kept in the spool or in storage.db. */
static uint64_t first_needed(nlsb_t *f, nodus_spool_t *sp) {
    const uint64_t k0 = f->cur_k0, hi = ktop_of(k0);
    for (uint64_t k = kfloor_of(k0); k <= hi; k++) {
        if (in_list(f->refused, f->n_refused, k)) continue;
        if (built_idx(f, k) >= 0 || period_held(f, k)) continue;
        if (nodus_spool_have(sp, (k - 1u) * PER + 1u)) return (k - 1u) * PER + 1u;
    }
    return (hi - 1u) * PER + 1u;
}

/* After a build: the spool files and hashes that no unbuilt period needs go
 * (never a segment file: those are the host's). */
static void gc_and_prune(nlsb_t *f) {
    nodus_spool_t *sp = NULL;
    uint64_t need;
    if (f->w) return;                    /* a build holds an index of the files */
    if (nodus_spool_open(f->seg_dir, &sp) != 0) return;
    need = first_needed(f, sp);
    nodus_spool_close(sp);
    {
        const int gc = nodus_span_gc(f->seg_dir, need);
        if (gc > 0) f->st.spans_discarded += (uint64_t)gc;
    }
    db_lock(f);
    (void)nodus_sdb_prune_hashes_below(f->c.db, need);
    db_unlock(f);
    f->c_valid = 0;
}

static void ready_add(nlsb_t *f, uint64_t k) {
    if (f->n_ready < READY_MAX) f->ready[f->n_ready++] = k;
}

/* The scan of the spool: how far it reaches in every unbuilt period of the
 * window (nlsb_claims answers from this), and the build of the first period
 * that is complete. The build writes the same seg-k.dat.tmp as the fetch of
 * assigned files, so it opens one pass AFTER the scan that found k complete:
 * nlsb_claims answers 1 in between and the fetch closes its own build. */
static void build_start(nlsb_t *f) {
    const uint64_t k0 = f->cur_k0, hi = ktop_of(k0);
    nodus_spool_t *sp = NULL;
    uint64_t pick = 0;
    nodus_spanw_t *w = NULL;
    nodus_spanw_open_t r;
    if (nodus_spool_open(f->seg_dir, &sp) != 0) return;     /* still due */
    f->scan_due = 0;
    f->scanned = 1;
    f->n_ready = 0;
    f->n_reach = 0;
    for (uint64_t k = kfloor_of(k0); k <= hi; k++) {
        uint64_t to;
        if (in_list(f->refused, f->n_refused, k) || built_idx(f, k) >= 0 ||
            period_held(f, k))
            continue;
        to = nodus_spool_complete_to(sp, (k - 1u) * PER);
        if (f->n_reach < NODUS_SPAN_RETAIN_PERIODS) {
            f->reach[f->n_reach].k = k;
            f->reach[f->n_reach++].to = to;
        }
        if (to < k * PER + 1u) continue;
        ready_add(f, k);
        if (!pick) pick = k;
    }
    if (!pick) { nodus_spool_close(sp); f->announced = 0; return; }
    if (f->announced != pick) {
        nodus_spool_close(sp);
        f->announced = pick;
        f->scan_due = 1;                         /* opened in the next pass */
        return;
    }
    r = nodus_spanw_open(sp, f->seg_dir, pick, &f->c.hash_src, &w);
    if (r != NODUS_SPANW_OPEN_OK) {
        nodus_spool_close(sp);
        if (r == NODUS_SPANW_OPEN_FAULT) fail(f, NLSB_REP_BUILD_IO, pick);
        return;
    }
    f->w = w;
    f->wsp = sp;
    f->wk = pick;
    f->lb_next_ns = 0;
    f->store_next_ns = 0;
    f->store_bad_h = 0;
    f->w_progress_ns = f->now;
    f->st.builds_opened++;
}

/* The validator set of height kP: the light store, else one request through
 * the hub. The writer accepts it only when its hash is validators_hash of
 * header(kP), which the span proved. */
static void valset_step(nlsb_t *f, uint64_t h) {
    uint8_t *vs = NULL;
    size_t vl = 0;
    int from_hub = 0;
    nodus_seg_v_t v;
    if (f->now < f->lb_next_ns) return;
    if (f->store_bad_h != h && f->now >= f->store_next_ns) {
        int why;
        cmt_light_block_buf_t *b = row_lb(f, h, &why);
        if (!b && why == NLSB_LB_LATER) {
            f->lb_next_ns = f->now + NLSB_LATER_NS;
            return;
        }
        if (b) {
            if (lb_valset(b, h, &vs, &vl) != 0) vs = NULL;
            cmt_light_block_buf_free(b);
        }
        /* the store is read again only after a while: every read encodes a
         * light block, and the hub's answer may take seconds */
        if (!vs) f->store_next_ns = f->now + NLSB_LB_GAP_NS;
    }
    if (!vs) {
        uint8_t *bytes = NULL;
        size_t len = 0;
        nls_lb_state_t s;
        orphan_del(f, h);                 /* this writer reads it now */
        s = nls_lb_result(f->c.hub, h, &bytes, &len);
        if (s == NLS_LB_PENDING) { f->lb_h = h; return; }
        f->lb_h = 0;
        if (s == NLS_LB_DONE) {
            cmt_light_block_buf_t *b = bytes_lb(bytes, len);
            free(bytes);
            if (b) {
                if (lb_valset(b, h, &vs, &vl) != 0) vs = NULL;
                cmt_light_block_buf_free(b);
            }
            from_hub = 1;
            if (!vs) {
                QGP_LOG_WARN(LOG_TAG, "the light block of %" PRIu64 " from the "
                             "hub carries no usable validator set; asked again", h);
                f->st.valset_refused++;
                f->lb_next_ns = f->now + NLSB_LB_GAP_NS;
                return;
            }
        } else {                        /* none yet, or the request failed */
            if (s == NLS_LB_FAILED) {
                f->lb_next_ns = f->now + NLSB_LB_GAP_NS;   /* the next node */
                return;
            }
            if (nls_lb_request(f->c.hub, h) == 0) f->lb_h = h;
            else f->lb_next_ns = f->now + NLSB_LB_GAP_NS;  /* the table is full */
            return;
        }
    }
    v = nodus_spanw_put_valset(f->w, vs, vl);
    free(vs);
    if (v == NODUS_SEG_V_OK) {
        if (from_hub) f->st.valset_from_hub++;
        else f->st.valset_from_store++;
        return;
    }
    QGP_LOG_WARN(LOG_TAG, "the validator set of %" PRIu64 " was refused (%s); "
                 "asking again", h, nodus_seg_v_str(v));
    f->st.valset_refused++;
    f->lb_next_ns = f->now + NLSB_LB_GAP_NS;
    if (!from_hub) f->store_bad_h = h;        /* the store's set was wrong */
}

static int tries_bump(nlsb_t *f, uint64_t k) {
    for (size_t i = 0; i < f->n_tries; i++)
        if (f->tries[i].k == k) return (int)++f->tries[i].n;
    if (f->n_tries == NLSB_REFUSED_MAX) {
        memmove(&f->tries[0], &f->tries[1], (NLSB_REFUSED_MAX - 1u) * sizeof(f->tries[0]));
        f->n_tries--;
    }
    f->tries[f->n_tries].k = k;
    f->tries[f->n_tries].n = 1;
    f->n_tries++;
    return 1;
}

static void refuse_period(nlsb_t *f, uint64_t k) {
    if (f->n_refused < NLSB_REFUSED_MAX) f->refused[f->n_refused++] = k;
}

/* The writer's refusal at `at`: the blocks of that height in the spool are
 * dropped (their file goes, the span is fetched again); a second refusal of
 * the same period is final. */
static void build_refused(nlsb_t *f, nodus_seg_v_t why, uint64_t at) {
    const uint64_t k = f->wk;
    nodus_span_info_t *info = NULL;
    size_t n = 0;
    QGP_LOG_ERROR(LOG_TAG, "the build of segment %" PRIu64 " refused height %"
                  PRIu64 ": %s", k, at, nodus_seg_v_str(why));
    f->st.builds_refused++;
    if (f->wsp) {
        n = nodus_spool_files(f->wsp, NULL, 0);
        if (n) {
            info = calloc(n, sizeof(*info));
            if (info) (void)nodus_spool_files(f->wsp, info, n);
        }
    }
    writer_stop(f, 1);                          /* the temporary files go */
    for (size_t i = 0; info && i < n; i++)
        if (at >= info[i].lowest && at <= info[i].high) {
            (void)nodus_span_discard(f->seg_dir, info[i].low, info[i].high);
            f->st.spans_discarded++;
        }
    free(info);
    f->c_valid = 0;
    if ((uint32_t)tries_bump(f, k) > NLSB_REFUSE_TRIES) refuse_period(f, k);
    f->scan_due = 1;
}

static void build_step(nlsb_t *f) {
    nodus_seg_v_t why = NODUS_SEG_V_OK;
    uint64_t at = 0;
    nodus_spanw_status_t st;
    uint8_t root[64];
    const uint32_t pieces = f->c.step_pieces ? f->c.step_pieces : NLSB_STEP_PIECES;
    st = nodus_spanw_step(f->w, pieces, &why, &at);
    f->st.build_steps++;
    if (at) f->st.build_at = at;
    switch (st) {
    case NODUS_SPANW_MORE:
        f->w_progress_ns = f->now;
        return;
    case NODUS_SPANW_NEED_VALSET:
        if (f->now - f->w_progress_ns > NLSB_LOST_NS) {
            /* nobody gives the validator set: a build that waits for ever must
             * not keep the period from the fetch of assigned files */
            QGP_LOG_WARN(LOG_TAG, "segment %" PRIu64 ": no validator set of %"
                         PRIu64 " for %d s; the build is given up", f->wk, at,
                         (int)(NLSB_LOST_NS / 1000000000LL));
            f->st.builds_given_up++;
            refuse_period(f, f->wk);
            writer_stop(f, 0);
            f->scan_due = 1;
            return;
        }
        valset_step(f, at);
        return;
    case NODUS_SPANW_REFUSED:
        build_refused(f, why, at);
        return;
    case NODUS_SPANW_FAULT:
        QGP_LOG_ERROR(LOG_TAG, "the build of segment %" PRIu64 " failed (I/O or "
                      "memory)", f->wk);
        fail(f, NLSB_REP_BUILD_IO, at);
        return;
    case NODUS_SPANW_READY:
        break;
    }
    if (nodus_spanw_finish(f->w, root) != 0) {
        QGP_LOG_ERROR(LOG_TAG, "segment %" PRIu64 " could not be published",
                      f->wk);
        fail(f, NLSB_REP_BUILD_IO, f->wk);
        return;
    }
    f->w = NULL;                           /* finish freed it */
    if (f->n_built < NLSB_BUILT_MAX) {
        f->built[f->n_built].k = f->wk;
        memcpy(f->built[f->n_built].root, root, 64);
        f->n_built++;
    }
    f->st.builds_finished++;
    writer_stop(f, 0);                     /* closes the index */
    gc_and_prune(f);
    f->scan_due = 1;
}

/* The published root of period k in the context, or NULL. */
static const uint8_t *published_root(const nls_ctx_t *c, uint64_t k) {
    if (!c || !c->sa || k == 0 || k > c->sa->n_seg) return NULL;
    if (c->sa->seg[k - 1u].k == k) return c->sa->seg[k - 1u].root;
    for (size_t i = 0; i < c->sa->n_seg; i++)
        if (c->sa->seg[i].k == k) return c->sa->seg[i].root;
    return NULL;
}

/* A period built earlier whose segment the context shows published: the root
 * decides. @return 1 when it did work (one database write at most); what the
 * spool no longer needs goes in a later pass (gc_due). */
static int record_one(nlsb_t *f, const nls_ctx_t *ctx) {
    for (size_t i = 0; i < f->n_built; i++) {
        const uint8_t *pub = published_root(ctx, f->built[i].k);
        built_t b;
        if (!pub) continue;
        b = f->built[i];
        if (memcmp(pub, b.root, 64) == 0) {
            const nodus_sdb_rc_t rc = db_put_file(f, b.k, b.root);
            if (rc != NODUS_SDB_OK) {
                QGP_LOG_ERROR(LOG_TAG, "segment %" PRIu64 " could not be "
                              "recorded: %s", b.k, nodus_sdb_rc_name(rc));
                fail(f, NLSB_REP_DB, b.k);
                return 1;
            }
            f->st.recorded++;
            if (f->n_rec < REC_MAX) f->rec[f->n_rec++] = b.k;
        } else {
            /* the root this program made of the hashes it kept is not the
             * chain's: the file is not recorded, so not served, and the period
             * is not built again here. It is not deleted either (deletion has
             * one place, after a verified refresh): when the period is assigned
             * to this node, a file without a record is checked block by block
             * against the proven hashes and mended (nodus_seg_open_checked) */
            QGP_LOG_ERROR(LOG_TAG, "segment %" PRIu64 " was built with another "
                          "root than the chain published: not recorded, not "
                          "served before it is checked", b.k);
            f->st.files_refused++;
            refuse_period(f, b.k);
        }
        f->built[i] = f->built[--f->n_built];
        f->gc_due = 1;
        f->c_valid = 0;
        return 1;
    }
    return 0;
}

/* ── the pass ────────────────────────────────────────────────────────── */

/* A failed attempt is tried again: the spool is looked at again and the next
 * span is planned at once. (The recorded periods are read again with every new
 * context, note_ctx; this node's own record_one keeps them up to date between.) */
static void failed_clear(nlsb_t *f) {
    f->failed = 0;
    f->st.failed = 0;
    f->scan_due = 1;
    f->c_valid = 0;
    f->plan_next_ns = 0;
}

static void note_ctx(nlsb_t *f, const nls_ctx_t *c) {
    uint64_t k0 = 0;
    const int first = !f->have_ctx;
    if (c->sa && c->sa->n_seg) k0 = c->sa->seg[c->sa->n_seg - 1u].k;
    f->have_ctx = 1;
    if (k0 != f->cur_k0) {
        f->cur_k0 = k0;
        f->scan_due = 1;
        f->c_valid = 0;
    }
    if (first || c->header_height != f->cur_hdr) {
        /* periods thought ready are looked at again, so that a spool that was
         * lost is noticed within one context */
        if (f->n_ready && !f->w) f->scan_due = 1;
        /* the next context: a failed attempt is tried again (write errors,
         * the database), and the recorded periods are read once more */
        if (f->failed && c->header_height > f->failed_hdr) failed_clear(f);
        f->cur_hdr = c->header_height;
        refresh_recorded(f);
        /* an incomplete span whose heights are all inside published periods
         * is not worth finishing (see the header, step 2) */
        if (f->span && !f->st.span_replaying &&
            nodus_span_state(f->span) == NODUS_SPAN_ACTIVE &&
            f->span_high <= f->cur_k0 * PER) {
            QGP_LOG_WARN(LOG_TAG, "the open span %" PRIu64 " … %" PRIu64 " lies "
                         "inside published periods: dropped", f->span_low,
                         f->span_high);
            span_stop(f, 0);
            (void)nodus_span_discard(f->seg_dir, f->span_low, f->span_high);
            f->st.spans_discarded++;
            f->c_valid = 0;
        }
    }
}

void nlsb_record(nlsb_t *f, const nls_ctx_t *ctx, int build) {
    if (!f || !ctx) return;
    note_ctx(f, ctx);
    while (build && !f->failed && record_one(f, ctx)) { }
}

void nlsb_test_built(nlsb_t *f, uint64_t k, const uint8_t root[64]) {
    if (!f || f->n_built >= NLSB_BUILT_MAX) return;
    f->built[f->n_built].k = k;
    memcpy(f->built[f->n_built].root, root, 64);
    f->n_built++;
}

void nlsb_pass(nlsb_t *f, const nls_ctx_t *ctx, int build, int fresh,
               int64_t now_ns) {
    if (!f) return;
    f->now = now_ns;
    f->have_now = 1;
    /* a failure is tried again after NLSB_FAILED_RETRY_NS without a new context
     * (one comes once per epoch); the log line was written once, when it failed */
    if (f->failed) {
        if (f->failed_ns < 0) f->failed_ns = now_ns;
        else if (now_ns - f->failed_ns >= NLSB_FAILED_RETRY_NS) failed_clear(f);
    }
    if (build && !f->cap_build) f->scan_due = 1;       /* the build may start again */
    f->cap_build = build != 0;
    f->cap_fresh = fresh != 0;
    orphans_drain(f);
    nlsb_record(f, ctx, build);
    peers_sync(f);

    /* stopping in order: nothing more is asked for, what is on disk stays and
     * resumes (the span file is queued again, a build's temporary files stay) */
    if (!ctx || !fresh) span_stop(f, 1);
    if (!ctx || !build) writer_stop(f, 0);
    if (!ctx || f->failed) {
        if (f->span) pump(f);
        return;
    }

    /* the span: time passes, outputs go out, a slice of the re-check */
    if (f->span) {
        nodus_span_stats_t st;
        if (nodus_span_state(f->span) == NODUS_SPAN_ACTIVE)
            nodus_span_poll(f->span, now_ns);
        pump(f);
        if (!f->span) return;                 /* it failed and was closed */
        nodus_span_stats(f->span, &st);
        if (st.accepted != f->span_acc) {
            f->span_acc = st.accepted;
            f->progress_ns = now_ns;
        }
    }

    if (!f->started) {
        if ((fresh || build) && now_ns >= f->plan_next_ns) start_scan(f);
        return;
    }

    if (f->span && nodus_span_state(f->span) == NODUS_SPAN_REPLAYING) {
        const uint32_t nb = f->c.replay_blocks ? f->c.replay_blocks : NLSB_REPLAY_BLOCKS;
        const uint64_t by = f->c.replay_bytes ? f->c.replay_bytes : NLSB_REPLAY_BYTES;
        nodus_span_stats_t before, after;
        int done = 0;
        nodus_span_stats(f->span, &before);
        f->st.replay_slices++;
        if (nodus_span_open_step(f->span, nb, by, &done) != NODUS_SPAN_OK) {
            QGP_LOG_ERROR(LOG_TAG, "re-checking the span file %" PRIu64 "-%"
                          PRIu64 " failed", f->span_low, f->span_high);
            fail(f, NLSB_REP_SPAN_WRITE, f->span_high);
            return;
        }
        nodus_span_stats(f->span, &after);
        if (after.accepted - before.accepted > f->st.replay_blocks_max)
            f->st.replay_blocks_max = after.accepted - before.accepted;
        f->progress_ns = now_ns;
        if (done) {
            f->st.span_replaying = 0;
            if (nodus_span_state(f->span) == NODUS_SPAN_ACTIVE)
                for (size_t i = 0; i < f->n_peers; i++)
                    (void)nodus_span_peer_add(f->span, f->peers[i].num, now_ns);
        }
        return;
    }
    if (f->span && nodus_span_state(f->span) == NODUS_SPAN_COMPLETE) {
        (void)span_done(f);
        return;
    }

    if (f->w) {
        build_step(f);
        if (f->failed) return;
    } else if (build && f->gc_due) {
        f->gc_due = 0;
        gc_and_prune(f);
        return;
    }

    if (fresh && !f->span && now_ns >= f->late_until_ns) {
        if (f->qi < f->nq) resume_next(f);
        else plan_span(f);
    }
    if (build && !f->w && f->scan_due &&
        !(f->span && nodus_span_state(f->span) == NODUS_SPAN_REPLAYING))
        build_start(f);
}

/* ── claims, stats, new, free ────────────────────────────────────────── */

/* `to` moved up over every span that continues it: the open one and the files
 * still queued (they bring their blocks when their turn comes). */
static uint64_t with_spans(const nlsb_t *f, uint64_t to) {
    int moved;
    do {
        moved = 0;
        if (f->span && f->span_low <= to && f->span_high > to) {
            to = f->span_high;
            moved = 1;
        }
        for (size_t i = f->qi; i < f->nq; i++)
            if (f->q[i].low <= to && f->q[i].high > to) {
                to = f->q[i].high;
                moved = 1;
            }
    } while (moved);
    return to;
}

int nlsb_claims(const nlsb_t *f, uint64_t k) {
    if (!f || !f->have_ctx || f->failed) return 0;
    if (!f->cap_build) return 0;           /* it cannot build now */
    if (k < kfloor_of(f->cur_k0) || k > ktop_of(f->cur_k0)) return 0;
    if (f->w && f->wk == k) return 1;
    if (in_list(f->refused, f->n_refused, k) || built_idx(f, k) >= 0 ||
        in_list(f->rec, f->n_rec, k))
        return 0;
    if (!f->started || !f->scanned) return 1;      /* the spool is not read yet */
    for (size_t i = 0; i < f->n_reach; i++) {
        uint64_t to = f->reach[i].to;
        if (f->reach[i].k != k) continue;
        if (to > k * PER) return 1;                       /* it is complete */
        if (!f->cap_fresh || f->now - f->progress_ns > NLSB_LOST_NS) return 0;
        return with_spans(f, to) > k * PER;
    }
    return 0;                                             /* held already */
}

void nlsb_stats(const nlsb_t *f, nlsb_stats_t *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!f) return;
    *out = f->st;
    out->starting = !f->started;
    out->span_open = f->span != NULL;
    out->span_replaying = f->span &&
        nodus_span_state(f->span) == NODUS_SPAN_REPLAYING;
    if (f->span) {
        nodus_span_stats_t ss;
        nodus_span_stats(f->span, &ss);
        out->span_accepted = ss.accepted;
    }
    out->peers = f->n_peers;
    out->queue_left = f->nq - f->qi;
}

nlsb_t *nlsb_new(const nlsb_cfg_t *cfg) {
    nlsb_t *f;
    if (!cfg || !cfg->seg_dir || !cfg->hub || !cfg->db ||
        !cfg->hash_src.hash_at ||
        strlen(cfg->seg_dir) >= NODUS_SEG_PATH_MAX) {
        QGP_LOG_ERROR(LOG_TAG, "nlsb_new: a bad argument");
        return NULL;
    }
    f = calloc(1, sizeof(*f));
    if (!f) return NULL;
    f->peers = calloc(NODUS_SPAN_MAX_PEERS, sizeof(*f->peers));
    f->idbuf = calloc(NODUS_SPAN_MAX_PEERS, sizeof(*f->idbuf));
    if (!f->peers || !f->idbuf) {
        free(f->peers);
        free(f->idbuf);
        free(f);
        return NULL;
    }
    f->c = *cfg;
    snprintf(f->seg_dir, sizeof(f->seg_dir), "%s", cfg->seg_dir);
    f->c.seg_dir = f->seg_dir;
    f->next_num = 1;
    (void)nodus_seg_dir_ensure(f->seg_dir);
    return f;
}

void nlsb_free(nlsb_t *f) {
    if (!f) return;
    span_stop(f, 0);
    writer_stop(f, 0);
    free(f->peers);
    free(f->idbuf);
    free(f);
}
