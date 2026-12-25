/**
 * @file nodus_light_storage_host.c
 * @brief See nodus_light_storage_host.h.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "nodus_light_storage_host.h"

#include "storage/nodus_storage_pure.h"
#include "storage/nodus_fs.h"
#include "witness/nodus_witness_storage_segment.h"
#include "crypto/hash/qgp_sha3.h"
#include "crypto/utils/qgp_log.h"
#include "dnac/cmt_bsync_msgs.h"
#include "dnac/cmt_p2p_peer.h"
#include "dnac/cmt_p2p_secret.h"

#include <pthread.h>
#include <stdlib.h>
#include <string.h>

#define LOG_TAG "LS_HOST"

/* ══════════════════════════════════════════════════════════════════════
 * 9. The table of 5.10
 * ════════════════════════════════════════════════════════════════════ */

/* One row per state of the hub; the comment on each row is the plan's row
 * (listener, probes, files, build, fresh, del). `have_ctx` turns on what needs
 * a verified context. */
nlsh_caps_t nlsh_decide(const nlsh_decide_in_t *in) {
    nlsh_caps_t c;
    memset(&c, 0, sizeof(c));
    if (!in) return c;
    c.listener = 1;
    switch (in->state) {
    case NLS_ST_LOCKED:            /* "closes the 4004 host until cleared"   */
        c.listener = 0;
        break;
    case NLS_ST_TRUST_EXPIRED:     /* a new start by itself; serves no       */
        c.probes_hold = 1;         /* a probe of a newer epoch is still held */
        break;
    case NLS_ST_OTHER_CHAIN:       /* "refuses to start the role"            */
    case NLS_ST_NEWER_DIRECTORY:
    case NLS_ST_EPOCH_DIFFERS:     /* "stops the role"                       */
    case NLS_ST_ROLE_REFUSED:
        c.listener = 0;
        c.role_refused = 1;
        break;
    case NLS_ST_STARTING:          /* no verified context yet: probes are
                                    * held, files paused                     */
    case NLS_ST_NO_PROOF:          /* "retries; 0x73 paused; probes of the
                                    * verified epoch"                        */
    case NLS_ST_UPDATE_REQUIRED:   /* the same, "no new context"             */
    case NLS_ST_STATUS_UNKNOWN:    /* "until then as 'No proof'"             */
        c.probes = 1;
        c.build = c.fresh = in->have_ctx;
        /* 5.9: the proof lags, the asker is answered "unknown set" and moves
         * on, not left to its time limit (STARTING: once a context exists) */
        c.files_paused = in->state == NLS_ST_STARTING ? in->have_ctx : 1;
        break;
    case NLS_ST_NOT_REGISTERED:    /* "the files stay"; serves no. The state
                                    * is written after a refresh: a probe of a
                                    * newer epoch may come first and is HELD,
                                    * never refused (5.9)                    */
    case NLS_ST_RELEASED_OUT:
        c.probes_hold = 1;
        break;
    case NLS_ST_RELEASED_PREV:     /* the hold list of set(H - E), no probes */
        c.files = 1;
        c.probes_hold = 1;
        break;
    case NLS_ST_WAITING:           /* "downloads fresh blocks already". A newly
                                    * frozen node is still WAITING until the
                                    * refresh of H is written: its probe is
                                    * taken in (held for a newer epoch, "not a
                                    * member" for the verified one)          */
        c.probes = 1;
        c.fresh = 1;
        c.build = 1;
        break;
    case NLS_ST_EXITING:           /* "as before the exit; only as an asker
                                    * it is refused"                         */
        c.probes = c.files = 1;
        c.build = c.fresh = 1;
        break;
    case NLS_ST_SKIPPED:           /* keeps its files, serves its hold list  */
        c.probes = c.files = 1;
        c.build = c.fresh = 1;
        break;
    case NLS_ST_DISK:              /* storage.db cannot be opened: `run` does
                                    * not start in it                        */
        c.probes = c.files = 1;
        break;
    case NLS_ST_ACTIVE:
        c.probes = c.files = 1;
        c.build = c.fresh = c.del = 1;
        break;
    default:
        break;
    }
    if (in->disk_error) {          /* "stops building, keeps what is complete" */
        c.build = c.fresh = c.del = 0;
    }
    if (in->db_failed)             /* the same for a database that takes
                                    * nothing, except that the deletion the
                                    * proven state allows goes on: on a full
                                    * disk it is what makes room (the decision
                                    * comes from the context, not from the
                                    * database)                              */
        c.build = c.fresh = 0;
    c.port_closed = in->verdict == NLSH_V_CLOSED;
    return c;
}

/* ══════════════════════════════════════════════════════════════════════
 * 3. A probe
 * ════════════════════════════════════════════════════════════════════ */

nlsh_probe_res_t nlsh_probe_check(const nlsh_caps_t *caps, const nls_ctx_t *c,
                                  const nodus_stprobe_req_t *req,
                                  const uint8_t me[64],
                                  const uint8_t chain[32],
                                  const uint8_t sender_fp[64], uint64_t E,
                                  uint64_t now_wall_ms,
                                  uint64_t **ks, size_t *n) {
    nlsh_probe_res_t r;
    nodus_stprobe_code_t code;
    int rc;
    uint64_t *list = NULL;
    size_t nl = 0;
    memset(&r, 0, sizeof(r));
    if (ks) *ks = NULL;
    if (n) *n = 0;
    r.act = NLSH_PROBE_REFUSE;
    r.code = NODUS_STPROBE_REF_FAULT;
    if (!caps || !req || !me || !chain || !sender_fp || !ks || !n) return r;
    if (!caps->probes && !caps->probes_hold) { /* the table: serves no probe  */
        r.act = NLSH_PROBE_DROP;
        return r;
    }
    /* 1. what the request alone decides */
    code = nodus_stprobe_req_check(req, me, chain, sender_fp, E, now_wall_ms);
    if (code != NODUS_STPROBE_OK) { r.code = code; return r; }

    /* 2. the epoch: not verified yet is HELD, never refused for that (a
     *    refusal counts as a failure for the whole epoch) */
    if (!c || !c->sa || req->epoch_start > c->boundary) {
        r.act = NLSH_PROBE_HOLD;
        r.want_epoch = req->epoch_start;
        return r;
    }
    if (!caps->probes) {                       /* hold-only state: nothing else */
        r.act = NLSH_PROBE_DROP;
        return r;
    }
    if (req->epoch_start < c->boundary || !c->sa->have_set_h) {
        r.code = NODUS_STPROBE_REF_UNKNOWN_SET;
        return r;
    }
    if (memcmp(c->sa->set_h.set_hash, req->set_hash, 64) != 0) {
        r.code = NODUS_STPROBE_REF_SET_MISMATCH;
        return r;
    }
    {
        int member = 0;
        for (size_t i = 0; i < c->sa->set_h.n && !member; i++)
            member = memcmp(c->sa->set_h.fp[i], me, 64) == 0;
        if (!member) { r.code = NODUS_STPROBE_REF_NOT_MEMBER; return r; }
    }
    /* 3. this node's own probe list */
    rc = nodus_sa_probe_ks(c->sa, me, &list, &nl);
    if (rc == 1) { r.code = NODUS_STPROBE_REF_UNKNOWN_SET; return r; }
    if (rc != 0) { free(list); return r; }
    if (nl == 0) {
        free(list);
        r.code = NODUS_STPROBE_REF_NO_BLOCKS;
        return r;
    }
    /* 4. the asker's seat: the validator set of H + 2 */
    if (!c->seats.known) {
        free(list);
        r.act = NLSH_PROBE_HOLD;
        r.want_epoch = 0;                      /* waiting for the seats       */
        return r;
    }
    {
        int seated = 0;
        for (size_t i = 0; i < c->seats.n && !seated; i++)
            seated = memcmp(c->seats.fp[i], sender_fp, 64) == 0;
        if (!seated) {
            free(list);
            r.code = NODUS_STPROBE_REF_NOT_SEATED;
            return r;
        }
    }
    r.act = NLSH_PROBE_ANSWER;
    r.code = NODUS_STPROBE_OK;
    *ks = list;
    *n = nl;
    return r;
}

/* ══════════════════════════════════════════════════════════════════════
 * 4. A file piece
 * ════════════════════════════════════════════════════════════════════ */

nlsh_file_res_t nlsh_file_check(const nlsh_caps_t *caps, nls_t *hub,
                                const nls_ctx_t *c,
                                const nodus_stfetch_req_t *req,
                                const uint8_t sender_fp[64], int64_t now_ns) {
    nlsh_file_res_t r;
    memset(&r, 0, sizeof(r));
    r.act = NLSH_FILE_REFUSE;
    r.code = NODUS_STFETCH_REF_FAULT;
    if (!caps || !hub || !req || !sender_fp) return r;
    if (!caps->files && caps->files_paused) {
        /* paused, not silent (5.9): the asker moves on at once. A member of
         * the current set is remembered for the next proof and is told
         * "unknown set"; a stranger is told so and never reaches the hub */
        r.code = NODUS_STFETCH_REF_UNKNOWN_SET;
        if (c && c->sa && c->sa->have_set_h) {
            int member = 0;
            for (size_t i = 0; i < c->sa->set_h.n && !member; i++)
                member = memcmp(c->sa->set_h.fp[i], sender_fp, 64) == 0;
            if (member) {
                /* the same rule as below: only an asker without a status in
                 * this context asks for a refresh; the others are remembered
                 * for the next proof */
                const nodus_sa_reg_t *g = nodus_sa_reg_of(c->sa, sender_fp);
                const int none = !g || g->state == NODUS_SA_REG_UNKNOWN;
                nls_request_asker(hub, sender_fp, now_ns, none ? c : NULL);
                r.hand_to_hub = none;
            } else {
                r.code = NODUS_STFETCH_REF_NOT_MEMBER;
            }
        }
        return r;
    }
    if (!caps->files) {
        r.act = NLSH_FILE_DROP;
        return r;
    }
    if (!c || !c->sa || !c->sa->have_set_h || !c->sa->assigned) {
        r.code = NODUS_STFETCH_REF_UNKNOWN_SET;
        return r;
    }
    /* 1. a member of the CURRENT frozen set: before anything touches the
     *    hub's table, so no stranger reaches it */
    {
        int member = 0;
        for (size_t i = 0; i < c->sa->set_h.n && !member; i++)
            member = memcmp(c->sa->set_h.fp[i], sender_fp, 64) == 0;
        if (!member) {
            r.code = NODUS_STFETCH_REF_NOT_MEMBER;
            return r;
        }
    }
    nls_request_asker(hub, sender_fp, now_ns, NULL);
    /* 2. from a verified header of a newer epoch until its proof, files are
     *    paused (one of the same epoch pauses nothing) */
    if (!nls_files_allowed(hub, c)) {
        r.code = NODUS_STFETCH_REF_UNKNOWN_SET;
        return r;
    }
    /* 3. ACTIVE by the proof of THIS context and the row that hashes to it */
    {
        const nodus_sa_reg_t *g = nodus_sa_reg_of(c->sa, sender_fp);
        if (!g || g->state == NODUS_SA_REG_UNKNOWN) {
            r.code = NODUS_STFETCH_REF_UNKNOWN_SET;   /* "an asker whose
                                                       * status is not in the
                                                       * proof starts a
                                                       * refresh" (only while
                                                       * `c` is still the
                                                       * current context)    */
            nls_request_asker(hub, sender_fp, now_ns, c);
            r.hand_to_hub = 1;
            return r;
        }
        if (g->state != NODUS_SA_REG_PROVEN ||
            g->row.status != DNA_V2_STORAGE_ACTIVE) {
            r.code = NODUS_STFETCH_REF_NOT_MEMBER;
            return r;
        }
    }
    /* 4. k is published */
    {
        int pub = 0;
        for (size_t i = 0; i < c->sa->n_seg && !pub; i++)
            pub = c->sa->seg[i].k == req->k;
        if (!pub) { r.code = NODUS_STFETCH_REF_NOT_PUBLISHED; return r; }
    }
    /* 5. k is in this node's hold list (ascending) */
    {
        size_t lo = 0, hi = c->sa->n_hold;
        int held = 0;
        while (lo < hi) {
            size_t mid = lo + (hi - lo) / 2;
            if (c->sa->hold[mid] == req->k) { held = 1; break; }
            if (c->sa->hold[mid] < req->k) lo = mid + 1;
            else hi = mid;
        }
        if (!held) { r.code = NODUS_STFETCH_REF_NOT_HELD; return r; }
    }
    r.act = NLSH_FILE_ANSWER;
    r.code = NODUS_STFETCH_OK;
    return r;
}

/* The piece from a held file is nodus_stfetch_piece_from_file, the one
 * function the full node uses too (K11). */
nodus_stfetch_code_t nlsh_file_piece(const char *dir,
                                     const nodus_stfetch_req_t *r,
                                     uint8_t *out, size_t cap, size_t *len_out) {
    return nodus_stfetch_piece_from_file(dir, r, out, cap, len_out);
}

/* ══════════════════════════════════════════════════════════════════════
 * 7. Deletion
 * ════════════════════════════════════════════════════════════════════ */

nodus_retain_why_t nlsh_delete_next(nls_t *hub, const nls_ctx_t *c,
                                    const nlsh_caps_t *caps, int verified_run,
                                    const uint64_t *on_disk, size_t n_disk,
                                    const uint64_t *busy, size_t n_busy,
                                    const uint8_t me[64], uint64_t *k) {
    if (!hub || !c || !caps || !me || !k) return NODUS_RETAIN_BAD_INPUT;
    if (!caps->del) return NODUS_RETAIN_NOTHING;     /* the table: no deletion */
    return nls_next_delete(hub, c, verified_run, on_disk, n_disk, busy,
                           n_busy, me, k);
}

/* ══════════════════════════════════════════════════════════════════════
 * 8. storage.db under one mutex
 * ════════════════════════════════════════════════════════════════════ */

struct nlsh_db {
    pthread_mutex_t mu;
    nodus_sdb_t    *db;
    int             own;
};

nlsh_db_t *nlsh_db_new(nodus_sdb_t *db, int own) {
    nlsh_db_t *d = calloc(1, sizeof(*d));
    if (!d) return NULL;
    if (pthread_mutex_init(&d->mu, NULL) != 0) {
        free(d);
        return NULL;
    }
    d->db = db;
    d->own = own;
    return d;
}

void nlsh_db_free(nlsh_db_t *d) {
    if (!d) return;
    if (d->own && d->db) nodus_sdb_close(d->db);
    pthread_mutex_destroy(&d->mu);
    free(d);
}

nodus_sdb_t *nlsh_db_handle(nlsh_db_t *d) { return d ? d->db : NULL; }

void nlsh_db_lock(void *d) { pthread_mutex_lock(&((nlsh_db_t *)d)->mu); }
void nlsh_db_unlock(void *d) { pthread_mutex_unlock(&((nlsh_db_t *)d)->mu); }

/* 0 found, 1 absent, -1 fault: the contract of the build's source. */
static int db_hash_at(void *ctx, uint64_t h, uint8_t out[64]) {
    nlsh_db_t *d = ctx;
    nodus_sdb_rc_t rc;
    nlsh_db_lock(d);
    rc = nodus_sdb_hash_at(d->db, h, out);
    nlsh_db_unlock(d);
    switch (rc) {
    case NODUS_SDB_OK:   return 0;
    case NODUS_SDB_NONE: return 1;
    default:             return -1;
    }
}

nodus_seg_hash_src_t nlsh_db_hash_src(nlsh_db_t *d) {
    nodus_seg_hash_src_t s;
    s.ctx = d;
    s.hash_at = db_hash_at;
    return s;
}

/* ══════════════════════════════════════════════════════════════════════
 * The files on disk and the deletion loop (5.10 "Deletion")
 * ════════════════════════════════════════════════════════════════════ */

size_t nlsh_disk_files(const char *dir, const nls_ctx_t *c, uint64_t **ks) {
    uint64_t *v;
    size_t n = 0;
    *ks = NULL;
    if (!dir || !c || !c->sa || c->sa->n_seg == 0) return 0;
    v = malloc(c->sa->n_seg * sizeof(*v));
    if (!v) return 0;
    for (size_t i = 0; i < c->sa->n_seg; i++)
        if (nodus_seg_held(dir, c->sa->seg[i].k) == 1)
            v[n++] = c->sa->seg[i].k;
    if (n == 0) { free(v); return 0; }
    *ks = v;
    return n;
}

static int k_listed(const uint64_t *v, size_t n, uint64_t k) {
    for (size_t i = 0; i < n; i++)
        if (v[i] == k) return 1;
    return 0;
}

/* The half-written files. A fetch that was closed because its k left the hold
 * list leaves a seg-k.dat.tmp of up to a whole segment, and nobody finishes
 * it (the full node drops such a build at once and its nodus_witness_sthold_gc
 * reads every seg- name for the rest). They are not among the complete files
 * that nodus_retain_next_delete counts its newest seven in, so they are looked
 * at here, once it has said that nothing complete is left to delete: every
 * gate of it was open then, and the height is read again before each file.
 * Kept: what is held, busy, in the hold list, or one of the newest seven
 * periods (the fresh blocks build those). */
static int delete_partials(nls_t *hub, const nls_ctx_t *c, const char *dir,
                           const uint64_t *busy, size_t n_busy,
                           unsigned *deleted) {
    static const nodus_seg_file_t which[] = { NODUS_SEG_F_DAT, NODUS_SEG_F_DAT_TMP };
    const nodus_sa_ctx_t *sa = c->sa;
    const uint64_t newest = sa && sa->n_seg ? sa->seg[sa->n_seg - 1].k : 0;
    for (size_t i = 0; newest && i < sa->n_seg; i++) {
        const uint64_t k = sa->seg[i].k;
        char path[NODUS_SEG_PATH_MAX];
        int there = 0;
        if (k + NODUS_SPAN_RETAIN_PERIODS > newest) break;
        if (k_listed(sa->hold, sa->n_hold, k) || k_listed(busy, n_busy, k)) continue;
        for (size_t j = 0; j < sizeof(which) / sizeof(which[0]) && !there; j++)
            there = nodus_seg_path(dir, k, which[j], path, sizeof(path)) == 0 &&
                    nodus_fs_exists(path) == 1;
        if (!there || nodus_seg_held(dir, k) != 0) continue;
        if (!nls_files_allowed(hub, c)) return 0;
        if (nodus_seg_delete(dir, k) != 0) {
            QGP_LOG_WARN(LOG_TAG, "deleting the rest of segment %llu failed",
                         (unsigned long long)k);
            return -1;
        }
        if (deleted) (*deleted)++;
    }
    return 0;
}

int nlsh_delete_step(nls_t *hub, const nls_ctx_t *c, const nlsh_caps_t *caps,
                     int verified_run, const char *dir, const uint8_t me[64],
                     const uint64_t *busy, size_t n_busy, unsigned *deleted) {
    int rc = 0;
    if (deleted) *deleted = 0;
    if (!hub || !c || !caps || !dir || !me) return -1;
    /* before EACH file: the list on disk and the decision are read again, so
     * the latest trusted height of that moment decides (nls_next_delete) */
    for (;;) {
        uint64_t *on = NULL, k = 0;
        size_t n = nlsh_disk_files(dir, c, &on);
        nodus_retain_why_t why = nlsh_delete_next(hub, c, caps, verified_run,
                                                  on, n, busy, n_busy, me, &k);
        free(on);
        if (why == NODUS_RETAIN_NOTHING && caps->del)
            rc = delete_partials(hub, c, dir, busy, n_busy, deleted);
        if (why != NODUS_RETAIN_DELETE) break;
        if (nodus_seg_delete(dir, k) != 0) {
            QGP_LOG_WARN(LOG_TAG, "deleting segment %llu failed",
                         (unsigned long long)k);
            rc = -1;
            break;
        }
        if (deleted) (*deleted)++;
    }
    return rc;
}

/* ══════════════════════════════════════════════════════════════════════
 * The object
 * ════════════════════════════════════════════════════════════════════ */

/* One identity that may stay connected, sorted by the first 32 bytes of its
 * fingerprint (the p2p ID is their hex). */
typedef struct {
    uint8_t              pre[32];
    const uint8_t       *fp;         /* 64 bytes, owned by pins or the ctx    */
    const nlsh_pinned_t *pin;        /* a verified validator or a pin         */
    uint8_t              member;     /* in set(H) or set(H - E)               */
} ent_t;

typedef struct {
    ent_t   *e;
    size_t   n;
} snap_t;

typedef struct {
    int      used;
    char     id[CMT_P2P_ID_CAP];
    uint8_t  fp[64];
    /* the status the peer announced on 0x40 */
    int      have_status;
    uint64_t height;
    int64_t  status_ns;              /* when that answer arrived (monotonic) */
    int64_t  status_asked_ns;
    /* a probe held until its context comes */
    int      held;
    nodus_stprobe_req_t req;
    int64_t  hold_until_ns;
    int64_t  last_probe_ns;          /* 0 = never; stamped at intake (P1)      */
    uint64_t round_asked;            /* the mode-0 round this checker was asked in */
    /* a 0x73 request that found the queue busy (an answer or this node's own
     * request not yet out): kept ONE per peer, answered when there is room,
     * dropped after NLSH_FILE_PEND_NS (the asker's own limit is 10 s) */
    int      pend73;
    nodus_stfetch_req_t pend_req;
    int64_t  pend_ns;
} peer_t;

/** CHOSEN: how long a request of a holder waits for room in the send queue. The
 *  asker gives up after NODUS_STFETCH_TIMEOUT_MS = 10 s and goes to the next
 *  peer; a queue is free again within a flush (100 ms) plus the time an answer
 *  of 610 KB needs. */
#define NLSH_FILE_PEND_NS  (5LL * 1000000000LL)

/* What one verified validator or pin has asked this node to refresh for (P2).
 * Kept by fingerprint and not in peer_t, so that neither a probe that replaces
 * the held one nor a new connection forgets it. */
typedef struct {
    int      used;
    uint8_t  fp[64];
    uint64_t epoch;                  /* the epoch it named that no context has
                                      * reached; 0 = none                      */
    uint64_t hh;                     /* header height of the context when it
                                      * named that epoch first                 */
    int64_t  since_ns;               /* and when                               */
    int64_t  block_until_ns;         /* it causes no refresh before this       */
} wish_t;
/* the validators (up to 128), the pins (up to 16) and spare for a changed set */
#define NLSH_WISH_CAP 160

struct nlsh {
    nlsh_params_t     p;
    char              seg_dir[512];
    uint8_t           me[64];
    nodus_p2p_host_t  host;
    int               host_init, host_started;
    nodus_p2p_config_t cfg;
    cmt_p2p_ch_desc_t d40[1], d72[1], d73[1];
    uint8_t           chans[3];
    cmt_p2p_reactor_t reactors[3];

    nls_ctx_t        *cur;            /* the context of this pass (acquired)  */
    nlsh_caps_t       caps;
    nlsh_pinned_t    *pins;
    size_t            n_pins;
    uint64_t          pin_gen;
    int               pin_loaded;
    snap_t            snap;
    peer_t           *peers;
    wish_t            wishes[NLSH_WISH_CAP];
    int               had_checkers;

    /* reachability */
    nlsh_verdict_t    verdict;
    int               want_mode0;
    int64_t           mode0_at_ns;    /* last round started; 0 = never        */
    int               round_open;
    uint64_t          round;          /* mode-0 rounds started                */
    uint16_t          listen_port;    /* read once at start                   */
    const nls_ctx_t  *disk_ctx;       /* the context the disk work ran for    */
    int               disk_error;     /* a write failed                       */
    int64_t           disk_error_ns;  /* when disk_error went from 0 to 1     */
    int               closed;         /* the host was closed (close_host)     */
    nlsf_t           *files;          /* the assigned files (point 5)         */
    nlsb_t           *fresh;          /* the fresh blocks (point 6)           */
    uint64_t          fresh_seen;     /* its built files the disk count saw   */
    uint64_t          files_seen;     /* files_done the disk count has seen   */
    int               owed;           /* a snapshot rebuild is owed (K8)      */
    char              set_ip[48];     /* the last address handed to the host  */
    uint16_t          set_port;
    int               have_addr;
    char              ip[48];
    uint16_t          port;
    int               checkers;
    unsigned          code_n[7];       /* nlsh_reach_t.code_n               */

    nlsh_stats_t      st;
};

/* ── ids ─────────────────────────────────────────────────────────────── */

static int hexv(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

static int id_to_prefix(const char *id, uint8_t pre[32]) {
    if (!id || strlen(id) != 64) return -1;
    for (int i = 0; i < 32; i++) {
        int a = hexv(id[2 * i]), b = hexv(id[2 * i + 1]);
        if (a < 0 || b < 0) return -1;
        pre[i] = (uint8_t)(a << 4 | b);
    }
    return 0;
}

static void prefix_to_id(const uint8_t pre[32], char out[CMT_P2P_ID_CAP]) {
    static const char hd[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        out[2 * i] = hd[pre[i] >> 4];
        out[2 * i + 1] = hd[pre[i] & 15];
    }
    out[64] = '\0';
}

/* SHA3-512 of the peer's authenticated key: the registry's node_fp. */
static bool peer_fp(const cmt_p2p_peer_t *peer, uint8_t out[64]) {
    const uint8_t *pk;
    if (!peer || !peer->conn || !peer->conn->sc ||
        !cmt_p2p_sc_is_authenticated(peer->conn->sc) ||
        !(pk = cmt_p2p_sc_remote_pubkey(peer->conn->sc)) ||
        qgp_sha3_512(pk, CMT_P2P_SC_DSA_PK_SIZE, out) != 0)
        return false;
    return true;
}

/* ── the snapshot of who may stay ────────────────────────────────────── */

static int ent_cmp(const void *a, const void *b) {
    return memcmp(((const ent_t *)a)->pre, ((const ent_t *)b)->pre, 32);
}

static const ent_t *snap_find(const snap_t *s, const uint8_t pre[32]) {
    size_t lo = 0, hi = s->n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        int c = memcmp(s->e[mid].pre, pre, 32);
        if (c == 0) return &s->e[mid];
        if (c < 0) lo = mid + 1;
        else hi = mid;
    }
    return NULL;
}

static const ent_t *snap_find_id(const nlsh_t *h, const char *id) {
    uint8_t pre[32];
    if (id_to_prefix(id, pre) != 0) return NULL;
    return snap_find(&h->snap, pre);
}

/* Build the snapshot from the pins and the sets of `c` (may be NULL). */
static int snap_build(snap_t *out, const nlsh_pinned_t *pins, size_t np,
                      const nls_ctx_t *c) {
    size_t cap = np, w = 0;
    ent_t *v;
    if (c && c->sa) {
        if (c->sa->have_set_h) cap += c->sa->set_h.n;
        if (c->sa->have_set_prev) cap += c->sa->set_prev.n;
    }
    out->e = NULL;
    out->n = 0;
    if (cap == 0) return 0;
    v = calloc(cap, sizeof(*v));
    if (!v) return -1;
    for (size_t i = 0; i < np; i++) {
        memcpy(v[w].pre, pins[i].fp, 32);
        v[w].fp = pins[i].fp;
        v[w].pin = &pins[i];
        w++;
    }
    if (c && c->sa) {
        const nodus_sa_set_t *ss[2] = { c->sa->have_set_h ? &c->sa->set_h : NULL,
                                        c->sa->have_set_prev ? &c->sa->set_prev
                                                             : NULL };
        for (int s = 0; s < 2; s++)
            for (size_t i = 0; ss[s] && i < ss[s]->n; i++) {
                memcpy(v[w].pre, ss[s]->fp[i], 32);
                v[w].fp = ss[s]->fp[i];
                v[w].member = 1;
                w++;
            }
    }
    qsort(v, w, sizeof(*v), ent_cmp);
    {   /* one entry per identity: pin and member flags merge */
        size_t m = 0;
        for (size_t i = 0; i < w; i++) {
            if (m > 0 && memcmp(v[m - 1].pre, v[i].pre, 32) == 0) {
                if (v[i].pin && !v[m - 1].pin) {
                    v[m - 1].pin = v[i].pin;
                    v[m - 1].fp = v[i].fp;
                }
                v[m - 1].member |= v[i].member;
            } else {
                v[m++] = v[i];
            }
        }
        w = m;
    }
    out->e = v;
    out->n = w;
    return 0;
}

static int snap_equal(const snap_t *a, const snap_t *b) {
    if (a->n != b->n) return 0;
    for (size_t i = 0; i < a->n; i++)
        if (memcmp(a->e[i].pre, b->e[i].pre, 32) != 0 ||
            (a->e[i].pin != NULL) != (b->e[i].pin != NULL) ||
            a->e[i].member != b->e[i].member)
            return 0;
    return 1;
}

/* ── the host's policy rows (5.7) ────────────────────────────────────── */

static int pol_peer_class(void *ctx, const char *id) {
    const ent_t *e = snap_find_id((const nlsh_t *)ctx, id);
    if (!e) return CMT_P2P_PEER_CLASS_NONE;
    return e->pin ? CMT_P2P_PEER_CLASS_PINNED : CMT_P2P_PEER_CLASS_MEMBER;
}

static bool pol_is_member(void *ctx, const char *id) {
    const ent_t *e = snap_find_id((const nlsh_t *)ctx, id);
    return e && e->member;
}

static int pol_bonded_count(void *ctx) {
    const nlsh_t *h = ctx;
    return (int)h->snap.n;
}

static bool pol_bonded_pubkey(void *ctx, const char *id,
                              uint8_t pk[QGP_DSA87_PUBLICKEYBYTES]) {
    const nlsh_t *h = ctx;
    const ent_t *e = snap_find_id(h, id);
    const uint8_t *k;
    if (!e) return false;
    if (e->pin) {
        memcpy(pk, e->pin->pk, QGP_DSA87_PUBLICKEYBYTES);
        return true;
    }
    /* a member without a verified key is "awaiting key": no record of it is
     * believed until the key is there (plan 5.7) */
    k = h->cur && h->cur->sa ? nodus_sa_key_of(h->cur->sa, e->fp) : NULL;
    if (!k) return false;
    memcpy(pk, k, QGP_DSA87_PUBLICKEYBYTES);
    return true;
}

static bool reach_is_member(void *ctx, const char *id) {
    return pol_is_member(ctx, id);
}

static bool reach_is_checker(void *ctx, const char *id) {
    const ent_t *e = snap_find_id((const nlsh_t *)ctx, id);
    return e && e->pin;
}

uint64_t nlsh_reach_height_of(uint64_t latest_trusted, uint64_t announced,
                              uint64_t epoch_length) {
    const uint64_t cap = latest_trusted + 2u * epoch_length;
    uint64_t v = announced < cap ? announced : cap;
    return v > latest_trusted ? v : latest_trusted;
}

/* The asker's own height: the latest verified header, or what the validators
 * announce when that is higher (at most two epochs above it): the bound of a
 * pending record of the reach module then moves on inside an epoch without a
 * header check. A hint only (decision 2026-12-25). */
static uint64_t own_height(const nlsh_t *h) {
    uint64_t a = 0;
    const uint64_t latest = nls_latest_trusted(h->p.hub);
    if (!nls_announced(h->p.hub, &a, NULL)) return latest;
    return nlsh_reach_height_of(latest, a, h->p.epoch_length);
}

static uint64_t reach_height(void *ctx) {
    return own_height((const nlsh_t *)ctx);
}

static int cmp_u64(const void *a, const void *b) {
    const uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return x < y ? -1 : x > y;
}

uint64_t nlsh_announced_height(const nlsh_ann_peer_t *peers, size_t n,
                               int64_t now_ns, int64_t *newest_ns) {
    uint64_t hs[NLSH_PEERS_MAX];
    size_t m = 0;
    if (newest_ns) *newest_ns = -1;
    for (size_t i = 0; peers && i < n; i++) {
        if (!peers[i].have) continue;
        if (newest_ns && peers[i].answered_ns > *newest_ns)
            *newest_ns = peers[i].answered_ns;
        if (now_ns - peers[i].answered_ns <= NLSH_STATUS_FRESH_NS &&
            m < NLSH_PEERS_MAX)
            hs[m++] = peers[i].height;
    }
    if (m == 0) return 0;
    qsort(hs, m, sizeof(hs[0]), cmp_u64);
    return hs[(m - 1) / 2];                    /* the lower median            */
}

int64_t nlsh_status_ask_gap_ns(int have_status, uint64_t peer_height,
                               uint64_t own_height_v, uint64_t epoch_length) {
    const uint64_t committed = have_status && peer_height > 0 ? peer_height - 1 : 0;
    uint64_t to;
    if (!have_status || !epoch_length) return NLSH_STATUS_ASK_NS;
    /* the next multiple of E above the announced height: the blocks that are
     * still to come before the epoch the chain thread acts on begins */
    to = (peer_height / epoch_length + 1) * epoch_length - peer_height;
    if (to <= NLSH_STATUS_NEAR_BLOCKS) return NLSH_STATUS_ASK_NEAR_NS;
    if (committed / epoch_length < own_height_v / epoch_length)
        return NLSH_STATUS_ASK_NS;                  /* behind: as before        */
    return to <= NLSH_STATUS_SOON_BLOCKS ? NLSH_STATUS_ASK_SOON_NS
                                         : NLSH_STATUS_ASK_IN_EPOCH_NS;
}

/* ── the peer table ──────────────────────────────────────────────────── */

static peer_t *peer_find(nlsh_t *h, const char *id) {
    if (!id) return NULL;
    for (size_t i = 0; i < NLSH_PEERS_MAX; i++)
        if (h->peers[i].used && strcmp(h->peers[i].id, id) == 0)
            return &h->peers[i];
    return NULL;
}

static peer_t *peer_add(nlsh_t *h, const char *id, const uint8_t fp[64]) {
    peer_t *p = peer_find(h, id);
    if (p) return p;
    for (size_t i = 0; i < NLSH_PEERS_MAX; i++)
        if (!h->peers[i].used) {
            memset(&h->peers[i], 0, sizeof(h->peers[i]));
            h->peers[i].used = 1;
            snprintf(h->peers[i].id, sizeof(h->peers[i].id), "%s", id);
            memcpy(h->peers[i].fp, fp, 64);
            return &h->peers[i];
        }
    return NULL;
}

/* ── 0x40: the status heights and "no block" ─────────────────────────── */

static void send_bsync(nlsh_t *h, const char *id, cmt_bsync_msg_kind_t kind,
                       int64_t height) {
    cmt_bsync_msg_t m;
    uint8_t buf[32];
    size_t n = 0;
    cmt_bsync_msg_init(&m);
    m.kind = kind;
    m.height = height;
    if (cmt_bsync_msg_marshal(&m, buf, sizeof(buf), &n) == CMT_OK)
        (void)nodus_p2p_host_send(&h->host, id, NLSH_CH_BLOCKSYNC, buf, n);
}

static void ask_status(nlsh_t *h, peer_t *p, int64_t now) {
    send_bsync(h, p->id, CMT_BSYNC_MSG_STATUS_REQUEST, 0);
    p->status_asked_ns = now;
    h->st.status_asked++;
}

bool nlsh_peer_height(const nlsh_t *h, const char *peer_id, uint64_t *height) {
    peer_t *p = h ? peer_find((nlsh_t *)h, peer_id) : NULL;
    if (!p || !p->have_status) return false;
    if (height) *height = p->height;
    return true;
}

/* The height a checker is known to have COMMITTED, for the reach asker's row
 * `checker_height` (pkg9b A1). A StatusResponse height is the checker's BLOCK
 * STORE height, and the reference saves block h to the store BEFORE it applies
 * it (cometbft v0.38.27 consensus/state.go:1730-1732 SaveBlock, :1745 on
 * ApplyBlock): the store can lead the committed state by the block being
 * applied, and the asker must never be early. So a block counts as committed
 * only when the NEXT one is saved: height - 1. */
bool nlsh_checker_height(void *hh, const char *peer_id, uint64_t *height) {
    uint64_t s = 0;
    if (!nlsh_peer_height(hh, peer_id, &s) || s == 0) return false;
    if (height) *height = s - 1;
    return true;
}

/* each reactor names its own descriptor (the host copies the reactor row, the
 * descriptors stay in the object) */
static const cmt_p2p_ch_desc_t *chan_40(void *ctx, int *n) {
    *n = 1;
    return ((nlsh_t *)ctx)->d40;
}
static const cmt_p2p_ch_desc_t *chan_72(void *ctx, int *n) {
    *n = 1;
    return ((nlsh_t *)ctx)->d72;
}
static const cmt_p2p_ch_desc_t *chan_73(void *ctx, int *n) {
    *n = 1;
    return ((nlsh_t *)ctx)->d73;
}

static void r_add_peer(void *ctx, cmt_p2p_peer_t *src) {
    nlsh_t *h = ctx;
    uint8_t fp[64];
    peer_t *p;
    const ent_t *e;
    if (!peer_fp(src, fp)) return;
    p = peer_add(h, cmt_p2p_peer_id(src), fp);
    if (!p) return;
    e = snap_find_id(h, p->id);
    /* a validator or pin is a checker: its height is asked at once */
    if (e && e->pin && h->p.embed.mono_ns)
        ask_status(h, p, h->p.embed.mono_ns(h->p.embed.user));
}

static void r_remove_peer(void *ctx, cmt_p2p_peer_t *src, int reason) {
    nlsh_t *h = ctx;
    peer_t *p = peer_find(h, cmt_p2p_peer_id(src));
    (void)reason;
    if (p) memset(p, 0, sizeof(*p));          /* the held probe goes with it  */
}

/* The switch wants add / remove rows from every reactor (cmt_p2p_switch.c
 * add_reactor); the peer table is kept by the 0x40 reactor alone. */
static void r_nop_add(void *ctx, cmt_p2p_peer_t *src) { (void)ctx; (void)src; }
static void r_nop_remove(void *ctx, cmt_p2p_peer_t *src, int reason) {
    (void)ctx; (void)src; (void)reason;
}

static void stop_peer(nlsh_t *h, cmt_p2p_peer_t *src, int reason) {
    cmt_p2p_switch_stop_peer_for_error(&h->host.sw, src, reason);
}

#define NLSH_STOP_0X40 0x40
#define NLSH_STOP_0X72 0x72
#define NLSH_STOP_0X73 0x73

/* The module may close the peer for the message: the peer's row is cleared
 * then, so the ID is handed over as a copy. */
static void fresh_message(nlsh_t *h, const peer_t *p, const uint8_t *msg,
                          size_t len) {
    char id[CMT_P2P_ID_CAP];
    snprintf(id, sizeof(id), "%s", p->id);
    nlsb_on_message(h->fresh, id, msg, len, h->p.embed.mono_ns(h->p.embed.user));
}

static void r_recv_40(void *ctx, cmt_p2p_peer_t *src, uint8_t ch_id,
                      const uint8_t *msg, size_t len) {
    nlsh_t *h = ctx;
    peer_t *p = peer_find(h, cmt_p2p_peer_id(src));
    cmt_bsync_msg_t m;
    int rc;
    (void)ch_id;
    if (!p) return;
    if (!msg || len == 0) { stop_peer(h, src, NLSH_STOP_0X40); return; }
    /* A message above 64 bytes can only be a block: the fresh-block module
     * reads it while a span is open (and may close the peer for it), else it
     * is dropped unread. The small ones are answered here; the module gets a
     * StatusResponse after it has been decoded once. */
    if (len > 64) {
        if (h->fresh) fresh_message(h, p, msg, len);
        return;
    }
    cmt_bsync_msg_init(&m);
    rc = cmt_bsync_msg_unmarshal(msg, len, &m);
    if (rc != CMT_OK) {
        cmt_bsync_msg_release(&m);
        if (rc == CMT_REJECT) stop_peer(h, src, NLSH_STOP_0X40);
        return;
    }
    switch (m.kind) {
    case CMT_BSYNC_MSG_STATUS_REQUEST:
        /* No answer. This node offers no blocks, and an answer of height 0
         * would make it a peer of the asker's block pool: a full node that is
         * behind and hears from this node first takes itself for caught up
         * (IsCaughtUp, pool.go:202-223: maxPeerHeight == 0) and leaves block
         * sync. A peer that never answered is not in the pool. */
        break;
    case CMT_BSYNC_MSG_BLOCK_REQUEST:
        send_bsync(h, p->id, CMT_BSYNC_MSG_NO_BLOCK_RESPONSE, m.height);
        break;
    case CMT_BSYNC_MSG_STATUS_RESPONSE:
        if (m.height >= 0) {
            p->height = (uint64_t)m.height;
            p->have_status = 1;
            p->status_ns = h->p.embed.mono_ns(h->p.embed.user);
        }
        if (h->fresh) {
            cmt_bsync_msg_release(&m);
            fresh_message(h, p, msg, len);
            return;
        }
        break;
    case CMT_BSYNC_MSG_NO_BLOCK_RESPONSE:
        if (h->fresh) {
            cmt_bsync_msg_release(&m);
            fresh_message(h, p, msg, len);
            return;
        }
        break;
    default:
        break;
    }
    cmt_bsync_msg_release(&m);
}

/* ── 0x72: probes ────────────────────────────────────────────────────── */

static void send_probe_refusal(nlsh_t *h, const char *id,
                               const nodus_stprobe_req_t *req,
                               nodus_stprobe_code_t code) {
    uint8_t rq[64], ref[NODUS_STPROBE_REFUSAL_LEN];
    if (nodus_stprobe_req_id(req, rq) == 0 &&
        nodus_stprobe_ans_refusal(rq, (uint8_t)code, ref) == 0)
        (void)nodus_p2p_host_send(&h->host, id, NLSH_CH_STPROBE, ref,
                                  sizeof(ref));
    h->st.probes_refused++;
}

static int file_trusted(nlsh_t *h, uint64_t k);

/* The answer: three samples from the held segment files, the same bytes as
 * nodus_witness_stprobe_serve step 5. */
static void answer_probe(nlsh_t *h, peer_t *p, const nodus_stprobe_req_t *req,
                         const uint64_t *ks, size_t n) {
    uint8_t x[DNA_V2_STORAGE_SAMPLES][64], rq[64];
    uint64_t hh[DNA_V2_STORAGE_SAMPLES];
    uint8_t *out = malloc(NODUS_STPROBE_MSG_MAX);
    size_t off = 0;
    nodus_stprobe_code_t c = NODUS_STPROBE_REF_FAULT;
    if (!out) { send_probe_refusal(h, p->id, req, c); return; }
    if (nodus_stprobe_samples(req->nonce, h->me, ks, n, x, hh) == 0 &&
        nodus_stprobe_req_id(req, rq) == 0 &&
        nodus_stprobe_answer_begin(rq, out, NODUS_STPROBE_MSG_MAX, &off) == 0) {
        const uint64_t B = (uint64_t)n * DNA_V2_SEGMENT_BLOCKS;
        c = NODUS_STPROBE_OK;
        for (uint32_t i = 0; i < DNA_V2_STORAGE_SAMPLES && c == NODUS_STPROBE_OK;
             i++) {
            /* the segment of this sample must be one this program completed
             * (storage.db, with the proven root), as for 0x73: a copied-in or
             * damaged file would give a wrong sample. Otherwise the answer is
             * the one the full node gives when it does not hold the block. */
            const uint64_t k = (hh[i] - 1) / (uint64_t)DNA_V2_SEGMENT_BLOCKS + 1;
            if (!file_trusted(h, k)) {
                c = NODUS_STPROBE_REF_NOT_HELD;
                break;
            }
            h->st.disk_reads++;
            c = nodus_seg_probe_sample(h->seg_dir, x[i], B, hh[i], out,
                                       NODUS_STPROBE_MSG_MAX, &off);
        }
    }
    if (c == NODUS_STPROBE_OK) {
        if (nodus_p2p_host_send(&h->host, p->id, NLSH_CH_STPROBE, out, off)) {
            h->st.probes_answered++;
        }
    } else {
        send_probe_refusal(h, p->id, req, c);
    }
    free(out);
}

/* The entry of `fp`; with `make` a free one, or one with nothing left to say,
 * is taken for it. NULL: none (then no refresh is caused). */
static wish_t *wish_of(nlsh_t *h, const uint8_t fp[64], int make, int64_t now) {
    wish_t *w = NULL;
    for (size_t i = 0; i < NLSH_WISH_CAP; i++) {
        wish_t *x = &h->wishes[i];
        if (x->used && memcmp(x->fp, fp, 64) == 0) return x;
        if (!w && (!x->used || (now >= x->block_until_ns &&
                                (x->epoch == 0 ||
                                 now - x->since_ns >= NLSH_WISH_BLOCK_NS))))
            w = x;
    }
    if (!make || !w) return NULL;
    memset(w, 0, sizeof(*w));
    w->used = 1;
    memcpy(w->fp, fp, 64);
    return w;
}

/* A context published AFTER this validator named its epoch first still does
 * not reach that epoch: it named one the chain has not reached (an honest
 * reporter probes from H + 2 on) and causes no refresh for NLSH_WISH_BLOCK_NS.
 * Without a newer context nothing is proven against it. */
static void wish_judge(const nlsh_t *h, wish_t *w, int64_t now) {
    if (!w->epoch || !h->cur) return;
    if (h->cur->boundary >= w->epoch) {
        w->epoch = 0;
    } else if (h->cur->header_height > w->hh) {
        w->epoch = 0;
        w->block_until_ns = now + NLSH_WISH_BLOCK_NS;
    }
}

/* A held probe of an epoch above the context's may ask the chain side for a
 * refresh only when its sender is a verified validator or a pin (reporters are
 * validators), and not while the sender is blocked. It is judged when a hold
 * ends (poll_held), and here as soon as the epoch it named first has been out
 * of reach for as long as a hold may last: a sender that replaces its held
 * probe before the end is judged like any other. */
static void probe_wish(nlsh_t *h, const peer_t *p, uint64_t epoch,
                       int64_t now) {
    const ent_t *e;
    wish_t *w;
    if (!epoch) return;
    e = snap_find_id(h, p->id);
    if (!e || !e->pin) return;
    w = wish_of(h, p->fp, 1, now);
    if (!w) return;
    if (w->epoch && ((h->cur && h->cur->boundary >= w->epoch) ||
                     now - w->since_ns >= NLSH_HOLD_MAX_NS))
        wish_judge(h, w, now);
    if (now < w->block_until_ns) return;
    if (!w->epoch) {
        w->epoch = epoch;
        w->hh = h->cur ? h->cur->header_height : 0;
        w->since_ns = now;
    }
    nls_request_epoch(h->p.hub, epoch);
}

/* Decide one probe against the context of this pass. Returns 1 when it is
 * settled (answered, refused, dropped), 0 when it is held. */
static int run_probe(nlsh_t *h, peer_t *p, const nodus_stprobe_req_t *req,
                     int64_t now, int fresh) {
    uint64_t *ks = NULL;
    size_t n = 0;
    nlsh_probe_res_t r;
    if (fresh) {
        /* the gap, as the full node's serve_allow: tested and stamped when a
         * probe is taken in, before any check, whatever comes of it */
        if (p->last_probe_ns != 0 &&
            now - p->last_probe_ns < NLSH_PROBE_GAP_NS) {
            send_probe_refusal(h, p->id, req, NODUS_STPROBE_REF_RATE);
            return 1;
        }
        p->last_probe_ns = now ? now : 1;
    }
    r = nlsh_probe_check(&h->caps, h->cur, req, h->me, h->p.chain_id,
                         p->fp, h->p.epoch_length,
                         h->p.embed.wall_ms(h->p.embed.user), &ks, &n);
    switch (r.act) {
    case NLSH_PROBE_ANSWER:
        answer_probe(h, p, req, ks, n);
        free(ks);
        return 1;
    case NLSH_PROBE_REFUSE:
        send_probe_refusal(h, p->id, req, r.code);
        return 1;
    case NLSH_PROBE_DROP:
        h->st.probes_dropped++;
        return 1;
    case NLSH_PROBE_HOLD:
    default:
        break;
    }
    /* held: one per peer; a newer request replaces it. The end of the hold is
     * fixed ONCE, when the probe is taken in (the smaller of its deadline and
     * NLSH_HOLD_MAX_NS); a held probe that is looked at again keeps it and is
     * counted once. */
    if (!fresh) {
        probe_wish(h, p, r.want_epoch, now);
        return 0;
    }
    {
        int64_t wall = (int64_t)h->p.embed.wall_ms(h->p.embed.user);
        int64_t left = (int64_t)req->deadline_ms - wall;
        int64_t keep = left > 0 ? left * 1000000LL : 0;
        if (keep > NLSH_HOLD_MAX_NS) keep = NLSH_HOLD_MAX_NS;
        p->held = 1;
        p->req = *req;
        p->hold_until_ns = now + keep;
        h->st.probes_held++;
    }
    probe_wish(h, p, r.want_epoch, now);
    return 0;
}

static void r_recv_72(void *ctx, cmt_p2p_peer_t *src, uint8_t ch_id,
                      const uint8_t *msg, size_t len) {
    nlsh_t *h = ctx;
    peer_t *p = peer_find(h, cmt_p2p_peer_id(src));
    nodus_stprobe_req_t req;
    (void)ch_id;
    if (!p) return;
    if (!msg || len == 0) { stop_peer(h, src, NLSH_STOP_0X72); return; }
    if (msg[0] == NODUS_STPROBE_KIND_REQ) {
        if (nodus_stprobe_req_decode(msg, len, &req) != 0) {
            stop_peer(h, src, NLSH_STOP_0X72);
            return;
        }
        (void)run_probe(h, p, &req, h->p.embed.mono_ns(h->p.embed.user), 1);
        return;
    }
    if (msg[0] == NODUS_STPROBE_KIND_ANS) {   /* this node probes nobody */
        nodus_stprobe_ans_view_t a;
        if (nodus_stprobe_ans_decode(msg, len, &a) != 0)
            stop_peer(h, src, NLSH_STOP_0X72);
        return;
    }
    stop_peer(h, src, NLSH_STOP_0X72);
}

/* Held probes: settled when the context comes, dropped when the deadline
 * passes (the reporter has marked it failed by then). The request for the
 * epoch is repeated once per pass (nls_request_epoch holds for ONE refresh). */
static void poll_held(nlsh_t *h, int64_t now) {
    for (size_t i = 0; i < NLSH_PEERS_MAX; i++) {
        peer_t *p = &h->peers[i];
        if (!p->used || !p->held) continue;
        if (now >= p->hold_until_ns) {
            wish_t *w = wish_of(h, p->fp, 0, now);
            if (w) wish_judge(h, w, now);
            p->held = 0;
            h->st.probes_held_late++;
            continue;
        }
        /* the refresh the epoch needs is asked for again inside (once per
         * pass: the hub drops the wish at every publication) */
        if (run_probe(h, p, &p->req, now, 0)) p->held = 0;
    }
}

/* ── 0x73: files ─────────────────────────────────────────────────────── */

static void send_fetch_refusal(nlsh_t *h, const char *id,
                               const nodus_stfetch_req_t *req,
                               nodus_stfetch_code_t code) {
    uint8_t rq[64], ref[NODUS_STFETCH_REFUSAL_LEN];
    if (nodus_stfetch_req_id(req, rq) == 0 &&
        nodus_stfetch_ans_refusal(rq, (uint8_t)code, ref) == 0)
        (void)nodus_p2p_host_send_now(&h->host, id, NLSH_CH_STFETCH, ref,
                                  sizeof(ref));
    h->st.files_refused++;
}

/* Plan 5.4: a file on disk is used without a new check ONLY if storage.db
 * records that this program completed it with this Root(k); any other file
 * (copied in, or the database was lost) is checked in full first, or not used.
 * Always, not only after a lost database: without a database, or without the
 * row, no file serves. */
static int file_trusted(nlsh_t *h, uint64_t k) {
    uint8_t root[64];
    nodus_sdb_rc_t rc;
    if (!h->p.db || !h->cur || !h->cur->sa) return 0;
    nlsh_db_lock(h->p.db);
    rc = nodus_sdb_get_file(nlsh_db_handle(h->p.db), k, root);
    nlsh_db_unlock(h->p.db);
    if (rc != NODUS_SDB_OK) return 0;
    for (size_t i = 0; i < h->cur->sa->n_seg; i++)
        if (h->cur->sa->seg[i].k == k)
            return memcmp(h->cur->sa->seg[i].root, root, 64) == 0;
    return 0;
}

static cmt_p2p_peer_t *peer_ptr(nlsh_t *h, const char *id) {
    if (!h->host_init) return NULL;
    return cmt_p2p_peer_set_get(cmt_p2p_switch_peers(&h->host.sw), id);
}

/* Serve one admitted-or-not request of a holder, queue room already seen.
 * `now` is the monotonic time. */
static void serve_file(nlsh_t *h, peer_t *p, const nodus_stfetch_req_t *req,
                       int64_t now) {
    nlsh_file_res_t r;
    uint8_t *ans;
    size_t al = 0;
    nodus_stfetch_code_t c;
    r = nlsh_file_check(&h->caps, h->p.hub, h->cur, req, p->fp, now);
    if (r.hand_to_hub) h->st.askers_handed++;   /* the hub has it (above)     */
    if (r.act == NLSH_FILE_DROP) return;
    if (r.act == NLSH_FILE_REFUSE) {
        send_fetch_refusal(h, p->id, req, r.code);
        return;
    }
    /* the last look before the read: a verified header of a newer epoch pauses
     * files */
    if (!nls_files_allowed(h->p.hub, h->cur)) {
        send_fetch_refusal(h, p->id, req, NODUS_STFETCH_REF_UNKNOWN_SET);
        return;
    }
    if (!file_trusted(h, req->k)) {
        send_fetch_refusal(h, p->id, req, NODUS_STFETCH_REF_NOT_HELD);
        return;
    }
    ans = malloc(NODUS_STFETCH_MSG_MAX);
    if (!ans) {
        send_fetch_refusal(h, p->id, req, NODUS_STFETCH_REF_FAULT);
        return;
    }
    h->st.disk_reads++;
    c = nlsh_file_piece(h->seg_dir, req, ans, NODUS_STFETCH_MSG_MAX, &al);
    if (c == NODUS_STFETCH_OK) {
        if (nodus_p2p_host_send_now(&h->host, p->id, NLSH_CH_STFETCH, ans, al))
            h->st.files_answered++;
        else
            h->st.files_dropped_no_room++;
    } else {
        send_fetch_refusal(h, p->id, req, c);
    }
    free(ans);
}

static void r_recv_73(void *ctx, cmt_p2p_peer_t *src, uint8_t ch_id,
                      const uint8_t *msg, size_t len) {
    nlsh_t *h = ctx;
    peer_t *p = peer_find(h, cmt_p2p_peer_id(src));
    nodus_stfetch_req_t req;
    int64_t now;
    (void)ch_id;
    if (!p) return;
    if (!msg || len == 0) { stop_peer(h, src, NLSH_STOP_0X73); return; }
    now = h->p.embed.mono_ns(h->p.embed.user);
    if (msg[0] == NODUS_STFETCH_KIND_ANS) {   /* the answers of this node's own
                                               * fetch (nodus_light_storage_files) */
        if (h->files) {
            if (nlsf_on_message(h->files, p->id, msg, len, now) != 0)
                stop_peer(h, src, NLSH_STOP_0X73);
        } else {
            nodus_stfetch_ans_view_t a;
            if (nodus_stfetch_ans_decode(msg, len, &a) != 0)
                stop_peer(h, src, NLSH_STOP_0X73);
        }
        return;
    }
    if (msg[0] != NODUS_STFETCH_KIND_REQ ||
        nodus_stfetch_req_decode(msg, len, &req) != 0) {
        stop_peer(h, src, NLSH_STOP_0X73);
        return;
    }
    /* one answer in flight per peer, and only while the send queue has room:
     * the channel's queue holds ONE message that may wait. A request that finds
     * it busy (an answer, or this node's own request to that peer, not yet
     * out) is kept, one per peer, and answered within NLSH_FILE_PEND_NS: the
     * asker would otherwise wait its whole 10 s and go to the next peer. */
    if (!cmt_p2p_peer_can_send(src, NLSH_CH_STFETCH)) {
        if (p->pend73) h->st.files_dropped_no_room++;   /* a newer one replaces */
        p->pend73 = 1;
        p->pend_req = req;
        p->pend_ns = now;
        return;
    }
    p->pend73 = 0;
    serve_file(h, p, &req, now);
}

/* Requests that found the queue busy: answered when it has room, dropped when
 * they have waited too long. */
static void poll_pending(nlsh_t *h, int64_t now) {
    for (size_t i = 0; i < NLSH_PEERS_MAX; i++) {
        peer_t *p = &h->peers[i];
        cmt_p2p_peer_t *src;
        if (!p->used || !p->pend73) continue;
        if (now - p->pend_ns >= NLSH_FILE_PEND_NS) {
            p->pend73 = 0;
            h->st.files_pending_dropped++;
            continue;
        }
        src = peer_ptr(h, p->id);
        if (!src) { p->pend73 = 0; continue; }
        if (!cmt_p2p_peer_can_send(src, NLSH_CH_STFETCH)) continue;
        p->pend73 = 0;
        h->st.files_pending_served++;
        serve_file(h, p, &p->pend_req, now);
    }
}

/* ── 2. reachability ─────────────────────────────────────────────────── */

/** CHOSEN: a non-member checker serves one request in 60 s
 *  (NODUS_P2P_REACH_OTHER_INTERVAL_NS): an undecided round is asked again
 *  after a little more than that. */
#define NLSH_REACH_RETRY_NS   (65LL * 1000000000LL)
/** CHOSEN: how long a round is given to answer (each dial takes 5 s, 8 places,
 *  the queue for a stranger is 60 s: a decided verdict needs 4 answers). */
#define NLSH_REACH_ROUND_NS   (20LL * 1000000000LL)
/** CHOSEN: a closed port is looked at again this often (it may have been
 *  opened), while no checker is going to dial by itself (reach_tick). */
#define NLSH_REACH_RECHECK_NS (300LL * 1000000000LL)

static size_t connected_checkers(nlsh_t *h, char (*ids)[CMT_P2P_ID_CAP],
                                 size_t cap) {
    size_t n = 0;
    int pc = nodus_p2p_host_peer_count(&h->host);
    for (int i = 0; i < pc && n < cap; i++) {
        char id[CMT_P2P_ID_CAP];
        const ent_t *e;
        if (!nodus_p2p_host_peer_id_at(&h->host, i, id)) continue;
        e = snap_find_id(h, id);
        if (e && e->pin) snprintf(ids[n++], CMT_P2P_ID_CAP, "%s", id);
    }
    return n;
}

/* The verdict over the answers held now (plan 5.8: "4 and 4, everything else
 * unknown", nodus_reach_verdict). Latched by the caller at the end of a round:
 * after it the open requests are closed so that the per-epoch question of mode
 * 1 can take their place. */
static nlsh_verdict_t reach_verdict_read(nlsh_t *h) {
    nodus_reach_answer_t a[NODUS_P2P_DIAL_LIST_MAX];
    int n = nodus_p2p_reach_answers(&h->host, a, NODUS_P2P_DIAL_LIST_MAX);
    nlsh_verdict_t v = NLSH_V_UNKNOWN;
    h->checkers = n;
    if (n > 0) {         /* the counts of the last look that held answers */
        memset(h->code_n, 0, sizeof(h->code_n));
        for (int i = 0; i < n; i++) {
            unsigned c = a[i].code;
            if (c == NODUS_REACH_CODE_REACHED && !a[i].confirmed)
                c = NODUS_REACH_CODE_FAULT;
            if (c <= NODUS_REACH_CODE_MAX) h->code_n[c]++;
        }
    }
    for (int i = 0; i < n && v != NLSH_V_REACHABLE; i++) {
        nodus_reach_verdict_t r = nodus_reach_verdict(a, n, a[i].ip, a[i].port);
        if (r == NODUS_REACH_VERDICT_REACHABLE) {
            cmt_p2p_ip_t ip;
            uint8_t v4[4];
            v = NLSH_V_REACHABLE;
            memset(&ip, 0, sizeof(ip));
            memcpy(ip.b, a[i].ip, 16);
            ip.len = 16;
            if (cmt_p2p_ip_to4(&ip, v4)) {
                snprintf(h->ip, sizeof(h->ip), "%u.%u.%u.%u", v4[0], v4[1],
                         v4[2], v4[3]);
                h->port = a[i].port;
                h->have_addr = 1;
            }
        } else if (r == NODUS_REACH_VERDICT_UNREACHABLE) {
            v = NLSH_V_CLOSED;
        }
    }
    return v;
}

/* A new address is taken only when mode 0 says reachable for it: the verdict
 * is about exactly the address the checkers saw. */
static void reach_take_address(nlsh_t *h) {
    if (h->verdict != NLSH_V_REACHABLE || !h->have_addr) return;
    /* once per address: every set signs a record with the next sequence
     * number */
    if (h->set_port == h->port && strcmp(h->set_ip, h->ip) == 0) return;
    if (nodus_p2p_host_set_own_address(&h->host, h->ip, h->port) == 0) {
        snprintf(h->set_ip, sizeof(h->set_ip), "%s", h->ip);
        h->set_port = h->port;
        h->st.addr_set++;
        QGP_LOG_INFO(LOG_TAG, "own address is now %s:%u", h->ip,
                     (unsigned)h->port);
        /* the checkers are asked again in mode 1 for the new record by
         * nodus_p2p_reach_epoch_tick by itself (a newer own record) */
    }
}

/* One checker's open request is the one slot of that peer on the reach module:
 * a request of mode 0 and the per-epoch question of mode 1 share it, and a
 * slot asked in this epoch is not asked again by nodus_p2p_reach_epoch_tick.
 * So a round of mode 0 ends by CLOSING its requests (after the verdict is
 * latched), and mode 1 runs only while no round is open, and only once this
 * node has a record of its own to be dialled to (pkg 9 A3). */
static void reach_close_round(nlsh_t *h, char (*ids)[CMT_P2P_ID_CAP],
                              size_t n) {
    for (size_t i = 0; i < n; i++) nodus_p2p_reach_ask_close(&h->host, ids[i]);
    h->round_open = 0;
}

static void reach_tick(nlsh_t *h, int64_t now) {
    char ids[NODUS_P2P_DIAL_LIST_MAX][CMT_P2P_ID_CAP];
    size_t n = connected_checkers(h, ids, NODUS_P2P_DIAL_LIST_MAX);
    /* "after all connections broke together": every checker gone at once */
    if (n == 0 && h->had_checkers) h->want_mode0 = 1;
    h->had_checkers = n > 0;
    /* A port that closes while the program runs: the answers of the epoch
     * question in mode 1 are about the RECORDED address, which is this node's
     * own. Outside a round the verdict is read over them for exactly that
     * address (4 and 4; everything else leaves the verdict as it is). CLOSED
     * from here starts the schedule of rechecks of mode 0. Read before the timers
     * below: the last answer that says "reached" also ends the dials to come. */
    if (!h->round_open && h->host.have_own_addr) {
        nodus_reach_answer_t a[NODUS_P2P_DIAL_LIST_MAX];
        int na = nodus_p2p_reach_answers(&h->host, a, NODUS_P2P_DIAL_LIST_MAX);
        if (na > 0) {
            nodus_reach_verdict_t r = nodus_reach_verdict(
                a, na, h->host.own_ip.b, h->host.own_port);
            if (r == NODUS_REACH_VERDICT_UNREACHABLE &&
                h->verdict != NLSH_V_CLOSED) {
                h->verdict = NLSH_V_CLOSED;
                h->mode0_at_ns = now;
                QGP_LOG_WARN(LOG_TAG, "PORT CLOSED: the checkers cannot reach "
                             "the recorded address");
            } else if (r == NODUS_REACH_VERDICT_REACHABLE) {
                h->verdict = NLSH_V_REACHABLE;
            }
        }
    }
    if (!h->round_open) {
        /* The checkers repeat a failed dial of the record's address themselves
         * (a quarter of an epoch later, 3 dials for one address and 6 for one
         * member in an epoch, plan 5.8), and the pay of the epoch hangs on
         * exactly that repeat: a check in mode 0 would take its place in the
         * checker's queue and use up its dials. So the timers wait until no such
         * dial is to come. */
        if (!nodus_p2p_reach_record_pending(&h->host)) {
            if (h->verdict == NLSH_V_CLOSED && h->mode0_at_ns &&
                now - h->mode0_at_ns >= NLSH_REACH_RECHECK_NS)
                h->want_mode0 = 1;
            if (h->verdict == NLSH_V_UNKNOWN && h->mode0_at_ns &&
                now - h->mode0_at_ns >= NLSH_REACH_RETRY_NS)
                h->want_mode0 = 1;
        }
        /* "if a light node is asked for the bytes, its address has changed": the
         * checkers see another address than the record's (plan 5.8). After a change
         * the connections end one after the other, so this is the usual way to
         * notice it. As many as a verdict needs must see the same one: a single
         * checker could otherwise make this node use up its dials at all others. */
        if (nodus_p2p_reach_other_address(&h->host) >= NODUS_REACH_VERDICT_MIN &&
            (h->mode0_at_ns == 0 || now - h->mode0_at_ns >= NLSH_REACH_RETRY_NS))
            h->want_mode0 = 1;
        if (h->want_mode0) {                    /* a new round                */
            h->want_mode0 = 0;
            h->round++;
            h->round_open = 1;
            h->mode0_at_ns = now;
        }
    }
    if (h->round_open) {
        nlsh_verdict_t v;
        /* every checker that is connected during the round is asked once in
         * it: the dial list connects them one after the other */
        for (size_t i = 0; i < n; i++) {
            peer_t *p = peer_find(h, ids[i]);
            if (!p || p->round_asked == h->round) continue;
            if (nodus_p2p_reach_ask(&h->host, ids[i], 0, h->listen_port,
                                    NULL) == 0) {
                p->round_asked = h->round;
                h->st.checks_mode0++;
            }
        }
        v = reach_verdict_read(h);
        if (v != NLSH_V_UNKNOWN) {
            h->verdict = v;                     /* decided: latched           */
            reach_take_address(h);
            reach_close_round(h, ids, n);
        } else if (now - h->mode0_at_ns >= NLSH_REACH_ROUND_NS) {
            h->verdict = NLSH_V_UNKNOWN;        /* the round gave no verdict  */
            reach_close_round(h, ids, n);
        }
    }
    /* mode 1, once per epoch of each checker: the tick leaves a checker whose
     * open entry is a mode-0 request alone until reach_close_round closes it,
     * and asks nobody without an own record */
    nodus_p2p_reach_epoch_tick(&h->host);
}

static void reach_drain_events(nlsh_t *h) {
    nodus_p2p_reach_event_t ev;
    while (nodus_p2p_reach_next_event(&h->host, &ev)) {
        /* the answers of the checkers are read from the held answers
         * (nodus_p2p_reach_answers); a record event moves a lookup of the
         * fetch of assigned files on */
        if (h->files)
            nlsf_on_event(h->files, &ev, h->p.embed.mono_ns(h->p.embed.user));
    }
}

void nlsh_reach_get(nlsh_t *h, nlsh_reach_t *out) {
    memset(out, 0, sizeof(*out));
    if (!h) return;
    out->verdict = h->verdict;
    out->have_addr = h->have_addr;
    snprintf(out->ip, sizeof(out->ip), "%s", h->ip);
    out->port = h->port;
    out->checkers = h->checkers;
    memcpy(out->code_n, h->code_n, sizeof(out->code_n));
}

void nlsh_reach_request(nlsh_t *h) {
    if (h) h->want_mode0 = 1;
}

/* ── the pass ────────────────────────────────────────────────────────── */

static void free_pins(nlsh_t *h) {
    free(h->pins);
    h->pins = NULL;
    h->n_pins = 0;
}

/* The verified validators and pins: when their generation changes, the copy,
 * the snapshot and the dial list are replaced. Returns 1 when they changed. */
static int refresh_pins(nlsh_t *h) {
    uint64_t gen;
    nlsh_pinned_t *np = NULL;
    size_t nn = 0;
    if (!h->p.embed.pinned_gen || !h->p.embed.pinned_get) return 0;
    gen = h->p.embed.pinned_gen(h->p.embed.user);
    if (h->pin_loaded && gen == h->pin_gen) return 0;
    if (h->p.embed.pinned_get(h->p.embed.user, &np, &nn) != 0) return 0;
    h->pin_loaded = 1;
    h->pin_gen = gen;
    free_pins(h);
    h->pins = np;
    h->n_pins = nn;
    return 1;
}

/* Acquire this pass's context; rebuild the snapshot when the context or the
 * pins changed; tell the host the sets changed. */
static void refresh_view(nlsh_t *h) {
    nls_ctx_t *c = nls_acquire(h->p.hub);
    int pins_changed;
    int ctx_changed = c != h->cur;
    snap_t ns;
    if (c && c == h->cur) {
        nls_ctx_release(c);                  /* the same one: drop the extra */
        c = h->cur;
    }
    pins_changed = refresh_pins(h);
    if (h->owed) pins_changed = 1;        /* a rebuild that failed is owed    */
    if (!ctx_changed && !pins_changed) return;
    if (snap_build(&ns, h->pins, h->n_pins, c) != 0) {
        /* out of memory: fail closed. The old rows may point into the pins
         * just replaced, so nobody is eligible until the snapshot is built;
         * the rebuild (and the dial list) is owed and tried every pass. */
        free(h->snap.e);
        h->snap.e = NULL;
        h->snap.n = 0;
        h->owed = 1;
        if (ctx_changed && c) nls_ctx_release(c);
        return;
    }
    h->owed = 0;
    {
        /* who joined: in the new snapshot, not in the old one */
        char (*joined)[CMT_P2P_ID_CAP] = NULL;
        int nj = 0;
        int changed = !snap_equal(&h->snap, &ns);
        if (changed && ns.n > 0)
            joined = malloc(ns.n * sizeof(*joined));
        for (size_t i = 0; joined && i < ns.n; i++)
            if (ns.e[i].member && !snap_find(&h->snap, ns.e[i].pre)) {
                prefix_to_id(ns.e[i].pre, joined[nj++]);
            }
        {   /* the host reads the new rows from here on */
            snap_t old = h->snap;
            nls_ctx_t *oldc = h->cur;
            h->snap = ns;
            if (ctx_changed) {
                h->cur = c;
                /* before the old context is released: the fetch of assigned
                 * files holds a borrowed pointer and closes a build whose k
                 * left the hold list */
                if (h->files) nlsf_set_context(h->files, c);
            }
            if (h->host_init && changed) {
                h->st.sets_changed++;
                (void)nodus_p2p_host_sets_changed(&h->host,
                                                  (const char (*)[CMT_P2P_ID_CAP])joined,
                                                  nj);
            }
            if (h->host_init) {
                /* the own record only while this node is in a frozen set */
                int in_set = 0;
                if (c && c->sa) {
                    const nodus_sa_set_t *ss[2] = {
                        c->sa->have_set_h ? &c->sa->set_h : NULL,
                        c->sa->have_set_prev ? &c->sa->set_prev : NULL };
                    for (int s = 0; s < 2 && !in_set; s++)
                        for (size_t i = 0; ss[s] && i < ss[s]->n && !in_set; i++)
                            in_set = memcmp(ss[s]->fp[i], h->me, 64) == 0;
                }
                const bool was = h->host.self_bonded;
                h->host.self_bonded = in_set != 0;
                /* a node that connected before it was in a frozen set has
                 * pushed nothing (the push found "not bonded"): the peer
                 * exchange is told, as the witness does when its own row
                 * turns bonded (nodus_witness_p2p.c, refresh_bonded) */
                if (h->host.self_bonded && !was && h->host.pex)
                    cmt_p2p_pex_own_record_changed(h->host.pex);
            }
            free(old.e);
            if (ctx_changed && oldc) nls_ctx_release(oldc);
        }
        free(joined);
    }
    if (pins_changed && h->host_started) {
        const char *addrs[NODUS_P2P_DIAL_LIST_MAX];
        int na = 0;
        for (size_t i = 0; i < h->n_pins && na < NODUS_P2P_DIAL_LIST_MAX; i++)
            if (h->pins[i].addr[0]) addrs[na++] = h->pins[i].addr;
        (void)nodus_p2p_host_set_dial_list(&h->host, addrs, na);
    }
}

/* The validators and pins are asked for their height; the answers are the hint of
 * the chain's height. How often: nlsh_status_ask_gap_ns (once a minute inside an
 * epoch, every 10 s and then every 2 s before the next one begins). */
static void status_asks(nlsh_t *h, int64_t now) {
    const uint64_t E = h->p.epoch_length;
    const uint64_t mine = own_height(h);
    for (size_t i = 0; i < NLSH_PEERS_MAX; i++) {
        peer_t *p = &h->peers[i];
        const ent_t *e;
        if (!p->used) continue;
        e = snap_find_id(h, p->id);
        if (!e || !e->pin) continue;
        if (now - p->status_asked_ns <
            nlsh_status_ask_gap_ns(p->have_status, p->height, mine, E))
            continue;
        ask_status(h, p, now);
    }
}

/* The height the connected validators and pins announce, handed to the hub for
 * the chain thread. Nothing is handed over while no answer is fresh: the hub
 * keeps its value and its stamp, so that the silence of the validators shows. */
static void announce_note(nlsh_t *h, int64_t now) {
    nlsh_ann_peer_t v[NLSH_PEERS_MAX];
    size_t n = 0;
    int64_t newest = -1;
    uint64_t med;
    for (size_t i = 0; i < NLSH_PEERS_MAX; i++) {
        const peer_t *p = &h->peers[i];
        const ent_t *e;
        if (!p->used || !p->have_status) continue;
        e = snap_find_id(h, p->id);
        if (!e || !e->pin) continue;
        v[n].have = 1;
        v[n].height = p->height;
        v[n].answered_ns = p->status_ns;
        n++;
    }
    med = nlsh_announced_height(v, n, now, &newest);
    if (med) nls_note_announced(h->p.hub, med, newest);
}

/* "3 of 7" for `status`: the files on disk against the retention window. */
static void count_disk(nlsh_t *h) {
    uint64_t *on = NULL;
    size_t n, of = 0, have;
    if (!h->cur) return;
    n = nlsh_disk_files(h->seg_dir, h->cur, &on);
    have = nodus_retain_count(on, n, h->cur->sa && h->cur->sa->n_seg
                                         ? h->cur->sa->seg[h->cur->sa->n_seg - 1].k
                                         : 0, &of);
    free(on);
    nls_status_set_disk(h->p.hub, (uint32_t)have, (uint32_t)of);
}

/* Once per context, which the chain thread publishes only after a refresh that
 * verified completely: the deletion loop of 5.10, then "3 of 7" for `status`.
 * The build of a k that is no longer assigned was closed when the context was
 * taken (nlsf_set_context), so nothing named for deletion is open, and the
 * partial file it left goes with the complete ones; the open one, if any, is
 * passed as busy all the same. A failed delete is logged and
 * stops nothing; a failed WRITE (the files module) stops building until the
 * next context or for NLSH_DISK_RETRY_NS (nlsh_poll), whichever comes first. */
static void maintain_disk(nlsh_t *h) {
    unsigned deleted = 0;
    uint64_t busy[1];
    size_t n_busy = 0;
    if (!h->cur || h->cur == h->disk_ctx) return;
    h->disk_ctx = h->cur;
    if (h->files && nlsf_open_k(h->files)) busy[n_busy++] = nlsf_open_k(h->files);
    (void)nlsh_delete_step(h->p.hub, h->cur, &h->caps, 1, h->seg_dir, h->me,
                           busy, n_busy, &deleted);
    count_disk(h);
    h->st.deleted += deleted;
}

/* "Light client locked after an attack: closes the 4004 host until the
 * operator clears it" (and the rows that refuse the role): the listener is
 * shut, every peer is dropped (an empty snapshot makes nobody eligible) and the
 * host is no longer polled. It stays closed: the operator's clearing restarts
 * the storage role, which builds a new object. */
static void close_host(nlsh_t *h) {
    if (h->closed) return;
    h->closed = 1;
    nlsb_free(h->fresh);              /* calls no row; its files resume       */
    h->fresh = NULL;
    /* the adapter of the fetch borrows the host: it goes first */
    nlsf_free(h->files);
    h->files = NULL;
    /* the whole 4004 host goes: the listener, every connection (the peers see
     * it end), the worker threads, the pool. Every accessor answers the
     * neutral value afterwards (nlsh_host NULL, nlsh_port the port that was). */
    if (h->host_init) nodus_p2p_host_free(&h->host);
    h->host_init = 0;
    h->host_started = 0;
    free(h->snap.e);
    h->snap.e = NULL;
    h->snap.n = 0;
    for (size_t i = 0; i < NLSH_PEERS_MAX; i++) memset(&h->peers[i], 0, sizeof(h->peers[i]));
}

/* A write error stops building (5.10). The time is stamped when the flag goes
 * from 0 to 1 only: the files module reports the same error on every pass until
 * it is cleared, and a stamp that moved with it would never run out. */
static void disk_error_set(nlsh_t *h, int64_t now) {
    if (h->disk_error) return;
    h->disk_error = 1;
    h->disk_error_ns = now;
}

/* The next context, or NLSH_DISK_RETRY_NS after the error: the files module's
 * own flag goes with the host's. */
static void disk_error_clear(nlsh_t *h) {
    h->disk_error = 0;
    if (h->files) nlsf_clear_error(h->files);
}

void nlsh_poll(nlsh_t *h, int timeout_ms) {
    nls_status_t st;
    nlsh_decide_in_t in;
    int64_t now;
    if (!h || !h->host_started || h->closed) return;
    refresh_view(h);
    /* "the next context tries again", or a minute after the error (a context
     * comes once per epoch): the write error goes BEFORE the caps of this pass
     * are decided. With it they allow no deletion, and on a full disk the
     * deletion of what is not assigned any more is what makes room. */
    if (h->disk_error &&
        h->p.embed.mono_ns(h->p.embed.user) - h->disk_error_ns >= NLSH_DISK_RETRY_NS)
        disk_error_clear(h);
    if (h->cur && h->cur != h->disk_ctx) disk_error_clear(h);
    nls_status_get(h->p.hub, &st);
    memset(&in, 0, sizeof(in));
    in.state = st.state;
    in.have_ctx = h->cur != NULL;
    in.verdict = h->verdict;
    in.disk_error = h->disk_error;
    in.db_failed = st.db_failed;
    h->caps = nlsh_decide(&in);
    h->st.caps = h->caps;
    h->st.disk_error = h->disk_error;
    if (!h->caps.listener) {      /* locked, or the role is refused: closed */
        close_host(h);
        return;
    }
    maintain_disk(h);
    /* before anything is answered from this context: a segment it shows
     * published for the first time was built from fresh blocks before, and is
     * held from now on (without this the probes that waited for the context
     * were all answered "not held") */
    if (h->fresh) nlsb_record(h->fresh, h->cur, h->caps.build);
    (void)nodus_p2p_host_poll(&h->host, timeout_ms);
    now = h->p.embed.mono_ns(h->p.embed.user);
    reach_drain_events(h);
    reach_tick(h, now);
    poll_held(h, now);
    poll_pending(h, now);
    status_asks(h, now);
    announce_note(h, now);
    /* the fresh blocks BEFORE the assigned files: both write seg-k.dat.tmp, and
     * the files module lets go of a k in the pass in which it is claimed */
    if (h->fresh) {
        nlsb_stats_t bs;
        nlsb_pass(h->fresh, h->cur, h->caps.build, h->caps.fresh, now);
        nlsb_stats(h->fresh, &bs);
        if (bs.builds_finished + bs.recorded != h->fresh_seen) {
            h->fresh_seen = bs.builds_finished + bs.recorded;
            count_disk(h);
        }
    }
    if (h->files) {
        nlsf_stats_t fs;
        nlsf_poll(h->files, h->caps.build, now);
        if (nlsf_write_error(h->files))                     /* 5.10: stops building */
            disk_error_set(h, h->p.embed.mono_ns(h->p.embed.user));
        nlsf_stats(h->files, &fs);
        if (fs.files_done != h->files_seen) {      /* a file was completed: */
            h->files_seen = fs.files_done;         /* "3 of 7" is counted again */
            count_disk(h);
        }
    }
}

/* ── the rows of the fresh-block module ──────────────────────────────── */

static int fb_send(void *u, const char *id, const uint8_t *msg, size_t len) {
    nlsh_t *h = u;
    peer_t *p = peer_find(h, id);
    cmt_bsync_msg_t m;
    if (!p || !nodus_p2p_host_send(&h->host, id, NLSH_CH_BLOCKSYNC, msg, len))
        return -1;
    /* its StatusRequest is one that status_asks need not send again */
    cmt_bsync_msg_init(&m);
    if (cmt_bsync_msg_unmarshal(msg, len, &m) == CMT_OK &&
        m.kind == CMT_BSYNC_MSG_STATUS_REQUEST) {
        p->status_asked_ns = h->p.embed.mono_ns(h->p.embed.user);
        h->st.status_asked++;
    }
    cmt_bsync_msg_release(&m);
    return 0;
}

static void fb_close_peer(void *u, const char *id, int code, int detail,
                          uint64_t height) {
    nlsh_t *h = u;
    cmt_p2p_peer_t *src = peer_ptr(h, id);
    (void)code; (void)detail; (void)height;            /* logged by the module */
    if (src) stop_peer(h, src, NLSH_STOP_0X40);
}

/* the verified validators and pins that are connected; a member answers no
 * status request (plan 5.6, errata) and is not listed */
static size_t fb_peers(void *u, char (*ids)[NLSB_PEER_ID_MAX], size_t cap) {
    nlsh_t *h = u;
    size_t n = 0;
    for (size_t i = 0; i < NLSH_PEERS_MAX && n < cap; i++) {
        const ent_t *e;
        if (!h->peers[i].used) continue;
        e = snap_find_id(h, h->peers[i].id);
        if (e && e->pin)
            snprintf(ids[n++], NLSB_PEER_ID_MAX, "%s", h->peers[i].id);
    }
    return n;
}

static int fb_light_block(void *u, uint64_t height, uint8_t **bytes, size_t *len) {
    nlsh_t *h = u;
    return h->p.embed.light_block(h->p.embed.user, height, bytes, len);
}

/* a write that failed stops building until the next context or a minute later
 * (5.10); what the database refused stops the module itself */
static void fb_report(void *u, nlsb_rep_t what, uint64_t height) {
    nlsh_t *h = u;
    (void)height;
    if (what == NLSB_REP_SPAN_WRITE || what == NLSB_REP_BUILD_IO)
        disk_error_set(h, h->p.embed.mono_ns(h->p.embed.user));
}

void nlsh_test_disk_error(nlsh_t *h) {
    if (h) disk_error_set(h, h->p.embed.mono_ns(h->p.embed.user));
}

static bool host_claimed(void *ctx, uint64_t k) {
    nlsh_t *h = ctx;
    if (h->p.claimed && h->p.claimed(h->p.claimed_ctx, k)) return true;
    return h->fresh && nlsb_claims(h->fresh, k);
}

/* ── new / start / free ──────────────────────────────────────────────── */

static const cmt_p2p_ch_desc_t k_d40 = {
    .id = NLSH_CH_BLOCKSYNC, .priority = 5, .send_queue_capacity = 1000,
    .recv_buffer_capacity = 50 * 4096,
    .recv_message_capacity = (int)NLSH_BLOCKSYNC_MSG_MAX };
static const cmt_p2p_ch_desc_t k_d72 = {
    .id = NLSH_CH_STPROBE, .priority = 1, .send_queue_capacity = 4,
    .recv_buffer_capacity = 0,
    .recv_message_capacity = (int)NODUS_STPROBE_MSG_MAX };
/* 0x73: a peer has ONE answer in flight: the serving side answers only while
 * the queue has nothing waiting (cmt_p2p_peer_can_send counts against 1, r_recv_73).
 * The second place is for this node's own request to that peer (the fetch of
 * assigned files), which only the `send` row of nodus_light_storage_files uses:
 * an answer just queued does not cost the request a rotation and, with a single
 * holder, 30 s. */
static const cmt_p2p_ch_desc_t k_d73 = {
    .id = NLSH_CH_STFETCH, .priority = 1, .send_queue_capacity = 2,
    .recv_buffer_capacity = 0,
    .recv_message_capacity = (int)NODUS_STFETCH_MSG_MAX };

nlsh_t *nlsh_new(const nlsh_params_t *p) {
    nlsh_t *h;
    nodus_p2p_host_params_t prm;
    nodus_p2p_reach_cfg_t rc;
    if (!p || !p->identity || !p->chain_id || !p->hub || !p->seg_dir ||
        !p->embed.mono_ns || !p->embed.wall_ms || p->epoch_length == 0 ||
        strlen(p->seg_dir) >= sizeof(h->seg_dir))
        return NULL;
    h = calloc(1, sizeof(*h));
    if (!h) return NULL;
    h->peers = calloc(NLSH_PEERS_MAX, sizeof(*h->peers));
    if (!h->peers) { free(h); return NULL; }
    h->p = *p;
    snprintf(h->seg_dir, sizeof(h->seg_dir), "%s", p->seg_dir);
    memcpy(h->me, p->identity->node_id.bytes, 64);
    h->d40[0] = k_d40;
    h->d72[0] = k_d72;
    h->d73[0] = k_d73;
    (void)refresh_pins(h);
    if (snap_build(&h->snap, h->pins, h->n_pins, NULL) != 0) goto fail;

    nodus_p2p_config_default(&h->cfg);
    h->cfg.pex = true;
    h->cfg.addr_book_strict = !p->test_lax;
    h->cfg.allow_duplicate_ip = false;
    /* dial list 144 + PEX 10 + holders 8 (plan 5.7) */
    h->cfg.max_num_outbound_peers = NODUS_P2P_DIAL_LIST_MAX + 10 + 8;

    h->chans[0] = NLSH_CH_BLOCKSYNC;
    h->chans[1] = NLSH_CH_STPROBE;
    h->chans[2] = NLSH_CH_STFETCH;
    h->reactors[0] = (cmt_p2p_reactor_t){ .name = "LSBSYNC", .ctx = h,
        .get_channels = chan_40, .add_peer = r_add_peer,
        .remove_peer = r_remove_peer, .receive = r_recv_40 };
    h->reactors[1] = (cmt_p2p_reactor_t){ .name = "LSPROBE", .ctx = h,
        .get_channels = chan_72, .add_peer = r_nop_add,
        .remove_peer = r_nop_remove, .receive = r_recv_72 };
    h->reactors[2] = (cmt_p2p_reactor_t){ .name = "LSFETCH", .ctx = h,
        .get_channels = chan_73, .add_peer = r_nop_add,
        .remove_peer = r_nop_remove, .receive = r_recv_73 };

    memset(&prm, 0, sizeof(prm));
    prm.identity = p->identity;
    prm.chain_id = p->chain_id;
    prm.cfg = &h->cfg;
    prm.listen_ip = p->listen_ip;
    prm.listen_port = p->listen_port;
    prm.external_ip = p->external_ip ? p->external_ip : "";
    prm.data_path = p->data_path;
    prm.seq_dir = p->seq_dir;
    prm.open_listener = true;
    prm.reach_channel = true;
    prm.channels = h->chans;
    prm.n_channels = 3;
    prm.reactors = h->reactors;
    prm.n_reactors = 3;
    prm.policy.ctx = h;
    prm.policy.bonded_pubkey = pol_bonded_pubkey;
    prm.policy.bonded_count = pol_bonded_count;
    prm.policy.peer_class = pol_peer_class;
    prm.policy.is_member = pol_is_member;
    nodus_p2p_budget_light(&prm.budget);
    h->host_init = 1;           /* nodus_p2p_host_free is safe from here on  */
    if (nodus_p2p_host_init(&h->host, &prm) != 0) goto fail;
    if (p->test_dial_src && p->test_dial_src[0] &&
        nodus_p2p_host_set_dial_source(&h->host, p->test_dial_src) != 0)
        goto fail;

    memset(&rc, 0, sizeof(rc));
    rc.events = true;
    rc.epoch_len = p->epoch_length;
    rc.checker = false;          /* a light node only asks (plan 5.8)       */
    rc.pay_data = false;         /* "if a light node is asked for the bytes,
                                  * its address has changed. It does not pay" */
    rc.policy.ctx = h;
    rc.policy.is_member = reach_is_member;
    rc.policy.is_checker = reach_is_checker;
    rc.policy.height = reach_height;
    /* each checker is asked in ITS epoch, read from the height it announced on
     * 0x40 (status_asks keeps asking until it is in this node's epoch) */
    rc.policy.checker_height = nlsh_checker_height;
    if (nodus_p2p_reach_enable(&h->host, &rc) != 0) goto fail;
    if (p->db) {                 /* the assigned files need the database      */
        nlsf_cfg_t fc;
        memset(&fc, 0, sizeof(fc));
        fc.host = &h->host;
        fc.hub = p->hub;
        fc.seg_dir = h->seg_dir;
        memcpy(fc.me, h->me, 64);
        fc.db = nlsh_db_handle(p->db);
        fc.db_lock = nlsh_db_lock;
        fc.db_unlock = nlsh_db_unlock;
        fc.db_ctx = p->db;
        fc.is_asked = reach_is_checker;      /* a verified validator or a pin */
        fc.is_asked_ctx = h;
        fc.claimed = host_claimed;
        fc.claimed_ctx = h;
        h->files = nlsf_new(&fc);
        if (!h->files) goto fail;
        if (p->embed.light_block) {
            nlsb_cfg_t bc;
            memset(&bc, 0, sizeof(bc));
            bc.seg_dir = h->seg_dir;
            bc.hub = p->hub;
            bc.db = nlsh_db_handle(p->db);
            bc.hash_src = nlsh_db_hash_src(p->db);
            bc.db_lock = nlsh_db_lock;
            bc.db_unlock = nlsh_db_unlock;
            bc.db_ctx = p->db;
            bc.rows.user = h;
            bc.rows.send = fb_send;
            bc.rows.close_peer = fb_close_peer;
            bc.rows.peers = fb_peers;
            bc.rows.light_block = fb_light_block;
            bc.rows.report = fb_report;
            h->fresh = nlsb_new(&bc);
            if (!h->fresh) goto fail;
        }
    }
    h->want_mode0 = 1;           /* the check in mode 0 at start (5.8)      */
    return h;
fail:
    nlsh_free(h);
    return NULL;
}

int nlsh_start(nlsh_t *h) {
    if (!h || !h->host_init || h->host_started) return -1;
    if (nodus_p2p_host_start(&h->host) != 0) return -1;
    h->host_started = 1;
    h->listen_port = nodus_p2p_host_listen_port(&h->host);  /* the port asked
                                                             * about in mode 0 */
    refresh_view(h);
    {   /* the dial list: the verified validators and pins */
        const char *addrs[NODUS_P2P_DIAL_LIST_MAX];
        int na = 0;
        for (size_t i = 0; i < h->n_pins && na < NODUS_P2P_DIAL_LIST_MAX; i++)
            if (h->pins[i].addr[0]) addrs[na++] = h->pins[i].addr;
        if (na > 0 && nodus_p2p_host_set_dial_list(&h->host, addrs, na) != 0)
            return -1;
    }
    return 0;
}

void nlsh_free(nlsh_t *h) {
    if (!h) return;
    nlsb_free(h->fresh);
    h->fresh = NULL;
    nlsf_free(h->files);          /* its adapter borrows the host: first       */
    h->files = NULL;
    if (h->host_init) nodus_p2p_host_free(&h->host);
    if (h->cur) nls_ctx_release(h->cur);
    free(h->snap.e);
    free_pins(h);
    free(h->peers);
    free(h);
}

nlsf_t *nlsh_files(nlsh_t *h) { return h ? h->files : NULL; }
nlsb_t *nlsh_fresh(nlsh_t *h) { return h ? h->fresh : NULL; }

const uint8_t *nlsh_me(const nlsh_t *h) { return h ? h->me : NULL; }
uint16_t nlsh_port(const nlsh_t *h) {
    return h ? h->listen_port : 0;
}
nodus_p2p_host_t *nlsh_host(nlsh_t *h) {
    return h && h->host_init ? &h->host : NULL;
}

void nlsh_stats(const nlsh_t *h, nlsh_stats_t *out) {
    int held = 0;
    memset(out, 0, sizeof(*out));
    if (!h) return;
    *out = h->st;
    for (size_t i = 0; i < NLSH_PEERS_MAX; i++)
        if (h->peers[i].used && h->peers[i].held) held++;
    out->held_now = held;
}
