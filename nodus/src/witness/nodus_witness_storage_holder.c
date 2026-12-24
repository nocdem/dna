/**
 * @file nodus_witness_storage_holder.c
 * @brief Storage reward v1 rev 4 (the ARCHIVE reward), package B2b-2 —
 *        the holder's runtime: must-hold, export, the 0x73 fetch client
 *        and serving side, deletion after the overlap. Contract:
 *        nodus_witness_storage_holder.h.
 *
 * Single-threaded: everything runs on the witness thread — the tick from
 * nodus_witness_tick, a message from the 4004 host's receive callback
 * (inside nodus_witness_p2p_poll on the same thread).
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "witness/nodus_witness_storage_holder.h"
#include "witness/nodus_witness_storage_segment.h"
#include "witness/nodus_witness_storage_fetch.h"
#include "witness/nodus_witness_storage_probe.h"   /* epoch_for_tip       */
#include "witness/nodus_witness_v2_storage.h"
#include "witness/nodus_witness_v2_produce.h"      /* tip height          */
#include "witness/nodus_witness_cmt_node.h"        /* the store           */
#include "witness/nodus_witness_p2p.h"             /* channel 0x73        */
#include "witness/nodus_witness_host.h"            /* this node's identity */
#include "storage/nodus_seg_fetch.h"               /* the fetch client     */

#include "dnac/dnac.h"
#include "dnac/cmt_conr.h"

#include "crypto/hash/qgp_sha3.h"
#include "crypto/utils/qgp_log.h"

#include <dirent.h>
#include <inttypes.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LOG_TAG "W_STHOLD"

enum { JOB_NONE = 0, JOB_SCAN, JOB_EXPORT, JOB_FETCH };

struct nodus_sthold_rt {
    int64_t   last_tick_ms;
    /* the assignment of epoch assign_H */
    bool      have_assign;
    uint64_t  assign_H;
    uint64_t *want;                     /* k ascending                   */
    uint8_t  *held;                     /* parallel: 1 = held            */
    size_t    n_want;
    uint64_t  no_export_k;              /* an export that failed: fetch  */
    /* the job */
    nodus_seg_build_t *job;
    int64_t   open_after_ms;            /* backoff after a node fault     */
    int       mode;
    int       next_mode;                /* after the resume scan         */
    /* the fetch client (storage/nodus_seg_fetch.h): created at the first
     * job that fetches, bound to the open build while the job fetches */
    nodus_seg_fetch_t *fetch;
    /* the 4004 host's dial / record / used rows for it (set by
     * nodus_witness_p2p_poll; NULL = only connected peers are asked) */
    nodus_seg_fetch_p2p_t *fetchp;
};

static int64_t mono_ms(void) {
    return nodus_p2p_mono_ns(NULL) / 1000000;
}

static int own_fp(nodus_witness_t *w, uint8_t out[64]) {
    if (!w->host || !w->host->identity) return -1;
    return qgp_sha3_512(w->host->identity->pk.bytes, NODUS_PK_BYTES, out)
               == 0 ? 0 : -1;
}

/* ══════════════════════════════════════════════════════════════════════
 * The directory
 * ════════════════════════════════════════════════════════════════════ */

int nodus_witness_sthold_dir(nodus_witness_t *w, char *out, size_t cap) {
    if (!w || !out || !w->data_path[0]) return -1;
    const char *name = w->config.segment_dir[0] ? w->config.segment_dir
                                                : NODUS_SEG_DIR_DEFAULT;
    if (strchr(name, '/') || strcmp(name, ".") == 0 ||
        strcmp(name, "..") == 0 ||
        strnlen(name, NODUS_SEG_DIR_NAME_MAX) >= NODUS_SEG_DIR_NAME_MAX)
        return -1;
    int n = snprintf(out, cap, "%s/%s", w->data_path, name);
    return (n < 0 || (size_t)n >= cap) ? -1 : 0;
}

/* ══════════════════════════════════════════════════════════════════════
 * Held, and of THIS chain
 * ════════════════════════════════════════════════════════════════════ */

/* A complete file of another chain (header). */
#define SH_OTHER_CHAIN 2

/* nodus_seg_held, plus the one question the file itself cannot answer:
 * header(last + 1) of the file names the block at the segment's last height;
 * the ledger's row there is this chain's. */
static int held_state(nodus_witness_t *w, const char *dir, uint64_t k) {
    nodus_seg_reader_t *r = NULL;
    const nodus_seg_hash_src_t src = nodus_seg_hash_src_ledger(w->db);
    const uint64_t last = k * (uint64_t)NODUS_SEG_COUNT;
    uint8_t own[64], *hb = NULL;
    cmt_pb_header_t *hd = NULL;
    size_t hl = 0;
    uint32_t np = 0;
    int ret = -1;
    int rc = nodus_seg_reader_open(dir, k, &r);
    if (rc != 0) return rc == 1 ? 0 : -1;
    hb = malloc(NODUS_SEG_HEADER_MAX);
    hd = calloc(1, sizeof(*hd));
    if (hb && hd && src.hash_at(src.ctx, last, own) == 0 &&
        nodus_seg_reader_get(r, last, hb, &hl, &np, 0, NULL, NULL) == 0 &&
        cmt_pb_header_unmarshal(hb, hl, hd) == CMT_OK)
        ret = hd->last_block_id.hash_len == 64 &&
              memcmp(hd->last_block_id.hash, own, 64) == 0 ? 1 : SH_OTHER_CHAIN;
    free(hd);
    free(hb);
    nodus_seg_reader_close(r);
    return ret;
}

int nodus_witness_sthold_held(nodus_witness_t *w, const char *dir, uint64_t k) {
    int st;
    if (!w || !w->db || !dir || k == 0) return -1;
    st = held_state(w, dir, k);
    return st == SH_OTHER_CHAIN ? 0 : st;
}

/* ══════════════════════════════════════════════════════════════════════
 * Must hold
 * ════════════════════════════════════════════════════════════════════ */

typedef struct {
    uint64_t k;
    uint8_t  root[64];
    uint64_t published;
} sh_seg_t;

/* Every published segment, k ASC (typed). *out malloc'd (NULL when none).
 * @return 0 / -1 */
static int segs_load(nodus_witness_t *w, sh_seg_t **out, size_t *n_out) {
    *out = NULL;
    *n_out = 0;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(w->db,
            "SELECT k, root, published_height FROM v2_storage_segments "
            "ORDER BY k ASC", -1, &st, NULL) != SQLITE_OK)
        return -1;
    size_t n = 0, cap = 16;
    sh_seg_t *s = malloc(cap * sizeof(*s));
    int rc, bad = 0;
    if (!s) { sqlite3_finalize(st); return -1; }
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        if (sqlite3_column_type(st, 0) != SQLITE_INTEGER ||
            sqlite3_column_int64(st, 0) < 1 ||
            sqlite3_column_type(st, 1) != SQLITE_BLOB ||
            sqlite3_column_bytes(st, 1) != 64 ||
            sqlite3_column_type(st, 2) != SQLITE_INTEGER ||
            sqlite3_column_int64(st, 2) < 1) {
            bad = 1;
            break;
        }
        if (n == cap) {
            sh_seg_t *ns = realloc(s, cap * 2 * sizeof(*s));
            if (!ns) { bad = 1; break; }
            s = ns;
            cap *= 2;
        }
        s[n].k = (uint64_t)sqlite3_column_int64(st, 0);
        memcpy(s[n].root, sqlite3_column_blob(st, 1), 64);
        s[n].published = (uint64_t)sqlite3_column_int64(st, 2);
        n++;
    }
    sqlite3_finalize(st);
    if (bad || rc != SQLITE_DONE) { free(s); return -1; }
    if (n == 0) { free(s); s = NULL; }
    *out = s;
    *n_out = n;
    return 0;
}

static bool in_holders(const nodus_storage_set_t *set, const uint8_t root[64],
                       const uint8_t me[64], int *err) {
    uint8_t hf[DNA_V2_STORAGE_HOLDERS][64];
    size_t nh = 0;
    if (set->count == 0) return false;
    if (nodus_witness_storage_holders(set, root, hf, &nh) != 0) {
        *err = 1;
        return false;
    }
    for (size_t j = 0; j < nh; j++)
        if (memcmp(hf[j], me, 64) == 0) return true;
    return false;
}

int nodus_witness_sthold_must_hold(nodus_witness_t *w, uint64_t H,
                                   const uint8_t me[64], uint64_t *ks,
                                   size_t cap, size_t *n_out) {
    if (!w || !w->db || !me || !n_out || (cap && !ks)) return -1;
    *n_out = 0;
    const uint64_t E = (uint64_t)DNAC_EPOCH_LENGTH;
    if (H == 0 || (H % E) != 0) return -1;
    nodus_storage_set_t *cur = calloc(1, sizeof(*cur));
    nodus_storage_set_t *prev = calloc(1, sizeof(*prev));
    sh_seg_t *segs = NULL;
    size_t n_segs = 0, n = 0;
    int ret = -1;
    if (!cur || !prev) goto done;
    int rc = nodus_witness_storage_set_get(w, H, cur);
    if (rc != 0) { ret = rc == 1 ? 1 : -1; goto done; }
    {
        /* HF-9 WP4: from generation 6 (H >= B1) the must-hold list is the
         * member's own assignment rows at H and H - E (O(own rows); at
         * H = B1 the previous relation is XOR(set(H - E)), computed
         * here node-locally) - the same two lines, no grace gate */
        const int g6 = nodus_witness_storage_gen6_at(w, H);
        if (g6 < 0) goto done;
        if (g6) {
            uint64_t *all = NULL;
            size_t na = 0;
            if (nodus_witness_storage_member_ks(w, H, me, &all, &na) != 0)
                goto done;
            if (na > cap) {          /* too small: say how much is needed */
                free(all);
                *n_out = na;
                goto done;
            }
            for (size_t i = 0; i < na; i++) ks[i] = all[i];
            free(all);
            *n_out = na;
            ret = 0;
            goto done;
        }
    }
    rc = H > E ? nodus_witness_storage_set_get(w, H - E, prev) : 1;
    if (rc < 0) goto done;
    if (rc == 1) prev->count = 0;
    if (segs_load(w, &segs, &n_segs) != 0) goto done;
    for (size_t s = 0; s < n_segs; s++) {
        int err = 0;
        bool want = in_holders(cur, segs[s].root, me, &err);
        if (!want && H > E && segs[s].published <= H - E)
            want = in_holders(prev, segs[s].root, me, &err);
        if (err) goto done;
        if (!want) continue;
        /* past `cap` the walk only counts: *n_out then says how many */
        if (n < cap) ks[n] = segs[s].k;
        n++;
    }
    *n_out = n;
    ret = n <= cap ? 0 : -1;
done:
    free(segs);
    free(prev);
    free(cur);
    return ret;
}

int nodus_witness_sthold_must_hold_alloc(nodus_witness_t *w, uint64_t H,
                                         const uint8_t me[64],
                                         uint64_t **ks_out, size_t *n_out) {
    uint64_t scratch = 0;
    size_t need = 0, got = 0;
    if (!ks_out || !n_out) return -1;
    *ks_out = NULL;
    *n_out = 0;
    int rc = nodus_witness_sthold_must_hold(w, H, me, &scratch, 0, &need);
    if (rc == 1) return 1;
    if (rc == 0) return 0;                   /* nothing to hold: empty     */
    if (need == 0) return -1;                /* a fault, not a long list   */
    uint64_t *ks = malloc(need * sizeof(*ks));
    if (!ks) return -1;
    rc = nodus_witness_sthold_must_hold(w, H, me, ks, need, &got);
    if (rc != 0 || got != need) {
        free(ks);
        return rc == 1 ? 1 : -1;
    }
    *ks_out = ks;
    *n_out = need;
    return 0;
}

static bool k_in(const uint64_t *ks, size_t n, uint64_t k) {
    size_t lo = 0, hi = n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (ks[mid] == k) return true;
        if (ks[mid] < k) lo = mid + 1;
        else hi = mid;
    }
    return false;
}

int nodus_witness_sthold_gc(nodus_witness_t *w, const char *dir, uint64_t H,
                            const uint8_t me[64]) {
    if (!w || !dir || !me) return -1;
    uint64_t *ks = NULL;               /* sized by the data, no cap (D-4) */
    sh_seg_t *segs = NULL;
    size_t n = 0, n_segs = 0;
    int deleted = -1;
    if (nodus_witness_sthold_must_hold_alloc(w, H, me, &ks, &n) != 0 ||
        segs_load(w, &segs, &n_segs) != 0)
        goto done;
    const uint64_t max_pub = n_segs ? segs[n_segs - 1].k : 0;

    /* collect first (the directory is not modified while it is read) */
    DIR *d = opendir(dir);
    if (!d) { deleted = 0; goto done; }          /* nothing held yet */
    uint64_t *del = NULL;
    size_t n_del = 0, cap_del = 0;
    struct dirent *e;
    int bad = 0;
    while ((e = readdir(d)) != NULL) {
        uint64_t k = 0;
        if (nodus_seg_name_parse(e->d_name, &k) != 0) continue;
        /* k beyond the published list is not a segment of this chain
         * yet — left alone (never deleted on a guess) */
        if (k > max_pub || k_in(ks, n, k)) continue;
        bool dup = false;
        for (size_t i = 0; i < n_del && !dup; i++) dup = del[i] == k;
        if (dup) continue;
        if (n_del == cap_del) {
            size_t nc = cap_del ? cap_del * 2 : 8;
            uint64_t *nd = realloc(del, nc * sizeof(*nd));
            if (!nd) { bad = 1; break; }
            del = nd;
            cap_del = nc;
        }
        del[n_del++] = k;
    }
    closedir(d);
    if (bad) { free(del); goto done; }
    deleted = 0;
    for (size_t i = 0; i < n_del; i++) {
        if (nodus_seg_delete(dir, del[i]) == 0) {
            deleted++;
            QGP_LOG_INFO(LOG_TAG, "segment %" PRIu64 " deleted: no longer "
                         "a holder and the overlap epoch has passed "
                         "(H=%" PRIu64 ")", del[i], H);
        } else {
            QGP_LOG_WARN(LOG_TAG, "segment %" PRIu64 ": delete incomplete",
                         del[i]);
        }
    }
    free(del);
done:
    free(segs);
    free(ks);
    return deleted;
}

/* ══════════════════════════════════════════════════════════════════════
 * The runtime
 * ════════════════════════════════════════════════════════════════════ */

static struct nodus_sthold_rt *rt_get(nodus_witness_t *w) {
    if (!w->sthold) w->sthold = calloc(1, sizeof(struct nodus_sthold_rt));
    return w->sthold;
}

static void job_close(struct nodus_sthold_rt *rt, bool discard) {
    if (discard) nodus_seg_build_discard(rt->job);
    else nodus_seg_build_free(rt->job);
    rt->job = NULL;
    rt->mode = JOB_NONE;
    nodus_seg_fetch_unbind(rt->fetch);   /* the round, the cursor, the wait */
}

/* A node-side failure: close the job (its partial file stays) and open
 * none before NODUS_STFETCH_RETRY_MS. */
static void job_fault(struct nodus_sthold_rt *rt) {
    job_close(rt, false);
    rt->open_after_ms = mono_ms() + NODUS_STFETCH_RETRY_MS;
}

static void mark_held(struct nodus_sthold_rt *rt, uint64_t k) {
    for (size_t i = 0; i < rt->n_want; i++)
        if (rt->want[i] == k) rt->held[i] = 1;
}

/* Recompute must-hold for epoch H, delete what is no longer held. */
static void assign(nodus_witness_t *w, struct nodus_sthold_rt *rt,
                   const char *dir, uint64_t H, const uint8_t me[64]) {
    uint64_t *ks = NULL;               /* sized by the data, no cap (D-4) */
    size_t n = 0;
    int rc = nodus_witness_sthold_must_hold_alloc(w, H, me, &ks, &n);
    if (rc != 0) {
        if (rc < 0)
            QGP_LOG_WARN(LOG_TAG, "must-hold at H=%" PRIu64 " unreadable — "
                         "nothing deleted, retried next epoch", H);
        free(ks);
        rt->have_assign = true;          /* retried at the next epoch */
        rt->assign_H = H;
        return;
    }
    uint8_t *held = n ? calloc(n, 1) : NULL;
    if (n && !held) { free(ks); return; }
    size_t n_missing = 0;
    for (size_t i = 0; i < n; i++) {
        held[i] = nodus_witness_sthold_held(w, dir, ks[i]) == 1 ? 1 : 0;
        if (!held[i]) n_missing++;
    }
    free(rt->want);
    free(rt->held);
    rt->want = ks;
    rt->held = held;
    rt->n_want = n;
    rt->have_assign = true;
    rt->assign_H = H;
    rt->no_export_k = 0;

    /* the job's segment is no longer wanted: drop it before the GC */
    if (rt->job && !k_in(rt->want, rt->n_want, nodus_seg_build_k(rt->job)))
        job_close(rt, true);
    (void)nodus_witness_sthold_gc(w, dir, H, me);

    QGP_LOG_INFO(LOG_TAG, "epoch H=%" PRIu64 ": %zu segment(s) to hold, %zu "
                 "not complete yet", H, n, n_missing);
    /* The retain_blocks warning that stood here is gone: the Commit's
     * retain height never passes the first block of an assigned segment
     * whose file is not complete (nodus_witness_role_prune.h, decision
     * 2026-10-14-role-based-pruning.md). Blocks pruned BEFORE a segment
     * was assigned are fetched during its grace, as designed. */
}

/* ── the fetch client ────────────────────────────────────────────────── */

/* The fetch client is nodus/src/storage/nodus_seg_fetch.c (header "THE
 * FETCH CLIENT"). These are its rows: what only a full node knows — the
 * holders from the committed assignment rows, the 4004 host's connected
 * peers, the send on 0x73. The dial / record / used rows come from the
 * host's adapter (nodus_seg_fetch_p2p.h) when the runtime has it
 * (nodus_witness_sthold_set_fetch_p2p); without it they stay UNSET and the
 * full node fetches from the peers it is connected to, as before. */

/* H of the tip now (the epoch the assignment is read at). @return 0 / -1 */
static int epoch_now(nodus_witness_t *w, uint64_t *H) {
    uint64_t tip = 0;
    if (nodus_witness_v2_tip_height(w, &tip) != 0) return -1;
    return nodus_stprobe_epoch_for_tip(tip, (uint64_t)DNAC_EPOCH_LENGTH, H);
}

static int row_holders(void *ctx, uint64_t k, int prev, uint8_t (*fp)[64],
                       size_t cap, size_t *n_out) {
    nodus_witness_t *w = ctx;
    sh_seg_t *segs = NULL;
    size_t n_segs = 0;
    const uint8_t *root = NULL;
    const uint64_t E = (uint64_t)DNAC_EPOCH_LENGTH;
    uint64_t H = 0, X;
    uint8_t hf[DNA_V2_STORAGE_HOLDERS_CAP][64];
    size_t nh = 0;
    *n_out = 0;
    if (cap < DNA_V2_STORAGE_HOLDERS_CAP || epoch_now(w, &H) != 0) return -1;
    if (prev && H <= E) return 0;
    if (segs_load(w, &segs, &n_segs) != 0) return 0;
    for (size_t s = 0; s < n_segs; s++)
        if (segs[s].k == k) root = segs[s].root;
    X = prev ? H - E : H;
    /* whichever generation X belongs to: the assignment rows from 6, XOR
     * over the frozen set below */
    if (root && nodus_witness_storage_holders_at(w, k, root, X, hf, &nh) == 0) {
        for (size_t j = 0; j < nh; j++) memcpy(fp[j], hf[j], 64);
        *n_out = nh;
    }
    free(segs);
    return 0;
}

static int row_peer_count(void *ctx) {
    nodus_witness_t *w = ctx;
    return nodus_witness_p2p_peer_count(w->p2p);
}

static int row_peer_id(void *ctx, int i, char out[NODUS_SEG_FETCH_PEER_ID_CAP]) {
    nodus_witness_t *w = ctx;
    _Static_assert(NODUS_SEG_FETCH_PEER_ID_CAP == CMT_P2P_ID_CAP,
                   "a p2p ID is the hex of SHA3-512(pk)[0..31]");
    return nodus_witness_p2p_peer_id_at(w->p2p, i, out) ? 1 : 0;
}

static int row_connected(void *ctx, const char *id) {
    nodus_witness_t *w = ctx;
    return nodus_witness_p2p_has_peer(w->p2p, id) ? 1 : 0;
}

static int row_send(void *ctx, const char *id, const uint8_t *msg, size_t len) {
    nodus_witness_t *w = ctx;
    return nodus_witness_p2p_send(w->p2p, id, NODUS_P2P_CH_STFETCH, msg, len)
               ? 1 : 0;
}

/* Publish a complete job. */
static void job_finish(struct nodus_sthold_rt *rt) {
    const uint64_t k = nodus_seg_build_k(rt->job);
    if (nodus_seg_build_finish(rt->job) == 0) {
        rt->job = NULL;                  /* freed by the publish */
        mark_held(rt, k);
        job_close(rt, false);
    } else {
        QGP_LOG_ERROR(LOG_TAG, "segment %" PRIu64 ": publish failed — the "
                      "partial file is kept and resumed", k);
        job_fault(rt);
    }
}

/* What the fetch client reports back (header of nodus_seg_fetch.h). */
static void fetch_event(struct nodus_sthold_rt *rt, nodus_seg_fetch_ev_t ev) {
    if (ev == NODUS_SEG_FETCH_EV_COMPLETE) job_finish(rt);
    else if (ev == NODUS_SEG_FETCH_EV_FAULT) job_fault(rt);
}

/* The job enters the FETCH mode (after the resume scan, or after an export
 * that stopped): the client is bound to the open build. */
static bool enter_fetch(nodus_witness_t *w, struct nodus_sthold_rt *rt,
                        const uint8_t me[64]) {
    if (!rt->fetch) {
        nodus_seg_fetch_host_t host;
        memset(&host, 0, sizeof(host));
        host.ctx = w;
        host.holders = row_holders;
        host.peer_count = row_peer_count;
        host.peer_id = row_peer_id;
        host.connected = row_connected;
        host.send = row_send;               /* dial, ask_record, used: below */
        rt->fetch = nodus_seg_fetch_new(&host, me);
        if (!rt->fetch) return false;
        if (rt->fetchp) nodus_seg_fetch_p2p_attach(rt->fetchp, rt->fetch);
    }
    nodus_seg_fetch_bind(rt->fetch, rt->job);
    rt->mode = JOB_FETCH;
    return true;
}

/* ── the serving side ────────────────────────────────────────────────── */

/* K6a (decision 2026-10-05-storage-reward-is-for-archive.md): no
 * per-requester byte budget — a request is bounded by the admission
 * (an ACTIVE member of the current frozen set), the requester's one
 * request in flight and the connection's send / recv rate. */
static void serve_request(nodus_witness_t *w, const char *peer_id,
                          const uint8_t sender_fp[64],
                          const nodus_stfetch_req_t *req) {
    uint8_t rq[64], refusal[NODUS_STFETCH_REFUSAL_LEN];
    char dir[NODUS_SEG_PATH_MAX];
    if (nodus_stfetch_req_id(req, rq) != 0) return;
    const uint64_t E = (uint64_t)DNAC_EPOCH_LENGTH;

    nodus_cmt_node_t *node = (nodus_cmt_node_t *)w->cmt_node;
    size_t len = 0;
    uint8_t *ans = malloc(NODUS_STFETCH_MSG_MAX);
    nodus_stfetch_code_t c =
        !ans ? NODUS_STFETCH_REF_FAULT
             : nodus_witness_stfetch_serve(
                   w, (node && node->store_ready) ? &node->store : NULL,
                   nodus_witness_sthold_dir(w, dir, sizeof(dir)) == 0
                       ? dir : NULL,
                   sender_fp, req, E, ans, NODUS_STFETCH_MSG_MAX, &len);
    if (c == NODUS_STFETCH_OK) {
        if (!nodus_witness_p2p_send(w->p2p, peer_id, NODUS_P2P_CH_STFETCH,
                                    ans, len))
            QGP_LOG_DEBUG(LOG_TAG, "fetch answer to %s not queued", peer_id);
    } else {
        QGP_LOG_DEBUG(LOG_TAG, "fetch k=%" PRIu64 " h=%" PRIu64 " from %s "
                      "refused (code %u)", req->k, req->h, peer_id,
                      (unsigned)c);
        if (nodus_stfetch_ans_refusal(rq, (uint8_t)c, refusal) == 0)
            (void)nodus_witness_p2p_send(w->p2p, peer_id,
                                         NODUS_P2P_CH_STFETCH, refusal,
                                         sizeof(refusal));
    }
    free(ans);
}

int nodus_witness_sthold_on_msg(nodus_witness_t *w, const char *peer_id,
                                const uint8_t sender_fp[64],
                                const uint8_t *msg, size_t len) {
    if (!w || !peer_id || !sender_fp || !msg || len == 0) return -1;
    struct nodus_sthold_rt *rt = rt_get(w);
    if (!rt) return 0;                        /* out of memory: dropped */
    if (msg[0] == NODUS_STFETCH_KIND_REQ) {
        nodus_stfetch_req_t req;
        if (nodus_stfetch_req_decode(msg, len, &req) != 0) return -1;
        if (!w->v2_successor || !w->db) return 0;    /* no chain: dropped */
        serve_request(w, peer_id, sender_fp, &req);
        return 0;
    }
    if (msg[0] == NODUS_STFETCH_KIND_ANS) {
        nodus_seg_fetch_ev_t ev = NODUS_SEG_FETCH_EV_NONE;
        if (!rt->fetch) {            /* no job fetched yet: only the shape */
            nodus_stfetch_ans_view_t a;
            return nodus_stfetch_ans_decode(msg, len, &a) != 0 ? -1 : 0;
        }
        /* an undecodable message stops the peer; an answer that is not the
         * one the outstanding request waits for (or a job that is not
         * fetching) is dropped by the client */
        if (nodus_seg_fetch_on_message(rt->fetch, peer_id, msg, len,
                                       mono_ms(), &ev) != 0)
            return -1;
        fetch_event(rt, ev);
        return 0;
    }
    return -1;
}

/* ── the tick ────────────────────────────────────────────────────────── */

void nodus_witness_sthold_tick(nodus_witness_t *w) {
    if (!w || !w->running || !w->v2_successor || !w->cmt_live || !w->p2p ||
        !w->db || !w->host || !w->host->identity)
        return;
    nodus_cmt_node_t *node = (nodus_cmt_node_t *)w->cmt_node;
    cmt_conr_t *conr = (cmt_conr_t *)w->cmt_conr;
    if (!node || !node->store_ready || !conr || cmt_conr_wait_sync(conr))
        return;                                 /* block-syncing          */

    struct nodus_sthold_rt *rt = rt_get(w);
    if (!rt) return;
    const int64_t now = mono_ms();
    if (rt->last_tick_ms != 0 && now >= rt->last_tick_ms &&
        now - rt->last_tick_ms < NODUS_STHOLD_TICK_MS)
        return;
    rt->last_tick_ms = now;

    char dir[NODUS_SEG_PATH_MAX];
    uint8_t me[64];
    uint64_t tip = 0, H = 0;
    const uint64_t E = (uint64_t)DNAC_EPOCH_LENGTH;
    if (nodus_witness_sthold_dir(w, dir, sizeof(dir)) != 0 ||
        own_fp(w, me) != 0 || nodus_witness_v2_tip_height(w, &tip) != 0 ||
        nodus_stprobe_epoch_for_tip(tip, E, &H) != 0)
        return;

    if (!rt->have_assign || rt->assign_H != H)
        assign(w, rt, dir, H, me);

    /* open the next job: the smallest must-hold k not held (after a
     * node-side failure, not before NODUS_STFETCH_RETRY_MS) */
    if (!rt->job) {
        if (rt->open_after_ms != 0 && now < rt->open_after_ms) return;
        rt->open_after_ms = 0;
        for (size_t i = 0; i < rt->n_want; i++) {
            if (rt->held[i]) continue;
            const int st = held_state(w, dir, rt->want[i]);
            if (st == 1) {
                rt->held[i] = 1;
                continue;
            }
            if (st == SH_OTHER_CHAIN) {
                /* no longer published; the build below re-verifies it record
                 * by record against this chain and starts it over */
                QGP_LOG_WARN(LOG_TAG, "segment %" PRIu64 ": the file in %s is "
                             "of another chain — built again", rt->want[i], dir);
                if (nodus_seg_unpublish(dir, rt->want[i]) != 0) {
                    rt->open_after_ms = now + NODUS_STFETCH_RETRY_MS;
                    return;
                }
            }
            if (nodus_seg_build_open(dir, rt->want[i], w->db, &rt->job) != 0) {
                QGP_LOG_ERROR(LOG_TAG, "segment %" PRIu64 ": cannot open its "
                              "build in %s — retry in %d s", rt->want[i], dir,
                              NODUS_STFETCH_RETRY_MS / 1000);
                rt->job = NULL;
                rt->open_after_ms = now + NODUS_STFETCH_RETRY_MS;
                return;
            }
            rt->next_mode = (rt->no_export_k != rt->want[i] &&
                             nodus_seg_store_has(&node->store, rt->want[i]))
                                ? JOB_EXPORT : JOB_FETCH;
            rt->mode = JOB_SCAN;
            QGP_LOG_INFO(LOG_TAG, "segment %" PRIu64 ": %s", rt->want[i],
                         rt->next_mode == JOB_EXPORT
                             ? "exporting from this node's block store"
                             : "fetching over 0x73 (the block store no "
                               "longer has the range)");
            break;
        }
        if (!rt->job) return;
    }

    if (rt->mode == JOB_SCAN) {
        int rc = nodus_seg_build_resume_step(rt->job, NODUS_STHOLD_SCAN_HEIGHTS);
        if (rc < 0) {
            QGP_LOG_ERROR(LOG_TAG, "segment %" PRIu64 ": resume scan fault",
                          nodus_seg_build_k(rt->job));
            job_fault(rt);
            return;
        }
        if (rc == 0) return;
        rt->mode = rt->next_mode;
        if (rt->mode == JOB_FETCH && !enter_fetch(w, rt, me)) {
            job_fault(rt);
            return;
        }
    }

    if (rt->mode == JOB_EXPORT) {
        nodus_seg_v_t why = NODUS_SEG_V_OK;
        int rc = nodus_seg_export_step(rt->job, &node->store,
                                       NODUS_STHOLD_EXPORT_HEIGHTS, &why);
        if (rc == 1) {
            job_finish(rt);
        } else if (rc < 0) {
            /* the store lost the range (pruned meanwhile) or disagrees
             * with v2_blocks: keep what is verified, fetch the rest */
            rt->no_export_k = nodus_seg_build_k(rt->job);
            QGP_LOG_WARN(LOG_TAG, "segment %" PRIu64 ": export stopped "
                         "(%s) — the rest is fetched", rt->no_export_k,
                         nodus_seg_v_str(why));
            if (!enter_fetch(w, rt, me)) job_fault(rt);
        }
        return;
    }

    if (rt->mode == JOB_FETCH)
        fetch_event(rt, nodus_seg_fetch_tick(rt->fetch, now));
}

void nodus_witness_sthold_set_fetch_p2p(nodus_witness_t *w,
                                        nodus_seg_fetch_p2p_t *a) {
    struct nodus_sthold_rt *rt;
    if (!w || !w->sthold) return;            /* never creates the runtime */
    rt = w->sthold;
    if (rt->fetchp == a) return;
    rt->fetchp = a;
    if (rt->fetch) {
        if (a) nodus_seg_fetch_p2p_attach(a, rt->fetch);
        else nodus_seg_fetch_p2p_detach(rt->fetch);
    }
}

void nodus_witness_sthold_free(nodus_witness_t *w) {
    if (!w || !w->sthold) return;
    struct nodus_sthold_rt *rt = w->sthold;
    nodus_seg_build_free(rt->job);
    nodus_seg_fetch_free(rt->fetch);
    free(rt->want);
    free(rt->held);
    free(rt);
    w->sthold = NULL;
}
