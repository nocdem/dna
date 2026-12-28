/**
 * @file nodus_witness_storage_reporter.c
 * @brief Storage reward v1 rev 4 (the ARCHIVE reward), package B2b-1 —
 *        the archive probe's runtime: the serving side and the reporter.
 *        Contract: nodus_witness_storage_reporter.h; wire and checks:
 *        nodus_witness_storage_probe.h.
 *
 * Single-threaded: everything runs on the witness thread — the tick from
 * nodus_witness_tick, a message from the 4004 host's receive callback
 * (inside nodus_witness_p2p_poll on the same thread). The end of a dial of
 * the reachability service (nodus_p2p_reach.h, policy `member_check`) arrives
 * on that same thread, so the evidence table below needs no lock.
 *
 * Package 9 (light storage plan 5.8): the bit of a member in the signed
 * report is 1 only after a probe answered correctly AND a mode-1 check
 * dialed by this validator and acknowledged in the same epoch
 * (nodus_stpay_*, the header "THE BIT"). The evidence is frozen against the
 * member's record when the epoch is closed (pay_close); the report itself,
 * its bytes, slots, window and signature are unchanged.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "witness/nodus_witness_storage_reporter.h"
#include "witness/nodus_witness_storage_probe.h"
#include "witness/nodus_witness_storage_segment.h" /* probe from a file  */
#include "witness/nodus_witness_storage_holder.h"  /* the segment dir    */
#include "witness/nodus_witness_v2_storage.h"
#include "witness/nodus_witness_v2_epoch.h"     /* snapshot authority      */
#include "witness/nodus_witness_v2_claims.h"    /* nodus_witness_v2_chain_id */
#include "witness/nodus_witness_v2_produce.h"   /* nodus_witness_v2_tip_height */
#include "witness/nodus_witness_domreg.h"       /* the SYSTEM manifest     */
#include "witness/nodus_witness_cmt_node.h"     /* the store, the mempool  */
#include "witness/nodus_witness_p2p.h"          /* channel 0x72            */
#include "witness/nodus_witness_host.h"         /* this node's identity    */
#include "crypto/nodus_sign.h"                  /* nodus_random            */

#include "dnac/dnac.h"
#include "dnac/vset_wire.h"
#include "dnac/cmt_conr.h"
#include "dnac/cmt_mem.h"

#include "crypto/hash/qgp_sha3.h"
#include "crypto/utils/qgp_log.h"

#include <sqlite3.h>
#include <stdlib.h>
#include <string.h>

#define LOG_TAG "W_STPROBE"

/* ── per-target probe state ──────────────────────────────────────────── */

enum {
    STP_PENDING = 0,   /* not sent yet                                     */
    STP_SENT,          /* request out, answer awaited                      */
    STP_OK,
    STP_FAIL,          /* refused, failed a check, late, never reached     */
    STP_NOPROBE        /* this node itself, or B == 0 and no presence
                        * question (nodus_storage_presence_question): bit 0,
                        * nothing sent                                    */
};

typedef struct {
    uint8_t   fp[64];                    /* the REGISTERED node_fp        */
    char      peer_id[CMT_P2P_ID_CAP];   /* hex(fp[0..31])                */
    uint8_t   status;
    uint8_t   kind;                      /* nodus_stprobe_kind_t, marked
                                          * when the epoch opened: FILES
                                          * (zero) or PRESENCE (no hold
                                          * list: ks NULL, n_ks 0, B 0)   */
    uint64_t  slot;                      /* first tip it is tried at      */
    uint64_t *ks;                        /* eligible segments, k ascending*/
    size_t    n_ks;
    uint64_t  B;
    uint8_t   rq[64];
    int64_t   deadline_mono_ms;
    uint8_t   x[DNA_V2_STORAGE_SAMPLES][64];
    uint64_t  h[DNA_V2_STORAGE_SAMPLES];
    uint8_t   hash_h[DNA_V2_STORAGE_SAMPLES][64];
    uint8_t   hash_h1[DNA_V2_STORAGE_SAMPLES][64];
    /* the dial evidence, frozen when the epoch is closed (pay_close);
     * zero = NODUS_STPAY_NONE = no dial = bit 0 */
    uint8_t   pay;                       /* nodus_stpay_state_t           */
    nodus_stpay_info_t pay_info;         /* code, record, address dialed  */
} stp_target_t;

typedef struct {
    bool                 active;
    uint64_t             H;
    uint32_t             seat;
    nodus_storage_set_t *set;           /* heap                          */
    stp_target_t        *t;             /* heap, set->count entries      */
    /* reporting */
    bool                 done;          /* committed, or given up         */
    bool                 pay_logged;    /* the bit-0 reasons were logged  */
    bool                 submitted;
    bool                 last_ok;       /* the last CheckTx accepted it   */
    uint64_t             last_expiry;
    uint64_t             last_try_tip;
} stp_epoch_t;

typedef struct {
    char     id[CMT_P2P_ID_CAP];        /* "" = free                      */
    int64_t  last_ms;                    /* monotonic                     */
} stp_serve_t;

struct nodus_stprobe_rt {
    int64_t      last_tick_ms;
    bool         opened_any;
    uint64_t     last_opened_H;
    stp_epoch_t  cur;                    /* probing                       */
    stp_epoch_t  fin;                    /* reporting                     */
    nodus_stpay_t *pay;                  /* the dial evidence (in memory) */
    stp_serve_t  serve[NODUS_STPROBE_SERVE_SLOTS];
};

static int64_t mono_ms(void) {
    return nodus_p2p_mono_ns(NULL) / 1000000;
}

static uint64_t wall_ms(void) {
    int64_t ns = nodus_p2p_wall_ns(NULL);
    return ns > 0 ? (uint64_t)ns / 1000000u : 0;
}

static void fp_to_peer_id(const uint8_t fp[64], char out[CMT_P2P_ID_CAP]) {
    static const char hexd[] = "0123456789abcdef";
    _Static_assert(CMT_P2P_ID_CAP == 2 * 32 + 1,
                   "a p2p ID is the hex of SHA3-512(pk)[0..31]");
    for (int i = 0; i < 32; i++) {
        out[2 * i] = hexd[fp[i] >> 4];
        out[2 * i + 1] = hexd[fp[i] & 0x0F];
    }
    out[64] = '\0';
}

/* ══════════════════════════════════════════════════════════════════════
 * The dial evidence (package 9) — pure: no database, clock or p2p
 * ════════════════════════════════════════════════════════════════════ */

/* At most this many (member, epoch) pairs: the sets S(H) and S(H - E) of 1024
 * members each, one epoch at a time (the table is pruned every tick). A
 * result with no room is dropped and logged: bit 0, never a false 1. */
#define STPAY_MAX 4096u

typedef struct {
    char     peer_id[CMT_P2P_ID_CAP];
    uint64_t H;                 /* the epoch the dial and its end are in    */
    uint64_t seq;               /* the record the dials were made to        */
    uint8_t  ip[16];            /* the address of that record (last dial)   */
    uint16_t port;
    bool     ok;                /* a dial succeeded                         */
    uint8_t  fail_code;         /* else the last failed dial's code         */
} stpay_ent_t;

struct nodus_stpay {
    stpay_ent_t *e;
    size_t       n, cap;
};

nodus_stpay_t *nodus_stpay_new(void) {
    return calloc(1, sizeof(struct nodus_stpay));
}

void nodus_stpay_free(nodus_stpay_t *t) {
    if (!t) return;
    free(t->e);
    free(t);
}

static stpay_ent_t *stpay_find(const nodus_stpay_t *t, const char *peer_id,
                               uint64_t H) {
    for (size_t i = 0; i < t->n; i++)
        if (t->e[i].H == H && strcmp(t->e[i].peer_id, peer_id) == 0)
            return &t->e[i];
    return NULL;
}

bool nodus_stpay_note(nodus_stpay_t *t, const char *peer_id, uint8_t code,
                      bool heights_known, uint64_t dial_h, uint64_t end_h,
                      uint64_t record_seq, const uint8_t ip[16], uint16_t port,
                      uint64_t E) {
    uint64_t Hd = 0, He = 0;
    if (!t || !peer_id || !peer_id[0] || strlen(peer_id) >= CMT_P2P_ID_CAP ||
        !ip || !heights_known || E == 0)
        return false;
    /* the plan's rule word for word: dial and acknowledgement both while this
     * validator's committed height was in the SAME epoch H .. H + E - 1 (the
     * epoch function the reporter uses); a dial that finishes later counts
     * for no epoch */
    if (end_h < dial_h || nodus_stprobe_epoch_for_tip(dial_h, E, &Hd) != 0 ||
        nodus_stprobe_epoch_for_tip(end_h, E, &He) != 0 || Hd != He)
        return false;
    stpay_ent_t *en = stpay_find(t, peer_id, Hd);
    if (!en) {
        if (t->n >= STPAY_MAX) {
            QGP_LOG_WARN(LOG_TAG, "dial evidence table full: result of "
                         "%.16s.. dropped (bit 0)", peer_id);
            return false;
        }
        if (t->n == t->cap) {
            size_t nc = t->cap ? t->cap * 2 : 64;
            stpay_ent_t *ne = realloc(t->e, nc * sizeof(*ne));
            if (!ne) return false;
            t->e = ne;
            t->cap = nc;
        }
        en = &t->e[t->n++];
        memset(en, 0, sizeof(*en));
        memcpy(en->peer_id, peer_id, strlen(peer_id) + 1);
        en->H = Hd;
        en->seq = record_seq;
    } else if (record_seq < en->seq) {
        return false;                  /* a dial to an older record: stale  */
    } else if (record_seq > en->seq) { /* a new record cancels the evidence */
        en->seq = record_seq;
        en->ok = false;
        en->fail_code = 0;
    }
    memcpy(en->ip, ip, sizeof(en->ip));
    en->port = port;
    if (code == 0) en->ok = true;      /* a success stays                   */
    else if (!en->ok) en->fail_code = code;
    return true;
}

nodus_stpay_state_t nodus_stpay_close(const nodus_stpay_t *t,
                                      const char *peer_id, uint64_t H,
                                      bool have_seq, uint64_t cur_seq,
                                      nodus_stpay_info_t *info) {
    if (info) memset(info, 0, sizeof(*info));
    if (!t || !peer_id) return NODUS_STPAY_NONE;
    const stpay_ent_t *en = stpay_find(t, peer_id, H);
    if (!en) return NODUS_STPAY_NONE;
    if (info) {
        info->code = en->ok ? 0 : en->fail_code;
        info->record_seq = en->seq;
        memcpy(info->ip, en->ip, sizeof(info->ip));
        info->port = en->port;
    }
    /* the member published a newer record after the dials: they were to an
     * address it no longer has */
    if (have_seq && cur_seq > en->seq) return NODUS_STPAY_RECORD_CHANGED;
    return en->ok ? NODUS_STPAY_DIALED : NODUS_STPAY_FAILED;
}

void nodus_stpay_drop_below(nodus_stpay_t *t, uint64_t H) {
    if (!t) return;
    size_t k = 0;
    for (size_t i = 0; i < t->n; i++)
        if (t->e[i].H >= H) t->e[k++] = t->e[i];
    t->n = k;
}

/* The table of plan 5.8 "The bit". Where the dial is required everything but a
 * good probe with a successful dial is 0, and nothing else decides: not a
 * connection the member already holds, not a probe alone. */
bool nodus_stpay_bit(bool probe_ok, nodus_stpay_state_t s, bool required) {
    return probe_ok && (!required || s == NODUS_STPAY_DIALED);
}

const char *nodus_stpay_reason(nodus_stpay_state_t s, uint8_t last_code) {
    switch (s) {
    case NODUS_STPAY_DIALED:
        return "dialed back";
    case NODUS_STPAY_FAILED:
        return last_code == 2 ? "its dials failed: another identity answered "
                                "at its recorded address"
             : last_code == 5 ? "its dials failed: connected with the right "
                                "key but no acknowledgement"
                              : "its dials failed: no connection to its "
                                "recorded address";
    case NODUS_STPAY_RECORD_CHANGED:
        return "its address record changed after the dial: the dial was to "
               "the old address";
    case NODUS_STPAY_NONE:
    default:
        return "no acknowledged dial by this validator in the epoch (it did "
               "not ask, its request was not reached, refused or has no "
               "address record)";
    }
}

static void epoch_free(stp_epoch_t *e) {
    if (e->t && e->set) {
        for (uint32_t i = 0; i < e->set->count; i++) free(e->t[i].ks);
    }
    free(e->t);
    free(e->set);
    memset(e, 0, sizeof(*e));
}

/* this node's own v2_blocks.block_id at `h` (64 bytes). @return 0 / -1 */
static int own_block_id(nodus_witness_t *w, uint64_t h, uint8_t out[64]) {
    sqlite3_stmt *st = NULL;
    int ret = -1;
    if (h == 0 || h > (uint64_t)INT64_MAX) return -1;
    if (sqlite3_prepare_v2(w->db,
            "SELECT block_id FROM v2_blocks WHERE global_height = ?1",
            -1, &st, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_int64(st, 1, (sqlite3_int64)h);
    if (sqlite3_step(st) == SQLITE_ROW &&
        sqlite3_column_type(st, 0) == SQLITE_BLOB &&
        sqlite3_column_bytes(st, 0) == 64) {
        memcpy(out, sqlite3_column_blob(st, 0), 64);
        ret = 0;
    }
    sqlite3_finalize(st);
    return ret;
}

/* Is a STORAGE_REPORT for (H, seat) committed? @return 1 / 0 / -1.
 * Exported (nodus_witness_stprobe_report_committed) for the dnac_node_duties
 * read; the body is unchanged. */
int nodus_witness_stprobe_report_committed(nodus_witness_t *w, uint64_t H,
                                           uint32_t seat) {
    sqlite3_stmt *st = NULL;
    if (H > (uint64_t)INT64_MAX) return -1;
    if (sqlite3_prepare_v2(w->db,
            "SELECT 1 FROM v2_storage_reports "
            "WHERE epoch_start = ?1 AND seat = ?2", -1, &st, NULL)
            != SQLITE_OK)
        return -1;
    /* A failed bind would read as "no report committed" (0): a fault, not a
     * value. */
    if (sqlite3_bind_int64(st, 1, (sqlite3_int64)H) != SQLITE_OK ||
        sqlite3_bind_int64(st, 2, (sqlite3_int64)seat) != SQLITE_OK) {
        sqlite3_finalize(st);
        return -1;
    }
    int rc = sqlite3_step(st);
    sqlite3_finalize(st);
    if (rc == SQLITE_ROW) return 1;
    if (rc == SQLITE_DONE) return 0;
    return -1;
}

/* The seat of the key whose SHA3-512 is `fp` in snapshot(H).
 * @return 0 (*seat_out) / 1 not seated / -1 fault. */
static int seat_of(nodus_witness_t *w, uint64_t H, const uint8_t fp[64],
                   uint32_t *seat_out) {
    dna_vset_snapshot_t *snap = NULL;
    if (nodus_witness_v2_epoch_authority_for_epoch(w, H, &snap, NULL,
                                                   NULL) != 0 || !snap) {
        dna_vset_free(&snap);
        return -1;
    }
    int ret = 1;
    for (uint32_t s = 0; s < snap->active_count; s++) {
        uint8_t sfp[64];
        if (qgp_sha3_512(snap->entries[s].pubkey, DNAC_PUBKEY_SIZE, sfp)
                != 0) {
            ret = -1;
            break;
        }
        if (memcmp(sfp, fp, 64) == 0) {
            if (seat_out) *seat_out = s;
            ret = 0;
            break;
        }
    }
    dna_vset_free(&snap);
    return ret;
}

static int own_fp(nodus_witness_t *w, uint8_t out[64]) {
    if (!w->host || !w->host->identity) return -1;
    return qgp_sha3_512(w->host->identity->pk.bytes, NODUS_PK_BYTES, out)
               == 0 ? 0 : -1;
}

/* The eligible segments of `fp` at epoch H, in a list sized by the data (no
 * cap: light storage plan D-4, K29 Q4 "Olmaz bu"). nodus_witness_storage_
 * eligible_segments writes at most `cap` and reports the full count in *n_out
 * when the list is longer (-1 with *n_out > 0); a first call with cap 0 learns
 * the size, the second fills exactly that many. Both calls run on the loop
 * between two blocks, so the list cannot change between them; a count that
 * does differ is a fault. */
int nodus_witness_stprobe_eligible_alloc(nodus_witness_t *w, uint64_t H,
                                         const uint8_t fp[64],
                                         uint64_t **ks_out, size_t *n_out) {
    uint64_t scratch = 0;
    size_t need = 0, got = 0;
    if (!ks_out || !n_out) return -1;
    *ks_out = NULL;
    *n_out = 0;
    int rc = nodus_witness_storage_eligible_segments(w, H, fp, &scratch, 0,
                                                     &need);
    if (rc == 1) return 1;
    if (rc == 0) return 0;                   /* no eligible segment: empty */
    if (need == 0) return -1;                /* a fault, not a long list   */
    uint64_t *ks = malloc(need * sizeof(*ks));
    if (!ks) return -1;
    rc = nodus_witness_storage_eligible_segments(w, H, fp, ks, need, &got);
    if (rc != 0 || got != need) {
        free(ks);
        return rc == 1 ? 1 : -1;
    }
    *ks_out = ks;
    *n_out = need;
    return 0;
}

/* ══════════════════════════════════════════════════════════════════════
 * The serving side
 * ════════════════════════════════════════════════════════════════════ */

nodus_stprobe_code_t nodus_witness_stprobe_serve(
        nodus_witness_t *w, nodus_cmt_store_t *store,
        const uint8_t sender_fp[64], const nodus_stprobe_req_t *req,
        uint64_t E, uint64_t now_wall_ms,
        uint8_t *out, size_t cap, size_t *len_out) {
    if (!w || !w->db || !sender_fp || !req || !out || !len_out)
        return NODUS_STPROBE_REF_FAULT;
    *len_out = 0;
    uint8_t me[64], chain[DNA_CHAIN_ID_LEN];
    if (own_fp(w, me) != 0 || nodus_witness_v2_chain_id(w, chain) != 0)
        return NODUS_STPROBE_REF_FAULT;

    /* 1. what the request alone decides */
    nodus_stprobe_code_t c = nodus_stprobe_req_check(req, me, chain,
                                                     sender_fp, E,
                                                     now_wall_ms);
    if (c != NODUS_STPROBE_OK) return c;

    nodus_storage_set_t *set = calloc(1, sizeof(*set));
    uint64_t *ks = NULL;
    if (!set) { c = NODUS_STPROBE_REF_FAULT; goto done; }

    /* 2. storage_set(H) here, the same S(H), this node a member */
    int rc = nodus_witness_storage_set_get(w, req->epoch_start, set);
    if (rc == 1) { c = NODUS_STPROBE_REF_UNKNOWN_SET; goto done; }
    if (rc != 0) { c = NODUS_STPROBE_REF_FAULT; goto done; }
    if (memcmp(set->set_hash, req->set_hash, 64) != 0) {
        c = NODUS_STPROBE_REF_SET_MISMATCH;
        goto done;
    }
    {
        bool member = false;
        for (uint32_t i = 0; i < set->count && !member; i++)
            member = memcmp(set->fps[i], me, 64) == 0;
        if (!member) { c = NODUS_STPROBE_REF_NOT_MEMBER; goto done; }
    }

    /* 3. this node's own eligible blocks in (H, H+E] — the sampled
     *    heights can only ever be blocks it is assigned (a peer cannot
     *    make it read any other block) */
    size_t n = 0;
    rc = nodus_witness_stprobe_eligible_alloc(w, req->epoch_start, me, &ks, &n);
    if (rc == 1) { c = NODUS_STPROBE_REF_UNKNOWN_SET; goto done; }
    if (rc != 0) { c = NODUS_STPROBE_REF_FAULT; goto done; }
    if (n == 0) { c = NODUS_STPROBE_REF_NO_BLOCKS; goto done; }

    /* 4. the requester holds a seat in snapshot(H) — only the reporters
     *    the settlement counts may spend this node's work */
    rc = seat_of(w, req->epoch_start, sender_fp, NULL);
    if (rc == 1) { c = NODUS_STPROBE_REF_NOT_SEATED; goto done; }
    if (rc != 0) { c = NODUS_STPROBE_REF_FAULT; goto done; }

    /* 5. the samples: each from this node's block store while it still
     *    has the block, else from its held segment file (package B2b-2 —
     *    the store prunes from its base upward, a pruned block's meta or
     *    part reads as not found, nodus_stprobe_sample_from_store's
     *    NOT_HELD) */
    {
        uint8_t x[DNA_V2_STORAGE_SAMPLES][64];
        uint64_t h[DNA_V2_STORAGE_SAMPLES];
        uint8_t rq[64];
        char dir[NODUS_SEG_PATH_MAX];
        const bool have_dir =
            nodus_witness_sthold_dir(w, dir, sizeof(dir)) == 0;
        const uint64_t B = (uint64_t)n * DNA_V2_SEGMENT_BLOCKS;
        size_t off = 0;
        if ((!store && !have_dir) ||
            nodus_stprobe_samples(req->nonce, me, ks, n, x, h) != 0 ||
            nodus_stprobe_req_id(req, rq) != 0 ||
            nodus_stprobe_answer_begin(rq, out, cap, &off) != 0) {
            c = NODUS_STPROBE_REF_FAULT;
            goto done;
        }
        for (uint32_t i = 0; i < DNA_V2_STORAGE_SAMPLES; i++) {
            c = store ? nodus_stprobe_sample_from_store(store, x[i], B, h[i],
                                                        out, cap, &off)
                      : NODUS_STPROBE_REF_NOT_HELD;
            if (c == NODUS_STPROBE_REF_NOT_HELD && have_dir) {
                /* only a file that is of this chain's ledger counts as held
                 * (nodus_witness_sthold_held): 0 stays "not held", -1 is the
                 * fault of that question */
                const int held = nodus_witness_sthold_held(
                        w, dir, nodus_seg_of_height(h[i]));
                if (held < 0) c = NODUS_STPROBE_REF_FAULT;
                else if (held == 1)
                    c = nodus_seg_probe_sample(dir, x[i], B, h[i], out, cap,
                                               &off);
            }
            if (c != NODUS_STPROBE_OK) goto done;
        }
        *len_out = off;
    }
done:
    free(ks);
    free(set);
    return c;
}

/* The per-requester gap (monotonic). true = serve, slot stamped. */
static bool serve_allow(struct nodus_stprobe_rt *rt, const char *peer_id,
                        int64_t now) {
    int free_i = -1, stale_i = -1;
    if (!peer_id[0] || strlen(peer_id) >= CMT_P2P_ID_CAP) return false;
    for (int i = 0; i < (int)NODUS_STPROBE_SERVE_SLOTS; i++) {
        stp_serve_t *e = &rt->serve[i];
        /* a clock that went back reads as "just served" */
        int64_t el = now >= e->last_ms ? now - e->last_ms : 0;
        if (e->id[0] == '\0') {
            if (free_i < 0) free_i = i;
            continue;
        }
        if (strcmp(e->id, peer_id) == 0) {
            if (el < (int64_t)NODUS_STPROBE_SERVE_GAP_MS) return false;
            e->last_ms = now;
            return true;
        }
        if (el >= (int64_t)NODUS_STPROBE_SERVE_GAP_MS && stale_i < 0)
            stale_i = i;
    }
    int t = free_i >= 0 ? free_i : stale_i;
    if (t < 0) return false;            /* every slot served inside its gap */
    memcpy(rt->serve[t].id, peer_id, strlen(peer_id) + 1);
    rt->serve[t].last_ms = now;
    return true;
}

static struct nodus_stprobe_rt *rt_get(nodus_witness_t *w) {
    if (!w->stprobe) {
        w->stprobe = calloc(1, sizeof(struct nodus_stprobe_rt));
        /* which of the two builds this is (nodus_witness_storage_reporter.h);
         * the harness looks for "own dial" in the program */
        if (w->stprobe) {
#if NODUS_STPAY_REQUIRED
            QGP_LOG_INFO(LOG_TAG, "storage reports: a good bit needs this "
                         "validator's own dial");
#else
            QGP_LOG_INFO(LOG_TAG, "storage reports: the probe decides, dials "
                         "are only measured");
#endif
        }
    }
    return w->stprobe;
}

/* A dial of this validator for a member's mode-1 request ended (the reach
 * service's `member_check` row). Kept as evidence for the epoch of the dial
 * if the dial and its end were in the same epoch (nodus_stpay_note). */
void nodus_witness_stprobe_on_member_check(nodus_witness_t *w,
                                           const char *peer_id, uint8_t code,
                                           bool heights_known, uint64_t dial_h,
                                           uint64_t end_h, uint64_t record_seq,
                                           const uint8_t ip[16], uint16_t port) {
    if (!w || !peer_id || !ip) return;
    struct nodus_stprobe_rt *rt = rt_get(w);
    if (!rt) return;
    if (!rt->pay) rt->pay = nodus_stpay_new();
    if (!rt->pay) return;
    const bool kept = nodus_stpay_note(rt->pay, peer_id, code, heights_known,
                                       dial_h, end_h, record_seq, ip, port,
                                       (uint64_t)DNAC_EPOCH_LENGTH);
    QGP_LOG_DEBUG(LOG_TAG, "dial of %.16s.. ended (code %u, heights %llu..%llu"
                  "%s, record %llu): %s", peer_id, (unsigned)code,
                  (unsigned long long)dial_h, (unsigned long long)end_h,
                  heights_known ? "" : " unknown",
                  (unsigned long long)record_seq,
                  kept ? "kept as evidence" : "counts for no epoch");
}

/* Close the evidence of epoch `e` together with its probe results: per
 * member the state against the record it holds NOW (a newer record cancels,
 * nodus_stpay_close). Called once, when the epoch moves to "reporting". */
typedef bool (*stp_seq_fn)(void *ctx, const char *peer_id, uint64_t *seq);

/* The record this node's address book holds for the member now (the runtime's
 * lookup; the test seam passes its own). */
static bool book_seq(void *ctx, const char *peer_id, uint64_t *seq) {
    nodus_witness_t *w = (nodus_witness_t *)ctx;
    return w && w->p2p &&
           nodus_witness_p2p_member_record_seq(w->p2p, peer_id, seq);
}

static void pay_close(const nodus_stpay_t *pay, stp_epoch_t *e,
                      stp_seq_fn seq_of, void *ctx) {
    if (!e->active) return;
    for (uint32_t i = 0; i < e->set->count; i++) {
        stp_target_t *t = &e->t[i];
        uint64_t seq = 0;
        const bool have = seq_of(ctx, t->peer_id, &seq);
        t->pay = (uint8_t)nodus_stpay_close(pay, t->peer_id, e->H, have, seq,
                                            &t->pay_info);
    }
}

/* The bit of every member of `e`: a good probe and, where it is required, the
 * closed evidence (plan 5.8 "The bit"). The one place the report's bits are
 * made. */
static void report_bits(const stp_epoch_t *e, bool required, bool *ok) {
    for (uint32_t i = 0; i < e->set->count; i++)
        ok[i] = nodus_stpay_bit(e->t[i].status == STP_OK,
                                (nodus_stpay_state_t)e->t[i].pay, required);
}

static void fmt_addr(const uint8_t ip[16], uint16_t port, char out[48]) {
    static const uint8_t v4[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
    if (memcmp(ip, v4, sizeof(v4)) == 0)
        snprintf(out, 48, "%u.%u.%u.%u:%u", (unsigned)ip[12], (unsigned)ip[13],
                 (unsigned)ip[14], (unsigned)ip[15], (unsigned)port);
    else
        snprintf(out, 48, "[IPv6]:%u", (unsigned)port);
}

/* One line per member whose probe was OK and whom this validator did not dial
 * back: the reason, and (when it dialed) the address, the record's number and
 * the last failed code, so that a node's owner can be told why its bit is 0 - or,
 * while the dial is not required, why it would be. Once per epoch, when no probe
 * is outstanding any more. */
static void pay_log(stp_epoch_t *e, bool required) {
    const char *what = required ? "probe OK but bit 0"
                                : "probe OK, bit 1 (the dial is only measured)";
    if (!e->active || e->pay_logged) return;
    e->pay_logged = true;
    for (uint32_t i = 0; i < e->set->count; i++) {
        const stp_target_t *t = &e->t[i];
        char addr[48];
        if (t->status != STP_OK ||
            nodus_stpay_bit(true, (nodus_stpay_state_t)t->pay, true))
            continue;
        fmt_addr(t->pay_info.ip, t->pay_info.port, addr);
        if (t->pay == NODUS_STPAY_NONE)
            QGP_LOG_INFO(LOG_TAG, "storage member %.16s.. %s "
                         "in epoch H=%llu: %s", t->peer_id, what,
                         (unsigned long long)e->H,
                         nodus_stpay_reason(NODUS_STPAY_NONE, 0));
        else
            QGP_LOG_INFO(LOG_TAG, "storage member %.16s.. %s "
                         "in epoch H=%llu: %s (address %s, record %llu, last "
                         "code %u)", t->peer_id, what, (unsigned long long)e->H,
                         nodus_stpay_reason((nodus_stpay_state_t)t->pay,
                                            t->pay_info.code),
                         addr, (unsigned long long)t->pay_info.record_seq,
                         (unsigned)t->pay_info.code);
    }
}

/* the test seam's record lookup: the caller's numbers (0 = no record held) */
typedef struct {
    const char *const *ids;
    const uint64_t    *seq;
    size_t             n;
} seam_look_t;

static bool seam_seq(void *ctx, const char *peer_id, uint64_t *seq) {
    const seam_look_t *l = (const seam_look_t *)ctx;
    for (size_t i = 0; i < l->n; i++)
        if (strcmp(l->ids[i], peer_id) == 0) {
            if (l->seq[i] == 0) return false;
            *seq = l->seq[i];
            return true;
        }
    return false;
}

size_t nodus_witness_stprobe_test_bits(nodus_witness_t *w, uint64_t H, size_t n,
                                       const char *const *peer_ids,
                                       const bool *probe_ok,
                                       const uint64_t *cur_seq, bool required,
                                       bool *bits_out) {
    seam_look_t look;
    stp_epoch_t e;
    size_t ret = 0;
    if (!w || !peer_ids || !probe_ok || !cur_seq || !bits_out || n == 0 ||
        n > UINT32_MAX)
        return 0;
    struct nodus_stprobe_rt *rt = rt_get(w);
    if (!rt) return 0;
    memset(&e, 0, sizeof(e));
    e.set = calloc(1, sizeof(*e.set));
    e.t = calloc(n, sizeof(*e.t));
    if (!e.set || !e.t) { free(e.set); free(e.t); return 0; }
    e.set->count = (uint32_t)n;
    e.H = H;
    e.active = true;
    for (size_t i = 0; i < n; i++) {
        snprintf(e.t[i].peer_id, sizeof(e.t[i].peer_id), "%s", peer_ids[i]);
        e.t[i].status = probe_ok[i] ? STP_OK : STP_FAIL;
    }
    look.ids = peer_ids;
    look.seq = cur_seq;
    look.n = n;
    pay_close(rt->pay, &e, seam_seq, &look);   /* the very close the tick runs */
    bool *ok = calloc(n, sizeof(*ok));
    if (ok) {
        report_bits(&e, required, ok);
        memcpy(bits_out, ok, n * sizeof(*ok));
        pay_log(&e, required);
        free(ok);
        ret = n;
    }
    free(e.set);
    free(e.t);
    return ret;
}

int nodus_witness_stprobe_test_judge(nodus_witness_t *w, uint64_t H,
                                     nodus_stprobe_kind_t kind,
                                     const uint8_t target_fp[64],
                                     const uint8_t sender_fp[64],
                                     const uint8_t rq[64],
                                     const uint8_t *answer, size_t answer_len,
                                     int64_t budget_ms, uint64_t cur_seq,
                                     bool required, bool *bit_out) {
    if (!w || !target_fp || !sender_fp || !rq || !answer || !bit_out)
        return -1;
    struct nodus_stprobe_rt *rt = rt_get(w);
    if (!rt) return -1;
    epoch_free(&rt->cur);                      /* a seam run owns rt->cur */
    stp_epoch_t *e = &rt->cur;
    e->set = calloc(1, sizeof(*e->set));
    e->t = calloc(1, sizeof(*e->t));
    if (!e->set || !e->t) { epoch_free(e); return -1; }
    e->set->count = 1;
    e->H = H;
    e->active = true;
    stp_target_t *t = &e->t[0];
    memcpy(t->fp, target_fp, 64);
    fp_to_peer_id(t->fp, t->peer_id);
    t->kind = (uint8_t)kind;
    memcpy(t->rq, rq, 64);
    t->status = STP_SENT;                      /* the request is out      */
    t->deadline_mono_ms = mono_ms() + budget_ms;
    int rc = nodus_witness_stprobe_on_msg(w, t->peer_id, sender_fp, answer,
                                          answer_len);   /* the real entry */
    if (t->status == STP_SENT) t->status = STP_FAIL;     /* no good answer */
    const char *ids[1] = { t->peer_id };
    const uint64_t seqs[1] = { cur_seq };      /* 0 = no record held      */
    seam_look_t look = { ids, seqs, 1 };
    pay_close(rt->pay, e, seam_seq, &look);    /* the close the tick runs */
    bool ok[1] = { false };
    report_bits(e, required, ok);              /* the one place of bits   */
    *bit_out = ok[0];
    epoch_free(e);
    return rc;
}

static void serve_request(nodus_witness_t *w, struct nodus_stprobe_rt *rt,
                          const char *peer_id, const uint8_t sender_fp[64],
                          const nodus_stprobe_req_t *req) {
    uint8_t rq[64];
    uint8_t refusal[NODUS_STPROBE_REFUSAL_LEN];
    if (nodus_stprobe_req_id(req, rq) != 0) return;

    nodus_stprobe_code_t c;
    uint8_t *ans = NULL;
    size_t len = 0;
    if (!serve_allow(rt, peer_id, mono_ms())) {
        c = NODUS_STPROBE_REF_RATE;
    } else {
        nodus_cmt_node_t *node = (nodus_cmt_node_t *)w->cmt_node;
        ans = malloc(NODUS_STPROBE_MSG_MAX);
        c = !ans ? NODUS_STPROBE_REF_FAULT
                 : nodus_witness_stprobe_serve(
                       w, (node && node->store_ready) ? &node->store : NULL,
                       sender_fp, req, (uint64_t)DNAC_EPOCH_LENGTH,
                       wall_ms(), ans, NODUS_STPROBE_MSG_MAX, &len);
    }
    if (c == NODUS_STPROBE_OK) {
        if (!nodus_witness_p2p_send(w->p2p, peer_id, NODUS_P2P_CH_STPROBE,
                                    ans, len))
            QGP_LOG_DEBUG(LOG_TAG, "probe answer to %s not queued", peer_id);
        else
            QGP_LOG_DEBUG(LOG_TAG, "probe for H=%llu answered to %s "
                          "(%zu bytes)",
                          (unsigned long long)req->epoch_start, peer_id, len);
    } else {
        QGP_LOG_DEBUG(LOG_TAG, "probe for H=%llu from %s refused (code %u)",
                      (unsigned long long)req->epoch_start, peer_id,
                      (unsigned)c);
        if (nodus_stprobe_ans_refusal(rq, (uint8_t)c, refusal) == 0)
            (void)nodus_witness_p2p_send(w->p2p, peer_id,
                                         NODUS_P2P_CH_STPROBE, refusal,
                                         sizeof(refusal));
    }
    free(ans);
}

/* ══════════════════════════════════════════════════════════════════════
 * The reporter — answers
 * ════════════════════════════════════════════════════════════════════ */

/* A SENT target of `e` this answer belongs to: same rq AND the sender is
 * the registered identity (all 64 bytes). */
static stp_target_t *find_sent(stp_epoch_t *e, const uint8_t rq[64],
                               const uint8_t sender_fp[64]) {
    if (!e->active || !e->t || !e->set) return NULL;
    for (uint32_t i = 0; i < e->set->count; i++) {
        stp_target_t *t = &e->t[i];
        if (t->status == STP_SENT && memcmp(t->rq, rq, 64) == 0 &&
            memcmp(t->fp, sender_fp, 64) == 0)
            return t;
    }
    return NULL;
}

static void take_answer(struct nodus_stprobe_rt *rt, const char *peer_id,
                        const uint8_t sender_fp[64],
                        const nodus_stprobe_ans_view_t *a) {
    stp_target_t *t = find_sent(&rt->cur, a->rq, sender_fp);
    if (!t) t = find_sent(&rt->fin, a->rq, sender_fp);
    if (!t) {
        QGP_LOG_DEBUG(LOG_TAG, "unsolicited probe answer from %s dropped",
                      peer_id);
        return;
    }
    /* one judgment for both questions (nodus_stprobe_answer_bit): over a
     * hold list only code 0 with valid samples is a good answer; for the
     * presence question only code 9 in time is, and code 0 never */
    bool ok = nodus_stprobe_answer_bit((nodus_stprobe_kind_t)t->kind, a,
                                       t->rq,
                                       (const uint8_t (*)[64])t->x, t->B,
                                       t->h,
                                       (const uint8_t (*)[64])t->hash_h,
                                       (const uint8_t (*)[64])t->hash_h1,
                                       mono_ms(), t->deadline_mono_ms);
    t->status = ok ? STP_OK : STP_FAIL;
    QGP_LOG_INFO(LOG_TAG, "%s of %.16s.. %s (code %u)",
                 t->kind == NODUS_STPROBE_Q_PRESENCE ? "presence question"
                                                     : "probe",
                 t->peer_id, ok ? "OK" : "NOT OK", (unsigned)a->code);
}

int nodus_witness_stprobe_on_msg(nodus_witness_t *w, const char *peer_id,
                                 const uint8_t sender_fp[64],
                                 const uint8_t *msg, size_t len) {
    if (!w || !peer_id || !sender_fp || !msg || len == 0) return -1;
    struct nodus_stprobe_rt *rt = rt_get(w);
    if (!rt) return 0;                       /* out of memory: dropped */
    if (msg[0] == NODUS_STPROBE_KIND_REQ) {
        nodus_stprobe_req_t req;
        if (nodus_stprobe_req_decode(msg, len, &req) != 0) return -1;
        if (!w->v2_successor || !w->db) return 0;    /* no chain: dropped */
        serve_request(w, rt, peer_id, sender_fp, &req);
        return 0;
    }
    if (msg[0] == NODUS_STPROBE_KIND_ANS) {
        nodus_stprobe_ans_view_t a;
        if (nodus_stprobe_ans_decode(msg, len, &a) != 0) return -1;
        take_answer(rt, peer_id, sender_fp, &a);
        return 0;
    }
    return -1;
}

/* ══════════════════════════════════════════════════════════════════════
 * The reporter — the epoch
 * ════════════════════════════════════════════════════════════════════ */

/* Open the probing epoch H (header "THE REPORTER"). Leaves `e` inactive
 * when this node holds no seat in snapshot(H), no set or an empty one
 * exists, or a read faults. */
static void epoch_open(nodus_witness_t *w, stp_epoch_t *e, uint64_t H) {
    const uint64_t E = (uint64_t)DNAC_EPOCH_LENGTH;
    uint8_t me[64];
    uint32_t seat = 0;
    memset(e, 0, sizeof(*e));
    if (own_fp(w, me) != 0) return;
    if (seat_of(w, H, me, &seat) != 0) return;     /* not a reporter here */
    e->set = calloc(1, sizeof(*e->set));
    if (!e->set) return;
    if (nodus_witness_storage_set_get(w, H, e->set) != 0 ||
        e->set->count == 0) {
        epoch_free(e);
        return;
    }
    e->t = calloc(e->set->count, sizeof(*e->t));
    if (!e->t) {
        epoch_free(e);
        return;
    }
    const uint32_t n = e->set->count;
    /* the rule at H, read once: the presence question exists only under
     * the rule of setting 28 (nodus_storage_presence_question). A read
     * fault is a fault of this node and no answer about any member: the
     * epoch stays closed and this node signs no report for it, as with an
     * unreadable set. */
    nodus_storage_rule_t rule;
    if (nodus_witness_storage_epoch_rule(w, H, &rule) != 0) {
        QGP_LOG_ERROR(LOG_TAG, "the storage rule at H=%llu is unreadable — "
                      "no report for this epoch", (unsigned long long)H);
        epoch_free(e);
        return;
    }
    for (uint32_t i = 0; i < n; i++) {
        stp_target_t *t = &e->t[i];
        memcpy(t->fp, e->set->fps[i], 64);
        fp_to_peer_id(t->fp, t->peer_id);
        /* pacing order rotated by this node's seat, so the reporters of
         * one epoch do not all start with the same target (local only) */
        t->slot = nodus_stprobe_slot_height(H, E, (i + seat) % n, n);
        if (memcmp(t->fp, me, 64) == 0) {      /* F2: never itself       */
            t->status = STP_NOPROBE;
            continue;
        }
        /* the list is sized by the data: no cap (plan D-4) */
        size_t nk = 0;
        uint64_t *ks = NULL;
        int rc = nodus_witness_stprobe_eligible_alloc(w, H, t->fp, &ks, &nk);
        if (rc != 0 || nk == 0) {
            if (rc != 0)
                QGP_LOG_WARN(LOG_TAG, "eligible segments of %.16s.. at "
                             "H=%llu unreadable (rc=%d) — bit 0",
                             t->peer_id, (unsigned long long)H, rc);
            free(ks);
            /* B == 0: no files question. Only a read that SUCCEEDED with
             * an empty list can become the presence question (a fault is
             * never read as "holds nothing"); the counter is the one
             * frozen in set(H), the same the settlement's rule at H sees. */
            if (rc == 0 &&
                nodus_storage_presence_question(&rule, e->set->fail_streak[i],
                                                0)) {
                t->kind = (uint8_t)NODUS_STPROBE_Q_PRESENCE;
                t->status = STP_PENDING;        /* no samples, B stays 0 */
                continue;
            }
            t->status = STP_NOPROBE;            /* B == 0 → no probe     */
            continue;
        }
        t->ks = ks;
        t->n_ks = nk;
        t->B = (uint64_t)nk * DNA_V2_SEGMENT_BLOCKS;
        t->status = STP_PENDING;
    }
    e->H = H;
    e->seat = seat;
    e->active = true;
    QGP_LOG_INFO(LOG_TAG, "probing epoch H=%llu: seat %u, %u storage "
                 "member(s)", (unsigned long long)H, (unsigned)seat,
                 (unsigned)n);
}

/* Send one probe. @return true sent (status SENT / FAIL decided), false
 * the target is not reachable now (stays PENDING for a later pass). */
static bool probe_send(nodus_witness_t *w, stp_epoch_t *e, stp_target_t *t) {
    if (!nodus_witness_p2p_has_peer(w->p2p, t->peer_id)) return false;

    nodus_stprobe_req_t req;
    memset(&req, 0, sizeof(req));
    uint8_t msg[NODUS_STPROBE_REQ_MSG_LEN];
    if (nodus_witness_v2_chain_id(w, req.chain_id) != 0 ||
        own_fp(w, req.reporter_fp) != 0 ||
        nodus_random(req.nonce, sizeof(req.nonce)) != 0) {
        QGP_LOG_ERROR(LOG_TAG, "probe of %.16s..: chain id / identity / "
                      "nonce unavailable — NOT OK", t->peer_id);
        t->status = STP_FAIL;
        return true;
    }
    req.epoch_start = e->H;
    memcpy(req.set_hash, e->set->set_hash, 64);
    memcpy(req.target_fp, t->fp, 64);
    req.deadline_ms = wall_ms() + NODUS_STPROBE_BUDGET_MS;

    /* the samples and this node's own hashes BEFORE the request leaves.
     * The presence question bypasses sampling: it has no list to sample
     * (nodus_stprobe_samples refuses an empty one) and nothing to verify
     * — the answer is judged by its code alone (nodus_stprobe_answer_bit) */
    if (t->kind != NODUS_STPROBE_Q_PRESENCE) {
        if (nodus_stprobe_samples(req.nonce, t->fp, t->ks, t->n_ks, t->x,
                                  t->h) != 0) {
            t->status = STP_FAIL;
            return true;
        }
        for (uint32_t i = 0; i < DNA_V2_STORAGE_SAMPLES; i++) {
            if (own_block_id(w, t->h[i], t->hash_h[i]) != 0 ||
                own_block_id(w, t->h[i] + 1, t->hash_h1[i]) != 0) {
                QGP_LOG_ERROR(LOG_TAG, "probe of %.16s..: own v2_blocks has "
                              "no row at %llu/%llu — NOT OK", t->peer_id,
                              (unsigned long long)t->h[i],
                              (unsigned long long)(t->h[i] + 1));
                t->status = STP_FAIL;
                return true;
            }
        }
    }
    if (nodus_stprobe_req_id(&req, t->rq) != 0 ||
        nodus_stprobe_req_encode(&req, msg) != 0) {
        t->status = STP_FAIL;
        return true;
    }
    if (!nodus_witness_p2p_send(w->p2p, t->peer_id, NODUS_P2P_CH_STPROBE,
                                msg, sizeof(msg)))
        return false;             /* queue full / channel not listed     */
    t->deadline_mono_ms = mono_ms() + (int64_t)NODUS_STPROBE_BUDGET_MS;
    t->status = STP_SENT;
    return true;
}

typedef bool (*stp_send_fn)(nodus_witness_t *w, stp_epoch_t *e, stp_target_t *t);

/* The sending pass of one tick: the targets that are PENDING and due, at most
 * NODUS_STPROBE_SENDS_PER_TICK of them, each through `send`. The one place
 * that decides WHICH target leaves, and when: the slot AND tip >= H + 2
 * (K29 Q1; nodus_stprobe_probe_due). The runtime passes probe_send; the test
 * seam below passes a recorder, so a change to this decision is seen by a test
 * that never touches the p2p host. */
static void probes_due_with(nodus_witness_t *w, stp_epoch_t *e, uint64_t tip,
                            stp_send_fn send) {
    uint32_t sent = 0;
    if (!e->active) return;
    for (uint32_t i = 0; i < e->set->count &&
                         sent < NODUS_STPROBE_SENDS_PER_TICK; i++) {
        stp_target_t *t = &e->t[i];
        if (t->status != STP_PENDING ||
            !nodus_stprobe_probe_due(e->H, t->slot, tip))
            continue;
        if (send(w, e, t)) sent++;
    }
}

static void probes_due(nodus_witness_t *w, stp_epoch_t *e, uint64_t tip) {
    probes_due_with(w, e, tip, probe_send);
}

/* test seam: marks the target sent, as a successful probe_send does */
static bool record_send(nodus_witness_t *w, stp_epoch_t *e, stp_target_t *t) {
    (void)w; (void)e;
    t->status = STP_SENT;
    return true;
}

size_t nodus_witness_stprobe_test_sending_pass(uint64_t H, const uint64_t *slots,
                                               size_t n, uint64_t tip,
                                               uint8_t *sent_out) {
    stp_epoch_t e;
    size_t sent = 0;
    if (!slots || !sent_out || n == 0 || n > NODUS_STPROBE_SENDS_PER_TICK)
        return 0;
    memset(&e, 0, sizeof(e));
    e.set = calloc(1, sizeof(*e.set));
    e.t = calloc(n, sizeof(*e.t));
    if (!e.set || !e.t) { free(e.set); free(e.t); return 0; }
    e.set->count = (uint32_t)n;
    e.H = H;
    e.active = true;
    for (size_t i = 0; i < n; i++) {
        e.t[i].status = STP_PENDING;
        e.t[i].slot = slots[i];
    }
    probes_due_with(NULL, &e, tip, record_send);
    for (size_t i = 0; i < n; i++) {
        sent_out[i] = e.t[i].status == STP_SENT;
        sent += sent_out[i];
    }
    free(e.set);
    free(e.t);
    return sent;
}

/* SENT past its deadline → FAIL; with `closing`, PENDING → FAIL (the
 * epoch ended before the target was reached). @return SENT still out. */
static uint32_t expire(stp_epoch_t *e, int64_t now, bool closing) {
    uint32_t out = 0;
    if (!e->active) return 0;
    for (uint32_t i = 0; i < e->set->count; i++) {
        stp_target_t *t = &e->t[i];
        if (t->status == STP_SENT) {
            if (now > t->deadline_mono_ms) {
                t->status = STP_FAIL;
                QGP_LOG_INFO(LOG_TAG, "probe of %.16s.. unanswered by its "
                             "deadline — NOT OK", t->peer_id);
            } else {
                out++;
            }
        } else if (closing && t->status == STP_PENDING) {
            t->status = STP_FAIL;
            QGP_LOG_INFO(LOG_TAG, "storage member %.16s.. was never "
                         "reachable on 0x72 in epoch H=%llu — NOT OK",
                         t->peer_id, (unsigned long long)e->H);
        }
    }
    return out;
}

/* Build, sign and hand the report to this node's own mempool. */
static void report_submit(nodus_witness_t *w, stp_epoch_t *e, uint64_t tip,
                          uint64_t expiry) {
    nodus_cmt_node_t *node = (nodus_cmt_node_t *)w->cmt_node;
    const uint32_t n = e->set->count;
    bool *ok = calloc(n, sizeof(*ok));
    uint8_t call[NODUS_STPROBE_REPORT_CALL_CAP];
    size_t call_len = 0;
    uint32_t set_lim = 0, bm_lim = 0;      /* the set's generation limits */
    uint8_t *env = NULL;
    size_t env_len = 0;
    dna_domain_manifest_t sys;
    uint8_t chain[DNA_CHAIN_ID_LEN];

    e->submitted = true;
    e->last_try_tip = tip;
    e->last_ok = false;
    if (!ok || !node || !node->mem_ready) goto done;
    /* plan 5.8 "The bit": a good probe and, from the payment release on
     * (NODUS_STPAY_REQUIRED), an acknowledged dial of this validator in the same
     * epoch (the evidence closed with the epoch) */
    report_bits(e, NODUS_STPAY_REQUIRED != 0, ok);
    if (nodus_witness_storage_limits_at(w, e->H, &set_lim, &bm_lim) != 0 ||
        nodus_stprobe_report_call(e->H, e->seat, e->set->set_hash, ok, n,
                                  set_lim, call, &call_len) != 0 ||
        nodus_witness_domreg_get(w, DNA_DOMAIN_SYSTEM, NULL, &sys, NULL)
            != 0 ||
        nodus_witness_v2_chain_id(w, chain) != 0 ||
        nodus_stprobe_report_env(chain, sys.ruleset_version,
                                 sys.ruleset_hash, tip + 1, expiry, call,
                                 call_len, 78u + bm_lim,
                                 w->host->identity->pk.bytes,
                                 w->host->identity->sk.bytes, &env,
                                 &env_len) != 0) {
        QGP_LOG_ERROR(LOG_TAG, "report for H=%llu could not be built",
                      (unsigned long long)e->H);
        goto done;
    }
    {
        cmt_mem_tx_info_t           info;
        cmt_mem_response_check_tx_t res;
        cmt_mem_error_t             err;
        memset(&info, 0, sizeof(info));     /* sender_id 0 = local     */
        memset(&res, 0, sizeof(res));
        memset(&err, 0, sizeof(err));
        int rc = cmt_mem_check_tx(node->mem, env, env_len, &info, &res,
                                  &err);
        e->last_ok = rc == CMT_OK && res.code == CMT_MEM_CODE_TYPE_OK;
        e->last_expiry = expiry;
        uint32_t n_ok = 0;
        for (uint32_t i = 0; i < n; i++) n_ok += ok[i] ? 1u : 0u;
        if (e->last_ok)
            QGP_LOG_INFO(LOG_TAG, "report for H=%llu submitted: seat %u, "
                         "%u/%u OK, expiry %llu",
                         (unsigned long long)e->H, (unsigned)e->seat,
                         (unsigned)n_ok, (unsigned)n,
                         (unsigned long long)expiry);
        else
            QGP_LOG_WARN(LOG_TAG, "report for H=%llu refused by CheckTx "
                         "(rc=%d code=%u kind=%d) — retried in %u blocks",
                         (unsigned long long)e->H, rc, (unsigned)res.code,
                         (int)err.kind, (unsigned)NODUS_STPROBE_RESUBMIT_GAP);
    }
done:
    free(env);
    free(ok);
}

static void report_step(nodus_witness_t *w, stp_epoch_t *e, uint64_t tip) {
    const uint64_t E = (uint64_t)DNAC_EPOCH_LENGTH;
    uint64_t expiry = 0;
    if (!e->active || e->done) return;
    int win = nodus_stprobe_report_window(e->H, E, tip, &expiry);
    if (win == 1) return;                       /* not open yet          */
    if (win != 0) {
        int c = nodus_witness_stprobe_report_committed(w, e->H, e->seat);
        if (c != 1)
            QGP_LOG_WARN(LOG_TAG, "report window for H=%llu closed with no "
                         "committed report from seat %u",
                         (unsigned long long)e->H, (unsigned)e->seat);
        e->done = true;
        return;
    }
    int c = nodus_witness_stprobe_report_committed(w, e->H, e->seat);
    if (c == 1) {
        QGP_LOG_INFO(LOG_TAG, "report for H=%llu committed",
                     (unsigned long long)e->H);
        e->done = true;
        return;
    }
    if (c < 0) return;                          /* read fault: next pass */
    if (!e->submitted ||
        (e->last_ok && tip >= e->last_expiry) ||
        (!e->last_ok && tip >= e->last_try_tip + NODUS_STPROBE_RESUBMIT_GAP))
        report_submit(w, e, tip, expiry);
}

void nodus_witness_stprobe_tick(nodus_witness_t *w) {
    if (!w || !w->running || !w->v2_successor || !w->cmt_live || !w->p2p ||
        !w->db || !w->host || !w->host->identity)
        return;
    nodus_cmt_node_t *node = (nodus_cmt_node_t *)w->cmt_node;
    cmt_conr_t *conr = (cmt_conr_t *)w->cmt_conr;
    if (!node || !node->mem_ready || !conr || cmt_conr_wait_sync(conr))
        return;                                 /* block-syncing          */

    struct nodus_stprobe_rt *rt = rt_get(w);
    if (!rt) return;
    const int64_t now = mono_ms();
    if (rt->last_tick_ms != 0 && now >= rt->last_tick_ms &&
        now - rt->last_tick_ms < NODUS_STPROBE_TICK_MS)
        return;
    rt->last_tick_ms = now;

    uint64_t tip = 0, H = 0;
    const uint64_t E = (uint64_t)DNAC_EPOCH_LENGTH;
    if (nodus_witness_v2_tip_height(w, &tip) != 0) return;

    /* the probing epoch ends at tip >= H + E: it becomes the reporting
     * one (an older reporting epoch still open is dropped — its window
     * closed long before) */
    (void)expire(&rt->cur, now, false);
    if (rt->cur.active && tip >= rt->cur.H + E) {
        (void)expire(&rt->cur, now, true);
        epoch_free(&rt->fin);
        rt->fin = rt->cur;
        memset(&rt->cur, 0, sizeof(rt->cur));
        pay_close(rt->pay, &rt->fin, book_seq, w);   /* the evidence closes with the epoch */
    }
    /* what is below the tip's epoch is closed or was never ours to report */
    if (rt->pay && nodus_stprobe_epoch_for_tip(tip, E, &H) == 0)
        nodus_stpay_drop_below(rt->pay, H);
    if (nodus_stprobe_epoch_for_tip(tip, E, &H) == 0 && !rt->cur.active &&
        (!rt->opened_any || H != rt->last_opened_H) &&
        (!rt->fin.active || H > rt->fin.H)) {
        rt->opened_any = true;
        rt->last_opened_H = H;
        epoch_open(w, &rt->cur, H);
    }
    probes_due(w, &rt->cur, tip);

    /* the report waits until no probe of its epoch is still out */
    if (rt->fin.active) {
        if (expire(&rt->fin, now, true) == 0) {
            pay_log(&rt->fin, NODUS_STPAY_REQUIRED != 0);
            report_step(w, &rt->fin, tip);
        }
        if (rt->fin.done) epoch_free(&rt->fin);
    }
}

void nodus_witness_stprobe_free(nodus_witness_t *w) {
    if (!w || !w->stprobe) return;
    struct nodus_stprobe_rt *rt = w->stprobe;
    epoch_free(&rt->cur);
    epoch_free(&rt->fin);
    nodus_stpay_free(rt->pay);
    free(rt);
    w->stprobe = NULL;
}
