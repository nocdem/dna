/**
 * @file nodus_light_storage_chain.c
 * @brief See nodus_light_storage_chain.h.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "nodus_light_storage_chain.h"

#include "crypto/utils/qgp_log.h"
#include "dnac/ledger_roots_v2.h"

#define LOG_TAG "LS_CHAIN"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* the four lists of dnac_storage_rows tables 1 to 4, in this module's order */
enum { L_MEM = 0, L_SET, L_SEG, L_CC, L_N };
static const unsigned L_TABLE[L_N] = { 1, 2, 3, 4 };
static const size_t   L_ROWLEN[L_N] = {
    NODUS_SA_MEMBER_ROW_LEN, NODUS_SA_SETHDR_ROW_LEN,
    NODUS_SA_SEGMENT_ROW_LEN, NODUS_SA_CHAINCFG_ROW_LEN };

typedef struct {
    uint8_t hash[64];
    size_t  n;
    uint8_t (*fp)[64];
} held_set_t;

#define HELD_MAX 4u

struct nlsc {
    nlsc_cfg_t cfg;
    uint64_t   run;                       /* refresh counter                */
    size_t     cursor;                    /* first node of the next refresh */
    size_t     lb_cursor;                 /* first node of the next new light block */
    struct { uint64_t height; size_t next; } lb_last[NLS_LB_MAX];
                                          /* the node after the one that answered
                                           * for this height last; 0 = empty   */
    size_t     lb_slot;
    size_t     hl_cursor;                 /* first node of the next new hash list */
    struct { uint64_t k; size_t next; } hl_last[NLS_HL_MAX];
    size_t     hl_slot;
    /* the lists of the last verified refresh (raw rows) */
    uint8_t   *rows[L_N];
    size_t     rows_len[L_N];
    int        have[L_N];
    nodus_sa_roots_t roots;               /* the roots they were verified against */
    uint64_t   last_h;                    /* proof height of the last one   */
    int        have_ctx;
    uint64_t   ctx_header_height, ctx_boundary, last_set_epoch;
    uint64_t   members;
    int        has_place;
    uint64_t   place;
    nodus_sa_key_t *keys;                 /* verified keys                  */
    size_t     n_keys;
    held_set_t held[HELD_MAX];
    size_t     n_held, held_next;
    uint64_t   refreshes, failures;
    int        db_failed;                 /* the last write failed (status)  */
    /* this node's own registry row as the last verified context has it, for
     * nlsc_look_own: 0 = not known (the row was left out), 1 = proven absent,
     * 2 = proven present (own_row) */
    int        own_kind;
    uint8_t    own_row[NODUS_SA_REGISTRY_ROW_LEN];
    int        own_changed;               /* a look said "changed"           */
    size_t     look_cursor;               /* the node of the next look       */
    /* what the last PUBLISHED context lacks (nlsc_sched_fill: NLSC_WHY_
     * INCOMPLETE): the seats of H + 2 could not be had; the key request ended
     * without an answer, was malformed or had rejected keys. The next published
     * context sets both again, so it clears them when it has what was missing. */
    int        seats_missing;
    int        keys_missing;
};

/* ── small helpers ───────────────────────────────────────────────────── */

static int cmp64(const void *a, const void *b) {
    return memcmp(a, b, 64);
}

static void put_be64(uint64_t v, uint8_t *o) {
    for (int i = 7; i >= 0; i--) { o[i] = (uint8_t)v; v >>= 8; }
}

nlsc_t *nlsc_new(const nlsc_cfg_t *cfg) {
    nlsc_t *st;
    if (!cfg) return NULL;
    st = calloc(1, sizeof(*st));
    if (!st) return NULL;
    st->cfg = *cfg;
    return st;
}

static void held_free(held_set_t *h) {
    free(h->fp);
    memset(h, 0, sizeof(*h));
}

void nlsc_free(nlsc_t *st) {
    if (!st) return;
    for (int l = 0; l < L_N; l++) free(st->rows[l]);
    for (size_t i = 0; i < HELD_MAX; i++) held_free(&st->held[i]);
    free(st->keys);
    free(st);
}

void nlsc_test_set_context(nlsc_t *st, uint64_t members) {
    if (!st) return;
    st->have_ctx = 1;
    st->members = members;
}

uint64_t nlsc_last_h(const nlsc_t *st) { return st ? st->last_h : 0; }
uint64_t nlsc_members(const nlsc_t *st) { return st ? st->members : 0; }

void nlsc_sched_fill(const nlsc_t *st, nlsc_sched_in_t *in) {
    in->epoch_length = (uint64_t)DNAC_EPOCH_LENGTH;
    in->members = st->members;
    in->have_ctx = st->have_ctx;
    in->ctx_header_height = st->ctx_header_height;
    in->ctx_boundary = st->ctx_boundary;
    in->has_place = st->has_place;
    in->place = st->place;
    in->last_set_epoch = st->last_set_epoch;
    in->own_changed = st->own_changed;
    in->seats_missing = st->seats_missing;
    in->keys_missing = st->keys_missing;
}

void nlsc_sched_init(nlsc_sched_in_t *in, int64_t start_ns) {
    memset(in, 0, sizeof(*in));
    in->last_check_ns = -1;
    in->retry_not_before_ns = -1;
    in->last_unknown_refresh_ns = -1;
    in->last_probe_refresh_ns = -1;
    in->last_own_refresh_ns = -1;
    in->last_look_ns = -1;
    in->boundary_header_ns = -1;
    in->announced_rose_ns = -1;
    in->announced_b_ns = -1;
    in->last_refresh_ns = -1;
    in->again_last_ns = -1;
    in->start_ns = start_ns;
}

static uint64_t boundary_of_header(uint64_t header_height, uint64_t e);

/* The epoch an announced height belongs to: the state after block H is the
 * state of epoch H, so the height H itself already names it (a header height
 * h + 1 = H + 1 is what verifies it, boundary_of_header). */
static uint64_t announced_epoch(uint64_t height, uint64_t e) {
    return e ? (height / e) * e : 0;
}

void nlsc_note_announced(nlsc_sched_in_t *in, uint64_t height, int64_t stamp_ns) {
    if (height == 0) return;
    in->announced_height = height;
    if (height > in->announced_top ||
        in->announced_top - height > in->epoch_length) {
        const uint64_t b = announced_epoch(height, in->epoch_length);
        in->announced_top = height;
        in->announced_rose_ns = stamp_ns;
        /* the epoch follows the highest height seen, so a middle that goes down
         * a block at a boundary does not start the delay again */
        if (b != in->announced_b) {
            in->announced_b = b;
            in->announced_b_ns = stamp_ns;
        }
    }
}

void nlsc_note_check(nlsc_sched_in_t *in, int64_t now_ns) {
    in->last_check_ns = now_ns;
    if (in->have_ctx && in->announced_b > in->ctx_boundary)
        in->checked_boundary = in->announced_b;
}

void nlsc_note_refresh(nlsc_sched_in_t *in, nlsc_why_t why, int published,
                       int64_t now_ns) {
    if (why == NLSC_WHY_PROBE) in->last_probe_refresh_ns = now_ns;
    if (why == NLSC_WHY_ASKER) in->last_unknown_refresh_ns = now_ns;
    if (why == NLSC_WHY_OWN) in->last_own_refresh_ns = now_ns;
    in->last_refresh_ns = now_ns;
    /* a published refresh of the announced epoch may still have left the context
     * in the old one (the node asked was a block behind): the next is asked
     * after NLSC_AGAIN_NS, a few times, nlsc_sched. in->ctx_boundary is the
     * one from before this refresh. */
    if (published && why == NLSC_WHY_BOUNDARY &&
        in->announced_b > in->ctx_boundary) {
        if (in->again_b != in->announced_b) {
            in->again_b = in->announced_b;
            in->again_n = 0;
        }
        in->again_n++;
        in->again_last_ns = now_ns;
    }
    /* the next look at the own row is one interval after the proof */
    if (published) in->last_look_ns = now_ns;
}

/* ── storage.db: opening and loading ─────────────────────────────────── */

nlsc_db_action_t nlsc_db_open(const char *path,
                              const uint8_t chain_id[NODUS_SDB_CHAIN_ID_LEN],
                              nodus_sdb_t **db) {
    nodus_sdb_rc_t rc = nodus_sdb_open(path, chain_id, db);
    switch (rc) {
    case NODUS_SDB_OK:            return NLSC_DB_READY;
    case NODUS_SDB_CREATED:       return NLSC_DB_CREATED;
    case NODUS_SDB_ERR_OTHER_CHAIN: return NLSC_DB_REFUSE_OTHER_CHAIN;
    case NODUS_SDB_ERR_SCHEMA:    return NLSC_DB_REFUSE_SCHEMA;
    case NODUS_SDB_ERR_DAMAGED:
        /* the file is there and is not a storage.db: delete and make a new
         * one; every file on disk is then checked again before use */
        if (nodus_sdb_delete(path) != 0) return NLSC_DB_STOP_IO;
        rc = nodus_sdb_open(path, chain_id, db);
        return (rc == NODUS_SDB_CREATED || rc == NODUS_SDB_OK)
                   ? NLSC_DB_REPLACED : NLSC_DB_STOP_IO;
    default:                      /* IO, and anything unforeseen: the file may
                                   * be good, it is never deleted for this */
        return NLSC_DB_STOP_IO;
    }
}

nls_state_t nlsc_db_state(nlsc_db_action_t a) {
    switch (a) {
    case NLSC_DB_REFUSE_OTHER_CHAIN: return NLS_ST_OTHER_CHAIN;
    case NLSC_DB_REFUSE_SCHEMA:      return NLS_ST_NEWER_DIRECTORY;
    case NLSC_DB_STOP_IO:            return NLS_ST_DISK;
    default:                         return NLS_ST_STARTING;
    }
}

/* The one mutex of storage.db (nlsc_cfg_t.db_lock). */
static void db_lock(nlsc_t *st) {
    if (st->cfg.db_lock) st->cfg.db_lock(st->cfg.db_ctx);
}
static void db_unlock(nlsc_t *st) {
    if (st->cfg.db_unlock) st->cfg.db_unlock(st->cfg.db_ctx);
}

static int load_locked(nlsc_t *st, nodus_sdb_rc_t *db_rc) {
    nodus_sdb_proven_t pv;
    nodus_sdb_rc_t rc;
    nodus_sa_segment_t *seg = NULL;
    nodus_sa_cc_t *cc = NULL;
    nodus_sa_key_t *keys = NULL;
    size_t n = 0;
    if (db_rc) *db_rc = NODUS_SDB_OK;
    if (!st || !st->cfg.db) return 0;

    rc = nodus_sdb_get_proven(st->cfg.db, &pv);
    if (rc == NODUS_SDB_NONE) return 0;
    if (rc != NODUS_SDB_OK) goto fail;

    rc = nodus_sdb_get_segments(st->cfg.db, &seg, &n);
    if (rc != NODUS_SDB_OK) goto fail;
    if (n) {
        uint8_t *p = malloc(n * NODUS_SA_SEGMENT_ROW_LEN);
        if (!p) { free(seg); return -1; }
        for (size_t i = 0; i < n; i++) {
            uint8_t *r = p + i * NODUS_SA_SEGMENT_ROW_LEN;
            put_be64(seg[i].k, r);
            memcpy(r + 8, seg[i].root, 64);
            put_be64(seg[i].published_height, r + 72);
        }
        st->rows[L_SEG] = p;
        st->rows_len[L_SEG] = n * NODUS_SA_SEGMENT_ROW_LEN;
        st->have[L_SEG] = 1;
    }
    free(seg);
    seg = NULL;

    rc = nodus_sdb_get_chain_config(st->cfg.db, &cc, &n);
    if (rc != NODUS_SDB_OK) goto fail;
    if (n) {
        uint8_t *p = malloc(n * NODUS_SA_CHAINCFG_ROW_LEN);
        if (!p) { free(cc); return -1; }
        for (size_t i = 0; i < n; i++) {
            uint8_t *r = p + i * NODUS_SA_CHAINCFG_ROW_LEN;
            r[0] = cc[i].param_id;
            put_be64(cc[i].new_value, r + 1);
            put_be64(cc[i].effective_block, r + 9);
            put_be64(cc[i].commit_block, r + 17);
            put_be64(cc[i].proposal_nonce, r + 25);
        }
        st->rows[L_CC] = p;
        st->rows_len[L_CC] = n * NODUS_SA_CHAINCFG_ROW_LEN;
        st->have[L_CC] = 1;
    }
    free(cc);
    cc = NULL;

    rc = nodus_sdb_get_keys(st->cfg.db, &keys, &n);
    if (rc != NODUS_SDB_OK) goto fail;
    st->keys = keys;
    st->n_keys = n;

    /* the roots decide only WHICH lists are read again; the cached rows
     * still go through nodus_sa_build against a new proof */
    st->roots = pv.roots;
    st->last_h = pv.h;
    return 0;
fail:
    if (db_rc) *db_rc = rc;
    free(seg);
    free(cc);
    return -1;
}

int nlsc_load(nlsc_t *st, nodus_sdb_rc_t *db_rc) {
    int r;
    if (!st || !st->cfg.db) {
        if (db_rc) *db_rc = NODUS_SDB_OK;
        return 0;
    }
    db_lock(st);
    r = load_locked(st, db_rc);
    db_unlock(st);
    return r;
}

/* ── when a refresh runs ─────────────────────────────────────────────── */

int64_t nlsc_interval_ns(uint64_t members) {
    int64_t c;
    if (members > (1u << 20)) members = (1u << 20);
    c = (int64_t)members * NLSC_INTERVAL_PER_MEMBER_NS;
    return c > NLSC_INTERVAL_MIN_NS ? c : NLSC_INTERVAL_MIN_NS;
}

static uint64_t boundary_of_header(uint64_t header_height, uint64_t e) {
    return header_height ? ((header_height - 1) / e) * e : 0;
}

int64_t nlsc_boundary_delay_ns(const nlsc_sched_in_t *in, uint64_t boundary) {
    const uint64_t e = in->epoch_length;
    const uint64_t nb = boundary;
    if (!in->have_ctx || !in->has_place) return 0;           /* no place    */
    if (in->last_set_epoch + e != nb) return 0;              /* not set(H-E) */
    if (in->place + in->seats >= in->members) return 0;      /* the last seats */
    return (int64_t)in->place * NLSC_PLACE_STEP_NS;
}

/* The announced height lies within NLSC_QUIET_BLOCKS of the next epoch. */
static int epoch_is_near(const nlsc_sched_in_t *in) {
    const uint64_t e = in->epoch_length;
    return in->announced_height != 0 && e != 0 &&
           e - in->announced_height % e <= NLSC_QUIET_BLOCKS;
}

void nlsc_sched(const nlsc_sched_in_t *in, int64_t now_ns,
                nlsc_sched_out_t *out) {
    int best_prio = 99;
    const int64_t floor_ns = in->retry_not_before_ns;
    memset(out, 0, sizeof(*out));

#define OFFER(ACT, WHY, AT, PRIO, IS_REFRESH) do { \
        int64_t at_ = (AT); \
        if ((IS_REFRESH) && floor_ns >= 0 && at_ < floor_ns) at_ = floor_ns; \
        if (at_ < now_ns) at_ = now_ns; \
        if (out->act == NLSC_ACT_NONE || at_ < out->at_ns || \
            (at_ == out->at_ns && (PRIO) < best_prio)) { \
            out->act = (ACT); out->why = (WHY); out->at_ns = at_; \
            best_prio = (PRIO); \
        } \
    } while (0)

    if (!in->have_ctx) {
        OFFER(NLSC_ACT_REFRESH, NLSC_WHY_FIRST, now_ns, 0, 1);
    } else {
        if (in->probe_epoch > in->ctx_boundary) {
            int64_t at = in->last_probe_refresh_ns < 0
                ? now_ns : in->last_probe_refresh_ns + NLSC_PROBE_GAP_NS;
            OFFER(NLSC_ACT_REFRESH, NLSC_WHY_PROBE, at, 1, 1);
        }
        if (in->unknown_asker) {
            int64_t at = in->last_unknown_refresh_ns < 0
                ? now_ns : in->last_unknown_refresh_ns + NLSC_UNKNOWN_ASKER_GAP_NS;
            OFFER(NLSC_ACT_REFRESH, NLSC_WHY_ASKER, at, 2, 1);
        }
        /* this node's own row: unknown, not written, or the look said it
         * changed; one refresh per interval at most */
        if (in->own_unknown || in->own_changed) {
            int64_t at = in->last_own_refresh_ns < 0
                ? now_ns : in->last_own_refresh_ns + nlsc_interval_ns(in->members);
            OFFER(NLSC_ACT_REFRESH, NLSC_WHY_OWN, at, 2, 1);
        }
        /* a newer header of the SAME epoch starts nothing: the assignment, the
         * sets and the lists change at a boundary only */
        if (in->latest_header_height > in->ctx_header_height &&
            boundary_of_header(in->latest_header_height, in->epoch_length) >
                in->ctx_boundary) {
            /* the boundary refresh takes the place of the ordinary one */
            const uint64_t nb = boundary_of_header(in->latest_header_height,
                                                   in->epoch_length);
            int64_t base = in->boundary_header_ns >= 0
                               ? in->boundary_header_ns : now_ns;
            OFFER(NLSC_ACT_REFRESH, NLSC_WHY_BOUNDARY,
                  base + nlsc_boundary_delay_ns(in, nb), 3, 1);
        }
        /* the validators announce a new epoch: the refresh needs no look for a
         * header before it (it verifies header h + 1 itself). When at least one
         * whole epoch was missed (the computer slept, the trust may have
         * expired) the look comes first, and until it was made nothing is
         * offered here. */
        if (in->announced_b > in->ctx_boundary &&
            !(in->announced_b > in->ctx_boundary + in->epoch_length &&
              in->checked_boundary < in->announced_b)) {
            const int64_t base = in->announced_b_ns >= 0 ? in->announced_b_ns
                                                         : now_ns;
            int64_t at = base + nlsc_boundary_delay_ns(in, in->announced_b);
            /* published, and still in the old epoch: again soon, a few times,
             * then once per interval. An epoch other than the one of the last
             * such refresh keeps the distance of a probe: real epochs are far
             * apart, and one validator that names a higher epoch with every
             * answer gets no refresh after refresh */
            if (in->again_last_ns >= 0) {
                const int64_t gap = in->again_b != in->announced_b
                    ? NLSC_PROBE_GAP_NS
                    : in->again_n <= NLSC_AGAIN_TRIES
                        ? NLSC_AGAIN_NS : nlsc_interval_ns(in->members);
                if (in->again_last_ns + gap > at) at = in->again_last_ns + gap;
            }
            OFFER(NLSC_ACT_REFRESH, NLSC_WHY_BOUNDARY, at, 3, 1);
        }
        /* what the last context lacked: the seats of H + 2 are asked for again
         * soon (probes are held until a context knows them), member keys at the
         * interval */
        if (in->seats_missing) {
            OFFER(NLSC_ACT_REFRESH, NLSC_WHY_INCOMPLETE,
                  in->last_refresh_ns < 0 ? now_ns
                      : in->last_refresh_ns + NLSC_RETRY_NS, 3, 1);
        }
        if (in->keys_missing) {
            OFFER(NLSC_ACT_REFRESH, NLSC_WHY_INCOMPLETE,
                  in->last_refresh_ns < 0 ? now_ns
                      : in->last_refresh_ns + nlsc_interval_ns(in->members),
                  3, 1);
        }
        /* the look at the own row, one node, once per interval. With it goes
         * the upkeep of the nodes, which can wait seconds for one that does not
         * answer: neither is begun in the last blocks before an epoch, so that
         * the refresh of the epoch finds this thread free */
        if (!epoch_is_near(in)) {
            int64_t at = in->last_look_ns < 0
                ? now_ns : in->last_look_ns + nlsc_interval_ns(in->members);
            OFFER(NLSC_ACT_LOOK_OWN, NLSC_WHY_OWN, at, 5, 0);
        }
    }
    {
        /* a header is looked for only for a reason (decision 2026-12-25): no
         * context; a whole epoch missed; a new announced epoch whose refresh
         * failed; or the hint cannot be had (silent, no network) */
        const int64_t c = nlsc_interval_ns(in->members);
        const int64_t ref = in->announced_rose_ns >= 0 ? in->announced_rose_ns
                                                    : in->start_ns;
        const uint64_t ab = in->announced_b;
        const int new_epoch = in->have_ctx && ab > in->ctx_boundary;
        const int missed = new_epoch && ab > in->ctx_boundary + in->epoch_length;
        const int failed = new_epoch && in->retry_not_before_ns >= 0;
        const int silent = now_ns - ref >= NLSC_STATUS_SILENT_NS;
        if (!in->have_ctx || missed || failed || silent || in->no_network) {
            int64_t at = in->last_check_ns < 0
                ? now_ns : in->last_check_ns + c;
            /* the first look after a missed epoch is at once (with the distance
             * of a probe from the look before, see above) */
            if (missed && in->checked_boundary < ab && in->last_check_ns >= 0)
                at = in->last_check_ns + NLSC_PROBE_GAP_NS;
            OFFER(NLSC_ACT_CHECK_HEADER, NLSC_WHY_INTERVAL, at, 4, 0);
        }
    }
#undef OFFER
}

int nlsc_seat_source(const uint8_t next_validators_hash[64],
                     const uint8_t (*held)[64], size_t n_held) {
    for (size_t i = 0; i < n_held; i++)
        if (memcmp(held[i], next_validators_hash, 64) == 0) return (int)i;
    return -1;
}

nlsc_sess_t nlsc_sessions(uint64_t members, int open, int work_running,
                          int64_t now_ns, int64_t work_due_ns) {
    const int want_open =
        nlsc_interval_ns(members) <= NLSC_INTERVAL_MIN_NS ||
        work_running || work_due_ns - now_ns <= NLSC_SESSION_LEAD_NS;
    if (want_open) return open ? NLSC_SESS_KEEP : NLSC_SESS_OPEN_NOW;
    return open ? NLSC_SESS_CLOSE_NOW : NLSC_SESS_KEEP;
}

/* ── the refresh ─────────────────────────────────────────────────────── */

typedef enum {
    A_DONE = 0, A_STALE, A_SOFT, A_WRONG, A_AGAIN, A_ROLE, A_LOCKED, A_STOP,
    A_INTERNAL,
    A_NEWER                     /* the node says the chain runs newer rules  */
} att_t;

typedef struct {
    uint8_t *p;
    size_t   len, cap;
    uint64_t h;
    int      cached;        /* the bytes in p are (or start with) st's cache */
    int      owned;         /* p is ours to free / hand over                 */
} wl_t;

typedef struct {
    wl_t   l[L_N];
    uint8_t (*asked)[64];
    size_t  n_asked;
    uint8_t *reg;           /* registry rows (a copy)                        */
    size_t   reg_len;
    uint64_t reg_h;
    nodus_sa_key_t *newkeys;
    size_t   n_newkeys;
} work_t;

static void work_free(work_t *w) {
    for (int l = 0; l < L_N; l++)
        if (w->l[l].owned) free(w->l[l].p);
    free(w->asked);
    free(w->reg);
    free(w->newkeys);
    memset(w, 0, sizeof(*w));
}

static int reply_to_att(nlsc_reply_t r) {
    switch (r) {
    case NLSC_R_OK:      return A_DONE;
    case NLSC_R_BAD:     return A_WRONG;
    default:             return A_SOFT;   /* silent, limited, older node     */
    }
}

/* waits: 0 done, 1 budget spent, 2 stop */
static int do_wait(const nlsc_io_t *io, nlsc_result_t *res, int64_t ns,
                   nlsc_wait_t why) {
    if (res->waited_ns + ns > NLSC_WAIT_BUDGET_NS)
        ns = NLSC_WAIT_BUDGET_NS - res->waited_ns;
    if (ns <= 0) return 1;
    res->waited_ns += ns;
    return io->wait_ns(io->user, ns, why) != 0 ? 2 : 0;
}

/* the key `after` of the last row of a page (plan 6.1 table of keys) */
static size_t last_key(int l, const uint8_t *rows, size_t len, uint8_t key[72]) {
    const uint8_t *r = rows + len - L_ROWLEN[l];
    switch (l) {
    case L_MEM: memcpy(key, r, 72); return 72;
    case L_SET:
    case L_SEG: memcpy(key, r, 8); return 8;
    default:    key[0] = r[0]; memcpy(key + 1, r + 9, 8); return 9;
    }
}

static int wl_append(wl_t *w, const uint8_t *p, size_t n) {
    if (w->len + n > w->cap) {
        size_t nc = w->cap ? w->cap : 4096;
        uint8_t *nb;
        while (nc < w->len + n) {
            if (nc > SIZE_MAX / 2) return -1;
            nc *= 2;
        }
        nb = realloc(w->p, nc);
        if (!nb) return -1;
        w->p = nb;
        w->cap = nc;
    }
    if (n) memcpy(w->p + w->len, p, n);
    w->len += n;
    return 0;
}

static void count_req(nlsc_result_t *res, int l) {
    switch (l) {
    case L_MEM: res->req_members++; break;
    case L_SET: res->req_sets++; break;
    case L_SEG: res->req_segments++; break;
    default:    res->req_cc++; break;
    }
}

/* Read one list: pages of one node at one height. `prefix` bytes of w->p are
 * a cached start (segments only) after which the pages continue. Returns an
 * att_t: A_DONE, A_SOFT (no answer, or not finished at `deadline_ns`),
 * A_WRONG, A_AGAIN (the pages named different heights NLSC_PAGE_RESTARTS
 * times: the chain moved under us). */
static int fetch_list(const nlsc_io_t *io, size_t node, int l, wl_t *w,
                      size_t prefix, int64_t deadline_ns, nlsc_result_t *res) {
    unsigned restarts = 0;
    for (;;) {
        uint8_t after[72], next[72];
        size_t alen = 0;
        uint64_t first_h = 0;
        w->len = prefix;
        if (prefix) alen = last_key(l, w->p, prefix, after);
        for (unsigned page = 0;; page++) {       /* every page goes on after the
                                                  * one before; the list has a
                                                  * size and a time limit     */
            nlsc_rows_t pg;
            nlsc_reply_t r;
            memset(&pg, 0, sizeof(pg));
            count_req(res, l);
            r = io->rows(io->user, node, L_TABLE[l], alen ? after : NULL, alen,
                         NULL, 0, &pg);
            if (r != NLSC_R_OK) return reply_to_att(r);
            if (page == 0) first_h = pg.height;
            if (pg.height != first_h) {
                io->release(io->user, pg.owner);
                break;                            /* read the list again      */
            }
            if ((pg.len % L_ROWLEN[l]) != 0 || (pg.len && !pg.rows) ||
                (pg.more && pg.len == 0) ||
                pg.len > NLSC_LIST_MAX_BYTES - w->len) {
                io->release(io->user, pg.owner);
                return A_WRONG;
            }
            if (wl_append(w, pg.rows, pg.len) != 0) {
                io->release(io->user, pg.owner);
                return A_INTERNAL;
            }
            io->release(io->user, pg.owner);
            if (!pg.more) {
                w->h = first_h;
                return A_DONE;
            }
            {
                const size_t nl = last_key(l, w->p, w->len, next);
                if (alen && memcmp(next, after, nl) <= 0) return A_WRONG;
                memcpy(after, next, nl);
                alen = nl;
            }
            if (io->now_ns(io->user) > deadline_ns) return A_SOFT;
        }
        if (++restarts > NLSC_PAGE_RESTARTS) return A_AGAIN;
        if (io->now_ns(io->user) > deadline_ns) return A_SOFT;
    }
}

static const char *refusal_text(nodus_sa_status_t s) {
    return nodus_sa_status_name(s);
}

static int list_of_status(nodus_sa_status_t s) {
    switch (s) {
    case NODUS_SA_ROOT_MEMBERS:  return L_MEM;
    case NODUS_SA_ROOT_SETS:     return L_SET;
    case NODUS_SA_ROOT_SEGMENTS: return L_SEG;
    case NODUS_SA_ROOT_CHAINCFG: return L_CC;
    default:                     return -1;
    }
}

static void held_add(nlsc_t *st, nlsc_valset_t *vs) {
    held_set_t *h;
    for (size_t i = 0; i < HELD_MAX; i++)
        if (st->held[i].fp && memcmp(st->held[i].hash, vs->hash, 64) == 0) {
            free(vs->fp);
            vs->fp = NULL;
            return;
        }
    h = &st->held[st->held_next++ % HELD_MAX];
    held_free(h);
    memcpy(h->hash, vs->hash, 64);
    h->n = vs->n;
    h->fp = vs->fp;                       /* ownership passes */
    vs->fp = NULL;
    if (st->n_held < HELD_MAX) st->n_held++;
}

/* The seat set of H + 2 (plan 5.2 "The epoch boundary"), H = the boundary of
 * h. The set of h + 2 is the same one: the chain changes its validators only
 * in the block of a boundary (nodus_witness_cmt_app.c finalize, "§A"), and a
 * change of the block X holds from X + 2, so from H + 2 to H + E + 1 the set
 * stays, and H <= h < H + E. So header h + 2 is needed only when the proof is
 * the one of the boundary block itself and the validators changed there: it is
 * one block away and waited for like header h + 1.
 * @return A_DONE (out->known), A_SOFT (not known now), A_LOCKED, A_STOP. */
static int seats_for(nlsc_t *st, const nlsc_io_t *io, nls_t *hub, uint64_t h,
                     const nlsc_header_t *hdr, nlsc_result_t *res,
                     nls_seats_t *out) {
    uint8_t hashes[HELD_MAX][64];
    size_t map[HELD_MAX], n = 0;
    nlsc_valset_t vs;
    int idx;
    memset(out, 0, sizeof(*out));
    out->height = h + 2;

    /* the set of header h + 1 itself is one the light client verified */
    memset(&vs, 0, sizeof(vs));
    if (io->validators_at(io->user, hdr->height, &vs) == 0 && vs.fp &&
        memcmp(vs.hash, hdr->validators_hash, 64) == 0)
        held_add(st, &vs);
    else
        free(vs.fp);

    for (size_t i = 0; i < HELD_MAX; i++)
        if (st->held[i].fp) {
            memcpy(hashes[n], st->held[i].hash, 64);
            map[n++] = i;
        }
    idx = nlsc_seat_source(hdr->next_validators_hash,
                           (const uint8_t (*)[64])hashes, n);
    if (idx < 0) {                       /* verify header H + 2               */
        nlsc_header_t h2;
        int64_t step = NLSC_HEADER_STEP_NS;
        for (;;) {
            nlsc_h_t r = io->header_at(io->user, h + 2, &h2);
            int wr;
            if (r == NLSC_H_OK) break;
            if (r == NLSC_H_LOCKED) return A_LOCKED;
            if (r == NLSC_H_FAIL) return A_SOFT;
            wr = do_wait(io, res, step, NLSC_WAIT_HEADER);
            if (wr == 1) return A_SOFT;
            if (wr == 2) return A_STOP;
            if (step < NLSC_HEADER_STEP_MAX_NS) step *= 2;
        }
        if (h2.height != h + 2 ||
            memcmp(h2.validators_hash, hdr->next_validators_hash, 64) != 0)
            return A_SOFT;
        nls_note_trusted(hub, h2.height);
        memset(&vs, 0, sizeof(vs));
        if (io->validators_at(io->user, h2.height, &vs) != 0 || !vs.fp ||
            memcmp(vs.hash, h2.validators_hash, 64) != 0) {
            free(vs.fp);
            return A_SOFT;
        }
        held_add(st, &vs);
        n = 0;
        for (size_t i = 0; i < HELD_MAX; i++)
            if (st->held[i].fp) {
                memcpy(hashes[n], st->held[i].hash, 64);
                map[n++] = i;
            }
        idx = nlsc_seat_source(hdr->next_validators_hash,
                               (const uint8_t (*)[64])hashes, n);
        if (idx < 0) return A_SOFT;
    }
    {
        const held_set_t *hs = &st->held[map[idx]];
        out->known = 1;
        memcpy(out->hash, hs->hash, 64);
        out->n = hs->n;
        out->fp = hs->fp;                /* borrowed; nls_ctx_new copies    */
    }
    return A_DONE;
}

/* The row of `me` in an answer of table 5 (rows of NODUS_SA_REGISTRY_ROW_LEN
 * bytes that start with the node's fingerprint), or NULL. */
static const uint8_t *own_row_find(const uint8_t *rows, size_t len,
                                   const uint8_t me[64]) {
    if (!rows || len % NODUS_SA_REGISTRY_ROW_LEN != 0) return NULL;
    for (size_t off = 0; off < len; off += NODUS_SA_REGISTRY_ROW_LEN)
        if (memcmp(rows + off, me, 64) == 0) return rows + off;
    return NULL;
}

static nls_state_t own_state(const nodus_sa_ctx_t *c, const uint8_t me[64],
                             uint32_t *fail_out) {
    const nodus_sa_reg_t *r = nodus_sa_reg_of(c, me);
    int in_h = 0, in_prev = 0;
    uint32_t fs = 0;
    if (!r) return NLS_ST_STARTING;
    if (r->state == NODUS_SA_REG_NOT_REGISTERED) return NLS_ST_NOT_REGISTERED;
    if (r->state == NODUS_SA_REG_UNKNOWN) return NLS_ST_STATUS_UNKNOWN;
    if (c->have_set_h)
        for (size_t i = 0; i < c->set_h.n; i++)
            if (memcmp(c->set_h.fp[i], me, 64) == 0) {
                in_h = 1;
                fs = c->set_h.fail_streak[i];
                break;
            }
    if (c->have_set_prev)
        for (size_t i = 0; i < c->set_prev.n; i++)
            if (memcmp(c->set_prev.fp[i], me, 64) == 0) { in_prev = 1; break; }
    if (fail_out) *fail_out = fs;
    if (r->row.status == DNA_V2_STORAGE_ACTIVE) {
        if (!in_h) return NLS_ST_WAITING;
        /* skipped = the counter has reached the limit of the storage rule at
         * the boundary of set(H) (chain setting 28; 3 under the old rule) */
        return fs >= c->rule_h.fail_limit ? NLS_ST_SKIPPED : NLS_ST_ACTIVE;
    }
    /* outside set(H) too: a node that leaves before its first frozen set is
     * released at the next boundary, not yet */
    if (r->row.status == DNA_V2_STORAGE_EXITING) return NLS_ST_EXITING;
    /* "out" is also the state from which the node may register again, so it
     * begins only where the chain takes it (nodus_witness_rt_native.c, the
     * re-registration rule: (height - 1) / E - (exit height - 1) / E >= 2; the
     * next block is boundary + 1 or later). For a node that was in a frozen set
     * that is when it leaves set(H - E); one that left before its first set is
     * in neither set at once and waits the same time here. */
    if (in_prev || r->row.exit_height == 0 || c->epoch_length == 0 ||
        c->boundary / c->epoch_length <
            (r->row.exit_height - 1u) / c->epoch_length + 2u)
        return NLS_ST_RELEASED_PREV;
    return NLS_ST_RELEASED_OUT;
}

static void status_set(const nlsc_t *st, nls_t *hub, nls_state_t state,
                       const nls_ctx_t *c, const nlsc_result_t *res,
                       int64_t now_ns) {
    nls_status_t s;
    memset(&s, 0, sizeof(s));
    s.state = state;
    if (c) {
        s.h = c->h;
        s.header_height = c->header_height;
        s.boundary = c->boundary;
        s.n_hold = c->sa->n_hold;
        s.n_probe = c->sa->n_probe;
    } else {
        nls_status_t cur;
        nls_status_get(hub, &cur);
        s.h = cur.h;
        s.header_height = cur.header_height;
        s.boundary = cur.boundary;
        s.n_hold = cur.n_hold;
        s.n_probe = cur.n_probe;
    }
    s.refreshes = st->refreshes;
    s.refresh_failures = st->failures;
    s.last_refresh_ns = now_ns;
    s.db_failed = st->db_failed;
    if (res && res->why != NODUS_SA_OK)
        snprintf(s.last_refusal, sizeof(s.last_refusal), "%s",
                 refusal_text(res->why));
    nls_status_update(hub, &s);
}

/* one try against one node; every callback runs with no lock held */
static int attempt(nlsc_t *st, const nlsc_io_t *io, nls_t *hub, size_t node,
                   const uint8_t (*extra)[64], size_t n_extra,
                   int64_t node_from_ns, nlsc_result_t *res) {
    work_t w;
    nlsc_header_t latest, hdr;
    nlsc_proof_t pf;
    nlsc_reply_t rep;
    nodus_sa_roots_t roots;
    nodus_sa_refusal_t why;
    nodus_sa_in_t in;
    nodus_sa_ctx_t *sa = NULL;
    nls_seats_t seats;
    nls_ctx_t *ctx = NULL;
    int have_pf = 0, rc = A_SOFT;
    int keys_bad = 0, seats_bad = 0;      /* what this context will lack      */
    int64_t now = io->now_ns(io->user), header_step = NLSC_HEADER_STEP_NS;
    int64_t deadline;

    memset(&w, 0, sizeof(w));
    memset(&pf, 0, sizeof(pf));
    memset(&seats, 0, sizeof(seats));

    if (io->latest(io->user, &latest) != 0) return A_SOFT;
    nls_note_trusted(hub, latest.height);

    /* 1. one proof: own key + at most 127 askers, ascending, no doubles */
    {
        w.asked = malloc((1 + n_extra) * 64);
        if (!w.asked) { rc = A_INTERNAL; goto out; }
        memcpy(w.asked[0], st->cfg.me, 64);
        for (size_t i = 0; i < n_extra; i++) memcpy(w.asked[1 + i], extra[i], 64);
        qsort(w.asked, 1 + n_extra, 64, cmp64);
        w.n_asked = 0;
        for (size_t i = 0; i < 1 + n_extra; i++)
            if (w.n_asked == 0 || memcmp(w.asked[w.n_asked - 1], w.asked[i], 64))
                memcpy(w.asked[w.n_asked++], w.asked[i], 64);
    }
    res->req_proof++;
    rep = io->state_proof(io->user, node, (const uint8_t (*)[64])w.asked,
                          w.n_asked, &pf);
    if (rep != NLSC_R_OK) { rc = reply_to_att(rep); goto out; }
    have_pf = 1;

    /* not a fault of the content: an older node, or a proof the chain has
     * already left behind */
    if (pf.generation < NODUS_SA_RULESET_GEN) { rc = A_SOFT; goto out; }
    /* a newer generation cannot be verified by this program, so it is only what
     * this node says: ask the others (nlsc_refresh decides) */
    if (pf.generation > NODUS_SA_RULESET_GEN) { rc = A_NEWER; goto out; }
    if (pf.h + 1 < latest.height) { rc = A_SOFT; goto out; }
    if (pf.h < st->last_h) { rc = A_SOFT; goto out; }

    /* 2. header h + 1, waiting for it; header h is never used */
    for (;;) {
        nlsc_h_t hr = io->header_at(io->user, pf.h + 1, &hdr);
        int wr;
        if (hr == NLSC_H_OK) break;
        if (hr == NLSC_H_LOCKED) { rc = A_LOCKED; goto out; }
        if (hr == NLSC_H_FAIL) { rc = A_SOFT; goto out; }
        /* the state after block h needs block h: a node that names a height
         * the chain has not reached is not waited for. Header h is asked for
         * this alone; nothing of it is used */
        if (header_step == NLSC_HEADER_STEP_NS && pf.h > latest.height) {
            nlsc_header_t hh;
            if (io->header_at(io->user, pf.h, &hh) != NLSC_H_OK ||
                hh.height != pf.h) {
                rc = A_SOFT;
                goto out;
            }
            nls_note_trusted(hub, hh.height);  /* verified: files pause       */
        }
        wr = do_wait(io, res, header_step, NLSC_WAIT_HEADER);
        if (header_step < NLSC_HEADER_STEP_MAX_NS) header_step *= 2;
        if (wr == 1) { rc = A_SOFT; goto out; }
        if (wr == 2) { rc = A_STOP; goto out; }
    }
    if (hdr.height != pf.h + 1) { rc = A_SOFT; goto out; }
    nls_note_trusted(hub, hdr.height);

    /* 3. the roots bound to that header */
    memset(&why, 0, sizeof(why));
    if (nodus_sa_roots_from_composition(pf.h, pf.generation, pf.lr, pf.steps,
                                        pf.n_steps, hdr.height, hdr.app_hash,
                                        &roots, &why) != 0) {
        res->why = why.status;
        rc = why.cls == NODUS_SA_CLASS_ROLE ? A_ROLE
           : why.cls == NODUS_SA_CLASS_CALLER ? A_INTERNAL : A_WRONG;
        goto out;
    }

    /* 4. only the lists whose proven root changed */
    deadline = node_from_ns + res->waited_ns + NLSC_NODE_TIME_NS;
    {
        const uint8_t *proven[L_N] = { roots.stmem, roots.sets, roots.segments,
                                       roots.chaincfg };
        const uint8_t *held_root[L_N] = { st->roots.stmem, st->roots.sets,
                                          st->roots.segments,
                                          st->roots.chaincfg };
        for (int l = 0; l < L_N; l++) {
            wl_t *x = &w.l[l];
            const int same = st->have[l] && memcmp(proven[l], held_root[l], 64) == 0;
            if (same) {                      /* unchanged: the cache, checked
                                              * by nodus_sa_build anyway     */
                x->p = st->rows[l];
                x->len = st->rows_len[l];
                x->h = pf.h;
                x->cached = 1;
                continue;
            }
            x->owned = 1;
            if (l == L_SEG && st->have[L_SEG] && st->rows_len[L_SEG]) {
                /* the one list that only grows: from the last key held */
                if (wl_append(x, st->rows[L_SEG], st->rows_len[L_SEG]) != 0) {
                    rc = A_INTERNAL;
                    goto out;
                }
                x->cached = 1;
                rc = fetch_list(io, node, l, x, st->rows_len[L_SEG], deadline,
                                res);
            } else {
                rc = fetch_list(io, node, l, x, 0, deadline, res);
            }
            if (rc != A_DONE) goto out;
        }
    }
    /* the registry rows of every asked key (plan 5.2 step 7) */
    {
        nlsc_rows_t pg;
        memset(&pg, 0, sizeof(pg));
        res->req_registry++;
        rep = io->rows(io->user, node, 5, NULL, 0,
                       (const uint8_t (*)[64])w.asked, w.n_asked, &pg);
        if (rep != NLSC_R_OK) { rc = reply_to_att(rep); goto out; }
        if (pg.len && !pg.rows) {
            io->release(io->user, pg.owner);
            rc = A_WRONG;
            goto out;
        }
        w.reg = malloc(pg.len ? pg.len : 1);
        if (!w.reg) {
            io->release(io->user, pg.owner);
            rc = A_INTERNAL;
            goto out;
        }
        if (pg.len) memcpy(w.reg, pg.rows, pg.len);
        w.reg_len = pg.len;
        w.reg_h = pg.height;
        io->release(io->user, pg.owner);
    }

    /* 5. build: the one place that believes or refuses */
#define FILL_IN(KEYS, NKEYS) do { \
        memset(&in, 0, sizeof(in)); \
        in.h = pf.h; in.generation = pf.generation; \
        memcpy(in.lr, pf.lr, 64); \
        in.steps = pf.steps; in.n_steps = pf.n_steps; \
        in.nodes = pf.nodes; in.node_lens = pf.node_lens; \
        in.n_nodes = pf.n_nodes; \
        in.asked = (const uint8_t (*)[64])w.asked; in.n_asked = w.n_asked; \
        in.header_height = hdr.height; memcpy(in.app_hash, hdr.app_hash, 64); \
        in.members  = (nodus_sa_rows_t){ w.l[L_MEM].p, w.l[L_MEM].len, w.l[L_MEM].h }; \
        in.sets     = (nodus_sa_rows_t){ w.l[L_SET].p, w.l[L_SET].len, w.l[L_SET].h }; \
        in.segments = (nodus_sa_rows_t){ w.l[L_SEG].p, w.l[L_SEG].len, w.l[L_SEG].h }; \
        in.chaincfg = (nodus_sa_rows_t){ w.l[L_CC].p, w.l[L_CC].len, w.l[L_CC].h }; \
        in.registry = (nodus_sa_rows_t){ w.reg, w.reg_len, w.reg_h }; \
        memcpy(in.me, st->cfg.me, 64); \
        in.known_keys = (KEYS); in.n_known_keys = (NKEYS); \
    } while (0)

    FILL_IN(st->keys, st->n_keys);
    memset(&why, 0, sizeof(why));
    res->builds++;
    if (nodus_sa_build(&in, &sa, &why) != 0) {
        res->why = why.status;
        switch (why.cls) {
        case NODUS_SA_CLASS_CALLER: rc = A_INTERNAL; break;
        case NODUS_SA_CLASS_ROLE:   rc = A_ROLE; break;
        case NODUS_SA_CLASS_ASK_AGAIN: rc = A_AGAIN; break;
        default: {
            const int l = list_of_status(why.status);
            if (l >= 0 && w.l[l].cached) {
                /* the cache may be what is wrong: drop it, read the list
                 * whole from the same node before blaming the node */
                st->have[l] = 0;
                rc = A_AGAIN;
            } else {
                rc = A_WRONG;
            }
        }
        }
        goto out;
    }

    /* 7. this node's row left out: ask another node */
    {
        const nodus_sa_reg_t *mine = nodus_sa_reg_of(sa, st->cfg.me);
        if (!mine || mine->state == NODUS_SA_REG_UNKNOWN) {
            res->why = NODUS_SA_REGISTRY_ROW;
            rc = A_WRONG;
            goto out;
        }
    }

    /* 6. member keys of set(H) and set(H - E), once each */
    if (sa->n_missing) {
        size_t off = 0;
        while (off < sa->n_missing && io->now_ns(io->user) <= deadline) {
            uint8_t chunk[128][64];
            size_t cn = sa->n_missing - off < 128 ? sa->n_missing - off : 128;
            nodus_sa_key_t *got = NULL;
            size_t n_got = 0, n_rej = 0;
            nodus_sa_refusal_t kw;
            nlsc_rows_t pg;
            memcpy(chunk, sa->missing + off, cn * 64);
            qsort(chunk, cn, 64, cmp64);
            memset(&pg, 0, sizeof(pg));
            res->req_keys++;
            rep = io->rows(io->user, node, 7, NULL, 0,
                           (const uint8_t (*)[64])chunk, cn, &pg);
            if (rep != NLSC_R_OK) break;      /* the context is good without */
            memset(&kw, 0, sizeof(kw));
            if (pg.len == 0) {                /* none of them kept: asked once */
                io->release(io->user, pg.owner);
                off += cn;
                continue;
            }
            if (nodus_sa_keys_check(pg.rows, pg.len, (const uint8_t (*)[64])chunk,
                                    cn, &got, &n_got, &n_rej, &kw) != 0) {
                io->release(io->user, pg.owner);
                break;
            }
            io->release(io->user, pg.owner);
            if (n_rej) keys_bad = 1;          /* keys it sent that do not match */
            if (n_got) {
                nodus_sa_key_t *nv = realloc(w.newkeys,
                    (w.n_newkeys + n_got) * sizeof(*nv));
                if (!nv) { free(got); rc = A_INTERNAL; goto out; }
                memcpy(nv + w.n_newkeys, got, n_got * sizeof(*nv));
                w.newkeys = nv;
                w.n_newkeys += n_got;
            }
            free(got);
            off += cn;
        }
        /* a request that got no answer, a malformed one, or ran out of time:
         * the keys are asked for again soon (NLSC_WHY_INCOMPLETE) */
        if (off < sa->n_missing) keys_bad = 1;
        if (w.n_newkeys) {
            nodus_sa_key_t *all = malloc((st->n_keys + w.n_newkeys) * sizeof(*all));
            nodus_sa_ctx_t *sa2 = NULL;
            if (!all) { rc = A_INTERNAL; goto out; }
            if (st->n_keys) memcpy(all, st->keys, st->n_keys * sizeof(*all));
            memcpy(all + st->n_keys, w.newkeys, w.n_newkeys * sizeof(*all));
            FILL_IN(all, st->n_keys + w.n_newkeys);
            memset(&why, 0, sizeof(why));
            res->builds++;
            if (nodus_sa_build(&in, &sa2, &why) == 0) {
                nodus_sa_ctx_free(sa);
                sa = sa2;
            }       /* a second build cannot fail where the first passed;
                     * if it does the first context stays */
            free(all);
        }
    }
#undef FILL_IN

    /* the seat set of H + 2. When it cannot be known now the context is used
     * without it: probes are held (plan 5.9: never refused for that reason) and
     * the scheduler asks for a new refresh after NLSC_RETRY_NS
     * (NLSC_WHY_INCOMPLETE) */
    {
        int sr = seats_for(st, io, hub, pf.h, &hdr, res, &seats);
        if (sr == A_LOCKED || sr == A_STOP) { rc = sr; goto out; }
        if (sr != A_DONE) {
            memset(&seats, 0, sizeof(seats));
            seats.height = pf.h + 2;
            seats_bad = 1;
        }
    }

    /* storage.db: one transaction per refresh. A write error does not
     * invalidate what was verified: the context is used, the state says so */
    res->db_rc = NODUS_SDB_OK;
    if (st->cfg.db) {
        nodus_sdb_rc_t dr;
        db_lock(st);                 /* the whole transaction, no network */
        dr = nodus_sdb_begin(st->cfg.db);
        if (dr == NODUS_SDB_OK) dr = nodus_sdb_store_context(st->cfg.db, sa);
        if (dr == NODUS_SDB_OK) dr = nodus_sdb_commit(st->cfg.db);
        else nodus_sdb_rollback(st->cfg.db);
        db_unlock(st);
        res->db_rc = dr;
        st->db_failed = dr != NODUS_SDB_OK;
    }

    ctx = nls_ctx_new(hub, sa, pf.h, hdr.app_hash, pf.generation, sa->boundary,
                      sa->epoch_length, &seats, now, NULL);
    if (!ctx) { rc = A_INTERNAL; goto out; }
    sa = NULL;                            /* the context owns it now         */

    /* what the module keeps of this verified refresh */
    {
        const nodus_sa_ctx_t *c = ctx->sa;
        nodus_sa_key_t *nk = NULL;
        if (c->n_keys) {
            nk = malloc(c->n_keys * sizeof(*nk));
            if (!nk) { rc = A_INTERNAL; goto out; }   /* `out` drops ctx */
            memcpy(nk, c->keys, c->n_keys * sizeof(*nk));
        }
        for (int l = 0; l < L_N; l++) {
            if (w.l[l].owned) {                      /* fetched or grown    */
                free(st->rows[l]);
                st->rows[l] = w.l[l].p;
                st->rows_len[l] = w.l[l].len;
                w.l[l].owned = 0;                    /* handed over         */
            }
            st->have[l] = 1;
        }
        free(st->keys);
        st->keys = nk;
        st->n_keys = c->n_keys;
        st->roots = roots;
        st->last_h = pf.h;
        st->have_ctx = 1;
        st->seats_missing = seats_bad;
        st->keys_missing = keys_bad;
        st->ctx_header_height = hdr.height;
        st->ctx_boundary = c->boundary;
        st->members = c->have_set_h ? c->set_h.n : 0;
        st->has_place = 0;
        st->place = 0;
        st->last_set_epoch = c->have_set_h ? c->set_h.epoch_start : 0;
        if (c->have_set_h)
            for (size_t i = 0; i < c->set_h.n; i++)
                if (memcmp(c->set_h.fp[i], st->cfg.me, 64) == 0) {
                    st->has_place = 1;
                    st->place = i;
                    break;
                }
        /* the row of this node as the context has it, for nlsc_look_own: the
         * raw bytes of the answer, which the build proved to hash to the leaf */
        {
            const nodus_sa_reg_t *mine = nodus_sa_reg_of(c, st->cfg.me);
            const uint8_t *row = mine && mine->state == NODUS_SA_REG_PROVEN
                ? own_row_find(w.reg, w.reg_len, st->cfg.me) : NULL;
            if (row) {
                st->own_kind = 2;
                memcpy(st->own_row, row, NODUS_SA_REGISTRY_ROW_LEN);
            } else {
                st->own_kind = mine && mine->state == NODUS_SA_REG_NOT_REGISTERED
                    ? 1 : 0;
            }
        }
    }
    {
        uint32_t fs = 0;
        nls_state_t state = own_state(ctx->sa, st->cfg.me, &fs);
        nls_pub_t pr;
        uint8_t in[NLS_ASKERS_PER_PROOF][64], left[NLS_ASKERS_PER_PROOF][64];
        size_t n_in = 0, n_left = 0;
        /* an asker whose row this node left out has not been served by it */
        for (size_t i = 0; i < n_extra; i++) {
            const nodus_sa_reg_t *g = nodus_sa_reg_of(ctx->sa, extra[i]);
            if (!g || g->state == NODUS_SA_REG_UNKNOWN)
                memcpy(left[n_left++], extra[i], 64);
            else
                memcpy(in[n_in++], extra[i], 64);
        }
        st->refreshes++;
        pr = nls_publish(hub, ctx);              /* ctx is the hub's now    */
        ctx = NULL;
        if (pr == NLS_PUB_STALE) { res->out = NLSC_OUT_STALE; rc = A_STALE; goto out; }
        if (pr == NLS_PUB_CONFLICT) { res->published_conflict = 1; rc = A_SOFT; goto out; }
        nls_askers_included(hub, (const uint8_t (*)[64])in, n_in, st->run);
        nls_askers_left_out(hub, (const uint8_t (*)[64])left, n_left, st->run);
        st->own_changed = 0;       /* the proof has the own row now: the look's
                                    * mark is settled by it                    */
        {
            nls_ctx_t *cur = nls_acquire(hub);
            status_set(st, hub, state, cur, res, now);
            nls_ctx_release(cur);
        }
        rc = A_DONE;
    }
out:
    if (have_pf) io->release(io->user, pf.owner);
    nodus_sa_ctx_free(sa);
    if (ctx) nls_ctx_release(ctx);
    work_free(&w);
    return rc;
}

int nlsc_refresh(nlsc_t *st, const nlsc_io_t *io, nls_t *hub,
                 nlsc_result_t *res) {
    uint8_t wrong[NLSC_MAX_NODES];
    uint8_t extra[NLS_ASKERS_PER_PROOF][64];
    size_t n, n_extra, start, newer = 0;
    int64_t t0;
    if (!res) return -1;
    memset(res, 0, sizeof(*res));
    res->why = NODUS_SA_OK;
    res->db_rc = NODUS_SDB_OK;
    if (!st || !io || !hub || !io->now_ns || !io->wait_ns || !io->node_count ||
        !io->latest || !io->header_at || !io->validators_at ||
        !io->state_proof || !io->rows || !io->release) {
        res->out = NLSC_OUT_INTERNAL;
        return -1;
    }
    t0 = io->now_ns(io->user);
    st->run++;
    memset(wrong, 0, sizeof(wrong));
    n = io->node_count(io->user);
    if (n > NLSC_MAX_NODES) n = NLSC_MAX_NODES;
    /* every refresh starts at the node after the one the refresh before
     * started at, whatever came of it: no node stays the first one */
    start = n ? st->cursor % n : 0;
    st->cursor = start + 1;
    n_extra = nls_askers_pick(hub, st->cfg.me, extra, NLS_ASKERS_PER_PROOF);

    for (unsigned round = 0; n && round < NLSC_ROUNDS; round++) {
        unsigned soft = 0;
        for (size_t k = 0; k < n; k++) {
            const size_t node = (start + k) % n;
            unsigned again = 0;
            int a;
            /* the node's time runs over all its tries; waits (counted in res)
             * are not its fault */
            const int64_t from = io->now_ns(io->user) - res->waited_ns;
            if (wrong[node]) continue;
            for (;;) {
                a = attempt(st, io, hub, node,
                            (const uint8_t (*)[64])extra, n_extra, from, res);
                if (a == A_AGAIN) {
                    if (++again <= NLSC_AGAIN_MAX &&
                        io->now_ns(io->user) <=
                            from + res->waited_ns + NLSC_NODE_TIME_NS)
                        continue;
                    a = A_SOFT;
                }
                break;
            }
            switch (a) {
            case A_DONE:
                res->out = NLSC_OUT_PUBLISHED;
                return 0;
            case A_STALE:
                res->out = NLSC_OUT_STALE;
                return 0;
            case A_SOFT:
                soft++;
                break;
            case A_WRONG:
                wrong[node] = 1;          /* not asked again in this run     */
                res->nodes_wrong++;
                break;
            case A_NEWER:
                wrong[node] = 1;          /* not asked again, not blamed     */
                newer++;
                break;
            case A_ROLE: {                /* proven, so no node can help     */
                /* a chain setting this program does not know is in effect
                 * (storage-offline plan 5.4 point 5): the same words as
                 * "the network has a newer release" */
                nls_state_t s = res->why == NODUS_SA_EPOCH_LENGTH_DIFFERS
                          ? NLS_ST_EPOCH_DIFFERS
                          : res->why == NODUS_SA_UNKNOWN_SETTING
                          ? NLS_ST_UPDATE_REQUIRED : NLS_ST_ROLE_REFUSED;
                st->failures++;
                res->out = NLSC_OUT_ROLE;
                status_set(st, hub, s, NULL, res, t0);
                return 0;
            }
            case A_LOCKED:
                st->failures++;
                res->out = NLSC_OUT_LOCKED;
                status_set(st, hub, NLS_ST_LOCKED, NULL, res, t0);
                return 0;
            case A_STOP:
                res->out = NLSC_OUT_STOPPED;
                return 0;
            default:
                res->out = NLSC_OUT_INTERNAL;
                return -1;
            }
        }
        /* a round in which nobody was merely slow has nothing to wait for */
        if (!soft) break;
        if (round + 1 < NLSC_ROUNDS) {
            int wr = do_wait(io, res, NLSC_ROUND_WAIT_NS << round,
                             NLSC_WAIT_ROUND);
            if (wr == 1) break;
            if (wr == 2) { res->out = NLSC_OUT_STOPPED; return 0; }
        }
    }
    st->failures++;
    /* nobody gave a proof this program can verify, and two nodes (or the only
     * ones there are) say why */
    if (newer >= 2 || (newer && newer == n)) {
        res->why = NODUS_SA_GENERATION;
        res->out = NLSC_OUT_ROLE;
        status_set(st, hub, NLS_ST_UPDATE_REQUIRED, NULL, res, t0);
        return 0;
    }
    res->out = NLSC_OUT_NO_PROOF;
    status_set(st, hub, res->why == NODUS_SA_REGISTRY_ROW
                   ? NLS_ST_STATUS_UNKNOWN : NLS_ST_NO_PROOF,
               NULL, res, t0);
    return 0;
}

nlsc_look_t nlsc_look_own(nlsc_t *st, const nlsc_io_t *io) {
    nlsc_rows_t pg;
    nlsc_look_t out = NLSC_LOOK_NOTHING;
    uint8_t key[1][64];
    size_t n;
    if (!st || !io || !io->node_count || !io->rows || !io->release) return out;
    n = io->node_count(io->user);
    if (n > NLSC_MAX_NODES) n = NLSC_MAX_NODES;
    if (n == 0) return out;
    /* every look asks the node after the one before; a node that lies is asked
     * once in n looks */
    memcpy(key[0], st->cfg.me, 64);
    memset(&pg, 0, sizeof(pg));
    if (io->rows(io->user, st->look_cursor++ % n, 5, NULL, 0,
                 (const uint8_t (*)[64])key, 1, &pg) != NLSC_R_OK)
        return out;
    /* an answer from before the proof of the context says what the chain had
     * then, not what it has now; a malformed one counts for nothing */
    if (st->own_kind == 0 || pg.height < st->last_h ||
        pg.len % NODUS_SA_REGISTRY_ROW_LEN != 0 ||
        pg.len > NODUS_SA_REGISTRY_ROW_LEN || (pg.len && !pg.rows)) {
        io->release(io->user, pg.owner);
        return out;
    }
    if (pg.len == 0) {
        out = st->own_kind == 1 ? NLSC_LOOK_SAME : NLSC_LOOK_CHANGED;
    } else if (memcmp(pg.rows, st->cfg.me, 64) != 0) {
        out = NLSC_LOOK_NOTHING;              /* not the row asked for        */
    } else {
        out = st->own_kind == 2 &&
              memcmp(pg.rows, st->own_row, NODUS_SA_REGISTRY_ROW_LEN) == 0
                  ? NLSC_LOOK_SAME : NLSC_LOOK_CHANGED;
    }
    io->release(io->user, pg.owner);
    if (out == NLSC_LOOK_CHANGED) st->own_changed = 1;
    return out;
}

/* The proven Root(k) and whether k may be served now: published in the CURRENT
 * context and k, or k - 1, in its hold list. @return 1 / 0. */
static int hl_wanted(const nls_ctx_t *c, uint64_t k, uint8_t root[64]) {
    int pub = 0, held = 0;
    if (!c || !c->sa || !c->sa->assigned) return 0;
    for (size_t i = 0; i < c->sa->n_seg; i++)
        if (c->sa->seg[i].k == k) {
            memcpy(root, c->sa->seg[i].root, 64);
            pub = 1;
            break;
        }
    for (size_t i = 0; i < c->sa->n_hold && pub; i++)
        if (c->sa->hold[i] == k || c->sa->hold[i] + 1 == k) held = 1;
    return pub && held;
}

static size_t serve_hash_lists(nlsc_t *st, const nlsc_io_t *io, nls_t *hub) {
    uint64_t k;
    size_t served = 0;
    if (!io->hash_list) {
        /* no list service: every request fails at once, the host thread asks
         * again later */
        while (nls_hl_take(hub, &k)) { nls_hl_done(hub, k, NULL, 0); served++; }
        return served;
    }
    while (nls_hl_take(hub, &k)) {
        uint8_t *bytes = NULL, root[64];
        size_t len = 0, n = io->node_count(io->user);
        size_t start = 0, slot = NLS_HL_MAX;
        nls_ctx_t *c = nls_acquire(hub);
        const int wanted = hl_wanted(c, k, root);
        if (c) nls_ctx_release(c);
        if (!wanted || n == 0) {          /* not (or no longer) the list it needs */
            nls_hl_done(hub, k, NULL, 0);
            served++;
            continue;
        }
        for (size_t i = 0; i < NLS_HL_MAX; i++)
            if (st->hl_last[i].next && st->hl_last[i].k == k) slot = i;
        if (slot < NLS_HL_MAX) {
            start = st->hl_last[slot].next;
        } else {
            start = st->hl_cursor++;
            slot = st->hl_slot++ % NLS_HL_MAX;
            st->hl_last[slot].k = k;
        }
        st->hl_last[slot].next = start + 1;
        for (size_t i = 0; i < n; i++) {
            uint8_t calc[64];
            const size_t node = (start + i) % n;
            if (io->hash_list(io->user, node, k, &bytes, &len) == NLSC_R_OK &&
                bytes) {
                /* the check that makes the node known: the length, then the
                 * proven Root(k) over the list */
                if (len == (size_t)DNA_V2_SEGMENT_BLOCKS * 64u &&
                    dna_v2_segment_root(k, (const uint8_t (*)[64])bytes, calc) == 0 &&
                    memcmp(calc, root, 64) == 0) {
                    st->hl_last[slot].next = start + i + 1;
                    break;
                }
                QGP_LOG_WARN(LOG_TAG, "node %zu sent a hash list of segment "
                             "%llu that is not the proven one: wrong", node,
                             (unsigned long long)k);
            }
            free(bytes);
            bytes = NULL;
            len = 0;
        }
        nls_hl_done(hub, k, bytes, len);
        served++;
    }
    return served;
}

size_t nlsc_serve_requests(nlsc_t *st, const nlsc_io_t *io, nls_t *hub) {
    uint64_t height;
    size_t served = 0;
    if (!st || !io || !io->node_count) return 0;
    while (io->light_block && nls_lb_take(hub, &height)) {
        uint8_t *bytes = NULL;
        size_t len = 0, n = io->node_count(io->user);
        /* the host thread checks the block; when it refuses one it asks for
         * the same height again, and that goes to the next node first */
        size_t start = 0, slot = NLS_LB_MAX;
        for (size_t i = 0; i < NLS_LB_MAX; i++)
            if (st->lb_last[i].next && st->lb_last[i].height == height) slot = i;
        if (slot < NLS_LB_MAX) {
            start = st->lb_last[slot].next;
        } else {
            start = st->lb_cursor++;
            slot = st->lb_slot++ % NLS_LB_MAX;
            st->lb_last[slot].height = height;
        }
        st->lb_last[slot].next = start + 1;
        for (size_t i = 0; i < n; i++) {
            if (io->light_block(io->user, (start + i) % n, height, &bytes, &len) ==
                    NLSC_R_OK && bytes) {
                st->lb_last[slot].next = start + i + 1;
                break;
            }
            free(bytes);
            bytes = NULL;
        }
        nls_lb_done(hub, height, bytes, len);
        served++;
    }
    served += serve_hash_lists(st, io, hub);
    return served;
}
