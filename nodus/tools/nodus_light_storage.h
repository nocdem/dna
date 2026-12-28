/**
 * @file nodus_light_storage.h
 * @brief Light storage node, package 7, point 1: what the CHAIN THREAD and
 *        the HOST THREAD of `nodus-light storage` share (plan docs/plans/
 *        approved/2026-12-23-light-storage-node.md 5.1, 5.9, 5.10 "Deletion";
 *        Kurultay 25 item 7 / Kurultay 29 item 9 as changed by 13.1 row 2).
 *
 * ── THE TWO THREADS ──────────────────────────────────────────────────────
 *  chain thread  owns the light client, the 4001 sessions, the proofs and
 *                the row lists. Its calls block on the network. It is the
 *                ONLY thread that calls nls_publish, nls_note_trusted,
 *                nls_take_* and nls_lb_* "chain side" functions.
 *  host thread   owns the 4004 host, the segment files, the downloader and
 *                serving. It polls continuously and NEVER makes a 4001 call
 *                and never waits for the chain thread. It calls
 *                nls_acquire / nls_ctx_release, the request functions and
 *                the deletion decision.
 *
 * ── THE ONE MUTEX ────────────────────────────────────────────────────────
 *  Every function of this file takes the hub's single mutex for a few
 *  assignments and releases it before it returns. No function of this file
 *  waits for the network, a file or the other thread while it holds it, and
 *  none calls back into the embedder while it holds it (the only callback,
 *  the destructor of a context, runs after the mutex is released).
 *  nls_idle() lets a test (or an assertion in the embedder) prove that
 *  nobody holds the mutex at the moment of the call.
 *
 * ── THE CONTEXT AND ITS PUBLICATION RULE (plan 5.1, word for word) ───────
 *  "A context belongs to one chain, one proof height h, one header h+1 with
 *  its app_hash and one rule-set generation. It is replaced as a whole. A
 *  result for an older height that arrives late never replaces a newer
 *  context, and a header from the past that the light client verifies on
 *  request never becomes 'the latest'. The latest trusted height is kept
 *  beside the context under the same mutex; serving a file and deleting a
 *  file both compare the two at that moment."
 *  Here:
 *   - nls_publish(): REPLACED for a higher header height; REPLACED for the
 *     SAME header height with the SAME app_hash and generation (the proof
 *     of that height asked for other askers: same chain state, more
 *     statuses); STALE for a lower header height (the context is released,
 *     the current one stays); CONFLICT for the same header height with
 *     another app_hash or generation (two verified headers cannot differ at
 *     one height: the current one stays and the counter `conflicts` rises).
 *   - nls_note_trusted() only RAISES the latest trusted height. A header
 *     the light client verified for a height below it changes nothing.
 *   - nls_files_allowed(hub, ctx) is true while the epoch of the latest
 *     trusted height is not above the context's epoch (boundary_of(latest
 *     trusted) <= the context's boundary, boundary_of(x) = ((x - 1) / E) * E):
 *     a newer verified header of the SAME epoch does not pause anything,
 *     because everything the answers and the deletion decide from (set(H), the
 *     hold list, the published list, the probe lists) changes at a boundary
 *     only. From a verified header of a NEWER epoch until its context, files
 *     (channel 0x73) are paused and probes (0x72) are not. The deletion
 *     decision (nls_next_delete) reads the same rule at the moment of each
 *     call.
 *  A context is counted by its users and freed by the last one: the chain
 *  thread's creating reference is handed to nls_publish; the host thread
 *  takes one with nls_acquire and gives it back with nls_ctx_release; the
 *  hub holds one while the context is current. The destructor is a pointer
 *  in the context so the sharing logic can be tested without the library.
 *
 * ── REQUESTS FROM THE HOST THREAD TO THE CHAIN THREAD ────────────────────
 *   epoch   a probe names an epoch (its boundary H) that no context covers
 *           yet: nls_request_epoch / nls_epoch_wanted.
 *   asker   a peer asked for a file and the host found no status of it in the
 *           present context: nls_request_asker. The chain thread asks for at
 *           most 127 of them per proof (nls_askers_pick), the others in later
 *           refreshes; the table holds at most NLS_ASKERS_MAX entries
 *           (the oldest is dropped when it is full). An entry is counted in
 *           epochs, not in minutes: it remembers the epoch of the current
 *           context at its last request and is forgotten when it asked
 *           neither in the current epoch nor in the one before.
 *   announced   the host thread's hint of the height of the chain (the lower
 *           median of what the connected validators announce on 0x40):
 *           nls_note_announced. It decides WHEN the chain thread asks for the
 *           proof of a new epoch or looks for a header, what the reach module
 *           takes as this node's height (at most two epochs above the verified
 *           one), what is shown, and whether a consent is called expired;
 *           nothing is trusted from it.
 *   light block   the downloader needs one light block (the validator set of
 *           the last height of a period, plan 5.6 step 5) that the light
 *           store does not hold: nls_lb_request; the chain thread fetches
 *           it (nls_lb_take, nls_lb_done) and the host thread reads it with
 *           nls_lb_result. Bounded queue of NLS_LB_MAX entries.
 *
 * ── WHAT `status` PRINTS ─────────────────────────────────────────────────
 *  nls_status_t, written by the chain thread (nls_status_update) and the
 *  host thread (nls_status_set_disk), read by any thread (nls_status_get).
 *
 * ── THE DELETION DECISION ────────────────────────────────────────────────
 *  nls_next_delete() builds the input of nodus_retain_next_delete (package
 *  6; plan 5.10 "Deletion") from the context, the latest trusted height AT
 *  THE MOMENT OF THE CALL, the files on disk and the files in use, and
 *  returns its answer. It is called again before each file; the host thread
 *  closes an open build of the file first and deletes nothing it is
 *  reading (it passes those in `busy`).
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_LIGHT_STORAGE_H
#define NODUS_LIGHT_STORAGE_H

#include "storage/nodus_storage_assign.h"
#include "storage/nodus_span_fill.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Askers kept at most. A member needs one place; this is far above the
 *  1024 members of a set and the 8 validators, and a stranger's entry costs
 *  64 bytes. */
#define NLS_ASKERS_MAX     4096u
/** Light-block requests open at once. */
#define NLS_LB_MAX         8u
/** Hash-list requests open at once: the list of the segment being built and the
 *  list of the next one, whose first hash the build needs (plan 5.4). Each
 *  answer is 64 x P bytes (1 105 920 in production). */
#define NLS_HL_MAX         2u
/** Askers in one proof beside the node's own key (plan 5.2 step 1). */
#define NLS_ASKERS_PER_PROOF 127u

typedef struct nls nls_t;

/* ── the context ─────────────────────────────────────────────────────── */

/** The validator set that holds the reporter seats at H + 2 (plan 5.9:
 *  "Seat = the asker's fingerprint is in the light-verified validator set of
 *  height H+2"). `known` is 0 while the set of H + 2 is not verified; then
 *  fp is NULL. The context owns fp. */
typedef struct {
    int       known;
    uint64_t  height;           /* H + 2                                     */
    uint8_t   hash[64];         /* the validators hash of that height        */
    size_t    n;
    uint8_t (*fp)[64];
} nls_seats_t;

typedef struct nls_ctx nls_ctx_t;
/** Frees what a context owns apart from itself; NULL = nodus_sa_ctx_free. */
typedef void (*nls_sa_free_fn)(nodus_sa_ctx_t *sa);

/** Read-only to every user after nls_publish. */
struct nls_ctx {
    nodus_sa_ctx_t *sa;          /* the verified assignment (owned)          */
    uint64_t        h;           /* proof height                            */
    uint64_t        header_height;  /* h + 1                                */
    uint8_t         app_hash[64];   /* of the header h + 1                  */
    int             generation;     /* the rule-set generation             */
    uint64_t        boundary;       /* H = floor(h / E) * E                 */
    uint64_t        epoch_length;
    nls_seats_t     seats;          /* deep copy                            */
    int64_t         published_ns;   /* the embedder's clock at publication  */
    /* private */
    unsigned        refs;
    nls_t          *hub;
    nls_sa_free_fn  free_sa;
};

/** A context with one reference (the caller's). `seats` is deep-copied (its
 *  fp may be NULL when !known). NULL on allocation failure; `sa` is NOT
 *  freed then (the caller still owns it). */
nls_ctx_t *nls_ctx_new(nls_t *hub, nodus_sa_ctx_t *sa, uint64_t h,
                       const uint8_t app_hash[64], int generation,
                       uint64_t boundary, uint64_t epoch_length,
                       const nls_seats_t *seats, int64_t now_ns,
                       nls_sa_free_fn free_sa);

nls_t *nls_new(void);
/** Every user of a context must have released it first. */
void nls_free(nls_t *hub);

typedef enum {
    NLS_PUB_REPLACED = 1,
    NLS_PUB_STALE,
    NLS_PUB_CONFLICT
} nls_pub_t;

/** Hands `c` (the creator's reference) to the hub. The hub keeps it as the
 *  current context or releases it (STALE, CONFLICT). The previous current
 *  context loses the hub's reference. */
nls_pub_t nls_publish(nls_t *hub, nls_ctx_t *c);

/** The current context with one more reference for the caller, or NULL
 *  before the first publication. Give it back with nls_ctx_release. */
nls_ctx_t *nls_acquire(nls_t *hub);
void nls_ctx_release(nls_ctx_t *c);

/** Raise the latest trusted height (never lowers it). @return 1 when it
 *  rose. */
int nls_note_trusted(nls_t *hub, uint64_t height);
uint64_t nls_latest_trusted(nls_t *hub);

/** 1 while files may be served from `c` at this moment (see above). */
int nls_files_allowed(nls_t *hub, const nls_ctx_t *c);

/** The first block of the epoch that block `x` belongs to, ((x - 1) / E) * E
 *  for x >= 1, 0 for 0. The epoch of a header height and the boundary of the
 *  context that was proven for it are the same number. */
uint64_t nls_boundary_of(uint64_t x, uint64_t epoch_length);

/** The host thread's hint of the chain's height (see above). `height` 0 and
 *  `newest_ns` < 0 leave the stored value alone: the stamp (the monotonic time of
 *  the newest status answer the height was computed from) only rises. */
void nls_note_announced(nls_t *hub, uint64_t height, int64_t newest_ns);
/** @return 1 and the height and the stamp when a status answer was ever
 *  noted, else 0 (the outputs are not written). */
int nls_announced(nls_t *hub, uint64_t *height, int64_t *newest_ns);

/** 1 when nobody holds the hub's mutex right now (a try-lock). */
int nls_idle(nls_t *hub);

uint64_t nls_conflicts(nls_t *hub);

/* ── requests: host thread → chain thread ────────────────────────────── */

/** A probe names epoch boundary `epoch` (H). Keeps the highest; a number that
 *  is no boundary is ignored. A peer can name any epoch, so the request holds
 *  for ONE refresh: every publication ends it, also one that did not reach the
 *  epoch. The host thread therefore repeats the request, once per pass, while
 *  it holds a probe of an unverified epoch. */
void nls_request_epoch(nls_t *hub, uint64_t epoch);
/** The highest epoch a probe named that no published context covers, or 0.
 *  A context covers it when its boundary is >= it. */
uint64_t nls_epoch_wanted(nls_t *hub);

/** Remember that `fp` asked for a file at `now_ns`, in the epoch of the
 *  current context (0 before the first one). The host thread hands over only
 *  members of the current frozen set (plan 5.9: membership is checked before
 *  the status), so the table holds at most a set's 1024 keys and no stranger
 *  can push a member out. `no_status_in` is the context in which the host found
 *  NO status of this asker (nlsh_file_res_t.hand_to_hub), or NULL: only then,
 *  and only while that context is still the hub's current one (a mark against
 *  an older one would cause a refresh for nothing), does the entry cause a
 *  refresh, until a published proof carries its row. It is ignored for an asker
 *  whose tries are used up (nls_askers_left_out) until the next epoch. NULL only
 *  remembers the asker, so that the next proof carries it. */
void nls_request_asker(nls_t *hub, const uint8_t fp[64], int64_t now_ns,
                       const nls_ctx_t *no_status_in);
/** Entries that are unserved (the "unknown asker" of plan 5.2) and were
 *  asked in the current epoch or the one before. `me` (this node's own key,
 *  never an asker) is not counted; NULL counts everything. */
size_t nls_askers_unserved(nls_t *hub, const uint8_t me[64]);
/** Up to `cap` fingerprints for the next proof: the unserved first (those never
 *  included first, then the one left out longest), then the others the same
 *  way. Entries that asked neither in the current epoch nor in the one before are
 *  dropped first. Not returned: `me`. Nothing is marked: a proof that fails has
 *  served nobody. @return the count. */
size_t nls_askers_pick(nls_t *hub, const uint8_t me[64], uint8_t (*out)[64],
                       size_t cap);
/** CHOSEN: refreshes in a row that may leave one asker's row out before it
 *  counts as included all the same: more nodes than one are asked (every
 *  refresh starts at the next one), and none can keep the refreshes going.
 *  After them the asker causes no refresh again before the next epoch. */
#define NLS_ASKER_TRIES    4u
/** The proof with these fingerprints was verified and published, and the node
 *  that gave it left THEIR rows out: they stay "never included", so that the
 *  next refresh, from another node, asks for them again; after NLS_ASKER_TRIES
 *  they count as included in round `round`. */
void nls_askers_left_out(nls_t *hub, const uint8_t (*fps)[64], size_t n,
                         uint64_t round);
/** The proof with these fingerprints was verified and published: they count as
 *  included in round `round` (> 0, rising). */
void nls_askers_included(nls_t *hub, const uint8_t (*fps)[64], size_t n,
                         uint64_t round);

typedef enum {
    NLS_LB_NONE = 0,    /* no such request                                   */
    NLS_LB_PENDING,
    NLS_LB_DONE,        /* bytes available                                   */
    NLS_LB_FAILED
} nls_lb_state_t;

/** Host thread: ask for the light block of `height` (idempotent). Refuses
 *  (-1) when NLS_LB_MAX requests are open. */
int nls_lb_request(nls_t *hub, uint64_t height);
/** Host thread: the state; DONE hands out the bytes (malloc'd, once: the
 *  request is then closed). */
nls_lb_state_t nls_lb_result(nls_t *hub, uint64_t height, uint8_t **bytes,
                             size_t *len);
/** Chain thread: the oldest pending request not yet taken. @return 1 /0. */
int nls_lb_take(nls_t *hub, uint64_t *height);
/** Chain thread: complete a taken request (`bytes` malloc'd, ownership
 *  passes; NULL = failed). */
void nls_lb_done(nls_t *hub, uint64_t height, uint8_t *bytes, size_t len);

/** Host thread: ask for the hash list (table 6, 64 x P bytes) of segment `k`
 *  (idempotent; plan 5.4). The chain thread serves it only while k is published
 *  and k, or k - 1, is in the CURRENT hold list (the one list the downloader of
 *  assigned files needs); it checks the list against the proven Root(k) so that
 *  a wrong node is known there. Refuses (-1) when NLS_HL_MAX requests are open. */
int nls_hl_request(nls_t *hub, uint64_t k);
/** Host thread: the state; DONE hands out the bytes (malloc'd, once: the
 *  request is then closed). A FAILED request is closed by this call too: ask
 *  again and the chain thread starts at the node after the one that answered
 *  last for this k. */
nls_lb_state_t nls_hl_result(nls_t *hub, uint64_t k, uint8_t **bytes,
                             size_t *len);
/** Host thread: drop the request of `k` (a build that was closed, a k that left
 *  the hold list): bytes already there are freed, a request in flight is
 *  dropped when the chain thread completes it. */
void nls_hl_cancel(nls_t *hub, uint64_t k);
/** Chain thread: the oldest pending request not yet taken. @return 1 / 0. */
int nls_hl_take(nls_t *hub, uint64_t *k);
/** Chain thread: complete a taken request (`bytes` malloc'd, ownership passes;
 *  NULL = failed). */
void nls_hl_done(nls_t *hub, uint64_t k, uint8_t *bytes, size_t len);
/** Chain thread: 1 when a light block or a hash list is asked for and not yet
 *  taken (the sessions must be open to answer it), else 0. */
int nls_work_pending(nls_t *hub);

/* ── status ──────────────────────────────────────────────────────────── */

typedef enum {
    NLS_ST_STARTING = 0,
    NLS_ST_NO_PROOF,         /* no verified context yet / retrying          */
    NLS_ST_UPDATE_REQUIRED,  /* the chain runs a newer rule set             */
    NLS_ST_EPOCH_DIFFERS,    /* the chain's epoch length is not ours        */
    NLS_ST_ROLE_REFUSED,     /* the chain cannot carry the role             */
    NLS_ST_NOT_REGISTERED,   /* proven absent                               */
    NLS_ST_WAITING,          /* registered, not in a frozen set yet         */
    NLS_ST_ACTIVE,           /* in the verified set(H)                      */
    NLS_ST_EXITING,          /* EXITING (still in set(H), or never frozen)  */
    NLS_ST_RELEASED_PREV,    /* RELEASED, still in set(H - E), or the chain
                              * does not take a new registration yet        */
    NLS_ST_RELEASED_OUT,     /* RELEASED, in neither set, and the chain takes
                              * a new registration                          */
    NLS_ST_SKIPPED,          /* own row in set(H) with fail_streak >= the
                              * limit of the storage rule at that boundary
                              * (chain setting 28; 3 under the old rule)   */
    NLS_ST_STATUS_UNKNOWN,   /* the server left our registry row out        */
    NLS_ST_DISK,             /* storage.db cannot be opened: no role        */
    NLS_ST_OTHER_CHAIN,      /* the directory belongs to another chain      */
    NLS_ST_NEWER_DIRECTORY,  /* a newer program wrote the directory         */
    NLS_ST_LOCKED,           /* the light client is locked after an attack  */
    NLS_ST_TRUST_EXPIRED     /* the trusted header is older than 48 h       */
} nls_state_t;

const char *nls_state_text(nls_state_t s);

typedef struct {
    nls_state_t state;
    uint64_t    h, header_height, boundary;
    uint64_t    latest_trusted;      /* filled by nls_status_get             */
    int         files_paused;        /* filled by nls_status_get             */
    int         db_failed;           /* the last refresh was verified and could
                                      * not be written to storage.db (a full
                                      * disk): beside the state, which stays
                                      * what the proof says                   */
    size_t      n_hold, n_probe;
    uint64_t    refreshes, refresh_failures;
    int64_t     last_refresh_ns;
    char        last_refusal[32];    /* name of the last refusal, "" = none  */
    uint32_t    periods_on_disk, periods_of;   /* "3 of 7"                   */
} nls_status_t;

/** Chain thread: replace the chain-owned fields (everything but
 *  periods_*, latest_trusted and files_paused). */
void nls_status_update(nls_t *hub, const nls_status_t *s);
/** Host thread. */
void nls_status_set_disk(nls_t *hub, uint32_t on_disk, uint32_t of);
void nls_status_get(nls_t *hub, nls_status_t *out);

/* ── the deletion decision ───────────────────────────────────────────── */

/** The next file that may be deleted now, or why none. `on_disk` are the
 *  COMPLETE period files ascending, `busy` those being read or built. The
 *  context must be the one the refresh that verified it produced
 *  (`refresh_verified_this_run` = 1) and it counts as "height unchanged"
 *  only while nls_files_allowed would hold. Same answers as
 *  nodus_retain_next_delete. */
nodus_retain_why_t nls_next_delete(nls_t *hub, const nls_ctx_t *c,
                                   int refresh_verified_this_run,
                                   const uint64_t *on_disk, size_t n_disk,
                                   const uint64_t *busy, size_t n_busy,
                                   const uint8_t me[64], uint64_t *k_out);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_LIGHT_STORAGE_H */
