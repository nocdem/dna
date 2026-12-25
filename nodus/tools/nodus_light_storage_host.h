/**
 * @file nodus_light_storage_host.h
 * @brief Light storage node, package 7, second step: the HOST THREAD's object
 *        of `nodus-light storage` — the 4004 host with the storage role's
 *        policy, the reachability asker, the probes (0x72), the files (0x73),
 *        the status heights of the validators (0x40) and the one table that
 *        says what is served in which state (plan docs/plans/approved/
 *        2026-12-23-light-storage-node.md 5.1, 5.7, 5.8, 5.9, 5.10, 6.3).
 *
 * ── THE THREAD ───────────────────────────────────────────────────────────
 *  One object, owned by the host thread, polled continuously (nlsh_poll).
 *  It makes NO 4001 call and never waits for the chain thread: what it needs
 *  from the chain side comes through the hub (nodus_light_storage.h:
 *  nls_acquire, nls_request_*, nls_lb_*) and through the embedder's rows
 *  below, which must answer from memory (the embedder copies under a lock of
 *  its own). The time comes from the embedder, never from a clock here.
 *
 * ── WHAT IS HERE ─────────────────────────────────────────────────────────
 *  1. the host: listener on, PEX on, channels 0x00 0x40 0x72 0x73 0x74; who
 *     may stay connected (verified validators and pins, members of set(H) and
 *     set(H - E), both directions, asked again when a new context comes);
 *     the budget of 5.7; the dial list (replaced when the verified validators
 *     change); the own signed record only while this node is in a frozen set.
 *  2. reachability (5.8, asker only): mode 0 at start, after every connection
 *     broke together, and when the embedder asks; mode 1 once per epoch
 *     through nodus_p2p_reach_epoch_tick; the verdict; a new address only
 *     when mode 0 says reachable for it; "PORT CLOSED" as a fact.
 *  3. probes, 4. files: nlsh_probe_check / nlsh_file_check are the decisions
 *     (pure over one acquired context); the host reads no file before the
 *     last of them says yes.
 *  9. nlsh_decide is the table of 5.10: ONE function from the hub's state,
 *     whether a context exists, the verdict and the disk to what is served.
 *  7. deletion: nlsh_delete_step, the loop of 5.10 "Deletion".
 *  8. storage.db: ONE handle under ONE mutex of its own (nlsh_db_*), the same
 *     mutex the chain thread takes through nlsc_cfg_t.db_lock.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_LIGHT_STORAGE_HOST_H
#define NODUS_LIGHT_STORAGE_HOST_H

#include "nodus_light_storage.h"
#include "nodus_light_storage_chain.h"
#include "nodus_light_storage_files.h"
#include "nodus_light_storage_fresh.h"

#include "net/nodus_p2p_host.h"
#include "net/nodus_p2p_reach.h"
#include "witness/nodus_witness_storage_probe.h"
#include "witness/nodus_witness_storage_fetch.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ── the numbers (every one with its reason) ─────────────────────────── */

/** The channels of the light host. */
#define NLSH_CH_BLOCKSYNC  0x40
#define NLSH_CH_STPROBE    0x72
#define NLSH_CH_STFETCH    0x73

/** plan 8: the receive limit of 0x40 is the chain's own maximum block size
 *  plus 5 (22 020 096 + 5). */
#define NLSH_BLOCKSYNC_MSG_MAX  (NODUS_SPAN_MAX_BLOCK_BYTES + 5u)

/** CHOSEN: peers the object keeps a row for. The socket budget (5.7) allows
 *  846 + 144 + 10 + 8 connections; a few more rows than that cost nothing
 *  (about 700 bytes each) and a peer beyond them is not kept (its messages
 *  are dropped, its connection is the host's business). */
#define NLSH_PEERS_MAX     1100u

/** CHOSEN: the per-requester gap of a probe, the full node's (reporter.c,
 *  NODUS_STPROBE_SERVE_GAP_MS = 2000): applied here too and stamped as the
 *  full node stamps it (serve_allow, called first in serve_request): when a
 *  FRESH probe is taken in, before any check, whatever comes of it, so a peer
 *  whose probes are refused is limited as well. A held probe that is looked at
 *  again neither tests nor stamps it, so it counts once. An honest reporter
 *  sends one request per target per epoch. */
#define NLSH_PROBE_GAP_NS  ((int64_t)NODUS_STPROBE_SERVE_GAP_MS * 1000000LL)

/** CHOSEN: when a context published AFTER a validator named an epoch first
 *  still does not reach it at the end of a hold, or NLSH_HOLD_MAX_NS after it
 *  was named, that validator named an epoch the chain has not reached (an
 *  honest reporter probes from H + 2 on): its probes cause no refresh for this
 *  long, over new connections too. They are still held, and answered when the
 *  context comes. */
#define NLSH_WISH_BLOCK_NS (600LL * 1000000000LL)

/** CHOSEN: how often a connected validator or pin is asked for its status
 *  (0x40) while it is not known to be at this node's current epoch. The
 *  reference sends a status request every 10 s to everybody (cmt_bsync_
 *  reactor.h CMT_BSYNC_STATUS_UPDATE_INTERVAL_NS); a checker that is behind the
 *  epoch is asked at that pace. */
#define NLSH_STATUS_ASK_NS (10LL * 1000000000LL)
/** CHOSEN (decision 2026-12-25): how often one that is already in this node's
 *  epoch is asked while the next multiple of E is far away. The answers are the
 *  hint of the chain's height (which tells the chain thread when a new epoch has
 *  begun), so they are not left alone for the epoch; once a minute is three
 *  answers in the window below. */
#define NLSH_STATUS_ASK_IN_EPOCH_NS (60LL * 1000000000LL)
/** CHOSEN: the blocks before the next multiple of E (counted from the height the
 *  peer announced) within which a peer is asked every NLSH_STATUS_ASK_NEAR_NS:
 *  a validator probes at tip H + 2 and waits 10 s, so the proof of epoch H has
 *  to be taken within seconds of block H, and the chain thread acts on the first
 *  answer that names H. At a block time of 4.7 s three blocks are 14 s. */
#define NLSH_STATUS_NEAR_BLOCKS 3u
#define NLSH_STATUS_ASK_NEAR_NS (2LL * 1000000000LL)
/** CHOSEN: the blocks within which a peer is asked every NLSH_STATUS_ASK_SOON_NS
 *  (the reference's own pace, 10 s): 15 blocks are about 70 s at 4.7 s a block,
 *  so one of these asks falls into the near window above. */
#define NLSH_STATUS_SOON_BLOCKS 15u
#define NLSH_STATUS_ASK_SOON_NS NLSH_STATUS_ASK_NS
/** The longest one validator's answer counts for the announced height. */
#define NLSH_STATUS_FRESH_NS NLSC_STATUS_SILENT_NS

/** CHOSEN (decision 2026-12-25): a write error stops building until the next
 *  context or this long after the error, whichever comes first (a context now
 *  comes once per epoch). */
#define NLSH_DISK_RETRY_NS NLSB_FAILED_RETRY_NS

/** The time a probe may be held: the reporter's own budget (10 s). */
#define NLSH_HOLD_MAX_NS   ((int64_t)NODUS_STPROBE_BUDGET_MS * 1000000LL)

typedef struct nlsh_db nlsh_db_t;

/* ── 9. the table of 5.10 ────────────────────────────────────────────── */

typedef enum {
    NLSH_V_UNKNOWN = 0,       /* the check has not decided                   */
    NLSH_V_REACHABLE,
    NLSH_V_CLOSED             /* "PORT CLOSED"                               */
} nlsh_verdict_t;

typedef struct {
    nls_state_t    state;        /* the hub's (written by the chain thread)  */
    int            have_ctx;     /* a verified context exists                */
    nlsh_verdict_t verdict;
    int            disk_error;   /* a write error / the disk is full         */
    int            db_failed;    /* storage.db could not take the last
                                  * verified refresh (nls_status_t)          */
} nlsh_decide_in_t;

/** What the node does in one state. Every field is 0 / 1. The row "storage.db
 *  lost or damaged: serves after the check" is not a field: a file serves only
 *  when storage.db records that THIS program completed it with the proven
 *  Root(k) (plan 5.4), always; a lost database has no such row, so no file
 *  serves until it is checked again. */
typedef struct {
    int listener;        /* the 4004 host is open                            */
    int probes;          /* answers probes of the verified epoch             */
    int files;           /* answers 0x73 (further: nls_files_allowed)        */
    int files_paused;    /* 0x73 is paused, not silent: a member of the
                          * current set gets "unknown set", a stranger "not a
                          * member"; 0 with files 0 = "serves no", silent    */
    int probes_hold;     /* probes = 0, but a probe of an epoch the context
                          * does not cover is HELD (the state is written after
                          * a refresh and may lag the node's real role)      */
    int build;           /* builds assigned files / the span writer          */
    int fresh;           /* downloads fresh blocks                           */
    int del;             /* may delete (further: nls_next_delete)            */
    int role_refused;    /* the role does not run at all                     */
    int port_closed;     /* `status` says "PORT CLOSED"                      */
} nlsh_caps_t;

/** The ONE place the table of 5.10 exists; used by the probe path, the file
 *  path, the builder and the deletion. */
nlsh_caps_t nlsh_decide(const nlsh_decide_in_t *in);

/* ── 3. a probe (0x72) ───────────────────────────────────────────────── */

typedef enum {
    NLSH_PROBE_ANSWER = 0,   /* every check passed: read the samples          */
    NLSH_PROBE_REFUSE,       /* answer `code`                                 */
    NLSH_PROBE_HOLD,         /* epoch not verified yet / seats not known:
                              * held, never refused for that                  */
    NLSH_PROBE_DROP          /* the role serves no probe in this state        */
} nlsh_probe_act_t;

typedef struct {
    nlsh_probe_act_t     act;
    nodus_stprobe_code_t code;      /* REFUSE                                  */
    uint64_t             want_epoch;/* HOLD: the epoch to ask the chain side for
                                     * (0 when the hold is for the seats)     */
} nlsh_probe_res_t;

/** The checks of nodus_witness_stprobe_serve in its order, every input from
 *  the one context `c` (NULL = none yet): 1. what the request alone decides;
 *  2. set(H) held, its hash, this node a member; 3. the probe list (empty
 *  = NO_BLOCKS); 4. the asker's seat in the validator set of H + 2. A probe
 *  of an epoch ABOVE the context's, or of the context's own epoch while its
 *  seats are not known, is HELD. An epoch BELOW it is UNKNOWN_SET (the
 *  context holds no set for it; nothing was ever verified for it here).
 *  `*ks` / `*n` receive the probe list (malloc'd) on ANSWER. */
nlsh_probe_res_t nlsh_probe_check(const nlsh_caps_t *caps, const nls_ctx_t *c,
                                  const nodus_stprobe_req_t *req,
                                  const uint8_t me[64],
                                  const uint8_t chain[32],
                                  const uint8_t sender_fp[64], uint64_t E,
                                  uint64_t now_wall_ms,
                                  uint64_t **ks, size_t *n);

/* ── 4. a file piece (0x73) ──────────────────────────────────────────── */

typedef enum {
    NLSH_FILE_ANSWER = 0,    /* admitted: read the piece                      */
    NLSH_FILE_REFUSE,        /* answer `code`                                 */
    NLSH_FILE_DROP           /* the role serves no file in this state         */
} nlsh_file_act_t;

typedef struct {
    nlsh_file_act_t      act;
    nodus_stfetch_code_t code;
    int                  hand_to_hub;   /* the asker is a member whose status
                                         * is not in the proof of this context:
                                         * nls_request_asker(.., unserved 1) was
                                         * called by nlsh_file_check, and the
                                         * host thread only reads this to count
                                         * it                                  */
} nlsh_file_res_t;

/** The order of plan 5.9 "Files": 1. the asker is a member of the CURRENT
 *  frozen set (so no stranger reaches the hub's table); 2. the files are not
 *  paused (no verified header of a newer epoch than the context's: a newer
 *  header of the same epoch pauses nothing, nls_files_allowed); 3. its
 *  registry row is ACTIVE by the proof of this context ("unknown set" and the
 *  hub's list when the proof does not carry it); 4. k is published; 5. k is in
 *  this node's hold list. Nothing is read from disk here. */
nlsh_file_res_t nlsh_file_check(const nlsh_caps_t *caps, nls_t *hub,
                                const nls_ctx_t *c,
                                const nodus_stfetch_req_t *req,
                                const uint8_t sender_fp[64], int64_t now_ns);

/** The piece of a request from the held file `k` in `dir`: the one function
 *  of the full node's reader, nodus_stfetch_piece_from_file (common source).
 *  *out receives the OK ANSWER message.
 *  @return OK, NOT_HELD or FAULT. */
nodus_stfetch_code_t nlsh_file_piece(const char *dir,
                                     const nodus_stfetch_req_t *req,
                                     uint8_t *out, size_t cap, size_t *len);

/* ── 2. reachability ─────────────────────────────────────────────────── */

typedef struct {
    nlsh_verdict_t verdict;
    int            have_addr;       /* the address the checkers saw           */
    char           ip[48];          /* "a.b.c.d"                              */
    uint16_t       port;
    int            checkers;        /* answers held                           */
    /** The answers of the last round by their code (nodus_p2p_reach_wire.h
     *  NODUS_REACH_CODE_*: 0 reached .. 6 no record). The held answers are
     *  gone when a round closes, so `check` could not tell "no connection"
     *  from "something else answers there" without these. A "reached" that
     *  this node's own listener did not see counts as 5 (fault). */
    unsigned       code_n[7];
} nlsh_reach_t;

/* ── 7. deletion ─────────────────────────────────────────────────────── */

/** One file the deletion loop may delete now, or why not. Reads the latest
 *  trusted height AT THIS MOMENT (nls_next_delete). `open_k`, the file the
 *  downloader has open (0 = none), is passed as busy: the caller closes an
 *  open build first. */
nodus_retain_why_t nlsh_delete_next(nls_t *hub, const nls_ctx_t *c,
                                    const nlsh_caps_t *caps, int verified_run,
                                    const uint64_t *on_disk, size_t n_disk,
                                    const uint64_t *busy, size_t n_busy,
                                    const uint8_t me[64], uint64_t *k);

/* ── the object ──────────────────────────────────────────────────────── */

/** One validator the light client verified, or one node of the program's own
 *  list whose key its pin proved, with its address. */
typedef struct {
    uint8_t fp[64];
    uint8_t pk[NODUS_PK_BYTES];
    char    addr[CMT_P2P_NETADDR_STR_MAX];   /* "id@ip:port", "" = none known */
} nlsh_pinned_t;

typedef struct {
    void *user;
    /** The embedder's clocks: monotonic nanoseconds, wall milliseconds. */
    int64_t  (*mono_ns)(void *u);
    uint64_t (*wall_ms)(void *u);
    /** The verified validators and pins. `gen` changes when the set does; get
     *  hands a malloc'd copy (the object frees it). Both answer from memory. */
    uint64_t (*pinned_gen)(void *u);
    int      (*pinned_get)(void *u, nlsh_pinned_t **out, size_t *n);
    /** The light block (a tendermint LightBlock proto: header, commit,
     *  validator set) of a height the light client has VERIFIED, malloc'd.
     *  @return NLSB_LB_FOUND, NLSB_LB_NONE (looked for and not there: a span
     *  file that needs it is thrown away) or NLSB_LB_LATER (not known yet, ask
     *  again). Called on the host thread and answered from memory (the light
     *  store is the chain thread's). NULL = no fresh blocks are fetched and no
     *  segment is built from them. */
    int      (*light_block)(void *u, uint64_t height, uint8_t **bytes,
                            size_t *len);
} nlsh_embed_t;

/* LIFETIMES. nlsh_new copies the struct and the strings behind `seg_dir`; every
 * other pointer is BORROWED and must live until nlsh_free returns:
 *   identity      the host keeps the pointer (its signing key and key-exchange
 *                 key are used by the worker threads);
 *   chain_id      read in nlsh_new and by every probe (32 bytes);
 *   listen_ip, external_ip, data_path, seq_dir  read by nlsh_new only (the host
 *                 copies them into its own buffers);
 *   hub           used by every call; it outlives the object, and every
 *                 context acquired from it is released by nlsh_free;
 *   db            used by every file and probe check and by the deletion loop;
 *                 the wrapper is closed by whoever created it, after nlsh_free;
 *   embed.user    passed to the embed rows on every call.
 * `listen_ip` should be the unspecified address in production: the host takes
 * the address it advertises from it until nlsh sets the own address from a
 * reachable verdict. */
typedef struct {
    const nodus_identity_t *identity;     /* the node key, has_mlkem          */
    const uint8_t          *chain_id;     /* 32 bytes                         */
    const char             *listen_ip;
    uint16_t                listen_port;
    const char             *external_ip;  /* "" = none                        */
    const char             *data_path;    /* address book directory           */
    const char             *seq_dir;
    const char             *seg_dir;      /* <data>/segments                  */
    uint64_t                epoch_length; /* E                                */
    nls_t                  *hub;          /* borrowed                         */
    nlsh_db_t              *db;           /* storage.db under its mutex, or
                                           * NULL (nothing is trusted from it) */
    nlsh_embed_t            embed;
    /** TEST ONLY: one more reason, beside the fresh-block module's own claim
     *  (nlsb_claims), for the fetch of assigned files to leave segment k
     *  alone (NULL = none). Called on the host thread. */
    bool                  (*claimed)(void *ctx, uint64_t k);
    void                   *claimed_ctx;
    /** TEST ONLY: addr_book_strict off, a dial source address, no PEX
     *  rounds (the harness and the tests on loopback). */
    bool                    test_lax;
    const char             *test_dial_src;
} nlsh_params_t;

typedef struct nlsh nlsh_t;

/** Build the host (not started). NULL, logged, on failure. */
nlsh_t *nlsh_new(const nlsh_params_t *p);
/** Start it: listener, workers, dial list. @return 0 / -1. */
int nlsh_start(nlsh_t *h);
/** One pass: the host's poll (waits up to `timeout_ms` for sockets), the new
 *  context, the verified peers, reachability, held probes, status asks. */
void nlsh_poll(nlsh_t *h, int timeout_ms);
void nlsh_free(nlsh_t *h);

/** The own fingerprint, the port listened on, the underlying host (tests). */
const uint8_t *nlsh_me(const nlsh_t *h);
uint16_t nlsh_port(const nlsh_t *h);
nodus_p2p_host_t *nlsh_host(nlsh_t *h);

/** What `check`, `consent` and `status` read. */
void nlsh_reach_get(nlsh_t *h, nlsh_reach_t *out);
/** The embedder asks for the check in mode 0 now (`check`, `consent`). */
void nlsh_reach_request(nlsh_t *h);

typedef struct {
    uint64_t probes_answered, probes_refused, probes_held, probes_held_late,
             probes_dropped;
    uint64_t files_answered, files_refused, files_dropped_no_room;
    uint64_t disk_reads;         /* pieces read from a segment file          */
    uint64_t status_asked;       /* 0x40 StatusRequests this object sent     */
    uint64_t sets_changed;       /* eligibility snapshots that differed      */
    uint64_t checks_mode0;       /* mode-0 questions asked (mode 1 is the reach
                                  * module's: nodus_p2p_reach_epoch_tick)    */
    uint64_t deleted;            /* segment files the deletion loop removed  */
    uint64_t files_pending_served, files_pending_dropped; /* a request that
                                  * found the queue busy: answered later / not */
    uint64_t addr_set;           /* own addresses handed to the host         */
    uint64_t askers_handed;      /* requests of a member whose status the
                                  * context did not carry (hand_to_hub)       */
    int      held_now;           /* probes held at this moment               */
    int      disk_error;         /* a file could not be written: building
                                  * waits for the next context or
                                  * NLSH_DISK_RETRY_NS                       */
    nlsh_caps_t caps;
} nlsh_stats_t;
void nlsh_stats(const nlsh_t *h, nlsh_stats_t *out);
/** TEST ONLY: report a write error as the files and fresh-block modules do (the
 *  host's thread only; a test that polls by hand is that thread). */
void nlsh_test_disk_error(nlsh_t *h);

/** The fetch of the assigned files (counters for tests and `status`); NULL
 *  after the host closed or without a database. */
nlsf_t *nlsh_files(nlsh_t *h);
/** The fresh blocks (counters for tests and `status`); NULL after the host
 *  closed, without a database or without embed.light_block. */
nlsb_t *nlsh_fresh(nlsh_t *h);

/** One connected validator or pin as the announced height sees it. */
typedef struct {
    int      have;           /* it has answered a status request            */
    uint64_t height;         /* the block store height it announced          */
    int64_t  answered_ns;    /* the monotonic time of that answer            */
} nlsh_ann_peer_t;

/** The height the validators announce (decision 2026-12-25): the LOWER MEDIAN of
 *  the heights of the peers whose last answer is not older than
 *  NLSH_STATUS_FRESH_NS at `now_ns`, so that one liar cannot move it when three
 *  or more are connected. `*newest_ns` is the time of the newest answer of ANY
 *  peer that has answered (fresh or not), -1 when none has. @return the height,
 *  0 when no fresh answer exists. A hint only (what it decides:
 *  nodus_light_storage.h, "announced"); nothing is trusted from it. */
uint64_t nlsh_announced_height(const nlsh_ann_peer_t *peers, size_t n,
                               int64_t now_ns, int64_t *newest_ns);

/** The height the reach module uses as this node's own (decision 2026-12-25):
 *  the latest trusted height, or the announced one when that is higher, but never
 *  more than two epochs above the trusted one: so the bound of a pending record
 *  goes on inside an epoch without a header check. */
uint64_t nlsh_reach_height_of(uint64_t latest_trusted, uint64_t announced,
                              uint64_t epoch_length);

/** How often a peer is asked for its status. `to` = the blocks from its
 *  announced height to the next multiple of E (1 .. E). A peer whose announced
 *  height (minus one: the committed one) is already in the epoch of
 *  `own_height`: `to` <= NLSH_STATUS_NEAR_BLOCKS: NLSH_STATUS_ASK_NEAR_NS;
 *  `to` <= NLSH_STATUS_SOON_BLOCKS: NLSH_STATUS_ASK_SOON_NS; else
 *  NLSH_STATUS_ASK_IN_EPOCH_NS. A peer behind that epoch: NLSH_STATUS_ASK_NS,
 *  or NLSH_STATUS_ASK_NEAR_NS when its `to` is within the near blocks. A peer
 *  that has not answered is asked at NLSH_STATUS_ASK_NS. With E = 15 (short-epoch
 *  build) `to` never exceeds 15: there is no 60 s band. */
int64_t nlsh_status_ask_gap_ns(int have_status, uint64_t peer_height,
                               uint64_t own_height, uint64_t epoch_length);

/** The status height a peer announced on 0x40 (its block store height), or
 *  false while unknown. One place keeps the heights. */
bool nlsh_peer_height(const nlsh_t *h, const char *peer_id, uint64_t *height);
/** The height the checker `peer_id` is known to have COMMITTED, in the form
 *  of nodus_p2p_reach_policy_t.checker_height (pkg9 part A): its announced
 *  status height minus one (the reference saves a block before it applies it,
 *  state.go:1730-1745). `h` is the nlsh_t. */
bool nlsh_checker_height(void *h, const char *peer_id, uint64_t *height);

/** The COMPLETE segment files of the published segments of `c` on disk,
 *  ascending (malloc'd in *ks; the count is returned). */
size_t nlsh_disk_files(const char *dir, const nls_ctx_t *c, uint64_t **ks);

/** The deletion loop of 5.10: before EACH file the files on disk and
 *  nls_next_delete are read again, so the latest trusted height of that
 *  moment decides; each file named is deleted (nodus_seg_delete) until none
 *  is left. `busy` are the files an open build or a read holds; the caller
 *  closes an open build first. After the complete files the half-written ones
 *  (the rest of a fetch that was closed when its k left the hold list), outside
 *  the newest 7 periods. *deleted counts the files. @return 0 / -1
 *  (a delete failed). */
int nlsh_delete_step(nls_t *hub, const nls_ctx_t *c, const nlsh_caps_t *caps,
                     int verified_run, const char *dir, const uint8_t me[64],
                     const uint64_t *busy, size_t n_busy, unsigned *deleted);

/* ── 8. storage.db under one mutex of its own ────────────────────────── */

/** Wrap an open handle. NULL on memory. The handle is closed by nlsh_db_free
 *  only when `own` is non-zero. */
nlsh_db_t *nlsh_db_new(nodus_sdb_t *db, int own);
void nlsh_db_free(nlsh_db_t *d);
nodus_sdb_t *nlsh_db_handle(nlsh_db_t *d);
/** The rows nlsc_cfg_t takes (db_lock, db_unlock, db_ctx = the wrapper). */
void nlsh_db_lock(void *d);
void nlsh_db_unlock(void *d);
/** The hash source of the segment build and the period writer: every read of
 *  storage.db goes through the mutex. The wrapper must outlive the build. */
nodus_seg_hash_src_t nlsh_db_hash_src(nlsh_db_t *d);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_LIGHT_STORAGE_HOST_H */
