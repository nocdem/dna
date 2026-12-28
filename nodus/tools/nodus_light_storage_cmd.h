/**
 * @file nodus_light_storage_cmd.h
 * @brief `nodus-light storage init | check | consent | run | status`: the
 *        actions of the Windows light storage node as FUNCTIONS with typed
 *        results and progress events, and the text front end that turns them
 *        into plain English lines and exit codes (light storage node,
 *        package 7, third step; plan docs/plans/approved/2026-12-23-light-
 *        storage-node.md 5.1, 5.7, 5.8, 5.10, 5.11, 6.4).
 *
 * ── LAYERS ───────────────────────────────────────────────────────────────
 *  1. The actions (nlcmd_init, nlcmd_check, nlcmd_consent_prepare /
 *     nlcmd_consent_sign, nlcmd_run_start / _stop / _state, nlcmd_status_read):
 *     they print nothing, ask nothing, read no stdin. What happened comes back
 *     as an nlcmd_rc_t and, while they work, as events through a callback. A
 *     graphical window can use them as they are.
 *  2. nlcmd_text(): ONE table of the user texts by result code — what
 *     happened, what it means for the user, what to do next — and
 *     nlcmd_state_sentence() for the state of a running node. The window uses
 *     the same words.
 *  3. nlcmd_text_main(): the text front end of `nodus-light storage ...`. The
 *     ONLY place with printf and stdin: it turns results and events into
 *     lines, asks the yes/no question of `consent`, and returns the exit code.
 *
 * ── THE COMMANDS ─────────────────────────────────────────────────────────
 *  nodus-light storage init    --data DIR [--chain-id HEX]
 *  nodus-light storage check   --data DIR [--node H:P:FP]... [--chain-id HEX]
 *  nodus-light storage consent --data DIR <code> [--yes] [--out FILE]
 *                              [--node ...] [--chain-id HEX]
 *  nodus-light storage run     --data DIR [--node ...] [--chain-id HEX]
 *  nodus-light storage status  --data DIR [--chain-id HEX]
 *  For a local test cluster only (--local-test switches rules OFF; without
 *  any of them only port 4004 and routable addresses are used):
 *    --local-test        the 4004 host takes loopback and private addresses
 *                        and ports other than 4004 (addr_book_strict off);
 *    --strict-addresses  keep the address rules of the live network all the
 *                        same: routable addresses and port 4004 only (needs
 *                        --local-test);
 *    --listen PORT       the 4004 port to listen on (needs --local-test;
 *                        with --local-test and no --listen the system picks);
 *    --bind IP           the address to listen on (needs --local-test);
 *    --dial-source IP    the source address of outgoing dials (needs
 *                        --local-test);
 *    --update-every S    ask the light client for a new header every S
 *                        seconds as well (needs --local-test). It only looks
 *                        for a header: since the decision of 2026-12-25 a
 *                        header of the same epoch starts no refresh.
 *  Exit codes of the text front end: 0 done / reachable / running / `run` stopped;
 *  1 failed; 2 wrong arguments; 3 not reachable; 4 not enough answers;
 *  5 refused (consent: nothing was signed); 6 not running (status).
 *
 * ── THREADS, BLOCKING AND OWNERSHIP, per function ────────────────────────
 *  nlcmd_init            any one thread; takes the directory lock; local
 *                        files only (a key is generated: about a second);
 *                        never blocks on the network.
 *  nlcmd_check           any one thread; holds the directory lock; blocks up
 *                        to NLCMD_CHECK_MAX_S (150 s) plus, when the stop flag
 *                        is set, at most NLCMD_STOP_MAX_S; events from the
 *                        runtime's own thread while the call blocks (those of
 *                        the wait itself from the calling thread).
 *  nlcmd_consent_prepare same as nlcmd_check, and up to NLCMD_CONSENT_
 *                        MAX_S (200 s). Signs nothing. The plan it returns is
 *                        plain data the caller owns (nothing to free).
 *  nlcmd_consent_sign    any one thread; local files only (no network); the
 *                        text it returns is malloc'd, the caller frees it. It
 *                        CHECKS AGAIN: chain, expiry against the newest
 *                        verified block, age of the plan (NLCMD_PLAN_MAX_S),
 *                        and that the key is the one that was checked.
 *  An action that uses the network sets the process-wide stop flag of the
 *  light client when it ends: a program that runs several actions one after the
 *  other gives them its OWN flag (cfg.stop), not light_stop_flag().
 *  nlcmd_run_start       any thread; returns at once after it started the two
 *                        threads of the role (or says why not). The directory
 *                        lock is held until nlcmd_run_free. Events come from
 *                        the CHAIN thread. Before the threads exist it reads
 *                        the last status file once (one small file, under the
 *                        lock it holds) for what the node remembers over its
 *                        runs (nlcmd_port_times);
 *                        no other file, no network.
 *  nlcmd_run_stop        any thread, any number of times, never blocks.
 *  nlcmd_run_state       any thread, never blocks; copies the state.
 *  nlcmd_run_wait        one thread; blocks until both threads ended: at most
 *                        NLCMD_STOP_MAX_S after the stop flag (see below).
 *  nlcmd_run_free        one thread, after nlcmd_run_wait; frees the object,
 *                        closes storage.db, releases the lock.
 *  nlcmd_status_read     any thread; reads ONE small file; never opens
 *                        storage.db or light.db. It tries the folder's lock for
 *                        an instant to see whether a program runs: when a
 *                        program does, that costs about one second (the lock
 *                        is tried for a second), else it returns at once.
 *
 * ── THE TWO THREADS OF `run` (plan 5.1) ──────────────────────────────────
 *  chain thread  created by nlcmd_run_start. The only owner of the light
 *                client, the 4001 sessions, the proofs, the row lists, the
 *                status file and the events. Its calls block on the network.
 *  host thread   created after the hub, the chain object, the storage.db
 *                wrapper and the 4004 host exist. Polls the host continuously
 *                (nlsh_poll), never makes a 4001 call, reads no light store.
 *                It fills the snapshot `status` shows. It also, when the stop
 *                flag is set, cuts the 4001 sessions (nodus_client_suspend:
 *                a request that waits ends at once; no request is sent), so
 *                the chain thread is not held up by a silent node.
 *  The thread that called nlcmd_run_start is a third thread only in the
 *  sense that it exists: it holds no object of the role.
 *  Stop order: stop flag -> chain thread leaves its loop -> host thread told
 *  to stop and JOINED -> the host object is freed -> the hub, the chain
 *  object, storage.db, the light client. The longest this takes: a request
 *  in flight ends within 100 ms of the flag (the host thread cuts it); a
 *  CONNECT in flight (up to two phases of the client's connect time-out, 5 s
 *  each) is not cut, so the longest is NLCMD_STOP_MAX_S = 12 s. This holds
 *  while the light client starts, too (the network can be missing for hours:
 *  `run` keeps trying). Windows
 *  allows about 5 s for a closed window or a log-off; what an interrupted
 *  stop leaves behind is crash-safe (an open build is resumed, files are
 *  replaced atomically).
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_LIGHT_STORAGE_CMD_H
#define NODUS_LIGHT_STORAGE_CMD_H

#include "nodus_light_core.h"
#include "nodus_light_storage.h"
#include "nodus_light_storage_chain.h"
#include "nodus_light_storage_host.h"

#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NLCMD_CHECK_MAX_S    150u
#define NLCMD_CONSENT_MAX_S  200u
#define NLCMD_STOP_MAX_S     12u
/** A consent plan older than this is not signed (the port may have closed). */
#define NLCMD_PLAN_MAX_S     600u
/** `status` says "not running" when the file is older than this. */
#define NLCMD_STATUS_STALE_S 90u
/** The file is written at a change and at least this often. */
#define NLCMD_STATUS_EVERY_S 30u

/* ── result codes ────────────────────────────────────────────────────── */

typedef enum {
    NLCMD_OK = 0,
    NLCMD_ALREADY_SET_UP,       /* init: nothing to do                       */
    NLCMD_REACHABLE,            /* check                                     */
    NLCMD_NOT_REACHABLE,
    NLCMD_NOT_ENOUGH_ANSWERS,
    NLCMD_STOPPED,              /* the stop flag ended the action            */
    NLCMD_E_ARGS,               /* wrong arguments                           */
    NLCMD_E_DIR,                /* the folder cannot be made or used         */
    NLCMD_E_IN_USE,             /* another nodus-light holds the folder      */
    NLCMD_E_NOT_SET_UP,         /* no key yet: run init first                */
    NLCMD_E_KEY_INCOMPLETE,     /* a key folder that is not whole: untouched */
    NLCMD_E_KEY_WRITE,          /* the new key could not be written          */
    NLCMD_E_OTHER_CHAIN,        /* the folder belongs to another chain       */
    NLCMD_E_NEWER_FOLDER,       /* written by a newer program                */
    NLCMD_E_DISK,               /* disk full / not writable                  */
    NLCMD_E_NETWORK,            /* no node answered                          */
    NLCMD_E_LIGHT,              /* the light client could not start: the nodes
                                 * disagree, or the folder cannot be read    */
    NLCMD_E_ATTACK_LOCK,        /* the light client is locked                */
    NLCMD_E_UPDATE,             /* the chain runs newer rules than this      */
    NLCMD_E_CODE,               /* consent: the code is not a request code   */
    NLCMD_E_CODE_WITNESS,       /* the code is for a validator               */
    NLCMD_E_CODE_CHAIN,         /* the code names another chain              */
    NLCMD_E_EXPIRED,            /* the code's valid-until block has passed   */
    NLCMD_E_TOO_FAR,            /* valid-until is too far ahead              */
    NLCMD_E_ALREADY_REGISTERED,
    NLCMD_E_REG_UNKNOWN,        /* could not prove it is not registered      */
    NLCMD_E_PLAN_OLD,           /* consent_sign: prepare again               */
    NLCMD_E_KEY_CHANGED,        /* consent: not the key that was checked     */
    NLCMD_E_SIGN,               /* signing failed                            */
    NLCMD_E_WRITE_OUT,          /* the output file could not be written      */
    NLCMD_E_START,              /* run: the role could not be started        */
    NLCMD_E_NOT_RUNNING,        /* status: the program is not running        */
    NLCMD_E_NO_STATUS,          /* status: never started                     */
    NLCMD_RC_COUNT
} nlcmd_rc_t;

typedef struct {
    const char *happened;       /* what happened                             */
    const char *meaning;        /* what it means for the user                */
    const char *next;           /* what to do next                           */
} nlcmd_text_t;

/** The user texts by result code. Never NULL; the strings are static. */
const nlcmd_text_t *nlcmd_text(nlcmd_rc_t rc);
/** The exit code of the text front end for a result (see above). */
int nlcmd_exit_code(nlcmd_rc_t rc);
/** The exit code of `nodus-light storage <sub>` that ended with @p rc. As
 *  nlcmd_exit_code, but a `check` or a `consent` that was stopped had no answer
 *  yet and ends with 1: 0 would say "open" and "signed". (`run` ends well when
 *  it is stopped.) */
int nlcmd_command_exit_code(const char *sub, nlcmd_rc_t rc);

/* ── events ──────────────────────────────────────────────────────────── */

typedef enum {
    NLCMD_P_STARTING = 1,       /* connecting to the Nodus network           */
    NLCMD_P_WAITING,            /* waiting for answers (a = seconds so far)  */
    NLCMD_P_WAIT_MINUTE,        /* the helpers answer a stranger once a min  */
    NLCMD_P_CHECKING_REG,       /* consent: looking whether registered       */
    NLCMD_P_ADDRESS,            /* the address the others saw (text)         */
    NLCMD_P_PORT,               /* a = 1 open, 2 closed, 0 not known         */
    NLCMD_P_STATE,              /* run: the state sentence changed (text)    */
    NLCMD_P_FILE,               /* run: a = files held, b = assigned         */
    NLCMD_P_PERIODS,            /* run: a = periods held, b = of             */
    NLCMD_P_NETWORK_LOST,       /* run: no network (said once)               */
    NLCMD_P_NETWORK_BACK,
    NLCMD_P_TRUST_RENEWED       /* run: a new starting block was taken       */
} nlcmd_prog_t;

/** The room a state sentence needs (the longest, the new storage rule's
 *  "Skipped", is 263 bytes with its end): the buffers that hold one use this. */
#define NLCMD_SENTENCE_MAX 320

typedef struct {
    nlcmd_prog_t what;
    uint64_t     a, b;
    char         text[NLCMD_SENTENCE_MAX];   /* a plain English line for
                                              * P_STATE / ADDRESS            */
} nlcmd_event_t;

/** Called from the thread that works (see the table above). During
 *  nlcmd_check / nlcmd_consent_prepare it can be called from the chain thread
 *  AND from the calling thread, so it must be safe to call from two threads.
 *  It must not call back into the same action. NULL = no events. */
typedef void (*nlcmd_event_fn)(void *user, const nlcmd_event_t *ev);

/* ── configuration ───────────────────────────────────────────────────── */

typedef struct {
    const char     *data_dir;
    uint8_t         chain_id[32];
    light_args_t   *args;            /* node list; borrowed; check/consent/run */
    /* local test cluster only (see the head comment) */
    int             local_test;
    int             local_strict;    /* the address rules stay on             */
    uint16_t        listen_port;     /* 0 = 4004                              */
    const char     *bind_ip;         /* NULL = all addresses                  */
    const char     *dial_source;
    unsigned        update_every_s;  /* 0 = the schedule of plan 5.2; else the
                                      * light client is also asked for a new
                                      * header every S seconds (it only looks:
                                      * a header of the same epoch starts no
                                      * refresh)                              */
    /** The stop flag (borrowed, may be NULL). Read by every thread. */
    _Atomic int    *stop;
    nlcmd_event_fn  on_event;
    void           *event_user;
} nlcmd_cfg_t;

/* ── what a running node reports (and what `status` reads) ───────────── */

typedef struct {
    int       valid;
    int       running;          /* status_read: written lately AND the folder
                                 * is locked by a running program            */
    int64_t   written_unix;
    int64_t   age_s;            /* status_read                               */
    uint32_t  pid;
    int       state;            /* nls_state_t                               */
    int       port;             /* 0 not known, 1 open, 2 closed             */
    int64_t   port_since_unix;  /* when `port` last changed (a run's own)    */
    int64_t   closed_since_unix;/* 0 = the port is not closed. THE time since
                                 * when nobody could reach this registered node:
                                 * it belongs to the node, not to one run. It
                                 * starts at the first "closed" seen while it was
                                 * 0, counted from open_unix (a computer that is
                                 * off cannot be reached either), and ends only
                                 * with "open" or when the node is not registered
                                 * (nlcmd_port_times); "not known" in between
                                 * keeps it. A new run starts from the last
                                 * status file                                */
    int64_t   open_unix;        /* the last time this registered node's port was
                                 * seen open, over runs; 0 = never            */
    uint32_t  files_last;       /* the last number of files the chain gave this
                                 * node (files_assigned while it was not 0),
                                 * kept over runs; files_assigned falls to 0
                                 * when a node failed the limit's number of
                                 * epochs in a row (3 under the old rule)       */
    uint64_t  grace_until;      /* the block height the chain gives as the end
                                 * of this node's grace (its own verified row
                                 * of set(H), K9), 0 = none or not known: pay
                                 * starts when the chain passes it            */
    uint32_t  grace_fails;      /* nlcmd_grace_fails of the same row: the counter
                                 * the chain carries OUT of that grace (under the
                                 * old rule the failed epochs in a row from
                                 * before it; under the new rule the counter at
                                 * its end, see nlcmd_grace_fails)             */
    uint32_t  fail_limit;       /* the limit of the storage rule at the boundary
                                 * of the node's set(H): chain setting 28. Read
                                 * with rule_new; 0 = not known (an older status
                                 * file, no frozen set yet): the old limit      */
    int       rule_new;         /* 1 = a row of setting 28 with a value in 3..72
                                 * is in effect at that boundary (the NEW rule:
                                 * pay in grace, counting in grace, a skipped node
                                 * waits to be seen); 0 = the OLD rule, or not
                                 * known: today's sentences word for word. Not
                                 * "fail_limit == 3": a row of 3 is the new rule  */
    char      address[64];      /* "ip:port" the others saw, "" = none       */
    uint32_t  files_held, files_assigned;
    uint64_t  downloading;      /* segment number, 0 = none                  */
    uint32_t  periods_held, periods_of;      /* "3 of 7"                     */
    uint64_t  last_block;       /* last verified block                       */
    int64_t   last_block_unix;  /* the time in its header                    */
    /* the chain's real pace (decision 2026-12-25): measured from the heights the
     * validators announce, never a fixed "4.7 s a block" */
    uint32_t  block_ms;         /* milliseconds a block takes, 0 = not known (a
                                 * window of 30 to 60 minutes with samples at
                                 * least 300 s apart; nlcmd_pace_t)           */
    uint64_t  newest_block;     /* the announced height, at most two epochs
                                 * above the verified one (a hint)            */
    int64_t   newest_block_unix;/* when it last rose (this computer's clock)  */
    int       disk_trouble;
    int       update_required;
    int       skipped;
    int       locked;           /* the light client is locked (attack)       */
    int       trust_expired;
    int       no_network;
} nlcmd_state_t;

/** One sentence: what to do now (or what is going on), for a state. */
void nlcmd_state_sentence(const nlcmd_state_t *s, char *buf, size_t cap);

/** What a node remembers over its runs, from one state to the next: sets
 *  s->closed_since_unix, s->open_unix and s->files_last from `last` (the state
 *  before this one, of this run or from the last status file; all 0 = none) and
 *  from s->state, s->port, s->files_assigned, s->written_unix.
 *  Not registered (nlcmd_registered_of 0): both times 0, a closed port costs
 *  nothing. Port closed: closed_since stays when it was set, else it is
 *  open_unix, else now. Port open: closed_since 0; open_unix now, when the
 *  registration is known. Port not known: both stay. files_last: files_assigned
 *  when it is not 0, else as before. */
void nlcmd_port_times(nlcmd_state_t *s, const nlcmd_state_t *last);

/** 1 iff the state carries the new rule (rule_new with a limit in 3..72). A
 *  header function: the window's words (nodus_storage_view.c, pure) read it
 *  without linking this file. */
static inline int nlcmd_rule_new_of(const nlcmd_state_t *s)
{
    return s != NULL && s->rule_new != 0 &&
           s->fail_limit >= NODUS_STORAGE_RULE_LIMIT_MIN &&
           s->fail_limit <= NODUS_STORAGE_RULE_LIMIT_MAX;
}
/** The limit a state carries: its fail_limit under the new rule, else the old
 *  rule's (NODUS_STORAGE_RULE_OLD_LIMIT). The one reading of the two fields. */
static inline uint32_t nlcmd_limit_of(const nlcmd_state_t *s)
{
    return nlcmd_rule_new_of(s) ? s->fail_limit : NODUS_STORAGE_RULE_OLD_LIMIT;
}

/** The counter a node carries OUT of its grace, from its row of set(`H`):
 *  `fail_streak`, `grace_until`; `E` the epoch length; `rule_new` 1 under the
 *  new storage rule (setting 28 in effect at H), 0 under the old. 0 without a
 *  grace. The row of set(H) counts the epochs that START at or before H - 2E
 *  (settled at their start + 2E).
 *
 *  WHAT THE NUMBER MEANS. The window (nodus_storage_view.c) takes it as: the
 *  failed epochs in a row the chain has counted when the grace ends, so that
 *  the run began `result` epochs before the end of the grace.
 *  - OLD rule: the chain leaves the counter alone in grace, so these are the
 *    failed epochs from before the grace, and the first failed epoch after it
 *    is number result + 1. Epochs counted AFTER the grace are taken off again
 *    (after = the settled epochs that start at or after grace_until); while H
 *    is below the end the epoch before the grace may still be missing and is
 *    counted as failed (+1). This branch is the old function unchanged.
 *  - NEW rule (build conditions §2): a counter of 0 stays 0 in grace; a
 *    counter above 0 goes on, one per failed epoch. So the counter AT THE END
 *    of the grace is the row's counter plus the epochs of the grace that are
 *    not settled in the row yet, if all of them failed (the same assumption
 *    the old branch makes for its +1: the answer must never promise more time
 *    than there is):
 *      row = c at H, the epochs that start in [H - E, g) are unsettled (g =
 *      grace_until); u of them lie inside the grace:
 *        H <  g:        u = ceil((g - H) / E) + 1
 *        g <= H < g+E:  u = 1   (the epoch that starts at H - E)
 *        H >= g + E:    u = 0
 *      c_end = c - after + u   when c - after > 0, and 0 when c - after == 0
 *      (the counter was 0 when the grace ended and stays 0 through it);
 *      before the grace is over (H < g) there is nothing counted after it
 *      (after = 0) and c_end = c + u when c > 0, 0 when c == 0.
 *    A counter of 0 in grace stays 0 EVEN IF the epoch just before the grace
 *    (not settled in a row taken at the very first boundary of the grace)
 *    failed: then the chain counts one more from its next row on; this
 *    function only knows the row it is given, and the window uses its result
 *    only after the grace is over, when that epoch is settled.
 *    The result is NOT capped at the chain's highest value (limit + 11): at or
 *    above the limit the node is skipped and no time is left either way. */
uint32_t nlcmd_grace_fails(uint64_t H, uint64_t E, uint32_t fail_streak,
                           uint64_t grace_until, int rule_new);

/* ── the chain's pace (decision 2026-12-25) ──────────────────────────── */

/** CHOSEN: the samples are rotated every 30 minutes, so the window the pace
 *  is measured over is 30 to 60 minutes; it is known only when the oldest and
 *  the newest sample are at least 300 s apart and at least one block apart. */
#define NLCMD_PACE_ROTATE_NS   (30LL * 60LL * 1000000000LL)
#define NLCMD_PACE_MIN_NS      (300LL * 1000000000LL)
/** CHOSEN: a sample that lies at most this many blocks below the one before is
 *  left out. The answers the middle is taken from are at most 180 s old, which
 *  is at most 45 blocks (a block takes 4 s or more). */
#define NLCMD_PACE_FALL_BLOCKS 60u
/** A validator commits the next block 4 s after the last at the earliest
 *  (timeout_commit, nodus_witness_cmt_node.c), so more blocks than one per 4 s
 *  between two samples (and NLCMD_PACE_FALL_BLOCKS for the age of the answers)
 *  are no pace: the measurement starts again. */
#define NLCMD_PACE_BLOCK_MIN_NS (4LL * 1000000000LL)

/** Samples of (announced height, monotonic time): a base, a middle and the
 *  newest. Pure data; the chain thread owns it. */
typedef struct {
    int      have_base, have_mid, have_last;
    uint64_t base_h, mid_h, last_h;
    int64_t  base_ns, mid_ns, last_ns;
} nlcmd_pace_t;

void nlcmd_pace_init(nlcmd_pace_t *p);
/** A sample. A height of 0, or a time that does not rise, is ignored; a height
 *  that is up to NLCMD_PACE_FALL_BLOCKS lower than the one before is left out,
 *  one that is lower than that, or higher than the chain can have come since,
 *  starts the measurement again. Every
 *  NLCMD_PACE_ROTATE_NS the middle sample becomes the base and this one the
 *  middle. */
void nlcmd_pace_note(nlcmd_pace_t *p, uint64_t height, int64_t now_ns);
/** Milliseconds per block, integer (rounded to nearest), 0 = not known. */
uint32_t nlcmd_pace_block_ms(const nlcmd_pace_t *p);
/** The height the chain thread shows as the newest block, and whether it may be
 *  given to nlcmd_pace_note as a sample: *shown = nlsh_reach_height_of(
 *  latest_trusted, announced, epoch_length) (never more than two epochs above the
 *  verified height); the return value is 1 only when `announced` is not above
 *  that cap. A height that was cut is no observation of the chain: after a long
 *  sleep it would stand for blocks that were counted in one jump, and the pace
 *  would come out far too fast for half an hour. */
int nlcmd_pace_height(uint64_t latest_trusted, uint64_t announced,
                      uint64_t epoch_length, uint64_t *shown);

/** The consent's "valid for about N hours" from the blocks to the expiry and the
 *  pace: -1 when the pace is not known, else whole hours (0 = under an hour). */
int64_t nlcmd_valid_hours(uint64_t blocks, uint32_t block_ms);

/* ── 1. the actions ──────────────────────────────────────────────────── */

typedef struct {
    char fingerprint[129];      /* of the node key, 128 hex                  */
    int  key_created;           /* 0 = it was there already                  */
    int  db_created, dir_created;
    char identity_dir[512];
} nlcmd_init_t;

nlcmd_rc_t nlcmd_init(const nlcmd_cfg_t *cfg, nlcmd_init_t *out);

typedef struct {
    nlcmd_rc_t verdict;         /* REACHABLE / NOT_REACHABLE / NOT_ENOUGH     */
    char       address[64];     /* the address the others saw, "" = none     */
    unsigned   answers;         /* checkers that answered                    */
    unsigned   n_reached, n_no_conn, n_other_id, n_busy, n_refused, n_fault,
               n_no_record;     /* by their answer                           */
    int        too_soon;        /* checkers answered "busy": asked too soon  */
} nlcmd_check_t;

nlcmd_rc_t nlcmd_check(const nlcmd_cfg_t *cfg, nlcmd_check_t *out);

typedef struct {
    uint8_t   owner_fp[64];
    char      owner_hex[129];
    uint8_t   chain32[32];
    uint64_t  expiry;           /* the block the consent is valid until      */
    uint64_t  tip;              /* the newest verified or announced block when
                                 * prepared (the larger)                      */
    int64_t   valid_hours;      /* about, from the expiry, the tip and the
                                 * measured pace; -1 = the pace is not known
                                 * (a prepare run lasts less than the 300 s the
                                 * pace needs: then it is the usual case)     */
    char      node_fp_hex[129];
    char      address[64];
    int64_t   prepared_unix;
} nlcmd_consent_plan_t;

/** Parse the code, run the check, learn whether the node is registered, judge
 *  the expiry. Signs nothing. NLCMD_OK = the plan may be shown and signed. */
nlcmd_rc_t nlcmd_consent_prepare(const nlcmd_cfg_t *cfg, const char *code,
                                 nlcmd_consent_plan_t *plan);
/** Sign the plan (after the user said yes). Checks again; see above. */
nlcmd_rc_t nlcmd_consent_sign(const nlcmd_cfg_t *cfg,
                              const nlcmd_consent_plan_t *plan, char **text,
                              size_t *len);

typedef struct nlcmd_run nlcmd_run_t;

/** Start the role. NULL and *rc set when it could not start. */
nlcmd_run_t *nlcmd_run_start(const nlcmd_cfg_t *cfg, nlcmd_rc_t *rc);
void nlcmd_run_stop(nlcmd_run_t *r);
void nlcmd_run_state(nlcmd_run_t *r, nlcmd_state_t *out);
/** 1 when both threads have ended on their own or after a stop. */
int nlcmd_run_ended(nlcmd_run_t *r);
nlcmd_rc_t nlcmd_run_wait(nlcmd_run_t *r);
void nlcmd_run_free(nlcmd_run_t *r);

nlcmd_rc_t nlcmd_status_read(const nlcmd_cfg_t *cfg, nlcmd_state_t *out);

/* ── the log of a program without a console (the window) ─────────────── */

/** Point stderr at <data_dir>/storage.log (a log above 5 MB is moved aside
 *  first), as the text front end does, for a program that has no usable stderr.
 *  Call once, before the first action. */
void nlcmd_log_open(const char *data_dir);
/** The look at the log that the text front end makes once a minute while `run`
 *  runs: a log that has grown too large is moved aside and stderr is opened on
 *  the file again. Only after nlcmd_log_open. One thread. */
void nlcmd_log_look(const char *data_dir);

/* ── 3. the text front end ───────────────────────────────────────────── */

/** argv[1] == "storage". @return the exit code. */
int nlcmd_text_main(int argc, char **argv, _Atomic int *stop);

/* ── TESTS ONLY ──────────────────────────────────────────────────────── */

/** What the chain thread needs from the light client, as a table, so a test
 *  can script it. The real one is made from light_core_t (nlcmd_run_start). */
typedef struct {
    int      advanced;          /* a new header was verified                 */
    int      expired;           /* the trusted header is older than 48 h     */
    int      locked;            /* the client is locked after an attack      */
    int      fatal;             /* the program must stop (`run`: only a local
                                 * fault; a lost client is started again)    */
    int      no_network;        /* no node session is ready                  */
    int      look_wanted;       /* maintain only: the upkeep needs a look for
                                 * a header (the loop's next pass makes it)   */
} nlcmd_upd_t;

typedef struct {
    void *user;
    nlsc_io_t io;                          /* io.user is set by the source   */
    /** Chain thread, first: start the light client. `hub` is for
     *  nls_note_trusted; `pump(pump_user)` is to be called in the waits of the
     *  source (the runtime writes the status file and the events there).
     *  LIGHT_CORE_OK / _STOPPED / _FAIL. */
    int      (*open)(void *u, nls_t *hub, void (*pump)(void *), void *pump_user);
    int      (*update)(void *u, nlcmd_upd_t *out);       /* chain thread     */
    /** Chain thread, optional (NULL = nothing): the upkeep of the nodes and
     *  pins that update does after a header look as well: the node list
     *  (the source keeps its own 10 minutes), the pins of the verified
     *  validators, the sessions. The loop calls it right after each look at the
     *  own row and after each PUBLISHED refresh (the sessions are open then) and
     *  treats `out` as that of update: fatal, no_network, locked, advanced (the
     *  loop does not call nlsc_note_check for it; `expired` is not looked at:
     *  `look_wanted` makes the loop call update in its next pass, which tells
     *  it). */
    int      (*maintain)(void *u, nlcmd_upd_t *out);
    int      (*reroot)(void *u);           /* chain thread; LIGHT_CORE_*     */
    void     (*sessions)(void *u, int open);             /* chain thread     */
    void     (*interrupt)(void *u);        /* host thread: cut blocked calls */
    /** Chain thread. serve = 0: does a light block wait to be looked up (so
     *  the sessions must be open)? serve = 1: look some up. @return 1 when
     *  something still waits, else 0. */
    int      (*serve_wishes)(void *u, int serve);
    int      (*validator_count)(void *u);  /* seats                          */
    int64_t  (*mono_ns)(void *u);
    uint64_t (*wall_ms)(void *u);
    nlsh_embed_t embed;                    /* pinned_*, light_block (host)   */
    void     (*close)(void *u);
} nlcmd_src_t;

nlcmd_run_t *nlcmd_run_start_with(const nlcmd_cfg_t *cfg,
                                  const nlcmd_src_t *src,
                                  const nodus_identity_t *id, nlcmd_rc_t *rc);
/** The hub of a running object, and how often the host thread has polled
 *  (tests read them). */
nls_t *nlcmd_run_hub(nlcmd_run_t *r);
/** TEST ONLY: the chain object of a running object (NULL for a check). A test
 *  may only hand it to code that runs ON the chain thread (a callback of the
 *  scripted source). */
nlsc_t *nlcmd_run_chain(nlcmd_run_t *r);
uint64_t nlcmd_run_polls(nlcmd_run_t *r);

/** What a failed fetch of one light block means for the proof that waits for the
 *  header. `client_code` / `provider_code`: the codes of the light client's error;
 *  `too_high`: at least one node answered "the chain has no such height yet" to
 *  this request. The light client asks one node after the other and reports the
 *  error of the LAST one: with one node of the list switched off that is often its
 *  silence, although the others said "not yet". No node delivered the block, so
 *  one "not yet" is enough to wait (the caller's wait is bounded); taken for a
 *  failure, no proof was ever waited for while one node was down. */
nlsc_h_t nlcmd_header_result(int client_code, int provider_code, int too_high);

/** The status file: the text of a state, and read / write by path. */
int nlcmd_status_write(const char *dir, const nlcmd_state_t *s);
int nlcmd_status_parse(const char *text, nlcmd_state_t *s);

/** The decision of `consent`, as a pure function. */
typedef struct {
    int       code_ok;
    int       code_witness;
    int       chain_equal;
    uint64_t  tip;              /* 0 = not known                              */
    uint64_t  expiry;
    nlcmd_rc_t verdict;         /* REACHABLE / NOT_REACHABLE / NOT_ENOUGH      */
    int       registered;       /* 0 not registered (proven), 1 registered,
                                 * 2 not known                                */
} nlcmd_consent_in_t;
nlcmd_rc_t nlcmd_consent_judge(const nlcmd_consent_in_t *in);
/** nlcmd_consent_in_t.registered for a state of the hub. */
int nlcmd_registered_of(nls_state_t s);

/** What `init` leaves for a key folder: 0 empty, 1 whole, 2 half. */
int nlcmd_key_folder_state(const char *identity_dir);

/** TEST ONLY: the once-a-minute look at <data_dir>/storage.log that `run`
 *  makes, with `msg` as the user's copy of the original stderr (the look does
 *  nothing without one that is not stderr). The copy that was set before is
 *  put back afterwards. The look moves a too large log aside, then points the
 *  process's stderr at the file that has the name storage.log at that moment
 *  (the null device only when that fails); the caller gives stderr back. */
void nlcmd_test_log_look(const char *data_dir, FILE *msg);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_LIGHT_STORAGE_CMD_H */
