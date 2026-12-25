/**
 * @file nodus_storage_view.h
 * @brief What the Nodus Storage window shows, as a pure function: facts in,
 *        one screen out (which of the screens, its words, lamp, buttons, step
 *        marks, tray colour and tray text). Portable C: no Windows header, no
 *        thread, no clock of its own (the time comes in with the facts), no
 *        file, no socket. The window (nodus-storage-window.c) only draws what
 *        this says and carries out the action of the button that was pressed.
 *
 * Drawings: tasks/ls/gui/nodus-storage-window.html (the seven screens, the
 * texts as drawn; operator, 2026-12-25: "olur"). Governing plan:
 * docs/plans/approved/2026-12-23-light-storage-node.md 5.8 (what a closed port
 * costs), 5.10 (failure states); nodus/docs/STORAGE_NODE.md "What a closed
 * port costs" (the hours of screen 6).
 *
 * ALL WORDS OF THE WINDOW ARE HERE. The window's users are beginners: no
 * command, option, code or number on a main screen that the user cannot act
 * on; every trouble says what happened, what it costs and what to do. The text
 * front end's own words (nlcmd_text, nlcmd_state_sentence) name commands such
 * as `run` and options such as `--data`, so the window has its own words for
 * every result code and every state; tests/test_storage_view.c scans all of
 * them for those.
 *
 * Numbers and where they come from (none is invented here):
 *  - 100 000 NODUS, the bond: docs/plans/decisions/2026-10-22-storage-bond-100k.md;
 *  - 50 GB free: the plan's disk row (about 39 GB of assigned files, 5 GB of
 *    the newest blocks, section 3 of the plan) rounded up as in the approved
 *    drawing;
 *  - one epoch is DNAC_EPOCH_LENGTH blocks, and a block takes what the chain's
 *    own pace says (nlcmd_state_t.block_ms, measured from the heights the
 *    validators announce; the decision of 2026-12-25 replaced the fixed "4.7 s a
 *    block": 720 blocks are about 56 minutes at 4.7 s and about 13 hours at
 *    64.6 s). While the pace is not known (block_ms 0) every sentence is said
 *    WITHOUT its time;
 *  - after a port closed: THE ONE PLACE OF THE RULE IS nsv_sure_keep_s below.
 *    The way back to pay is 4 + 12 epochs + one epoch of grace for every older
 *    file (plan 5.8 "What a closed port costs", item 3: 4 + 12 + 54 = 70
 *    epochs, about 66 hours);
 *  - the first pay: the chain's own grace of the node (its row of set(H),
 *    grace_until, K9): "Pay starts in about X" while the chain says the node is
 *    in grace, from (grace_until - the last verified block) x the block time;
 *    nothing
 *    about pay when it is over or not known (STORAGE_NODE.md "The waiting time
 *    before the first pay");
 *  - 60 s: the helpers answer a stranger once a minute (plan 5.8 "Before
 *    registration").
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_STORAGE_VIEW_H
#define NODUS_STORAGE_VIEW_H

#include "nodus_light_storage_cmd.h"
#include "nodus_storage_link.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NSV_NEED_FREE_GB        50u
#define NSV_BOND_TEXT           "100 000 NODUS"
#define NSV_FILES_MOVE_EPOCHS   4       /* a closed port: files move after    */
#define NSV_SKIP_EPOCHS         12      /* epochs a skipped node waits        */
/* HOW LONG A CLOSED PORT MAY STAY CLOSED, the one place of the rule.
 * Reason (plan 5.8 "What a closed port costs" and "Queue and capacity"): the
 * network decides per epoch, and THREE failed epochs in a row take the files
 * away. A validator that got no connection dials again 180 blocks later, at
 * most three times an epoch, so the last dial of an epoch starts 360 blocks
 * (half an epoch) after the epoch began. The port can have closed at the very
 * start of the first failed epoch, so what is SURE is the two full epochs and
 * half of the third: 2.5 epochs after the port closed. A port that is open
 * again before that cannot have failed three epochs; after it the files are
 * probably being given to other nodes (they move at H + 4 epochs, settlement
 * being two epochs after an epoch), and opening it in the fourth epoch does not
 * bring them back. */
#define NSV_SURE_KEEP_EPOCHS_X2 5       /* 2.5 epochs, in half epochs         */
#define NSV_RECHECK_S          60      /* helpers answer a stranger once/min */
#define NSV_LINK_MAX_AGE_S      (15 * 60) /* a link older than this is dropped */
#define NSV_NOTE_SHOW_S         90      /* how long a refused-link note shows */
/* ── the screens ─────────────────────────────────────────────────────── */

typedef enum {
    NSV_SCREEN_WELCOME = 1,     /* 1  first start                             */
    NSV_SCREEN_KEY,             /* 2  save the key                            */
    NSV_SCREEN_PORT,            /* 3  open the port                           */
    NSV_SCREEN_WALLET,          /* 4  connect the wallet                      */
    NSV_SCREEN_EVERYDAY,        /* 5  getting files / working                 */
    NSV_SCREEN_TROUBLE,         /* 6  something is wrong or the node is leaving */
    NSV_SCREEN_DETAILS          /* the rows behind "Details"                  */
} nsv_screen_t;

typedef enum {
    NSV_LAMP_NONE = 0, NSV_LAMP_OK, NSV_LAMP_BAD, NSV_LAMP_WAIT
} nsv_lamp_t;

typedef enum {
    NSV_TRAY_GREEN = 0, NSV_TRAY_YELLOW, NSV_TRAY_RED
} nsv_tray_t;

typedef enum {
    NSV_ACT_NONE = 0,
    NSV_ACT_SET_UP,             /* 1  nlcmd_init                              */
    NSV_ACT_OPEN_KEY_FOLDER,    /* 2                                          */
    NSV_ACT_CONTINUE_KEY,       /* 2  the box is ticked                       */
    NSV_ACT_OPEN_ROUTER,        /* 3  the router's page                       */
    NSV_ACT_CHECK,              /* 3 / 6  nlcmd_check                         */
    NSV_ACT_PORT_HELP,          /* 6  "Show me how to open it": screen 3      */
    NSV_ACT_PASTE_OPEN,         /* 4  the second way: the code by hand        */
    NSV_ACT_PASTE_SUBMIT,       /* 4  the pasted code is given                */
    NSV_ACT_PASTE_BACK,         /* 4  back from the box                       */
    NSV_ACT_WALLET_YES,         /* 4  "Yes, this is my wallet"                */
    NSV_ACT_WALLET_NO,          /* 4  "No, this is not mine"                  */
    NSV_ACT_DISMISS,            /* 4  a refusal was read                      */
    NSV_ACT_COPY_CONSENT,       /* 4  copy the signed text                    */
    NSV_ACT_DETAILS,            /* 5  open the rows                           */
    NSV_ACT_DETAILS_CLOSE,
    NSV_ACT_COPY_SUPPORT,       /* details: the text for support              */
    NSV_ACT_RETRY_START,        /* the node could not be started: try again   */
    NSV_ACT_PORT_BACK,          /* 3  a registered node: back, without a check */
    NSV_ACT_RECONNECT           /* 6  a node that has left: connect the wallet again */
} nsv_act_t;

typedef struct {
    nsv_act_t act;
    char      label[56];
    int       enabled;
    int       primary;          /* the lime button; else the quiet one        */
} nsv_button_t;

typedef struct {
    char label[56];
    char value[520];
    int  tone;                  /* 0 plain, 1 good, 2 bad                     */
} nsv_row_t;

typedef enum { NSV_STEP_TODO = 0, NSV_STEP_NOW, NSV_STEP_DONE } nsv_step_t;

typedef struct {
    char       label[40];
    nsv_step_t state;
} nsv_trail_t;

#define NSV_PARAS   4
#define NSV_ROWS    8
#define NSV_BUTTONS 3

typedef struct {
    nsv_screen_t screen;
    int          busy;           /* something works in the background          */
    nsv_trail_t  trail[3];
    int          n_trail;
    nsv_lamp_t   lamp;
    char         lamp_glyph[4];
    char         title[200];
    char         sub[400];
    char         paras[NSV_PARAS][600];
    int          n_paras;
    nsv_row_t    need[4];        /* screen 1: bold word + explanation          */
    int          n_need;
    nsv_row_t    rows[NSV_ROWS]; /* a table or a list of facts                 */
    int          n_rows;
    int          rows_as_table;  /* 1 = framed table (screen 3), 0 = list      */
    int          rows_after_paras; /* the rows come after this many paragraphs;
                                  * -1 = after all of them                     */
    int          sub_below_rows; /* the sub line is drawn below the rows       */
    char         path[600];      /* the folder shown in a box (screen 2)       */
    char         tick[80];       /* the box with a tick (screen 2), "" = none  */
    int          tick_on;        /* the box is ticked                          */
    int          meter;          /* 0..100, -1 = none                          */
    int          edit;           /* 1 = a box to paste the code into           */
    char         note[400];      /* a line about a link that was refused / a
                                  * request that waits, "" = none              */
    int          note_bad;
    char         consent_hint[200]; /* what to do with the copy button         */
    nsv_button_t buttons[NSV_BUTTONS];
    int          n_buttons;
    /* the tray */
    nsv_tray_t   tray;
    char         tray_tip[160];   /* the tooltip                               */
    char         tray_head[120];  /* the first, grey line of the menu          */
    int          want_attention;  /* the window should come to the front       */
} nsv_view_t;

/* ── the facts ───────────────────────────────────────────────────────── */

typedef struct {
    int64_t  now;                /* unix seconds                               */
    int32_t  tz_offset_s;        /* local time minus UTC, seconds              */

    /* the disk */
    int      free_known;
    uint64_t free_bytes;
    char     drive[8];           /* "C"                                        */
    int      used_known;
    uint64_t used_bytes;         /* what the folder holds                      */
    char     identity_dir[512];  /* shown on screen 2                          */
    char     data_dir[512];      /* shown in Details                           */
    char     version[32];

    /* screen 1, 2 */
    int      set_up;             /* the key and the folder exist               */
    int      init_busy;
    int      init_failed;
    nlcmd_rc_t init_rc;
    int      key_confirmed;      /* the box was ticked (remembered)            */
    int      key_passed;         /* "Continue" was pressed (remembered)        */

    /* screen 3: the port */
    int      port_ok;            /* a check said reachable in this run         */
    int      port_help;          /* the user asked to be shown the port screen */
    int      check_busy;
    int      check_stopping;     /* the running node is stopped for the check  */
    int      check_have;         /* a result is there                          */
    nlcmd_rc_t check_rc;         /* REACHABLE / NOT_REACHABLE / NOT_ENOUGH / E_*/
    unsigned check_closed_n;     /* closed results in a row                    */
    unsigned check_answers, check_n_no_conn, check_n_other_id;
    int      check_too_soon;
    int64_t  check_done_unix;    /* when the last check ended                  */
    char     check_address[64];  /* the address the helpers saw                */
    char     own_ip[64];         /* this computer's address at home            */
    char     gateway[64];        /* the router                                 */

    /* screen 4: the wallet */
    int      link_have;          /* a good link waits (from the wallet)        */
    char     link_owner_hex[129];
    int64_t  link_unix;
    int      link_note;          /* nsl_link_rc_t of a refused link, or
                                  * NSV_NOTE_OLD, 0 = none                     */
    int64_t  link_note_unix;
    int      paste_open;         /* the second way: the box                    */
    int      consent_busy;       /* checking and signing                       */
    int      consent_failed;
    nlcmd_rc_t consent_rc;
    int      consent_signed;     /* the signed text is there                   */
    int      consent_page;       /* a page was made for the browser            */
    int      page_served;        /* the browser really fetched that page       */
    int      signed_before;      /* remembered: a consent was signed and the
                                  * wallet has not registered the node yet     */
    int      wallet_again;       /* a node that has left: "Connect your wallet
                                  * again" was pressed                         */
    int      quitting;           /* "Stop and exit" was chosen                 */

    /* the node */
    int      registered;         /* remembered: this node was registered       */
    int      run_busy;           /* starting or stopping                       */
    int      run_failed;
    nlcmd_rc_t run_rc;
    int      run_valid;
    nlcmd_state_t run;           /* the newest state of the running node       */
    int      autostart;          /* "Start with Windows" is on                 */
    int      details_open;       /* the rows behind "Details" are shown        */
} nsv_facts_t;

#define NSV_NOTE_OLD 100         /* link_note: the link was older than 15 min   */
#define NSV_NOTE_REGISTERED 101  /* link_note: a link came to a registered node */
#define NSV_NOTE_BUSY 102        /* link_note: a different request (another wallet
                                  * or another chain) came while the first one was
                                  * being answered                            */

/** Facts for a first start: nothing set up, nothing known. */
void nsv_facts_init(nsv_facts_t *f);

/** The screen for these facts. Never leaves a text empty. */
void nsv_compute(const nsv_facts_t *f, nsv_view_t *v);

/* ── the pieces, public so that tests and the window can use them ────── */

typedef struct {
    const char *happened;        /* what happened                              */
    const char *meaning;         /* what it costs / means                      */
    const char *next;            /* what to do                                 */
} nsv_words_t;

/** The window's words for a result code. Never NULL, never empty. */
const nsv_words_t *nsv_rc_words(nlcmd_rc_t rc);

typedef struct {
    int         severity;        /* 0 fine, 1 wait, 2 trouble                  */
    int         port_closed;     /* the closed-port screen with its hours      */
    nsv_screen_t screen;         /* EVERYDAY, TROUBLE or WALLET                */
    int         disk;            /* the disk is full: the screen adds the free
                                  * space of the drive                         */
    const char *title;
    const char *sub;             /* a string literal, or `sub_buf` of THIS struct
                                  * (the state words that name a time; do not
                                  * copy the struct and keep the pointer)      */
    const char *next;            /* what to do, "" = nothing                   */
    char        sub_buf[200];
} nsv_state_words_t;

/** The length of one epoch in seconds at `block_ms` milliseconds a block
 *  (DNAC_EPOCH_LENGTH blocks), 0 when the pace is not known (block_ms 0). */
int64_t nsv_epoch_s(uint32_t block_ms);
/** HOW LONG A CLOSED PORT MAY STAY CLOSED, the one place of the rule (see
 *  NSV_SURE_KEEP_EPOCHS_X2): 2.5 epochs in seconds; 0 when the pace is not
 *  known. */
int64_t nsv_sure_keep_s(uint32_t block_ms);

/** The window's words for the state of a running node (without the hours of a
 *  closed port: nsv_compute adds those). */
void nsv_state_words(const nlcmd_state_t *s, nsv_state_words_t *w);

/** What a closed port costs, from the time it closed (STORAGE_NODE.md).
 *  `files`: the files the chain gave the node, the last number when it has taken
 *  them away since (nlcmd_state_t.files_last); 0 = not known. */
typedef struct {
    int      known;              /* the pace is known: the two times below mean
                                  * something (else both are 0 and the screen
                                  * says its sentence without a time)          */
    int64_t closed_for_s;        /* now - closed since                         */
    int64_t keep_left_s;         /* nsv_sure_keep_s - closed_for_s: the time that
                                  * is SURE to be left to open the port before
                                  * the files probably go to other nodes;
                                  * 0 = no more                               */
    int64_t back_to_pay_s;       /* from the first failed epoch until pay; 0 =
                                  * not known (no number of files)            */
} nsv_closed_cost_t;
void nsv_closed_cost(int64_t closed_since, int64_t now, uint32_t files,
                     uint32_t block_ms, nsv_closed_cost_t *out);

/** approx 0: "35 minutes", "2 hours 10 minutes", "3 days". approx 1: rounded
 *  and written with "about": "about 40 minutes", "about 3 hours", "about 2
 *  days"; exact below a minute: "40 seconds", approximate: "less than a
 *  minute". NSV_ROUND_DOWN: as approx 1 but never more than the time itself (a
 *  time to act within), by 5 minutes: "about 1 hour 45 minutes", "less than
 *  5 minutes". Never empty. */
#define NSV_ROUND_DOWN 2
void nsv_duration_text(int64_t seconds, int approx, char *out, size_t cap);
/** 1436118 -> "1 436 118". */
void nsv_group_number(uint64_t n, char *out, size_t cap);
/** "2f0d…a91c" from 128 hex characters. */
void nsv_short_fp(const char *hex, char *out, size_t cap);
/** Seconds until "Check again" may be pressed (0 = now). */
int nsv_recheck_wait_s(const nsv_facts_t *f);

/** The ONE rule for "the node should be started now" (the window asks it after
 *  every finished job and once a second). */
typedef struct {
    int set_up;
    int registered;
    int signed_;          /* a consent was signed, the wallet has not registered
                           * the node yet (remembered across starts)           */
    int quitting;
    int session_ending;   /* Windows is shutting down or logging off: set at
                           * every WM_QUERYENDSESSION, cleared by
                           * WM_ENDSESSION(FALSE), never cleared after TRUE    */
    int start_failed;     /* a failed start waits for the user ("Try again")    */
    int job_running;      /* a network job runs                                 */
    int pending;          /* a check or a consent waits for the node to stop    */
    int run_exists;       /* a node object exists (running or being started)    */
} nsv_start_gate_t;
int nsv_node_should_start(const nsv_start_gate_t *g);

/** A node object that ended by itself (or by the stop job that frees it) is a
 *  failure the user must see, unless the program is quitting or the shutdown
 *  that stopped it was cancelled afterwards (then the rule starts it again). */
int nsv_ended_is_failure(int quitting, int session_stopped);

/** A link from the wallet that comes while a consent is being made: the same
 *  wallet and the same chain (hex of the request codes) = its token replaces
 *  the older one, so the answer fits the newest request in the browser; another
 *  wallet or chain = a note that the first request is still being answered. */
typedef enum { NSV_LINK_NEW_TOKEN = 0, NSV_LINK_BUSY } nsv_link_during_t;
nsv_link_during_t nsv_link_during_consent(const char *old_owner_hex,
                                          const char *old_chain_hex,
                                          const char *new_owner_hex,
                                          const char *new_chain_hex);

/** What window.state remembers about the steps. A key that was made just now
 *  belongs to no earlier answer: the copy step, "Continue", "registered" and
 *  "signed" of an older key must not carry over; an init that found the old key
 *  keeps all of it. */
typedef struct { int key_ticked, key_passed, registered, signed_; } nsv_memory_t;
void nsv_memory_after_init(int key_created, nsv_memory_t *m);

/** The rows behind "Details" and the text for support (no key, no path of the
 *  key, no folder). Returns the number of rows / the length written. */
int nsv_details(const nsv_facts_t *f, nsv_row_t rows[NSV_ROWS]);
size_t nsv_support_text(const nsv_facts_t *f, char *out, size_t cap);

/** The words of the dialogs and the tray menu. */
typedef struct {
    const char *exit_title, *exit_text, *exit_stop, *exit_keep;
    const char *balloon_title, *balloon_text;
    const char *menu_open, *menu_autostart, *menu_exit;
    const char *busy_exit;       /* shown while the node is stopped            */
    const char *another_start;   /* a second start was handed over             */
} nsv_dialog_words_t;
const nsv_dialog_words_t *nsv_dialog_words(void);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_STORAGE_VIEW_H */
