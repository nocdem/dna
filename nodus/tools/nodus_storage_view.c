/**
 * @file nodus_storage_view.c
 * @brief See nodus_storage_view.h.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "nodus_storage_view.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#define GLYPH_OK    "\xe2\x9c\x93"      /* check mark   */
#define GLYPH_DOWN  "\xe2\x86\x93"      /* down arrow   */
#define GLYPH_DOTS  "\xe2\x80\xa6"      /* ellipsis     */
#define GLYPH_BANG  "!"

/* ── small writers ───────────────────────────────────────────────────── */

#define SETF(dst, ...) snprintf((dst), sizeof(dst), __VA_ARGS__)

static void para(nsv_view_t *v, const char *fmt, ...)
    __attribute__((format(printf, 2, 3)));

static void para(nsv_view_t *v, const char *fmt, ...)
{
    va_list ap;

    if (v->n_paras >= NSV_PARAS) return;
    va_start(ap, fmt);
    vsnprintf(v->paras[v->n_paras], sizeof(v->paras[0]), fmt, ap);
    va_end(ap);
    v->n_paras++;
}

static void button(nsv_view_t *v, nsv_act_t act, const char *label, int enabled,
                   int primary)
{
    nsv_button_t *b;

    if (v->n_buttons >= NSV_BUTTONS) return;
    b = &v->buttons[v->n_buttons++];
    b->act = act;
    SETF(b->label, "%s", label);
    b->enabled = enabled;
    b->primary = primary;
}

static void add_row(nsv_view_t *v, const char *label, const char *value, int tone)
{
    nsv_row_t *r;

    if (v->n_rows >= NSV_ROWS) return;
    r = &v->rows[v->n_rows++];
    SETF(r->label, "%s", label);
    SETF(r->value, "%s", value);
    r->tone = tone;
}

static void add_need(nsv_view_t *v, const char *label, const char *value, int tone)
{
    nsv_row_t *r;

    if (v->n_need >= 4) return;
    r = &v->need[v->n_need++];
    SETF(r->label, "%s", label);
    SETF(r->value, "%s", value);
    r->tone = tone;
}

static void lamp(nsv_view_t *v, nsv_lamp_t l, const char *glyph)
{
    v->lamp = l;
    SETF(v->lamp_glyph, "%s", glyph);
}

static void tray(nsv_view_t *v, nsv_tray_t colour, const char *head)
{
    v->tray = colour;
    SETF(v->tray_head, "%s", head);
    SETF(v->tray_tip, "Nodus Storage: %s", head);
}

/* ── numbers and times ───────────────────────────────────────────────── */

void nsv_group_number(uint64_t n, char *out, size_t cap)
{
    char   digits[24], tmp[40];
    size_t nd = 0, o = 0;

    do { digits[nd++] = (char)('0' + n % 10); n /= 10; } while (n != 0);
    for (size_t i = 0; i < nd && o + 2 < sizeof(tmp); i++) {
        if (i != 0 && (nd - i) % 3 == 0) tmp[o++] = ' ';
        tmp[o++] = digits[nd - 1 - i];
    }
    tmp[o] = '\0';
    snprintf(out, cap, "%s", tmp);
}

void nsv_short_fp(const char *hex, char *out, size_t cap)
{
    size_t n = hex != NULL ? strlen(hex) : 0;

    if (n < 9) snprintf(out, cap, "%s", hex != NULL ? hex : "");
    else snprintf(out, cap, "%.4s\xe2\x80\xa6%s", hex, hex + n - 4);
}

static const char *unit(long long n, const char *one, const char *many)
{
    return n == 1 ? one : many;
}

void nsv_duration_text(int64_t s, int approx, char *out, size_t cap)
{
    long long v;

    if (s < 0) s = 0;
    if (approx) {
        if (s < 60) { snprintf(out, cap, "less than a minute"); return; }
        if (approx == NSV_ROUND_DOWN) {          /* a time that is SURE to be left */
            if (s < 300) { snprintf(out, cap, "less than 5 minutes"); return; }
            v = (long long)(s / 300 * 5);                   /* minutes, by 5 */
            if (v < 60) snprintf(out, cap, "about %lld minutes", v);
            else if (v % 60 == 0) snprintf(out, cap, "about %lld %s", v / 60,
                                           unit(v / 60, "hour", "hours"));
            else snprintf(out, cap, "about %lld %s %lld minutes", v / 60,
                          unit(v / 60, "hour", "hours"), v % 60);
            return;
        }
        if (s < 90 * 60) {
            v = (long long)((s + 150) / 300) * 5;           /* nearest 5 min */
            if (v < 5) v = 5;
            snprintf(out, cap, "about %lld minutes", v);
        } else if (s < 48 * 3600) {
            v = (long long)((s + 1800) / 3600);
            snprintf(out, cap, "about %lld hours", v);
        } else {
            v = (long long)((s + 43200) / 86400);
            snprintf(out, cap, "about %lld days", v);
        }
        return;
    }
    if (s < 60) {
        snprintf(out, cap, "%lld %s", (long long)s, unit((long long)s, "second", "seconds"));
    } else if (s < 3600) {
        v = (long long)(s / 60);
        snprintf(out, cap, "%lld %s", v, unit(v, "minute", "minutes"));
    } else if (s < 6 * 3600) {
        long long h = (long long)(s / 3600), m = (long long)((s % 3600) / 60);

        if (m == 0) snprintf(out, cap, "%lld %s", h, unit(h, "hour", "hours"));
        else snprintf(out, cap, "%lld %s %lld %s", h, unit(h, "hour", "hours"), m,
                      unit(m, "minute", "minutes"));
    } else if (s < 48 * 3600) {
        v = (long long)(s / 3600);
        snprintf(out, cap, "%lld hours", v);
    } else {
        v = (long long)(s / 86400);
        snprintf(out, cap, "%lld days", v);
    }
}

/* A time that is promised as a MINIMUM or as sure to be left (new storage
 * rule): never rounded up. Up to two days as nsv_duration_text's
 * NSV_ROUND_DOWN; beyond that whole days rounded down ("about 12 days"), where
 * "about 305 hours 15 minutes" would be unreadable (a quiet chain: one epoch is
 * about 13 hours). The old rule keeps nsv_duration_text as it was. */
static void earliest_text(int64_t s, char *out, size_t cap)
{
    if (s >= 48 * 3600) {
        long long d = (long long)(s / 86400);

        snprintf(out, cap, "about %lld days", d);
        return;
    }
    nsv_duration_text(s, NSV_ROUND_DOWN, out, cap);
}

int64_t nsv_epoch_s(uint32_t block_ms)
{
    return (int64_t)DNAC_EPOCH_LENGTH * (int64_t)block_ms / 1000;
}

int64_t nsv_sure_keep_s(uint32_t block_ms, uint32_t limit)
{
    return nsv_epoch_s(block_ms) * NSV_SURE_KEEP_EPOCHS_X2(limit) / 2;
}

void nsv_closed_cost(int64_t closed_since, int64_t now, uint32_t files,
                     uint32_t block_ms, uint32_t limit, int rule_new,
                     nsv_closed_cost_t *out)
{
    memset(out, 0, sizeof(*out));
    out->closed_for_s = now > closed_since ? now - closed_since : 0;
    out->known = block_ms != 0;
    if (!out->known) return;              /* no time without the chain's pace */
    out->keep_left_s = out->closed_for_s < nsv_sure_keep_s(block_ms, limit)
                           ? nsv_sure_keep_s(block_ms, limit) - out->closed_for_s
                           : 0;
    if (rule_new)                  /* no files from L + 1 to L + 13: see the header */
        out->away_s = NSV_SKIP_EPOCHS * nsv_epoch_s(block_ms);
    else                /* today's: one epoch of grace for every older file */
        out->back_to_pay_s = files == 0 ? 0 :
            (NSV_FILES_MOVE_EPOCHS(limit) + NSV_SKIP_EPOCHS + (int64_t)files) *
            nsv_epoch_s(block_ms);
}

int nsv_recheck_wait_s(const nsv_facts_t *f)
{
    int64_t w;

    if (!f->check_have || !f->check_too_soon) return 0;
    w = f->check_done_unix + NSV_RECHECK_S - f->now;
    if (w < 0) return 0;
    return w > NSV_RECHECK_S ? NSV_RECHECK_S : (int)w;
}

int nsv_node_should_start(const nsv_start_gate_t *g)
{
    return g->set_up && (g->registered || g->signed_) && !g->quitting &&
           !g->session_ending && !g->start_failed && !g->job_running &&
           !g->pending && !g->run_exists;
}

int nsv_ended_is_failure(int quitting, int session_stopped)
{
    return !quitting && !session_stopped;
}

nsv_link_during_t nsv_link_during_consent(const char *old_owner_hex,
                                          const char *old_chain_hex,
                                          const char *new_owner_hex,
                                          const char *new_chain_hex)
{
    if (old_owner_hex == NULL || old_chain_hex == NULL || new_owner_hex == NULL ||
        new_chain_hex == NULL || old_owner_hex[0] == '\0')
        return NSV_LINK_BUSY;
    return strcmp(old_owner_hex, new_owner_hex) == 0 &&
           strcmp(old_chain_hex, new_chain_hex) == 0 ? NSV_LINK_NEW_TOKEN
                                                     : NSV_LINK_BUSY;
}

void nsv_memory_after_init(int key_created, nsv_memory_t *m)
{
    if (key_created) memset(m, 0, sizeof(*m));
}

void nsv_facts_init(nsv_facts_t *f)
{
    memset(f, 0, sizeof(*f));
    snprintf(f->drive, sizeof(f->drive), "C");
}

/* ── the words of the result codes ───────────────────────────────────── */

static const nsv_words_t k_rc[NLCMD_RC_COUNT] = {
    [NLCMD_OK] = { "Done.", "Nothing is wrong.", "Nothing more to do." },
    [NLCMD_ALREADY_SET_UP] = {
        "This computer was set up before.",
        "Your key and your files are as they were.", "You can go on." },
    [NLCMD_REACHABLE] = {
        "Your port is open.",
        "Other computers can fetch files from yours.",
        "You can connect your wallet now." },
    [NLCMD_NOT_REACHABLE] = {
        "Nobody can reach this computer yet.",
        "Other computers cannot fetch files from yours, so it could not earn "
        "anything.",
        "Open your router's page and forward the port as shown, then check "
        "again." },
    [NLCMD_NOT_ENOUGH_ANSWERS] = {
        "The check could not tell.",
        "Too few Nodus nodes answered. This says nothing about your port.",
        "Wait a minute and check again. If it keeps happening, check your "
        "internet connection." },
    [NLCMD_STOPPED] = {
        "Stopped.", "Nothing was changed by stopping.",
        "Start it again when you like." },
    [NLCMD_E_ARGS] = {
        "Something inside the program went wrong.", "Nothing was done.",
        "Close the program and start it again." },
    [NLCMD_E_DIR] = {
        "The folder “Nodus Storage” could not be made or "
        "used.",
        "The node needs a folder to keep its key and its files.",
        "Check that you may write in your user folder, then try again." },
    [NLCMD_E_IN_USE] = {
        "Another copy of Nodus Storage is using this folder.",
        "Only one program can use the folder at a time.",
        "Close the other copy, then try again." },
    [NLCMD_E_NOT_SET_UP] = {
        "This computer has no node key yet.",
        "The node needs its own key before it can be checked or started.",
        "Press “Set up this computer”." },
    [NLCMD_E_KEY_INCOMPLETE] = {
        "The folder “identity” does not hold one whole key.",
        "The program did not touch it: replacing a key would lose the node it "
        "belongs to.",
        "If you have a copy of the folder “identity” on a "
        "USB stick, put it back. If this computer was never registered, move "
        "the folder away yourself and set up again." },
    [NLCMD_E_KEY_WRITE] = {
        "The new key could not be written.",
        "No key was made; nothing was changed.",
        "Check the free space on the drive, then try again." },
    [NLCMD_E_OTHER_CHAIN] = {
        "This folder belongs to another Nodus network.",
        "Using it here could mix up the data of two networks. Nothing was "
        "changed.",
        "Do not delete the folder: it may hold a node key. Use the program of "
        "the other network, or ask for help." },
    [NLCMD_E_NEWER_FOLDER] = {
        "This folder was written by a newer Nodus Storage.",
        "This version cannot read it safely. Nothing was changed.",
        "Install the newest Nodus Storage." },
    [NLCMD_E_DISK] = {
        "The disk is full or cannot be written.",
        "The node cannot keep its files.",
        "Free some space on the drive, then try again." },
    [NLCMD_E_NETWORK] = {
        "Could not connect to the Nodus network.",
        "Without it the program cannot know what is true on the network.",
        "Check your internet connection and try again." },
    [NLCMD_E_LIGHT] = {
        "The program could not get a safe starting point.",
        "The Nodus nodes did not agree, or the data in the folder cannot be "
        "read. Nothing is running.",
        "Try again in a few minutes. If it keeps happening, ask for help." },
    [NLCMD_E_UPDATE] = {
        "The Nodus network has changed.",
        "This version of the program cannot be used with it any more. Nothing "
        "was signed.",
        "Install the newest Nodus Storage." },
    [NLCMD_E_ATTACK_LOCK] = {
        "The program found a conflict between Nodus nodes and locked itself.",
        "It serves and deletes nothing until someone has looked at it.",
        "Close the program and ask for help." },
    [NLCMD_E_CODE] = {
        "That is not a request from Nodus Connect.", "Nothing was signed.",
        "In Nodus Connect press “Connect to this computer” "
        "again, or copy the whole line of the request." },
    [NLCMD_E_CODE_WITNESS] = {
        "That request is for a validator, not for a storage node.",
        "A storage computer cannot answer it. Nothing was signed.",
        "In Nodus Connect choose “Become a storage node” "
        "and use that request." },
    [NLCMD_E_CODE_CHAIN] = {
        "That request belongs to another Nodus network.",
        "Signing it would register this computer on the wrong network. "
        "Nothing was signed.",
        "Make sure Nodus Connect and this program use the same network." },
    [NLCMD_E_EXPIRED] = {
        "That request has run out.",
        "The chain would no longer accept it. Nothing was signed.",
        "In Nodus Connect press “Connect to this computer” "
        "again." },
    [NLCMD_E_TOO_FAR] = {
        "That request is valid for too long.",
        "The chain accepts only requests that end soon. Nothing was signed.",
        "Ask Nodus Connect for a new request." },
    [NLCMD_E_ALREADY_REGISTERED] = {
        "This computer is already registered as a storage node.",
        "Nothing was signed; a second registration is not needed.",
        "Nothing to do: the node starts by itself." },
    [NLCMD_E_REG_UNKNOWN] = {
        "It could not be found out whether this computer is already "
        "registered.",
        "Nothing was signed, so that nobody is registered twice.",
        "Try again in a few minutes." },
    [NLCMD_E_PLAN_OLD] = {
        "The check is too old to sign on.",
        "The port may have closed since. Nothing was signed.",
        "Press “Connect to this computer” in Nodus Connect "
        "again." },
    [NLCMD_E_KEY_CHANGED] = {
        "The key of this node is not the one that was checked.",
        "Somebody changed the key while the answer was being made. Nothing was "
        "signed.",
        "Ask Nodus Connect again and look at the wallet shown." },
    [NLCMD_E_SIGN] = {
        "Signing failed.", "Nothing was signed.",
        "Try again. If it keeps failing, restore the folder "
        "“identity” from your copy." },
    [NLCMD_E_WRITE_OUT] = {
        "The answer could not be saved.",
        "The signature was made but not kept.", "Try again." },
    [NLCMD_E_START] = {
        "The storage node could not be started.",
        "Nothing is running. Most often another program already uses port 4004 "
        "on this computer.",
        "Close the other program (or a second copy of this one) and try "
        "again." },
    [NLCMD_E_NOT_RUNNING] = {
        "The storage node is not running.",
        "What is shown is the last thing it wrote.",
        "Start the program again." },
    [NLCMD_E_NO_STATUS] = {
        "The storage node has not been started on this computer.",
        "There is nothing to show yet.",
        "Finish the steps in this window." },
};

const nsv_words_t *nsv_rc_words(nlcmd_rc_t rc)
{
    static const nsv_words_t none = { "Something went wrong.",
                                      "Nothing was done.", "Try again." };

    if ((unsigned)rc >= NLCMD_RC_COUNT || k_rc[rc].happened == NULL) return &none;
    return &k_rc[rc];
}

/* ── the words of the states of a running node ───────────────────────── */

void nsv_state_words(const nlcmd_state_t *s, nsv_state_words_t *w)
{
    memset(w, 0, sizeof(*w));
    w->screen = NSV_SCREEN_EVERYDAY;
    w->next = "";
    if (s == NULL || !s->valid) {
        w->severity = 1;
        w->title = "Starting";
        w->sub = "The program is starting. Nothing to do.";
        return;
    }
    if (s->locked || s->state == NLS_ST_LOCKED) {
        w->severity = 2; w->screen = NSV_SCREEN_TROUBLE;
        w->title = "Your node has locked itself";
        w->sub = "It found a conflict between Nodus nodes and serves nothing "
                 "until someone has looked at it. Nothing is paid meanwhile.";
        w->next = "Close the program and ask for help. Send the text from "
                  "Details (Copy for support).";
    } else if (s->update_required || s->state == NLS_ST_UPDATE_REQUIRED) {
        w->severity = 2; w->screen = NSV_SCREEN_TROUBLE;
        w->title = "This version of Nodus Storage is too old";
        w->sub = "The Nodus network has changed. Your node does nothing and "
                 "earns nothing until you install the newest version.";
        w->next = "Install the newest Nodus Storage.";
    } else if (s->trust_expired || s->state == NLS_ST_TRUST_EXPIRED) {
        w->severity = 1;
        w->title = "Getting a new starting point";
        w->sub = "The computer was off for a long time. It is getting a new "
                 "starting point from the network and serves nothing until it "
                 "has one. Nothing to do.";
    } else if (s->disk_trouble || s->state == NLS_ST_DISK) {
        w->severity = 2; w->screen = NSV_SCREEN_TROUBLE; w->disk = 1;
        w->title = "The disk is full";
        w->sub = "Files that are complete go on working. New files cannot be "
                 "stored, and a node is not paid for a file it was given and "
                 "does not hold.";
        w->next = "Free some space on the drive.";
    } else if (s->state == NLS_ST_OTHER_CHAIN) {
        w->severity = 2; w->screen = NSV_SCREEN_TROUBLE;
        w->title = "This folder belongs to another Nodus network";
        w->sub = "Nothing runs. The folder holds a node key.";
        w->next = "Do not delete the folder. Ask for help.";
    } else if (s->state == NLS_ST_NEWER_DIRECTORY) {
        w->severity = 2; w->screen = NSV_SCREEN_TROUBLE;
        w->title = "This folder was written by a newer version";
        w->sub = "This version cannot read it safely, so nothing runs.";
        w->next = "Install the newest Nodus Storage.";
    } else if (s->state == NLS_ST_EPOCH_DIFFERS ||
               s->state == NLS_ST_ROLE_REFUSED) {
        w->severity = 2; w->screen = NSV_SCREEN_TROUBLE;
        w->title = "The network works differently now";
        w->sub = "The program stopped so that it cannot do harm. Your node "
                 "earns nothing until it is updated.";
        w->next = "Install the newest Nodus Storage.";
    } else if (s->no_network) {
        w->severity = 1; w->screen = NSV_SCREEN_TROUBLE;
        w->title = "No connection to the Nodus network";
        w->sub = "Your node cannot be checked or paid while the internet is "
                 "missing.";
        w->next = "Check your internet connection. The program keeps trying "
                  "and goes on by itself.";
    } else if (s->state == NLS_ST_RELEASED_PREV) {
        /* the two released states come BEFORE the test of the port: a node that
         * has left is not paid anyway, and a closed port costs it nothing */
        w->severity = 1; w->screen = NSV_SCREEN_TROUBLE;
        w->title = "Your node has left the network";
        w->sub = "It serves the files it still has for one more period, then stops. "
                 "You may remove the folder afterwards.";
    } else if (s->state == NLS_ST_RELEASED_OUT) {
        w->severity = 1; w->screen = NSV_SCREEN_TROUBLE;
        w->title = "Your node has left the network";
        w->sub = "The node does nothing now. You may remove the folder.";
        w->next = "To register this computer again, press “Connect your "
                  "wallet again”.";
    } else if (s->port == 2) {
        w->severity = 2; w->screen = NSV_SCREEN_TROUBLE; w->port_closed = 1;
        w->title = "You are not being paid: your port is closed";
        w->sub = "Other computers cannot reach yours.";
        w->next = "Open the port on your router again.";
    } else if (s->skipped || s->state == NLS_ST_SKIPPED) {
        w->severity = 2; w->screen = NSV_SCREEN_TROUBLE;
        w->title = "Your node is skipped for now";
        w->sub = "It failed the network's checks several times in a row, so "
                 "it gets no files and no pay for now. The usual reason is a "
                 "closed port or a computer that was off. Your files stay.";
        /* the storage-offline rule (setting 28): the node is placed again by
         * itself once the network has seen it again (plan 4.1); the hours come
         * from the closed-port screen */
        w->next = nlcmd_rule_new_of(s)
            ? "Keep the port open and the computer on; it gets its place back "
              "by itself."
            : "Keep the port open and the computer on, and wait.";
    } else {
        switch ((nls_state_t)s->state) {
        case NLS_ST_STARTING:
            w->severity = 1; w->title = "Starting";
            w->sub = "The program is starting. Nothing to do."; break;
        case NLS_ST_NO_PROOF:
        case NLS_ST_STATUS_UNKNOWN:
            w->severity = 1; w->title = "Waiting for the Nodus network";
            w->sub = "It waits for a verified answer from the network. "
                     "Nothing to do; it tries again by itself."; break;
        case NLS_ST_NOT_REGISTERED:
            w->severity = 1; w->screen = NSV_SCREEN_WALLET;
            w->title = "This computer is not registered yet";
            w->sub = "Connect your wallet in Nodus Connect to register it.";
            break;
        case NLS_ST_WAITING:
            w->severity = 1; w->title = "Waiting for your files";
            if (s->block_ms != 0) {      /* the length of a period, measured */
                char per[64];

                nsv_duration_text(nsv_epoch_s(s->block_ms), 1, per, sizeof(per));
                snprintf(w->sub_buf, sizeof(w->sub_buf), "Your node is "
                         "registered. It is given its files at the next period, "
                         "in %s. Nothing to do.", per);
                w->sub = w->sub_buf;
            } else {
                w->sub = "Your node is registered. It is given its files at "
                         "the next period. Nothing to do.";
            }
            break;
        case NLS_ST_EXITING:
            w->severity = 1; w->screen = NSV_SCREEN_TROUBLE;
            w->title = "Your node is leaving the network";
            w->sub = "It serves what it holds until it is released. Nothing "
                     "to do."; break;
        case NLS_ST_ACTIVE:
        default:
            w->severity = 0; w->title = "Working";
            w->sub = "There is nothing you need to do."; break;
        }
    }
}

/* ── notes about a link ──────────────────────────────────────────────── */

static void link_note(const nsv_facts_t *f, nsv_view_t *v, int link_live)
{
    /* a request that is being answered is not dropped, however old its link is */
    int age_note = f->link_have && !link_live && !f->consent_busy;
    int reg_note = f->registered && link_live;       /* nothing to sign here */

    if ((f->link_note != 0 && f->now - f->link_note_unix <= NSV_NOTE_SHOW_S) ||
        age_note || reg_note) {
        int n = reg_note ? NSV_NOTE_REGISTERED : age_note ? NSV_NOTE_OLD : f->link_note;

        if (n == NSV_NOTE_REGISTERED)
            SETF(v->note, "This computer is already registered as a storage "
                 "node. Nothing was signed.");
        else if (n == NSV_NOTE_BUSY)
            SETF(v->note, "A different request came while the first one was "
                 "being answered. It was not used. Finish the first one; to use "
                 "the other, press “Connect to this computer” in its Nodus "
                 "Connect again.");
        else if (n == NSV_NOTE_OLD)
            SETF(v->note, "The request from your wallet was too old and was "
                 "dropped. Press “Connect to this computer” "
                 "in Nodus Connect again.");
        else if (n == NSL_E_VERSION)
            SETF(v->note, "A request from your wallet needs a newer Nodus "
                 "Storage. Install the newest version.");
        else
            SETF(v->note, "A link that was opened was not a valid request from "
                 "Nodus Connect. Nothing was done. In Nodus Connect press "
                 "“Connect to this computer” again.");
        v->note_bad = n != NSV_NOTE_REGISTERED && n != NSV_NOTE_BUSY;
    } else if (link_live && v->screen != NSV_SCREEN_WALLET) {
        SETF(v->note, "Your wallet is waiting. It goes on after these steps.");
    }
}

/* ── the trail of three steps ────────────────────────────────────────── */

static void trail(nsv_view_t *v, int now_step)
{
    static const char *const k_now[3]  = { "Save your key", "Open the port", "Register" };
    static const char *const k_done[3] = { "Key saved", "Port open", "Registered" };

    v->n_trail = 3;
    for (int i = 0; i < 3; i++) {
        SETF(v->trail[i].label, "%s", i < now_step ? k_done[i] : k_now[i]);
        v->trail[i].state = i < now_step ? NSV_STEP_DONE
                          : i == now_step ? NSV_STEP_NOW : NSV_STEP_TODO;
    }
}

/* ── screen 1 ────────────────────────────────────────────────────────── */

static void welcome_view(const nsv_facts_t *f, nsv_view_t *v)
{
    char val[56];
    unsigned gb = (unsigned)(f->free_bytes >> 30);
    int enough = f->free_known && gb >= NSV_NEED_FREE_GB;

    v->screen = NSV_SCREEN_WELCOME;
    SETF(v->title, "Keep a part of the Nodus chain on this computer and get "
         "paid for it");
    SETF(v->sub, "Before you start, check that you have these four things.");
    add_need(v, NSV_BOND_TEXT, "The bond. You get it back when you stop.", 0);
    SETF(val, "%u GB free", NSV_NEED_FREE_GB);
    /* the line under the number says how fast the files grow (storage-offline
     * plan section 6: one new file per 24 epochs, 0.5 to 0.8 GB a day) */
    if (!f->free_known) {
        char t[240];

        SETF(t, "The free space on drive %s could not be read. %s", f->drive,
             NSV_GROWTH_TEXT);
        add_need(v, val, t, 2);
    } else if (enough) {
        char t[240];

        SETF(t, "You have %u GB on drive %s. %s", gb, f->drive, NSV_GROWTH_TEXT);
        add_need(v, val, t, 0);
    } else {
        char t[240];

        SETF(t, "You have only %u GB on drive %s. The files will not fit. %s",
             gb, f->drive, NSV_GROWTH_TEXT);
        add_need(v, val, t, 2);
    }
    add_need(v, "Your router", "You must be able to change its settings once.", 0);
    add_need(v, "Computer on", "You are paid only while it runs.", 0);
    if (f->init_failed) {
        const nsv_words_t *w = nsv_rc_words(f->init_rc);

        SETF(v->note, "%s %s %s", w->happened, w->meaning, w->next);
        v->note_bad = 1;
    }
    if (f->init_busy) {
        v->busy = 1;
        button(v, NSV_ACT_SET_UP, "Setting up\xe2\x80\xa6", 0, 1);
    } else {
        button(v, NSV_ACT_SET_UP, "Set up this computer", 1, 1);
    }
    tray(v, NSV_TRAY_YELLOW, "Not set up yet");
}

/* ── screen 2 ────────────────────────────────────────────────────────── */

static void key_view(const nsv_facts_t *f, nsv_view_t *v)
{
    v->screen = NSV_SCREEN_KEY;
    trail(v, 0);
    SETF(v->title, "Copy this folder to a USB stick");
    para(v, "It holds the key of your node. If this computer breaks and you "
            "have no copy, this node cannot be started again.");
    SETF(v->path, "%s", f->identity_dir);
    SETF(v->tick, "I have a copy in another place");
    v->tick_on = f->key_confirmed;
    button(v, NSV_ACT_OPEN_KEY_FOLDER, "Open the folder", 1, 0);
    button(v, NSV_ACT_CONTINUE_KEY, "Continue", f->key_confirmed, 1);
    tray(v, NSV_TRAY_YELLOW, "Set-up is not finished: save your key");
}

/* ── screen 3 ────────────────────────────────────────────────────────── */

static void port_table(const nsv_facts_t *f, nsv_view_t *v)
{
    v->rows_as_table = 1;
    v->rows_after_paras = v->n_paras;       /* the explanation of what to do
                                             * comes first, then the values   */
    add_row(v, "Protocol", "TCP", 0);
    add_row(v, "Outside port", "4004", 0);
    add_row(v, "Inside port", "4004", 0);
    add_row(v, "Address of this computer",
            f->own_ip[0] ? f->own_ip : "not found: see your computer's network settings", 0);
}

static void port_view(const nsv_facts_t *f, nsv_view_t *v)
{
    int wait = nsv_recheck_wait_s(f);
    int have_gw = f->gateway[0] != '\0';
    const char *check_label = f->check_have ? "Check again" : "Check the port";

    v->screen = NSV_SCREEN_PORT;
    if (!f->registered) trail(v, 1);
    if (!f->registered) {
        tray(v, NSV_TRAY_YELLOW, "Set-up is not finished: open the port");
    } else if (f->run_valid && !f->check_busy && !f->check_stopping) {
        /* the node's own colour and words; the screen is only the help */
        nsv_state_words_t sw;

        nsv_state_words(&f->run, &sw);
        tray(v, sw.port_closed ? NSV_TRAY_RED : sw.severity == 0 ? NSV_TRAY_GREEN
                   : sw.severity == 1 ? NSV_TRAY_YELLOW : NSV_TRAY_RED,
             sw.port_closed ? "Port closed: not being paid" : sw.title);
    } else if (!f->check_busy && !f->check_stopping && f->check_have &&
               f->check_rc == NLCMD_NOT_REACHABLE) {
        tray(v, NSV_TRAY_RED, "Port closed: not being paid");
    } else {
        tray(v, NSV_TRAY_YELLOW, "Checking the port");
    }

    if (f->check_stopping) {
        v->busy = 1;
        lamp(v, NSV_LAMP_WAIT, GLYPH_DOTS);
        SETF(v->title, "Stopping your node for a moment");
        SETF(v->sub, "The check needs the program to be idle. Your files stay.");
        button(v, NSV_ACT_CHECK, "Checking\xe2\x80\xa6", 0, 1);
        return;
    }
    if (f->check_busy) {
        v->busy = 1;
        lamp(v, NSV_LAMP_WAIT, GLYPH_DOTS);
        SETF(v->title, "Checking your port");
        SETF(v->sub, "Nodus nodes are trying to connect to this computer. This "
             "takes up to 3 minutes.");
        button(v, NSV_ACT_CHECK, "Checking\xe2\x80\xa6", 0, 1);
        return;
    }
    if (f->registered)           /* a way back without a check */
        button(v, NSV_ACT_PORT_BACK, "Back", 1, 0);
    if (!f->check_have) {
        SETF(v->title, "Open the port on your router");
        SETF(v->sub, "Other computers must be able to connect to this one.");
        para(v, "Open your router's page, find “Port forwarding” "
                "and enter exactly this:");
        port_table(f, v);
        if (!have_gw)
            para(v, "Your router's address could not be found. It is often "
                    "printed on the router.");
        button(v, NSV_ACT_OPEN_ROUTER, "Open my router's page", have_gw, 0);
        button(v, NSV_ACT_CHECK, check_label, 1, 1);
        return;
    }
    switch (f->check_rc) {
    case NLCMD_REACHABLE:
        lamp(v, NSV_LAMP_OK, GLYPH_OK);
        SETF(v->title, "Your port is open");
        SETF(v->sub, "Other computers can reach this one.");
        break;
    case NLCMD_NOT_REACHABLE:
        lamp(v, NSV_LAMP_BAD, GLYPH_BANG);
        SETF(v->title, "Nobody can reach this computer yet");
        if (f->check_n_no_conn > 0)
            SETF(v->sub, "%u Nodus nodes tried and could not connect.",
                 f->check_n_no_conn);
        else
            SETF(v->sub, "The Nodus nodes tried and could not connect.");
        if (f->check_n_other_id > 0)
            para(v, "Something else answers at your address: your router sends "
                    "port 4004 to another computer. Make the forward point to "
                    "this computer.");
        para(v, "Open your router's page, find “Port forwarding” "
                "and enter exactly this:");
        port_table(f, v);
        if (f->check_closed_n >= 2) {
            char seen[96] = "";

            if (f->check_address[0])
                SETF(seen, " (%s)", f->check_address);
            para(v, "Still closed after you entered these values? This program "
                    "cannot tell two causes apart. The Windows firewall may be "
                    "blocking it: allow “Nodus Storage” for "
                    "incoming connections. Or your internet provider may share "
                    "one address among many customers, and then the port cannot "
                    "be forwarded. To see which: in your router's page look at "
                    "the address of the internet connection. If it differs from "
                    "the address the Nodus nodes saw%s, the provider shares "
                    "it.", seen);
        }
        button(v, NSV_ACT_OPEN_ROUTER, "Open my router's page", have_gw, 0);
        break;
    case NLCMD_NOT_ENOUGH_ANSWERS:
        lamp(v, NSV_LAMP_WAIT, "?");
        SETF(v->title, "The check could not tell");
        if (f->check_too_soon)
            SETF(v->sub, "The Nodus nodes answer a new visitor only once a "
                 "minute. This says nothing about your port.");
        else
            SETF(v->sub, "Too few Nodus nodes answered. This says nothing about "
                 "your port.");
        if (wait > 0)
            para(v, "Press “Check again” in %d %s.", wait,
                 unit(wait, "second", "seconds"));
        else
            para(v, "Check again. If it keeps happening, check your internet "
                    "connection.");
        break;
    default: {
        const nsv_words_t *w = nsv_rc_words(f->check_rc);

        lamp(v, NSV_LAMP_BAD, GLYPH_BANG);
        SETF(v->title, "%s", w->happened);
        SETF(v->sub, "%s", w->meaning);
        para(v, "%s", w->next);
        break;
    }
    }
    if (f->check_rc != NLCMD_NOT_REACHABLE && f->check_rc != NLCMD_REACHABLE)
        button(v, NSV_ACT_OPEN_ROUTER, "Open my router's page", have_gw, 0);
    if (wait > 0) {
        char lab[56];

        SETF(lab, "Check again (%d)", wait);
        button(v, NSV_ACT_CHECK, lab, 0, 1);
    } else {
        button(v, NSV_ACT_CHECK, "Check again", 1, 1);
    }
}

/* ── screen 4 ────────────────────────────────────────────────────────── */

static int retryable(nlcmd_rc_t rc)
{
    switch (rc) {
    case NLCMD_E_NETWORK: case NLCMD_E_REG_UNKNOWN: case NLCMD_NOT_ENOUGH_ANSWERS:
    case NLCMD_E_PLAN_OLD: case NLCMD_E_SIGN: case NLCMD_E_KEY_CHANGED:
    case NLCMD_E_LIGHT: case NLCMD_STOPPED: case NLCMD_E_WRITE_OUT:
    case NLCMD_E_IN_USE:
        return 1;
    default:
        return 0;
    }
}

static void wallet_view(const nsv_facts_t *f, nsv_view_t *v, int link_live)
{
    char fp[40];

    v->screen = NSV_SCREEN_WALLET;
    trail(v, 2);
    tray(v, NSV_TRAY_YELLOW, "Set-up is not finished: connect your wallet");
    if (f->consent_busy) {
        v->busy = 1;
        lamp(v, NSV_LAMP_WAIT, GLYPH_DOTS);
        SETF(v->title, "Checking and signing");
        SETF(v->sub, "The program makes sure that your port is open and that "
             "nobody is registered twice. This can take up to 5 minutes. Do "
             "not close this window.");
        return;
    }
    if (f->consent_failed) {
        const nsv_words_t *w = nsv_rc_words(f->consent_rc);

        lamp(v, NSV_LAMP_BAD, GLYPH_BANG);
        SETF(v->title, "%s", w->happened);
        SETF(v->sub, "%s", w->meaning);
        para(v, "%s", w->next);
        if (retryable(f->consent_rc) && link_live) {
            button(v, NSV_ACT_DISMISS, "Cancel", 1, 0);
            button(v, NSV_ACT_WALLET_YES, "Try again", 1, 1);
        } else {
            button(v, NSV_ACT_DISMISS, "OK", 1, 1);
        }
        return;
    }
    if (f->consent_signed) {
        lamp(v, NSV_LAMP_WAIT, GLYPH_DOTS);
        SETF(v->title, "Go back to Nodus Connect");
        if (f->consent_page && f->page_served)
            SETF(v->sub, "The answer was sent to your wallet. Finish there: "
                 "review it and confirm the bond of %s. This window waits; the "
                 "node goes on by itself when your wallet has registered it.",
                 NSV_BOND_TEXT);
        else
            SETF(v->sub, "Press “Copy the text”, paste it in "
                 "Nodus Connect and finish there: review it and confirm the "
                 "bond of %s. This window waits; the node goes on by itself "
                 "when your wallet has registered it.", NSV_BOND_TEXT);
        SETF(v->consent_hint, "If Nodus Connect did not continue by itself, "
             "copy the text and paste it there.");
        if (f->run_failed) {
            const nsv_words_t *w = nsv_rc_words(f->run_rc);

            para(v, "%s %s %s", w->happened, w->meaning, w->next);
            v->note_bad = 1;
            button(v, NSV_ACT_RETRY_START, "Try again", 1, 1);
        }
        button(v, NSV_ACT_COPY_CONSENT, "Copy the text", 1, f->run_failed ? 0 : 1);
        return;
    }
    if (f->paste_open) {
        SETF(v->title, "Paste the code from Nodus Connect");
        para(v, "In Nodus Connect, “My node is on another "
                "computer” shows a line that starts with "
                "nodus-consent-v1. Copy it and paste it here.");
        v->edit = 1;
        button(v, NSV_ACT_PASTE_BACK, "Back", 1, 0);
        button(v, NSV_ACT_PASTE_SUBMIT, "Continue", 1, 1);
        return;
    }
    if (link_live) {
        nsv_short_fp(f->link_owner_hex, fp, sizeof(fp));
        SETF(v->title, "Is this your wallet?");
        v->sub_below_rows = 1;
        add_row(v, "Wallet", fp, 0);
        add_row(v, "It pays the bond", NSV_BOND_TEXT, 0);
        add_row(v, "It receives", "all rewards of this node", 0);
        SETF(v->sub, "Compare it with the address shown in Nodus Connect.");
        button(v, NSV_ACT_WALLET_NO, "No, this is not mine", 1, 0);
        button(v, NSV_ACT_WALLET_YES, "Yes, this is my wallet", 1, 1);
        v->want_attention = 1;
        return;
    }
    if (f->signed_before) {      /* signed in an earlier run, not registered yet */
        lamp(v, NSV_LAMP_WAIT, GLYPH_DOTS);
        SETF(v->title, "Finish in Nodus Connect");
        SETF(v->sub, "This computer waits until your wallet has registered it. "
             "If you did not confirm there yet, press “Connect to this "
             "computer” in Nodus Connect again.");
        if (f->run_failed) {
            const nsv_words_t *w = nsv_rc_words(f->run_rc);

            para(v, "%s %s %s", w->happened, w->meaning, w->next);
            button(v, NSV_ACT_RETRY_START, "Try again", 1, 1);
        }
        button(v, NSV_ACT_PASTE_OPEN, "Paste the code from Nodus Connect", 1,
               f->run_failed ? 0 : 1);
        return;
    }
    SETF(v->title, "Now connect your wallet");
    para(v, "In Nodus Connect open “Become a storage node” and "
            "press “Connect to this computer”. This window "
            "goes on by itself.");
    para(v, "Is your wallet on a phone or on another computer? Press the button "
            "below.");
    button(v, NSV_ACT_PASTE_OPEN, "Paste the code from Nodus Connect", 1, 0);
}

/* ── screens 5 and 6 ─────────────────────────────────────────────────── */

static void clock_text(int64_t unix_s, int32_t tz, char *out, size_t cap)
{
    int64_t local = unix_s + tz;
    int64_t sod = local % 86400;

    if (sod < 0) sod += 86400;
    snprintf(out, cap, "%02d:%02d", (int)(sod / 3600), (int)((sod % 3600) / 60));
}

/* When the chain passes the end of the grace, counted from the time in the last
 * verified block (which may be minutes old), or from now when that is not known
 * or this computer's clock is behind it. */
static int64_t grace_end_unix(const nlcmd_state_t *s, int64_t now)
{
    int64_t at = s->last_block_unix > 0 && s->last_block_unix < now
                     ? s->last_block_unix : now;
    int64_t blocks = (int64_t)(s->grace_until - s->last_block);  /* < 0: over */

    return at + blocks * (int64_t)s->block_ms / 1000;
}

/* The "Last block" row: with one proof per epoch the last VERIFIED block can be
 * an epoch old, so the newest block the node has heard of is shown when it is
 * newer. 0 = nothing to show. */
static int last_block_of(const nlcmd_state_t *s, uint64_t *n, int64_t *unix_s)
{
    if (s->newest_block > s->last_block) {
        *n = s->newest_block;
        *unix_s = s->newest_block_unix;
        return 1;
    }
    *n = s->last_block;
    *unix_s = s->last_block_unix;
    return s->last_block != 0;
}

/* The chain says the node is in grace: its own verified row carries grace_until
 * (a block height) and the last verified block has not reached it. A fact about
 * blocks only: it needs no time. */
static int in_grace_now(const nlcmd_state_t *s)
{
    return s->grace_until != 0 && s->last_block != 0 &&
           s->grace_until > s->last_block;
}

/* "about 2 days": how long until pay starts, ONLY while the chain itself says
 * that the node is in grace and the chain's pace is known. 0 = say nothing about
 * pay (no grace, grace over, or not known). */
static int grace_wait_text(const nlcmd_state_t *s, int64_t now, int approx,
                           char *out, size_t cap)
{
    if (!in_grace_now(s) || s->block_ms == 0) return 0;
    nsv_duration_text(grace_end_unix(s, now) - now, approx, out, cap);
    return 1;
}

static void node_view(const nsv_facts_t *f, nsv_view_t *v)
{
    nsv_state_words_t w;
    const nlcmd_state_t *s = &f->run;
    char head[120];

    if (f->run_failed) {
        const nsv_words_t *rw = nsv_rc_words(f->run_rc);

        v->screen = NSV_SCREEN_TROUBLE;
        lamp(v, NSV_LAMP_BAD, GLYPH_BANG);
        SETF(v->title, "%s", rw->happened);
        SETF(v->sub, "%s", rw->meaning);
        para(v, "%s", rw->next);
        /* this screen has the Details button, so only here the way to the text
         * for support is named */
        if (f->run_rc == NLCMD_E_LIGHT || f->run_rc == NLCMD_E_ATTACK_LOCK)
            para(v, "To ask for help, press “Details”, then “Copy for support”, "
                    "and send that text.");
        button(v, NSV_ACT_DETAILS, "Details", 1, 0);
        button(v, NSV_ACT_RETRY_START, "Try again", 1, 1);
        tray(v, NSV_TRAY_RED, "The node is not running");
        return;
    }
    nsv_state_words(f->run_valid ? s : NULL, &w);
    v->screen = w.screen == NSV_SCREEN_WALLET ? NSV_SCREEN_EVERYDAY : w.screen;
    SETF(head, "%s", w.title);

    if (f->run_valid && w.port_closed) {
        nsv_closed_cost_t c;
        char since[16], ago[64], wait_t[64], keep[64], grace[64], tail[300];
        /* falls to 0 when the files have moved: then the last number counts */
        uint32_t files = s->files_assigned != 0 ? s->files_assigned : s->files_last;
        /* the node's own time (it survives a new run and a restart); 0 cannot
         * come from a node that reports a closed port: "now" then */
        int64_t cs = s->closed_since_unix > 0 ? s->closed_since_unix : f->now;

        /* a failed check counts only from the end of the grace on (plan 5.8;
         * the chain leaves fail_streak alone before), so the time that is sure
         * starts there when the port closed earlier - less the epochs that had
         * failed in a row before the grace: the chain goes on counting there */
        int64_t from = cs;
        /* in grace is a fact about blocks; its time needs the chain's pace */
        int     in_grace = in_grace_now(s);
        int     grace_t = grace_wait_text(s, f->now, NSV_ROUND_DOWN, grace,
                                          sizeof(grace));
        char    period[64];
        /* the storage rule in effect at the node's boundary: the limit of
         * chain setting 28 and whether the new rule is on (a row of 3 is the
         * new rule too); the old rule keeps today's sentences */
        const uint32_t limit = nlcmd_limit_of(s);
        const int      rule_new = nlcmd_rule_new_of(s);

        /* grace_fails is the counter the chain has when the grace ends (old
         * rule: from before it; new rule: a counter of 0 stays 0 in grace, a
         * counter above 0 goes on - nlcmd_grace_fails), so the run that is
         * counted began that many epochs before the end of the grace */
        if (!in_grace && s->grace_until != 0 && s->last_block >= s->grace_until &&
            s->block_ms != 0) {
            int64_t end = grace_end_unix(s, f->now);
            if (end > from)
                from = end - (int64_t)s->grace_fails * nsv_epoch_s(s->block_ms);
        }
        nsv_closed_cost(from, f->now, files, s->block_ms, limit, rule_new, &c);
        clock_text(cs, f->tz_offset_s, since, sizeof(since));
        nsv_duration_text(f->now - cs, 0, ago, sizeof(ago));
        /* new rule: the time without files, rounded down: said as "can take ...
         * or more" (a node that answers for its old files in the epoch they
         * move, or the one before, has its place back after 1 or 2 epochs) */
        if (rule_new)
            earliest_text(c.away_s, wait_t, sizeof(wait_t));
        else
            nsv_duration_text(c.back_to_pay_s, 1, wait_t, sizeof(wait_t));
        nsv_duration_text(nsv_epoch_s(s->block_ms), 1, period, sizeof(period));
        lamp(v, NSV_LAMP_BAD, GLYPH_BANG);
        SETF(v->title, "%s", w.title);
        SETF(v->sub, "Closed since %s, %s ago.", since, ago);
        if (s->state == NLS_ST_EXITING) {
            SETF(tail, "Your node is leaving the network. Nothing is paid while "
                 "the port is closed.");
        } else if (s->state == NLS_ST_WAITING) {
            if (c.known)
                SETF(tail, "Your node has no files yet; it is given them at the "
                     "next period (%s). Open the port before that: nothing is "
                     "paid while it is closed.", period);
            else
                SETF(tail, "Your node has no files yet; it is given them at the "
                     "next period. Open the port before that: nothing is "
                     "paid while it is closed.");
        } else if (s->skipped || s->state == NLS_ST_SKIPPED) {
            if (rule_new && c.known) {     /* 12 epochs at most once it is open */
                nsv_duration_text(c.away_s, 1, wait_t, sizeof(wait_t));
                SETF(tail, "Your files went to other nodes. Open the port as soon "
                     "as you can: then your node gets its place back within %s.",
                     wait_t);
            } else if (!rule_new && files != 0 && c.known)
                SETF(tail, "Your files went to other nodes. Open the port as soon "
                     "as you can: then you wait up to %s for the next pay.",
                     wait_t);
            else
                SETF(tail, "Your files went to other nodes. Open the port as soon "
                     "as you can: pay starts again only after a waiting time.");
        } else if (files == 0) {
            SETF(tail, "Open the port as soon as you can: nothing is paid while "
                 "it is closed.");
        } else if (rule_new && in_grace) {
            /* the new rule asks a node in grace like any other: nothing is paid
             * while the port is closed. Whether the chain counts these epochs
             * depends on its counter (0 stays 0 in grace, above 0 goes on), and
             * the row here may not hold the epoch before the grace yet, so the
             * sentence says only what is true in both cases */
            SETF(tail, "Open the port as soon as you can: nothing is paid while "
                 "it is closed, and your files go to other nodes if it stays "
                 "closed.");
        } else if (!rule_new && in_grace && grace_t) {
            SETF(tail, "The waiting time before the first pay for your files ends "
                 "in %s. Open the port before that, or you are not paid and your "
                 "files go to other nodes later.", grace);
        } else if (in_grace) {
            SETF(tail, "The waiting time before the first pay for your files is "
                 "not over yet. Open the port before it ends, or you are not paid "
                 "and your files go to other nodes later.");
        } else if (!c.known) {
            SETF(tail, "Open the port again as soon as you can, or your files go "
                 "to other nodes and pay starts again only after a waiting time.");
        } else if (c.keep_left_s > 0) {
            if (rule_new)
                earliest_text(c.keep_left_s, keep, sizeof(keep));
            else
                nsv_duration_text(c.keep_left_s, NSV_ROUND_DOWN, keep, sizeof(keep));
            if (rule_new)
                SETF(tail, "Open the port again within %s, or your files go to "
                     "other nodes and it can take %s or more until you are "
                     "paid again.", keep, wait_t);
            else
                SETF(tail, "Open the port again within %s, or your files go to "
                     "other nodes and you wait %s for the next pay.", keep, wait_t);
        } else if (rule_new) {
            SETF(tail, "Your files are probably being given to other nodes. "
                 "Open the port as soon as you can. When they are gone, it can "
                 "take %s or more until you are paid again.", wait_t);
        } else {
            SETF(tail, "Your files are probably being given to other nodes. "
                 "Open the port as soon as you can: then you wait %s for the "
                 "next pay.", wait_t);
        }
        para(v, "This happens most often when the router was restarted or "
                "changed. %s", tail);
        button(v, NSV_ACT_CHECK, "Check again", 1, 0);
        button(v, NSV_ACT_PORT_HELP, "Show me how to open it", 1, 1);
        tray(v, NSV_TRAY_RED, "Port closed: not being paid");
        return;
    }

    if (!f->run_valid || f->run_busy) {
        lamp(v, NSV_LAMP_WAIT, GLYPH_DOTS);
        SETF(v->title, "%s", w.title);
        SETF(v->sub, "%s", w.sub);
        button(v, NSV_ACT_DETAILS, "Details", 1, 0);
        tray(v, NSV_TRAY_YELLOW, "Starting");
        return;
    }

    if (s->state == NLS_ST_ACTIVE && w.severity == 0 && s->files_assigned > 0 &&
        s->files_held < s->files_assigned) {
        char first[64];

        lamp(v, NSV_LAMP_WAIT, GLYPH_DOWN);
        SETF(v->title, "Getting your files");
        SETF(v->sub, "%u of %u files are here. Leave the computer on.",
             (unsigned)s->files_held, (unsigned)s->files_assigned);
        v->meter = (int)((uint64_t)s->files_held * 100u / s->files_assigned);
        if (nlcmd_rule_new_of(s))      /* a node in grace is asked and paid */
            para(v, "Pay starts when your files are here. You may switch the "
                    "computer off; it goes on where it stopped.");
        else if (grace_wait_text(s, f->now, 1, first, sizeof(first)))
            para(v, "Pay starts in %s.", first);
        button(v, NSV_ACT_DETAILS, "Details", 1, 0);
        SETF(head, "Getting files, %u of %u", (unsigned)s->files_held,
             (unsigned)s->files_assigned);
        tray(v, NSV_TRAY_YELLOW, head);
        return;
    }

    lamp(v, w.severity == 0 ? NSV_LAMP_OK : w.severity == 1 ? NSV_LAMP_WAIT
                                                          : NSV_LAMP_BAD,
         w.severity == 0 ? GLYPH_OK : w.severity == 1 ? GLYPH_DOTS : GLYPH_BANG);
    SETF(v->title, "%s", w.title);
    SETF(v->sub, "%s", w.sub);
    if (w.next[0]) para(v, "%s", w.next);
    if (w.disk && f->free_known) {
        char val[160];

        SETF(val, "%u GB free on drive %s", (unsigned)(f->free_bytes >> 30), f->drive);
        add_row(v, "Free space", val, 2);
    }
    if (w.severity == 0) {
        char val[160], num[32], age[64];
        uint64_t lb = 0;
        int64_t  lb_unix = 0;

        if (s->files_assigned > 0) {
            SETF(val, "%u of %u", (unsigned)s->files_held, (unsigned)s->files_assigned);
            add_row(v, "Files", val, 0);
        }
        /* under the new rule a node whose files are all here is asked and paid
         * for a correct answer at once: no waiting time is named */
        if (!nlcmd_rule_new_of(s) &&
            grace_wait_text(s, f->now, 1, age, sizeof(age))) {
            SETF(val, "starts in %s", age);
            add_row(v, "Pay", val, 0);
        }
        if (s->port == 1) {
            nsv_duration_text(f->now - s->port_since_unix, 0, age, sizeof(age));
            SETF(val, "open, for %s", age);
            add_row(v, "Port 4004", val, 1);
        } else {
            add_row(v, "Port 4004", "not checked yet", 0);
        }
        if (last_block_of(s, &lb, &lb_unix)) {
            nsv_group_number(lb, num, sizeof(num));
            nsv_duration_text(f->now - lb_unix, 0, age, sizeof(age));
            SETF(val, "%s, %s ago", num, age);
            add_row(v, "Last block", val, 0);
        }
        if (f->free_known) {
            unsigned freegb = (unsigned)(f->free_bytes >> 30);

            if (f->used_known && (f->used_bytes >> 30) > 0)
                SETF(val, "%u GB used, %u GB free",
                     (unsigned)(f->used_bytes >> 30), freegb);
            else if (f->used_known)
                SETF(val, "less than 1 GB used, %u GB free", freegb);
            else
                SETF(val, "%u GB free", freegb);
            add_row(v, "Disk", val, 0);
        }
    }
    button(v, NSV_ACT_DETAILS, "Details", 1, 0);
    if (s->state == NLS_ST_RELEASED_OUT)       /* the way back: register again */
        button(v, NSV_ACT_RECONNECT, "Connect your wallet again", 1, 1);
    if (s->files_assigned > 0 && w.severity == 0)
        SETF(head, "%s, %u of %u files", w.title, (unsigned)s->files_held,
             (unsigned)s->files_assigned);
    tray(v, w.severity == 0 ? NSV_TRAY_GREEN
          : w.severity == 1 ? NSV_TRAY_YELLOW : NSV_TRAY_RED, head);
}

/* ── details ─────────────────────────────────────────────────────────── */

int nsv_details(const nsv_facts_t *f, nsv_row_t rows[NSV_ROWS])
{
    nsv_state_words_t w;
    char val[200], num[32], age[64];
    int  n = 0;
    const nlcmd_state_t *s = &f->run;
    uint64_t lb = 0;
    int64_t  lb_unix = 0;

    memset(rows, 0, sizeof(nsv_row_t) * NSV_ROWS);
#define DROW(l, ...) do { SETF(rows[n].label, "%s", l); \
                          SETF(rows[n].value, __VA_ARGS__); n++; } while (0)
    nsv_state_words(f->run_valid ? s : NULL, &w);
    DROW("State", "%s", f->run_valid ? w.title : "not running");
    DROW("Address", "%s", f->run_valid && s->address[0] ? s->address
                                                        : "not known yet");
    if (f->run_valid && last_block_of(s, &lb, &lb_unix)) {
        nsv_group_number(lb, num, sizeof(num));
        nsv_duration_text(f->now - lb_unix, 0, age, sizeof(age));
        SETF(val, "%s, %s ago", num, age);
    } else {
        SETF(val, "not known yet");
    }
    DROW("Last block", "%s", val);
    if (f->run_valid && s->files_assigned > 0)
        DROW("Files", "%u of %u", (unsigned)s->files_held, (unsigned)s->files_assigned);
    else
        DROW("Files", "none assigned yet");
    DROW("Folder", "%s", f->data_dir);
    DROW("Version", "%s", f->version);
#undef DROW
    return n;
}

size_t nsv_support_text(const nsv_facts_t *f, char *out, size_t cap)
{
    nsv_row_t rows[NSV_ROWS];
    int       n = nsv_details(f, rows);
    size_t    o = 0;
    int       r;

    if (cap == 0) return 0;
    out[0] = '\0';
    r = snprintf(out, cap, "Nodus Storage support text\n");
    if (r > 0) o = (size_t)r < cap ? (size_t)r : cap - 1;
    for (int i = 0; i < n; i++) {
        if (strcmp(rows[i].label, "Folder") == 0) continue;   /* a user name  */
        r = snprintf(out + o, cap - o, "%s: %s\n", rows[i].label, rows[i].value);
        if (r > 0) o += (size_t)r < cap - o ? (size_t)r : cap - o - 1;
    }
    if (f->run_valid) {
        r = snprintf(out + o, cap - o, "Port 4004: %s\nSkipped: %s\nDisk trouble: %s\n"
                     "No network: %s\n",
                     f->run.port == 1 ? "open" : f->run.port == 2 ? "closed" : "not known",
                     f->run.skipped ? "yes" : "no", f->run.disk_trouble ? "yes" : "no",
                     f->run.no_network ? "yes" : "no");
        if (r > 0) o += (size_t)r < cap - o ? (size_t)r : cap - o - 1;
    }
    return o;
}

static void details_view(const nsv_facts_t *f, nsv_view_t *v)
{
    nsv_tray_t t = v->tray;
    char       head[120], tip[160];

    SETF(head, "%s", v->tray_head);
    SETF(tip, "%s", v->tray_tip);
    memset(v, 0, sizeof(*v));
    v->meter = -1;
    v->rows_after_paras = -1;
    v->screen = NSV_SCREEN_DETAILS;
    SETF(v->title, "Details");
    v->n_rows = nsv_details(f, v->rows);
    button(v, NSV_ACT_COPY_SUPPORT, "Copy for support", 1, 0);
    button(v, NSV_ACT_DETAILS_CLOSE, "Close", 1, 1);
    v->tray = t;
    SETF(v->tray_head, "%s", head);
    SETF(v->tray_tip, "%s", tip);
}

/* ── the choice ──────────────────────────────────────────────────────── */

/* "Stop and exit" was chosen: the node is being stopped (up to 12 s). There is
 * no fact about the node that is true now except this one; no button. */
static void quitting_view(nsv_view_t *v)
{
    v->screen = NSV_SCREEN_TROUBLE;
    v->busy = 1;
    lamp(v, NSV_LAMP_WAIT, GLYPH_DOTS);
    SETF(v->title, "Stopping your node");
    SETF(v->sub, "This takes a few seconds.");
    tray(v, NSV_TRAY_YELLOW, "Stopping your node");
}

/* A node that has left the network (RELEASED_OUT) is not registered any more
 * (nlcmd_registered_of): the screen "has left" with its way back stays until the
 * user starts registering again or a wallet's request comes. */
static int released_screen(const nsv_facts_t *f, int link_live)
{
    return !f->registered && f->run_valid && f->run.state == NLS_ST_RELEASED_OUT &&
           !f->wallet_again && !link_live && !f->link_have && !f->paste_open &&
           !f->consent_busy && !f->consent_signed && !f->consent_failed &&
           !f->signed_before;
}

void nsv_compute(const nsv_facts_t *f, nsv_view_t *v)
{
    int link_live;

    memset(v, 0, sizeof(*v));
    v->meter = -1;
    v->rows_after_paras = -1;
    link_live = f->link_have && f->now - f->link_unix <= NSV_LINK_MAX_AGE_S;

    if (f->quitting) { quitting_view(v); return; }
    if (!f->set_up) {
        welcome_view(f, v);
    } else if (released_screen(f, link_live)) {
        node_view(f, v);
    } else if (f->port_help && !(f->run_valid && f->registered &&
                                 (f->run.state == NLS_ST_RELEASED_PREV ||
                                  f->run.state == NLS_ST_RELEASED_OUT)) &&
               (!f->run_failed || f->check_busy || f->check_stopping)) {
        port_view(f, v);                  /* a failed start wins, a check stays */
    } else if (f->registered) {
        node_view(f, v);
    } else if (f->signed_before && f->run_failed && !f->check_busy &&
               !f->check_stopping && !f->consent_busy) {
        /* a computer that is not registered yet and whose node did not start:
         * "Try again" must be on the screen it lands on, whatever the port step
         * or a question says. The plain waiting screen and the signed text have
         * their own "Try again" (wallet_view); the port step, a question of the
         * wallet, the box for the code and a refusal give way to the failure
         * screen, and come back (their facts stay) after "Try again". */
        if (f->consent_signed || (!link_live && !f->paste_open && !f->consent_failed))
            wallet_view(f, v, link_live);
        else
            node_view(f, v);
    } else if (f->signed_before && (f->port_ok || !f->check_have)) {
        wallet_view(f, v, link_live);     /* step 3; the port step only when a
                                           * check since then found it closed */
    } else if (!f->key_passed && !f->signed_before) {   /* signed: the key step is behind */
        key_view(f, v);
    } else if (!f->port_ok) {
        port_view(f, v);
    } else {
        wallet_view(f, v, link_live);
    }
    link_note(f, v, link_live);
    if (f->details_open && f->set_up) details_view(f, v);
}

/* ── the dialogs and the tray menu ───────────────────────────────────── */

const nsv_dialog_words_t *nsv_dialog_words(void)
{
    static const nsv_dialog_words_t w = {
        "Stop Nodus Storage?",
        "Nothing is paid while the program is off. Your files stay on this "
        "computer, but your node fails the network's checks until you start "
        "the program again. Stopping is not leaving: to leave the network for "
        "good, use Nodus Connect first.",
        "Stop and exit", "Keep running",
        "Nodus Storage is still running",
        "It keeps working in the background. Click the icon next to the clock "
        "to open it or to stop it.",
        "Open Nodus Storage", "Start with Windows", "Stop and exit\xe2\x80\xa6",
        "Stopping your node. This takes a few seconds.",
        "Nodus Storage is already running. Its window was brought to the front."
    };

    return &w;
}
