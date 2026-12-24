/**
 * @file test_storage_view.c
 * @brief What the Nodus Storage window shows (tools/nodus_storage_view.c):
 *        facts in, one screen out. Drawings: tasks/ls/gui/nodus-storage-window.html;
 *        closed-port hours: nodus/docs/STORAGE_NODE.md "What a closed port
 *        costs", plan docs/plans/approved/2026-12-23-light-storage-node.md 5.8.
 *
 * WHAT IT PROVES
 *   A  every nlcmd_rc_t, shown by each of the four places a result can come
 *      to the user (set-up, the port check, the wallet step, the start of the
 *      node), gives a title, a sentence and at least one enabled way on; and
 *      every nls_state_t, alone and with each flag of nlcmd_state_t that
 *      changes the words (locked, update required, trust expired, disk, no
 *      network, closed port, skipped), gives a screen with a title, a
 *      sentence, at least one enabled button and a tray text.
 *   B  the order of the steps: nothing set up -> welcome; set up -> key; key
 *      confirmed -> port; port open -> wallet; registered -> everyday;
 *      "show me how to open it" -> port again. "Continue" on the key screen is
 *      disabled until the box is ticked and enabled after.
 *   C  the hours of the closed-port screen at several closing times (0 s, 35
 *      minutes, 3 hours, exactly 4 epochs, 5 hours) and several numbers of
 *      assigned files: nsv_closed_cost values equal 4 epochs of 3384 s and
 *      (4 + 12 + files) epochs, and the screen says "about 3 hours" /
 *      "about 3 days" for 35 minutes and 54 files (as the drawing), and that
 *      the files are already moving after 4 epochs.
 *   D  no text of any screen, of any result code, of any state, of the dialogs
 *      and the tray contains a back quote, "--", "nodus-light", "nodus-cli",
 *      "clear-attack" or a log file name.
 *   E  helpers: grouped numbers ("1 436 118"), the short fingerprint (four
 *      characters, an ellipsis, four: "2f0d" + U+2026 + "a91c"; the form of the
 *      wallet side), durations exact and approximate, the wait before "Check
 *      again" after "asked too soon" (also that the button is disabled and
 *      shows the seconds), a link that is older than 15 minutes (a note, not
 *      a question), a refused link (a note), the text for support (no key, no
 *      folder, no user name), the free-space words (enough / not enough /
 *      unknown).
 *
 * COMPILE FLAGS / ENVIRONMENT: none. No file, no clock (the time is a number
 *   in the facts), no thread, no socket, nothing left behind.
 *
 * HOW IT CAN PASS FALSELY: it judges the words and the choice of screen, not
 *   how the window draws them (that is looked at under Wine with
 *   `nodus-storage.exe --self-test-screens`, by eye). "Non-empty" does not say
 *   that a sentence is good; the sentences were read against the drawings. The
 *   hours are computed from the rule of STORAGE_NODE.md, not measured.
 *
 * HOW IT CAN BREAK: a reworded text that happens to contain one of the banned
 *   strings; a new nls_state_t or nlcmd_rc_t (the loops end at the last one the
 *   header names, so a new one must be added to them).
 *
 * Linux: ctest test_storage_view. Windows: a static .exe (no ctest entry), run
 *   natively or under Wine. Exit 0 = all checks passed.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "nodus_storage_view.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0, g_failed = 0;

#define CHECK(cond, msg) do { \
    g_checks++; \
    if (!(cond)) { \
        g_failed++; \
        fprintf(stderr, "CHECK failed at %s:%d: %s [%s]\n", __FILE__, __LINE__, \
                (msg), g_ctx); \
    } \
} while (0)

static char g_ctx[96] = "";

#define NOW 1767000000LL
#define OWNER "2f0d00000000000000000000000000000000000000000000000000000000a91c" \
              "2f0d00000000000000000000000000000000000000000000000000000000a91c"

static const char *const k_banned[] = {
    "`", "--", "nodus-light", "nodus-cli", "clear-attack", ".log", ".exe", "nlcmd"
};

static int g_banned_hits = 0;

static void scan(const char *s)
{
    for (size_t i = 0; i < sizeof(k_banned) / sizeof(k_banned[0]); i++) {
        if (strstr(s, k_banned[i]) != NULL) {
            g_banned_hits++;
            fprintf(stderr, "banned text \"%s\" in: %s [%s]\n", k_banned[i], s, g_ctx);
        }
    }
}

static void scan_view(const nsv_view_t *v)
{
    scan(v->title); scan(v->sub); scan(v->tick); scan(v->note);
    scan(v->consent_hint); scan(v->tray_tip); scan(v->tray_head);
    for (int i = 0; i < v->n_paras; i++) scan(v->paras[i]);
    for (int i = 0; i < v->n_need; i++) { scan(v->need[i].label); scan(v->need[i].value); }
    for (int i = 0; i < v->n_rows; i++) { scan(v->rows[i].label); scan(v->rows[i].value); }
    for (int i = 0; i < v->n_buttons; i++) scan(v->buttons[i].label);
    for (int i = 0; i < v->n_trail; i++) scan(v->trail[i].label);
}

static int has_enabled_button(const nsv_view_t *v)
{
    for (int i = 0; i < v->n_buttons; i++)
        if (v->buttons[i].enabled) return 1;
    return 0;
}

static int has_button(const nsv_view_t *v, nsv_act_t a, int enabled)
{
    for (int i = 0; i < v->n_buttons; i++)
        if (v->buttons[i].act == a && v->buttons[i].enabled == enabled) return 1;
    return 0;
}

/* all the text of a view in one place, for "says ..." checks */
static void all_text(const nsv_view_t *v, char *out, size_t cap)
{
    size_t o = 0;

    out[0] = '\0';
#define ADD(s) do { int r_ = snprintf(out + o, cap - o, "%s\n", (s)); \
                    if (r_ > 0 && (size_t)r_ < cap - o) o += (size_t)r_; } while (0)
    ADD(v->title); ADD(v->sub); ADD(v->note);
    for (int i = 0; i < v->n_paras; i++) ADD(v->paras[i]);
    for (int i = 0; i < v->n_rows; i++) { ADD(v->rows[i].label); ADD(v->rows[i].value); }
    for (int i = 0; i < v->n_buttons; i++) ADD(v->buttons[i].label);
#undef ADD
}

/* a node that is set up, saved, registered, running */
static void node_facts(nsv_facts_t *f)
{
    nsv_facts_init(f);
    f->now = NOW;
    f->set_up = 1;
    f->key_confirmed = 1;
    f->key_passed = 1;
    f->registered = 1;
    f->run_valid = 1;
    f->free_known = 1;
    f->free_bytes = 368ull << 30;
    f->used_known = 1;
    f->used_bytes = 44ull << 30;
    snprintf(f->data_dir, sizeof(f->data_dir), "C:\\Users\\Ayse\\Nodus Storage");
    snprintf(f->identity_dir, sizeof(f->identity_dir),
             "C:\\Users\\Ayse\\Nodus Storage\\identity");
    snprintf(f->version, sizeof(f->version), "0.27.1");
    f->run.valid = 1;
    f->run.state = NLS_ST_ACTIVE;
    f->run.port = 1;
    f->run.port_since_unix = NOW - 3600;
    f->run.files_held = f->run.files_assigned = 54;
    f->run.last_block = 1436118;
    f->run.last_block_unix = NOW - 40;
}

/* ── A. every code, every state ──────────────────────────────────────── */

static void t_all_codes(void)
{
    for (int rc = 0; rc < NLCMD_RC_COUNT; rc++) {
        const nsv_words_t *w = nsv_rc_words((nlcmd_rc_t)rc);
        nsv_facts_t f;
        nsv_view_t  v;

        snprintf(g_ctx, sizeof(g_ctx), "rc %d", rc);
        CHECK(w != NULL && w->happened && w->happened[0] && w->meaning &&
              w->meaning[0] && w->next && w->next[0], "the three words of a code");
        scan(w->happened); scan(w->meaning); scan(w->next);

        /* set-up failed */
        nsv_facts_init(&f);
        f.now = NOW;
        f.init_failed = 1;
        f.init_rc = (nlcmd_rc_t)rc;
        nsv_compute(&f, &v);
        CHECK(v.screen == NSV_SCREEN_WELCOME && v.note[0] && v.title[0] &&
              has_enabled_button(&v), "set-up failure: a note and a way on");
        scan_view(&v);

        /* the port check ends with the code */
        node_facts(&f);
        f.registered = 0;
        f.check_have = 1;
        f.check_rc = (nlcmd_rc_t)rc;
        nsv_compute(&f, &v);
        CHECK(v.screen == NSV_SCREEN_PORT && v.title[0] && v.sub[0] &&
              has_enabled_button(&v), "port check result: words and a way on");
        scan_view(&v);

        /* the wallet step fails with the code */
        node_facts(&f);
        f.registered = 0;
        f.port_ok = 1;
        f.consent_failed = 1;
        f.consent_rc = (nlcmd_rc_t)rc;
        f.link_have = 1;
        f.link_unix = NOW - 10;
        snprintf(f.link_owner_hex, sizeof(f.link_owner_hex), "%s", OWNER);
        nsv_compute(&f, &v);
        CHECK(v.screen == NSV_SCREEN_WALLET && v.title[0] && v.sub[0] &&
              has_enabled_button(&v), "wallet failure: words and a way on");
        scan_view(&v);

        /* the node cannot be started */
        node_facts(&f);
        f.run_failed = 1;
        f.run_rc = (nlcmd_rc_t)rc;
        nsv_compute(&f, &v);
        CHECK(v.screen == NSV_SCREEN_TROUBLE && v.title[0] && v.sub[0] &&
              has_enabled_button(&v) && v.tray == NSV_TRAY_RED,
              "start failure: words, a way on, a red icon");
        scan_view(&v);
    }
    CHECK(strcmp(nsv_rc_words((nlcmd_rc_t)9999)->happened, "") != 0,
          "an unknown code still has words");
}

static void t_all_states(void)
{
    for (int st = 0; st <= NLS_ST_TRUST_EXPIRED; st++) {
        for (int flag = 0; flag < 9; flag++) {
            nsv_facts_t f;
            nsv_view_t  v;
            nsv_state_words_t w;

            node_facts(&f);
            f.run.state = st;
            switch (flag) {
            case 1: f.run.locked = 1; break;
            case 2: f.run.update_required = 1; break;
            case 3: f.run.trust_expired = 1; break;
            case 4: f.run.disk_trouble = 1; break;
            case 5: f.run.no_network = 1; break;
            case 6: f.run.port = 2; f.run.port_since_unix = NOW - 2100; break;
            case 7: f.run.skipped = 1; break;
            case 8: f.run.port = 0; f.run.files_held = 3; break;
            default: break;
            }
            snprintf(g_ctx, sizeof(g_ctx), "state %d flag %d", st, flag);
            nsv_compute(&f, &v);
            nsv_state_words(&f.run, &w);
            CHECK(v.title[0] && v.sub[0] && has_enabled_button(&v) &&
                  v.tray_tip[0] && v.tray_head[0], "a state: title, sentence, a way on, tray");
            CHECK(v.screen == NSV_SCREEN_EVERYDAY || v.screen == NSV_SCREEN_TROUBLE,
                  "a registered node shows screen 5 or 6");
            CHECK(w.title && w.title[0] && w.sub && w.sub[0] && w.next,
                  "the words of a state");
            CHECK(!(w.severity == 2) || v.tray == NSV_TRAY_RED, "trouble: red icon");
            scan_view(&v);
            scan(w.title); scan(w.sub); scan(w.next);
        }
    }
    snprintf(g_ctx, sizeof(g_ctx), "not yet running");
    {
        nsv_facts_t f;
        nsv_view_t  v;

        node_facts(&f);
        f.run_valid = 0;
        nsv_compute(&f, &v);
        CHECK(v.screen == NSV_SCREEN_EVERYDAY && v.title[0] && has_enabled_button(&v),
              "a node that has not reported yet");
    }
}

/* ── B. the order of the steps ───────────────────────────────────────── */

static void t_order(void)
{
    nsv_facts_t f;
    nsv_view_t  v;

    snprintf(g_ctx, sizeof(g_ctx), "order");
    nsv_facts_init(&f);
    f.now = NOW;
    nsv_compute(&f, &v);
    CHECK(v.screen == NSV_SCREEN_WELCOME && v.n_need == 4, "nothing set up: welcome with four needs");
    CHECK(has_button(&v, NSV_ACT_SET_UP, 1), "set up is possible");
    f.init_busy = 1;
    nsv_compute(&f, &v);
    CHECK(has_button(&v, NSV_ACT_SET_UP, 0) && v.busy, "while it sets up the button is off");

    f.init_busy = 0;
    f.set_up = 1;
    snprintf(f.identity_dir, sizeof(f.identity_dir), "C:\\Users\\Ayse\\Nodus Storage\\identity");
    nsv_compute(&f, &v);
    CHECK(v.screen == NSV_SCREEN_KEY && v.n_trail == 3 &&
          v.trail[0].state == NSV_STEP_NOW && v.trail[1].state == NSV_STEP_TODO,
          "set up: the key screen, step 1 now");
    CHECK(strcmp(v.path, f.identity_dir) == 0, "the folder of the key is shown");
    CHECK(has_button(&v, NSV_ACT_CONTINUE_KEY, 0) && !v.tick_on &&
          has_button(&v, NSV_ACT_OPEN_KEY_FOLDER, 1),
          "Continue is disabled until the box is ticked");
    f.key_confirmed = 1;
    nsv_compute(&f, &v);
    CHECK(v.screen == NSV_SCREEN_KEY && v.tick_on &&
          has_button(&v, NSV_ACT_CONTINUE_KEY, 1),
          "ticked: still the key screen, Continue is enabled");
    f.key_passed = 1;
    nsv_compute(&f, &v);
    CHECK(v.screen == NSV_SCREEN_PORT, "Continue pressed: the port screen");
    CHECK(v.trail[0].state == NSV_STEP_DONE && v.trail[1].state == NSV_STEP_NOW,
          "the port screen marks the key as done");
    {
        nsv_facts_t g = f;

        g.key_confirmed = 0;
        g.key_passed = 0;
        nsv_compute(&g, &v);
        CHECK(v.tick_on == 0 && has_button(&v, NSV_ACT_CONTINUE_KEY, 0), "not ticked");
    }
    f.port_ok = 1;
    nsv_compute(&f, &v);
    CHECK(v.screen == NSV_SCREEN_WALLET && v.trail[1].state == NSV_STEP_DONE &&
          v.trail[2].state == NSV_STEP_NOW, "port open: the wallet screen");
    f.registered = 1;
    f.run_valid = 1;
    f.run.valid = 1;
    f.run.state = NLS_ST_ACTIVE;
    nsv_compute(&f, &v);
    CHECK(v.screen == NSV_SCREEN_EVERYDAY, "registered: the everyday screen");
    f.port_help = 1;
    nsv_compute(&f, &v);
    CHECK(v.screen == NSV_SCREEN_PORT && v.n_trail == 0,
          "show me how to open it: the port screen, without the steps");
    f.port_help = 0;
    f.details_open = 1;
    nsv_compute(&f, &v);
    CHECK(v.screen == NSV_SCREEN_DETAILS && has_button(&v, NSV_ACT_COPY_SUPPORT, 1) &&
          has_button(&v, NSV_ACT_DETAILS_CLOSE, 1), "details");
}

/* ── C. the hours ────────────────────────────────────────────────────── */

static void t_hours(void)
{
    nsv_closed_cost_t c;
    nsv_facts_t       f;
    nsv_view_t        v;
    char              txt[4096];
    const int64_t     E = NSV_EPOCH_S;

    snprintf(g_ctx, sizeof(g_ctx), "hours");
    CHECK(NSV_EPOCH_S == 3384 && NSV_FILES_MOVE_EPOCHS == 4 && NSV_SKIP_EPOCHS == 12,
          "the constants of STORAGE_NODE.md");
    nsv_closed_cost(NOW, NOW, 54, &c);
    CHECK(c.closed_for_s == 0 && c.keep_left_s == 4 * E &&
          c.back_to_pay_s == 70 * E, "closed just now, 54 files: 4 and 70 epochs");
    CHECK(c.back_to_pay_s / 3600 == 65, "70 epochs are about 66 hours (65.8)");
    nsv_closed_cost(NOW - 2100, NOW, 54, &c);
    CHECK(c.closed_for_s == 2100 && c.keep_left_s == 4 * E - 2100, "35 minutes");
    nsv_closed_cost(NOW - 3 * 3600, NOW, 0, &c);
    CHECK(c.keep_left_s == 4 * E - 3 * 3600 && c.back_to_pay_s == 16 * E,
          "3 hours, no files assigned: 16 epochs");
    nsv_closed_cost(NOW - 4 * E, NOW, 10, &c);
    CHECK(c.keep_left_s == 0 && c.back_to_pay_s == 26 * E, "exactly 4 epochs: nothing left");
    nsv_closed_cost(NOW - 5 * 3600, NOW, 10, &c);
    CHECK(c.keep_left_s == 0, "5 hours: nothing left");
    nsv_closed_cost(NOW + 100, NOW, 1, &c);
    CHECK(c.closed_for_s == 0 && c.keep_left_s == 4 * E, "a time in the future is no time");

    node_facts(&f);
    f.run.port = 2;
    f.run.port_since_unix = NOW - 2100;
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(v.screen == NSV_SCREEN_TROUBLE && v.lamp == NSV_LAMP_BAD &&
          strstr(v.title, "You are not being paid: your port is closed") != NULL,
          "screen 6 of the drawing");
    CHECK(strstr(v.sub, "Closed since ") != NULL && strstr(v.sub, "35 minutes ago") != NULL,
          "closed since, and how long");
    CHECK(strstr(txt, "within about 3 hours") != NULL && strstr(txt, "about 3 days") != NULL,
          "about 3 hours to keep the files, about 3 days to the next pay");
    CHECK(has_button(&v, NSV_ACT_CHECK, 1) && has_button(&v, NSV_ACT_PORT_HELP, 1),
          "Check again and Show me how to open it");
    CHECK(v.tray == NSV_TRAY_RED, "red icon");
    f.run.port_since_unix = NOW - 40 * 60;
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(strstr(txt, "40 minutes ago") != NULL, "40 minutes ago");
    f.run.port_since_unix = NOW - 5 * 3600;
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(strstr(txt, "given to other nodes") != NULL && strstr(txt, "within about") == NULL,
          "after 4 epochs the files are already moving");
    CHECK(strstr(v.sub, "5 hours ago") != NULL, "5 hours ago");
    f.run.files_assigned = 1;
    f.run.files_held = 1;
    f.run.port_since_unix = NOW;
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(strstr(txt, "about 16 hours") != NULL, "one file: 17 epochs of 3384 s = 16 hours");
}

/* ── D, E. words and helpers ─────────────────────────────────────────── */

static void t_helpers(void)
{
    char        b[200], txt[4096];
    nsv_facts_t f;
    nsv_view_t  v;
    char        small[8];

    snprintf(g_ctx, sizeof(g_ctx), "helpers");
    nsv_group_number(1436118, b, sizeof(b));
    CHECK(strcmp(b, "1 436 118") == 0, "grouped number");
    nsv_group_number(0, b, sizeof(b));
    CHECK(strcmp(b, "0") == 0, "zero");
    nsv_group_number(999, b, sizeof(b));
    CHECK(strcmp(b, "999") == 0, "three digits");
    nsv_group_number(1000, b, sizeof(b));
    CHECK(strcmp(b, "1 000") == 0, "four digits");
    nsv_group_number(123456789, small, sizeof(small));
    CHECK(strlen(small) < sizeof(small), "a small buffer is not overrun");
    nsv_short_fp(OWNER, b, sizeof(b));
    CHECK(strcmp(b, "2f0d\xe2\x80\xa6" "a91c") == 0, "the short fingerprint");
    nsv_short_fp("abc", b, sizeof(b));
    CHECK(strcmp(b, "abc") == 0, "a short text stays");

    nsv_duration_text(40, 0, b, sizeof(b));        CHECK(strcmp(b, "40 seconds") == 0, "40 s");
    nsv_duration_text(1, 0, b, sizeof(b));         CHECK(strcmp(b, "1 second") == 0, "1 s");
    nsv_duration_text(60, 0, b, sizeof(b));        CHECK(strcmp(b, "1 minute") == 0, "1 min");
    nsv_duration_text(35 * 60, 0, b, sizeof(b));   CHECK(strcmp(b, "35 minutes") == 0, "35 min");
    nsv_duration_text(7800, 0, b, sizeof(b));      CHECK(strcmp(b, "2 hours 10 minutes") == 0, "2 h 10");
    nsv_duration_text(7200, 0, b, sizeof(b));      CHECK(strcmp(b, "2 hours") == 0, "2 h");
    nsv_duration_text(10 * 3600, 0, b, sizeof(b)); CHECK(strcmp(b, "10 hours") == 0, "10 h");
    nsv_duration_text(3 * 86400, 0, b, sizeof(b)); CHECK(strcmp(b, "3 days") == 0, "3 days");
    nsv_duration_text(-5, 0, b, sizeof(b));        CHECK(strcmp(b, "0 seconds") == 0, "negative");
    nsv_duration_text(20, 1, b, sizeof(b));        CHECK(strcmp(b, "less than a minute") == 0, "approx < 1 min");
    nsv_duration_text(2400, 1, b, sizeof(b));      CHECK(strcmp(b, "about 40 minutes") == 0, "approx 40 min");
    nsv_duration_text(11436, 1, b, sizeof(b));     CHECK(strcmp(b, "about 3 hours") == 0, "approx 3 h");
    nsv_duration_text(236880, 1, b, sizeof(b));    CHECK(strcmp(b, "about 3 days") == 0, "approx 3 days");
    nsv_duration_text(50 * 3600, 1, b, sizeof(b)); CHECK(strcmp(b, "about 2 days") == 0, "approx 2 days");

    /* asked too soon */
    node_facts(&f);
    f.registered = 0;
    f.port_ok = 0;
    f.check_have = 1;
    f.check_rc = NLCMD_NOT_ENOUGH_ANSWERS;
    f.check_too_soon = 1;
    f.check_done_unix = NOW - 20;
    CHECK(nsv_recheck_wait_s(&f) == 40, "40 seconds left");
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(v.screen == NSV_SCREEN_PORT && strstr(txt, "in 40 seconds") != NULL &&
          has_button(&v, NSV_ACT_CHECK, 0), "the button waits and says for how long");
    f.check_done_unix = NOW - 61;
    CHECK(nsv_recheck_wait_s(&f) == 0, "after a minute it may be pressed");
    nsv_compute(&f, &v);
    CHECK(has_button(&v, NSV_ACT_CHECK, 1), "enabled again");
    f.check_too_soon = 0;
    f.check_done_unix = NOW;
    CHECK(nsv_recheck_wait_s(&f) == 0, "not asked too soon: no wait");

    /* closed port: the values, the second closed result adds the two causes */
    node_facts(&f);
    f.registered = 0;
    f.check_have = 1;
    f.check_rc = NLCMD_NOT_REACHABLE;
    f.check_n_no_conn = 4;
    f.check_closed_n = 1;
    snprintf(f.own_ip, sizeof(f.own_ip), "192.168.1.34");
    snprintf(f.gateway, sizeof(f.gateway), "192.168.1.1");
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(v.screen == NSV_SCREEN_PORT && v.rows_as_table && v.n_rows == 4 &&
          strstr(txt, "4 Nodus nodes tried and could not connect.") != NULL &&
          strstr(txt, "192.168.1.34") != NULL && strstr(txt, "Outside port") != NULL &&
          strstr(txt, "firewall") == NULL, "the first closed result: the four values only");
    CHECK(has_button(&v, NSV_ACT_OPEN_ROUTER, 1) && has_button(&v, NSV_ACT_CHECK, 1),
          "router page and check again");
    f.check_closed_n = 2;
    snprintf(f.check_address, sizeof(f.check_address), "84.51.2.9:4004");
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(strstr(txt, "firewall") != NULL && strstr(txt, "shares") != NULL &&
          strstr(txt, "84.51.2.9:4004") != NULL, "the second one names the two causes");
    f.check_n_other_id = 1;
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(strstr(txt, "Something else answers") != NULL, "another computer answers");
    f.gateway[0] = '\0';
    nsv_compute(&f, &v);
    CHECK(has_button(&v, NSV_ACT_OPEN_ROUTER, 0), "no router address: the button is off");
    scan_view(&v);

    /* the wallet question */
    node_facts(&f);
    f.registered = 0;
    f.port_ok = 1;
    f.link_have = 1;
    f.link_unix = NOW - 60;
    snprintf(f.link_owner_hex, sizeof(f.link_owner_hex), "%s", OWNER);
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(strcmp(v.title, "Is this your wallet?") == 0 && v.n_rows == 3 &&
          strcmp(v.rows[0].value, "2f0d\xe2\x80\xa6" "a91c") == 0 &&
          strstr(txt, "100 000 NODUS") != NULL &&
          has_button(&v, NSV_ACT_WALLET_YES, 1) && has_button(&v, NSV_ACT_WALLET_NO, 1),
          "Is this your wallet? with the short form of the fingerprint");
    f.link_unix = NOW - 16 * 60;
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(strcmp(v.title, "Is this your wallet?") != 0 && strstr(v.note, "too old") != NULL &&
          v.note_bad, "a link older than 15 minutes is not asked about");
    f.link_have = 0;
    f.link_note = NSL_E_VERSION;
    f.link_note_unix = NOW - 5;
    nsv_compute(&f, &v);
    CHECK(strstr(v.note, "newer Nodus Storage") != NULL, "the link needs an update");
    f.link_note = NSL_E_CODE;
    nsv_compute(&f, &v);
    CHECK(strstr(v.note, "not a valid request") != NULL, "a bad link");
    f.link_note_unix = NOW - 1000;
    nsv_compute(&f, &v);
    CHECK(v.note[0] == '\0', "an old note is gone");
    f.link_note = 0;
    f.paste_open = 1;
    nsv_compute(&f, &v);
    CHECK(v.edit == 1 && has_button(&v, NSV_ACT_PASTE_SUBMIT, 1), "the box for the code");
    f.paste_open = 0;
    f.consent_busy = 1;
    nsv_compute(&f, &v);
    CHECK(v.busy && v.n_buttons == 0, "checking and signing: no button, no way to double-press");
    f.consent_busy = 0;
    f.consent_signed = 1;
    f.consent_page = 1;
    nsv_compute(&f, &v);
    CHECK(has_button(&v, NSV_ACT_COPY_CONSENT, 1) && strstr(v.sub, "100 000 NODUS") != NULL,
          "after the signature: copy and wait");
    scan_view(&v);

    /* a link that comes before the steps are done */
    nsv_facts_init(&f);
    f.now = NOW;
    f.set_up = 1;
    f.link_have = 1;
    f.link_unix = NOW - 5;
    nsv_compute(&f, &v);
    CHECK(strstr(v.note, "Your wallet is waiting") != NULL, "a link kept for later");

    /* the words of the first screen */
    nsv_facts_init(&f);
    f.now = NOW;
    f.free_known = 1;
    f.free_bytes = 412ull << 30;
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(strstr(v.need[1].value, "You have 412 GB on drive C.") != NULL &&
          strcmp(v.need[1].label, "50 GB free") == 0 && v.need[1].tone == 0, "enough space");
    f.free_bytes = 12ull << 30;
    nsv_compute(&f, &v);
    CHECK(strstr(v.need[1].value, "only 12 GB") != NULL && v.need[1].tone == 2, "not enough space");
    f.free_known = 0;
    nsv_compute(&f, &v);
    CHECK(strstr(v.need[1].value, "could not be read") != NULL, "space unknown");

    /* the text for support: no key, no folder, no user name */
    node_facts(&f);
    {
        char sup[2048];
        size_t n = nsv_support_text(&f, sup, sizeof(sup));

        CHECK(n > 0 && n == strlen(sup), "a support text");
        CHECK(strstr(sup, "Ayse") == NULL && strstr(sup, "identity") == NULL &&
              strstr(sup, "Folder") == NULL, "no user name, no key path, no folder");
        CHECK(strstr(sup, "Version: 0.27.1") != NULL && strstr(sup, "Files: 54 of 54") != NULL &&
              strstr(sup, "Last block: 1 436 118, 40 seconds ago") != NULL, "the rows");
        scan(sup);
        CHECK(nsv_support_text(&f, sup, 1) == 0, "a buffer of one byte");
        CHECK(nsv_support_text(&f, sup, 30) < 30, "a short buffer is not overrun");
    }
    {
        nsv_row_t rows[NSV_ROWS];
        int n = nsv_details(&f, rows);

        CHECK(n == 6 && strcmp(rows[0].label, "State") == 0 &&
              strcmp(rows[4].label, "Folder") == 0 && strcmp(rows[5].label, "Version") == 0,
              "the six rows of Details");
    }

    /* the working screen of the drawing */
    node_facts(&f);
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(v.screen == NSV_SCREEN_EVERYDAY && v.lamp == NSV_LAMP_OK &&
          strcmp(v.title, "Working") == 0 && v.tray == NSV_TRAY_GREEN &&
          strstr(txt, "54 of 54") != NULL && strstr(txt, "open, for 1 hour") != NULL &&
          strstr(txt, "1 436 118, 40 seconds ago") != NULL &&
          strstr(txt, "44 GB used, 368 GB free") != NULL, "Working, as drawn");
    f.run.files_held = 31;
    f.run.files_assigned = 54;
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(strcmp(v.title, "Getting your files") == 0 && v.lamp == NSV_LAMP_WAIT &&
          v.meter == 57 && strstr(v.sub, "31 of 54 files are here. Leave the computer on.") != NULL &&
          strstr(txt, "about 2 days") != NULL && v.tray == NSV_TRAY_YELLOW,
          "Getting your files, as drawn");

    /* the dialogs */
    {
        const nsv_dialog_words_t *d = nsv_dialog_words();

        CHECK(d->exit_title[0] && d->exit_text[0] && d->exit_stop[0] && d->exit_keep[0] &&
              d->balloon_title[0] && d->balloon_text[0] && d->menu_open[0] &&
              d->menu_autostart[0] && d->menu_exit[0] && d->busy_exit[0] &&
              d->another_start[0], "every dialog word is there");
        CHECK(strstr(d->exit_text, "Nothing is paid while the program is off") != NULL,
              "the exit dialog says that nothing is paid");
        scan(d->exit_title); scan(d->exit_text); scan(d->exit_stop); scan(d->exit_keep);
        scan(d->balloon_title); scan(d->balloon_text); scan(d->menu_open);
        scan(d->menu_autostart); scan(d->menu_exit); scan(d->busy_exit);
        scan(d->another_start);
    }
}

/* ── F. the rule "the node should be started now", and what hangs on it ─ */

static int gate(int set_up, int registered, int sgn, int quitting, int failed,
                int job, int pending, int run)
{
    nsv_start_gate_t g;

    memset(&g, 0, sizeof(g));
    g.set_up = set_up; g.registered = registered; g.signed_ = sgn;
    g.quitting = quitting; g.start_failed = failed; g.job_running = job;
    g.pending = pending; g.run_exists = run;
    return nsv_node_should_start(&g);
}

static void t_start_rule_and_screens(void)
{
    nsv_facts_t f;
    nsv_view_t  v;
    char        txt[4096];

    snprintf(g_ctx, sizeof(g_ctx), "start rule");
    /* the rule: set up AND (registered OR signed) AND nothing in the way */
    CHECK(gate(1, 1, 0, 0, 0, 0, 0, 0) == 1, "registered: start");
    CHECK(gate(1, 0, 1, 0, 0, 0, 0, 0) == 1, "A1/A4: signed, not registered: start");
    CHECK(gate(1, 1, 1, 0, 0, 0, 0, 0) == 1, "registered and signed: start");
    CHECK(gate(1, 0, 0, 0, 0, 0, 0, 0) == 0, "neither registered nor signed: no start");
    CHECK(gate(0, 1, 1, 0, 0, 0, 0, 0) == 0, "not set up: no start");
    CHECK(gate(1, 1, 1, 1, 0, 0, 0, 0) == 0, "quitting: no start");
    CHECK(gate(1, 1, 1, 0, 1, 0, 0, 0) == 0, "a failed start waits for the user: no start");
    CHECK(gate(1, 1, 1, 0, 0, 1, 0, 0) == 0, "a job runs: no start");
    CHECK(gate(1, 1, 1, 0, 0, 0, 1, 0) == 0, "a check or consent waits: no start");
    CHECK(gate(1, 1, 1, 0, 0, 0, 0, 1) == 0, "a node object exists: no start");
    /* A2: after a cancelled shutdown the node object is gone and nothing is
     * pending: the same facts as a first start give "start" */
    CHECK(gate(1, 1, 0, 0, 0, 0, 0, 0) == 1, "A2: cancelled shutdown, node freed: start again");
    /* A3: ALREADY_REGISTERED sets registered: the rule then says start */
    CHECK(gate(1, 1, 0, 0, 0, 0, 0, 0) == 1, "A3: registered set by the consent job: start");

    /* A1: signed, program closed before the wallet confirmed, next start */
    snprintf(g_ctx, sizeof(g_ctx), "A1 screen");
    nsv_facts_init(&f);
    f.now = NOW;
    f.set_up = f.key_confirmed = f.key_passed = 1;
    f.signed_before = 1;
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(v.screen == NSV_SCREEN_WALLET && strcmp(v.title, "Finish in Nodus Connect") == 0,
          "signed before: step 3, 'Finish in Nodus Connect', not the port step");
    CHECK(strstr(v.sub, "This computer waits until your wallet has registered it.") != NULL &&
          strstr(v.sub, "press ") != NULL && strstr(v.sub, "Connect to this computer") != NULL,
          "the sentence of A1");
    CHECK(has_button(&v, NSV_ACT_PASTE_OPEN, 1) && v.trail[2].state == NSV_STEP_NOW,
          "the button Paste the code, step 3 is the current one");
    scan_view(&v);
    f.key_passed = 0;
    nsv_compute(&f, &v);
    CHECK(v.screen == NSV_SCREEN_WALLET, "also when the remembered Continue is lost");
    f.link_have = 1;
    f.link_unix = NOW - 5;
    snprintf(f.link_owner_hex, sizeof(f.link_owner_hex), "%s", OWNER);
    nsv_compute(&f, &v);
    CHECK(strcmp(v.title, "Is this your wallet?") == 0, "a link works from there as usual");
    f.link_have = 0;
    f.paste_open = 1;
    nsv_compute(&f, &v);
    CHECK(v.edit == 1, "a pasted code works from there as usual");
    f.paste_open = 0;
    f.run_failed = 1;
    f.run_rc = NLCMD_E_START;
    nsv_compute(&f, &v);
    CHECK(v.screen == NSV_SCREEN_WALLET && has_button(&v, NSV_ACT_RETRY_START, 1),
          "signed before, the node did not start: Try again");
    f.run_failed = 0;
    f.check_have = 1;
    f.check_rc = NLCMD_NOT_REACHABLE;
    f.port_ok = 0;
    nsv_compute(&f, &v);
    CHECK(v.screen == NSV_SCREEN_PORT, "a check that found the port closed since: the port step");
    f.port_ok = 1;
    nsv_compute(&f, &v);
    CHECK(v.screen == NSV_SCREEN_WALLET, "the port open again: step 3");

    /* B: "Checking and signing" from the click on, also while the node stops */
    snprintf(g_ctx, sizeof(g_ctx), "B screen");
    node_facts(&f);
    f.registered = 0;
    f.port_ok = 1;
    f.consent_busy = 1;
    f.link_have = 1;
    f.link_unix = NOW - 5;
    nsv_compute(&f, &v);
    CHECK(strcmp(v.title, "Checking and signing") == 0 && v.busy && v.n_buttons == 0,
          "checking and signing, no button");

    /* 9: a registered node on the port screen */
    snprintf(g_ctx, sizeof(g_ctx), "9");
    node_facts(&f);
    f.port_help = 1;
    f.run.port = 2;
    f.run.port_since_unix = NOW - 2100;
    nsv_compute(&f, &v);
    CHECK(v.screen == NSV_SCREEN_PORT && v.tray == NSV_TRAY_RED &&
          strstr(v.tray_head, "Port closed: not being paid") != NULL &&
          strstr(v.tray_head, "Set-up is not finished") == NULL,
          "registered, port help, node reports closed: red, not 'set-up'");
    CHECK(has_button(&v, NSV_ACT_PORT_BACK, 1), "a quiet Back button for a registered node");
    scan_view(&v);
    f.run.port = 1;
    nsv_compute(&f, &v);
    CHECK(v.tray == NSV_TRAY_GREEN, "the node's own colour: green when it works");
    f.run_valid = 0;
    f.check_busy = 1;
    nsv_compute(&f, &v);
    CHECK(v.screen == NSV_SCREEN_PORT && v.tray == NSV_TRAY_YELLOW &&
          strcmp(v.tray_head, "Checking the port") == 0 &&
          !has_button(&v, NSV_ACT_PORT_BACK, 1) && !has_button(&v, NSV_ACT_PORT_BACK, 0),
          "a check runs: yellow, the check screen stays, no Back");
    f.check_busy = 0;
    f.check_have = 1;
    f.check_rc = NLCMD_NOT_REACHABLE;
    nsv_compute(&f, &v);
    CHECK(v.tray == NSV_TRAY_RED && strstr(v.tray_head, "Port closed") != NULL,
          "no node running, the check found it closed: red");
    f.run_failed = 1;
    f.run_rc = NLCMD_E_START;
    nsv_compute(&f, &v);
    CHECK(v.screen == NSV_SCREEN_TROUBLE && has_button(&v, NSV_ACT_RETRY_START, 1) &&
          v.tray == NSV_TRAY_RED, "a failed start wins over the port help screen");
    f.check_busy = 1;
    nsv_compute(&f, &v);
    CHECK(v.screen == NSV_SCREEN_PORT, "while a check runs the check screen stays");
    f.check_busy = 0;
    f.check_stopping = 1;
    nsv_compute(&f, &v);
    CHECK(v.screen == NSV_SCREEN_PORT, "while the node stops for a check the check screen stays");
    f.run_failed = 0;
    f.check_stopping = 0;
    f.registered = 0;
    f.port_help = 0;
    f.port_ok = 0;
    f.key_passed = 1;
    nsv_compute(&f, &v);
    CHECK(v.screen == NSV_SCREEN_PORT && !has_button(&v, NSV_ACT_PORT_BACK, 1) &&
          v.tray == NSV_TRAY_YELLOW, "not registered: no Back, the set-up tray");

    /* 10: a link that comes to a registered node */
    snprintf(g_ctx, sizeof(g_ctx), "10");
    node_facts(&f);
    f.link_have = 1;
    f.link_unix = NOW - 3;
    snprintf(f.link_owner_hex, sizeof(f.link_owner_hex), "%s", OWNER);
    nsv_compute(&f, &v);
    CHECK(strstr(v.note, "already registered") != NULL && strstr(v.note, "Nothing was signed") != NULL &&
          strstr(v.note, "after these steps") == NULL && !v.note_bad,
          "registered: a link gets 'already registered, nothing was signed'");
    f.link_have = 0;
    f.link_note = NSV_NOTE_REGISTERED;
    f.link_note_unix = NOW - 2;
    nsv_compute(&f, &v);
    CHECK(strstr(v.note, "already registered") != NULL, "the note of a dropped link");
    scan_view(&v);
}

int main(void)
{
    t_start_rule_and_screens();
    t_all_codes();
    t_all_states();
    t_order();
    t_hours();
    t_helpers();
    snprintf(g_ctx, sizeof(g_ctx), "banned words");
    CHECK(g_banned_hits == 0, "no text names a command, an option or a log file");
    printf("test_storage_view: %d checks, %d failed\n", g_checks, g_failed);
    return g_failed == 0 ? 0 : 1;
}
