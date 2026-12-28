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
 *      minutes, 2 hours, exactly 2.5 epochs, 5 hours) and several numbers of
 *      assigned files: nsv_closed_cost values equal what is SURE, 2.5 epochs of
 *      3384 s (NSV_SURE_KEEP_S) minus the time closed, and (4 + 12 + files)
 *      epochs back to pay; the screen says "within about 1 hour 45 minutes" /
 *      "about 3 days" for 35 minutes and 54 files, "probably being given to other nodes"
 *      after 2.5 epochs, and takes the time from closed_since_unix (the node's
 *      own time), not from port_since_unix.
 *      The first pay: "Pay starts in about X" only while the node's grace_until
 *      is above the last block (from (grace_until - last block) x 4.7 s), on
 *      the getting-files screen and as a row of the working screen; nothing
 *      about pay when grace_until is 0, equal to the last block or below it.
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
 *   F  the rule "the node should be started now" (nsv_node_should_start: every
 *      condition once, the session that is ending included) and the screens
 *      that hang on it: signed before and not yet registered (A1), "Checking
 *      and signing" (B), a registered node on the port screen (9) and a link
 *      that comes to a registered node (10).
 *   G  the corrections of the second check (each is one fact in, one screen or
 *      one value out): a start that failed for a computer that is signed but
 *      not registered has "Try again" on every screen it can land on (a sweep
 *      over every result of the check, a live or old link, the box, a refusal,
 *      the signed text); a node that left (RELEASED_OUT) is not registered, its
 *      screen offers "Connect your wallet again", a pressed button or a link
 *      goes on to the wallet step as for a new computer, and neither released
 *      state shows the closed-port screen (EXITING does); "Stop and exit" shows
 *      "Stopping your node" / "This takes a few seconds." and not "Starting";
 *      the disk sentence (complete files go on, new ones cannot be stored, free
 *      space shown); no sentence that names "Copy for support" is on a screen
 *      without the Details button (checked on every screen of A, B, C, E, F and
 *      G by scan_view); no "another folder" advice; "sent to your wallet" only
 *      when the page was fetched; the node "goes on by itself" when the wallet
 *      has registered it; the check "takes up to 3 minutes"; the decisions of
 *      nsv_ended_is_failure (quitting, a cancelled shutdown), nsv_link_during_
 *      consent (same wallet and chain: new token; else the note) and
 *      nsv_memory_after_init (a new key forgets the four remembered steps; the
 *      old key keeps them).
 *   H  the third check (in C, B and G): what a closed port means for a node that
 *      lost its files, has none yet or is leaving (no time to save them); the
 *      way back to pay from the last number of files, none when it is not known;
 *      a time to act within rounded down; a node that left while the port step
 *      was open; the link of a request that is being answered is never "too old".
 *      In grace the time until its end is named (rounded down, from the time in
 *      the last verified block); after it the time that is sure starts there, less
 *      the epochs that had failed before the grace (grace_fails).
 *      Breaks: view.c node_view: `files = s->files_assigned` alone; drop the
 *      in_grace branch, the `from = end` or the `- grace_fails` in it;
 *      grace_end_unix from `now` alone; drop the
 *      SKIPPED branch; NSV_ROUND_DOWN -> 1; nsv_compute: drop the released test
 *      of the port_help branch; link_note: drop `!f->consent_busy`.
 *
 *   I  the decision 2026-12-25 (the times follow the chain's own pace, no fixed
 *      "4.7 s a block"): nsv_closed_cost, nsv_epoch_s, nsv_sure_keep_s take the
 *      measured block time; at 4700 ms and 64600 ms the screens say the times
 *      the pace gives, and with no pace known (block_ms 0) every one of those
 *      sentences is said without its time and still says what to do; the "Last
 *      block" row shows the newest block heard of when it is newer than the last
 *      verified one. CHANGED checks: C (NSV_EPOCH_S / NSV_SURE_KEEP_S are
 *      functions of the pace now; the fixtures run at 3384 s an epoch whatever
 *      DNAC_EPOCH_LENGTH is, so they read the same in both builds) and the grace
 *      cases of the closed port (t_hours): they run in BOTH builds, with an
 *      epoch of 3384 s in both (block_ms = 4700 * 720 / E) and block counts that
 *      are whole in both (a grace of 4E blocks, "ended" E / 5 blocks ago); the
 *      expected times are worked out in the test from those seconds and named
 *      by nsv_duration_text, which t_helpers pins word by word.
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
/* The chain's pace the fixtures run at (decision 2026-12-25: the window computes
 * its times from nlcmd_state_t.block_ms, not from a fixed "4.7 s a block"):
 * 3384 s for one epoch whatever DNAC_EPOCH_LENGTH of the build is (4700 ms at
 * E = 720, 225600 ms at E = 15), so every text that hangs on the epoch reads the
 * same in the short-epoch build. */
#define BLOCK_MS ((uint32_t)(3384000u / (uint32_t)DNAC_EPOCH_LENGTH))
/* the OLD storage rule's limit; the new rule's tests pass 24 (the value to be
 * voted, never compiled into the program) next to 3 and the range ends */
#define OLD_L NODUS_STORAGE_RULE_OLD_LIMIT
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

static int g_details_hits = 0;

/* A sentence that names "Copy for support" (the button of Details) must be on
 * a screen that has the Details button, enabled. */
static void scan_details_way(const nsv_view_t *v)
{
    int says = strstr(v->title, "Copy for support") != NULL ||
               strstr(v->sub, "Copy for support") != NULL ||
               strstr(v->note, "Copy for support") != NULL ||
               strstr(v->consent_hint, "Copy for support") != NULL;
    int has = 0;

    for (int i = 0; i < v->n_paras; i++)
        if (strstr(v->paras[i], "Copy for support") != NULL) says = 1;
    for (int i = 0; i < v->n_rows; i++)
        if (strstr(v->rows[i].value, "Copy for support") != NULL) says = 1;
    for (int i = 0; i < v->n_buttons; i++)
        if (v->buttons[i].act == NSV_ACT_DETAILS && v->buttons[i].enabled) has = 1;
    if (says && !has) {
        g_details_hits++;
        fprintf(stderr, "a sentence names \"Copy for support\" on a screen without "
                "the Details button: %s [%s]\n", v->title, g_ctx);
    }
}

static void scan_view(const nsv_view_t *v)
{
    scan_details_way(v);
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
    f->run.block_ms = BLOCK_MS;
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
    const int64_t     E = nsv_epoch_s(BLOCK_MS);
    const int64_t     K = nsv_sure_keep_s(BLOCK_MS, OLD_L);   /* 2.5 epochs: 8460 s */

    snprintf(g_ctx, sizeof(g_ctx), "hours");
    /* CHANGED (decision 2026-12-25): NSV_EPOCH_S / NSV_SURE_KEEP_S were fixed
     * numbers of 4.7 s a block; they are functions of the measured pace now, and
     * nsv_closed_cost takes it. CHANGED (storage-offline rule): and of the limit
     * of the storage rule; the old rule's 3 gives today's numbers */
    CHECK(E == 3384 && NSV_FILES_MOVE_EPOCHS(OLD_L) == 4 && NSV_SKIP_EPOCHS == 12 &&
          NSV_SURE_KEEP_EPOCHS_X2(OLD_L) == 5 && OLD_L == 3,
          "the constants of STORAGE_NODE.md");
    CHECK(K == 8460 && 2 * K == 5 * E, "what is sure after a port closed: 2.5 epochs");
    nsv_closed_cost(NOW, NOW, 54, BLOCK_MS, OLD_L, 0, &c);
    CHECK(c.known && c.closed_for_s == 0 && c.keep_left_s == K &&
          c.back_to_pay_s == 70 * E, "closed just now, 54 files: 2.5 epochs and 70 epochs");
    CHECK(c.back_to_pay_s / 3600 == 65, "70 epochs are about 66 hours (65.8)");
    nsv_closed_cost(NOW - 2100, NOW, 54, BLOCK_MS, OLD_L, 0, &c);
    CHECK(c.closed_for_s == 2100 && c.keep_left_s == K - 2100, "35 minutes");
    nsv_closed_cost(NOW - 3 * 3600, NOW, 0, BLOCK_MS, OLD_L, 0, &c);
    CHECK(c.keep_left_s == 0 && c.back_to_pay_s == 0,
          "3 hours (more than 2.5 epochs): nothing left; no number of files: no time to pay");
    nsv_closed_cost(NOW - (K - 1), NOW, 10, BLOCK_MS, OLD_L, 0, &c);
    CHECK(c.keep_left_s == 1, "one second before 2.5 epochs: one second left");
    nsv_closed_cost(NOW - K, NOW, 10, BLOCK_MS, OLD_L, 0, &c);
    CHECK(c.keep_left_s == 0 && c.back_to_pay_s == 26 * E, "exactly 2.5 epochs: nothing left");
    nsv_closed_cost(NOW - 4 * E, NOW, 10, BLOCK_MS, OLD_L, 0, &c);
    CHECK(c.keep_left_s == 0, "4 epochs: nothing left");
    nsv_closed_cost(NOW - 5 * 3600, NOW, 10, BLOCK_MS, OLD_L, 0, &c);
    CHECK(c.keep_left_s == 0, "5 hours: nothing left");
    nsv_closed_cost(NOW + 100, NOW, 1, BLOCK_MS, OLD_L, 0, &c);
    CHECK(c.closed_for_s == 0 && c.keep_left_s == K, "a time in the future is no time");

    /* the NEW storage rule (limit L = chain setting 28): files move after
     * L + 1 epochs (the shortest time), (2L - 1) / 2 epochs are sure, and a node
     * without its files stays without them for 12 epochs, whatever L and however
     * many files (settlement table: gone at L + 1, back at L + 13). L = 24
     * beside 3 (a row of 3 is the new rule) and the ends of the range 3..72. */
    snprintf(g_ctx, sizeof(g_ctx), "hours, new rule");
    {
        static const uint32_t ls[] = { 3, 4, 24, 72 };

        for (size_t i = 0; i < sizeof(ls) / sizeof(ls[0]); i++) {
            const uint32_t L = ls[i];
            const int64_t  KL = nsv_sure_keep_s(BLOCK_MS, L);

            CHECK(NSV_FILES_MOVE_EPOCHS(L) == (int64_t)L + 1 &&
                  2 * KL == (2 * (int64_t)L - 1) * E,
                  "files move after L + 1 epochs; (2L - 1) / 2 epochs are sure");
            nsv_closed_cost(NOW, NOW, 54, BLOCK_MS, L, 1, &c);
            CHECK(c.known && c.keep_left_s == KL && c.away_s == 12 * E &&
                  c.back_to_pay_s == 0,
                  "closed just now: the sure time, and 12 epochs without files");
            nsv_closed_cost(NOW, NOW, 0, BLOCK_MS, L, 1, &c);
            CHECK(c.away_s == 12 * E,
                  "no number of files: the same time (a node in grace is paid)");
            nsv_closed_cost(NOW, NOW, 7000, BLOCK_MS, L, 1, &c);
            CHECK(c.away_s == 12 * E,
                  "7000 files: the same time, no epoch for every older file");
            nsv_closed_cost(NOW - (KL - 1), NOW, 10, BLOCK_MS, L, 1, &c);
            CHECK(c.keep_left_s == 1, "one second before the sure time: one second left");
            nsv_closed_cost(NOW - KL, NOW, 10, BLOCK_MS, L, 1, &c);
            CHECK(c.keep_left_s == 0, "exactly the sure time: nothing left");
        }
        /* a pace that is not known: no time at all, as before */
        nsv_closed_cost(NOW - 100, NOW, 54, 0, 24, 1, &c);
        CHECK(!c.known && c.keep_left_s == 0 && c.back_to_pay_s == 0 &&
              c.away_s == 0 && nsv_sure_keep_s(0, 24) == 0, "pace not known: no time");
        /* the old rule is not the new rule at 3: 54 files change only the old one */
        nsv_closed_cost(NOW, NOW, 54, BLOCK_MS, 3, 0, &c);
        CHECK(c.back_to_pay_s == 70 * E && c.away_s == 0,
              "old rule, limit 3: 4 + 12 + 54 epochs");
        nsv_closed_cost(NOW, NOW, 54, BLOCK_MS, 3, 1, &c);
        CHECK(c.back_to_pay_s == 0 && c.away_s == 12 * E, "new rule, limit 3: 12 epochs");
    }
    snprintf(g_ctx, sizeof(g_ctx), "hours");

    /* the pace decides the times: 4.7 s and 64.6 s a block, and not known */
    snprintf(g_ctx, sizeof(g_ctx), "hours at other paces");
    CHECK(nsv_epoch_s(4700) == (int64_t)DNAC_EPOCH_LENGTH * 4700 / 1000 &&
          nsv_epoch_s(64600) == (int64_t)DNAC_EPOCH_LENGTH * 64600 / 1000 &&
          nsv_epoch_s(0) == 0 && nsv_sure_keep_s(0, OLD_L) == 0,
          "an epoch is E blocks of the measured time; unknown: 0");
    nsv_closed_cost(NOW - 100, NOW, 54, 64600, OLD_L, 0, &c);
    CHECK(c.known && c.keep_left_s == nsv_sure_keep_s(64600, OLD_L) - 100 &&
              c.back_to_pay_s == 70 * nsv_epoch_s(64600),
          "at 64.6 s a block everything is that much longer");
    nsv_closed_cost(NOW - 100, NOW, 54, 0, OLD_L, 0, &c);
    CHECK(!c.known && c.closed_for_s == 100 && c.keep_left_s == 0 &&
              c.back_to_pay_s == 0,
          "pace not known: no time, but the time it has been closed is a fact");

    node_facts(&f);
    f.run.port = 2;
    f.run.port_since_unix = NOW;                 /* a run's own: not the time */
    f.run.closed_since_unix = NOW - 2100;        /* the node's own time       */
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(v.screen == NSV_SCREEN_TROUBLE && v.lamp == NSV_LAMP_BAD &&
          strstr(v.title, "You are not being paid: your port is closed") != NULL,
          "screen 6 of the drawing");
    CHECK(strstr(v.sub, "Closed since ") != NULL && strstr(v.sub, "35 minutes ago") != NULL,
          "closed since (the node's own time), and how long");
    CHECK(strstr(txt, "within about 1 hour 45 minutes") != NULL && strstr(txt, "about 3 days") != NULL,
          "106 minutes that are sure, rounded down; about 3 days to the next pay");
    CHECK(has_button(&v, NSV_ACT_CHECK, 1) && has_button(&v, NSV_ACT_PORT_HELP, 1),
          "Check again and Show me how to open it");
    CHECK(v.tray == NSV_TRAY_RED, "red icon");
    scan_view(&v);
    f.run.closed_since_unix = NOW - 40 * 60;
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(strstr(txt, "40 minutes ago") != NULL, "40 minutes ago");
    f.run.closed_since_unix = NOW - 2 * 3600;
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(strstr(txt, "within about 20 minutes") != NULL,
          "2 hours closed: 2.5 epochs less 2 hours = 21 minutes, about 20");
    f.run.closed_since_unix = NOW - 5 * 3600;
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(strstr(txt, "probably being given to other nodes") != NULL &&
          strstr(txt, "within about") == NULL,
          "after 2.5 epochs the files are probably moving");
    CHECK(strstr(v.sub, "5 hours ago") != NULL, "5 hours ago");
    f.run.files_assigned = 1;
    f.run.files_held = 1;
    f.run.closed_since_unix = NOW;
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(strstr(txt, "about 16 hours") != NULL, "one file: 17 epochs of 3384 s = 16 hours");

    /* a time to act within is never rounded up */
    f.run.closed_since_unix = NOW - (K - 119 * 60);
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(strstr(txt, "within about 1 hour 55 minutes") != NULL, "119 minutes are left: 115");
    f.run.closed_since_unix = NOW - (K - 125 * 60);
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(strstr(txt, "within about 2 hours 5 minutes") != NULL, "125 minutes are left");
    f.run.closed_since_unix = NOW - (K - 64 * 60);
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(strstr(txt, "within about 1 hour,") != NULL, "64 minutes are left: 1 hour");
    f.run.closed_since_unix = NOW - (K - 200);
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(strstr(txt, "within less than 5 minutes") != NULL, "200 seconds are left");

    /* the files have moved: the assignment is 0, the last number still counts */
    f.run.files_assigned = 0;
    f.run.files_held = 0;
    f.run.files_last = 54;
    f.run.closed_since_unix = NOW - 10 * 3600;
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(strstr(txt, "about 3 days") != NULL && strstr(txt, "about 15 hours") == NULL,
          "10 hours, nothing assigned any more, 54 files before: 70 epochs, not 16");
    f.run.files_last = 0;
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(strstr(txt, "as soon as you can") != NULL && strstr(txt, "for the next pay") == NULL,
          "no number of files known: no time is named");
    scan_view(&v);

    /* in grace no check counts against the node: the time runs from its end.
     * Runs in BOTH builds: an epoch lasts 3384 s in both (BLOCK_MS), and the block
     * counts are whole in both: the grace is 4 epochs (4E blocks, 13 536 s) and
     * "ended" is E / 5 blocks ago (676 s; 3 blocks at E = 15, 144 at E = 720, and
     * the integer division gives 676 s for both). The times are named by
     * nsv_duration_text from the seconds this test works out itself, which
     * t_helpers checks word by word; the literal 4.7 s case of the old test is
     * the production build's instance of the same arithmetic. */
    {
        const int64_t grace_s = 4 * nsv_epoch_s(BLOCK_MS);     /* 13 536 s        */
        const int64_t ended_s = 676;                           /* E / 5 blocks     */
        const int64_t age_s   = 40;                            /* last block's age */
        const int64_t keep_s  = nsv_sure_keep_s(BLOCK_MS, OLD_L);   /* 8 460 s     */
        const int64_t epoch_s = nsv_epoch_s(BLOCK_MS);
        char          per[64], want[200];

        node_facts(&f);
        f.run.port = 2;
        f.run.files_last = 54;
        f.run.grace_until = f.run.last_block + 4 * (uint64_t)DNAC_EPOCH_LENGTH;
        f.run.closed_since_unix = NOW - 5 * 3600;
        nsv_compute(&f, &v);
        all_text(&v, txt, sizeof(txt));
        nsv_duration_text(grace_s - age_s, NSV_ROUND_DOWN, per, sizeof(per));
        snprintf(want, sizeof(want), "ends in %s. Open the port before that", per);
        CHECK(strstr(txt, want) != NULL &&
              strstr(txt, "is lost") == NULL && strstr(txt, "probably") == NULL &&
              strstr(txt, "Open the port again within") == NULL,
              "closed for 5 hours in the grace: when that ends, rounded down");
        f.run.last_block_unix = NOW - 1800;
        nsv_compute(&f, &v);
        all_text(&v, txt, sizeof(txt));
        nsv_duration_text(grace_s - 1800, NSV_ROUND_DOWN, per, sizeof(per));
        snprintf(want, sizeof(want), "ends in %s", per);
        CHECK(strstr(txt, want) != NULL,
              "the last verified block is half an hour old: that much less is left");
        f.run.last_block_unix = NOW - age_s;
        CHECK(strstr(v.sub, "5 hours ago") != NULL, "how long it has been closed all the same");
        scan_view(&v);
        f.run.grace_until = f.run.last_block - (uint64_t)DNAC_EPOCH_LENGTH / 5u;
        nsv_compute(&f, &v);
        all_text(&v, txt, sizeof(txt));
        nsv_duration_text(keep_s - (ended_s + age_s), NSV_ROUND_DOWN, per, sizeof(per));
        snprintf(want, sizeof(want), "within %s", per);
        CHECK(strstr(txt, want) != NULL && strstr(v.sub, "5 hours ago") != NULL,
              "the grace ended 716 s ago: 2.5 epochs less that");
        f.run.grace_fails = 1;
        nsv_compute(&f, &v);
        all_text(&v, txt, sizeof(txt));
        nsv_duration_text(keep_s - (ended_s + age_s) - epoch_s, NSV_ROUND_DOWN, per,
                          sizeof(per));
        snprintf(want, sizeof(want), "within %s", per);
        CHECK(strstr(txt, want) != NULL,
              "one epoch had failed before the grace: one epoch less");
        f.run.grace_fails = 2;
        nsv_compute(&f, &v);
        all_text(&v, txt, sizeof(txt));
        nsv_duration_text(keep_s - (ended_s + age_s) - 2 * epoch_s, NSV_ROUND_DOWN,
                          per, sizeof(per));
        snprintf(want, sizeof(want), "within %s", per);
        CHECK(strstr(txt, want) != NULL, "two had failed: two epochs less");
        f.run.grace_fails = 3;
        nsv_compute(&f, &v);
        all_text(&v, txt, sizeof(txt));
        CHECK(strstr(txt, "probably being given") != NULL, "three: no time is sure");
        f.run.grace_fails = 2;                            /* belongs to an earlier closure */
        f.run.closed_since_unix = NOW - 100;
        nsv_compute(&f, &v);
        all_text(&v, txt, sizeof(txt));
        nsv_duration_text(keep_s - 100, NSV_ROUND_DOWN, per, sizeof(per));
        snprintf(want, sizeof(want), "within %s", per);
        CHECK(strstr(txt, want) != NULL && strstr(txt, "within about 2 hours 15 minutes") != NULL,
              "closed after the end of the grace: from then on");
    }

    /* the state decides what a closed port means; closed only 10 minutes ago */
    {
        static const struct { int state, skipped; uint32_t last; const char *must; } st[] = {
            { NLS_ST_SKIPPED, 1, 54, "Your files went to other nodes" },
            { NLS_ST_SKIPPED, 1, 0,  "Your files went to other nodes" },
            { NLS_ST_WAITING, 0, 0,  "Your node has no files yet" },
            { NLS_ST_EXITING, 0, 54, "Your node is leaving the network" },
        };

        for (size_t i = 0; i < sizeof(st) / sizeof(st[0]); i++) {
            node_facts(&f);
            f.run.state = st[i].state;
            f.run.skipped = st[i].skipped;
            f.run.port = 2;
            f.run.files_assigned = f.run.files_held = 0;
            f.run.files_last = st[i].last;
            f.run.closed_since_unix = NOW - 600;
            nsv_compute(&f, &v);
            all_text(&v, txt, sizeof(txt));
            CHECK(strstr(v.title, "your port is closed") != NULL && strstr(txt, st[i].must) != NULL,
                  "a closed port: what it means in this state");
            CHECK(strstr(txt, "Open the port again within") == NULL,
                  "no time to save files that are not there");
            CHECK((strstr(txt, "up to about 3 days") != NULL) ==
                      (st[i].state == NLS_ST_SKIPPED && st[i].last != 0),
                  "the way back to pay only for a node that lost its files, when it is known");
            scan_view(&v);
        }
    }
}

/* ── C2. the first pay, from the node's own grace ────────────────────── */

static void t_grace(void)
{
    nsv_facts_t f;
    nsv_view_t  v;
    char        txt[4096];

    snprintf(g_ctx, sizeof(g_ctx), "grace");
    node_facts(&f);
    f.run.block_ms = 4700;                       /* blocks to time: 4.7 s each */
    f.run.files_held = 31;                       /* getting files */
    f.run.files_assigned = 54;
    f.run.grace_until = f.run.last_block + 3000; /* 3000 x 4.7 s = 14 100 s */
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(strcmp(v.title, "Getting your files") == 0 &&
          strstr(txt, "Pay starts in about 4 hours.") != NULL,
          "in grace: Pay starts in about 4 hours");
    CHECK(strstr(txt, "first pay comes") == NULL && strstr(txt, "days") == NULL,
          "no sentence with days that the chain did not give");
    f.run.grace_until = f.run.last_block + 40000; /* 188 000 s = 2.2 days */
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(strstr(txt, "Pay starts in about 2 days.") != NULL, "days only from the grace");
    f.run.grace_until = f.run.last_block;        /* over */
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(strstr(txt, "Pay starts") == NULL && strstr(txt, "pay") == NULL,
          "grace over: nothing about pay");
    f.run.grace_until = f.run.last_block - 5;
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(strstr(txt, "Pay starts") == NULL, "grace below the last block: nothing");
    f.run.grace_until = 0;                       /* none or not known */
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(strstr(txt, "Pay starts") == NULL && strstr(txt, "days") == NULL,
          "no grace known: nothing about pay");

    /* the working screen: a row, only while in grace */
    node_facts(&f);
    f.run.block_ms = 4700;
    f.run.grace_until = f.run.last_block + 3000;
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(strcmp(v.title, "Working") == 0 && strstr(txt, "starts in about 4 hours") != NULL,
          "working, in grace: the row Pay");
    f.run.grace_until = f.run.last_block - 1;
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(strstr(txt, "starts in") == NULL, "working, grace over: no row");
    scan_view(&v);
}

/* ── C3. the storage-offline rule (chain setting 28) ───────────────────── */

/* A node whose state carries the new rule with limit `L` (the facts of
 * node_facts otherwise): what the window says about files, pay and hours. The
 * pace is BLOCK_MS (an epoch lasts 3384 s). Literal numbers below are worked out
 * by hand, not copied from the program:
 *   L = 24: sure time (2L - 1) / 2 = 23.5 epochs = 79 524 s;
 *   any L:  without files for 12 epochs = 40 608 s = 11 h 16 min 48 s. */
static void rule_facts(nsv_facts_t *f, uint32_t L)
{
    node_facts(f);
    f->run.fail_limit = L;
    f->run.rule_new = 1;
}

static int says_at_most(const char *txt)
{
    return strstr(txt, "at most") != NULL || strstr(txt, "up to") != NULL;
}

static void t_storage_rule(void)
{
    nsv_facts_t f;
    nsv_view_t  v;
    char        txt[4096];

    snprintf(g_ctx, sizeof(g_ctx), "storage rule: files in grace");
    /* getting the files, in grace: "Pay starts in ..." only before the rule */
    rule_facts(&f, 24);
    f.run.block_ms = 4700;
    f.run.files_held = 31;
    f.run.files_assigned = 54;
    f.run.grace_until = f.run.last_block + 3000;
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(strcmp(v.title, "Getting your files") == 0 &&
          strstr(txt, "Pay starts when your files are here. You may switch the "
                      "computer off; it goes on where it stopped.") != NULL &&
          strstr(txt, "Pay starts in") == NULL,
          "the new rule: pay starts when the files are here, no time named");
    scan_view(&v);
    f.run.fail_limit = 3;                         /* a row of 3 is the new rule */
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(strstr(txt, "Pay starts when your files are here.") != NULL,
          "limit 3 with the flag: the new sentence too");
    f.run.fail_limit = 24;
    f.run.rule_new = 0;                           /* a limit without the flag */
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(strstr(txt, "Pay starts in about 4 hours.") != NULL,
          "the old rule: today's sentence, word for word");
    /* the row of the working screen: no time under the new rule */
    rule_facts(&f, 24);
    f.run.block_ms = 4700;
    f.run.grace_until = f.run.last_block + 3000;
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(strcmp(v.title, "Working") == 0 && strstr(txt, "starts in") == NULL,
          "working, in grace, new rule: no row with a waiting time");

    snprintf(g_ctx, sizeof(g_ctx), "storage rule: skipped");
    rule_facts(&f, 24);
    f.run.skipped = 1;
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(strcmp(v.title, "Your node is skipped for now") == 0 &&
          strstr(txt, "Keep the port open and the computer on; it gets its place "
                      "back by itself.") != NULL &&
          strstr(txt, "and wait") == NULL && strstr(txt, "Your files stay.") != NULL,
          "skipped, new rule: the place comes back by itself");
    scan_view(&v);
    f.run.rule_new = 0;
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(strstr(txt, "Keep the port open and the computer on, and wait.") != NULL &&
          strstr(txt, "by itself") == NULL, "skipped, old rule: today's words");

    snprintf(g_ctx, sizeof(g_ctx), "storage rule: a closed port, L = 24");
    rule_facts(&f, 24);
    f.run.port = 2;
    f.run.closed_since_unix = NOW - 5 * 3600;
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(strstr(txt, "Open the port again within about 17 hours 5 minutes, or "
                      "your files go to other nodes and it can take about 11 "
                      "hours 15 minutes or more until you are paid again.") != NULL &&
          !says_at_most(txt),
          "5 hours closed: 79 524 - 18 000 = 61 524 s sure, then 40 608 s without "
          "pay (both rounded down); never \"at most\"");
    scan_view(&v);
    f.run.closed_since_unix = NOW - 30 * 3600;     /* more than the sure time */
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(strstr(txt, "probably being given to other nodes") != NULL &&
          strstr(txt, "When they are gone, it can take about 11 hours 15 minutes "
                      "or more until you are paid again.") != NULL && strstr(txt, "within") == NULL &&
          !says_at_most(txt), "30 hours closed: the files are probably moving");
    /* L = 3 as a new rule: the sure time is the old 2.5 epochs, and the time
     * without files the same 12 epochs as at any other limit */
    rule_facts(&f, 3);
    f.run.port = 2;
    f.run.closed_since_unix = NOW - 3600;
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    /* 8 460 s - 3 600 s = 4 860 s = 81 minutes, by 5 minutes rounded down */
    CHECK(strstr(txt, "within about 1 hour 20 minutes, or your files go to other "
                      "nodes and it can take about 11 hours 15 minutes or more "
                      "until you are paid again.") != NULL && !says_at_most(txt),
          "limit 3, new rule: 2.5 epochs sure, then the 12 epochs");
    /* the old rule keeps "up to ... / you wait ... for the next pay" */
    f.run.rule_new = 0;
    f.run.skipped = 1;
    f.run.state = NLS_ST_SKIPPED;
    f.run.files_assigned = 0;
    f.run.files_held = 0;
    f.run.files_last = 54;
    f.run.closed_since_unix = NOW - 3600;
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(strstr(txt, "you wait up to about 3 days for the next pay.") != NULL,
          "the old rule: 70 epochs, 'up to', word for word");

    snprintf(g_ctx, sizeof(g_ctx), "storage rule: skipped with a closed port");
    rule_facts(&f, 24);
    f.run.port = 2;
    f.run.skipped = 1;
    f.run.state = NLS_ST_SKIPPED;
    f.run.files_assigned = 0;
    f.run.files_held = 0;
    f.run.files_last = 54;
    f.run.closed_since_unix = NOW - 40 * 3600;
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(strstr(txt, "Your files went to other nodes. Open the port as soon as you "
                      "can: then your node gets its place back within about 11 "
                      "hours.") != NULL,
          "skipped, closed port: 12 epochs once the port is open, whatever the files");
    f.run.files_last = 0;                          /* no number of files: still */
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(strstr(txt, "gets its place back within about 11 hours.") != NULL,
          "the new rule does not depend on a number of files");
    f.run.block_ms = 0;                            /* the pace is not known */
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(strstr(txt, "pay starts again only after a waiting time.") != NULL &&
          strstr(txt, "within") == NULL, "no pace: no time");
    scan_view(&v);

    snprintf(g_ctx, sizeof(g_ctx), "storage rule: quiet chain, days");
    rule_facts(&f, 24);
    f.run.block_ms = BLOCK_MS * 14;                /* an epoch of 47 376 s */
    f.run.port = 2;
    f.run.closed_since_unix = NOW - 3600;
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    /* 47 376 s an epoch: sure time 47 376 x 47 / 2 = 1 113 336 s, less the hour
     * closed = 1 109 736 s = 12.8 days; without files 12 epochs = 568 512 s =
     * 6.6 days. Whole days, rounded down: never "about 308 hours" */
    CHECK(strstr(txt, "Open the port again within about 12 days, or your files go "
                      "to other nodes and it can take about 6 days or more "
                      "until you are paid again.") != NULL && !says_at_most(txt),
          "a quiet chain: whole days, rounded down, never at most");
    scan_view(&v);

    snprintf(g_ctx, sizeof(g_ctx), "storage rule: a closed port in grace");
    rule_facts(&f, 24);
    f.run.block_ms = 4700;
    f.run.port = 2;
    f.run.closed_since_unix = NOW - 2100;
    f.run.grace_until = f.run.last_block + 3000;
    /* one sentence for a counter of 0 and above 0: the node's row may not hold
     * the epoch before the grace yet, so a 0 is no promise that nothing counts */
    for (uint32_t gf = 0; gf <= 3; gf += 3) {
        f.run.grace_fails = gf;
        nsv_compute(&f, &v);
        all_text(&v, txt, sizeof(txt));
        CHECK(strstr(txt, "Open the port as soon as you can: nothing is paid while "
                          "it is closed, and your files go to other nodes if it "
                          "stays closed.") != NULL &&
              strstr(txt, "waiting time before the first pay") == NULL &&
              strstr(txt, "within") == NULL && !says_at_most(txt),
              "in grace: nothing is paid, the files go if it stays closed, no time");
        scan_view(&v);
    }
    /* the old rule, same facts: today's sentence */
    f.run.rule_new = 0;
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(strstr(txt, "The waiting time before the first pay for your files ends "
                      "in ") != NULL, "old rule: the waiting time before the first pay");

    snprintf(g_ctx, sizeof(g_ctx), "storage rule: the run after the grace");
    /* the closed port began in the grace with a counter of 0: counted only from
     * the end of the grace (grace_fails 0); with a counter above 0 earlier. The
     * epoch of the node is 3384 s, the grace ended 3 epochs ago. */
    rule_facts(&f, 24);
    f.run.port = 2;
    f.run.closed_since_unix = NOW - 4 * 3384;
    f.run.grace_until = f.run.last_block - (uint64_t)3 * DNAC_EPOCH_LENGTH;
    f.run.last_block_unix = NOW - 40;
    f.run.grace_fails = 0;
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    /* the grace ended 3 epochs (10 152 s) before the last block, 40 s old:
     * counting began 10 192 s ago; 79 524 - 10 192 = 69 332 s left, rounded down
     * by 5 minutes: 19 hours 15 minutes */
    CHECK(strstr(txt, "Open the port again within about 19 hours 15 minutes, or") != NULL,
          "counter 0 carried out of the grace: the time left counts from its end");
    f.run.grace_fails = 3;       /* a counter that went on in grace: 3 epochs earlier */
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    /* counting began 10 192 + 3 x 3384 = 20 344 s ago: 79 524 - 20 344 = 59 180 s */
    CHECK(strstr(txt, "Open the port again within about 16 hours 25 minutes, or") != NULL,
          "counter 3 carried out of the grace: the run began 3 epochs before its end");
    scan_view(&v);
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
          strcmp(v.need[1].label, "150 GB free") == 0 && v.need[1].tone == 0 &&
          strstr(v.need[1].value, "The files grow by about 0.5 to 0.8 GB a day.") != NULL,
          "enough space: the number is 150 GB and the line says how fast files grow");
    f.free_bytes = 12ull << 30;
    nsv_compute(&f, &v);
    CHECK(strstr(v.need[1].value, "only 12 GB") != NULL && v.need[1].tone == 2, "not enough space");
    f.free_bytes = 149ull << 30;
    nsv_compute(&f, &v);
    CHECK(NSV_NEED_FREE_GB == 150u && strstr(v.need[1].value, "only 149 GB") != NULL &&
          v.need[1].tone == 2, "149 GB is not enough");
    f.free_bytes = 150ull << 30;
    nsv_compute(&f, &v);
    CHECK(strstr(v.need[1].value, "You have 150 GB on drive C.") != NULL &&
          v.need[1].tone == 0, "150 GB is enough");
    f.free_bytes = 12ull << 30;
    nsv_compute(&f, &v);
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
    f.run.block_ms = 4700;                              /* blocks to time        */
    f.run.grace_until = f.run.last_block + 40000;       /* the chain's own grace */
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(strcmp(v.title, "Getting your files") == 0 && v.lamp == NSV_LAMP_WAIT &&
          v.meter == 57 && strstr(v.sub, "31 of 54 files are here. Leave the computer on.") != NULL &&
          strstr(txt, "Pay starts in about 2 days.") != NULL && v.tray == NSV_TRAY_YELLOW,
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

/* the gate of a registered node with nothing in the way, and only the session
 * fact varied */
static int gate_session(int set_up, int ending)
{
    nsv_start_gate_t g;

    memset(&g, 0, sizeof(g));
    g.set_up = set_up; g.registered = 1; g.session_ending = ending;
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
    /* the session: the rule starts nothing while Windows is shutting down (also
     * while a start job ran: the node object is not there yet), starts the node
     * again after WM_ENDSESSION(FALSE) cleared it, and never again after TRUE
     * (the window leaves session_ending set) */
    CHECK(gate_session(1, 1) == 0, "the session is ending: no start");
    CHECK(gate_session(1, 0) == 1, "WM_ENDSESSION(FALSE) cleared it, node freed: start again");
    CHECK(gate_session(0, 1) == 0, "not set up and ending: no start");
    {
        nsv_start_gate_t g;

        memset(&g, 0, sizeof(g));
        g.set_up = 1; g.signed_ = 1; g.session_ending = 1;
        CHECK(nsv_node_should_start(&g) == 0, "signed, not registered, ending: no start");
    }
    /* what ends a node object is a failure unless the program quits or the
     * shutdown that stopped it was cancelled */
    CHECK(nsv_ended_is_failure(0, 0) == 1, "a node that ended by itself is a failure");
    CHECK(nsv_ended_is_failure(1, 0) == 0, "quitting: no failure");
    CHECK(nsv_ended_is_failure(0, 1) == 0, "stopped for the shutdown: no failure");
    CHECK(nsv_ended_is_failure(1, 1) == 0, "both: no failure");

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
    f.link_unix = NOW - 20 * 60;
    nsv_compute(&f, &v);
    CHECK(strcmp(v.title, "Checking and signing") == 0 && v.note[0] == '\0',
          "its link is old by now: it is being answered, not dropped");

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

/* ── G. the corrections of the second check ─────────────────────────── */

/* a computer that is signed, not registered, whose node did not start */
static void signed_failed_facts(nsv_facts_t *f)
{
    nsv_facts_init(f);
    f->now = NOW;
    f->set_up = f->key_confirmed = f->key_passed = 1;
    f->signed_before = 1;
    f->run_failed = 1;
    f->run_rc = NLCMD_E_START;
    snprintf(f->link_owner_hex, sizeof(f->link_owner_hex), "%s", OWNER);
}

static void t_second_check(void)
{
    nsv_facts_t f;
    nsv_view_t  v;
    char        txt[4096];

    /* 2: "Try again" on every screen a signed, unregistered computer can land
     * on. Every combination of the facts that choose the screen. */
    snprintf(g_ctx, sizeof(g_ctx), "2 sweep");
    for (int rc = 0; rc < NLCMD_RC_COUNT; rc++)
        for (int mask = 0; mask < 64; mask++) {
            signed_failed_facts(&f);
            f.check_have = mask & 1 ? 1 : 0;
            f.check_rc = (nlcmd_rc_t)rc;
            f.port_ok = mask & 2 ? 1 : 0;
            f.link_have = mask & 4 ? 1 : 0;
            f.link_unix = mask & 8 ? NOW - 20 : NOW - 20 * 60;   /* live or old */
            f.paste_open = mask & 16 ? 1 : 0;
            f.consent_failed = mask & 32 ? 1 : 0;
            f.consent_rc = (nlcmd_rc_t)rc;
            nsv_compute(&f, &v);
            CHECK(has_button(&v, NSV_ACT_RETRY_START, 1),
                  "signed, not registered, the start failed: Try again is there");
            scan_view(&v);
        }
    signed_failed_facts(&f);
    f.consent_signed = 1;
    f.consent_page = 1;
    nsv_compute(&f, &v);
    CHECK(has_button(&v, NSV_ACT_RETRY_START, 1) && has_button(&v, NSV_ACT_COPY_CONSENT, 1),
          "the signed text and the failure: Try again and Copy the text");
    signed_failed_facts(&f);
    f.check_have = 1;
    f.check_rc = NLCMD_NOT_REACHABLE;
    f.check_busy = 1;
    nsv_compute(&f, &v);
    CHECK(v.screen == NSV_SCREEN_PORT && v.busy, "a check that runs keeps its own screen");
    f.check_busy = 0;
    f.port_ok = 1;                    /* a consent is made only after an open port */
    f.consent_busy = 1;
    nsv_compute(&f, &v);
    CHECK(strcmp(v.title, "Checking and signing") == 0, "a consent that runs keeps its screen");

    /* 4: a node that has left (RELEASED_OUT) is not registered */
    snprintf(g_ctx, sizeof(g_ctx), "4 released");
    node_facts(&f);
    f.registered = 0;                 /* the window cleared it: not registered */
    f.run.state = NLS_ST_RELEASED_OUT;
    f.run.port = 2;                   /* and the port is closed: no matter */
    f.run.closed_since_unix = NOW - 3600;
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(v.screen == NSV_SCREEN_TROUBLE &&
          strcmp(v.title, "Your node has left the network") == 0 &&
          strstr(txt, "port is closed") == NULL && strstr(txt, "Closed since") == NULL,
          "RELEASED_OUT with a closed port: the 'has left' screen, not the closed-port one");
    CHECK(has_button(&v, NSV_ACT_RECONNECT, 1) && has_button(&v, NSV_ACT_DETAILS, 1) &&
          strstr(txt, "Connect your wallet again") != NULL,
          "the way back: Connect your wallet again");
    scan_view(&v);
    f.wallet_again = 1;
    f.port_ok = 0;
    nsv_compute(&f, &v);
    CHECK(v.screen == NSV_SCREEN_PORT && v.n_trail == 3,
          "after the button: the steps of a new computer (the port is not known open)");
    f.port_ok = 1;
    nsv_compute(&f, &v);
    CHECK(v.screen == NSV_SCREEN_WALLET && strcmp(v.title, "Now connect your wallet") == 0,
          "the port is open: the wallet step");
    f.wallet_again = 0;
    f.link_have = 1;
    f.link_unix = NOW - 10;
    snprintf(f.link_owner_hex, sizeof(f.link_owner_hex), "%s", OWNER);
    nsv_compute(&f, &v);
    CHECK(strcmp(v.title, "Is this your wallet?") == 0 && strstr(v.note, "already registered") == NULL,
          "a link to a node that has left works as for a new computer");
    f.link_have = 0;
    f.signed_before = 1;
    f.port_ok = 1;
    nsv_compute(&f, &v);
    CHECK(v.screen == NSV_SCREEN_WALLET && strcmp(v.title, "Finish in Nodus Connect") == 0,
          "signed again: waiting for the wallet, not the 'has left' screen");
    node_facts(&f);                   /* still remembered as registered: the same screen */
    f.run.state = NLS_ST_RELEASED_OUT;
    nsv_compute(&f, &v);
    CHECK(strcmp(v.title, "Your node has left the network") == 0 &&
          has_button(&v, NSV_ACT_RECONNECT, 1), "the same screen in the first second");
    node_facts(&f);
    f.run.state = NLS_ST_RELEASED_PREV;
    f.run.port = 2;
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(strcmp(v.title, "Your node has left the network") == 0 &&
          strstr(txt, "port is closed") == NULL && !has_button(&v, NSV_ACT_RECONNECT, 1),
          "RELEASED_PREV with a closed port: 'has left', and no way back yet");
    f.port_help = 1;                  /* "Show me how to open it" was left open */
    nsv_compute(&f, &v);
    CHECK(strcmp(v.title, "Your node has left the network") == 0,
          "also when the port step was open while the node left");
    node_facts(&f);
    f.run.state = NLS_ST_EXITING;
    f.run.port = 2;
    f.run.closed_since_unix = NOW - 600;
    nsv_compute(&f, &v);
    CHECK(strstr(v.title, "port is closed") != NULL, "EXITING keeps the closed-port screen");

    /* 8: stopping for good */
    snprintf(g_ctx, sizeof(g_ctx), "8 stopping");
    for (int valid = 0; valid < 2; valid++) {
        node_facts(&f);
        f.run_valid = valid;
        f.quitting = 1;
        nsv_compute(&f, &v);
        all_text(&v, txt, sizeof(txt));
        CHECK(strcmp(v.title, "Stopping your node") == 0 &&
              strcmp(v.sub, "This takes a few seconds.") == 0 &&
              strstr(txt, "Starting") == NULL && strstr(txt, "Nothing to do") == NULL &&
              v.n_buttons == 0 && v.busy, "stopping: its own words, no 'Starting'");
        scan_view(&v);
    }
    node_facts(&f);
    f.run_valid = 0;
    nsv_compute(&f, &v);
    CHECK(strcmp(v.title, "Starting") == 0, "without quitting a node that has not reported is 'Starting'");

    /* 7: disk */
    snprintf(g_ctx, sizeof(g_ctx), "7 disk");
    node_facts(&f);
    f.run.disk_trouble = 1;
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(strcmp(v.title, "The disk is full") == 0 &&
          strstr(v.sub, "Files that are complete go on working.") != NULL &&
          strstr(v.sub, "New files cannot be stored") != NULL &&
          strstr(v.sub, "not paid for a file it was given and does not hold") != NULL &&
          strstr(txt, "is not being paid") == NULL,
          "disk: what is true");
    CHECK(strstr(txt, "368 GB free on drive C") != NULL && strstr(txt, "Free some space") != NULL,
          "disk: the free space of the drive and what to do");
    scan_view(&v);

    /* 9: where "Copy for support" is named */
    snprintf(g_ctx, sizeof(g_ctx), "9 details");
    for (int rc = 0; rc < NLCMD_RC_COUNT; rc++) {
        const nsv_words_t *w = nsv_rc_words((nlcmd_rc_t)rc);

        CHECK(strstr(w->happened, "Details") == NULL && strstr(w->meaning, "Details") == NULL &&
              strstr(w->next, "Details") == NULL,
              "the words of a result code do not name the Details button");
    }
    CHECK(strstr(nsv_rc_words(NLCMD_E_OTHER_CHAIN)->next, "another folder") == NULL &&
          strstr(nsv_rc_words(NLCMD_E_OTHER_CHAIN)->next, "Do not delete the folder") != NULL,
          "no advice to use another folder (the window has one)");
    node_facts(&f);
    f.run_failed = 1;
    f.run_rc = NLCMD_E_ATTACK_LOCK;
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(strstr(txt, "Copy for support") != NULL && has_button(&v, NSV_ACT_DETAILS, 1),
          "a start that failed with a lock: the way to the text is named, Details is there");
    scan_view(&v);
    f.run_rc = NLCMD_E_LIGHT;
    nsv_compute(&f, &v);
    CHECK(has_button(&v, NSV_ACT_DETAILS, 1), "E_LIGHT likewise");
    scan_view(&v);
    f.run_rc = NLCMD_E_START;
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(strstr(txt, "Copy for support") == NULL, "another failure does not name it");

    /* 10: smaller sentences */
    snprintf(g_ctx, sizeof(g_ctx), "10 words");
    node_facts(&f);
    f.registered = 0;
    f.port_ok = 1;
    f.signed_before = 1;
    f.consent_signed = 1;
    f.consent_page = 1;
    f.page_served = 1;
    nsv_compute(&f, &v);
    CHECK(strstr(v.sub, "The answer was sent to your wallet.") != NULL &&
          strstr(v.sub, "the node goes on by itself when your wallet has registered it") != NULL &&
          strstr(v.sub, "starts your node") == NULL, "the page was fetched: 'sent'");
    f.page_served = 0;
    nsv_compute(&f, &v);
    CHECK(strstr(v.sub, "was sent") == NULL && strstr(v.sub, "Copy the text") != NULL,
          "the page was not fetched: no 'sent', the way is 'Copy the text'");
    f.consent_page = 0;
    f.page_served = 1;
    nsv_compute(&f, &v);
    CHECK(strstr(v.sub, "was sent") == NULL, "no page made: no 'sent'");
    node_facts(&f);
    f.registered = 0;
    f.key_passed = 1;
    f.check_busy = 1;
    nsv_compute(&f, &v);
    CHECK(strstr(v.sub, "takes up to 3 minutes") != NULL, "the check: up to 3 minutes (limit 150 s)");

    /* 16: a request that comes while one is being answered */
    snprintf(g_ctx, sizeof(g_ctx), "16 link");
    {
        static const char c1[] = "ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12";
        static const char c2[] = "cd34cd34cd34cd34cd34cd34cd34cd34cd34cd34cd34cd34cd34cd34cd34cd34";

        CHECK(nsv_link_during_consent(OWNER, c1, OWNER, c1) == NSV_LINK_NEW_TOKEN,
              "the same wallet and chain: the new token replaces the old");
        CHECK(nsv_link_during_consent(OWNER, c1, OWNER, c2) == NSV_LINK_BUSY,
              "another chain: the note");
        CHECK(nsv_link_during_consent(OWNER, c1, c1 /* any other text */, c1) == NSV_LINK_BUSY,
              "another wallet: the note");
        CHECK(nsv_link_during_consent("", c1, OWNER, c1) == NSV_LINK_BUSY,
              "no wallet known for the first one: the note, never a replacement");
        CHECK(nsv_link_during_consent(NULL, c1, OWNER, c1) == NSV_LINK_BUSY &&
              nsv_link_during_consent(OWNER, NULL, OWNER, c1) == NSV_LINK_BUSY &&
              nsv_link_during_consent(OWNER, c1, NULL, c1) == NSV_LINK_BUSY &&
              nsv_link_during_consent(OWNER, c1, OWNER, NULL) == NSV_LINK_BUSY,
              "a missing text is a note");
    }
    node_facts(&f);
    f.registered = 0;
    f.port_ok = 1;
    f.consent_busy = 1;
    f.link_have = 1;
    f.link_unix = NOW - 20;
    f.link_note = NSV_NOTE_BUSY;
    f.link_note_unix = NOW - 3;
    nsv_compute(&f, &v);
    CHECK(strcmp(v.title, "Checking and signing") == 0 &&
          strstr(v.note, "different request") != NULL && !v.note_bad,
          "the note about the other request, on the screen of the first");
    scan_view(&v);

    /* 14: a new key forgets the four remembered steps */
    snprintf(g_ctx, sizeof(g_ctx), "14 memory");
    {
        nsv_memory_t m = { 1, 1, 1, 1 };

        nsv_memory_after_init(0, &m);
        CHECK(m.key_ticked && m.key_passed && m.registered && m.signed_,
              "an init that found the old key keeps what was remembered");
        nsv_memory_after_init(1, &m);
        CHECK(!m.key_ticked && !m.key_passed && !m.registered && !m.signed_,
              "a new key: the tick, Continue, registered and signed start from nothing");
        nsv_facts_init(&f);
        f.now = NOW;
        f.set_up = 1;
        f.key_confirmed = m.key_ticked;
        f.key_passed = m.key_passed;
        f.registered = m.registered;
        f.signed_before = m.signed_;
        nsv_compute(&f, &v);
        CHECK(v.screen == NSV_SCREEN_KEY && has_button(&v, NSV_ACT_CONTINUE_KEY, 0),
              "so the copy step is shown, with Continue off");
    }
}

/* ── C3. the times follow the chain's own pace (decision 2026-12-25) ─── */

/* Proves: the same facts at 4700 ms, at 64600 ms and with no pace known say the
 * times the pace gives (computed here by the same public functions, so the test
 * holds for any DNAC_EPOCH_LENGTH), and with no pace every sentence is said
 * without a time and still names what to do; the "Last block" row shows the
 * newest block heard of when it is newer than the last verified one. Falsely
 * passes only if nsv_duration_text were wrong the same way in both places. */
static void t_pace(void)
{
    nsv_facts_t f;
    nsv_view_t  v;
    char        txt[4096], per[64], want[200];
    static const uint32_t paces[2] = { 4700, 64600 };

    snprintf(g_ctx, sizeof(g_ctx), "pace: waiting for files");
    for (int i = 0; i < 2; i++) {
        node_facts(&f);
        f.run.block_ms = paces[i];
        f.run.state = NLS_ST_WAITING;
        f.run.files_assigned = f.run.files_held = 0;
        nsv_duration_text(nsv_epoch_s(paces[i]), 1, per, sizeof(per));
        snprintf(want, sizeof(want), "next period, in %s.", per);
        nsv_compute(&f, &v);
        all_text(&v, txt, sizeof(txt));
        CHECK(strstr(txt, want) != NULL, "the length of a period, from the pace");
        scan_view(&v);
    }
    node_facts(&f);
    f.run.block_ms = 0;
    f.run.state = NLS_ST_WAITING;
    f.run.files_assigned = f.run.files_held = 0;
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(strstr(txt, "given its files at the next period. Nothing to do.") != NULL &&
              strstr(txt, " in about ") == NULL,
          "no pace known: the sentence without the time");
    scan_view(&v);

    snprintf(g_ctx, sizeof(g_ctx), "pace: a closed port");
    for (int i = 0; i < 2; i++) {
        nsv_closed_cost_t c;
        node_facts(&f);
        f.run.block_ms = paces[i];
        f.run.port = 2;
        f.run.closed_since_unix = NOW - 60;
        nsv_compute(&f, &v);
        all_text(&v, txt, sizeof(txt));
        nsv_closed_cost(NOW - 60, NOW, 54, paces[i], OLD_L, 0, &c);
        nsv_duration_text(c.keep_left_s, NSV_ROUND_DOWN, per, sizeof(per));
        snprintf(want, sizeof(want), "within %s", per);
        CHECK(strstr(txt, want) != NULL, "the time that is sure, from the pace");
        nsv_duration_text(c.back_to_pay_s, 1, per, sizeof(per));
        snprintf(want, sizeof(want), "you wait %s for the next pay", per);
        CHECK(strstr(txt, want) != NULL, "the way back to pay, from the pace");
        scan_view(&v);
    }
    node_facts(&f);
    f.run.block_ms = 0;
    f.run.port = 2;
    f.run.closed_since_unix = NOW - 600;
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(strstr(txt, "Open the port again as soon as you can") != NULL &&
              strstr(txt, "within") == NULL && strstr(txt, "you wait") == NULL,
          "no pace known: what to do, with no time");
    CHECK(strstr(v.sub, "10 minutes ago") != NULL,
          "how long it has been closed is a fact and is still said");
    scan_view(&v);
    f.run.state = NLS_ST_WAITING;
    f.run.files_assigned = f.run.files_held = 0;
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(strstr(txt, "at the next period. Open the port before that") != NULL &&
              strstr(txt, "period (") == NULL, "a node without files: no time");
    scan_view(&v);
    node_facts(&f);                                /* in grace, no pace: no time */
    f.run.block_ms = 0;
    f.run.port = 2;
    f.run.closed_since_unix = NOW - 600;
    f.run.grace_until = f.run.last_block + 3000;
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(strstr(txt, "is not over yet. Open the port before it ends") != NULL &&
              strstr(txt, "ends in") == NULL, "in grace, no pace: no time");
    scan_view(&v);

    snprintf(g_ctx, sizeof(g_ctx), "pace: the Last block row");
    node_facts(&f);
    f.run.newest_block = f.run.last_block + 50;
    f.run.newest_block_unix = NOW - 7;
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(strstr(txt, "1 436 168, 7 seconds ago") != NULL &&
              strstr(txt, "1 436 118") == NULL,
          "the newest block heard of is shown when it is newer than the verified one");
    f.run.newest_block = f.run.last_block - 1;      /* not newer: the verified one */
    nsv_compute(&f, &v);
    all_text(&v, txt, sizeof(txt));
    CHECK(strstr(txt, "1 436 118, 40 seconds ago") != NULL, "else the verified block");
    {
        nsv_row_t rows[NSV_ROWS];
        int n;

        f.run.newest_block = f.run.last_block + 50;
        n = nsv_details(&f, rows);
        CHECK(n >= 3 && strcmp(rows[2].label, "Last block") == 0 &&
                  strstr(rows[2].value, "1 436 168, 7 seconds ago") != NULL,
              "Details: the same row");
    }
}

int main(void)
{
    t_start_rule_and_screens();
    t_all_codes();
    t_all_states();
    t_order();
    t_hours();
    t_grace();
    t_storage_rule();
    t_pace();
    t_helpers();
    t_second_check();
    snprintf(g_ctx, sizeof(g_ctx), "details way");
    CHECK(g_details_hits == 0, "every sentence that names Copy for support is on a screen with Details");
    snprintf(g_ctx, sizeof(g_ctx), "banned words");
    CHECK(g_banned_hits == 0, "no text names a command, an option or a log file");
    printf("test_storage_view: %d checks, %d failed\n", g_checks, g_failed);
    return g_failed == 0 ? 0 : 1;
}
