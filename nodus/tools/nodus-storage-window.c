/**
 * @file nodus-storage-window.c
 * @brief Nodus Storage: the window of the Windows light storage node. Win32
 *        API in C, no web view, no dependency beyond the system's own
 *        libraries. It draws what nodus_storage_view.c says (the words, the
 *        choice of screen, the tray colour) in the look of the drawings
 *        (tasks/ls/gui/nodus-storage-window.html) and does what the pressed
 *        button names, by calling the functions of nodus_light_storage_cmd.h.
 *
 * ── SHAPE ────────────────────────────────────────────────────────────────
 *  - One window, one tray icon. Closing the window hides it; the program goes
 *    on (first time: one balloon that says so). "Stop and exit" asks once.
 *  - The window thread does not block, with TWO places where it waits on
 *    purpose because the process ends there: WM_ENDSESSION(TRUE) (Windows has
 *    ended the session) and WM_DESTROY (the end of the program), each stops a
 *    node that is still there and waits for it (nlcmd_run_wait, at most
 *    NLCMD_STOP_MAX_S). At the end of the session a worker may still have the
 *    node: it is waited for first (session_wait_job, a second longer than that),
 *    so the longest is a node that was just being started, both waits, 25 s;
 *    Windows may end the program before. Everywhere else every nlcmd_* call that can block runs
 *    in a worker thread (a "job"); the answer comes back by PostMessage with a
 *    heap object that the window thread frees. Only one network job at a time
 *    (init / check / consent / run start / run stop); the view disables the
 *    buttons while one runs. nlcmd_run_state is read once a second on the
 *    window thread (it never blocks); the run object is never touched by the
 *    window thread once a stop job has it. After DestroyWindow the window thread
 *    uses the window no more (A.destroyed). The program ends only when no
 *    network job is left; the page or the folder's size may still be in work
 *    then: its answer is posted to nobody and ends with the process.
 *  - Each network action gets its OWN stop flag (the header of the cmd layer
 *    asks for it); the running node has one more (A.run_stop), set at once by
 *    WM_QUERYENDSESSION.
 *  - One instance: a second start (or a link) hands its command line to the
 *    first one with WM_COPYDATA and ends. What arrives that way is parsed by
 *    the same strict parser as a link on the command line (nsl_link_parse):
 *    both are untrusted.
 *  - The link scheme nodus-storage: is registered under HKCU\Software\Classes
 *    at every start (the path of the program may have changed); only that one
 *    key of this program is written. Its command is `"<exe>" --link "%1"`:
 *    with --link as the FIRST argument the program reads exactly the one
 *    argument that follows as the link and looks at no option at all, so a
 *    caller that hands over raw quotes cannot add one; a link without --link
 *    is taken only when it is the only argument. "Start with Windows" is the
 *    value "Nodus Storage" of HKCU\...\Run: on when the consent is signed (or
 *    the node is registered) unless the user switched it off (then the choice
 *    is remembered); when it is on its path is brought up to date at every
 *    start, as the link's is.
 *  - The answer to Nodus Connect (contract 3): a listener on 127.0.0.1 only, a
 *    port the system picks, ONE random path, GET and Host judged by
 *    nsl_request_judge; anything else is 404 and does not use the page up; it
 *    ends after the page was served once or after 120 s. The nonce and the
 *    path come from qgp_platform_random.
 *  - Small remembered facts (the box on the key screen, "Continue", registered,
 *    the Start-with-Windows choice, the balloon) are in <folder>\window.state,
 *    replaced as a whole.
 *  - The log: the shared code writes to stderr; nlcmd_log_open points it at
 *    <folder>\storage.log and nlcmd_log_look looks at it once a minute (the
 *    same functions as the text front end).
 *  - "Check again" on a running node: the check holds the folder's lock, the
 *    running node holds it too, so the node is stopped (up to 12 s), the check
 *    runs, and the node is started again. The node finds an open port by
 *    itself; the check only tells the user at once.
 *
 * ── DRAWING ──────────────────────────────────────────────────────────────
 *  paint_view() is the ONE routine that lays out and draws a screen: with
 *  draw = 0 it only measures and says where the controls go; with draw = 1 it
 *  paints. The window uses it for its client area, the owner-drawn buttons use
 *  the same button painter, and `--self-test-screens <folder>` uses it to paint
 *  every state with sample facts into BMP files (a test only: it touches no
 *  registry, no tray, no network, no instance lock and ends).
 *
 * Governing: docs/plans/approved/2026-12-23-light-storage-node.md (5.8, 5.10,
 * operator clarifications 2026-12-24 / 2026-12-25), tasks/ls/gui/pkg-window.md,
 * tasks/ls/gui/connect-contract.md, decision 2026-10-14-consent-request-code.
 *
 * Known limits (not hidden): a screen reader reads the buttons, the box and the
 * edit field (real child windows) but not the painted paragraphs; the caption
 * of the window carries the title of the screen. A user name with characters
 * outside the system code page works only where Windows runs the program with
 * the UTF-8 code page (the manifest asks for it: Windows 10 1903 and later).
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef _WIN32
#error "nodus-storage-window.c is the Windows program"
#endif

#define NODUS_LIGHT_NO_MAIN
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WINVER
#define WINVER 0x0A00
#endif

/* nodus-light.c holds the shared light-client functions (light_core_*, the
 * argument parser): the window includes it as test_light_storage_cmd does. Its
 * own program functions (run, status, clear-attack) are not used here. */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#include "nodus-light.c"
#pragma GCC diagnostic pop

#include "nodus_light_storage_cmd.h"
#include "nodus_storage_link.h"
#include "nodus_storage_view.h"

#include "client/nodus_consent_req.h"
#include "crypto/utils/qgp_platform.h"
#include "storage/nodus_fs.h"

#include <commctrl.h>
#include <iphlpapi.h>
#include <shellapi.h>
#include <time.h>
#include <wchar.h>

#define APP_CLASS        L"NodusStorageWindow"
#define APP_MUTEX        L"Local\\NodusStorageWindowOneInstance"
#define APP_NAME         L"Nodus Storage"
#define SCHEME_KEY       L"Software\\Classes\\nodus-storage"
#define RUN_KEY          L"Software\\Microsoft\\Windows\\CurrentVersion\\Run"
#define STATE_FILE       "window.state"
#define COPYDATA_MAGIC   0x4E535431u
#define WM_APP_JOB       (WM_APP + 1)
#define WM_APP_TRAY      (WM_APP + 2)
#define IDC_BTN0         201
#define IDC_TICK         210
#define IDC_EDIT         211
#define IDM_OPEN         301
#define IDM_AUTOSTART    302
#define IDM_EXIT         303
#define TIMER_SECOND     1
#define PAGE_SECONDS     120
#define CLIENT_W         620
#define MAX_PASTE        1100
/* the longest text (with its NUL) that a second start hands over and that the
 * first one takes: the same bound on both sides; a link longer than
 * NSL_LINK_MAX is refused by the parser with a note */
#define LINK_ARG_MAX     (NSL_LINK_MAX + 8)
#define MIN_DPI          72          /* 96 x 0.75: the smallest drawing scale */

/* ── colours of the drawings ─────────────────────────────────────────── */

#define COL_PANEL   RGB(0x16, 0x1b, 0x12)
#define COL_FIELD   RGB(0x10, 0x14, 0x0c)
#define COL_LINE    RGB(0x2f, 0x35, 0x29)
#define COL_TEXT    RGB(0xf1, 0xf3, 0xe9)
#define COL_MUTED   RGB(0xa9, 0xae, 0x9f)
#define COL_LIME    RGB(0xd5, 0xf9, 0x98)
#define COL_ONLIME  RGB(0x14, 0x1b, 0x0e)
#define COL_WARN    RGB(0xef, 0xb9, 0x5f)
#define COL_BAD     RGB(0xff, 0x8f, 0x78)
#define COL_GOOD    RGB(0x9b, 0xe0, 0x8a)

enum { F_BODY = 0, F_BOLD, F_TITLE, F_SMALL, F_SMALLB, F_MONO, F_GLYPH, F_COUNT };

typedef struct {
    RECT btn[NSV_BUTTONS];
    int  n_btn;
    RECT tick;
    int  has_tick;
    RECT edit;
    int  has_edit;
    int  height;
} layout_t;

/* ── jobs ────────────────────────────────────────────────────────────── */

typedef enum {
    J_INIT = 1, J_CHECK, J_CONSENT, J_RUN_START, J_RUN_STOP, J_DISK, J_PAGE
} job_kind_t;

typedef struct job {
    job_kind_t       kind;
    HWND             notify;            /* the window that gets the answer; a copy,
                                         * so a worker never reads A.hwnd       */
    nlcmd_cfg_t      cfg;
    _Atomic int      stop;
    _Atomic int      finished;          /* the worker is done with this object  */
    nlcmd_rc_t       rc;
    nlcmd_check_t    chk;
    nlcmd_init_t     init;
    char             code[NSL_CODE_MAX];
    char            *text;              /* the signed consent (malloc'd)       */
    size_t           len;
    nlcmd_run_t     *run;
    uint64_t         used;
    /* the page */
    SOCKET           sock;
    uint16_t         port;
    char             path[NSL_PATH_HEX + 2];
    char            *response;          /* the whole answer (malloc'd)         */
    size_t           response_len;
    int              served;
} job_t;

/* ── the state of the program (the window thread's) ──────────────────── */

static struct {
    HINSTANCE     inst;
    HWND          hwnd, btn[NSV_BUTTONS], tick, edit;
    HICON         icon[3];
    HBRUSH        field_brush;
    UINT          msg_taskbar;
    HFONT         font[F_COUNT];
    int           dpi;
    int           start_hidden, quitting, tray_on;
    int           destroyed;        /* DestroyWindow ran: nothing uses the window */
    int           last_tray_colour;
    char          last_tray_tip[160];

    char          data_dir[1024], identity_dir[1100];
    light_args_t *args;
    nlcmd_cfg_t   cfg;
    int           cfg_ok;

    nsv_facts_t   f;
    nsv_view_t    v, v_drawn;
    int           v_have;
    nsv_act_t     act[NSV_BUTTONS];

    /* remembered (window.state) */
    int           s_key_ticked, s_key_passed, s_registered, s_autostart, s_balloon;
    int           s_signed;     /* a consent was signed, not registered yet    */

    /* what is going on */
    int           set_up, init_failed;
    nlcmd_rc_t    init_rc;
    int           port_ok, port_help, check_have;
    nlcmd_rc_t    check_rc;
    unsigned      closed_n, answers, n_no_conn, n_other_id;
    int           too_soon;
    int64_t       check_done;
    char          check_addr[64], own_ip[64], gateway[64];
    int           link_have, paste_mode, paste_open;
    nsl_link_t    link;
    int64_t       link_unix;
    int           link_note;
    int64_t       link_note_unix;
    int           consent_failed, consent_signed, consent_page;
    int           page_served;      /* the browser really fetched the page      */
    int           wallet_again;     /* "Connect your wallet again" was pressed  */
    nlcmd_rc_t    consent_rc;
    char         *consent_text;
    size_t        consent_len;
    nlcmd_run_t  *run;
    _Atomic int   run_stop;
    int           run_failed, run_valid;
    nlcmd_rc_t    run_rc;
    nlcmd_state_t run_state;
    int           details_open, pending_check, pending_consent;
    char          pending_code[NSL_CODE_MAX];
    int           ended_self;       /* the stop job frees a node that ended itself */
    int           session_ending;   /* Windows is shutting down (WM_QUERYENDSESSION
                                     * until WM_ENDSESSION(FALSE); after TRUE for
                                     * good): the rule starts nothing meanwhile   */
    int           session_stopped;  /* the node (or the start of it) was stopped
                                     * for the shutdown: its end is no failure    */
    int           dpi_native;       /* the monitor's own dpi; A.dpi may be lower   */
    job_t        *cur, *page;
    uint64_t      free_bytes, used_bytes;
    int           free_known, used_known;
    int64_t       t_log, t_disk, t_free;
} A;

/* ── small helpers ───────────────────────────────────────────────────── */

static wchar_t *wide_of(const char *s)
{
    int      n = MultiByteToWideChar(CP_UTF8, 0, s, -1, NULL, 0);
    wchar_t *w;

    if (n <= 0) return NULL;
    w = malloc((size_t)n * sizeof(wchar_t));
    if (w != NULL) MultiByteToWideChar(CP_UTF8, 0, s, -1, w, n);
    return w;
}

static int utf8_of(const wchar_t *w, char *out, size_t cap)
{
    return WideCharToMultiByte(CP_UTF8, 0, w, -1, out, (int)cap, NULL, NULL) > 0
               ? 0 : -1;
}

static int S(int px)
{
    return MulDiv(px, A.dpi, 96);
}

static int64_t now_s(void)
{
    return (int64_t)time(NULL);
}

static COLORREF mix(COLORREF a, COLORREF b, int pct_b)
{
    int r = (GetRValue(a) * (100 - pct_b) + GetRValue(b) * pct_b) / 100;
    int g = (GetGValue(a) * (100 - pct_b) + GetGValue(b) * pct_b) / 100;
    int bl = (GetBValue(a) * (100 - pct_b) + GetBValue(b) * pct_b) / 100;

    return RGB(r, g, bl);
}

static int dpi_of(HWND hwnd)
{
    typedef UINT (WINAPI *get_dpi_fn)(HWND);
    HMODULE     u = GetModuleHandleW(L"user32.dll");
    get_dpi_fn  fn = u ? (get_dpi_fn)(void *)GetProcAddress(u, "GetDpiForWindow") : NULL;
    UINT        d = (fn != NULL && hwnd != NULL) ? fn(hwnd) : 0;

    if (d == 0) {
        HDC dc = GetDC(NULL);

        d = (UINT)GetDeviceCaps(dc, LOGPIXELSX);
        ReleaseDC(NULL, dc);
    }
    return d == 0 ? 96 : (int)d;
}

/* ── fonts and text ──────────────────────────────────────────────────── */

static HFONT mkfont(const wchar_t *face, int px, int weight)
{
    return CreateFontW(-S(px), 0, 0, 0, weight, FALSE, FALSE, FALSE,
                       DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                       CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, face);
}

static void fonts_make(void)
{
    for (int i = 0; i < F_COUNT; i++)
        if (A.font[i] != NULL) { DeleteObject(A.font[i]); A.font[i] = NULL; }
    A.font[F_BODY]   = mkfont(L"Segoe UI", 15, FW_NORMAL);
    A.font[F_BOLD]   = mkfont(L"Segoe UI", 15, FW_SEMIBOLD);
    A.font[F_TITLE]  = mkfont(L"Segoe UI", 21, FW_SEMIBOLD);
    A.font[F_SMALL]  = mkfont(L"Segoe UI", 12, FW_NORMAL);
    A.font[F_SMALLB] = mkfont(L"Segoe UI", 12, FW_SEMIBOLD);
    A.font[F_MONO]   = mkfont(L"Consolas", 13, FW_NORMAL);
    A.font[F_GLYPH]  = mkfont(L"Segoe UI Symbol", 22, FW_BOLD);
}

/* height of the text in a box of width w; draws it when draw != 0 */
static int draw_block(HDC dc, int font, COLORREF col, int x, int y, int w,
                      const char *u8, int draw)
{
    wchar_t *ws = wide_of(u8);
    RECT     r;
    int      h;

    if (ws == NULL) return 0;
    SelectObject(dc, A.font[font]);
    r.left = x; r.top = y; r.right = x + w; r.bottom = y + S(4000);
    DrawTextW(dc, ws, -1, &r, DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX);
    h = r.bottom - r.top;
    if (draw) {
        SetTextColor(dc, col);
        SetBkMode(dc, TRANSPARENT);
        r.left = x; r.top = y; r.right = x + w; r.bottom = y + h;
        DrawTextW(dc, ws, -1, &r, DT_WORDBREAK | DT_NOPREFIX);
    }
    free(ws);
    return h;
}

static int text_w(HDC dc, int font, const char *u8)
{
    wchar_t *ws = wide_of(u8);
    SIZE     sz = {0, 0};

    if (ws == NULL) return 0;
    SelectObject(dc, A.font[font]);
    GetTextExtentPoint32W(dc, ws, (int)wcslen(ws), &sz);
    free(ws);
    return sz.cx;
}

/* text that may break anywhere (a folder name has no spaces to break at) */
static int draw_wrap_any(HDC dc, int font, COLORREF col, int x, int y, int w,
                         const char *u8, int draw)
{
    wchar_t   *ws = wide_of(u8);
    TEXTMETRICW tm;
    int        len, pos = 0, ny = y, lh;

    if (ws == NULL) return 0;
    SelectObject(dc, A.font[font]);
    GetTextMetricsW(dc, &tm);
    lh = tm.tmHeight + S(2);
    len = (int)wcslen(ws);
    while (pos < len) {
        int  fit = 0;
        SIZE sz;

        GetTextExtentExPointW(dc, ws + pos, len - pos, w, &fit, NULL, &sz);
        if (fit <= 0) fit = 1;
        if (draw) {
            SetTextColor(dc, col);
            SetBkMode(dc, TRANSPARENT);
            TextOutW(dc, x, ny, ws + pos, fit);
        }
        pos += fit;
        ny += lh;
    }
    if (len == 0) ny += lh;
    free(ws);
    return ny - y;
}

/* ── shapes ──────────────────────────────────────────────────────────── */

static void round_box(HDC dc, const RECT *r, int rad, COLORREF fill, COLORREF line)
{
    HBRUSH nb = fill == CLR_INVALID ? (HBRUSH)GetStockObject(NULL_BRUSH)
                                    : CreateSolidBrush(fill);
    HPEN   np = line == CLR_INVALID ? (HPEN)GetStockObject(NULL_PEN)
                                    : CreatePen(PS_SOLID, 1, line);
    HGDIOBJ ob = SelectObject(dc, nb), op = SelectObject(dc, np);

    RoundRect(dc, r->left, r->top, r->right, r->bottom, rad * 2, rad * 2);
    SelectObject(dc, ob);
    SelectObject(dc, op);
    if (fill != CLR_INVALID) DeleteObject(nb);
    if (line != CLR_INVALID) DeleteObject(np);
}

static void paint_button(HDC dc, const RECT *r, const wchar_t *label, int primary,
                         int enabled, int focused)
{
    COLORREF bg = primary ? (enabled ? COL_LIME : mix(COL_PANEL, COL_LIME, 20))
                          : CLR_INVALID;
    COLORREF line = primary ? CLR_INVALID : COL_LINE;
    COLORREF dim = mix(COL_PANEL, COL_TEXT, 53);
    COLORREF fg = primary ? (enabled ? COL_ONLIME : dim)
                          : (enabled ? COL_TEXT : dim);
    RECT     t = *r;

    round_box(dc, r, S(6), bg, line);
    if (focused) {
        RECT f = *r;

        InflateRect(&f, -S(3), -S(3));
        round_box(dc, &f, S(4), CLR_INVALID, primary ? COL_ONLIME : COL_LIME);
    }
    SelectObject(dc, A.font[F_BOLD]);
    SetTextColor(dc, fg);
    SetBkMode(dc, TRANSPARENT);
    DrawTextW(dc, label, -1, &t, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
}

static void paint_tick(HDC dc, const RECT *r, const char *label, int checked,
                       int focused)
{
    int  bs = S(18), by = r->top + (r->bottom - r->top - bs) / 2;
    RECT box;

    box.left = r->left; box.top = by; box.right = r->left + bs; box.bottom = by + bs;
    if (checked) {
        round_box(dc, &box, S(4), COL_LIME, CLR_INVALID);
        SelectObject(dc, A.font[F_SMALLB]);
        SetTextColor(dc, COL_ONLIME);
        SetBkMode(dc, TRANSPARENT);
        DrawTextW(dc, L"\x2713", -1, &box, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    } else {
        round_box(dc, &box, S(4), COL_FIELD, focused ? COL_LIME : COL_MUTED);
    }
    if (focused) {                       /* inside the box: the control ends at it */
        RECT f = box;

        InflateRect(&f, -S(2), -S(2));
        round_box(dc, &f, S(3), CLR_INVALID, checked ? COL_ONLIME : COL_LIME);
    }
    draw_block(dc, F_BODY, COL_TEXT, r->left + bs + S(10),
               r->top + (r->bottom - r->top - S(20)) / 2, r->right - r->left - bs - S(10),
               label, 1);
}

/* ── the one routine that lays out and draws a screen ────────────────── */

static int paint_view(HDC dc, int W, const nsv_view_t *v, int draw, int live,
                      layout_t *lo)
{
    const int x0 = S(26), w = W - 2 * S(26), gap = S(16);
    int       y = S(24), i;
    int       ra = v->rows_after_paras < 0 ? v->n_paras : v->rows_after_paras;

    memset(lo, 0, sizeof(*lo));

    /* the three steps */
    if (v->n_trail > 0) {
        int x = x0, ph = S(22);

        for (i = 0; i < v->n_trail; i++) {
            char lab[80];
            int  pw;
            nsv_step_t st = v->trail[i].state;

            if (st == NSV_STEP_DONE) snprintf(lab, sizeof(lab), "\xe2\x9c\x93 %s", v->trail[i].label);
            else snprintf(lab, sizeof(lab), "%s", v->trail[i].label);
            pw = text_w(dc, st == NSV_STEP_NOW ? F_SMALLB : F_SMALL, lab) + S(22);
            if (x + pw > x0 + w && x > x0) { x = x0; y += ph + S(6); }
            if (draw) {
                RECT r;
                wchar_t *ws = wide_of(lab);

                r.left = x; r.top = y; r.right = x + pw; r.bottom = y + ph;
                if (st == NSV_STEP_NOW) round_box(dc, &r, ph / 2, COL_LIME, CLR_INVALID);
                else round_box(dc, &r, ph / 2, CLR_INVALID, COL_LINE);
                SelectObject(dc, A.font[st == NSV_STEP_NOW ? F_SMALLB : F_SMALL]);
                SetBkMode(dc, TRANSPARENT);
                SetTextColor(dc, st == NSV_STEP_NOW ? COL_ONLIME
                                 : st == NSV_STEP_DONE ? COL_GOOD : COL_MUTED);
                if (ws != NULL)
                    DrawTextW(dc, ws, -1, &r, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
                free(ws);
            }
            x += pw + S(6);
        }
        y += ph + gap;
    }

    /* the head: a lamp with the title, or the title alone */
    if (v->lamp != NSV_LAMP_NONE) {
        int tx = x0 + S(58), tw = w - S(58), lamp = S(44);
        int th = draw_block(dc, F_TITLE, COL_TEXT, tx, y, tw, v->title, 0);
        int sh = (v->sub[0] && !v->sub_below_rows)
                     ? draw_block(dc, F_BODY, COL_MUTED, tx, y, tw, v->sub, 0) : 0;
        int bh = th + (sh ? S(4) + sh : 0);
        int hh = bh > lamp ? bh : lamp;

        if (draw) {
            COLORREF lc = v->lamp == NSV_LAMP_OK ? COL_GOOD
                          : v->lamp == NSV_LAMP_BAD ? COL_BAD : COL_WARN;
            RECT     lr;
            wchar_t *g = wide_of(v->lamp_glyph);
            int      ty = y + (hh - bh) / 2;

            lr.left = x0; lr.top = y + (hh - lamp) / 2;
            lr.right = x0 + lamp; lr.bottom = lr.top + lamp;
            round_box(dc, &lr, lamp / 2, lc, CLR_INVALID);
            SelectObject(dc, A.font[F_GLYPH]);
            SetTextColor(dc, COL_ONLIME);
            SetBkMode(dc, TRANSPARENT);
            if (g != NULL)
                DrawTextW(dc, g, -1, &lr, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
            free(g);
            draw_block(dc, F_TITLE, COL_TEXT, tx, ty, tw, v->title, 1);
            if (sh) draw_block(dc, F_BODY, COL_MUTED, tx, ty + th + S(4), tw, v->sub, 1);
        }
        y += hh + gap;
    } else {
        int th = draw_block(dc, F_TITLE, COL_TEXT, x0, y, w, v->title, draw);

        y += th + (v->sub[0] && !v->sub_below_rows ? S(6) : 0);
        if (v->sub[0] && !v->sub_below_rows)
            y += draw_block(dc, F_BODY, COL_MUTED, x0, y, w, v->sub, draw);
        y += gap;
    }

    /* the four things of the first screen */
    for (i = 0; i < v->n_need; i++) {
        int lw = S(150);
        int lh = draw_block(dc, F_BOLD, COL_TEXT, x0, y, lw - S(8), v->need[i].label, draw);
        int vh = draw_block(dc, F_BODY, v->need[i].tone == 2 ? COL_BAD : COL_MUTED,
                            x0 + lw + S(12), y, w - lw - S(12), v->need[i].value, draw);

        y += (lh > vh ? lh : vh) + S(10);
    }
    if (v->n_need > 0) y += gap - S(10);

    /* paragraphs, rows, paragraphs */
    for (i = 0; i < ra && i < v->n_paras; i++)
        y += draw_block(dc, F_BODY, COL_TEXT, x0, y, w, v->paras[i], draw) + gap;
    if (v->n_rows > 0) {
        if (v->rows_as_table) {
            int c1 = w * 48 / 100;

            for (i = 0; i < v->n_rows; i++) {
                int lh = draw_block(dc, F_BODY, COL_MUTED, x0 + S(12), y + S(9), c1 - S(24), v->rows[i].label, 0);
                int vh = draw_block(dc, F_MONO, COL_TEXT, x0 + c1 + S(12), y + S(9), w - c1 - S(24), v->rows[i].value, 0);
                int rh = (lh > vh ? lh : vh) + S(18);

                if (draw) {
                    RECT a, b;

                    a.left = x0; a.top = y; a.right = x0 + c1; a.bottom = y + rh;
                    b.left = x0 + c1 - 1; b.top = y; b.right = x0 + w; b.bottom = y + rh;
                    round_box(dc, &a, 0, CLR_INVALID, COL_LINE);
                    round_box(dc, &b, 0, CLR_INVALID, COL_LINE);
                    draw_block(dc, F_BODY, COL_MUTED, x0 + S(12), y + S(9), c1 - S(24), v->rows[i].label, 1);
                    draw_block(dc, F_MONO, COL_TEXT, x0 + c1 + S(12), y + S(9), w - c1 - S(24), v->rows[i].value, 1);
                }
                y += rh - 1;
            }
            y += 1 + gap;
        } else {
            int lw = S(170);

            for (i = 0; i < v->n_rows; i++) {
                COLORREF vc = v->rows[i].tone == 1 ? COL_GOOD
                              : v->rows[i].tone == 2 ? COL_BAD : COL_TEXT;
                int lh = draw_block(dc, F_BODY, COL_MUTED, x0, y, lw - S(8), v->rows[i].label, draw);
                int vh = draw_block(dc, F_BODY, vc, x0 + lw, y, w - lw, v->rows[i].value, draw);

                y += (lh > vh ? lh : vh) + S(8);
            }
            y += gap - S(8);
        }
    }
    if (v->sub[0] && v->sub_below_rows)
        y += draw_block(dc, F_BODY, COL_MUTED, x0, y, w, v->sub, draw) + gap;
    for (i = ra < 0 ? 0 : ra; i < v->n_paras; i++)
        y += draw_block(dc, F_BODY, COL_TEXT, x0, y, w, v->paras[i], draw) + gap;

    if (v->meter >= 0) {
        RECT bar, fill;

        bar.left = x0; bar.top = y; bar.right = x0 + w; bar.bottom = y + S(8);
        fill = bar;
        fill.right = x0 + w * v->meter / 100;
        if (draw) {
            round_box(dc, &bar, S(4), COL_FIELD, CLR_INVALID);
            if (fill.right > fill.left + S(2)) round_box(dc, &fill, S(4), COL_LIME, CLR_INVALID);
        }
        y += S(8) + gap;
    }
    if (v->path[0]) {
        int  h = draw_wrap_any(dc, F_MONO, COL_TEXT, x0 + S(12), y + S(10), w - S(24), v->path, 0) + S(20);
        RECT r;

        r.left = x0; r.top = y; r.right = x0 + w; r.bottom = y + h;
        if (draw) {
            round_box(dc, &r, S(6), COL_FIELD, COL_LINE);
            draw_wrap_any(dc, F_MONO, COL_TEXT, x0 + S(12), y + S(10), w - S(24), v->path, 1);
        }
        y += h + gap;
    }
    if (v->tick[0]) {
        lo->tick.left = x0; lo->tick.top = y; lo->tick.right = x0 + w;
        lo->tick.bottom = y + S(26);
        lo->has_tick = 1;
        if (draw && !live) paint_tick(dc, &lo->tick, v->tick, v->tick_on, 0);
        y += S(26) + gap;
    }
    if (v->edit) {
        lo->edit.left = x0; lo->edit.top = y; lo->edit.right = x0 + w;
        lo->edit.bottom = y + S(92);
        lo->has_edit = 1;
        if (draw) round_box(dc, &lo->edit, S(6), COL_FIELD, COL_LINE);
        y += S(92) + gap;
    }
    if (v->consent_hint[0])
        y += draw_block(dc, F_SMALL, COL_MUTED, x0, y, w, v->consent_hint, draw) + gap;
    if (v->note[0]) {
        int  h = draw_block(dc, F_BODY, COL_TEXT, x0 + S(14), y + S(10), w - S(28), v->note, 0) + S(20);
        RECT r;

        r.left = x0; r.top = y; r.right = x0 + w; r.bottom = y + h;
        if (draw) {
            round_box(dc, &r, S(6), CLR_INVALID, v->note_bad ? COL_BAD : COL_WARN);
            draw_block(dc, F_BODY, COL_TEXT, x0 + S(14), y + S(10), w - S(28), v->note, 1);
        }
        y += h + gap;
    }

    /* the buttons, at the right */
    if (v->n_buttons > 0) {
        int bw[NSV_BUTTONS], total = 0, bh = S(38), x;

        for (i = 0; i < v->n_buttons; i++) {
            bw[i] = text_w(dc, F_BOLD, v->buttons[i].label) + S(40);
            total += bw[i] + (i ? S(10) : 0);
        }
        x = x0 + w - total;
        if (x < x0) x = x0;
        y += S(4);
        for (i = 0; i < v->n_buttons; i++) {
            RECT r;

            r.left = x; r.top = y; r.right = x + bw[i]; r.bottom = y + bh;
            lo->btn[i] = r;
            if (draw && !live) {
                wchar_t *ws = wide_of(v->buttons[i].label);

                if (ws != NULL)
                    paint_button(dc, &r, ws, v->buttons[i].primary, v->buttons[i].enabled, 0);
                free(ws);
            }
            x += bw[i] + S(10);
        }
        lo->n_btn = v->n_buttons;
        y += bh;
    }
    lo->height = y + S(26);
    return lo->height;
}

/* ── the tray icon: the mark of the drawings in a state colour ───────── */

static HICON make_icon(int px, COLORREF col)
{
    BITMAPINFO bi;
    void      *bits = NULL;
    HDC        sdc = GetDC(NULL), dc = CreateCompatibleDC(sdc);
    HBITMAP    color, mask, old;
    ICONINFO   ii;
    HICON      h = NULL;
    double     k = px / 64.0;

    memset(&bi, 0, sizeof(bi));
    bi.bmiHeader.biSize = sizeof(bi.bmiHeader);
    bi.bmiHeader.biWidth = px;
    bi.bmiHeader.biHeight = -px;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    color = CreateDIBSection(sdc, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    mask = CreateBitmap(px, px, 1, 1, NULL);
    if (color != NULL && mask != NULL && bits != NULL) {
        LOGBRUSH  lb;
        HPEN      pen, op;
        HBRUSH    br, ob;
        uint32_t *p = bits;
        int       sw = (int)(7 * k + 0.5);

        memset(bits, 0, (size_t)px * (size_t)px * 4);
        old = SelectObject(dc, color);
        br = CreateSolidBrush(col);
        ob = SelectObject(dc, br);
        op = SelectObject(dc, GetStockObject(NULL_PEN));
        RoundRect(dc, 0, 0, px + 1, px + 1, (int)(34 * k), (int)(34 * k));
        SelectObject(dc, op);
        SelectObject(dc, ob);
        DeleteObject(br);
        lb.lbStyle = BS_SOLID; lb.lbColor = RGB(0x17, 0x1b, 0x13); lb.lbHatch = 0;
        pen = ExtCreatePen(PS_GEOMETRIC | PS_SOLID | PS_ENDCAP_SQUARE | PS_JOIN_ROUND,
                           sw < 1 ? 1 : (DWORD)sw, &lb, 0, NULL);
        op = SelectObject(dc, pen);
#define PT(x, y) (int)((x) * k), (int)((y) * k)
        MoveToEx(dc, PT(17, 44), NULL); LineTo(dc, PT(17, 21)); LineTo(dc, PT(47, 44)); LineTo(dc, PT(47, 21));
        MoveToEx(dc, PT(17, 32), NULL); LineTo(dc, PT(32, 20)); LineTo(dc, PT(47, 32));
        MoveToEx(dc, PT(17, 44), NULL); LineTo(dc, PT(32, 32)); LineTo(dc, PT(47, 44));
#undef PT
        SelectObject(dc, op);
        DeleteObject(pen);
        GdiFlush();
        for (int i = 0; i < px * px; i++)           /* drawn pixels are opaque */
            if ((p[i] & 0x00ffffffu) != 0) p[i] |= 0xff000000u;
        SelectObject(dc, old);
        memset(&ii, 0, sizeof(ii));
        ii.fIcon = TRUE; ii.hbmMask = mask; ii.hbmColor = color;
        h = CreateIconIndirect(&ii);
    }
    if (color != NULL) DeleteObject(color);
    if (mask != NULL) DeleteObject(mask);
    DeleteDC(dc);
    ReleaseDC(NULL, sdc);
    return h;
}

/* ── files, registry, the folder ─────────────────────────────────────── */

static int reg_set_sz(const wchar_t *subkey, const wchar_t *name, const wchar_t *val)
{
    HKEY k;
    LONG rc = RegCreateKeyExW(HKEY_CURRENT_USER, subkey, 0, NULL, 0, KEY_WRITE,
                              NULL, &k, NULL);

    if (rc != ERROR_SUCCESS) return -1;
    rc = RegSetValueExW(k, name, 0, REG_SZ, (const BYTE *)val,
                        (DWORD)((wcslen(val) + 1) * sizeof(wchar_t)));
    RegCloseKey(k);
    return rc == ERROR_SUCCESS ? 0 : -1;
}

/* only this program's own key: the scheme the wallet's link names */
static void scheme_register(void)
{
    wchar_t exe[MAX_PATH], cmd[MAX_PATH + 16], icon[MAX_PATH + 16];

    if (GetModuleFileNameW(NULL, exe, MAX_PATH) == 0) return;
    /* --link first: the program reads the ONE argument after it as the link and
     * no option at all (see WinMain) */
    _snwprintf(cmd, sizeof(cmd) / sizeof(cmd[0]), L"\"%ls\" --link \"%%1\"", exe);
    _snwprintf(icon, sizeof(icon) / sizeof(icon[0]), L"\"%ls\",0", exe);
    reg_set_sz(SCHEME_KEY, NULL, L"URL:Nodus Storage");
    reg_set_sz(SCHEME_KEY, L"URL Protocol", L"");
    reg_set_sz(SCHEME_KEY L"\\DefaultIcon", NULL, icon);
    reg_set_sz(SCHEME_KEY L"\\shell\\open\\command", NULL, cmd);
}

static int autostart_is_on(void)
{
    DWORD sz = 0;

    return RegGetValueW(HKEY_CURRENT_USER, RUN_KEY, APP_NAME, RRF_RT_REG_SZ,
                        NULL, NULL, &sz) == ERROR_SUCCESS;
}

static void autostart_apply(int on)
{
    if (on) {
        wchar_t exe[MAX_PATH], cmd[MAX_PATH + 16];

        if (GetModuleFileNameW(NULL, exe, MAX_PATH) == 0) return;
        _snwprintf(cmd, sizeof(cmd) / sizeof(cmd[0]), L"\"%ls\" --tray", exe);
        reg_set_sz(RUN_KEY, APP_NAME, cmd);
    } else {
        HKEY k;

        if (RegOpenKeyExW(HKEY_CURRENT_USER, RUN_KEY, 0, KEY_SET_VALUE, &k) == ERROR_SUCCESS) {
            RegDeleteValueW(k, APP_NAME);
            RegCloseKey(k);
        }
    }
}

/* "Start with Windows" is on: its path is brought up to date, as the link's is
 * (the program may have been unpacked in another place). */
static void autostart_refresh(void)
{
    if (autostart_is_on()) autostart_apply(1);
}

/* The default of "Start with Windows": on, unless the user switched it off
 * (then s_autostart is 0). Called when a consent is signed and when the node is
 * registered, so a restart of the computer between the two does not leave the
 * node off. */
static void autostart_default_on(void)
{
    if (A.s_autostart >= 0) return;
    A.s_autostart = 1;
    autostart_apply(1);
}

static void state_path(wchar_t *out, size_t cap, const char *suffix)
{
    char    u8[1200];
    wchar_t *w;

    snprintf(u8, sizeof(u8), "%s\\%s%s", A.data_dir, STATE_FILE, suffix);
    w = wide_of(u8);
    if (w != NULL) { _snwprintf(out, cap, L"%ls", w); free(w); }
    else out[0] = L'\0';
}

static void settings_load(void)
{
    wchar_t p[1300];
    FILE   *f;
    char    line[128];

    A.s_key_ticked = A.s_key_passed = A.s_registered = A.s_balloon = A.s_signed = 0;
    A.s_autostart = -1;
    state_path(p, sizeof(p) / sizeof(p[0]), "");
    f = p[0] ? _wfopen(p, L"rb") : NULL;
    if (f == NULL) return;
    while (fgets(line, sizeof(line), f) != NULL) {
        int v;

        if (sscanf(line, "key_ticked=%d", &v) == 1) A.s_key_ticked = v != 0;
        else if (sscanf(line, "key_passed=%d", &v) == 1) A.s_key_passed = v != 0;
        else if (sscanf(line, "registered=%d", &v) == 1) A.s_registered = v != 0;
        else if (sscanf(line, "autostart=%d", &v) == 1) A.s_autostart = v < 0 ? -1 : v != 0;
        else if (sscanf(line, "balloon=%d", &v) == 1) A.s_balloon = v != 0;
        else if (sscanf(line, "signed=%d", &v) == 1) A.s_signed = v != 0;
    }
    fclose(f);
}

/* The file again at the set-up. "Start with Windows" can be chosen in the tray
 * menu before there is a folder to write it to: that choice is newer than the
 * file and stays. */
static void settings_reload(void)
{
    int on = A.s_autostart;

    settings_load();
    if (on >= 0) A.s_autostart = on;
}

/* window.state as a whole, whether or not the computer is set up (a folder that
 * does not exist yet gets no file: nothing to forget there) */
static void settings_write(void)
{
    wchar_t p[1300], t[1310];
    FILE   *f;

    state_path(p, sizeof(p) / sizeof(p[0]), "");
    state_path(t, sizeof(t) / sizeof(t[0]), ".tmp");
    if (p[0] == L'\0') return;
    f = _wfopen(t, L"wb");
    if (f == NULL) return;
    fprintf(f, "key_ticked=%d\nkey_passed=%d\nregistered=%d\nautostart=%d\nballoon=%d\n"
            "signed=%d\n",
            A.s_key_ticked, A.s_key_passed, A.s_registered, A.s_autostart,
            A.s_balloon, A.s_signed);
    if (fclose(f) == 0) MoveFileExW(t, p, MOVEFILE_REPLACE_EXISTING);
}

static void settings_save(void)
{
    if (A.set_up) settings_write();
}

/* what window.state remembers about the steps, as a value, and back */
static nsv_memory_t memory_get(void)
{
    nsv_memory_t m;

    m.key_ticked = A.s_key_ticked; m.key_passed = A.s_key_passed;
    m.registered = A.s_registered; m.signed_ = A.s_signed;
    return m;
}

static void memory_set(const nsv_memory_t *m)
{
    A.s_key_ticked = m->key_ticked; A.s_key_passed = m->key_passed;
    A.s_registered = m->registered; A.s_signed = m->signed_;
}

static uint64_t dir_size(const wchar_t *dir, int depth)
{
    WIN32_FIND_DATAW fd;
    wchar_t          pat[1300];
    HANDLE           h;
    uint64_t         total = 0;

    if (depth > 8) return 0;
    _snwprintf(pat, sizeof(pat) / sizeof(pat[0]), L"%ls\\*", dir);
    h = FindFirstFileW(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            wchar_t sub[1300];

            _snwprintf(sub, sizeof(sub) / sizeof(sub[0]), L"%ls\\%ls", dir, fd.cFileName);
            total += dir_size(sub, depth + 1);
        } else {
            total += ((uint64_t)fd.nFileSizeHigh << 32) | fd.nFileSizeLow;
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return total;
}

static void free_space_read(void)
{
    wchar_t *w = wide_of(A.data_dir);
    wchar_t  root[8];
    ULARGE_INTEGER avail, total, freeb;

    A.free_known = 0;
    if (w == NULL) return;
    if (w[0] != L'\0' && w[1] == L':') {
        root[0] = w[0]; root[1] = L':'; root[2] = L'\\'; root[3] = L'\0';
        if (GetDiskFreeSpaceExW(root, &avail, &total, &freeb)) {
            A.free_bytes = avail.QuadPart;
            A.free_known = 1;
        }
    }
    free(w);
}

/* this computer's address at home and the router: the adapter that the system
 * would use to reach a pinned Nodus node (GetBestInterface), because that is
 * the address the user types into the router; the first adapter with a gateway
 * only when no route can be asked. */
static void net_info(void)
{
    ULONG            sz = 0;
    IP_ADAPTER_INFO *ai, *p, *pick = NULL, *first = NULL;
    DWORD            best = (DWORD)-1;

    A.own_ip[0] = A.gateway[0] = '\0';
    if (A.args != NULL) {
        for (size_t i = 0; i < A.args->n_nodes && best == (DWORD)-1; i++) {
            unsigned long ip4 = inet_addr(A.args->nodes[i].host);
            DWORD         idx = 0;

            if (ip4 != INADDR_NONE && GetBestInterface((IPAddr)ip4, &idx) == NO_ERROR)
                best = idx;
        }
    }
    GetAdaptersInfo(NULL, &sz);
    if (sz == 0) return;
    ai = malloc(sz);
    if (ai == NULL) return;
    if (GetAdaptersInfo(ai, &sz) == NO_ERROR) {
        for (p = ai; p != NULL; p = p->Next) {
            const char *gw = p->GatewayList.IpAddress.String;
            const char *ip = p->IpAddressList.IpAddress.String;

            if (!(gw[0] && strcmp(gw, "0.0.0.0") != 0 && ip[0] &&
                  strcmp(ip, "0.0.0.0") != 0)) continue;
            if (first == NULL) first = p;
            if (best != (DWORD)-1 && p->Index == best && pick == NULL) pick = p;
        }
        if (pick == NULL) pick = first;
        if (pick != NULL) {
            snprintf(A.gateway, sizeof(A.gateway), "%s", pick->GatewayList.IpAddress.String);
            snprintf(A.own_ip, sizeof(A.own_ip), "%s", pick->IpAddressList.IpAddress.String);
        }
    }
    free(ai);
}

static void clip_set(const char *u8)
{
    wchar_t *w = wide_of(u8);
    size_t   n;
    HGLOBAL  g;

    if (w == NULL) return;
    n = wcslen(w) + 1;
    g = GlobalAlloc(GMEM_MOVEABLE, n * sizeof(wchar_t));
    if (g != NULL) {
        void *dst = GlobalLock(g);

        if (dst != NULL) {
            memcpy(dst, w, n * sizeof(wchar_t));
            GlobalUnlock(g);
            if (OpenClipboard(A.hwnd)) {
                EmptyClipboard();
                if (SetClipboardData(CF_UNICODETEXT, g) == NULL) GlobalFree(g);
                CloseClipboard();
            } else {
                GlobalFree(g);
            }
        } else {
            GlobalFree(g);
        }
    }
    free(w);
}

static void shell_open(const char *u8)
{
    wchar_t *w = wide_of(u8);

    if (w != NULL) {
        ShellExecuteW(A.hwnd, L"open", w, NULL, NULL, SW_SHOWNORMAL);
        free(w);
    }
}

/* ── the facts and the view ──────────────────────────────────────────── */

static void build_facts(void)
{
    nsv_facts_t *f = &A.f;
    TIME_ZONE_INFORMATION tz;
    DWORD        tzr = GetTimeZoneInformation(&tz);
    LONG         bias = tz.Bias + (tzr == TIME_ZONE_ID_DAYLIGHT ? tz.DaylightBias
                                                                 : tz.StandardBias);

    nsv_facts_init(f);
    f->now = now_s();
    f->tz_offset_s = -bias * 60;
    f->free_known = A.free_known;
    f->free_bytes = A.free_bytes;
    f->used_known = A.used_known;
    f->used_bytes = A.used_bytes;
    f->drive[0] = A.data_dir[0] ? A.data_dir[0] : 'C';
    f->drive[1] = '\0';
    snprintf(f->identity_dir, sizeof(f->identity_dir), "%s", A.identity_dir);
    snprintf(f->data_dir, sizeof(f->data_dir), "%s", A.data_dir);
    snprintf(f->version, sizeof(f->version), "%s", NODUS_VERSION_STRING);

    f->set_up = A.set_up;
    f->init_busy = A.cur != NULL && A.cur->kind == J_INIT;
    f->init_failed = A.init_failed;
    f->init_rc = A.init_rc;
    f->key_confirmed = A.s_key_ticked;
    f->key_passed = A.s_key_passed;

    f->port_ok = A.port_ok;
    f->port_help = A.port_help;
    f->check_busy = A.cur != NULL && A.cur->kind == J_CHECK;
    f->check_stopping = A.pending_check;
    f->check_have = A.check_have;
    f->check_rc = A.check_rc;
    f->check_closed_n = A.closed_n;
    f->check_answers = A.answers;
    f->check_n_no_conn = A.n_no_conn;
    f->check_n_other_id = A.n_other_id;
    f->check_too_soon = A.too_soon;
    f->check_done_unix = A.check_done;
    snprintf(f->check_address, sizeof(f->check_address), "%s", A.check_addr);
    snprintf(f->own_ip, sizeof(f->own_ip), "%s", A.own_ip);
    snprintf(f->gateway, sizeof(f->gateway), "%s", A.gateway);

    f->link_have = A.link_have;
    snprintf(f->link_owner_hex, sizeof(f->link_owner_hex), "%s", A.link.owner_hex);
    f->link_unix = A.link_unix;
    f->link_note = A.link_note;
    f->link_note_unix = A.link_note_unix;
    f->paste_open = A.paste_open;
    f->consent_busy = (A.cur != NULL && A.cur->kind == J_CONSENT) || A.pending_consent;
    f->signed_before = A.s_signed;
    f->consent_failed = A.consent_failed;
    f->consent_rc = A.consent_rc;
    f->consent_signed = A.consent_signed;
    f->consent_page = A.consent_page;
    f->page_served = A.page_served;
    f->wallet_again = A.wallet_again;
    f->quitting = A.quitting;

    f->registered = A.s_registered;
    f->run_busy = A.cur != NULL && (A.cur->kind == J_RUN_START || A.cur->kind == J_RUN_STOP);
    f->run_failed = A.run_failed;
    f->run_rc = A.run_rc;
    f->run_valid = A.run_valid;
    f->run = A.run_state;
    f->autostart = autostart_is_on();
    f->details_open = A.details_open;
}

static void tray_update(void);

static void controls_place(const layout_t *lo, int focus_default)
{
    const nsv_view_t *v = &A.v;
    int               i, first = -1;

    for (i = 0; i < NSV_BUTTONS; i++) {
        if (i < v->n_buttons) {
            wchar_t *ws = wide_of(v->buttons[i].label);
            const RECT *r = &lo->btn[i];

            A.act[i] = v->buttons[i].act;
            SetWindowPos(A.btn[i], HWND_TOP, r->left, r->top, r->right - r->left,
                         r->bottom - r->top, SWP_SHOWWINDOW | SWP_NOACTIVATE);
            if (ws != NULL) { SetWindowTextW(A.btn[i], ws); free(ws); }
            EnableWindow(A.btn[i], v->buttons[i].enabled ? TRUE : FALSE);
            InvalidateRect(A.btn[i], NULL, FALSE);
            if (first < 0 && v->buttons[i].enabled && v->buttons[i].primary) first = i;
        } else {
            A.act[i] = NSV_ACT_NONE;
            ShowWindow(A.btn[i], SW_HIDE);
        }
    }
    if (lo->has_tick) {
        char     lab[200];
        wchar_t *ws;

        snprintf(lab, sizeof(lab), "%s, %s", v->tick, v->tick_on ? "ticked" : "not ticked");
        ws = wide_of(lab);
        SetWindowPos(A.tick, HWND_TOP, lo->tick.left, lo->tick.top,
                     lo->tick.right - lo->tick.left, lo->tick.bottom - lo->tick.top,
                     SWP_SHOWWINDOW | SWP_NOACTIVATE);
        if (ws != NULL) { SetWindowTextW(A.tick, ws); free(ws); }
        InvalidateRect(A.tick, NULL, FALSE);
    } else {
        ShowWindow(A.tick, SW_HIDE);
    }
    if (lo->has_edit) {
        SetWindowPos(A.edit, HWND_TOP, lo->edit.left + S(2), lo->edit.top + S(2),
                     lo->edit.right - lo->edit.left - S(4),
                     lo->edit.bottom - lo->edit.top - S(4),
                     SWP_SHOWWINDOW | SWP_NOACTIVATE);
    } else {
        ShowWindow(A.edit, SW_HIDE);
    }
    if (focus_default && IsWindowVisible(A.hwnd)) {
        if (lo->has_edit) SetFocus(A.edit);
        else if (first >= 0) SetFocus(A.btn[first]);
        else if (lo->has_tick) SetFocus(A.tick);
    }
}

/* the drawing scale: fonts and every size follow A.dpi */
static void set_dpi(int dpi)
{
    if (dpi == A.dpi) return;
    A.dpi = dpi;
    fonts_make();
    if (A.edit != NULL) SendMessageW(A.edit, WM_SETFONT, (WPARAM)A.font[F_MONO], TRUE);
}

/* Draw this screen at the monitor's own scale; when it does not fit in
 * `avail` (client pixels), at a smaller scale, never below MIN_DPI (96 dpi x
 * 0.75). A.dpi is left at the scale chosen, so the next screen starts again
 * from the monitor's own. Returns the layout of the chosen scale in *lo. */
static void pick_dpi(HDC dc, const nsv_view_t *v, int native, int avail, layout_t *lo)
{
    int d = native;

    set_dpi(d);
    for (int i = 0; i < 6; i++) {
        int nd;

        paint_view(dc, S(CLIENT_W), v, 0, 1, lo);
        if (lo->height <= avail || d <= MIN_DPI) return;
        nd = (int)((int64_t)d * avail / lo->height);
        if (nd >= d) nd = d - 4;
        if (nd < MIN_DPI) nd = MIN_DPI;
        d = nd;
        set_dpi(d);
    }
    paint_view(dc, S(CLIENT_W), v, 0, 1, lo);
}

/* client pixels that the window may use on its monitor */
static int avail_client_height(void)
{
    RECT        wr, cr;
    HMONITOR    mon = MonitorFromWindow(A.hwnd, MONITOR_DEFAULTTONEAREST);
    MONITORINFO mi;

    GetWindowRect(A.hwnd, &wr);
    GetClientRect(A.hwnd, &cr);
    mi.cbSize = sizeof(mi);
    if (!GetMonitorInfoW(mon, &mi)) return 100000;
    return (mi.rcWork.bottom - mi.rcWork.top) -
           ((wr.bottom - wr.top) - (cr.bottom - cr.top));
}

static void window_fit(int client_h)
{
    RECT wr, cr;
    int  w, h, nc_w, nc_h;
    HMONITOR mon;
    MONITORINFO mi;

    GetWindowRect(A.hwnd, &wr);
    GetClientRect(A.hwnd, &cr);
    nc_w = (wr.right - wr.left) - (cr.right - cr.left);
    nc_h = (wr.bottom - wr.top) - (cr.bottom - cr.top);
    w = S(CLIENT_W) + nc_w;
    if (client_h < S(300)) client_h = S(300);
    h = client_h + nc_h;
    mon = MonitorFromWindow(A.hwnd, MONITOR_DEFAULTTONEAREST);
    mi.cbSize = sizeof(mi);
    if (GetMonitorInfoW(mon, &mi) && h > mi.rcWork.bottom - mi.rcWork.top)
        h = mi.rcWork.bottom - mi.rcWork.top;          /* only at MIN_DPI */
    if (w != wr.right - wr.left || h != wr.bottom - wr.top)
        SetWindowPos(A.hwnd, NULL, 0, 0, w, h, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
}

static void refresh(void)
{
    layout_t lo;
    HDC      dc;
    int      changed, new_screen;

    if (A.destroyed) return;            /* nothing uses a window that is gone */
    build_facts();
    nsv_compute(&A.f, &A.v);
    changed = !A.v_have || memcmp(&A.v, &A.v_drawn, sizeof(A.v)) != 0;
    if (changed) {
        wchar_t cap[300];
        char    c8[260];
        wchar_t *wt;

        new_screen = !A.v_have || A.v.screen != A.v_drawn.screen ||
                     strcmp(A.v.title, A.v_drawn.title) != 0;
        dc = GetDC(A.hwnd);
        pick_dpi(dc, &A.v, A.dpi_native, avail_client_height(), &lo);
        ReleaseDC(A.hwnd, dc);
        window_fit(lo.height);
        controls_place(&lo, new_screen);
        snprintf(c8, sizeof(c8), "Nodus Storage - %s", A.v.title);
        /* while the program stops for good the caption that request_exit set
         * ("Stopping your node. This takes a few seconds.") stays */
        wt = A.quitting ? NULL : wide_of(c8);
        if (wt != NULL) {
            _snwprintf(cap, sizeof(cap) / sizeof(cap[0]), L"%ls", wt);
            free(wt);
            SetWindowTextW(A.hwnd, cap);
        }
        A.v_drawn = A.v;
        A.v_have = 1;
        InvalidateRect(A.hwnd, NULL, FALSE);
    }
    tray_update();
}

/* ── the tray ────────────────────────────────────────────────────────── */

static void tray_update(void)
{
    NOTIFYICONDATAW nid;
    wchar_t        *tip;

    if (A.hwnd == NULL || A.destroyed) return;
    if (A.tray_on && A.last_tray_colour == (int)A.v.tray &&
        strcmp(A.last_tray_tip, A.v.tray_tip) == 0) return;
    memset(&nid, 0, sizeof(nid));
    nid.cbSize = sizeof(nid);
    nid.hWnd = A.hwnd;
    nid.uID = 1;
    /* with NOTIFYICON_VERSION_4 the tooltip is shown only with NIF_SHOWTIP */
    nid.uFlags = NIF_ICON | NIF_TIP | NIF_MESSAGE | NIF_SHOWTIP;
    nid.uCallbackMessage = WM_APP_TRAY;
    nid.hIcon = A.icon[A.v.tray];
    tip = wide_of(A.v.tray_tip);
    if (tip != NULL) {
        _snwprintf(nid.szTip, sizeof(nid.szTip) / sizeof(nid.szTip[0]), L"%ls", tip);
        free(tip);
    }
    if (!A.tray_on) {
        if (Shell_NotifyIconW(NIM_ADD, &nid)) {
            nid.uVersion = NOTIFYICON_VERSION_4;
            Shell_NotifyIconW(NIM_SETVERSION, &nid);
            A.tray_on = 1;
        }
    } else {
        Shell_NotifyIconW(NIM_MODIFY, &nid);
    }
    A.last_tray_colour = (int)A.v.tray;
    snprintf(A.last_tray_tip, sizeof(A.last_tray_tip), "%s", A.v.tray_tip);
}

static void tray_balloon(void)
{
    const nsv_dialog_words_t *d = nsv_dialog_words();
    NOTIFYICONDATAW nid;
    wchar_t *t = wide_of(d->balloon_title), *m = wide_of(d->balloon_text);

    memset(&nid, 0, sizeof(nid));
    nid.cbSize = sizeof(nid);
    nid.hWnd = A.hwnd;
    nid.uID = 1;
    nid.uFlags = NIF_INFO;
    nid.dwInfoFlags = NIIF_INFO;
    if (t != NULL) _snwprintf(nid.szInfoTitle, sizeof(nid.szInfoTitle) / sizeof(nid.szInfoTitle[0]), L"%ls", t);
    if (m != NULL) _snwprintf(nid.szInfo, sizeof(nid.szInfo) / sizeof(nid.szInfo[0]), L"%ls", m);
    Shell_NotifyIconW(NIM_MODIFY, &nid);
    free(t);
    free(m);
}

static void show_front(void)
{
    if (A.hwnd == NULL || A.destroyed) return;
    if (IsIconic(A.hwnd)) ShowWindow(A.hwnd, SW_RESTORE);
    else ShowWindow(A.hwnd, SW_SHOW);
    SetForegroundWindow(A.hwnd);
}

/* ── the jobs ────────────────────────────────────────────────────────── */

static void serve_loop(job_t *j)
{
    struct { SOCKET s; char buf[NSL_HEAD_MAX + 8]; size_t n; ULONGLONG deadline; } c[8];
    ULONGLONG start = GetTickCount64();
    int       i;

    for (i = 0; i < 8; i++) c[i].s = INVALID_SOCKET;
    while (!j->served && !atomic_load(&j->stop) &&
           GetTickCount64() - start < (ULONGLONG)PAGE_SECONDS * 1000u) {
        fd_set         rd;
        struct timeval tv = { 0, 200000 };
        int            rc;

        FD_ZERO(&rd);
        FD_SET(j->sock, &rd);
        for (i = 0; i < 8; i++) if (c[i].s != INVALID_SOCKET) FD_SET(c[i].s, &rd);
        rc = select(0, &rd, NULL, NULL, &tv);
        if (rc > 0 && FD_ISSET(j->sock, &rd)) {
            SOCKET ns = accept(j->sock, NULL, NULL);

            if (ns != INVALID_SOCKET) {
                DWORD sndto = 3000;

                for (i = 0; i < 8 && c[i].s != INVALID_SOCKET; i++) {}
                if (i == 8) {
                    closesocket(ns);
                } else {
                    setsockopt(ns, SOL_SOCKET, SO_SNDTIMEO, (const char *)&sndto, sizeof(sndto));
                    c[i].s = ns; c[i].n = 0;
                    c[i].deadline = GetTickCount64() + 3000;
                }
            }
        }
        for (i = 0; i < 8; i++) {
            nsl_req_t verdict;
            int       got;

            if (c[i].s == INVALID_SOCKET) continue;
            if (GetTickCount64() > c[i].deadline) {      /* an idle connection */
                closesocket(c[i].s); c[i].s = INVALID_SOCKET; continue;
            }
            if (rc <= 0 || !FD_ISSET(c[i].s, &rd)) continue;
            got = recv(c[i].s, c[i].buf + c[i].n, (int)(NSL_HEAD_MAX + 8 - c[i].n), 0);
            if (got <= 0) { closesocket(c[i].s); c[i].s = INVALID_SOCKET; continue; }
            c[i].n += (size_t)got;
            verdict = nsl_request_judge(c[i].buf, c[i].n, j->port, j->path, j->served);
            if (verdict == NSL_REQ_MORE) continue;
            if (verdict == NSL_REQ_SERVE) {
                size_t off = 0;

                while (off < j->response_len) {
                    int s = send(c[i].s, j->response + off, (int)(j->response_len - off), 0);

                    if (s <= 0) break;
                    off += (size_t)s;
                }
                j->served = off == j->response_len;
            } else {
                size_t n404;
                const char *r = nsl_http_404(&n404);

                send(c[i].s, r, (int)n404, 0);
            }
            closesocket(c[i].s);
            c[i].s = INVALID_SOCKET;
        }
    }
    for (i = 0; i < 8; i++) if (c[i].s != INVALID_SOCKET) closesocket(c[i].s);
    closesocket(j->sock);
    j->sock = INVALID_SOCKET;
}

static DWORD WINAPI job_main(LPVOID p)
{
    job_t *j = p;

    switch (j->kind) {
    case J_INIT:
        j->rc = nlcmd_init(&j->cfg, &j->init);
        break;
    case J_CHECK:
        j->rc = nlcmd_check(&j->cfg, &j->chk);
        break;
    case J_CONSENT: {
        nlcmd_consent_plan_t plan;

        j->rc = nlcmd_consent_prepare(&j->cfg, j->code, &plan);
        if (j->rc == NLCMD_OK)
            j->rc = nlcmd_consent_sign(&j->cfg, &plan, &j->text, &j->len);
        break;
    }
    case J_RUN_START:
        j->run = nlcmd_run_start(&j->cfg, &j->rc);
        break;
    case J_RUN_STOP:
        nlcmd_run_stop(j->run);
        j->rc = nlcmd_run_wait(j->run);
        nlcmd_run_free(j->run);
        j->run = NULL;
        break;
    case J_DISK: {
        wchar_t *w = wide_of(A.data_dir);

        j->used = w != NULL ? dir_size(w, 0) : 0;
        free(w);
        break;
    }
    case J_PAGE:
        serve_loop(j);
        break;
    }
    {
        HWND to = j->notify;            /* after `finished` j is the window's   */

        atomic_store(&j->finished, 1);
        PostMessageW(to, WM_APP_JOB, 0, (LPARAM)j);
    }
    return 0;
}

static job_t *job_new(job_kind_t kind)
{
    job_t *j = calloc(1, sizeof(*j));

    if (j == NULL) return NULL;
    j->kind = kind;
    j->notify = A.hwnd;
    j->cfg = A.cfg;
    j->cfg.on_event = NULL;
    j->cfg.event_user = NULL;
    j->cfg.stop = kind == J_RUN_START ? &A.run_stop : &j->stop;
    j->sock = INVALID_SOCKET;
    return j;
}

static int job_launch(job_t *j)
{
    HANDLE h = CreateThread(NULL, 0, job_main, j, 0, NULL);

    if (h == NULL) return -1;
    CloseHandle(h);
    return 0;
}

/* a network job (one at a time); `fail` is what the screen shows when it
 * cannot even start */
static int net_job(job_kind_t kind, const char *code)
{
    job_t *j;

    if (A.cur != NULL) return -1;
    j = job_new(kind);
    if (j == NULL) return -1;
    if (code != NULL) snprintf(j->code, sizeof(j->code), "%s", code);
    if (kind == J_RUN_START) atomic_store(&A.run_stop, 0);
    A.cur = j;
    if (job_launch(j) != 0) { A.cur = NULL; free(j); return -1; }
    return 0;
}

static void run_start(void)
{
    if (!A.set_up || A.run != NULL || A.cur != NULL) return;
    if (!A.cfg_ok) { A.run_failed = 1; A.run_rc = NLCMD_E_ARGS; return; }
    if (net_job(J_RUN_START, NULL) != 0) { A.run_failed = 1; A.run_rc = NLCMD_E_START; }
}

/* THE one rule for "the node should run now" lives in nodus_storage_view.c
 * (nsv_node_should_start, tested on Linux); it is asked after every finished
 * job, once a second and after "Try again", which clears the failure that the
 * rule waits on. Nothing else starts the node. */
static void maybe_start(void)
{
    nsv_start_gate_t g;

    memset(&g, 0, sizeof(g));
    g.set_up = A.set_up;
    g.registered = A.s_registered;
    g.signed_ = A.s_signed;
    g.quitting = A.quitting;
    g.session_ending = A.session_ending;
    g.start_failed = A.run_failed;
    g.job_running = A.cur != NULL;
    g.pending = A.pending_check || A.pending_consent;
    g.run_exists = A.run != NULL;
    if (nsv_node_should_start(&g)) run_start();
}

static void check_start(void);

/* What waited for the node to stop (a check, a consent) starts now: asked when
 * the stop has ended and when a shutdown of Windows was cancelled. The program
 * is ending: it is dropped. Windows is shutting down: it waits, WM_ENDSESSION
 * says whether it goes on. */
static void pending_go(void)
{
    if (A.quitting) {
        A.pending_check = 0;
        A.pending_consent = 0;
    } else if (A.session_ending || A.cur != NULL) {
        return;
    } else if (A.pending_check) {
        A.pending_check = 0;
        check_start();
    } else if (A.pending_consent) {
        A.pending_consent = 0;
        if (net_job(J_CONSENT, A.pending_code) != 0) {
            A.consent_failed = 1;
            A.consent_rc = NLCMD_E_ARGS;
        }
    }
}

/* Stop the node in a worker. -1 when it cannot be done: then the node object
 * is KEPT (the node goes on running), and the caller clears what waited for the
 * stop and shows the failure. */
static int run_stop_job(void)
{
    job_t *j;

    if (A.run == NULL || A.cur != NULL) return -1;
    j = job_new(J_RUN_STOP);
    if (j == NULL) return -1;
    j->run = A.run;
    A.cur = j;
    if (job_launch(j) != 0) { A.cur = NULL; free(j); return -1; }
    A.run = NULL;                 /* the window thread never touches it again */
    A.run_valid = 0;
    memset(&A.run_state, 0, sizeof(A.run_state));
    return 0;
}

/* the stop that a check or a consent waited for could not even be started */
static void pending_failed(void)
{
    if (A.pending_check) {
        A.pending_check = 0;
        A.check_have = 1;
        A.check_rc = NLCMD_E_ARGS;
    }
    if (A.pending_consent) {
        A.pending_consent = 0;
        A.consent_failed = 1;
        A.consent_rc = NLCMD_E_ARGS;
    }
}

static void check_start(void)
{
    A.too_soon = 0;
    if (!A.cfg_ok) { A.check_have = 1; A.check_rc = NLCMD_E_ARGS; return; }
    if (net_job(J_CHECK, NULL) != 0) { A.check_have = 1; A.check_rc = NLCMD_E_START; }
}

static void disk_job(void)
{
    job_t *j = job_new(J_DISK);

    if (j != NULL && job_launch(j) != 0) free(j);
}

/* the page for Nodus Connect: listener, random path and nonce, browser */
static int page_start(const char *token, const char *text, size_t len)
{
    SOCKET             s;
    struct sockaddr_in sa;
    int                sl = (int)sizeof(sa);
    uint8_t            rnd[32];
    char               nonce[48], hex[40];
    static const char  hexd[] = "0123456789abcdef";
    char              *page, *resp;
    size_t             pl = 0, rl = 0;
    job_t             *j;
    char               url[128];

    if (A.page != NULL) return -1;
    if (qgp_platform_random(rnd, sizeof(rnd)) != 0) return -1;
    for (int i = 0; i < 16; i++) {
        hex[2 * i] = hexd[rnd[i] >> 4];
        hex[2 * i + 1] = hexd[rnd[i] & 15];
    }
    hex[32] = '\0';
    if (nsl_b64url_encode(rnd + 16, 16, nonce, sizeof(nonce)) == 0) return -1;
    page = nsl_page_build(token, text, len, &nsl_sites_fixed, nonce, &pl);
    if (page == NULL) return -1;
    resp = nsl_http_ok(page, pl, nonce, &rl);
    free(page);
    if (resp == NULL) return -1;
    s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) { free(resp); return -1; }
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    if (bind(s, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(s, 8) != 0 ||
        getsockname(s, (struct sockaddr *)&sa, &sl) != 0) {
        closesocket(s); free(resp); return -1;
    }
    j = job_new(J_PAGE);
    if (j == NULL) { closesocket(s); free(resp); return -1; }
    j->sock = s;
    j->port = ntohs(sa.sin_port);
    snprintf(j->path, sizeof(j->path), "/%s", hex);
    j->response = resp;
    j->response_len = rl;
    A.page = j;
    if (job_launch(j) != 0) { A.page = NULL; closesocket(s); free(resp); free(j); return -1; }
    snprintf(url, sizeof(url), "http://127.0.0.1:%u%s", (unsigned)j->port, j->path);
    {
        wchar_t *w = wide_of(url);
        HINSTANCE r = w != NULL ? ShellExecuteW(A.hwnd, L"open", w, NULL, NULL, SW_SHOWNORMAL)
                                : NULL;

        free(w);
        if ((INT_PTR)r <= 32) { atomic_store(&j->stop, 1); return -1; }
    }
    return 0;
}

static void quit_step(void)
{
    if (!A.quitting || A.cur != NULL) return;
    if (A.run != NULL && run_stop_job() == 0) return;
    DestroyWindow(A.hwnd);            /* WM_DESTROY stops a node that is left */
}

static void registered_set(int on)
{
    if (A.s_registered == on) return;
    A.s_registered = on;
    if (on) autostart_default_on();
    if (on) {
        A.consent_signed = 0; A.link_have = 0; A.consent_page = 0;
        A.page_served = 0; A.wallet_again = 0;
        A.s_signed = 0;                 /* the wallet has done its part */
    }
    settings_save();
}

static void job_done(job_t *j)
{
    switch (j->kind) {
    case J_INIT:
        A.cur = NULL;
        if (j->rc == NLCMD_OK || j->rc == NLCMD_ALREADY_SET_UP) {
            A.set_up = 1;
            A.init_failed = 0;
            nlcmd_log_open(A.data_dir);
            settings_reload();
            {   /* a key that was made just now belongs to no earlier answer: the
                 * copy step, Continue, registered and signed start from
                 * nothing. An init that found the old key keeps them. */
                nsv_memory_t m = memory_get();

                nsv_memory_after_init(j->init.key_created, &m);
                memory_set(&m);
            }
            settings_save();
            net_info();
            disk_job();
        } else {
            A.init_failed = 1;
            A.init_rc = j->rc;
        }
        break;
    case J_CHECK:
        A.cur = NULL;
        A.pending_check = 0;
        A.check_have = 1;
        A.check_rc = j->rc;
        A.answers = j->chk.answers;
        A.n_no_conn = j->chk.n_no_conn;
        A.n_other_id = j->chk.n_other_id;
        A.too_soon = j->chk.too_soon;
        A.check_done = now_s();
        snprintf(A.check_addr, sizeof(A.check_addr), "%s", j->chk.address);
        net_info();
        if (j->rc == NLCMD_REACHABLE) { A.port_ok = 1; A.port_help = 0; A.closed_n = 0; }
        else { A.port_ok = 0; if (j->rc == NLCMD_NOT_REACHABLE) A.closed_n++; }
        break;                          /* maybe_start() below restarts the node */
    case J_CONSENT:
        A.cur = NULL;
        if (j->rc == NLCMD_OK) {
            free(A.consent_text);
            A.consent_text = j->text;
            A.consent_len = j->len;
            j->text = NULL;
            A.consent_signed = 1;
            A.consent_failed = 0;
            A.consent_page = 0;
            A.page_served = 0;
            /* the program or Windows is ending: nothing more goes to the
             * browser (the text stays in the window for "Copy") */
            if (!A.quitting && !A.session_ending && !A.paste_mode && A.link.token[0] &&
                page_start(A.link.token, A.consent_text, A.consent_len) == 0)
                A.consent_page = 1;
            A.link_have = 0;
            A.s_signed = 1;             /* remembered until the wallet registered */
            /* the node must come back after a restart of the computer between
             * the consent and the wallet's confirmation */
            autostart_default_on();
            settings_save();
        } else if (j->rc == NLCMD_E_ALREADY_REGISTERED) {
            registered_set(1);          /* a lost window.state: the chain knows */
            A.consent_failed = 0;
            A.link_have = 0;
            A.port_help = 0;
        } else if (j->rc == NLCMD_NOT_REACHABLE) {
            A.port_ok = 0;
            A.check_have = 1;
            A.check_rc = NLCMD_NOT_REACHABLE;
            A.closed_n++;
            A.check_done = now_s();
            net_info();
        } else {
            A.consent_failed = 1;
            A.consent_rc = j->rc;
        }
        break;
    case J_RUN_START:
        A.cur = NULL;
        if (j->run != NULL) {
            A.run = j->run;
            A.run_failed = 0;
        } else {
            /* no node came of it. Stopped by the shutdown: no failure. Another
             * reason is one, also during a shutdown that is then cancelled */
            if (!(A.session_stopped && j->rc == NLCMD_STOPPED)) {
                A.run_failed = 1;
                A.run_rc = j->rc;
            }
            A.session_stopped = 0;      /* there is no node it could be about */
        }
        break;
    case J_RUN_STOP:
        A.cur = NULL;
        if (A.ended_self) {             /* a node that ended by itself is a failure */
            A.ended_self = 0;
            if (!A.quitting) {
                A.run_failed = 1;
                A.run_rc = (j->rc == NLCMD_OK || j->rc == NLCMD_STOPPED)
                               ? NLCMD_E_NOT_RUNNING : j->rc;
            }
        } else if (j->rc != NLCMD_STOPPED && j->rc != NLCMD_OK && !A.quitting &&
                   !A.pending_check && !A.pending_consent && !A.session_stopped) {
            A.run_failed = 1;
            A.run_rc = j->rc;
        }
        A.session_stopped = 0;          /* a cancelled shutdown: the rule restarts it */
        pending_go();
        break;
    case J_DISK:
        A.used_bytes = j->used;
        A.used_known = 1;
        break;
    case J_PAGE:
        A.page = NULL;
        A.page_served = j->served;      /* the sentence says "sent" only if it was */
        free(j->response);
        break;
    }
    free(j->text);
    free(j);
    if (A.quitting) quit_step();
    if (A.destroyed) return;            /* quit_step destroyed the window */
    maybe_start();
    refresh();
}

/* ── a link from the wallet (command line or second start) ───────────── */

static void handle_link_text(const char *u8)
{
    nsl_link_t    l;
    nsl_link_rc_t rc;

    if (u8 == NULL || u8[0] == '\0') { show_front(); return; }
    rc = nsl_link_parse(u8, &l);
    if (rc == NSL_E_NOT_OURS) { show_front(); return; }
    if (rc != NSL_LINK_OK) {
        A.link_note = (int)rc;
        A.link_note_unix = now_s();
        show_front();
        refresh();
        return;
    }
    if (A.s_registered) {                 /* nothing to sign: drop the link */
        A.link_note = NSV_NOTE_REGISTERED;
        A.link_note_unix = now_s();
        show_front();
        refresh();
        return;
    }
    if ((A.cur != NULL && A.cur->kind == J_CONSENT) || A.pending_consent) {
        /* a request is being answered. The same wallet on the same chain has
         * pressed "Connect to this computer" again: its newest token is the one
         * the browser waits for, so the answer must carry that one (the page is
         * made when the signing ends, from A.link.token). Any other request: the
         * first one goes on and the user is told. */
        if (nsv_link_during_consent(A.link.owner_hex, A.link.chain_hex,
                                    l.owner_hex, l.chain_hex) == NSV_LINK_NEW_TOKEN) {
            memcpy(A.link.token, l.token, sizeof(A.link.token));
            A.link_unix = now_s();
            A.paste_mode = 0;           /* a browser request exists now */
        } else {
            A.link_note = NSV_NOTE_BUSY;
            A.link_note_unix = now_s();
        }
        show_front();
        refresh();
        return;
    }
    /* a page that still waits for the browser answers an older request; it also
     * holds the one place for a page */
    if (A.page != NULL) atomic_store(&A.page->stop, 1);
    A.link = l;
    A.link_have = 1;
    A.link_unix = now_s();
    A.paste_mode = 0;
    A.paste_open = 0;
    A.consent_failed = 0;
    A.consent_signed = 0;
    A.link_note = 0;
    A.page_served = 0;
    show_front();
    refresh();
}

/* ── the actions of the buttons ──────────────────────────────────────── */

static int confirm_exit(void)
{
    const nsv_dialog_words_t *d = nsv_dialog_words();
    wchar_t *title = wide_of(d->exit_title), *text = wide_of(d->exit_text);
    wchar_t *b1 = wide_of(d->exit_stop), *b2 = wide_of(d->exit_keep);
    TASKDIALOG_BUTTON  btn[2];
    TASKDIALOGCONFIG   cfg;
    int                sel = 0, yes = 0;

    if (title == NULL || text == NULL || b1 == NULL || b2 == NULL) goto out;
    btn[0].nButtonID = 1001; btn[0].pszButtonText = b1;
    btn[1].nButtonID = 1002; btn[1].pszButtonText = b2;
    memset(&cfg, 0, sizeof(cfg));
    cfg.cbSize = sizeof(cfg);
    cfg.hwndParent = IsWindowVisible(A.hwnd) ? A.hwnd : NULL;
    cfg.dwFlags = TDF_ALLOW_DIALOG_CANCELLATION;
    cfg.pszWindowTitle = APP_NAME;
    cfg.pszMainInstruction = title;
    cfg.pszContent = text;
    cfg.pszMainIcon = TD_INFORMATION_ICON;
    cfg.pButtons = btn;
    cfg.cButtons = 2;
    cfg.nDefaultButton = 1002;
    if (SUCCEEDED(TaskDialogIndirect(&cfg, &sel, NULL, NULL))) yes = sel == 1001;
out:
    free(title); free(text); free(b1); free(b2);
    return yes;
}

static void request_exit(void)
{
    if (A.quitting) return;
    if (!confirm_exit()) return;
    A.quitting = 1;
    /* a check or a consent that waits for the node to stop is dropped: the
     * program ends, neither one is started (job_done does not start them) */
    A.pending_check = 0;
    A.pending_consent = 0;
    atomic_store(&A.run_stop, 1);        /* a node that is being started hears this */
    if (A.page != NULL) atomic_store(&A.page->stop, 1);
    if (A.cur != NULL) atomic_store(&A.cur->stop, 1);
    {
        wchar_t *w = wide_of(nsv_dialog_words()->busy_exit);

        if (w != NULL) { SetWindowTextW(A.hwnd, w); free(w); }
    }
    show_front();
    refresh();                           /* "Stopping your node", at once */
    quit_step();
}

static void paste_submit(void)
{
    wchar_t        buf[MAX_PASTE + 1];
    char           u8[MAX_PASTE * 4 + 4], *s;
    nodus_consent_req_t req;
    char           err[128];
    int            n = GetWindowTextW(A.edit, buf, MAX_PASTE);

    if (n < 0) n = 0;
    buf[n] = L'\0';
    if (utf8_of(buf, u8, sizeof(u8)) != 0) u8[0] = '\0';
    s = u8;
    while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') s++;
    for (size_t i = strlen(s); i > 0 && (s[i - 1] == ' ' || s[i - 1] == '\t' ||
                                         s[i - 1] == '\r' || s[i - 1] == '\n'); i--)
        s[i - 1] = '\0';
    if (nodus_consent_req_parse(s, &req, err, sizeof(err)) != 0 || !req.storage ||
        strlen(s) >= NSL_CODE_MAX) {
        A.consent_failed = 1;
        A.consent_rc = req.storage == 0 && s[0] && strstr(s, ":witness:") != NULL
                           ? NLCMD_E_CODE_WITNESS : NLCMD_E_CODE;
        A.paste_open = 0;
        return;
    }
    memset(&A.link, 0, sizeof(A.link));
    A.link.from = NSL_FROM_CONNECT;
    snprintf(A.link.code, sizeof(A.link.code), "%s", s);
    snprintf(A.link.owner_hex, sizeof(A.link.owner_hex), "%s", req.owner_hex);
    snprintf(A.link.chain_hex, sizeof(A.link.chain_hex), "%s", req.chain_hex);
    A.link.expiry = req.expiry;
    A.link_have = 1;
    A.link_unix = now_s();
    A.paste_mode = 1;
    A.paste_open = 0;
    A.consent_failed = 0;
    A.consent_signed = 0;                 /* a new request: ask about it */
}

static void do_action(nsv_act_t act)
{
    char url[160];

    if (A.quitting || A.session_ending) return;   /* nothing is started any more */
    switch (act) {
    case NSV_ACT_SET_UP:
        if (A.cur != NULL) break;
        A.init_failed = 0;
        if (nlcmd_key_folder_state(A.identity_dir) == 0) {
            /* no key at all, so init will make a new one: what window.state
             * remembers belongs to an older key and is forgotten BEFORE the key
             * is written (a program that is killed between the two would
             * otherwise meet the old answers at its next start and skip the copy
             * step of the new key). "Start with Windows" belongs to the
             * computer: it is read first and stays. */
            nsv_memory_t m;

            settings_reload();
            m = memory_get();
            nsv_memory_after_init(1, &m);
            memory_set(&m);
            settings_write();
        }
        if (net_job(J_INIT, NULL) != 0) { A.init_failed = 1; A.init_rc = NLCMD_E_ARGS; }
        break;
    case NSV_ACT_RECONNECT:
        A.wallet_again = 1;
        A.port_help = 0;
        break;
    case NSV_ACT_OPEN_KEY_FOLDER:
        shell_open(A.identity_dir);
        break;
    case NSV_ACT_CONTINUE_KEY:
        if (!A.s_key_ticked) break;
        A.s_key_passed = 1;
        settings_save();
        net_info();
        break;
    case NSV_ACT_OPEN_ROUTER:
        if (A.gateway[0]) { snprintf(url, sizeof(url), "http://%s/", A.gateway); shell_open(url); }
        break;
    case NSV_ACT_CHECK:
        if (A.cur != NULL || A.pending_check || A.pending_consent) break;
        if (A.s_registered) A.port_help = 1;
        net_info();
        if (A.run != NULL) {
            A.pending_check = 1;
            if (run_stop_job() != 0) pending_failed();
        } else {
            check_start();
        }
        break;
    case NSV_ACT_PORT_HELP:
        A.port_help = 1;
        net_info();
        break;
    case NSV_ACT_PORT_BACK:
        if (A.cur != NULL && A.cur->kind == J_CHECK) break;
        A.port_help = 0;
        break;
    case NSV_ACT_PASTE_OPEN:
        A.paste_open = 1;
        SetWindowTextW(A.edit, L"");
        break;
    case NSV_ACT_PASTE_BACK:
        A.paste_open = 0;
        break;
    case NSV_ACT_PASTE_SUBMIT:
        paste_submit();
        break;
    case NSV_ACT_WALLET_YES:
        if (A.cur != NULL || A.pending_check || A.pending_consent || !A.link_have) break;
        if (now_s() - A.link_unix > NSV_LINK_MAX_AGE_S) { A.link_note = NSV_NOTE_OLD; A.link_note_unix = now_s(); A.link_have = 0; break; }
        A.consent_failed = 0;
        if (!A.cfg_ok) { A.consent_failed = 1; A.consent_rc = NLCMD_E_ARGS; break; }
        if (A.run != NULL) {
            /* consent_prepare takes the folder's lock, the running node holds
             * it: stop the node first, as the check does; the job follows when
             * the stop has ended (job_done) */
            snprintf(A.pending_code, sizeof(A.pending_code), "%s", A.link.code);
            A.pending_consent = 1;
            if (run_stop_job() != 0) pending_failed();
        } else if (net_job(J_CONSENT, A.link.code) != 0) {
            A.consent_failed = 1;
            A.consent_rc = NLCMD_E_START;
        }
        break;
    case NSV_ACT_WALLET_NO:
    case NSV_ACT_DISMISS:
        A.link_have = 0;
        A.consent_failed = 0;
        memset(&A.link, 0, sizeof(A.link));
        break;
    case NSV_ACT_COPY_CONSENT:
        if (A.consent_text != NULL) clip_set(A.consent_text);
        break;
    case NSV_ACT_DETAILS:
        A.details_open = 1;
        break;
    case NSV_ACT_DETAILS_CLOSE:
        A.details_open = 0;
        break;
    case NSV_ACT_COPY_SUPPORT: {
        char sup[2048];

        build_facts();
        nsv_support_text(&A.f, sup, sizeof(sup));
        clip_set(sup);
        break;
    }
    case NSV_ACT_RETRY_START:
        A.run_failed = 0;               /* the rule starts it */
        maybe_start();
        break;
    case NSV_ACT_NONE:
    default:
        break;
    }
    refresh();
}

static void do_primary(void)
{
    HWND focus = GetFocus();

    for (int i = 0; i < A.v.n_buttons; i++)
        if (focus == A.btn[i] && A.v.buttons[i].enabled) { do_action(A.act[i]); return; }
    for (int i = 0; i < A.v.n_buttons; i++)
        if (A.v.buttons[i].primary && A.v.buttons[i].enabled) { do_action(A.act[i]); return; }
}

static void do_escape(void)
{
    if (A.details_open) { do_action(NSV_ACT_DETAILS_CLOSE); return; }
    if (A.paste_open) { do_action(NSV_ACT_PASTE_BACK); return; }
    ShowWindow(A.hwnd, SW_HIDE);
}

/* ── once a second ───────────────────────────────────────────────────── */

static void on_second(void)
{
    int64_t now = now_s();

    if (A.run != NULL) {
        if (nlcmd_run_ended(A.run) && A.cur == NULL) {
            /* frees it; says why it ended. A node that ended because the
             * shutdown that was then cancelled stopped it is no failure: the
             * rule below starts it again. */
            A.ended_self = nsv_ended_is_failure(A.quitting, A.session_stopped);
            if (run_stop_job() != 0) A.ended_self = 0;
        } else {
            nlcmd_state_t st;

            nlcmd_run_state(A.run, &st);
            A.run_state = st;
            A.run_valid = st.valid;
            if (st.valid) {
                int reg = nlcmd_registered_of((nls_state_t)st.state);

                if (reg == 1) registered_set(1);
                else if (reg == 0 && A.s_registered) {
                    /* NOT_REGISTERED, and a node that has left (RELEASED_OUT):
                     * the chain says it is not registered, the files stay, and
                     * the screen offers the way to register again */
                    registered_set(0);
                    A.port_ok = st.port == 1;
                }
                if (st.port == 1) {     /* the running node itself sees it open */
                    A.port_help = 0;
                    A.port_ok = 1;
                }
            }
        }
    }
    maybe_start();
    if (A.set_up && now - A.t_log >= 60) { A.t_log = now; nlcmd_log_look(A.data_dir); }
    if (now - A.t_free >= 10) { A.t_free = now; free_space_read(); }
    if (A.set_up && now - A.t_disk >= 300) { A.t_disk = now; disk_job(); }
    refresh();
}

/* ── the window ──────────────────────────────────────────────────────── */

static void on_paint(HWND hwnd)
{
    PAINTSTRUCT ps;
    HDC         dc = BeginPaint(hwnd, &ps), mem;
    RECT        cr;
    HBITMAP     bmp, old;
    layout_t    lo;
    HBRUSH      br;

    GetClientRect(hwnd, &cr);
    mem = CreateCompatibleDC(dc);
    bmp = CreateCompatibleBitmap(dc, cr.right, cr.bottom);
    old = SelectObject(mem, bmp);
    br = CreateSolidBrush(COL_PANEL);
    FillRect(mem, &cr, br);
    DeleteObject(br);
    if (A.v_have) paint_view(mem, S(CLIENT_W), &A.v, 1, 1, &lo);
    BitBlt(dc, 0, 0, cr.right, cr.bottom, mem, 0, 0, SRCCOPY);
    SelectObject(mem, old);
    DeleteObject(bmp);
    DeleteDC(mem);
    EndPaint(hwnd, &ps);
}

static void on_draw_item(const DRAWITEMSTRUCT *d)
{
    HDC dc = d->hDC;
    RECT r = d->rcItem;
    HBRUSH br = CreateSolidBrush(COL_PANEL);

    FillRect(dc, &r, br);
    DeleteObject(br);
    if (d->CtlID == IDC_TICK) {
        paint_tick(dc, &r, A.v.tick, A.v.tick_on, (d->itemState & ODS_FOCUS) != 0);
    } else {
        int i = (int)d->CtlID - IDC_BTN0;

        if (i >= 0 && i < A.v.n_buttons) {
            wchar_t *ws = wide_of(A.v.buttons[i].label);

            if (ws != NULL)
                paint_button(dc, &r, ws, A.v.buttons[i].primary, A.v.buttons[i].enabled,
                             (d->itemState & ODS_FOCUS) != 0);
            free(ws);
        }
    }
}

static void tray_menu(void)
{
    const nsv_dialog_words_t *d = nsv_dialog_words();
    HMENU    m = CreatePopupMenu();
    wchar_t *head = wide_of(A.v.tray_head), *o = wide_of(d->menu_open);
    wchar_t *au = wide_of(d->menu_autostart), *ex = wide_of(d->menu_exit);
    POINT    pt;

    if (m == NULL) goto out;
    AppendMenuW(m, MF_STRING | MF_GRAYED, 0, head ? head : L"");
    AppendMenuW(m, MF_SEPARATOR, 0, NULL);
    AppendMenuW(m, MF_STRING, IDM_OPEN, o ? o : L"");
    AppendMenuW(m, MF_STRING | (autostart_is_on() ? MF_CHECKED : 0), IDM_AUTOSTART, au ? au : L"");
    AppendMenuW(m, MF_STRING, IDM_EXIT, ex ? ex : L"");
    SetMenuDefaultItem(m, IDM_OPEN, FALSE);
    GetCursorPos(&pt);
    SetForegroundWindow(A.hwnd);
    TrackPopupMenu(m, TPM_RIGHTBUTTON | TPM_BOTTOMALIGN, pt.x, pt.y, 0, A.hwnd, NULL);
    PostMessageW(A.hwnd, WM_NULL, 0, 0);
    DestroyMenu(m);
out:
    free(head); free(o); free(au); free(ex);
}

static void dark_title(HWND hwnd)
{
    typedef HRESULT (WINAPI *set_attr_fn)(HWND, DWORD, LPCVOID, DWORD);
    /* a system library only from the system folder, never from the folder of
     * the program or the current folder */
    HMODULE     dm = LoadLibraryExW(L"dwmapi.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    set_attr_fn fn = dm ? (set_attr_fn)(void *)GetProcAddress(dm, "DwmSetWindowAttribute") : NULL;
    BOOL        on = TRUE;

    if (fn != NULL) {
        fn(hwnd, 20, &on, sizeof(on));        /* DWMWA_USE_IMMERSIVE_DARK_MODE */
        fn(hwnd, 19, &on, sizeof(on));        /* the same, before Windows 10 20H1 */
    }
    if (dm != NULL) FreeLibrary(dm);
}

static void controls_create(HWND hwnd)
{
    for (int i = 0; i < NSV_BUTTONS; i++)
        A.btn[i] = CreateWindowExW(0, L"BUTTON", L"", WS_CHILD | WS_TABSTOP | BS_OWNERDRAW,
                                   0, 0, 10, 10, hwnd, (HMENU)(INT_PTR)(IDC_BTN0 + i),
                                   A.inst, NULL);
    A.tick = CreateWindowExW(0, L"BUTTON", L"", WS_CHILD | WS_TABSTOP | BS_OWNERDRAW,
                             0, 0, 10, 10, hwnd, (HMENU)(INT_PTR)IDC_TICK, A.inst, NULL);
    A.edit = CreateWindowExW(0, L"EDIT", L"", WS_CHILD | WS_TABSTOP | ES_MULTILINE |
                             ES_AUTOVSCROLL, 0, 0, 10, 10, hwnd, (HMENU)(INT_PTR)IDC_EDIT,
                             A.inst, NULL);
    SendMessageW(A.edit, WM_SETFONT, (WPARAM)A.font[F_MONO], TRUE);
    SendMessageW(A.edit, EM_SETLIMITTEXT, MAX_PASTE, 0);
}

/* The session is over and a worker still has the node (it stops it, or starts
 * it): wait for the worker, NLCMD_STOP_MAX_S and a second, so the node signs off;
 * a node that was started meanwhile is stopped and waited for here. */
static void session_wait_job(void)
{
    job_t *j = A.cur;

    if (j == NULL || (j->kind != J_RUN_STOP && j->kind != J_RUN_START)) return;
    for (unsigned i = 0; i < (NLCMD_STOP_MAX_S + 1u) * 20u && !atomic_load(&j->finished); i++)
        Sleep(50);
    if (atomic_load(&j->finished) && j->kind == J_RUN_START && j->run != NULL) {
        nlcmd_run_stop(j->run);
        (void)nlcmd_run_wait(j->run);
        nlcmd_run_free(j->run);
        j->run = NULL;
        j->rc = NLCMD_STOPPED;          /* session_stopped is set: no failure */
    }
}

static LRESULT CALLBACK wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_CREATE:
        A.hwnd = hwnd;
        A.dpi_native = A.dpi = dpi_of(hwnd);
        fonts_make();
        controls_create(hwnd);
        dark_title(hwnd);
        return 0;
    case WM_ERASEBKGND:
        return 1;
    case WM_PAINT:
        on_paint(hwnd);
        return 0;
    case WM_DRAWITEM:
        on_draw_item((const DRAWITEMSTRUCT *)lp);
        return TRUE;
    case WM_CTLCOLOREDIT:
        SetTextColor((HDC)wp, COL_TEXT);
        SetBkColor((HDC)wp, COL_FIELD);
        return (LRESULT)A.field_brush;
    case WM_COMMAND: {
        int id = LOWORD(wp);

        if (id >= IDC_BTN0 && id < IDC_BTN0 + NSV_BUTTONS && HIWORD(wp) == BN_CLICKED)
            do_action(A.act[id - IDC_BTN0]);
        else if (id == IDC_TICK && HIWORD(wp) == BN_CLICKED) {
            A.s_key_ticked = !A.s_key_ticked;
            settings_save();
            refresh();
        } else if (id == IDM_OPEN) show_front();
        else if (id == IDM_AUTOSTART) {
            int on = !autostart_is_on();

            A.s_autostart = on;
            autostart_apply(on);
            settings_save();
        } else if (id == IDM_EXIT) request_exit();
        return 0;
    }
    case WM_TIMER:
        if (wp == TIMER_SECOND) on_second();
        return 0;
    case WM_APP_JOB:
        job_done((job_t *)lp);
        return 0;
    case WM_APP_TRAY:
        /* version 4: one left click is NIN_SELECT (not also WM_LBUTTONUP), one
         * right click is WM_CONTEXTMENU (not also WM_RBUTTONUP) */
        switch (LOWORD(lp)) {
        case NIN_SELECT: case NIN_KEYSELECT: case NIN_BALLOONUSERCLICK:
            show_front();
            break;
        case WM_CONTEXTMENU:
            tray_menu();
            break;
        }
        return 0;
    case WM_COPYDATA: {
        const COPYDATASTRUCT *cds = (const COPYDATASTRUCT *)lp;

        if (cds != NULL && cds->dwData == COPYDATA_MAGIC && cds->lpData != NULL &&
            cds->cbData >= 1 && cds->cbData <= LINK_ARG_MAX &&
            ((const char *)cds->lpData)[cds->cbData - 1] == '\0')
            handle_link_text((const char *)cds->lpData);
        return TRUE;
    }
    case WM_CLOSE:
        ShowWindow(hwnd, SW_HIDE);
        if (!A.s_balloon && A.tray_on) {
            A.s_balloon = 1;
            settings_save();
            tray_balloon();
        }
        return 0;
    case WM_DPICHANGED:
        A.dpi_native = A.dpi = HIWORD(wp);
        fonts_make();
        {
            const RECT *r = (const RECT *)lp;

            SetWindowPos(hwnd, NULL, r->left, r->top, r->right - r->left,
                         r->bottom - r->top, SWP_NOZORDER | SWP_NOACTIVATE);
        }
        A.v_have = 0;
        SendMessageW(A.edit, WM_SETFONT, (WPARAM)A.font[F_MONO], TRUE);
        refresh();
        return 0;
    case WM_QUERYENDSESSION:
        /* in EVERY case the session is marked as ending (also while a start
         * job runs): the rule starts nothing until WM_ENDSESSION says whether
         * it really ends. A node that exists, or is being started (it hears
         * the stop flag), is stopped for the shutdown and its end is no
         * failure. */
        A.session_ending = 1;
        atomic_store(&A.run_stop, 1);
        if (A.run != NULL || (A.cur != NULL && A.cur->kind == J_RUN_START))
            A.session_stopped = 1;
        if (A.run != NULL) nlcmd_run_stop(A.run);
        return TRUE;
    case WM_ENDSESSION:
        /* wp FALSE: the shutdown was cancelled. The state "session ending" ends;
         * the node that was stopped for it ends and is freed by on_second (no
         * failure: session_stopped), and the rule starts it again; a check or a
         * consent that waited goes on. wp TRUE: the session is over:
         * session_ending stays for good, so the rule, pending_go and the buttons
         * start nothing any more. */
        if (!wp) {
            A.session_ending = 0;
            pending_go();
            refresh();
            return 0;
        }
        A.session_ending = 1;
        session_wait_job();
        if (A.run != NULL) {
            nlcmd_run_stop(A.run);
            (void)nlcmd_run_wait(A.run);
            nlcmd_run_free(A.run);
            A.run = NULL;
        }
        return 0;
    case WM_DESTROY:
        if (A.tray_on) {
            NOTIFYICONDATAW nid;

            memset(&nid, 0, sizeof(nid));
            nid.cbSize = sizeof(nid);
            nid.hWnd = hwnd;
            nid.uID = 1;
            Shell_NotifyIconW(NIM_DELETE, &nid);
            A.tray_on = 0;
        }
        if (A.run != NULL) {                       /* never leave it running  */
            atomic_store(&A.run_stop, 1);
            nlcmd_run_stop(A.run);
            (void)nlcmd_run_wait(A.run);
            nlcmd_run_free(A.run);
            A.run = NULL;
        }
        A.destroyed = 1;                           /* nothing uses the window now */
        PostQuitMessage(0);
        return 0;
    default:
        if (A.msg_taskbar != 0 && msg == A.msg_taskbar) {
            A.tray_on = 0;
            A.last_tray_tip[0] = '\0';
            tray_update();
            return 0;
        }
        break;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

/* ── the sample screens (a test only: --self-test-screens <folder>) ──── */

static void sample_base(nsv_facts_t *f)
{
    nsv_facts_init(f);
    f->now = 1767000000;
    f->free_known = 1;
    f->free_bytes = 412ull << 30;
    f->used_known = 1;
    f->used_bytes = 44ull << 30;
    snprintf(f->identity_dir, sizeof(f->identity_dir), "C:\\Users\\Ayse\\Nodus Storage\\identity");
    snprintf(f->data_dir, sizeof(f->data_dir), "C:\\Users\\Ayse\\Nodus Storage");
    snprintf(f->version, sizeof(f->version), "%s", NODUS_VERSION_STRING);
    snprintf(f->own_ip, sizeof(f->own_ip), "192.168.1.34");
    snprintf(f->gateway, sizeof(f->gateway), "192.168.1.1");
    memset(f->link_owner_hex, '0', 128);
    memcpy(f->link_owner_hex, "2f0d", 4);
    memcpy(f->link_owner_hex + 124, "a91c", 4);
    f->link_owner_hex[128] = '\0';
}

static void sample_node(nsv_facts_t *f)
{
    sample_base(f);
    f->set_up = f->key_confirmed = f->key_passed = f->registered = 1;
    f->run_valid = 1;
    f->run.valid = 1;
    f->run.state = NLS_ST_ACTIVE;
    f->run.port = 1;
    f->run.port_since_unix = f->now - 7200;
    f->run.files_held = f->run.files_assigned = 54;
    f->run.last_block = 1436118;
    f->run.last_block_unix = f->now - 40;
    f->run.block_ms = 4700;        /* the sample pace: the times on the screens */
}

static const char *sample_facts(int i, nsv_facts_t *f)
{
    sample_base(f);
    switch (i) {
    case 0:  return "welcome";
    case 1:  f->init_failed = 1; f->init_rc = NLCMD_E_DISK; return "welcome-error";
    case 2:  f->set_up = 1; return "key";
    case 3:  f->set_up = 1; f->key_confirmed = 1; return "key-ticked";
    case 4:  f->set_up = 1; f->key_confirmed = f->key_passed = 1; return "port-first";
    case 5:  f->set_up = f->key_confirmed = f->key_passed = 1; f->check_busy = 1; return "port-checking";
    case 6:  f->set_up = f->key_confirmed = f->key_passed = 1; f->check_have = 1;
             f->check_rc = NLCMD_NOT_REACHABLE; f->check_n_no_conn = 4; f->check_closed_n = 1;
             return "port-closed";
    case 7:  f->set_up = f->key_confirmed = f->key_passed = 1; f->check_have = 1;
             f->check_rc = NLCMD_NOT_REACHABLE; f->check_n_no_conn = 4; f->check_closed_n = 2;
             snprintf(f->check_address, sizeof(f->check_address), "84.51.2.9:4004");
             return "port-closed-twice";
    case 8:  f->set_up = f->key_confirmed = f->key_passed = 1; f->check_have = 1;
             f->check_rc = NLCMD_NOT_ENOUGH_ANSWERS; f->check_too_soon = 1;
             f->check_done_unix = f->now - 20; return "port-too-soon";
    case 9:  f->set_up = f->key_confirmed = f->key_passed = f->port_ok = 1; return "wallet-waiting";
    case 10: f->set_up = f->key_confirmed = f->key_passed = f->port_ok = 1; f->link_have = 1;
             f->link_unix = f->now - 30; return "wallet-ask";
    case 11: f->set_up = f->key_confirmed = f->key_passed = f->port_ok = 1; f->consent_busy = 1;
             return "wallet-signing";
    case 12: f->set_up = f->key_confirmed = f->key_passed = f->port_ok = 1; f->consent_signed = 1;
             f->consent_page = 1; f->page_served = 1; return "wallet-go-back";
    case 13: f->set_up = f->key_confirmed = f->key_passed = f->port_ok = 1; f->paste_open = 1;
             return "wallet-paste";
    case 14: f->set_up = f->key_confirmed = f->key_passed = f->port_ok = 1; f->consent_failed = 1;
             f->consent_rc = NLCMD_E_EXPIRED; return "wallet-refused";
    case 15: sample_node(f); f->run.files_held = 31; return "getting-files";
    case 16: sample_node(f); return "working";
    case 17: sample_node(f); f->details_open = 1; return "details";
    case 18: sample_node(f); f->run.port = 2; f->run.port_since_unix = f->now - 2100;
             f->run.closed_since_unix = f->now - 2100; return "port-closed-35min";
    case 19: sample_node(f); f->run.port = 2; f->run.port_since_unix = f->now - 5 * 3600;
             f->run.closed_since_unix = f->now - 5 * 3600; return "port-closed-5h";
    case 20: sample_node(f); f->run.disk_trouble = 1; return "disk-full";
    case 21: sample_node(f); f->run.no_network = 1; return "no-network";
    case 22: sample_node(f); f->run.update_required = 1; return "update-required";
    case 23: sample_node(f); f->run.locked = 1; return "locked";
    case 24: sample_node(f); f->run.skipped = 1; return "skipped";
    case 25: sample_node(f); f->run.state = NLS_ST_EXITING; return "leaving";
    case 26: sample_node(f); f->run.state = NLS_ST_RELEASED_OUT; return "released";
    case 27: sample_node(f); f->run.state = NLS_ST_WAITING; return "waiting-for-files";
    case 28: sample_node(f); f->run_failed = 1; f->run_rc = NLCMD_E_START; return "start-failed";
    case 29: f->set_up = f->key_confirmed = f->key_passed = 1; f->signed_before = 1;
             return "wallet-finish-after-restart";
    case 30: sample_node(f); f->port_help = 1; f->run.port = 2; f->run.port_since_unix = f->now - 2100;
             f->run.closed_since_unix = f->now - 2100;
             f->check_have = 1; f->check_rc = NLCMD_NOT_REACHABLE; f->check_n_no_conn = 4;
             f->check_closed_n = 2; snprintf(f->check_address, sizeof(f->check_address), "84.51.2.9:4004");
             return "port-help-registered";
    case 31: sample_node(f); f->quitting = 1; return "stopping";
    case 32: sample_node(f); f->registered = 0; f->run.state = NLS_ST_RELEASED_OUT;
             f->run.port = 2; f->run.closed_since_unix = f->now - 3600;
             return "released-out-connect-again";
    case 33: f->set_up = f->key_confirmed = f->key_passed = 1; f->signed_before = 1;
             f->check_have = 1; f->check_rc = NLCMD_NOT_REACHABLE; f->check_closed_n = 1;
             f->run_failed = 1; f->run_rc = NLCMD_E_START; return "start-failed-signed-port-closed";
    case 34: sample_node(f); f->run.files_held = 31; f->run.grace_until = f->run.last_block + 3000;
             return "getting-files-in-grace";
    case 35: f->set_up = f->key_confirmed = f->key_passed = f->port_ok = 1; f->consent_busy = 1;
             f->link_have = 1; f->link_unix = f->now - 20; f->link_note = NSV_NOTE_BUSY;
             f->link_note_unix = f->now - 5; return "wallet-signing-second-request";
    case 36: f->set_up = f->key_confirmed = f->key_passed = f->port_ok = 1; f->consent_signed = 1;
             f->consent_page = 1; f->page_served = 0; return "wallet-go-back-page-not-fetched";
    /* the storage-offline rule (chain setting 28, the sample limit 24): the
     * sentences the operator is shown as pictures before the program is
     * released (plan 4.1). The samples above keep the old rule. */
    case 37: sample_node(f); f->run.files_held = 31; f->run.grace_until = f->run.last_block + 3000;
             f->run.fail_limit = 24; f->run.rule_new = 1;
             return "new-rule-getting-files-in-grace";
    case 38: sample_node(f); f->run.skipped = 1; f->run.fail_limit = 24; f->run.rule_new = 1;
             return "new-rule-skipped";
    case 39: sample_node(f); f->run.port = 2; f->run.port_since_unix = f->now - 5 * 3600;
             f->run.closed_since_unix = f->now - 5 * 3600;
             f->run.fail_limit = 24; f->run.rule_new = 1;
             return "new-rule-port-closed-5h";
    case 40: sample_node(f); f->run.port = 2; f->run.port_since_unix = f->now - 30 * 3600;
             f->run.closed_since_unix = f->now - 30 * 3600;
             f->run.fail_limit = 24; f->run.rule_new = 1;
             return "new-rule-port-closed-30h";
    case 41: sample_node(f); f->run.state = NLS_ST_SKIPPED; f->run.skipped = 1; f->run.port = 2;
             f->run.port_since_unix = f->now - 40 * 3600;
             f->run.closed_since_unix = f->now - 40 * 3600; f->run.files_assigned = 0;
             f->run.files_held = 0; f->run.files_last = 54;
             f->run.fail_limit = 24; f->run.rule_new = 1;
             return "new-rule-skipped-port-closed";
    case 42: sample_node(f); f->run.port = 2; f->run.port_since_unix = f->now - 2100;
             f->run.closed_since_unix = f->now - 2100;
             f->run.grace_until = f->run.last_block + 3000;
             f->run.fail_limit = 24; f->run.rule_new = 1;
             return "new-rule-port-closed-in-grace";
    default: return NULL;
    }
}

static int bmp_write(const wchar_t *path, const uint32_t *px, int w, int h)
{
    FILE *f = _wfopen(path, L"wb");
    BITMAPFILEHEADER fh;
    BITMAPINFOHEADER ih;

    if (f == NULL) return -1;
    memset(&fh, 0, sizeof(fh));
    memset(&ih, 0, sizeof(ih));
    fh.bfType = 0x4D42;
    fh.bfOffBits = sizeof(fh) + sizeof(ih);
    fh.bfSize = fh.bfOffBits + (DWORD)(w * h * 4);
    ih.biSize = sizeof(ih);
    ih.biWidth = w; ih.biHeight = h; ih.biPlanes = 1; ih.biBitCount = 32;
    fwrite(&fh, sizeof(fh), 1, f);
    fwrite(&ih, sizeof(ih), 1, f);
    for (int y = h - 1; y >= 0; y--) fwrite(px + (size_t)y * (size_t)w, 4, (size_t)w, f);
    return fclose(f) == 0 ? 0 : -1;
}

/* the window as the drawings show it: a caption bar and the screen, at the
 * scale pick_dpi() chooses for a monitor of `native` dpi whose window may use
 * `avail` client pixels (the same rule as the live window). *content gets the
 * height of the screen at the scale chosen. */
static int sample_render(const wchar_t *path, const nsv_view_t *v, int native,
                         int avail, int *content)
{
    HDC      sdc = GetDC(NULL), dc = CreateCompatibleDC(sdc);
    layout_t lo;
    int      W, bar, H;
    BITMAPINFO bi;
    void    *bits = NULL;
    HBITMAP  bmp, old;
    RECT     r;
    HBRUSH   br;
    int      rc = -1;

    pick_dpi(dc, v, native, avail, &lo);
    W = S(CLIENT_W);
    bar = S(34);
    H = lo.height;
    if (content != NULL) *content = H;
    if (H < S(300)) H = S(300);
    memset(&bi, 0, sizeof(bi));
    bi.bmiHeader.biSize = sizeof(bi.bmiHeader);
    bi.bmiHeader.biWidth = W;
    bi.bmiHeader.biHeight = -(H + bar);
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    bmp = CreateDIBSection(sdc, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    if (bmp != NULL && bits != NULL) {
        old = SelectObject(dc, bmp);
        r.left = 0; r.top = 0; r.right = W; r.bottom = H + bar;
        br = CreateSolidBrush(COL_PANEL);
        FillRect(dc, &r, br);
        DeleteObject(br);
        r.bottom = bar;
        br = CreateSolidBrush(mix(COL_PANEL, RGB(0, 0, 0), 25));
        FillRect(dc, &r, br);
        DeleteObject(br);
        {
            RECT m = { S(12), S(10), S(26), S(24) };

            round_box(dc, &m, S(3), COL_LIME, CLR_INVALID);
            draw_block(dc, F_SMALL, COL_MUTED, S(34), S(8), W - S(120), "Nodus Storage", 1);
            draw_block(dc, F_SMALL, COL_MUTED, W - S(90), S(8), S(80), "\xe2\x80\x93  \xe2\x96\xa1  \xc3\x97", 1);
        }
        SetViewportOrgEx(dc, 0, bar, NULL);
        paint_view(dc, W, v, 1, 0, &lo);
        SetViewportOrgEx(dc, 0, 0, NULL);
        GdiFlush();
        rc = bmp_write(path, (const uint32_t *)bits, W, H + bar);
        SelectObject(dc, old);
    }
    if (bmp != NULL) DeleteObject(bmp);
    DeleteDC(dc);
    ReleaseDC(NULL, sdc);
    return rc;
}

static int sample_file(const wchar_t *folder, const char *file, wchar_t *path, size_t cap)
{
    wchar_t *wn = wide_of(file);

    if (wn == NULL) return -1;
    _snwprintf(path, cap, L"%ls\\%ls", folder, wn);
    free(wn);
    return 0;
}

static int self_test_screens(const wchar_t *folder)
{
    int        failed = 0, tallest = 0, nsamples = 0;
    nsv_view_t tall;
    static const struct { int dpi, work_w, work_h; const char *name; } k_small[2] = {
        { 120, 1366, 728,  "screen-%02d-tallest-1366x728-at-125.bmp" },
        { 192, 1920, 1040, "screen-%02d-tallest-1920x1040-at-200.bmp" },
    };

    A.dpi = 96;
    fonts_make();
    memset(&tall, 0, sizeof(tall));
    for (int i = 0;; i++) {
        nsv_facts_t f;
        nsv_view_t  v;
        const char *name = sample_facts(i, &f);
        wchar_t     path[1200];
        char        file[96];
        int         content = 0;

        if (name == NULL) break;
        nsv_compute(&f, &v);
        snprintf(file, sizeof(file), "screen-%02d-%s.bmp", i + 1, name);
        if (sample_file(folder, file, path, sizeof(path) / sizeof(path[0])) != 0) { failed++; continue; }
        if (sample_render(path, &v, 96, 100000, &content) != 0) failed++;
        if (content > tallest) { tallest = content; tall = v; }
        nsamples = i + 1;
    }
    /* the tallest screen again on two small work areas: it must fit */
    for (int k = 0; k < 2; k++) {
        wchar_t path[1200];
        char    file[96];
        int     nc = MulDiv(40, k_small[k].dpi, 96);       /* caption and frame */
        int     content = 0;

        snprintf(file, sizeof(file), k_small[k].name, nsamples + 1 + k);
        if (sample_file(folder, file, path, sizeof(path) / sizeof(path[0])) != 0) { failed++; continue; }
        if (sample_render(path, &tall, k_small[k].dpi, k_small[k].work_h - nc, &content) != 0)
            failed++;
    }
    for (int i = 0; i < F_COUNT; i++) if (A.font[i] != NULL) DeleteObject(A.font[i]);
    return failed == 0 ? 0 : 1;
}

/* ── start-up ────────────────────────────────────────────────────────── */

static int paths_init(void)
{
    const wchar_t *prof = _wgetenv(L"USERPROFILE");
    char           p8[900];

    if (prof == NULL || prof[0] == L'\0') return -1;
    if (utf8_of(prof, p8, sizeof(p8)) != 0) return -1;
    snprintf(A.data_dir, sizeof(A.data_dir), "%s\\Nodus Storage", p8);
    snprintf(A.identity_dir, sizeof(A.identity_dir), "%s\\identity", A.data_dir);
    return 0;
}

static int cfg_init(void)
{
    char *av[2];

    av[0] = "--data";
    av[1] = A.data_dir;
    A.args = calloc(1, sizeof(*A.args));
    if (A.args == NULL) return -1;
    memset(&A.cfg, 0, sizeof(A.cfg));
    if (light_parse_args(2, av, 0, true, true, false, A.args) == 0) {
        A.cfg_ok = 1;
    } else {                                     /* init needs no node list */
        memset(A.args, 0, sizeof(*A.args));
        if (light_parse_args(2, av, 0, false, false, false, A.args) != 0) return -1;
        A.cfg_ok = 0;
    }
    A.cfg.data_dir = A.args->data_dir;
    A.cfg.args = A.args;
    if (light_hex_decode_exact(A.args->chain_id_hex, A.cfg.chain_id, 32) != 0) {
        A.cfg_ok = 0;
        return -1;
    }
    return 0;
}

static void set_up_detect(void)
{
    char *db = qgp_platform_join_path(A.data_dir, "storage.db");

    A.set_up = nodus_fs_is_dir(A.identity_dir) == 1 &&
               nlcmd_key_folder_state(A.identity_dir) == 1 &&
               db != NULL && nodus_fs_exists(db);
    free(db);
}

/* A link from the command line, as UTF-8, at most NSL_LINK_MAX + 1 bytes: a
 * longer one stays longer than the limit, so the parser refuses it with a note
 * (the same bound as WM_COPYDATA takes, LINK_ARG_MAX), never in silence. */
static void link_arg(const wchar_t *w, char *out, size_t cap)
{
    char big[8192];

    if (cap < NSL_LINK_MAX + 2) { out[0] = '\0'; return; }
    if (utf8_of(w, big, sizeof(big)) != 0) {      /* more than fits: too long */
        memset(out, 'x', NSL_LINK_MAX + 1);
        memcpy(out, "nodus-storage:connect?", 22);
        out[NSL_LINK_MAX + 1] = '\0';
        return;
    }
    if (strlen(big) > NSL_LINK_MAX + 1) big[NSL_LINK_MAX + 1] = '\0';
    snprintf(out, cap, "%s", big);
}

static int forward_to_first(const char *link8)
{
    HWND first = NULL;

    for (int i = 0; i < 20 && first == NULL; i++) {
        first = FindWindowW(APP_CLASS, NULL);
        if (first == NULL) Sleep(100);
    }
    if (first == NULL) return -1;
    {
        COPYDATASTRUCT cds;
        DWORD_PTR      res = 0;
        const char    *t = link8 != NULL ? link8 : "";

        AllowSetForegroundWindow(ASFW_ANY);
        cds.dwData = COPYDATA_MAGIC;
        cds.cbData = (DWORD)strlen(t) + 1;
        cds.lpData = (PVOID)t;
        SendMessageTimeoutW(first, WM_COPYDATA, 0, (LPARAM)&cds,
                            SMTO_ABORTIFHUNG, 3000, &res);
    }
    return 0;
}

int WINAPI WinMain(HINSTANCE inst, HINSTANCE prev, LPSTR cmd, int show)
{
    int      argc = 0;
    wchar_t **argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    char     link8[LINK_ARG_MAX] = "";
    WNDCLASSEXW wc;
    MSG      msg;
    HANDLE   mutex;
    WSADATA  wsa;
    INITCOMMONCONTROLSEX icc;
    int      icon_px;

    (void)prev; (void)cmd; (void)show;
    /* a library that Windows or a system library loads by its name only is looked
     * for in the system folder, never in the folder this program was started from
     * (often the downloads) or the current folder. The load-time imports are
     * covered by DependentLoadFlags (CMakeLists.txt). */
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32 | LOAD_LIBRARY_SEARCH_USER_DIRS);
    A.inst = inst;
    if (argv != NULL && argc >= 2 && wcscmp(argv[1], L"--link") == 0) {
        /* what the browser's link command hands over: exactly the one argument
         * after --link is the link (a refused one gets its note), and no option
         * is looked at, not even --self-test-screens: a caller that passes raw
         * quotes inside the link cannot add one */
        if (argc >= 3) link_arg(argv[2], link8, sizeof(link8));
    } else {
        for (int i = 1; i < argc; i++) {
            if (wcscmp(argv[i], L"--self-test-screens") == 0 && i + 1 < argc)
                return self_test_screens(argv[i + 1]);
        }
        for (int i = 1; i < argc; i++)
            if (wcscmp(argv[i], L"--tray") == 0) A.start_hidden = 1;
        /* a link without --link is taken only when it is the only argument */
        if (argc == 2 && argv[1][0] != L'-') link_arg(argv[1], link8, sizeof(link8));
    }

    /* ACCESS_DENIED: the first copy runs with other rights (as administrator)
     * and its mutex is not ours to open: it is running all the same */
    mutex = CreateMutexW(NULL, FALSE, APP_MUTEX);
    if ((mutex != NULL && GetLastError() == ERROR_ALREADY_EXISTS) ||
        (mutex == NULL && GetLastError() == ERROR_ACCESS_DENIED)) {
        forward_to_first(link8);
        return 0;
    }
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return 1;
    icc.dwSize = sizeof(icc);
    icc.dwICC = ICC_STANDARD_CLASSES;
    InitCommonControlsEx(&icc);
    light_set_quiet(1);

    if (paths_init() != 0) {
        MessageBoxW(NULL, L"The folder of your Windows account could not be found.",
                    APP_NAME, MB_OK | MB_ICONERROR);
        return 1;
    }
    cfg_init();
    A.s_autostart = -1;
    set_up_detect();
    if (A.set_up) {
        nlcmd_log_open(A.data_dir);
        settings_load();
    }
    scheme_register();
    autostart_refresh();              /* "Start with Windows": its path too */
    net_info();
    free_space_read();

    icon_px = GetSystemMetrics(SM_CXSMICON);
    A.icon[NSV_TRAY_GREEN] = make_icon(icon_px, COL_GOOD);
    A.icon[NSV_TRAY_YELLOW] = make_icon(icon_px, COL_WARN);
    A.icon[NSV_TRAY_RED] = make_icon(icon_px, COL_BAD);
    A.field_brush = CreateSolidBrush(COL_FIELD);
    A.msg_taskbar = RegisterWindowMessageW(L"TaskbarCreated");

    memset(&wc, 0, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = wnd_proc;
    wc.hInstance = inst;
    wc.hIcon = LoadIconW(inst, MAKEINTRESOURCEW(1));
    wc.hIconSm = wc.hIcon;
    wc.hCursor = LoadCursorW(NULL, (LPCWSTR)IDC_ARROW);
    wc.lpszClassName = APP_CLASS;
    if (!RegisterClassExW(&wc)) return 1;
    A.dpi_native = A.dpi = dpi_of(NULL);
    A.hwnd = CreateWindowExW(WS_EX_CONTROLPARENT, APP_CLASS, APP_NAME,
                             WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX |
                             WS_CLIPCHILDREN,
                             CW_USEDEFAULT, CW_USEDEFAULT, S(CLIENT_W) + 40, S(560),
                             NULL, NULL, inst, NULL);
    if (A.hwnd == NULL) return 1;

    /* a second start's WM_COPYDATA also reaches a copy that runs with other
     * rights (the browser opens the link as the normal user) */
    ChangeWindowMessageFilterEx(A.hwnd, WM_COPYDATA, MSGFLT_ALLOW, NULL);
    maybe_start();                    /* registered, or signed and not yet registered */
    if (A.set_up) disk_job();
    if (link8[0]) handle_link_text(link8);
    if (!A.start_hidden || link8[0]) ShowWindow(A.hwnd, SW_SHOW);
    refresh();
    SetTimer(A.hwnd, TIMER_SECOND, 1000, NULL);

    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        if (msg.message == WM_KEYDOWN && (msg.wParam == VK_RETURN || msg.wParam == VK_ESCAPE) &&
            (msg.hwnd == A.hwnd || IsChild(A.hwnd, msg.hwnd))) {
            if (msg.wParam == VK_ESCAPE) { do_escape(); continue; }
            if (msg.hwnd == A.edit) { do_action(NSV_ACT_PASTE_SUBMIT); continue; }
            do_primary();
            continue;
        }
        if (!IsDialogMessageW(A.hwnd, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    for (int i = 0; i < 3; i++) if (A.icon[i] != NULL) DestroyIcon(A.icon[i]);
    WSACleanup();
    return (int)msg.wParam;
}
