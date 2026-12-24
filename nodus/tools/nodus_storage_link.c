/**
 * @file nodus_storage_link.c
 * @brief See nodus_storage_link.h.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "nodus_storage_link.h"

#include "client/nodus_consent_req.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The Connect site (contract section 3 and its correction of 2026-12-25: the
 * only surface). Compiled in: a return address is never read from the link. */
const nsl_sites_t nsl_sites_fixed = { "https://connect.nodusnetwork.io" };

/* ── small helpers ───────────────────────────────────────────────────── */

static int lower(int c)
{
    return (c >= 'A' && c <= 'Z') ? c + ('a' - 'A') : c;
}

static int is_lower_hex(const char *s, size_t n)
{
    for (size_t i = 0; i < n; i++)
        if (!((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'f')))
            return 0;
    return 1;
}

static int hexval(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Percent-decode s[0..n) into out (cap includes the NUL). A decoded NUL, a
 * bad escape or an output that does not fit: -1. */
static long pct_decode(const char *s, size_t n, char *out, size_t cap)
{
    size_t o = 0;

    for (size_t i = 0; i < n; i++) {
        int c = (unsigned char)s[i];

        if (c == '%') {
            int h, l;

            if (i + 2 >= n) return -1;
            h = hexval((unsigned char)s[i + 1]);
            l = hexval((unsigned char)s[i + 2]);
            if (h < 0 || l < 0) return -1;
            c = h * 16 + l;
            if (c == 0) return -1;
            i += 2;
        }
        if (o + 1 >= cap) return -1;
        out[o++] = (char)c;
    }
    out[o] = '\0';
    return (long)o;
}

/* ── the link ────────────────────────────────────────────────────────── */

typedef struct {
    const char *p;
    size_t      n;
    int         seen;
} span_t;

nsl_link_rc_t nsl_link_parse(const char *text, nsl_link_t *out)
{
    static const char scheme[] = "nodus-storage:";
    static const char path[]   = "connect?";
    span_t  v = {0}, from = {0}, t = {0}, code = {0};
    int     dup = 0, syntax = 0;
    size_t  len, i;
    char    buf[NSL_CODE_MAX + 8];
    long    n;
    nodus_consent_req_t req;
    char    err[128];

    if (out != NULL) memset(out, 0, sizeof(*out));
    if (text == NULL || out == NULL) return NSL_E_NOT_OURS;
    for (i = 0; i < sizeof(scheme) - 1; i++)
        if (text[i] == '\0' || lower((unsigned char)text[i]) != scheme[i])
            return NSL_E_NOT_OURS;
    if (strncmp(text + i, path, sizeof(path) - 1) != 0) return NSL_E_NOT_OURS;
    for (len = 0; len <= NSL_LINK_MAX && text[len] != '\0'; len++) {}
    if (len > NSL_LINK_MAX) return NSL_E_TOO_LONG;

    /* the parameters, as spans of the text; judged below in a fixed order */
    i += sizeof(path) - 1;
    for (; i < len; i++) {
        size_t      e = i, eq;
        span_t     *slot = NULL;

        while (e < len && text[e] != '&') e++;
        for (eq = i; eq < e && text[eq] != '='; eq++) {}
        if (eq == e) {                       /* no '=' (or an empty part)     */
            syntax = 1;
        } else {
            size_t kl = eq - i;

            if (kl == 1 && text[i] == 'v') slot = &v;
            else if (kl == 4 && strncmp(text + i, "from", 4) == 0) slot = &from;
            else if (kl == 1 && text[i] == 't') slot = &t;
            else if (kl == 4 && strncmp(text + i, "code", 4) == 0) slot = &code;
            if (slot != NULL) {
                if (slot->seen) dup = 1;
                slot->seen = 1;
                slot->p = text + eq + 1;
                slot->n = e - eq - 1;
            }                                /* an unknown name is ignored    */
        }
        i = e;                               /* the loop steps over the '&'   */
    }
    if (len > sizeof(scheme) - 1 + sizeof(path) - 1 && text[len - 1] == '&')
        syntax = 1;                          /* an empty part at the end      */

    /* v first: another version needs another program, whatever else is wrong */
    if (v.seen && !dup) {
        n = pct_decode(v.p, v.n, buf, sizeof(buf));
        if (n != 1 || buf[0] != '1') return NSL_E_VERSION;
    }
    if (syntax) return NSL_E_SYNTAX;
    if (dup) return NSL_E_DUPLICATE;
    if (!v.seen || !from.seen || !t.seen || !code.seen) return NSL_E_MISSING;

    n = pct_decode(from.p, from.n, buf, sizeof(buf));
    if (n == 7 && strcmp(buf, "connect") == 0) out->from = NSL_FROM_CONNECT;
    else { memset(out, 0, sizeof(*out)); return NSL_E_FROM; }

    n = pct_decode(t.p, t.n, buf, sizeof(buf));
    if (n != (long)NSL_TOKEN_HEX || !is_lower_hex(buf, NSL_TOKEN_HEX)) {
        memset(out, 0, sizeof(*out));
        return NSL_E_TOKEN;
    }
    memcpy(out->token, buf, NSL_TOKEN_HEX + 1);

    n = pct_decode(code.p, code.n, out->code, sizeof(out->code));
    if (n <= 0 ||
        nodus_consent_req_parse(out->code, &req, err, sizeof(err)) != 0 ||
        !req.storage) {
        memset(out, 0, sizeof(*out));
        return NSL_E_CODE;
    }
    memcpy(out->owner_hex, req.owner_hex, sizeof(out->owner_hex));
    memcpy(out->chain_hex, req.chain_hex, sizeof(out->chain_hex));
    out->expiry = req.expiry;
    return NSL_LINK_OK;
}

/* ── base64url ───────────────────────────────────────────────────────── */

static const char k_b64[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

size_t nsl_b64url_len(size_t n)
{
    return (n / 3) * 4 + (n % 3 == 0 ? 0 : (n % 3) + 1);
}

size_t nsl_b64url_encode(const uint8_t *in, size_t n, char *out, size_t cap)
{
    size_t need = nsl_b64url_len(n), o = 0, i = 0;

    if (cap < need + 1) return 0;
    for (; i + 3 <= n; i += 3) {
        uint32_t w = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) |
                     in[i + 2];
        out[o++] = k_b64[(w >> 18) & 63];
        out[o++] = k_b64[(w >> 12) & 63];
        out[o++] = k_b64[(w >> 6) & 63];
        out[o++] = k_b64[w & 63];
    }
    if (n - i == 1) {
        uint32_t w = (uint32_t)in[i] << 16;
        out[o++] = k_b64[(w >> 18) & 63];
        out[o++] = k_b64[(w >> 12) & 63];
    } else if (n - i == 2) {
        uint32_t w = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8);
        out[o++] = k_b64[(w >> 18) & 63];
        out[o++] = k_b64[(w >> 12) & 63];
        out[o++] = k_b64[(w >> 6) & 63];
    }
    out[o] = '\0';
    return o;
}

static int b64_val(int c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-') return 62;
    if (c == '_') return 63;
    return -1;
}

long nsl_b64url_decode(const char *in, size_t n, uint8_t *out, size_t cap)
{
    size_t o = 0, i = 0;

    if (n % 4 == 1) return -1;
    for (; i + 4 <= n; i += 4) {
        int a = b64_val((unsigned char)in[i]), b = b64_val((unsigned char)in[i + 1]),
            c = b64_val((unsigned char)in[i + 2]), d = b64_val((unsigned char)in[i + 3]);
        uint32_t w;

        if (a < 0 || b < 0 || c < 0 || d < 0 || o + 3 > cap) return -1;
        w = ((uint32_t)a << 18) | ((uint32_t)b << 12) | ((uint32_t)c << 6) |
            (uint32_t)d;
        out[o++] = (uint8_t)(w >> 16);
        out[o++] = (uint8_t)(w >> 8);
        out[o++] = (uint8_t)w;
    }
    if (n - i == 2) {
        int a = b64_val((unsigned char)in[i]), b = b64_val((unsigned char)in[i + 1]);

        /* the unused bits of the last character must be zero */
        if (a < 0 || b < 0 || (b & 15) != 0 || o + 1 > cap) return -1;
        out[o++] = (uint8_t)((a << 2) | (b >> 4));
    } else if (n - i == 3) {
        int a = b64_val((unsigned char)in[i]), b = b64_val((unsigned char)in[i + 1]),
            c = b64_val((unsigned char)in[i + 2]);

        if (a < 0 || b < 0 || c < 0 || (c & 3) != 0 || o + 2 > cap) return -1;
        out[o++] = (uint8_t)((a << 2) | (b >> 4));
        out[o++] = (uint8_t)(((b & 15) << 4) | (c >> 2));
    }
    return (long)o;
}

/* ── a growing text ──────────────────────────────────────────────────── */

typedef struct {
    char  *p;
    size_t n, cap;
    int    oom;
} sb_t;

static void sb_add(sb_t *s, const char *t, size_t n)
{
    if (s->oom) return;
    if (s->n + n + 1 > s->cap) {
        size_t nc = s->cap ? s->cap : 4096;
        char  *np;

        while (nc < s->n + n + 1) nc *= 2;
        np = realloc(s->p, nc);
        if (np == NULL) { s->oom = 1; return; }
        s->p = np;
        s->cap = nc;
    }
    memcpy(s->p + s->n, t, n);
    s->n += n;
    s->p[s->n] = '\0';
}

static void sb_str(sb_t *s, const char *t)
{
    sb_add(s, t, strlen(t));
}

/* the consent text inside an HTML element: nothing but text can come out */
static void sb_html(sb_t *s, const char *t, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        switch (t[i]) {
        case '&':  sb_str(s, "&amp;"); break;
        case '<':  sb_str(s, "&lt;"); break;
        case '>':  sb_str(s, "&gt;"); break;
        case '"':  sb_str(s, "&quot;"); break;
        case '\'': sb_str(s, "&#39;"); break;
        default:   sb_add(s, t + i, 1);
        }
    }
}

/* ── the page ────────────────────────────────────────────────────────── */

int nsl_nonce_ok(const char *nonce)
{
    size_t n;

    if (nonce == NULL) return 0;
    n = strlen(nonce);
    if (n < 16 || n > 64) return 0;
    for (size_t i = 0; i < n; i++)
        if (b64_val((unsigned char)nonce[i]) < 0) return 0;
    return 1;
}

static int utf8_ok(const uint8_t *s, size_t n)
{
    size_t i = 0;

    while (i < n) {
        uint8_t c = s[i];
        size_t  k;
        uint32_t cp;

        if (c < 0x80) { i++; continue; }
        if (c >= 0xC2 && c <= 0xDF) { k = 1; cp = c & 0x1F; }
        else if (c >= 0xE0 && c <= 0xEF) { k = 2; cp = c & 0x0F; }
        else if (c >= 0xF0 && c <= 0xF4) { k = 3; cp = c & 0x07; }
        else return 0;
        if (i + k >= n) return 0;
        for (size_t j = 1; j <= k; j++) {
            if ((s[i + j] & 0xC0) != 0x80) return 0;
            cp = (cp << 6) | (s[i + j] & 0x3F);
        }
        if ((k == 2 && cp < 0x800) || (k == 3 && cp < 0x10000) ||
            cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) return 0;
        i += k + 1;
    }
    return 1;
}

static int origin_ok(const char *o)
{
    size_t n;

    if (o == NULL || strncmp(o, "https://", 8) != 0) return 0;
    n = strlen(o);
    if (n <= 8 || n > 100) return 0;
    for (size_t i = 8; i < n; i++) {
        char c = o[i];

        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' ||
              c == '-' || c == ':')) return 0;
    }
    return 1;
}

char *nsl_page_build(const char *token, const char *consent,
                     size_t consent_len, const nsl_sites_t *sites,
                     const char *nonce, size_t *len)
{
    sb_t        s = {0};
    const char *origin;
    char       *data = NULL;

    if (len != NULL) *len = 0;
    if (token == NULL || strlen(token) != NSL_TOKEN_HEX ||
        !is_lower_hex(token, NSL_TOKEN_HEX)) return NULL;
    if (consent == NULL || consent_len == 0 || consent_len > NSL_CONSENT_MAX ||
        memchr(consent, '\0', consent_len) != NULL ||
        !utf8_ok((const uint8_t *)consent, consent_len)) return NULL;
    if (!nsl_nonce_ok(nonce) || sites == NULL) return NULL;
    origin = sites->connect;
    if (!origin_ok(origin)) return NULL;

    sb_str(&s, "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">"
               "<meta name=\"viewport\" content=\"width=device-width,"
               "initial-scale=1\"><meta name=\"color-scheme\" content=\"dark "
               "light\"><title>Nodus Storage</title></head><body><main>\n"
               "<h1>Go back to Nodus Connect</h1>\n"
               "<p>Go back to Nodus Connect. If it does not continue by itself, "
               "copy this text and paste it there.</p>\n"
               "<textarea id=\"c\" readonly rows=\"8\" cols=\"60\" "
               "aria-label=\"The text for Nodus Connect\">\n");
    sb_html(&s, consent, consent_len);
    sb_str(&s, "</textarea>\n<p><button id=\"b\" type=\"button\">Copy</button> "
               "<span id=\"m\" role=\"status\"></span></p>\n");
    sb_str(&s, "<script nonce=\"");
    sb_str(&s, nonce);
    sb_str(&s, "\">\n(function(){var c=document.getElementById('c'),"
               "m=document.getElementById('m');\n"
               "document.getElementById('b').addEventListener('click',"
               "function(){c.focus();c.select();var ok=false;"
               "try{ok=document.execCommand('copy')}catch(e){}\n"
               "if(navigator.clipboard&&navigator.clipboard.writeText){"
               "navigator.clipboard.writeText(c.value).then(function(){"
               "m.textContent='Copied.'},function(){m.textContent=ok?'Copied.'"
               ":'Press Ctrl+C to copy.'})}else{m.textContent=ok?'Copied.'"
               ":'Press Ctrl+C to copy.'}});\n");
    {
        size_t dl = nsl_b64url_len(consent_len) + 1;

        data = malloc(dl);
        if (data == NULL ||
            nsl_b64url_encode((const uint8_t *)consent, consent_len, data, dl) == 0) {
            free(data);
            free(s.p);
            return NULL;
        }
        sb_str(&s, "location.replace('");
        sb_str(&s, origin);
        sb_str(&s, "/#storage-answer=");
        sb_str(&s, token);
        sb_str(&s, ".");
        sb_str(&s, data);
        sb_str(&s, "');\n");
        free(data);
    }
    sb_str(&s, "})();\n</script>\n</main></body></html>\n");
    if (s.oom) { free(s.p); return NULL; }
    if (len != NULL) *len = s.n;
    return s.p;
}

char *nsl_http_ok(const char *page, size_t page_len, const char *nonce,
                  size_t *len)
{
    sb_t s = {0};
    char head[640];
    int  hn;

    if (len != NULL) *len = 0;
    if (page == NULL || !nsl_nonce_ok(nonce)) return NULL;
    hn = snprintf(head, sizeof(head),
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: text/html; charset=utf-8\r\n"
        "Content-Length: %zu\r\n"
        "Cache-Control: no-store\r\n"
        "Referrer-Policy: no-referrer\r\n"
        "X-Content-Type-Options: nosniff\r\n"
        "Content-Security-Policy: default-src 'none'; script-src 'nonce-%s'; "
        "base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\n"
        "Connection: close\r\n\r\n",
        page_len, nonce);
    if (hn <= 0 || (size_t)hn >= sizeof(head)) return NULL;
    sb_add(&s, head, (size_t)hn);
    sb_add(&s, page, page_len);
    if (s.oom) { free(s.p); return NULL; }
    if (len != NULL) *len = s.n;
    return s.p;
}

const char *nsl_http_404(size_t *len)
{
    static const char r[] =
        "HTTP/1.1 404 Not Found\r\n"
        "Content-Length: 0\r\n"
        "Cache-Control: no-store\r\n"
        "X-Content-Type-Options: nosniff\r\n"
        "Connection: close\r\n\r\n";

    if (len != NULL) *len = sizeof(r) - 1;
    return r;
}

/* ── one request ─────────────────────────────────────────────────────── */

nsl_req_t nsl_request_judge(const char *buf, size_t len, uint16_t port,
                            const char *path, int served)
{
    size_t  head = 0, i, line_end;
    char    want[40];
    int     host_seen = 0;

    if (buf == NULL || path == NULL) return NSL_REQ_NOT_FOUND;
    for (i = 0; i + 3 < len; i++)
        if (buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' &&
            buf[i + 3] == '\n') { head = i + 4; break; }
    if (head == 0) return len >= NSL_HEAD_MAX ? NSL_REQ_NOT_FOUND : NSL_REQ_MORE;
    if (head > NSL_HEAD_MAX || served) return NSL_REQ_NOT_FOUND;

    /* the request line */
    for (line_end = 0; line_end + 1 < head; line_end++)
        if (buf[line_end] == '\r' && buf[line_end + 1] == '\n') break;
    {
        size_t pl = strlen(path), at = 0;

        if (line_end < 4 || memcmp(buf, "GET ", 4) != 0) return NSL_REQ_NOT_FOUND;
        at = 4;
        if (line_end < at + pl + 1 || memcmp(buf + at, path, pl) != 0 ||
            buf[at + pl] != ' ') return NSL_REQ_NOT_FOUND;
        at += pl + 1;
        if (line_end - at != 8 ||
            (memcmp(buf + at, "HTTP/1.1", 8) != 0 &&
             memcmp(buf + at, "HTTP/1.0", 8) != 0)) return NSL_REQ_NOT_FOUND;
    }
    snprintf(want, sizeof(want), "127.0.0.1:%u", (unsigned)port);

    /* the headers: exactly one Host, equal to want */
    i = line_end + 2;
    while (i + 2 < head) {
        size_t e = i, c;

        while (e + 1 < head && !(buf[e] == '\r' && buf[e + 1] == '\n')) e++;
        for (c = i; c < e && buf[c] != ':'; c++) {}
        if (c == e) return NSL_REQ_NOT_FOUND;            /* a line without ':' */
        if (c - i == 4 && lower((unsigned char)buf[i]) == 'h' &&
            lower((unsigned char)buf[i + 1]) == 'o' &&
            lower((unsigned char)buf[i + 2]) == 's' &&
            lower((unsigned char)buf[i + 3]) == 't') {
            size_t vs = c + 1, ve = e;

            if (host_seen) return NSL_REQ_NOT_FOUND;
            host_seen = 1;
            while (vs < ve && (buf[vs] == ' ' || buf[vs] == '\t')) vs++;
            while (ve > vs && (buf[ve - 1] == ' ' || buf[ve - 1] == '\t')) ve--;
            if (ve - vs != strlen(want) || memcmp(buf + vs, want, ve - vs) != 0)
                return NSL_REQ_NOT_FOUND;
        }
        i = e + 2;
    }
    return host_seen ? NSL_REQ_SERVE : NSL_REQ_NOT_FOUND;
}
