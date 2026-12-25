/**
 * @file test_storage_link.c
 * @brief The link between Nodus Connect and the Nodus Storage window
 *        (tools/nodus_storage_link.c): the link the wallet opens, the page the
 *        program serves back, one HTTP request, base64url. Contract:
 *        tasks/ls/gui/connect-contract.md sections 1, 3, 4 and the correction
 *        of 2026-12-25 (only `from=connect` is built); request code and
 *        consent text: docs/plans/decisions/2026-10-14-consent-request-code.md.
 *
 * WHAT IT PROVES
 *   A  base64url: the RFC 4648 vectors of section 10 with the url alphabet and
 *      no padding, the two bytes that differ from the plain alphabet, and that
 *      the decoder refuses '+', '/', '=', a length of 4k+1 and trailing bits
 *      that are not zero.
 *   B  the link: a good link gives its fields; the parameters in any order; a
 *      scheme in capitals; percent escapes in lower and upper case; an unknown
 *      parameter is ignored, also when it is given twice. Each refusal of
 *      section 1 gives its own result: another scheme or path, more than 1024
 *      characters, v not 1 (judged FIRST: it wins over every other fault, with
 *      ONE exception: a named parameter given twice gives DUPLICATE even when
 *      v is not 1, because the link is then ambiguous), a bad escape (it has
 *      no result of its own: it spoils the value it is in, so the result is
 *      that of its parameter: VERSION, FROM, TOKEN or CODE, never SYNTAX), a
 *      part without '=' or an empty part (SYNTAX), a missing parameter (each of
 *      the four), a named parameter given twice even with equal values (each of
 *      the four), from=ext, from=web, an empty from and any other from, a token
 *      of the wrong length or with capitals, a code that is not a storage
 *      request code (a witness code, a bad owner), %00 in a value. A failed
 *      parse leaves `out` zero.
 *   C  the page: it carries location.replace to the Connect site from the
 *      fixed table, with the token and the base64url of the consent after
 *      '#storage-answer=' (decoded again: equal to the consent, for a 15 000
 *      byte consent with newlines, quotes, '<' and '&'), no other site and no
 *      JSON element. A consent that holds `</script>` or `</textarea>` cannot
 *      leave its element (the number of closing tags and of script openings is
 *      exactly the page's own). The CSP has the nonce and no style source; the
 *      headers of contract 3 are all there. The page is refused (NULL) for a
 *      bad token, an empty consent, 32 769 bytes, a NUL, text that is not
 *      UTF-8, a bad nonce and a site that is not a plain https origin.
 *   D  one request: only GET of exactly the path, HTTP/1.0 or 1.1, exactly one
 *      Host equal to 127.0.0.1:<port> (header name in any case) is served;
 *      another path, a query, another Host or port, POST, HTTP/2, a repeated
 *      or missing Host, a header line without ':' and a request after the
 *      page was served are 404; a head that is not complete is MORE, a head of
 *      8192 bytes without its end is 404.
 *
 * COMPILE FLAGS / ENVIRONMENT: none. No file, no socket, no clock, no thread,
 *   nothing left behind.
 *
 * HOW IT CAN PASS FALSELY: the HTML is judged by its text (counts of tags and
 *   of the escape sequences), not by a browser: that a browser runs the
 *   `location.replace` and the wallet takes the answer was tried by hand in
 *   Chromium and Firefox (tasks/ls/gui/connect-return.md) with the earlier
 *   page and is not covered here. The request judge is fed bytes; how the
 *   program reads them from a socket (the 120 s end, the limit of one answer)
 *   is the window's and is not covered.
 *
 * HOW IT CAN BREAK: a change of the fixed site address or of the wording of
 *   the head of the contract. Both are meant to fail loudly.
 *
 * Linux: ctest test_storage_link. Windows: a static .exe (no ctest entry), run
 *   natively or under Wine. Exit 0 = all checks passed.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "nodus_storage_link.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0, g_failed = 0;

#define CHECK(cond, msg) do { \
    g_checks++; \
    if (!(cond)) { \
        g_failed++; \
        fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
    } \
} while (0)

#define OWNER "2f0d00000000000000000000000000000000000000000000000000000000a91c" \
              "2f0d00000000000000000000000000000000000000000000000000000000a91c"
#define CHAIN "ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12"
#define TOKEN "00112233445566778899aabbccddeeff"
#define CODE  "nodus-consent-v1:storage:" OWNER ":1436200:" CHAIN
/* the same code with every ':' written %3A */
#define CODE_PCT "nodus-consent-v1%3Astorage%3A" OWNER "%3A1436200%3A" CHAIN
#define NONCE "AAAAAAAAAAAAAAAAAAAAAA"
#define BASE  "nodus-storage:connect?"
#define HEAD  BASE "v=1&from=connect&t=" TOKEN

static const nsl_sites_t k_test_sites = { "https://connect.test.invalid" };

static int parse_is(const char *link, nsl_link_rc_t want)
{
    nsl_link_t l;

    return nsl_link_parse(link, &l) == want;
}

static int count_of(const char *hay, const char *needle)
{
    int n = 0;
    size_t l = strlen(needle);

    for (const char *p = hay; (p = strstr(p, needle)) != NULL; p += l) n++;
    return n;
}

/* ── A. base64url ────────────────────────────────────────────────────── */

static void t_base64(void)
{
    static const struct { const char *in, *out; } v[] = {
        { "", "" }, { "f", "Zg" }, { "fo", "Zm8" }, { "foo", "Zm9v" },
        { "foob", "Zm9vYg" }, { "fooba", "Zm9vYmE" }, { "foobar", "Zm9vYmFy" }
    };
    char    enc[32];
    uint8_t dec[32];
    static const uint8_t fb[] = { 0xfb, 0xff };

    for (size_t i = 0; i < sizeof(v) / sizeof(v[0]); i++) {
        size_t n = strlen(v[i].in);

        CHECK(nsl_b64url_len(n) == strlen(v[i].out), "length of the encoding");
        CHECK(nsl_b64url_encode((const uint8_t *)v[i].in, n, enc, sizeof(enc)) ==
              strlen(v[i].out) && strcmp(enc, v[i].out) == 0, "RFC 4648 vector");
        CHECK(nsl_b64url_decode(v[i].out, strlen(v[i].out), dec, sizeof(dec)) ==
              (long)n && memcmp(dec, v[i].in, n) == 0, "decode of the vector");
    }
    CHECK(nsl_b64url_encode(fb, 2, enc, sizeof(enc)) == 3 &&
          strcmp(enc, "-_8") == 0, "the url alphabet: - and _");
    CHECK(nsl_b64url_encode(fb, 2, enc, 3) == 0, "a buffer that is too small");
    CHECK(nsl_b64url_decode("+_8", 3, dec, sizeof(dec)) < 0, "'+' refused");
    CHECK(nsl_b64url_decode("-/8", 3, dec, sizeof(dec)) < 0, "'/' refused");
    CHECK(nsl_b64url_decode("Zg==", 4, dec, sizeof(dec)) < 0, "padding refused");
    CHECK(nsl_b64url_decode("Zm9vY", 5, dec, sizeof(dec)) < 0, "length 4k+1");
    CHECK(nsl_b64url_decode("Zh", 2, dec, sizeof(dec)) < 0,
          "bits after the last byte must be zero");
    CHECK(nsl_b64url_decode("Zm9vYg", 6, dec, 3) < 0, "output too small");
}

/* ── B. the link ─────────────────────────────────────────────────────── */

static void t_link(void)
{
    nsl_link_t l;
    char       big[1200];

    CHECK(nsl_link_parse(HEAD "&code=" CODE_PCT, &l) == NSL_LINK_OK,
          "a good link");
    CHECK(l.from == NSL_FROM_CONNECT && strcmp(l.token, TOKEN) == 0 &&
          strcmp(l.code, CODE) == 0 && strcmp(l.owner_hex, OWNER) == 0 &&
          strcmp(l.chain_hex, CHAIN) == 0 && l.expiry == 1436200u,
          "the fields of the good link");
    CHECK(nsl_link_parse(HEAD "&code=" CODE, &l) == NSL_LINK_OK,
          "code without escapes");
    CHECK(nsl_link_parse(BASE "code=" CODE_PCT "&t=" TOKEN "&from=connect&v=1",
                         &l) == NSL_LINK_OK, "the order of the parameters is free");
    CHECK(nsl_link_parse("NODUS-Storage:connect?v=1&from=connect&t=" TOKEN
                         "&code=" CODE, &l) == NSL_LINK_OK,
          "the scheme in capitals");
    CHECK(nsl_link_parse(HEAD "&code=nodus-consent-v1%3astorage%3a" OWNER
                         "%3a1436200%3a" CHAIN, &l) == NSL_LINK_OK,
          "escapes in lower case");
    CHECK(nsl_link_parse(BASE "x=1&v=1&x=2&from=connect&y&t=" TOKEN "&code=" CODE,
                         &l) == NSL_E_SYNTAX, "a part without '=' is refused");
    CHECK(nsl_link_parse(BASE "x=1&v=1&x=2&from=connect&t=" TOKEN "&code=" CODE
                         "&unknown=%zz", &l) == NSL_LINK_OK,
          "an unknown parameter is ignored, twice too, whatever it holds");

    /* not ours, length */
    CHECK(parse_is("https://wallet.example/", NSL_E_NOT_OURS), "another scheme");
    CHECK(parse_is("nodus-storage:other?v=1", NSL_E_NOT_OURS), "another path");
    CHECK(parse_is("nodus-storage:connect", NSL_E_NOT_OURS), "no '?'");
    CHECK(parse_is("", NSL_E_NOT_OURS), "empty");
    memset(big, 'a', sizeof(big) - 1);
    big[sizeof(big) - 1] = '\0';
    memcpy(big, BASE, strlen(BASE));
    CHECK(parse_is(big, NSL_E_TOO_LONG), "longer than 1024");
    big[NSL_LINK_MAX] = '\0';
    CHECK(!parse_is(big, NSL_E_TOO_LONG), "exactly 1024 is not too long");

    /* v first */
    CHECK(parse_is(BASE "v=2&from=connect&t=" TOKEN "&code=" CODE, NSL_E_VERSION),
          "v=2");
    CHECK(parse_is(BASE "v=2", NSL_E_VERSION), "v=2 wins over missing parameters");
    CHECK(parse_is(BASE "v=2&from=nowhere&t=x&code=y&q", NSL_E_VERSION),
          "v=2 wins over every other fault");
    CHECK(parse_is(BASE "v=01&from=connect&t=" TOKEN "&code=" CODE, NSL_E_VERSION),
          "v=01 is not 1");
    CHECK(parse_is(BASE "v=&from=connect&t=" TOKEN "&code=" CODE, NSL_E_VERSION),
          "v empty");

    /* v first, and its one exception: a named parameter given twice */
    CHECK(parse_is(BASE "v=2&v=2&from=connect&t=" TOKEN "&code=" CODE, NSL_E_DUPLICATE),
          "v=2 twice: DUPLICATE, not VERSION (the link is ambiguous)");
    CHECK(parse_is(BASE "v=2&from=a&from=b&t=" TOKEN "&code=" CODE, NSL_E_DUPLICATE),
          "v=2 and from twice: DUPLICATE, not VERSION");
    CHECK(parse_is(BASE "v=2&t=x&t=y", NSL_E_DUPLICATE), "v=2 and t twice");
    CHECK(parse_is(BASE "v=2&x=1&x=2&from=connect&t=" TOKEN "&code=" CODE,
                   NSL_E_VERSION), "an UNKNOWN parameter twice does not hide v=2");

    /* a bad escape: the result of the parameter it is in, never SYNTAX */
    CHECK(parse_is(BASE "v=%zz&from=connect&t=" TOKEN "&code=" CODE, NSL_E_VERSION),
          "a bad escape in v");
    CHECK(parse_is(BASE "v=1&from=%zz&t=" TOKEN "&code=" CODE, NSL_E_FROM),
          "a bad escape in from");
    CHECK(parse_is(BASE "v=1&from=connect&t=%zz&code=" CODE, NSL_E_TOKEN),
          "a bad escape in t");
    CHECK(parse_is(HEAD "&code=%zz", NSL_E_CODE), "a bad escape in code");
    CHECK(parse_is(HEAD "&code=%4", NSL_E_CODE),
          "a truncated escape in code: CODE, the one result the code gives");

    /* syntax */
    CHECK(parse_is(HEAD "&code=" CODE "&", NSL_E_SYNTAX), "an empty part at the end");
    CHECK(parse_is(HEAD "&&code=" CODE, NSL_E_SYNTAX), "an empty part inside");
    CHECK(parse_is(HEAD "&code=" CODE "%00", NSL_E_CODE), "%00 in the code");

    /* missing, duplicate */
    CHECK(parse_is(BASE "from=connect&t=" TOKEN "&code=" CODE, NSL_E_MISSING),
          "v missing");
    CHECK(parse_is(BASE "v=1&t=" TOKEN "&code=" CODE, NSL_E_MISSING),
          "from missing");
    CHECK(parse_is(BASE "v=1&from=connect&code=" CODE, NSL_E_MISSING), "t missing");
    CHECK(parse_is(HEAD, NSL_E_MISSING), "code missing");
    CHECK(parse_is(BASE, NSL_E_MISSING), "nothing after '?'");
    CHECK(parse_is(BASE "v=1&v=1&from=connect&t=" TOKEN "&code=" CODE,
                   NSL_E_DUPLICATE), "v twice, equal");
    CHECK(parse_is(BASE "v=1&from=connect&from=connect&t=" TOKEN "&code=" CODE,
                   NSL_E_DUPLICATE), "from twice, equal");
    CHECK(parse_is(HEAD "&t=" TOKEN "&code=" CODE, NSL_E_DUPLICATE),
          "t twice, equal");
    CHECK(parse_is(HEAD "&code=" CODE "&code=" CODE, NSL_E_DUPLICATE),
          "code twice, equal");

    /* from: only connect (correction of 2026-12-25) */
    CHECK(parse_is(BASE "v=1&from=ext&t=" TOKEN "&code=" CODE, NSL_E_FROM),
          "from=ext is refused");
    CHECK(parse_is(BASE "v=1&from=web&t=" TOKEN "&code=" CODE, NSL_E_FROM),
          "from=web is refused");
    CHECK(parse_is(BASE "v=1&from=&t=" TOKEN "&code=" CODE, NSL_E_FROM),
          "an empty from is refused");
    CHECK(parse_is(BASE "v=1&from=Connect&t=" TOKEN "&code=" CODE, NSL_E_FROM),
          "from in capitals");
    CHECK(parse_is(BASE "v=1&from=connect2&t=" TOKEN "&code=" CODE, NSL_E_FROM),
          "from=connect2");
    CHECK(parse_is(BASE "v=1&from=site&t=" TOKEN "&code=" CODE, NSL_E_FROM),
          "from unknown");
    CHECK(nsl_link_parse(BASE "v=1&from=con%6eect&t=" TOKEN "&code=" CODE, &l) ==
          NSL_LINK_OK, "from=connect written with an escape");

    /* values */
    CHECK(parse_is(BASE "v=1&from=connect&t=0011&code=" CODE, NSL_E_TOKEN),
          "token too short");
    CHECK(parse_is(HEAD "0&code=" CODE, NSL_E_TOKEN), "token too long");
    CHECK(parse_is(BASE "v=1&from=connect&t=00112233445566778899AABBCCDDEEFF&code="
                   CODE, NSL_E_TOKEN), "token with capitals");
    CHECK(parse_is(HEAD "&code=nodus-consent-v1:witness:" OWNER ":1436200:" CHAIN,
                   NSL_E_CODE), "a witness code");
    CHECK(parse_is(HEAD "&code=nodus-consent-v1:storage:ABC:1436200:" CHAIN,
                   NSL_E_CODE), "a bad owner");
    CHECK(parse_is(HEAD "&code=", NSL_E_CODE), "an empty code");
    memset(&l, 0x55, sizeof(l));
    CHECK(nsl_link_parse(HEAD "&code=bad", &l) == NSL_E_CODE && l.from == 0 &&
          l.token[0] == '\0' && l.code[0] == '\0',
          "a failed parse leaves out zero");
}

/* ── C. the page ─────────────────────────────────────────────────────── */

static char *extract_data(const char *page, const char *prefix)
{
    const char *p = strstr(page, prefix), *e;
    char       *d;

    if (p == NULL) return NULL;
    p += strlen(prefix);
    e = strchr(p, '\'');
    if (e == NULL) return NULL;
    d = malloc((size_t)(e - p) + 1);
    memcpy(d, p, (size_t)(e - p));
    d[e - p] = '\0';
    return d;
}

static void t_page(void)
{
    static const char evil[] =
        "nodus-valbind-consent v1\n</script><script>alert(1)</script>"
        "</textarea><b>\"quote\" 'single' & \\ back\n";
    char    *page, *data, *http;
    uint8_t *dec;
    char    *consent;
    size_t   pl, hl, i, cl = 15000;

    consent = malloc(cl + 1);
    for (i = 0; i < cl; i++) {
        static const char pat[] = "ab<c>&\"'\\\n x";
        consent[i] = pat[i % (sizeof(pat) - 1)];
    }
    consent[cl] = '\0';

    /* the redirect to the Connect site, the data decodes to the consent */
    page = nsl_page_build(TOKEN, consent, cl, &k_test_sites, NONCE, &pl);
    CHECK(page != NULL && pl == strlen(page), "page built");
    data = extract_data(page, "location.replace('https://connect.test.invalid/"
                              "#storage-answer=" TOKEN ".");
    CHECK(data != NULL, "the redirect is there, to the Connect site");
    dec = malloc(cl + 8);
    CHECK(data != NULL && nsl_b64url_decode(data, strlen(data), dec, cl + 8) ==
          (long)cl && memcmp(dec, consent, cl) == 0,
          "15 000 byte consent round trip through the redirect");
    CHECK(count_of(page, "location.replace") == 1, "one redirect");
    CHECK(strstr(page, "wallet.") == NULL, "no other site");
    CHECK(strstr(page, "nodus-storage-answer") == NULL && strstr(page, "json") == NULL,
          "no json element");
    CHECK(strstr(page, "<script nonce=\"" NONCE "\">") != NULL, "the nonce");
    CHECK(strstr(page, "readonly") != NULL && strstr(page, ">Copy<") != NULL,
          "the read-only field and the Copy button");
    CHECK(strstr(page, "Go back to Nodus Connect. If it does not continue by "
                 "itself, copy this text and paste it there.") != NULL,
          "the sentence of the contract");
    free(data); free(dec); free(page);

    /* the fixed site of the program */
    page = nsl_page_build(TOKEN, "x", 1, &nsl_sites_fixed, NONCE, &pl);
    CHECK(page != NULL && strstr(page, "https://connect.nodusnetwork.io/#storage-"
          "answer=") != NULL, "the fixed Connect site");
    free(page);

    /* a consent that tries to leave its element */
    page = nsl_page_build(TOKEN, evil, sizeof(evil) - 1, &k_test_sites, NONCE, &pl);
    CHECK(page != NULL, "evil consent: page built");
    if (page != NULL) {
        CHECK(count_of(page, "</script>") == 1, "no extra closing script tag");
        CHECK(count_of(page, "<script") == 1, "no extra script opening");
        CHECK(count_of(page, "</textarea>") == 1, "no extra closing textarea");
        CHECK(strstr(page, "<b>") == NULL, "no raw tag from the consent");
        CHECK(strstr(page, "alert(1)</script>") == NULL, "the text stays text");
        free(page);
    }

    /* the headers */
    page = nsl_page_build(TOKEN, "hello", 5, &k_test_sites, NONCE, &pl);
    http = nsl_http_ok(page, pl, NONCE, &hl);
    CHECK(http != NULL && hl == strlen(http) && strncmp(http, "HTTP/1.1 200 OK\r\n", 17) == 0,
          "status line");
    CHECK(http != NULL && strstr(http, "Cache-Control: no-store\r\n") != NULL &&
          strstr(http, "Referrer-Policy: no-referrer\r\n") != NULL &&
          strstr(http, "X-Content-Type-Options: nosniff\r\n") != NULL &&
          strstr(http, "Content-Type: text/html; charset=utf-8\r\n") != NULL,
          "the headers of the contract");
    CHECK(http != NULL && strstr(http, "Content-Security-Policy: default-src "
          "'none'; script-src 'nonce-" NONCE "';") != NULL &&
          strstr(http, "style-src") == NULL && strstr(http, "unsafe-") == NULL,
          "the CSP: the nonce, no style, nothing unsafe");
    {
        char cl_hdr[64];

        snprintf(cl_hdr, sizeof(cl_hdr), "Content-Length: %zu\r\n", pl);
        CHECK(http != NULL && strstr(http, cl_hdr) != NULL &&
              strcmp(http + hl - pl, page) == 0, "length and body");
    }
    free(http); free(page);
    {
        size_t n404;
        const char *r = nsl_http_404(&n404);

        CHECK(strncmp(r, "HTTP/1.1 404", 12) == 0 && n404 == strlen(r), "404");
    }

    /* refusals */
    CHECK(nsl_page_build("xyz", "a", 1, &k_test_sites, NONCE, &pl) == NULL,
          "a bad token");
    CHECK(nsl_page_build("00112233445566778899AABBCCDDEEFF", "a", 1,
                         &k_test_sites, NONCE, &pl) == NULL, "a token in capitals");
    CHECK(nsl_page_build(TOKEN, "", 0, &k_test_sites, NONCE, &pl) == NULL,
          "an empty consent");
    {
        char *huge = malloc(NSL_CONSENT_MAX + 1);

        memset(huge, 'a', NSL_CONSENT_MAX + 1);
        CHECK(nsl_page_build(TOKEN, huge, NSL_CONSENT_MAX + 1, &k_test_sites,
                             NONCE, &pl) == NULL, "32 769 bytes");
        page = nsl_page_build(TOKEN, huge, NSL_CONSENT_MAX, &k_test_sites, NONCE,
                              &pl);
        CHECK(page != NULL, "32 768 bytes are allowed");
        free(page);
        free(huge);
    }
    CHECK(nsl_page_build(TOKEN, "a\0b", 3, &k_test_sites, NONCE, &pl) == NULL,
          "a NUL in the consent");
    CHECK(nsl_page_build(TOKEN, "a\xff" "b", 3, &k_test_sites, NONCE, &pl) == NULL,
          "text that is not UTF-8");
    CHECK(nsl_page_build(TOKEN, "a\xc0\xaf", 3, &k_test_sites, NONCE, &pl) == NULL,
          "an overlong form");
    page = nsl_page_build(TOKEN, "caf\xc3\xa9", 5, &k_test_sites, NONCE, &pl);
    CHECK(page != NULL, "valid UTF-8 is allowed");
    free(page);
    CHECK(nsl_page_build(TOKEN, "a", 1, &k_test_sites, "short", &pl) == NULL,
          "a nonce that is too short");
    CHECK(nsl_page_build(TOKEN, "a", 1, &k_test_sites, "AAAAAAAAAAAAAAAA'AAAAAA",
                         &pl) == NULL, "a nonce with a quote");
    {
        nsl_sites_t bad  = { "http://connect.test.invalid" };
        nsl_sites_t bad2 = { "https://connect.test.invalid/" };
        nsl_sites_t bad3 = { "https://con'nect" };

        CHECK(nsl_page_build(TOKEN, "a", 1, &bad, NONCE, &pl) == NULL,
              "a site that is not https");
        CHECK(nsl_page_build(TOKEN, "a", 1, &bad2, NONCE, &pl) == NULL,
              "a site with a slash at the end");
        CHECK(nsl_page_build(TOKEN, "a", 1, &bad3, NONCE, &pl) == NULL,
              "a site with a quote");
    }
    free(consent);
}

/* ── D. one request ──────────────────────────────────────────────────── */

#define PATH "/00112233445566778899aabbccddeeff"
#define GOOD "GET " PATH " HTTP/1.1\r\nHost: 127.0.0.1:4711\r\nAccept: */*\r\n\r\n"

static nsl_req_t judge(const char *req, int served)
{
    return nsl_request_judge(req, strlen(req), 4711, PATH, served);
}

static void t_request(void)
{
    char big[9000];

    CHECK(judge(GOOD, 0) == NSL_REQ_SERVE, "the good request");
    CHECK(judge("GET " PATH " HTTP/1.0\r\nhost:   127.0.0.1:4711  \r\n\r\n", 0) ==
          NSL_REQ_SERVE, "HTTP/1.0, host in lower case, spaces around the value");
    CHECK(judge(GOOD, 1) == NSL_REQ_NOT_FOUND, "a second request: 404");
    CHECK(judge("GET /00112233445566778899aabbccddeeee HTTP/1.1\r\nHost: "
                "127.0.0.1:4711\r\n\r\n", 0) == NSL_REQ_NOT_FOUND, "another path");
    CHECK(judge("GET /favicon.ico HTTP/1.1\r\nHost: 127.0.0.1:4711\r\n\r\n", 0) ==
          NSL_REQ_NOT_FOUND, "favicon");
    CHECK(judge("GET " PATH "?a=1 HTTP/1.1\r\nHost: 127.0.0.1:4711\r\n\r\n", 0) ==
          NSL_REQ_NOT_FOUND, "a query");
    CHECK(judge("GET " PATH "/ HTTP/1.1\r\nHost: 127.0.0.1:4711\r\n\r\n", 0) ==
          NSL_REQ_NOT_FOUND, "a longer path");
    CHECK(judge("GET " PATH " HTTP/1.1\r\nHost: localhost:4711\r\n\r\n", 0) ==
          NSL_REQ_NOT_FOUND, "another Host");
    CHECK(judge("GET " PATH " HTTP/1.1\r\nHost: 127.0.0.1:4712\r\n\r\n", 0) ==
          NSL_REQ_NOT_FOUND, "another port");
    CHECK(judge("GET " PATH " HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", 0) ==
          NSL_REQ_NOT_FOUND, "no port in Host");
    CHECK(judge("GET " PATH " HTTP/1.1\r\nHost: 127.0.0.1:4711\r\nHost: "
                "127.0.0.1:4711\r\n\r\n", 0) == NSL_REQ_NOT_FOUND, "Host twice");
    CHECK(judge("GET " PATH " HTTP/1.1\r\nAccept: */*\r\n\r\n", 0) ==
          NSL_REQ_NOT_FOUND, "no Host");
    CHECK(judge("POST " PATH " HTTP/1.1\r\nHost: 127.0.0.1:4711\r\n\r\n", 0) ==
          NSL_REQ_NOT_FOUND, "POST");
    CHECK(judge("GET " PATH " HTTP/2\r\nHost: 127.0.0.1:4711\r\n\r\n", 0) ==
          NSL_REQ_NOT_FOUND, "HTTP/2");
    CHECK(judge("GET " PATH " HTTP/1.1\r\nHost: 127.0.0.1:4711\r\nBroken line\r\n"
                "\r\n", 0) == NSL_REQ_NOT_FOUND, "a header line without ':'");
    CHECK(judge("GET " PATH " HTTP/1.1\r\nHost: 127.0.0.1:4711\r\n", 0) ==
          NSL_REQ_MORE, "the head is not complete");
    CHECK(judge("", 0) == NSL_REQ_MORE, "nothing read yet");
    CHECK(judge("GET " PATH " HTTP/1.1\r\nHost: 127.0.0.1:4711\r\n\r\n"
                "GET " PATH " HTTP/1.1\r\n\r\n", 0) == NSL_REQ_SERVE,
          "bytes after the head do not matter");
    memset(big, 'a', sizeof(big) - 1);
    big[sizeof(big) - 1] = '\0';
    CHECK(judge(big, 0) == NSL_REQ_NOT_FOUND, "a head of 8192 bytes without end");
    CHECK(nsl_request_judge(NULL, 0, 4711, PATH, 0) == NSL_REQ_NOT_FOUND,
          "no buffer");
}

int main(void)
{
    t_base64();
    t_link();
    t_page();
    t_request();
    printf("test_storage_link: %d checks, %d failed\n", g_checks, g_failed);
    return g_failed == 0 ? 0 : 1;
}
