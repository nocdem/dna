/**
 * @file nodus_storage_link.h
 * @brief The link between Nodus Connect and the Nodus Storage window, as pure
 *        functions (no Windows header, no socket, no clock, no thread):
 *        parse and judge the link a wallet opens, build the page the program
 *        serves back to the browser, judge one HTTP request, base64url.
 *
 * Contract: tasks/ls/gui/connect-contract.md sections 1, 3 and 4;
 * docs/plans/decisions/2026-10-14-consent-request-code.md (the request code
 * and the consent text are as that record has them; this file changes
 * neither). Both sides treat what comes in as untrusted input: the same
 * parser judges the link from the command line and the link handed over by a
 * second start of the program.
 *
 * Readings of the contract that this code fixes (each is pinned in
 * tests/test_storage_link.c):
 *  - a parameter that the contract names (v, from, t, code), given twice,
 *    is refused even when both copies are equal; an UNKNOWN parameter is
 *    ignored however often it is given;
 *  - `v` is judged first: another value than 1 (a value that does not decode
 *    included) is "needs an update", whatever else the link holds, with ONE
 *    exception: when a NAMED parameter (v, from, t, code) is given twice, the
 *    link is ambiguous (which v?) and the answer is DUPLICATE (or SYNTAX when a
 *    part without '=' is also there: SYNTAX is judged before DUPLICATE);
 *  - a bad percent escape has no result of its own: it makes the value of the
 *    parameter it is in unusable, so the result is that of the parameter
 *    (VERSION, FROM, TOKEN or CODE), never SYNTAX;
 *  - the scheme name is compared without regard to case (a browser may hand
 *    it over in capitals); the part `connect` and every parameter name are
 *    compared exactly;
 *  - the request code is judged by nodus_consent_req_parse (the one parser of
 *    the record), and only the role `storage` is accepted;
 *  - the page carries a CSP with a nonce for its one script and NO style at
 *    all (default-src 'none'); the nonce is given by the caller (the window
 *    takes it from the system's random source), never made here.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_STORAGE_LINK_H
#define NODUS_STORAGE_LINK_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NSL_LINK_MAX        1024u   /* longer links are refused               */
#define NSL_TOKEN_HEX       32u
#define NSL_CODE_MAX        320u
#define NSL_CONSENT_MAX     32768u  /* the wallet's own limit (contract 4)    */
#define NSL_PATH_HEX        32u     /* the random path of the page            */
#define NSL_HEAD_MAX        8192u   /* a request head longer than this is 404 */

typedef enum {
    NSL_FROM_CONNECT = 1        /* the Connect site: the only one built       */
} nsl_from_t;

typedef enum {
    NSL_LINK_OK = 0,
    NSL_E_NOT_OURS,             /* not the scheme nodus-storage:connect?      */
    NSL_E_TOO_LONG,             /* more than NSL_LINK_MAX characters          */
    NSL_E_VERSION,              /* v is not 1: the program needs an update    */
    NSL_E_SYNTAX,               /* a part without '=' or an empty part (an empty
                                 * part is "&&" or a '&' at the end); NOT a bad
                                 * percent escape (see the readings above)    */
    NSL_E_MISSING,              /* v, from, t or code is absent               */
    NSL_E_DUPLICATE,            /* a named parameter given twice              */
    NSL_E_FROM,                 /* from is not `connect` (ext and web are not built) */
    NSL_E_TOKEN,                /* t is not 32 lowercase hex                  */
    NSL_E_CODE                  /* code is not a storage request code         */
} nsl_link_rc_t;

typedef struct {
    nsl_from_t from;
    char       token[NSL_TOKEN_HEX + 1];
    char       code[NSL_CODE_MAX];      /* decoded request code               */
    char       owner_hex[129];          /* of the code                        */
    char       chain_hex[65];           /* of the code                        */
    uint64_t   expiry;                  /* of the code                        */
} nsl_link_t;

/** Parse and judge one link. `out` is zeroed first. */
nsl_link_rc_t nsl_link_parse(const char *text, nsl_link_t *out);

/* ── base64url (RFC 4648 section 5), no padding ──────────────────────── */

/** Length of the encoding of n bytes (without the NUL). */
size_t nsl_b64url_len(size_t n);
/** Encode into out (cap includes the NUL). @return the length, 0 when cap is
 *  too small. */
size_t nsl_b64url_encode(const uint8_t *in, size_t n, char *out, size_t cap);
/** Strict decode (no padding, no other character). @return bytes, or -1. */
long nsl_b64url_decode(const char *in, size_t n, uint8_t *out, size_t cap);

/* ── the page (contract 3) ───────────────────────────────────────────── */

typedef struct {
    const char *connect;        /* origin of the Connect site                 */
} nsl_sites_t;

/** The Connect site compiled into the program. */
extern const nsl_sites_t nsl_sites_fixed;

/** A nonce the caller made: 16 to 64 characters of the base64url alphabet. */
int nsl_nonce_ok(const char *nonce);

/**
 * The HTML document for one answer (UTF-8). `sites` is nsl_sites_fixed except
 * in a test. NULL when an argument is refused: a token that is not 32
 * lowercase hex, a consent that is empty, longer than NSL_CONSENT_MAX, holds a
 * NUL or is not UTF-8, a bad nonce, a site origin that is not a plain
 * https:// origin. The caller frees the result (length without the NUL in
 * *len).
 */
char *nsl_page_build(const char *token, const char *consent,
                     size_t consent_len, const nsl_sites_t *sites,
                     const char *nonce, size_t *len);

/** The whole HTTP response for a built page: status line, the headers of
 *  contract 3 (Cache-Control: no-store, Referrer-Policy: no-referrer,
 *  X-Content-Type-Options: nosniff, the CSP) and the page. Malloc'd. */
char *nsl_http_ok(const char *page, size_t page_len, const char *nonce,
                  size_t *len);
/** The 404 answer (static). */
const char *nsl_http_404(size_t *len);

/* ── one request (contract 3) ────────────────────────────────────────── */

typedef enum {
    NSL_REQ_SERVE = 0,          /* the one request that gets the page         */
    NSL_REQ_MORE,               /* the head is not complete yet: read more    */
    NSL_REQ_NOT_FOUND           /* anything else: 404, the page is not used up*/
} nsl_req_t;

/**
 * Judge the bytes read so far from one connection. `path` is "/" followed by
 * NSL_PATH_HEX lowercase hex characters. SERVE only for: method GET, exactly
 * that target (no query), HTTP/1.0 or HTTP/1.1, exactly one Host header equal
 * to 127.0.0.1:<port>, and `served` == 0 (the page was not served before).
 */
nsl_req_t nsl_request_judge(const char *buf, size_t len, uint16_t port,
                            const char *path, int served);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_STORAGE_LINK_H */
