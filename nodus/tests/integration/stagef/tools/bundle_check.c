/*
 * stagef_bundle_check — TEST-ONLY offline check of a genesis bundle against
 * the HF-11 joiner path (BUGS.md Z-07, approved plan
 * docs/plans/approved/2026-12-09-hf11.md §3.4 "Pre-ship evidence").
 *
 * WHAT IT PROVES: that `nodus_witness_v2_bundle_apply` of THIS tree — which
 * re-derives the six bundle tables and the manifest from the carried genesis
 * document and requires the received frame to equal the locally serialized
 * one byte for byte — ADOPTS a given bundle under a given 32-byte pin. Run on
 * the bundle bytes a LIVE node stores (`v2_genesis_bundle`, read-only) with
 * the live chain id, an adoption shows that today's honest bundle passes the
 * new check; a refusal means the live genesis was produced by a different
 * seeder version and new joiners would refuse honest bundles (stop and report
 * before shipping, plan §3.4).
 *
 * INPUT: a file with the bundle as hex (whitespace ignored), the pin as 64
 * hex, and an EMPTY scratch directory the tool creates the joiner chain
 * database in. Nothing else is read; nothing is sent anywhere.
 * OUTPUT: "ADOPTED" (exit 0) or "REFUSED rc=<rc>" (exit 1); usage or input
 * errors exit 2. The library's own log lines (refusal reason) go to stderr.
 * LEAVES BEHIND: the scratch directory (the caller deletes it).
 * FALSE PASS: none known — the function is the one the joiner calls
 * (nodus_witness_v2_join.c join_adopt). A wrong pin is REFUSED, never adopted.
 * COMPILE FLAGS: NODUS_WITNESS_INTERNAL_API (as the witness unit tests).
 */
#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "witness/nodus_witness.h"
#include "witness/nodus_witness_db.h"
#include "witness/nodus_witness_v2_bundle.h"

static int hexval(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    c = tolower(c);
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

/* Decode hex from `in` (whitespace skipped) into a fresh buffer. */
static int hex_decode(const char *in, size_t inlen, uint8_t **out, size_t *outlen)
{
    uint8_t *buf = malloc(inlen / 2 + 1);
    size_t n = 0;
    int hi = -1;

    if (!buf) return -1;
    for (size_t i = 0; i < inlen; i++) {
        int v;
        if (isspace((unsigned char)in[i])) continue;
        v = hexval((unsigned char)in[i]);
        if (v < 0) { free(buf); return -1; }
        if (hi < 0) { hi = v; } else { buf[n++] = (uint8_t)(hi << 4 | v); hi = -1; }
    }
    if (hi >= 0) { free(buf); return -1; }
    *out = buf;
    *outlen = n;
    return 0;
}

int main(int argc, char **argv)
{
    FILE *f;
    char *txt;
    long sz;
    uint8_t *bundle = NULL, *pinbuf = NULL;
    size_t blen = 0, plen = 0;
    uint8_t id16[16];
    nodus_witness_t *w;
    int rc;

    if (argc != 4) {
        fprintf(stderr, "usage: %s BUNDLE_HEX_FILE PIN_HEX64 EMPTY_SCRATCH_DIR\n", argv[0]);
        return 2;
    }
    f = fopen(argv[1], "rb");
    if (!f) { perror(argv[1]); return 2; }
    if (fseek(f, 0, SEEK_END) != 0 || (sz = ftell(f)) <= 0 || fseek(f, 0, SEEK_SET) != 0) {
        fclose(f); fprintf(stderr, "cannot size %s\n", argv[1]); return 2;
    }
    txt = malloc((size_t)sz);
    if (!txt || fread(txt, 1, (size_t)sz, f) != (size_t)sz) {
        fclose(f); free(txt); fprintf(stderr, "cannot read %s\n", argv[1]); return 2;
    }
    fclose(f);
    if (hex_decode(txt, (size_t)sz, &bundle, &blen) != 0 || blen == 0) {
        free(txt); fprintf(stderr, "%s is not hex\n", argv[1]); return 2;
    }
    free(txt);
    if (hex_decode(argv[2], strlen(argv[2]), &pinbuf, &plen) != 0 || plen != 32) {
        free(bundle); free(pinbuf); fprintf(stderr, "pin must be 64 hex\n"); return 2;
    }

    w = calloc(1, sizeof(*w));
    if (!w) { free(bundle); free(pinbuf); return 2; }
    w->cached_committee_epoch_start = UINT64_MAX;
    snprintf(w->data_path, sizeof(w->data_path), "%s", argv[3]);
    memset(id16, 0xB7, sizeof(id16));
    if (nodus_witness_create_chain_db(w, id16) != 0) {
        fprintf(stderr, "cannot create the scratch chain db in %s\n", argv[3]);
        free(w); free(bundle); free(pinbuf); return 2;
    }

    fprintf(stderr, "bundle %zu bytes, pin %s\n", blen, argv[2]);
    rc = nodus_witness_v2_bundle_apply(w, bundle, blen, pinbuf);
    if (rc == 0) {
        printf("ADOPTED\n");
    } else {
        printf("REFUSED rc=%d\n", rc);
    }
    free(bundle);
    free(pinbuf);
    return rc == 0 ? 0 : 1;
}
