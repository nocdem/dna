/**
 * Nodus Connect — the ML-KEM intermediate arrays are cleared in the browser
 * module's code (plan docs/plans/approved/2026-12-23-contact-request-
 * privacy.md, T-14 b: "the same search over the module's memory").
 *
 * WebAssembly only (scripts/build-nodus-send-wasm.sh parity links it with the
 * objects of the module built with the shipped flags). The native twin is
 * test_kem_wipe.c, which searches a thread's stack.
 *
 * What it proves: after key generation, encapsulation and decapsulation with
 * known inputs, the module's WHOLE linear memory (stack, static data, heap)
 * holds neither the message m, nor the re-encryption coins r, nor K, nor the
 * seed d, nor the noise seed sigma, nor three 64-byte pieces of the secret
 * polynomials (as `poly` holds them: centered after key generation, 12-bit
 * after decapsulation, as in the native twin). The caller's own copies
 * (inputs, shared secrets) are cleared by the test first, so what is found is
 * a left-over of the library; the stored secret key holds the polynomials in
 * their packed form, which is not what is searched. The needles are kept XORed with a mask and compared through it:
 * the test's own list is not a hit.
 *
 * Usage:   node test-kem-wipe.cjs           passes when nothing is found
 *          node test-kem-wipe.cjs found     passes when each of the three
 *                                           operations leaves at least one value
 *                                           (files without the clearing calls)
 * Exit: 0 pass, 1 expectation not met, 2 set-up broken.
 *
 * Run on 2026-12-23 against the files without the clearing calls (KEM sources
 * alone, -O2): 8 values found. Key generation leaves the three polynomial
 * pieces, encapsulation K and r, decapsulation m, K and r. The other lines are
 * absent there too and show nothing about the clearing; the native twin finds
 * them.
 *
 * How it can lie: values in WebAssembly locals are not in linear memory and are
 * not seen; a changed copy (another encoding) is not seen; the scrub between
 * set-up and operation must reach deeper than the set-up did (SCRUB bytes). The
 * planted control must be found and an unused value must not, else exit 2.
 * Leaves nothing behind.
 */

#ifndef __EMSCRIPTEN__
#error "test_kem_wipe_wasm.c searches WebAssembly linear memory; the native twin is test_kem_wipe.c"
#endif

#include "crypto/enc/kem/fips202.h"
#include "crypto/enc/kem/params.h"
#include "crypto/enc/qgp_mlkem.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern void qgp_secure_memzero(void *ptr, size_t len);

#define MASK   0x5a
#define SCRUB  (384 * 1024)
#define NLEN   32
#define PIECE  64                   /* 32 coefficients of a polynomial */
#define MAXN   8
#define K_BYTE 4                    /* ML-KEM-1024: k = 4 (FIPS 203 table 2) */

typedef struct { const char *name; int len; uint8_t masked[PIECE]; } needle_t;
typedef struct { needle_t n[MAXN]; int count; } set_t;

static uint8_t ek[QGP_MLKEM1024_PUBLICKEYBYTES], dk[QGP_MLKEM1024_SECRETKEYBYTES];
static uint8_t ct[QGP_MLKEM1024_CIPHERTEXTBYTES], in[64], ss[32], ss2[32];
static int total_found, ops_without;

/* a distinct value per label; written straight into `out` */
static __attribute__((noinline)) void fill(uint8_t *out, size_t n, uint64_t label) {
    uint64_t x = label * 0x9e3779b97f4a7c15ull + 0x1234567ull;
    for (size_t i = 0; i < n; i++) {
        x ^= x << 13; x ^= x >> 7; x ^= x << 17;
        out[i] = (uint8_t)(x >> 24);
    }
}

static __attribute__((noinline)) void scrub(void) {
    volatile uint8_t pad[SCRUB];
    for (size_t i = 0; i < sizeof(pad); i++) pad[i] = 0xa5;
}

static void add(set_t *s, const char *name, const uint8_t *v) {
    needle_t *n = &s->n[s->count++];
    n->name = name;
    n->len = NLEN;
    for (int i = 0; i < NLEN; i++) n->masked[i] = v[i] ^ MASK;
}

/* 32 coefficients of element `vec` of the secret vector, from coefficient
 * `first` (even), read from the packed secret key (12 bits each) and written
 * straight into the masked needle as the int16 values `poly` holds. */
static __attribute__((noinline)) void add_poly(set_t *s, const char *name, unsigned vec,
                                               unsigned first, int centered) {
    needle_t *n = &s->n[s->count++];
    const uint8_t *p = dk + (size_t)vec * KYBER_POLYBYTES;
    n->name = name;
    n->len = PIECE;
    for (unsigned j = 0; j < PIECE / 2; j++) {
        unsigned idx = first + j;
        const uint8_t *a = p + 3 * (idx / 2);
        int32_t c = idx % 2 == 0 ? (int32_t)((a[0] | ((unsigned)a[1] << 8)) & 0xFFF)
                                 : (int32_t)(((a[1] >> 4) | ((unsigned)a[2] << 4)) & 0xFFF);
        if (centered && c > (KYBER_Q - 1) / 2) c -= KYBER_Q;
        n->masked[2 * j] = (uint8_t)((uint16_t)c & 0xFF) ^ MASK;
        n->masked[2 * j + 1] = (uint8_t)((uint16_t)c >> 8) ^ MASK;
    }
}

static void add_polys(set_t *s, int centered) {
    add_poly(s, "secret poly 0 [0..31]", 0, 0, centered);
    add_poly(s, "secret poly 1 [64..95]", 1, 64, centered);
    add_poly(s, "secret poly 3 [224..255]", 3, 224, centered);
}

static __attribute__((noinline)) int hits(const uint8_t *masked, int len) {
    const volatile uint8_t *mem = (const volatile uint8_t *)0;
    size_t size = (size_t)__builtin_wasm_memory_size(0) * 65536u;
    int found = 0;
    __asm__("" : "+r"(mem));        /* address 0 is ordinary memory here */
    for (size_t i = 0; i + (size_t)len <= size; i++) {
        int j = 0;
        while (j < len && (uint8_t)(mem[i + j] ^ MASK) == masked[j]) j++;
        if (j == len) found++;
    }
    return found;
}

static void report(const char *op, const set_t *s) {
    int any = 0;
    printf("%s\n", op);
    for (int i = 0; i < s->count; i++) {
        int h = hits(s->n[i].masked, s->n[i].len);
        printf("    %-24s %s (%d)\n", s->n[i].name, h ? "FOUND" : "absent", h);
        any += h > 0;
    }
    total_found += any;
    if (!any) ops_without++;
}

/* G(m || H(ek)) = K || r (FIPS 203 algorithm 17), into the needles */
static __attribute__((noinline)) void enc_needles(set_t *s, const uint8_t m[32]) {
    uint8_t buf[64], kr[64];
    memcpy(buf, m, 32);
    sha3_256(buf + 32, ek, sizeof(ek));
    sha3_512(kr, buf, 64);
    add(s, "message m", m);
    add(s, "K", kr);
    add(s, "re-encryption coins r", kr + 32);
    qgp_secure_memzero(buf, sizeof(buf));
    qgp_secure_memzero(kr, sizeof(kr));
}

/* G(d || k) = rho || sigma (FIPS 203 algorithm 13) */
static __attribute__((noinline)) void key_needles(set_t *s, const uint8_t d[32]) {
    uint8_t buf[33], g[64];
    memcpy(buf, d, 32);
    buf[32] = K_BYTE;
    sha3_512(g, buf, 33);
    add(s, "seed d", d);
    add(s, "noise seed sigma", g + 32);
    qgp_secure_memzero(buf, sizeof(buf));
    qgp_secure_memzero(g, sizeof(g));
}

int main(int argc, char **argv) {
    int expect_found = argc > 1 && strcmp(argv[1], "found") == 0;
    set_t s;

    /* controls: a planted value is found, an unused one is not */
    memset(&s, 0, sizeof(s));
    uint8_t *planted = malloc(NLEN);
    if (!planted) return 2;
    fill(in, 32, 0x91);
    add(&s, "unused", in);
    fill(planted, NLEN, 0x92);
    add(&s, "planted", planted);
    qgp_secure_memzero(in, sizeof(in));
    scrub();
    int c0 = hits(s.n[0].masked, NLEN), c1 = hits(s.n[1].masked, NLEN);
    qgp_secure_memzero(planted, NLEN);
    free(planted);
    printf("controls: planted value %d, unused value %d\n", c1, c0);
    if (c1 < 1 || c0 != 0) { printf("set-up broken\n"); return 2; }

    memset(&s, 0, sizeof(s));
    fill(in, 64, 0x11);             /* d || z */
    key_needles(&s, in);
    scrub();
    if (qgp_mlkem1024_keypair_derand(ek, dk, in) != 0) return 2;
    qgp_secure_memzero(in, sizeof(in));
    add_polys(&s, 1);               /* known only now: read from the packed key */
    report("key generation", &s);

    memset(&s, 0, sizeof(s));
    fill(in, 32, 0x22);             /* m */
    enc_needles(&s, in);
    scrub();
    if (qgp_mlkem1024_encapsulate_derand(ct, ss, ek, in) != 0) return 2;
    uint8_t sum = 0;                /* a check value of K, not K */
    for (int i = 0; i < 32; i++) sum = (uint8_t)(sum * 31 + ss[i]);
    qgp_secure_memzero(in, sizeof(in));
    qgp_secure_memzero(ss, sizeof(ss));
    report("encapsulation", &s);

    add_polys(&s, 0);               /* the reader's side: also its own key */
    scrub();
    if (qgp_mlkem1024_decapsulate(ss2, ct, dk) != 0) return 2;
    uint8_t sum2 = 0;
    for (int i = 0; i < 32; i++) sum2 = (uint8_t)(sum2 * 31 + ss2[i]);
    qgp_secure_memzero(ss2, sizeof(ss2));
    if (sum2 != sum) { printf("set-up broken: decapsulation differs\n"); return 2; }
    report("decapsulation", &s);

    printf("=== Results: %d value(s) found, %d of 3 operation(s) without any ===\n", total_found, ops_without);
    /* without the clearing every one of the three operations leaves something:
     * so the search reaches each of them */
    return expect_found ? (ops_without == 0 ? 0 : 1) : (total_found == 0 ? 0 : 1);
}
