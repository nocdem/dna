/**
 * test_kem_wipe — does the compiled ML-KEM / round-3 Kyber code leave its
 * intermediate values on the stack? (plan 2026-12-23-contact-request-privacy,
 * section 4.9, test T-14 b.)
 *
 * What it proves
 *   Each operation below runs on a thread whose stack is a buffer of this
 *   test, filled with a pattern beforehand. After the thread has ended, the
 *   whole buffer is searched for byte strings the operation must have held
 *   at some point: the message m, the re-encryption coins, the noise seed,
 *   the key K, and 64-byte pieces (32 coefficients) of the secret
 *   polynomials. Operations: ML-KEM-1024 key generation, encapsulation and
 *   decapsulation through the qgp_mlkem1024_* wrappers; crypto_kem_keypair
 *   and crypto_kem_enc directly (the two calls no wrapper reaches); and
 *   kyber_r3_keypair / _encapsulate / _decapsulate. Every operation gets a
 *   fresh stack, so one operation cannot overwrite what another left.
 *
 *   The searched values come from the test's own inputs, never from the
 *   stack: the random bytes the code draws are fed by this test (the
 *   qgp_randombytes below is a fixture that hands out a queue of bytes
 *   from a fixed seed), and every needle is derived from that queue, from
 *   the key and ciphertext the operation wrote to static memory, and from
 *   SHA3 calculated on the main thread. The key material of the operations
 *   lives in static memory, so the only copies on the scanned stack are
 *   those the library made itself.
 *
 *   Two modes, chosen by the argument:
 *     clean  (default)  passes when NO needle is found. Run against the
 *                       files with the clearing calls.
 *     found             passes when every operation shows at least one
 *                       needle. Run against the files without the clearing
 *                       calls; it shows that the search can see what the
 *                       old code leaves. Exit codes: 0 pass, 1 expectation
 *                       not met, 2 test setup broken.
 *   Both modes first run two controls on the same machinery: a planted
 *   value that must be found, and a value never used that must not be. If
 *   either fails the program exits 2: a "clean" result could then mean
 *   nothing.
 *
 * Meaningful at the optimisation level of the release (-O2), the level the
 * plan names for T-14. Expectation, not measured: at -O0 the compiler keeps
 * more copies of values in the stack frames, so "clean" may fail for
 * reasons that are not the arrays of section 4.9. Each hit prints its depth
 * below the top of the stack buffer; a hit in "clean" mode must be traced
 * to a frame and a variable before it is called a defect or an
 * out-of-scope spill (section 4.9 does not claim Keccak spill slots).
 * The operation runs below a 16 KiB padded frame (run_padded), so that the
 * exit path of the C library cannot overwrite what a shallow array held.
 *
 * How it can pass falsely
 *   - A needle whose in-memory form differs from the form searched: the
 *     secret polynomials are searched as int16 values, little-endian (the
 *     form of `poly`), centered after the NTT in key generation and as
 *     12-bit values in decapsulation (poly_frombytes). The run in "found"
 *     mode is what shows, needle by needle, that a form is really seen; a
 *     needle never found there says nothing in "clean" mode.
 *   - Only whole pieces are searched. A single word the compiler left in
 *     a register or a spilled temporary (Keccak permutation, NTT, CBD,
 *     comparison result) is neither found nor claimed. Values derived from
 *     the secrets (sp, ep, the products) are not searched at all.
 *   - The stack searched is that of one thread; copies in registers, in
 *     the kernel or in other memory are out of reach.
 *   - qgp_secure_memzero is defined here with a volatile loop, as the
 *     browser module does (web-wallet/crypto/nodus-send-wasm.c); the
 *     native explicit_bzero of qgp_platform_linux.c is not exercised.
 *   - The search is byte-exact on a little-endian machine.
 *
 * What it leaves behind: nothing outside its own memory.
 * Compile flags: none specific; -O2 required for a meaningful result.
 * Linked sources: the ten .c files of shared/crypto/enc/kem, qgp_mlkem.c,
 * kyber_r3_legacy.c; it defines qgp_randombytes and qgp_secure_memzero
 * itself, so it must not be linked with qgp_random.c or the platform file.
 *
 * kw_find / kw_search_range have no dependency; compile this file with
 * -DKEM_WIPE_SEARCH_ONLY to get those two functions alone (for the
 * WebAssembly parity program).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* ── search part: no dependency, usable on any memory range ───────────── */

#define KW_NEEDLE_MAX 64

typedef struct {
    char     name[48];
    uint8_t  data[KW_NEEDLE_MAX];
    size_t   len;
    size_t   hits;   /* filled by kw_search_range */
    size_t   first;  /* offset in the range of the first hit; valid when hits > 0 */
} kw_needle;

/* Number of places (overlaps counted) where needle[0..nlen) lies in
 * mem[0..memlen). 0 when the needle is empty or longer than the range.
 * *first (when not NULL) receives the offset of the first place. */
size_t kw_find(const uint8_t *mem, size_t memlen,
               const uint8_t *needle, size_t nlen, size_t *first)
{
    size_t i, count = 0;

    if (nlen == 0 || memlen < nlen)
        return 0;
    for (i = 0; i + nlen <= memlen; i++) {
        if (mem[i] == needle[0] && memcmp(mem + i, needle, nlen) == 0) {
            if (count == 0 && first)
                *first = i;
            count++;
        }
    }
    return count;
}

/* Search mem[0..memlen) for every needle; the count goes to needles[i].hits.
 * Returns the number of needles with at least one hit. */
size_t kw_search_range(const uint8_t *mem, size_t memlen,
                       kw_needle *needles, size_t n)
{
    size_t i, found = 0;

    for (i = 0; i < n; i++) {
        needles[i].first = 0;
        needles[i].hits = kw_find(mem, memlen, needles[i].data, needles[i].len,
                                  &needles[i].first);
        if (needles[i].hits)
            found++;
    }
    return found;
}

#ifndef KEM_WIPE_SEARCH_ONLY

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>

#include "crypto/enc/kem/fips202.h"      /* sha3_256, sha3_512 (main thread only) */
#include "crypto/enc/kem/kem.h"
#include "crypto/enc/kem/params.h"
#include "crypto/enc/kyber_r3_legacy.h"
#include "crypto/enc/qgp_mlkem.h"
#include "crypto/utils/qgp_platform.h"   /* qgp_secure_memzero prototype */
#include "crypto/utils/qgp_random.h"     /* qgp_randombytes prototype */

#define STACK_BYTES   (512u * 1024u)
#define STACK_FILL_SEED 0x57ACull

/* ── fixtures: deterministic bytes, a queue-fed randomness source ─────── */

/* splitmix64 stream from a seed; fills n bytes. */
static void kw_fill(uint8_t *out, size_t n, uint64_t seed)
{
    uint64_t x = seed;
    size_t i = 0;

    while (i < n) {
        uint64_t z = (x += 0x9E3779B97F4A7C15ull);
        size_t k;
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
        z ^= z >> 31;
        for (k = 0; k < 8 && i < n; k++, i++)
            out[i] = (uint8_t)(z >> (8 * k));
    }
}

static uint8_t g_rng[256];
static size_t  g_rng_len, g_rng_pos;

/* Test fixture: hands out the queued bytes in order; a request beyond the
 * queue fails, so an unexpected draw shows up as an error, not as zeros. */
int qgp_randombytes(uint8_t *buf, size_t len)
{
    if (g_rng_pos + len > g_rng_len)
        return -1;
    memcpy(buf, g_rng + g_rng_pos, len);
    g_rng_pos += len;
    return 0;
}

/* Test fixture: the volatile-pointer definition of the browser module. */
void qgp_secure_memzero(void *ptr, size_t len)
{
    volatile uint8_t *v = (volatile uint8_t *)ptr;

    if (!ptr)
        return;
    while (len--)
        *v++ = 0;
}

static void rng_queue(const uint8_t *a, size_t alen, const uint8_t *b, size_t blen)
{
    g_rng_len = 0;
    g_rng_pos = 0;
    memcpy(g_rng, a, alen);
    g_rng_len = alen;
    if (b) {
        memcpy(g_rng + alen, b, blen);
        g_rng_len += blen;
    }
}

/* ── static memory of the operations (so the scanned stack holds only
 *    what the library itself copied there) ───────────────────────────── */

static uint8_t g_ek[QGP_MLKEM1024_PUBLICKEYBYTES];
static uint8_t g_dk[QGP_MLKEM1024_SECRETKEYBYTES];
static uint8_t g_ct[QGP_MLKEM1024_CIPHERTEXTBYTES];
static uint8_t g_ss[QGP_MLKEM1024_SHAREDSECRET_BYTES];
static uint8_t g_ss_dec[QGP_MLKEM1024_SHAREDSECRET_BYTES];

static uint8_t g_ek2[QGP_MLKEM1024_PUBLICKEYBYTES];
static uint8_t g_dk2[QGP_MLKEM1024_SECRETKEYBYTES];
static uint8_t g_ct2[QGP_MLKEM1024_CIPHERTEXTBYTES];
static uint8_t g_ss2[QGP_MLKEM1024_SHAREDSECRET_BYTES];

static uint8_t g_r3_pk[KYBER_R3_PUBLICKEYBYTES];
static uint8_t g_r3_sk[KYBER_R3_SECRETKEYBYTES];
static uint8_t g_r3_ct[KYBER_R3_CIPHERTEXTBYTES];
static uint8_t g_r3_ss[KYBER_R3_SHAREDSECRETBYTES];
static uint8_t g_r3_ss_dec[KYBER_R3_SHAREDSECRETBYTES];

/* ── running one operation on a prepared stack ────────────────────────── */

typedef int (*kw_op_fn)(void);

static kw_op_fn g_op;
static int      g_op_rc;

/* The operation runs below a padded frame of this size. Without it a
 * shallow array of the operation (coins in crypto_kem_keypair, d in
 * kyber_r3_keypair) lies within a few dozen bytes of the thread-start
 * frame of the C library, whose exit path writes there after the
 * operation has returned. */
#define PAD_BYTES (16u * 1024u)

static __attribute__((noinline)) void run_padded(void)
{
    volatile uint8_t pad[PAD_BYTES];

    pad[0] = 0xEE;
    pad[PAD_BYTES - 1] = 0xEE;
    g_op_rc = g_op();
    /* the pad ends are intact: the operation stayed below the pad */
    if (pad[0] != 0xEE || pad[PAD_BYTES - 1] != 0xEE)
        g_op_rc = -102;
}

static void *thread_main(void *arg)
{
    (void)arg;
    run_padded();
    return NULL;
}

/* Fill the stack buffer with a pattern, run `op` on it in a new thread,
 * wait for the thread. Returns the operation's return code, or -100 when
 * the thread could not be made. */
static int run_on_stack(kw_op_fn op, uint8_t *stack)
{
    pthread_attr_t attr;
    pthread_t th;

    kw_fill(stack, STACK_BYTES, STACK_FILL_SEED);
    g_op = op;
    g_op_rc = -101;
    if (pthread_attr_init(&attr) != 0)
        return -100;
    if (pthread_attr_setstack(&attr, stack, STACK_BYTES) != 0 ||
        pthread_create(&th, &attr, thread_main, NULL) != 0) {
        pthread_attr_destroy(&attr);
        return -100;
    }
    pthread_join(th, NULL);
    pthread_attr_destroy(&attr);
    return g_op_rc;
}

/* ── the operations ───────────────────────────────────────────────────── */

static int op_mlkem_keygen(void) { return qgp_mlkem1024_keypair(g_ek, g_dk); }
static int op_mlkem_enc(void)    { return qgp_mlkem1024_encapsulate(g_ct, g_ss, g_ek); }
static int op_mlkem_dec(void)    { return qgp_mlkem1024_decapsulate(g_ss_dec, g_ct, g_dk); }
static int op_kem_keygen(void)   { return crypto_kem_keypair(g_ek2, g_dk2); }
static int op_kem_enc(void)      { return crypto_kem_enc(g_ct2, g_ss2, g_ek2); }
static int op_r3_keygen(void)    { return kyber_r3_keypair(g_r3_pk, g_r3_sk); }
static int op_r3_enc(void)       { return kyber_r3_encapsulate(g_r3_ct, g_r3_ss, g_r3_pk); }
static int op_r3_dec(void)       { return kyber_r3_decapsulate(g_r3_ss_dec, g_r3_ct, g_r3_sk); }

/* Control: leaves a known value in a dead stack frame on purpose. */
static uint8_t g_ctrl_planted[32];
static __attribute__((noinline)) int op_control(void)
{
    volatile uint8_t dead[32];
    size_t i;

    for (i = 0; i < sizeof(dead); i++)
        dead[i] = g_ctrl_planted[i];
    return 0;
}

/* ── needles ──────────────────────────────────────────────────────────── */

typedef struct {
    kw_needle n[16];
    size_t    count;
} needle_set;

static void add_needle(needle_set *s, const char *name, const uint8_t *data, size_t len)
{
    kw_needle *x;

    if (s->count >= sizeof(s->n) / sizeof(s->n[0]) || len > KW_NEEDLE_MAX) {
        fprintf(stderr, "test setup: needle table full or needle too long\n");
        exit(2);
    }
    x = &s->n[s->count++];
    memset(x, 0, sizeof(*x));
    snprintf(x->name, sizeof(x->name), "%s", name);
    memcpy(x->data, data, len);
    x->len = len;
}

/* 32 coefficients (64 bytes) of vector element `vec` of a polyvec that was
 * serialised by polyvec_tobytes (12-bit values in [0, q), 3 bytes per two
 * coefficients), starting at coefficient `first` (even), as the int16
 * values a `poly` holds in memory, little-endian. `centered`: the form after
 * poly_reduce (values in [-1664, 1664]); otherwise the 12-bit value as
 * poly_frombytes stores it. */
static void poly_piece(uint8_t out[64], const uint8_t *vecbytes,
                       unsigned vec, unsigned first, int centered)
{
    const uint8_t *p = vecbytes + (size_t)vec * KYBER_POLYBYTES;
    unsigned j;

    for (j = 0; j < 32; j++) {
        unsigned idx = first + j;
        const uint8_t *a = p + 3 * (idx / 2);
        int32_t c = (idx % 2 == 0)
            ? (int32_t)((a[0] | ((unsigned)a[1] << 8)) & 0xFFF)
            : (int32_t)(((a[1] >> 4) | ((unsigned)a[2] << 4)) & 0xFFF);
        uint16_t v;

        if (centered && c > (KYBER_Q - 1) / 2)
            c -= KYBER_Q;
        v = (uint16_t)c;
        out[2 * j]     = (uint8_t)(v & 0xFF);
        out[2 * j + 1] = (uint8_t)(v >> 8);
    }
}

static void add_poly_needles(needle_set *s, const uint8_t *sk, int centered)
{
    uint8_t piece[64];

    poly_piece(piece, sk, 0, 0, centered);
    add_needle(s, centered ? "skpv[0][0..31] centered" : "skpv[0][0..31] 12-bit", piece, 64);
    poly_piece(piece, sk, 1, 64, centered);
    add_needle(s, centered ? "skpv[1][64..95] centered" : "skpv[1][64..95] 12-bit", piece, 64);
    poly_piece(piece, sk, 3, 224, centered);
    add_needle(s, centered ? "skpv[3][224..255] centered" : "skpv[3][224..255] 12-bit", piece, 64);
}

/* ML-KEM: G(m || H(ek)) -> K = first half, r = second half. */
static void add_enc_needles(needle_set *s, const uint8_t m[32], const uint8_t *ek)
{
    uint8_t in[64], kr[64];

    memcpy(in, m, 32);
    sha3_256(in + 32, ek, QGP_MLKEM1024_PUBLICKEYBYTES);
    sha3_512(kr, in, 64);
    add_needle(s, "message m", m, 32);
    add_needle(s, "K (first half of G)", kr, 32);
    add_needle(s, "re-encryption coins r", kr + 32, 32);
}

/* ── one operation: queue, run, search ────────────────────────────────── */

typedef struct {
    const char *name;
    needle_set  set;
    size_t      found;    /* needles with at least one hit */
} op_result;

static int g_total_found;
static int g_ops_without_hit;

static int finish_op(op_result *r, const uint8_t *stack)
{
    size_t i;

    r->found = kw_search_range(stack, STACK_BYTES, r->set.n, r->set.count);
    printf("%s\n", r->name);
    for (i = 0; i < r->set.count; i++) {
        const kw_needle *x = &r->set.n[i];

        /* depth = bytes below the top of the stack buffer, where the first
         * hit lies: tells whether it is in a frame of the operation */
        if (x->hits)
            printf("    %-30s FOUND (%zu), first at depth %zu\n", x->name,
                   x->hits, STACK_BYTES - x->first);
        else
            printf("    %-30s absent\n", x->name);
    }
    g_total_found += (int)r->found;
    if (r->found == 0)
        g_ops_without_hit++;
    return 0;
}

static int run_op(op_result *r, kw_op_fn op, uint8_t *stack)
{
    int rc = run_on_stack(op, stack);

    if (rc != 0) {
        fprintf(stderr, "test setup: operation \"%s\" returned %d\n", r->name, rc);
        return -1;
    }
    return 0;
}

int main(int argc, char **argv)
{
    int expect_found = 0;
    uint8_t *stack = NULL;
    uint8_t d[32], z[32], m[32], hek[32], sig_in[33], sig[64], c2[32];
    uint8_t r3d[32], r3z[32], r3rand[32], r3m[32], r3in[64], r3kr[64];
    op_result r;
    needle_set ctl;

    if (argc >= 2) {
        if (strcmp(argv[1], "found") == 0)
            expect_found = 1;
        else if (strcmp(argv[1], "clean") != 0) {
            fprintf(stderr, "usage: %s [clean|found]\n", argv[0]);
            return 2;
        }
    }
    if (posix_memalign((void **)&stack, 4096, STACK_BYTES) != 0) {
        fprintf(stderr, "test setup: no memory for the stack\n");
        return 2;
    }

    /* ── controls ──────────────────────────────────────────────────── */
    kw_fill(g_ctrl_planted, 32, 0xC0DEull);
    kw_fill(c2, 32, 0xBADull);       /* never used anywhere */
    memset(&ctl, 0, sizeof(ctl));
    add_needle(&ctl, "control: planted value", g_ctrl_planted, 32);
    add_needle(&ctl, "control: unused value", c2, 32);
    if (run_on_stack(op_control, stack) != 0) {
        fprintf(stderr, "test setup: control thread failed\n");
        return 2;
    }
    kw_search_range(stack, STACK_BYTES, ctl.n, ctl.count);
    printf("controls: planted value %s (%zu), unused value %s (%zu)\n",
           ctl.n[0].hits ? "FOUND" : "absent", ctl.n[0].hits,
           ctl.n[1].hits ? "FOUND" : "absent", ctl.n[1].hits);
    if (ctl.n[0].hits == 0 || ctl.n[1].hits != 0) {
        fprintf(stderr, "test setup broken: the search does not see a planted value, "
                        "or sees an unused one\n");
        return 2;
    }

    /* ── ML-KEM-1024 key generation (wrapper): queue d || z ─────────── */
    memset(&r, 0, sizeof(r));
    r.name = "ML-KEM-1024 key generation (qgp_mlkem1024_keypair)";
    kw_fill(d, 32, 0x1001ull);
    kw_fill(z, 32, 0x1002ull);
    rng_queue(d, 32, z, 32);
    if (run_op(&r, op_mlkem_keygen, stack) != 0)
        return 2;
    memcpy(sig_in, d, 32);
    sig_in[32] = KYBER_K;
    sha3_512(sig, sig_in, 33);
    add_needle(&r.set, "noise seed sigma", sig + 32, 32);
    add_poly_needles(&r.set, g_dk, 1);
    finish_op(&r, stack);

    /* ── ML-KEM-1024 encapsulation (wrapper): queue m ───────────────── */
    memset(&r, 0, sizeof(r));
    r.name = "ML-KEM-1024 encapsulation (qgp_mlkem1024_encapsulate)";
    kw_fill(m, 32, 0x2001ull);
    rng_queue(m, 32, NULL, 0);
    if (run_op(&r, op_mlkem_enc, stack) != 0)
        return 2;
    add_enc_needles(&r.set, m, g_ek);
    finish_op(&r, stack);

    /* ── ML-KEM-1024 decapsulation (wrapper) ────────────────────────── */
    memset(&r, 0, sizeof(r));
    r.name = "ML-KEM-1024 decapsulation (qgp_mlkem1024_decapsulate)";
    rng_queue(m, 0, NULL, 0);
    if (run_op(&r, op_mlkem_dec, stack) != 0)
        return 2;
    if (memcmp(g_ss, g_ss_dec, 32) != 0) {
        fprintf(stderr, "test setup: decapsulation did not give the encapsulated secret\n");
        return 2;
    }
    add_enc_needles(&r.set, m, g_ek);
    add_poly_needles(&r.set, g_dk, 0);
    finish_op(&r, stack);

    /* ── crypto_kem_keypair directly: queue d || z (coins array) ────── */
    memset(&r, 0, sizeof(r));
    r.name = "ML-KEM-1024 key generation (crypto_kem_keypair)";
    kw_fill(d, 32, 0x3001ull);
    kw_fill(z, 32, 0x3002ull);
    rng_queue(d, 32, z, 32);
    if (run_op(&r, op_kem_keygen, stack) != 0)
        return 2;
    memcpy(sig_in, d, 32);
    sig_in[32] = KYBER_K;
    sha3_512(sig, sig_in, 33);
    add_needle(&r.set, "coins d", d, 32);
    add_needle(&r.set, "coins z", z, 32);
    add_needle(&r.set, "noise seed sigma", sig + 32, 32);
    add_poly_needles(&r.set, g_dk2, 1);
    finish_op(&r, stack);

    /* ── crypto_kem_enc directly: queue m (coins array) ─────────────── */
    memset(&r, 0, sizeof(r));
    r.name = "ML-KEM-1024 encapsulation (crypto_kem_enc)";
    kw_fill(m, 32, 0x4001ull);
    rng_queue(m, 32, NULL, 0);
    if (run_op(&r, op_kem_enc, stack) != 0)
        return 2;
    add_enc_needles(&r.set, m, g_ek2);
    finish_op(&r, stack);

    /* ── round-3 key generation: queue d || z ───────────────────────── */
    memset(&r, 0, sizeof(r));
    r.name = "Kyber round-3 key generation (kyber_r3_keypair)";
    kw_fill(r3d, 32, 0x5001ull);
    kw_fill(r3z, 32, 0x5002ull);
    rng_queue(r3d, 32, r3z, 32);
    if (run_op(&r, op_r3_keygen, stack) != 0)
        return 2;
    sha3_512(sig, r3d, 32);          /* round-3: G(d) over 32 bytes, no k byte */
    add_needle(&r.set, "seed d", r3d, 32);
    add_needle(&r.set, "noise seed sigma", sig + 32, 32);
    add_poly_needles(&r.set, g_r3_sk, 1);
    finish_op(&r, stack);

    /* ── round-3 encapsulation: queue one draw, m = H(draw) ─────────── */
    memset(&r, 0, sizeof(r));
    r.name = "Kyber round-3 encapsulation (kyber_r3_encapsulate)";
    kw_fill(r3rand, 32, 0x6001ull);
    rng_queue(r3rand, 32, NULL, 0);
    if (run_op(&r, op_r3_enc, stack) != 0)
        return 2;
    sha3_256(r3m, r3rand, 32);
    memcpy(r3in, r3m, 32);
    sha3_256(hek, g_r3_pk, KYBER_R3_PUBLICKEYBYTES);
    memcpy(r3in + 32, hek, 32);
    sha3_512(r3kr, r3in, 64);
    add_needle(&r.set, "message m = H(draw)", r3m, 32);
    add_needle(&r.set, "K' (first half of G)", r3kr, 32);
    add_needle(&r.set, "re-encryption coins r", r3kr + 32, 32);
    finish_op(&r, stack);

    /* ── round-3 decapsulation ──────────────────────────────────────── */
    memset(&r, 0, sizeof(r));
    r.name = "Kyber round-3 decapsulation (kyber_r3_decapsulate)";
    rng_queue(r3rand, 0, NULL, 0);
    if (run_op(&r, op_r3_dec, stack) != 0)
        return 2;
    if (memcmp(g_r3_ss, g_r3_ss_dec, 32) != 0) {
        fprintf(stderr, "test setup: round-3 decapsulation did not give the encapsulated secret\n");
        return 2;
    }
    add_needle(&r.set, "message m = H(draw)", r3m, 32);
    add_needle(&r.set, "K' (first half of G)", r3kr, 32);
    add_needle(&r.set, "re-encryption coins r", r3kr + 32, 32);
    add_poly_needles(&r.set, g_r3_sk, 0);
    finish_op(&r, stack);

    free(stack);

    if (expect_found) {
        printf("expected: FOUND in every operation (files without clearing calls)\n");
        printf("result: %d needle(s) found, %d operation(s) without any\n",
               g_total_found, g_ops_without_hit);
        return g_ops_without_hit == 0 ? 0 : 1;
    }
    printf("expected: nothing found (files with clearing calls)\n");
    printf("result: %d needle(s) found\n", g_total_found);
    return g_total_found == 0 ? 0 : 1;
}

#endif /* KEM_WIPE_SEARCH_ONLY */
