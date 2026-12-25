/**
 * Nodus Connect — what the core does when memory runs out (nc_memory.h).
 *
 * This program is its own allocator (malloc, calloc and realloc over the C
 * library's): the n-th request from now fails, once, and is counted with
 * nc_memory_failed as the browser module's allocator counts it. Each case runs
 * a call again and again, failing its first request, then its second, and so
 * on until a run needs no failing one.
 *
 * What it proves:
 *   M1  dna_identity_to_json / _unsigned: the whole text or NULL. A field that
 *       is lost makes the answer NULL (dna_profile.c); a text json-c itself
 *       shortened without a word is counted (the count grew): the caller sees
 *       one or the other, never a silent short text.
 *   M2  nc_profile_check on a good record: passed, or NC_ERR_INTERNAL. Never
 *       "refused" (the page deletes its copy of a refused profile).
 *   M3  nc_profile_check on bad records (not JSON, JSON null, a number, one
 *       changed character, another person's fingerprint): refused without a
 *       failure; with one refused or NC_ERR_INTERNAL, never passed.
 *   M4  nc_salt_build: a complete record or an error.
 * That a counted failure stops the store and the result is test_nc_fault_matrix
 * T7y (nc_put) and test/connect-memory-wasm.test.js (set_result).
 *
 * One-line breaks: M1, M2: in dna_profile.c put_field answer true at its end;
 * M2: in nc_profile_check return -1 without looking at the count.
 * Requires: glibc (__libc_malloc and friends). Built without ASan: the
 * sanitizer brings its own allocator.
 * Leaves behind: nothing.
 * How it can lie: only one request fails in a run, never two; a library that
 * is linked shared is covered too (it calls this program's malloc), but one
 * that maps memory itself is not. Each case fails when fewer requests than its
 * floor were made to fail, so a case that allocates nothing does not pass.
 */
#include "nc_core.h"
#include "nc_memory.h"
#include "crypto/sign/qgp_dilithium.h"
#include "dht/client/dna_profile.h"

#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern void *__libc_malloc(size_t n);
extern void *__libc_calloc(size_t n, size_t size);
extern void *__libc_realloc(void *p, size_t n);

static long g_fail_in = -1;     /* requests until the failing one; -1 = none */

static bool fail_now(void) {
    if (g_fail_in < 0 || g_fail_in-- > 0) return false;
    nc_memory_failed();
    errno = ENOMEM;
    return true;
}
void *malloc(size_t n) { return fail_now() ? NULL : __libc_malloc(n); }
void *calloc(size_t n, size_t size) { return fail_now() ? NULL : __libc_calloc(n, size); }
void *realloc(void *p, size_t n) { return fail_now() ? NULL : __libc_realloc(p, n); }

static int g_pass, g_fail;
#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; printf("  [ok] %s\n", msg); } \
    else { g_fail++; printf("  [FAIL] %s (line %d)\n", msg, __LINE__); } \
} while (0)

/* Runs body with the n-th request failing, n = 0, 1, ... until none failed. */
#define SWEEP(tries, body) do { \
    for (long n_ = 0; ; n_++) { \
        const unsigned long before_ = nc_memory_failures(); \
        g_fail_in = n_; \
        body \
        g_fail_in = -1; \
        if (nc_memory_failures() == before_) break; \
        (tries)++; \
        if (n_ > 200000) { printf("  [FAIL] endless\n"); g_fail++; break; } \
    } \
} while (0)

static dna_unified_identity_t *full_profile(const nc_keys_t *keys) {
    dna_unified_identity_t *id = dna_identity_create();
    if (!id) return NULL;
    memcpy(id->fingerprint, keys->fp, NC_FP_HEX_LEN);
    memcpy(id->dilithium_pubkey, keys->id.pk.bytes, sizeof(id->dilithium_pubkey));
    memcpy(id->kyber_pubkey, keys->kyber_pk, sizeof(id->kyber_pubkey));
    memcpy(id->mlkem_pubkey, keys->mlkem_pk, sizeof(id->mlkem_pubkey));
    id->has_mlkem_pubkey = true;
    id->has_registered_name = true;
    snprintf(id->registered_name, sizeof(id->registered_name), "alice");
    snprintf(id->wallets.eth, sizeof(id->wallets.eth), "0x1");
    snprintf(id->wallets.sol, sizeof(id->wallets.sol), "S1");
    snprintf(id->socials.telegram, sizeof(id->socials.telegram), "@a");
    snprintf(id->socials.x, sizeof(id->socials.x), "@b");
    snprintf(id->bio, sizeof(id->bio), "a bio with \"quotes\" and /slashes/");
    snprintf(id->location, sizeof(id->location), "here");
    snprintf(id->website, sizeof(id->website), "https://example.org");
    id->created_at = 1700000000ULL;
    id->updated_at = 1700000001ULL;
    id->timestamp = 1700000002ULL;
    id->version = 3;
    char *u = dna_identity_to_json_unsigned(id);
    size_t sl = sizeof(id->signature);
    const bool ok = u && qgp_dsa87_sign(id->signature, &sl, (const uint8_t *)u, strlen(u),
                                        keys->id.sk.bytes) == 0;
    free(u);
    if (!ok) { dna_identity_free(id); return NULL; }
    return id;
}

static void encoder(const dna_unified_identity_t *id) {
    for (int with_sig = 0; with_sig < 2; with_sig++) {
        char *whole = with_sig ? dna_identity_to_json(id) : dna_identity_to_json_unsigned(id);
        int tries = 0, silent = 0, none = 0;
        SWEEP(tries, {
            const unsigned long since = nc_memory_failures();
            char *t = with_sig ? dna_identity_to_json(id) : dna_identity_to_json_unsigned(id);
            if (!t) none++;
            else if (strcmp(t, whole) != 0 && nc_memory_failures() == since) silent++;
            free(t);
        });
        printf("  M1 %s: %d requests failed one by one, %d answers of NULL\n",
               with_sig ? "signed" : "unsigned", tries, none);
        CHECK(whole && tries >= 40 && silent == 0 && none >= 30,
              with_sig ? "M1 the signed text is whole, NULL or counted"
                       : "M1 the unsigned text is whole, NULL or counted");
        free(whole);
    }
}

static void check_good(const char *fp, const char *record) {
    const size_t len = strlen(record);
    int tries = 0, refused = 0, passed = 0, internal = 0;
    SWEEP(tries, {
        dna_unified_identity_t *id = NULL;
        nc_peer_t peer;
        int rc = nc_profile_check(fp, (const uint8_t *)record, len, &id, &peer);
        if (rc == 0) passed += id != NULL && strcmp(peer.fp, fp) == 0;
        else if (rc == NC_ERR_INTERNAL) internal += id == NULL;
        else refused++;
        dna_identity_free(id);
    });
    printf("  M2 %d requests failed one by one: %d passed, %d without memory, %d refused\n",
           tries, passed, internal, refused);
    CHECK(tries >= 80 && refused == 0 && passed >= 1 && internal >= 60 && passed + internal == tries + 1,
          "M2 a good profile is never called refused when memory ran out");
}

static void check_bad(const char *fp, const char *record, const char *what) {
    const size_t len = strlen(record);
    dna_unified_identity_t *id = NULL;
    const int plain = nc_profile_check(fp, (const uint8_t *)record, len, &id, NULL);
    int tries = 0, passed = 0;
    SWEEP(tries, {
        dna_unified_identity_t *got = NULL;
        if (nc_profile_check(fp, (const uint8_t *)record, len, &got, NULL) == 0) passed++;
        dna_identity_free(got);
    });
    char msg[160];
    snprintf(msg, sizeof(msg), "M3 %s: refused, and never passed when memory ran out (%d)", what, tries);
    CHECK(plain == -1 && id == NULL && tries >= 2 && passed == 0, msg);
}

static void builders(const nc_keys_t *a, const nc_keys_t *b) {
    nc_peer_t peer;
    memset(&peer, 0, sizeof(peer));
    memcpy(peer.fp, b->fp, NC_FP_HEX_LEN);
    memcpy(peer.dsa_pk, b->id.pk.bytes, sizeof(peer.dsa_pk));
    memcpy(peer.kyber_pk, b->kyber_pk, sizeof(peer.kyber_pk));
    memcpy(peer.mlkem_pk, b->mlkem_pk, sizeof(peer.mlkem_pk));
    peer.has_mlkem = true;
    uint8_t salt[NC_SALT_LEN];
    memset(salt, 7, sizeof(salt));
    int tries = 0, wrong = 0;
    SWEEP(tries, {
        const unsigned long since = nc_memory_failures();
        uint8_t *out = NULL;
        size_t len = 0;
        int rc = nc_salt_build(a, &peer, salt, &out, &len);
        if (rc == NC_OK ? (len != NC_SALT_BODY_LEN || !out) : (out != NULL && nc_memory_failures() == since)) wrong++;
        free(out);
    });
    CHECK(tries >= 5 && wrong == 0, "M4 a salt agreement record is complete or an error");
}

int main(void) {
    static const char WORDS_A[] = "abandon abandon abandon abandon abandon abandon abandon abandon "
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon "
        "abandon abandon abandon abandon art";
    static const char WORDS_B[] = "legal winner thank year wave sausage worth useful legal winner thank "
        "year wave sausage worth useful legal winner thank year wave sausage worth title";
    nc_keys_t *a = calloc(1, sizeof(*a)), *b = calloc(1, sizeof(*b));
    if (!a || !b || nc_keys_from_words(WORDS_A, a) != 0 || nc_keys_from_words(WORDS_B, b) != 0) {
        printf("FATAL: keys\n");
        return 1;
    }
    dna_unified_identity_t *id = full_profile(a);
    char *record = id ? dna_identity_to_json(id) : NULL;
    if (!record) { printf("FATAL: profile\n"); return 1; }

    encoder(id);
    check_good(a->fp, record);
    check_bad(a->fp, "{\"fingerprint\":", "text that is not JSON");
    check_bad(a->fp, "null", "JSON null");
    check_bad(a->fp, "5", "a number");
    check_bad(b->fp, record, "another person's fingerprint");
    char *bio = strstr(record, "a bio with");
    if (bio) bio[0] = 'A';
    CHECK(bio != NULL, "M3 the bio is in the record");
    check_bad(a->fp, record, "one changed character");
    builders(a, b);

    free(record);
    dna_identity_free(id);
    nc_keys_wipe(a);
    nc_keys_wipe(b);
    free(a);
    free(b);
    printf("=== Results: %d passed, %d failed ===\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
