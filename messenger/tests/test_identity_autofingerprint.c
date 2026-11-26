/* Password-aware auto-fingerprint regression against the actual engine load
 * path and encrypted key files. Fixed dummy key bytes are only local fixtures;
 * messenger initialization is intercepted before databases or transport start. */
#define _XOPEN_SOURCE 700
#include "dna/dna_engine.h"
#include "messenger.h"
#include "crypto/utils/qgp_types.h"
#include "crypto/hash/qgp_sha3.h"
#include <errno.h>
#include <ftw.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

extern int dna_load_identity_internal(dna_engine_t *, const char *, const char *, bool);
static char expected_fp[129];
static int init_calls, bad_fingerprint;

messenger_context_t *messenger_init(const char *fingerprint, const char *db_key) {
    init_calls++;
    if (!fingerprint || strcmp(fingerprint, expected_fp) != 0 ||
        !db_key || strlen(db_key) != 128) bad_fingerprint++;
    return NULL; /* Deliberately stop after fingerprint/password/DB-key derivation. */
}

static int remove_entry(const char *path, const struct stat *st, int type, struct FTW *info) {
    (void)st; (void)type; (void)info;
    return remove(path);
}

static int save_fixture(const char *dir, bool dsa, const char *password) {
    qgp_key_t *key = qgp_key_new(dsa ? QGP_KEY_TYPE_DSA87 : QGP_KEY_TYPE_KEM1024,
                                dsa ? QGP_KEY_PURPOSE_SIGNING : QGP_KEY_PURPOSE_ENCRYPTION);
    if (!key) return -1;
    key->public_key_size = dsa ? 2592 : 1568;
    key->private_key_size = dsa ? 4896 : 3168;
    key->public_key = calloc(1, key->public_key_size);
    key->private_key = calloc(1, key->private_key_size);
    if (!key->public_key || !key->private_key) { qgp_key_free(key); return -1; }
    memset(key->public_key, dsa ? 0x5a : 0x6b, key->public_key_size);
    memset(key->private_key, 0x3c, key->private_key_size);
    if (dsa && qgp_sha3_512_hex(key->public_key, key->public_key_size,
                               expected_fp, sizeof(expected_fp)) != 0) {
        qgp_key_free(key); return -1;
    }
    char path[512];
    snprintf(path, sizeof(path), "%s/keys/identity.%s", dir, dsa ? "dsa" : "kem");
    int rc = qgp_key_save_encrypted(key, path, password);
    qgp_key_free(key);
    return rc;
}

static int check(dna_engine_t *engine, const char *name, const char *fingerprint,
                  const char *password, int expected_result, int expected_inits) {
    init_calls = bad_fingerprint = 0;
    int result = dna_load_identity_internal(engine, fingerprint, password, false);
    bool ok = result == expected_result && init_calls == expected_inits && !bad_fingerprint;
    fprintf(stderr, "%s %s: result=%d, initialization=%d\n",
            ok ? "PASS" : "FAIL", name, result, init_calls);
    return ok ? 0 : 1;
}

int main(void) {
    char dir[] = "/tmp/dna-autofingerprint-XXXXXX";
    if (!mkdtemp(dir)) return 1;
    dna_engine_t *engine = dna_engine_create(dir);
    int failures = 0;
    if (!engine) { failures++; goto cleanup; }
    char keys[512];
    snprintf(keys, sizeof(keys), "%s/keys", dir);
    if ((mkdir(keys, 0700) != 0 && errno != EEXIST) ||
        save_fixture(dir, true, "fixture-password") != 0 ||
        save_fixture(dir, false, "fixture-password") != 0) { failures++; goto cleanup; }
    failures += check(engine, "explicit fingerprint control", expected_fp, "fixture-password",
                       DNA_ENGINE_ERROR_INIT, 1);
    failures += check(engine, "encrypted auto-load needs password", "", NULL,
                       DNA_ENGINE_ERROR_PASSWORD_REQUIRED, 0);
    failures += check(engine, "encrypted auto-load rejects wrong password", "", "wrong",
                       DNA_ENGINE_ERROR_WRONG_PASSWORD, 0);
    failures += check(engine, "encrypted auto-load computes fingerprint", "", "fixture-password",
                       DNA_ENGINE_ERROR_INIT, 1);
    if (save_fixture(dir, true, NULL) != 0 || save_fixture(dir, false, NULL) != 0) {
        failures++; goto cleanup;
    }
    failures += check(engine, "plain auto-load computes fingerprint", "", NULL,
                       DNA_ENGINE_ERROR_INIT, 1);
cleanup:
    dna_engine_destroy(engine);
    if (nftw(dir, remove_entry, 16, FTW_DEPTH | FTW_PHYS) != 0) failures++;
    return failures ? 1 : 0;
}
