/**
 * Unit tests for database encryption module (SQLCipher integration).
 *
 * Tests key derivation determinism, hex output validity, encrypted DB
 * open/reopen, legacy unencrypted DB handling, failure preservation,
 * and NULL parameter rejection.
 *
 * @file test_db_encryption.c
 * @date 2026-04-02
 */

#include "database/db_encryption.h"
#include <sqlite3.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <ctype.h>
#include <unistd.h>
#include <sys/stat.h>

/* Every invocation owns its fixtures, including failed-run cleanup. */
static char test_dir[] = "/tmp/dna-db-encryption-XXXXXX";
static char test_paths[7][256];
#define TEST_DB_REOPEN      test_paths[0]
#define TEST_DB_LEGACY      test_paths[1]
#define TEST_DB_NO_KEY      test_paths[2]
#define TEST_DB_PRESERVE    test_paths[3]
#define TEST_DB_INVALID     test_paths[4]
#define TEST_DB_DIRECTORY   test_paths[5]
#define TEST_DB_NULL        test_paths[6]

static int tests_passed = 0;
static int tests_failed = 0;

#define TEST_PASS(name) do { \
    printf("  PASS: %s\n", name); \
    tests_passed++; \
} while (0)

#define TEST_FAIL(name, reason) do { \
    printf("  FAIL: %s — %s\n", name, reason); \
    tests_failed++; \
} while (0)

/* Clean up a test DB and its WAL/SHM files */
static void cleanup_db(const char *path)
{
    char buf[1060];
    remove(path);
    snprintf(buf, sizeof(buf), "%s-wal", path);
    remove(buf);
    snprintf(buf, sizeof(buf), "%s-shm", path);
    remove(buf);
}

/* Fake secret key for testing (not a real Dilithium key, just deterministic bytes) */
static void fill_test_key(uint8_t *key, size_t len, uint8_t seed)
{
    for (size_t i = 0; i < len; i++) {
        key[i] = (uint8_t)((seed + i) & 0xFF);
    }
}

/* =========================================================================
 * Test 1: Key derivation is deterministic
 * ========================================================================= */
static void test_key_derivation_deterministic(void)
{
    const char *name = "key derivation is deterministic";
    uint8_t secret[4896];
    fill_test_key(secret, sizeof(secret), 0x42);

    char hex1[129] = {0};
    char hex2[129] = {0};

    int rc1 = db_derive_encryption_key(secret, sizeof(secret), hex1, sizeof(hex1));
    int rc2 = db_derive_encryption_key(secret, sizeof(secret), hex2, sizeof(hex2));

    if (rc1 != 0 || rc2 != 0) {
        TEST_FAIL(name, "db_derive_encryption_key returned error");
        return;
    }

    if (strcmp(hex1, hex2) != 0) {
        TEST_FAIL(name, "two calls produced different output");
        return;
    }

    TEST_PASS(name);
}

/* =========================================================================
 * Test 2: Key derivation produces valid 128-char hex
 * ========================================================================= */
static void test_key_derivation_valid_hex(void)
{
    const char *name = "key derivation produces valid hex";
    uint8_t secret[4896];
    fill_test_key(secret, sizeof(secret), 0xAB);

    char hex[129] = {0};
    int rc = db_derive_encryption_key(secret, sizeof(secret), hex, sizeof(hex));
    if (rc != 0) {
        TEST_FAIL(name, "db_derive_encryption_key returned error");
        return;
    }

    size_t len = strlen(hex);
    if (len != 128) {
        char msg[128];
        snprintf(msg, sizeof(msg), "expected 128 hex chars, got %zu", len);
        TEST_FAIL(name, msg);
        return;
    }

    for (size_t i = 0; i < len; i++) {
        if (!isxdigit((unsigned char)hex[i])) {
            TEST_FAIL(name, "non-hex character in output");
            return;
        }
    }

    TEST_PASS(name);
}

/* =========================================================================
 * Test 3: Encrypted DB cannot be opened without key
 * ========================================================================= */
static void test_encrypted_db_no_key_fails(void)
{
    const char *name = "encrypted DB cannot be opened without key";
    const char *path = TEST_DB_NO_KEY;
    cleanup_db(path);

    uint8_t secret[4896];
    fill_test_key(secret, sizeof(secret), 0x01);
    char hex[129] = {0};
    db_derive_encryption_key(secret, sizeof(secret), hex, sizeof(hex));

    /* Create an encrypted DB with some data */
    sqlite3 *db = NULL;
    int rc = dna_db_open_encrypted(path, hex, &db);
    if (rc != 0 || !db) {
        TEST_FAIL(name, "failed to create encrypted DB");
        cleanup_db(path);
        return;
    }
    sqlite3_exec(db, "CREATE TABLE test_tbl (id INTEGER PRIMARY KEY, val TEXT);", NULL, NULL, NULL);
    sqlite3_exec(db, "INSERT INTO test_tbl VALUES (1, 'secret_data');", NULL, NULL, NULL);
    sqlite3_close(db);
    db = NULL;

    /* Try to open with plain sqlite3_open_v2 (no key) */
    rc = sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX, NULL);
    if (rc != SQLITE_OK) {
        /* Could not even open the file — encryption is working */
        if (db) sqlite3_close(db);
        TEST_PASS(name);
        cleanup_db(path);
        return;
    }

    /* Opened, but SELECT should fail with SQLITE_NOTADB on encrypted file */
    rc = sqlite3_exec(db, "SELECT count(*) FROM sqlite_master;", NULL, NULL, NULL);
    sqlite3_close(db);

    if (rc == SQLITE_NOTADB || rc != SQLITE_OK) {
        TEST_PASS(name);
    } else {
        TEST_FAIL(name, "plain open + SELECT succeeded on encrypted DB");
    }

    cleanup_db(path);
}

/* =========================================================================
 * Test 4: Encrypted DB can be reopened with same key
 * ========================================================================= */
static void test_encrypted_db_reopen(void)
{
    const char *name = "encrypted DB can be reopened with same key";
    const char *path = TEST_DB_REOPEN;
    cleanup_db(path);

    uint8_t secret[4896];
    fill_test_key(secret, sizeof(secret), 0x77);
    char hex[129] = {0};
    db_derive_encryption_key(secret, sizeof(secret), hex, sizeof(hex));

    /* Create and write data */
    sqlite3 *db = NULL;
    int rc = dna_db_open_encrypted(path, hex, &db);
    if (rc != 0 || !db) {
        TEST_FAIL(name, "failed to create encrypted DB");
        cleanup_db(path);
        return;
    }
    sqlite3_exec(db, "CREATE TABLE reopen_test (id INTEGER, data TEXT);", NULL, NULL, NULL);
    sqlite3_exec(db, "INSERT INTO reopen_test VALUES (42, 'hello_encrypted');", NULL, NULL, NULL);
    sqlite3_close(db);
    db = NULL;

    /* Reopen with same key */
    rc = dna_db_open_encrypted(path, hex, &db);
    if (rc != 0 || !db) {
        TEST_FAIL(name, "failed to reopen encrypted DB");
        cleanup_db(path);
        return;
    }

    /* Verify data is readable */
    sqlite3_stmt *stmt = NULL;
    rc = sqlite3_prepare_v2(db, "SELECT data FROM reopen_test WHERE id = 42;", -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        TEST_FAIL(name, "prepare SELECT failed after reopen");
        sqlite3_close(db);
        cleanup_db(path);
        return;
    }

    rc = sqlite3_step(stmt);
    if (rc != SQLITE_ROW) {
        TEST_FAIL(name, "no row returned after reopen");
        sqlite3_finalize(stmt);
        sqlite3_close(db);
        cleanup_db(path);
        return;
    }

    const char *val = (const char *)sqlite3_column_text(stmt, 0);
    if (!val || strcmp(val, "hello_encrypted") != 0) {
        TEST_FAIL(name, "data mismatch after reopen");
    } else {
        TEST_PASS(name);
    }

    sqlite3_finalize(stmt);
    sqlite3_close(db);
    cleanup_db(path);
}

/* =========================================================================
 * Test 5: Unencrypted legacy DB is deleted and recreated
 * ========================================================================= */
static void test_legacy_db_replaced(void)
{
    const char *name = "unencrypted legacy DB is deleted and recreated";
    const char *path = TEST_DB_LEGACY;
    cleanup_db(path);

    /* Create a plain unencrypted DB with data */
    sqlite3 *plain_db = NULL;
    int rc = sqlite3_open_v2(path, &plain_db,
        SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX, NULL);
    if (rc != SQLITE_OK) {
        TEST_FAIL(name, "failed to create plain DB");
        if (plain_db) sqlite3_close(plain_db);
        cleanup_db(path);
        return;
    }
    sqlite3_exec(plain_db, "CREATE TABLE legacy_data (id INTEGER, info TEXT);", NULL, NULL, NULL);
    sqlite3_exec(plain_db, "INSERT INTO legacy_data VALUES (1, 'old_stuff');", NULL, NULL, NULL);
    sqlite3_close(plain_db);
    plain_db = NULL;

    /* Now open with dna_db_open_encrypted — should delete and recreate */
    uint8_t secret[4896];
    fill_test_key(secret, sizeof(secret), 0xCC);
    char hex[129] = {0};
    db_derive_encryption_key(secret, sizeof(secret), hex, sizeof(hex));

    sqlite3 *enc_db = NULL;
    rc = dna_db_open_encrypted(path, hex, &enc_db);
    if (rc != 0 || !enc_db) {
        TEST_FAIL(name, "dna_db_open_encrypted failed on legacy DB");
        cleanup_db(path);
        return;
    }

    /* The old legacy_data table should NOT exist (DB was recreated empty) */
    sqlite3_stmt *stmt = NULL;
    rc = sqlite3_prepare_v2(enc_db,
        "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='legacy_data';",
        -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        TEST_FAIL(name, "prepare query on recreated DB failed");
        sqlite3_close(enc_db);
        cleanup_db(path);
        return;
    }

    rc = sqlite3_step(stmt);
    if (rc != SQLITE_ROW) {
        TEST_FAIL(name, "no row from sqlite_master query");
        sqlite3_finalize(stmt);
        sqlite3_close(enc_db);
        cleanup_db(path);
        return;
    }

    int count = sqlite3_column_int(stmt, 0);
    sqlite3_finalize(stmt);
    sqlite3_close(enc_db);

    if (count == 0) {
        TEST_PASS(name);
    } else {
        TEST_FAIL(name, "legacy_data table still exists after migration");
    }

    cleanup_db(path);
}

/* =========================================================================
 * Test 6: NULL/invalid parameters rejected
 * ========================================================================= */
static void test_null_parameters_rejected(void)
{
    const char *name = "NULL/invalid parameters rejected";
    char hex[129] = {0};
    uint8_t secret[32] = {0};
    sqlite3 *db = NULL;
    int failures = 0;

    /* db_derive_encryption_key: NULL secret_key */
    if (db_derive_encryption_key(NULL, 32, hex, sizeof(hex)) != -1) {
        printf("    sub-fail: NULL secret_key not rejected\n");
        failures++;
    }

    /* db_derive_encryption_key: zero sk_len */
    if (db_derive_encryption_key(secret, 0, hex, sizeof(hex)) != -1) {
        printf("    sub-fail: zero sk_len not rejected\n");
        failures++;
    }

    /* db_derive_encryption_key: NULL hex_key_out */
    if (db_derive_encryption_key(secret, sizeof(secret), NULL, 129) != -1) {
        printf("    sub-fail: NULL hex_key_out not rejected\n");
        failures++;
    }

    /* db_derive_encryption_key: buffer too small */
    if (db_derive_encryption_key(secret, sizeof(secret), hex, 64) != -1) {
        printf("    sub-fail: small buffer not rejected\n");
        failures++;
    }

    /* dna_db_open_encrypted: NULL path */
    if (dna_db_open_encrypted(NULL, "aabbcc", &db) != -1) {
        printf("    sub-fail: NULL path not rejected\n");
        failures++;
    }

    /* dna_db_open_encrypted: NULL hex_key */
    if (dna_db_open_encrypted(TEST_DB_NULL, NULL, &db) != -1) {
        printf("    sub-fail: NULL hex_key not rejected\n");
        failures++;
    }

    /* dna_db_open_encrypted: NULL db_out */
    if (dna_db_open_encrypted(TEST_DB_NULL, "aabbcc", NULL) != -1) {
        printf("    sub-fail: NULL db_out not rejected\n");
        failures++;
    }

    if (failures == 0) {
        TEST_PASS(name);
    } else {
        char msg[64];
        snprintf(msg, sizeof(msg), "%d sub-checks failed", failures);
        TEST_FAIL(name, msg);
    }
}

/* Wrong keys and locks must not erase the existing encrypted data. The WAL
 * case leaves committed data in a real WAL owned by the first connection. */
static void test_encrypted_data_preserved(int wal, int locked)
{
    const char *name = locked ? "locked encrypted database is preserved" :
        wal ? "wrong key preserves encrypted database and live WAL" :
        "wrong key preserves encrypted database";
    const char *path = TEST_DB_PRESERVE;
    sqlite3 *owner = NULL, *attempt = NULL, *reopened = NULL;
    sqlite3_stmt *stmt = NULL;
    char key[129], wrong_key[129];
    memset(key, 'a', 128); key[128] = '\0';
    memset(wrong_key, 'b', 128); wrong_key[128] = '\0';
    int rejected = 0, preserved = 0;
    cleanup_db(path);

    if (dna_db_open_encrypted(path, key, &owner) != 0 || !owner ||
        sqlite3_exec(owner, wal ? "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;" :
                     "PRAGMA journal_mode=DELETE;", NULL, NULL, NULL) != SQLITE_OK ||
        sqlite3_exec(owner, "CREATE TABLE preserved (value TEXT);"
                     "INSERT INTO preserved VALUES ('keep this data');",
                     NULL, NULL, NULL) != SQLITE_OK) {
        TEST_FAIL(name, "fixture creation failed");
        goto done;
    }
    if (locked && sqlite3_exec(owner, "BEGIN EXCLUSIVE;", NULL, NULL, NULL) != SQLITE_OK) {
        TEST_FAIL(name, "fixture exclusive lock failed");
        goto done;
    }
    if (!wal && !locked) {
        sqlite3_close(owner);
        owner = NULL;
    }
    if (wal) {
        char wal_path[280];
        struct stat st;
        snprintf(wal_path, sizeof(wal_path), "%s-wal", path);
        if (stat(wal_path, &st) != 0 || st.st_size <= 32) {
            TEST_FAIL(name, "fixture has no committed WAL frames");
            goto done;
        }
    }

    int rc = dna_db_open_encrypted(path, locked ? key : wrong_key, &attempt);
    rejected = (rc == -1 && attempt == NULL);
    if (attempt) { sqlite3_close(attempt); attempt = NULL; }
    if (locked) sqlite3_exec(owner, "ROLLBACK;", NULL, NULL, NULL);

    /* Reopen the path, not the original handle whose file may be unlinked. */
    if (dna_db_open_encrypted(path, key, &reopened) == 0 && reopened &&
        sqlite3_prepare_v2(reopened, "SELECT value FROM preserved;", -1, &stmt, NULL) == SQLITE_OK &&
        sqlite3_step(stmt) == SQLITE_ROW) {
        const unsigned char *value = sqlite3_column_text(stmt, 0);
        preserved = value && strcmp((const char *)value, "keep this data") == 0;
    }
    if (rejected && preserved) TEST_PASS(name);
    else TEST_FAIL(name, !rejected ? "open error was accepted instead of rejected" : "existing data was lost");

done:
    if (stmt) sqlite3_finalize(stmt);
    if (reopened) sqlite3_close(reopened);
    if (attempt) sqlite3_close(attempt);
    if (owner) sqlite3_close(owner);
    cleanup_db(path);
}

static void test_unrecognized_file_preserved(void)
{
    const char *name = "unrecognized file is preserved byte for byte";
    unsigned char original[4096], after[4096];
    memset(original, 0xA5, sizeof(original));
    FILE *f = fopen(TEST_DB_INVALID, "wb");
    if (!f) { TEST_FAIL(name, "fixture creation failed"); return; }
    size_t written = fwrite(original, 1, sizeof(original), f);
    int closed = fclose(f);
    if (written != sizeof(original) || closed != 0) {
        TEST_FAIL(name, "fixture write failed");
        cleanup_db(TEST_DB_INVALID);
        return;
    }
    sqlite3 *db = NULL;
    int rc = dna_db_open_encrypted(TEST_DB_INVALID, "aabbcc", &db);
    int rejected = rc == -1 && db == NULL;
    if (db) sqlite3_close(db);
    f = fopen(TEST_DB_INVALID, "rb");
    int preserved = 0;
    if (f) {
        preserved = fread(after, 1, sizeof(after), f) == sizeof(after) &&
            memcmp(original, after, sizeof(original)) == 0 && fgetc(f) == EOF;
        fclose(f);
    }
    if (rejected && preserved) TEST_PASS(name);
    else TEST_FAIL(name, "unrecognized input was accepted or changed");
    cleanup_db(TEST_DB_INVALID);
}

static void test_open_failure_preserves_path(void)
{
    const char *name = "open failure preserves existing directory";
    if (mkdir(TEST_DB_DIRECTORY, 0700) != 0) {
        TEST_FAIL(name, "fixture directory creation failed");
        return;
    }
    sqlite3 *db = NULL;
    int rc = dna_db_open_encrypted(TEST_DB_DIRECTORY, "aabbcc", &db);
    struct stat st;
    int preserved = rc == -1 && db == NULL &&
        stat(TEST_DB_DIRECTORY, &st) == 0 && S_ISDIR(st.st_mode);
    if (db) sqlite3_close(db);
    if (preserved) TEST_PASS(name);
    else TEST_FAIL(name, "open failure replaced existing path");
    cleanup_db(TEST_DB_DIRECTORY);
}

/* ========================================================================= */

int main(void)
{
    if (!mkdtemp(test_dir)) { perror("mkdtemp"); return 1; }
    for (size_t i = 0; i < sizeof(test_paths) / sizeof(test_paths[0]); i++)
        snprintf(test_paths[i], sizeof(test_paths[i]), "%s/test-%zu.db", test_dir, i);
    printf("=== Database Encryption Tests (SQLCipher) ===\n\n");

    test_key_derivation_deterministic();
    test_key_derivation_valid_hex();
    test_encrypted_db_no_key_fails();
    test_encrypted_db_reopen();
    test_legacy_db_replaced();
    test_null_parameters_rejected();
    test_encrypted_data_preserved(0, 0);
    test_encrypted_data_preserved(1, 0);
    test_encrypted_data_preserved(0, 1);
    test_unrecognized_file_preserved();
    test_open_failure_preserves_path();

    printf("\n=== Results: %d passed, %d failed ===\n", tests_passed, tests_failed);
    for (size_t i = 0; i < sizeof(test_paths) / sizeof(test_paths[0]); i++)
        cleanup_db(test_paths[i]);
    if (rmdir(test_dir) != 0) { perror("rmdir"); return 1; }
    return tests_failed > 0 ? 1 : 0;
}
