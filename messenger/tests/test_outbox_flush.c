/* Regression for complete-outbox publication: a failed row must never be
 * omitted from a successful PUT or marked SENT. Calls the actual libdna flush
 * function, with deterministic key/database/encoder/network fixtures below.
 * The real offline-message serializer/deserializer and cleanup still run. */
#include "messenger.h"
#include "messenger/keys.h"
#include "codec/seal_multi_codec.h"
#include "database/keyserver_cache.h"
#include "database/contacts_db.h"
#include "dht/shared/dht_dm_outbox.h"
#include "dht/shared/dht_offline_queue.h"
#include "dht/shared/nodus_ops.h"
#include "crypto/utils/qgp_platform.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int row_count, fail_row, put_result, encrypt_calls, put_calls;
static int updates, serialized_rows, bad_status;

const char *qgp_platform_app_data_dir(void) { return "/unused-test-keys"; }

int qgp_key_load(const char *path, qgp_key_t **out) {
    (void)path;
    *out = calloc(1, sizeof(**out));
    return *out ? 0 : -1;
}
void qgp_key_free(qgp_key_t *key) { free(key); }

int messenger_load_pubkey(messenger_context_t *ctx, const char *identity,
                          uint8_t **spk, size_t *slen, uint8_t **epk,
                          size_t *elen, char *fingerprint) {
    (void)ctx;
    (void)identity;
    *spk = calloc(1, 1);
    *epk = calloc(1, 1);
    *slen = *elen = 1;
    if (fingerprint) { memset(fingerprint, 'b', 128); fingerprint[128] = '\0'; }
    return *spk && *epk ? 0 : -1;
}

int keyserver_cache_get(const char *identity, keyserver_cache_entry_t **out) {
    (void)identity;
    *out = NULL;
    return -1;
}

int message_backup_get_pending_for_recipient(message_backup_context_t *ctx,
        const char *recipient, backup_message_t **out, int *count) {
    (void)ctx;
    (void)recipient;
    *count = row_count;
    *out = row_count ? calloc((size_t)row_count, sizeof(**out)) : NULL;
    if (row_count && !*out) return -1;
    for (int i = 0; i < row_count; i++) {
        (*out)[i].id = 101 + i;
        (*out)[i].timestamp = 1700000000 + i;
        (*out)[i].plaintext = strdup("fixture plaintext");
        if (!(*out)[i].plaintext) abort();
        (*out)[i].status = i == 1 ? MESSAGE_STATUS_FAILED : MESSAGE_STATUS_PENDING;
    }
    return 0;
}

int message_backup_update_status(message_backup_context_t *ctx, int id, int status) {
    (void)ctx;
    if (id < 101 || id >= 101 + row_count || status != MESSAGE_STATUS_SENT)
        bad_status++;
    updates++;
    return 0;
}

int messenger_encrypt_multi_recipient(const char *plain, size_t plain_len,
        uint8_t **keys, size_t key_count, qgp_key_t *sign_key, uint64_t timestamp,
        uint8_t alg, uint8_t **out, size_t *out_len) {
    (void)plain; (void)plain_len; (void)keys; (void)key_count;
    (void)sign_key; (void)timestamp; (void)alg;
    int row = encrypt_calls++;
    if (row == fail_row) return -1;
    *out = malloc(1);
    if (!*out) return -1;
    **out = (uint8_t)row;
    *out_len = 1;
    return 0;
}

int contacts_db_get_salt(const char *identity, uint8_t *out) {
    (void)identity;
    memset(out, 0x42, 32);
    return 0;
}
uint64_t dht_dm_outbox_get_day_bucket(void) { return 123; }
uint64_t nodus_ops_value_id(void) { return 1; }

int nodus_ops_put_str(const char *key, const uint8_t *data, size_t size,
                      uint32_t ttl, uint64_t value_id) {
    (void)key; (void)ttl; (void)value_id;
    put_calls++;
    dht_offline_message_t *messages = NULL;
    size_t count = 0;
    if (dht_deserialize_messages(data, size, &messages, &count) != 0) return -1;
    serialized_rows = (int)count;
    for (size_t i = 0; i < count; i++)
        if (messages[i].seq_num != 101 + i) bad_status++;
    dht_offline_messages_free(messages, count);
    return put_result;
}

static int check_case(const char *name, messenger_context_t *ctx,
                       int rows, int failed_row, int publish_result) {
    row_count = rows;
    fail_row = failed_row;
    put_result = publish_result;
    encrypt_calls = put_calls = updates = serialized_rows = bad_status = 0;
    int rc = messenger_flush_recipient_outbox(ctx, "recipient");
    bool success = failed_row < 0 && publish_result == 0 && rows > 0;
    int expected_puts = failed_row < 0 && rows > 0 ? 1 : 0;
    bool valid = rc == (rows == 0 ? 0 : success ? rows : -1) &&
                 put_calls == expected_puts &&
                 updates == (success ? rows : 0) && bad_status == 0 &&
                 serialized_rows == (expected_puts ? rows : 0);
    fprintf(stderr, "%s %s: rc=%d, PUTs=%d, encoded rows published=%d, SENT updates=%d\n",
            valid ? "PASS" : "FAIL", name, rc, put_calls, serialized_rows, updates);
    return valid ? 0 : 1;
}

int main(void) {
    char identity[129];
    memset(identity, 'a', 128);
    identity[128] = '\0';
    messenger_context_t ctx = { .identity = identity };
    int failures = 0;
    failures += check_case("first encode fails", &ctx, 3, 0, 0);
    failures += check_case("middle encode fails", &ctx, 3, 1, 0);
    failures += check_case("last encode fails", &ctx, 3, 2, 0);
    failures += check_case("complete successful publish", &ctx, 3, -1, 0);
    failures += check_case("publish fails", &ctx, 3, -1, -1);
    failures += check_case("empty outbox", &ctx, 0, -1, 0);
    return failures ? 1 : 0;
}
