/* The actual encrypted message database must retain SENT-but-unacknowledged
 * rows when rebuilding an outbox. No transport, identities or network run. */
#define _XOPEN_SOURCE 700
#include "message_backup.h"
#include "crypto/utils/qgp_platform.h"
#include <ftw.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char test_dir[] = "/tmp/dna-outbox-retention-XXXXXX";
const char *qgp_platform_app_data_dir(void) { return test_dir; }

static int remove_entry(const char *path, const struct stat *st, int type,
                        struct FTW *info) {
    (void)st; (void)type; (void)info;
    return remove(path);
}

static int save_row(message_backup_context_t *db, const char *recipient,
                    time_t timestamp, bool outgoing, int status) {
    if (message_backup_save(db, "sender", recipient, "fixture message", "sender",
                            timestamp, outgoing, 0, 0) != 0) return -1;
    int id = message_backup_get_last_id(db);
    if (id <= 0 || message_backup_update_status(db, id, status) != 0) return -1;
    return id;
}

static int check_rows(message_backup_context_t *db, const char *name,
                      const int *expected, int expected_count) {
    backup_message_t *rows = NULL;
    int count = 0;
    int rc = message_backup_get_pending_for_recipient(db, "recipient", &rows, &count);
    bool ok = rc == 0 && count == expected_count;
    for (int i = 0; ok && i < count; i++)
        ok = rows[i].id == expected[i] && rows[i].is_outgoing &&
             strcmp(rows[i].recipient, "recipient") == 0 &&
             rows[i].status != MESSAGE_STATUS_RECEIVED;
    fprintf(stderr, "%s %s: selected=%d, expected=%d\n",
            ok ? "PASS" : "FAIL", name, count, expected_count);
    message_backup_free_messages(rows, count);
    return ok ? 0 : 1;
}

int main(void) {
    if (!mkdtemp(test_dir)) return 1;
    char key[65];
    memset(key, 'a', 64);
    key[64] = '\0';
    message_backup_context_t *db = message_backup_init("test-only", key);
    int failures = 0;
    if (!db) { failures = 1; goto cleanup; }

    int first = save_row(db, "recipient", 1700000000, true, MESSAGE_STATUS_PENDING);
    if (first < 0) { failures = 1; goto cleanup; }
    failures += check_rows(db, "first pending publication", &first, 1);
    if (message_backup_update_status(db, first, MESSAGE_STATUS_SENT) != 0) {
        failures++; goto cleanup;
    }

    int second = save_row(db, "recipient", 1700000001, true, MESSAGE_STATUS_PENDING);
    int failed = save_row(db, "recipient", 1700000002, true, MESSAGE_STATUS_FAILED);
    int received = save_row(db, "recipient", 1700000003, true, MESSAGE_STATUS_RECEIVED);
    int foreign = save_row(db, "another-recipient", 1700000004, true, MESSAGE_STATUS_SENT);
    int incoming = save_row(db, "recipient", 1700000005, false, MESSAGE_STATUS_PENDING);
    if (second < 0 || failed < 0 || received < 0 || foreign < 0 || incoming < 0) {
        failures++; goto cleanup;
    }
    int retained[] = { first, second, failed };
    failures += check_rows(db, "second publication retains unacknowledged first",
                            retained, 3);

    /* A recipient ACK removes only that recipient's PENDING/SENT rows from
     * the subsequent rebuild; the failed row remains eligible. */
    if (message_backup_mark_received_for_contact(db, "recipient") != 2) failures++;
    failures += check_rows(db, "after ACK only failed row remains", &failed, 1);
    if (message_backup_update_status(db, failed, MESSAGE_STATUS_SENT) != 0 ||
        message_backup_mark_received_for_contact(db, "recipient") != 1) failures++;
    failures += check_rows(db, "all acknowledged", NULL, 0);

cleanup:
    message_backup_close(db);
    if (nftw(test_dir, remove_entry, 16, FTW_DEPTH | FTW_PHYS) != 0) failures++;
    return failures ? 1 : 0;
}
