/**
 * Local Message Backup Implementation (PLAINTEXT STORAGE)
 *
 * SQLite-based local message storage.
 * Messages stored as plaintext - database encryption via SQLCipher planned.
 *
 * v14: Changed from encrypted BLOB to plaintext TEXT storage.
 */

#include "message_backup.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sqlite3.h>
#include <sys/stat.h>
#include <errno.h>
#include "crypto/utils/qgp_log.h"
#include "crypto/utils/qgp_platform.h"
#include "crypto/hash/qgp_sha3.h"
#include "database/db_encryption.h"
#include "dna/dna_engine.h"      /* for dna_reaction_t */
#include "dna/reaction_json.h"   /* for parse helpers */

#define LOG_TAG "MSG_BACKUP"

/**
 * Backup Context
 */
struct message_backup_context {
    sqlite3 *db;
    char identity[256];
    char db_path[512];
};

/**
 * Database Schema (v16)
 *
 * v14: PLAINTEXT storage - decryption happens at receive/send time
 * v15: Simplified 4-state status, removed offline_seq table (no watermarks)
 * v16: Content hash dedup (SHA3-256 of sender+recipient+plaintext+timestamp)
 *
 * This database contains ONLY direct messages between users.
 * Group data (groups, members, GEKs, group messages) is in groups.db.
 *
 * Message Status (v15 - simplified 4-state model):
 *   0 = PENDING: Queued locally, not yet sent to DHT
 *   1 = SENT:    Successfully published to DHT
 *   2 = RECEIVED: Recipient ACK'd (fetched messages)
 *   3 = FAILED:  Failed to publish (will auto-retry)
 *
 * Message Types:
 *   0 = regular chat message (default)
 *   1 = group invitation
 *
 * Invitation Status (only for message_type=1):
 *   0 = pending (default)
 *   1 = accepted
 *   2 = declined
 */
static const char *SCHEMA_SQL =
    "CREATE TABLE IF NOT EXISTS messages ("
    "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
    "  sender TEXT NOT NULL,"
    "  recipient TEXT NOT NULL,"
    "  sender_fingerprint TEXT,"          // Sender fingerprint (128 char hex, v14)
    "  plaintext TEXT NOT NULL,"          // Decrypted message content (v14)
    "  timestamp INTEGER NOT NULL,"
    "  delivered INTEGER DEFAULT 1,"
    "  read INTEGER DEFAULT 0,"
    "  is_outgoing INTEGER DEFAULT 0,"
    "  status INTEGER DEFAULT 0,"         // v15: 0=PENDING, 1=SENT, 2=RECEIVED, 3=FAILED
    "  group_id INTEGER DEFAULT 0,"       // 0=direct message, >0=group ID (Phase 5.2)
    "  message_type INTEGER DEFAULT 0,"   // 0=chat, 1=group_invitation (Phase 6.2)
    "  invitation_status INTEGER DEFAULT 0,"  // 0=pending, 1=accepted, 2=declined (Phase 6.2)
    "  retry_count INTEGER DEFAULT 0,"    // Send retry attempts
    "  content_hash TEXT,"               // v16: SHA3-256 dedup hash (64 hex chars)
    "  deleted_by_sender INTEGER DEFAULT 0"  // v17: remote deletion flag
    ");"
    ""
    "CREATE INDEX IF NOT EXISTS idx_sender ON messages(sender);"
    "CREATE INDEX IF NOT EXISTS idx_recipient ON messages(recipient);"
    "CREATE INDEX IF NOT EXISTS idx_timestamp ON messages(timestamp DESC);"
    "CREATE INDEX IF NOT EXISTS idx_sender_fingerprint ON messages(sender_fingerprint);"
    ""
    "CREATE TABLE IF NOT EXISTS metadata ("
    "  key TEXT PRIMARY KEY,"
    "  value TEXT"
    ");"
    ""
    "INSERT OR IGNORE INTO metadata (key, value) VALUES ('version', '17');";

/**
 * Get database path
 * v0.3.0: Flat structure - db/messages.db
 */
static int get_db_path(const char *identity, char *path_out, size_t path_len) {
    (void)identity;  // Unused in v0.3.0 flat structure

    const char *data_dir = qgp_platform_app_data_dir();
    if (!data_dir) {
        QGP_LOG_ERROR(LOG_TAG, "Failed to get data directory\n");
        return -1;
    }

    // v0.3.0: Create <data_dir>/db directory if it doesn't exist
    char db_dir[512];
    snprintf(db_dir, sizeof(db_dir), "%s/db", data_dir);

    struct stat st = {0};
    if (stat(db_dir, &st) == -1) {
        if (qgp_platform_mkdir(db_dir) != 0) {
            QGP_LOG_ERROR(LOG_TAG, "Failed to create %s: %s\n", db_dir, strerror(errno));
            return -1;
        }
    }

    // v0.3.0: Database path: <data_dir>/db/messages.db (flat structure)
    snprintf(path_out, path_len, "%s/messages.db", db_dir);
    return 0;
}

/**
 * Compute content hash for dedup (SHA3-256 of sender_fp + recipient + plaintext + timestamp)
 */
static void compute_content_hash(const char *sender_fp, const char *recipient,
                                  const char *plaintext, time_t timestamp,
                                  char hex_out[QGP_SHA3_256_HEX_LENGTH]) {
    char ts_str[32];
    snprintf(ts_str, sizeof(ts_str), "%lld", (long long)timestamp);

    size_t sf_len = sender_fp ? strlen(sender_fp) : 0;
    size_t r_len  = recipient ? strlen(recipient) : 0;
    size_t p_len  = plaintext ? strlen(plaintext) : 0;
    size_t t_len  = strlen(ts_str);
    size_t total  = sf_len + r_len + p_len + t_len;

    uint8_t *buf = malloc(total);
    if (!buf) {
        memset(hex_out, '0', 64);
        hex_out[64] = '\0';
        return;
    }

    size_t off = 0;
    if (sf_len) { memcpy(buf + off, sender_fp, sf_len); off += sf_len; }
    if (r_len)  { memcpy(buf + off, recipient, r_len);  off += r_len; }
    if (p_len)  { memcpy(buf + off, plaintext, p_len);  off += p_len; }
    memcpy(buf + off, ts_str, t_len); off += t_len;

    uint8_t hash[QGP_SHA3_256_DIGEST_LENGTH];
    if (qgp_sha3_256(buf, off, hash) != 0) {
        memset(hex_out, '0', 64);
        hex_out[64] = '\0';
        free(buf);
        return;
    }
    free(buf);

    for (int i = 0; i < QGP_SHA3_256_DIGEST_LENGTH; i++) {
        snprintf(hex_out + (i * 2), 3, "%02x", hash[i]);
    }
    hex_out[64] = '\0';
}

/**
 * Initialize backup system
 */
message_backup_context_t* message_backup_init(const char *identity, const char *db_key) {
    if (!identity) {
        QGP_LOG_ERROR(LOG_TAG, "Identity cannot be NULL\n");
        return NULL;
    }

    message_backup_context_t *ctx = calloc(1, sizeof(message_backup_context_t));
    if (!ctx) {
        QGP_LOG_ERROR(LOG_TAG, "Memory allocation failed\n");
        return NULL;
    }

    strncpy(ctx->identity, identity, sizeof(ctx->identity) - 1);

    // Get database path
    if (get_db_path(identity, ctx->db_path, sizeof(ctx->db_path)) != 0) {
        free(ctx);
        return NULL;
    }

    QGP_LOG_INFO(LOG_TAG, "Opening database: %s\n", ctx->db_path);

    // Open SQLite database (encrypted if db_key provided)
    int rc = dna_db_open_encrypted(ctx->db_path, db_key, &ctx->db);
    if (rc != 0) {
        QGP_LOG_ERROR(LOG_TAG, "Failed to open database: %s\n", ctx->db_path);
        free(ctx);
        return NULL;
    }

    // Android force-close recovery: Set busy timeout and force WAL checkpoint
    sqlite3_busy_timeout(ctx->db, 5000);
    sqlite3_wal_checkpoint(ctx->db, NULL);

    // Create schema if needed
    char *err_msg = NULL;
    rc = sqlite3_exec(ctx->db, SCHEMA_SQL, NULL, NULL, &err_msg);
    if (rc != SQLITE_OK) {
        QGP_LOG_ERROR(LOG_TAG, "Failed to create schema: %s\n", err_msg);
        sqlite3_free(err_msg);
        sqlite3_close(ctx->db);
        free(ctx);
        return NULL;
    }

    // Migration: Add status column if it doesn't exist (v1 -> v2)
    const char *migration_sql = "ALTER TABLE messages ADD COLUMN status INTEGER DEFAULT 1;";
    rc = sqlite3_exec(ctx->db, migration_sql, NULL, NULL, &err_msg);
    if (rc != SQLITE_OK) {
        // Column might already exist (not an error)
        if (strstr(err_msg, "duplicate column") == NULL) {
            QGP_LOG_ERROR(LOG_TAG, "Migration warning: %s\n", err_msg);
        }
        sqlite3_free(err_msg);
    } else {
        QGP_LOG_INFO(LOG_TAG, "Migrated database schema to v2 (added status column)\n");
    }

    // Migration: Add group_id column if it doesn't exist (v2 -> v3, Phase 5.2)
    const char *migration_sql_v3 = "ALTER TABLE messages ADD COLUMN group_id INTEGER DEFAULT 0;";
    rc = sqlite3_exec(ctx->db, migration_sql_v3, NULL, NULL, &err_msg);
    if (rc != SQLITE_OK) {
        // Column might already exist (not an error)
        if (strstr(err_msg, "duplicate column") == NULL) {
            QGP_LOG_ERROR(LOG_TAG, "Migration warning (v3): %s\n", err_msg);
        }
        sqlite3_free(err_msg);
    } else {
        QGP_LOG_INFO(LOG_TAG, "Migrated database schema to v3 (added group_id column)\n");
    }

    // Create index on group_id (safe to run now that column exists)
    const char *index_sql = "CREATE INDEX IF NOT EXISTS idx_group_id ON messages(group_id);";
    rc = sqlite3_exec(ctx->db, index_sql, NULL, NULL, &err_msg);
    if (rc != SQLITE_OK) {
        QGP_LOG_ERROR(LOG_TAG, "Failed to create group_id index: %s\n", err_msg);
        sqlite3_free(err_msg);
    }

    // Migration: Add message_type column if it doesn't exist (v3 -> v4, Phase 6.2)
    const char *migration_sql_v4 = "ALTER TABLE messages ADD COLUMN message_type INTEGER DEFAULT 0;";
    rc = sqlite3_exec(ctx->db, migration_sql_v4, NULL, NULL, &err_msg);
    if (rc != SQLITE_OK) {
        // Column might already exist (not an error)
        if (strstr(err_msg, "duplicate column") == NULL) {
            QGP_LOG_ERROR(LOG_TAG, "Migration warning (v4): %s\n", err_msg);
        }
        sqlite3_free(err_msg);
    } else {
        QGP_LOG_INFO(LOG_TAG, "Migrated database schema to v4 (added message_type column)\n");
    }

    // Migration: Add invitation_status column if it doesn't exist (v4 -> v5, Phase 6.2)
    const char *migration_sql_v5 = "ALTER TABLE messages ADD COLUMN invitation_status INTEGER DEFAULT 0;";
    rc = sqlite3_exec(ctx->db, migration_sql_v5, NULL, NULL, &err_msg);
    if (rc != SQLITE_OK) {
        // Column might already exist (not an error)
        if (strstr(err_msg, "duplicate column") == NULL) {
            QGP_LOG_ERROR(LOG_TAG, "Migration warning (v5): %s\n", err_msg);
        }
        sqlite3_free(err_msg);
    } else {
        QGP_LOG_INFO(LOG_TAG, "Migrated database schema to v5 (added invitation_status column)\n");
    }

    // Migration: Add sender_fingerprint column if it doesn't exist (v5 -> v6, Phase 12)
    const char *migration_sql_v6 = "ALTER TABLE messages ADD COLUMN sender_fingerprint BLOB;";
    rc = sqlite3_exec(ctx->db, migration_sql_v6, NULL, NULL, &err_msg);
    if (rc != SQLITE_OK) {
        // Column might already exist (not an error)
        if (strstr(err_msg, "duplicate column") == NULL) {
            QGP_LOG_ERROR(LOG_TAG, "Migration warning (v6): %s\n", err_msg);
        }
        sqlite3_free(err_msg);
    } else {
        QGP_LOG_INFO(LOG_TAG, "Migrated database schema to v6 (added sender_fingerprint column)\n");
    }

    // Create index on sender_fingerprint (safe to run now that column exists)
    const char *index_sql_v6 = "CREATE INDEX IF NOT EXISTS idx_sender_fingerprint ON messages(sender_fingerprint);";
    rc = sqlite3_exec(ctx->db, index_sql_v6, NULL, NULL, &err_msg);
    if (rc != SQLITE_OK) {
        QGP_LOG_ERROR(LOG_TAG, "Failed to create sender_fingerprint index: %s\n", err_msg);
        sqlite3_free(err_msg);
    }

    // Migration: Add gsk_version column if it doesn't exist (v6 -> v7, Phase 13 - GEK)
    const char *migration_sql_v7 = "ALTER TABLE messages ADD COLUMN gsk_version INTEGER DEFAULT 0;";
    rc = sqlite3_exec(ctx->db, migration_sql_v7, NULL, NULL, &err_msg);
    if (rc != SQLITE_OK) {
        // Column might already exist (not an error)
        if (strstr(err_msg, "duplicate column") == NULL) {
            QGP_LOG_ERROR(LOG_TAG, "Migration warning (v7): %s\n", err_msg);
        }
        sqlite3_free(err_msg);
    } else {
        QGP_LOG_INFO(LOG_TAG, "Migrated database schema to v7 (added gsk_version column)\n");
    }

    // Migration v8: offline_seq table - DEPRECATED in v15
    // Was for watermark pruning - now using simpler ACK system
    // Table will be dropped by v15 migration below

    // Migration v13: Drop group tables - now in separate groups.db
    // Group data moved to group_database.c for clean separation
    const char *migration_sql_v13 =
        "DROP TABLE IF EXISTS dht_group_gsks;"
        "DROP TABLE IF EXISTS dht_groups;"
        "DROP TABLE IF EXISTS dht_group_members;"
        "DROP TABLE IF EXISTS groups;"
        "DROP TABLE IF EXISTS group_members;"
        "DROP TABLE IF EXISTS group_geks;"
        "DROP TABLE IF EXISTS pending_invitations;"
        "DROP TABLE IF EXISTS group_messages;"
        "DROP INDEX IF EXISTS idx_group_members_uuid;"
        "DROP INDEX IF EXISTS idx_group_geks_uuid;"
        "DROP INDEX IF EXISTS idx_group_messages_uuid;"
        "DROP INDEX IF EXISTS idx_group_messages_timestamp;";

    rc = sqlite3_exec(ctx->db, migration_sql_v13, NULL, NULL, &err_msg);
    if (rc != SQLITE_OK) {
        // Log but don't fail - tables may not exist
        QGP_LOG_DEBUG(LOG_TAG, "v13 cleanup note: %s\n", err_msg);
        sqlite3_free(err_msg);
    } else {
        QGP_LOG_INFO(LOG_TAG, "v13: Removed group tables from messages.db (now in groups.db)\n");
    }

    // Migration: Add retry_count column if it doesn't exist (v10 - Message Retry)
    const char *migration_sql_v10 = "ALTER TABLE messages ADD COLUMN retry_count INTEGER DEFAULT 0;";
    rc = sqlite3_exec(ctx->db, migration_sql_v10, NULL, NULL, &err_msg);
    if (rc != SQLITE_OK) {
        // Column might already exist (not an error)
        if (strstr(err_msg, "duplicate column") == NULL) {
            QGP_LOG_ERROR(LOG_TAG, "Migration warning (v10): %s\n", err_msg);
        }
        sqlite3_free(err_msg);
    } else {
        QGP_LOG_INFO(LOG_TAG, "Migrated database schema to v10 (added retry_count column)\n");
    }

    // Migration: Fix old messages with delivered=1 but status=0 or status=1 (v11)
    // Sets status=3 (old DELIVERED in v11 model). The v15 migration below then
    // converts status=3 to status=2 (RECEIVED in v15 model). Migration chain is correct.
    const char *migration_sql_v11 =
        "UPDATE messages SET status = 3 WHERE delivered = 1 AND status IN (0, 1);";
    rc = sqlite3_exec(ctx->db, migration_sql_v11, NULL, NULL, &err_msg);
    if (rc != SQLITE_OK) {
        QGP_LOG_ERROR(LOG_TAG, "Migration warning (v11): %s\n", err_msg);
        sqlite3_free(err_msg);
    } else {
        int changes = sqlite3_changes(ctx->db);
        if (changes > 0) {
            QGP_LOG_INFO(LOG_TAG, "Migrated %d messages to DELIVERED status (v11 - fix status field)\n", changes);
        }
    }

    // Migration: Add offline_seq column to messages table (v12)
    // Stores sequence number for watermark-based delivery confirmation
    const char *migration_sql_v12 =
        "ALTER TABLE messages ADD COLUMN offline_seq INTEGER DEFAULT 0;";
    rc = sqlite3_exec(ctx->db, migration_sql_v12, NULL, NULL, &err_msg);
    if (rc != SQLITE_OK) {
        if (strstr(err_msg, "duplicate column") == NULL) {
            QGP_LOG_ERROR(LOG_TAG, "Migration warning (v12): %s\n", err_msg);
        }
        sqlite3_free(err_msg);
    } else {
        QGP_LOG_INFO(LOG_TAG, "Migrated database schema to v12 (added offline_seq column)\n");
    }

    // Migration v14: BREAKING CHANGE - encrypted BLOB -> plaintext TEXT
    // Check if old schema (has encrypted_message column) - if so, drop and recreate
    // This is a fresh start migration - old messages will be lost
    sqlite3_stmt *check_stmt;
    const char *check_sql = "SELECT encrypted_message FROM messages LIMIT 1;";
    rc = sqlite3_prepare_v2(ctx->db, check_sql, -1, &check_stmt, NULL);
    if (rc == SQLITE_OK) {
        // Old schema detected - has encrypted_message column
        sqlite3_finalize(check_stmt);
        QGP_LOG_WARN(LOG_TAG, "v14 BREAKING MIGRATION: Dropping old encrypted messages table\n");

        const char *drop_old =
            "DROP TABLE IF EXISTS messages;"
            "DROP INDEX IF EXISTS idx_sender;"
            "DROP INDEX IF EXISTS idx_recipient;"
            "DROP INDEX IF EXISTS idx_timestamp;"
            "DROP INDEX IF EXISTS idx_sender_fingerprint;"
            "DROP INDEX IF EXISTS idx_group_id;";

        rc = sqlite3_exec(ctx->db, drop_old, NULL, NULL, &err_msg);
        if (rc != SQLITE_OK) {
            QGP_LOG_ERROR(LOG_TAG, "v14 migration failed: %s\n", err_msg);
            sqlite3_free(err_msg);
        }

        // Recreate with new schema
        rc = sqlite3_exec(ctx->db, SCHEMA_SQL, NULL, NULL, &err_msg);
        if (rc != SQLITE_OK) {
            QGP_LOG_ERROR(LOG_TAG, "v14 schema creation failed: %s\n", err_msg);
            sqlite3_free(err_msg);
            sqlite3_close(ctx->db);
            free(ctx);
            return NULL;
        }

        // Update version in metadata
        const char *ver_update = "UPDATE metadata SET value = '14' WHERE key = 'version';";
        sqlite3_exec(ctx->db, ver_update, NULL, NULL, NULL);

        QGP_LOG_INFO(LOG_TAG, "Migrated to v14 (PLAINTEXT storage) - old messages dropped\n");
    } else {
        // No encrypted_message column - already v14 or fresh install
        sqlite3_finalize(check_stmt);
    }

    // Migration v15: Simplified 4-state status model, remove watermark tracking
    // Old statuses: 0=PENDING, 1=SENT(legacy), 2=FAILED, 3=DELIVERED, 4=READ, 5=STALE
    // New statuses: 0=PENDING, 1=SENT, 2=RECEIVED, 3=FAILED
    // Migration: 3/4 (DELIVERED/READ) -> 2 (RECEIVED), 5 (STALE) -> 3 (FAILED)
    const char *migration_sql_v15_status =
        "UPDATE messages SET status = 2 WHERE status IN (3, 4)";

    rc = sqlite3_exec(ctx->db, migration_sql_v15_status, NULL, NULL, &err_msg);
    if (rc != SQLITE_OK) {
        QGP_LOG_DEBUG(LOG_TAG, "v15 status migration note: %s\n", err_msg);
        sqlite3_free(err_msg);
    } else {
        int changes = sqlite3_changes(ctx->db);
        if (changes > 0) {
            QGP_LOG_INFO(LOG_TAG, "v15: Migrated %d messages DELIVERED/READ -> RECEIVED\n", changes);
        }
    }

    const char *migration_sql_v15_stale =
        "UPDATE messages SET status = 3 WHERE status = 5";

    rc = sqlite3_exec(ctx->db, migration_sql_v15_stale, NULL, NULL, &err_msg);
    if (rc != SQLITE_OK) {
        QGP_LOG_DEBUG(LOG_TAG, "v15 stale migration note: %s\n", err_msg);
        sqlite3_free(err_msg);
    } else {
        int changes = sqlite3_changes(ctx->db);
        if (changes > 0) {
            QGP_LOG_INFO(LOG_TAG, "v15: Migrated %d messages STALE -> FAILED\n", changes);
        }
    }

    // Drop obsolete offline_seq table (watermark tracking no longer used)
    const char *migration_sql_v15_drop =
        "DROP TABLE IF EXISTS offline_seq";

    rc = sqlite3_exec(ctx->db, migration_sql_v15_drop, NULL, NULL, &err_msg);
    if (rc != SQLITE_OK) {
        QGP_LOG_DEBUG(LOG_TAG, "v15 drop offline_seq note: %s\n", err_msg);
        sqlite3_free(err_msg);
    } else {
        QGP_LOG_INFO(LOG_TAG, "v15: Dropped offline_seq table (watermarks replaced with ACK)\n");
    }

    // Update version in metadata
    const char *ver_update_v15 = "UPDATE metadata SET value = '15' WHERE key = 'version'";
    sqlite3_exec(ctx->db, ver_update_v15, NULL, NULL, NULL);

    // Migration v16: Content hash dedup column
    const char *migration_sql_v16_col =
        "ALTER TABLE messages ADD COLUMN content_hash TEXT";

    rc = sqlite3_exec(ctx->db, migration_sql_v16_col, NULL, NULL, &err_msg);
    if (rc != SQLITE_OK) {
        QGP_LOG_DEBUG(LOG_TAG, "v16 content_hash column note: %s\n", err_msg);
        sqlite3_free(err_msg);
    } else {
        QGP_LOG_INFO(LOG_TAG, "v16: Added content_hash column\n");
    }

    const char *migration_sql_v16_idx =
        "CREATE INDEX IF NOT EXISTS idx_content_hash ON messages(content_hash)";

    rc = sqlite3_exec(ctx->db, migration_sql_v16_idx, NULL, NULL, &err_msg);
    if (rc != SQLITE_OK) {
        QGP_LOG_DEBUG(LOG_TAG, "v16 content_hash index note: %s\n", err_msg);
        sqlite3_free(err_msg);
    }

    const char *ver_update_v16 = "UPDATE metadata SET value = '16' WHERE key = 'version'";
    sqlite3_exec(ctx->db, ver_update_v16, NULL, NULL, NULL);

    /* Migration v17: deleted_by_sender flag for remote deletion notices */
    const char *migration_sql_v17 =
        "ALTER TABLE messages ADD COLUMN deleted_by_sender INTEGER DEFAULT 0";

    rc = sqlite3_exec(ctx->db, migration_sql_v17, NULL, NULL, &err_msg);
    if (rc != SQLITE_OK) {
        QGP_LOG_DEBUG(LOG_TAG, "v17 deleted_by_sender column note: %s\n", err_msg);
        sqlite3_free(err_msg);
    } else {
        QGP_LOG_INFO(LOG_TAG, "v17: Added deleted_by_sender column\n");
    }

    const char *ver_update_v17 = "UPDATE metadata SET value = '17' WHERE key = 'version'";
    sqlite3_exec(ctx->db, ver_update_v17, NULL, NULL, NULL);

    QGP_LOG_INFO(LOG_TAG, "Initialized successfully for identity: %s (PLAINTEXT STORAGE, v17)\n", identity);
    return ctx;
}

/**
 * Check if message already exists (v16: by content hash)
 */
bool message_backup_exists(message_backup_context_t *ctx,
                           const char *content_hash) {
    if (!ctx || !ctx->db || !content_hash) {
        return false;
    }

    const char *sql = "SELECT COUNT(*) FROM messages WHERE content_hash = ?";

    sqlite3_stmt *stmt;
    int rc = sqlite3_prepare_v2(ctx->db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        QGP_LOG_ERROR(LOG_TAG, "Failed to prepare duplicate check: %s\n", sqlite3_errmsg(ctx->db));
        return false;
    }

    sqlite3_bind_text(stmt, 1, content_hash, -1, SQLITE_TRANSIENT);

    bool exists = false;
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        int count = sqlite3_column_int(stmt, 0);
        exists = (count > 0);
    }

    sqlite3_finalize(stmt);
    return exists;
}

/**
 * Save plaintext message to backup (v15: no offline_seq - ACK-based delivery)
 */
int message_backup_save(message_backup_context_t *ctx,
                        const char *sender,
                        const char *recipient,
                        const char *plaintext,
                        const char *sender_fingerprint,
                        time_t timestamp,
                        bool is_outgoing,
                        int group_id,
                        int message_type) {
    if (!ctx || !ctx->db) return -1;
    if (!sender || !recipient || !plaintext) return -1;

    // v16: Compute content hash for dedup
    char hash[QGP_SHA3_256_HEX_LENGTH];
    if (message_type == 3) {
        /* Reaction: store TARGET message's content_hash (not a hash of this
         * reaction's plaintext) so that get_reactions_for_target can index
         * rows by the message they apply to. Both sender and receiver flow
         * through this path, so behavior is symmetric. */
        char target_hash[65] = {0};
        if (dna_reaction_parse_target(plaintext, target_hash, sizeof(target_hash)) == 0) {
            memcpy(hash, target_hash, 64);
            hash[64] = '\0';
        } else {
            QGP_LOG_WARN(LOG_TAG, "Reaction missing valid target, falling back to computed hash\n");
            compute_content_hash(sender_fingerprint ? sender_fingerprint : sender,
                                 recipient, plaintext, timestamp, hash);
        }
    } else {
        compute_content_hash(sender_fingerprint ? sender_fingerprint : sender,
                             recipient, plaintext, timestamp, hash);
    }

    /* Reactions intentionally share content_hash with the target message
     * (used as an indexed back-reference). Skip the dedup-by-content_hash
     * check for message_type=3; reaction-level dedup is handled at the
     * application layer in message_backup_get_reactions_for_target via
     * (reactor, emoji, op) replay. */
    if (message_type != 3) {
        // Check for duplicate by content hash
        if (message_backup_exists(ctx, hash)) {
            QGP_LOG_INFO(LOG_TAG, "Skipping duplicate message: %s -> %s (hash match)\n",
                   sender, recipient);
            return 1;  // Return 1 to indicate duplicate (not an error)
        }

        // Fallback: catch pre-v16 rows where content_hash is NULL
        {
            const char *fb_sql =
                "SELECT COUNT(*) FROM messages "
                "WHERE content_hash IS NULL AND sender_fingerprint = ? "
                "AND recipient = ? AND plaintext = ? AND timestamp = ?";
            sqlite3_stmt *fb_stmt;
            if (sqlite3_prepare_v2(ctx->db, fb_sql, -1, &fb_stmt, NULL) == SQLITE_OK) {
                sqlite3_bind_text(fb_stmt, 1, sender_fingerprint ? sender_fingerprint : sender, -1, SQLITE_TRANSIENT);
                sqlite3_bind_text(fb_stmt, 2, recipient, -1, SQLITE_TRANSIENT);
                sqlite3_bind_text(fb_stmt, 3, plaintext, -1, SQLITE_TRANSIENT);
                sqlite3_bind_int64(fb_stmt, 4, (sqlite3_int64)timestamp);
                if (sqlite3_step(fb_stmt) == SQLITE_ROW && sqlite3_column_int(fb_stmt, 0) > 0) {
                    sqlite3_finalize(fb_stmt);
                    QGP_LOG_INFO(LOG_TAG, "Skipping duplicate message: %s -> %s (pre-v16 fallback)\n",
                           sender, recipient);
                    return 1;
                }
                sqlite3_finalize(fb_stmt);
            }
        }
    }

    const char *sql =
        "INSERT INTO messages (sender, recipient, plaintext, sender_fingerprint, timestamp, is_outgoing, delivered, read, status, group_id, message_type, content_hash) "
        "VALUES (?, ?, ?, ?, ?, ?, 0, 0, ?, ?, ?, ?)";

    sqlite3_stmt *stmt;
    int rc = sqlite3_prepare_v2(ctx->db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        QGP_LOG_ERROR(LOG_TAG, "Failed to prepare statement: %s\n", sqlite3_errmsg(ctx->db));
        return -1;
    }

    sqlite3_bind_text(stmt, 1, sender, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, recipient, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, plaintext, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 4, sender_fingerprint ? sender_fingerprint : "", -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 5, (sqlite3_int64)timestamp);
    sqlite3_bind_int(stmt, 6, is_outgoing ? 1 : 0);
    sqlite3_bind_int(stmt, 7, 0);  // status = 0 (PENDING) - will be SENT after DHT PUT
    sqlite3_bind_int(stmt, 8, group_id);  // Phase 5.2: group ID
    sqlite3_bind_int(stmt, 9, message_type);  // Phase 6.2: message type
    sqlite3_bind_text(stmt, 10, hash, -1, SQLITE_TRANSIENT);

    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);

    if (rc != SQLITE_DONE) {
        QGP_LOG_ERROR(LOG_TAG, "Failed to save message: %s\n", sqlite3_errmsg(ctx->db));
        return -1;
    }

    QGP_LOG_INFO(LOG_TAG, "Saved message: %s -> %s (plaintext, status=PENDING)\n", sender, recipient);
    return 0;
}

/**
 * Mark message as delivered
 */
int message_backup_mark_delivered(message_backup_context_t *ctx, int message_id) {
    if (!ctx || !ctx->db) return -1;

    const char *sql = "UPDATE messages SET delivered = 1 WHERE id = ?";

    sqlite3_stmt *stmt;
    int rc = sqlite3_prepare_v2(ctx->db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) return -1;

    sqlite3_bind_int(stmt, 1, message_id);
    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);

    return (rc == SQLITE_DONE) ? 0 : -1;
}

/**
 * Mark message as read
 */
int message_backup_mark_read(message_backup_context_t *ctx, int message_id) {
    if (!ctx || !ctx->db) return -1;

    const char *sql = "UPDATE messages SET read = 1 WHERE id = ?";

    sqlite3_stmt *stmt;
    int rc = sqlite3_prepare_v2(ctx->db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) return -1;

    sqlite3_bind_int(stmt, 1, message_id);
    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);

    return (rc == SQLITE_DONE) ? 0 : -1;
}

/**
 * Get unread message count for a specific contact
 */
int message_backup_get_unread_count(message_backup_context_t *ctx, const char *contact_identity) {
    if (!ctx || !ctx->db || !contact_identity) return -1;

    /* Count unread incoming messages from contact (where I am recipient)
     * Exclude message_type=99 (processed delete notice dedup anchors) */
    const char *sql =
        "SELECT COUNT(*) FROM messages "
        "WHERE sender = ? AND recipient = ? AND read = 0 AND is_outgoing = 0 "
        "AND message_type NOT IN (3, 99)";

    sqlite3_stmt *stmt;
    int rc = sqlite3_prepare_v2(ctx->db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        QGP_LOG_ERROR(LOG_TAG, "Failed to prepare unread count query: %s\n", sqlite3_errmsg(ctx->db));
        return -1;
    }

    sqlite3_bind_text(stmt, 1, contact_identity, -1, SQLITE_STATIC);
    sqlite3_bind_text(stmt, 2, ctx->identity, -1, SQLITE_STATIC);

    int count = 0;
    rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) {
        count = sqlite3_column_int(stmt, 0);
    }
    sqlite3_finalize(stmt);

    return count;
}

/**
 * Get the current reaction list for a target message.
 *
 * Scans message_type=3 rows where content_hash equals the target, then
 * replays add/remove ops in timestamp order to compute the live state.
 *
 * @param ctx                  Backup context
 * @param target_content_hash  64-hex hash of the target message
 * @param reactions_out        Caller-owned. Free with free(). NULL if count=0.
 * @param count_out            Number of live reactions
 * @return 0 on success, -1 on error
 */
int message_backup_get_reactions_for_target(message_backup_context_t *ctx,
                                             const char *target_content_hash,
                                             dna_reaction_t **reactions_out,
                                             int *count_out) {
    if (!ctx || !ctx->db || !target_content_hash || !reactions_out || !count_out) return -1;
    *reactions_out = NULL;
    *count_out = 0;

    const char *sql =
        "SELECT sender_fingerprint, plaintext, timestamp FROM messages "
        "WHERE message_type = 3 AND content_hash = ? "
        "ORDER BY timestamp ASC, id ASC";

    sqlite3_stmt *stmt;
    int rc = sqlite3_prepare_v2(ctx->db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        QGP_LOG_ERROR(LOG_TAG, "Failed to prepare reactions query: %s\n", sqlite3_errmsg(ctx->db));
        return -1;
    }
    sqlite3_bind_text(stmt, 1, target_content_hash, -1, SQLITE_STATIC);

    int capacity = 16;
    int count = 0;
    dna_reaction_t *arr = malloc(capacity * sizeof(dna_reaction_t));
    if (!arr) {
        sqlite3_finalize(stmt);
        return -1;
    }

    while (sqlite3_step(stmt) == SQLITE_ROW) {
        const unsigned char *reactor_text = sqlite3_column_text(stmt, 0);
        const unsigned char *payload_text = sqlite3_column_text(stmt, 1);
        if (!reactor_text || !payload_text) continue;
        const char *reactor = (const char *)reactor_text;
        const char *payload = (const char *)payload_text;
        uint64_t ts = (uint64_t)sqlite3_column_int64(stmt, 2);

        char emoji[8] = {0};
        char op[8] = {0};
        if (dna_reaction_parse_emoji(payload, emoji, sizeof(emoji)) != 0) continue;
        if (dna_reaction_parse_op(payload, op, sizeof(op)) != 0) continue;

        if (strcmp(op, "add") == 0) {
            int exists = 0;
            for (int i = 0; i < count; i++) {
                if (strcmp(arr[i].reactor_fp, reactor) == 0 &&
                    strcmp(arr[i].emoji, emoji) == 0) {
                    exists = 1;
                    break;
                }
            }
            if (exists) continue;
            if (count >= capacity) {
                int new_cap = capacity * 2;
                dna_reaction_t *tmp = realloc(arr, new_cap * sizeof(dna_reaction_t));
                if (!tmp) {
                    free(arr);
                    sqlite3_finalize(stmt);
                    return -1;
                }
                arr = tmp;
                capacity = new_cap;
            }
            strncpy(arr[count].reactor_fp, reactor, 128);
            arr[count].reactor_fp[128] = '\0';
            strncpy(arr[count].emoji, emoji, 7);
            arr[count].emoji[7] = '\0';
            arr[count].timestamp = ts;
            count++;
        } else if (strcmp(op, "remove") == 0) {
            for (int i = 0; i < count; i++) {
                if (strcmp(arr[i].reactor_fp, reactor) == 0 &&
                    strcmp(arr[i].emoji, emoji) == 0) {
                    if (i < count - 1) {
                        memmove(&arr[i], &arr[i+1], (count - i - 1) * sizeof(dna_reaction_t));
                    }
                    count--;
                    break;
                }
            }
        }
    }
    sqlite3_finalize(stmt);

    if (count == 0) {
        free(arr);
        *reactions_out = NULL;
    } else {
        *reactions_out = arr;
    }
    *count_out = count;
    return 0;
}

/**
 * Get conversation history (returns encrypted messages)
 */
int message_backup_get_conversation(message_backup_context_t *ctx,
                                     const char *contact_identity,
                                     backup_message_t **messages_out,
                                     int *count_out) {
    // Wrapper that loads all messages (for backward compatibility)
    // Uses paginated function internally with large limit
    int total = 0;
    int result = message_backup_get_conversation_page(ctx, contact_identity,
                                                       100000,  // Large limit to get all
                                                       0,       // No offset
                                                       messages_out,
                                                       count_out,
                                                       &total);
    if (result != 0 || *count_out <= 1) {
        return result;
    }

    // Paginated function returns DESC order - reverse for ASC (backward compatibility)
    backup_message_t *messages = *messages_out;
    int count = *count_out;
    for (int i = 0; i < count / 2; i++) {
        backup_message_t tmp = messages[i];
        messages[i] = messages[count - 1 - i];
        messages[count - 1 - i] = tmp;
    }

    QGP_LOG_INFO(LOG_TAG, "Retrieved %d ENCRYPTED messages for conversation with %s\n",
                 count, contact_identity);
    return 0;
}

/**
 * Get conversation history with pagination
 * Returns messages ordered by timestamp DESC (newest first) for reverse-scroll chat UI
 */
int message_backup_get_conversation_page(message_backup_context_t *ctx,
                                          const char *contact_identity,
                                          int limit,
                                          int offset,
                                          backup_message_t **messages_out,
                                          int *count_out,
                                          int *total_out) {
    if (!ctx || !ctx->db || !contact_identity) return -1;
    if (limit <= 0) limit = 50;  // Default page size
    if (offset < 0) offset = 0;

    // First, get total count for this conversation
    // message_type=99 are processed delete notices (dedup anchors), exclude them
    const char *count_sql =
        "SELECT COUNT(*) FROM messages "
        "WHERE ((sender = ? AND recipient = ?) OR (sender = ? AND recipient = ?)) "
        "AND message_type NOT IN (3, 99)";

    sqlite3_stmt *count_stmt;
    int rc = sqlite3_prepare_v2(ctx->db, count_sql, -1, &count_stmt, NULL);
    if (rc != SQLITE_OK) {
        QGP_LOG_ERROR(LOG_TAG, "Failed to prepare count query: %s\n", sqlite3_errmsg(ctx->db));
        return -1;
    }

    sqlite3_bind_text(count_stmt, 1, ctx->identity, -1, SQLITE_STATIC);
    sqlite3_bind_text(count_stmt, 2, contact_identity, -1, SQLITE_STATIC);
    sqlite3_bind_text(count_stmt, 3, contact_identity, -1, SQLITE_STATIC);
    sqlite3_bind_text(count_stmt, 4, ctx->identity, -1, SQLITE_STATIC);

    int total = 0;
    if (sqlite3_step(count_stmt) == SQLITE_ROW) {
        total = sqlite3_column_int(count_stmt, 0);
    }
    sqlite3_finalize(count_stmt);

    if (total_out) *total_out = total;

    if (total == 0 || offset >= total) {
        *messages_out = NULL;
        *count_out = 0;
        return 0;
    }

    // Get paginated messages - ORDER BY timestamp DESC for newest-first
    // This allows efficient loading for reverse-scroll chat UI
    // message_type=99 are processed delete notices (dedup anchors), exclude them
    const char *sql =
        "SELECT id, sender, recipient, plaintext, sender_fingerprint, timestamp, delivered, read, status, group_id, message_type, is_outgoing, deleted_by_sender, content_hash "
        "FROM messages "
        "WHERE ((sender = ? AND recipient = ?) OR (sender = ? AND recipient = ?)) "
        "AND message_type NOT IN (3, 99) "
        "ORDER BY timestamp DESC "
        "LIMIT ? OFFSET ?";

    sqlite3_stmt *stmt;
    rc = sqlite3_prepare_v2(ctx->db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        QGP_LOG_ERROR(LOG_TAG, "Failed to prepare page query: %s\n", sqlite3_errmsg(ctx->db));
        return -1;
    }

    sqlite3_bind_text(stmt, 1, ctx->identity, -1, SQLITE_STATIC);
    sqlite3_bind_text(stmt, 2, contact_identity, -1, SQLITE_STATIC);
    sqlite3_bind_text(stmt, 3, contact_identity, -1, SQLITE_STATIC);
    sqlite3_bind_text(stmt, 4, ctx->identity, -1, SQLITE_STATIC);
    sqlite3_bind_int(stmt, 5, limit);
    sqlite3_bind_int(stmt, 6, offset);

    // Allocate array for max possible messages
    backup_message_t *messages = calloc(limit, sizeof(backup_message_t));
    if (!messages) {
        sqlite3_finalize(stmt);
        return -1;
    }

    // Fetch messages
    int idx = 0;
    while (sqlite3_step(stmt) == SQLITE_ROW && idx < limit) {
        messages[idx].id = sqlite3_column_int(stmt, 0);
        strncpy(messages[idx].sender, (const char*)sqlite3_column_text(stmt, 1), 255);
        strncpy(messages[idx].recipient, (const char*)sqlite3_column_text(stmt, 2), 255);

        // Copy plaintext (TEXT)
        const char *text = (const char*)sqlite3_column_text(stmt, 3);
        messages[idx].plaintext = text ? strdup(text) : strdup("");

        // Copy sender fingerprint
        const char *fp = (const char*)sqlite3_column_text(stmt, 4);
        if (fp) strncpy(messages[idx].sender_fingerprint, fp, 128);

        messages[idx].timestamp = (time_t)sqlite3_column_int64(stmt, 5);
        messages[idx].delivered = sqlite3_column_int(stmt, 6) != 0;
        messages[idx].read = sqlite3_column_int(stmt, 7) != 0;
        messages[idx].status = sqlite3_column_int(stmt, 8);
        messages[idx].group_id = sqlite3_column_int(stmt, 9);
        messages[idx].message_type = sqlite3_column_int(stmt, 10);
        messages[idx].is_outgoing = sqlite3_column_int(stmt, 11) != 0;
        messages[idx].deleted_by_sender = sqlite3_column_int(stmt, 12) != 0;

        // v0.9.194: Copy content_hash for reaction targeting
        const char *chash = (const char*)sqlite3_column_text(stmt, 13);
        if (chash) {
            strncpy(messages[idx].content_hash, chash, 64);
            messages[idx].content_hash[64] = '\0';
        } else {
            messages[idx].content_hash[0] = '\0';
        }
        idx++;
    }

    sqlite3_finalize(stmt);

    *messages_out = messages;
    *count_out = idx;

    QGP_LOG_DEBUG(LOG_TAG, "Retrieved page: %d messages (offset=%d, total=%d) for %s\n",
                  idx, offset, total, contact_identity);
    return 0;
}

/**
 * Get group conversation history (Phase 5.2)
 */
int message_backup_get_group_conversation(message_backup_context_t *ctx,
                                           int group_id,
                                           backup_message_t **messages_out,
                                           int *count_out) {
    if (!ctx || !ctx->db) return -1;
    if (group_id <= 0) return -1;  // group_id must be positive

    const char *sql =
        "SELECT id, sender, recipient, plaintext, sender_fingerprint, timestamp, delivered, read, status, group_id, is_outgoing, deleted_by_sender "
        "FROM messages "
        "WHERE group_id = ? "
        "ORDER BY timestamp ASC";

    sqlite3_stmt *stmt;
    int rc = sqlite3_prepare_v2(ctx->db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        QGP_LOG_ERROR(LOG_TAG, "Failed to prepare query: %s\n", sqlite3_errmsg(ctx->db));
        return -1;
    }

    sqlite3_bind_int(stmt, 1, group_id);

    // Count results first
    int count = 0;
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        count++;
    }
    sqlite3_reset(stmt);

    if (count == 0) {
        sqlite3_finalize(stmt);
        *messages_out = NULL;
        *count_out = 0;
        return 0;
    }

    // Allocate array
    backup_message_t *messages = calloc(count, sizeof(backup_message_t));
    if (!messages) {
        sqlite3_finalize(stmt);
        return -1;
    }

    // Fetch messages
    int idx = 0;
    while (sqlite3_step(stmt) == SQLITE_ROW && idx < count) {
        messages[idx].id = sqlite3_column_int(stmt, 0);
        strncpy(messages[idx].sender, (const char*)sqlite3_column_text(stmt, 1), 255);
        strncpy(messages[idx].recipient, (const char*)sqlite3_column_text(stmt, 2), 255);

        // Copy plaintext (TEXT)
        const char *text = (const char*)sqlite3_column_text(stmt, 3);
        messages[idx].plaintext = text ? strdup(text) : strdup("");

        // Copy sender fingerprint
        const char *fp = (const char*)sqlite3_column_text(stmt, 4);
        if (fp) strncpy(messages[idx].sender_fingerprint, fp, 128);

        messages[idx].timestamp = (time_t)sqlite3_column_int64(stmt, 5);
        messages[idx].delivered = sqlite3_column_int(stmt, 6) != 0;
        messages[idx].read = sqlite3_column_int(stmt, 7) != 0;
        messages[idx].status = sqlite3_column_int(stmt, 8);
        messages[idx].group_id = sqlite3_column_int(stmt, 9);
        messages[idx].is_outgoing = sqlite3_column_int(stmt, 10) != 0;
        messages[idx].deleted_by_sender = sqlite3_column_int(stmt, 11) != 0;
        idx++;
    }

    sqlite3_finalize(stmt);

    *messages_out = messages;
    *count_out = count;

    QGP_LOG_INFO(LOG_TAG, "Retrieved %d group messages (group_id=%d)\n", count, group_id);
    return 0;
}

/**
 * Update message status (PENDING/FAILED/DELIVERED/READ)
 * Note: SENT(1) is legacy - new messages go directly PENDING→DELIVERED via watermark
 */
int message_backup_update_status(message_backup_context_t *ctx, int message_id, int status) {
    if (!ctx || !ctx->db) return -1;

    const char *sql = "UPDATE messages SET status = ? WHERE id = ?";

    sqlite3_stmt *stmt;
    int rc = sqlite3_prepare_v2(ctx->db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) return -1;

    sqlite3_bind_int(stmt, 1, status);
    sqlite3_bind_int(stmt, 2, message_id);
    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);

    if (rc == SQLITE_DONE) {
        QGP_LOG_INFO(LOG_TAG, "Updated message %d status to %d\n", message_id, status);
        return 0;
    }

    return -1;
}

/**
 * Increment retry count for a message
 */
int message_backup_increment_retry_count(message_backup_context_t *ctx, int message_id) {
    if (!ctx || !ctx->db) return -1;

    const char *sql = "UPDATE messages SET retry_count = retry_count + 1 WHERE id = ?";

    sqlite3_stmt *stmt;
    int rc = sqlite3_prepare_v2(ctx->db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) return -1;

    sqlite3_bind_int(stmt, 1, message_id);
    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);

    if (rc == SQLITE_DONE) {
        QGP_LOG_DEBUG(LOG_TAG, "Incremented retry_count for message %d\n", message_id);
        return 0;
    }

    return -1;
}

/**
 * Get message age in days
 */
int message_backup_get_age_days(message_backup_context_t *ctx, int message_id) {
    if (!ctx || !ctx->db) return -1;

    const char *sql = "SELECT timestamp FROM messages WHERE id = ?";

    sqlite3_stmt *stmt;
    int rc = sqlite3_prepare_v2(ctx->db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) return -1;

    sqlite3_bind_int(stmt, 1, message_id);
    rc = sqlite3_step(stmt);

    if (rc != SQLITE_ROW) {
        sqlite3_finalize(stmt);
        return -1;
    }

    time_t msg_timestamp = (time_t)sqlite3_column_int64(stmt, 0);
    sqlite3_finalize(stmt);

    time_t now = time(NULL);
    int age_days = (int)((now - msg_timestamp) / (24 * 60 * 60));

    return age_days >= 0 ? age_days : 0;
}

/**
 * Get all pending/failed outgoing messages for retry
 */
int message_backup_get_pending_messages(message_backup_context_t *ctx,
                                         int max_retries,
                                         backup_message_t **messages_out,
                                         int *count_out) {
    if (!ctx || !ctx->db || !messages_out || !count_out) return -1;

    *messages_out = NULL;
    *count_out = 0;

    // Query outgoing messages with status PENDING(0) or FAILED(3)
    // max_retries=0 means unlimited (no retry_count filter)
    const char *sql_unlimited =
        "SELECT id, sender, recipient, plaintext, sender_fingerprint, timestamp, delivered, read, status, group_id, message_type, retry_count, deleted_by_sender "
        "FROM messages "
        "WHERE is_outgoing = 1 AND (status = 0 OR status = 3) "
        "ORDER BY timestamp ASC";

    const char *sql_limited =
        "SELECT id, sender, recipient, plaintext, sender_fingerprint, timestamp, delivered, read, status, group_id, message_type, retry_count, deleted_by_sender "
        "FROM messages "
        "WHERE is_outgoing = 1 AND (status = 0 OR status = 3) AND retry_count < ? "
        "ORDER BY timestamp ASC";

    const char *sql = (max_retries == 0) ? sql_unlimited : sql_limited;

    sqlite3_stmt *stmt;
    int rc = sqlite3_prepare_v2(ctx->db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        QGP_LOG_ERROR(LOG_TAG, "Failed to prepare pending messages query: %s\n", sqlite3_errmsg(ctx->db));
        return -1;
    }

    // Only bind max_retries if using the limited query
    if (max_retries > 0) {
        sqlite3_bind_int(stmt, 1, max_retries);
    }

    // Count results first
    int count = 0;
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        count++;
    }
    sqlite3_reset(stmt);

    if (count == 0) {
        sqlite3_finalize(stmt);
        return 0;
    }

    // Allocate array
    backup_message_t *messages = calloc(count, sizeof(backup_message_t));
    if (!messages) {
        sqlite3_finalize(stmt);
        return -1;
    }

    // Fetch messages
    int idx = 0;
    while (sqlite3_step(stmt) == SQLITE_ROW && idx < count) {
        messages[idx].id = sqlite3_column_int(stmt, 0);
        strncpy(messages[idx].sender, (const char*)sqlite3_column_text(stmt, 1), 255);
        strncpy(messages[idx].recipient, (const char*)sqlite3_column_text(stmt, 2), 255);

        // Copy plaintext (TEXT)
        const char *text = (const char*)sqlite3_column_text(stmt, 3);
        messages[idx].plaintext = text ? strdup(text) : strdup("");

        // Copy sender fingerprint
        const char *fp = (const char*)sqlite3_column_text(stmt, 4);
        if (fp) strncpy(messages[idx].sender_fingerprint, fp, 128);

        messages[idx].timestamp = (time_t)sqlite3_column_int64(stmt, 5);
        messages[idx].delivered = sqlite3_column_int(stmt, 6) != 0;
        messages[idx].read = sqlite3_column_int(stmt, 7) != 0;
        messages[idx].status = sqlite3_column_int(stmt, 8);
        messages[idx].group_id = sqlite3_column_int(stmt, 9);
        messages[idx].message_type = sqlite3_column_int(stmt, 10);
        messages[idx].retry_count = sqlite3_column_int(stmt, 11);
        messages[idx].deleted_by_sender = sqlite3_column_int(stmt, 12) != 0;
        messages[idx].is_outgoing = true;
        idx++;
    }

    sqlite3_finalize(stmt);

    *messages_out = messages;
    *count_out = count;

    QGP_LOG_INFO(LOG_TAG, "Found %d pending/failed messages for retry\n", count);
    return 0;
}

int message_backup_get_pending_for_recipient(message_backup_context_t *ctx,
                                              const char *recipient,
                                              backup_message_t **messages_out,
                                              int *count_out) {
    if (!ctx || !ctx->db || !recipient || !messages_out || !count_out) return -1;

    *messages_out = NULL;
    *count_out = 0;

    const char *sql =
        "SELECT id, sender, recipient, plaintext, sender_fingerprint, "
        "       timestamp, delivered, read, status, group_id, message_type, retry_count, deleted_by_sender "
        "FROM messages "
        "WHERE is_outgoing = 1 AND status IN (0, 1, 3) AND recipient = ? "
        "ORDER BY timestamp ASC";

    sqlite3_stmt *stmt;
    if (sqlite3_prepare_v2(ctx->db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        QGP_LOG_ERROR(LOG_TAG, "Failed to prepare pending-for-recipient query: %s\n",
                      sqlite3_errmsg(ctx->db));
        return -1;
    }

    sqlite3_bind_text(stmt, 1, recipient, -1, SQLITE_STATIC);

    /* Count results */
    int count = 0;
    while (sqlite3_step(stmt) == SQLITE_ROW) count++;
    sqlite3_reset(stmt);

    if (count == 0) {
        sqlite3_finalize(stmt);
        return 0;
    }

    backup_message_t *messages = calloc(count, sizeof(backup_message_t));
    if (!messages) { sqlite3_finalize(stmt); return -1; }

    int idx = 0;
    while (sqlite3_step(stmt) == SQLITE_ROW && idx < count) {
        messages[idx].id = sqlite3_column_int(stmt, 0);
        strncpy(messages[idx].sender, (const char*)sqlite3_column_text(stmt, 1), 255);
        strncpy(messages[idx].recipient, (const char*)sqlite3_column_text(stmt, 2), 255);

        const char *text = (const char*)sqlite3_column_text(stmt, 3);
        messages[idx].plaintext = text ? strdup(text) : strdup("");

        const char *fp = (const char*)sqlite3_column_text(stmt, 4);
        if (fp) strncpy(messages[idx].sender_fingerprint, fp, 128);

        messages[idx].timestamp = (time_t)sqlite3_column_int64(stmt, 5);
        messages[idx].delivered = sqlite3_column_int(stmt, 6) != 0;
        messages[idx].read = sqlite3_column_int(stmt, 7) != 0;
        messages[idx].status = sqlite3_column_int(stmt, 8);
        messages[idx].group_id = sqlite3_column_int(stmt, 9);
        messages[idx].message_type = sqlite3_column_int(stmt, 10);
        messages[idx].retry_count = sqlite3_column_int(stmt, 11);
        messages[idx].deleted_by_sender = sqlite3_column_int(stmt, 12) != 0;
        messages[idx].is_outgoing = true;
        idx++;
    }

    sqlite3_finalize(stmt);

    *messages_out = messages;
    *count_out = idx;

    QGP_LOG_INFO(LOG_TAG, "Found %d unacknowledged messages for recipient %.20s...\n", idx, recipient);
    return 0;
}

/**
 * Update message status by sender/recipient/timestamp
 * Useful when message ID is not known (e.g., after async send)
 */
int message_backup_update_status_by_key(
    message_backup_context_t *ctx,
    const char *sender,
    const char *recipient,
    time_t timestamp,
    int status
) {
    if (!ctx || !ctx->db || !sender || !recipient) return -1;

    const char *sql = "UPDATE messages SET status = ? WHERE sender = ? AND recipient = ? AND timestamp = ?";

    sqlite3_stmt *stmt;
    int rc = sqlite3_prepare_v2(ctx->db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) return -1;

    sqlite3_bind_int(stmt, 1, status);
    sqlite3_bind_text(stmt, 2, sender, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, recipient, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 4, (sqlite3_int64)timestamp);
    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);

    return (rc == SQLITE_DONE) ? 0 : -1;
}

/**
 * Get the last inserted message ID
 */
int message_backup_get_last_id(message_backup_context_t *ctx) {
    if (!ctx || !ctx->db) return -1;
    return (int)sqlite3_last_insert_rowid(ctx->db);
}

/**
 * Get recent contacts
 */
int message_backup_get_recent_contacts(message_backup_context_t *ctx,
                                        char ***contacts_out,
                                        int *count_out) {
    if (!ctx || !ctx->db) return -1;

    const char *sql =
        "SELECT DISTINCT "
        "  CASE "
        "    WHEN sender = ? THEN recipient "
        "    ELSE sender "
        "  END AS contact "
        "FROM messages "
        "WHERE (sender = ? OR recipient = ?) "
        "AND message_type NOT IN (3, 99) "
        "ORDER BY timestamp DESC";

    sqlite3_stmt *stmt;
    int rc = sqlite3_prepare_v2(ctx->db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) return -1;

    sqlite3_bind_text(stmt, 1, ctx->identity, -1, SQLITE_STATIC);
    sqlite3_bind_text(stmt, 2, ctx->identity, -1, SQLITE_STATIC);
    sqlite3_bind_text(stmt, 3, ctx->identity, -1, SQLITE_STATIC);

    // Count results
    int count = 0;
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        count++;
    }
    sqlite3_reset(stmt);

    if (count == 0) {
        sqlite3_finalize(stmt);
        *contacts_out = NULL;
        *count_out = 0;
        return 0;
    }

    // Allocate array
    char **contacts = calloc(count, sizeof(char*));
    if (!contacts) {
        sqlite3_finalize(stmt);
        return -1;
    }

    // Fetch contacts
    int idx = 0;
    while (sqlite3_step(stmt) == SQLITE_ROW && idx < count) {
        const char *contact = (const char*)sqlite3_column_text(stmt, 0);
        contacts[idx] = strdup(contact);
        idx++;
    }

    sqlite3_finalize(stmt);

    *contacts_out = contacts;
    *count_out = count;
    return 0;
}

/**
 * Search messages by sender/recipient identity
 */
int message_backup_search_by_identity(message_backup_context_t *ctx,
                                       const char *identity,
                                       backup_message_t **messages_out,
                                       int *count_out) {
    if (!ctx || !ctx->db || !identity) return -1;

    const char *sql =
        "SELECT id, sender, recipient, plaintext, sender_fingerprint, timestamp, delivered, read, status, is_outgoing, deleted_by_sender "
        "FROM messages "
        "WHERE sender = ? OR recipient = ? "
        "ORDER BY timestamp DESC";

    sqlite3_stmt *stmt;
    int rc = sqlite3_prepare_v2(ctx->db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) return -1;

    sqlite3_bind_text(stmt, 1, identity, -1, SQLITE_STATIC);
    sqlite3_bind_text(stmt, 2, identity, -1, SQLITE_STATIC);

    // Count and fetch
    int count = 0;
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        count++;
    }
    sqlite3_reset(stmt);

    if (count == 0) {
        sqlite3_finalize(stmt);
        *messages_out = NULL;
        *count_out = 0;
        return 0;
    }

    backup_message_t *messages = calloc(count, sizeof(backup_message_t));
    if (!messages) {
        sqlite3_finalize(stmt);
        return -1;
    }

    int idx = 0;
    while (sqlite3_step(stmt) == SQLITE_ROW && idx < count) {
        messages[idx].id = sqlite3_column_int(stmt, 0);
        strncpy(messages[idx].sender, (const char*)sqlite3_column_text(stmt, 1), 255);
        strncpy(messages[idx].recipient, (const char*)sqlite3_column_text(stmt, 2), 255);

        // Copy plaintext (TEXT)
        const char *text = (const char*)sqlite3_column_text(stmt, 3);
        messages[idx].plaintext = text ? strdup(text) : strdup("");

        // Copy sender fingerprint
        const char *fp = (const char*)sqlite3_column_text(stmt, 4);
        if (fp) strncpy(messages[idx].sender_fingerprint, fp, 128);

        messages[idx].timestamp = (time_t)sqlite3_column_int64(stmt, 5);
        messages[idx].delivered = sqlite3_column_int(stmt, 6) != 0;
        messages[idx].read = sqlite3_column_int(stmt, 7) != 0;
        messages[idx].status = sqlite3_column_int(stmt, 8);
        messages[idx].is_outgoing = sqlite3_column_int(stmt, 9) != 0;
        messages[idx].deleted_by_sender = sqlite3_column_int(stmt, 10) != 0;
        idx++;
    }

    sqlite3_finalize(stmt);
    *messages_out = messages;
    *count_out = count;
    return 0;
}

/**
 * Delete a message by ID
 */
int message_backup_delete(message_backup_context_t *ctx, int message_id) {
    if (!ctx || !ctx->db) {
        QGP_LOG_ERROR(LOG_TAG, "Invalid context\n");
        return -1;
    }

    /* Fetch target content_hash + message_type BEFORE delete so we can
     * cascade-remove orphan reactions that reference this message.
     * Skip cascade if the row itself is a reaction (message_type == 3). */
    char target_hash[65] = {0};
    int target_type = 0;
    const char *fetch_sql = "SELECT content_hash, message_type FROM messages WHERE id = ?";
    sqlite3_stmt *fstmt = NULL;
    if (sqlite3_prepare_v2(ctx->db, fetch_sql, -1, &fstmt, NULL) == SQLITE_OK) {
        sqlite3_bind_int(fstmt, 1, message_id);
        if (sqlite3_step(fstmt) == SQLITE_ROW) {
            const unsigned char *h = sqlite3_column_text(fstmt, 0);
            if (h) {
                strncpy(target_hash, (const char *)h, sizeof(target_hash) - 1);
            }
            target_type = sqlite3_column_int(fstmt, 1);
        }
        sqlite3_finalize(fstmt);
    }

    const char *sql = "DELETE FROM messages WHERE id = ?";
    sqlite3_stmt *stmt = NULL;

    int rc = sqlite3_prepare_v2(ctx->db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        QGP_LOG_ERROR(LOG_TAG, "Failed to prepare delete: %s\n", sqlite3_errmsg(ctx->db));
        return -1;
    }

    sqlite3_bind_int(stmt, 1, message_id);

    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);

    if (rc != SQLITE_DONE) {
        QGP_LOG_ERROR(LOG_TAG, "Failed to delete message: %s\n", sqlite3_errmsg(ctx->db));
        return -1;
    }

    int changes = sqlite3_changes(ctx->db);
    if (changes == 0) {
        QGP_LOG_ERROR(LOG_TAG, "Message %d not found\n", message_id);
        return -1;
    }

    /* Cascade-remove orphan reactions targeting this message, but only if
     * the deleted row was itself a chat message (not a reaction). */
    if (target_hash[0] != '\0' && target_type != 3) {
        const char *cleanup_sql =
            "DELETE FROM messages WHERE message_type = 3 AND content_hash = ?";
        sqlite3_stmt *cstmt = NULL;
        if (sqlite3_prepare_v2(ctx->db, cleanup_sql, -1, &cstmt, NULL) == SQLITE_OK) {
            sqlite3_bind_text(cstmt, 1, target_hash, -1, SQLITE_STATIC);
            sqlite3_step(cstmt);
            int reactions_removed = sqlite3_changes(ctx->db);
            sqlite3_finalize(cstmt);
            if (reactions_removed > 0) {
                QGP_LOG_INFO(LOG_TAG, "Cleaned up %d orphan reactions for deleted message %d\n",
                             reactions_removed, message_id);
            }
        }
    }

    QGP_LOG_INFO(LOG_TAG, "Deleted message %d\n", message_id);
    return 0;
}

/**
 * Delete all messages in a conversation with a contact
 */
int message_backup_delete_conversation(message_backup_context_t *ctx,
                                        const char *contact_identity) {
    if (!ctx || !ctx->db || !contact_identity) {
        QGP_LOG_ERROR(LOG_TAG, "Invalid context or contact_identity\n");
        return -1;
    }

    /* Cascade-remove orphan reactions BEFORE deleting the target chat rows,
     * otherwise the subquery would return nothing. Only cascade for rows that
     * are themselves chat messages (message_type != 3). */
    const char *cleanup_sql =
        "DELETE FROM messages WHERE message_type = 3 AND content_hash IN ("
        "  SELECT content_hash FROM messages WHERE "
        "    (sender = ? OR recipient = ?) AND message_type != 3 "
        "    AND content_hash IS NOT NULL AND content_hash != ''"
        ")";
    sqlite3_stmt *cstmt = NULL;
    if (sqlite3_prepare_v2(ctx->db, cleanup_sql, -1, &cstmt, NULL) == SQLITE_OK) {
        sqlite3_bind_text(cstmt, 1, contact_identity, -1, SQLITE_STATIC);
        sqlite3_bind_text(cstmt, 2, contact_identity, -1, SQLITE_STATIC);
        sqlite3_step(cstmt);
        int reactions_removed = sqlite3_changes(ctx->db);
        sqlite3_finalize(cstmt);
        if (reactions_removed > 0) {
            QGP_LOG_INFO(LOG_TAG, "Cleaned up %d orphan reactions for conversation with %.20s...\n",
                         reactions_removed, contact_identity);
        }
    }

    const char *sql = "DELETE FROM messages WHERE sender = ? OR recipient = ?";
    sqlite3_stmt *stmt = NULL;

    int rc = sqlite3_prepare_v2(ctx->db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        QGP_LOG_ERROR(LOG_TAG, "Failed to prepare delete_conversation: %s\n", sqlite3_errmsg(ctx->db));
        return -1;
    }

    sqlite3_bind_text(stmt, 1, contact_identity, -1, SQLITE_STATIC);
    sqlite3_bind_text(stmt, 2, contact_identity, -1, SQLITE_STATIC);

    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);

    if (rc != SQLITE_DONE) {
        QGP_LOG_ERROR(LOG_TAG, "Failed to delete conversation: %s\n", sqlite3_errmsg(ctx->db));
        return -1;
    }

    int changes = sqlite3_changes(ctx->db);
    QGP_LOG_INFO(LOG_TAG, "Deleted %d messages in conversation with %.20s...\n", changes, contact_identity);
    return changes;
}

/**
 * Delete all messages in the database
 */
int message_backup_delete_all(message_backup_context_t *ctx) {
    if (!ctx || !ctx->db) {
        QGP_LOG_ERROR(LOG_TAG, "Invalid context\n");
        return -1;
    }

    const char *sql = "DELETE FROM messages";
    char *err_msg = NULL;

    int rc = sqlite3_exec(ctx->db, sql, NULL, NULL, &err_msg);
    if (rc != SQLITE_OK) {
        QGP_LOG_ERROR(LOG_TAG, "Failed to delete all messages: %s\n", err_msg);
        sqlite3_free(err_msg);
        return -1;
    }

    int changes = sqlite3_changes(ctx->db);
    QGP_LOG_INFO(LOG_TAG, "Deleted all %d messages\n", changes);
    return changes;
}

/**
 * Mark a message as deleted by sender (remote deletion notice)
 */
int message_backup_mark_deleted_by_sender(message_backup_context_t *ctx,
                                           const char *content_hash) {
    if (!ctx || !ctx->db || !content_hash) {
        QGP_LOG_ERROR(LOG_TAG, "Invalid context or content_hash\n");
        return -1;
    }

    const char *sql = "UPDATE messages SET deleted_by_sender = 1 WHERE content_hash = ?";
    sqlite3_stmt *stmt = NULL;

    int rc = sqlite3_prepare_v2(ctx->db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        QGP_LOG_ERROR(LOG_TAG, "Failed to prepare mark_deleted_by_sender: %s\n", sqlite3_errmsg(ctx->db));
        return -1;
    }

    sqlite3_bind_text(stmt, 1, content_hash, -1, SQLITE_STATIC);

    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);

    if (rc != SQLITE_DONE) {
        QGP_LOG_ERROR(LOG_TAG, "Failed to mark deleted_by_sender: %s\n", sqlite3_errmsg(ctx->db));
        return -1;
    }

    int changes = sqlite3_changes(ctx->db);
    if (changes > 0) {
        QGP_LOG_INFO(LOG_TAG, "Marked %d message(s) as deleted_by_sender (hash=%.16s...)\n", changes, content_hash);
    }
    return changes > 0 ? 0 : -1;
}

/**
 * Get content hash for a message by ID
 */
int message_backup_get_content_hash_by_id(message_backup_context_t *ctx,
                                           int message_id,
                                           char *hash_out,
                                           size_t hash_out_size) {
    if (!ctx || !ctx->db || !hash_out || hash_out_size < 65) {
        QGP_LOG_ERROR(LOG_TAG, "Invalid context, hash_out, or hash_out_size\n");
        return -1;
    }

    const char *sql = "SELECT content_hash FROM messages WHERE id = ?";
    sqlite3_stmt *stmt = NULL;

    int rc = sqlite3_prepare_v2(ctx->db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        QGP_LOG_ERROR(LOG_TAG, "Failed to prepare get_content_hash_by_id: %s\n", sqlite3_errmsg(ctx->db));
        return -1;
    }

    sqlite3_bind_int(stmt, 1, message_id);

    rc = sqlite3_step(stmt);
    if (rc != SQLITE_ROW) {
        sqlite3_finalize(stmt);
        QGP_LOG_ERROR(LOG_TAG, "Message %d not found\n", message_id);
        return -1;
    }

    const char *hash = (const char *)sqlite3_column_text(stmt, 0);
    if (!hash) {
        sqlite3_finalize(stmt);
        QGP_LOG_ERROR(LOG_TAG, "Message %d has no content_hash\n", message_id);
        return -1;
    }

    strncpy(hash_out, hash, hash_out_size - 1);
    hash_out[hash_out_size - 1] = '\0';
    sqlite3_finalize(stmt);

    return 0;
}

/**
 * Get all content hashes for a conversation with a contact
 */
int message_backup_get_all_content_hashes(message_backup_context_t *ctx,
                                           const char *contact_identity,
                                           char ***hashes_out,
                                           int *count_out) {
    if (!ctx || !ctx->db || !contact_identity || !hashes_out || !count_out) {
        QGP_LOG_ERROR(LOG_TAG, "Invalid parameters for get_all_content_hashes\n");
        return -1;
    }

    *hashes_out = NULL;
    *count_out = 0;

    const char *sql =
        "SELECT content_hash FROM messages "
        "WHERE (sender = ? OR recipient = ?) AND content_hash IS NOT NULL";

    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(ctx->db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        QGP_LOG_ERROR(LOG_TAG, "Failed to prepare get_all_content_hashes: %s\n", sqlite3_errmsg(ctx->db));
        return -1;
    }

    sqlite3_bind_text(stmt, 1, contact_identity, -1, SQLITE_STATIC);
    sqlite3_bind_text(stmt, 2, contact_identity, -1, SQLITE_STATIC);

    /* Count results */
    int count = 0;
    while (sqlite3_step(stmt) == SQLITE_ROW) count++;
    sqlite3_reset(stmt);

    if (count == 0) {
        sqlite3_finalize(stmt);
        return 0;
    }

    char **hashes = calloc(count, sizeof(char *));
    if (!hashes) {
        sqlite3_finalize(stmt);
        return -1;
    }

    int idx = 0;
    while (sqlite3_step(stmt) == SQLITE_ROW && idx < count) {
        const char *hash = (const char *)sqlite3_column_text(stmt, 0);
        hashes[idx] = hash ? strdup(hash) : NULL;
        idx++;
    }

    sqlite3_finalize(stmt);

    *hashes_out = hashes;
    *count_out = idx;

    QGP_LOG_INFO(LOG_TAG, "Retrieved %d content hashes for %.20s...\n", idx, contact_identity);
    return 0;
}

/**
 * Delete a message by content hash
 */
int message_backup_delete_by_content_hash(message_backup_context_t *ctx,
                                           const char *content_hash) {
    if (!ctx || !ctx->db || !content_hash) {
        QGP_LOG_ERROR(LOG_TAG, "Invalid context or content_hash\n");
        return -1;
    }

    const char *sql = "DELETE FROM messages WHERE content_hash = ?";
    sqlite3_stmt *stmt = NULL;

    int rc = sqlite3_prepare_v2(ctx->db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        QGP_LOG_ERROR(LOG_TAG, "Failed to prepare delete_by_content_hash: %s\n", sqlite3_errmsg(ctx->db));
        return -1;
    }

    sqlite3_bind_text(stmt, 1, content_hash, -1, SQLITE_STATIC);

    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);

    if (rc != SQLITE_DONE) {
        QGP_LOG_ERROR(LOG_TAG, "Failed to delete by content_hash: %s\n", sqlite3_errmsg(ctx->db));
        return -1;
    }

    int changes = sqlite3_changes(ctx->db);
    if (changes > 0) {
        QGP_LOG_INFO(LOG_TAG, "Deleted %d message(s) by content_hash (%.16s...)\n", changes, content_hash);
    }
    return changes > 0 ? 0 : -1;
}

/**
 * Free messages array
 */
void message_backup_free_messages(backup_message_t *messages, int count) {
    if (messages) {
        for (int i = 0; i < count; i++) {
            if (messages[i].plaintext) {
                free(messages[i].plaintext);
            }
        }
        free(messages);
    }
}

/**
 * Get database handle from backup context
 */
void* message_backup_get_db(message_backup_context_t *ctx) {
    return ctx ? ctx->db : NULL;
}

/**
 * Mark all pending/sent outgoing messages to a contact as RECEIVED (v15)
 *
 * Called when we receive an ACK from a recipient indicating they've fetched
 * their messages. Updates all PENDING(0) and SENT(1) messages to this
 * recipient to RECEIVED(2).
 *
 * @param ctx Backup context
 * @param recipient_fp Recipient fingerprint (who ACK'd)
 * @return Number of messages updated, or -1 on error
 */
int message_backup_mark_received_for_contact(
    message_backup_context_t *ctx,
    const char *recipient_fp
) {
    if (!ctx || !ctx->db || !recipient_fp) {
        return -1;
    }

    // Update all PENDING(0) and SENT(1) outgoing messages to RECEIVED(2)
    const char *sql =
        "UPDATE messages SET status = 2 "
        "WHERE recipient = ? AND is_outgoing = 1 AND status IN (0, 1)";

    sqlite3_stmt *stmt;
    int rc = sqlite3_prepare_v2(ctx->db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        QGP_LOG_ERROR(LOG_TAG, "Failed to prepare mark_received query: %s\n",
               sqlite3_errmsg(ctx->db));
        return -1;
    }

    sqlite3_bind_text(stmt, 1, recipient_fp, -1, SQLITE_TRANSIENT);

    rc = sqlite3_step(stmt);
    int changes = sqlite3_changes(ctx->db);
    sqlite3_finalize(stmt);

    if (rc != SQLITE_DONE) {
        QGP_LOG_ERROR(LOG_TAG, "Failed to mark messages received: %s\n",
               sqlite3_errmsg(ctx->db));
        return -1;
    }

    if (changes > 0) {
        QGP_LOG_INFO(LOG_TAG, "[ACK] Marked %d messages as RECEIVED for %.20s...\n",
               changes, recipient_fp);
    }

    return changes;
}

/**
 * Close backup context
 */
void message_backup_close(message_backup_context_t *ctx) {
    if (!ctx) return;

    if (ctx->db) {
        sqlite3_close(ctx->db);
    }

    free(ctx);
    QGP_LOG_INFO(LOG_TAG, "Closed backup context\n");
}
