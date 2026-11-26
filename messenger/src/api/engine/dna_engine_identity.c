/*
 * DNA Engine - Identity Module
 *
 * Contains identity management handlers:
 *   - dna_handle_create_identity()
 *   - dna_handle_load_identity()
 *   - dna_handle_register_name()
 *   - dna_handle_get_display_name()
 *   - dna_handle_get_avatar()
 *   - dna_handle_lookup_name()
 *   - dna_handle_get_profile()
 *   - dna_handle_lookup_profile()
 *   - dna_handle_refresh_contact_profile()
 *   - dna_handle_update_profile()
 *
 * STATUS: EXTRACTED - Functions moved from dna_engine.c
 */

#define DNA_ENGINE_IDENTITY_IMPL

#include "engine_includes.h"
#include "database/channel_subscriptions_db.h"
#include "database/db_encryption.h"
#include "crypto/utils/platform_keystore.h"
#include "crypto/enc/qgp_mlkem.h"   /* KEM Faz 1 — qgp_mlkem1024_keypair_derand */

/* Forward declaration — implemented in dna_engine_wall_poll.c */
void dna_engine_start_wall_poll(dna_engine_t *engine);

/* ============================================================================
 * IDENTITY TASK HANDLERS
 * ============================================================================ */

/* v0.3.0: dna_scan_identities() and dna_handle_list_identities() removed
 * Single-user model - use dna_engine_has_identity() instead */

void dna_handle_create_identity(dna_engine_t *engine, dna_task_t *task) {
    char fingerprint_buf[129] = {0};

    int rc = messenger_generate_keys_from_seeds(
        task->params.create_identity.name,
        task->params.create_identity.signing_seed,
        task->params.create_identity.encryption_seed,
        task->params.create_identity.master_seed,  /* master_seed - for ETH/SOL wallets */
        task->params.create_identity.mnemonic,     /* mnemonic - for Cellframe wallet */
        engine->data_dir,
        task->params.create_identity.password,     /* password for key encryption */
        fingerprint_buf
    );

    int error = DNA_OK;
    char *fingerprint = NULL;
    if (rc != 0) {
        error = DNA_ERROR_CRYPTO;
    } else {
        /* Allocate on heap - caller must free via dna_free_string */
        fingerprint = strdup(fingerprint_buf);
        /* Mark profile as just published - skip DHT verification in load_identity */
        engine->profile_published_at = time(NULL);
    }

    task->callback.identity_created(
        task->request_id,
        error,
        fingerprint,
        task->user_data
    );
}

/**
 * KEM Faz 1 migration (R3): derive identity.mlkem from the mnemonic on
 * first load after this feature ships, exactly once — the file exists on
 * every later start, so this whole function becomes a no-op (idempotent).
 *
 * Preconditions checked by the caller: identity.mlkem is absent, keys are
 * already loaded/decrypted for this session (engine->keys_encrypted /
 * engine->session_password are set).
 *
 * If no mnemonic.enc exists either: log once, stay on legacy round-3 (K2,
 * docs/plans/decisions/2026-09-23-kem-mlkem-migration.md — RC identities
 * all have mnemonic.enc since 2025-12-11; only pre-RC alpha identities can
 * lack it, and operator decided there is no UI for this case).
 *
 * Steps (R1-R4, R6): load mnemonic with the LEGACY key (same pattern as
 * dna_engine_get_mnemonic, below) -> bip39_mnemonic_to_seed(m,"") (same as
 * keygen.c does) -> R2 coins -> ML-KEM keypair -> save identity.mlkem ->
 * refresh the SELF keyserver-cache row immediately (R6, D2) -> write
 * mnemonic ALSO under ML-KEM (R4) -> feed the new key into GEK for this
 * session (R1).
 *
 * R5 (DHT republish) does NOT happen here. D4 (M1 delta 1b-2) deleted a
 * synchronous dht_keyserver_update() attempt that used to live at the end
 * of this function: it ran microseconds after messenger_load_dht_identity
 * had only SPAWNED, never awaited, the nodus connect thread, so
 * dht_keyserver_lookup always saw "not connected" and misreported it as
 * -2 "not found" (D5) — the republish could never succeed at this call
 * site. The republish now happens later, from the post-stabilization
 * callback (dna_engine.c:362 -> dna_auto_republish_own_profile, D6), which
 * runs once the DHT is actually connected and attaches mlkem_pubkey to an
 * already-valid record without a full profile republish.
 */
static void dna_kem_f1_migrate_to_mlkem(dna_engine_t *engine) {
    if (!mnemonic_storage_exists(engine->data_dir)) {
        /* D15 (M1 delta 1, verifier LOW — log noise): a genuine K2 identity
         * (no mnemonic.enc, no UI to create one — operator decision,
         * docs/plans/decisions/2026-09-23-kem-mlkem-migration.md) hits this
         * branch on EVERY start, since it can never migrate. Once per
         * process is enough; a static flag is safe here because this
         * function only ever runs on dna_load_identity_internal's single
         * call path for the one identity this process has loaded. */
        static bool logged_k2_once = false;
        if (!logged_k2_once) {
            QGP_LOG_INFO(LOG_TAG,
                "KEM-F1: no identity.mlkem and no mnemonic.enc - staying on legacy Kyber round-3 (K2, no UI)");
            logged_k2_once = true;
        }
        return;
    }

    qgp_key_t *legacy_kem = NULL;
    qgp_key_t *new_mlkem_key = NULL;
    qgp_key_t *dsa_key = NULL;
    uint8_t *new_ek = NULL;
    uint8_t *new_dk = NULL;
    char mnemonic_buf[BIP39_MAX_MNEMONIC_LENGTH] = {0};
    uint8_t master_seed[BIP39_SEED_SIZE] = {0};
    uint8_t coins[QGP_MLKEM1024_COINS_BYTES] = {0};

    char legacy_kem_path[512];
    snprintf(legacy_kem_path, sizeof(legacy_kem_path), "%s/keys/identity.kem", engine->data_dir);
    int legacy_rc = (engine->keys_encrypted && engine->session_password)
        ? qgp_key_load_encrypted(legacy_kem_path, engine->session_password, &legacy_kem)
        : qgp_key_load(legacy_kem_path, &legacy_kem);
    if (legacy_rc != 0 || !legacy_kem || !legacy_kem->private_key || !legacy_kem->public_key) {
        QGP_LOG_WARN(LOG_TAG, "KEM-F1: could not load legacy identity.kem for migration - skipping");
        goto cleanup;
    }

    if (mnemonic_storage_load(mnemonic_buf, sizeof(mnemonic_buf),
                              legacy_kem->private_key, engine->data_dir) != 0) {
        QGP_LOG_WARN(LOG_TAG, "KEM-F1: failed to decrypt mnemonic.enc for migration - skipping");
        goto cleanup;
    }

    if (bip39_mnemonic_to_seed(mnemonic_buf, "", master_seed) != 0) {
        QGP_LOG_ERROR(LOG_TAG, "KEM-F1: master seed derivation failed - skipping migration");
        goto cleanup;
    }

    new_ek = malloc(QGP_MLKEM1024_PUBLICKEYBYTES);
    new_dk = malloc(QGP_MLKEM1024_SECRETKEYBYTES);
    if (!new_ek || !new_dk ||
        qgp_derive_mlkem1024_coins(master_seed, coins) != 0 ||
        qgp_mlkem1024_keypair_derand(new_ek, new_dk, coins) != 0) {
        QGP_LOG_ERROR(LOG_TAG, "KEM-F1: ML-KEM-1024 keypair derivation failed");
        goto cleanup;
    }

    new_mlkem_key = qgp_key_new(QGP_KEY_TYPE_MLKEM1024, QGP_KEY_PURPOSE_ENCRYPTION);
    if (!new_mlkem_key) {
        QGP_LOG_ERROR(LOG_TAG, "KEM-F1: allocation failed for new key struct");
        goto cleanup;
    }
    new_mlkem_key->public_key = new_ek;
    new_mlkem_key->public_key_size = QGP_MLKEM1024_PUBLICKEYBYTES;
    new_mlkem_key->private_key = new_dk;
    new_mlkem_key->private_key_size = QGP_MLKEM1024_SECRETKEYBYTES;
    new_ek = NULL;  /* ownership transferred to new_mlkem_key */
    new_dk = NULL;

    {
        char mlkem_save_path[512];
        snprintf(mlkem_save_path, sizeof(mlkem_save_path), "%s/keys/identity.mlkem", engine->data_dir);
        const char *save_password = (engine->keys_encrypted && engine->session_password)
            ? engine->session_password : NULL;
        if (qgp_key_save_encrypted(new_mlkem_key, mlkem_save_path, save_password) != 0) {
            QGP_LOG_ERROR(LOG_TAG, "KEM-F1: failed to save identity.mlkem");
            goto cleanup;
        }
    }

    QGP_LOG_INFO(LOG_TAG, "KEM-F1: migrated identity to dual-key (identity.mlkem written)");

    /* D2 (M1 delta 1, HIGH — verifier C7a, lens A F2, lens B F4): refresh
     * OUR OWN keyserver-cache row for this fingerprint immediately.
     * messenger_send_message / messenger_flush_recipient_outbox read the
     * sender's own mlkem_pubkey from this cache row (index 0 of the
     * recipient list) via messenger_load_pubkey, which returns a cache HIT
     * without touching the DHT (keys.c:152-178). That row was written by
     * messenger_register_name with a 365-day TTL BEFORE this migration ran,
     * so without this refresh the all-or-nothing alg-3 gate would fail at
     * index 0 and this device would keep sending alg 2 for up to a year —
     * a stale cache hit answering differently from a fresh miss, which
     * violates cache symmetry (design D3).
     *
     * Uses the function-scope dsa_key (declared above, freed at cleanup:
     * below) — D4 (M1 delta 1b-2) deleted the OTHER dsa_key load that used
     * to live further down in this function (the R5 synchronous DHT
     * republish attempt), so this is now the ONLY load of identity.dsa
     * here; no more duplicate load across two blocks. */
    {
        char dsa_path[512];
        snprintf(dsa_path, sizeof(dsa_path), "%s/keys/identity.dsa", engine->data_dir);
        int dsa_rc = (engine->keys_encrypted && engine->session_password)
            ? qgp_key_load_encrypted(dsa_path, engine->session_password, &dsa_key)
            : qgp_key_load(dsa_path, &dsa_key);
        if (dsa_rc == 0 && dsa_key && dsa_key->public_key) {
            if (keyserver_cache_put(engine->fingerprint,
                                     dsa_key->public_key, dsa_key->public_key_size,
                                     legacy_kem->public_key, legacy_kem->public_key_size,
                                     new_mlkem_key->public_key, new_mlkem_key->public_key_size,
                                     365 * 24 * 60 * 60) != 0) {
                QGP_LOG_WARN(LOG_TAG, "KEM-F1: failed to refresh self keyserver-cache row (non-fatal)");
            }
        } else {
            QGP_LOG_WARN(LOG_TAG, "KEM-F1: could not load identity.dsa to refresh self keyserver-cache row (non-fatal)");
        }
    }

    /* R4: write mnemonic ALSO under ML-KEM (mnemonic.v2.enc). Legacy
     * mnemonic.enc is left in place until Faz 3 (K5). */
    if (mnemonic_storage_save_v2(mnemonic_buf, new_mlkem_key->public_key, engine->data_dir) != 0) {
        QGP_LOG_WARN(LOG_TAG, "KEM-F1: failed to write mnemonic.v2.enc (non-fatal)");
    }

    /* Feed the new key into GEK for this session (R1) — same role as the
     * gek_set_kem_keys() call for identity.kem right above this function. */
    if (gek_set_mlkem_keys(new_mlkem_key->public_key, new_mlkem_key->private_key) != 0) {
        QGP_LOG_WARN(LOG_TAG, "KEM-F1: gek_set_mlkem_keys failed (non-fatal)");
    }

    /* D4 (M1 delta 1b-2): the R5 synchronous DHT republish attempt that
     * used to live here is DELETED — see the function header comment
     * above for why it could never succeed at this call site, and where
     * the republish happens instead (dna_auto_republish_own_profile, D6). */

cleanup:
    qgp_secure_memzero(master_seed, sizeof(master_seed));
    qgp_secure_memzero(mnemonic_buf, sizeof(mnemonic_buf));
    qgp_secure_memzero(coins, sizeof(coins));
    if (new_ek) free(new_ek);
    if (new_dk) free(new_dk);
    if (new_mlkem_key) qgp_key_free(new_mlkem_key);
    if (dsa_key) qgp_key_free(dsa_key);
    if (legacy_kem) qgp_key_free(legacy_kem);
}

/* Internal identity load — no callbacks, no events.
 * Returns DNA_OK (0) on success, error code on failure.
 * Called by dna_handle_load_identity() and dna_engine_auto_load_identity(). */
int dna_load_identity_internal(dna_engine_t *engine, const char *fingerprint,
                                const char *password, bool minimal) {
    int error = DNA_OK;

    /* v0.3.0: Compute fingerprint from flat key file if not provided */
    char fingerprint_buf[129] = {0};
    bool defer_fingerprint = false;
    if (!fingerprint || fingerprint[0] == '\0' || strlen(fingerprint) != 128) {
        char dsa_path[512];
        snprintf(dsa_path, sizeof(dsa_path), "%s/keys/identity.dsa", engine->data_dir);
        if (qgp_key_file_is_encrypted(dsa_path)) {
            /* The no-password helper cannot read a DNAK signing key. First
             * validate the supplied password below, then use the already
             * decrypted DSA key to compute the fingerprint. */
            defer_fingerprint = true;
        } else {
            if (messenger_compute_identity_fingerprint(NULL, fingerprint_buf) != 0) {
                QGP_LOG_ERROR(LOG_TAG, "No identity found - cannot compute fingerprint");
                return DNA_ENGINE_ERROR_NO_IDENTITY;
            }
            fingerprint = fingerprint_buf;
            QGP_LOG_INFO(LOG_TAG, "v0.3.0: Computed fingerprint from flat key file");
        }
    }

    /* v0.6.0+: Acquire identity lock (single-owner model)
     * Prevents Flutter and ForegroundService from running simultaneously */
    if (engine->identity_lock_fd < 0) {
        engine->identity_lock_fd = qgp_platform_acquire_identity_lock(engine->data_dir);
        if (engine->identity_lock_fd < 0) {
            QGP_LOG_WARN(LOG_TAG, "Identity lock held by another process - cannot load");
            return DNA_ENGINE_ERROR_IDENTITY_LOCKED;
        }
        QGP_LOG_INFO(LOG_TAG, "v0.6.0+: Identity lock acquired (fd=%td)", engine->identity_lock_fd);
    }

    /* Free existing session password if any */
    if (engine->session_password) {
        /* Secure clear before freeing */
        qgp_secure_memzero(engine->session_password, strlen(engine->session_password));
        free(engine->session_password);
        engine->session_password = NULL;
    }
    engine->keys_encrypted = false;

    /* Free existing messenger context if any */
    if (engine->messenger) {
        messenger_free(engine->messenger);
        engine->messenger = NULL;
        engine->identity_loaded = false;
        engine->state = DNA_ENGINE_STATE_UNLOADED;
    }

    /* Check if keys are encrypted and validate password */
    /* v0.3.0: Flat structure - keys/identity.kem */
    {
        char kem_path[512];
        snprintf(kem_path, sizeof(kem_path), "%s/keys/identity.kem", engine->data_dir);

        bool is_encrypted = qgp_key_file_is_encrypted(kem_path);
        engine->keys_encrypted = is_encrypted;

        if (is_encrypted) {
            if (!password) {
                QGP_LOG_ERROR(LOG_TAG, "Identity keys are encrypted but no password provided");
                return DNA_ENGINE_ERROR_PASSWORD_REQUIRED;
            }

            /* Verify password by attempting to load key */
            qgp_key_t *test_key = NULL;
            int load_rc = qgp_key_load_encrypted(kem_path, password, &test_key);
            if (load_rc == -2) {
                /* TEE unwrap failure — attempt recovery from .bak */
                char bak_path[600];
                snprintf(bak_path, sizeof(bak_path), "%s.bak", kem_path);
                if (qgp_platform_file_exists(bak_path)) {
                    QGP_LOG_WARN(LOG_TAG, "TEE unwrap failed, recovering identity.kem from backup");
                    FILE *src = fopen(bak_path, "rb");
                    FILE *dst = fopen(kem_path, "wb");
                    if (src && dst) {
                        uint8_t buf[4096];
                        size_t n;
                        while ((n = fread(buf, 1, sizeof(buf), src)) > 0) {
                            fwrite(buf, 1, n, dst);
                        }
                    }
                    if (src) fclose(src);
                    if (dst) fclose(dst);
                    /* Retry load with legacy (restored) format */
                    if (test_key) { qgp_key_free(test_key); test_key = NULL; }
                    load_rc = qgp_key_load_encrypted(kem_path, password, &test_key);
                }
                if (load_rc == -2) {
                    QGP_LOG_ERROR(LOG_TAG, "TEE key unavailable - restore from mnemonic required");
                    if (test_key) qgp_key_free(test_key);
                    return DNA_ENGINE_ERROR_TEE_FAILED;
                }
            }
            if (load_rc != 0 || !test_key) {
                QGP_LOG_ERROR(LOG_TAG, "Failed to decrypt keys - incorrect password");
                if (test_key) qgp_key_free(test_key);
                return DNA_ENGINE_ERROR_WRONG_PASSWORD;
            }
            qgp_key_free(test_key);

            /* Store password for session (needed for sensitive operations) */
            engine->session_password = strdup(password);
            QGP_LOG_INFO(LOG_TAG, "Loaded password-protected identity");

            /* One-time repair of a mnemonic.enc wrapped by a pre-0.11.22
             * password change (see dna_engine_change_password_sync). Runs
             * here — right after the password is verified and BEFORE the KEM
             * Faz 1 migration below reads mnemonic.enc — so a wrapped file
             * never costs the identity its recovery phrase or its ML-KEM key.
             * 0 = nothing to do; a failure is logged and the load continues
             * (the rest of the identity is intact). */
            if (mnemonic_storage_repair_password_wrap(engine->data_dir, password) < 0) {
                QGP_LOG_WARN(LOG_TAG, "mnemonic.enc is password-wrapped and could not be repaired");
            }
        } else {
            QGP_LOG_INFO(LOG_TAG, "Loaded unprotected identity");
        }
    }

    /* Derive database encryption key from DSA secret key (SQLCipher)
     * MUST happen BEFORE messenger_init() which opens encrypted DBs */
    {
        char dsa_path[512];
        snprintf(dsa_path, sizeof(dsa_path), "%s/keys/identity.dsa", engine->data_dir);

        qgp_key_t *dsa_key = NULL;
        int load_rc;
        if (engine->keys_encrypted && engine->session_password) {
            load_rc = qgp_key_load_encrypted(dsa_path, engine->session_password, &dsa_key);
        } else {
            load_rc = qgp_key_load(dsa_path, &dsa_key);
        }

        if (load_rc == 0 && dsa_key && dsa_key->private_key) {
            if (defer_fingerprint) {
                if (dsa_key->type != QGP_KEY_TYPE_DSA87 || !dsa_key->public_key) {
                    qgp_key_free(dsa_key);
                    return DNA_ENGINE_ERROR_NO_IDENTITY;
                }
                dna_compute_fingerprint(dsa_key->public_key, fingerprint_buf);
                fingerprint = fingerprint_buf;
            }
            if (db_derive_encryption_key(dsa_key->private_key, dsa_key->private_key_size,
                                         engine->db_encryption_key, sizeof(engine->db_encryption_key)) != 0) {
                QGP_LOG_ERROR(LOG_TAG, "Failed to derive database encryption key");
                qgp_key_free(dsa_key);
                return DNA_ENGINE_ERROR_INIT;
            }
            qgp_key_free(dsa_key);
            QGP_LOG_INFO(LOG_TAG, "Database encryption key derived successfully");
        } else {
            QGP_LOG_ERROR(LOG_TAG, "Failed to load DSA key for DB encryption");
            if (dsa_key) qgp_key_free(dsa_key);
            return DNA_ENGINE_ERROR_INIT;
        }
    }

    /* Initialize messenger with fingerprint (opens encrypted DBs using derived key) */
    engine->messenger = messenger_init(fingerprint, engine->db_encryption_key);
    if (!engine->messenger) {
        return DNA_ENGINE_ERROR_INIT;
    }

    /* Pass session password to messenger for encrypted key operations (v0.2.17+) */
    if (engine->keys_encrypted && engine->session_password) {
        messenger_set_session_password(engine->messenger, engine->session_password);
    }

    /* Copy fingerprint */
    strncpy(engine->fingerprint, fingerprint, 128);
    engine->fingerprint[128] = '\0';

    /* Load DHT identity and initialize nodus singleton */
    if (messenger_load_dht_identity(fingerprint) != 0) {
        QGP_LOG_WARN(LOG_TAG, "Failed to load DHT identity (DHT unavailable)");
    }

    /* Load KEM keys for GEK encryption (H3 security fix) */
    {
        char kem_path[512];
        snprintf(kem_path, sizeof(kem_path), "%s/keys/identity.kem", engine->data_dir);

        qgp_key_t *kem_key = NULL;
        int load_rc;
        if (engine->keys_encrypted && engine->session_password) {
            load_rc = qgp_key_load_encrypted(kem_path, engine->session_password, &kem_key);
        } else {
            load_rc = qgp_key_load(kem_path, &kem_key);
        }

        if (load_rc == 0 && kem_key && kem_key->public_key && kem_key->private_key) {
            if (gek_set_kem_keys(kem_key->public_key, kem_key->private_key) == 0) {
                QGP_LOG_INFO(LOG_TAG, "GEK KEM keys set successfully");
            } else {
                QGP_LOG_WARN(LOG_TAG, "Warning: Failed to set GEK KEM keys");
            }
            qgp_key_free(kem_key);
        } else {
            QGP_LOG_WARN(LOG_TAG, "Warning: Failed to load KEM keys for GEK encryption");
            if (kem_key) qgp_key_free(kem_key);
        }
    }

    /* KEM Faz 1 (R1/R3): identity.mlkem is loaded the same way right
     * beside identity.kem — absent file -> NULL, never an error. If it is
     * absent, run the one-time migration (idempotent: on every later start
     * the file exists and this becomes a no-op).
     *
     * D15 (M1 delta 1, verifier LOW — log noise): a pre-migration or K2
     * identity has no identity.mlkem file at all, so qgp_key_load(_encrypted)
     * below used to be CALLED anyway and print "Cannot open file" as an
     * ERROR on every single start — check qgp_platform_file_exists() first
     * and skip straight to the migration decision when it is absent; no
     * loader call, no ERROR log, for a state that is not an error. */
    {
        char mlkem_path[512];
        snprintf(mlkem_path, sizeof(mlkem_path), "%s/keys/identity.mlkem", engine->data_dir);

        if (!qgp_platform_file_exists(mlkem_path)) {
            dna_kem_f1_migrate_to_mlkem(engine);
        } else {
            qgp_key_t *mlkem_key = NULL;
            int mlkem_load_rc;
            if (engine->keys_encrypted && engine->session_password) {
                mlkem_load_rc = qgp_key_load_encrypted(mlkem_path, engine->session_password, &mlkem_key);
            } else {
                mlkem_load_rc = qgp_key_load(mlkem_path, &mlkem_key);
            }

            if (mlkem_load_rc == 0 && mlkem_key && mlkem_key->public_key && mlkem_key->private_key) {
                if (gek_set_mlkem_keys(mlkem_key->public_key, mlkem_key->private_key) == 0) {
                    QGP_LOG_INFO(LOG_TAG, "GEK ML-KEM keys set successfully");
                } else {
                    QGP_LOG_WARN(LOG_TAG, "Warning: Failed to set GEK ML-KEM keys");
                }
                qgp_key_free(mlkem_key);
            } else {
                if (mlkem_key) qgp_key_free(mlkem_key);
                dna_kem_f1_migrate_to_mlkem(engine);
            }
        }
    }

    /* TEE key wrapping migration (Android only, noop on desktop).
     * Runs AFTER keys are successfully loaded — migrates from legacy
     * password-encrypted format to DNAT (TEE-wrapped) format.
     * On desktop this returns PLATFORM_KEYSTORE_UNAVAILABLE (no-op). */
    {
        char kem_mig_path[512], dsa_mig_path[512];
        snprintf(kem_mig_path, sizeof(kem_mig_path), "%s/keys/identity.kem", engine->data_dir);
        snprintf(dsa_mig_path, sizeof(dsa_mig_path), "%s/keys/identity.dsa", engine->data_dir);

        int rc_kem = platform_keystore_migrate_file(kem_mig_path, engine->data_dir);
        int rc_dsa = platform_keystore_migrate_file(dsa_mig_path, engine->data_dir);

        if (rc_kem == PLATFORM_KEYSTORE_OK)
            QGP_LOG_INFO(LOG_TAG, "identity.kem migrated to TEE-wrapped format");
        if (rc_dsa == PLATFORM_KEYSTORE_OK)
            QGP_LOG_INFO(LOG_TAG, "identity.dsa migrated to TEE-wrapped format");
    }

    /* Initialize contacts database BEFORE P2P/offline message check
     * This is required because offline message check queries contacts' outboxes */
    if (contacts_db_init(fingerprint, engine->db_encryption_key) != 0) {
        QGP_LOG_INFO(LOG_TAG, "Warning: Failed to initialize contacts database\n");
        /* Non-fatal - continue, contacts will be initialized on first access */
    }

    /* Initialize group invitations database BEFORE P2P message processing
     * Required for storing incoming group invitations from P2P messages */
    if (group_invitations_init(fingerprint, engine->db_encryption_key) != 0) {
        QGP_LOG_INFO(LOG_TAG, "Warning: Failed to initialize group invitations database\n");
        /* Non-fatal - continue, invitations will be initialized on first access */
    }

    /* Initialize channel subscriptions database */
    if (channel_subscriptions_db_init(engine->db_encryption_key) != 0) {
        QGP_LOG_INFO(LOG_TAG, "Warning: Failed to initialize channel subscriptions database");
    }

    /* Profile cache is now global - initialized in dna_engine_create() */

    /* Check if minimal mode (background service) - skip heavy initialization */
    if (minimal) {
        QGP_LOG_INFO(LOG_TAG, "Minimal mode: skipping transport, presence, wallet init");
    }

    /* v0.6.54+: Contacts and GEKs are now synced in background after DHT stabilizes
     * (in dna_engine_stabilization_retry_thread). This makes identity load non-blocking.
     * Local SQLite cache is shown immediately, DHT sync happens in background. */

    /* Initialize P2P transport for DHT and messaging
     * - Full mode: includes presence registration + heartbeat
     * - Minimal mode: transport only for polling (no presence) */
    if (messenger_transport_init(engine->messenger, minimal) != 0) {
        QGP_LOG_INFO(LOG_TAG, "Warning: Failed to initialize P2P transport");
        /* Non-fatal - continue without P2P, DHT operations will still work via singleton */
    } else if (!minimal) {
        /* Full mode only: Start presence heartbeat thread (announces every 4 minutes) */
        if (dna_start_presence_heartbeat(engine) != 0) {
            QGP_LOG_WARN(LOG_TAG, "Warning: Failed to start presence heartbeat");
        }
    }

    /* Mark identity as loaded and set state to ACTIVE
     * BEFORE starting listeners (they check this flag) */
    engine->identity_loaded = true;
    engine->state = DNA_ENGINE_STATE_ACTIVE;
    QGP_LOG_WARN(LOG_TAG, "[LISTEN] Identity loaded, state=ACTIVE");

    /* Warm the local name_cache from profile_cache (SQLite-backed, fast,
     * no DHT) so that dna_engine_get_registered_name — and by extension
     * the Flutter userProfileProvider → Settings screen — resolves the
     * real registered name immediately instead of flashing "Anonymous"
     * while the background stabilization thread spends 10+ seconds
     * doing DHT probes + republish. profile_cache_get only touches local
     * storage; it does not block on the network. */
    {
        dna_unified_identity_t *local_id = NULL;
        uint64_t cached_at = 0;
        if (profile_cache_get(engine->fingerprint, &local_id, &cached_at) == 0
            && local_id != NULL
            && local_id->registered_name[0] != '\0') {
            keyserver_cache_put_name(engine->fingerprint, local_id->registered_name, 0);
            QGP_LOG_INFO(LOG_TAG,
                         "Warmed name_cache from profile_cache on load: %s",
                         local_id->registered_name);
        }
        if (local_id) dna_identity_free(local_id);
    }

    /* v0.9.142+: Start wall poll timer (replaces per-contact wall listeners) */
    if (!minimal) {
        dna_engine_start_wall_poll(engine);
    }

    /* v0.6.88+: All DHT operations moved to background stabilization thread
     * for instant startup. Identity load now only does local operations.
     * Listeners, subscriptions, and wallets are set up after DHT stabilizes. */
    if (engine->messenger && !minimal) {
        QGP_LOG_INFO(LOG_TAG, "[LISTEN] Full mode: spawning background thread for DHT operations");

        /* Spawn post-stabilization thread for ALL DHT operations.
         * v0.6.88: Moved contact listeners, group subscriptions, pending
         * message retry, and wallet creation to background thread.
         * DHT callback's listener thread only spawns if identity_loaded was true
         * when callback fired. In the common case (DHT connects before identity
         * loads), we need this dedicated thread to retry after routing table fills.
         * v0.6.0+: Track thread for clean shutdown (no detach) */
        QGP_LOG_WARN(LOG_TAG, "[RETRY] About to spawn stabilization thread (engine=%p, messenger=%p)",
                     (void*)engine, (void*)engine->messenger);
        pthread_mutex_lock(&engine->background_threads_mutex);
        if (engine->stabilization_retry_running) {
            /* Previous thread still running - skip */
            pthread_mutex_unlock(&engine->background_threads_mutex);
            QGP_LOG_WARN(LOG_TAG, "[RETRY] Stabilization thread already running, skipping");
        } else {
            engine->stabilization_retry_running = true;
            pthread_mutex_unlock(&engine->background_threads_mutex);
            int spawn_rc = pthread_create(&engine->stabilization_retry_thread, NULL,
                                          dna_engine_stabilization_retry_thread, engine);
            QGP_LOG_WARN(LOG_TAG, "[RETRY] pthread_create returned %d", spawn_rc);
            if (spawn_rc == 0) {
                QGP_LOG_WARN(LOG_TAG, "[RETRY] Stabilization thread spawned successfully");
            } else {
                pthread_mutex_lock(&engine->background_threads_mutex);
                engine->stabilization_retry_running = false;
                pthread_cond_broadcast(&engine->background_thread_exit_cond);  /* v0.6.113: Signal waiters */
                pthread_mutex_unlock(&engine->background_threads_mutex);
                QGP_LOG_ERROR(LOG_TAG, "[RETRY] FAILED to spawn stabilization thread: rc=%d", spawn_rc);
            }
        }
    }

    /* v0.6.88: Wallet creation moved to stabilization thread for instant startup */

    /* NOTE: Removed blocking DHT profile verification (v0.3.141)
     *
     * Previously, this code did a blocking 30-second DHT lookup of OUR OWN
     * profile to verify it exists and has wallet addresses. This caused the
     * app to hang for 30 seconds on startup if the profile wasn't in DHT.
     *
     * Profile is now published on:
     * - Account creation (keygen)
     * - Name registration
     * - Profile edit
     *
     * If the profile is missing from DHT, user can re-register name or
     * edit profile to republish. No need for blocking verification on startup.
     */
    return error;
}

void dna_handle_load_identity(dna_engine_t *engine, dna_task_t *task) {
    int error = dna_load_identity_internal(
        engine,
        task->params.load_identity.fingerprint,
        task->params.load_identity.password,
        task->params.load_identity.minimal
    );

    /* Dispatch identity loaded event on success */
    if (error == DNA_OK) {
        dna_event_t event = {0};
        event.type = DNA_EVENT_IDENTITY_LOADED;
        strncpy(event.data.identity_loaded.fingerprint, engine->fingerprint, 128);
        dna_dispatch_event(engine, &event);
    }

    task->callback.completion(task->request_id, error, task->user_data);
}

void dna_handle_register_name(dna_engine_t *engine, dna_task_t *task) {
    int error = DNA_OK;

    if (!engine->identity_loaded || !engine->messenger) {
        error = DNA_ENGINE_ERROR_NO_IDENTITY;
        goto done;
    }

    /* Wait for DHT to be ready (up to 15s) — registration is one-time, blocking OK */
    if (!nodus_messenger_wait_for_ready(15000)) {
        QGP_LOG_ERROR(LOG_TAG, "DHT not ready after 15s — cannot register name\n");
        error = DNA_ENGINE_ERROR_NETWORK;
        goto done;
    }

    int rc = messenger_register_name(
        engine->messenger,
        engine->fingerprint,
        task->params.register_name.name
    );

    if (rc != 0) {
        error = DNA_ENGINE_ERROR_NETWORK;
    } else {
        /* Cache the registered name to SQLite for identity selector */
        keyserver_cache_put_name(engine->fingerprint, task->params.register_name.name, 0);
        QGP_LOG_INFO(LOG_TAG, "Name registered and cached: %.16s... -> %s\n",
               engine->fingerprint, task->params.register_name.name);
    }

done:
    task->callback.completion(task->request_id, error, task->user_data);
}

void dna_handle_get_display_name(dna_engine_t *engine, dna_task_t *task) {
    (void)engine;
    char display_name_buf[256] = {0};
    int error = DNA_OK;
    char *display_name = NULL;
    const char *fingerprint = task->params.get_display_name.fingerprint;

    /* Use profile_manager (cache first, then DHT) */
    dna_unified_identity_t *identity = NULL;
    int rc = profile_manager_get_profile(fingerprint, &identity);

    if (rc == 0 && identity) {
        if (identity->registered_name[0] != '\0') {
            strncpy(display_name_buf, identity->registered_name, sizeof(display_name_buf) - 1);
        } else {
            /* No registered name - use shortened fingerprint */
            snprintf(display_name_buf, sizeof(display_name_buf), "%.16s...", fingerprint);
        }
        dna_identity_free(identity);
    } else {
        /* Profile not found - use shortened fingerprint */
        snprintf(display_name_buf, sizeof(display_name_buf), "%.16s...", fingerprint);
    }

    /* Allocate on heap for thread-safe callback - caller frees via dna_free_string */
    display_name = strdup(display_name_buf);
    task->callback.display_name(task->request_id, error, display_name, task->user_data);
}

void dna_handle_get_avatar(dna_engine_t *engine, dna_task_t *task) {
    (void)engine;
    int error = DNA_OK;
    char *avatar = NULL;
    const char *fingerprint = task->params.get_avatar.fingerprint;

    /* Use profile_manager (cache first, then DHT) */
    dna_unified_identity_t *identity = NULL;
    int rc = profile_manager_get_profile(fingerprint, &identity);

    if (rc == 0 && identity) {
        if (identity->avatar_base64[0] != '\0') {
            avatar = strdup(identity->avatar_base64);
        }
        dna_identity_free(identity);
    }

    /* avatar may be NULL if no avatar set - that's OK */
    task->callback.display_name(task->request_id, error, avatar, task->user_data);
}

void dna_handle_lookup_name(dna_engine_t *engine, dna_task_t *task) {
    (void)engine;  /* Not needed for DHT lookup */
    char fingerprint_buf[129] = {0};
    int error = DNA_OK;
    char *fingerprint = NULL;

    char *fp_out = NULL;
    int rc = dna_lookup_by_name(task->params.lookup_name.name, &fp_out);

    if (rc == 0 && fp_out) {
        /* Name is taken - return the fingerprint of who owns it */
        strncpy(fingerprint_buf, fp_out, sizeof(fingerprint_buf) - 1);
        free(fp_out);
    } else if (rc == -2) {
        /* Name not found = available, return empty string */
        fingerprint_buf[0] = '\0';
    } else {
        /* Other error */
        error = DNA_ENGINE_ERROR_NETWORK;
    }

    /* Allocate on heap for thread-safe callback - caller frees via dna_free_string */
    fingerprint = strdup(fingerprint_buf);
    task->callback.display_name(task->request_id, error, fingerprint, task->user_data);
}

void dna_handle_get_profile(dna_engine_t *engine, dna_task_t *task) {
    int error = DNA_OK;
    dna_profile_t *profile = NULL;

    QGP_LOG_DEBUG(LOG_TAG, "[AVATAR_DEBUG] dna_handle_get_profile called\n");

    if (!engine->identity_loaded || !engine->messenger) {
        QGP_LOG_DEBUG(LOG_TAG, "[AVATAR_DEBUG] get_profile: no identity loaded\n");
        error = DNA_ENGINE_ERROR_NO_IDENTITY;
        goto done;
    }

    /* Get own identity (cache first, then DHT via profile_manager) */
    dna_unified_identity_t *identity = NULL;
    int rc = profile_manager_get_profile(engine->fingerprint, &identity);

    if (rc != 0 || !identity) {
        if (rc == -2) {
            /* No profile yet - create empty profile, will auto-populate wallets below */
            profile = (dna_profile_t*)calloc(1, sizeof(dna_profile_t));
            if (!profile) {
                error = DNA_ERROR_INTERNAL;
                goto done;
            }
            goto populate_wallets;
        } else {
            error = DNA_ENGINE_ERROR_NETWORK;
            goto done;
        }
    }

    /* Copy identity data to profile struct */
    profile = (dna_profile_t*)calloc(1, sizeof(dna_profile_t));
    if (!profile) {
        error = DNA_ERROR_INTERNAL;
        dna_identity_free(identity);
        goto done;
    }

    /* Wallets - copy from DHT identity */
    strncpy(profile->backbone, identity->wallets.backbone, sizeof(profile->backbone) - 1);
    strncpy(profile->eth, identity->wallets.eth, sizeof(profile->eth) - 1);
    strncpy(profile->sol, identity->wallets.sol, sizeof(profile->sol) - 1);
    strncpy(profile->trx, identity->wallets.trx, sizeof(profile->trx) - 1);
    strncpy(profile->bsc, identity->wallets.bsc, sizeof(profile->bsc) - 1);

    /* Socials */
    strncpy(profile->telegram, identity->socials.telegram, sizeof(profile->telegram) - 1);
    strncpy(profile->twitter, identity->socials.x, sizeof(profile->twitter) - 1);
    strncpy(profile->github, identity->socials.github, sizeof(profile->github) - 1);

    /* Bio and avatar */
    strncpy(profile->bio, identity->bio, sizeof(profile->bio) - 1);
    strncpy(profile->avatar_base64, identity->avatar_base64, sizeof(profile->avatar_base64) - 1);

    /* NOTE: display_name field removed in v0.6.24 - use registered_name only */

    /* Location and website */
    strncpy(profile->location, identity->location, sizeof(profile->location) - 1);
    strncpy(profile->website, identity->website, sizeof(profile->website) - 1);

    /* DEBUG: Log avatar data after copy to profile (WARN level to ensure visibility) */
    {
        size_t src_len = identity->avatar_base64[0] ? strlen(identity->avatar_base64) : 0;
        size_t dst_len = profile->avatar_base64[0] ? strlen(profile->avatar_base64) : 0;
        (void)src_len; (void)dst_len;  // Used only in debug builds
        QGP_LOG_DEBUG(LOG_TAG, "[AVATAR_DEBUG] get_profile: src_len=%zu, dst_len=%zu (first 20: %.20s)\n",
                     src_len, dst_len, dst_len > 0 ? profile->avatar_base64 : "(empty)");
    }

    dna_identity_free(identity);

populate_wallets:
    /* Auto-populate empty wallet fields from seed-derived addresses */
    {
        bool wallets_changed = false;
        blockchain_wallet_list_t *bc_wallets = NULL;

        derive_lock();

        if (engine->wallets_loaded && engine->blockchain_wallets) {
            /* Use cached wallets (already derived by list_wallets or previous getProfile) */
            bc_wallets = engine->blockchain_wallets;
        } else {
            /* Derive and cache */
            char mnemonic[512] = {0};
            if (dna_engine_get_mnemonic(engine, mnemonic, sizeof(mnemonic)) == DNA_OK) {
                uint8_t master_seed[64];
                if (bip39_mnemonic_to_seed(mnemonic, "", master_seed) == 0) {
                    blockchain_derive_wallets_from_seed(master_seed, mnemonic,
                        engine->fingerprint, &bc_wallets);
                    qgp_secure_memzero(master_seed, sizeof(master_seed));
                }
                qgp_secure_memzero(mnemonic, sizeof(mnemonic));
            }
            if (bc_wallets) {
                engine->blockchain_wallets = bc_wallets;
                engine->wallets_loaded = true;
            }
        }

        derive_unlock();

        /* Populate profile wallet fields from derived/cached wallets */
        if (bc_wallets) {
            for (size_t i = 0; i < bc_wallets->count; i++) {
                blockchain_wallet_info_t *w = &bc_wallets->wallets[i];
                switch (w->type) {
                    case BLOCKCHAIN_CELLFRAME:
                        if (profile->backbone[0] == '\0' && w->address[0]) {
                            strncpy(profile->backbone, w->address, sizeof(profile->backbone) - 1);
                            wallets_changed = true;
                        }
                        break;
                    case BLOCKCHAIN_ETHEREUM:
                        if (profile->eth[0] == '\0' && w->address[0]) {
                            strncpy(profile->eth, w->address, sizeof(profile->eth) - 1);
                            wallets_changed = true;
                        }
                        break;
                    case BLOCKCHAIN_SOLANA:
                        if (profile->sol[0] == '\0' && w->address[0]) {
                            strncpy(profile->sol, w->address, sizeof(profile->sol) - 1);
                            wallets_changed = true;
                        }
                        break;
                    case BLOCKCHAIN_TRON:
                        if (profile->trx[0] == '\0' && w->address[0]) {
                            strncpy(profile->trx, w->address, sizeof(profile->trx) - 1);
                            wallets_changed = true;
                        }
                        break;
                    case BLOCKCHAIN_BSC:
                        if (profile->bsc[0] == '\0' && w->address[0]) {
                            strncpy(profile->bsc, w->address, sizeof(profile->bsc) - 1);
                            wallets_changed = true;
                        }
                        break;
                    default:
                        break;
                }
            }
            /* DO NOT free bc_wallets — owned by engine */
        }

        /* Auto-publish profile if wallets were populated */
        if (wallets_changed) {
            QGP_LOG_WARN(LOG_TAG, "[PROFILE_PUBLISH] get_profile: wallets changed, auto-publishing");

            /* Load keys for signing */
            qgp_key_t *sign_key = dna_load_private_key(engine);
            if (sign_key) {
                qgp_key_t *enc_key = dna_load_encryption_key(engine);
                if (enc_key) {
                    /* D6 (M1 delta 1b-2): NULL when unmigrated (fine). */
                    qgp_key_t *mlkem_key = dna_load_mlkem_key(engine);
                    /* Update profile in DHT - profile is already a dna_profile_t* */
                    int update_rc = dna_update_profile(engine->fingerprint, profile,
                                                       sign_key->private_key, sign_key->public_key,
                                                       enc_key->public_key,
                                                       mlkem_key ? mlkem_key->public_key : NULL);
                    if (update_rc == 0) {
                        QGP_LOG_INFO(LOG_TAG, "Profile auto-published with wallet addresses");
                    } else {
                        QGP_LOG_WARN(LOG_TAG, "Failed to auto-publish profile: %d", update_rc);
                    }
                    if (mlkem_key) qgp_key_free(mlkem_key);
                    qgp_key_free(enc_key);
                }
                qgp_key_free(sign_key);
            }
        }
    }

done:
    /* DEBUG: Log before callback */
    if (profile) {
        size_t avatar_len = profile->avatar_base64[0] ? strlen(profile->avatar_base64) : 0;
        (void)avatar_len;  // Used only in debug builds
        QGP_LOG_DEBUG(LOG_TAG, "[AVATAR_DEBUG] get_profile CALLBACK: error=%d, avatar_len=%zu\n", error, avatar_len);
    } else {
        QGP_LOG_DEBUG(LOG_TAG, "[AVATAR_DEBUG] get_profile CALLBACK: error=%d, profile=NULL\n", error);
    }
    task->callback.profile(task->request_id, error, profile, task->user_data);
}

/**
 * Auto-republish own profile when signature verification fails
 * This happens when profile format changes (e.g., displayName removal in v0.6.24)
 * The old profile in DHT has a signature over different JSON, so we need to re-sign.
 */
void dna_auto_republish_own_profile(dna_engine_t *engine) {
    if (!engine || !engine->identity_loaded) return;

    /* Verify current DHT profile signature before republishing.
     * Only republish if signature is invalid (-3) or profile not found (-2).
     * This avoids unnecessary Dilithium5 sign + DHT PUT on every startup. */
    QGP_LOG_INFO(LOG_TAG, "[AUTO-REPUBLISH] Checking own profile signature in DHT...");

    dna_unified_identity_t *dht_identity = NULL;
    int verify_rc = dna_load_identity(engine->fingerprint, &dht_identity);

    if (verify_rc == 0 && dht_identity) {
        /* D6 (M1 delta 1b-2, HIGH — the fix three independent reviewers
         * converged on for the migration republish that could never
         * succeed where it used to be attempted, D4): the record verifies
         * and is otherwise fine — but if THIS device has migrated
         * (dna_load_mlkem_key succeeds) and the DHT record does not yet
         * carry mlkem_pubkey, attach it now via the existing version-bump
         * re-sign (dht_keyserver_update), same DSA/Kyber pubkeys (no
         * rotation, fingerprint unchanged), signed with our own privkey.
         * This function runs from the post-stabilization callback
         * (dna_engine.c:362, dna_auto_republish_own_profile), i.e. AFTER
         * the DHT is actually connected — unlike dna_kem_f1_migrate_to_
         * mlkem's old synchronous attempt (D4), which ran microseconds
         * after messenger_load_dht_identity had only SPAWNED, never
         * awaited, the nodus connect thread and so always saw "not
         * connected" misreported as -2 "not found" (D5). */
        if (!dht_identity->has_mlkem_pubkey) {
            qgp_key_t *mlkem_key = dna_load_mlkem_key(engine);
            if (mlkem_key) {
                qgp_key_t *sign_key = dna_load_private_key(engine);
                if (sign_key) {
                    int attach_rc = dht_keyserver_update(engine->fingerprint,
                        sign_key->public_key, dht_identity->kyber_pubkey,
                        sign_key->private_key, mlkem_key->public_key);
                    if (attach_rc == 0) {
                        QGP_LOG_INFO(LOG_TAG, "[AUTO-REPUBLISH] Attached mlkem_pubkey to existing valid record");
                    } else {
                        QGP_LOG_WARN(LOG_TAG, "[AUTO-REPUBLISH] Failed to attach mlkem_pubkey (rc=%d)", attach_rc);
                    }
                    qgp_key_free(sign_key);
                }
                qgp_key_free(mlkem_key);
            }
        }
        /* Profile exists in DHT with valid signature — no full republish needed */
        QGP_LOG_INFO(LOG_TAG, "[AUTO-REPUBLISH] Profile signature valid (version=%u), skipping full republish",
                     dht_identity->version);
        dna_identity_free(dht_identity);
        return;
    }
    if (dht_identity) {
        dna_identity_free(dht_identity);
        dht_identity = NULL;
    }

    if (verify_rc == -3) {
        QGP_LOG_WARN(LOG_TAG, "[AUTO-REPUBLISH] Own profile signature invalid, republishing...");
    } else if (verify_rc == -2) {
        QGP_LOG_WARN(LOG_TAG, "[AUTO-REPUBLISH] Own profile not found in DHT, republishing...");
    } else {
        QGP_LOG_WARN(LOG_TAG, "[AUTO-REPUBLISH] DHT check failed (rc=%d), republishing as precaution...", verify_rc);
    }

    /* Load profile from local cache */
    dna_unified_identity_t *cached = NULL;
    uint64_t cached_at = 0;
    int cache_rc = profile_cache_get(engine->fingerprint, &cached, &cached_at);

    if (cache_rc != 0 || !cached) {
        /* No cached profile - create minimal one */
        QGP_LOG_WARN(LOG_TAG, "[AUTO-REPUBLISH] No cached profile, creating minimal");
        cached = (dna_unified_identity_t*)calloc(1, sizeof(dna_unified_identity_t));
        if (!cached) return;
        strncpy(cached->fingerprint, engine->fingerprint, sizeof(cached->fingerprint) - 1);
    }

    /* Build dna_profile_t from cached identity */
    dna_profile_t profile = {0};
    strncpy(profile.backbone, cached->wallets.backbone, sizeof(profile.backbone) - 1);
    strncpy(profile.alvin, cached->wallets.alvin, sizeof(profile.alvin) - 1);
    strncpy(profile.eth, cached->wallets.eth, sizeof(profile.eth) - 1);
    strncpy(profile.sol, cached->wallets.sol, sizeof(profile.sol) - 1);
    strncpy(profile.trx, cached->wallets.trx, sizeof(profile.trx) - 1);
    strncpy(profile.bsc, cached->wallets.bsc, sizeof(profile.bsc) - 1);
    strncpy(profile.telegram, cached->socials.telegram, sizeof(profile.telegram) - 1);
    strncpy(profile.twitter, cached->socials.x, sizeof(profile.twitter) - 1);
    strncpy(profile.github, cached->socials.github, sizeof(profile.github) - 1);
    strncpy(profile.facebook, cached->socials.facebook, sizeof(profile.facebook) - 1);
    strncpy(profile.instagram, cached->socials.instagram, sizeof(profile.instagram) - 1);
    strncpy(profile.linkedin, cached->socials.linkedin, sizeof(profile.linkedin) - 1);
    strncpy(profile.google, cached->socials.google, sizeof(profile.google) - 1);
    strncpy(profile.bio, cached->bio, sizeof(profile.bio) - 1);
    strncpy(profile.location, cached->location, sizeof(profile.location) - 1);
    strncpy(profile.website, cached->website, sizeof(profile.website) - 1);
    strncpy(profile.avatar_base64, cached->avatar_base64, sizeof(profile.avatar_base64) - 1);

    /* If local cache has no avatar, try to preserve from DHT (prevents avatar loss
     * when local cache was rebuilt but DHT still has the avatar) */
    if (profile.avatar_base64[0] == '\0') {
        dna_unified_identity_t *dht_id = NULL;
        int dht_rc = dna_load_identity(engine->fingerprint, &dht_id);
        if (dht_rc == 0 && dht_id && dht_id->avatar_base64[0] != '\0') {
            strncpy(profile.avatar_base64, dht_id->avatar_base64,
                    sizeof(profile.avatar_base64) - 1);
            QGP_LOG_INFO(LOG_TAG, "[AUTO-REPUBLISH] Preserved avatar from DHT (%zu bytes)",
                         strlen(profile.avatar_base64));
        }
        if (dht_id) dna_identity_free(dht_id);
    }

    dna_identity_free(cached);

    /* Load keys for signing */
    qgp_key_t *sign_key = dna_load_private_key(engine);
    if (!sign_key) {
        QGP_LOG_ERROR(LOG_TAG, "[AUTO-REPUBLISH] Failed to load signing key");
        return;
    }

    qgp_key_t *enc_key = dna_load_encryption_key(engine);
    if (!enc_key) {
        QGP_LOG_ERROR(LOG_TAG, "[AUTO-REPUBLISH] Failed to load encryption key");
        qgp_key_free(sign_key);
        return;
    }

    /* D6 (M1 delta 1b-2): NULL when unmigrated (fine) — this full
     * republish path also carries mlkem_pubkey, same as the attach-only
     * branch above. */
    qgp_key_t *mlkem_key = dna_load_mlkem_key(engine);

    /* Republish with fresh signature */
    int rc = dna_update_profile(engine->fingerprint, &profile,
                                sign_key->private_key, sign_key->public_key,
                                enc_key->public_key,
                                mlkem_key ? mlkem_key->public_key : NULL);

    qgp_key_free(sign_key);
    qgp_key_free(enc_key);
    if (mlkem_key) qgp_key_free(mlkem_key);

    if (rc == 0) {
        QGP_LOG_INFO(LOG_TAG, "[AUTO-REPUBLISH] Profile republished successfully");
    } else {
        QGP_LOG_ERROR(LOG_TAG, "[AUTO-REPUBLISH] Failed to republish: %d", rc);
    }
}

void dna_handle_lookup_profile(dna_engine_t *engine, dna_task_t *task) {
    int error = DNA_OK;
    dna_profile_t *profile = NULL;

    /* lookupProfile can lookup ANY profile by fingerprint without requiring
     * local identity to be loaded. Needed for restore flow. */
    if (!nodus_ops_is_ready()) {
        error = DNA_ENGINE_ERROR_NETWORK;
        goto done;
    }

    const char *fingerprint = task->params.lookup_profile.fingerprint;
    if (!fingerprint || strlen(fingerprint) != 128) {
        error = DNA_ENGINE_ERROR_INVALID_PARAM;
        goto done;
    }

    /* Get identity (cache first, then DHT via profile_manager) */
    dna_unified_identity_t *identity = NULL;
    int rc = profile_manager_get_profile(fingerprint, &identity);

    if (rc != 0 || !identity) {
        if (rc == -2) {
            /* Profile not found */
            error = DNA_ENGINE_ERROR_NOT_FOUND;
        } else if (rc == -3) {
            /* Signature verification failed - corrupted or stale DHT data */
            /* Check if this is our own profile - if so, auto-republish */
            if (engine->identity_loaded && engine->fingerprint[0] &&
                strcmp(fingerprint, engine->fingerprint) == 0) {
                QGP_LOG_WARN(LOG_TAG, "Own profile signature invalid - triggering auto-republish");
                dna_auto_republish_own_profile(engine);
                /* Return network error to trigger retry on next lookup */
                error = DNA_ENGINE_ERROR_NETWORK;
            } else {
                /* Not our profile — signature invalid, return error.
                 * Don't auto-remove: could be non-contact lookup from timeline. */
                QGP_LOG_WARN(LOG_TAG, "Invalid signature for %.16s... profile", fingerprint);
                error = DNA_ENGINE_ERROR_INVALID_SIGNATURE;
            }
        } else {
            error = DNA_ENGINE_ERROR_NETWORK;
        }
        goto done;
    }

    /* Copy identity data to profile struct */
    profile = (dna_profile_t*)calloc(1, sizeof(dna_profile_t));
    if (!profile) {
        error = DNA_ERROR_INTERNAL;
        dna_identity_free(identity);
        goto done;
    }

    /* Wallets */
    strncpy(profile->backbone, identity->wallets.backbone, sizeof(profile->backbone) - 1);

    /* NOTE: Do NOT derive backbone address from Dilithium pubkey as fallback.
     * The real wallet address is derived from BIP39 mnemonic (master_seed path),
     * which produces a DIFFERENT address than Dilithium pubkey derivation.
     * Sending tokens to a pubkey-derived address loses funds permanently.
     * If backbone is empty, leave it empty — UI must show "no wallet address" error. */

    strncpy(profile->eth, identity->wallets.eth, sizeof(profile->eth) - 1);
    strncpy(profile->sol, identity->wallets.sol, sizeof(profile->sol) - 1);
    strncpy(profile->trx, identity->wallets.trx, sizeof(profile->trx) - 1);
    strncpy(profile->bsc, identity->wallets.bsc, sizeof(profile->bsc) - 1);

    /* Socials */
    strncpy(profile->telegram, identity->socials.telegram, sizeof(profile->telegram) - 1);
    strncpy(profile->twitter, identity->socials.x, sizeof(profile->twitter) - 1);
    strncpy(profile->github, identity->socials.github, sizeof(profile->github) - 1);

    /* Bio and avatar */
    strncpy(profile->bio, identity->bio, sizeof(profile->bio) - 1);
    strncpy(profile->avatar_base64, identity->avatar_base64, sizeof(profile->avatar_base64) - 1);

    /* DEBUG: Log avatar data after copy to profile (WARN level to ensure visibility) */
    {
        size_t src_len = identity->avatar_base64[0] ? strlen(identity->avatar_base64) : 0;
        size_t dst_len = profile->avatar_base64[0] ? strlen(profile->avatar_base64) : 0;
        (void)src_len; (void)dst_len;  // Used only in debug builds
        QGP_LOG_DEBUG(LOG_TAG, "[AVATAR_DEBUG] lookup_profile: src_len=%zu, dst_len=%zu (first 20: %.20s)\n",
                     src_len, dst_len, dst_len > 0 ? profile->avatar_base64 : "(empty)");
    }

    /* NOTE: display_name field removed in v0.6.24 - use registered_name only */

    dna_identity_free(identity);

done:
    task->callback.profile(task->request_id, error, profile, task->user_data);
}

void dna_handle_refresh_contact_profile(dna_engine_t *engine, dna_task_t *task) {
    int error = DNA_OK;
    dna_profile_t *profile = NULL;

    if (!engine->identity_loaded || !engine->messenger) {
        error = DNA_ENGINE_ERROR_NO_IDENTITY;
        goto done;
    }

    if (!nodus_ops_is_ready()) {
        error = DNA_ENGINE_ERROR_NETWORK;
        goto done;
    }

    const char *fingerprint = task->params.lookup_profile.fingerprint;
    if (!fingerprint || strlen(fingerprint) != 128) {
        error = DNA_ENGINE_ERROR_INVALID_PARAM;
        goto done;
    }

    QGP_LOG_INFO(LOG_TAG, "Force refresh contact profile: %.16s...\n", fingerprint);

    /* Force refresh from DHT (bypass cache) */
    dna_unified_identity_t *identity = NULL;
    int rc = profile_manager_refresh_profile(fingerprint, &identity);

    if (rc != 0 || !identity) {
        if (rc == -2) {
            error = DNA_ENGINE_ERROR_NOT_FOUND;
        } else if (rc == -3) {
            /* Signature verification failed - check if it's our own profile */
            if (engine->fingerprint[0] && strcmp(fingerprint, engine->fingerprint) == 0) {
                QGP_LOG_WARN(LOG_TAG, "Own profile signature invalid - triggering auto-republish");
                dna_auto_republish_own_profile(engine);
                error = DNA_ENGINE_ERROR_NETWORK;
            } else {
                QGP_LOG_WARN(LOG_TAG, "Invalid signature for %.16s... - auto-removing from contacts", fingerprint);
                contacts_db_remove(fingerprint);
                error = DNA_ENGINE_ERROR_INVALID_SIGNATURE;
            }
        } else {
            error = DNA_ENGINE_ERROR_NETWORK;
        }
        goto done;
    }

    /* Copy identity data to profile struct */
    profile = (dna_profile_t*)calloc(1, sizeof(dna_profile_t));
    if (!profile) {
        error = DNA_ERROR_INTERNAL;
        dna_identity_free(identity);
        goto done;
    }

    /* Wallets */
    strncpy(profile->backbone, identity->wallets.backbone, sizeof(profile->backbone) - 1);
    strncpy(profile->eth, identity->wallets.eth, sizeof(profile->eth) - 1);
    strncpy(profile->sol, identity->wallets.sol, sizeof(profile->sol) - 1);
    strncpy(profile->trx, identity->wallets.trx, sizeof(profile->trx) - 1);
    strncpy(profile->bsc, identity->wallets.bsc, sizeof(profile->bsc) - 1);

    /* Socials */
    strncpy(profile->telegram, identity->socials.telegram, sizeof(profile->telegram) - 1);
    strncpy(profile->twitter, identity->socials.x, sizeof(profile->twitter) - 1);
    strncpy(profile->github, identity->socials.github, sizeof(profile->github) - 1);

    /* Bio and avatar */
    strncpy(profile->bio, identity->bio, sizeof(profile->bio) - 1);
    strncpy(profile->avatar_base64, identity->avatar_base64, sizeof(profile->avatar_base64) - 1);

    QGP_LOG_INFO(LOG_TAG, "Refreshed profile avatar: %zu bytes\n",
                 identity->avatar_base64[0] ? strlen(identity->avatar_base64) : 0);

    /* NOTE: display_name field removed in v0.6.24 - use registered_name only */

    dna_identity_free(identity);

done:
    task->callback.profile(task->request_id, error, profile, task->user_data);
}

void dna_handle_update_profile(dna_engine_t *engine, dna_task_t *task) {
    int error = DNA_OK;

    if (!engine->identity_loaded || !engine->messenger) {
        error = DNA_ENGINE_ERROR_NO_IDENTITY;
        goto done;
    }

    /* Load private keys for signing */
    qgp_key_t *sign_key = dna_load_private_key(engine);
    if (!sign_key) {
        error = DNA_ENGINE_ERROR_PERMISSION;
        goto done;
    }

    /* Load encryption key for kyber pubkey */
    qgp_key_t *enc_key = dna_load_encryption_key(engine);
    if (!enc_key) {
        error = DNA_ENGINE_ERROR_PERMISSION;
        qgp_key_free(sign_key);
        goto done;
    }

    /* D6 (M1 delta 1b-2): NULL when unmigrated (fine). */
    qgp_key_t *mlkem_key = dna_load_mlkem_key(engine);

    /* Copy profile from Flutter — we'll overwrite wallet fields with seed-derived addresses.
     * Flutter only controls: bio, avatar, location, website, socials.
     * Wallet addresses are ALWAYS derived from seed to prevent accidental overwrites. */
    dna_profile_t profile_copy = task->params.update_profile.profile;
    dna_profile_t *p = &profile_copy;

    /* Derive wallet addresses from seed (ignore Flutter-provided wallet fields) */
    {
        blockchain_wallet_list_t *bc_wallets = NULL;

        derive_lock();

        if (engine->wallets_loaded && engine->blockchain_wallets) {
            /* Use cached wallets */
            bc_wallets = engine->blockchain_wallets;
        } else {
            char mnemonic[512] = {0};
            if (dna_engine_get_mnemonic(engine, mnemonic, sizeof(mnemonic)) == DNA_OK) {
                uint8_t master_seed[64];
                if (bip39_mnemonic_to_seed(mnemonic, "", master_seed) == 0) {
                    blockchain_derive_wallets_from_seed(master_seed, mnemonic,
                        engine->fingerprint, &bc_wallets);
                    qgp_secure_memzero(master_seed, sizeof(master_seed));
                }
                qgp_secure_memzero(mnemonic, sizeof(mnemonic));
            }
            if (bc_wallets) {
                engine->blockchain_wallets = bc_wallets;
                engine->wallets_loaded = true;
            }
        }

        derive_unlock();

        /* Clear Flutter-provided wallet fields and fill from seed */
        memset(p->backbone, 0, sizeof(p->backbone));
        memset(p->alvin, 0, sizeof(p->alvin));
        memset(p->eth, 0, sizeof(p->eth));
        memset(p->sol, 0, sizeof(p->sol));
        memset(p->trx, 0, sizeof(p->trx));
        memset(p->bsc, 0, sizeof(p->bsc));

        if (bc_wallets) {
            for (size_t i = 0; i < bc_wallets->count; i++) {
                blockchain_wallet_info_t *w = &bc_wallets->wallets[i];
                switch (w->type) {
                    case BLOCKCHAIN_CELLFRAME:
                        if (w->address[0])
                            strncpy(p->backbone, w->address, sizeof(p->backbone) - 1);
                        break;
                    case BLOCKCHAIN_ETHEREUM:
                        if (w->address[0])
                            strncpy(p->eth, w->address, sizeof(p->eth) - 1);
                        break;
                    case BLOCKCHAIN_SOLANA:
                        if (w->address[0])
                            strncpy(p->sol, w->address, sizeof(p->sol) - 1);
                        break;
                    case BLOCKCHAIN_TRON:
                        if (w->address[0])
                            strncpy(p->trx, w->address, sizeof(p->trx) - 1);
                        break;
                    case BLOCKCHAIN_BSC:
                        if (w->address[0])
                            strncpy(p->bsc, w->address, sizeof(p->bsc) - 1);
                        break;
                    default:
                        break;
                }
            }
            /* DO NOT free bc_wallets — owned by engine */
        }

        QGP_LOG_INFO(LOG_TAG, "update_profile: wallets derived from seed (eth=%.10s... sol=%.10s... trx=%.10s... bsc=%.10s...)",
                     p->eth[0] ? p->eth : "(none)",
                     p->sol[0] ? p->sol : "(none)",
                     p->trx[0] ? p->trx : "(none)",
                     p->bsc[0] ? p->bsc : "(none)");
    }

    /* Preserve existing avatar if new profile has none.
     * Prevents accidental avatar loss during profile field updates
     * (e.g., updating bio shouldn't wipe avatar). */
    if (p->avatar_base64[0] == '\0') {
        dna_unified_identity_t *existing = NULL;
        uint64_t existing_at = 0;
        if (profile_cache_get(engine->fingerprint, &existing, &existing_at) == 0
            && existing && existing->avatar_base64[0] != '\0') {
            strncpy(p->avatar_base64, existing->avatar_base64,
                    sizeof(p->avatar_base64) - 1);
            QGP_LOG_INFO(LOG_TAG, "update_profile: preserved existing avatar (%zu bytes)",
                         strlen(p->avatar_base64));
        }
        if (existing) dna_identity_free(existing);
    }

    size_t avatar_len = p->avatar_base64[0] ? strlen(p->avatar_base64) : 0;
    QGP_LOG_INFO(LOG_TAG, "update_profile: avatar=%zu bytes, location='%s', website='%s'\n",
                 avatar_len, p->location, p->website);

    /* Update profile in DHT */
    int rc = dna_update_profile(engine->fingerprint, p,
                                 sign_key->private_key, sign_key->public_key,
                                 enc_key->public_key,
                                 mlkem_key ? mlkem_key->public_key : NULL);

    /* Save public keys before freeing (needed for cache entry creation) */
    uint8_t dilithium_pubkey_copy[2592];
    uint8_t kyber_pubkey_copy[1568];
    memcpy(dilithium_pubkey_copy, sign_key->public_key, sizeof(dilithium_pubkey_copy));
    memcpy(kyber_pubkey_copy, enc_key->public_key, sizeof(kyber_pubkey_copy));

    qgp_key_free(sign_key);
    qgp_key_free(enc_key);
    if (mlkem_key) qgp_key_free(mlkem_key);

    if (rc != 0) {
        error = DNA_ENGINE_ERROR_NETWORK;
    } else {
        /* Update local cache directly (don't fetch from DHT - propagation delay) */
        dna_unified_identity_t *cached = NULL;
        uint64_t cached_at = 0;
        int cache_rc = profile_cache_get(engine->fingerprint, &cached, &cached_at);

        if (cache_rc != 0 || !cached) {
            /* No cached profile - create complete identity with public keys
             * This prevents data loss if DHT load fails on next update */
            cached = (dna_unified_identity_t*)calloc(1, sizeof(dna_unified_identity_t));
            if (cached) {
                strncpy(cached->fingerprint, engine->fingerprint, sizeof(cached->fingerprint) - 1);
                memcpy(cached->dilithium_pubkey, dilithium_pubkey_copy, sizeof(cached->dilithium_pubkey));
                memcpy(cached->kyber_pubkey, kyber_pubkey_copy, sizeof(cached->kyber_pubkey));
                cached->created_at = (uint64_t)time(NULL);
                QGP_LOG_INFO(LOG_TAG, "Created complete cache entry with public keys for %.16s...\n",
                            engine->fingerprint);
            }
        }

        if (cached) {
            /* Update all profile fields in cache */
            strncpy(cached->wallets.backbone, p->backbone, sizeof(cached->wallets.backbone) - 1);
            strncpy(cached->wallets.alvin, p->alvin, sizeof(cached->wallets.alvin) - 1);
            strncpy(cached->wallets.eth, p->eth, sizeof(cached->wallets.eth) - 1);
            strncpy(cached->wallets.sol, p->sol, sizeof(cached->wallets.sol) - 1);
            strncpy(cached->wallets.trx, p->trx, sizeof(cached->wallets.trx) - 1);
            strncpy(cached->wallets.bsc, p->bsc, sizeof(cached->wallets.bsc) - 1);

            strncpy(cached->socials.telegram, p->telegram, sizeof(cached->socials.telegram) - 1);
            strncpy(cached->socials.x, p->twitter, sizeof(cached->socials.x) - 1);
            strncpy(cached->socials.github, p->github, sizeof(cached->socials.github) - 1);
            strncpy(cached->socials.facebook, p->facebook, sizeof(cached->socials.facebook) - 1);
            strncpy(cached->socials.instagram, p->instagram, sizeof(cached->socials.instagram) - 1);
            strncpy(cached->socials.linkedin, p->linkedin, sizeof(cached->socials.linkedin) - 1);
            strncpy(cached->socials.google, p->google, sizeof(cached->socials.google) - 1);

            /* NOTE: display_name field removed in v0.6.24 */
            strncpy(cached->bio, p->bio, sizeof(cached->bio) - 1);
            strncpy(cached->location, p->location, sizeof(cached->location) - 1);
            strncpy(cached->website, p->website, sizeof(cached->website) - 1);
            strncpy(cached->avatar_base64, p->avatar_base64, sizeof(cached->avatar_base64) - 1);
            cached->updated_at = (uint64_t)time(NULL);

            profile_cache_add_or_update(engine->fingerprint, cached);
            QGP_LOG_INFO(LOG_TAG, "Profile cache updated: %.16s... avatar=%zu bytes\n",
                        engine->fingerprint, strlen(cached->avatar_base64));
            dna_identity_free(cached);
        }
    }

done:
    task->callback.completion(task->request_id, error, task->user_data);
}

/* ============================================================================
 * PUBLIC API - Identity Functions
 * ============================================================================ */

/**
 * Validate identity name - only lowercase letters, digits, underscore, hyphen allowed.
 * Not allowed: uppercase letters, spaces, special chars
 */
static int is_valid_identity_name(const char *name) {
    if (!name || !*name) return 0;
    for (const char *p = name; *p; p++) {
        char c = *p;
        if (c >= 'A' && c <= 'Z') return 0;  /* Reject uppercase */
        if (c >= 'a' && c <= 'z') continue;  /* Allow lowercase */
        if (c >= '0' && c <= '9') continue;  /* Allow digits */
        if (c == '_' || c == '-') continue;  /* Allow underscore/hyphen */
        return 0;  /* Reject other chars */
    }
    return 1;
}

const char* dna_engine_get_fingerprint(dna_engine_t *engine) {
    if (!engine || !engine->identity_loaded) {
        return NULL;
    }
    return engine->fingerprint;
}

const char* dna_engine_get_data_dir(dna_engine_t *engine) {
    if (!engine) return NULL;
    return engine->data_dir;
}

/* v0.3.0: dna_engine_list_identities() removed - single-user model
 * Use dna_engine_has_identity() instead */

dna_request_id_t dna_engine_create_identity(
    dna_engine_t *engine,
    const char *name,
    const uint8_t signing_seed[32],
    const uint8_t encryption_seed[32],
    dna_identity_created_cb callback,
    void *user_data
) {
    if (!engine || !name || !signing_seed || !encryption_seed || !callback) {
        return DNA_REQUEST_ID_INVALID;
    }

    /* Enforce lowercase-only identity names */
    if (!is_valid_identity_name(name)) {
        QGP_LOG_ERROR(LOG_TAG, "Identity name must be lowercase (a-z, 0-9, underscore, hyphen only)");
        return DNA_REQUEST_ID_INVALID;
    }

    dna_task_params_t params = {0};
    strncpy(params.create_identity.name, name, sizeof(params.create_identity.name) - 1);
    memcpy(params.create_identity.signing_seed, signing_seed, 32);
    memcpy(params.create_identity.encryption_seed, encryption_seed, 32);

    dna_task_callback_t cb = { .identity_created = callback };
    return dna_submit_task(engine, TASK_CREATE_IDENTITY, &params, cb, user_data);
}

int dna_engine_create_identity_sync(
    dna_engine_t *engine,
    const char *name,
    const uint8_t signing_seed[32],
    const uint8_t encryption_seed[32],
    const uint8_t master_seed[64],
    const char *mnemonic,
    char fingerprint_out[129]
) {
    if (!engine || !name || !signing_seed || !encryption_seed || !fingerprint_out) {
        return DNA_ERROR_INVALID_ARG;
    }

    /* Enforce lowercase-only identity names */
    if (!is_valid_identity_name(name)) {
        QGP_LOG_ERROR(LOG_TAG, "Identity name must be lowercase (a-z, 0-9, underscore, hyphen only)");
        return DNA_ERROR_INVALID_ARG;
    }

    /* Step 1: Create keys locally */
    int rc = messenger_generate_keys_from_seeds(name, signing_seed, encryption_seed,
                                                 master_seed, mnemonic,
                                                 engine->data_dir, NULL, fingerprint_out);
    if (rc != 0) {
        return DNA_ERROR_CRYPTO;
    }

    /* Step 2: Create temporary messenger context for registration */
    messenger_context_t *temp_ctx = messenger_init(fingerprint_out, engine->db_encryption_key);
    if (!temp_ctx) {
        /* CORE-05: Do NOT destroy keys when messenger_init fails.
         * Same rationale as the post-register_name branch below: transient
         * init failures (e.g., DHT not ready yet) must not wipe the user's
         * on-disk identity. The resume-flow UI can retry once the subsystem
         * is healthy. See .planning/phases/06-c-engine-core-flow-fixes/. */
        QGP_LOG_WARN(LOG_TAG,
                     "Failed to create messenger context for identity registration — keys preserved for retry");
        return DNA_ERROR_INTERNAL;
    }

    /* DHT already started by prepare_dht_from_mnemonic() (both CLI and Flutter) */

    /* Step 3: Register name on DHT (atomic - if this fails, cleanup) */
    rc = messenger_register_name(temp_ctx, fingerprint_out, name);
    messenger_free(temp_ctx);

    if (rc != 0) {
        /* CORE-05: Do NOT destroy keys on registration failure.
         * Transient DHT errors used to wipe the user's identity, locking them out.
         * The Flutter UI's IdentitySelectionScreen(resumeFingerprint:) (shipped v0.101.38)
         * handles retry via dna_engine_register_name without re-deriving keys.
         * See .planning/phases/06-c-engine-core-flow-fixes/ for the full audit. */
        QGP_LOG_WARN(LOG_TAG,
                     "Name registration failed for '%s' (rc=%d) — keys preserved for retry via resume-flow",
                     name, rc);
        return DNA_ENGINE_ERROR_NETWORK;
    }

    /* Step 5: Cache the registered name locally */
    keyserver_cache_put_name(fingerprint_out, name, 0);
    QGP_LOG_INFO(LOG_TAG, "Identity created and registered: %s -> %.16s...", name, fingerprint_out);

#ifdef DNA_CHANNELS_ENABLED
    /* Step 6: Auto-subscribe to default channels */
    if (channel_subscriptions_db_init(engine->db_encryption_key) == 0) {
        for (int i = 0; i < DNA_DEFAULT_CHANNEL_COUNT; i++) {
            if (channel_subscriptions_db_subscribe(DNA_DEFAULT_CHANNEL_UUIDS[i]) == 0) {
                QGP_LOG_INFO(LOG_TAG, "Auto-subscribed to default channel: %s",
                             DNA_DEFAULT_CHANNEL_NAMES[i]);
            }
        }
    }
#endif

    return DNA_OK;
}

int dna_engine_restore_identity_sync(
    dna_engine_t *engine,
    const uint8_t signing_seed[32],
    const uint8_t encryption_seed[32],
    const uint8_t master_seed[64],
    const char *mnemonic,
    char fingerprint_out[129]
) {
    if (!engine || !signing_seed || !encryption_seed || !fingerprint_out) {
        return DNA_ERROR_INVALID_ARG;
    }

    /* Step 1: Create keys locally (uses fingerprint as directory name) */
    int rc = messenger_generate_keys_from_seeds(NULL, signing_seed, encryption_seed,
                                                 master_seed, mnemonic,
                                                 engine->data_dir, NULL, fingerprint_out);
    if (rc != 0) {
        return DNA_ERROR_CRYPTO;
    }

    /* Step 2: Load DHT identity and initialize nodus singleton */
    if (messenger_load_dht_identity(fingerprint_out) != 0) {
        QGP_LOG_WARN(LOG_TAG, "Failed to load DHT identity for restored identity");
    }

    QGP_LOG_INFO(LOG_TAG, "Identity restored from seed: %.16s...", fingerprint_out);

    return DNA_OK;
}

int dna_engine_delete_identity_sync(
    dna_engine_t *engine,
    const char *fingerprint
) {
    if (!engine || !fingerprint) {
        return DNA_ERROR_INVALID_ARG;
    }

    /* Validate fingerprint format (128 hex chars) */
    size_t fp_len = strlen(fingerprint);
    if (fp_len != 128) {
        QGP_LOG_ERROR(LOG_TAG, "Invalid fingerprint length: %zu (expected 128)", fp_len);
        return DNA_ERROR_INVALID_ARG;
    }

    /* Check that fingerprint contains only hex characters */
    for (size_t i = 0; i < fp_len; i++) {
        char c = fingerprint[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) {
            QGP_LOG_ERROR(LOG_TAG, "Invalid character in fingerprint at position %zu", i);
            return DNA_ERROR_INVALID_ARG;
        }
    }

    /* If deleting the currently loaded identity, unload it first */
    if (engine->identity_loaded && engine->fingerprint[0] != '\0' &&
        strcmp(engine->fingerprint, fingerprint) == 0) {
        QGP_LOG_INFO(LOG_TAG, "Unloading current identity before deletion");

        /* Free messenger context */
        if (engine->messenger) {
            messenger_free(engine->messenger);
            engine->messenger = NULL;
        }

        /* Clear identity state */
        engine->identity_loaded = false;
        engine->state = DNA_ENGINE_STATE_UNLOADED;
        memset(engine->fingerprint, 0, sizeof(engine->fingerprint));
    }

    const char *data_dir = engine->data_dir;
    int errors = 0;

    QGP_LOG_INFO(LOG_TAG, "Deleting identity: %.16s...", fingerprint);
    (void)fingerprint;  // Unused in v0.3.0 flat structure

    /* v0.3.0: Flat structure - delete keys/, db/, wallets/ directories and root files */

    /* 1. Delete keys directory: <data_dir>/keys/ */
    char keys_dir[512];
    snprintf(keys_dir, sizeof(keys_dir), "%s/keys", data_dir);
    if (qgp_platform_file_exists(keys_dir)) {
        if (qgp_platform_rmdir_recursive(keys_dir) != 0) {
            QGP_LOG_ERROR(LOG_TAG, "Failed to delete keys directory: %s", keys_dir);
            errors++;
        } else {
            QGP_LOG_DEBUG(LOG_TAG, "Deleted keys directory: %s", keys_dir);
        }
    }

    /* 2. Delete db directory: <data_dir>/db/ */
    /* Close profile cache first to release file handles before deletion */
    profile_cache_close();

    char db_dir[512];
    snprintf(db_dir, sizeof(db_dir), "%s/db", data_dir);
    if (qgp_platform_file_exists(db_dir)) {
        if (qgp_platform_rmdir_recursive(db_dir) != 0) {
            QGP_LOG_ERROR(LOG_TAG, "Failed to delete db directory: %s", db_dir);
            errors++;
        } else {
            QGP_LOG_DEBUG(LOG_TAG, "Deleted db directory: %s", db_dir);
        }
    }

    /* 3. Delete wallets directory: <data_dir>/wallets/ */
    char wallets_dir[512];
    snprintf(wallets_dir, sizeof(wallets_dir), "%s/wallets", data_dir);
    if (qgp_platform_file_exists(wallets_dir)) {
        if (qgp_platform_rmdir_recursive(wallets_dir) != 0) {
            QGP_LOG_ERROR(LOG_TAG, "Failed to delete wallets directory: %s", wallets_dir);
            errors++;
        } else {
            QGP_LOG_DEBUG(LOG_TAG, "Deleted wallets directory: %s", wallets_dir);
        }
    }

    /* 4. Delete mnemonic file: <data_dir>/mnemonic.enc */
    char mnemonic_path[512];
    snprintf(mnemonic_path, sizeof(mnemonic_path), "%s/mnemonic.enc", data_dir);
    if (qgp_platform_file_exists(mnemonic_path)) {
        if (remove(mnemonic_path) != 0) {
            QGP_LOG_ERROR(LOG_TAG, "Failed to delete mnemonic: %s", mnemonic_path);
            errors++;
        } else {
            QGP_LOG_DEBUG(LOG_TAG, "Deleted mnemonic: %s", mnemonic_path);
        }
    }

    /* 5. Delete DHT identity file: <data_dir>/dht_identity.bin */
    char dht_id_path[512];
    snprintf(dht_id_path, sizeof(dht_id_path), "%s/dht_identity.bin", data_dir);
    if (qgp_platform_file_exists(dht_id_path)) {
        if (remove(dht_id_path) != 0) {
            QGP_LOG_ERROR(LOG_TAG, "Failed to delete DHT identity: %s", dht_id_path);
            errors++;
        } else {
            QGP_LOG_DEBUG(LOG_TAG, "Deleted DHT identity: %s", dht_id_path);
        }
    }

    if (errors > 0) {
        QGP_LOG_WARN(LOG_TAG, "Identity deletion completed with %d errors", errors);
        return DNA_ERROR_INTERNAL;
    }

    QGP_LOG_INFO(LOG_TAG, "Identity deleted successfully: %.16s...", fingerprint);
    return DNA_OK;
}

/**
 * Check if an identity exists (v0.3.0 single-user model)
 *
 * Checks if keys/identity.dsa exists in the data directory.
 */
bool dna_engine_has_identity(dna_engine_t *engine) {
    if (!engine || !engine->data_dir) {
        return false;
    }

    char path[512];
    snprintf(path, sizeof(path), "%s/keys/identity.dsa", engine->data_dir);
    return qgp_platform_file_exists(path);
}

/**
 * Prepare DHT connection from mnemonic (before identity creation)
 */
int dna_engine_prepare_dht_from_mnemonic(dna_engine_t *engine, const char *mnemonic) {
    (void)engine;  // Engine not needed for this operation
    return messenger_prepare_dht_from_mnemonic(mnemonic);
}

dna_request_id_t dna_engine_load_identity(
    dna_engine_t *engine,
    const char *fingerprint,
    const char *password,
    dna_completion_cb callback,
    void *user_data
) {
    if (!engine || !fingerprint || !callback) return DNA_REQUEST_ID_INVALID;

    dna_task_params_t params = {0};
    strncpy(params.load_identity.fingerprint, fingerprint, 128);
    params.load_identity.password = password ? strdup(password) : NULL;

    dna_task_callback_t cb = { .completion = callback };
    return dna_submit_task(engine, TASK_LOAD_IDENTITY, &params, cb, user_data);
}

bool dna_engine_is_identity_loaded(dna_engine_t *engine) {
    return engine && engine->identity_loaded;
}

bool dna_engine_is_transport_ready(dna_engine_t *engine) {
    return engine && engine->messenger && engine->messenger->transport_ctx != NULL;
}

dna_request_id_t dna_engine_load_identity_minimal(
    dna_engine_t *engine,
    const char *fingerprint,
    const char *password,
    dna_completion_cb callback,
    void *user_data
) {
    if (!engine || !fingerprint || !callback) return DNA_REQUEST_ID_INVALID;

    dna_task_params_t params = {0};
    strncpy(params.load_identity.fingerprint, fingerprint, 128);
    params.load_identity.password = password ? strdup(password) : NULL;
    params.load_identity.minimal = true;

    QGP_LOG_INFO(LOG_TAG, "Load identity (minimal): DHT + polling only, no listeners");

    dna_task_callback_t cb = { .completion = callback };
    return dna_submit_task(engine, TASK_LOAD_IDENTITY, &params, cb, user_data);
}

dna_request_id_t dna_engine_register_name(
    dna_engine_t *engine,
    const char *name,
    dna_completion_cb callback,
    void *user_data
) {
    if (!engine || !name || !callback) return DNA_REQUEST_ID_INVALID;

    dna_task_params_t params = {0};
    strncpy(params.register_name.name, name, sizeof(params.register_name.name) - 1);

    dna_task_callback_t cb = { .completion = callback };
    return dna_submit_task(engine, TASK_REGISTER_NAME, &params, cb, user_data);
}

dna_request_id_t dna_engine_get_display_name(
    dna_engine_t *engine,
    const char *fingerprint,
    dna_display_name_cb callback,
    void *user_data
) {
    if (!engine || !fingerprint || !callback) return DNA_REQUEST_ID_INVALID;

    dna_task_params_t params = {0};
    strncpy(params.get_display_name.fingerprint, fingerprint, 128);

    dna_task_callback_t cb = { .display_name = callback };
    return dna_submit_task(engine, TASK_GET_DISPLAY_NAME, &params, cb, user_data);
}

dna_request_id_t dna_engine_get_avatar(
    dna_engine_t *engine,
    const char *fingerprint,
    dna_display_name_cb callback,  /* Reuses display_name callback (returns string) */
    void *user_data
) {
    if (!engine || !fingerprint || !callback) return DNA_REQUEST_ID_INVALID;

    dna_task_params_t params = {0};
    strncpy(params.get_avatar.fingerprint, fingerprint, 128);

    dna_task_callback_t cb = { .display_name = callback };
    return dna_submit_task(engine, TASK_GET_AVATAR, &params, cb, user_data);
}

dna_request_id_t dna_engine_lookup_name(
    dna_engine_t *engine,
    const char *name,
    dna_display_name_cb callback,
    void *user_data
) {
    if (!engine || !name || !callback) return DNA_REQUEST_ID_INVALID;

    dna_task_params_t params = {0};
    strncpy(params.lookup_name.name, name, sizeof(params.lookup_name.name) - 1);

    dna_task_callback_t cb = { .display_name = callback };
    return dna_submit_task(engine, TASK_LOOKUP_NAME, &params, cb, user_data);
}

dna_request_id_t dna_engine_get_profile(
    dna_engine_t *engine,
    dna_profile_cb callback,
    void *user_data
) {
    if (!engine || !callback) return DNA_REQUEST_ID_INVALID;
    if (!engine->identity_loaded) return DNA_REQUEST_ID_INVALID;

    dna_task_callback_t cb = { .profile = callback };
    return dna_submit_task(engine, TASK_GET_PROFILE, NULL, cb, user_data);
}

dna_request_id_t dna_engine_lookup_profile(
    dna_engine_t *engine,
    const char *fingerprint,
    dna_profile_cb callback,
    void *user_data
) {
    if (!engine || !fingerprint || !callback) return DNA_REQUEST_ID_INVALID;
    /* lookupProfile can work without identity loaded - only needs DHT context.
     * This is needed for restore flow to check if profile exists in DHT. */
    if (strlen(fingerprint) != 128) return DNA_REQUEST_ID_INVALID;

    dna_task_params_t params = {0};
    strncpy(params.lookup_profile.fingerprint, fingerprint, 128);

    dna_task_callback_t cb = { .profile = callback };
    return dna_submit_task(engine, TASK_LOOKUP_PROFILE, &params, cb, user_data);
}

dna_request_id_t dna_engine_refresh_contact_profile(
    dna_engine_t *engine,
    const char *fingerprint,
    dna_profile_cb callback,
    void *user_data
) {
    if (!engine || !fingerprint || !callback) return DNA_REQUEST_ID_INVALID;
    if (!engine->identity_loaded) return DNA_REQUEST_ID_INVALID;
    if (strlen(fingerprint) != 128) return DNA_REQUEST_ID_INVALID;

    dna_task_params_t params = {0};
    strncpy(params.lookup_profile.fingerprint, fingerprint, 128);

    dna_task_callback_t cb = { .profile = callback };
    return dna_submit_task(engine, TASK_REFRESH_CONTACT_PROFILE, &params, cb, user_data);
}

dna_request_id_t dna_engine_update_profile(
    dna_engine_t *engine,
    const dna_profile_t *profile,
    dna_completion_cb callback,
    void *user_data
) {
    if (!engine || !profile || !callback) return DNA_REQUEST_ID_INVALID;
    if (!engine->identity_loaded) return DNA_REQUEST_ID_INVALID;

    dna_task_params_t params = {0};
    params.update_profile.profile = *profile;

    dna_task_callback_t cb = { .completion = callback };
    return dna_submit_task(engine, TASK_UPDATE_PROFILE, &params, cb, user_data);
}

int dna_engine_get_mnemonic(
    dna_engine_t *engine,
    char *mnemonic_out,
    size_t mnemonic_size
) {
    if (!engine || !mnemonic_out || mnemonic_size < 256) {
        return DNA_ENGINE_ERROR_INVALID_PARAM;
    }
    if (!engine->identity_loaded) {
        return DNA_ENGINE_ERROR_NO_IDENTITY;
    }

    /* v0.3.0: Flat structure - keys/identity.kem, mnemonic.enc in root */
    char kyber_path[512];
    snprintf(kyber_path, sizeof(kyber_path), "%s/keys/identity.kem", engine->data_dir);

    /* Check if mnemonic file exists */
    if (!mnemonic_storage_exists(engine->data_dir)) {
        QGP_LOG_DEBUG(LOG_TAG, "Mnemonic file not found for identity %s",
                      engine->fingerprint);
        return DNA_ENGINE_ERROR_NOT_FOUND;
    }

    /* D10 (M1 delta 1): try mnemonic.v2.enc (ML-KEM-1024) first when this
     * identity has migrated (both the v2 file and identity.mlkem exist).
     * The engine has the session password in hand here (same as the
     * legacy load right below), so this is a proper decrypted-key load,
     * never a by-path load without it. Legacy mnemonic.enc is kept until
     * Faz 3 (K5), so falling through to it below on any v2 failure is
     * safe and changes nothing for identities that have not migrated. */
    char mlkem_path[512];
    snprintf(mlkem_path, sizeof(mlkem_path), "%s/keys/identity.mlkem", engine->data_dir);
    if (mnemonic_storage_v2_exists(engine->data_dir) && qgp_platform_file_exists(mlkem_path)) {
        qgp_key_t *mlkem_key = NULL;
        int mlkem_load_rc = (engine->keys_encrypted && engine->session_password)
            ? qgp_key_load_encrypted(mlkem_path, engine->session_password, &mlkem_key)
            : qgp_key_load(mlkem_path, &mlkem_key);
        if (mlkem_load_rc == 0 && mlkem_key && mlkem_key->private_key &&
            mlkem_key->private_key_size == QGP_MLKEM1024_SECRETKEYBYTES) {
            int v2_rc = mnemonic_storage_load_v2(mnemonic_out, mnemonic_size,
                                                 mlkem_key->private_key, engine->data_dir);
            qgp_key_free(mlkem_key);
            if (v2_rc == 0) {
                QGP_LOG_INFO(LOG_TAG, "Mnemonic retrieved successfully (v2/ML-KEM)");
                return DNA_OK;
            }
            QGP_LOG_WARN(LOG_TAG, "mnemonic.v2.enc present but failed to decrypt - falling back to legacy");
        } else if (mlkem_key) {
            qgp_key_free(mlkem_key);
        }
    }

    /* Load Kyber private key (use password if keys are encrypted) */
    qgp_key_t *kem_key = NULL;
    int load_rc;
    if (engine->keys_encrypted && engine->session_password) {
        load_rc = qgp_key_load_encrypted(kyber_path, engine->session_password, &kem_key);
    } else {
        load_rc = qgp_key_load(kyber_path, &kem_key);
    }
    if (load_rc != 0 || !kem_key) {
        QGP_LOG_ERROR(LOG_TAG, "Failed to load Kyber private key");
        return DNA_ERROR_CRYPTO;
    }

    if (!kem_key->private_key || kem_key->private_key_size != 3168) {
        QGP_LOG_ERROR(LOG_TAG, "Invalid Kyber private key size");
        qgp_key_free(kem_key);
        return DNA_ERROR_CRYPTO;
    }

    /* Decrypt and load mnemonic */
    int result = mnemonic_storage_load(mnemonic_out, mnemonic_size,
                                       kem_key->private_key, engine->data_dir);

    qgp_key_free(kem_key);

    if (result != 0) {
        QGP_LOG_ERROR(LOG_TAG, "Failed to decrypt mnemonic");
        return DNA_ERROR_CRYPTO;
    }

    QGP_LOG_INFO(LOG_TAG, "Mnemonic retrieved successfully");
    return DNA_OK;
}

int dna_engine_change_password_sync(
    dna_engine_t *engine,
    const char *old_password,
    const char *new_password
) {
    if (!engine) {
        return DNA_ENGINE_ERROR_INVALID_PARAM;
    }
    if (!engine->identity_loaded) {
        return DNA_ENGINE_ERROR_NO_IDENTITY;
    }

    /* Build paths to key files */
    /* v0.3.0: Flat structure - keys/identity.{dsa,kem}, mnemonic.enc in root */
    char dsa_path[512];
    char kem_path[512];
    char mlkem_path[512];
    char mnemonic_path[512];

    snprintf(dsa_path, sizeof(dsa_path), "%s/keys/identity.dsa", engine->data_dir);
    snprintf(kem_path, sizeof(kem_path), "%s/keys/identity.kem", engine->data_dir);
    snprintf(mlkem_path, sizeof(mlkem_path), "%s/keys/identity.mlkem", engine->data_dir);
    snprintf(mnemonic_path, sizeof(mnemonic_path), "%s/mnemonic.enc", engine->data_dir);

    /* Verify old password is correct by trying to load a key */
    if (engine->keys_encrypted || old_password) {
        if (key_verify_password(dsa_path, old_password) != 0) {
            QGP_LOG_ERROR(LOG_TAG, "Old password is incorrect");
            return DNA_ENGINE_ERROR_WRONG_PASSWORD;
        }
    }

    QGP_LOG_INFO(LOG_TAG, "Changing password for identity %s", engine->fingerprint);

    /* Change password on DSA key (TEE-aware: handles DNAT transparently) */
    {
        qgp_key_t *dsa_tmp = NULL;
        if (qgp_key_load_encrypted(dsa_path, old_password, &dsa_tmp) != 0 ||
            qgp_key_save_encrypted(dsa_tmp, dsa_path, new_password) != 0) {
            QGP_LOG_ERROR(LOG_TAG, "Failed to change password on DSA key");
            if (dsa_tmp) qgp_key_free(dsa_tmp);
            return DNA_ERROR_CRYPTO;
        }
        qgp_key_free(dsa_tmp);
    }

    /* Change password on KEM key (TEE-aware: handles DNAT transparently) */
    {
        qgp_key_t *kem_tmp = NULL;
        if (qgp_key_load_encrypted(kem_path, old_password, &kem_tmp) != 0 ||
            qgp_key_save_encrypted(kem_tmp, kem_path, new_password) != 0) {
            QGP_LOG_ERROR(LOG_TAG, "Failed to change password on KEM key");
            if (kem_tmp) qgp_key_free(kem_tmp);
            /* Rollback DSA key */
            qgp_key_t *dsa_rollback = NULL;
            if (qgp_key_load_encrypted(dsa_path, new_password, &dsa_rollback) == 0) {
                qgp_key_save_encrypted(dsa_rollback, dsa_path, old_password);
                qgp_key_free(dsa_rollback);
            }
            return DNA_ERROR_CRYPTO;
        }
        qgp_key_free(kem_tmp);
    }

    /* D11 (M1 delta 1, HIGH — verifier own finding: R1 violated). Re-key
     * identity.mlkem too, with the same absent-is-fine rule used
     * everywhere else in KEM Faz 1 (K2: a pre-migration identity has no
     * ML-KEM key yet — nothing to re-key, not an error). Without this
     * step, an Unprotected -> Protected password change left the ML-KEM dk
     * PLAINTEXT on disk forever: qgp_key_load_encrypted() accepts a raw
     * unencrypted file under ANY password (key_encryption.c), so the load
     * "succeeds" silently on every later start and the migration path
     * never repairs it (identity.mlkem already existing is exactly what
     * skips dna_kem_f1_migrate_to_mlkem() at its call site).
     *
     * mnemonic.v2.enc (below, if present) is encrypted under the ML-KEM
     * PUBLIC key via KEM encapsulation, not a password-derived key, so it
     * needs no change on a password change — same reason mnemonic.enc's
     * own Kyber1024 KEM encapsulation is untouched by this function; only
     * the private-key FILE's password wrapper changes here. */
    if (qgp_platform_file_exists(mlkem_path)) {
        qgp_key_t *mlkem_tmp = NULL;
        if (qgp_key_load_encrypted(mlkem_path, old_password, &mlkem_tmp) != 0 ||
            qgp_key_save_encrypted(mlkem_tmp, mlkem_path, new_password) != 0) {
            QGP_LOG_ERROR(LOG_TAG, "Failed to change password on ML-KEM key");
            if (mlkem_tmp) qgp_key_free(mlkem_tmp);
            /* Rollback DSA and KEM keys */
            qgp_key_t *dsa_rollback = NULL;
            if (qgp_key_load_encrypted(dsa_path, new_password, &dsa_rollback) == 0) {
                qgp_key_save_encrypted(dsa_rollback, dsa_path, old_password);
                qgp_key_free(dsa_rollback);
            }
            qgp_key_t *kem_rollback = NULL;
            if (qgp_key_load_encrypted(kem_path, new_password, &kem_rollback) == 0) {
                qgp_key_save_encrypted(kem_rollback, kem_path, old_password);
                qgp_key_free(kem_rollback);
            }
            return DNA_ERROR_CRYPTO;
        }
        qgp_key_free(mlkem_tmp);
    }

    /* mnemonic.enc is NOT password-protected and must NOT be touched here:
     * it is the raw KEM blob ct||nonce||tag||enc (seed_storage.c), protected
     * by the KEM private key, which the steps above just re-keyed. Before
     * 0.11.22 this function handed it to key_change_password(), whose
     * key_save_encrypted() re-saved it WRAPPED in the KEY_ENC ("DNAK")
     * header — after which mnemonic_storage_load() (which reads the file raw)
     * could never read it again: the recovery phrase was lost to the app and
     * the KEM Faz 1 migration skipped the identity. If an earlier password
     * change already wrapped it, the wrap was made with old_password (each
     * change re-wrapped with the password it set), so unwrap it now while we
     * hold that password. Non-fatal: the keys are already re-keyed. */
    if (qgp_platform_file_exists(mnemonic_path) &&
        mnemonic_storage_repair_password_wrap(engine->data_dir, old_password) < 0) {
        QGP_LOG_WARN(LOG_TAG, "mnemonic.enc is password-wrapped and could not be repaired with the old password");
    }

    /* Update session password and encryption state */
    if (engine->session_password) {
        free(engine->session_password);
        engine->session_password = NULL;
    }

    if (new_password && new_password[0] != '\0') {
        engine->session_password = strdup(new_password);
        engine->keys_encrypted = true;
    } else {
        engine->keys_encrypted = false;
    }

    QGP_LOG_INFO(LOG_TAG, "Password changed successfully for identity %s", engine->fingerprint);
    return DNA_OK;
}
