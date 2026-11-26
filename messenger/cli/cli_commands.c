/*
 * DNA Connect CLI - Command Implementation
 *
 * Interactive CLI tool for testing DNA Connect without GUI.
 */

#include "cli_commands.h"
#include "crypto/key/bip39/bip39.h"
#include "blockchain/ethereum/eth_wallet.h"
#include "blockchain/ethereum/eth_erc20.h"
#include "blockchain/ethereum/eth_tx.h"
#include "crypto/utils/qgp_log.h"
#include "crypto/utils/qgp_platform.h"
#include "crypto/hash/qgp_sha3.h"
#include "crypto/utils/qgp_types.h"
#include "dht/core/dht_keyserver.h"
#include "dht/shared/nodus_ops.h"
#include "dht/shared/nodus_init.h"
#include "dht/shared/dht_gek_storage.h"
#include "dht/shared/dht_groups.h"
#include "dht/shared/dht_contact_request.h"
#include "transport/internal/transport_core.h"
/* ICE/TURN removed in v0.4.61 for privacy */
#include "messenger.h"
#include "messenger/gek.h"
#include "messenger/group_database.h"  /* CORE-04: per-group DHT salt */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <pthread.h>
#include <time.h>
#include <signal.h>
#include <sys/stat.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#ifndef _WIN32
#include <termios.h>
#endif
#include "src/api/engine/dna_debug_log_wire.h"
#include "crypto/utils/qgp_safe_string.h"   /* Phase 03: unsafe-string poison guard */

#define LOG_TAG "CLI"

/* v0.6.47: Thread-safe localtime wrapper (security fix) */
static inline struct tm *safe_localtime(const time_t *timer, struct tm *result) {
#ifdef _WIN32
    return (localtime_s(result, timer) == 0) ? result : NULL;
#else
    return localtime_r(timer, result);
#endif
}

/* v0.6.47: Thread-safe gmtime wrapper (security fix) */
static inline struct tm *safe_gmtime(const time_t *timer, struct tm *result) {
#ifdef _WIN32
    return (gmtime_s(result, timer) == 0) ? result : NULL;
#else
    return gmtime_r(timer, result);
#endif
}

/* ============================================================================
 * SYNCHRONIZATION HELPERS
 * ============================================================================ */

void cli_wait_init(cli_wait_t *wait) {
    pthread_mutex_init(&wait->mutex, NULL);
    pthread_cond_init(&wait->cond, NULL);
    wait->done = false;
    wait->result = 0;
    wait->fingerprints = NULL;
    wait->fingerprint_count = 0;
    wait->fingerprint[0] = '\0';
    wait->display_name[0] = '\0';
    wait->contacts = NULL;
    wait->contact_count = 0;
    wait->messages = NULL;
    wait->message_count = 0;
    wait->requests = NULL;
    wait->request_count = 0;
    wait->wallets = NULL;
    wait->wallet_count = 0;
    wait->balances = NULL;
    wait->balance_count = 0;
    wait->profile = NULL;
    wait->wall_posts = NULL;
    wait->wall_post_count = 0;
    wait->wall_comments = NULL;
    wait->wall_comment_count = 0;
    wait->wall_likes = NULL;
    wait->wall_like_count = 0;
    wait->wall_engagements = NULL;
    wait->wall_engagement_count = 0;
}

void cli_wait_destroy(cli_wait_t *wait) {
    pthread_mutex_destroy(&wait->mutex);
    pthread_cond_destroy(&wait->cond);
}

int cli_wait_for(cli_wait_t *wait) {
    pthread_mutex_lock(&wait->mutex);
    while (!wait->done) {
        pthread_cond_wait(&wait->cond, &wait->mutex);
    }
    int result = wait->result;
    pthread_mutex_unlock(&wait->mutex);
    return result;
}

static void cli_wait_signal(cli_wait_t *wait, int result) {
    pthread_mutex_lock(&wait->mutex);
    wait->result = result;
    wait->done = true;
    pthread_cond_signal(&wait->cond);
    pthread_mutex_unlock(&wait->mutex);
}

/* ============================================================================
 * CALLBACKS
 * ============================================================================ */

static void on_completion(dna_request_id_t request_id, int error, void *user_data) {
    (void)request_id;
    cli_wait_t *wait = (cli_wait_t *)user_data;
    cli_wait_signal(wait, error);
}

static void on_following_list(dna_request_id_t request_id, int error,
                              dna_following_t *following, int count, void *user_data) {
    (void)request_id;
    cli_wait_t *wait = (cli_wait_t *)user_data;

    pthread_mutex_lock(&wait->mutex);
    wait->result = error;
    if (error == 0 && following && count > 0) {
        wait->following = following;
        wait->following_count = count;
    }
    wait->done = true;
    pthread_cond_signal(&wait->cond);
    pthread_mutex_unlock(&wait->mutex);
}

/* v0.3.0: on_identities_listed callback removed - single-user model */

static void on_display_name(dna_request_id_t request_id, int error,
                            const char *display_name, void *user_data) {
    (void)request_id;
    cli_wait_t *wait = (cli_wait_t *)user_data;

    pthread_mutex_lock(&wait->mutex);
    wait->result = error;
    if (error == 0 && display_name) {
        strncpy(wait->display_name, display_name, sizeof(wait->display_name) - 1);
        wait->display_name[sizeof(wait->display_name) - 1] = '\0';
    }
    wait->done = true;
    pthread_cond_signal(&wait->cond);
    pthread_mutex_unlock(&wait->mutex);

    /* Free the strdup'd string from dna_handle_lookup_name */
    if (display_name) {
        free((void*)display_name);
    }
}

static void on_contacts_listed(dna_request_id_t request_id, int error,
                                dna_contact_t *contacts, int count, void *user_data) {
    (void)request_id;
    cli_wait_t *wait = (cli_wait_t *)user_data;

    pthread_mutex_lock(&wait->mutex);
    wait->result = error;

    if (error == 0 && contacts && count > 0) {
        wait->contacts = malloc(count * sizeof(dna_contact_t));
        if (wait->contacts) {
            wait->contact_count = count;
            memcpy(wait->contacts, contacts, count * sizeof(dna_contact_t));
        }
    }

    wait->done = true;
    pthread_cond_signal(&wait->cond);
    pthread_mutex_unlock(&wait->mutex);

    if (contacts) {
        dna_free_contacts(contacts, count);
    }
}

static void on_messages_listed(dna_request_id_t request_id, int error,
                                dna_message_t *messages, int count, void *user_data) {
    (void)request_id;
    cli_wait_t *wait = (cli_wait_t *)user_data;

    pthread_mutex_lock(&wait->mutex);
    wait->result = error;

    if (error == 0 && messages && count > 0) {
        wait->messages = malloc(count * sizeof(dna_message_t));
        if (wait->messages) {
            wait->message_count = count;
            for (int i = 0; i < count; i++) {
                wait->messages[i] = messages[i];
                /* Deep copy plaintext */
                if (messages[i].plaintext) {
                    wait->messages[i].plaintext = strdup(messages[i].plaintext);
                }
            }
        }
    }

    wait->done = true;
    pthread_cond_signal(&wait->cond);
    pthread_mutex_unlock(&wait->mutex);

    if (messages) {
        dna_free_messages(messages, count);
    }
}

static void on_requests_listed(dna_request_id_t request_id, int error,
                                dna_contact_request_t *requests, int count, void *user_data) {
    (void)request_id;
    cli_wait_t *wait = (cli_wait_t *)user_data;

    pthread_mutex_lock(&wait->mutex);
    wait->result = error;

    if (error == 0 && requests && count > 0) {
        wait->requests = malloc(count * sizeof(dna_contact_request_t));
        if (wait->requests) {
            wait->request_count = count;
            memcpy(wait->requests, requests, count * sizeof(dna_contact_request_t));
        }
    }

    wait->done = true;
    pthread_cond_signal(&wait->cond);
    pthread_mutex_unlock(&wait->mutex);

    if (requests) {
        dna_free_contact_requests(requests, count);
    }
}

static void on_wallets_listed(dna_request_id_t request_id, int error,
                               dna_wallet_t *wallets, int count, void *user_data) {
    (void)request_id;
    cli_wait_t *wait = (cli_wait_t *)user_data;

    pthread_mutex_lock(&wait->mutex);
    wait->result = error;

    if (error == 0 && wallets && count > 0) {
        wait->wallets = malloc(count * sizeof(dna_wallet_t));
        if (wait->wallets) {
            wait->wallet_count = count;
            memcpy(wait->wallets, wallets, count * sizeof(dna_wallet_t));
        }
    }

    wait->done = true;
    pthread_cond_signal(&wait->cond);
    pthread_mutex_unlock(&wait->mutex);

    if (wallets) {
        dna_free_wallets(wallets, count);
    }
}

static void on_balances_listed(dna_request_id_t request_id, int error,
                                dna_balance_t *balances, int count, void *user_data) {
    (void)request_id;
    cli_wait_t *wait = (cli_wait_t *)user_data;

    pthread_mutex_lock(&wait->mutex);
    wait->result = error;

    if (error == 0 && balances && count > 0) {
        wait->balances = malloc(count * sizeof(dna_balance_t));
        if (wait->balances) {
            wait->balance_count = count;
            memcpy(wait->balances, balances, count * sizeof(dna_balance_t));
        }
    }

    wait->done = true;
    pthread_cond_signal(&wait->cond);
    pthread_mutex_unlock(&wait->mutex);

    if (balances) {
        dna_free_balances(balances, count);
    }
}

static void on_profile(dna_request_id_t request_id, int error,
                       dna_profile_t *profile, void *user_data) {
    (void)request_id;
    cli_wait_t *wait = (cli_wait_t *)user_data;

    pthread_mutex_lock(&wait->mutex);
    wait->result = error;

    if (error == 0 && profile) {
        wait->profile = malloc(sizeof(dna_profile_t));
        if (wait->profile) {
            memcpy(wait->profile, profile, sizeof(dna_profile_t));
        }
    }

    wait->done = true;
    pthread_cond_signal(&wait->cond);
    pthread_mutex_unlock(&wait->mutex);

    if (profile) {
        dna_free_profile(profile);
    }
}

/* ============================================================================
 * BASIC COMMANDS
 * ============================================================================ */

void cmd_help(void) {
    printf("\nDNA Connect CLI - Interactive Mode\n\n");
    printf("Command Groups:\n");
    printf("  identity    Create, restore, manage your PQ identity & profile\n");
    printf("  contact     Send/approve contact requests, block, sync contacts\n");
    printf("  message     Send & receive encrypted DMs, manage queue\n");
    printf("  group       Encrypted group chats with GEK key rotation\n");
    printf("  channel     Public broadcast channels (create, post, subscribe)\n");
    printf("  wall        Social wall — posts, timeline, comments, likes\n");
    printf("  wallet      Multi-chain wallet (Backbone, ETH, SOL, TRX, BNB)\n");
    printf("  dex         Decentralized exchange (quotes, swaps, pairs)\n");
    printf("  network     DHT status, presence, bootstrap registry\n");
    printf("  sign        Sign data with your Dilithium5 key\n");
    printf("  version     Publish/check app version on DHT\n");
    printf("  debug       Log levels, export logs, diagnostics\n");
    printf("\n");
    printf("Type '<group>' to see subcommands (e.g., 'identity' or 'wall').\n");
    printf("Type 'quit' to exit.\n\n");
}

int cmd_create(dna_engine_t *engine, const char *name) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    if (!name || strlen(name) < 3 || strlen(name) > 20) {
        printf("Error: Name must be 3-20 characters\n");
        return -1;
    }

    for (size_t i = 0; i < strlen(name); i++) {
        if (!isalnum((unsigned char)name[i]) && name[i] != '_') {
            printf("Error: Name can only contain letters, numbers, and underscores\n");
            return -1;
        }
    }

    printf("Generating BIP39 mnemonic (24 words)...\n");

    char mnemonic[BIP39_MAX_MNEMONIC_LENGTH];
    if (bip39_generate_mnemonic(BIP39_WORDS_24, mnemonic, sizeof(mnemonic)) != 0) {
        printf("Error: Failed to generate mnemonic\n");
        return -1;
    }

    printf("\n*** IMPORTANT: Save this mnemonic phrase! ***\n");
    printf("This is the ONLY way to recover your identity.\n\n");
    qgp_display_mnemonic(mnemonic);
    printf("\n");

    uint8_t signing_seed[32];
    uint8_t encryption_seed[32];
    uint8_t master_seed[64];

    if (qgp_derive_seeds_with_master(mnemonic, "", signing_seed, encryption_seed,
                                      master_seed) != 0) {
        printf("Error: Failed to derive seeds from mnemonic\n");
        return -1;
    }

    // Start DHT early (same as Flutter)
    printf("Connecting to DHT network...\n");
    dna_engine_prepare_dht_from_mnemonic(engine, mnemonic);

    printf("Creating identity '%s'...\n", name);

    char fingerprint[129];
    int result = dna_engine_create_identity_sync(
        engine, name, signing_seed, encryption_seed,
        master_seed, mnemonic, fingerprint
    );

    qgp_secure_memzero(signing_seed, sizeof(signing_seed));
    qgp_secure_memzero(encryption_seed, sizeof(encryption_seed));
    qgp_secure_memzero(master_seed, sizeof(master_seed));
    qgp_secure_memzero(mnemonic, sizeof(mnemonic));

    if (result != 0) {
        printf("Error: Failed to create identity: %s\n", dna_engine_error_string(result));
        return result;
    }

    printf("\n✓ Identity created successfully!\n");
    printf("  Fingerprint: %s\n", fingerprint);
    printf("✓ Wallets created\n");
    printf("✓ Name '%s' registered on keyserver\n", name);
    return 0;
}

/* v0.3.0: cmd_list simplified - single-user model */
int cmd_list(dna_engine_t *engine) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    if (dna_engine_has_identity(engine)) {
        const char *current_fp = dna_engine_get_fingerprint(engine);
        if (current_fp) {
            printf("\nIdentity: %.16s... (loaded)\n\n", current_fp);
        } else {
            printf("\nIdentity exists. Use 'load' to load it.\n\n");
        }
    } else {
        printf("No identity found. Use 'create <name>' to create one.\n");
    }

    return 0;
}

/* Use the existing asynchronous load API without waiting for a callback when
 * submission itself was rejected. */
static int cli_load_identity_once(dna_engine_t *engine, const char *fingerprint,
                                  const char *password) {
    cli_wait_t wait;
    cli_wait_init(&wait);
    dna_request_id_t request = dna_engine_load_identity(
        engine, fingerprint, password, on_completion, &wait);
    int result = request ? cli_wait_for(&wait) : DNA_ERROR_INTERNAL;
    cli_wait_destroy(&wait);
    return result;
}

/* Read one password without terminal echo. Piped input remains usable. Refuse
 * an overlong line instead of submitting a silently truncated password. */
static int cli_read_load_password(char *password, size_t capacity) {
#ifdef _WIN32
    HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode = 0;
    bool terminal = GetConsoleMode(input, &mode) != 0;
    if (terminal && !SetConsoleMode(input, mode & ~ENABLE_ECHO_INPUT)) return -1;
#else
    bool terminal = isatty(STDIN_FILENO) != 0;
    struct termios mode;
    if (terminal) {
        if (tcgetattr(STDIN_FILENO, &mode) != 0) return -1;
        struct termios hidden = mode;
        hidden.c_lflag &= ~(ECHO | ECHONL);
        if (tcsetattr(STDIN_FILENO, TCSANOW, &hidden) != 0) return -1;
    }
#endif
    printf("Enter identity password: ");
    fflush(stdout);
    int result = -1;
    if (fgets(password, (int)capacity, stdin)) {
        size_t len = strlen(password);
        if (len > 0 && password[len - 1] == '\n') {
            password[--len] = '\0';
            result = len > 0 ? 0 : -1;
        } else {
            int next = getchar();
            if (next == '\n' || next == EOF) result = len > 0 ? 0 : -1;
            else while (next != '\n' && next != EOF) next = getchar();
        }
    }
    if (terminal) {
#ifdef _WIN32
        if (!SetConsoleMode(input, mode)) result = -1;
#else
        if (tcsetattr(STDIN_FILENO, TCSANOW, &mode) != 0) result = -1;
#endif
        putchar('\n');
    }
    return result;
}

int cmd_load(dna_engine_t *engine, const char *fingerprint) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    /* v0.3.0: fingerprint is optional - computed internally from flat key file */
    if (fingerprint && strlen(fingerprint) > 0) {
        printf("Loading identity %s...\n", fingerprint);
    } else {
        printf("Loading identity...\n");
        fingerprint = "";  /* Pass empty string to trigger auto-compute */
    }

    int result = cli_load_identity_once(engine, fingerprint, NULL);
    if (result == DNA_ENGINE_ERROR_PASSWORD_REQUIRED) {
        char password[256] = {0};
        if (cli_read_load_password(password, sizeof(password)) == 0)
            result = cli_load_identity_once(engine, fingerprint, password);
        qgp_secure_memzero(password, sizeof(password));
    }

    if (result != 0) {
        printf("Error: Failed to load identity: %s\n", dna_engine_error_string(result));
        return result;
    }

    printf("Identity loaded successfully!\n");
    cmd_whoami(engine);
    return 0;
}

int cmd_send(dna_engine_t *engine, const char *recipient, const char *message) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    const char *my_fp = dna_engine_get_fingerprint(engine);
    if (!my_fp) {
        printf("Error: No identity loaded. Use 'load <fingerprint>' first.\n");
        return -1;
    }

    if (!recipient || strlen(recipient) == 0) {
        printf("Error: Recipient fingerprint required\n");
        return -1;
    }

    if (!message || strlen(message) == 0) {
        printf("Error: Message cannot be empty\n");
        return -1;
    }

    printf("Sending message to %.16s...\n", recipient);

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_send_message(engine, recipient, message, on_completion, &wait);
    int result = cli_wait_for(&wait);
    cli_wait_destroy(&wait);

    if (result != 0) {
        printf("Error: Failed to send message: %s\n", dna_engine_error_string(result));
        return result;
    }

    printf("Message sent successfully!\n");

    // Wait for DHT PUT to complete (offline queue uses async DHT operations)
    printf("Waiting for DHT propagation...\n");
    struct timespec ts = {.tv_sec = 3, .tv_nsec = 0};
    nanosleep(&ts, NULL);

    return 0;
}

void cmd_whoami(dna_engine_t *engine) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return;
    }

    const char *fp = dna_engine_get_fingerprint(engine);
    if (fp) {
        printf("Current identity: %s\n", fp);
    } else {
        printf("No identity loaded. Use 'load <fingerprint>' or 'create <name>'.\n");
    }
}

void cmd_change_password(dna_engine_t *engine) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return;
    }

    const char *fp = dna_engine_get_fingerprint(engine);
    if (!fp) {
        printf("Error: No identity loaded. Use 'load <fingerprint>' first.\n");
        return;
    }

    /* Prompt for old password */
    char old_password[256] = {0};
    printf("Enter current password (or press Enter if none): ");
    fflush(stdout);
    if (fgets(old_password, sizeof(old_password), stdin)) {
        /* Remove trailing newline */
        size_t len = strlen(old_password);
        if (len > 0 && old_password[len - 1] == '\n') {
            old_password[len - 1] = '\0';
        }
    }

    /* Prompt for new password */
    char new_password[256] = {0};
    printf("Enter new password (or press Enter to remove password): ");
    fflush(stdout);
    if (fgets(new_password, sizeof(new_password), stdin)) {
        /* Remove trailing newline */
        size_t len = strlen(new_password);
        if (len > 0 && new_password[len - 1] == '\n') {
            new_password[len - 1] = '\0';
        }
    }

    /* Confirm new password if setting one */
    if (strlen(new_password) > 0) {
        char confirm_password[256] = {0};
        printf("Confirm new password: ");
        fflush(stdout);
        if (fgets(confirm_password, sizeof(confirm_password), stdin)) {
            size_t len = strlen(confirm_password);
            if (len > 0 && confirm_password[len - 1] == '\n') {
                confirm_password[len - 1] = '\0';
            }
        }

        if (strcmp(new_password, confirm_password) != 0) {
            printf("Error: Passwords do not match\n");
            qgp_secure_memzero(old_password, sizeof(old_password));
            qgp_secure_memzero(new_password, sizeof(new_password));
            qgp_secure_memzero(confirm_password, sizeof(confirm_password));
            return;
        }
        qgp_secure_memzero(confirm_password, sizeof(confirm_password));
    }

    /* Change password */
    const char *old_pwd = (strlen(old_password) > 0) ? old_password : NULL;
    const char *new_pwd = (strlen(new_password) > 0) ? new_password : NULL;

    int result = dna_engine_change_password_sync(engine, old_pwd, new_pwd);

    /* Clear passwords from memory */
    qgp_secure_memzero(old_password, sizeof(old_password));
    qgp_secure_memzero(new_password, sizeof(new_password));

    if (result == 0) {
        if (new_pwd) {
            printf("Password changed successfully.\n");
        } else {
            printf("Password removed successfully.\n");
        }
    } else if (result == DNA_ENGINE_ERROR_WRONG_PASSWORD) {
        printf("Error: Current password is incorrect\n");
    } else {
        printf("Error: Failed to change password (code: %d)\n", result);
    }
}

/* ============================================================================
 * IDENTITY COMMANDS (new)
 * ============================================================================ */

int cmd_restore(dna_engine_t *engine, const char *mnemonic) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    if (!mnemonic || strlen(mnemonic) == 0) {
        printf("Error: Mnemonic required\n");
        return -1;
    }

    if (!bip39_validate_mnemonic(mnemonic)) {
        printf("Error: Invalid mnemonic phrase\n");
        return -1;
    }

    printf("Restoring identity from mnemonic...\n");

    uint8_t signing_seed[32];
    uint8_t encryption_seed[32];
    uint8_t master_seed[64];

    if (qgp_derive_seeds_with_master(mnemonic, "", signing_seed, encryption_seed,
                                      master_seed) != 0) {
        printf("Error: Failed to derive seeds from mnemonic\n");
        return -1;
    }

    char fingerprint[129];
    int result = dna_engine_restore_identity_sync(
        engine, signing_seed, encryption_seed,
        master_seed, mnemonic, fingerprint
    );

    qgp_secure_memzero(signing_seed, sizeof(signing_seed));
    qgp_secure_memzero(encryption_seed, sizeof(encryption_seed));
    qgp_secure_memzero(master_seed, sizeof(master_seed));

    if (result != 0) {
        printf("Error: Failed to restore identity: %s\n", dna_engine_error_string(result));
        return result;
    }

    printf("Identity restored successfully!\n");
    printf("Fingerprint: %s\n", fingerprint);
    return 0;
}

int cmd_delete(dna_engine_t *engine, const char *fingerprint) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    if (!fingerprint || strlen(fingerprint) == 0) {
        printf("Error: Fingerprint required\n");
        return -1;
    }

    printf("Deleting identity %.16s...\n", fingerprint);

    int result = dna_engine_delete_identity_sync(engine, fingerprint);

    if (result != 0) {
        printf("Error: Failed to delete identity: %s\n", dna_engine_error_string(result));
        return result;
    }

    printf("Identity deleted successfully!\n");
    return 0;
}

int cmd_register(dna_engine_t *engine, const char *name) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    const char *fp = dna_engine_get_fingerprint(engine);
    if (!fp) {
        printf("Error: No identity loaded\n");
        return -1;
    }

    if (!name || strlen(name) < 3 || strlen(name) > 20) {
        printf("Error: Name must be 3-20 characters\n");
        return -1;
    }

    printf("Registering name '%s' on DHT...\n", name);

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_register_name(engine, name, on_completion, &wait);
    int result = cli_wait_for(&wait);
    cli_wait_destroy(&wait);

    if (result != 0) {
        printf("Error: Failed to register name: %s\n", dna_engine_error_string(result));
        return result;
    }

    /* Wait for DHT put to propagate (async operation) */
    printf("Waiting for DHT propagation...\n");
    struct timespec ts = {3, 0};  /* 3 seconds */
    nanosleep(&ts, NULL);

    printf("Name '%s' registered successfully!\n", name);
    return 0;
}

int cmd_lookup(dna_engine_t *engine, const char *name) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    if (!name || strlen(name) == 0) {
        printf("Error: Name required\n");
        return -1;
    }

    printf("Looking up name '%s'...\n", name);

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_lookup_name(engine, name, on_display_name, &wait);
    int result = cli_wait_for(&wait);

    if (result != 0) {
        printf("Error: Lookup failed: %s\n", dna_engine_error_string(result));
        cli_wait_destroy(&wait);
        return result;
    }

    if (strlen(wait.display_name) > 0) {
        printf("Name '%s' is TAKEN by: %s\n", name, wait.display_name);
    } else {
        printf("Name '%s' is AVAILABLE\n", name);
    }

    cli_wait_destroy(&wait);
    return 0;
}

int cmd_name(dna_engine_t *engine) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    const char *fp = dna_engine_get_fingerprint(engine);
    if (!fp) {
        printf("Error: No identity loaded\n");
        return -1;
    }

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_get_registered_name(engine, on_display_name, &wait);
    int result = cli_wait_for(&wait);

    if (result != 0) {
        printf("Error: Failed to get name: %s\n", dna_engine_error_string(result));
        cli_wait_destroy(&wait);
        return result;
    }

    if (strlen(wait.display_name) > 0) {
        printf("Registered name: %s\n", wait.display_name);
    } else {
        printf("No name registered. Use 'register <name>' to register one.\n");
    }

    cli_wait_destroy(&wait);
    return 0;
}

int cmd_profile(dna_engine_t *engine, const char *field, const char *value) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    const char *fp = dna_engine_get_fingerprint(engine);
    if (!fp) {
        printf("Error: No identity loaded\n");
        return -1;
    }

    cli_wait_t wait;
    cli_wait_init(&wait);

    /* If updating profile */
    if (field && value) {
        /* First get current profile */
        dna_engine_get_profile(engine, on_profile, &wait);
        int result = cli_wait_for(&wait);

        if (result != 0 || !wait.profile) {
            printf("Error: Failed to get profile\n");
            cli_wait_destroy(&wait);
            return -1;
        }

        /* Update field */
        dna_profile_t *profile = wait.profile;
        if (strcmp(field, "bio") == 0) {
            strncpy(profile->bio, value, sizeof(profile->bio) - 1);
        } else if (strcmp(field, "location") == 0) {
            strncpy(profile->location, value, sizeof(profile->location) - 1);
        } else if (strcmp(field, "website") == 0) {
            strncpy(profile->website, value, sizeof(profile->website) - 1);
        } else if (strcmp(field, "telegram") == 0) {
            strncpy(profile->telegram, value, sizeof(profile->telegram) - 1);
        } else if (strcmp(field, "twitter") == 0) {
            strncpy(profile->twitter, value, sizeof(profile->twitter) - 1);
        } else if (strcmp(field, "github") == 0) {
            strncpy(profile->github, value, sizeof(profile->github) - 1);
        } else if (strcmp(field, "avatar") == 0) {
            /* Value is a file path — read, base64-encode, and set */
            FILE *avatar_file = fopen(value, "rb");
            if (!avatar_file) {
                printf("Error: Cannot open avatar file: %s\n", value);
                free(wait.profile);
                cli_wait_destroy(&wait);
                return -1;
            }
            fseek(avatar_file, 0, SEEK_END);
            long fsize = ftell(avatar_file);
            fseek(avatar_file, 0, SEEK_SET);
            if (fsize <= 0 || fsize > 15000) {
                printf("Error: Avatar file too large (%ld bytes, max ~15KB). Resize to 64x64 first.\n", fsize);
                fclose(avatar_file);
                free(wait.profile);
                cli_wait_destroy(&wait);
                return -1;
            }
            uint8_t *raw = malloc((size_t)fsize);
            if (!raw || fread(raw, 1, (size_t)fsize, avatar_file) != (size_t)fsize) {
                printf("Error: Failed to read avatar file\n");
                free(raw);
                fclose(avatar_file);
                free(wait.profile);
                cli_wait_destroy(&wait);
                return -1;
            }
            fclose(avatar_file);
            /* Base64 encode */
            static const char b64chars[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            size_t b64len = 4 * (((size_t)fsize + 2) / 3);
            if (b64len >= sizeof(profile->avatar_base64)) {
                printf("Error: Base64 too large for avatar field\n");
                free(raw);
                free(wait.profile);
                cli_wait_destroy(&wait);
                return -1;
            }
            char *out = profile->avatar_base64;
            size_t j = 0;
            for (size_t bi = 0; bi < (size_t)fsize; bi += 3) {
                uint32_t n24 = ((uint32_t)raw[bi]) << 16;
                if (bi + 1 < (size_t)fsize) n24 |= ((uint32_t)raw[bi + 1]) << 8;
                if (bi + 2 < (size_t)fsize) n24 |= (uint32_t)raw[bi + 2];
                out[j++] = b64chars[(n24 >> 18) & 0x3F];
                out[j++] = b64chars[(n24 >> 12) & 0x3F];
                out[j++] = (bi + 1 < (size_t)fsize) ? b64chars[(n24 >> 6) & 0x3F] : '=';
                out[j++] = (bi + 2 < (size_t)fsize) ? b64chars[n24 & 0x3F] : '=';
            }
            out[j] = '\0';
            free(raw);
            printf("Avatar loaded: %ld bytes -> %zu base64 chars\n", fsize, j);
        } else {
            printf("Unknown field: %s\n", field);
            printf("Valid fields: bio, location, website, telegram, twitter, github, avatar\n");
            free(wait.profile);
            cli_wait_destroy(&wait);
            return -1;
        }

        /* Reset wait and update */
        wait.done = false;
        dna_engine_update_profile(engine, profile, on_completion, &wait);
        result = cli_wait_for(&wait);
        free(wait.profile);
        cli_wait_destroy(&wait);

        if (result != 0) {
            printf("Error: Failed to update profile: %s\n", dna_engine_error_string(result));
            return result;
        }

        printf("Profile updated: %s = %s\n", field, value);
        return 0;
    }

    /* Show profile */
    dna_engine_get_profile(engine, on_profile, &wait);
    int result = cli_wait_for(&wait);

    if (result != 0) {
        printf("Error: Failed to get profile: %s\n", dna_engine_error_string(result));
        cli_wait_destroy(&wait);
        return result;
    }

    if (wait.profile) {
        printf("\nProfile:\n");
        /* NOTE: display_name removed in v0.6.24 - name comes from registered_name */
        if (strlen(wait.profile->bio) > 0)
            printf("  Bio:      %s\n", wait.profile->bio);
        if (strlen(wait.profile->location) > 0)
            printf("  Location: %s\n", wait.profile->location);
        if (strlen(wait.profile->website) > 0)
            printf("  Website:  %s\n", wait.profile->website);
        if (strlen(wait.profile->telegram) > 0)
            printf("  Telegram: %s\n", wait.profile->telegram);
        if (strlen(wait.profile->twitter) > 0)
            printf("  Twitter:  %s\n", wait.profile->twitter);
        if (strlen(wait.profile->github) > 0)
            printf("  GitHub:   %s\n", wait.profile->github);
        if (strlen(wait.profile->backbone) > 0)
            printf("  Backbone: %s\n", wait.profile->backbone);
        if (strlen(wait.profile->eth) > 0)
            printf("  ETH:      %s\n", wait.profile->eth);
        if (strlen(wait.profile->sol) > 0)
            printf("  SOL:      %s\n", wait.profile->sol);
        if (strlen(wait.profile->trx) > 0)
            printf("  TRX:      %s\n", wait.profile->trx);
        if (strlen(wait.profile->bsc) > 0)
            printf("  BSC:      %s\n", wait.profile->bsc);
        printf("\n");
        free(wait.profile);
    } else {
        printf("No profile data.\n");
    }

    cli_wait_destroy(&wait);
    return 0;
}

int cmd_lookup_profile(dna_engine_t *engine, const char *identifier) {
    (void)engine;  /* Not needed - uses DHT singleton directly */

    if (!identifier || strlen(identifier) == 0) {
        printf("Error: Name or fingerprint required\n");
        return -1;
    }

    if (!nodus_ops_is_ready()) {
        printf("Error: DHT not initialized\n");
        return -1;
    }

    printf("Looking up profile for '%s'...\n", identifier);

    /* Lookup identity from DHT (handles both name and fingerprint) */
    dna_unified_identity_t *identity = NULL;
    int ret = dht_keyserver_lookup(identifier, &identity);

    if (ret == -2) {
        printf("Error: Identity not found in DHT\n");
        return -1;
    }

    if (ret != 0 || !identity) {
        printf("Error: Failed to lookup identity (error %d)\n", ret);
        return -1;
    }

    /* Print profile info */
    printf("\n========================================\n");

    /* Compute fingerprint from pubkey */
    char fingerprint[129];
    dna_compute_fingerprint(identity->dilithium_pubkey, fingerprint);
    printf("Fingerprint: %s\n", fingerprint);

    printf("Name: %s\n", identity->has_registered_name ? identity->registered_name : "(none)");
    printf("Registered: %lu\n", (unsigned long)identity->name_registered_at);
    printf("Expires: %lu\n", (unsigned long)identity->name_expires_at);
    printf("Version: %u\n", identity->version);
    printf("Timestamp: %lu\n", (unsigned long)identity->timestamp);

    printf("\n--- Wallet Addresses ---\n");
    if (identity->wallets.backbone[0])
        printf("Backbone: %s\n", identity->wallets.backbone);
    if (identity->wallets.eth[0])
        printf("Ethereum: %s\n", identity->wallets.eth);
    if (identity->wallets.sol[0])
        printf("Solana: %s\n", identity->wallets.sol);
    if (identity->wallets.trx[0])
        printf("TRON: %s\n", identity->wallets.trx);
    if (identity->wallets.bsc[0])
        printf("BSC: %s\n", identity->wallets.bsc);

    printf("\n--- Social Links ---\n");
    if (identity->socials.x[0])
        printf("X: %s\n", identity->socials.x);
    if (identity->socials.telegram[0])
        printf("Telegram: %s\n", identity->socials.telegram);
    if (identity->socials.github[0])
        printf("GitHub: %s\n", identity->socials.github);

    printf("\n--- Profile ---\n");
    if (identity->bio[0])
        printf("Bio: %s\n", identity->bio);
    else
        printf("(no bio)\n");

    printf("\n--- Avatar ---\n");
    if (identity->avatar_base64[0] != '\0') {
        size_t avatar_len = strlen(identity->avatar_base64);
        printf("Avatar: %zu bytes (base64)\n", avatar_len);
    } else {
        printf("(no avatar)\n");
    }

    printf("========================================\n\n");

    dna_identity_free(identity);
    return 0;
}

/* ============================================================================
 * CONTACT COMMANDS
 * ============================================================================ */

int cmd_contacts(dna_engine_t *engine) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    const char *fp = dna_engine_get_fingerprint(engine);
    if (!fp) {
        printf("Error: No identity loaded\n");
        return -1;
    }

    /* Refresh presence before listing contacts */
    cli_wait_t pw;
    cli_wait_init(&pw);
    dna_engine_refresh_presence(engine, on_completion, &pw);
    cli_wait_for(&pw);
    cli_wait_destroy(&pw);

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_get_contacts(engine, on_contacts_listed, &wait);
    int result = cli_wait_for(&wait);

    if (result != 0) {
        printf("Error: Failed to get contacts: %s\n", dna_engine_error_string(result));
        cli_wait_destroy(&wait);
        return result;
    }

    if (wait.contact_count == 0) {
        printf("No contacts. Use 'contact request <fp>' to send a contact request.\n");
    } else {
        printf("\nContacts (%d):\n", wait.contact_count);
        for (int i = 0; i < wait.contact_count; i++) {
            printf("  %d. %s\n", i + 1, wait.contacts[i].display_name);
            printf("     Fingerprint: %.32s...\n", wait.contacts[i].fingerprint);
            if (wait.contacts[i].is_online) {
                printf("     Status: ONLINE\n");
            } else if (wait.contacts[i].last_seen > 0) {
                time_t ls = (time_t)wait.contacts[i].last_seen;
                struct tm *tm = localtime(&ls);
                char tbuf[64];
                strftime(tbuf, sizeof(tbuf), "%Y-%m-%d %H:%M:%S", tm);
                time_t ago = time(NULL) - ls;
                if (ago < 60)
                    printf("     Last seen: %s (%llds ago)\n", tbuf, (long long)ago);
                else if (ago < 3600)
                    printf("     Last seen: %s (%lldm ago)\n", tbuf, (long long)(ago / 60));
                else if (ago < 86400)
                    printf("     Last seen: %s (%lldh ago)\n", tbuf, (long long)(ago / 3600));
                else
                    printf("     Last seen: %s (%lldd ago)\n", tbuf, (long long)(ago / 86400));
            } else {
                printf("     Status: offline\n");
            }
        }
        free(wait.contacts);
        printf("\n");
    }

    cli_wait_destroy(&wait);
    return 0;
}

int cmd_request(dna_engine_t *engine, const char *identifier, const char *message);

int cmd_add_contact(dna_engine_t *engine, const char *identifier) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    const char *fp = dna_engine_get_fingerprint(engine);
    if (!fp) {
        printf("Error: No identity loaded\n");
        return -1;
    }

    if (!identifier || strlen(identifier) == 0) {
        printf("Error: Name or fingerprint required\n");
        return -1;
    }

    printf("Adding contact '%s'...\n", identifier);

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_add_contact(engine, identifier, on_completion, &wait);
    int result = cli_wait_for(&wait);
    cli_wait_destroy(&wait);

    if (result != 0) {
        printf("Error: Failed to add contact: %s\n", dna_engine_error_string(result));
        return result;
    }

    printf("Contact added successfully!\n");

    /* Also send a contact request so the other side knows about us */
    printf("Sending contact request...\n");
    cmd_request(engine, identifier, NULL);

    return 0;
}

int cmd_remove_contact(dna_engine_t *engine, const char *fingerprint) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    if (!fingerprint || strlen(fingerprint) == 0) {
        printf("Error: Fingerprint required\n");
        return -1;
    }

    printf("Removing contact %.16s...\n", fingerprint);

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_remove_contact(engine, fingerprint, on_completion, &wait);
    int result = cli_wait_for(&wait);
    cli_wait_destroy(&wait);

    if (result != 0) {
        printf("Error: Failed to remove contact: %s\n", dna_engine_error_string(result));
        return result;
    }

    printf("Contact removed successfully!\n");
    return 0;
}

int cmd_request(dna_engine_t *engine, const char *identifier, const char *message) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    const char *fp = dna_engine_get_fingerprint(engine);
    if (!fp) {
        printf("Error: No identity loaded\n");
        return -1;
    }

    if (!identifier || strlen(identifier) == 0) {
        printf("Error: Name or fingerprint required\n");
        return -1;
    }

    /* Resolve name to fingerprint if needed */
    char resolved_fp[129] = {0};
    size_t id_len = strlen(identifier);

    if (id_len == 128) {
        /* Already a fingerprint */
        strncpy(resolved_fp, identifier, 128);
    } else {
        /* Assume it's a name - resolve via DHT lookup */
        printf("Resolving name '%s'...\n", identifier);

        cli_wait_t lookup_wait;
        cli_wait_init(&lookup_wait);

        dna_engine_lookup_name(engine, identifier, on_display_name, &lookup_wait);
        int lookup_result = cli_wait_for(&lookup_wait);

        if (lookup_result != 0 || strlen(lookup_wait.display_name) == 0) {
            printf("Error: Name '%s' not found in DHT\n", identifier);
            cli_wait_destroy(&lookup_wait);
            return -1;
        }

        strncpy(resolved_fp, lookup_wait.display_name, 128);
        cli_wait_destroy(&lookup_wait);
        printf("Resolved to: %.16s...\n", resolved_fp);
    }

    printf("Sending contact request to %.16s...\n", resolved_fp);

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_send_contact_request(engine, resolved_fp, message, on_completion, &wait);
    int result = cli_wait_for(&wait);
    cli_wait_destroy(&wait);

    if (result != 0) {
        printf("Error: Failed to send request: %s\n", dna_engine_error_string(result));
        return result;
    }

    /* Wait for DHT put to propagate (async operation) */
    printf("Waiting for DHT propagation...\n");
    struct timespec ts = {2, 0};  /* 2 seconds */
    nanosleep(&ts, NULL);

    printf("Contact request sent successfully!\n");
    return 0;
}

int cmd_requests(dna_engine_t *engine) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    const char *fp = dna_engine_get_fingerprint(engine);
    if (!fp) {
        printf("Error: No identity loaded\n");
        return -1;
    }

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_get_contact_requests(engine, on_requests_listed, &wait);
    int result = cli_wait_for(&wait);

    if (result != 0) {
        printf("Error: Failed to get requests: %s\n", dna_engine_error_string(result));
        cli_wait_destroy(&wait);
        return result;
    }

    if (wait.request_count == 0) {
        printf("No pending contact requests.\n");
    } else {
        printf("\nPending contact requests (%d):\n", wait.request_count);
        for (int i = 0; i < wait.request_count; i++) {
            printf("  %d. %s\n", i + 1, wait.requests[i].display_name);
            printf("     Fingerprint: %.32s...\n", wait.requests[i].fingerprint);
            if (strlen(wait.requests[i].message) > 0) {
                printf("     Message: %s\n", wait.requests[i].message);
            }
        }
        free(wait.requests);
        printf("\nUse 'approve <fingerprint>' to accept a request.\n\n");
    }

    cli_wait_destroy(&wait);
    return 0;
}

int cmd_check_inbox(dna_engine_t *engine, const char *identifier) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    /* Resolve name to fingerprint if needed */
    char resolved_fp[129] = {0};
    if (strlen(identifier) == 128) {
        strncpy(resolved_fp, identifier, 128);
    } else {
        printf("Resolving name '%s'...\n", identifier);
        cli_wait_t lookup_wait;
        cli_wait_init(&lookup_wait);
        dna_engine_lookup_name(engine, identifier, on_display_name, &lookup_wait);
        int lr = cli_wait_for(&lookup_wait);
        if (lr != 0 || strlen(lookup_wait.display_name) == 0) {
            printf("Error: Name '%s' not found\n", identifier);
            cli_wait_destroy(&lookup_wait);
            return -1;
        }
        strncpy(resolved_fp, lookup_wait.display_name, 128);
        cli_wait_destroy(&lookup_wait);
        printf("Resolved to: %.16s...\n", resolved_fp);
    }

    /* Directly call dht_fetch_contact_requests with this fingerprint */
    printf("Checking inbox for %.16s...\n", resolved_fp);
    dht_contact_request_t *requests = NULL;
    size_t count = 0;
    int rc = dht_fetch_contact_requests(resolved_fp, &requests, &count);
    printf("dht_fetch_contact_requests: rc=%d count=%zu\n", rc, count);

    for (size_t i = 0; i < count; i++) {
        printf("  [%zu] from: %.32s... name='%s' msg='%s'\n",
               i, requests[i].sender_fingerprint,
               requests[i].sender_name, requests[i].message);
    }

    if (requests) free(requests);
    return 0;
}

int cmd_approve(dna_engine_t *engine, const char *fingerprint) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    if (!fingerprint || strlen(fingerprint) == 0) {
        printf("Error: Fingerprint required\n");
        return -1;
    }

    printf("Approving contact request from %.16s...\n", fingerprint);

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_approve_contact_request(engine, fingerprint, on_completion, &wait);
    int result = cli_wait_for(&wait);
    cli_wait_destroy(&wait);

    if (result != 0) {
        printf("Error: Failed to approve request: %s\n", dna_engine_error_string(result));
        return result;
    }

    printf("Contact request approved! They are now a contact.\n");
    return 0;
}

/* ============================================================================
 * MESSAGING COMMANDS
 * ============================================================================ */

int cmd_messages(dna_engine_t *engine, const char *identifier) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    const char *fp = dna_engine_get_fingerprint(engine);
    if (!fp) {
        printf("Error: No identity loaded\n");
        return -1;
    }

    if (!identifier || strlen(identifier) == 0) {
        printf("Error: Contact name or fingerprint required\n");
        return -1;
    }

    /* Resolve name to fingerprint if needed */
    char resolved_fp[129] = {0};
    size_t id_len = strlen(identifier);

    if (id_len == 128) {
        /* Already a fingerprint */
        strncpy(resolved_fp, identifier, 128);
    } else {
        /* Assume it's a name - resolve via DHT lookup */
        cli_wait_t lookup_wait;
        cli_wait_init(&lookup_wait);

        dna_engine_lookup_name(engine, identifier, on_display_name, &lookup_wait);
        int lookup_result = cli_wait_for(&lookup_wait);

        if (lookup_result != 0 || strlen(lookup_wait.display_name) == 0) {
            printf("Error: Name '%s' not found in DHT\n", identifier);
            cli_wait_destroy(&lookup_wait);
            return -1;
        }

        strncpy(resolved_fp, lookup_wait.display_name, 128);
        cli_wait_destroy(&lookup_wait);
    }

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_get_conversation(engine, resolved_fp, on_messages_listed, &wait);
    int result = cli_wait_for(&wait);

    if (result != 0) {
        printf("Error: Failed to get messages: %s\n", dna_engine_error_string(result));
        cli_wait_destroy(&wait);
        return result;
    }

    if (wait.message_count == 0) {
        printf("No messages with this contact.\n");
    } else {
        printf("\nConversation with %.16s... (%d messages):\n\n", resolved_fp, wait.message_count);
        for (int i = 0; i < wait.message_count; i++) {
            time_t ts = (time_t)wait.messages[i].timestamp;
            char time_str[32];
            struct tm tm_buf;
            if (safe_localtime(&ts, &tm_buf)) {
                strftime(time_str, sizeof(time_str), "%Y-%m-%d %H:%M", &tm_buf);
            } else {
                strncpy(time_str, "0000-00-00 00:00", sizeof(time_str));
            }

            const char *direction = wait.messages[i].is_outgoing ? ">>>" : "<<<";
            printf("[%s] %s %s\n", time_str, direction,
                   wait.messages[i].plaintext ? wait.messages[i].plaintext : "(empty)");

            if (wait.messages[i].plaintext) {
                free(wait.messages[i].plaintext);
            }
        }
        free(wait.messages);
        printf("\n");
    }

    cli_wait_destroy(&wait);
    return 0;
}

int cmd_check_offline(dna_engine_t *engine) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    const char *fp = dna_engine_get_fingerprint(engine);
    if (!fp) {
        printf("Error: No identity loaded\n");
        return -1;
    }

    printf("Checking for offline messages...\n");

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_check_offline_messages(engine, on_completion, &wait);
    int result = cli_wait_for(&wait);
    cli_wait_destroy(&wait);

    if (result != 0) {
        printf("Error: Failed to check offline messages: %s\n", dna_engine_error_string(result));
        return result;
    }

    printf("Offline message check complete.\n");
    return 0;
}

/* Keep CLI alive while listening */
static volatile bool g_listening = true;

static void listen_signal_handler(int sig) {
    (void)sig;
    g_listening = false;
    printf("\nStopping listener...\n");
}

/* Event callback for listen mode — prints messages in real-time */
static void listen_event_handler(const dna_event_t *event, void *user_data) {
    (void)user_data;
    if (!event) return;

    time_t now = time(NULL);
    struct tm *tm = localtime(&now);
    char timestr[16];
    strftime(timestr, sizeof(timestr), "%H:%M:%S", tm);

    switch (event->type) {
        case DNA_EVENT_MESSAGE_RECEIVED: {
            const dna_message_t *msg = &event->data.message_received.message;
            if (msg->is_outgoing) break; /* skip our own messages */
            printf("\n[%s] 💬 %.16s...:\n  %s\n\n> ",
                   timestr,
                   msg->sender,
                   msg->plaintext ? msg->plaintext : "(empty)");
            fflush(stdout);
            break;
        }
        case DNA_EVENT_CHANNEL_NEW_POST: {
            printf("\n[%s] 📢 Channel %.8s... post by %.16s...\n> ",
                   timestr,
                   event->data.channel_new_post.channel_uuid,
                   event->data.channel_new_post.author_fingerprint);
            fflush(stdout);
            break;
        }
        case DNA_EVENT_GROUP_MESSAGE_RECEIVED: {
            printf("\n[%s] 👥 Group message received\n> ",
                   timestr);
            fflush(stdout);
            break;
        }
        case DNA_EVENT_CONTACT_REQUEST_RECEIVED: {
            printf("\n[%s] 🤝 Contact request from %.16s...\n> ",
                   timestr,
                   event->data.contact_request_received.request.fingerprint);
            fflush(stdout);
            break;
        }
        case DNA_EVENT_CONTACT_ONLINE: {
            printf("\n[%s] 🟢 %.16s... online\n> ",
                   timestr,
                   event->data.contact_status.fingerprint);
            fflush(stdout);
            break;
        }
        case DNA_EVENT_DHT_CONNECTED:
            printf("\n[%s] ✅ DHT connected\n> ", timestr);
            fflush(stdout);
            break;
        case DNA_EVENT_DHT_DISCONNECTED:
            printf("\n[%s] ❌ DHT disconnected\n> ", timestr);
            fflush(stdout);
            break;
        default:
            break;
    }
}

int cmd_listen(dna_engine_t *engine) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    const char *fp = dna_engine_get_fingerprint(engine);
    if (!fp) {
        printf("Error: No identity loaded\n");
        return -1;
    }

    /* Register event callback for real-time display */
    dna_engine_set_event_callback(engine, listen_event_handler, NULL);

    printf("Subscribing to contacts' outboxes for push notifications...\n");

    /* Start listeners for all contacts */
    int count = dna_engine_listen_all_contacts(engine);
    if (count < 0) {
        printf("Error: Failed to start listeners\n");
        return -1;
    }

    printf("Listening to %d contact(s). Press Ctrl+C to stop.\n", count);
    printf("Incoming messages will be displayed in real-time.\n\n> ");
    fflush(stdout);

    /* Set up signal handler */
    g_listening = true;
    signal(SIGINT, listen_signal_handler);
    signal(SIGTERM, listen_signal_handler);

    /* Keep running until interrupted */
    while (g_listening) {
        struct timespec ts = {.tv_sec = 1, .tv_nsec = 0};
        nanosleep(&ts, NULL);
    }

    /* Cancel all listeners */
    dna_engine_cancel_all_outbox_listeners(engine);
    dna_engine_set_event_callback(engine, NULL, NULL);
    printf("Listeners cancelled.\n");

    return 0;
}

/* ============================================================================
 * WALLET COMMANDS
 * ============================================================================ */

/* Ensure wallets are loaded (required before balance/send/transactions) */
static int ensure_wallets_loaded(dna_engine_t *engine) {
    cli_wait_t wait;
    cli_wait_init(&wait);
    dna_engine_list_wallets(engine, on_wallets_listed, &wait);
    int result = cli_wait_for(&wait);
    if (wait.wallets) free(wait.wallets);
    cli_wait_destroy(&wait);
    return result;
}

int cmd_wallets(dna_engine_t *engine) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_list_wallets(engine, on_wallets_listed, &wait);
    int result = cli_wait_for(&wait);

    if (result != 0) {
        printf("Error: Failed to list wallets: %s\n", dna_engine_error_string(result));
        cli_wait_destroy(&wait);
        return result;
    }

    if (wait.wallet_count == 0) {
        printf("No wallets found.\n");
    } else {
        for (int i = 0; i < wait.wallet_count; i++) {
            /* Map sig_type to network name */
            const char *network;
            switch (wait.wallets[i].sig_type) {
                case 100: network = "Ethereum"; break;
                case 101: network = "Solana";   break;
                case 102: network = "Tron";     break;
                case 103: network = "BSC";      break;
                default:  network = "Cellframe"; break;
            }

            printf("\n%d. %s\n", i, network);
            printf("   Address: %s\n", wait.wallets[i].address);

            /* Auto-fetch balances for this wallet */
            cli_wait_t bwait;
            cli_wait_init(&bwait);
            dna_engine_get_balances(engine, i, on_balances_listed, &bwait);
            int brc = cli_wait_for(&bwait);

            if (brc == 0 && bwait.balance_count > 0) {
                printf("   Balance: ");
                for (int j = 0; j < bwait.balance_count; j++) {
                    if (j > 0) printf(", ");
                    printf("%s %s", bwait.balances[j].balance, bwait.balances[j].token);
                }
                printf("\n");
                free(bwait.balances);
            } else {
                printf("   Balance: (unavailable)\n");
            }
            cli_wait_destroy(&bwait);
        }
        free(wait.wallets);
        printf("\n");
    }

    cli_wait_destroy(&wait);
    return 0;
}

int cmd_balance(dna_engine_t *engine, int wallet_index) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    if (wallet_index < 0) {
        printf("Error: Invalid wallet index\n");
        return -1;
    }

    /* Ensure wallets are loaded (sets wallets_loaded in engine) */
    ensure_wallets_loaded(engine);

    printf("Getting balances for wallet %d...\n", wallet_index);

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_get_balances(engine, wallet_index, on_balances_listed, &wait);
    int result = cli_wait_for(&wait);

    if (result != 0) {
        printf("Error: Failed to get balances: %s\n", dna_engine_error_string(result));
        cli_wait_destroy(&wait);
        return result;
    }

    if (wait.balance_count == 0) {
        printf("No balances found.\n");
    } else {
        printf("\nBalances:\n");
        for (int i = 0; i < wait.balance_count; i++) {
            printf("  %s %s (%s)\n",
                   wait.balances[i].balance,
                   wait.balances[i].token,
                   wait.balances[i].network);
        }
        free(wait.balances);
        printf("\n");
    }

    cli_wait_destroy(&wait);
    return 0;
}

/* ============================================================================
 * PRESENCE COMMANDS
 * ============================================================================ */

int cmd_online(dna_engine_t *engine, const char *fingerprint) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    if (!fingerprint || strlen(fingerprint) == 0) {
        printf("Error: Fingerprint required\n");
        return -1;
    }

    bool online = dna_engine_is_peer_online(engine, fingerprint);
    printf("Peer %.16s... is %s\n", fingerprint, online ? "ONLINE" : "OFFLINE");

    return 0;
}

/* ============================================================================
 * VERSION COMMANDS
 * ============================================================================ */

int cmd_publish_version(dna_engine_t *engine,
                        const char *lib_ver, const char *lib_min,
                        const char *app_ver, const char *app_min,
                        const char *nodus_ver, const char *nodus_min) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    const char *fp = dna_engine_get_fingerprint(engine);
    if (!fp) {
        printf("Error: No identity loaded. Use 'load' first.\n");
        return -1;
    }

    if (!lib_ver || !app_ver || !nodus_ver) {
        printf("Error: All version parameters required\n");
        return -1;
    }

    printf("Publishing version info to DHT...\n");
    printf("  Library: %s (min: %s)\n", lib_ver, lib_min ? lib_min : lib_ver);
    printf("  App:     %s (min: %s)\n", app_ver, app_min ? app_min : app_ver);
    printf("  Nodus:   %s (min: %s)\n", nodus_ver, nodus_min ? nodus_min : nodus_ver);
    printf("  Publisher: %.16s...\n", fp);

    int result = dna_engine_publish_version(
        engine,
        lib_ver, lib_min,
        app_ver, app_min,
        nodus_ver, nodus_min
    );

    if (result != 0) {
        printf("Error: Failed to publish version: %s\n", dna_engine_error_string(result));
        return result;
    }

    /* Wait for DHT propagation */
    printf("Waiting for DHT propagation...\n");
    struct timespec ts = {.tv_sec = 3, .tv_nsec = 0};
    nanosleep(&ts, NULL);

    printf("✓ Version info published successfully!\n");
    return 0;
}

int cmd_check_version(dna_engine_t *engine) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    printf("Checking version info from DHT...\n");

    dna_version_check_result_t result;
    int check_result = dna_engine_check_version_dht(engine, &result);

    if (check_result == -2) {
        printf("No version info found in DHT.\n");
        printf("Use 'publish-version' to publish version info.\n");
        return 0;
    }

    if (check_result != 0) {
        printf("Error: Failed to check version: %s\n", dna_engine_error_string(check_result));
        return check_result;
    }

    /* Get local library version for comparison */
    const char *local_lib = dna_engine_get_version();

    printf("\nVersion Info from DHT:\n");
    printf("  Library: %s (min: %s)", result.info.library_current, result.info.library_minimum);
    if (result.library_update_available) {
        printf(" [UPDATE AVAILABLE - local: %s]", local_lib);
    } else {
        printf(" [local: %s]", local_lib);
    }
    printf("\n");

    printf("  App:     %s (min: %s)", result.info.app_current, result.info.app_minimum);
    if (result.app_update_available) {
        printf(" [UPDATE AVAILABLE]");
    }
    printf("\n");

    printf("  Nodus:   %s (min: %s)", result.info.nodus_current, result.info.nodus_minimum);
    if (result.nodus_update_available) {
        printf(" [UPDATE AVAILABLE]");
    }
    printf("\n");

    if (result.info.published_at > 0) {
        time_t ts = (time_t)result.info.published_at;
        char time_str[32];
        struct tm tm_buf;
        if (safe_gmtime(&ts, &tm_buf)) {
            strftime(time_str, sizeof(time_str), "%Y-%m-%d %H:%M UTC", &tm_buf);
        } else {
            strncpy(time_str, "0000-00-00 00:00 UTC", sizeof(time_str));
        }
        printf("  Published: %s\n", time_str);
    }

    if (strlen(result.info.publisher) > 0) {
        printf("  Publisher: %.16s...\n", result.info.publisher);
    }

    return 0;
}

/* ============================================================================
 * DHT DEBUG COMMANDS
 * ============================================================================ */

#include "dht/core/dht_bootstrap_registry.h"

int cmd_bootstrap_registry(dna_engine_t *engine) {
    (void)engine;  /* Not needed, uses singleton */

    printf("Fetching bootstrap registry from DHT...\n\n");

    if (!nodus_messenger_is_initialized()) {
        printf("Error: DHT not initialized\n");
        return -1;
    }

    /* Wait for DHT to be ready */
    if (!nodus_messenger_is_ready()) {
        printf("Waiting for DHT connection...\n");
        if (!nodus_messenger_wait_for_ready(5000)) {
            printf("Error: DHT not connected\n");
            return -1;
        }
    }

    bootstrap_registry_t registry;
    memset(&registry, 0, sizeof(registry));

    int ret = dht_bootstrap_registry_fetch(&registry);

    if (ret != 0) {
        printf("Error: Failed to fetch bootstrap registry (error: %d)\n", ret);
        printf("\nPossible causes:\n");
        printf("  - Bootstrap nodes not registered in DHT\n");
        printf("  - DHT network connectivity issue\n");
        printf("  - Registry key mismatch\n");
        return ret;
    }

    if (registry.node_count == 0) {
        printf("Registry is empty (no nodes registered)\n");
        return 0;
    }

    printf("Found %zu bootstrap nodes:\n\n", registry.node_count);
    printf("%-18s %-6s %-10s %-12s %-12s %s\n",
           "IP", "PORT", "VERSION", "UPTIME", "LAST_SEEN", "NODE_ID");
    printf("%-18s %-6s %-10s %-12s %-12s %s\n",
           "------------------", "------", "----------", "------------", "------------", "--------------------");

    time_t now = time(NULL);

    for (size_t i = 0; i < registry.node_count; i++) {
        bootstrap_node_entry_t *node = &registry.nodes[i];

        /* Calculate time since last seen */
        int64_t age_sec = (int64_t)(now - node->last_seen);
        char age_str[32];
        if (age_sec < 0) {
            snprintf(age_str, sizeof(age_str), "future?");
        } else if (age_sec < 60) {
            snprintf(age_str, sizeof(age_str), "%llds ago", (long long)age_sec);
        } else if (age_sec < 3600) {
            snprintf(age_str, sizeof(age_str), "%lldm ago", (long long)(age_sec / 60));
        } else if (age_sec < 86400) {
            snprintf(age_str, sizeof(age_str), "%lldh ago", (long long)(age_sec / 3600));
        } else {
            snprintf(age_str, sizeof(age_str), "%lldd ago", (long long)(age_sec / 86400));
        }

        /* Format uptime */
        char uptime_str[32];
        if (node->uptime < 60) {
            snprintf(uptime_str, sizeof(uptime_str), "%llus", (unsigned long long)node->uptime);
        } else if (node->uptime < 3600) {
            snprintf(uptime_str, sizeof(uptime_str), "%llum", (unsigned long long)(node->uptime / 60));
        } else if (node->uptime < 86400) {
            snprintf(uptime_str, sizeof(uptime_str), "%lluh", (unsigned long long)(node->uptime / 3600));
        } else {
            snprintf(uptime_str, sizeof(uptime_str), "%llud", (unsigned long long)(node->uptime / 86400));
        }

        /* Status indicator */
        const char *status = (age_sec < DHT_BOOTSTRAP_STALE_TIMEOUT) ? "✓" : "✗";

        printf("%s %-17s %-6d %-10s %-12s %-12s %s\n",
               status,
               node->ip,
               node->port,
               node->version,
               uptime_str,
               age_str,
               node->node_id);
    }

    /* Filter and show active count */
    dht_bootstrap_registry_filter_active(&registry);
    printf("\nActive nodes (< %d min old): %zu\n",
           DHT_BOOTSTRAP_STALE_TIMEOUT / 60, registry.node_count);

    return 0;
}

/* ============================================================================
 * GROUP COMMANDS (GEK System)
 * ============================================================================ */

/* Callback storage for group operations */
typedef struct {
    cli_wait_t wait;
    dna_group_t *groups;
    int group_count;
    char group_uuid[37];
} cli_group_wait_t;

static void on_groups_list(dna_request_id_t request_id, int error,
                           dna_group_t *groups, int count, void *user_data) {
    (void)request_id;
    cli_group_wait_t *ctx = (cli_group_wait_t *)user_data;

    pthread_mutex_lock(&ctx->wait.mutex);
    ctx->wait.result = error;
    if (error == 0 && groups && count > 0) {
        ctx->groups = malloc(sizeof(dna_group_t) * count);
        if (ctx->groups) {
            memcpy(ctx->groups, groups, sizeof(dna_group_t) * count);
            ctx->group_count = count;
        }
        free(groups);  /* Free original from engine */
    }
    ctx->wait.done = true;
    pthread_cond_signal(&ctx->wait.cond);
    pthread_mutex_unlock(&ctx->wait.mutex);
}

static void on_group_created(dna_request_id_t request_id, int error,
                             const char *group_uuid, void *user_data) {
    (void)request_id;
    cli_group_wait_t *ctx = (cli_group_wait_t *)user_data;

    pthread_mutex_lock(&ctx->wait.mutex);
    ctx->wait.result = error;
    if (error == 0 && group_uuid) {
        strncpy(ctx->group_uuid, group_uuid, sizeof(ctx->group_uuid) - 1);
        ctx->group_uuid[sizeof(ctx->group_uuid) - 1] = '\0';
    }
    ctx->wait.done = true;
    pthread_cond_signal(&ctx->wait.cond);
    pthread_mutex_unlock(&ctx->wait.mutex);
}

static void on_group_message_sent(dna_request_id_t request_id, int error, void *user_data) {
    (void)request_id;
    cli_wait_t *wait = (cli_wait_t *)user_data;

    pthread_mutex_lock(&wait->mutex);
    wait->result = error;
    wait->done = true;
    pthread_cond_signal(&wait->cond);
    pthread_mutex_unlock(&wait->mutex);
}

/**
 * Check if string looks like a UUID (36 chars with dashes)
 */
static bool is_uuid_format(const char *str) {
    if (!str || strlen(str) != 36) return false;
    /* Check format: xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx */
    for (int i = 0; i < 36; i++) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (str[i] != '-') return false;
        } else {
            if (!isxdigit((unsigned char)str[i])) return false;
        }
    }
    return true;
}

/**
 * Resolve group name or UUID to UUID
 * If input is already a UUID, returns it. Otherwise searches by name.
 * Returns 0 on success with uuid_out filled, -1 on error.
 */
static int resolve_group_identifier(dna_engine_t *engine, const char *name_or_uuid, char *uuid_out) {
    if (!engine || !name_or_uuid || !uuid_out) return -1;

    /* If already a UUID, just copy it */
    if (is_uuid_format(name_or_uuid)) {
        strncpy(uuid_out, name_or_uuid, 36);
        uuid_out[36] = '\0';
        return 0;
    }

    /* Otherwise, look up by name */
    cli_group_wait_t ctx = {0};
    cli_wait_init(&ctx.wait);
    ctx.groups = NULL;
    ctx.group_count = 0;

    dna_request_id_t req_id = dna_engine_get_groups(engine, on_groups_list, &ctx);
    if (req_id == 0) {
        cli_wait_destroy(&ctx.wait);
        return -1;
    }

    int result = cli_wait_for(&ctx.wait);
    cli_wait_destroy(&ctx.wait);

    if (result != 0 || !ctx.groups) {
        if (ctx.groups) free(ctx.groups);
        return -1;
    }

    /* Search by name (case-insensitive) */
    int found = -1;
    for (int i = 0; i < ctx.group_count; i++) {
        if (strcasecmp(ctx.groups[i].name, name_or_uuid) == 0) {
            strncpy(uuid_out, ctx.groups[i].uuid, 36);
            uuid_out[36] = '\0';
            found = 0;
            break;
        }
    }

    free(ctx.groups);
    return found;
}

int cmd_group_list(dna_engine_t *engine) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    cli_group_wait_t ctx = {0};
    cli_wait_init(&ctx.wait);
    ctx.groups = NULL;
    ctx.group_count = 0;

    dna_request_id_t req_id = dna_engine_get_groups(engine, on_groups_list, &ctx);
    if (req_id == 0) {
        printf("Error: Failed to request groups list\n");
        cli_wait_destroy(&ctx.wait);
        return -1;
    }

    int result = cli_wait_for(&ctx.wait);
    cli_wait_destroy(&ctx.wait);

    if (result != 0) {
        printf("Error: Failed to get groups: %s\n", dna_engine_error_string(result));
        return result;
    }

    if (ctx.group_count == 0) {
        printf("No groups found.\n");
        printf("Use 'group-create <name>' to create a new group.\n");
        return 0;
    }

    printf("Groups (%d):\n", ctx.group_count);
    for (int i = 0; i < ctx.group_count; i++) {
        dna_group_t *g = &ctx.groups[i];
        printf("  %d. %s\n", i + 1, g->name);
        printf("     UUID: %s\n", g->uuid);
        printf("     Members: %d\n", g->member_count);
        printf("     Creator: %.16s...\n", g->creator);
    }

    if (ctx.groups) {
        free(ctx.groups);
    }

    return 0;
}

int cmd_group_create(dna_engine_t *engine, const char *name) {
    if (!engine || !name) {
        printf("Error: Engine not initialized or name missing\n");
        return -1;
    }

    printf("Creating group '%s'...\n", name);

    cli_group_wait_t ctx = {0};
    cli_wait_init(&ctx.wait);
    ctx.group_uuid[0] = '\0';

    /* Create group with no initial members (owner only) */
    dna_request_id_t req_id = dna_engine_create_group(engine, name, NULL, 0, on_group_created, &ctx);
    if (req_id == 0) {
        printf("Error: Failed to initiate group creation\n");
        cli_wait_destroy(&ctx.wait);
        return -1;
    }

    int result = cli_wait_for(&ctx.wait);
    cli_wait_destroy(&ctx.wait);

    if (result != 0) {
        printf("Error: Failed to create group: %s\n", dna_engine_error_string(result));
        return result;
    }

    printf("✓ Group created successfully!\n");
    printf("  UUID: %s\n", ctx.group_uuid);
    printf("\nUse 'group-invite %s <fingerprint>' to add members.\n", ctx.group_uuid);

    return 0;
}

int cmd_group_send(dna_engine_t *engine, const char *name_or_uuid, const char *message) {
    if (!engine || !name_or_uuid || !message) {
        printf("Error: Missing arguments\n");
        return -1;
    }

    /* Resolve name to UUID if needed */
    char resolved_uuid[37];
    if (resolve_group_identifier(engine, name_or_uuid, resolved_uuid) != 0) {
        printf("Error: Group '%s' not found\n", name_or_uuid);
        return -1;
    }

    printf("Sending message to group %s...\n", resolved_uuid);

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_request_id_t req_id = dna_engine_send_group_message(engine, resolved_uuid, message, on_group_message_sent, &wait);
    if (req_id == 0) {
        printf("Error: Failed to initiate group message send\n");
        cli_wait_destroy(&wait);
        return -1;
    }

    int result = cli_wait_for(&wait);
    cli_wait_destroy(&wait);

    if (result != 0) {
        printf("Error: Failed to send group message: %s\n", dna_engine_error_string(result));
        return result;
    }

    printf("✓ Message sent to group!\n");
    return 0;
}

int cmd_group_info(dna_engine_t *engine, const char *group_uuid) {
    if (!engine || !group_uuid) {
        printf("Error: Missing group UUID\n");
        return -1;
    }

    /* Get groups list and find the matching one */
    cli_group_wait_t ctx = {0};
    cli_wait_init(&ctx.wait);
    ctx.groups = NULL;
    ctx.group_count = 0;

    dna_request_id_t req_id = dna_engine_get_groups(engine, on_groups_list, &ctx);
    if (req_id == 0) {
        printf("Error: Failed to request groups\n");
        cli_wait_destroy(&ctx.wait);
        return -1;
    }

    int result = cli_wait_for(&ctx.wait);
    cli_wait_destroy(&ctx.wait);

    if (result != 0) {
        printf("Error: Failed to get groups: %s\n", dna_engine_error_string(result));
        return result;
    }

    /* Find the group */
    dna_group_t *found = NULL;
    for (int i = 0; i < ctx.group_count; i++) {
        if (strcmp(ctx.groups[i].uuid, group_uuid) == 0) {
            found = &ctx.groups[i];
            break;
        }
    }

    if (!found) {
        printf("Error: Group not found: %s\n", group_uuid);
        if (ctx.groups) free(ctx.groups);
        return -1;
    }

    printf("========================================\n");
    printf("Group: %s\n", found->name);
    printf("UUID: %s\n", found->uuid);
    printf("Members: %d\n", found->member_count);
    printf("Creator: %s\n", found->creator);
    if (found->created_at > 0) {
        time_t ts = (time_t)found->created_at;
        char time_str[32];
        struct tm tm_buf;
        if (safe_localtime(&ts, &tm_buf)) {
            strftime(time_str, sizeof(time_str), "%Y-%m-%d %H:%M", &tm_buf);
        } else {
            strncpy(time_str, "0000-00-00 00:00", sizeof(time_str));
        }
        printf("Created: %s\n", time_str);
    }
    printf("========================================\n");

    if (ctx.groups) free(ctx.groups);
    return 0;
}

int cmd_group_invite(dna_engine_t *engine, const char *group_uuid, const char *identifier) {
    if (!engine || !group_uuid || !identifier) {
        printf("Error: Missing arguments\n");
        return -1;
    }

    /* Resolve name to fingerprint if needed */
    char resolved_fp[129] = {0};
    if (strlen(identifier) >= 128) {
        /* Already looks like a fingerprint */
        strncpy(resolved_fp, identifier, 128);
    } else {
        /* Assume it's a name - resolve via DHT lookup */
        printf("Resolving name '%s'...\n", identifier);

        cli_wait_t lookup_wait;
        cli_wait_init(&lookup_wait);

        dna_engine_lookup_name(engine, identifier, on_display_name, &lookup_wait);
        int lookup_result = cli_wait_for(&lookup_wait);

        if (lookup_result != 0 || strlen(lookup_wait.display_name) == 0) {
            printf("Error: Name '%s' not found in DHT\n", identifier);
            cli_wait_destroy(&lookup_wait);
            return -1;
        }

        strncpy(resolved_fp, lookup_wait.display_name, 128);
        cli_wait_destroy(&lookup_wait);
        printf("Resolved to: %.16s...\n", resolved_fp);
    }

    printf("Inviting %.16s... to group %s...\n", resolved_fp, group_uuid);

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_request_id_t req_id = dna_engine_add_group_member(
        engine, group_uuid, resolved_fp, on_completion, &wait);
    if (req_id == 0) {
        printf("Error: Failed to initiate group invite\n");
        cli_wait_destroy(&wait);
        return -1;
    }

    int result = cli_wait_for(&wait);
    cli_wait_destroy(&wait);

    if (result != 0) {
        printf("Error: Failed to invite member: %s\n", dna_engine_error_string(result));
        return result;
    }

    printf("✓ Member invited successfully!\n");
    return 0;
}

int cmd_group_sync(dna_engine_t *engine, const char *group_uuid) {
    if (!engine || !group_uuid) {
        printf("Error: Missing group UUID\n");
        return -1;
    }

    printf("Syncing group %s from DHT...\n", group_uuid);

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_request_id_t req_id = dna_engine_sync_group_by_uuid(
        engine, group_uuid, on_completion, &wait);
    if (req_id == 0) {
        printf("Error: Failed to initiate group sync\n");
        cli_wait_destroy(&wait);
        return -1;
    }

    int result = cli_wait_for(&wait);
    cli_wait_destroy(&wait);

    if (result != 0) {
        printf("Error: Failed to sync group: %s\n", dna_engine_error_string(result));
        return result;
    }

    printf("Group synced successfully from DHT!\n");
    return 0;
}

int cmd_group_publish_gek(dna_engine_t *engine, const char *name_or_uuid) {
    if (!engine || !name_or_uuid) {
        printf("Error: Missing group name or UUID\n");
        return -1;
    }

    /* Resolve name to UUID if needed */
    char resolved_uuid[37];
    if (resolve_group_identifier(engine, name_or_uuid, resolved_uuid) != 0) {
        printf("Error: Group '%s' not found\n", name_or_uuid);
        return -1;
    }

    printf("Publishing GEK for group %s to DHT...\n", resolved_uuid);

    /* Get the fingerprint from engine */
    const char *fingerprint = dna_engine_get_fingerprint(engine);
    if (!fingerprint || strlen(fingerprint) == 0) {
        printf("Error: No identity loaded\n");
        return -1;
    }

    /* Call gek_rotate_on_member_add to generate and publish GEK */
    /* This works because it:
     * 1. Generates new GEK (or uses existing if version 0)
     * 2. Builds IKP for all current members
     * 3. Publishes to DHT
     */
    extern int gek_rotate_on_member_add(void *ctx, const char *group_uuid, const char *owner_identity);

    /* CLI path: ctx=NULL → plain key load (CLI uses engine-level key access) */
    int ret = gek_rotate_on_member_add(NULL, resolved_uuid, fingerprint);
    if (ret != 0) {
        printf("Error: Failed to publish GEK\n");
        return -1;
    }

    printf("GEK published successfully to DHT!\n");
    return 0;
}

int cmd_gek_fetch(dna_engine_t *engine, const char *group_uuid) {
    if (!engine || !group_uuid) {
        printf("Error: Missing group UUID\n");
        return -1;
    }

    printf("Fetching GEK for group %s from DHT...\n", group_uuid);

    /* Check nodus is ready */
    if (!nodus_ops_is_ready()) {
        printf("Error: DHT not initialized\n");
        return -1;
    }

    /* Get data directory for key loading */
    const char *data_dir = qgp_platform_app_data_dir();
    if (!data_dir) {
        printf("Error: No data directory\n");
        return -1;
    }

    /* Load Kyber private key for GEK decryption */
    char kyber_path[512];
    snprintf(kyber_path, sizeof(kyber_path), "%s/keys/identity.kem", data_dir);

    qgp_key_t *kyber_key = NULL;
    if (qgp_key_load(kyber_path, &kyber_key) != 0 || !kyber_key) {
        printf("Error: Failed to load Kyber key\n");
        return -1;
    }

    if (kyber_key->private_key_size != 3168) {
        printf("Error: Invalid Kyber key size: %zu\n", kyber_key->private_key_size);
        qgp_key_free(kyber_key);
        return -1;
    }

    /* KEM Faz 1 (R1/R7/R8): identity.mlkem loaded the same way right
     * beside identity.kem — absent file -> NULL, never an error. */
    char mlkem_path[512];
    snprintf(mlkem_path, sizeof(mlkem_path), "%s/keys/identity.mlkem", data_dir);
    qgp_key_t *mlkem_key = NULL;
    if (qgp_key_load(mlkem_path, &mlkem_key) != 0) {
        mlkem_key = NULL;
    }

    /* Load Dilithium key to compute fingerprint */
    char dilithium_path[512];
    snprintf(dilithium_path, sizeof(dilithium_path), "%s/keys/identity.dsa", data_dir);

    qgp_key_t *dilithium_key = NULL;
    if (qgp_key_load(dilithium_path, &dilithium_key) != 0 || !dilithium_key) {
        printf("Error: Failed to load Dilithium key\n");
        qgp_key_free(kyber_key);
        if (mlkem_key) qgp_key_free(mlkem_key);
        return -1;
    }

    /* Compute fingerprint (SHA3-512 of Dilithium public key) */
    uint8_t my_fingerprint[64];
    if (qgp_sha3_512(dilithium_key->public_key, 2592, my_fingerprint) != 0) {
        printf("Error: Failed to compute fingerprint\n");
        qgp_key_free(kyber_key);
        if (mlkem_key) qgp_key_free(mlkem_key);
        qgp_key_free(dilithium_key);
        return -1;
    }
    qgp_key_free(dilithium_key);

    /* Get group metadata to find current GEK version */
    printf("Fetching group metadata...\n");
    dht_group_metadata_t *group_meta = NULL;
    int ret = dht_groups_get(group_uuid, &group_meta);
    if (ret != 0 || !group_meta) {
        printf("Error: Failed to get group metadata (group may not exist in DHT)\n");
        qgp_key_free(kyber_key);
        if (mlkem_key) qgp_key_free(mlkem_key);
        return -1;
    }

    uint32_t gek_version = group_meta->gek_version;
    printf("Group metadata: name='%s', GEK version=%u, members=%u\n",
           group_meta->name, gek_version, group_meta->member_count);
    dht_groups_free_metadata(group_meta);

    /* Fetch the IKP (Initial Key Packet) from DHT */
    printf("Fetching IKP for GEK version %u...\n", gek_version);
    uint8_t *ikp_packet = NULL;
    size_t ikp_size = 0;
    ret = dht_gek_fetch(group_uuid, gek_version, &ikp_packet, &ikp_size);

    if (ret != 0 || !ikp_packet || ikp_size == 0) {
        printf("Error: No GEK v%u found in DHT for group %s\n", gek_version, group_uuid);
        qgp_key_free(kyber_key);
        if (mlkem_key) qgp_key_free(mlkem_key);
        return -1;
    }

    printf("Found IKP: %zu bytes\n", ikp_size);

    /* Get member count from IKP */
    uint8_t member_count = 0;
    if (ikp_get_member_count(ikp_packet, ikp_size, &member_count) == 0) {
        printf("IKP contains entries for %u members\n", member_count);
    }

    /* Try to extract GEK from IKP using my fingerprint and Kyber/ML-KEM
     * private key (KEM Faz 1, R8: ikp_extract_alg accepts v2 AND v3). */
    /* CORE-04: also extract the per-group DHT privacy salt */
    printf("Attempting to extract GEK...\n");
    uint8_t gek[GEK_KEY_SIZE];
    uint32_t extracted_version = 0;
    uint8_t dht_salt[IKP_DHT_SALT_SIZE];
    ret = ikp_extract_alg(ikp_packet, ikp_size, my_fingerprint,
                          kyber_key->private_key,
                          mlkem_key ? mlkem_key->private_key : NULL,
                          gek, &extracted_version, dht_salt);
    free(ikp_packet);
    qgp_key_free(kyber_key);
    if (mlkem_key) qgp_key_free(mlkem_key);

    if (ret != 0) {
        printf("Error: Failed to extract GEK from IKP\n");
        printf("  - You may not be a member of this group\n");
        printf("  - Or the IKP may be corrupted/malformed\n");
        return -1;
    }

    /* Store GEK locally */
    ret = gek_store(group_uuid, extracted_version, gek);

    /* CORE-04: persist DHT privacy salt received via IKP */
    if (group_database_set_dht_salt(group_uuid, dht_salt) != 0) {
        printf("Warning: Failed to persist DHT privacy salt locally\n");
    }
    qgp_secure_memzero(dht_salt, sizeof(dht_salt));

    /* Print success and GEK info (first 8 bytes for debugging) */
    printf("\nGEK extracted successfully!\n");
    printf("  Version: %u\n", extracted_version);
    printf("  Key (first 8 bytes): ");
    for (int i = 0; i < 8; i++) {
        printf("%02x", gek[i]);
    }
    printf("...\n");

    /* Zero sensitive data */
    qgp_secure_memzero(gek, GEK_KEY_SIZE);

    if (ret != 0) {
        printf("Warning: Failed to store GEK locally\n");
        return -1;
    }

    printf("  Stored locally: yes\n");
    return 0;
}

int cmd_group_messages(dna_engine_t *engine, const char *name_or_uuid) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    const char *fp = dna_engine_get_fingerprint(engine);
    if (!fp) {
        printf("Error: No identity loaded\n");
        return -1;
    }

    if (!name_or_uuid || strlen(name_or_uuid) == 0) {
        printf("Error: Group name or UUID required\n");
        return -1;
    }

    /* Resolve name to UUID if needed */
    char resolved_uuid[37];
    if (resolve_group_identifier(engine, name_or_uuid, resolved_uuid) != 0) {
        printf("Error: Group '%s' not found\n", name_or_uuid);
        return -1;
    }

    printf("Fetching messages for group %s...\n", resolved_uuid);

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_get_group_conversation(engine, resolved_uuid, on_messages_listed, &wait);
    int result = cli_wait_for(&wait);

    if (result != 0) {
        printf("Error: Failed to get group messages: %s\n", dna_engine_error_string(result));
        cli_wait_destroy(&wait);
        return result;
    }

    if (wait.message_count == 0) {
        printf("No messages in this group.\n");
    } else {
        printf("\nGroup conversation (%d messages):\n\n", wait.message_count);
        for (int i = 0; i < wait.message_count; i++) {
            time_t ts = (time_t)wait.messages[i].timestamp;
            char time_str[32];
            struct tm tm_buf;
            if (safe_localtime(&ts, &tm_buf)) {
                strftime(time_str, sizeof(time_str), "%Y-%m-%d %H:%M", &tm_buf);
            } else {
                strncpy(time_str, "0000-00-00 00:00", sizeof(time_str));
            }

            const char *direction = wait.messages[i].is_outgoing ? ">>>" : "<<<";

            /* For group messages, show sender fingerprint (truncated) */
            if (wait.messages[i].is_outgoing) {
                printf("[%s] %s %s\n", time_str, direction,
                       wait.messages[i].plaintext ? wait.messages[i].plaintext : "(empty)");
            } else {
                /* Show first 16 chars of sender fingerprint */
                printf("[%s] %s [%.16s] %s\n", time_str, direction,
                       wait.messages[i].sender,
                       wait.messages[i].plaintext ? wait.messages[i].plaintext : "(empty)");
            }

            if (wait.messages[i].plaintext) {
                free(wait.messages[i].plaintext);
            }
        }
        free(wait.messages);
        printf("\n");
    }

    cli_wait_destroy(&wait);
    return 0;
}

/* ============================================================================
 * PHASE 1: CONTACT BLOCKING & REQUESTS (6 commands)
 * ============================================================================ */

/* Callback for blocked users list */
static void on_blocked_users(dna_request_id_t request_id, int error,
                              dna_blocked_user_t *users, int count, void *user_data) {
    (void)request_id;
    cli_wait_t *wait = (cli_wait_t *)user_data;

    pthread_mutex_lock(&wait->mutex);
    wait->result = error;

    if (error == 0 && users && count > 0) {
        wait->fingerprint_count = count;
        printf("\nBlocked users (%d):\n", count);
        for (int i = 0; i < count; i++) {
            printf("  %d. %.32s...\n", i + 1, users[i].fingerprint);
            if (users[i].reason[0]) {
                printf("     Reason: %s\n", users[i].reason);
            }
            if (users[i].blocked_at > 0) {
                time_t ts = (time_t)users[i].blocked_at;
                char time_str[32];
                struct tm tm_buf;
                if (safe_localtime(&ts, &tm_buf)) {
                    strftime(time_str, sizeof(time_str), "%Y-%m-%d %H:%M", &tm_buf);
                } else {
                    strncpy(time_str, "0000-00-00 00:00", sizeof(time_str));
                }
                printf("     Blocked: %s\n", time_str);
            }
        }
        printf("\n");
    } else if (error == 0) {
        printf("No blocked users.\n");
    }

    wait->done = true;
    pthread_cond_signal(&wait->cond);
    pthread_mutex_unlock(&wait->mutex);

    if (users) {
        dna_free_blocked_users(users, count);
    }
}

int cmd_block(dna_engine_t *engine, const char *identifier) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    const char *fp = dna_engine_get_fingerprint(engine);
    if (!fp) {
        printf("Error: No identity loaded\n");
        return -1;
    }

    if (!identifier || strlen(identifier) == 0) {
        printf("Error: Name or fingerprint required\n");
        return -1;
    }

    /* Resolve name to fingerprint if needed */
    char resolved_fp[129] = {0};
    size_t id_len = strlen(identifier);

    if (id_len == 128) {
        strncpy(resolved_fp, identifier, 128);
    } else {
        printf("Resolving name '%s'...\n", identifier);
        cli_wait_t lookup_wait;
        cli_wait_init(&lookup_wait);

        dna_engine_lookup_name(engine, identifier, on_display_name, &lookup_wait);
        int lookup_result = cli_wait_for(&lookup_wait);

        if (lookup_result != 0 || strlen(lookup_wait.display_name) == 0) {
            printf("Error: Name '%s' not found in DHT\n", identifier);
            cli_wait_destroy(&lookup_wait);
            return -1;
        }

        strncpy(resolved_fp, lookup_wait.display_name, 128);
        cli_wait_destroy(&lookup_wait);
        printf("Resolved to: %.16s...\n", resolved_fp);
    }

    printf("Blocking user %.16s...\n", resolved_fp);

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_block_user(engine, resolved_fp, NULL, on_completion, &wait);
    int result = cli_wait_for(&wait);
    cli_wait_destroy(&wait);

    if (result != 0) {
        printf("Error: Failed to block user: %s\n", dna_engine_error_string(result));
        return result;
    }

    printf("User blocked successfully!\n");
    return 0;
}

int cmd_unblock(dna_engine_t *engine, const char *fingerprint) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    if (!fingerprint || strlen(fingerprint) == 0) {
        printf("Error: Fingerprint required\n");
        return -1;
    }

    printf("Unblocking user %.16s...\n", fingerprint);

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_unblock_user(engine, fingerprint, on_completion, &wait);
    int result = cli_wait_for(&wait);
    cli_wait_destroy(&wait);

    if (result != 0) {
        printf("Error: Failed to unblock user: %s\n", dna_engine_error_string(result));
        return result;
    }

    printf("User unblocked successfully!\n");
    return 0;
}

int cmd_blocked(dna_engine_t *engine) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    const char *fp = dna_engine_get_fingerprint(engine);
    if (!fp) {
        printf("Error: No identity loaded\n");
        return -1;
    }

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_get_blocked_users(engine, on_blocked_users, &wait);
    int result = cli_wait_for(&wait);
    cli_wait_destroy(&wait);

    if (result != 0) {
        printf("Error: Failed to get blocked users: %s\n", dna_engine_error_string(result));
        return result;
    }

    return 0;
}

int cmd_is_blocked(dna_engine_t *engine, const char *fingerprint) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    if (!fingerprint || strlen(fingerprint) == 0) {
        printf("Error: Fingerprint required\n");
        return -1;
    }

    bool blocked = dna_engine_is_user_blocked(engine, fingerprint);
    printf("User %.16s... is %s\n", fingerprint, blocked ? "BLOCKED" : "not blocked");

    return 0;
}

int cmd_deny(dna_engine_t *engine, const char *fingerprint) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    if (!fingerprint || strlen(fingerprint) == 0) {
        printf("Error: Fingerprint required\n");
        return -1;
    }

    printf("Denying contact request from %.16s...\n", fingerprint);

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_deny_contact_request(engine, fingerprint, on_completion, &wait);
    int result = cli_wait_for(&wait);
    cli_wait_destroy(&wait);

    if (result != 0) {
        printf("Error: Failed to deny request: %s\n", dna_engine_error_string(result));
        return result;
    }

    printf("Contact request denied.\n");
    return 0;
}

int cmd_request_count(dna_engine_t *engine) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    int count = dna_engine_get_contact_request_count(engine);
    if (count < 0) {
        printf("Error: Failed to get request count\n");
        return -1;
    }

    printf("Pending contact requests: %d\n", count);
    return 0;
}

/* ============================================================================
 * PHASE 2: MESSAGE QUEUE OPERATIONS (5 commands)
 * ============================================================================ */

int cmd_queue_status(dna_engine_t *engine) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    int size = dna_engine_get_message_queue_size(engine);
    int capacity = dna_engine_get_message_queue_capacity(engine);

    printf("\nMessage Queue Status:\n");
    printf("  Size:     %d messages\n", size);
    printf("  Capacity: %d messages\n", capacity);
    printf("  Usage:    %.1f%%\n", capacity > 0 ? (100.0 * size / capacity) : 0.0);
    printf("\n");

    return 0;
}

int cmd_queue_send(dna_engine_t *engine, const char *recipient, const char *message) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    if (!recipient || strlen(recipient) == 0) {
        printf("Error: Recipient required\n");
        return -1;
    }

    if (!message || strlen(message) == 0) {
        printf("Error: Message required\n");
        return -1;
    }

    printf("Queuing message to %.16s...\n", recipient);

    int result = dna_engine_queue_message(engine, recipient, message);
    if (result != 0) {
        printf("Error: Failed to queue message: %s\n", dna_engine_error_string(result));
        return result;
    }

    printf("Message queued successfully!\n");
    return 0;
}

int cmd_set_queue_capacity(dna_engine_t *engine, int capacity) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    if (capacity < 1) {
        printf("Error: Capacity must be at least 1\n");
        return -1;
    }

    int result = dna_engine_set_message_queue_capacity(engine, capacity);
    if (result != 0) {
        printf("Error: Failed to set queue capacity: %s\n", dna_engine_error_string(result));
        return result;
    }

    printf("Message queue capacity set to %d\n", capacity);
    return 0;
}

int cmd_retry_pending(dna_engine_t *engine) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    printf("Retrying all pending messages...\n");

    int result = dna_engine_retry_pending_messages(engine);
    if (result < 0) {
        printf("Error: Failed to retry messages: %s\n", dna_engine_error_string(result));
        return result;
    }

    printf("Retried %d pending messages.\n", result);
    return 0;
}

int cmd_retry_message(dna_engine_t *engine, int64_t message_id) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    printf("Retrying message %lld...\n", (long long)message_id);

    int result = dna_engine_retry_message(engine, message_id);
    if (result != 0) {
        printf("Error: Failed to retry message: %s\n", dna_engine_error_string(result));
        return result;
    }

    printf("Message retry initiated.\n");
    return 0;
}

/* ============================================================================
 * PHASE 3: MESSAGE MANAGEMENT (4 commands)
 * ============================================================================ */

int cmd_delete_message(dna_engine_t *engine, int64_t message_id) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    printf("Deleting message %lld...\n", (long long)message_id);

    int result = dna_engine_delete_message_sync(engine, message_id);
    if (result != 0) {
        printf("Error: Failed to delete message: %s\n", dna_engine_error_string(result));
        return result;
    }

    printf("Message deleted.\n");
    return 0;
}

int cmd_mark_read(dna_engine_t *engine, const char *identifier) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    if (!identifier || strlen(identifier) == 0) {
        printf("Error: Contact name or fingerprint required\n");
        return -1;
    }

    /* Resolve name to fingerprint if needed */
    char resolved_fp[129] = {0};
    size_t id_len = strlen(identifier);

    if (id_len == 128) {
        strncpy(resolved_fp, identifier, 128);
    } else {
        cli_wait_t lookup_wait;
        cli_wait_init(&lookup_wait);

        dna_engine_lookup_name(engine, identifier, on_display_name, &lookup_wait);
        int lookup_result = cli_wait_for(&lookup_wait);

        if (lookup_result != 0 || strlen(lookup_wait.display_name) == 0) {
            printf("Error: Name '%s' not found in DHT\n", identifier);
            cli_wait_destroy(&lookup_wait);
            return -1;
        }

        strncpy(resolved_fp, lookup_wait.display_name, 128);
        cli_wait_destroy(&lookup_wait);
    }

    printf("Marking conversation with %.16s... as read...\n", resolved_fp);

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_mark_conversation_read(engine, resolved_fp, on_completion, &wait);
    int result = cli_wait_for(&wait);
    cli_wait_destroy(&wait);

    if (result != 0) {
        printf("Error: Failed to mark as read: %s\n", dna_engine_error_string(result));
        return result;
    }

    printf("Conversation marked as read.\n");
    return 0;
}

int cmd_unread(dna_engine_t *engine, const char *identifier) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    if (!identifier || strlen(identifier) == 0) {
        printf("Error: Contact name or fingerprint required\n");
        return -1;
    }

    /* Resolve name to fingerprint if needed */
    char resolved_fp[129] = {0};
    size_t id_len = strlen(identifier);

    if (id_len == 128) {
        strncpy(resolved_fp, identifier, 128);
    } else {
        cli_wait_t lookup_wait;
        cli_wait_init(&lookup_wait);

        dna_engine_lookup_name(engine, identifier, on_display_name, &lookup_wait);
        int lookup_result = cli_wait_for(&lookup_wait);

        if (lookup_result != 0 || strlen(lookup_wait.display_name) == 0) {
            printf("Error: Name '%s' not found in DHT\n", identifier);
            cli_wait_destroy(&lookup_wait);
            return -1;
        }

        strncpy(resolved_fp, lookup_wait.display_name, 128);
        cli_wait_destroy(&lookup_wait);
    }

    int count = dna_engine_get_unread_count(engine, resolved_fp);
    if (count < 0) {
        printf("Error: Failed to get unread count\n");
        return -1;
    }

    printf("Unread messages with %.16s...: %d\n", resolved_fp, count);
    return 0;
}

/* Callback for paginated messages (with total count) */
static void on_messages_page(dna_request_id_t request_id, int error,
                              dna_message_t *messages, int count, int total, void *user_data) {
    (void)request_id;
    (void)total;  /* Could use this for pagination info */
    cli_wait_t *wait = (cli_wait_t *)user_data;

    pthread_mutex_lock(&wait->mutex);
    wait->result = error;
    wait->message_count = 0;
    wait->messages = NULL;

    if (error == 0 && messages && count > 0) {
        wait->messages = malloc(count * sizeof(dna_message_t));
        if (wait->messages) {
            memcpy(wait->messages, messages, count * sizeof(dna_message_t));
            /* Copy plaintext strings */
            for (int i = 0; i < count; i++) {
                if (messages[i].plaintext) {
                    wait->messages[i].plaintext = strdup(messages[i].plaintext);
                }
            }
            wait->message_count = count;
        }
    }

    wait->done = true;
    pthread_cond_signal(&wait->cond);
    pthread_mutex_unlock(&wait->mutex);

    /* Free original messages */
    if (messages) {
        for (int i = 0; i < count; i++) {
            if (messages[i].plaintext) free(messages[i].plaintext);
        }
        free(messages);
    }
}

int cmd_messages_page(dna_engine_t *engine, const char *identifier, int limit, int offset) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    if (!identifier || strlen(identifier) == 0) {
        printf("Error: Contact name or fingerprint required\n");
        return -1;
    }

    /* Resolve name to fingerprint if needed */
    char resolved_fp[129] = {0};
    size_t id_len = strlen(identifier);

    if (id_len == 128) {
        strncpy(resolved_fp, identifier, 128);
    } else {
        cli_wait_t lookup_wait;
        cli_wait_init(&lookup_wait);

        dna_engine_lookup_name(engine, identifier, on_display_name, &lookup_wait);
        int lookup_result = cli_wait_for(&lookup_wait);

        if (lookup_result != 0 || strlen(lookup_wait.display_name) == 0) {
            printf("Error: Name '%s' not found in DHT\n", identifier);
            cli_wait_destroy(&lookup_wait);
            return -1;
        }

        strncpy(resolved_fp, lookup_wait.display_name, 128);
        cli_wait_destroy(&lookup_wait);
    }

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_get_conversation_page(engine, resolved_fp, limit, offset, on_messages_page, &wait);
    int result = cli_wait_for(&wait);

    if (result != 0) {
        printf("Error: Failed to get messages: %s\n", dna_engine_error_string(result));
        cli_wait_destroy(&wait);
        return result;
    }

    if (wait.message_count == 0) {
        printf("No messages in this range (offset=%d, limit=%d).\n", offset, limit);
    } else {
        printf("\nMessages with %.16s... (offset=%d, limit=%d, got %d):\n\n",
               resolved_fp, offset, limit, wait.message_count);
        for (int i = 0; i < wait.message_count; i++) {
            time_t ts = (time_t)wait.messages[i].timestamp;
            char time_str[32];
            struct tm tm_buf;
            if (safe_localtime(&ts, &tm_buf)) {
                strftime(time_str, sizeof(time_str), "%Y-%m-%d %H:%M", &tm_buf);
            } else {
                strncpy(time_str, "0000-00-00 00:00", sizeof(time_str));
            }

            const char *direction = wait.messages[i].is_outgoing ? ">>>" : "<<<";
            printf("[%s] %s %s\n", time_str, direction,
                   wait.messages[i].plaintext ? wait.messages[i].plaintext : "(empty)");

            if (wait.messages[i].plaintext) {
                free(wait.messages[i].plaintext);
            }
        }
        free(wait.messages);
        printf("\n");
    }

    cli_wait_destroy(&wait);
    return 0;
}

/* ============================================================================
 * PHASE 4: DHT SYNC OPERATIONS (5 commands)
 * ============================================================================ */

int cmd_sync_contacts_up(dna_engine_t *engine) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    printf("Syncing contacts to DHT...\n");

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_sync_contacts_to_dht(engine, on_completion, &wait);
    int result = cli_wait_for(&wait);
    cli_wait_destroy(&wait);

    if (result != 0) {
        printf("Error: Failed to sync contacts to DHT: %s\n", dna_engine_error_string(result));
        return result;
    }

    printf("Contacts synced to DHT successfully!\n");
    return 0;
}

int cmd_sync_contacts_down(dna_engine_t *engine) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    printf("Syncing contacts from DHT...\n");

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_sync_contacts_from_dht(engine, on_completion, &wait);
    int result = cli_wait_for(&wait);
    cli_wait_destroy(&wait);

    if (result != 0) {
        printf("Error: Failed to sync contacts from DHT: %s\n", dna_engine_error_string(result));
        return result;
    }

    printf("Contacts synced from DHT successfully!\n");
    return 0;
}

int cmd_sync_groups(dna_engine_t *engine) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    printf("Syncing all groups from DHT...\n");

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_sync_groups(engine, on_completion, &wait);
    int result = cli_wait_for(&wait);
    cli_wait_destroy(&wait);

    if (result != 0) {
        printf("Error: Failed to sync groups: %s\n", dna_engine_error_string(result));
        return result;
    }

    printf("Groups synced from DHT successfully!\n");
    return 0;
}

int cmd_sync_groups_up(dna_engine_t *engine) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    printf("Syncing groups to DHT...\n");

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_sync_groups_to_dht(engine, on_completion, &wait);
    int result = cli_wait_for(&wait);
    cli_wait_destroy(&wait);

    if (result != 0) {
        printf("Error: Failed to sync groups to DHT: %s\n", dna_engine_error_string(result));
        return result;
    }

    printf("Groups synced to DHT successfully!\n");
    return 0;
}

int cmd_sync_groups_down(dna_engine_t *engine) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    printf("Restoring groups from DHT...\n");

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_restore_groups_from_dht(engine, on_completion, &wait);
    int result = cli_wait_for(&wait);
    cli_wait_destroy(&wait);

    if (result != 0) {
        printf("Error: Failed to restore groups from DHT: %s\n", dna_engine_error_string(result));
        return result;
    }

    printf("Groups restored from DHT successfully!\n");
    return 0;
}

int cmd_refresh_presence(dna_engine_t *engine) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    printf("Refreshing presence in DHT...\n");

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_refresh_presence(engine, on_completion, &wait);
    int result = cli_wait_for(&wait);
    cli_wait_destroy(&wait);

    if (result != 0) {
        printf("Error: Failed to refresh presence: %s\n", dna_engine_error_string(result));
        return result;
    }

    printf("Presence refreshed in DHT!\n");
    return 0;
}


/* ============================================================================
 * PHASE 5: DEBUG LOGGING (7 commands)
 * ============================================================================ */

int cmd_log_level(dna_engine_t *engine, const char *level) {
    (void)engine;  /* Not needed for global log settings */

    if (!level) {
        /* Get current level */
        const char *current = dna_engine_get_log_level();
        printf("Current log level: %s\n", current ? current : "(not set)");
        return 0;
    }

    /* Set level */
    int result = dna_engine_set_log_level(level);
    if (result != 0) {
        printf("Error: Failed to set log level\n");
        printf("Valid levels: DEBUG, INFO, WARN, ERROR\n");
        return -1;
    }

    printf("Log level set to: %s\n", level);
    return 0;
}

int cmd_log_tags(dna_engine_t *engine, const char *tags) {
    (void)engine;

    if (!tags) {
        /* Get current tags */
        const char *current = dna_engine_get_log_tags();
        printf("Current log tags: %s\n", current ? current : "(all)");
        return 0;
    }

    /* Set tags */
    int result = dna_engine_set_log_tags(tags);
    if (result != 0) {
        printf("Error: Failed to set log tags\n");
        return -1;
    }

    printf("Log tags set to: %s\n", tags);
    return 0;
}

int cmd_debug_log(dna_engine_t *engine, bool enable) {
    (void)engine;

    dna_engine_debug_log_enable(enable);
    printf("Debug logging %s\n", enable ? "ENABLED" : "DISABLED");
    return 0;
}

int cmd_debug_entries(dna_engine_t *engine, int max_entries) {
    (void)engine;

    if (max_entries <= 0) max_entries = 50;
    if (max_entries > 200) max_entries = 200;

    dna_debug_log_entry_t *entries = malloc(sizeof(dna_debug_log_entry_t) * max_entries);
    if (!entries) {
        printf("Error: Out of memory\n");
        return -1;
    }

    int count = dna_engine_debug_log_get_entries(entries, max_entries);
    if (count < 0) {
        printf("Error: Failed to get debug log entries\n");
        free(entries);
        return -1;
    }

    if (count == 0) {
        printf("No debug log entries.\n");
    } else {
        printf("\nDebug log entries (%d):\n", count);
        printf("----------------------------------------\n");
        for (int i = 0; i < count; i++) {
            time_t ts = (time_t)(entries[i].timestamp_ms / 1000);
            char time_str[32];
            struct tm tm_buf;
            if (safe_localtime(&ts, &tm_buf)) {
                strftime(time_str, sizeof(time_str), "%H:%M:%S", &tm_buf);
            } else {
                strncpy(time_str, "00:00:00", sizeof(time_str));
            }

            const char *level_str = "???";
            switch (entries[i].level) {
                case 0: level_str = "DBG"; break;
                case 1: level_str = "INF"; break;
                case 2: level_str = "WRN"; break;
                case 3: level_str = "ERR"; break;
            }

            printf("[%s] [%s] [%s] %s\n",
                   time_str, level_str, entries[i].tag, entries[i].message);
        }
        printf("----------------------------------------\n");
    }

    free(entries);
    return 0;
}

int cmd_debug_count(dna_engine_t *engine) {
    (void)engine;

    int count = dna_engine_debug_log_count();
    printf("Debug log entries: %d\n", count);
    return 0;
}

int cmd_debug_clear(dna_engine_t *engine) {
    (void)engine;

    dna_engine_debug_log_clear();
    printf("Debug log cleared.\n");
    return 0;
}

int cmd_debug_export(dna_engine_t *engine, const char *filepath) {
    (void)engine;

    if (!filepath || strlen(filepath) == 0) {
        printf("Error: File path required\n");
        return -1;
    }

    int result = dna_engine_debug_log_export(filepath);
    if (result != 0) {
        printf("Error: Failed to export debug log\n");
        return -1;
    }

    printf("Debug log exported to: %s\n", filepath);
    return 0;
}

/* ============================================================================
 * DEBUG INBOX LISTENER (receive encrypted debug logs from other users)
 * ============================================================================ */

#define DEBUG_INBOX_OUT_DIR "/var/log/dna-debug"

static volatile bool g_debug_inbox_listening = true;
static void debug_inbox_sig_handler(int sig) {
    (void)sig;
    g_debug_inbox_listening = false;
}

static void debug_inbox_ensure_dir(void) {
    struct stat st;
    if (stat(DEBUG_INBOX_OUT_DIR, &st) == 0) return;
    if (mkdir(DEBUG_INBOX_OUT_DIR, 0700) != 0) {
        fprintf(stderr, "warn: cannot create %s: %s\n",
                DEBUG_INBOX_OUT_DIR, strerror(errno));
    }
}

static void debug_inbox_iso8601_now(char *out, size_t cap) {
    time_t t = time(NULL);
    struct tm tm_buf;
    gmtime_r(&t, &tm_buf);
    strftime(out, cap, "%Y%m%dT%H%M%SZ", &tm_buf);
}

/* Load the current identity's Kyber1024 secret key (3168 bytes).
 * Caller must qgp_key_free() the returned key on success.
 * Returns 0 on success, -1 on error.
 */
static int debug_inbox_load_kyber_sk(const char *session_password,
                                      qgp_key_t **key_out) {
    const char *data_dir = qgp_platform_app_data_dir();
    if (!data_dir) return -1;

    char kyber_path[1024];
    snprintf(kyber_path, sizeof(kyber_path), "%s/keys/identity.kem", data_dir);

    qgp_key_t *k = NULL;
    int rc;
    if (session_password && session_password[0] != '\0') {
        rc = qgp_key_load_encrypted(kyber_path, session_password, &k);
    } else {
        rc = qgp_key_load(kyber_path, &k);
    }
    if (rc != 0 || !k) return -1;
    if (k->private_key_size < 3168) {
        qgp_key_free(k);
        return -1;
    }
    *key_out = k;
    return 0;
}

/* Listener callback (v2) — invoked when a new value appears on the inbox key.
 * owner_fp is the 64-byte Dilithium5 fingerprint of whoever PUT the value. */
static bool debug_inbox_on_value(const uint8_t *data, size_t data_len,
                                  bool expired,
                                  const uint8_t owner_fp[64],
                                  void *user_data) {
    if (expired) return true;  /* ignore expirations, keep listening */

    dna_engine_t *engine = (dna_engine_t *)user_data;
    if (!engine || !data || data_len == 0) return true;

    /* --- 1. Load our Kyber secret key --- */
    messenger_context_t *mctx =
        (messenger_context_t *)dna_engine_get_messenger_context(engine);
    const char *sp = mctx ? mctx->session_password : NULL;

    qgp_key_t *kyber_key = NULL;
    if (debug_inbox_load_kyber_sk(sp, &kyber_key) != 0) {
        fprintf(stderr, "[DEBUG-LOG] error: cannot load Kyber secret key\n");
        return true;
    }

    /* --- 2. Decode outer wire blob --- */
    const uint8_t *kyber_ct = NULL;
    const uint8_t *nonce = NULL;
    const uint8_t *enc_inner = NULL;
    size_t enc_inner_len = 0;
    const uint8_t *gcm_tag = NULL;

    int drc = dna_debug_log_decode_outer(data, data_len,
                                          &kyber_ct, &nonce,
                                          &enc_inner, &enc_inner_len,
                                          &gcm_tag);
    if (drc != DNA_DEBUG_LOG_OK) {
        fprintf(stderr, "[DEBUG-LOG] decode_outer failed: %d\n", drc);
        qgp_key_free(kyber_key);
        return true;
    }

    /* --- 3. Decrypt inner plaintext --- */
    uint8_t *inner = malloc(enc_inner_len);
    if (!inner) {
        qgp_key_free(kyber_key);
        return true;
    }
    size_t inner_len = 0;
    int erc = dna_debug_log_decrypt_inner(
        (const uint8_t *)kyber_key->private_key, kyber_key->private_key_size,
        kyber_ct, nonce, enc_inner, enc_inner_len, gcm_tag,
        inner, enc_inner_len, &inner_len);
    qgp_key_free(kyber_key);

    if (erc != DNA_DEBUG_LOG_OK) {
        fprintf(stderr, "[DEBUG-LOG] decrypt_inner failed: %d\n", erc);
        free(inner);
        return true;
    }

    /* --- 4. Decode inner (hint + body) --- */
    char hint[129] = {0};
    const uint8_t *body = NULL;
    size_t body_len = 0;
    int irc = dna_debug_log_decode_inner(inner, inner_len,
                                          hint, sizeof(hint),
                                          &body, &body_len);
    if (irc != DNA_DEBUG_LOG_OK) {
        fprintf(stderr, "[DEBUG-LOG] decode_inner failed: %d\n", irc);
        memset(inner, 0, inner_len);
        free(inner);
        return true;
    }

    /* --- 5. Write body to file --- */
    char ts[32];
    debug_inbox_iso8601_now(ts, sizeof(ts));

    /* Short fp prefix (first 16 hex chars = 8 bytes) for filename. */
    char fp_short[17] = {0};
    if (owner_fp) {
        static const char H[] = "0123456789abcdef";
        for (int i = 0; i < 8; i++) {
            fp_short[i * 2]     = H[(owner_fp[i] >> 4) & 0xF];
            fp_short[i * 2 + 1] = H[owner_fp[i] & 0xF];
        }
    } else {
        memcpy(fp_short, "unknown_________", 16);
    }

    char path[512];
    snprintf(path, sizeof(path), "%s/%s_%s.log",
             DEBUG_INBOX_OUT_DIR, fp_short, ts);

    /* Create file with mode 0600 atomically, no race window. */
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) {
        fprintf(stderr, "[DEBUG-LOG] cannot open %s: %s\n", path, strerror(errno));
        memset(inner, 0, inner_len);
        free(inner);
        return true;
    }
    FILE *fp = fdopen(fd, "wb");
    if (!fp) {
        close(fd);
        fprintf(stderr, "[DEBUG-LOG] fdopen %s failed: %s\n", path, strerror(errno));
        memset(inner, 0, inner_len);
        free(inner);
        return true;
    }
    size_t wrote = fwrite(body, 1, body_len, fp);
    fclose(fp);

    if (wrote != body_len) {
        fprintf(stderr, "[DEBUG-LOG] short write: %zu/%zu\n", wrote, body_len);
    }

    /* Sanitize hint for terminal output: replace control chars with '?' so
     * a malicious sender cannot inject terminal escapes via journalctl. */
    char hint_safe[129];
    size_t hi = 0;
    for (; hint[hi] && hi + 1 < sizeof(hint_safe); hi++) {
        unsigned char c = (unsigned char)hint[hi];
        hint_safe[hi] = (c < 0x20 || c == 0x7F) ? '?' : hint[hi];
    }
    hint_safe[hi] = 0;

    printf("[DEBUG-LOG] from=%s hint=\"%s\" size=%zu file=%s\n",
           fp_short, hint_safe, body_len, path);
    fflush(stdout);

    memset(inner, 0, inner_len);
    free(inner);
    return true;
}

int cmd_debug_inbox_listen(dna_engine_t *engine) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    const char *fp_hex = dna_engine_get_fingerprint(engine);
    if (!fp_hex) {
        printf("Error: No identity loaded. Use 'identity load <fingerprint>' first.\n");
        return -1;
    }

    if (!nodus_ops_is_ready()) {
        printf("Error: Nodus not ready (DHT connection not established).\n");
        return -1;
    }

    /* Convert my fp_hex (128 chars) -> 64 raw bytes */
    if (strlen(fp_hex) != 128) {
        printf("Error: Invalid fingerprint length\n");
        return -1;
    }
    uint8_t my_fp_raw[64];
    for (size_t i = 0; i < 64; i++) {
        unsigned int b = 0;
        if (sscanf(fp_hex + (i * 2), "%2x", &b) != 1) {
            printf("Error: Invalid fingerprint hex\n");
            return -1;
        }
        my_fp_raw[i] = (uint8_t)b;
    }

    /* Derive inbox DHT key */
    uint8_t inbox_key[64];
    if (dna_debug_log_inbox_key(my_fp_raw, inbox_key) != DNA_DEBUG_LOG_OK) {
        printf("Error: Failed to derive inbox key\n");
        return -1;
    }

    /* Ensure output directory exists (non-fatal if fails) */
    debug_inbox_ensure_dir();

    /* Register listener */
    size_t token = nodus_ops_listen_v2(inbox_key, sizeof(inbox_key),
                                     debug_inbox_on_value, engine, NULL);
    if (token == 0) {
        printf("Error: Failed to register DHT listener\n");
        return -1;
    }

    printf("Listening on debug inbox (output: %s)\n", DEBUG_INBOX_OUT_DIR);
    printf("Press Ctrl+C to stop.\n");
    fflush(stdout);

    /* Install signal handlers */
    g_debug_inbox_listening = true;
    signal(SIGINT, debug_inbox_sig_handler);
    signal(SIGTERM, debug_inbox_sig_handler);

    while (g_debug_inbox_listening) {
        struct timespec ts = { .tv_sec = 1, .tv_nsec = 0 };
        nanosleep(&ts, NULL);
    }

    nodus_ops_cancel_listen(token);
    printf("Listener stopped.\n");
    return 0;
}

int cmd_debug_send(dna_engine_t *engine, const char *receiver_fp, const char *file_path, const char *hint) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }
    if (!receiver_fp || strlen(receiver_fp) != 128) {
        printf("Error: receiver fingerprint must be 128 hex chars\n");
        return -1;
    }
    if (!file_path) {
        printf("Error: file path required\n");
        return -1;
    }

    /* Read file into a buffer (cap 3 MB) */
    FILE *f = fopen(file_path, "rb");
    if (!f) {
        printf("Error: cannot open file: %s\n", file_path);
        return -1;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        printf("Error: fseek failed\n");
        fclose(f);
        return -1;
    }
    long sz = ftell(f);
    if (sz < 0) {
        printf("Error: ftell failed\n");
        fclose(f);
        return -1;
    }
    const long MAX_LOG = 3L * 1024L * 1024L;
    if (sz > MAX_LOG) {
        printf("Error: file too large (%ld bytes, max %ld)\n", sz, MAX_LOG);
        fclose(f);
        return -1;
    }
    rewind(f);
    uint8_t *buf = (uint8_t *)malloc((size_t)sz);
    if (!buf) {
        printf("Error: out of memory\n");
        fclose(f);
        return -1;
    }
    size_t nread = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    if (nread != (size_t)sz) {
        printf("Error: short read (%zu of %ld)\n", nread, sz);
        free(buf);
        return -1;
    }

    printf("Sending debug log: %ld bytes to %.16s...\n", sz, receiver_fp);

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_request_id_t req = dna_engine_debug_log_send(engine, receiver_fp,
                                                     buf, (size_t)sz,
                                                     hint, on_completion, &wait);
    if (req == 0) {
        printf("Error: failed to submit debug log send task\n");
        cli_wait_destroy(&wait);
        free(buf);
        return -1;
    }

    int result = cli_wait_for(&wait);
    cli_wait_destroy(&wait);
    free(buf);

    if (result != 0) {
        printf("Error: debug log send failed: %s\n", dna_engine_error_string(result));
        return result;
    }

    printf("Log sent: %ld bytes\n", sz);
    return 0;
}

/* ============================================================================
 * PHASE 6: GROUP EXTENSIONS (4 commands)
 * ============================================================================ */

/* Callback for group members */
static void on_group_members(dna_request_id_t request_id, int error,
                              dna_group_member_t *members, int count, void *user_data) {
    (void)request_id;
    cli_wait_t *wait = (cli_wait_t *)user_data;

    pthread_mutex_lock(&wait->mutex);
    wait->result = error;

    if (error == 0 && members && count > 0) {
        printf("\nGroup members (%d):\n", count);
        for (int i = 0; i < count; i++) {
            printf("  %d. %.32s...\n", i + 1, members[i].fingerprint);
            printf("     Role: %s\n", members[i].is_owner ? "owner" : "member");
            if (members[i].added_at > 0) {
                time_t ts = (time_t)members[i].added_at;
                char time_str[32];
                struct tm tm_buf;
                if (safe_localtime(&ts, &tm_buf)) {
                    strftime(time_str, sizeof(time_str), "%Y-%m-%d %H:%M", &tm_buf);
                } else {
                    strncpy(time_str, "0000-00-00 00:00", sizeof(time_str));
                }
                printf("     Added: %s\n", time_str);
            }
        }
        printf("\n");
    } else if (error == 0) {
        printf("No members in group.\n");
    }

    wait->done = true;
    pthread_cond_signal(&wait->cond);
    pthread_mutex_unlock(&wait->mutex);

    if (members) {
        dna_free_group_members(members, count);
    }
}

int cmd_group_members(dna_engine_t *engine, const char *group_uuid) {
    if (!engine || !group_uuid) {
        printf("Error: Engine not initialized or UUID missing\n");
        return -1;
    }

    printf("Getting members for group %s...\n", group_uuid);

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_get_group_members(engine, group_uuid, on_group_members, &wait);
    int result = cli_wait_for(&wait);
    cli_wait_destroy(&wait);

    if (result != 0) {
        printf("Error: Failed to get group members: %s\n", dna_engine_error_string(result));
        return result;
    }

    return 0;
}

/* Callback for invitations */
static void on_invitations(dna_request_id_t request_id, int error,
                           dna_invitation_t *invitations, int count, void *user_data) {
    (void)request_id;
    cli_wait_t *wait = (cli_wait_t *)user_data;

    pthread_mutex_lock(&wait->mutex);
    wait->result = error;

    if (error == 0 && invitations && count > 0) {
        printf("\nPending group invitations (%d):\n", count);
        for (int i = 0; i < count; i++) {
            printf("  %d. Group: %s\n", i + 1, invitations[i].group_name);
            printf("     UUID: %s\n", invitations[i].group_uuid);
            printf("     From: %.32s...\n", invitations[i].inviter);
            if (invitations[i].invited_at > 0) {
                time_t ts = (time_t)invitations[i].invited_at;
                char time_str[32];
                struct tm tm_buf;
                if (safe_localtime(&ts, &tm_buf)) {
                    strftime(time_str, sizeof(time_str), "%Y-%m-%d %H:%M", &tm_buf);
                } else {
                    strncpy(time_str, "0000-00-00 00:00", sizeof(time_str));
                }
                printf("     Invited: %s\n", time_str);
            }
        }
        printf("\nUse 'invite-accept <uuid>' or 'invite-reject <uuid>' to respond.\n\n");
    } else if (error == 0) {
        printf("No pending group invitations.\n");
    }

    wait->done = true;
    pthread_cond_signal(&wait->cond);
    pthread_mutex_unlock(&wait->mutex);

    if (invitations) {
        dna_free_invitations(invitations, count);
    }
}

int cmd_invitations(dna_engine_t *engine) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_get_invitations(engine, on_invitations, &wait);
    int result = cli_wait_for(&wait);
    cli_wait_destroy(&wait);

    if (result != 0) {
        printf("Error: Failed to get invitations: %s\n", dna_engine_error_string(result));
        return result;
    }

    return 0;
}

int cmd_invite_accept(dna_engine_t *engine, const char *group_uuid) {
    if (!engine || !group_uuid) {
        printf("Error: Engine not initialized or UUID missing\n");
        return -1;
    }

    printf("Accepting invitation to group %s...\n", group_uuid);

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_accept_invitation(engine, group_uuid, on_completion, &wait);
    int result = cli_wait_for(&wait);
    cli_wait_destroy(&wait);

    if (result != 0) {
        printf("Error: Failed to accept invitation: %s\n", dna_engine_error_string(result));
        return result;
    }

    printf("Invitation accepted! You are now a member of the group.\n");
    return 0;
}

int cmd_invite_reject(dna_engine_t *engine, const char *group_uuid) {
    if (!engine || !group_uuid) {
        printf("Error: Engine not initialized or UUID missing\n");
        return -1;
    }

    printf("Rejecting invitation to group %s...\n", group_uuid);

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_reject_invitation(engine, group_uuid, on_completion, &wait);
    int result = cli_wait_for(&wait);
    cli_wait_destroy(&wait);

    if (result != 0) {
        printf("Error: Failed to reject invitation: %s\n", dna_engine_error_string(result));
        return result;
    }

    printf("Invitation rejected.\n");
    return 0;
}

/* ============================================================================
 * PHASE 7: PRESENCE CONTROL (3 commands)
 * ============================================================================ */

int cmd_pause_presence(dna_engine_t *engine) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    dna_engine_pause_presence(engine);
    printf("Presence updates paused.\n");
    return 0;
}

int cmd_resume_presence(dna_engine_t *engine) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    dna_engine_resume_presence(engine);
    printf("Presence updates resumed.\n");
    return 0;
}

int cmd_network_changed(dna_engine_t *engine) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    printf("Reinitializing DHT after network change...\n");

    int result = dna_engine_network_changed(engine);
    if (result != 0) {
        printf("Error: Failed to reinitialize: %s\n", dna_engine_error_string(result));
        return result;
    }

    printf("DHT reinitialized successfully.\n");
    return 0;
}

/* ============================================================================
 * PHASE 8: CONTACT & IDENTITY EXTENSIONS (5 commands)
 * ============================================================================ */

int cmd_set_nickname(dna_engine_t *engine, const char *fingerprint, const char *nickname) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    if (!fingerprint || strlen(fingerprint) == 0) {
        printf("Error: Fingerprint required\n");
        return -1;
    }

    if (!nickname) {
        printf("Error: Nickname required (use empty string to clear)\n");
        return -1;
    }

    int result = dna_engine_set_contact_nickname_sync(engine, fingerprint, nickname);
    if (result != 0) {
        printf("Error: Failed to set nickname: %s\n", dna_engine_error_string(result));
        return result;
    }

    if (strlen(nickname) > 0) {
        printf("Nickname set to '%s' for %.16s...\n", nickname, fingerprint);
    } else {
        printf("Nickname cleared for %.16s...\n", fingerprint);
    }
    return 0;
}

/* Callback for avatar (receives base64 string via dna_display_name_cb) */
static void on_avatar_result(dna_request_id_t request_id, int error,
                              const char *avatar_base64, void *user_data) {
    (void)request_id;
    cli_wait_t *wait = (cli_wait_t *)user_data;

    pthread_mutex_lock(&wait->mutex);
    wait->result = error;

    if (error == 0 && avatar_base64 && strlen(avatar_base64) > 0) {
        printf("Avatar: %zu bytes (base64)\n", strlen(avatar_base64));
    } else if (error == 0) {
        printf("No avatar set.\n");
    }

    wait->done = true;
    pthread_cond_signal(&wait->cond);
    pthread_mutex_unlock(&wait->mutex);
}

int cmd_get_avatar(dna_engine_t *engine, const char *fingerprint) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    if (!fingerprint || strlen(fingerprint) == 0) {
        printf("Error: Fingerprint required\n");
        return -1;
    }

    printf("Getting avatar for %.16s...\n", fingerprint);

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_get_avatar(engine, fingerprint, on_avatar_result, &wait);
    int result = cli_wait_for(&wait);
    cli_wait_destroy(&wait);

    if (result != 0) {
        printf("Error: Failed to get avatar: %s\n", dna_engine_error_string(result));
        return result;
    }

    return 0;
}

int cmd_get_mnemonic(dna_engine_t *engine) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    char mnemonic[512];
    int result = dna_engine_get_mnemonic(engine, mnemonic, sizeof(mnemonic));
    if (result != 0) {
        printf("Error: Failed to get mnemonic: %s\n", dna_engine_error_string(result));
        return result;
    }

    printf("\n*** RECOVERY PHRASE (24 words) ***\n");
    printf("Keep this safe! Anyone with this phrase can access your identity.\n\n");
    qgp_display_mnemonic(mnemonic);
    printf("\n");

    /* Clear from memory */
    qgp_secure_memzero(mnemonic, sizeof(mnemonic));
    return 0;
}

/* Callback for profile refresh */
static void on_profile_refresh(dna_request_id_t request_id, int error,
                                dna_profile_t *profile, void *user_data) {
    (void)request_id;
    cli_wait_t *wait = (cli_wait_t *)user_data;

    pthread_mutex_lock(&wait->mutex);
    wait->result = error;

    if (error == 0 && profile) {
        printf("Profile refreshed successfully!\n");
        /* NOTE: display_name removed in v0.6.24 - name comes from registered_name */
        if (profile->bio[0]) {
            printf("  Bio: %s\n", profile->bio);
        }
    }

    wait->done = true;
    pthread_cond_signal(&wait->cond);
    pthread_mutex_unlock(&wait->mutex);

    if (profile) {
        dna_free_profile(profile);
    }
}

int cmd_refresh_profile(dna_engine_t *engine, const char *fingerprint) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    if (!fingerprint || strlen(fingerprint) == 0) {
        printf("Error: Fingerprint required\n");
        return -1;
    }

    printf("Refreshing profile for %.16s...\n", fingerprint);

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_refresh_contact_profile(engine, fingerprint, on_profile_refresh, &wait);
    int result = cli_wait_for(&wait);
    cli_wait_destroy(&wait);

    if (result != 0) {
        printf("Error: Failed to refresh profile: %s\n", dna_engine_error_string(result));
        return result;
    }

    return 0;
}

int cmd_dht_status(dna_engine_t *engine) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    int connected = dna_engine_is_dht_connected(engine);
    printf("DHT Status: %s\n", connected ? "CONNECTED" : "DISCONNECTED");
    return 0;
}

/* ============================================================================
 * PHASE 9: WALLET OPERATIONS (3 commands)
 * ============================================================================ */

/* Callback for send tokens (receives tx_hash) */
static void on_send_tokens(dna_request_id_t request_id, int error,
                            const char *tx_hash, void *user_data) {
    (void)request_id;
    cli_wait_t *wait = (cli_wait_t *)user_data;

    pthread_mutex_lock(&wait->mutex);
    wait->result = error;

    if (error == 0 && tx_hash) {
        printf("Transaction hash: %s\n", tx_hash);
    }

    wait->done = true;
    pthread_cond_signal(&wait->cond);
    pthread_mutex_unlock(&wait->mutex);
}

int cmd_send_tokens(dna_engine_t *engine, int wallet_idx, const char *network,
                    const char *token, const char *to_address, const char *amount) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    if (!network || !token || !to_address || !amount) {
        printf("Error: All parameters required\n");
        return -1;
    }

    /* Ensure wallets are loaded (sets wallets_loaded in engine) */
    ensure_wallets_loaded(engine);

    printf("Sending %s %s to %s on %s...\n", amount, token, to_address, network);

    cli_wait_t wait;
    cli_wait_init(&wait);

    /* API: (engine, wallet_index, recipient_address, amount, token, network, gas_speed, callback, user_data) */
    dna_engine_send_tokens(engine, wallet_idx, to_address, amount, token, network, 1 /* ETH_GAS_NORMAL */, on_send_tokens, &wait);
    int result = cli_wait_for(&wait);
    cli_wait_destroy(&wait);

    if (result != 0) {
        printf("Error: Failed to send tokens: %s (error code: %d)\n", dna_engine_error_string(result), result);
        return result;
    }

    printf("Tokens sent successfully!\n");
    return 0;
}

/* Callback for transactions */
static void on_transactions(dna_request_id_t request_id, int error,
                            dna_transaction_t *transactions, int count, void *user_data) {
    (void)request_id;
    cli_wait_t *wait = (cli_wait_t *)user_data;

    pthread_mutex_lock(&wait->mutex);
    wait->result = error;

    if (error == 0 && transactions && count > 0) {
        printf("\nTransactions (%d):\n", count);
        for (int i = 0; i < count; i++) {
            /* direction is "sent" or "received" string */
            const char *dir_label = (strcmp(transactions[i].direction, "sent") == 0) ? "SENT" : "RECEIVED";
            printf("  %d. [%s] %s %s %s\n", i + 1, transactions[i].timestamp, dir_label,
                   transactions[i].amount, transactions[i].token);
            printf("     %s: %s\n",
                   (strcmp(transactions[i].direction, "sent") == 0) ? "To" : "From",
                   transactions[i].other_address);
            printf("     Status: %s\n", transactions[i].status);
            if (transactions[i].tx_hash[0]) {
                printf("     Hash: %.16s...\n", transactions[i].tx_hash);
            }
        }
        printf("\n");
    } else if (error == 0) {
        printf("No transactions found.\n");
    }

    wait->done = true;
    pthread_cond_signal(&wait->cond);
    pthread_mutex_unlock(&wait->mutex);

    if (transactions) {
        dna_free_transactions(transactions, count);
    }
}

int cmd_transactions(dna_engine_t *engine, int wallet_idx, const char *network) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    if (!network) {
        network = "Backbone";
    }

    /* Ensure wallets are loaded (sets wallets_loaded in engine) */
    ensure_wallets_loaded(engine);

    printf("Getting %s transactions for wallet %d...\n", network, wallet_idx);

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_get_transactions(engine, wallet_idx, network, on_transactions, &wait);
    int result = cli_wait_for(&wait);
    cli_wait_destroy(&wait);

    if (result != 0) {
        printf("Error: Failed to get transactions: %s\n", dna_engine_error_string(result));
        return result;
    }

    return 0;
}

int cmd_estimate_gas(dna_engine_t *engine, int network_id) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    dna_gas_estimate_t estimate;
    int result = dna_engine_estimate_eth_gas(network_id, &estimate);
    if (result != 0) {
        printf("Error: Failed to estimate gas\n");
        return result;
    }

    printf("\nGas Estimate (Network %d):\n", network_id);
    printf("  Gas Price: %lu wei\n", (unsigned long)estimate.gas_price);
    printf("  Gas Limit: %lu\n", (unsigned long)estimate.gas_limit);
    printf("  Est. Fee:  %s ETH\n", estimate.fee_eth);
    printf("\n");

    return 0;
}

/* ============================================================================
 * PHASE 11: MESSAGE BACKUP (2 commands)
 * ============================================================================ */

/* Callback for backup/restore results */
static void on_backup_result(dna_request_id_t request_id, int error,
                              int processed_count, int skipped_count, void *user_data) {
    (void)request_id;
    cli_wait_t *wait = (cli_wait_t *)user_data;

    pthread_mutex_lock(&wait->mutex);
    wait->result = error;

    if (error == 0) {
        printf("  Processed: %d messages\n", processed_count);
        printf("  Skipped: %d messages (duplicates)\n", skipped_count);
    }

    wait->done = true;
    pthread_cond_signal(&wait->cond);
    pthread_mutex_unlock(&wait->mutex);
}

int cmd_backup_messages(dna_engine_t *engine) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    printf("Backing up messages to DHT...\n");

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_backup_messages(engine, on_backup_result, &wait);
    int result = cli_wait_for(&wait);
    cli_wait_destroy(&wait);

    if (result != 0) {
        printf("Error: Failed to backup messages: %s\n", dna_engine_error_string(result));
        return result;
    }

    printf("Messages backed up to DHT successfully!\n");
    return 0;
}

int cmd_restore_messages(dna_engine_t *engine) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    printf("Restoring messages from DHT...\n");

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_restore_messages(engine, on_backup_result, &wait);
    int result = cli_wait_for(&wait);
    cli_wait_destroy(&wait);

    if (result != 0) {
        printf("Error: Failed to restore messages: %s\n", dna_engine_error_string(result));
        return result;
    }

    printf("Messages restored from DHT successfully!\n");
    return 0;
}

/* ============================================================================
 * PHASE 12: SIGNING API (2 commands)
 * ============================================================================ */

int cmd_sign(dna_engine_t *engine, const char *data) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    if (!data || strlen(data) == 0) {
        printf("Error: Data to sign required\n");
        return -1;
    }

    uint8_t signature[4627];  /* Dilithium5 max signature size */
    size_t sig_len = 0;

    int result = dna_engine_sign_data(engine, (const uint8_t *)data, strlen(data),
                                       signature, &sig_len);
    if (result != 0) {
        printf("Error: Failed to sign data: %s\n", dna_engine_error_string(result));
        return result;
    }

    printf("Signature (%zu bytes):\n", sig_len);
    /* Print as hex */
    for (size_t i = 0; i < sig_len && i < 64; i++) {
        printf("%02x", signature[i]);
    }
    if (sig_len > 64) {
        printf("... (truncated)");
    }
    printf("\n");

    return 0;
}

/* ============================================================================
 * DEX COMMANDS
 * ============================================================================ */

static void on_dex_quote(dna_request_id_t request_id, int error,
                          const dna_dex_quote_t *quotes, int count,
                          void *user_data) {
    (void)request_id;
    cli_wait_t *wait = (cli_wait_t *)user_data;

    if (error == 0 && quotes && count > 0) {
        printf("\n%d DEX quote(s) found:\n", count);
        for (int i = 0; i < count; i++) {
            const dna_dex_quote_t *q = &quotes[i];
            printf("\n  [%d] %s — %s\n", i + 1, q->chain, q->dex_name);
            printf("      %s %s -> %s %s\n", q->amount_in, q->from_token,
                   q->amount_out, q->to_token);
            printf("      Price:        1 %s = %s %s\n", q->from_token, q->price, q->to_token);
            printf("      Slippage:     %s%%\n", q->price_impact);
            printf("      Fee:          %s %s\n", q->fee, q->from_token);
            printf("      Pool:         %s\n", q->pool_address);
            if (q->warning[0]) {
                printf("      WARNING:      %s\n", q->warning);
            }
        }
        printf("\n");
    }

    cli_wait_signal(wait, error);
}

static void on_dex_pairs(dna_request_id_t request_id, int error,
                          const char **pairs, int count, void *user_data) {
    (void)request_id;
    cli_wait_t *wait = (cli_wait_t *)user_data;

    if (error == 0 && pairs && count > 0) {
        printf("\nAvailable DEX pairs (%d):\n", count);
        for (int i = 0; i < count; i++) {
            printf("  %s\n", pairs[i]);
        }
        printf("\nUsage: dex-quote <from> <to> <amount>\n");
        printf("Example: dex-quote SOL USDC 1.0\n\n");
    } else if (error == 0) {
        printf("No DEX pairs available.\n");
    }

    cli_wait_signal(wait, error);
}

int cmd_dex_quote(dna_engine_t *engine, const char *from_token,
                  const char *to_token, const char *amount,
                  const char *dex_filter) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    if (dex_filter) {
        printf("Getting quote: %s %s -> %s (filter: %s) ...\n",
               amount, from_token, to_token, dex_filter);
    } else {
        printf("Getting quotes: %s %s -> %s (all DEXes) ...\n",
               amount, from_token, to_token);
    }

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_dex_quote(engine, from_token, to_token, amount, dex_filter,
                         on_dex_quote, &wait);
    int result = cli_wait_for(&wait);

    if (result != 0) {
        if (result == -2) {
            printf("Error: No pool found for %s/%s\n", from_token, to_token);
            printf("Use 'dex-pairs' to see available pairs.\n");
        } else {
            printf("Error: Failed to get quote: %s\n", dna_engine_error_string(result));
        }
    }

    cli_wait_destroy(&wait);
    return result;
}

int cmd_dex_pairs(dna_engine_t *engine) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_dex_list_pairs(engine, on_dex_pairs, &wait);
    int result = cli_wait_for(&wait);

    if (result != 0) {
        printf("Error: Failed to list pairs: %s\n", dna_engine_error_string(result));
    }

    cli_wait_destroy(&wait);
    return result;
}

static void on_dex_swap(dna_request_id_t request_id, int error,
                         const dna_dex_swap_result_t *result, void *user_data) {
    (void)request_id;
    cli_wait_t *wait = (cli_wait_t *)user_data;

    if (error == 0 && result) {
        printf("\nSwap executed successfully!\n");
        printf("  %s %s -> %s %s via %s\n",
               result->amount_in, result->from_token,
               result->amount_out, result->to_token,
               result->dex_name);
        printf("  Price impact: %s%%\n", result->price_impact);
        printf("  TX: %s\n", result->tx_signature);
        if (strstr(result->dex_name, "Uniswap") || strstr(result->dex_name, "PancakeSwap"))
            printf("  View: https://etherscan.io/tx/%s\n\n", result->tx_signature);
        else
            printf("  View: https://solscan.io/tx/%s\n\n", result->tx_signature);
    }

    cli_wait_signal(wait, error);
}

int cmd_dex_swap(dna_engine_t *engine, int wallet_idx,
                  const char *from_token, const char *to_token,
                  const char *amount) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    printf("Executing swap: %s %s -> %s ...\n", amount, from_token, to_token);

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_dex_swap(engine, wallet_idx, from_token, to_token, amount,
                        on_dex_swap, &wait);
    int result = cli_wait_for(&wait);

    if (result != 0) {
        if (result == DNA_ERROR_INVALID_ARG) {
            printf("Error: No pool found for %s/%s\n", from_token, to_token);
            printf("Use 'dex pairs' to see available pairs.\n");
        } else {
            printf("Error: Swap failed: %s\n", dna_engine_error_string(result));
        }
    }

    cli_wait_destroy(&wait);
    return result;
}

int cmd_signing_pubkey(dna_engine_t *engine) {
    if (!engine) {
        printf("Error: Engine not initialized\n");
        return -1;
    }

    uint8_t pubkey[2592];  /* Dilithium5 public key size */
    int result = dna_engine_get_signing_public_key(engine, pubkey, sizeof(pubkey));
    if (result < 0) {
        printf("Error: Failed to get signing public key: %s\n", dna_engine_error_string(result));
        return result;
    }

    printf("Signing public key (%d bytes):\n", result);
    /* Print first 64 bytes as hex */
    for (int i = 0; i < 64 && i < result; i++) {
        printf("%02x", pubkey[i]);
    }
    if (result > 64) {
        printf("... (truncated)");
    }
    printf("\n");

    return 0;
}

/* ============================================================================
 * CHANNELS (10 commands) - RSS-like channel system
 * ============================================================================ */

/* Callback for single channel info */
static void on_channel_info(dna_request_id_t request_id, int error,
                            dna_channel_info_t *channel, void *user_data) {
    (void)request_id;
    cli_wait_t *wait = (cli_wait_t *)user_data;

    if (error == 0 && channel) {
        time_t ts = (time_t)channel->created_at;
        char time_str[32];
        struct tm tm_buf;
        if (safe_localtime(&ts, &tm_buf)) {
            strftime(time_str, sizeof(time_str), "%Y-%m-%d %H:%M", &tm_buf);
        } else {
            strncpy(time_str, "0000-00-00 00:00", sizeof(time_str));
        }

        printf("\nChannel: %s\n", channel->name);
        printf("  UUID: %s\n", channel->channel_uuid);
        printf("  Description: %s\n", channel->description ? channel->description : "(none)");
        printf("  Creator: %.16s...\n", channel->creator_fingerprint);
        printf("  Created: %s\n", time_str);
        printf("  Public: %s\n", channel->is_public ? "yes" : "no");
        printf("  Verified: %s\n", channel->verified ? "yes" : "no");
        if (channel->deleted) {
            printf("  Status: DELETED\n");
        }
        printf("\n");

        dna_free_channel_info(channel);
    }

    cli_wait_signal(wait, error);
}

/* Callback for channel list (discover) */
static void on_channels_list(dna_request_id_t request_id, int error,
                             dna_channel_info_t *channels, int count, void *user_data) {
    (void)request_id;
    cli_wait_t *wait = (cli_wait_t *)user_data;

    if (error == 0 && channels && count > 0) {
        printf("\nChannels (%d):\n", count);
        for (int i = 0; i < count; i++) {
            time_t ts = (time_t)channels[i].created_at;
            char time_str[32];
            struct tm tm_buf;
            if (safe_localtime(&ts, &tm_buf)) {
                strftime(time_str, sizeof(time_str), "%Y-%m-%d %H:%M", &tm_buf);
            } else {
                strncpy(time_str, "0000-00-00 00:00", sizeof(time_str));
            }

            printf("\n  %d. %s%s\n", i + 1, channels[i].name,
                   channels[i].deleted ? " [DELETED]" : "");
            printf("     UUID: %s\n", channels[i].channel_uuid);
            printf("     Description: %s\n", channels[i].description ? channels[i].description : "(none)");
            printf("     Creator: %.16s...  |  Created: %s\n",
                   channels[i].creator_fingerprint, time_str);
        }
        printf("\n");

        dna_free_channel_infos(channels, count);
    } else if (error == 0) {
        printf("No channels found.\n");
    }

    cli_wait_signal(wait, error);
}

/* Callback for single channel post */
static void on_channel_post_created(dna_request_id_t request_id, int error,
                                     dna_channel_post_info_t *post, void *user_data) {
    (void)request_id;
    cli_wait_t *wait = (cli_wait_t *)user_data;

    if (error == 0 && post) {
        printf("Post created:\n");
        printf("  UUID: %s\n", post->post_uuid);
        printf("  Channel: %s\n", post->channel_uuid);
        printf("  Body: %s\n", post->body ? post->body : "(empty)");
        dna_free_channel_post(post);
    }

    cli_wait_signal(wait, error);
}

/* Callback for channel posts list */
static void on_channel_posts_list(dna_request_id_t request_id, int error,
                                   dna_channel_post_info_t *posts, int count, void *user_data) {
    (void)request_id;
    cli_wait_t *wait = (cli_wait_t *)user_data;

    if (error == 0 && posts && count > 0) {
        printf("\nPosts (%d):\n", count);
        for (int i = 0; i < count; i++) {
            time_t ts = (time_t)posts[i].created_at;
            char time_str[32];
            struct tm tm_buf;
            if (safe_localtime(&ts, &tm_buf)) {
                strftime(time_str, sizeof(time_str), "%Y-%m-%d %H:%M", &tm_buf);
            } else {
                strncpy(time_str, "0000-00-00 00:00", sizeof(time_str));
            }

            printf("\n  [%s] %.16s...:\n", time_str, posts[i].author_fingerprint);
            printf("    %s\n", posts[i].body ? posts[i].body : "(empty)");
            printf("    UUID: %s  Verified: %s\n", posts[i].post_uuid,
                   posts[i].verified ? "yes" : "no");
        }
        printf("\n");

        dna_free_channel_posts(posts, count);
    } else if (error == 0) {
        printf("No posts in this channel.\n");
    }

    cli_wait_signal(wait, error);
}

/* Callback for channel subscriptions list */
static void on_channel_subscriptions(dna_request_id_t request_id, int error,
                                      dna_channel_subscription_info_t *subs, int count, void *user_data) {
    (void)request_id;
    cli_wait_t *wait = (cli_wait_t *)user_data;

    if (error == 0 && subs && count > 0) {
        printf("\nSubscriptions (%d):\n", count);
        for (int i = 0; i < count; i++) {
            time_t ts = (time_t)subs[i].subscribed_at;
            char time_str[32];
            struct tm tm_buf;
            if (safe_localtime(&ts, &tm_buf)) {
                strftime(time_str, sizeof(time_str), "%Y-%m-%d %H:%M", &tm_buf);
            } else {
                strncpy(time_str, "0000-00-00 00:00", sizeof(time_str));
            }

            printf("  %d. %s (subscribed: %s)\n", i + 1, subs[i].channel_uuid, time_str);
        }
        printf("\n");

        dna_free_channel_subscriptions(subs, count);
    } else if (error == 0) {
        printf("No subscriptions.\n");
    }

    cli_wait_signal(wait, error);
}

int cmd_channel_create(dna_engine_t *engine, const char *name, const char *description) {
    if (!engine) { printf("Error: Engine not initialized\n"); return -1; }
    if (!name || strlen(name) == 0) { printf("Error: Channel name required\n"); return -1; }

    printf("Creating channel '%s'...\n", name);

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_channel_create(engine, name, description, true, on_channel_info, &wait);
    int result = cli_wait_for(&wait);
    cli_wait_destroy(&wait);

    if (result != 0) {
        printf("Error: Failed to create channel: %s\n", dna_engine_error_string(result));
        return result;
    }

    printf("Channel created successfully!\n");
    return 0;
}

int cmd_channel_get(dna_engine_t *engine, const char *uuid) {
    if (!engine) { printf("Error: Engine not initialized\n"); return -1; }
    if (!uuid || strlen(uuid) == 0) { printf("Error: Channel UUID required\n"); return -1; }

    printf("Getting channel %s...\n", uuid);

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_channel_get(engine, uuid, on_channel_info, &wait);
    int result = cli_wait_for(&wait);
    cli_wait_destroy(&wait);

    if (result != 0) {
        printf("Error: Failed to get channel: %s\n", dna_engine_error_string(result));
        return result;
    }

    return 0;
}

int cmd_channel_delete(dna_engine_t *engine, const char *uuid) {
    if (!engine) { printf("Error: Engine not initialized\n"); return -1; }
    if (!uuid || strlen(uuid) == 0) { printf("Error: Channel UUID required\n"); return -1; }

    printf("Deleting channel %s...\n", uuid);

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_channel_delete(engine, uuid, on_completion, &wait);
    int result = cli_wait_for(&wait);
    cli_wait_destroy(&wait);

    if (result != 0) {
        printf("Error: Failed to delete channel: %s\n", dna_engine_error_string(result));
        return result;
    }

    printf("Channel deleted successfully!\n");
    return 0;
}

int cmd_channel_discover(dna_engine_t *engine, int days) {
    if (!engine) { printf("Error: Engine not initialized\n"); return -1; }

    if (days < 1) days = 7;
    if (days > 30) days = 30;

    printf("Discovering channels (last %d days)...\n", days);

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_channel_discover(engine, days, on_channels_list, &wait);
    int result = cli_wait_for(&wait);
    cli_wait_destroy(&wait);

    if (result != 0) {
        printf("Error: Failed to discover channels: %s\n", dna_engine_error_string(result));
        return result;
    }

    return 0;
}

int cmd_channel_list(dna_engine_t *engine) {
    if (!engine) { printf("Error: Engine not initialized\n"); return -1; }

    printf("Listing public channels from server...\n");

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_channel_discover(engine, 0, on_channels_list, &wait);
    int result = cli_wait_for(&wait);
    cli_wait_destroy(&wait);

    if (result != 0) {
        printf("Error: Failed to list channels: %s\n", dna_engine_error_string(result));
        return result;
    }

    return 0;
}

int cmd_channel_search(dna_engine_t *engine, const char *query) {
    if (!engine) { printf("Error: Engine not initialized\n"); return -1; }
    if (!query || strlen(query) == 0) { printf("Error: Search query required\n"); return -1; }

    printf("Searching channels for \"%s\"...\n", query);

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_channel_search(engine, query, 0, 50, on_channels_list, &wait);
    int result = cli_wait_for(&wait);
    cli_wait_destroy(&wait);

    if (result != 0) {
        printf("Error: Failed to search channels: %s\n", dna_engine_error_string(result));
        return result;
    }

    return 0;
}

int cmd_channel_post(dna_engine_t *engine, const char *channel_uuid, const char *body) {
    if (!engine) { printf("Error: Engine not initialized\n"); return -1; }
    if (!channel_uuid || strlen(channel_uuid) == 0) { printf("Error: Channel UUID required\n"); return -1; }
    if (!body || strlen(body) == 0) { printf("Error: Post body required\n"); return -1; }

    printf("Posting to channel %s...\n", channel_uuid);

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_channel_post(engine, channel_uuid, body, on_channel_post_created, &wait);
    int result = cli_wait_for(&wait);
    cli_wait_destroy(&wait);

    if (result != 0) {
        printf("Error: Failed to post: %s\n", dna_engine_error_string(result));
        return result;
    }

    printf("Posted successfully!\n");
    return 0;
}

int cmd_channel_posts(dna_engine_t *engine, const char *channel_uuid, int days_back) {
    if (!engine) { printf("Error: Engine not initialized\n"); return -1; }
    if (!channel_uuid || strlen(channel_uuid) == 0) { printf("Error: Channel UUID required\n"); return -1; }

    printf("Getting posts for channel %s (%d days)...\n", channel_uuid,
           days_back > 0 ? days_back : 3);

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_channel_get_posts(engine, channel_uuid, days_back, on_channel_posts_list, &wait);
    int result = cli_wait_for(&wait);
    cli_wait_destroy(&wait);

    if (result != 0) {
        printf("Error: Failed to get posts: %s\n", dna_engine_error_string(result));
        return result;
    }

    return 0;
}

int cmd_channel_subscribe(dna_engine_t *engine, const char *uuid) {
    if (!engine) { printf("Error: Engine not initialized\n"); return -1; }
    if (!uuid || strlen(uuid) == 0) { printf("Error: Channel UUID required\n"); return -1; }

    int result = dna_engine_channel_subscribe(engine, uuid);
    if (result != 0) {
        printf("Error: Failed to subscribe: %s\n", dna_engine_error_string(result));
        return result;
    }

    printf("Subscribed to channel %s\n", uuid);
    return 0;
}

int cmd_channel_unsubscribe(dna_engine_t *engine, const char *uuid) {
    if (!engine) { printf("Error: Engine not initialized\n"); return -1; }
    if (!uuid || strlen(uuid) == 0) { printf("Error: Channel UUID required\n"); return -1; }

    int result = dna_engine_channel_unsubscribe(engine, uuid);
    if (result != 0) {
        printf("Error: Failed to unsubscribe: %s\n", dna_engine_error_string(result));
        return result;
    }

    printf("Unsubscribed from channel %s\n", uuid);
    return 0;
}

int cmd_channel_subscriptions(dna_engine_t *engine) {
    if (!engine) { printf("Error: Engine not initialized\n"); return -1; }

    printf("Getting subscriptions...\n");

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_channel_get_subscriptions(engine, on_channel_subscriptions, &wait);
    int result = cli_wait_for(&wait);
    cli_wait_destroy(&wait);

    if (result != 0) {
        printf("Error: Failed to get subscriptions: %s\n", dna_engine_error_string(result));
        return result;
    }

    return 0;
}

int cmd_channel_sync(dna_engine_t *engine) {
    if (!engine) { printf("Error: Engine not initialized\n"); return -1; }

    printf("Syncing subscriptions to DHT...\n");

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_channel_sync_subs_to_dht(engine, on_completion, &wait);
    int result = cli_wait_for(&wait);
    cli_wait_destroy(&wait);

    if (result != 0) {
        printf("Error: Failed to sync to DHT: %s\n", dna_engine_error_string(result));
        return result;
    }

    printf("Subscriptions synced to DHT!\n");

    printf("Syncing subscriptions from DHT...\n");

    cli_wait_init(&wait);

    dna_engine_channel_sync_subs_from_dht(engine, on_completion, &wait);
    result = cli_wait_for(&wait);
    cli_wait_destroy(&wait);

    if (result != 0) {
        printf("Error: Failed to sync from DHT: %s\n", dna_engine_error_string(result));
        return result;
    }

    printf("Subscriptions synced from DHT!\n");
    return 0;
}

/* ============================================================================
 * GROUP DISPATCHERS — argv-based (for main.c single-command mode)
 * ============================================================================ */

/* ---------- identity ---------- */
int dispatch_identity(dna_engine_t *engine, int argc, char **argv, int sub) {
    if (sub >= argc || strcmp(argv[sub], "help") == 0) {
        fprintf(stderr, "Identity — Manage your post-quantum identity\n\n");
        fprintf(stderr, "  create <name>              Generate new Dilithium5 + Kyber1024 identity\n");
        fprintf(stderr, "  restore <24 words...>      Restore identity from BIP39 seed phrase\n");
        fprintf(stderr, "  delete <fingerprint>       Permanently delete an identity\n");
        fprintf(stderr, "  list                       List all local identities\n");
        fprintf(stderr, "  load <fingerprint>         Switch to a specific identity\n");
        fprintf(stderr, "  whoami                     Show current identity info\n");
        fprintf(stderr, "  get-mnemonic               Display your 24-word recovery phrase\n");
        fprintf(stderr, "  change-password            Change identity password\n");
        fprintf(stderr, "\n  Profile:\n");
        fprintf(stderr, "  register <name>            Register a human-readable name on DHT\n");
        fprintf(stderr, "  name                       Show your registered name\n");
        fprintf(stderr, "  profile                    Show your full profile\n");
        fprintf(stderr, "  profile <field>=<value>    Update profile (bio, location, website,\n");
        fprintf(stderr, "                             telegram, twitter, github, avatar)\n");
        fprintf(stderr, "  set-nickname <fp> <nick>   Set local nickname for a contact\n");
        fprintf(stderr, "\n  Lookup:\n");
        fprintf(stderr, "  lookup <name>              Find someone by registered name\n");
        fprintf(stderr, "  lookup-profile <name|fp>   View someone's full profile\n");
        fprintf(stderr, "  get-avatar <fp>            Fetch someone's avatar\n");
        fprintf(stderr, "  refresh-profile <fp>       Force-refresh a contact's profile from DHT\n");
        return 1;
    }
    const char *subcmd = argv[sub];
    if (strcmp(subcmd, "create") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: identity create <name>\n"); return 1; }
        return cmd_create(engine, argv[sub + 1]);
    } else if (strcmp(subcmd, "restore") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: identity restore <mnemonic...>\n"); return 1; }
        /* Concatenate remaining args as mnemonic */
        static char mnemonic[2048];
        mnemonic[0] = '\0';
        for (int i = sub + 1; i < argc; i++) {
            if (i > sub + 1) strncat(mnemonic, " ", sizeof(mnemonic) - strlen(mnemonic) - 1);
            strncat(mnemonic, argv[i], sizeof(mnemonic) - strlen(mnemonic) - 1);
        }
        return cmd_restore(engine, mnemonic);
    } else if (strcmp(subcmd, "delete") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: identity delete <fingerprint>\n"); return 1; }
        return cmd_delete(engine, argv[sub + 1]);
    } else if (strcmp(subcmd, "list") == 0) {
        return cmd_list(engine);
    } else if (strcmp(subcmd, "load") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: identity load <fingerprint>\n"); return 1; }
        return cmd_load(engine, argv[sub + 1]);
    } else if (strcmp(subcmd, "whoami") == 0) {
        cmd_whoami(engine); return 0;
    } else if (strcmp(subcmd, "change-password") == 0) {
        cmd_change_password(engine); return 0;
    } else if (strcmp(subcmd, "register") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: identity register <name>\n"); return 1; }
        return cmd_register(engine, argv[sub + 1]);
    } else if (strcmp(subcmd, "name") == 0) {
        return cmd_name(engine);
    } else if (strcmp(subcmd, "lookup") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: identity lookup <name>\n"); return 1; }
        return cmd_lookup(engine, argv[sub + 1]);
    } else if (strcmp(subcmd, "lookup-profile") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: identity lookup-profile <name|fp>\n"); return 1; }
        return cmd_lookup_profile(engine, argv[sub + 1]);
    } else if (strcmp(subcmd, "profile") == 0) {
        if (sub + 1 >= argc) {
            return cmd_profile(engine, NULL, NULL);
        }
        /* Parse field=value */
        char *eq = strchr(argv[sub + 1], '=');
        if (!eq) { fprintf(stderr, "Usage: identity profile [field=value]\n"); return 1; }
        *eq = '\0';
        return cmd_profile(engine, argv[sub + 1], eq + 1);
    } else if (strcmp(subcmd, "set-nickname") == 0) {
        if (sub + 2 >= argc) { fprintf(stderr, "Usage: identity set-nickname <fp> <nickname>\n"); return 1; }
        return cmd_set_nickname(engine, argv[sub + 1], argv[sub + 2]);
    } else if (strcmp(subcmd, "get-avatar") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: identity get-avatar <fp>\n"); return 1; }
        return cmd_get_avatar(engine, argv[sub + 1]);
    } else if (strcmp(subcmd, "get-mnemonic") == 0) {
        return cmd_get_mnemonic(engine);
    } else if (strcmp(subcmd, "refresh-profile") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: identity refresh-profile <fp>\n"); return 1; }
        return cmd_refresh_profile(engine, argv[sub + 1]);
    } else {
        fprintf(stderr, "Unknown identity subcommand: %s\n", subcmd);
        return 1;
    }
}

/* ---------- contact ---------- */
int dispatch_contact(dna_engine_t *engine, int argc, char **argv, int sub) {
    if (sub >= argc || strcmp(argv[sub], "help") == 0) {
        fprintf(stderr, "Contacts — Manage your contact list with salt-based key exchange\n\n");
        fprintf(stderr, "  list                       Show all contacts with status\n");
        fprintf(stderr, "  remove <fp>                Remove contact (deletes messages, keys, cache)\n");
        fprintf(stderr, "\n  Requests (required for messaging — establishes shared DHT salt):\n");
        fprintf(stderr, "  request <fp> [message]     Send a contact request\n");
        fprintf(stderr, "  requests                   List pending incoming requests\n");
        fprintf(stderr, "  request-count              Count pending requests\n");
        fprintf(stderr, "  approve <fp>               Accept a contact request\n");
        fprintf(stderr, "  deny <fp>                  Reject a contact request\n");
        fprintf(stderr, "\n  Blocking:\n");
        fprintf(stderr, "  block <name|fp>            Block a user\n");
        fprintf(stderr, "  unblock <fp>               Unblock a user\n");
        fprintf(stderr, "  blocked                    List blocked users\n");
        fprintf(stderr, "  is-blocked <fp>            Check if a user is blocked\n");
        fprintf(stderr, "\n  Sync:\n");
        fprintf(stderr, "  check-inbox <name|fp>      Check for offline messages from contact\n");
        fprintf(stderr, "  sync-up                    Push local contacts to DHT\n");
        fprintf(stderr, "  sync-down                  Pull contacts from DHT (restores salts)\n");
        return 1;
    }
    const char *subcmd = argv[sub];
    if (strcmp(subcmd, "list") == 0) {
        return cmd_contacts(engine);
    } else if (strcmp(subcmd, "remove") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: contact remove <fp>\n"); return 1; }
        return cmd_remove_contact(engine, argv[sub + 1]);
    } else if (strcmp(subcmd, "request") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: contact request <fp> [message]\n"); return 1; }
        const char *msg = NULL;
        if (sub + 2 < argc) {
            /* Concatenate remaining args as message */
            static char req_msg[2048];
            req_msg[0] = '\0';
            for (int i = sub + 2; i < argc; i++) {
                if (i > sub + 2) strncat(req_msg, " ", sizeof(req_msg) - strlen(req_msg) - 1);
                strncat(req_msg, argv[i], sizeof(req_msg) - strlen(req_msg) - 1);
            }
            msg = req_msg;
        }
        return cmd_request(engine, argv[sub + 1], msg);
    } else if (strcmp(subcmd, "requests") == 0) {
        return cmd_requests(engine);
    } else if (strcmp(subcmd, "request-count") == 0) {
        return cmd_request_count(engine);
    } else if (strcmp(subcmd, "approve") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: contact approve <fp>\n"); return 1; }
        return cmd_approve(engine, argv[sub + 1]);
    } else if (strcmp(subcmd, "deny") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: contact deny <fp>\n"); return 1; }
        return cmd_deny(engine, argv[sub + 1]);
    } else if (strcmp(subcmd, "block") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: contact block <name|fp>\n"); return 1; }
        return cmd_block(engine, argv[sub + 1]);
    } else if (strcmp(subcmd, "unblock") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: contact unblock <fp>\n"); return 1; }
        return cmd_unblock(engine, argv[sub + 1]);
    } else if (strcmp(subcmd, "blocked") == 0) {
        return cmd_blocked(engine);
    } else if (strcmp(subcmd, "is-blocked") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: contact is-blocked <fp>\n"); return 1; }
        return cmd_is_blocked(engine, argv[sub + 1]);
    } else if (strcmp(subcmd, "check-inbox") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: contact check-inbox <name|fp>\n"); return 1; }
        return cmd_check_inbox(engine, argv[sub + 1]);
    } else if (strcmp(subcmd, "sync-up") == 0) {
        return cmd_sync_contacts_up(engine);
    } else if (strcmp(subcmd, "sync-down") == 0) {
        return cmd_sync_contacts_down(engine);
    } else {
        fprintf(stderr, "Unknown contact subcommand: %s\n", subcmd);
        return 1;
    }
}

/* ---------- message ---------- */
int dispatch_message(dna_engine_t *engine, int argc, char **argv, int sub) {
    if (sub >= argc || strcmp(argv[sub], "help") == 0) {
        fprintf(stderr, "Messages — Kyber1024 encrypted direct messages via DHT\n\n");
        fprintf(stderr, "  send <name|fp> <text...>   Send encrypted message (requires contact)\n");
        fprintf(stderr, "  list <name|fp>             Show conversation with a contact\n");
        fprintf(stderr, "  page <fp> <limit> <offset> Paginated message history\n");
        fprintf(stderr, "  delete <message_id>        Delete a message locally\n");
        fprintf(stderr, "  mark-read <name|fp>        Mark conversation as read\n");
        fprintf(stderr, "  unread <name|fp>           Show unread message count\n");
        fprintf(stderr, "\n  Offline & Queue:\n");
        fprintf(stderr, "  check-offline              Fetch any pending offline messages\n");
        fprintf(stderr, "  listen                     Listen for incoming messages (blocks)\n");
        fprintf(stderr, "  queue-status               Show outgoing message queue\n");
        fprintf(stderr, "  queue-send <name|fp> <msg> Queue message for later delivery\n");
        fprintf(stderr, "  queue-capacity <n>         Set max queue size\n");
        fprintf(stderr, "  retry-pending              Retry all pending messages\n");
        fprintf(stderr, "  retry-message <id>         Retry a specific message\n");
        fprintf(stderr, "\n  Backup:\n");
        fprintf(stderr, "  backup                     Export messages to backup\n");
        fprintf(stderr, "  restore                    Import messages from backup\n");
        return 1;
    }
    const char *subcmd = argv[sub];
    if (strcmp(subcmd, "send") == 0) {
        if (sub + 2 >= argc) { fprintf(stderr, "Usage: message send <recipient> <message...>\n"); return 1; }
        /* Concatenate remaining args as message */
        static char msg_buf[4096];
        msg_buf[0] = '\0';
        for (int i = sub + 2; i < argc; i++) {
            if (i > sub + 2) strncat(msg_buf, " ", sizeof(msg_buf) - strlen(msg_buf) - 1);
            strncat(msg_buf, argv[i], sizeof(msg_buf) - strlen(msg_buf) - 1);
        }
        return cmd_send(engine, argv[sub + 1], msg_buf);
    } else if (strcmp(subcmd, "list") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: message list <fp>\n"); return 1; }
        return cmd_messages(engine, argv[sub + 1]);
    } else if (strcmp(subcmd, "page") == 0) {
        if (sub + 3 >= argc) { fprintf(stderr, "Usage: message page <fp> <limit> <offset>\n"); return 1; }
        return cmd_messages_page(engine, argv[sub + 1], atoi(argv[sub + 2]), atoi(argv[sub + 3]));
    } else if (strcmp(subcmd, "delete") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: message delete <message_id>\n"); return 1; }
        return cmd_delete_message(engine, strtoll(argv[sub + 1], NULL, 10));
    } else if (strcmp(subcmd, "mark-read") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: message mark-read <name|fp>\n"); return 1; }
        return cmd_mark_read(engine, argv[sub + 1]);
    } else if (strcmp(subcmd, "unread") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: message unread <name|fp>\n"); return 1; }
        return cmd_unread(engine, argv[sub + 1]);
    } else if (strcmp(subcmd, "check-offline") == 0) {
        return cmd_check_offline(engine);
    } else if (strcmp(subcmd, "listen") == 0) {
        return cmd_listen(engine);
    } else if (strcmp(subcmd, "queue-status") == 0) {
        return cmd_queue_status(engine);
    } else if (strcmp(subcmd, "queue-send") == 0) {
        if (sub + 2 >= argc) { fprintf(stderr, "Usage: message queue-send <recipient> <message...>\n"); return 1; }
        static char qmsg_buf[4096];
        qmsg_buf[0] = '\0';
        for (int i = sub + 2; i < argc; i++) {
            if (i > sub + 2) strncat(qmsg_buf, " ", sizeof(qmsg_buf) - strlen(qmsg_buf) - 1);
            strncat(qmsg_buf, argv[i], sizeof(qmsg_buf) - strlen(qmsg_buf) - 1);
        }
        return cmd_queue_send(engine, argv[sub + 1], qmsg_buf);
    } else if (strcmp(subcmd, "queue-capacity") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: message queue-capacity <n>\n"); return 1; }
        return cmd_set_queue_capacity(engine, atoi(argv[sub + 1]));
    } else if (strcmp(subcmd, "retry-pending") == 0) {
        return cmd_retry_pending(engine);
    } else if (strcmp(subcmd, "retry-message") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: message retry-message <message_id>\n"); return 1; }
        return cmd_retry_message(engine, strtoll(argv[sub + 1], NULL, 10));
    } else if (strcmp(subcmd, "backup") == 0) {
        return cmd_backup_messages(engine);
    } else if (strcmp(subcmd, "restore") == 0) {
        return cmd_restore_messages(engine);
    } else {
        fprintf(stderr, "Unknown message subcommand: %s\n", subcmd);
        return 1;
    }
}

/* ---------- group ---------- */
int dispatch_group(dna_engine_t *engine, int argc, char **argv, int sub) {
    if (sub >= argc || strcmp(argv[sub], "help") == 0) {
        fprintf(stderr, "Groups — Encrypted group chats with GEK key rotation\n\n");
        fprintf(stderr, "  list                       List your groups\n");
        fprintf(stderr, "  create <name>              Create a new group\n");
        fprintf(stderr, "  send <uuid> <text...>      Send message to group\n");
        fprintf(stderr, "  info <uuid>                Show group details\n");
        fprintf(stderr, "  members <uuid>             List group members\n");
        fprintf(stderr, "  invite <uuid> <fp>         Invite someone to group\n");
        fprintf(stderr, "  messages <name|uuid>       Show group message history\n");
        fprintf(stderr, "\n  Invitations:\n");
        fprintf(stderr, "  invitations                List pending group invitations\n");
        fprintf(stderr, "  invite-accept <uuid>       Accept a group invitation\n");
        fprintf(stderr, "  invite-reject <uuid>       Reject a group invitation\n");
        fprintf(stderr, "\n  Sync & Keys:\n");
        fprintf(stderr, "  sync <uuid>                Sync specific group from DHT\n");
        fprintf(stderr, "  sync-all                   Sync all groups\n");
        fprintf(stderr, "  sync-up                    Push local groups to DHT\n");
        fprintf(stderr, "  sync-down                  Pull groups from DHT\n");
        fprintf(stderr, "  publish-gek <name|uuid>    Publish Group Encryption Key\n");
        fprintf(stderr, "  gek-fetch <uuid>           Fetch GEK from DHT\n");
        return 1;
    }
    const char *subcmd = argv[sub];
    if (strcmp(subcmd, "list") == 0) {
        return cmd_group_list(engine);
    } else if (strcmp(subcmd, "create") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: group create <name>\n"); return 1; }
        return cmd_group_create(engine, argv[sub + 1]);
    } else if (strcmp(subcmd, "send") == 0) {
        if (sub + 2 >= argc) { fprintf(stderr, "Usage: group send <uuid> <message...>\n"); return 1; }
        static char gmsg_buf[4096];
        gmsg_buf[0] = '\0';
        for (int i = sub + 2; i < argc; i++) {
            if (i > sub + 2) strncat(gmsg_buf, " ", sizeof(gmsg_buf) - strlen(gmsg_buf) - 1);
            strncat(gmsg_buf, argv[i], sizeof(gmsg_buf) - strlen(gmsg_buf) - 1);
        }
        return cmd_group_send(engine, argv[sub + 1], gmsg_buf);
    } else if (strcmp(subcmd, "info") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: group info <uuid>\n"); return 1; }
        return cmd_group_info(engine, argv[sub + 1]);
    } else if (strcmp(subcmd, "members") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: group members <uuid>\n"); return 1; }
        return cmd_group_members(engine, argv[sub + 1]);
    } else if (strcmp(subcmd, "invite") == 0) {
        if (sub + 2 >= argc) { fprintf(stderr, "Usage: group invite <uuid> <fp>\n"); return 1; }
        return cmd_group_invite(engine, argv[sub + 1], argv[sub + 2]);
    } else if (strcmp(subcmd, "messages") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: group messages <name|uuid>\n"); return 1; }
        return cmd_group_messages(engine, argv[sub + 1]);
    } else if (strcmp(subcmd, "sync") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: group sync <uuid>\n"); return 1; }
        return cmd_group_sync(engine, argv[sub + 1]);
    } else if (strcmp(subcmd, "sync-all") == 0) {
        return cmd_sync_groups(engine);
    } else if (strcmp(subcmd, "sync-up") == 0) {
        return cmd_sync_groups_up(engine);
    } else if (strcmp(subcmd, "sync-down") == 0) {
        return cmd_sync_groups_down(engine);
    } else if (strcmp(subcmd, "publish-gek") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: group publish-gek <name|uuid>\n"); return 1; }
        return cmd_group_publish_gek(engine, argv[sub + 1]);
    } else if (strcmp(subcmd, "gek-fetch") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: group gek-fetch <uuid>\n"); return 1; }
        return cmd_gek_fetch(engine, argv[sub + 1]);
    } else if (strcmp(subcmd, "invitations") == 0) {
        return cmd_invitations(engine);
    } else if (strcmp(subcmd, "invite-accept") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: group invite-accept <uuid>\n"); return 1; }
        return cmd_invite_accept(engine, argv[sub + 1]);
    } else if (strcmp(subcmd, "invite-reject") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: group invite-reject <uuid>\n"); return 1; }
        return cmd_invite_reject(engine, argv[sub + 1]);
    } else {
        fprintf(stderr, "Unknown group subcommand: %s\n", subcmd);
        return 1;
    }
}

/* ---------- channel ---------- */
int dispatch_channel(dna_engine_t *engine, int argc, char **argv, int sub) {
    if (sub >= argc || strcmp(argv[sub], "help") == 0) {
        fprintf(stderr, "Channels — Public broadcast channels on DHT\n\n");
        fprintf(stderr, "  create <name> [description]  Create a new channel\n");
        fprintf(stderr, "  get <uuid>                 Show channel info\n");
        fprintf(stderr, "  delete <uuid>              Delete your channel\n");
        fprintf(stderr, "  discover [--days N]        Browse channels from DHT index (legacy)\n");
        fprintf(stderr, "  list                       List public channels from server\n");
        fprintf(stderr, "  search <query>             Search channels by name/description\n");
        fprintf(stderr, "  post <uuid> <body>         Post to a channel\n");
        fprintf(stderr, "  posts <uuid> [--days N]    Read channel posts\n");
        fprintf(stderr, "  subscribe <uuid>           Subscribe to a channel\n");
        fprintf(stderr, "  unsubscribe <uuid>         Unsubscribe from a channel\n");
        fprintf(stderr, "  subscriptions              List your subscriptions\n");
        fprintf(stderr, "  sync                       Sync all channel subscriptions\n");
        return 1;
    }
    const char *subcmd = argv[sub];
    if (strcmp(subcmd, "create") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: channel create <name> [description]\n"); return 1; }
        const char *desc = (sub + 2 < argc) ? argv[sub + 2] : NULL;
        return cmd_channel_create(engine, argv[sub + 1], desc);
    } else if (strcmp(subcmd, "get") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: channel get <uuid>\n"); return 1; }
        return cmd_channel_get(engine, argv[sub + 1]);
    } else if (strcmp(subcmd, "delete") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: channel delete <uuid>\n"); return 1; }
        return cmd_channel_delete(engine, argv[sub + 1]);
    } else if (strcmp(subcmd, "discover") == 0) {
        int days = 7;
        for (int i = sub + 1; i < argc; i++) {
            if (strcmp(argv[i], "--days") == 0 && i + 1 < argc) {
                days = atoi(argv[++i]);
            }
        }
        return cmd_channel_discover(engine, days);
    } else if (strcmp(subcmd, "list") == 0) {
        return cmd_channel_list(engine);
    } else if (strcmp(subcmd, "search") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: channel search <query>\n"); return 1; }
        /* Concatenate remaining args as query */
        static char search_buf[256];
        search_buf[0] = '\0';
        for (int i = sub + 1; i < argc; i++) {
            if (i > sub + 1) strncat(search_buf, " ", sizeof(search_buf) - strlen(search_buf) - 1);
            strncat(search_buf, argv[i], sizeof(search_buf) - strlen(search_buf) - 1);
        }
        return cmd_channel_search(engine, search_buf);
    } else if (strcmp(subcmd, "post") == 0) {
        if (sub + 2 >= argc) { fprintf(stderr, "Usage: channel post <uuid> <body>\n"); return 1; }
        /* Concatenate remaining args as body */
        static char post_buf[4096];
        post_buf[0] = '\0';
        for (int i = sub + 2; i < argc; i++) {
            if (i > sub + 2) strncat(post_buf, " ", sizeof(post_buf) - strlen(post_buf) - 1);
            strncat(post_buf, argv[i], sizeof(post_buf) - strlen(post_buf) - 1);
        }
        return cmd_channel_post(engine, argv[sub + 1], post_buf);
    } else if (strcmp(subcmd, "posts") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: channel posts <uuid> [--days N]\n"); return 1; }
        int days = 0;
        for (int i = sub + 2; i < argc; i++) {
            if (strcmp(argv[i], "--days") == 0 && i + 1 < argc) {
                days = atoi(argv[++i]);
            }
        }
        return cmd_channel_posts(engine, argv[sub + 1], days);
    } else if (strcmp(subcmd, "subscribe") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: channel subscribe <uuid>\n"); return 1; }
        return cmd_channel_subscribe(engine, argv[sub + 1]);
    } else if (strcmp(subcmd, "unsubscribe") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: channel unsubscribe <uuid>\n"); return 1; }
        return cmd_channel_unsubscribe(engine, argv[sub + 1]);
    } else if (strcmp(subcmd, "subscriptions") == 0) {
        return cmd_channel_subscriptions(engine);
    } else if (strcmp(subcmd, "sync") == 0) {
        return cmd_channel_sync(engine);
    } else {
        fprintf(stderr, "Unknown channel subcommand: %s\n", subcmd);
        return 1;
    }
}

/* ---------- wallet ---------- */
int dispatch_wallet(dna_engine_t *engine, int argc, char **argv, int sub) {
    if (sub >= argc || strcmp(argv[sub], "help") == 0) {
        fprintf(stderr, "Wallet — Multi-chain wallet (Backbone, Ethereum, Solana, Tron, BSC)\n\n");
        fprintf(stderr, "  list                       List all wallets with addresses\n");
        fprintf(stderr, "  balance <index>            Show balances (0=ETH, 1=SOL, 2=TRX, 3=Backbone, 4=BSC)\n");
        fprintf(stderr, "  send <idx> <net> <token> <to> <amount>  Send tokens\n");
        fprintf(stderr, "  transactions <idx> [net]   Transaction history (Backbone|Solana|Ethereum|Tron|BSC)\n");
        fprintf(stderr, "  estimate-gas <network>     Estimate gas fees for a network\n");
        return 1;
    }
    const char *subcmd = argv[sub];
    if (strcmp(subcmd, "list") == 0) {
        return cmd_wallets(engine);
    } else if (strcmp(subcmd, "balance") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: wallet balance <wallet_index>\n"); return 1; }
        return cmd_balance(engine, atoi(argv[sub + 1]));
    } else if (strcmp(subcmd, "send") == 0) {
        if (sub + 5 >= argc) { fprintf(stderr, "Usage: wallet send <wallet_idx> <network> <token> <to_address> <amount>\n"); return 1; }
        return cmd_send_tokens(engine, atoi(argv[sub + 1]), argv[sub + 2], argv[sub + 3], argv[sub + 4], argv[sub + 5]);
    } else if (strcmp(subcmd, "transactions") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: wallet transactions <wallet_index> [network]\n  Networks: Backbone (default), Solana, Ethereum, Tron, BSC\n"); return 1; }
        const char *net = (sub + 2 < argc) ? argv[sub + 2] : NULL;
        return cmd_transactions(engine, atoi(argv[sub + 1]), net);
    } else if (strcmp(subcmd, "estimate-gas") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: wallet estimate-gas <network_id>\n"); return 1; }
        return cmd_estimate_gas(engine, atoi(argv[sub + 1]));
    } else {
        fprintf(stderr, "Unknown wallet subcommand: %s\n", subcmd);
        return 1;
    }
}

/* ---------- dex ---------- */
int dispatch_dex(dna_engine_t *engine, int argc, char **argv, int sub) {
    if (sub >= argc || strcmp(argv[sub], "help") == 0) {
        fprintf(stderr, "DEX — Decentralized exchange trading\n\n");
        fprintf(stderr, "  quote <from> <to> <amount> [filter]  Get price quote\n");
        fprintf(stderr, "  swap <idx> <from> <to> <amount>      Execute swap from wallet\n");
        fprintf(stderr, "  pairs                                List available trading pairs\n");
        fprintf(stderr, "  weth balance                         Check wrapped ETH balance\n");
        fprintf(stderr, "  weth unwrap <amount>                 Unwrap WETH to ETH\n");
        return 1;
    }
    const char *subcmd = argv[sub];
    if (strcmp(subcmd, "quote") == 0) {
        if (sub + 3 >= argc) { fprintf(stderr, "Usage: dex quote <from_token> <to_token> <amount> [dex_filter]\n"); return 1; }
        const char *filter = (sub + 4 < argc) ? argv[sub + 4] : NULL;
        return cmd_dex_quote(engine, argv[sub + 1], argv[sub + 2], argv[sub + 3], filter);
    } else if (strcmp(subcmd, "swap") == 0) {
        if (sub + 4 >= argc) { fprintf(stderr, "Usage: dex swap <wallet_idx> <from_token> <to_token> <amount>\n"); return 1; }
        int wallet_idx = atoi(argv[sub + 1]);
        return cmd_dex_swap(engine, wallet_idx, argv[sub + 2], argv[sub + 3], argv[sub + 4]);
    } else if (strcmp(subcmd, "pairs") == 0) {
        return cmd_dex_pairs(engine);
    } else if (strcmp(subcmd, "weth") == 0) {
        /* Forward to REPL handler via strtok simulation */
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: dex weth balance | dex weth unwrap <amount>\n"); return 1; }
        const char *action = argv[sub + 1];

        char mnemonic[512] = {0};
        if (dna_engine_get_mnemonic(engine, mnemonic, sizeof(mnemonic)) != 0) {
            fprintf(stderr, "Error: Failed to get mnemonic\n");
            return -1;
        }
        uint8_t master_seed[64];
        if (bip39_mnemonic_to_seed(mnemonic, "", master_seed) != 0) {
            fprintf(stderr, "Error: Failed to derive master seed\n");
            qgp_secure_memzero(mnemonic, sizeof(mnemonic));
            qgp_secure_memzero(master_seed, sizeof(master_seed));
            return -1;
        }
        memset(mnemonic, 0, sizeof(mnemonic));

        eth_wallet_t wallet;
        if (eth_wallet_generate(master_seed, 64, &wallet) != 0) {
            fprintf(stderr, "Error: Failed to generate ETH wallet\n");
            memset(master_seed, 0, sizeof(master_seed));
            return -1;
        }
        memset(master_seed, 0, sizeof(master_seed));

        if (strcmp(action, "balance") == 0) {
            char weth_bal[64] = {0};
            if (eth_erc20_get_balance(wallet.address_hex,
                    "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2", 18,
                    weth_bal, sizeof(weth_bal)) == 0) {
                printf("WETH balance: %s\n", weth_bal);
            } else {
                printf("Error: Failed to get WETH balance\n");
            }
            eth_wallet_clear(&wallet);
            return 0;
        } else if (strcmp(action, "unwrap") == 0) {
            if (sub + 2 >= argc) { fprintf(stderr, "Usage: dex weth unwrap <amount>\n"); eth_wallet_clear(&wallet); return 1; }
            const char *amount = argv[sub + 2];
            printf("Unwrapping %s WETH -> ETH...\n", amount);
            char tx_hash[68] = {0};
            if (eth_weth_withdraw(wallet.private_key, wallet.address_hex,
                                   amount, ETH_GAS_FAST, tx_hash) == 0) {
                printf("WETH unwrap TX sent: %s\n", tx_hash);
                printf("View: https://etherscan.io/tx/%s\n", tx_hash);
            } else {
                printf("Error: WETH unwrap failed\n");
            }
            eth_wallet_clear(&wallet);
            return 0;
        } else {
            fprintf(stderr, "Unknown weth action: %s\n", action);
            eth_wallet_clear(&wallet);
            return 1;
        }
    } else {
        fprintf(stderr, "Unknown dex subcommand: %s\n", subcmd);
        return 1;
    }
}

/* ---------- network ---------- */
int dispatch_network(dna_engine_t *engine, int argc, char **argv, int sub) {
    if (sub >= argc || strcmp(argv[sub], "help") == 0) {
        fprintf(stderr, "Network — DHT connection, presence, diagnostics\n\n");
        fprintf(stderr, "  online <fp>                Check if a contact is online\n");
        fprintf(stderr, "  dht-status                 Show DHT connection status\n");
        fprintf(stderr, "  pause-presence             Stop broadcasting online status\n");
        fprintf(stderr, "  resume-presence            Resume online status broadcasting\n");
        fprintf(stderr, "  refresh-presence           Force re-broadcast presence\n");
        fprintf(stderr, "  changed                    Notify network change (WiFi/mobile switch)\n");
        fprintf(stderr, "  bootstrap-registry         Show bootstrap node registry\n");
        return 1;
    }
    const char *subcmd = argv[sub];
    if (strcmp(subcmd, "online") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: network online <fp>\n"); return 1; }
        return cmd_online(engine, argv[sub + 1]);
    } else if (strcmp(subcmd, "dht-status") == 0) {
        return cmd_dht_status(engine);
    } else if (strcmp(subcmd, "pause-presence") == 0) {
        return cmd_pause_presence(engine);
    } else if (strcmp(subcmd, "resume-presence") == 0) {
        return cmd_resume_presence(engine);
    } else if (strcmp(subcmd, "refresh-presence") == 0) {
        return cmd_refresh_presence(engine);
    } else if (strcmp(subcmd, "changed") == 0) {
        return cmd_network_changed(engine);
    } else if (strcmp(subcmd, "bootstrap-registry") == 0) {
        return cmd_bootstrap_registry(engine);
    } else {
        fprintf(stderr, "Unknown network subcommand: %s\n", subcmd);
        return 1;
    }
}

/* ---------- version ---------- */
int dispatch_version(dna_engine_t *engine, int argc, char **argv, int sub) {
    if (sub >= argc || strcmp(argv[sub], "help") == 0) {
        fprintf(stderr, "Version — Publish and check app versions on DHT\n\n");
        fprintf(stderr, "  publish --lib <v> --app <v> --nodus <v>  Publish version info to DHT\n");
        fprintf(stderr, "          [--lib-min <v>] [--app-min <v>]  Set minimum required versions\n");
        fprintf(stderr, "          [--nodus-min <v>]\n");
        fprintf(stderr, "  check                      Check latest published version\n");
        return 1;
    }
    const char *subcmd = argv[sub];
    if (strcmp(subcmd, "publish") == 0) {
        char *lib_ver = NULL, *lib_min = NULL;
        char *app_ver = NULL, *app_min = NULL;
        char *nodus_ver = NULL, *nodus_min = NULL;
        for (int i = sub + 1; i < argc; i++) {
            if (strcmp(argv[i], "--lib") == 0 && i + 1 < argc) {
                lib_ver = argv[++i];
            } else if (strcmp(argv[i], "--lib-min") == 0 && i + 1 < argc) {
                lib_min = argv[++i];
            } else if (strcmp(argv[i], "--app") == 0 && i + 1 < argc) {
                app_ver = argv[++i];
            } else if (strcmp(argv[i], "--app-min") == 0 && i + 1 < argc) {
                app_min = argv[++i];
            } else if (strcmp(argv[i], "--nodus") == 0 && i + 1 < argc) {
                nodus_ver = argv[++i];
            } else if (strcmp(argv[i], "--nodus-min") == 0 && i + 1 < argc) {
                nodus_min = argv[++i];
            }
        }
        if (!lib_ver || !app_ver || !nodus_ver) {
            fprintf(stderr, "Usage: version publish --lib <ver> --app <ver> --nodus <ver>\n");
            fprintf(stderr, "       [--lib-min <ver>] [--app-min <ver>] [--nodus-min <ver>]\n");
            return 1;
        }
        return cmd_publish_version(engine, lib_ver, lib_min, app_ver, app_min, nodus_ver, nodus_min);
    } else if (strcmp(subcmd, "check") == 0) {
        return cmd_check_version(engine);
    } else {
        fprintf(stderr, "Unknown version subcommand: %s\n", subcmd);
        return 1;
    }
}

/* ---------- sign ---------- */
int dispatch_sign(dna_engine_t *engine, int argc, char **argv, int sub) {
    if (sub >= argc || strcmp(argv[sub], "help") == 0) {
        fprintf(stderr, "Sign — Dilithium5 digital signatures\n\n");
        fprintf(stderr, "  data <text...>             Sign data with your private key\n");
        fprintf(stderr, "  pubkey                     Export your public signing key\n");
        return 1;
    }
    const char *subcmd = argv[sub];
    if (strcmp(subcmd, "data") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: sign data <data...>\n"); return 1; }
        /* Concatenate remaining args as data */
        static char sign_buf[4096];
        sign_buf[0] = '\0';
        for (int i = sub + 1; i < argc; i++) {
            if (i > sub + 1) strncat(sign_buf, " ", sizeof(sign_buf) - strlen(sign_buf) - 1);
            strncat(sign_buf, argv[i], sizeof(sign_buf) - strlen(sign_buf) - 1);
        }
        return cmd_sign(engine, sign_buf);
    } else if (strcmp(subcmd, "pubkey") == 0) {
        return cmd_signing_pubkey(engine);
    } else {
        fprintf(stderr, "Unknown sign subcommand: %s\n", subcmd);
        return 1;
    }
}

/* ---------- debug ---------- */
int dispatch_debug(dna_engine_t *engine, int argc, char **argv, int sub) {
    if (sub >= argc || strcmp(argv[sub], "help") == 0) {
        fprintf(stderr, "Debug — Logging and diagnostics\n\n");
        fprintf(stderr, "  log-level [level]          Get/set log level (DEBUG, INFO, WARN, ERROR)\n");
        fprintf(stderr, "  log-tags [tags]            Filter logs by tag\n");
        fprintf(stderr, "  log <on|off>               Enable/disable logging\n");
        fprintf(stderr, "  entries [max]              Show recent log entries\n");
        fprintf(stderr, "  count                      Count total log entries\n");
        fprintf(stderr, "  clear                      Clear all log entries\n");
        fprintf(stderr, "  export <filepath>          Export logs to file\n");
        fprintf(stderr, "  inbox listen               Listen for encrypted debug logs on DHT\n");
        fprintf(stderr, "  send <fp> <file> [hint]    Send encrypted debug log to receiver\n");
        return 1;
    }
    const char *subcmd = argv[sub];
    if (strcmp(subcmd, "send") == 0) {
        if (sub + 2 >= argc) {
            fprintf(stderr, "Usage: debug send <receiver_fp_hex> <file> [hint]\n");
            return 1;
        }
        const char *hint = (sub + 3 < argc) ? argv[sub + 3] : NULL;
        return cmd_debug_send(engine, argv[sub + 1], argv[sub + 2], hint);
    } else if (strcmp(subcmd, "inbox") == 0) {
        if (sub + 1 >= argc || strcmp(argv[sub + 1], "listen") != 0) {
            fprintf(stderr, "Usage: debug inbox listen\n");
            return 1;
        }
        return cmd_debug_inbox_listen(engine);
    } else if (strcmp(subcmd, "log-level") == 0) {
        const char *level = (sub + 1 < argc) ? argv[sub + 1] : NULL;
        return cmd_log_level(engine, level);
    } else if (strcmp(subcmd, "log-tags") == 0) {
        const char *tags = (sub + 1 < argc) ? argv[sub + 1] : NULL;
        return cmd_log_tags(engine, tags);
    } else if (strcmp(subcmd, "log") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: debug log <on|off>\n"); return 1; }
        bool enable = (strcmp(argv[sub + 1], "on") == 0);
        return cmd_debug_log(engine, enable);
    } else if (strcmp(subcmd, "entries") == 0) {
        int n = (sub + 1 < argc) ? atoi(argv[sub + 1]) : 50;
        return cmd_debug_entries(engine, n);
    } else if (strcmp(subcmd, "count") == 0) {
        return cmd_debug_count(engine);
    } else if (strcmp(subcmd, "clear") == 0) {
        return cmd_debug_clear(engine);
    } else if (strcmp(subcmd, "export") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: debug export <filepath>\n"); return 1; }
        return cmd_debug_export(engine, argv[sub + 1]);
    } else {
        fprintf(stderr, "Unknown debug subcommand: %s\n", subcmd);
        return 1;
    }
}

/* ============================================================================
 * GROUP DISPATCHERS — REPL-based (for execute_command)
 * ============================================================================ */

/* ---------- identity (REPL) ---------- */
int dispatch_identity_repl(dna_engine_t *engine, const char *subcmd) {
    if (!subcmd || strcmp(subcmd, "help") == 0) {
        fprintf(stderr, "Identity — create | restore | delete | list | load | whoami\n");
        fprintf(stderr, "  get-mnemonic | change-password | register | name | profile\n");
        fprintf(stderr, "  lookup | lookup-profile | set-nickname | get-avatar | refresh-profile\n");
        return 1;
    }
    if (strcmp(subcmd, "create") == 0) {
        char *name = strtok(NULL, " \t");
        if (!name) { fprintf(stderr, "Usage: identity create <name>\n"); return 1; }
        return cmd_create(engine, name);
    } else if (strcmp(subcmd, "restore") == 0) {
        char *mnemonic = strtok(NULL, "");
        if (!mnemonic) { fprintf(stderr, "Usage: identity restore <mnemonic...>\n"); return 1; }
        return cmd_restore(engine, mnemonic);
    } else if (strcmp(subcmd, "delete") == 0) {
        char *fp = strtok(NULL, " \t");
        if (!fp) { fprintf(stderr, "Usage: identity delete <fingerprint>\n"); return 1; }
        return cmd_delete(engine, fp);
    } else if (strcmp(subcmd, "list") == 0) {
        return cmd_list(engine);
    } else if (strcmp(subcmd, "load") == 0) {
        char *fp = strtok(NULL, " \t");
        if (!fp) { fprintf(stderr, "Usage: identity load <fingerprint>\n"); return 1; }
        return cmd_load(engine, fp);
    } else if (strcmp(subcmd, "whoami") == 0) {
        cmd_whoami(engine); return 0;
    } else if (strcmp(subcmd, "change-password") == 0) {
        cmd_change_password(engine); return 0;
    } else if (strcmp(subcmd, "register") == 0) {
        char *name = strtok(NULL, " \t");
        if (!name) { fprintf(stderr, "Usage: identity register <name>\n"); return 1; }
        return cmd_register(engine, name);
    } else if (strcmp(subcmd, "name") == 0) {
        return cmd_name(engine);
    } else if (strcmp(subcmd, "lookup") == 0) {
        char *name = strtok(NULL, " \t");
        if (!name) { fprintf(stderr, "Usage: identity lookup <name>\n"); return 1; }
        return cmd_lookup(engine, name);
    } else if (strcmp(subcmd, "lookup-profile") == 0) {
        char *id = strtok(NULL, " \t");
        if (!id) { fprintf(stderr, "Usage: identity lookup-profile <name|fp>\n"); return 1; }
        return cmd_lookup_profile(engine, id);
    } else if (strcmp(subcmd, "profile") == 0) {
        char *arg = strtok(NULL, " \t");
        if (!arg) {
            return cmd_profile(engine, NULL, NULL);
        }
        char *eq = strchr(arg, '=');
        if (!eq) { fprintf(stderr, "Usage: identity profile [field=value]\n"); return 1; }
        *eq = '\0';
        return cmd_profile(engine, arg, eq + 1);
    } else if (strcmp(subcmd, "set-nickname") == 0) {
        char *fp = strtok(NULL, " \t");
        char *nick = strtok(NULL, " \t");
        if (!fp || !nick) { fprintf(stderr, "Usage: identity set-nickname <fp> <nickname>\n"); return 1; }
        return cmd_set_nickname(engine, fp, nick);
    } else if (strcmp(subcmd, "get-avatar") == 0) {
        char *fp = strtok(NULL, " \t");
        if (!fp) { fprintf(stderr, "Usage: identity get-avatar <fp>\n"); return 1; }
        return cmd_get_avatar(engine, fp);
    } else if (strcmp(subcmd, "get-mnemonic") == 0) {
        return cmd_get_mnemonic(engine);
    } else if (strcmp(subcmd, "refresh-profile") == 0) {
        char *fp = strtok(NULL, " \t");
        if (!fp) { fprintf(stderr, "Usage: identity refresh-profile <fp>\n"); return 1; }
        return cmd_refresh_profile(engine, fp);
    } else {
        fprintf(stderr, "Unknown identity subcommand: %s\n", subcmd);
        return 1;
    }
}

/* ---------- contact (REPL) ---------- */
int dispatch_contact_repl(dna_engine_t *engine, const char *subcmd) {
    if (!subcmd || strcmp(subcmd, "help") == 0) {
        fprintf(stderr, "Contacts — list | remove | request | requests | request-count\n");
        fprintf(stderr, "  approve | deny | block | unblock | blocked | is-blocked\n");
        fprintf(stderr, "  check-inbox | sync-up | sync-down\n");
        return 1;
    }
    if (strcmp(subcmd, "list") == 0) {
        return cmd_contacts(engine);
    } else if (strcmp(subcmd, "remove") == 0) {
        char *fp = strtok(NULL, " \t");
        if (!fp) { fprintf(stderr, "Usage: contact remove <fp>\n"); return 1; }
        return cmd_remove_contact(engine, fp);
    } else if (strcmp(subcmd, "request") == 0) {
        char *fp = strtok(NULL, " \t");
        if (!fp) { fprintf(stderr, "Usage: contact request <fp> [message]\n"); return 1; }
        char *msg = strtok(NULL, "");
        return cmd_request(engine, fp, msg);
    } else if (strcmp(subcmd, "requests") == 0) {
        return cmd_requests(engine);
    } else if (strcmp(subcmd, "request-count") == 0) {
        return cmd_request_count(engine);
    } else if (strcmp(subcmd, "approve") == 0) {
        char *fp = strtok(NULL, " \t");
        if (!fp) { fprintf(stderr, "Usage: contact approve <fp>\n"); return 1; }
        return cmd_approve(engine, fp);
    } else if (strcmp(subcmd, "deny") == 0) {
        char *fp = strtok(NULL, " \t");
        if (!fp) { fprintf(stderr, "Usage: contact deny <fp>\n"); return 1; }
        return cmd_deny(engine, fp);
    } else if (strcmp(subcmd, "block") == 0) {
        char *id = strtok(NULL, " \t");
        if (!id) { fprintf(stderr, "Usage: contact block <name|fp>\n"); return 1; }
        return cmd_block(engine, id);
    } else if (strcmp(subcmd, "unblock") == 0) {
        char *fp = strtok(NULL, " \t");
        if (!fp) { fprintf(stderr, "Usage: contact unblock <fp>\n"); return 1; }
        return cmd_unblock(engine, fp);
    } else if (strcmp(subcmd, "blocked") == 0) {
        return cmd_blocked(engine);
    } else if (strcmp(subcmd, "is-blocked") == 0) {
        char *fp = strtok(NULL, " \t");
        if (!fp) { fprintf(stderr, "Usage: contact is-blocked <fp>\n"); return 1; }
        return cmd_is_blocked(engine, fp);
    } else if (strcmp(subcmd, "check-inbox") == 0) {
        char *id = strtok(NULL, " \t");
        if (!id) { fprintf(stderr, "Usage: contact check-inbox <name|fp>\n"); return 1; }
        return cmd_check_inbox(engine, id);
    } else if (strcmp(subcmd, "sync-up") == 0) {
        return cmd_sync_contacts_up(engine);
    } else if (strcmp(subcmd, "sync-down") == 0) {
        return cmd_sync_contacts_down(engine);
    } else {
        fprintf(stderr, "Unknown contact subcommand: %s\n", subcmd);
        return 1;
    }
}

/* ---------- message (REPL) ---------- */
int dispatch_message_repl(dna_engine_t *engine, const char *subcmd) {
    if (!subcmd || strcmp(subcmd, "help") == 0) {
        fprintf(stderr, "Messages — send | list | page | delete | mark-read | unread\n");
        fprintf(stderr, "  check-offline | listen | queue-status | queue-send\n");
        fprintf(stderr, "  queue-capacity | retry-pending | retry-message | backup | restore\n");
        return 1;
    }
    if (strcmp(subcmd, "send") == 0) {
        char *recipient = strtok(NULL, " \t");
        if (!recipient) { fprintf(stderr, "Usage: message send <recipient> <message...>\n"); return 1; }
        char *msg = strtok(NULL, "");
        if (!msg) { fprintf(stderr, "Usage: message send <recipient> <message...>\n"); return 1; }
        return cmd_send(engine, recipient, msg);
    } else if (strcmp(subcmd, "list") == 0) {
        char *fp = strtok(NULL, " \t");
        if (!fp) { fprintf(stderr, "Usage: message list <fp>\n"); return 1; }
        return cmd_messages(engine, fp);
    } else if (strcmp(subcmd, "page") == 0) {
        char *fp = strtok(NULL, " \t");
        char *lim = strtok(NULL, " \t");
        char *off = strtok(NULL, " \t");
        if (!fp || !lim || !off) { fprintf(stderr, "Usage: message page <fp> <limit> <offset>\n"); return 1; }
        return cmd_messages_page(engine, fp, atoi(lim), atoi(off));
    } else if (strcmp(subcmd, "delete") == 0) {
        char *id = strtok(NULL, " \t");
        if (!id) { fprintf(stderr, "Usage: message delete <message_id>\n"); return 1; }
        return cmd_delete_message(engine, strtoll(id, NULL, 10));
    } else if (strcmp(subcmd, "mark-read") == 0) {
        char *id = strtok(NULL, " \t");
        if (!id) { fprintf(stderr, "Usage: message mark-read <name|fp>\n"); return 1; }
        return cmd_mark_read(engine, id);
    } else if (strcmp(subcmd, "unread") == 0) {
        char *id = strtok(NULL, " \t");
        if (!id) { fprintf(stderr, "Usage: message unread <name|fp>\n"); return 1; }
        return cmd_unread(engine, id);
    } else if (strcmp(subcmd, "check-offline") == 0) {
        return cmd_check_offline(engine);
    } else if (strcmp(subcmd, "listen") == 0) {
        return cmd_listen(engine);
    } else if (strcmp(subcmd, "queue-status") == 0) {
        return cmd_queue_status(engine);
    } else if (strcmp(subcmd, "queue-send") == 0) {
        char *recipient = strtok(NULL, " \t");
        if (!recipient) { fprintf(stderr, "Usage: message queue-send <recipient> <message...>\n"); return 1; }
        char *msg = strtok(NULL, "");
        if (!msg) { fprintf(stderr, "Usage: message queue-send <recipient> <message...>\n"); return 1; }
        return cmd_queue_send(engine, recipient, msg);
    } else if (strcmp(subcmd, "queue-capacity") == 0) {
        char *n = strtok(NULL, " \t");
        if (!n) { fprintf(stderr, "Usage: message queue-capacity <n>\n"); return 1; }
        return cmd_set_queue_capacity(engine, atoi(n));
    } else if (strcmp(subcmd, "retry-pending") == 0) {
        return cmd_retry_pending(engine);
    } else if (strcmp(subcmd, "retry-message") == 0) {
        char *id = strtok(NULL, " \t");
        if (!id) { fprintf(stderr, "Usage: message retry-message <message_id>\n"); return 1; }
        return cmd_retry_message(engine, strtoll(id, NULL, 10));
    } else if (strcmp(subcmd, "backup") == 0) {
        return cmd_backup_messages(engine);
    } else if (strcmp(subcmd, "restore") == 0) {
        return cmd_restore_messages(engine);
    } else {
        fprintf(stderr, "Unknown message subcommand: %s\n", subcmd);
        return 1;
    }
}

/* ---------- group (REPL) ---------- */
int dispatch_group_repl(dna_engine_t *engine, const char *subcmd) {
    if (!subcmd || strcmp(subcmd, "help") == 0) {
        fprintf(stderr, "Groups — list | create | send | info | members | invite | messages\n");
        fprintf(stderr, "  sync | sync-all | sync-up | sync-down | publish-gek | gek-fetch\n");
        fprintf(stderr, "  invitations | invite-accept | invite-reject\n");
        return 1;
    }
    if (strcmp(subcmd, "list") == 0) {
        return cmd_group_list(engine);
    } else if (strcmp(subcmd, "create") == 0) {
        char *name = strtok(NULL, " \t");
        if (!name) { fprintf(stderr, "Usage: group create <name>\n"); return 1; }
        return cmd_group_create(engine, name);
    } else if (strcmp(subcmd, "send") == 0) {
        char *uuid = strtok(NULL, " \t");
        if (!uuid) { fprintf(stderr, "Usage: group send <uuid> <message...>\n"); return 1; }
        char *msg = strtok(NULL, "");
        if (!msg) { fprintf(stderr, "Usage: group send <uuid> <message...>\n"); return 1; }
        return cmd_group_send(engine, uuid, msg);
    } else if (strcmp(subcmd, "info") == 0) {
        char *uuid = strtok(NULL, " \t");
        if (!uuid) { fprintf(stderr, "Usage: group info <uuid>\n"); return 1; }
        return cmd_group_info(engine, uuid);
    } else if (strcmp(subcmd, "members") == 0) {
        char *uuid = strtok(NULL, " \t");
        if (!uuid) { fprintf(stderr, "Usage: group members <uuid>\n"); return 1; }
        return cmd_group_members(engine, uuid);
    } else if (strcmp(subcmd, "invite") == 0) {
        char *uuid = strtok(NULL, " \t");
        char *fp = strtok(NULL, " \t");
        if (!uuid || !fp) { fprintf(stderr, "Usage: group invite <uuid> <fp>\n"); return 1; }
        return cmd_group_invite(engine, uuid, fp);
    } else if (strcmp(subcmd, "messages") == 0) {
        char *id = strtok(NULL, " \t");
        if (!id) { fprintf(stderr, "Usage: group messages <name|uuid>\n"); return 1; }
        return cmd_group_messages(engine, id);
    } else if (strcmp(subcmd, "sync") == 0) {
        char *uuid = strtok(NULL, " \t");
        if (!uuid) { fprintf(stderr, "Usage: group sync <uuid>\n"); return 1; }
        return cmd_group_sync(engine, uuid);
    } else if (strcmp(subcmd, "sync-all") == 0) {
        return cmd_sync_groups(engine);
    } else if (strcmp(subcmd, "sync-up") == 0) {
        return cmd_sync_groups_up(engine);
    } else if (strcmp(subcmd, "sync-down") == 0) {
        return cmd_sync_groups_down(engine);
    } else if (strcmp(subcmd, "publish-gek") == 0) {
        char *id = strtok(NULL, " \t");
        if (!id) { fprintf(stderr, "Usage: group publish-gek <name|uuid>\n"); return 1; }
        return cmd_group_publish_gek(engine, id);
    } else if (strcmp(subcmd, "gek-fetch") == 0) {
        char *uuid = strtok(NULL, " \t");
        if (!uuid) { fprintf(stderr, "Usage: group gek-fetch <uuid>\n"); return 1; }
        return cmd_gek_fetch(engine, uuid);
    } else if (strcmp(subcmd, "invitations") == 0) {
        return cmd_invitations(engine);
    } else if (strcmp(subcmd, "invite-accept") == 0) {
        char *uuid = strtok(NULL, " \t");
        if (!uuid) { fprintf(stderr, "Usage: group invite-accept <uuid>\n"); return 1; }
        return cmd_invite_accept(engine, uuid);
    } else if (strcmp(subcmd, "invite-reject") == 0) {
        char *uuid = strtok(NULL, " \t");
        if (!uuid) { fprintf(stderr, "Usage: group invite-reject <uuid>\n"); return 1; }
        return cmd_invite_reject(engine, uuid);
    } else {
        fprintf(stderr, "Unknown group subcommand: %s\n", subcmd);
        return 1;
    }
}

/* ---------- channel (REPL) ---------- */
int dispatch_channel_repl(dna_engine_t *engine, const char *subcmd) {
    if (!subcmd || strcmp(subcmd, "help") == 0) {
        fprintf(stderr, "Channels — create | get | delete | list | search | discover\n");
        fprintf(stderr, "  post | posts | subscribe | unsubscribe | subscriptions | sync\n");
        return 1;
    }
    if (strcmp(subcmd, "create") == 0) {
        char *name = strtok(NULL, " \t");
        if (!name) { fprintf(stderr, "Usage: channel create <name> [description]\n"); return 1; }
        char *desc = strtok(NULL, "");
        return cmd_channel_create(engine, name, desc);
    } else if (strcmp(subcmd, "get") == 0) {
        char *uuid = strtok(NULL, " \t");
        if (!uuid) { fprintf(stderr, "Usage: channel get <uuid>\n"); return 1; }
        return cmd_channel_get(engine, uuid);
    } else if (strcmp(subcmd, "delete") == 0) {
        char *uuid = strtok(NULL, " \t");
        if (!uuid) { fprintf(stderr, "Usage: channel delete <uuid>\n"); return 1; }
        return cmd_channel_delete(engine, uuid);
    } else if (strcmp(subcmd, "discover") == 0) {
        int days = 7;
        char *arg = strtok(NULL, " \t");
        while (arg) {
            if (strcmp(arg, "--days") == 0) {
                char *val = strtok(NULL, " \t");
                if (val) days = atoi(val);
            }
            arg = strtok(NULL, " \t");
        }
        return cmd_channel_discover(engine, days);
    } else if (strcmp(subcmd, "list") == 0) {
        return cmd_channel_list(engine);
    } else if (strcmp(subcmd, "search") == 0) {
        char *query = strtok(NULL, "");
        if (!query) { fprintf(stderr, "Usage: channel search <query>\n"); return 1; }
        /* Trim leading whitespace */
        while (*query == ' ' || *query == '\t') query++;
        return cmd_channel_search(engine, query);
    } else if (strcmp(subcmd, "post") == 0) {
        char *uuid = strtok(NULL, " \t");
        if (!uuid) { fprintf(stderr, "Usage: channel post <uuid> <body>\n"); return 1; }
        char *body = strtok(NULL, "");
        if (!body) { fprintf(stderr, "Usage: channel post <uuid> <body>\n"); return 1; }
        return cmd_channel_post(engine, uuid, body);
    } else if (strcmp(subcmd, "posts") == 0) {
        char *uuid = strtok(NULL, " \t");
        if (!uuid) { fprintf(stderr, "Usage: channel posts <uuid> [--days N]\n"); return 1; }
        int days = 0;
        char *arg = strtok(NULL, " \t");
        while (arg) {
            if (strcmp(arg, "--days") == 0) {
                char *val = strtok(NULL, " \t");
                if (val) days = atoi(val);
            }
            arg = strtok(NULL, " \t");
        }
        return cmd_channel_posts(engine, uuid, days);
    } else if (strcmp(subcmd, "subscribe") == 0) {
        char *uuid = strtok(NULL, " \t");
        if (!uuid) { fprintf(stderr, "Usage: channel subscribe <uuid>\n"); return 1; }
        return cmd_channel_subscribe(engine, uuid);
    } else if (strcmp(subcmd, "unsubscribe") == 0) {
        char *uuid = strtok(NULL, " \t");
        if (!uuid) { fprintf(stderr, "Usage: channel unsubscribe <uuid>\n"); return 1; }
        return cmd_channel_unsubscribe(engine, uuid);
    } else if (strcmp(subcmd, "subscriptions") == 0) {
        return cmd_channel_subscriptions(engine);
    } else if (strcmp(subcmd, "sync") == 0) {
        return cmd_channel_sync(engine);
    } else {
        fprintf(stderr, "Unknown channel subcommand: %s\n", subcmd);
        return 1;
    }
}

/* ---------- wallet (REPL) ---------- */
int dispatch_wallet_repl(dna_engine_t *engine, const char *subcmd) {
    if (!subcmd || strcmp(subcmd, "help") == 0) {
        fprintf(stderr, "Wallet — list | balance | send | transactions | estimate-gas\n");
        return 1;
    }
    if (strcmp(subcmd, "list") == 0) {
        return cmd_wallets(engine);
    } else if (strcmp(subcmd, "balance") == 0) {
        char *idx = strtok(NULL, " \t");
        if (!idx) { fprintf(stderr, "Usage: wallet balance <wallet_index>\n"); return 1; }
        return cmd_balance(engine, atoi(idx));
    } else if (strcmp(subcmd, "send") == 0) {
        char *idx = strtok(NULL, " \t");
        char *net = strtok(NULL, " \t");
        char *tok = strtok(NULL, " \t");
        char *to = strtok(NULL, " \t");
        char *amt = strtok(NULL, " \t");
        if (!idx || !net || !tok || !to || !amt) {
            fprintf(stderr, "Usage: wallet send <wallet_idx> <network> <token> <to_address> <amount>\n");
            return 1;
        }
        return cmd_send_tokens(engine, atoi(idx), net, tok, to, amt);
    } else if (strcmp(subcmd, "transactions") == 0) {
        char *idx = strtok(NULL, " \t");
        if (!idx) { fprintf(stderr, "Usage: wallet transactions <wallet_index> [network]\n  Networks: Backbone (default), Solana, Ethereum, Tron, BSC\n"); return 1; }
        char *net = strtok(NULL, " \t");
        return cmd_transactions(engine, atoi(idx), net);
    } else if (strcmp(subcmd, "estimate-gas") == 0) {
        char *id = strtok(NULL, " \t");
        if (!id) { fprintf(stderr, "Usage: wallet estimate-gas <network_id>\n"); return 1; }
        return cmd_estimate_gas(engine, atoi(id));
    } else {
        fprintf(stderr, "Unknown wallet subcommand: %s\n", subcmd);
        return 1;
    }
}

/* ---------- dex (REPL) ---------- */
int dispatch_dex_repl(dna_engine_t *engine, const char *subcmd) {
    if (!subcmd || strcmp(subcmd, "help") == 0) {
        fprintf(stderr, "DEX — quote | swap | pairs | weth\n");
        return 1;
    }
    if (strcmp(subcmd, "quote") == 0) {
        char *from = strtok(NULL, " \t");
        char *to = strtok(NULL, " \t");
        char *amt = strtok(NULL, " \t");
        if (!from || !to || !amt) {
            fprintf(stderr, "Usage: dex quote <from_token> <to_token> <amount> [dex_filter]\n");
            return 1;
        }
        char *filter = strtok(NULL, " \t");
        return cmd_dex_quote(engine, from, to, amt, filter);
    } else if (strcmp(subcmd, "swap") == 0) {
        char *idx_str = strtok(NULL, " \t");
        char *from = strtok(NULL, " \t");
        char *to = strtok(NULL, " \t");
        char *amt = strtok(NULL, " \t");
        if (!idx_str || !from || !to || !amt) {
            fprintf(stderr, "Usage: dex swap <wallet_idx> <from_token> <to_token> <amount>\n");
            return 1;
        }
        int wallet_idx = atoi(idx_str);
        return cmd_dex_swap(engine, wallet_idx, from, to, amt);
    } else if (strcmp(subcmd, "pairs") == 0) {
        return cmd_dex_pairs(engine);
    } else if (strcmp(subcmd, "weth") == 0) {
        /* dex weth balance | dex weth unwrap <amount> */
        char *action = strtok(NULL, " \t");
        if (!action || strcmp(action, "help") == 0) {
            fprintf(stderr, "Usage: dex weth balance | dex weth unwrap <amount>\n");
            return 1;
        }

        /* Derive ETH wallet from mnemonic */
        char mnemonic[512] = {0};
        if (dna_engine_get_mnemonic(engine, mnemonic, sizeof(mnemonic)) != 0) {
            fprintf(stderr, "Error: Failed to get mnemonic\n");
            return -1;
        }
        uint8_t master_seed[64];
        if (bip39_mnemonic_to_seed(mnemonic, "", master_seed) != 0) {
            fprintf(stderr, "Error: Failed to derive master seed\n");
            qgp_secure_memzero(mnemonic, sizeof(mnemonic));
            qgp_secure_memzero(master_seed, sizeof(master_seed));
            return -1;
        }
        memset(mnemonic, 0, sizeof(mnemonic));

        eth_wallet_t wallet;
        if (eth_wallet_generate(master_seed, 64, &wallet) != 0) {
            fprintf(stderr, "Error: Failed to generate ETH wallet\n");
            memset(master_seed, 0, sizeof(master_seed));
            return -1;
        }
        memset(master_seed, 0, sizeof(master_seed));

        if (strcmp(action, "balance") == 0) {
            char weth_bal[64] = {0};
            if (eth_erc20_get_balance(wallet.address_hex,
                    "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2", 18,
                    weth_bal, sizeof(weth_bal)) == 0) {
                printf("WETH balance: %s\n", weth_bal);
            } else {
                printf("Error: Failed to get WETH balance\n");
            }
            eth_wallet_clear(&wallet);
            return 0;
        } else if (strcmp(action, "unwrap") == 0) {
            char *amount = strtok(NULL, " \t");
            if (!amount) {
                fprintf(stderr, "Usage: dex weth unwrap <amount>\n");
                eth_wallet_clear(&wallet);
                return 1;
            }
            printf("Unwrapping %s WETH -> ETH...\n", amount);
            char tx_hash[68] = {0};
            if (eth_weth_withdraw(wallet.private_key, wallet.address_hex,
                                   amount, ETH_GAS_FAST, tx_hash) == 0) {
                printf("WETH unwrap TX sent: %s\n", tx_hash);
                printf("View: https://etherscan.io/tx/%s\n", tx_hash);
            } else {
                printf("Error: WETH unwrap failed\n");
            }
            eth_wallet_clear(&wallet);
            return 0;
        } else {
            fprintf(stderr, "Unknown weth action: %s\n", action);
            eth_wallet_clear(&wallet);
            return 1;
        }
    } else {
        fprintf(stderr, "Unknown dex subcommand: %s\n", subcmd);
        return 1;
    }
}

/* ---------- network (REPL) ---------- */
int dispatch_network_repl(dna_engine_t *engine, const char *subcmd) {
    if (!subcmd || strcmp(subcmd, "help") == 0) {
        fprintf(stderr, "Network — online | dht-status | pause-presence | resume-presence\n");
        fprintf(stderr, "  refresh-presence | changed | bootstrap-registry\n");
        return 1;
    }
    if (strcmp(subcmd, "online") == 0) {
        char *fp = strtok(NULL, " \t");
        if (!fp) { fprintf(stderr, "Usage: network online <fp>\n"); return 1; }
        return cmd_online(engine, fp);
    } else if (strcmp(subcmd, "dht-status") == 0) {
        return cmd_dht_status(engine);
    } else if (strcmp(subcmd, "pause-presence") == 0) {
        return cmd_pause_presence(engine);
    } else if (strcmp(subcmd, "resume-presence") == 0) {
        return cmd_resume_presence(engine);
    } else if (strcmp(subcmd, "refresh-presence") == 0) {
        return cmd_refresh_presence(engine);
    } else if (strcmp(subcmd, "changed") == 0) {
        return cmd_network_changed(engine);
    } else if (strcmp(subcmd, "bootstrap-registry") == 0) {
        return cmd_bootstrap_registry(engine);
    } else {
        fprintf(stderr, "Unknown network subcommand: %s\n", subcmd);
        return 1;
    }
}

/* ---------- version (REPL) ---------- */
int dispatch_version_repl(dna_engine_t *engine, const char *subcmd) {
    if (!subcmd || strcmp(subcmd, "help") == 0) {
        fprintf(stderr, "Version — publish | check\n");
        return 1;
    }
    if (strcmp(subcmd, "publish") == 0) {
        char *lib_ver = NULL, *lib_min = NULL;
        char *app_ver = NULL, *app_min = NULL;
        char *nodus_ver = NULL, *nodus_min = NULL;
        char *arg = strtok(NULL, " \t");
        while (arg) {
            if (strcmp(arg, "--lib") == 0) {
                lib_ver = strtok(NULL, " \t");
            } else if (strcmp(arg, "--lib-min") == 0) {
                lib_min = strtok(NULL, " \t");
            } else if (strcmp(arg, "--app") == 0) {
                app_ver = strtok(NULL, " \t");
            } else if (strcmp(arg, "--app-min") == 0) {
                app_min = strtok(NULL, " \t");
            } else if (strcmp(arg, "--nodus") == 0) {
                nodus_ver = strtok(NULL, " \t");
            } else if (strcmp(arg, "--nodus-min") == 0) {
                nodus_min = strtok(NULL, " \t");
            }
            arg = strtok(NULL, " \t");
        }
        if (!lib_ver || !app_ver || !nodus_ver) {
            fprintf(stderr, "Usage: version publish --lib <ver> --app <ver> --nodus <ver>\n");
            fprintf(stderr, "       [--lib-min <ver>] [--app-min <ver>] [--nodus-min <ver>]\n");
            return 1;
        }
        return cmd_publish_version(engine, lib_ver, lib_min, app_ver, app_min, nodus_ver, nodus_min);
    } else if (strcmp(subcmd, "check") == 0) {
        return cmd_check_version(engine);
    } else {
        fprintf(stderr, "Unknown version subcommand: %s\n", subcmd);
        return 1;
    }
}

/* ---------- sign (REPL) ---------- */
int dispatch_sign_repl(dna_engine_t *engine, const char *subcmd) {
    if (!subcmd || strcmp(subcmd, "help") == 0) {
        fprintf(stderr, "Sign — data <text...> | pubkey\n");
        return 1;
    }
    if (strcmp(subcmd, "data") == 0) {
        char *data = strtok(NULL, "");
        if (!data) { fprintf(stderr, "Usage: sign data <data...>\n"); return 1; }
        return cmd_sign(engine, data);
    } else if (strcmp(subcmd, "pubkey") == 0) {
        return cmd_signing_pubkey(engine);
    } else {
        fprintf(stderr, "Unknown sign subcommand: %s\n", subcmd);
        return 1;
    }
}

/* ---------- debug (REPL) ---------- */
int dispatch_debug_repl(dna_engine_t *engine, const char *subcmd) {
    if (!subcmd || strcmp(subcmd, "help") == 0) {
        fprintf(stderr, "Debug — log-level | log-tags | log | entries | count | clear | export | inbox | send\n");
        return 1;
    }
    if (strcmp(subcmd, "send") == 0) {
        char *fp = strtok(NULL, " \t");
        char *file = strtok(NULL, " \t");
        char *hint = strtok(NULL, "");
        if (!fp || !file) {
            fprintf(stderr, "Usage: debug send <receiver_fp_hex> <file> [hint]\n");
            return 1;
        }
        return cmd_debug_send(engine, fp, file, hint);
    }
    if (strcmp(subcmd, "inbox") == 0) {
        char *arg = strtok(NULL, " \t");
        if (!arg || strcmp(arg, "listen") != 0) {
            fprintf(stderr, "Usage: debug inbox listen\n");
            return 1;
        }
        return cmd_debug_inbox_listen(engine);
    }
    if (strcmp(subcmd, "log-level") == 0) {
        char *level = strtok(NULL, " \t");
        return cmd_log_level(engine, level);
    } else if (strcmp(subcmd, "log-tags") == 0) {
        char *tags = strtok(NULL, " \t");
        return cmd_log_tags(engine, tags);
    } else if (strcmp(subcmd, "log") == 0) {
        char *arg = strtok(NULL, " \t");
        if (!arg) { fprintf(stderr, "Usage: debug log <on|off>\n"); return 1; }
        bool enable = (strcmp(arg, "on") == 0);
        return cmd_debug_log(engine, enable);
    } else if (strcmp(subcmd, "entries") == 0) {
        char *n = strtok(NULL, " \t");
        int max_entries = n ? atoi(n) : 50;
        return cmd_debug_entries(engine, max_entries);
    } else if (strcmp(subcmd, "count") == 0) {
        return cmd_debug_count(engine);
    } else if (strcmp(subcmd, "clear") == 0) {
        return cmd_debug_clear(engine);
    } else if (strcmp(subcmd, "export") == 0) {
        char *filepath = strtok(NULL, " \t");
        if (!filepath) { fprintf(stderr, "Usage: debug export <filepath>\n"); return 1; }
        return cmd_debug_export(engine, filepath);
    } else {
        fprintf(stderr, "Unknown debug subcommand: %s\n", subcmd);
        return 1;
    }
}

/* ============================================================================
 * WALL COMMANDS (v0.9.80)
 * ============================================================================ */

static void on_wall_post_created(dna_request_id_t req, int error,
                                  dna_wall_post_info_t *post, void *user_data) {
    cli_wait_t *wait = (cli_wait_t *)user_data;
    if (error == 0 && post) {
        wait->wall_posts = malloc(sizeof(dna_wall_post_info_t));
        if (wait->wall_posts) {
            memcpy(wait->wall_posts, post, sizeof(dna_wall_post_info_t));
            if (post->image_json) wait->wall_posts[0].image_json = strdup(post->image_json);
            wait->wall_post_count = 1;
        }
    }
    if (post) dna_free_wall_posts(post, 1);
    cli_wait_signal(wait, error);
}

static void on_wall_posts_loaded(dna_request_id_t req, int error,
                                  dna_wall_post_info_t *posts, int count, void *user_data) {
    cli_wait_t *wait = (cli_wait_t *)user_data;
    if (error == 0 && posts && count > 0) {
        wait->wall_posts = calloc((size_t)count, sizeof(dna_wall_post_info_t));
        if (wait->wall_posts) {
            for (int i = 0; i < count; i++) {
                memcpy(&wait->wall_posts[i], &posts[i], sizeof(dna_wall_post_info_t));
                if (posts[i].image_json) wait->wall_posts[i].image_json = strdup(posts[i].image_json);
            }
            wait->wall_post_count = count;
        }
    }
    if (posts) dna_free_wall_posts(posts, count);
    cli_wait_signal(wait, error);
}

static void on_wall_deleted(dna_request_id_t req, int error, void *user_data) {
    cli_wait_t *wait = (cli_wait_t *)user_data;
    cli_wait_signal(wait, error);
}

static void on_wall_comment_added(dna_request_id_t req, int error,
                                   dna_wall_comment_info_t *comment, void *user_data) {
    cli_wait_t *wait = (cli_wait_t *)user_data;
    if (error == 0 && comment) {
        wait->wall_comments = malloc(sizeof(dna_wall_comment_info_t));
        if (wait->wall_comments) {
            memcpy(wait->wall_comments, comment, sizeof(dna_wall_comment_info_t));
            wait->wall_comment_count = 1;
        }
    }
    cli_wait_signal(wait, error);
}

static void on_wall_comments_loaded(dna_request_id_t req, int error,
                                     dna_wall_comment_info_t *comments, int count, void *user_data) {
    cli_wait_t *wait = (cli_wait_t *)user_data;
    if (error == 0 && comments && count > 0) {
        wait->wall_comments = calloc((size_t)count, sizeof(dna_wall_comment_info_t));
        if (wait->wall_comments) {
            memcpy(wait->wall_comments, comments, (size_t)count * sizeof(dna_wall_comment_info_t));
            wait->wall_comment_count = count;
        }
    }
    if (comments) dna_free_wall_comments(comments, count);
    cli_wait_signal(wait, error);
}

static void on_wall_likes_loaded(dna_request_id_t req, int error,
                                  dna_wall_like_info_t *likes, int count, void *user_data) {
    cli_wait_t *wait = (cli_wait_t *)user_data;
    if (error == 0 && likes && count > 0) {
        wait->wall_likes = calloc((size_t)count, sizeof(dna_wall_like_info_t));
        if (wait->wall_likes) {
            memcpy(wait->wall_likes, likes, (size_t)count * sizeof(dna_wall_like_info_t));
            wait->wall_like_count = count;
        }
    }
    if (likes) dna_free_wall_likes(likes, count);
    cli_wait_signal(wait, error);
}

static void print_wall_posts(dna_wall_post_info_t *posts, int count) {
    if (!posts || count == 0) {
        printf("No posts.\n");
        return;
    }
    for (int i = 0; i < count; i++) {
        time_t ts = (time_t)posts[i].timestamp;
        struct tm tm_buf;
        struct tm *tm = safe_localtime(&ts, &tm_buf);
        char time_str[20] = "unknown";
        if (tm) strftime(time_str, sizeof(time_str), "%Y-%m-%d %H:%M", tm);
        const char *name = posts[i].author_name[0] ? posts[i].author_name : "unknown";
        printf("[%s] %s%s\n", time_str, name,
               posts[i].verified ? " (verified \xe2\x9c\x93)" : "");
        printf("  uuid: %s\n", posts[i].uuid);
        if (posts[i].text[0]) printf("  %s\n", posts[i].text);
        if (posts[i].image_json) printf("  [has image]\n");
        printf("---\n");
    }
}

int cmd_wall_post(dna_engine_t *engine, const char *text) {
    if (!engine || !text || !text[0]) {
        fprintf(stderr, "Usage: wall post <text>\n");
        return 1;
    }
    cli_wait_t wait;
    cli_wait_init(&wait);
    dna_engine_wall_post(engine, text, on_wall_post_created, &wait);
    int rc = cli_wait_for(&wait);
    if (rc == 0 && wait.wall_posts) {
        printf("Posted!\n");
        print_wall_posts(wait.wall_posts, wait.wall_post_count);
        for (int i = 0; i < wait.wall_post_count; i++) free(wait.wall_posts[i].image_json);
        free(wait.wall_posts);
    } else {
        fprintf(stderr, "Failed to post (error=%d)\n", rc);
    }
    cli_wait_destroy(&wait);
    return rc;
}

int cmd_wall_list(dna_engine_t *engine, const char *fingerprint) {
    if (!engine) return 1;
    const char *fp = fingerprint;
    if (!fp || !fp[0]) fp = dna_engine_get_fingerprint(engine);
    if (!fp) { fprintf(stderr, "No identity loaded\n"); return 1; }

    cli_wait_t wait;
    cli_wait_init(&wait);
    dna_engine_wall_load(engine, fp, on_wall_posts_loaded, &wait);
    int rc = cli_wait_for(&wait);
    if (rc == 0) {
        print_wall_posts(wait.wall_posts, wait.wall_post_count);
        for (int i = 0; i < wait.wall_post_count; i++) free(wait.wall_posts[i].image_json);
        free(wait.wall_posts);
    } else {
        fprintf(stderr, "Failed to load wall (error=%d)\n", rc);
    }
    cli_wait_destroy(&wait);
    return rc;
}

int cmd_wall_timeline(dna_engine_t *engine) {
    if (!engine) return 1;
    cli_wait_t wait;
    cli_wait_init(&wait);
    dna_engine_wall_timeline(engine, on_wall_posts_loaded, &wait);
    int rc = cli_wait_for(&wait);
    if (rc == 0) {
        printf("=== Timeline (%d posts) ===\n", wait.wall_post_count);
        print_wall_posts(wait.wall_posts, wait.wall_post_count);
        for (int i = 0; i < wait.wall_post_count; i++) free(wait.wall_posts[i].image_json);
        free(wait.wall_posts);
    } else {
        fprintf(stderr, "Failed to load timeline (error=%d)\n", rc);
    }
    cli_wait_destroy(&wait);
    return rc;
}

int cmd_wall_delete(dna_engine_t *engine, const char *uuid) {
    if (!engine || !uuid || !uuid[0]) {
        fprintf(stderr, "Usage: wall delete <uuid>\n");
        return 1;
    }
    cli_wait_t wait;
    cli_wait_init(&wait);
    dna_engine_wall_delete(engine, uuid, on_wall_deleted, &wait);
    int rc = cli_wait_for(&wait);
    if (rc == 0) printf("Deleted: %s\n", uuid);
    else fprintf(stderr, "Failed to delete (error=%d)\n", rc);
    cli_wait_destroy(&wait);
    return rc;
}

int cmd_wall_comment(dna_engine_t *engine, const char *post_uuid, const char *text) {
    if (!engine || !post_uuid || !text || !text[0]) {
        fprintf(stderr, "Usage: wall comment <post_uuid> <text>\n");
        return 1;
    }
    cli_wait_t wait;
    cli_wait_init(&wait);
    dna_engine_wall_add_comment(engine, post_uuid, NULL, text, on_wall_comment_added, &wait);
    int rc = cli_wait_for(&wait);
    if (rc == 0) {
        printf("Comment added.\n");
        if (wait.wall_comments) {
            free(wait.wall_comments);
        }
    } else {
        fprintf(stderr, "Failed to add comment (error=%d)\n", rc);
    }
    cli_wait_destroy(&wait);
    return rc;
}

int cmd_wall_comments(dna_engine_t *engine, const char *post_uuid) {
    if (!engine || !post_uuid) {
        fprintf(stderr, "Usage: wall comments <post_uuid>\n");
        return 1;
    }
    cli_wait_t wait;
    cli_wait_init(&wait);
    dna_engine_wall_get_comments(engine, post_uuid, on_wall_comments_loaded, &wait);
    int rc = cli_wait_for(&wait);
    if (rc == 0) {
        if (!wait.wall_comments || wait.wall_comment_count == 0) {
            printf("No comments.\n");
        } else {
            printf("=== Comments (%d) ===\n", wait.wall_comment_count);
            for (int i = 0; i < wait.wall_comment_count; i++) {
                dna_wall_comment_info_t *c = &wait.wall_comments[i];
                time_t ts = (time_t)c->created_at;
                struct tm tm_buf;
                struct tm *tm = safe_localtime(&ts, &tm_buf);
                char time_str[20] = "unknown";
                if (tm) strftime(time_str, sizeof(time_str), "%Y-%m-%d %H:%M", tm);
                const char *name = c->author_name[0] ? c->author_name : "unknown";
                printf("[%s] %s%s\n", time_str, name,
                       c->comment_type == 1 ? " (tip)" : "");
                printf("  %s\n", c->body);
            }
            free(wait.wall_comments);
        }
    } else {
        fprintf(stderr, "Failed to load comments (error=%d)\n", rc);
    }
    cli_wait_destroy(&wait);
    return rc;
}

int cmd_wall_like(dna_engine_t *engine, const char *post_uuid) {
    if (!engine || !post_uuid) {
        fprintf(stderr, "Usage: wall like <post_uuid>\n");
        return 1;
    }
    cli_wait_t wait;
    cli_wait_init(&wait);
    dna_engine_wall_like(engine, post_uuid, on_wall_likes_loaded, &wait);
    int rc = cli_wait_for(&wait);
    if (rc == 0) {
        printf("Like toggled.\n");
        if (wait.wall_likes) free(wait.wall_likes);
    } else {
        fprintf(stderr, "Failed to like (error=%d)\n", rc);
    }
    cli_wait_destroy(&wait);
    return rc;
}

int cmd_wall_likes(dna_engine_t *engine, const char *post_uuid) {
    if (!engine || !post_uuid) {
        fprintf(stderr, "Usage: wall likes <post_uuid>\n");
        return 1;
    }
    cli_wait_t wait;
    cli_wait_init(&wait);
    dna_engine_wall_get_likes(engine, post_uuid, on_wall_likes_loaded, &wait);
    int rc = cli_wait_for(&wait);
    if (rc == 0) {
        if (!wait.wall_likes || wait.wall_like_count == 0) {
            printf("No likes.\n");
        } else {
            printf("=== Likes (%d) ===\n", wait.wall_like_count);
            for (int i = 0; i < wait.wall_like_count; i++) {
                dna_wall_like_info_t *l = &wait.wall_likes[i];
                time_t ts = (time_t)l->timestamp;
                struct tm tm_buf;
                struct tm *tm = safe_localtime(&ts, &tm_buf);
                char time_str[20] = "unknown";
                if (tm) strftime(time_str, sizeof(time_str), "%Y-%m-%d %H:%M", tm);
                const char *name = l->author_name[0] ? l->author_name : l->author_fingerprint;
                printf("\xe2\x99\xa5 %s (%s)\n", name, time_str);
            }
            free(wait.wall_likes);
        }
    } else {
        fprintf(stderr, "Failed to load likes (error=%d)\n", rc);
    }
    cli_wait_destroy(&wait);
    return rc;
}

/* ── Wall Engagement Batch (v0.9.124+) ── */

static void on_wall_engagement_loaded(dna_request_id_t req, int error,
                                       dna_wall_engagement_t *engagements, int count,
                                       void *user_data) {
    (void)req;
    cli_wait_t *wait = (cli_wait_t *)user_data;
    if (error == 0 && engagements && count > 0) {
        /* Deep copy — engagement owns comment arrays */
        wait->wall_engagements = calloc((size_t)count, sizeof(dna_wall_engagement_t));
        if (wait->wall_engagements) {
            for (int i = 0; i < count; i++) {
                memcpy(wait->wall_engagements[i].post_uuid, engagements[i].post_uuid, 37);
                wait->wall_engagements[i].like_count = engagements[i].like_count;
                wait->wall_engagements[i].is_liked_by_me = engagements[i].is_liked_by_me;
                wait->wall_engagements[i].comment_count = engagements[i].comment_count;
                if (engagements[i].comments && engagements[i].comment_count > 0) {
                    wait->wall_engagements[i].comments = calloc(
                        (size_t)engagements[i].comment_count, sizeof(dna_wall_comment_info_t));
                    if (wait->wall_engagements[i].comments) {
                        memcpy(wait->wall_engagements[i].comments, engagements[i].comments,
                               (size_t)engagements[i].comment_count * sizeof(dna_wall_comment_info_t));
                    }
                }
            }
            wait->wall_engagement_count = count;
        }
    }
    if (engagements) dna_free_wall_engagement(engagements, count);
    cli_wait_signal(wait, error);
}

int cmd_wall_engagement(dna_engine_t *engine, int argc, char **argv, int start) {
    if (!engine || start >= argc) {
        fprintf(stderr, "Usage: wall engagement <uuid1> [uuid2] ...\n");
        return 1;
    }

    int post_count = argc - start;
    if (post_count > 32) post_count = 32;
    const char **uuids = (const char **)&argv[start];

    cli_wait_t wait;
    cli_wait_init(&wait);
    dna_engine_wall_get_engagement(engine, uuids, post_count,
                                    on_wall_engagement_loaded, &wait);
    int rc = cli_wait_for(&wait);
    if (rc == 0) {
        if (!wait.wall_engagements || wait.wall_engagement_count == 0) {
            printf("No engagement data.\n");
        } else {
            for (int i = 0; i < wait.wall_engagement_count; i++) {
                dna_wall_engagement_t *e = &wait.wall_engagements[i];
                printf("── %s ──\n", e->post_uuid);
                printf("  Likes: %d%s\n", e->like_count,
                       e->is_liked_by_me ? " (liked by me)" : "");
                printf("  Comments: %d\n", e->comment_count);
                for (int j = 0; j < e->comment_count && j < 3; j++) {
                    dna_wall_comment_info_t *c = &e->comments[j];
                    const char *name = c->author_name[0] ? c->author_name : "unknown";
                    printf("    [%s] %s\n", name, c->body);
                }
                if (e->comment_count > 3)
                    printf("    ... +%d more\n", e->comment_count - 3);
                free(e->comments);
            }
            free(wait.wall_engagements);
        }
    } else {
        fprintf(stderr, "Failed to load engagement (error=%d)\n", rc);
    }
    cli_wait_destroy(&wait);
    return rc;
}

int dispatch_wall(dna_engine_t *engine, int argc, char **argv, int sub) {
    if (sub >= argc || strcmp(argv[sub], "help") == 0) {
        fprintf(stderr, "Wall — Social posts, timeline, comments & likes\n\n");
        fprintf(stderr, "  post <text...>               Post to your wall\n");
        fprintf(stderr, "  list [fingerprint]           List wall posts (own or other's)\n");
        fprintf(stderr, "  timeline                     Show merged timeline from all contacts\n");
        fprintf(stderr, "  delete <uuid>                Delete a post\n");
        fprintf(stderr, "  comment <post_uuid> <text>   Comment on a post\n");
        fprintf(stderr, "  comments <post_uuid>         List comments\n");
        fprintf(stderr, "  like <post_uuid>             Like/unlike a post\n");
        fprintf(stderr, "  likes <post_uuid>            List likes\n");
        fprintf(stderr, "  engagement <uuid1> [uuid2...]  Batch engagement (comments+likes)\n");
        return 1;
    }
    const char *subcmd = argv[sub];
    if (strcmp(subcmd, "post") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: wall post <text...>\n"); return 1; }
        static char post_buf[4096];
        post_buf[0] = '\0';
        for (int i = sub + 1; i < argc; i++) {
            if (i > sub + 1) strncat(post_buf, " ", sizeof(post_buf) - strlen(post_buf) - 1);
            strncat(post_buf, argv[i], sizeof(post_buf) - strlen(post_buf) - 1);
        }
        return cmd_wall_post(engine, post_buf);
    } else if (strcmp(subcmd, "list") == 0) {
        const char *fp = (sub + 1 < argc) ? argv[sub + 1] : NULL;
        return cmd_wall_list(engine, fp);
    } else if (strcmp(subcmd, "timeline") == 0) {
        return cmd_wall_timeline(engine);
    } else if (strcmp(subcmd, "delete") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: wall delete <uuid>\n"); return 1; }
        return cmd_wall_delete(engine, argv[sub + 1]);
    } else if (strcmp(subcmd, "comment") == 0) {
        if (sub + 2 >= argc) { fprintf(stderr, "Usage: wall comment <post_uuid> <text...>\n"); return 1; }
        static char comment_buf[2048];
        comment_buf[0] = '\0';
        for (int i = sub + 2; i < argc; i++) {
            if (i > sub + 2) strncat(comment_buf, " ", sizeof(comment_buf) - strlen(comment_buf) - 1);
            strncat(comment_buf, argv[i], sizeof(comment_buf) - strlen(comment_buf) - 1);
        }
        return cmd_wall_comment(engine, argv[sub + 1], comment_buf);
    } else if (strcmp(subcmd, "comments") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: wall comments <post_uuid>\n"); return 1; }
        return cmd_wall_comments(engine, argv[sub + 1]);
    } else if (strcmp(subcmd, "like") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: wall like <post_uuid>\n"); return 1; }
        return cmd_wall_like(engine, argv[sub + 1]);
    } else if (strcmp(subcmd, "likes") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: wall likes <post_uuid>\n"); return 1; }
        return cmd_wall_likes(engine, argv[sub + 1]);
    } else if (strcmp(subcmd, "engagement") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: wall engagement <uuid1> [uuid2...]\n"); return 1; }
        return cmd_wall_engagement(engine, argc, argv, sub + 1);
    } else {
        fprintf(stderr, "Unknown wall subcommand: %s\n", subcmd);
        return 1;
    }
}

int dispatch_wall_repl(dna_engine_t *engine, const char *subcmd) {
    if (!subcmd || strcmp(subcmd, "help") == 0) {
        fprintf(stderr, "Wall — post | list [fp] | timeline | delete <uuid>\n");
        fprintf(stderr, "  comment <uuid> <text> | comments <uuid> | like <uuid> | likes <uuid>\n");
        fprintf(stderr, "  engagement <uuid1> [uuid2...]  Batch engagement (comments+likes)\n");
        return 1;
    }
    if (strcmp(subcmd, "post") == 0) {
        char *text = strtok(NULL, "");
        if (!text) { fprintf(stderr, "Usage: wall post <text...>\n"); return 1; }
        return cmd_wall_post(engine, text);
    } else if (strcmp(subcmd, "list") == 0) {
        char *fp = strtok(NULL, " \t");
        return cmd_wall_list(engine, fp);
    } else if (strcmp(subcmd, "timeline") == 0) {
        return cmd_wall_timeline(engine);
    } else if (strcmp(subcmd, "delete") == 0) {
        char *uuid = strtok(NULL, " \t");
        if (!uuid) { fprintf(stderr, "Usage: wall delete <uuid>\n"); return 1; }
        return cmd_wall_delete(engine, uuid);
    } else if (strcmp(subcmd, "comment") == 0) {
        char *post_uuid = strtok(NULL, " \t");
        char *text = strtok(NULL, "");
        if (!post_uuid || !text) { fprintf(stderr, "Usage: wall comment <post_uuid> <text...>\n"); return 1; }
        return cmd_wall_comment(engine, post_uuid, text);
    } else if (strcmp(subcmd, "comments") == 0) {
        char *post_uuid = strtok(NULL, " \t");
        if (!post_uuid) { fprintf(stderr, "Usage: wall comments <post_uuid>\n"); return 1; }
        return cmd_wall_comments(engine, post_uuid);
    } else if (strcmp(subcmd, "like") == 0) {
        char *post_uuid = strtok(NULL, " \t");
        if (!post_uuid) { fprintf(stderr, "Usage: wall like <post_uuid>\n"); return 1; }
        return cmd_wall_like(engine, post_uuid);
    } else if (strcmp(subcmd, "likes") == 0) {
        char *post_uuid = strtok(NULL, " \t");
        if (!post_uuid) { fprintf(stderr, "Usage: wall likes <post_uuid>\n"); return 1; }
        return cmd_wall_likes(engine, post_uuid);
    } else if (strcmp(subcmd, "engagement") == 0) {
        /* Collect remaining tokens as UUIDs */
        char *uuids[32];
        int count = 0;
        char *tok;
        while ((tok = strtok(NULL, " \t")) != NULL && count < 32)
            uuids[count++] = tok;
        if (count == 0) { fprintf(stderr, "Usage: wall engagement <uuid1> [uuid2...]\n"); return 1; }
        return cmd_wall_engagement(engine, count, uuids, 0);
    } else {
        fprintf(stderr, "Unknown wall subcommand: %s\n", subcmd);
        return 1;
    }
}

/* ============================================================================
 * FOLLOW COMMANDS
 * ============================================================================ */

static int resolve_name_to_fp(dna_engine_t *engine, const char *identifier, char *fp_out) {
    if (strlen(identifier) == 128) {
        strncpy(fp_out, identifier, 128);
        fp_out[128] = '\0';
        return 0;
    }

    printf("Resolving name '%s'...\n", identifier);
    cli_wait_t lookup_wait;
    cli_wait_init(&lookup_wait);

    dna_engine_lookup_name(engine, identifier, on_display_name, &lookup_wait);
    int result = cli_wait_for(&lookup_wait);

    if (result != 0 || strlen(lookup_wait.display_name) == 0) {
        fprintf(stderr, "Error: Name '%s' not found in DHT\n", identifier);
        cli_wait_destroy(&lookup_wait);
        return -1;
    }

    strncpy(fp_out, lookup_wait.display_name, 128);
    fp_out[128] = '\0';
    cli_wait_destroy(&lookup_wait);
    printf("Resolved to: %.16s...\n", fp_out);
    return 0;
}

static int cmd_follow(dna_engine_t *engine, const char *identifier) {
    if (!engine || !identifier) {
        fprintf(stderr, "Usage: follow <name|fp>\n");
        return 1;
    }

    char resolved_fp[129] = {0};
    if (resolve_name_to_fp(engine, identifier, resolved_fp) != 0) return 1;

    printf("Following %.16s...\n", resolved_fp);

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_follow(engine, resolved_fp, on_completion, &wait);
    int result = cli_wait_for(&wait);
    cli_wait_destroy(&wait);

    if (result != 0) {
        fprintf(stderr, "Error: Failed to follow: %s\n", dna_engine_error_string(result));
        return 1;
    }

    printf("Now following %.16s...\n", resolved_fp);
    return 0;
}

static int cmd_unfollow(dna_engine_t *engine, const char *identifier) {
    if (!engine || !identifier) {
        fprintf(stderr, "Usage: follow remove <name|fp>\n");
        return 1;
    }

    char resolved_fp[129] = {0};
    if (resolve_name_to_fp(engine, identifier, resolved_fp) != 0) return 1;

    printf("Unfollowing %.16s...\n", resolved_fp);

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_unfollow(engine, resolved_fp, on_completion, &wait);
    int result = cli_wait_for(&wait);
    cli_wait_destroy(&wait);

    if (result != 0) {
        fprintf(stderr, "Error: Failed to unfollow: %s\n", dna_engine_error_string(result));
        return 1;
    }

    printf("Unfollowed %.16s...\n", resolved_fp);
    return 0;
}

static int cmd_following(dna_engine_t *engine) {
    if (!engine) return 1;

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_get_following(engine, on_following_list, &wait);
    int result = cli_wait_for(&wait);

    if (result != 0) {
        fprintf(stderr, "Error: Failed to get following list: %s\n", dna_engine_error_string(result));
        cli_wait_destroy(&wait);
        return 1;
    }

    if (wait.following_count == 0) {
        printf("Not following anyone.\n");
        cli_wait_destroy(&wait);
        return 0;
    }

    printf("\n--- Following (%d) ---\n", wait.following_count);
    for (int i = 0; i < wait.following_count; i++) {
        time_t ts = (time_t)wait.following[i].followed_at;
        char time_str[64];
        struct tm *tm = localtime(&ts);
        strftime(time_str, sizeof(time_str), "%Y-%m-%d %H:%M:%S", tm);
        printf("  %d. %.32s... (since %s)\n", i + 1, wait.following[i].fingerprint, time_str);
    }
    printf("\n");

    if (wait.following) dna_free_following(wait.following, wait.following_count);
    cli_wait_destroy(&wait);
    return 0;
}

static int cmd_follow_sync_up(dna_engine_t *engine) {
    if (!engine) return 1;

    printf("Syncing follow list to DHT...\n");

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_sync_following_to_dht(engine, on_completion, &wait);
    int result = cli_wait_for(&wait);
    cli_wait_destroy(&wait);

    if (result != 0) {
        fprintf(stderr, "Error: Sync to DHT failed: %s\n", dna_engine_error_string(result));
        return 1;
    }

    printf("Follow list synced to DHT.\n");
    return 0;
}

static int cmd_follow_sync_down(dna_engine_t *engine) {
    if (!engine) return 1;

    printf("Syncing follow list from DHT...\n");

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_sync_following_from_dht(engine, on_completion, &wait);
    int result = cli_wait_for(&wait);
    cli_wait_destroy(&wait);

    if (result != 0) {
        fprintf(stderr, "Error: Sync from DHT failed: %s\n", dna_engine_error_string(result));
        return 1;
    }

    printf("Follow list synced from DHT.\n");
    return 0;
}

int dispatch_follow(dna_engine_t *engine, int argc, char **argv, int sub) {
    if (sub >= argc || strcmp(argv[sub], "help") == 0) {
        fprintf(stderr, "Follow — One-directional follow (no approval needed)\n\n");
        fprintf(stderr, "  <name|fp>          Follow a user\n");
        fprintf(stderr, "  list               List followed users\n");
        fprintf(stderr, "  remove <name|fp>   Unfollow a user\n");
        fprintf(stderr, "\n  Sync:\n");
        fprintf(stderr, "  sync-up            Push follow list to DHT\n");
        fprintf(stderr, "  sync-down          Pull follow list from DHT\n");
        return 1;
    }
    const char *subcmd = argv[sub];
    if (strcmp(subcmd, "list") == 0) {
        return cmd_following(engine);
    } else if (strcmp(subcmd, "remove") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: follow remove <name|fp>\n"); return 1; }
        return cmd_unfollow(engine, argv[sub + 1]);
    } else if (strcmp(subcmd, "sync-up") == 0) {
        return cmd_follow_sync_up(engine);
    } else if (strcmp(subcmd, "sync-down") == 0) {
        return cmd_follow_sync_down(engine);
    } else {
        /* Default: treat subcmd as the user to follow */
        return cmd_follow(engine, subcmd);
    }
}

int dispatch_follow_repl(dna_engine_t *engine, const char *subcmd) {
    if (!subcmd || strcmp(subcmd, "help") == 0) {
        fprintf(stderr, "Follow — <name|fp> | list | remove <name|fp> | sync-up | sync-down\n");
        return 1;
    }
    if (strcmp(subcmd, "list") == 0) {
        return cmd_following(engine);
    } else if (strcmp(subcmd, "remove") == 0) {
        char *id = strtok(NULL, " \t");
        if (!id) { fprintf(stderr, "Usage: follow remove <name|fp>\n"); return 1; }
        return cmd_unfollow(engine, id);
    } else if (strcmp(subcmd, "sync-up") == 0) {
        return cmd_follow_sync_up(engine);
    } else if (strcmp(subcmd, "sync-down") == 0) {
        return cmd_follow_sync_down(engine);
    } else {
        return cmd_follow(engine, subcmd);
    }
}

/* ============================================================================
 * MEDIA COMMANDS
 * ============================================================================ */

static void on_media_upload(dna_request_id_t req, int error,
                            const uint8_t content_hash[64], void *user_data) {
    (void)req;
    cli_wait_t *wait = (cli_wait_t *)user_data;
    if (error == 0 && content_hash) {
        memcpy(wait->media_hash, content_hash, 64);
    }
    cli_wait_signal(wait, error);
}

static void on_media_download(dna_request_id_t req, int error,
                              const uint8_t *data, size_t data_len, void *user_data) {
    (void)req;
    cli_wait_t *wait = (cli_wait_t *)user_data;
    if (error == 0 && data && data_len > 0) {
        wait->media_data = malloc(data_len);
        if (wait->media_data) {
            memcpy(wait->media_data, data, data_len);
            wait->media_data_len = data_len;
        }
    }
    cli_wait_signal(wait, error);
}

static void on_media_exists(dna_request_id_t req, int error,
                            bool exists, void *user_data) {
    (void)req;
    cli_wait_t *wait = (cli_wait_t *)user_data;
    if (error == 0) {
        wait->media_exists = exists;
    }
    cli_wait_signal(wait, error);
}

/**
 * Parse 128-char hex string into 64-byte binary hash
 */
static int parse_hex_hash(const char *hex, uint8_t out[64]) {
    if (!hex || strlen(hex) != 128) return -1;
    for (int i = 0; i < 64; i++) {
        unsigned int byte;
        if (sscanf(hex + i * 2, "%2x", &byte) != 1) return -1;
        out[i] = (uint8_t)byte;
    }
    return 0;
}

/**
 * Format 64-byte binary hash as 128-char hex string
 */
static void format_hex_hash(const uint8_t hash[64], char out[129]) {
    for (int i = 0; i < 64; i++) {
        snprintf(&out[i * 2], 129 - (size_t)(i * 2), "%02x", hash[i]);
    }
    out[128] = '\0';
}

int cmd_media_upload(dna_engine_t *engine, const char *filepath, uint8_t media_type) {
    if (!engine || !filepath) {
        fprintf(stderr, "Usage: media upload <filepath> [type]\n");
        return 1;
    }

    /* Read file */
    FILE *f = fopen(filepath, "rb");
    if (!f) {
        fprintf(stderr, "Error: Cannot open file '%s'\n", filepath);
        return 1;
    }

    fseek(f, 0, SEEK_END);
    long fsize = ftell(f);
    fseek(f, 0, SEEK_SET);

    if (fsize <= 0 || fsize > 50 * 1024 * 1024) {
        fprintf(stderr, "Error: File too large or empty (max 50MB, got %ld bytes)\n", fsize);
        fclose(f);
        return 1;
    }

    uint8_t *data = malloc((size_t)fsize);
    if (!data) {
        fprintf(stderr, "Error: Out of memory\n");
        fclose(f);
        return 1;
    }

    size_t data_len = fread(data, 1, (size_t)fsize, f);
    fclose(f);

    if (data_len != (size_t)fsize) {
        fprintf(stderr, "Error: Failed to read file\n");
        free(data);
        return 1;
    }

    /* Compute SHA3-512 hash */
    uint8_t content_hash[64];
    qgp_sha3_512(data, data_len, content_hash);

    char hash_hex[129];
    format_hex_hash(content_hash, hash_hex);

    printf("Uploading %s (%zu bytes, hash: %.16s...)\n", filepath, data_len, hash_hex);

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_media_upload(engine, data, data_len, content_hash,
                            media_type, false, 0, 0, on_media_upload, &wait);
    int rc = cli_wait_for(&wait);

    free(data);

    if (rc != 0) {
        fprintf(stderr, "Error: Upload failed: %s\n", dna_engine_error_string(rc));
        cli_wait_destroy(&wait);
        return 1;
    }

    char result_hex[129];
    format_hex_hash(wait.media_hash, result_hex);
    printf("Upload complete!\n");
    printf("Content hash: %s\n", result_hex);

    cli_wait_destroy(&wait);
    return 0;
}

int cmd_media_download(dna_engine_t *engine, const char *hash_hex, const char *output_path) {
    if (!engine || !hash_hex || !output_path) {
        fprintf(stderr, "Usage: media download <hash> <output_path>\n");
        return 1;
    }

    uint8_t content_hash[64];
    if (parse_hex_hash(hash_hex, content_hash) != 0) {
        fprintf(stderr, "Error: Invalid hash (need 128 hex chars)\n");
        return 1;
    }

    printf("Downloading media %.16s...\n", hash_hex);

    cli_wait_t wait;
    cli_wait_init(&wait);
    wait.media_data = NULL;
    wait.media_data_len = 0;

    dna_engine_media_download(engine, content_hash, on_media_download, &wait);
    int rc = cli_wait_for(&wait);

    if (rc != 0) {
        fprintf(stderr, "Error: Download failed: %s\n", dna_engine_error_string(rc));
        cli_wait_destroy(&wait);
        return 1;
    }

    if (!wait.media_data || wait.media_data_len == 0) {
        fprintf(stderr, "Error: No data received\n");
        cli_wait_destroy(&wait);
        return 1;
    }

    /* Write to file */
    FILE *f = fopen(output_path, "wb");
    if (!f) {
        fprintf(stderr, "Error: Cannot open output file '%s'\n", output_path);
        free(wait.media_data);
        cli_wait_destroy(&wait);
        return 1;
    }

    size_t written = fwrite(wait.media_data, 1, wait.media_data_len, f);
    fclose(f);
    free(wait.media_data);
    wait.media_data = NULL;

    if (written != wait.media_data_len) {
        fprintf(stderr, "Error: Write incomplete (%zu/%zu bytes)\n", written, wait.media_data_len);
        cli_wait_destroy(&wait);
        return 1;
    }

    printf("Downloaded %zu bytes to %s\n", wait.media_data_len, output_path);
    cli_wait_destroy(&wait);
    return 0;
}

int cmd_media_exists(dna_engine_t *engine, const char *hash_hex) {
    if (!engine || !hash_hex) {
        fprintf(stderr, "Usage: media exists <hash>\n");
        return 1;
    }

    uint8_t content_hash[64];
    if (parse_hex_hash(hash_hex, content_hash) != 0) {
        fprintf(stderr, "Error: Invalid hash (need 128 hex chars)\n");
        return 1;
    }

    cli_wait_t wait;
    cli_wait_init(&wait);
    wait.media_exists = false;

    dna_engine_media_exists(engine, content_hash, on_media_exists, &wait);
    int rc = cli_wait_for(&wait);

    if (rc != 0) {
        fprintf(stderr, "Error: Exists check failed: %s\n", dna_engine_error_string(rc));
        cli_wait_destroy(&wait);
        return 1;
    }

    printf("Media %.16s...: %s\n", hash_hex, wait.media_exists ? "EXISTS" : "NOT FOUND");
    cli_wait_destroy(&wait);
    return 0;
}

int cmd_media_send(dna_engine_t *engine, const char *recipient, const char *filepath, uint8_t media_type) {
    if (!engine || !recipient || !filepath) {
        fprintf(stderr, "Usage: media send <recipient> <filepath> [type]\n");
        return 1;
    }

    /* Read file */
    FILE *f = fopen(filepath, "rb");
    if (!f) {
        fprintf(stderr, "Error: Cannot open file '%s'\n", filepath);
        return 1;
    }

    fseek(f, 0, SEEK_END);
    long fsize = ftell(f);
    fseek(f, 0, SEEK_SET);

    if (fsize <= 0 || fsize > 50 * 1024 * 1024) {
        fprintf(stderr, "Error: File too large or empty (max 50MB)\n");
        fclose(f);
        return 1;
    }

    uint8_t *data = malloc((size_t)fsize);
    if (!data) {
        fprintf(stderr, "Error: Out of memory\n");
        fclose(f);
        return 1;
    }

    size_t data_len = fread(data, 1, (size_t)fsize, f);
    fclose(f);

    if (data_len != (size_t)fsize) {
        fprintf(stderr, "Error: Failed to read file\n");
        free(data);
        return 1;
    }

    /* Compute SHA3-512 hash */
    uint8_t content_hash[64];
    qgp_sha3_512(data, data_len, content_hash);

    char hash_hex[129];
    format_hex_hash(content_hash, hash_hex);

    /* Step 1: Upload */
    printf("Uploading %s (%zu bytes)...\n", filepath, data_len);

    cli_wait_t wait;
    cli_wait_init(&wait);

    dna_engine_media_upload(engine, data, data_len, content_hash,
                            media_type, false, 0, 0, on_media_upload, &wait);
    int rc = cli_wait_for(&wait);
    free(data);

    if (rc != 0) {
        fprintf(stderr, "Error: Upload failed: %s\n", dna_engine_error_string(rc));
        cli_wait_destroy(&wait);
        return 1;
    }

    printf("Upload complete (hash: %.16s...)\n", hash_hex);

    /* Step 2: Send hash as message */
    static char msg_buf[256];
    const char *type_str = (media_type == 0) ? "image" : (media_type == 1) ? "video" : "audio";
    snprintf(msg_buf, sizeof(msg_buf), "[media:%s:%s]", type_str, hash_hex);

    cli_wait_destroy(&wait);

    printf("Sending media reference to %s...\n", recipient);
    return cmd_send(engine, recipient, msg_buf);
}

static uint8_t parse_media_type(const char *type_str) {
    if (!type_str) return 0;  /* default: image */
    if (strcmp(type_str, "image") == 0 || strcmp(type_str, "0") == 0) return 0;
    if (strcmp(type_str, "video") == 0 || strcmp(type_str, "1") == 0) return 1;
    if (strcmp(type_str, "audio") == 0 || strcmp(type_str, "2") == 0) return 2;
    return 0;  /* default: image */
}

int dispatch_media(dna_engine_t *engine, int argc, char **argv, int sub) {
    if (sub >= argc || strcmp(argv[sub], "help") == 0) {
        fprintf(stderr, "Media — Upload, download, and send media via DHT\n\n");
        fprintf(stderr, "  upload <filepath> [type]            Upload file (type: image|video|audio, default: image)\n");
        fprintf(stderr, "  download <hash> <output_path>       Download by content hash\n");
        fprintf(stderr, "  exists <hash>                       Check if media exists on DHT\n");
        fprintf(stderr, "  send <recipient> <filepath> [type]  Upload and send as message\n");
        return 1;
    }
    const char *subcmd = argv[sub];
    if (strcmp(subcmd, "upload") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: media upload <filepath> [type]\n"); return 1; }
        uint8_t mtype = (sub + 2 < argc) ? parse_media_type(argv[sub + 2]) : 0;
        return cmd_media_upload(engine, argv[sub + 1], mtype);
    } else if (strcmp(subcmd, "download") == 0) {
        if (sub + 2 >= argc) { fprintf(stderr, "Usage: media download <hash> <output_path>\n"); return 1; }
        return cmd_media_download(engine, argv[sub + 1], argv[sub + 2]);
    } else if (strcmp(subcmd, "exists") == 0) {
        if (sub + 1 >= argc) { fprintf(stderr, "Usage: media exists <hash>\n"); return 1; }
        return cmd_media_exists(engine, argv[sub + 1]);
    } else if (strcmp(subcmd, "send") == 0) {
        if (sub + 2 >= argc) { fprintf(stderr, "Usage: media send <recipient> <filepath> [type]\n"); return 1; }
        uint8_t mtype = (sub + 3 < argc) ? parse_media_type(argv[sub + 3]) : 0;
        return cmd_media_send(engine, argv[sub + 1], argv[sub + 2], mtype);
    } else {
        fprintf(stderr, "Unknown media subcommand: %s\n", subcmd);
        return 1;
    }
}

int dispatch_media_repl(dna_engine_t *engine, const char *subcmd) {
    if (!subcmd || strcmp(subcmd, "help") == 0) {
        fprintf(stderr, "Media — upload <file> [type] | download <hash> <path> | exists <hash> | send <to> <file> [type]\n");
        return 1;
    }
    if (strcmp(subcmd, "upload") == 0) {
        char *filepath = strtok(NULL, " \t");
        char *type_str = strtok(NULL, " \t");
        if (!filepath) { fprintf(stderr, "Usage: media upload <filepath> [type]\n"); return 1; }
        return cmd_media_upload(engine, filepath, parse_media_type(type_str));
    } else if (strcmp(subcmd, "download") == 0) {
        char *hash = strtok(NULL, " \t");
        char *path = strtok(NULL, " \t");
        if (!hash || !path) { fprintf(stderr, "Usage: media download <hash> <output_path>\n"); return 1; }
        return cmd_media_download(engine, hash, path);
    } else if (strcmp(subcmd, "exists") == 0) {
        char *hash = strtok(NULL, " \t");
        if (!hash) { fprintf(stderr, "Usage: media exists <hash>\n"); return 1; }
        return cmd_media_exists(engine, hash);
    } else if (strcmp(subcmd, "send") == 0) {
        char *recipient = strtok(NULL, " \t");
        char *filepath = strtok(NULL, " \t");
        char *type_str = strtok(NULL, " \t");
        if (!recipient || !filepath) { fprintf(stderr, "Usage: media send <recipient> <filepath> [type]\n"); return 1; }
        return cmd_media_send(engine, recipient, filepath, parse_media_type(type_str));
    } else {
        fprintf(stderr, "Unknown media subcommand: %s\n", subcmd);
        return 1;
    }
}

/* ============================================================================
 * COMMAND PARSER
 * ============================================================================ */

static char *trim(char *str) {
    if (!str) return NULL;
    while (isspace((unsigned char)*str)) str++;
    if (*str == '\0') return str;
    char *end = str + strlen(str) - 1;
    while (end > str && isspace((unsigned char)*end)) end--;
    *(end + 1) = '\0';
    return str;
}

bool execute_command(dna_engine_t *engine, const char *line) {
    if (!line) return true;

    char *input = strdup(line);
    if (!input) return true;

    char *trimmed = trim(input);

    if (strlen(trimmed) == 0) {
        free(input);
        return true;
    }

    char *cmd = strtok(trimmed, " \t");
    if (!cmd) {
        free(input);
        return true;
    }

    for (char *p = cmd; *p; p++) {
        *p = tolower((unsigned char)*p);
    }

    /* Dispatch to group */
    if (strcmp(cmd, "help") == 0 || strcmp(cmd, "?") == 0) {
        cmd_help();
    }
    else if (strcmp(cmd, "quit") == 0 || strcmp(cmd, "exit") == 0 || strcmp(cmd, "q") == 0) {
        free(input);
        return false;
    }
    else if (strcmp(cmd, "identity") == 0) {
        char *subcmd = strtok(NULL, " \t");
        dispatch_identity_repl(engine, subcmd);
    }
    else if (strcmp(cmd, "contact") == 0) {
        char *subcmd = strtok(NULL, " \t");
        dispatch_contact_repl(engine, subcmd);
    }
    else if (strcmp(cmd, "message") == 0) {
        char *subcmd = strtok(NULL, " \t");
        dispatch_message_repl(engine, subcmd);
    }
    else if (strcmp(cmd, "group") == 0) {
        char *subcmd = strtok(NULL, " \t");
        dispatch_group_repl(engine, subcmd);
    }
    else if (strcmp(cmd, "channel") == 0) {
        char *subcmd = strtok(NULL, " \t");
        dispatch_channel_repl(engine, subcmd);
    }
    else if (strcmp(cmd, "dna") == 0) {
        char *subcmd = strtok(NULL, "");  /* rest of line (dna_chain_repl tokenizes internally) */
        dispatch_dna_chain_repl(engine, subcmd);
    }
    else if (strcmp(cmd, "wallet") == 0) {
        char *subcmd = strtok(NULL, " \t");
        dispatch_wallet_repl(engine, subcmd);
    }
    else if (strcmp(cmd, "dex") == 0) {
        char *subcmd = strtok(NULL, " \t");
        dispatch_dex_repl(engine, subcmd);
    }
    else if (strcmp(cmd, "network") == 0) {
        char *subcmd = strtok(NULL, " \t");
        dispatch_network_repl(engine, subcmd);
    }
    else if (strcmp(cmd, "version") == 0) {
        char *subcmd = strtok(NULL, " \t");
        dispatch_version_repl(engine, subcmd);
    }
    else if (strcmp(cmd, "sign") == 0) {
        char *subcmd = strtok(NULL, " \t");
        dispatch_sign_repl(engine, subcmd);
    }
    else if (strcmp(cmd, "debug") == 0) {
        char *subcmd = strtok(NULL, " \t");
        dispatch_debug_repl(engine, subcmd);
    }
    else if (strcmp(cmd, "wall") == 0) {
        char *subcmd = strtok(NULL, " \t");
        dispatch_wall_repl(engine, subcmd);
    }
    else if (strcmp(cmd, "follow") == 0) {
        char *subcmd = strtok(NULL, " \t");
        dispatch_follow_repl(engine, subcmd);
    }
    else if (strcmp(cmd, "media") == 0) {
        char *subcmd = strtok(NULL, " \t");
        dispatch_media_repl(engine, subcmd);
    }
    else {
        printf("Unknown command group: %s\n", cmd);
        printf("Type 'help' for available groups.\n");
    }

    free(input);
    return true;
}
