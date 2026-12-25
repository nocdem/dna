/**
 * @file dna_profile.c
 * @brief DNA profile management implementation
 *
 * @author DNA Connect Team
 * @date 2025-11-05
 */

#include "dna_profile.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <json-c/json.h>
#include "crypto/utils/qgp_safe_string.h"
#include "crypto/utils/qgp_log.h"
#include "crypto/enc/qgp_mlkem.h"   /* D9 (M1 delta 1): qgp_mlkem1024_ek_check at record intake */

#define LOG_TAG "DNA_PROFILE"

// Disallowed DNA names
static const char *DISALLOWED_NAMES[] = {
    "admin", "root", "system", "network", "cpunk", "demlabs",
    "cellframe", "moderator", "support", "help", "official",
    NULL
};

// ===== Memory Management =====

dna_unified_identity_t* dna_identity_create(void) {
    dna_unified_identity_t *identity = calloc(1, sizeof(dna_unified_identity_t));
    return identity;
}

void dna_identity_free(dna_unified_identity_t *identity) {
    if (identity) {
        free(identity);
    }
}

// ===== JSON Serialization Helpers =====

// Puts `val` into `obj`; takes ownership of `val`. @return false when memory
// ran out (json-c would store a lost value as JSON null, and it asserts on a
// NULL object): an identity with a missing field must never be signed, sent
// or compared as the whole one, so the encoder answers NULL then.
static bool put_field(json_object *obj, const char *key, json_object *val) {
    if (obj && val && json_object_object_add(obj, key, val) == 0) return true;
    if (val) json_object_put(val);
    return false;
}

static json_object* wallets_to_json(const dna_wallets_t *wallets) {
    json_object *obj = json_object_new_object();
    bool ok = obj != NULL;

    // Cellframe networks
    if (wallets->backbone[0]) ok &= put_field(obj, "backbone",
        json_object_new_string(wallets->backbone));
    if (wallets->alvin[0]) ok &= put_field(obj, "alvin",
        json_object_new_string(wallets->alvin));

    // External blockchains
    if (wallets->eth[0]) ok &= put_field(obj, "eth",
        json_object_new_string(wallets->eth));
    if (wallets->sol[0]) ok &= put_field(obj, "sol",
        json_object_new_string(wallets->sol));
    if (wallets->trx[0]) ok &= put_field(obj, "trx",
        json_object_new_string(wallets->trx));
    if (wallets->bsc[0]) ok &= put_field(obj, "bsc",
        json_object_new_string(wallets->bsc));

    if (ok) return obj;
    if (obj) json_object_put(obj);
    return NULL;
}

static int wallets_from_json(json_object *obj, dna_wallets_t *wallets) {
    memset(wallets, 0, sizeof(dna_wallets_t));

    json_object *val;
    #define PARSE_WALLET(field, key) \
        if (json_object_object_get_ex(obj, key, &val)) { \
            const char *str = json_object_get_string(val); \
            if (str) strncpy(wallets->field, str, sizeof(wallets->field) - 1); \
        }

    PARSE_WALLET(backbone, "backbone")
    PARSE_WALLET(alvin, "alvin")
    PARSE_WALLET(eth, "eth")
    PARSE_WALLET(sol, "sol")
    PARSE_WALLET(trx, "trx")
    PARSE_WALLET(bsc, "bsc")

    #undef PARSE_WALLET
    return 0;
}

static json_object* socials_to_json(const dna_socials_t *socials) {
    json_object *obj = json_object_new_object();
    bool ok = obj != NULL;

    if (socials->telegram[0]) ok &= put_field(obj, "telegram",
        json_object_new_string(socials->telegram));
    if (socials->x[0]) ok &= put_field(obj, "x",
        json_object_new_string(socials->x));
    if (socials->github[0]) ok &= put_field(obj, "github",
        json_object_new_string(socials->github));
    if (socials->facebook[0]) ok &= put_field(obj, "facebook",
        json_object_new_string(socials->facebook));
    if (socials->instagram[0]) ok &= put_field(obj, "instagram",
        json_object_new_string(socials->instagram));
    if (socials->linkedin[0]) ok &= put_field(obj, "linkedin",
        json_object_new_string(socials->linkedin));
    if (socials->google[0]) ok &= put_field(obj, "google",
        json_object_new_string(socials->google));

    if (ok) return obj;
    if (obj) json_object_put(obj);
    return NULL;
}

static int socials_from_json(json_object *obj, dna_socials_t *socials) {
    memset(socials, 0, sizeof(dna_socials_t));

    json_object *val;
    #define PARSE_SOCIAL(field, key) \
        if (json_object_object_get_ex(obj, key, &val)) { \
            const char *str = json_object_get_string(val); \
            if (str) strncpy(socials->field, str, sizeof(socials->field) - 1); \
        }

    PARSE_SOCIAL(telegram, "telegram")
    PARSE_SOCIAL(x, "x")
    PARSE_SOCIAL(github, "github")
    PARSE_SOCIAL(facebook, "facebook")
    PARSE_SOCIAL(instagram, "instagram")
    PARSE_SOCIAL(linkedin, "linkedin")
    PARSE_SOCIAL(google, "google")

    #undef PARSE_SOCIAL
    return 0;
}

static void bytes_to_hex(const uint8_t *bytes, size_t len, char *hex_out) {
    for (size_t i = 0; i < len; i++) {
        snprintf(&hex_out[i * 2], (len * 2 + 1) - (i * 2), "%02x", bytes[i]);
    }
    hex_out[len * 2] = '\0';  // Null terminate
}

static int hex_to_bytes(const char *hex, uint8_t *bytes_out, size_t bytes_len) {
    size_t hex_len = strlen(hex);
    if (hex_len != bytes_len * 2) return -1;

    for (size_t i = 0; i < bytes_len; i++) {
        unsigned int byte;
        if (sscanf(&hex[i * 2], "%02x", &byte) != 1) return -1;
        bytes_out[i] = (uint8_t)byte;
    }
    return 0;
}

// ===== Identity Serialization =====

// Internal helper: serialize identity to JSON, optionally including signature
static char* identity_to_json_internal(const dna_unified_identity_t *identity, bool include_signature) {
    if (!identity) return NULL;

    json_object *root = json_object_new_object();
    bool ok = root != NULL;   // false = memory ran out: the answer is NULL

    // Fingerprint and public keys (hex encoded)
    ok &= put_field(root, "fingerprint",
        json_object_new_string(identity->fingerprint));

    // Allocate hex buffer on heap (too large for stack)
    // Max size: Dilithium5 signature (4627 bytes) → 9254 hex chars + 1 null = 9255 bytes
    char *hex = malloc(9255);
    if (!hex) {
        if (root) json_object_put(root);
        return NULL;
    }

    bytes_to_hex(identity->dilithium_pubkey, sizeof(identity->dilithium_pubkey), hex);
    ok &= put_field(root, "dilithium_pubkey", json_object_new_string(hex));

    bytes_to_hex(identity->kyber_pubkey, sizeof(identity->kyber_pubkey), hex);
    ok &= put_field(root, "kyber_pubkey", json_object_new_string(hex));

    // DNA name registration
    ok &= put_field(root, "has_registered_name",
        json_object_new_boolean(identity->has_registered_name));
    if (identity->has_registered_name) {
        ok &= put_field(root, "registered_name",
            json_object_new_string(identity->registered_name));
        ok &= put_field(root, "name_registered_at",
            json_object_new_int64(identity->name_registered_at));
        ok &= put_field(root, "name_expires_at",
            json_object_new_int64(identity->name_expires_at));
        ok &= put_field(root, "name_version",
            json_object_new_int(identity->name_version));
    }

    // Wallets
    json_object *wallets_obj = wallets_to_json(&identity->wallets);
    ok &= put_field(root, "wallets", wallets_obj);

    // Socials
    json_object *socials_obj = socials_to_json(&identity->socials);
    ok &= put_field(root, "socials", socials_obj);

    // Profile data (Phase 5: Extended fields)
    // NOTE: display_name is legacy but kept for signature verification backward compatibility
    if (identity->display_name[0]) ok &= put_field(root, "display_name",
        json_object_new_string(identity->display_name));
    if (identity->bio[0]) ok &= put_field(root, "bio",
        json_object_new_string(identity->bio));
    if (identity->avatar_hash[0]) ok &= put_field(root, "avatar_hash",
        json_object_new_string(identity->avatar_hash));
    if (identity->avatar_base64[0]) ok &= put_field(root,
        "avatar_base64", json_object_new_string(identity->avatar_base64));
    if (identity->location[0]) ok &= put_field(root, "location",
        json_object_new_string(identity->location));
    if (identity->website[0]) ok &= put_field(root, "website",
        json_object_new_string(identity->website));

    // Metadata (Phase 5: Extended timestamps)
    if (identity->created_at) ok &= put_field(root, "created_at",
        json_object_new_int64(identity->created_at));
    if (identity->updated_at) ok &= put_field(root, "updated_at",
        json_object_new_int64(identity->updated_at));
    ok &= put_field(root, "timestamp",
        json_object_new_int64(identity->timestamp));
    ok &= put_field(root, "version",
        json_object_new_int(identity->version));

    // KEM Faz 1 (R5): mlkem_pubkey is deliberately OUTSIDE the signature
    // preimage — emitted only in the signed/stored/transmitted JSON
    // (include_signature == true), never in dna_identity_to_json_unsigned's
    // output. This is what lets an old client drop the field, re-serialize,
    // and still verify the unchanged main signature (design §1.4/§5.2).
    if (include_signature && identity->has_mlkem_pubkey) {
        bytes_to_hex(identity->mlkem_pubkey, sizeof(identity->mlkem_pubkey), hex);
        ok &= put_field(root, "mlkem_pubkey", json_object_new_string(hex));
    }

    // Signature (only if requested)
    if (include_signature) {
        bytes_to_hex(identity->signature, sizeof(identity->signature), hex);
        ok &= put_field(root, "signature", json_object_new_string(hex));
    }

    free(hex);  // Done with hex buffer

    const char *json_str = ok ? json_object_to_json_string_ext(root, JSON_C_TO_STRING_PLAIN) : NULL;
    char *result = json_str ? strdup(json_str) : NULL;
    if (root) json_object_put(root);

    return result;
}

char* dna_identity_to_json(const dna_unified_identity_t *identity) {
    return identity_to_json_internal(identity, true);
}

char* dna_identity_to_json_unsigned(const dna_unified_identity_t *identity) {
    return identity_to_json_internal(identity, false);
}

int dna_identity_from_json(const char *json, dna_unified_identity_t **identity_out) {
    if (!json || !identity_out) return -1;

    json_object *root = json_tokener_parse(json);
    if (!root) return -1;

    dna_unified_identity_t *identity = dna_identity_create();
    if (!identity) {
        json_object_put(root);
        return -1;
    }

    json_object *val;

    // Fingerprint
    if (json_object_object_get_ex(root, "fingerprint", &val)) {
        const char *str = json_object_get_string(val);
        if (str) strncpy(identity->fingerprint, str, sizeof(identity->fingerprint) - 1);
    }

    // Public keys
    if (json_object_object_get_ex(root, "dilithium_pubkey", &val)) {
        const char *hex = json_object_get_string(val);
        if (hex) hex_to_bytes(hex, identity->dilithium_pubkey,
                             sizeof(identity->dilithium_pubkey));
    }

    if (json_object_object_get_ex(root, "kyber_pubkey", &val)) {
        const char *hex = json_object_get_string(val);
        if (hex) hex_to_bytes(hex, identity->kyber_pubkey,
                             sizeof(identity->kyber_pubkey));
    }

    // KEM Faz 1 (R5): mlkem_pubkey, present only on migrated identities.
    // Absent on old-format records — identity->has_mlkem_pubkey stays false
    // (dna_identity_create() calloc'd the struct to all-zero).
    //
    // D9 (M1 delta 1, MED — verifier own finding, lens B F6; design D4 "ek
    // check at intake"): a record can come from ANY node in the DHT
    // (K4-accepted trust model), and nothing downstream ek_checks this
    // field before encapsulating against it — messenger_encrypt_multi_recipient
    // (messages.c) and ikp_build (gek.c) both hard-fail their WHOLE call on
    // the first bad key, so one malformed mlkem_pubkey served by a single
    // malicious/buggy node would block every Seal or group rekey that
    // includes that peer. Run the FIPS 203 §7.2 encapsulation-key check
    // here at intake; a failure is treated exactly like an absent field
    // (has_mlkem_pubkey stays false), which the design already accepts as
    // "no key" and falls back to alg 2 for that recipient.
    if (json_object_object_get_ex(root, "mlkem_pubkey", &val)) {
        const char *hex = json_object_get_string(val);
        if (hex && hex_to_bytes(hex, identity->mlkem_pubkey,
                                 sizeof(identity->mlkem_pubkey)) == 0) {
            if (qgp_mlkem1024_ek_check(identity->mlkem_pubkey) == 0) {
                identity->has_mlkem_pubkey = true;
            } else {
                QGP_LOG_WARN(LOG_TAG,
                    "mlkem_pubkey for %.16s... failed FIPS 203 ek_check - treating as absent\n",
                    identity->fingerprint);
                memset(identity->mlkem_pubkey, 0, sizeof(identity->mlkem_pubkey));
            }
        }
    }

    // DNA name registration
    if (json_object_object_get_ex(root, "has_registered_name", &val)) {
        identity->has_registered_name = json_object_get_boolean(val);
    }

    if (identity->has_registered_name) {
        if (json_object_object_get_ex(root, "registered_name", &val)) {
            const char *str = json_object_get_string(val);
            if (str) strncpy(identity->registered_name, str,
                           sizeof(identity->registered_name) - 1);
        }
        if (json_object_object_get_ex(root, "name_registered_at", &val)) {
            identity->name_registered_at = json_object_get_int64(val);
        }
        if (json_object_object_get_ex(root, "name_expires_at", &val)) {
            identity->name_expires_at = json_object_get_int64(val);
        }
        if (json_object_object_get_ex(root, "name_version", &val)) {
            identity->name_version = json_object_get_int(val);
        }
    }

    // Wallets
    if (json_object_object_get_ex(root, "wallets", &val)) {
        wallets_from_json(val, &identity->wallets);
    }

    // Socials
    if (json_object_object_get_ex(root, "socials", &val)) {
        socials_from_json(val, &identity->socials);
    }

    // Profile data (Phase 5: Extended fields)
    // NOTE: display_name is legacy but kept for signature verification backward compatibility
    if (json_object_object_get_ex(root, "display_name", &val)) {
        const char *str = json_object_get_string(val);
        if (str) strncpy(identity->display_name, str, sizeof(identity->display_name) - 1);
    }

    if (json_object_object_get_ex(root, "bio", &val)) {
        const char *str = json_object_get_string(val);
        if (str) strncpy(identity->bio, str, sizeof(identity->bio) - 1);
    }

    if (json_object_object_get_ex(root, "avatar_hash", &val)) {
        const char *str = json_object_get_string(val);
        if (str) strncpy(identity->avatar_hash, str, sizeof(identity->avatar_hash) - 1);
    }

    if (json_object_object_get_ex(root, "avatar_base64", &val)) {
        const char *str = json_object_get_string(val);
        if (str) strncpy(identity->avatar_base64, str, sizeof(identity->avatar_base64) - 1);
    }

    if (json_object_object_get_ex(root, "location", &val)) {
        const char *str = json_object_get_string(val);
        if (str) strncpy(identity->location, str, sizeof(identity->location) - 1);
    }

    if (json_object_object_get_ex(root, "website", &val)) {
        const char *str = json_object_get_string(val);
        if (str) strncpy(identity->website, str, sizeof(identity->website) - 1);
    }

    // Metadata (Phase 5: Extended timestamps)
    if (json_object_object_get_ex(root, "created_at", &val)) {
        identity->created_at = json_object_get_int64(val);
    }
    if (json_object_object_get_ex(root, "updated_at", &val)) {
        identity->updated_at = json_object_get_int64(val);
    }
    if (json_object_object_get_ex(root, "timestamp", &val)) {
        identity->timestamp = json_object_get_int64(val);
    }
    if (json_object_object_get_ex(root, "version", &val)) {
        identity->version = json_object_get_int(val);
    }

    // Signature
    if (json_object_object_get_ex(root, "signature", &val)) {
        const char *hex = json_object_get_string(val);
        if (hex) hex_to_bytes(hex, identity->signature, sizeof(identity->signature));
    }

    json_object_put(root);
    *identity_out = identity;
    return 0;
}

// ===== Validation Functions =====

bool dna_validate_wallet_address(const char *address, const char *network) {
    if (!address || !address[0] || !network) return false;

    size_t len = strlen(address);

    // Cellframe networks (base58, 40-120 chars)
    if (dna_network_is_cellframe(network)) {
        if (len < 40 || len > 120) return false;

        // Check first character (network prefix)
        char first = address[0];
        if (first != 'R' && first != 'o' && first != 'j' && first != 'm') {
            return false;
        }

        // Check all characters are valid base58
        const char *base58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
        for (size_t i = 0; i < len; i++) {
            if (strchr(base58, address[i]) == NULL) return false;
        }
        return true;
    }

    // Ethereum (0x + 40 hex chars) - also works for BSC, Polygon, etc.
    if (strcmp(network, "eth") == 0) {
        if (len != 42 || strncmp(address, "0x", 2) != 0) return false;
        for (size_t i = 2; i < len; i++) {
            if (!isxdigit(address[i])) return false;
        }
        return true;
    }

    // TRON (T + 33 base58 chars = 34 chars total)
    if (strcmp(network, "trx") == 0) {
        // TRON addresses start with 'T' and are 34 characters (base58check)
        if (len != 34 || address[0] != 'T') return false;
        const char *base58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
        for (size_t i = 0; i < len; i++) {
            if (strchr(base58, address[i]) == NULL) return false;
        }
        return true;
    }

    // Solana (base58, 32-44 chars)
    if (strcmp(network, "sol") == 0) {
        if (len < 32 || len > 44) return false;
        const char *base58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
        for (size_t i = 0; i < len; i++) {
            if (strchr(base58, address[i]) == NULL) return false;
        }
        return true;
    }

    return false;
}

bool dna_validate_name(const char *name) {
    if (!name || !name[0]) return false;

    size_t len = strlen(name);
    if (len < 3 || len > 36) return false;

    // Check characters (alphanumeric + . _ -)
    for (size_t i = 0; i < len; i++) {
        char c = name[i];
        if (!isalnum(c) && c != '.' && c != '_' && c != '-') {
            return false;
        }
    }

    // Check for disallowed names
    char lower_name[256];
    strncpy(lower_name, name, sizeof(lower_name) - 1);
    for (char *p = lower_name; *p; p++) *p = tolower(*p);

    for (const char **disallowed = DISALLOWED_NAMES; *disallowed; disallowed++) {
        if (strcmp(lower_name, *disallowed) == 0) return false;
    }

    return true;
}

// ===== Network Helpers =====

bool dna_network_is_cellframe(const char *network) {
    if (!network) return false;

    return (strcmp(network, "backbone") == 0 ||
            strcmp(network, "alvin") == 0);
}

bool dna_network_is_external(const char *network) {
    if (!network) return false;

    return (strcmp(network, "eth") == 0 ||
            strcmp(network, "sol") == 0 ||
            strcmp(network, "trx") == 0);
}

void dna_network_normalize(char *network) {
    if (!network) return;

    for (char *p = network; *p; p++) {
        *p = tolower(*p);
    }
}

// ===== Wallet Getters/Setters =====

const char* dna_identity_get_wallet(const dna_unified_identity_t *identity,
                                     const char *network) {
    if (!identity || !network) return NULL;

    char normalized[32];
    strncpy(normalized, network, sizeof(normalized) - 1);
    dna_network_normalize(normalized);

    #define CHECK_WALLET(field, name) \
        if (strcmp(normalized, name) == 0) { \
            return identity->wallets.field; \
        }

    CHECK_WALLET(backbone, "backbone")
    CHECK_WALLET(alvin, "alvin")
    CHECK_WALLET(eth, "eth")
    CHECK_WALLET(sol, "sol")
    CHECK_WALLET(trx, "trx")

    #undef CHECK_WALLET

    return NULL;
}

int dna_identity_set_wallet(dna_unified_identity_t *identity,
                             const char *network,
                             const char *address) {
    if (!identity || !network || !address) return -1;

    char normalized[32];
    strncpy(normalized, network, sizeof(normalized) - 1);
    dna_network_normalize(normalized);

    // Validate address format
    if (!dna_validate_wallet_address(address, normalized)) return -2;

    #define SET_WALLET(field, name) \
        if (strcmp(normalized, name) == 0) { \
            strncpy(identity->wallets.field, address, sizeof(identity->wallets.field) - 1); \
            return 0; \
        }

    SET_WALLET(backbone, "backbone")
    SET_WALLET(alvin, "alvin")
    SET_WALLET(eth, "eth")
    SET_WALLET(sol, "sol")
    SET_WALLET(trx, "trx")

    #undef SET_WALLET

    return -1;  // Unknown network
}

