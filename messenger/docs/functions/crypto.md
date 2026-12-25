# Cryptography Functions

Low-level cryptographic primitives, platform abstraction, and key derivation.

---

## 5. Cryptography Utilities

**Directories:** `crypto/sign/`, `crypto/enc/`, `crypto/hash/`, `crypto/key/`, `crypto/utils/`

### 5.1 AES-256-GCM (`crypto/enc/qgp_aes.h`)

| Function | Description |
|----------|-------------|
| `size_t qgp_aes256_encrypt_size(size_t plaintext_len)` | Calculate buffer size for encryption |
| `int qgp_aes256_encrypt(...)` | Encrypt data with AES-256-GCM (AEAD) |
| `int qgp_aes256_decrypt(...)` | Decrypt data with AES-256-GCM (AEAD) |

### 5.2 SHA3-512 Hashing (`crypto/hash/qgp_sha3.h`)

| Function | Description |
|----------|-------------|
| `int qgp_sha3_512(const uint8_t*, size_t, uint8_t*)` | Compute SHA3-512 hash |
| `int qgp_sha3_512_hex(...)` | Compute SHA3-512 and return as hex string |
| `int qgp_sha3_512_fingerprint(...)` | Compute SHA3-512 fingerprint of public key |

### 5.3 Kyber1024 round-3 KEM — LEGACY (`crypto/enc/qgp_kyber.h`)

Round-3 (pre-FIPS-203); kept for backward compatibility only. Routes to
`crypto/enc/kyber_r3_legacy.h` (§5.7). New code uses §5.3b (ML-KEM-1024).

| Function | Description |
|----------|-------------|
| `int qgp_kem1024_keypair(uint8_t *pk, uint8_t *sk)` | Generate KEM-1024 (round-3) keypair |
| `int qgp_kem1024_encapsulate(uint8_t *ct, uint8_t *ss, const uint8_t *pk)` | Generate shared secret and ciphertext (round-3) |
| `int qgp_kem1024_decapsulate(uint8_t *ss, const uint8_t *ct, const uint8_t *sk)` | Recover shared secret from ciphertext (round-3) |

### 5.3b ML-KEM-1024 KEM — FIPS 203 (`crypto/enc/qgp_mlkem.h`)

Wraps the pq-crystals/kyber `standard` @ d5b791c reference
(`crypto/enc/kem/`, §6; besides the deviations recorded in
`kem/CMakeLists.txt` it carries `qgp_secure_memzero` calls on intermediate
arrays, see §6). FIPS 203 input-output conformant (Appendix C);
NOT a FIPS 140-3 validated module. See
`docs/plans/2026-09-23-mlkem-fips203-migration-design.md` and
`docs/plans/decisions/2026-09-23-kem-mlkem-migration.md` for the
migration history. The initial Faz 0 was a port-only stage; the current shared
SecretConnection job runner calls this API for Nodus session encapsulation and
decapsulation (see `shared/dnac/cmt_p2p_secret.c`).

| Function | Description |
|----------|-------------|
| `int qgp_mlkem1024_keypair(uint8_t *ek, uint8_t *dk)` | Generate ML-KEM-1024 keypair from fresh randomness |
| `int qgp_mlkem1024_keypair_derand(uint8_t *ek, uint8_t *dk, const uint8_t *coins)` | Deterministic keypair from 64-byte coins = d(32)\|\|z(32) (FIPS 203 Alg 16) |
| `int qgp_mlkem1024_ek_check(const uint8_t *ek)` | FIPS 203 §7.2 encapsulation key check (per-coefficient `< q`); 0 = valid |
| `int qgp_mlkem1024_encapsulate(uint8_t *ct, uint8_t *ss, const uint8_t *ek)` | ek_check, then encapsulate with fresh randomness |
| `int qgp_mlkem1024_encapsulate_derand(uint8_t *ct, uint8_t *ss, const uint8_t *ek, const uint8_t *m)` | ek_check, then deterministic encapsulate from 32-byte message m (KAT entry point) |
| `int qgp_mlkem1024_decapsulate(uint8_t *ss, const uint8_t *ct, const uint8_t *dk)` | FIPS 203 §7.3 dk hash check (every call), then decapsulate |

### 5.4 Dilithium5 DSA (`crypto/sign/qgp_dilithium.h`)

| Function | Description |
|----------|-------------|
| `int qgp_dsa87_keypair(uint8_t *pk, uint8_t *sk)` | Generate DSA-87 keypair. 0; -1 on NULL, or (since `908f76102`) when `qgp_randombytes` fails — the return of `crypto_sign_keypair` (§7.1), which then clears `pk` and `sk`. |
| `int qgp_dsa87_keypair_derand(uint8_t *pk, uint8_t *sk, const uint8_t *seed)` | Generate keypair from seed. Draws no randomness; -1 only on NULL. Since `908f76102` clears its secret temporaries (seed buffer, s1, s1hat, s2, t0) before returning. |
| `int qgp_dsa87_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk)` | Sign message (detached signature, hedged — `DILITHIUM_RANDOMIZED_SIGNING`, `dsa/config.h:6`). 0; -1 on NULL, or (since `908f76102`) when `qgp_randombytes` fails — the return of `crypto_sign_signature` (§7.1): `*siglen` = 0 and the `CRYPTO_BYTES` signature buffer cleared. `qgp_dsa87_sign_ctx` returns the same on RNG failure. |
| `int qgp_dsa87_verify(const uint8_t *sig, size_t siglen, ...)` | Verify signature |
| `int qgp_dsa87_sign_ctx(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *ctx, size_t ctxlen, const uint8_t *sk)` | **NEW (HF-6 slice 1).** ML-DSA-87 sign with a FIPS 204 context: ctx/ctxlen go straight to the library, which forms `0 ‖ ctxlen ‖ ctx` (`dsa/sign.c:310-313`); ctx is never prepended to `m`. Rejects NULL args, `ctx == NULL && ctxlen > 0`, `ctxlen > QGP_DSA87_CTX_MAX_BYTES` (255). Hedged (randomized) signing, like `qgp_dsa87_sign`. |
| `int qgp_dsa87_verify_ctx(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *ctx, size_t ctxlen, const uint8_t *pk)` | **NEW (HF-6 slice 1).** Verify under exactly that ctx; no fallback to the empty-ctx verify. Same argument rejects. 0 = valid. |

### 5.4b secp256k1 ECDSA (`crypto/sign/secp256k1_sign.h`)

| Function | Description |
|----------|-------------|
| `int secp256k1_sign_hash(const uint8_t[32], const uint8_t[32], uint8_t[65], int*)` | Sign hash with secp256k1 recoverable ECDSA (r+s+v) |

### 5.4c Ed25519 (`crypto/sign/ed25519_sign.h`)

| Function | Description |
|----------|-------------|
| `int ed25519_sign(const uint8_t[32], const uint8_t*, size_t, uint8_t[64])` | Sign message with Ed25519 |
| `int ed25519_pubkey_from_private(const uint8_t[32], uint8_t[32])` | Derive Ed25519 public key from private key |

### 5.5 Key Encryption (`crypto/key/key_encryption.h`)

| Function | Description |
|----------|-------------|
| `int key_encrypt(...)` | Encrypt key data with password (PBKDF2+AES-GCM) |
| `int key_decrypt(...)` | Decrypt key data with password |
| `int key_save_encrypted(...)` | Save encrypted key to file |
| `int key_load_encrypted(...)` | Load and decrypt key from file |
| `bool key_file_is_encrypted(const char *file_path)` | Check if key file is password-protected |
| `int key_change_password(...)` | Change password on encrypted key file |
| `int key_verify_password(...)` | Verify password against key file |

### 5.6 AES Key Wrap (`crypto/enc/aes_keywrap.h`)

| Function | Description |
|----------|-------------|
| `int aes256_wrap_key(...)` | AES-256 key wrap (RFC 3394) |
| `int aes256_unwrap_key(...)` | AES-256 key unwrap (RFC 3394) |

### 5.7 Kyber round-3 legacy wrapper (`crypto/enc/kyber_r3_legacy.h`)

Verbatim transplant of the pre-2026-09-23-port round-3 direct
implementation (commit c86cad72 `kem/kem.c` + `kyber_deterministic.c`),
re-hosted on the new ML-KEM K-PKE primitives (§6). Removal: Faz 3
(`docs/plans/decisions/2026-09-23-kem-mlkem-migration.md`, K5).

| Function | Description |
|----------|-------------|
| `int kyber_r3_keypair(uint8_t pk[1568], uint8_t sk[3168])` | Generate round-3 keypair from fresh randomness |
| `int kyber_r3_keypair_derand(uint8_t pk[1568], uint8_t sk[3168], const uint8_t seed[32])` | Deterministic round-3 keypair from a 32-byte seed (z = SHA3-256(seed)) |
| `int kyber_r3_encapsulate(uint8_t ct[1568], uint8_t ss[32], const uint8_t pk[1568])` | Round-3 encapsulate |
| `int kyber_r3_decapsulate(uint8_t ss[32], const uint8_t ct[1568], const uint8_t sk[3168])` | Round-3 decapsulate (implicit rejection: SHAKE256(z\|\|H(ct))) |

### 5.8 Random Number Generation (`crypto/utils/qgp_random.h`)

| Function | Description |
|----------|-------------|
| `int qgp_randombytes(uint8_t *buf, size_t len)` | Generate cryptographically secure random bytes |

### 5.9 Base58 Encoding (`crypto/utils/base58.h`)

| Function | Description |
|----------|-------------|
| `size_t base58_encode(const void *a_in, size_t a_in_size, char *a_out)` | Encode binary data to base58 string |
| `size_t base58_decode(const char *a_in, void *a_out)` | Decode base58 string to binary data |

### 5.10 Keccak-256 / Ethereum (`crypto/hash/keccak256.h`)

| Function | Description |
|----------|-------------|
| `int keccak256(const uint8_t *data, size_t len, uint8_t hash_out[32])` | Compute Keccak-256 hash (Ethereum variant) |
| `int keccak256_hex(const uint8_t *data, size_t len, char hex_out[65])` | Compute Keccak-256 as hex string |
| `int eth_address_from_pubkey(const uint8_t pubkey[65], uint8_t addr[20])` | Derive Ethereum address from public key |
| `int eth_address_checksum(const char*, char[41])` | Apply EIP-55 checksum |

### 5.11 Seed Storage (`crypto/key/seed_storage.h`)

| Function | Description |
|----------|-------------|
| `int seed_storage_save(...)` | Save master seed encrypted with Kyber1024 KEM |
| `int seed_storage_load(...)` | Load master seed decrypted with Kyber1024 KEM |
| `bool seed_storage_exists(const char *identity_dir)` | Check if encrypted seed file exists |
| `int mnemonic_storage_save(...)` | Save mnemonic encrypted with Kyber1024 round-3 KEM (legacy, `mnemonic.enc`) |
| `int mnemonic_storage_load(...)` | Load mnemonic decrypted with Kyber1024 round-3 KEM (legacy). **0.11.22:** a file starting with the `KEY_ENC_MAGIC` ("DNAK") password header is refused with an explicit "password-wrapped, needs repair" error instead of a misleading decrypt failure |
| `int mnemonic_storage_repair_password_wrap(const char *identity_dir, const char *password)` | **NEW (0.11.22).** Unwraps a `mnemonic.enc` that a pre-0.11.22 password change wrapped in the KEY_ENC header (`key_change_password` → `key_save_encrypted`) and rewrites the raw KEM blob atomically (temp + fsync + rename, owner-only). Returns 1 repaired, 0 nothing to do (absent/raw), -1 error (no/wrong password, malformed — file untouched). Called at identity load right after the password is verified, and by `dna_engine_change_password_sync` with the old password |
| `bool mnemonic_storage_exists(const char *identity_dir)` | **CHANGED (KEM Faz 1):** true if EITHER `mnemonic.enc` (legacy) OR `mnemonic.v2.enc` (ML-KEM) exists |
| `int mnemonic_storage_save_v2(const char *mnemonic, const uint8_t mlkem_pubkey[1568], const char *identity_dir)` | **NEW (KEM Faz 1).** Save mnemonic encrypted with ML-KEM-1024 (`mnemonic.v2.enc`); same tag-less blob layout as `mnemonic_storage_save` (ct‖nonce‖tag‖enc) |
| `int mnemonic_storage_load_v2(char *mnemonic_out, size_t mnemonic_size, const uint8_t mlkem_privkey[3168], const char *identity_dir)` | **NEW (KEM Faz 1).** Load mnemonic decrypted with ML-KEM-1024 |
| `bool mnemonic_storage_v2_exists(const char *identity_dir)` | **NEW (KEM Faz 1).** Check if `mnemonic.v2.enc` specifically exists |

### 5.12 Platform Abstraction (`crypto/utils/qgp_platform.h`)

| Function | Description |
|----------|-------------|
| `int qgp_platform_random(uint8_t *buf, size_t len)` | Generate cryptographically secure random bytes |
| `int qgp_platform_mkdir(const char *path)` | Create directory with secure permissions |
| `int qgp_platform_file_exists(const char *path)` | Check if file/directory exists |
| `int qgp_platform_is_directory(const char *path)` | Check if path is a directory |
| `int qgp_platform_rmdir_recursive(const char *path)` | Recursively delete directory |
| `const char* qgp_platform_home_dir(void)` | Get user's home directory |
| `char* qgp_platform_join_path(const char*, const char*)` | Join path components |
| `void qgp_secure_memzero(void *ptr, size_t len)` | Securely zero memory |
| `const char* qgp_platform_app_data_dir(void)` | Get application data directory |
| `const char* qgp_platform_cache_dir(void)` | Get application cache directory |
| `int qgp_platform_set_app_dirs(const char*, const char*)` | Set app directories (mobile) |
| `qgp_network_state_t qgp_platform_network_state(void)` | Get current network state |
| `void qgp_platform_set_network_callback(...)` | Set network state change callback |
| `const char* qgp_platform_ca_bundle_path(void)` | Get CA certificate bundle path |
| `int qgp_platform_sanitize_filename(const char *filename)` | Validate filename for path traversal safety |

### 5.12b Platform Keystore / TEE Key Wrapping (`crypto/utils/platform_keystore.h`)

Abstract API for hardware-backed key wrapping. Android uses TEE via Android Keystore (JNI to `DnaKeyStore.kt`). Desktop (Linux/Windows/macOS) uses noop passthrough.

| Function | Description |
|----------|-------------|
| `bool platform_keystore_available(void)` | Check if hardware keystore (TEE) is available |
| `int platform_keystore_wrap(const uint8_t *data, size_t data_len, uint8_t **out, size_t *out_len)` | Wrap data with TEE-backed AES-256-GCM key |
| `int platform_keystore_unwrap(const uint8_t *data, size_t data_len, uint8_t **out, size_t *out_len)` | Unwrap data with TEE-backed AES-256-GCM key |
| `int platform_keystore_migrate_file(const char *file_path, const char *data_dir)` | Migrate legacy key file to TEE-wrapped format (atomic, thread-safe, creates .bak backup) |
| `bool platform_keystore_is_wrapped(const char *file_path)` | Check if file has DNAT magic (TEE-wrapped) |
| `void platform_keystore_jni_init(JavaVM *jvm)` | (Android only) Initialize JNI state from JNI_OnLoad |

**File format (DNAT):** `[4 bytes "DNAT"][1 byte version=0x01][1 byte key_ver=0x01][12 bytes IV][ciphertext + 16 bytes GCM tag]`

**Return codes:**
- `0` = success
- `1` = already wrapped (migrate only)
- `2` = TEE unavailable (desktop or Android without TEE)
- `3` = no mnemonic backup (migrate only — safety check)
- `-1` = error

**Layering:** TEE is the outermost layer. `qgp_key_save_encrypted()` and `qgp_key_load_encrypted()` apply it transparently:
- Save: `[raw key] → [password encrypt (optional)] → [TEE wrap] → disk`
- Load: `disk → [TEE unwrap] → [password decrypt (optional)] → [raw key]`

**New error code:** `DNA_ENGINE_ERROR_TEE_FAILED` (-119) — TEE key invalidated (OS update, factory reset, etc.). User must restore from mnemonic phrase.

### 5.13 QGP Types (`crypto/utils/qgp_types.h`)

`qgp_key_type_t`: `QGP_KEY_TYPE_INVALID=0`, `QGP_KEY_TYPE_DSA87=1` (ML-DSA-87),
`QGP_KEY_TYPE_KEM1024=2` (Kyber1024 round-3, legacy),
`QGP_KEY_TYPE_MLKEM1024=3` (ML-KEM-1024, FIPS 203 — **NEW, KEM Faz 1,
2026-09-23**). `qgp_key_save`/`qgp_key_load`/`_encrypted` all work unchanged
for type 3 — `shared/crypto/key/qgp_key.c`'s per-type size table gained a row
(`QGP_MLKEM1024_PUBLICKEYBYTES`/`SECRETKEYBYTES`, same 1568/3168 as type 2).

| Function | Description |
|----------|-------------|
| `qgp_key_t* qgp_key_new(qgp_key_type_t, qgp_key_purpose_t)` | Create new key structure |
| `void qgp_key_free(qgp_key_t *key)` | Free key structure |
| `qgp_signature_t* qgp_signature_new(...)` | Create new signature structure |
| `void qgp_signature_free(qgp_signature_t *sig)` | Free signature structure |
| `size_t qgp_signature_get_size(const qgp_signature_t*)` | Get signature size |
| `size_t qgp_signature_serialize(const qgp_signature_t*, uint8_t*)` | Serialize signature |
| `int qgp_signature_deserialize(...)` | Deserialize signature |
| `int qgp_key_save(const qgp_key_t*, const char*)` | Save key to file |
| `int qgp_key_load(const char*, qgp_key_t**)` | Load key from file |
| `int qgp_pubkey_save(const qgp_key_t*, const char*)` | Save public key to file |
| `int qgp_pubkey_load(const char*, qgp_key_t**)` | Load public key from file |
| `int qgp_key_save_encrypted(...)` | Save key with password encryption |
| `int qgp_key_load_encrypted(...)` | Load key with password decryption |
| `bool qgp_key_file_is_encrypted(const char*)` | Check if key file is encrypted |
| `void qgp_hash_from_bytes(qgp_hash_t*, const uint8_t*, size_t)` | Create hash from bytes |
| `void qgp_hash_to_hex(const qgp_hash_t*, char*, size_t)` | Convert hash to hex string |
| `char* qgp_base64_encode(const uint8_t*, size_t, size_t*)` | Encode to base64 |
| `uint8_t* qgp_base64_decode(const char*, size_t*)` | Decode from base64 |

### 5.14 Logging (`crypto/utils/qgp_log.h`)

| Function | Description |
|----------|-------------|
| `void qgp_log_set_level(qgp_log_level_t level)` | Set minimum log level |
| `qgp_log_level_t qgp_log_get_level(void)` | Get current log level |
| `void qgp_log_set_filter_mode(qgp_log_filter_mode_t)` | Set filter mode (whitelist/blacklist) |
| `void qgp_log_enable_tag(const char *tag)` | Enable logging for tag |
| `void qgp_log_clear_filters(void)` | Clear all tag filters |
| `bool qgp_log_should_log(qgp_log_level_t, const char*)` | Check if tag should be logged |
| `void qgp_log_ring_enable(bool enabled)` | Enable/disable ring buffer storage |
| `bool qgp_log_ring_is_enabled(void)` | Check if ring buffer is enabled |
| `int qgp_log_ring_get_entries(qgp_log_entry_t*, int)` | Get log entries from ring buffer |
| `int qgp_log_ring_count(void)` | Get entry count in ring buffer |
| `void qgp_log_ring_clear(void)` | Clear all ring buffer entries |
| `int qgp_log_export_to_file(const char *filepath)` | Export ring buffer to file |
| `void qgp_log_ring_add(qgp_log_level_t, const char*, const char*, ...)` | Add entry to ring buffer |
| `void qgp_log_file_enable(bool enabled)` | Enable/disable persistent file logging |
| `void qgp_log_file_set_options(int max_size_kb, int max_files)` | Set rotation options |
| `void qgp_log_file_write(qgp_log_level_t, const char*, const char*, ...)` | Write entry to log file |

---

## 6. Cryptography KEM (ML-KEM-1024 Internals)

**Directory:** `crypto/enc/kem/`

pq-crystals/kyber `standard` branch @ `d5b791c0c601b543233daccbae2845c6197a9e77`
(`KYBER_K=4` = ML-KEM-1024), ported 2026-09-23
(`docs/plans/decisions/2026-09-23-kem-mlkem-migration.md`) replacing the
round-3 vendored snapshot that lived here before. Besides the two deviations
recorded in `kem/CMakeLists.txt` (`params.h`, `randombytes.h`), the only added difference is a set of
`qgp_secure_memzero` calls that clear named intermediate arrays before the
function returns (`kem.c`, `indcpa.c`, `poly.c`, `polyvec.c`,
`symmetric-shake.c`, `fips202.c`; the same in `kyber_r3_legacy.c`). It is
meant for FIPS 203 §3.3 (intermediate data destroyed once no longer needed).
Only those arrays are claimed: the matrix and arrays that hold public data are
not cleared, values the compiler keeps in registers or copies elsewhere are not
reached, and no result byte changes. File names below are
upstream's own (`poly.h`, `ntt.h`, `reduce.h` — NOT the old `poly_kyber.h` /
`ntt_kyber.h` / `reduce_kyber.h`; `sha2.h` is gone, it was never used by
this KEM). All symbols are namespaced `pqcrystals_kyber1024_ref_*` /
`pqcrystals_kyber_fips202_ref_*` (via the `KYBER_NAMESPACE`/
`FIPS202_NAMESPACE` macros in `params.h`/`fips202.h`) — the table below
gives the pre-macro-expansion names used in the headers, which is what the
call sites (`qgp_mlkem.c`, `kyber_r3_legacy.c`) use directly. These
functions serve BOTH the ML-KEM API (`qgp_mlkem.h`) and the legacy round-3
wrapper (`kyber_r3_legacy.h`, §5.7): `gen_matrix`, `poly_getnoise_eta1`,
`polyvec_ntt`, `polyvec_basemul_acc_montgomery`, `poly_tomont`,
`polyvec_add`, `polyvec_reduce`, `polyvec_tobytes`, `indcpa_enc`,
`indcpa_dec`, `verify`, `cmov` — the two APIs differ only in the FO wrapper
(§5.3/§5.3b), not in this K-PKE layer.

### 6.1 KEM API (`kem.h`)

| Function | Description |
|----------|-------------|
| `int crypto_kem_keypair(uint8_t *pk, uint8_t *sk)` | Generate ML-KEM keypair from fresh randomness |
| `int crypto_kem_keypair_derand(uint8_t *pk, uint8_t *sk, const uint8_t *coins)` | Deterministic keypair, coins = d(32)\|\|z(32) — FIPS 203 Alg 16 |
| `int crypto_kem_enc(uint8_t *ct, uint8_t *ss, const uint8_t *pk)` | Encapsulate with fresh randomness |
| `int crypto_kem_enc_derand(uint8_t *ct, uint8_t *ss, const uint8_t *pk, const uint8_t *coins)` | Deterministic encapsulate, coins = m(32) |
| `int crypto_kem_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk)` | Decapsulate shared secret |

### 6.2 IND-CPA (`indcpa.h`)

| Function | Description |
|----------|-------------|
| `void gen_matrix(polyvec*, const uint8_t seed[32], int)` | Generate matrix from seed |
| `void indcpa_keypair_derand(uint8_t *pk, uint8_t *sk, const uint8_t coins[32])` | IND-CPA deterministic keypair generation |
| `void indcpa_enc(uint8_t *c, const uint8_t *m, const uint8_t *pk, const uint8_t *coins)` | IND-CPA encryption |
| `void indcpa_dec(uint8_t *m, const uint8_t *c, const uint8_t *sk)` | IND-CPA decryption |

### 6.3 Polynomial Operations (`poly.h`)

| Function | Description |
|----------|-------------|
| `void poly_compress(uint8_t*, const poly*)` | Compress polynomial |
| `void poly_decompress(poly*, const uint8_t*)` | Decompress polynomial |
| `void poly_tobytes(uint8_t*, const poly*)` | Serialize polynomial to bytes |
| `void poly_frombytes(poly*, const uint8_t*)` | Deserialize polynomial from bytes |
| `void poly_frommsg(poly*, const uint8_t*)` | Convert message to polynomial |
| `void poly_tomsg(uint8_t*, const poly*)` | Convert polynomial to message |
| `void poly_getnoise_eta1(poly*, const uint8_t*, uint8_t)` | Sample noise polynomial (eta1) |
| `void poly_getnoise_eta2(poly*, const uint8_t*, uint8_t)` | Sample noise polynomial (eta2) |
| `void poly_ntt(poly*)` | Forward NTT transform |
| `void poly_invntt_tomont(poly*)` | Inverse NTT to Montgomery domain |
| `void poly_basemul_montgomery(poly*, const poly*, const poly*)` | Pointwise multiplication |
| `void poly_tomont(poly*)` | Convert to Montgomery representation |
| `void poly_reduce(poly*)` | Apply Barrett reduction |
| `void poly_add(poly*, const poly*, const poly*)` | Add polynomials |
| `void poly_sub(poly*, const poly*, const poly*)` | Subtract polynomials |

Note: `poly_csubq` is gone — upstream `standard` folded the conditional
subtraction into the reduction/compress code; nothing in this tree calls
it any more. (`libdna.so` still exports an unrelated `csubq` from
`shared/crypto/sign/cellframe_dilithium/`; that is a different subsystem,
untouched by this port — this note is about the ML-KEM path only.)

### 6.4 Polynomial Vector (`polyvec.h`)

| Function | Description |
|----------|-------------|
| `void polyvec_compress(uint8_t*, const polyvec*)` | Compress polynomial vector |
| `void polyvec_decompress(polyvec*, const uint8_t*)` | Decompress polynomial vector |
| `void polyvec_tobytes(uint8_t*, const polyvec*)` | Serialize polynomial vector |
| `void polyvec_frombytes(polyvec*, const uint8_t*)` | Deserialize polynomial vector |
| `void polyvec_ntt(polyvec*)` | Forward NTT on vector |
| `void polyvec_invntt_tomont(polyvec*)` | Inverse NTT on vector |
| `void polyvec_basemul_acc_montgomery(poly*, const polyvec*, const polyvec*)` | Inner product (renamed from round-3's `polyvec_pointwise_acc_montgomery`) |
| `void polyvec_reduce(polyvec*)` | Reduce coefficients |
| `void polyvec_add(polyvec*, const polyvec*, const polyvec*)` | Add vectors |

### 6.5 NTT (`ntt.h`)

| Function | Description |
|----------|-------------|
| `void ntt(int16_t poly[256])` | Number Theoretic Transform |
| `void invntt(int16_t poly[256])` | Inverse NTT |
| `void basemul(int16_t r[2], const int16_t a[2], const int16_t b[2], int16_t zeta)` | Base multiplication |

### 6.6 CBD Sampling (`cbd.h`)

| Function | Description |
|----------|-------------|
| `void poly_cbd_eta1(poly*, const uint8_t*)` | Centered binomial distribution (eta1) |
| `void poly_cbd_eta2(poly*, const uint8_t*)` | Centered binomial distribution (eta2) |

### 6.7 Reduction (`reduce.h`)

| Function | Description |
|----------|-------------|
| `int16_t montgomery_reduce(int32_t a)` | Montgomery reduction |
| `int16_t barrett_reduce(int16_t a)` | Barrett reduction |

Note: `csubq` (conditional subtraction of q) is GONE, same reason as §6.3.

### 6.8 Verification (`verify.h`)

| Function | Description |
|----------|-------------|
| `int verify(const uint8_t *a, const uint8_t *b, size_t len)` | Constant-time comparison (0 = equal) |
| `void cmov(uint8_t *r, const uint8_t *x, size_t len, uint8_t b)` | Constant-time conditional move |
| `void cmov_int16(int16_t *r, int16_t v, uint16_t b)` | Constant-time conditional move (int16) |

### 6.9 Symmetric Primitives (`symmetric.h`, `fips202.h`)

`fips202_kyber.h` is now a one-line shim (`#include "fips202.h"`), kept
only because `crypto/key/bip39/seed_derivation.c` includes it by that name.

| Function | Description |
|----------|-------------|
| `void kyber_shake128_absorb(keccak_state*, const uint8_t*, uint8_t, uint8_t)` | SHAKE128 absorb for Kyber |
| `void kyber_shake256_prf(uint8_t*, size_t, const uint8_t*, uint8_t)` | SHAKE256 PRF for Kyber |
| `void kyber_shake256_rkprf(uint8_t out[32], const uint8_t key[32], const uint8_t input[1568])` | FIPS 203 J(z\|\|c) rejection PRF (Decaps implicit-rejection value) |
| `void shake128_init(keccak_state*)` / `shake128_absorb(...)` / `shake128_finalize(...)` / `shake128_squeeze(...)` / `shake128_absorb_once(...)` / `shake128_squeezeblocks(...)` | Incremental SHAKE128 API |
| `void shake256_init(keccak_state*)` / `shake256_absorb(...)` / `shake256_finalize(...)` / `shake256_squeeze(...)` / `shake256_absorb_once(...)` / `shake256_squeezeblocks(...)` | Incremental SHAKE256 API |
| `void shake128(uint8_t*, size_t, const uint8_t*, size_t)` | SHAKE128 one-shot |
| `void shake256(uint8_t*, size_t, const uint8_t*, size_t)` | SHAKE256 one-shot |
| `void sha3_256(uint8_t h[32], const uint8_t*, size_t)` | SHA3-256 hash |
| `void sha3_512(uint8_t h[64], const uint8_t*, size_t)` | SHA3-512 hash |

---

## 7. Cryptography DSA (Dilithium Internals)

**Directory:** `crypto/sign/dsa/`

Internal Dilithium5 (ML-DSA-87) implementation from pq-crystals reference.

### 7.1 Signature API (`sign.h`)

| Function | Description |
|----------|-------------|
| `int crypto_sign_keypair(uint8_t *pk, uint8_t *sk)` | Generate signing keypair. Returns 0 on success or -1 if randomness is unavailable (`randombytes` = `qgp_randombytes`, `randombytes.h:9`): the seed buffer, `pk` (`CRYPTO_PUBLICKEYBYTES`) and `sk` (`CRYPTO_SECRETKEYBYTES`) are cleared (since `908f76102`; before it the RNG return was ignored and 0 was always returned). On success the secret temporaries (seed buffer, s1, s1hat, s2, t0) are cleared. |
| `int crypto_sign_keypair_from_seed(uint8_t *pk, uint8_t *sk, const uint8_t *seed)` | Generate keypair from 32-byte seed (deterministic, v0.3.0+). Draws no randomness; returns 0. Since `908f76102` clears the same secret temporaries. |
| `int crypto_sign_signature(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *ctx, size_t ctxlen, const uint8_t *sk)` | Create detached signature. `*siglen` is set to 0 on entry. Returns 0 on success or -1 (context longer than 255 bytes, or — with `DILITHIUM_RANDOMIZED_SIGNING`, defined in `dsa/config.h:6` — randomness unavailable). On failure `*siglen` stays 0; an RNG failure also clears the `rnd` buffer and `CRYPTO_BYTES` of `sig`. Since `908f76102` it returns `crypto_sign_signature_internal`'s result (was: always 0) and clears `rnd` after use. |
| `int crypto_sign(uint8_t *sm, size_t *smlen, const uint8_t *m, size_t mlen, const uint8_t *ctx, size_t ctxlen, const uint8_t *sk)` | Sign message (attached). Returns `crypto_sign_signature`'s 0 / -1; on failure `*smlen` = 0 (since `908f76102`). |
| `int crypto_sign_verify(const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*)` | Verify detached signature |
| `int crypto_sign_open(uint8_t*, size_t*, const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*)` | Verify and open signed message |
| `int crypto_sign_signature_internal(...)` | Internal signature with randomness |
| `int crypto_sign_verify_internal(...)` | Internal verification |
| `static inline void dilithium_secure_clear(void *ptr, size_t len)` (`secure_clear.h`, NEW in `908f76102`) | Zeroes `len` bytes through volatile stores so the compiler keeps the cleanup. Header-only so the native library and the standalone, import-free WASM builds share it. Clears named memory buffers; does NOT promise erasure of register spills (the header's own words). Used by `sign.c`, `fips202.c`, `poly.c`, `polyvec.c` and `qgp_dilithium.c`. Regression test `dsa/test/test_rng_failure.c` is built as the CMake target `test_mldsa_rng_failure` (ctest `mldsa_rng_failure`, `shared/crypto/tests/pq_chains/CMakeLists.txt:26-33`); K-04 is closed in FIXED.md. |

### 7.2 Level-Specific API (`api.h`)

| Function | Description |
|----------|-------------|
| `int pqcrystals_dilithium2_ref_keypair(uint8_t*, uint8_t*)` | Dilithium2 keypair |
| `int pqcrystals_dilithium2_ref_signature(...)` | Dilithium2 signature |
| `int pqcrystals_dilithium2_ref_verify(...)` | Dilithium2 verify |
| `int pqcrystals_dilithium3_ref_keypair(uint8_t*, uint8_t*)` | Dilithium3 keypair |
| `int pqcrystals_dilithium3_ref_signature(...)` | Dilithium3 signature |
| `int pqcrystals_dilithium3_ref_verify(...)` | Dilithium3 verify |
| `int pqcrystals_dilithium5_ref_keypair(uint8_t*, uint8_t*)` | Dilithium5 keypair |
| `int pqcrystals_dilithium5_ref_signature(...)` | Dilithium5 signature |
| `int pqcrystals_dilithium5_ref_verify(...)` | Dilithium5 verify |

### 7.3 Polynomial Operations (`poly.h`)

| Function | Description |
|----------|-------------|
| `void poly_reduce(poly*)` | Reduce polynomial coefficients |
| `void poly_caddq(poly*)` | Conditional add q |
| `void poly_add(poly*, const poly*, const poly*)` | Add polynomials |
| `void poly_sub(poly*, const poly*, const poly*)` | Subtract polynomials |
| `void poly_shiftl(poly*)` | Left shift polynomial |
| `void poly_ntt(poly*)` | Forward NTT |
| `void poly_invntt_tomont(poly*)` | Inverse NTT to Montgomery |
| `void poly_pointwise_montgomery(poly*, const poly*, const poly*)` | Pointwise multiplication |
| `void poly_power2round(poly*, poly*, const poly*)` | Power of 2 rounding |
| `void poly_decompose(poly*, poly*, const poly*)` | Decompose polynomial |
| `unsigned int poly_make_hint(poly*, const poly*, const poly*)` | Make hint polynomial |
| `void poly_use_hint(poly*, const poly*, const poly*)` | Apply hint polynomial |
| `int poly_chknorm(const poly*, int32_t)` | Check coefficient norm |
| `void poly_uniform(poly*, const uint8_t*, uint16_t)` | Sample uniform polynomial |
| `void poly_uniform_eta(poly*, const uint8_t*, uint16_t)` | Sample eta-bounded polynomial |
| `void poly_uniform_gamma1(poly*, const uint8_t*, uint16_t)` | Sample gamma1-bounded polynomial |
| `void poly_challenge(poly*, const uint8_t*)` | Generate challenge polynomial |
| `void polyeta_pack(uint8_t*, const poly*)` | Pack eta polynomial |
| `void polyeta_unpack(poly*, const uint8_t*)` | Unpack eta polynomial |
| `void polyt1_pack(uint8_t*, const poly*)` | Pack t1 polynomial |
| `void polyt1_unpack(poly*, const uint8_t*)` | Unpack t1 polynomial |
| `void polyt0_pack(uint8_t*, const poly*)` | Pack t0 polynomial |
| `void polyt0_unpack(poly*, const uint8_t*)` | Unpack t0 polynomial |
| `void polyz_pack(uint8_t*, const poly*)` | Pack z polynomial |
| `void polyz_unpack(poly*, const uint8_t*)` | Unpack z polynomial |
| `void polyw1_pack(uint8_t*, const poly*)` | Pack w1 polynomial |

### 7.4 Polynomial Vector L (`polyvec.h`)

| Function | Description |
|----------|-------------|
| `void polyvecl_uniform_eta(polyvecl*, const uint8_t*, uint16_t)` | Sample uniform eta vector |
| `void polyvecl_uniform_gamma1(polyvecl*, const uint8_t*, uint16_t)` | Sample uniform gamma1 vector |
| `void polyvecl_reduce(polyvecl*)` | Reduce vector coefficients |
| `void polyvecl_add(polyvecl*, const polyvecl*, const polyvecl*)` | Add vectors |
| `void polyvecl_ntt(polyvecl*)` | Forward NTT on vector |
| `void polyvecl_invntt_tomont(polyvecl*)` | Inverse NTT on vector |
| `void polyvecl_pointwise_poly_montgomery(polyvecl*, const poly*, const polyvecl*)` | Pointwise multiply |
| `void polyvecl_pointwise_acc_montgomery(poly*, const polyvecl*, const polyvecl*)` | Inner product |
| `int polyvecl_chknorm(const polyvecl*, int32_t)` | Check vector norm |

### 7.5 Polynomial Vector K (`polyvec.h`)

| Function | Description |
|----------|-------------|
| `void polyveck_uniform_eta(polyveck*, const uint8_t*, uint16_t)` | Sample uniform eta vector |
| `void polyveck_reduce(polyveck*)` | Reduce vector coefficients |
| `void polyveck_caddq(polyveck*)` | Conditional add q |
| `void polyveck_add(polyveck*, const polyveck*, const polyveck*)` | Add vectors |
| `void polyveck_sub(polyveck*, const polyveck*, const polyveck*)` | Subtract vectors |
| `void polyveck_shiftl(polyveck*)` | Left shift vector |
| `void polyveck_ntt(polyveck*)` | Forward NTT on vector |
| `void polyveck_invntt_tomont(polyveck*)` | Inverse NTT on vector |
| `void polyveck_pointwise_poly_montgomery(polyveck*, const poly*, const polyveck*)` | Pointwise multiply |
| `int polyveck_chknorm(const polyveck*, int32_t)` | Check vector norm |
| `void polyveck_power2round(polyveck*, polyveck*, const polyveck*)` | Power of 2 rounding |
| `void polyveck_decompose(polyveck*, polyveck*, const polyveck*)` | Decompose vector |
| `unsigned int polyveck_make_hint(polyveck*, const polyveck*, const polyveck*)` | Make hint vector |
| `void polyveck_use_hint(polyveck*, const polyveck*, const polyveck*)` | Apply hint vector |
| `void polyveck_pack_w1(uint8_t*, const polyveck*)` | Pack w1 vector |

### 7.6 Matrix Operations (`polyvec.h`)

| Function | Description |
|----------|-------------|
| `void polyvec_matrix_expand(polyvecl mat[K], const uint8_t*)` | Expand matrix from seed |
| `void polyvec_matrix_pointwise_montgomery(polyveck*, const polyvecl mat[K], const polyvecl*)` | Matrix-vector multiply |

### 7.7 NTT (`ntt.h`)

| Function | Description |
|----------|-------------|
| `void ntt(int32_t a[N])` | Number Theoretic Transform |
| `void invntt_tomont(int32_t a[N])` | Inverse NTT to Montgomery |

### 7.8 Reduction (`reduce.h`)

| Function | Description |
|----------|-------------|
| `int32_t montgomery_reduce(int64_t a)` | Montgomery reduction |
| `int32_t reduce32(int32_t a)` | Reduce modulo q |
| `int32_t caddq(int32_t a)` | Conditional add q |
| `int32_t freeze(int32_t a)` | Freeze to positive representative |

### 7.9 Rounding (`rounding.h`)

| Function | Description |
|----------|-------------|
| `int32_t power2round(int32_t*, int32_t)` | Power of 2 rounding |
| `int32_t decompose(int32_t*, int32_t)` | Decompose for hint |
| `unsigned int make_hint(int32_t, int32_t)` | Make hint bit |
| `int32_t use_hint(int32_t, unsigned int)` | Apply hint bit |

### 7.10 Packing (`packing.h`)

| Function | Description |
|----------|-------------|
| `void pack_pk(uint8_t*, const uint8_t*, const polyveck*)` | Pack public key |
| `void pack_sk(uint8_t*, const uint8_t*, const uint8_t*, const uint8_t*, const polyveck*, const polyvecl*, const polyveck*)` | Pack secret key |
| `void pack_sig(uint8_t*, const uint8_t*, const polyvecl*, const polyveck*)` | Pack signature |
| `void unpack_pk(uint8_t*, polyveck*, const uint8_t*)` | Unpack public key |
| `void unpack_sk(uint8_t*, uint8_t*, uint8_t*, polyveck*, polyvecl*, polyveck*, const uint8_t*)` | Unpack secret key |
| `int unpack_sig(uint8_t*, polyvecl*, polyveck*, const uint8_t*)` | Unpack signature |

---

## 8. BIP39/BIP32 Key Derivation

**Directory:** `crypto/key/bip39/`, `crypto/key/bip32/`

BIP39 mnemonic generation and BIP32 hierarchical deterministic key derivation.

### 8.1 BIP39 Mnemonic (`bip39.h`)

| Function | Description |
|----------|-------------|
| `int bip39_mnemonic_from_entropy(...)` | Generate mnemonic from entropy bytes |
| `int bip39_generate_mnemonic(int word_count, char*, size_t)` | Generate random mnemonic (12-24 words) |
| `bool bip39_validate_mnemonic(const char *mnemonic)` | Validate mnemonic checksum and words |
| `int bip39_mnemonic_to_seed(const char*, const char*, uint8_t[64])` | Derive 512-bit seed from mnemonic |
| `int bip39_word_index(const char *word)` | Get word index in wordlist (0-2047) |
| `int bip39_pbkdf2_hmac_sha512(...)` | PBKDF2-HMAC-SHA512 for seed derivation |

### 8.2 QGP Seed Derivation (`bip39.h`)

| Function | Description |
|----------|-------------|
| `int qgp_derive_seeds_from_mnemonic(...)` | Derive signing, encryption, wallet seeds |
| `int qgp_derive_seeds_with_master(...)` | Derive seeds + 64-byte master seed |
| `int qgp_derive_shielded_enc_seed(const char *mnemonic, const char *passphrase, uint8_t shielded_enc_seed[32])` | Derive the dual-mode shielded-pool viewing seed (`qgp-shielded-enc-v1`) |
| `int qgp_derive_mlkem1024_coins(const uint8_t master_seed[64], uint8_t coins[64])` | **NEW (KEM Faz 1, 2026-09-23).** `coins = SHAKE256(master_seed \|\| "nodus-mlkem-1024", 64)` — same block shape as the signing-seed/encryption-seed derivations above, but takes an already-derived master_seed directly (every call site already has one) rather than re-deriving from a mnemonic. Feeds `qgp_mlkem1024_keypair_derand()` (`crypto/enc/qgp_mlkem.h`) directly. |
| `void qgp_display_mnemonic(const char *mnemonic)` | Display mnemonic with word numbers |

### 8.3 BIP32 HD Derivation (`bip32.h`)

| Function | Description |
|----------|-------------|
| `int bip32_master_key_from_seed(const uint8_t*, size_t, bip32_extended_key_t*)` | Derive master key from BIP39 seed |
| `int bip32_derive_hardened(const bip32_extended_key_t*, uint32_t, bip32_extended_key_t*)` | Derive hardened child key |
| `int bip32_derive_normal(const bip32_extended_key_t*, uint32_t, bip32_extended_key_t*)` | Derive normal child key |
| `int bip32_derive_path(const uint8_t*, size_t, const char*, bip32_extended_key_t*)` | Derive key from path string |
| `int bip32_derive_ethereum(const uint8_t*, size_t, bip32_extended_key_t*)` | Derive Ethereum key (m/44'/60'/0'/0/0) |
| `int bip32_get_public_key(const bip32_extended_key_t*, uint8_t[65])` | Get uncompressed secp256k1 public key |
| `void bip32_clear_key(bip32_extended_key_t*)` | Securely clear key from memory |
