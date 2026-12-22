# DNA Connect - Comprehensive Architecture Documentation

> **2026-12-22:** the parts of this document that describe the DHT (values with `put`, `get`, `get_all`, `listen`) describe the retired messenger on the old DHT. That DHT was replaced by a Kademlia DHT with signed records and different client messages (`dput`, `dget`); the present text is [../../nodus/docs/DHT.md](../../nodus/docs/DHT.md). The body below is not updated.

**Versions reported at 2026-08-27 sync:** library 0.11.18 | Nodus v0.19.19 | Flutter v1.0.0-rc241 | **Phase at sync:** 7 (Flutter UI)

> **Current scope (2026-11-13):** DNA Connect is EOL. This reference mixes
> dated architecture snapshots with later updates; it is not a fully synchronized
> description of the current tree or a fresh deployment observation. Use
> [the component instructions](../CLAUDE.md), [function reference](functions/README.md)
> and [current Nodus reference](../../nodus/README.md) for their respective scope.
> The frozen Messenger caller does not supply the mandatory trust configuration
> for current 4001 sessions and fails client initialization, as explicitly intended
> by the approved session migration; see [DHT functions](functions/dht.md).
> The historical deployment commands and cluster tables below do not establish
> current availability or authorize a deployment.

> ⚠ **STALE-ZONE WARNING (2026-08-27 doc-vs-code audit).** The security-relevant
> errors in this document were fixed (SQLCipher rows, dead `dht_context` API,
> seed list), but the following zones are still the April-2026 snapshot and are
> KNOWN to disagree with the tree — verify against source before relying on them:
> §2 directory tree (`crypto/` now lives in `shared/crypto/`; `transport/` is flat;
> `messenger/gsk*.c` is now `gek.c`), §4 crypto "Location:" lines (same move),
> §8.1/§12.2 per-fingerprint `<fp>/keys/<fp>.dsa` layout (real layout is flat
> `keys/identity.dsa`), §9.1 wallet `.json` file table (removed v1.7.0), §9.9
> roster paragraph (stake-delegation-v1 MERGED long ago; committee is chain-derived,
> the pre-HF-6 stake figure is historical; the generation-4-or-later minimum is governed by parameter 19), §10.4 function counts, §12.1 "Try P2P
> Send" flow (removed v0.4.62). A full rewrite is queued as its own doc season.

This document retains architecture descriptions and historical source-analysis notes for DNA Connect. The warning above identifies known stale sections; remaining details require verification before use.

---

## Table of Contents

1. [Executive Summary](#1-executive-summary)
2. [Directory Structure](#2-directory-structure)
3. [Build System](#3-build-system)
4. [Cryptographic Layer](#4-cryptographic-layer)
5. [DHT Layer](#5-dht-layer)
6. [P2P Transport Layer](#6-p2p-transport-layer)
7. [Messaging Core](#7-messaging-core)
8. [Database Layer](#8-database-layer)
9. [Blockchain Integration](#9-blockchain-integration)
10. [Public API](#10-public-api)
11. [GUI Application](#11-gui-application)
12. [Data Flow Diagrams](#12-data-flow-diagrams)
13. [Security Architecture](#13-security-architecture)
14. [Deployment](#14-deployment)

---

## 1. Executive Summary

### Overview

DNA Connect is a post-quantum end-to-end encrypted messenger with integrated cryptocurrency wallet functionality. Its lattice-based parameter sets target NIST security category 5; that is a security-strength target, not a certification.

### Technology Stack

| Layer | Technology |
|-------|------------|
| **Key Encapsulation** | ML-KEM-1024 (FIPS 203); Kyber1024 round-3 as the legacy fallback |
| **Digital Signatures** | Dilithium5 (ML-DSA-87) |
| **Symmetric Encryption** | AES-256-GCM |
| **Hash Function** | SHA3-512, Keccak-256 (ETH) |
| **DHT Network** | Nodus (post-quantum Kademlia DHT) |
| **NAT Traversal** | DHT-only (ICE/STUN removed v0.4.61) |
| **Local Storage** | SQLCipher (SQLite3 with AES-256-CBC encryption) |
| **GUI Framework** | Flutter (Dart FFI to C library) |
| **Blockchain** | Cellframe (CPUNK), Ethereum (ETH), TRON (TRX), Solana (SOL), BSC (BNB) |
| **HD Derivation** | BIP-32/BIP-44 (secp256k1), SLIP-10 (Ed25519) |

### Security Model

```
┌─────────────────────────────────────────────────────────────────┐
│                     NIST Category 5 Security                     │
│                    (256-bit quantum security)                    │
├─────────────────────────────────────────────────────────────────┤
│  Kyber1024 (KEM)          │  Dilithium5 (DSA)                   │
│  - Session key exchange   │  - Message signing                  │
│  - 1568B public key       │  - Identity authentication          │
│  - 3168B private key      │  - 2592B public key                 │
│  - 1568B ciphertext       │  - 4896B private key                │
│  - 32B shared secret      │  - 4627B signature                  │
├─────────────────────────────────────────────────────────────────┤
│  AES-256-GCM              │  SHA3-512                           │
│  - Message encryption     │  - Fingerprint computation          │
│  - Authenticated          │  - DHT key derivation               │
│  - 256-bit key            │  - 512-bit output                   │
└─────────────────────────────────────────────────────────────────┘
```

### Key Features

- **E2E Encryption**: Per-message Kyber1024 encapsulation + AES-256-GCM
- **GEK Groups**: Group Symmetric Key for 200x faster group encryption
- **DHT-based**: Decentralized key storage, offline queuing, Nodus-native presence
- **P2P Messaging**: Direct TCP with DHT fallback
- **Fingerprint Identity**: SHA3-512(Dilithium_pubkey) = 128 hex chars
- **BIP39 Recovery**: Deterministic key generation from mnemonic
- **Offline Queue**: 7-day TTL for messages to offline recipients
- **DNA Wallet**: Multi-chain blockchain integration

---

## 2. Directory Structure

### Top-Level Layout

```
/opt/dna/messenger/
│
├── include/dna/              # Public API headers
│   └── dna_engine.h          # Unified async engine API (v1.0.0)
│
├── src/api/                  # Internal API implementation
│   └── dna_engine.c          # Engine implementation
│
├── crypto/                   # Post-quantum cryptography
│   ├── kem/                  # ML-KEM-1024 (round-3 legacy: enc/kyber_r3_legacy.c)
│   ├── dsa/                  # Dilithium5 (ML-DSA-87)
│   ├── cellframe_dilithium/  # Cellframe-compatible DSA
│   ├── bip39/                # BIP39 mnemonic/seed derivation
│   ├── bip32/                # BIP-32 HD key derivation (for ETH/BTC)
│   └── utils/                # AES, SHA3, Keccak-256, random, keys
│
├── dht/                      # Distributed Hash Table
│   ├── core/                 # DHT context, keyserver, bootstrap
│   ├── client/               # Identity, profile, wall, contacts
│   ├── keyserver/            # Public key storage
│   └── shared/               # Groups, offline queue, GEK storage
│
├── transport/                      # Peer-to-peer transport
│   └── transport/            # TCP connections, offline messaging
│
├── messenger/                # Messaging core
│   ├── identity.c            # Identity management
│   ├── keys.c                # Key operations
│   ├── messages.c            # Message handling
│   ├── contacts.c            # Contact management
│   ├── gsk.c                 # Group Symmetric Key
│   └── gsk_packet.c          # GEK packet builder
│
├── codec/                    # NC-1: pure codec units (no network I/O, no DB),
│   │                         #   moved verbatim out of the I/O files so the
│   │                         #   native lib and the web thin core compile the
│   │                         #   same source (Web Connect design rev 5 §1.3)
│   ├── seal_multi_codec.c/h      # 2-recipient Seal encoder (from messenger/messages.c) — in libdna
│   ├── gek_wrap_codec.c          # KEM-wrap of a 32-byte secret (from messenger/gek.c) — in libdna
│   ├── offline_queue_codec.c     # offline-message blob + ACK key (from dht/shared/dht_offline_queue.c) — in dht_lib
│   ├── dm_outbox_codec.c         # DM outbox day-bucket key (from dht/shared/dht_dm_outbox.c) — in dht_lib
│   ├── salt_agreement_codec.c/h  # salt-agreement key + packet parse helpers (from dht/shared/dht_salt_agreement.c) — in dht_lib
│   ├── contactlist_codec.c/h     # contact-list JSON codec (from dht/client/dht_contactlist.c) — in dht_lib
│   └── contact_request_codec.c   # contact-request codec (from dht/shared/dht_contact_request.c) — in dht_lib
│
├── database/                 # SQLite/SQLCipher persistence
│   ├── addressbook_db.c/h    # Address book entries
│   ├── cache_manager.c/h     # Unified cache lifecycle
│   ├── channel_cache.c/h     # Channel data cache
│   ├── channel_subscriptions_db.c/h # Channel subscriptions
│   ├── contacts_db.c/h       # Per-identity contacts
│   ├── db_encryption.c/h     # SQLCipher key derivation + encrypted open
│   ├── following_db.c/h      # Follow list persistence
│   ├── group_invitations.c/h # Invitation tracking
│   ├── keyserver_cache.c/h   # Key cache (7-day TTL)
│   ├── presence_cache.c/h    # Online status cache
│   ├── profile_cache.c/h     # Profile cache (7-day TTL)
│   ├── profile_manager.c/h   # Smart profile fetching
│   ├── wall_cache.c/h        # Wall post cache
│   └── wallet_cache.c/h      # Wallet balance/transaction cache
│
├── blockchain/               # Multi-chain wallet integration
│   ├── blockchain_wallet.c/h # Generic multi-chain interface
│   ├── cellframe/            # Cellframe (CF20) wallet
│   │   ├── cellframe_wallet.c/h        # Wallet read/write
│   │   ├── cellframe_wallet_create.c   # Creation from seed
│   │   ├── cellframe_rpc.c/h           # Node RPC client
│   │   └── cellframe_addr.c/h          # Address utilities
│   ├── ethereum/             # Ethereum wallet (ERC-20)
│   │   ├── eth_wallet.h                # ETH wallet interface
│   │   ├── eth_wallet_create.c         # BIP-44 derivation
│   │   └── eth_rpc.c                   # JSON-RPC client
│   ├── tron/                 # TRON wallet (TRC-20)
│   │   ├── trx_wallet.h                # TRX wallet interface
│   │   ├── trx_wallet_create.c         # BIP-44 derivation
│   │   ├── trx_base58.c                # Base58Check encoding
│   │   └── trx_rpc.c                   # TronGrid API client
│   ├── solana/               # Solana wallet
│   │   ├── sol_wallet.h                # SOL wallet interface
│   │   ├── sol_wallet.c                # SLIP-10 Ed25519 derivation
│   │   └── sol_rpc.c                   # Solana JSON-RPC client
│   └── bsc/                  # BNB Smart Chain wallet (EVM-compatible)
│       ├── bsc_wallet.h                # BSC wallet interface
│       ├── bsc_chain.c                 # blockchain_ops_t implementation
│       ├── bsc_tx.c                    # Transaction building/signing
│       ├── bsc_rpc.c/h                 # BSC JSON-RPC client
│       └── bsc_bep20.c                 # BEP-20 token support
│
├── cli/                      # CLI testing tool
│   ├── main.c                # Entry point + REPL loop
│   ├── cli_commands.c/h      # Command implementations
│   └── CMakeLists.txt        # Build configuration
│
├── vendor/                   # Third-party libraries
│   ├── nlohmann/             # JSON header library
│   └── secp256k1/            # Bitcoin's EC library (for ETH/BTC)
│
├── tests/                    # Unit tests
├── win32/                    # Windows compatibility
│
├── messenger.c/h             # Messenger facade
├── messenger_transport.c/h   # DHT transport integration
├── message_backup.c/h        # SQLite message storage
├── dna_api.c/h               # Core DNA API
├── dna_config.c/h            # Configuration
│
├── CMakeLists.txt            # Build configuration
└── build-cross-compile.sh    # Windows cross-compile
```

### Module Organization Philosophy

1. **Layered Architecture**: Public API → Engine → Core Modules → Crypto/Network
2. **Per-Identity Databases**: Each identity has isolated storage
3. **Modular Messenger**: Components in `messenger/` with facade pattern
4. **Vendor Isolation**: Third-party code in `vendor/` subdirectories
5. **Platform Abstraction**: `win32/` for Windows, `crypto/utils/qgp_platform_*.c`

---

## 3. Build System

### CMake Module Structure

The build system is modularized into platform-specific files:

```
cmake/
├── Version.cmake         # Version extraction from git
├── PlatformDetect.cmake  # Platform detection and routing
├── LinuxBuild.cmake      # Linux/Unix configuration
├── WindowsBuild.cmake    # Windows/MinGW/MSVC configuration
├── AndroidBuild.cmake    # Android NDK configuration
├── Dependencies.cmake    # External dependency management
├── Secp256k1.cmake       # secp256k1 vendor build
└── ~~Libjuice.cmake~~    # Removed v0.4.61
```

**Module Responsibilities:**

| Module | Purpose |
|--------|---------|
| `Version.cmake` | Extracts version from git, sets DNA_VERSION, BUILD_TS, BUILD_HASH |
| `PlatformDetect.cmake` | Detects platform and includes appropriate platform file |
| `LinuxBuild.cmake` | Sets PLATFORM_SOURCES, PLATFORM_LIBS for Linux |
| `WindowsBuild.cmake` | Configures MSVC/MinGW, static linking, WINDOWS_SYSTEM_LIBS |
| `AndroidBuild.cmake` | NDK config, pre-built deps, ANDROID_GNUTLS_LIBS |
| `Dependencies.cmake` | find_package for OpenSSL, CURL, json-c, SQLite3 |
| ~~`Libjuice.cmake`~~ | Removed v0.4.61 |

### CMake Targets

```cmake
# Main library
dna (STATIC/SHARED)       # Core DNA Connect library (SHARED for Flutter)

# Support libraries
cellframe_minimal (STATIC) # Blockchain transaction building
kem (STATIC)              # Kyber1024 implementation
dsa (STATIC)              # Dilithium5 implementation
dht_lib (STATIC)          # DHT integration
transport_lib (STATIC)    # P2P layer
# OpenDHT removed — Nodus is the only DHT layer
```

### Build Options

```cmake
-DBUILD_SHARED_LIB=OFF    # Build dna as shared library for Flutter (default: OFF)
-DBUILD_DNA_SEND=OFF      # CLI send tool (default: OFF)
-DCMAKE_BUILD_TYPE=Release # Release/Debug
```

### Dependencies

| Library | Purpose | Link Type |
|---------|---------|-----------|
| OpenSSL | AES-256, SHA256, random | System |
| CURL | Blockchain RPC | System |
| SQLite3 | Local storage | System |
| json-c | JSON parsing | System |
| ~~libjuice~~ | ~~ICE/STUN NAT traversal~~ | Removed v0.4.61 |
| ~~OpenDHT-PQ~~ | ~~DHT with Dilithium5~~ | Removed (replaced by Nodus) |

### Platform-Specific Notes

**Linux:**
- Uses system libraries via pkg-config
- Links pthread and m

**Windows (MinGW cross-compilation):**
- Static linking: `-static -static-libgcc -static-libstdc++`
- Requires GnuTLS dependencies (nettle, hogweed, gmp, etc.)
- Uses `build-cross-compile.sh windows-x64`

**Android:**
- Uses pre-built static libraries from `~/android-deps/`
- Must use `ANDROID_STL=c++_static` (NOT shared)
- Do NOT explicitly link `stdc++` - causes libc++_shared.so dependency
- Minimum API level: 24 (for getrandom())

### Cross-Compilation

**Windows:**
```bash
./build-cross-compile.sh windows-x64
```

**Android:**
```bash
cmake -DCMAKE_TOOLCHAIN_FILE=$ANDROID_NDK/build/cmake/android.toolchain.cmake \
      -DANDROID_ABI=arm64-v8a \
      -DANDROID_PLATFORM=android-24 \
      -DANDROID_STL=c++_static \
      -DBUILD_SHARED_LIB=ON \
      ..
```

---

## 4. Cryptographic Layer

### 4.1 ML-KEM-1024 (FIPS 203)

**Location:** `shared/crypto/enc/kem/` (pq-crystals `standard` reference, wrapped by `qgp_mlkem.h`). The pre-FIPS-203 Kyber1024 round-3 path is kept as the legacy fallback in `shared/crypto/enc/kyber_r3_legacy.c` (wrapped by `qgp_kyber.h`); both share the sizes below and are NOT interoperable.

**Parameters** (from `params.h`):
```c
KYBER_K = 4                    // Security parameter
KYBER_N = 256                  // Polynomial degree
KYBER_Q = 3329                 // Modulus

KYBER_PUBLICKEYBYTES  = 1568   // Public key size
KYBER_SECRETKEYBYTES  = 3168   // Private key size
KYBER_CIPHERTEXTBYTES = 1568   // Ciphertext size
KYBER_SSBYTES         = 32     // Shared secret size
```

**API** (`kem.h`):
```c
int crypto_kem_keypair(uint8_t *pk, uint8_t *sk);
int crypto_kem_enc(uint8_t *ct, uint8_t *ss, const uint8_t *pk);
int crypto_kem_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);
```

**Usage**: Per-message session key encapsulation. Each message generates a fresh shared secret.

### 4.2 Dilithium5 (ML-DSA-87)

**Location:** `crypto/dsa/`

**Parameters** (from `params.h`):
```c
DILITHIUM_MODE = 5             // Category 5 security
K = 8, L = 7                   // Matrix dimensions
ETA = 2                        // Noise parameter
GAMMA1 = (1 << 19)             // Challenge bound
GAMMA2 = (Q-1)/32              // Hint bound

CRYPTO_PUBLICKEYBYTES = 2592   // Public key size
CRYPTO_SECRETKEYBYTES = 4896   // Private key size
CRYPTO_BYTES          = 4627   // Signature size
```

**API** (`sign.h`):
```c
int crypto_sign_keypair(uint8_t *pk, uint8_t *sk);
int crypto_sign_signature(uint8_t *sig, size_t *siglen,
                          const uint8_t *m, size_t mlen,
                          const uint8_t *ctx, size_t ctxlen,
                          const uint8_t *sk);
int crypto_sign_verify(const uint8_t *sig, size_t siglen,
                       const uint8_t *m, size_t mlen,
                       const uint8_t *ctx, size_t ctxlen,
                       const uint8_t *pk);
```

Return values: `crypto_sign_keypair` returns 0, or -1 when randomness is unavailable
(`pk` / `sk` cleared); `crypto_sign_signature` returns 0, or -1 when the context is
longer than 255 bytes or (hedged signing, `DILITHIUM_RANDOMIZED_SIGNING` in
`dsa/config.h`) randomness is unavailable — `*siglen` is 0 on failure and an RNG failure
clears the signature buffer. Before commit `908f76102` an RNG failure was ignored and
both reported success. Secret temporaries are cleared with `dilithium_secure_clear`
(`dsa/secure_clear.h`); that does not cover register spills.

**Usage**: Message signing, identity authentication, DHT value signing.

### 4.3 AES-256-GCM

**Location:** `crypto/utils/qgp_aes.c`

**Key Size:** 256 bits (32 bytes)
**Nonce Size:** 96 bits (12 bytes)
**Tag Size:** 128 bits (16 bytes)

**Usage**: Symmetric encryption of message payloads after Kyber key exchange.

### 4.4 SHA3-512

**Location:** `crypto/utils/qgp_sha3.c`

**Output Size:** 512 bits (64 bytes) = 128 hex characters

**Usage**:
- Fingerprint computation: `SHA3-512(Dilithium_pubkey)`
- DHT key derivation: `SHA3-512(fingerprint + ":profile")`

### 4.5 BIP39 Seed Derivation

**Location:** `crypto/bip39/`

**Files:**
- `bip39.c` - Mnemonic generation/validation
- `bip39_pbkdf2.c` - Seed derivation
- `seed_derivation.c` - Mnemonic to keypair

**Process:**
```
24-word mnemonic + optional passphrase
           ↓
    PBKDF2-SHA512 (2048 rounds)
           ↓
      512-bit seed
           ↓
   Split into two 256-bit seeds
           ↓
   ┌───────┴───────┐
   ↓               ↓
Signing Seed   Encryption Seed
   ↓               ↓
Dilithium5    Kyber1024
```

### 4.6 Platform Utilities

**Location:** `crypto/utils/`

#### Cross-Platform Abstraction (`qgp_platform.h`)
- `qgp_platform_linux.c` - Linux/Unix implementation
- `qgp_platform_windows.c` - Windows implementation
- `qgp_platform_android.c` - Android implementation

Provides: secure random, directory ops, path handling, app data dirs, network state.

#### Cross-Platform Logging (`qgp_log.h`)

Unified logging that redirects to Android logcat on mobile:

```c
#include "crypto/utils/qgp_log.h"
QGP_LOG_DEBUG("TAG", "Debug info");
QGP_LOG_INFO("TAG", "Message: %d", value);
QGP_LOG_WARN("TAG", "Warning");
QGP_LOG_ERROR("TAG", "Error: %s", msg);
```

**Log Levels:** DEBUG < INFO < WARN < ERROR < NONE

**Default:** WARN (shows WARN and ERROR only)

**Config File Settings** (`<data_dir>/config`):
```
# Log level: DEBUG, INFO, WARN, ERROR, NONE
log_level=WARN

# Tags to show (comma-separated, empty = all)
log_tags=
```

To see only specific modules:
```
log_level=DEBUG
log_tags=DHT,P2P,MESSENGER
```

**Active Log Tags:**
| Tag | Module | Description |
|-----|--------|-------------|
| `DHT` | dht_singleton.c | DHT init, bootstrap, connectivity |
| `DHT_PROFILE` | dht_profile.c | Profile DHT operations |
| `DHT_CHUNK` | dht_chunked.c | Chunked storage layer |
| `DHT_OFFLINE` | dht_offline_queue.c, codec/offline_queue_codec.c | Offline message queue (blob codec + ACK key in the codec unit) |
| `KEYSERVER` | keyserver_*.c | Identity/name lookups |
| `DNA_ENGINE` | dna_engine.c | Main API layer |
| `DNA-JNI` | dna_jni.c | Android JNI bridge |
| `MESSENGER` | messenger.c | Messenger core |
| `MSG_INIT` | messenger/init.c | Messenger init |
| `MSG_IDENTITY` | messenger/identity.c | Identity management |
| `MSG_STATUS` | messenger/status.c | Message status/receipts |
| `MSG_KEYS` | messenger/keys.c | Key operations |
| `MSG_MESSAGES` | messenger/messages.c | Send/receive messages |
| `KEYGEN` | messenger/keygen.c | Key generation |

**Filtering in logcat (Android):**
```bash
adb logcat -s DHT:* KEYSERVER:* DNA_ENGINE:* DNA-JNI:*
```

**Programmatic Control:**
```c
#include "crypto/utils/qgp_log.h"

// Set log level
qgp_log_set_level(QGP_LOG_LEVEL_DEBUG);

// Filter by tags (whitelist mode)
qgp_log_set_filter_mode(QGP_LOG_FILTER_WHITELIST);
qgp_log_enable_tag("DHT");
qgp_log_enable_tag("P2P");
```

### Key Storage

**Location:** `<data_dir>/` (see [Data Directory](#data-directory) section)

> **v0.3.0 Breaking Change:** Storage structure flattened to single-user model.
> Old per-fingerprint directories (`<fingerprint>/keys/`) are no longer used.

| File | Contents | Encryption |
|------|----------|------------|
| `keys/identity.dsa` | Dilithium5 private key (4896 bytes) | Password-based (optional) + TEE wrap (Android) |
| `keys/identity.kem` | Kyber1024 private key (3168 bytes) | Password-based (optional) + TEE wrap (Android) |
| `mnemonic.enc` | BIP39 mnemonic phrase | KEM + Password (optional) |
| `db/messages.db` | Message history | **SQLCipher-encrypted** (v0.9.161+, `dna_db_open_encrypted`) |
| `db/contacts.db` | Contact list | **SQLCipher-encrypted** (v0.9.161+) |
| `wallets/wallet.dwallet` | Cellframe wallet | Password-based |

#### Key Encryption (v1.7.0+)

Private keys can be encrypted at rest using password-based encryption:

**Encryption Scheme:**
- Key Derivation: PBKDF2-SHA256 with 210,000 iterations (OWASP 2023)
- Encryption: AES-256-GCM (authenticated encryption)
- File Format: `DNAK` magic header (4 bytes) + salt (32 bytes) + IV (12 bytes) + ciphertext + auth tag (16 bytes)

**Password Protection:**
- Optional but strongly recommended
- Set during identity creation via `dna_engine_create_identity_sync()`
- Changed via `dna_engine_change_password_sync()`
- Required for: loading identity, sending transactions, viewing seed phrase
- NOT required after login for: messaging, viewing balances

**Wallet Security (v1.7.0+):**
- No plaintext wallet files stored (`.eth.json`, `.sol.json`, `.trx.json` removed)
- Wallet addresses derived on-demand from mnemonic for balance display
- Wallet private keys derived on-demand during transactions, then immediately cleared

#### TEE Key Wrapping (Android)

On Android, identity keys (`identity.dsa`, `identity.kem`) are additionally wrapped with a TEE-backed AES-256-GCM key stored in the Android Keystore (hardware-backed when available). This is the outermost encryption layer — applied after optional password encryption.

**File format (DNAT):** `DNAT` magic (4 bytes) + version (1) + key version (1) + IV (12 bytes) + ciphertext + GCM tag (16 bytes)

**Layering order:**
- Save: `[raw key] → [password encrypt (optional)] → [TEE wrap] → disk`
- Load: `disk → [TEE unwrap] → [password decrypt (optional)] → [raw key]`

**Behavior:**
- Migration is automatic on first identity load after upgrade; a `.bak` backup is created before rewriting the file
- Migration is skipped if no `mnemonic.enc` backup exists (safety check)
- If the TEE key is invalidated (OS update, factory reset, uninstall), the library returns `DNA_ENGINE_ERROR_TEE_FAILED` (-119) — user must restore from BIP39 mnemonic
- Desktop platforms (Linux/Windows/macOS) use a noop passthrough — no TEE wrapping is applied

See `shared/crypto/utils/platform_keystore.h` and `shared/crypto/utils/platform_keystore_android.c` (JNI → `DnaKeyStore.kt`).

#### Data Directory

The data directory location is platform-specific:

| Platform | Location |
|----------|----------|
| Linux | `~/.dna/` |
| Windows | `%USERPROFILE%\.dna\` |
| Android | App-specific data directory (set by Flutter) |
| iOS | App-specific documents directory (set by Flutter) |

Mobile apps must call `qgp_platform_set_app_dirs(data_dir, cache_dir)` at startup to configure the data directory before any other DNA Engine calls.

---

## 5. DHT Layer

> **Storage model reference:** See **[DHT_STORAGE_MODEL.md](DHT_STORAGE_MODEL.md)** for detailed documentation of how each data type (DM, Groups, Wall, Channels) is stored on the DHT — including key formats, bucket strategies, serialization, and sync patterns.

### 5.1 DHT Operations (nodus_ops)

**The old `dht_context_t` API documented here previously is REMOVED** — `dht_context_new`,
`dht_put*`, `dht_get*` no longer exist. All DHT operations go through the Nodus
singleton wrappers in `dht/shared/nodus_ops.{c,h}`:

```c
int  nodus_ops_put(const uint8_t *key, size_t key_len,
                   const uint8_t *data, size_t data_len,
                   uint32_t ttl, uint64_t vid);
int  nodus_ops_put_str(const char *str_key, const uint8_t *data, size_t data_len,
                       uint32_t ttl, uint64_t vid);
int  nodus_ops_put_permanent(const uint8_t *key, size_t key_len,
                             const uint8_t *data, size_t data_len, uint64_t vid);
int  nodus_ops_get(const uint8_t *key, size_t key_len,
                   uint8_t **data_out, size_t *len_out);
int  nodus_ops_get_all(const uint8_t *key, size_t key_len,
                       uint8_t ***values_out, size_t **lens_out, size_t *count_out);
size_t nodus_ops_listen(const uint8_t *key, size_t key_len,
                        nodus_ops_listen_cb_t cb, void *ud,
                        nodus_ops_listen_cleanup_t cleanup);
```

See `DHT_SYSTEM.md` §3.1 for the full surface.

**Value TTLs:**
- **Permanent**: Identity keys, contact lists, name registrations (never expire)
- **7 days**: Offline queue, contact requests (default)
- **30 days**: ACKs, wall/group metadata

### 5.2 DHT Keyserver

**Location:** `dht/core/dht_keyserver.h`

**Key Format:** `SHA3-512(fingerprint + ":profile")` → 128 hex chars

**Public Key Entry:**
```c
typedef struct {
    char identity[256];
    uint8_t dilithium_pubkey[2592];   // Dilithium5 public key
    uint8_t kyber_pubkey[1568];       // Kyber1024 public key
    uint64_t timestamp;               // Unix timestamp
    uint32_t version;                 // Version number
    char fingerprint[129];            // SHA3-512 hex
    uint8_t signature[4627];          // Self-signature
} dht_pubkey_entry_t;
```

**Operations:**
```c
// Publish keys
int dht_keyserver_publish(dht_ctx, fingerprint, display_name,
                          dilithium_pubkey, kyber_pubkey, dilithium_privkey);

// Lookup (supports fingerprint or name)
int dht_keyserver_lookup(dht_ctx, identity_or_fingerprint, entry_out);

// Reverse lookup (fingerprint → name)
int dht_keyserver_reverse_lookup(dht_ctx, fingerprint, identity_out);
void dht_keyserver_reverse_lookup_async(dht_ctx, fingerprint, callback, userdata);
```

### 5.3 DNA Name System

**Location:** `dht/core/dht_keyserver.h`

**Name Rules:**
- Length: 3-36 characters
- Characters: alphanumeric + `.` `_` `-`
- Cost: 0.01 CPUNK (blockchain tx required)
- TTL: 365 days (renewable)

**Operations:**
```c
// Compute fingerprint from public key
void dna_compute_fingerprint(const uint8_t *dilithium_pubkey, char *fingerprint_out);

// Register name (requires blockchain tx proof)
int dna_register_name(dht_ctx, fingerprint, name, tx_hash, network, dilithium_privkey);

// Lookup by name
int dna_lookup_by_name(dht_ctx, name, fingerprint_out);

// Get display name (name or shortened fingerprint)
int dna_get_display_name(dht_ctx, fingerprint, display_name_out);

// Resolve name to wallet address
int dna_resolve_address(dht_ctx, name, network, address_out);

// Update profile data
int dna_update_profile(dht_ctx, fingerprint, profile, dilithium_privkey,
                       dilithium_pubkey, kyber_pubkey);
```

### 5.4 Bootstrap Nodes

**Production Servers:**
```
US-1: 154.38.182.161:4000
EU-1: 164.68.105.227:4000
EU-2: 164.68.116.180:4000
```

### 5.5 Media Storage (v0.9.147+)

**Nodus Tier 2 Commands:**
| Command | Description |
|---------|-------------|
| `m_put` | Upload media (metadata + chunked data in one request) |
| `m_meta` | Get media metadata by content hash |
| `m_chunk` | Get a single chunk by content hash + index |

**Nodus Server Storage (SQLite):**
| Table | Columns | Purpose |
|-------|---------|---------|
| `media_meta` | content_hash, media_type, size, chunk_count, encrypted, ttl, created_at | Media metadata |
| `media_chunks` | content_hash, chunk_index, data, size | Chunk binary data |

**Client SDK Functions (`nodus/src/client/nodus_client.c`):**
| Function | Description |
|----------|-------------|
| `nodus_client_media_put(client, hash, data, len, type, encrypted, ttl)` | Upload media |
| `nodus_client_media_get_meta(client, hash, meta_out)` | Get metadata |
| `nodus_client_media_get_chunk(client, hash, index, data_out, len_out)` | Get chunk |
| `nodus_client_media_exists(client, hash, exists_out)` | Check existence |

**Messenger Wrappers (`dht/shared/nodus_ops.c`):**
| Function | Description |
|----------|-------------|
| `nodus_ops_media_put(hash, data, len, type, encrypted, ttl)` | Upload via singleton |
| `nodus_ops_media_get(hash, data_out, len_out)` | Download (reassembles chunks) |
| `nodus_ops_media_exists(hash, exists_out)` | Check existence via singleton |

---

## 6. P2P Transport Layer

### 6.1 Architecture

**Location:** `transport/`

```
┌─────────────────────────────────────────────────────────────────┐
│                      P2P Transport Layer                        │
├─────────────────────────────────────────────────────────────────┤
│                                                                 │
│  ┌─────────────┐      ┌─────────────┐      ┌─────────────┐     │
│  │  DHT-based  │      │    TCP      │      │   Offline   │     │
│  │  Discovery  │ ──── │ Connections │ ──── │   Queue     │     │
│  │  (UDP 4000) │      │ (TCP 4001)  │      │  (DHT TTL)  │     │
│  └─────────────┘      └─────────────┘      └─────────────┘     │
│                                                                 │
│  ┌─────────────────────────────────────────────────────────┐   │
│  │              DHT-Only Transport (v0.4.61+)               │   │
│  │         ICE/STUN removed for privacy - uses Spillway     │   │
│  └─────────────────────────────────────────────────────────┘   │
│                                                                 │
└─────────────────────────────────────────────────────────────────┘
```

**Port Usage:**
- **UDP 4000**: DHT network
- **TCP 4001**: P2P messaging

### 6.2 Configuration

```c
typedef struct {
    uint16_t dht_port;              // UDP 4000 (default)
    char bootstrap_nodes[5][256];   // DHT bootstrap addresses
    size_t bootstrap_count;
    char identity[256];
    bool enable_offline_queue;      // DHT queue (always true)
    uint32_t offline_ttl_seconds;   // 7 days (default)
} transport_config_t;
```

### 6.3 Peer Information (Timestamp-Only)

```c
typedef struct {
    uint64_t last_seen;             // Unix timestamp
    uint8_t public_key[2592];       // Dilithium5 public key
    bool is_online;                 // Based on timestamp freshness
} peer_info_t;
```

> **Note (v0.9.0+):** Presence is tracked natively by Nodus server. No DHT PUT for presence. Connected clients are tracked server-side and queried via batch TCP call (60s heartbeat). Status transitions fire C events (`DNA_EVENT_CONTACT_ONLINE`/`OFFLINE`) directly to Flutter -- no Dart-side polling (v0.9.10+).
>
> **Current SDK scheduling:** A successful native connection attempts to start
> a read thread; the ready loop requests 100 ms TCP polls and checks keepalive.
> External `nodus_client_poll()` returns without polling while that thread runs.
> The browser build uses no read thread and drives maintenance through
> `nodus_client_tick()`. Neither zero battery cost nor instantaneous delivery is
> established by this scheduling; see [Nodus integration](DNA_NODUS.md).

### 6.4 Core Operations

```c
// Initialize with cryptographic keys
transport_t* transport_init(
    const transport_config_t *config,
    const uint8_t *my_privkey_dilithium,    // 4896 bytes
    const uint8_t *my_pubkey_dilithium,     // 2592 bytes
    const uint8_t *my_kyber_key,            // 3168 bytes
    transport_message_callback_t message_callback,
    void *callback_user_data
);

// Lifecycle
int transport_start(transport_t *ctx);
void transport_stop(transport_t *ctx);
void transport_free(transport_t *ctx);

// Offline messaging (DHT Spillway)
int transport_check_offline_messages(transport_t *ctx, const char *sender_fp,
                                     bool publish_watermarks, bool force_full_sync,
                                     size_t *count);
int transport_queue_offline_message(transport_t *ctx, const char *sender,
                                    const char *recipient, const uint8_t *message,
                                    size_t len, uint64_t seq_num);
```

> **Removed (v0.4.62):** TCP listener, direct P2P messaging, connection management - all messaging now uses DHT.

### 6.5 Message Flow

```
Sender                                                    Recipient
   │                                                          │
   │  1. Encrypt (Kyber1024 + AES-256-GCM)                   │
   │  2. Sign (Dilithium5)                                   │
   │                                                          │
   ├──────────────────── TCP 4001 ────────────────────────────┤
   │                     (if online)                          │
   │                                                          │
   │  ─ OR ─                                                  │
   │                                                          │
   ├──────────────────── DHT Queue ───────────────────────────┤
   │                   (7-day TTL)                            │
   │                                                          │
   │                                                   Poll   │
   │                                              (1-5 min)   │
```

---

## 7. Messaging Core

### 7.1 Messenger Context

**Location:** `messenger.h`

```c
typedef struct {
    char *identity;                      // User identity
    char *fingerprint;                   // SHA3-512 (128 hex)
    message_backup_context_t *backup_ctx; // SQLite messages
    dna_context_t *dna_ctx;              // DNA API context
    transport_t *transport_ctx;          // Transport layer (DHT)
    bool transport_enabled;

    // Public key cache
    pubkey_cache_entry_t cache[100];
    int cache_count;
} messenger_context_t;
```

### 7.2 Message Info

```c
typedef struct {
    int id;
    char *sender;
    char *recipient;
    char *timestamp;
    char *status;           // "sent", "delivered", "read"
    char *delivered_at;
    char *read_at;
    char *plaintext;        // Decrypted text
    int message_type;       // 0=chat, 1=group_invitation
} message_info_t;
```

### 7.3 Key Operations

**Location:** `messenger/keys.c`

```c
// Store keys in DHT keyserver
int messenger_store_pubkey(ctx, fingerprint, display_name,
                           signing_pubkey, signing_pubkey_len,
                           encryption_pubkey, encryption_pubkey_len);

// Load keys (cache → DHT)
int messenger_load_pubkey(ctx, identity,
                          signing_pubkey_out, signing_pubkey_len_out,
                          encryption_pubkey_out, encryption_pubkey_len_out,
                          fingerprint_out);

// Contact list
int messenger_get_contact_list(ctx, identities_out, count_out);

// DHT sync
int messenger_sync_contacts_to_dht(ctx);
int messenger_sync_contacts_from_dht(ctx);
```

### 7.4 Message Operations

**Location:** `messenger/messages.c`

```c
// Send message (multi-recipient support)
int messenger_send_message(ctx, recipients, recipient_count, message,
                           group_id, message_type);

// List messages
int messenger_list_messages(ctx);
int messenger_list_sent_messages(ctx);

// Read/decrypt
int messenger_read_message(ctx, message_id);
int messenger_decrypt_message(ctx, message_id, plaintext_out, plaintext_len_out);

// Conversation
int messenger_show_conversation(ctx, other_identity);
int messenger_get_conversation(ctx, other_identity, messages_out, count_out);

// Status
int messenger_mark_delivered(ctx, message_id);
int messenger_mark_conversation_read(ctx, sender_identity);
```

### 7.5 Group Symmetric Key (GEK)

**Location:** `messenger/gek.h` (the `gsk_*` names below are the OLD API — every
function is now `gek_*`; see `gek.h` for the current surface)

**Purpose:** 200x faster group encryption than per-member Kyber encapsulation.

**Parameters:**
```c
#define GEK_KEY_SIZE 32            // AES-256 (32 bytes)
#define GEK_DEFAULT_EXPIRY (7 * 24 * 3600)  // 7 days
```

**GEK Entry:**
```c
typedef struct {
    char group_uuid[37];       // UUID v4
    uint32_t gsk_version;      // Rotation counter
    uint8_t gsk[32];           // AES-256 key
    uint64_t created_at;
    uint64_t expires_at;
} gsk_entry_t;
```

**Operations:**
```c
int gsk_init(void *backup_ctx);
int gsk_generate(const char *group_uuid, uint32_t version, uint8_t gsk_out[32]);
int gsk_store(const char *group_uuid, uint32_t version, const uint8_t gsk[32]);
int gsk_load(const char *group_uuid, uint32_t version, uint8_t gsk_out[32]);
int gsk_load_active(const char *group_uuid, uint8_t gsk_out[32], uint32_t *version_out);
int gsk_rotate(const char *group_uuid, uint32_t *new_version_out, uint8_t new_gsk_out[32]);
int gsk_get_current_version(const char *group_uuid, uint32_t *version_out);
int gsk_cleanup_expired(void);

// Automatic rotation on membership changes
int gsk_rotate_on_member_add(void *dht_ctx, const char *group_uuid, const char *owner);
int gsk_rotate_on_member_remove(void *dht_ctx, const char *group_uuid, const char *owner);
```

### 7.6 Group Management

```c
typedef struct {
    int id;
    char *name;
    char *description;
    char *creator;
    char *created_at;
    int member_count;
} group_info_t;

int messenger_create_group(ctx, name, description, members, member_count, group_id_out);
int messenger_get_groups(ctx, groups_out, count_out);
int messenger_get_group_info(ctx, group_id, group_out);
int messenger_get_group_members(ctx, group_id, members_out, count_out);
int messenger_add_group_member(ctx, group_id, member);
int messenger_remove_group_member(ctx, group_id, member);
int messenger_leave_group(ctx, group_id);
int messenger_delete_group(ctx, group_id);
int messenger_send_group_message(ctx, group_uuid, message);
int messenger_send_group_invitation(ctx, group_uuid, recipient, group_name, member_count);
int messenger_accept_group_invitation(ctx, group_uuid);
int messenger_reject_group_invitation(ctx, group_uuid);
```

### 7.1 Call Subsystem (PQ VoIP — Faz A)

A post-quantum 1:1 call-control layer lives in `src/api/engine/dna_call_crypto.{c,h}`,
`dna_call_fsm.{c,h}`, `dna_call_orch.{c,h}` (unit-tested headless core), plus the engine module
`dna_engine_calls.{c,h}` that wires it into the live engine. It provides per-call ephemeral-Kyber
key agreement (`K_call`), a canonical Dilithium5-signed signal builder/parser, a pure call state
machine, and a mutex-guarded orchestrator (consent gate, dedup, glare tie-break, ended-call
ring). The engine owns the orchestrator + a per-call keystore; `dna_engine_call_invite/accept/
reject/hangup` are the public API, and inbound call signals are routed from
`messenger_transport.c` (a `type:"call_signal"` branch → `dna_calls_handle_incoming`, which
verifies the inner signature and never stores the body as chat). Call signals ride the Seal
message channel; media (audio) is Faz B. Wire format: `PROTOCOL.md` §9. Function reference:
`docs/functions/calls.md`.

---

## 8. Database Layer

### 8.1 Storage Architecture

**Location:** `<data_dir>/` (platform-specific, see [Data Directory](#data-directory))

```
<data_dir>/
├── config                             # Configuration file
├── keyserver_cache.db                 # Public key cache (7-day TTL)
├── <fingerprint>/                     # Per-identity directory
│   ├── keys/
│   │   ├── <fingerprint>.dsa          # Dilithium5 private key (password-encrypted)
│   │   └── <fingerprint>.kem          # Kyber1024 private key (password-encrypted)
│   ├── wallets/
│   │   └── <fingerprint>.dwallet      # Cellframe wallet
│   ├── db/
│   │   ├── messages.db                # Messages (encrypted at rest)
│   │   └── invitations.db             # Pending group invitations
│   └── dht_identity.enc               # Encrypted DHT identity backup
├── <fingerprint>_contacts.db          # Per-identity contacts
├── <fingerprint>_profiles.db          # Profile cache (7-day TTL)
└── <fingerprint>_groups.db            # Group GEK storage
```

### 8.2 Database Encryption (SQLCipher)

**Added in v0.9.160** — All per-identity databases are encrypted at rest using SQLCipher v4.6.1.

**Encrypted databases (9):** contacts, addressbook, messages, groups, invitations, following, wallet_cache, channel_subscriptions, dht_groups

**Unencrypted databases (5):** keyserver_cache, wall_cache, channel_cache, profiles, bootstrap_cache — these contain only publicly-available DHT data and do not require encryption.

**Key derivation:**
```
SHA3-512(DSA_secret_key || "sqlcipher-db-key") → first 128 hex chars → PRAGMA key
```
The 128-character hex key is derived deterministically from the identity's Dilithium5 secret key. It is held in `engine->db_encryption_key` during runtime and securely zeroed on engine destroy.

**No migration path:** Existing unencrypted databases are detected and deleted on first encrypted open. Data is restored automatically via DHT sync (contacts, groups, following, addressbook, messages).

**Implementation files:**
- `database/db_encryption.h` / `database/db_encryption.c` — Key derivation + encrypted open wrapper
- `database/dna_db_open_encrypted()` — Opens with SQLCipher PRAGMA, detects legacy unencrypted DBs

### 8.3 Message Backup

**Location:** `message_backup.h`

```c
typedef struct {
    int id;
    char sender[256];
    char recipient[256];
    uint8_t *encrypted_message;    // Stored encrypted
    size_t encrypted_len;
    time_t timestamp;
    bool delivered;
    bool read;
    int status;                    // 0=PENDING, 1=SENT, 2=RECEIVED, 3=FAILED
    int group_id;                  // 0 for direct, >0 for group
    int message_type;              // 0=chat, 1=group_invitation
    int invitation_status;         // 0=pending, 1=accepted, 2=declined
} backup_message_t;

message_backup_context_t* message_backup_init(const char *identity);
int message_backup_save(ctx, sender, recipient, encrypted_msg, len,
                        timestamp, is_outgoing, group_id, message_type);
int message_backup_get_conversation(ctx, contact, messages_out, count_out);
int message_backup_get_group_conversation(ctx, group_id, messages_out, count_out);
int message_backup_update_status(ctx, message_id, status);
int message_backup_mark_delivered(ctx, message_id);
int message_backup_mark_read(ctx, message_id);
int message_backup_export_json(ctx, output_path);
```

### 8.3 Contacts Database

**Location:** `database/contacts_db.h`

**Schema:**
```sql
CREATE TABLE contacts (
    identity TEXT PRIMARY KEY,
    added_timestamp INTEGER,
    notes TEXT
);
```

```c
typedef struct {
    char identity[256];
    uint64_t added_timestamp;
    char notes[512];
} contact_entry_t;

int contacts_db_init(const char *owner_identity);
int contacts_db_add(const char *identity, const char *notes);
int contacts_db_remove(const char *identity);
int contacts_db_update_notes(const char *identity, const char *notes);
bool contacts_db_exists(const char *identity);
int contacts_db_list(contact_list_t **list_out);
int contacts_db_count(void);
int contacts_db_clear_all(void);
```

### 8.4 Cache Systems

**Keyserver Cache** (`database/keyserver_cache.h`):
- Caches DHT public key lookups
- 7-day TTL
- Stores Dilithium + Kyber keys + signatures

**Profile Cache** (`database/profile_cache.h`):
- Caches user profiles from DHT
- 7-day TTL
- Stores full `dna_unified_identity_t` as JSON

**Presence Cache** (`database/presence_cache.h`):
- O(1) online status lookup
- In-memory hash map, fires `DNA_EVENT_CONTACT_ONLINE`/`OFFLINE` on transitions
- Populated by C heartbeat batch TCP query every 60s (v0.9.11+), push updates via read thread (v0.5.6+)
- When server has no data for a contact, existing cached timestamp is preserved

---

## 9. Blockchain Integration

### 9.1 Multi-Chain Wallet Architecture

**Location:** `blockchain/blockchain_wallet.h`

DNA Connect supports 5 external blockchains through a modular wallet architecture. Note: the **DNAC native chain** is separate — it's the project's own post-quantum UTXO chain and is not represented in `blockchain_type_t`. See § 9.9 (DNAC Witness Consensus) for DNAC. User-visible wallet surface = 5 external chains + DNAC native = 6 asset families.

```c
typedef enum {
    BLOCKCHAIN_CELLFRAME = 0,   /* Cellframe (CF20, Dilithium signatures) */
    BLOCKCHAIN_ETHEREUM  = 1,   /* Ethereum mainnet (secp256k1) */
    BLOCKCHAIN_TRON      = 2,   /* TRON mainnet (TRC-20, secp256k1) */
    BLOCKCHAIN_SOLANA    = 3,   /* Solana (Ed25519) */
    BLOCKCHAIN_BSC       = 4,   /* BNB Smart Chain (EVM-compatible, secp256k1) */
    BLOCKCHAIN_COUNT            /* Number of supported blockchains */
} blockchain_type_t;
```

**Key Derivation:**
- **Cellframe**: `SHAKE256(master_seed || "cellframe-wallet-v1")` → Dilithium keypair
- **Ethereum**: BIP-44 path `m/44'/60'/0'/0/0` → secp256k1 keypair
- **TRON**: BIP-44 path `m/44'/195'/0'/0/0` → secp256k1 keypair
- **Solana**: SLIP-10 Ed25519 path `m/44'/501'/0'/0'`
- **BSC**: BIP-44 path `m/44'/60'/0'/0/0` → secp256k1 keypair (same as Ethereum, EVM-compatible)

**Wallet Storage:** `<data_dir>/<fingerprint>/wallets/`
- Cellframe: `<fingerprint>.dwallet`
- Ethereum: `<fingerprint>.eth.json`
- TRON: `<fingerprint>.trx.json`
- Solana: `<fingerprint>.sol.json`
- BSC: `<fingerprint>.bsc.json`

**Encrypted Seed Storage:** `<data_dir>/<fingerprint>/`
- `master_seed.enc` - 64-byte BIP39 master seed (1660 bytes)
- `mnemonic.enc` - 24-word BIP39 mnemonic phrase (1852 bytes)
- Created during identity generation (after wallet creation)
- Encryption: Kyber1024 KEM encapsulation + AES-256-GCM
- Format: KEM_ciphertext (1568B) || nonce (12B) || tag (16B) || encrypted_data
- Purpose: Auto-create wallets for new blockchains + seed phrase export in settings
- Decryption: Only possible with identity's Kyber private key (.kem file)
- API: `dna_engine_get_mnemonic()` retrieves decrypted mnemonic for display

### 9.2 Cellframe Wallet

**Location:** `blockchain/cellframe/`

**Files:**
- `cellframe_wallet.c` - Wallet file read/write
- `cellframe_wallet_create.c` - Wallet creation from 64-byte BIP39 seed
- `cellframe_rpc.c` - Cellframe node RPC client
- `cellframe_addr.c` - Address utilities

**Key Derivation:**
- 64-byte BIP39 master seed passed directly to Dilithium
- Matches official Cellframe wallet app derivation
- Same seed produces same address in both DNA Connect and Cellframe app

**Signature Types:**
```c
typedef enum {
    SIG_TYPE_DILITHIUM = 0,   // Default, post-quantum
    SIG_TYPE_PICNIC = 1,      // Deprecated
    SIG_TYPE_BLISS = 2,       // Legacy
    SIG_TYPE_TESLA = 3        // Legacy
} sig_type_t;
```

### 9.3 Ethereum Wallet

**Location:** `blockchain/ethereum/`

**Files:**
- `eth_wallet.h` - Ethereum wallet interface
- `eth_wallet_create.c` - Wallet creation (BIP-44 derivation)
- `eth_chain.c` - blockchain_ops_t implementation
- `eth_tx.c` - Transaction building/signing (EIP-155)
- `eth_rpc.c` - Ethereum JSON-RPC client
- `eth_erc20.c` - ERC-20 token support (USDT, USDC)

**Key Features:**
- BIP-32/BIP-44 HD key derivation
- secp256k1 elliptic curve (bitcoin-core/secp256k1)
- Keccak-256 address derivation (Ethereum variant, NOT SHA3-256)
- EIP-55 checksummed addresses
- JSON-RPC balance queries via public endpoint
- ERC-20 token transfers (USDT, USDC)

**Supported Tokens (ERC-20):**
- USDT: `0xdAC17F958D2ee523a2206206994597C13D831ec7` (6 decimals)
- USDC: `0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48` (6 decimals)

**RPC Endpoint:** `https://eth.llamarpc.com` (configurable)

### 9.4 TRON Wallet

**Location:** `blockchain/tron/`

**Files:**
- `trx_wallet.h` - TRON wallet interface
- `trx_wallet_create.c` - Wallet creation (BIP-44 derivation)
- `trx_chain.c` - blockchain_ops_t implementation
- `trx_tx.c` - Transaction building/signing via TronGrid
- `trx_base58.c` - Base58Check encoding for addresses
- `trx_rpc.c` - TronGrid API client
- `trx_trc20.c` - TRC-20 token support (USDT, USDC, USDD)

**Key Features:**
- BIP-44 derivation path `m/44'/195'/0'/0/0` (SLIP-44 coin type 195)
- secp256k1 elliptic curve (same as Ethereum)
- Keccak-256 for address hash (same as Ethereum)
- Address prefix: `0x41` + hash[-20:]
- Base58Check encoding for addresses (start with 'T')
- 34-character address format
- TRC-20 token transfers (USDT, USDC, USDD)

**Supported Tokens (TRC-20):**
- USDT: `TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t` (6 decimals)
- USDC: `TEkxiTehnzSmSe2XqrBj4w32RUN966rdz8` (6 decimals)
- USDD: `TPYmHEhy5n8TCEfYGqW2rPxsghSfzghPDn` (18 decimals)

**Address Derivation:**
```
secp256k1 pubkey (65 bytes)
    ↓
Keccak256(pubkey[1:65])[-20:]
    ↓
0x41 || 20-byte hash (21 bytes raw)
    ↓
Base58Check → "T..." (34 characters)
```

**RPC Endpoint:** `https://api.trongrid.io` (configurable)

### 9.5 Solana Wallet

**Location:** `blockchain/solana/`

**Files:**
- `sol_wallet.h` - Solana wallet interface
- `sol_wallet.c` - Wallet creation (SLIP-10 Ed25519)
- `sol_rpc.c` - Solana JSON-RPC client

**Key Features:**
- SLIP-10 Ed25519 derivation path `m/44'/501'/0'/0'`
- Ed25519 elliptic curve (different from secp256k1)
- Base58 encoding for addresses (32 bytes → ~44 chars)

**RPC Endpoint:** `https://api.mainnet-beta.solana.com` (configurable)

### 9.6 Cryptographic Support

**BIP-32 HD Derivation:** `crypto/bip32/`
- HMAC-SHA512 master key derivation
- Hardened and normal child key derivation
- Path parsing (`m/44'/60'/0'/0/0`)

**Keccak-256:** `crypto/utils/keccak256.c`
- Ethereum-compatible padding (0x01, NOT SHA3's 0x06)
- Address derivation: `Keccak256(pubkey[1:65])[-20:]`
- EIP-55 checksum encoding

**secp256k1:** `vendor/secp256k1/`
- Bitcoin's elliptic curve library
- ECDSA signing and verification
- Public key generation and serialization

### 9.7 Transaction Building

**Location:** `blockchain/cellframe/cellframe_tx_builder.c`

Minimal transaction builder for DNA name registration and token transfers.

### 9.8 Supported Networks

| Blockchain | Token | Signature | Status |
|------------|-------|-----------|--------|
| Cellframe Backbone | CPUNK, CELL | Dilithium | ✅ Active |
| Ethereum Mainnet | ETH, ERC-20 | secp256k1 | ✅ Active |
| TRON Mainnet | TRX, TRC-20 | secp256k1 | ✅ Active |
| Solana Mainnet | SOL | Ed25519 | ✅ Active |
| BNB Smart Chain | BNB, BEP-20 | secp256k1 | ✅ Active |

### 9.9 DNAC Witness Consensus (Chain-State-Authoritative Roster)

DNAC (DNA Chain) is the project's own UTXO chain. Its chain witness can run
inside `nodus-server` or as the separate `nodus-witness` process; process
availability does not itself register a validator or grant a committee seat.
Voting authority comes from persisted, chain-derived committee snapshots,
with size governed by `TARGET_ACTIVE_COUNT`. Under generation 4 or later,
a new self-bond must meet chain-config parameter 19 `STAKE_MIN` (compiled
default 2M NODUS), with node consent and the applicable chain-name requirement.
The paragraphs below preserve the pre-HF-6 design history rather than current
bond, process-layout or transaction-format requirements.

Historically (pre-merge framing): on the `stake-delegation-v1` feature branch this was **replaced with a stake-weighted deterministic top-7 committee derived from on-chain state**. The witness roster and the client-side discovery path (`dnac_discover_witnesses()`) both consult the committee snapshot committed to chain via Merkle `state_root` — not DHT registrations, not TCP 4002 peer lists, not any routing-derived heuristic. Consequences:

- Roster authority moves from the DHT / routing layer to the chain itself. Membership is reproducible from block history alone.
- Self-stake is a fixed 10,000,000 DNAC per witness; delegators may stake on top. Committee = top 7 by total stake.
- New TX types are added for `STAKE` / `UNSTAKE` / `DELEGATE` / `UNDELEGATE` / `CLAIM_REWARD` / `VALIDATOR_UPDATE`. Existing multi-signer TX plumbing (v0.11 `signers[]`) and BFT (`N = 3f+1`, `2f+1` quorum) are preserved.
- The prior dynamic-witness / DHT-registry paths (documented in `nodus/docs/DYNAMIC_WITNESS_DESIGN.md`) are superseded by this chain-state path once the feature branch merges.

See `dnac/docs/plans/2026-04-17-witness-stake-delegation-design.md` for the full design (incl. red-team audit) and `dnac/CLAUDE.md` for the current branch status.

---

## 10. Public API

### 10.1 DNA Engine API

**Location:** `include/dna/dna_engine.h`

**Version:** 1.0.0

**Design Principles:**
- Async operations with callbacks (non-blocking)
- Engine-managed threading (DHT, P2P, RPC)
- Event system for pushed notifications
- Clean separation between engine and UI

### 10.2 Data Types

```c
typedef struct dna_engine dna_engine_t;
typedef uint64_t dna_request_id_t;

// Contact
typedef struct {
    char fingerprint[129];
    char display_name[256];
    bool is_online;
    uint64_t last_seen;
} dna_contact_t;

// Message
typedef struct {
    int id;
    char sender[129];
    char recipient[129];
    char *plaintext;
    uint64_t timestamp;
    bool is_outgoing;
    int status;        // 0=pending, 1=sent, 2=received, 3=failed
    int message_type;  // 0=chat, 1=group_invitation
} dna_message_t;

// Group
typedef struct {
    char uuid[37];
    char name[256];
    char creator[129];
    int member_count;
    uint64_t created_at;
} dna_group_t;

// Wallet
typedef struct {
    char name[256];
    char address[120];
    int sig_type;
    bool is_protected;
} dna_wallet_t;
```

### 10.3 Event System

```c
typedef enum {
    DNA_EVENT_DHT_CONNECTED,
    DNA_EVENT_DHT_DISCONNECTED,
    DNA_EVENT_MESSAGE_RECEIVED,
    DNA_EVENT_MESSAGE_SENT,
    DNA_EVENT_MESSAGE_DELIVERED,
    DNA_EVENT_MESSAGE_READ,
    DNA_EVENT_CONTACT_ONLINE,
    DNA_EVENT_CONTACT_OFFLINE,
    DNA_EVENT_GROUP_INVITATION_RECEIVED,
    DNA_EVENT_GROUP_MEMBER_JOINED,
    DNA_EVENT_GROUP_MEMBER_LEFT,
    DNA_EVENT_IDENTITY_LOADED,
    DNA_EVENT_ERROR
} dna_event_type_t;

typedef void (*dna_event_cb)(const dna_event_t *event, void *user_data);
```

### 10.4 API Categories

**Lifecycle (4 functions):**
```c
dna_engine_t* dna_engine_create(const char *data_dir);
void dna_engine_set_event_callback(engine, callback, user_data);
void dna_engine_destroy(dna_engine_t *engine);
const char* dna_engine_get_fingerprint(dna_engine_t *engine);
```

**Identity (5 async functions):**
```c
dna_request_id_t dna_engine_list_identities(engine, callback, user_data);
dna_request_id_t dna_engine_create_identity(engine, signing_seed, encryption_seed, callback, user_data);
dna_request_id_t dna_engine_load_identity(engine, fingerprint, callback, user_data);
dna_request_id_t dna_engine_register_name(engine, name, callback, user_data);
dna_request_id_t dna_engine_get_display_name(engine, fingerprint, callback, user_data);
```

> **Note:** `dna_engine_load_identity()` automatically initializes transport, starts presence
> heartbeat (batch TCP query to Nodus server, 60s interval), subscribes to contacts for push notifications,
> and checks for offline messages. The Nodus client SDK's internal read thread (v0.5.6+) delivers
> push notifications instantly via callbacks -- no manual polling required.

**Contacts (3 async functions):**
```c
dna_request_id_t dna_engine_get_contacts(engine, callback, user_data);
dna_request_id_t dna_engine_add_contact(engine, identifier, callback, user_data);
dna_request_id_t dna_engine_remove_contact(engine, fingerprint, callback, user_data);
```

**Messaging (3 async functions):**
```c
dna_request_id_t dna_engine_send_message(engine, recipient_fingerprint, message, callback, user_data);
dna_request_id_t dna_engine_get_conversation(engine, contact_fingerprint, callback, user_data);
dna_request_id_t dna_engine_check_offline_messages(engine, callback, user_data);
```

**Groups (6 async functions):**
```c
dna_request_id_t dna_engine_get_groups(engine, callback, user_data);
dna_request_id_t dna_engine_create_group(engine, name, member_fingerprints, member_count, callback, user_data);
dna_request_id_t dna_engine_send_group_message(engine, group_uuid, message, callback, user_data);
dna_request_id_t dna_engine_get_invitations(engine, callback, user_data);
dna_request_id_t dna_engine_accept_invitation(engine, group_uuid, callback, user_data);
dna_request_id_t dna_engine_reject_invitation(engine, group_uuid, callback, user_data);
```

**Wallet (4 async functions):**
```c
dna_request_id_t dna_engine_list_wallets(engine, callback, user_data);
dna_request_id_t dna_engine_get_balances(engine, wallet_index, callback, user_data);
dna_request_id_t dna_engine_send_tokens(engine, wallet_index, recipient_address, amount, token, network, callback, user_data);
dna_request_id_t dna_engine_get_transactions(engine, wallet_index, network, callback, user_data);
```

**P2P & Presence (6 async functions, Nodus-native v0.9.0+):**
```c
dna_request_id_t dna_engine_refresh_presence(engine, callback, user_data);  // batch TCP query
bool dna_engine_is_peer_online(engine, fingerprint);
dna_request_id_t dna_engine_sync_contacts_to_dht(engine, callback, user_data);
dna_request_id_t dna_engine_sync_contacts_from_dht(engine, callback, user_data);
dna_request_id_t dna_engine_sync_groups(engine, callback, user_data);
dna_request_id_t dna_engine_get_registered_name(engine, callback, user_data);
```

---

## 11. GUI Application (Flutter)

### 11.1 Framework

**Location:** `dna_messenger_flutter/`

**Stack:**
- Flutter (cross-platform UI)
- Dart FFI (native library bindings)
- Riverpod (state management)
- SQLite (local cache)

### 11.2 State Management

**Provider-based State:** Riverpod providers in `lib/providers/`

**Key Providers:**
- `engineProvider` - DNA engine instance
- `identityProvider` - Current identity state
- `contactsProvider` - Contact list
- `messagesProvider` - Message history
- `walletProvider` - Wallet balances

### 11.3 Screens

| Screen | Location | Purpose |
|--------|----------|---------|
| Home | `lib/screens/home_screen.dart` | Main navigation |
| Chat | `lib/screens/chat/` | Message history, input |
| Contacts | `lib/screens/contacts/` | Contact list |
| Wallet | `lib/screens/wallet/` | Balances, transactions |
| Settings | `lib/screens/settings/` | Preferences, debug |
| Profile | `lib/screens/profile/` | Edit profile |

### 11.4 FFI Bindings

Native library bindings are hand-written from `dna_engine.h`:
- `lib/ffi/dna_bindings.dart` - Hand-written bindings
- `lib/ffi/dna_engine.dart` - High-level Dart wrapper

### 11.5 Theming

**Material Design 3** with custom DNA theme colors.

**Settings persistence:** SQLite database

---

## 12. Data Flow Diagrams

### 12.1 Message Send Flow

```
┌─────────────────────────────────────────────────────────────────┐
│                        MESSAGE SEND FLOW                         │
├─────────────────────────────────────────────────────────────────┤
│                                                                 │
│  User clicks Send                                               │
│         │                                                       │
│         ▼                                                       │
│  ┌─────────────────┐                                           │
│  │ Enqueue to      │                                           │
│  │ AsyncTaskQueue  │                                           │
│  └────────┬────────┘                                           │
│           │                                                     │
│           ▼                                                     │
│  ┌─────────────────┐    ┌─────────────────┐                    │
│  │ Fetch recipient │───▶│ keyserver_cache │                    │
│  │ public keys     │    │ (7-day TTL)     │                    │
│  └────────┬────────┘    └─────────────────┘                    │
│           │                      │                              │
│           │  Cache miss          ▼                              │
│           │             ┌─────────────────┐                    │
│           │             │ DHT Keyserver   │                    │
│           │             │ Lookup          │                    │
│           │             └────────┬────────┘                    │
│           │◀─────────────────────┘                             │
│           ▼                                                     │
│  ┌─────────────────┐                                           │
│  │ Kyber1024       │  Generate random shared secret            │
│  │ Encapsulate     │  Encrypt with recipient's pubkey          │
│  └────────┬────────┘                                           │
│           │                                                     │
│           ▼                                                     │
│  ┌─────────────────┐                                           │
│  │ AES-256-GCM     │  Encrypt message with shared secret       │
│  │ Encrypt         │                                           │
│  └────────┬────────┘                                           │
│           │                                                     │
│           ▼                                                     │
│  ┌─────────────────┐                                           │
│  │ Dilithium5      │  Sign ciphertext                          │
│  │ Sign            │                                           │
│  └────────┬────────┘                                           │
│           │                                                     │
│           ▼                                                     │
│  ┌─────────────────┐                                           │
│  │ Save to SQLite  │  Store encrypted in messages.db           │
│  │ (messages.db)   │  status = PENDING                         │
│  └────────┬────────┘                                           │
│           │                                                     │
│           ▼                                                     │
│  ┌─────────────────┐                                           │
│  │ Try P2P Send    │  TCP 4001                                 │
│  │ (TCP direct)    │                                           │
│  └────────┬────────┘                                           │
│           │                                                     │
│     ┌─────┴─────┐                                              │
│     │           │                                               │
│  Success     Failure                                            │
│     │           │                                               │
│     ▼           ▼                                               │
│  ┌──────┐   ┌─────────────────┐                                │
│  │ SENT │   │ Queue to DHT    │  7-day TTL                     │
│  └──────┘   │ Offline Queue   │                                │
│             └─────────────────┘                                │
│                                                                 │
└─────────────────────────────────────────────────────────────────┘
```

### 12.2 Identity Creation Flow

```
┌─────────────────────────────────────────────────────────────────┐
│                     IDENTITY CREATION FLOW                       │
├─────────────────────────────────────────────────────────────────┤
│                                                                 │
│  User requests new identity                                     │
│         │                                                       │
│         ▼                                                       │
│  ┌─────────────────┐                                           │
│  │ Generate 24-word│                                           │
│  │ BIP39 mnemonic  │                                           │
│  └────────┬────────┘                                           │
│           │                                                     │
│           ▼                                                     │
│  ┌─────────────────┐                                           │
│  │ PBKDF2-SHA512   │  2048 rounds                              │
│  │ Derive 512-bit  │  Optional passphrase                      │
│  │ master seed     │                                           │
│  └────────┬────────┘                                           │
│           │                                                     │
│     ┌─────┴─────┐                                              │
│     │           │                                               │
│     ▼           ▼                                               │
│  ┌──────┐   ┌──────┐                                           │
│  │ 256  │   │ 256  │  Split into two seeds                     │
│  │ bits │   │ bits │                                           │
│  └──┬───┘   └──┬───┘                                           │
│     │          │                                                │
│     ▼          ▼                                                │
│  ┌──────────────────┐   ┌──────────────────┐                   │
│  │ Dilithium5       │   │ Kyber1024        │                   │
│  │ KeyGen           │   │ KeyGen           │                   │
│  │ (deterministic)  │   │ (deterministic)  │                   │
│  └────────┬─────────┘   └────────┬─────────┘                   │
│           │                      │                              │
│           ▼                      │                              │
│  ┌─────────────────┐             │                              │
│  │ SHA3-512        │             │                              │
│  │ (dilithium_pk)  │             │                              │
│  │ = fingerprint   │             │                              │
│  └────────┬────────┘             │                              │
│           │                      │                              │
│     ┌─────┴─────┬────────────────┘                             │
│     │           │                                               │
│     ▼           ▼                                               │
│  ┌──────────────────────────────────┐                          │
│  │ Save to <data_dir>/              │                          │
│  │ <fp>/keys/<fp>.dsa (4896 bytes)  │                          │
│  │ <fp>/keys/<fp>.kem (3168 bytes)  │                          │
│  └────────┬─────────────────────────┘                          │
│           │                                                     │
│           ▼                                                     │
│  ┌─────────────────┐                                           │
│  │ Publish to DHT  │  Public keys + self-signature             │
│  │ Keyserver       │                                           │
│  └─────────────────┘                                           │
│                                                                 │
└─────────────────────────────────────────────────────────────────┘
```

### 12.3 DHT Lookup Flow

```
┌─────────────────────────────────────────────────────────────────┐
│                       DHT LOOKUP FLOW                            │
├─────────────────────────────────────────────────────────────────┤
│                                                                 │
│  Input: fingerprint or name                                     │
│         │                                                       │
│         ▼                                                       │
│  ┌─────────────────┐                                           │
│  │ Is 128 hex      │                                           │
│  │ chars?          │                                           │
│  └────────┬────────┘                                           │
│           │                                                     │
│     ┌─────┴─────┐                                              │
│     │           │                                               │
│   Yes          No (name)                                        │
│     │           │                                               │
│     │           ▼                                               │
│     │    ┌─────────────────┐                                   │
│     │    │ dna_lookup_by_  │                                   │
│     │    │ name()          │                                   │
│     │    │ name → fp       │                                   │
│     │    └────────┬────────┘                                   │
│     │             │                                             │
│     │◀────────────┘                                            │
│     │                                                           │
│     ▼                                                           │
│  ┌─────────────────┐                                           │
│  │ Check local     │                                           │
│  │ keyserver_cache │                                           │
│  └────────┬────────┘                                           │
│           │                                                     │
│     ┌─────┴─────┐                                              │
│     │           │                                               │
│  Cache hit   Cache miss                                         │
│     │           │                                               │
│     │           ▼                                               │
│     │    ┌─────────────────┐                                   │
│     │    │ DHT Get         │                                   │
│     │    │ SHA3-512(fp +   │                                   │
│     │    │ ":profile")     │                                   │
│     │    └────────┬────────┘                                   │
│     │             │                                             │
│     │             ▼                                             │
│     │    ┌─────────────────┐                                   │
│     │    │ Verify          │                                   │
│     │    │ Dilithium5      │                                   │
│     │    │ signature       │                                   │
│     │    └────────┬────────┘                                   │
│     │             │                                             │
│     │             ▼                                             │
│     │    ┌─────────────────┐                                   │
│     │    │ Cache result    │  7-day TTL                        │
│     │    │ locally         │                                   │
│     │    └────────┬────────┘                                   │
│     │             │                                             │
│     │◀────────────┘                                            │
│     │                                                           │
│     ▼                                                           │
│  Return: dilithium_pubkey, kyber_pubkey, fingerprint            │
│                                                                 │
└─────────────────────────────────────────────────────────────────┘
```

---

## 13. Security Architecture

### 13.1 End-to-End Encryption Model

```
┌─────────────────────────────────────────────────────────────────┐
│                    E2E ENCRYPTION MODEL                          │
├─────────────────────────────────────────────────────────────────┤
│                                                                 │
│  SENDER                                RECIPIENT                │
│                                                                 │
│  plaintext                             ciphertext               │
│      │                                      │                   │
│      ▼                                      │                   │
│  ┌─────────┐                               │                   │
│  │ Kyber   │──── ciphertext ────────────────┼───────┐          │
│  │ Encap   │                               │       │          │
│  │ (pk_r)  │                               │       ▼          │
│  └────┬────┘                               │   ┌─────────┐    │
│       │                                    │   │ Kyber   │    │
│       │ shared_secret (32B)                │   │ Decap   │    │
│       │                                    │   │ (sk_r)  │    │
│       ▼                                    │   └────┬────┘    │
│  ┌─────────┐                               │        │          │
│  │ AES-256 │                               │        │          │
│  │ GCM     │                               │        │          │
│  │ Encrypt │                               │        ▼          │
│  └────┬────┘                               │   ┌─────────┐    │
│       │                                    │   │ AES-256 │    │
│       │ ciphertext                         │   │ GCM     │    │
│       │                                    │   │ Decrypt │    │
│       ▼                                    │   └────┬────┘    │
│  ┌─────────┐                               │        │          │
│  │ Dilith  │                               │        │          │
│  │ Sign    │                               │        │          │
│  │ (sk_s)  │                               │        ▼          │
│  └────┬────┘                               │   ┌─────────┐    │
│       │                                    │   │ Dilith  │    │
│       │ signature (4627B)                  │   │ Verify  │    │
│       │                                    │   │ (pk_s)  │    │
│       ▼                                    │   └────┬────┘    │
│                                            │        │          │
│  [kyber_ct | aes_ct | sig] ────────────────┼────────┘          │
│                                            │        │          │
│                                            │        ▼          │
│                                            │   plaintext       │
│                                                                 │
└─────────────────────────────────────────────────────────────────┘
```

### 13.2 Key Hierarchy

```
BIP39 Mnemonic (24 words)
         │
         ▼
    PBKDF2-SHA512
         │
    512-bit seed
         │
    ┌────┴────┐
    │         │
256 bits   256 bits
    │         │
    ▼         ▼
Dilithium5  Kyber1024
(signing)   (encryption)
    │         │
    ▼         │
 SHA3-512    │
    │         │
    ▼         │
fingerprint  │
(128 hex)    │
    │         │
    └────┬────┘
         │
    Identity
```

### 13.3 Forward Secrecy

Each message uses a fresh Kyber1024 encapsulation, generating a unique shared secret. Compromise of a past session key does not compromise future messages.

### 13.4 Message Authentication

All messages are signed with Dilithium5 before transmission:
1. Sender signs ciphertext with private key
2. Recipient verifies signature with sender's public key from DHT
3. Signature binds message to sender's identity

### 13.5 Storage Security

| Data | Encryption | Location |
|------|------------|----------|
| Private keys | PBKDF2 + AES-256-GCM (optional password), TEE wrap on Android | `<data_dir>/keys/identity.dsa`, `identity.kem` |
| Mnemonic | KEM + PBKDF2/AES-256-GCM (optional password) | `<data_dir>/mnemonic.enc` |
| Messages | SQLCipher (encrypted at rest, v0.9.161+) | `<data_dir>/db/messages.db` |
| Contacts | SQLCipher (encrypted at rest, v0.9.161+) | Per-identity SQLite |
| Public-data caches (keyserver, wall, profiles) | Plaintext (public DHT data only) | Per-identity SQLite |

**Note:** `data_dir` defaults to `~/.dna` on desktop, app-specific directory on mobile.

---

## 14. Deployment

### 14.1 Client Installation

**Linux Build (C Library):**
```bash
mkdir build && cd build
cmake .. && make -j$(nproc)
```

**Flutter App:**
```bash
cd dna_messenger_flutter && flutter run
```

**Windows Cross-Compile:**
```bash
./build-cross-compile.sh windows-x64
```

### 14.2 Flutter App Distribution

The Flutter app uses a native library (`libdna.so` / `dna.dll`) for cryptographic operations.

**Platform-specific packaging:**

| Platform | Native Lib | Dependencies | Distribution |
|----------|------------|--------------|--------------|
| **Android** | `libdna.so` | Statically linked | APK (self-contained) |
| **Linux AppImage** | `libdna.so` | Bundled `.so` files | AppImage (portable) |
| **Windows** | `dna.dll` | Bundled `.dll` files | Zip folder |
| **macOS** | `libdna.dylib` | TBD | .app bundle |

**Bundled dependencies (Linux/Windows):**
- libfmt - Formatting library
- ~~libgnutls~~ - Removed (was used by OpenDHT, no longer needed)
- libnettle, libhogweed - Crypto primitives
- libgmp - Big integer math
- libtasn1 - ASN.1 parsing
- libargon2 - Password hashing

**Future improvement:** Statically link all dependencies into `libdna` for single-file distribution (like Android).

### 14.3 Bootstrap Server Deployment

**Build (no GUI):**
```bash
cd /opt/dna/messenger
git pull
rm -rf build && mkdir build && cd build
cmake -DBUILD_GUI=OFF .. && make -j$(nproc)
```

**Note:** The legacy OpenDHT-based `dna-nodus` has been replaced by Nodus (pure C, located at `/opt/dna/nodus/`). See `nodus/docs/` for deployment details.

**Nodus Test Cluster:**
| Node | IP | Ports |
|------|-----|-------|
| nodus-01 | 161.97.85.25 | UDP 4000, TCP 4001 |
| nodus-02 | 156.67.24.125 | UDP 4000, TCP 4001 |
| nodus-03 | 156.67.25.251 | UDP 4000, TCP 4001 |

**Persistence:**
- Config: `/etc/nodus.conf` (per-machine)
- Data: `/var/lib/nodus/` (identity + SQLite storage)
- Systemd: `nodus.service`

### 14.4 Configuration Files

| File | Purpose |
|------|---------|
| `dna_connect.ini` | GUI window layout, theme |
| `<data_dir>/` | All user data (see [Data Directory](#data-directory)) |

### 14.5 Network Ports

| Port | Protocol | Purpose |
|------|----------|---------|
| 4000 | UDP | DHT network |
| 4001 | TCP | P2P messaging |

---

## Appendix A: Key Sizes Reference

| Algorithm | Component | Size |
|-----------|-----------|------|
| **Kyber1024** | Public key | 1568 bytes |
| | Private key | 3168 bytes |
| | Ciphertext | 1568 bytes |
| | Shared secret | 32 bytes |
| **Dilithium5** | Public key | 2592 bytes |
| | Private key | 4896 bytes |
| | Signature | 4627 bytes |
| **AES-256-GCM** | Key | 32 bytes |
| | Nonce | 12 bytes |
| | Tag | 16 bytes |
| **SHA3-512** | Output | 64 bytes (128 hex) |
| **GEK** | Key | 32 bytes |

## Appendix B: Error Codes

```c
// Engine-specific errors (start at -100)
DNA_ENGINE_ERROR_INIT           = -100
DNA_ENGINE_ERROR_NOT_INITIALIZED = -101
DNA_ENGINE_ERROR_NETWORK        = -102
DNA_ENGINE_ERROR_DATABASE       = -103
DNA_ENGINE_ERROR_NO_IDENTITY    = -106
DNA_ENGINE_ERROR_ALREADY_EXISTS = -107
DNA_ENGINE_ERROR_PERMISSION     = -108
```

## Appendix C: DHT TTL Values

| Data Type | TTL |
|-----------|-----|
| Identity keys | Permanent |
| Contact lists | Permanent |
| Name registrations | 365 days |
| Profiles | 7 days |
| Groups | 7 days |
| Offline messages | 7 days |
| GEK | 7 days |
