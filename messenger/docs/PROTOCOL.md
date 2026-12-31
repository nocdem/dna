# DNA Connect - Protocol Specifications

**Version:** 1.3
**Last Updated:** 2026-09-23
**Recorded source versions (2026-09-23):** Library v0.11.20 | Nodus v0.19.64
**Security Level:** NIST Category 5 (256-bit quantum)

This is a cumulative reference for legacy DNA Connect formats, including dated
migration and future-use material. It is not a complete current Nodus transport
specification or a claim of current deployment. The
[DNA Connect EOL decision](../../docs/plans/decisions/2026-10-01-dna-connect-eol.md)
governs product status; current Nodus sessions are documented in
[../../nodus/README.md](../../nodus/README.md). Retained phase/release wording is
historical and does not reinstate retired release commands.

**Checked 2026-11-13:** The Seal signature block below uses the actual serialized
QGP wrapper. Other wire diagrams and claimed security properties are not thereby
certified. In particular, the legacy member-removal path mutates membership and
then attempts GEK rotation best effort; a rotation failure is logged non-fatal.
The unconditional removal and forward-secrecy statements in §6 and Appendix C
are historical design claims, not a guarantee of that failure path. See
[GEK_ROTATION_DESIGN.md](GEK_ROTATION_DESIGN.md) for the dated limitation notice
and governing replacement-group decision.

**Note 2026-12-22 (the DHT under these formats):** the formats below were written for the retired messenger on the old DHT (values stored with `put`, read with `get`, `get_all`, `get_batch`, `listen`; media with `m_put`, `m_meta`, `m_chunk`; a node-to-node `fn`, `fn_r`, `sv`, `fv`, `m_sv`, `get_batch`, `sub`, `unsub`, `ntf`). Those client and node messages no longer exist. The DHT now stores signed records under 512-bit keys and has two client messages, `dput` (store one record: answers STORED, STALE, NOT STORED, REFUSED) and `dget` (read 1 to 8 keys: answers FOUND, EMPTY, UNAVAILABLE), plus node-to-node `kfn`, `kst`, `kgt`, `kof` inside the encrypted 4002 session. Their fields, record bytes, codes and limits are in [../../nodus/docs/DHT.md](../../nodus/docs/DHT.md) (sections 2, 8 and 9). Nodus Connect (`web-wallet/connect/`) maps its records to the new DHT as listed in section 15 of that file; the DHT keys written in sections 3 and 4 below (`SHA3-512(... + ":salt_agreement")` and similar) are the old keys, and the new labels and end times are in the same section 15.

---

## Protocol Summary

| Protocol | Version | Purpose |
|----------|---------|---------|
| **Seal Protocol** | v0.08 | E2E encrypted message envelope |
| **Spillway Protocol** | v2 | Offline delivery with daily buckets + TTL auto-expire |
| **Anchor Protocol** | v1 | Unified identity in DHT |
| **Atlas Protocol** | v1 | DHT key derivation scheme |
| **Nexus Protocol** | v1 | Group symmetric key encryption |
| **Circuit Relay** | v1 | NAT traversal via relay nodes |
| **Media Storage** | v1 | Encrypted media attachments in DHT |
| **Call Signaling** | v1 | PQ VoIP call control over Seal (Faz A) |
| **Storage rows request** | `dnac_storage_rows` (Nodus 4001) | The committed rows a light storage node verifies its assignment from (Appendix A) |
| **Node addresses request** | `dnac_node_addrs` (Nodus 4001) | The 4004 address a bonded node announces and whether it announces a browser entry, asked by key hash (Appendix A) |
| **Storage node reachability check** | channel 0x74 (Nodus 4004), tag `NDS.REACH.v1` | "Can another computer connect back to my port 4004?" and the request for one signed address record (Appendix A) |

---

## Table of Contents

1. [Cryptographic Primitives](#1-cryptographic-primitives)
2. [Seal Protocol](#2-seal-protocol) - Message Encryption
3. [Spillway Protocol](#3-spillway-protocol) - Offline Delivery
4. [Anchor Protocol](#4-anchor-protocol) - Unified Identity
5. [Atlas Protocol](#5-atlas-protocol) - DHT Key Derivation
6. [Nexus Protocol](#6-nexus-protocol) - Group Encryption
7. [Signature Format](#7-signature-format)
8. [Key File Formats](#8-key-file-formats)
9. [Call Signaling Protocol](#9-call-signaling-protocol)

---

## 1. Cryptographic Primitives

All protocols use NIST Category 5 post-quantum cryptography.

| Algorithm | Standard | Purpose | Sizes |
|-----------|----------|---------|-------|
| **Kyber1024 round-3** | pre-FIPS-203 — LEGACY (read always; send during Faz 1-2) ⚠ | Key Encapsulation | Pub: 1568, Priv: 3168, CT: 1568, SS: 32 |
| **ML-KEM-1024** | FIPS 203 input-output conformant (pq-crystals `standard`@d5b791c plus clearing calls, see below; NIST ACVP-Server @975de31 + CCTV KAT) — *not* FIPS 140-3 validated | Key Encapsulation | Pub: 1568, Priv: 3168, CT: 1568, SS: 32 |
| **ML-DSA-87** | FIPS 204 (Dilithium5) | Digital Signatures | Pub: 2592, Priv: 4896, Sig: ~4627 |
| **AES-256-GCM** | FIPS 197 + SP 800-38D | Symmetric Encryption | Key: 32, Nonce: 12, Tag: 16 |
| **SHA3-512** | FIPS 202 | Fingerprints/Hashing | Output: 64 bytes |
| **AES Key Wrap** | RFC 3394 | DEK Protection | KEK: 32, Wrapped: 40 |

**Source:** `crypto/utils/qgp_types.h`

> ⚠ **Migration status (Faz 1 dual-key rollout, 2026-09-23).** `shared/crypto/enc/kem/`
> is the pq-crystals/kyber `standard`@d5b791c reference (ML-KEM-1024, FIPS 203
> input-output conformant) with one added difference besides the two recorded in
> `shared/crypto/enc/kem/CMakeLists.txt`: calls of `qgp_secure_memzero` that clear
> named intermediate arrays before a function returns (meant for FIPS 203 §3.3;
> only those arrays are claimed, see `functions/crypto.md` §6); no result byte
> changes. The pre-existing round-3 implementation moved to
> `shared/crypto/enc/kyber_r3_legacy.c` (`shared/crypto/enc/qgp_kyber.h`), gets the
> same clearing calls, and is kept
> for backward compatibility (decrypt always; ENCRYPT only while a peer has not
> published an ML-KEM key). Every identity now holds TWO KEM keypairs
> (`keys/identity.kem` type 2 round-3, `keys/identity.mlkem` type 3 ML-KEM-1024,
> `shared/crypto/enc/qgp_mlkem.h`). Wire sizes are identical between the two
> (1568/3168/1568/32) — algorithms cannot be told apart by size, only by the
> explicit `alg`/`enc_key_type` tag each format below carries. **Sender rule
> (all formats, all-or-nothing):** if EVERY recipient has published an ML-KEM key
> (checked via the local keyserver cache), use alg/enc_key_type 3 with ML-KEM keys;
> otherwise use alg/enc_key_type 2 with round-3 keys. See
> `docs/plans/decisions/2026-09-23-kem-mlkem-migration.md` (K1-K6) and
> `docs/plans/2026-09-23-mlkem-fips203-migration-design.md` for the phased rollout
> (Faz 1 = this dual-key period, `release`; Faz 2 = `release enforced`, round-3
> ENCAPSULATION removed; Faz 3 = round-3 DECAPSULATION removed). Faz 2/3 have not
> shipped — round-3 remains fully readable and remains the fallback for any peer
> who has not migrated.
>
> **Nodus Connect (the browser wallet, the extension and the Connect site) has no
> round-3 path** (`docs/plans/decisions/2026-12-31-connect-mlkem-only.md`): it
> seals with method 3 only, builds nothing for a person without an ML-KEM key,
> opens method 3 only (a Seal of method 2 is recognised and never opened), and
> its modules are compiled with `QGP_NO_KYBER_R3`, so `dna_api.c`,
> `seal_multi_codec.c` and the nodus client carry no round-3 call. The sender
> rule above stays as written for the messenger library and the app; nothing in
> this document about the old library changes.

---

## 2. Seal Protocol

*Sealed envelope for E2E encrypted messages*

### 2.1 Overview

The Seal Protocol defines the wire format for encrypted messages. Each message is a "sealed envelope" containing:
- Encrypted payload (fingerprint + timestamp + plaintext)
- Per-recipient key encapsulation (Kyber1024)
- Digital signature (Dilithium5)

### 2.2 Wire Format (v0.08)

```
+-----------------------------------------------------------------------------+
|                         SEAL PROTOCOL v0.08                                  |
+-----------------------------------------------------------------------------+

  HEADER (20 bytes, unencrypted)
  +--------+--------+-----------------------------------------------------+
  | Offset |  Size  | Field                                               |
  +--------+--------+-----------------------------------------------------+
  |   0    |    8   | magic[8] = "PQSIGENC"                               |
  |   8    |    1   | version = 0x08                                      |
  |   9    |    1   | enc_key_type = 2 (round-3, legacy) or 3 (ML-KEM-1024, KEM Faz 1) |
  |  10    |    1   | recipient_count (1-255)                             |
  |  11    |    1   | message_type (0=direct, 1=nexus)                    |
  |  12    |    4   | encrypted_size (uint32_t LE)                        |
  |  16    |    4   | signature_size (uint32_t LE)                        |
  +--------+--------+-----------------------------------------------------+

  RECIPIENT ENTRIES (1608 bytes x recipient_count)
  All entries in a message use the SAME algorithm (header enc_key_type is
  recipient-general — the header byte, not the entry, carries the tag).
  +--------+--------+-----------------------------------------------------+
  |   0    |  1568  | kyber_ciphertext[1568] (round-3 or ML-KEM-1024, per header enc_key_type) |
  | 1568   |   40   | wrapped_dek[40] (AES-wrapped DEK)                   |
  +--------+--------+-----------------------------------------------------+

  NONCE (12 bytes)
  +--------+--------+-----------------------------------------------------+
  |   0    |   12   | nonce[12] (random per-message)                      |
  +--------+--------+-----------------------------------------------------+

  ENCRYPTED PAYLOAD (encrypted_size bytes, AES-256-GCM)
  Decrypted content:
  +--------+--------+-----------------------------------------------------+
  |   0    |   64   | sender_fingerprint[64] (SHA3-512)                   |
  |  64    |    8   | timestamp (uint64_t BE, Unix epoch)                 |
  |  72    |  var   | plaintext (UTF-8 message)                           |
  +--------+--------+-----------------------------------------------------+

  AUTH TAG (16 bytes)
  +--------+--------+-----------------------------------------------------+
  |   0    |   16   | tag[16] (AES-GCM authentication tag)                |
  +--------+--------+-----------------------------------------------------+

  SIGNATURE (signature_size bytes, 4630 serialized)
  +--------+--------+-----------------------------------------------------+
  |   0    |    1   | QGP signature type = 1                              |
  |   1    |    2   | raw signature size = 4627 (uint16_t BE)              |
  |   3    | 4627   | raw ML-DSA-87 signature                              |
  +--------+--------+-----------------------------------------------------+
```

### 2.3 C Structures

```c
// Header (20 bytes)
typedef struct {
    char magic[8];              // "PQSIGENC"
    uint8_t version;            // 0x08
    uint8_t enc_key_type;       // 2 (round-3, legacy) or 3 (ML-KEM-1024, KEM Faz 1) — validated on decrypt since KEM Faz 1; any other value -> DNA_ERROR_DECRYPT
    uint8_t recipient_count;    // 1-255
    uint8_t message_type;       // 0=direct (Seal), 1=group (Nexus)
    uint32_t encrypted_size;    // Little-endian
    uint32_t signature_size;    // Little-endian
} messenger_enc_header_t;

// Recipient entry (1608 bytes)
typedef struct {
    uint8_t kyber_ciphertext[1568];  // round-3 or ML-KEM-1024 ciphertext, per header.enc_key_type
    uint8_t wrapped_dek[40];         // AES-wrapped DEK (32+8)
} messenger_recipient_entry_t;

// Message types
typedef enum {
    MSG_TYPE_SEAL  = 0x00,  // Per-recipient Kyber1024 (Seal Protocol)
    MSG_TYPE_NEXUS = 0x01   // Group symmetric key (Nexus Protocol)
} message_type_t;
```

### 2.4 Size Calculation

```
Total = 20 + (1608 x N) + 12 + encrypted_size + 16 + signature_size

Example (1 recipient, 100-byte plaintext):
  Header:      20 bytes
  Recipients:  1608 bytes
  Nonce:       12 bytes
  Encrypted:   172 bytes (64 + 8 + 100)
  Tag:         16 bytes
  Signature:   4630 bytes (3-byte wrapper + 4627 raw)
  -----------------------
  Total:       6458 bytes
```

### 2.5 Encryption Process

1. Generate random 32-byte DEK (Data Encryption Key)
2. Sign plaintext with sender's Dilithium5 key
3. Compute sender fingerprint: `SHA3-512(dilithium_pubkey)`
4. Build payload: `fingerprint || timestamp_be || plaintext`
5. Encrypt payload with AES-256-GCM (header as AAD)
6. For each recipient:
   - KEM encapsulate -> KEK + ciphertext (ML-KEM-1024 when every recipient has a published ML-KEM key, otherwise Kyber1024 round-3 — §1 sender rule; recorded in `enc_key_type`)
   - AES Key Wrap DEK with KEK -> wrapped_dek
7. Assemble: `header || recipients || nonce || ciphertext || tag || signature`

### 2.6 Version History

| Version | Changes |
|---------|---------|
| v0.07 | Added fingerprint inside encrypted payload (identity privacy) |
| v0.08 | Added encrypted timestamp (replay protection) |
| — (KEM Faz 1, 2026-09-23) | Header byte stays 0x08; `enc_key_type` gains value 3 (ML-KEM-1024) alongside 2 (round-3, legacy) and is now VALIDATED on decrypt (previously parsed but never checked). No header version bump — v0x09 (per-recipient alg byte) is deferred to Faz 3. |

**Source:** `messenger/messages.c`, `dna_api.c`, `codec/seal_multi_codec.c` (`dna_encrypt_message_raw_alg`/`dna_decrypt_message_raw_alg`)

---

## 3. Spillway Protocol

*Offline message delivery with daily buckets and TTL auto-expire*

### 3.1 Overview

The Spillway Protocol manages offline message delivery using a sender-based outbox model with **daily buckets**. Messages are organized by day and automatically expire after 7 days via DHT TTL - no manual pruning required.

**Watermarks** are used solely for **delivery confirmation** (updating message status to DELIVERED), not for pruning.

### 3.2 Architecture (v0.4.81+ Daily Buckets)

```
+-----------------------------------------------------------------------------+
|                    SPILLWAY PROTOCOL v2 (Daily Buckets)                      |
+-----------------------------------------------------------------------------+

  DAILY BUCKET MODEL:
  Each sender maintains daily outboxes per recipient in DHT

  Outbox Key (unsalted): sender_fp:outbox:recipient_fp:DAY_BUCKET
  Outbox Key (salted):   sender_fp:outbox:recipient_fp:DAY_BUCKET:SALT_HEX
              where DAY_BUCKET = unix_timestamp / 86400
              SALT_HEX = 64-char hex of 32-byte per-contact salt

  Example (2026-01-23, day 20477, salted):
    alice_fp:outbox:bob_fp:20477:a1b2c3...  (today's messages)
    alice_fp:outbox:bob_fp:20476:a1b2c3...  (yesterday's messages)

  TTL:        7 days (auto-expire, no pruning needed)
  Put Type:   Signed (value_id=1)
  Max:        50 messages per day bucket (DNA_DM_OUTBOX_MAX_MESSAGES_PER_BUCKET, DoS prevention)

  ACK (v15, delivery confirmation):
  Recipients publish ACK timestamp per sender

  ACK Key (salted):   SHA3-512(recipient_fp + ":ack:" + sender_fp + ":" + SALT_HEX)
               (no unsalted form: dht_generate_ack_key returns -1 without a salt)
  Value:         8-byte Unix timestamp (big-endian)
  TTL:           30 days
  Purpose:       RECEIVED status notifications

  SEND FLOW:
  +-------------------------------------------------------------------+
  | 1. Alice sends msg to Bob (seq=3)                                  |
  |    -> Look up per-contact salt from contacts DB                    |
  |    -> Generate today's bucket key: alice:outbox:bob:20477:SALT     |
  |    -> Fetch existing bucket from cache/DHT                         |
  |    -> Append new message (seq=3)                                   |
  |    -> Publish updated bucket to DHT                                |
  |    -> NO watermark fetch, NO pruning                               |
  +-------------------------------------------------------------------+

  RECEIVE FLOW:
  +-------------------------------------------------------------------+
  | 1. Bob comes online                                                |
  |    -> Sync last 3-8 days of Alice's buckets (parallel)             |
  |    -> Deduplicate by message hash                                  |
  |    -> Store new messages locally                                   |
  |    -> Publish ACK timestamp (async, for delivery confirmation)     |
  |                                                                    |
  | 2. Alice's ACK listener fires                                      |
  |    -> Update message status: SENT → RECEIVED                      |
  |    -> Fire UI event (double checkmark)                             |
  +-------------------------------------------------------------------+

  CLEANUP:
  +-------------------------------------------------------------------+
  | Messages auto-expire after 7 days via DHT TTL.                     |
  | No manual pruning needed. Bounded storage guaranteed.              |
  +-------------------------------------------------------------------+
```

### 3.3 Message Wire Format (v2)

```
+-----------------------------------------------------------------------------+
|                    SPILLWAY MESSAGE FORMAT v2                                |
+-----------------------------------------------------------------------------+

  +--------+--------+-----------------------------------------------------+
  | Offset |  Size  | Field                                               |
  +--------+--------+-----------------------------------------------------+
  |   0    |    4   | magic = "DNA " (0x444E4120)                         |
  |   4    |    1   | version = 2                                         |
  |   5    |    8   | seq_num (uint64_t BE) - monotonic per pair          |
  |  13    |    8   | timestamp (uint64_t BE) - Unix epoch                |
  |  21    |    8   | expiry (uint64_t BE) - Unix epoch                   |
  |  29    |    2   | sender_len (uint16_t BE)                            |
  |  31    |    2   | recipient_len (uint16_t BE)                         |
  |  33    |    4   | ciphertext_len (uint32_t BE)                        |
  |  37    |  var   | sender (fingerprint string, 128 chars)              |
  |  var   |  var   | recipient (fingerprint string, 128 chars)           |
  |  var   |  var   | ciphertext (Seal Protocol encrypted message)        |
  +--------+--------+-----------------------------------------------------+

  Header size: 37 bytes (fixed)
  Total size: 37 + sender_len + recipient_len + ciphertext_len
```

### 3.4 C Structure

```c
typedef struct {
    uint64_t seq_num;         // Monotonic per sender-recipient pair
    uint64_t timestamp;       // Unix timestamp (for display)
    uint64_t expiry;          // Unix timestamp (when expires)
    char *sender;             // Sender fingerprint (128 hex chars)
    char *recipient;          // Recipient fingerprint (128 hex chars)
    uint8_t *ciphertext;      // Seal Protocol encrypted message
    size_t ciphertext_len;    // Ciphertext length
} dht_offline_message_t;
```

### 3.5 Constants

```c
/* Actual constant names in code (dht/shared/dht_offline_queue.h) —
 * "Spillway" is the protocol name, not the identifier prefix: */
#define DHT_OFFLINE_QUEUE_MAGIC    0x444E4120  // "DNA "
#define DHT_ACK_TTL                (30 * 24 * 3600)  // 30 days
/* Message version = 2; default TTL = 7 days (NODUS_DEFAULT_TTL) */
```

### 3.6 Version History

| Version | Changes |
|---------|---------|
| v1 | Initial: timestamp, expiry, sender, recipient, ciphertext; static outbox key |
| v2 | Added seq_num for ordering; daily bucket keys; TTL auto-expire (no pruning) |

**Architecture Change (v0.4.81):**
- **Old (v1):** Static key `sender:outbox:recipient` + watermark pruning
- **New (v2):** Daily bucket key `sender:outbox:recipient:DAY` + TTL auto-expire
- Watermarks now only used for delivery confirmation (DELIVERED status)

**Source:** `dht/shared/dht_dm_outbox.h`, `dht/shared/dht_dm_outbox.c`, `dht/shared/dht_offline_queue.h`

---

## 4. Anchor Protocol

*Unified identity anchored in DHT*

### 4.1 Overview

The Anchor Protocol defines the format for user identities stored in DHT. Each identity is an "anchor" - a stable reference point containing cryptographic keys, profile data, and metadata.

### 4.2 Structure

```c
typedef struct {
    // ===== MESSENGER KEYS =====
    char fingerprint[129];           // SHA3-512 hex (128 chars + null)
    uint8_t dilithium_pubkey[2592];  // ML-DSA-87 public key
    uint8_t kyber_pubkey[1568];      // round-3 Kyber1024 public key (legacy)

    // ===== ML-KEM-1024 (KEM Faz 1, 2026-09-23) =====
    uint8_t mlkem_pubkey[1568];      // ML-KEM-1024 public key, valid only if has_mlkem_pubkey
    bool has_mlkem_pubkey;           // true once the identity has migrated (identity.mlkem exists)

    // ===== DNA NAME REGISTRATION =====
    bool has_registered_name;        // true if name registered
    char registered_name[256];       // DNA name (e.g., "alice")
    uint64_t name_registered_at;     // Registration timestamp
    uint64_t name_expires_at;        // Expiration (+365 days)
    uint32_t name_version;           // Version (increment on renewal)

    // ===== PROFILE DATA =====
    char display_name[128];          // Display name
    char bio[512];                   // User bio
    char avatar_hash[128];           // SHA3-512 of avatar
    char avatar_base64[20484];       // Base64 avatar (64x64 PNG)
    char location[128];              // Geographic location
    char website[256];               // Personal website

    dna_wallets_t wallets;           // Wallet addresses
    dna_socials_t socials;           // Social profiles

    // ===== METADATA =====
    uint64_t created_at;             // Profile creation
    uint64_t updated_at;             // Last update
    uint64_t timestamp;              // Entry timestamp
    uint32_t version;                // Entry version

    // ===== SIGNATURE =====
    uint8_t signature[4627];         // Dilithium5 signature
} dna_unified_identity_t;
```

### 4.3 Wallet Addresses

```c
typedef struct {
    // Cellframe networks
    char backbone[120];     // Backbone address
    char alvin[120];        // Alvin testnet

    // External blockchains
    char btc[128];          // Bitcoin
    char eth[128];          // Ethereum (also BSC, Polygon)
    char sol[128];          // Solana
    char trx[128];          // TRON
} dna_wallets_t;
```

### 4.4 Social Profiles

```c
typedef struct {
    char telegram[128];
    char x[128];            // Twitter/X
    char github[128];
    char facebook[128];
    char instagram[128];
    char linkedin[128];
    char google[128];
} dna_socials_t;
```

### 4.5 Serialization

- **Format:** JSON
- **Size:** ~25-30 KB serialized
- **Signature:** Computed over JSON without signature field
- **TTL:** 365 days

**`mlkem_pubkey` (hex) is deliberately OUTSIDE the signature preimage (KEM Faz 1).**
It is present in the stored/transmitted JSON (`dna_identity_to_json`) but NEVER in
the JSON the signature is computed/verified over (`dna_identity_to_json_unsigned`).
This lets a client that has never heard of the field drop it, re-serialize, and
still verify the UNCHANGED main signature — required because verifiers
re-serialize from the parsed struct rather than checking the raw received bytes
(`keyserver_lookup.c:112-121`). There is intentionally NO separate binding
signature over `mlkem_pubkey` (operator decision K4,
`docs/plans/decisions/2026-09-23-kem-mlkem-migration.md` §5.2) — integrity comes
from server-side write ownership on the DHT value (authenticated session
identity + value signature + EXCLUSIVE key), not from a second signature.
Accepted risk: a malicious/compromised nodus node could serve a reader a
tampered `mlkem_pubkey`; the deterrent is witness slashing, not a wire-level
check. A reader who never sees a `mlkem_pubkey` field for a peer sends that
peer round-3 (§1 sender rule).

### 4.6 Fingerprint Derivation

```
fingerprint = hex(SHA3-512(dilithium_pubkey))
            = 128 hex characters (64 bytes binary)
```

**Source:** `dht/client/dna_profile.h`, `dht/client/dna_profile.c`

---

## 5. Atlas Protocol

*DHT key derivation - mapping data to locations*

### 5.1 Overview

The Atlas Protocol defines how DHT keys are derived from identities and data types. Like an atlas maps coordinates to locations, this protocol maps fingerprints and identifiers to 64-byte DHT keys.

### 5.2 Key Derivation Formula

All keys are 64-byte SHA3-512 hashes:

```
key = SHA3-512(base_string)
```

### 5.3 Key Formats

| Data Type | Base String | TTL |
|-----------|-------------|-----|
| **Presence** | `{fingerprint}` | 7 days |
| **Outbox** | `{sender}:outbox:{recipient}:{day}` or `{sender}:outbox:{recipient}:{day}:{salt}` | 7 days |
| **ACK** | `{recipient}:ack:{sender}:{salt}` (salted only) | 30 days |
| **Profile** | `{fingerprint}:profile` | 365 days |
| **Name Lookup** | `{name}:lookup` | 365 days |
| **Contact Requests** | `{fingerprint}:requests` | 7 days |
| **Contact List** | `{fingerprint}:contactlist` | 7 days |

### 5.4 Examples

```c
// Presence key for user with fingerprint "abc123..."
key = SHA3-512("abc123...")

// Outbox key for Alice sending to Bob (salted, v0.8.5+)
key = "alice_fp:outbox:bob_fp:20477:SALT_HEX"

// ACK key (Bob's ACK for Alice's messages, salted)
key = SHA3-512("bob_fp:ack:alice_fp:SALT_HEX")

// Profile lookup by fingerprint
key = SHA3-512("abc123...:profile")

// Name lookup (case-insensitive, lowercase)
key = SHA3-512("alice:lookup")
```

### 5.5 C Functions

```c
// Generate ACK key (Spillway Protocol, v15+)
// Returns 0 on success, -1 on error (a NULL salt is rejected)
int dht_generate_ack_key(
    const char *recipient,   // ACK owner
    const char *sender,      // Message sender
    const uint8_t *salt,     // 32-byte per-contact salt (REQUIRED)
    uint8_t *key_out         // 64-byte output
);
```

**Source:** `dht/shared/dht_offline_queue.c`, `dht/keyserver/keyserver_core.h`

---

## 6. Nexus Protocol

*Group symmetric key - connection point for groups*

### 6.1 Overview

The Nexus Protocol provides efficient group encryption using a shared symmetric key. Like a nexus (connection point), all group members connect through a shared secret that enables ~200x faster encryption than per-recipient Kyber.

### 6.2 GEK (Group Symmetric Key)

- **Key Size:** 32 bytes (AES-256)
- **Generation:** Random on group creation
- **Distribution:** Per-member Initial Key Packet (IKP, §6.2a) on join/rotation
- **Storage:** Encrypted in local SQLite (`gek_encrypt`/`gek_decrypt`, round-3 alg 2)

### 6.2a Initial Key Packet (IKP) — GEK distribution

Distributes a group's GEK to every member. Built by `ikp_build()`, read by
`ikp_extract()`/`ikp_extract_alg()` (`messenger/gek.c`, `messenger/gek.h`).

```
+-----------------------------------------------------------------------------+
|                  IKP HEADER (77 bytes, identical in v2 and v3)              |
+--------+--------+-----------------------------------------------------+
| Offset |  Size  | Field                                               |
+--------+--------+-----------------------------------------------------+
|   0    |    4   | magic = 0x47454B32 "GEK2" (v2) or 0x47454B33 "GEK3" (v3, KEM Faz 1) |
|   4    |   36   | group_uuid (36 bytes, no null terminator)           |
|  40    |    4   | version (uint32_t, network byte order)             |
|  44    |    1   | member_count (1-16, IKP_MAX_MEMBERS)                |
|  45    |   32   | dht_salt (per-group DHT privacy salt, CORE-04)      |
+--------+--------+-----------------------------------------------------+

  PER-MEMBER ENTRY, v2 (1672 bytes x member_count) — unchanged, alg implicitly 2
  +--------+--------+-----------------------------------------------------+
  |   0    |   64   | fingerprint (SHA3-512 of member's Dilithium5 pubkey) |
  |  64    | 1568   | kyber_ciphertext (round-3 Kyber1024 encapsulation of KEK) |
  | 1632   |   40   | wrapped_gek (GEK AES-key-wrapped with KEK)          |
  +--------+--------+-----------------------------------------------------+

  PER-MEMBER ENTRY, v3 (1673 bytes x member_count, KEM Faz 1)
  +--------+--------+-----------------------------------------------------+
  |   0    |   64   | fingerprint                                        |
  |  64    |    1   | alg (2 = round-3, 3 = ML-KEM-1024)                  |
  |  65    | 1568   | kem_ciphertext (encapsulation of KEK, per alg)      |
  | 1633   |   40   | wrapped_gek                                        |
  +--------+--------+-----------------------------------------------------+

  SIGNATURE (variable, ~4630 bytes, identical in v2 and v3)
  +--------+--------+-----------------------------------------------------+
  |   0    |    1   | sig_type = 23 (Dilithium5 / ML-DSA-87)              |
  |   1    |    2   | sig_size (uint16_t, network byte order)             |
  |   3    |  var   | dilithium5_signature over everything before this block |
  +--------+--------+-----------------------------------------------------+
```

**v3 all-or-nothing gate:** `ikp_build()` emits v3 ONLY when EVERY member entry
carries a non-NULL ML-KEM pubkey (checked from the keyserver cache/DHT record);
one member without one keeps the WHOLE packet on v2 (a v2 reader cannot parse
the longer v3 entry). Readers (`ikp_extract_alg()`, `ikp_verify()`,
`ikp_get_version()`, `ikp_get_member_count()`) accept both magics; the OLD
`ikp_extract()` (v2-only signature, kept unchanged for existing callers) still
parses a v3 packet's header but can only decapsulate entries whose alg is 2.

### 6.3 Message Format

Uses Seal Protocol with `message_type = 0x01`:

```
Header:
  message_type = MSG_TYPE_NEXUS (0x01)
  recipient_count = 1

Recipient Entry:
  kyber_ciphertext = zeros (not used)
  wrapped_dek = AES-wrap(DEK, GEK)  // GEK as KEK
```

### 6.4 Key Rotation

| Event | Action |
|-------|--------|
| Member joins | Encrypt current GEK with new member's Kyber pubkey |
| Member leaves | Generate new GEK, distribute to remaining members |
| Key compromise | Generate new GEK, distribute to all members |

### 6.5 Forward Secrecy

- New GEK on member removal
- Old members cannot decrypt new messages
- Per-message DEK provides forward secrecy within sessions

### 6.6 Performance

| Method | Encryption Time | Size Overhead |
|--------|-----------------|---------------|
| Seal (per-recipient) | ~50ms/recipient | 1608 bytes/recipient |
| Nexus (GEK) | ~0.25ms total | 40 bytes fixed |

**Source:** `messenger/gek.c`, `messenger/gek.h`

---

## 7. Signature Format

### 7.1 Wire Format (v0.07+)

```
+-----------------------------------------------------------------------------+
|                         SIGNATURE BLOCK                                      |
+-----------------------------------------------------------------------------+

  +--------+--------+-----------------------------------------------------+
  | Offset |  Size  | Field                                               |
  +--------+--------+-----------------------------------------------------+
  |   0    |    1   | type = 1 (DILITHIUM)                                |
  |   1    |    2   | signature_size (uint16_t BE, 4627 raw bytes)         |
  |   3    |  var   | signature bytes                                     |
  +--------+--------+-----------------------------------------------------+

  Total size: 3 + signature_size

  Note: v0.07+ removed embedded public key (lookup via fingerprint)
```

### 7.2 C Structure

```c
typedef enum {
    QGP_SIG_TYPE_INVALID   = 0,
    QGP_SIG_TYPE_DILITHIUM = 1
} qgp_sig_type_t;

typedef struct {
    qgp_sig_type_t type;      // QGP_SIG_TYPE_DILITHIUM (1)
    uint16_t public_key_size; // In-memory public-key prefix length (not on wire)
    uint16_t signature_size;  // 4627 raw bytes for ML-DSA-87
    uint8_t *data;            // In-memory public_key || signature
} qgp_signature_t;
```

`qgp_signature_t` is an in-memory allocation, not the serialized wire block.
`qgp_signature_new(type, pkey_size, sig_size)` retains both lengths and allocates
`pkey_size + sig_size` bytes. The serializer skips the public-key prefix and emits
only type, the big-endian raw-signature length, and signature bytes (3 + 4627).

**Source:** `shared/crypto/utils/qgp_types.h`, `shared/crypto/sign/qgp_signature.c`

---

## 8. Key File Formats

### 8.1 Private Key File

```
+-----------------------------------------------------------------------------+
|                      PRIVATE KEY FILE FORMAT                                 |
+-----------------------------------------------------------------------------+

  +--------+--------+-----------------------------------------------------+
  | Offset |  Size  | Field                                               |
  +--------+--------+-----------------------------------------------------+
  |   0    |    8   | magic = "PQSIGNUM"                                  |
  |   8    |    1   | version = 1                                         |
  |   9    |    1   | key_type (1=DSA87, 2=KEM1024 round-3 legacy, 3=MLKEM1024) |
  |  10    |    1   | purpose (1=signing, 2=encryption)                   |
  |  11    |    1   | reserved = 0                                        |
  |  12    |    4   | public_key_size (uint32_t)                          |
  |  16    |    4   | private_key_size (uint32_t)                         |
  |  20    |  256   | name[256]                                           |
  | 276    |  var   | public_key                                          |
  |  var   |  var   | private_key                                         |
  +--------+--------+-----------------------------------------------------+

  Header size: 276 bytes

  DSA87:     276 + 2592 + 4896 = 7764 bytes
  KEM1024:   276 + 1568 + 3168 = 5012 bytes (round-3, legacy — keys/identity.kem)
  MLKEM1024: 276 + 1568 + 3168 = 5012 bytes (FIPS 203, same sizes — keys/identity.mlkem, KEM Faz 1)
```

### 8.2 Public Key File

```
+-----------------------------------------------------------------------------+
|                      PUBLIC KEY FILE FORMAT                                  |
+-----------------------------------------------------------------------------+

  +--------+--------+-----------------------------------------------------+
  | Offset |  Size  | Field                                               |
  +--------+--------+-----------------------------------------------------+
  |   0    |    8   | magic = "QGPPUBKY"                                  |
  |   8    |    1   | version = 1                                         |
  |   9    |    1   | key_type (1=DSA87, 2=KEM1024 round-3 legacy, 3=MLKEM1024) |
  |  10    |    1   | purpose (1=signing, 2=encryption)                   |
  |  11    |    1   | reserved = 0                                        |
  |  12    |    4   | public_key_size (uint32_t)                          |
  |  16    |  256   | name[256]                                           |
  | 272    |  var   | public_key                                          |
  +--------+--------+-----------------------------------------------------+

  Header size: 272 bytes

  DSA87:     272 + 2592 = 2864 bytes
  KEM1024:   272 + 1568 = 1840 bytes (round-3, legacy)
  MLKEM1024: 272 + 1568 = 1840 bytes (FIPS 203, same size, KEM Faz 1)
```

### 8.3 Constants

```c
#define QGP_PRIVKEY_MAGIC   "PQSIGNUM"
#define QGP_PUBKEY_MAGIC    "QGPPUBKY"
#define QGP_PRIVKEY_VERSION 1
#define QGP_PUBKEY_VERSION  1

typedef enum {
    QGP_KEY_TYPE_INVALID   = 0,
    QGP_KEY_TYPE_DSA87     = 1,  // ML-DSA-87 (Dilithium5)
    QGP_KEY_TYPE_KEM1024   = 2,  // Kyber1024 round-3 (legacy) — NOT ML-KEM/FIPS 203
    QGP_KEY_TYPE_MLKEM1024 = 3   // ML-KEM-1024, FIPS 203 (KEM Faz 1, 2026-09-23)
} qgp_key_type_t;

typedef enum {
    QGP_KEY_PURPOSE_UNKNOWN    = 0,
    QGP_KEY_PURPOSE_SIGNING    = 1,
    QGP_KEY_PURPOSE_ENCRYPTION = 2
} qgp_key_purpose_t;
```

**Source:** `crypto/utils/qgp_types.h`

---

## Appendix A: Additional Protocols

### Circuit Relay Protocol (Nodus VPN Mesh)

Peer-to-peer circuit relay through the Nodus cluster for peers that cannot establish direct connections. Two authenticated clients are bridged over the existing TCP 4001 (client) and TCP 4002 (inter-node) transports. Circuits opened with `nodus_circuit_open_e2e()` are end-to-end encrypted (Kyber1024 KEM → HKDF-SHA3-256 → AES-256-GCM) — relay servers forward only opaque ciphertext. The messenger does not use circuits yet; the SDK is the foundation for future file transfer and voice/video calls.

**Spec:** `nodus/docs/CIRCUIT_PROTOCOL.md`
**Source:** `nodus/src/circuit/`, `nodus/src/client/nodus_client.c` (`nodus_circuit_*`)

### Media Storage Protocol

Media attachments (voice messages, video clips, images) are stored in DHT using chunked uploads (512 KB chunks client-side, 64 MB max per media object). The media payload is encrypted with AES-256-GCM before upload. Recipients receive a media reference (DHT key + decryption key) inside the Seal-encrypted message, then fetch and decrypt the media independently.

**Supported types:** Voice messages, video, images

**Source:** `dht/shared/nodus_ops.c` (`nodus_ops_media_put/get/exists`), server side `nodus/src/core/nodus_media_storage.c`

**2026-12-22:** the server side (`nodus_media_storage.c`, the `m_put` / `m_meta` / `m_chunk` messages) was removed with the old DHT; media chunks are not stored by the new DHT (a record body is at most 4 MiB, `nodus/docs/DHT.md`).

### Storage rows request (`dnac_storage_rows`, Nodus 4001)

Added by the light storage node work (plan `docs/plans/approved/2026-12-23-light-storage-node.md` section 6.1; answered since nodus 0.27.2). A read-only tier-2 `dnac_*` query: a light storage node asks one Nodus node for the committed rows from which it recomputes the storage assignment, and trusts nothing it receives until every list matches a root bound to a header its light client verified (`ARCHITECTURE.md` "Light storage node"). Answered on the node's reader threads from ONE committed snapshot. All integers inside rows are big-endian. The proof of the rows is the separate `dnac_state_proof` method (legs 1..15 since this work; `NODUS_DNAC_STATE_PROOF_MAX_LEGS` 16 roots in a composition step, keys 1..128 bytes).

**Request** (the map of the other `dnac_*` queries with the session token; arguments map `"a"`): every key exactly once, an unknown key is skipped.

| Key | Type | Meaning and bound |
|---|---|---|
| `"t"` | uint | table, 1..7 (required) |
| `"after"` | byte string | tables 1..4 only, optional: the key of the last row received, exactly the table's key length (72 / 8 / 8 / 9 bytes; the first u64 in it — at offset 0, for table 4 at offset 1 after the param id byte — at most 2^63 − 1) |
| `"fps"` | array of byte strings | tables 5 and 7 only (required there): 1..128 strings of 64 bytes, strictly ascending |
| `"k"` | uint | table 6 only (required): segment number, at least 1 |

A key that does not belong to the table, or a missing one, is `NODUS_ERR_PROTOCOL_ERROR`.

**Response** `"r"`: `"h"` uint, the committed height of the snapshot; `"t"` uint; `"rows"` byte string, at most `NODUS_DNAC_STORAGE_ROWS_MAX_BYTES` = 1 105 920 bytes; `"more"` bool (true only for tables 1..4 when a further row exists; always false for 5, 6, 7).

| t | Rows | Row bytes | Length | Key for `"after"` |
|---|---|---|---|---|
| 1 | set members | epoch_start u64 ‖ node_fp 64 ‖ fail_streak u32 ‖ grace_until u64 | 84 | first 72 bytes of the row |
| 2 | set headers | epoch_start u64 ‖ set_hash 64 | 72 | first 8 bytes |
| 3 | segments | k u64 ‖ root 64 ‖ published_height u64 | 80 | first 8 bytes |
| 4 | chain config | param_id u8 ‖ new_value u64 ‖ effective_block u64 ‖ commit_block u64 ‖ proposal_nonce u64 | 33 | param_id ‖ effective_block, 9 bytes |
| 5 | registry | node_fp 64 ‖ payee_fp 64 ‖ bond u64 ‖ status u8 ‖ registered u64 ‖ exit u64 ‖ fail_streak u32 ‖ grace_until u64 (no key) | 165 | none; ascending by node_fp; a row that is not present is left out |
| 6 | block hashes | the P block hashes of segment k, in height order (P = 24 × epoch length = 17 280 at the shipped 720) | 64 × P in all, 1 105 920 in production | none |
| 7 | member keys | node_fp 64 ‖ node_pk 2592 | 2656 | none; as table 5 |

The bytes of tables 1..5 are the leaf preimages of the chain's roots without their tag or prefix byte; the client hashes what it received. Table 6 is answered only to a member of the storage set (set(H) or set(H−E)); any other asker gets `NODUS_ERR_RATE_LIMITED`. Errors: `NODUS_ERR_PROTOCOL_ERROR` (also, from an older node, the fixed text `NODUS_DNAC_UNKNOWN_METHOD_MSG` "unknown DNAC method"), `NODUS_ERR_NOT_FOUND` (table 6: the segment is not published, or a block hash of it is not held — never a part of the list), `NODUS_ERR_RATE_LIMITED`, `NODUS_ERR_INTERNAL_ERROR`.

**What the client checks before it uses a byte** (`nodus_dnac_storage_rows_decode`): `"h"`, `"t"`, `"rows"`, `"more"` each exactly once; `"t"` equals the request's; a whole number of rows; keys strictly ascending and above `"after"`; in tables 5 and 7 every row's fingerprint is one of those asked and the rows ascend (a row left out means "unknown", never "absent": only the trie proof shows absence); numbers inside the ranges of the leaf functions; table 6 exactly 64 × P bytes. Client calls: `nodus_dnac_storage_rows_request_encode`, `nodus_dnac_storage_rows_decode`, `nodus_client_dnac_storage_rows` (`nodus/include/nodus/nodus.h`). Admission: the node keeps a part of its read capacity for members and gives every member its own limit by key (`ARCHITECTURE.md` "Light storage node", fair admission).

### Node addresses request (`dnac_node_addrs`, Nodus 4001)

Added by the wallet node-list work (plan `docs/plans/approved/2026-12-29-wallet-node-list.md` section 7.1). A read-only tier-2 `dnac_*` query: a client that knows which nodes belong to the chain (the verified registry and member rows hold the SHA3-512 hash of each node's key) asks any node where those nodes can be reached. The answer is a hint, not a proof: the key check of the connection decides who is reached (`docs/plans/decisions/2026-09-25-web-wallet-nodus-send-transport.md`), so no signature travels. Wire definition: `nodus/include/nodus/nodus.h` ("dnac_node_addrs"); handler: `nodus_witness_handlers.c` `handle_dnac_node_addrs`.

**Request** (the map of the other `dnac_*` queries with the session token; arguments map `"a"`): `"fps"` exactly once, an array of 1 to 64 byte strings of 64 bytes (`NODUS_DNAC_NODE_ADDRS_MAX_FPS`), strictly ascending. An unknown key is skipped. Anything else (a repeated or missing `"fps"`, a wrong type, 0 or more than 64 entries, an entry that is not 64 bytes, a repeated or descending entry) is `NODUS_ERR_PROTOCOL_ERROR`.

**Response** `"r"`: a map of two keys.

| Key | Type | Meaning |
|---|---|---|
| `"h"` | uint | the committed height of the answering node |
| `"rows"` | array of 0..64 maps | one map for each hash the node can answer, in the order of the request (strictly ascending by `"fp"`) |

Each row is a map of three keys:

| Key | Type | Meaning |
|---|---|---|
| `"fp"` | byte string, 64 | one of the hashes asked |
| `"addr"` | text | `a.b.c.d:port`: the 4004 address of the signed address record the node holds for that key; dotted IPv4, port 1..65535 (at most 21 characters, `NODUS_DNAC_NODE_ADDR_CAP` 24 with the NUL) |
| `"web"` | uint | 1 when that node's own 4004 handshake announces a browser entry, otherwise 0 |

A hash is **left out** (it is "unknown", never "absent") when it is not in the bonded set (validators and storage-set members), when the node holds no signed record for it, when the record does not name the whole 64-byte hash (the first 32 bytes are only the node's ID on port 4004), or when the record's address is not a public IPv4 address with a port. `"web"` is 1 only when the NodeInfo field `rpc_address` of that node is exactly `wss://` + the IPv4 address of the row + `:443`; a node that is not connected to the answering node, an older node and a node without an entry all read 0, so there is no "has none" (`nodus_p2p_host_node_addr`, `nodus_p2p_host.c`). The answer is at most 64 rows of at most 102 bytes plus the envelope: the handler's buffer is `NODUS_NODE_ADDRS_FRAME_MAX` 6656 bytes.

**Who may ask, and the cost.** Every authenticated session; one unit of the session's budget of 300 units in 10 seconds (`nodus_chain_request_units`, `nodus_server.h`: only `dnac_spend` and `dnac_light_block` cost more). The work of the node is at most 64 look-ups in memory (a binary search of the bonded set and one look-up of the signed record, both by the ID in the hash), one read of the committed height, no signature and no database read of the rows. It is answered on the witness loop, not by the read service.

**Errors:** `NODUS_ERR_PROTOCOL_ERROR` (a malformed request; from an older node also the fixed text `NODUS_DNAC_UNKNOWN_METHOD_MSG` "unknown DNAC method"), `NODUS_ERR_INTERNAL_ERROR` (the committed height is unreadable, or the answer does not fit its buffer).

**What the client checks before it uses a byte** (`nodus_dnac_node_addrs_decode`, strict): `"h"` and `"rows"` each exactly once; every row has `"fp"`, `"addr"` and `"web"` exactly once with the right types; at most as many rows as hashes asked; every row's hash is one of those asked and the rows are in strictly ascending order; the address is a canonical dotted IPv4 with a port of 1..65535 (no leading zero, no space); any `"web"` other than 1 reads as 0; unknown keys are skipped; a failed check refuses the whole answer. The decoder does not judge whether the address is public: the caller checks again. Client calls: `nodus_dnac_node_addrs_request_encode`, `nodus_dnac_node_addrs_decode`, `nodus_client_dnac_node_addrs`, which returns `NODUS_CLIENT_ERR_METHOD_UNSUPPORTED` for a node that answers the unknown-method text (`nodus/include/nodus/nodus.h`).

**Where the announcement comes from.** A node whose settings hold `ws_port` and a dotted IPv4 `external_ip` writes `wss://<external_ip>:443` into `rpc_address` of its NodeInfo in the 4004 handshake; every other node leaves the field empty as before (`nodus_p2p_host_web_entry_text`). The field exists in the reference NodeInfo; nothing else in the handshake changes.

### Storage node reachability check (Nodus 4004 channel 0x74)

Added by the same work (plan section 6.3). Reference for the logic: libp2p AutoNAT v2 (commit 78e75c6f, `autonat/autonat-v2.md`); the bytes are ours. Channel `NODUS_REACH_CHANNEL` = 0x74 on the existing authenticated, encrypted 4004 connection; carried only by hosts built with `reach_channel`, so a node that does not list the channel is never sent a message on it. Integers big-endian; IPv4 travels as `::ffff:a.b.c.d` in 16 bytes (the address record's form). `tag16` = ASCII `NDS.REACH.v1` padded with zeros to 16 bytes; `id16` = the request id, 16 random bytes.

| Message | Direction | Bytes | Length |
|---|---|---|---|
| REQUEST | asker → checker | kind 0x01 ‖ tag16 ‖ id16 ‖ mode u8 ‖ port u16 | 36 |
| ANSWER | checker → asker | kind 0x02 ‖ id16 ‖ code u8 ‖ observed IP 16 ‖ port u16 (the port dialled, else zero) | 36 |
| NOTICE | checker → asker | kind 0x03 ‖ id16 ("I dial now") | 17 |
| READY | asker → checker | kind 0x04 ‖ id16 | 17 |
| DATA_REQUEST | checker → asker | kind 0x05 ‖ id16 ‖ number of bytes u32 ‖ observed IP 16 | 37 |
| DATA | asker → checker | kind 0x06 ‖ id16 ‖ 1 to 4096 bytes | 18 to 4113 |
| RECORD_REQUEST | any eligible peer → any node with 0x74 | kind 0x07 ‖ fingerprint 64 | 65 |
| RECORD_ANSWER | back | kind 0x08 ‖ fingerprint 64 ‖ found u8 ‖ signed address record 4768 (only when found = 1) | 66 or 4834 |

Modes: 0 = dial the address the checker sees for the asker's connection (the request's port must be non-zero; the checker accepts only port 4004 unless `addr_book_strict` is off); 1 = dial the address and port of the asker's own signed address record (the request's port must be 0; members of set(H) or set(H−E) only). Answer codes: 0 reached (the id was delivered and acknowledged), 1 no connection, 2 other identity, 3 busy (never to a member), 4 refused (address or port not allowed, the asker did not pay the dial data, or this node is no checker), 5 fault (also: connected with the right key but no acknowledgement), 6 no address record (mode 1: none held, or the asker is not a member). The decoder refuses, and the receiving node stops the peer (reason 0x74), for: any other length or kind, a wrong tag, a mode above 1, a mode-1 port other than 0, a mode-0 port of 0, a code above 6, a `found` byte above 1 or one that does not fit the length. The signed address record is the approved one, 4768 bytes = 141 + 4627 (`CMT_P2P_ADDR_REC_SIZE`).

**The check connection.** After NOTICE and READY the checker opens a NEW connection to the asker, runs the normal 4004 handshake pinned to the asker's key (it is outside the host's connection set; it never becomes a peer), and in place of NodeInfo sends DIALBACK = tag16 ‖ id16 (32 bytes). The asker compares the id with its open request to exactly this checker and answers ACK = the single byte 0x01 (1 byte); then both close. The checker answers on the old connection. When the address to dial has another IP than the one the checker observed, the checker first sends DATA_REQUEST (always 30 000 bytes) and waits for DATA chunks of at most 4096 bytes; an asker that pays (`pay_data`; a full node does, a light node does not) never sends more than 100 000 bytes for its request.

**Limits** (compiled): one open request per peer (a new one replaces the old); a non-member is served once in 60 s; 8 dial places for members and 2 for everyone else; the queue holds 2048 requests; at most 16 check connections at once; 5 s for one check connection, READY within 5 s of NOTICE, the asker's window 8 s after READY; a failed dial (codes 1, 2) in mode 1 is repeated after ⌊E/4⌋ blocks, at most 3 dials for one recorded address and 6 for one member in an epoch; one RECORD_REQUEST per peer per second; the receive capacity of the channel is 4834 bytes (`NODUS_REACH_MSG_MAX`). The asker's verdict needs at least 4 different verified validators or pins that reached the same address and port (or reported codes 1 or 2 for it); everything else is unknown. A record received is accepted only through `cmt_p2p_addrbook_add_signed` (key, chain, signature, higher sequence number), so the node that passes it on is not trusted. Source: `nodus/src/net/nodus_p2p_reach_wire.h`, `nodus_p2p_reach.h`; behaviour: `nodus/docs/ARCHITECTURE.md` "Light storage node".

### Salt Agreement Protocol (per-contact DHT outbox privacy)

Agrees and stores a per-contact-pair 32-byte salt (used to derive the DM outbox
DHT key, keeping it unlinkable without knowing both parties) at a deterministic
DHT key `SHA3-512(min(fp_a,fp_b) + ":" + max(fp_a,fp_b) + ":salt_agreement")`.
Dual-encrypted (once per party) with a Dilithium5 signature over the data
portion. `dht/shared/dht_salt_agreement.c`, `dht/shared/dht_salt_agreement.h`.

```
+-----------------------------------------------------------------------------+
|                    SALT AGREEMENT PACKET, v1                                |
+--------+--------+-----------------------------------------------------+
| Offset |  Size  | Field                                               |
+--------+--------+-----------------------------------------------------+
|   0    |    2   | version = 1 (uint16_t, network byte order)          |
|   2    |   64   | entry[0].fingerprint (lower of the two, binary)     |
|  66    | 1628   | entry[0].gek_enc (round-3 KEM ct[1568] || nonce[12] || tag[16] || enc_salt[32]) |
| 1694   |   64   | entry[1].fingerprint (higher of the two, binary)    |
| 1758   | 1628   | entry[1].gek_enc                                    |
| 3386   |  var   | dilithium5_signature over bytes [0, 3386)           |
+--------+--------+-----------------------------------------------------+

  SALT AGREEMENT PACKET, v2 (KEM Faz 1, 2026-09-23)
  Same layout, each entry gains a 1-byte alg field between fingerprint and
  the encrypted blob:
+--------+--------+-----------------------------------------------------+
|   0    |    2   | version = 2                                         |
|   2    |   64   | entry[0].fingerprint                                |
|  66    |    1   | entry[0].alg (2 = round-3, 3 = ML-KEM-1024)         |
|  67    | 1628   | entry[0].gek_enc                                    |
| 1695   |   64   | entry[1].fingerprint                                |
| 1759   |    1   | entry[1].alg                                        |
| 1760   | 1628   | entry[1].gek_enc                                    |
| 3388   |  var   | dilithium5_signature over bytes [0, 3388)           |
+--------+--------+-----------------------------------------------------+
```

**Faz 1 status (D7, M1 delta 1 — ORCHESTRATOR decision): v2 is DEFINED but
NOT EMITTED.** The v2 packet layout above, `salt_agreement_publish_v2()` and
`salt_agreement_fetch_v2()` exist and are unit-tested, but neither is called
from any production code path — the two real callers
(`dna_engine_contacts.c`, `dna_engine_listeners.c`) still call the v1-only
`salt_agreement_publish()`/`salt_agreement_fetch()` exclusively. Reason: the
tiebreak picks the lowest SHA3 hash over the salts each party could decrypt;
a Faz-0 device of the SAME identity (an accepted mixed-device state, K1)
cannot decrypt any v2 value and discards them all, so the two parties would
compute the tiebreak over different candidate sets and could pick DIFFERENT
salts — the only Faz-1 surface where a mixed read set changes a
deterministic AGREEMENT (not just a decode failure on one blob). The `_v2`
entry points are the Faz-2 hook, wired only once every device of an
identity is expected to have an ML-KEM key.
<!-- was, until M1 delta 1 (D7): "v2 gate: published ONLY when BOTH parties
have a published ML-KEM key (own file + the contact's cache entry);
otherwise the unchanged v1 packet is published." That description matches
the *_v2 functions' own internal logic but was never wired to any caller —
see above. -->
The signature covers the data portion exactly as in v1 — only its length
changes when v2 IS used. `salt_agreement_publish()`/`salt_agreement_fetch()`
keep their original signatures (v1-only, unchanged); `salt_agreement_publish_v2()`/
`salt_agreement_fetch_v2()` add the ML-KEM pubkey/privkey parameters.

---

## Appendix B: Protocol Cross-Reference

| Protocol | Depends On | Used By |
|----------|------------|---------|
| **Seal** | ML-KEM-1024 (Kyber1024 round-3 legacy fallback), ML-DSA-87, AES-256-GCM | Spillway, Nexus |
| **Spillway** | Seal, Atlas | P2P Transport |
| **Anchor** | ML-DSA-87, Atlas | DHT Keyserver |
| **Atlas** | SHA3-512 | All DHT operations |
| **Nexus** | Seal, AES-256 | Group Messaging |

## Appendix C: Security Properties

| Protocol | Confidentiality | Integrity | Authentication | Forward Secrecy |
|----------|-----------------|-----------|----------------|-----------------|
| **Seal** | AES-256-GCM | GCM tag + signature | Dilithium5 | Per-message DEK |
| **Spillway** | Inherits Seal | Signed DHT puts | DHT signatures | Per-message |
| **Anchor** | Public data | Dilithium5 signature | Self-signed | N/A |
| **Nexus** | AES-256-GCM | GCM tag | Group membership | Key rotation |

---

## 9. Call Signaling Protocol

*Post-quantum 1:1 call control (Faz A). Media (audio) is Faz B.*

### 9.1 Overview

Call control is a typed-JSON message carried inside a normal **Seal** envelope (§2), so it
inherits PQ E2E encryption, Dilithium5 identity, and Spillway offline queueing for free. A call
is negotiated as a small state machine and never touches consensus (`state_root`).

The Seal plaintext body is the UTF-8 JSON below (the same "typed JSON in message body" pattern
as media references). On updated clients the receive-path router intercepts
`"type":"call_signal"` bodies and never renders them as chat text.

### 9.2 Signal body (canonical, fixed field order)

```
{"type":"call_signal","v":1,"call":"<32 hex = 16B call_id>","sig":"<base64 Dilithium5>",
 "seq":<u32>,"kind":"INVITE|RINGING|ACCEPT|REJECT|BUSY|END"<,per-kind fields>}
```

| Kind | Extra fields |
|------|--------------|
| `INVITE` | `"caller":"<128 hex fp>"`, `"eph_pk":"<base64 1568B pk, of alg>"`, `"alg":1` (KEM Faz 1, OMITTED when 0/round-3), `"cap":{...}` |
| `ACCEPT` | `"eph_ct":"<base64 1568B>"`, `"static_ct":"<base64 1568B>"` |
| `REJECT` / `BUSY` / `END` | `"reason":<int>` |
| `RINGING` | (base fields only) |

**`alg` (KEM Faz 1, 2026-09-23).** The caller emits `"alg":1` in the INVITE
ONLY when the callee has a published ML-KEM-1024 key (checked via the
keyserver cache); when absent, an old parser defaults to 0 (round-3) —
byte-identical wire output to before this field existed, so this is not a
breaking change. The caller mints its ephemeral keypair with that same alg;
ACCEPT encapsulates BOTH the ephemeral and the callee's static key with the
INVITE's alg (ACCEPT carries no `alg` field of its own — both sides already
agree on it from the INVITE).

**Signature (`sig`).** Computed by Dilithium5 over the body bytes with an **empty** `"sig":""`
slot, then base64-spliced into that slot. Verification runs over the exact received bytes
(blank the sig value, verify) — never re-serializing — so it is immune to JSON-encoder
differences. Both INVITE and ACCEPT are signed. This inner signature is load-bearing: the
direct-message receive path does not verify Seal's own signature, so `sig` is what binds
`eph_pk` and the ACCEPT ciphertexts to the caller/callee identity. Verified against the pubkey
fetched for the dialed fingerprint, asserting `fp == SHA3-512(pk)`.

### 9.3 Per-call key agreement (K_call)

The caller mints a per-call **ephemeral** keypair (in the signed INVITE) — round-3 Kyber1024 by
default, or ML-KEM-1024 when the callee has published one (`"alg":1`, KEM Faz 1, §9.2). The callee
encapsulates to both the ephemeral pk and the caller's static pk (from the DHT profile), with
THAT SAME alg, returning `eph_ct` + `static_ct` in the signed ACCEPT. Both sides derive:

```
K_call = HKDF-SHA3-256(
    salt = caller_fp[0:32] || callee_fp[0:32],
    ikm  = ss_eph || ss_static,
    info = "dna-call-v1" || call_id || SHA3-512(eph_pk)[0:32])   -> 32 bytes
```

Forward secrecy comes from destroying `ss_eph` (and the ephemeral secret key) at teardown; the
static secret adds identity depth without weakening it. No new primitive — HKDF-SHA3-256 is the
audited `hkdf_sha3_256` (RFC 5869). `K_call` keys the media circuit in Faz B.

### 9.4 State machine

`INVITE → RINGING → ACCEPT | REJECT | TIMEOUT | BUSY → (ACTIVE) → END`. The media circuit is
opened only after a verified ACCEPT; the callee accepts the inbound circuit only via a one-shot,
windowed consent gate keyed on the caller's fingerprint (no nodus wire change). Non-contacts
cannot ring (contacts-only by default). Glare (simultaneous mutual INVITE) resolves to the lower
raw 16-byte `call_id`.

**Source:** `src/api/engine/dna_call_crypto.{c,h}`, `dna_call_fsm.{c,h}`, `dna_call_orch.{c,h}`.
See `docs/functions/calls.md`.

---

**Maintained by:** DNA Connect Team
**Repository:** https://github.com/nocdem/dna
