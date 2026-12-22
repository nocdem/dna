# DHT Storage Model

> **2026-12-22:** this document describes the retired messenger on the old DHT (values with `put`, `get`, `get_all`, `listen`). That DHT was replaced by a Kademlia DHT with signed records and different client messages (`dput`, `dget`); the present text is [../../nodus/docs/DHT.md](../../nodus/docs/DHT.md). The body below is not updated.

**Last Updated:** 2026-08-27 (constants/salt pass)
**Version:** Library v0.11.18 | Nodus v0.19.19
**Status:** Verified from source code (2026-04-10); constants re-verified 2026-08-27

This document describes how each data type in DNA Connect is stored on the Nodus DHT network. It covers key derivation, bucket strategies, serialization formats, TTLs, ownership models, and sync patterns.

**Source of truth:** The actual C source files listed in each section. This document summarizes their behavior.

---

## Table of Contents

1. [Overview](#1-overview)
2. [Direct Messages (DM)](#2-direct-messages-dm)
3. [Group Messages](#3-group-messages)
4. [Wall Posts](#4-wall-posts)
5. [Channels](#5-channels)
6. [Follow List](#6-follow-list)
7. [Media Storage](#7-media-storage)
8. [Debug Log Inbox](#8-debug-log-inbox)
9. [DNAC (DNA Chain)](#9-dnac-dna-chain)
10. [Comparison Table](#10-comparison-table)
11. [Common Patterns](#11-common-patterns)
12. [Source File Reference](#12-source-file-reference)

---

## 1. Overview

The DHT-backed data types below use the `nodus_ops` abstraction layer
(`dht/shared/nodus_ops.c`); this is not a description of all local persistent
data. Ordinary DHT values use individual PUTs (up to 4 MiB per value). Media
uses a separate chunked `m_put` protocol, described in §7.

### Storage Strategies Used

| Strategy | Description | Used By |
|----------|-------------|---------|
| **Daily Bucket** | Key includes a day number or UTC date. Each day has its own key; expiration depends on the value type. | DM, Group Messages, Wall Posts, Channel Posts, Channel Index |
| **Single Key** | Metadata or entity data has one key; updates can read-modify-write that value. | Wall metadata, Channel Metadata |
| **Single-Owner** | Only one identity writes to the key. | DM outbox, Wall posts, Channel metadata |
| **Multi-Owner** | Multiple identities write to the same key with different `value_id`. Retrieved via `nodus_ops_get_all()`. | Group messages, Wall comments, Channel posts, Channel index |

### DHT Key Derivation

All string keys are hashed to SHA3-512 internally by `nodus_ops_put_str()` / `nodus_ops_get_str()`. The string key formats shown below are the **pre-hash** inputs.

---

## 2. Direct Messages (DM)

**Source:** `dht/shared/dht_dm_outbox.c`, `dht/shared/dht_dm_outbox.h`

### Strategy: Daily Bucket, Single-Owner

Each sender maintains their own outbox for each recipient, partitioned by day.

### Key Format

```
<sender_fp>:outbox:<recipient_fp>:<day_bucket>
```

With per-contact salt (REQUIRED since CORE-04 / v0.9.196 — `salt == NULL` returns -1, no unsalted fallback):
```
<sender_fp>:outbox:<recipient_fp>:<day_bucket>:<salt_hex>
```

Where:
- `sender_fp` / `recipient_fp` = 128-char hex SHA3-512 fingerprint
- `day_bucket` = `unix_timestamp / 86400` (integer days since epoch)
- `salt_hex` = 64-char hex of 32-byte per-contact salt (REQUIRED)

### Properties

| Property | Value |
|----------|-------|
| **TTL** | 7 days (604,800 seconds) |
| **Owner model** | Single-owner (sender writes their own outbox) |
| **Serialization** | Custom binary format (v2) |
| **Max per bucket** | 50 messages (DoS prevention) |
| **Dedup** | By `seq_num` within bucket |
| **Local cache** | 64 entries, 60-second TTL, in-memory |

### Binary Serialization Format (v2)

```
[4-byte count (network order)]
For each message:
  [4-byte magic 0x444E414D (network order)]
  [1-byte version (2)]
  [8-byte seq_num (2×4 network order)]
  [8-byte timestamp (2×4 network order)]
  [8-byte expiry (2×4 network order)]
  [2-byte sender_len (network order)]
  [2-byte recipient_len (network order)]
  [4-byte ciphertext_len (network order)]
  [sender string (variable)]
  [recipient string (variable)]
  [ciphertext bytes (variable)]
```

### Sync Strategy

| Mode | Days Fetched | Use Case |
|------|-------------|----------|
| **Recent** | yesterday, today, tomorrow (3 days) | Periodic sync while app is running |
| **Full** | today-6 to today+1 (8 days) | Login after extended offline |

- Clock skew tolerance: ±1 day (tomorrow always included)
- All contacts synced in parallel via thread pool (`threadpool_map`)
- The foreground heartbeat checks UTC day changes every 10 ticks (600 seconds
  of configured intervals plus work); rotation is not an exact midnight timer
  (`dht_dm_outbox_check_day_rotation`)

### ACK System

Delivery confirmation uses a separate key:
```
<recipient_fp>:ack:<sender_fp>:<salt_hex>     (salt REQUIRED since v0.9.196)
```
- Value: 8-byte big-endian timestamp
- TTL: 30 days (`DHT_ACK_TTL`)
- Recipient publishes ACK after fetching messages
- Sender listens for ACK to update message status to RECEIVED

### Outbox Flush

`messenger_flush_recipient_outbox()` rebuilds a replacement blob from the local
unacknowledged outgoing rows (`PENDING=0`, `SENT=1`, `FAILED=3`), retaining published
rows until acknowledgement (`RECEIVED=2`). It builds every selected row before
PUT; an encoding/build failure aborts without publishing a partial blob or marking
rows SENT. This avoids fetching and appending to a remote blob; it is not a proof
that every concurrent scheduling race is impossible.

The inclusion and failure behavior above reflects parent repairs verified locally
on 2026-11-13: the actual database retention regression and shared-library flush
regression passed together (2 tests, 10 cases). This is not a live delivery check.

---

## 3. Group Messages

**Source:** `dht/client/dna_group_outbox.c`, `dht/client/dna_group_outbox.h`

### Strategy: Daily Bucket, Multi-Owner

All group members write to the same DHT key using different `value_id` values. Each sender's messages are stored in their own slot at the shared key.

### Key Format

```
dna:group:<group_uuid>:out:<day_bucket>:<salt_hex>
```

Where:
- `group_uuid` = UUID v4 (36 chars)
- `day_bucket` = `unix_timestamp / 86400`
- `salt_hex` = 64-char hex of the per-group 32-byte salt (CORE-04, REQUIRED — distributed in the owner-signed IKP v2)

### Properties

| Property | Value |
|----------|-------|
| **TTL** | 7 days (604,800 seconds) |
| **Owner model** | Multi-owner (all members write to same key) |
| **Serialization** | JSON |
| **Encryption** | AES-256-GCM with GEK (Group Encryption Key) |
| **Signature** | Dilithium5 over `message_id + timestamp_ms + ciphertext` |
| **Max text** | 8,192 characters per message |
| **Message ID** | `<sender_fp>_<group_uuid>_<timestamp_ms>` |
| **SQLite tables** | `group_messages`, `group_sync_state` |

### Multi-Owner Pattern

```
DHT Key: dna:group:<uuid>:out:<day>
  ├── value_id=Alice  →  [Alice's messages for this day]
  ├── value_id=Bob    →  [Bob's messages for this day]
  └── value_id=Carol  →  [Carol's messages for this day]
```

Retrieved via `nodus_ops_get_all_str()` which returns all values at the key.

### Sync Strategy

| Mode | Days Fetched | Trigger |
|------|-------------|---------|
| **Recent** | yesterday, today, tomorrow (3 days) | Last sync < 3 days ago |
| **Full** | today-6 to today+1 (8 days) | Last sync > 3 days ago or first sync |
| **Smart** | Automatic selection | `dna_group_outbox_sync()` checks `group_sync_state` |

- Day content hash cache: skips unchanged days (bandwidth optimization)
- Dedup by `message_id` against `group_messages` SQLite table
- The same foreground heartbeat detects UTC day changes every 10 ticks;
  group listener rotation is not an exact midnight timer
  (`dna_group_outbox_check_day_rotation`)

### Encryption Flow

```
Plaintext → AES-256-GCM(GEK) → Ciphertext + Nonce(12B) + Tag(16B)
                                  + Dilithium5 Signature
                                  + GEK version number
```

---

## 4. Wall Posts

**Source:** `dht/client/dna_wall.c`, `dht/client/dna_wall.h`

### Strategy: Daily Buckets and Metadata, Single-Owner

Each UTC date has a JSON post bucket. A separate metadata key lists the
dates and tracks the total post count.

### Key Format

**Wall daily buckets (v0.9.141+):**
```
dna:wall:<fingerprint>:<YYYY-MM-DD>    (per-day bucket)
dna:wall:meta:<fingerprint>            (meta: list of days with posts)
```

**Wall comments (per post):**
```
dna:wall:comments:<post_uuid>
```

### Properties

| Property | Value |
|----------|-------|
| **TTL** | Current wall buckets and metadata are EXCLUSIVE values with TTL 0 (no automatic expiry); older ephemeral buckets retained their original 30-day TTL |
| **Owner model** | Single-owner (wall buckets + meta), Multi-owner (comments) |
| **Serialization** | JSON array (buckets), JSON object (meta) |
| **Signature** | Each post signed with Dilithium5 |
| **Max posts** | 50 per user according to metadata; a new post is rejected when that total is reached |
| **Max text** | Non-empty text shorter than 2,048 bytes (`strlen` bound) |
| **Image support** | `image_json` field (v0.7.0+), base64-encoded |
| **Load APIs** | `dna_wall_load` aggregates the dates listed in metadata; `dna_wall_load_day` requests one date |
| **Meta format** | `{"days":["YYYY-MM-DD",...],"total":N,"updated":epoch}` |

### JSON Format

```json
[
  {
    "uuid": "xxxxxxxx-xxxx-4xxx-xxxx-xxxxxxxxxxxx",
    "author": "<128-char fingerprint>",
    "text": "Post content",
    "ts": 1710000000,
    "img": { ... },
    "sig": "<base64 Dilithium5 signature>"
  }
]
```

### Signing Payload

```
uuid_bytes + text_bytes + timestamp_be(8 bytes) [+ SHA3-512(image_json) if present]
```

Image hash is appended only when `image_json` is non-empty, maintaining backward compatibility with older clients.

### CRUD Operations

Wall updates operate on the affected daily bucket:

1. **Post**: Load today's bucket, check the metadata total, append, publish the bucket and update metadata.
2. **Delete**: Select the date from the post timestamp (today if absent), remove the post from that bucket, republish it and update metadata.
3. **Load**: Read one requested date or aggregate the dates listed in metadata.

At a metadata total of 50 posts, both text and image post paths return `-5`;
they do not evict the oldest post to make room.

### Wall Comments

Comments use the multi-owner pattern:
- Each commenter writes their own value at `dna:wall:comments:<post_uuid>`
- Retrieved via `nodus_ops_get_all()` (all commenters' values)
- Single-level threading via `parent_comment_uuid`
- Max body: 2,000 characters
- TTL: 30 days

---

## 5. Channels

**Source:** `dht/client/dna_channels.c`, `dht/client/dna_channels.h`

### Strategy: 3 Namespaces with Mixed Patterns

Channels use three separate DHT key namespaces, each with different storage characteristics.

### 5.1 Channel Metadata

```
dna:channels:meta:<uuid>
```

| Property | Value |
|----------|-------|
| **Bucket** | None (single key) |
| **Owner model** | Single-owner (only creator can update) |
| **Serialization** | JSON |
| **TTL** | 30 days |

Contains: name, description, creator fingerprint, created_at, is_public, deleted flag, signature.

### 5.2 Channel Posts

```
dna:channels:posts:<uuid>:<YYYYMMDD>
```

| Property | Value |
|----------|-------|
| **Bucket** | Daily (`YYYYMMDD` date string format) |
| **Owner model** | Multi-owner (any member can post) |
| **Serialization** | JSON |
| **TTL** | 30 days |
| **Max post body** | 4,000 characters |
| **Fetch range** | Default 3 days back, max 30 days |

### 5.3 Public Channel Index

```
dna:channels:idx:<YYYYMMDD>
```

| Property | Value |
|----------|-------|
| **Bucket** | Daily (`YYYYMMDD` date string format) |
| **Owner model** | Multi-owner (each channel creator registers) |
| **Serialization** | JSON |
| **TTL** | 30 days |
| **Browse range** | Default 7 days back, max 30 days |

Contains lightweight entries: channel UUID, name, description preview (127 chars), creator fingerprint, created_at.

### Date Format Note

Channels use `YYYYMMDD` string dates (e.g., `20260311`) for daily buckets, while DM and Group Messages use integer day numbers (`unix_timestamp / 86400`, e.g., `20529`). Both achieve the same daily partitioning but with different key formats.

---

## 6. Follow List

**Source:** `dht/client/dht_followlist.c`, `dht/client/dht_followlist.h`

### Strategy: Single Key, Single-Owner

Each identity stores their follow list under a single DHT key.

### Key Format

```
<fingerprint>:followlist
```

### Properties

| Property | Value |
|----------|-------|
| **Expiry** | EXCLUSIVE DHT value has no automatic expiry; the signed blob carries a default 7-day expiry that fetch enforces |
| **Owner model** | Single-owner (identity writes its own follow list) |
| **Serialization** | FLST binary blob containing signed, self-encrypted JSON with a `following` array |
| **Encryption** | Publisher uses the owner's Kyber1024 key through the raw Seal API |
| **Local DB** | `following_db.c/h` (SQLCipher-encrypted) |

---

## 7. Media Storage

**Source:** `src/api/engine/dna_engine_media.c`

### Strategy: Content-Addressed Binary Blobs on Nodus

Media files (images, avatars) are stored as binary blobs on Nodus using content-addressed keys (SHA3-512 hash of content).

### Properties

| Property | Value |
|----------|-------|
| **Storage** | `nodus_ops_media_put()` — 512 KiB upload chunks; server total-size ceiling 64 MiB, protocol chunk ceiling 4 MiB, at most 256 chunks |
| **Key** | Content hash (SHA3-512 of data) |
| **Encryption** | Caller supplies already-encrypted bytes when `encrypted` is true; this upload API does not encrypt them |
| **TTL** | Non-zero seconds supplied by caller; server rejects zero |

---

## 8. Debug Log Inbox

**Source:** `src/api/engine/dna_debug_log_wire.c`, `src/api/engine/dna_engine_debug_log.c`

### Strategy: Content-Addressed, Encrypted

Debug logs are hybrid-encrypted (Kyber1024 + AES-256-GCM) and delivered via DHT to the developer's inbox key.

### Key Derivation

```
SHA3-512("dna-debug-inbox" || receiver_fp_raw) → 64-byte DHT key
```

### Properties

| Property | Value |
|----------|-------|
| **TTL** | 1 hour |
| **Encryption** | Kyber1024 KEM + AES-256-GCM (hybrid E2E) |
| **Sanitization** | Mnemonic/keys/credentials scrubbed before encryption |
| **Receiver** | Developer identity (Kyber public key from DHT) |

---

## 9. DNAC (DNA Chain)

DNAC uses **witness-based BFT consensus**, not DHT storage. Transactions and UTXOs are stored in `witness_<chain_id>.db` on each Nodus witness node, replicated via the BFT protocol on TCP 4004.

DNAC does not use DHT PUT/GET for ledger data. The relationship with Nodus is that the witness server is embedded in `nodus-server`, and the DNAC client SDK connects via the Nodus client SDK to interact with witnesses.

---

## 10. Comparison Table

| Data Type | Daily Bucket | Owner Model | TTL | Serialization | Max Size/Count | Encryption |
|-----------|:------------:|:-----------:|:---:|:-------------:|:--------------:|:----------:|
| **DM** | Yes (`epoch/86400`) | Single | 7d | Binary (custom) | 50 msg/bucket | E2E (Kyber+AES) |
| **Group Messages** | Yes (`epoch/86400`) | Multi | 7d | JSON | 8,192 char/msg | GEK (AES-256-GCM) |
| **Wall Posts** | Yes (`YYYY-MM-DD`) | Single | No automatic expiry (EXCLUSIVE) | JSON buckets + metadata | 50 posts/user metadata gate | None (signed) |
| **Wall Comments** | No | Multi | 30d | JSON | 2,000 char/comment | None (signed) |
| **Channel Meta** | No | Single | 30d | JSON | 1 channel | None (signed) |
| **Channel Posts** | Yes (`YYYYMMDD`) | Multi | 30d | JSON | 4,000 char/post | None (signed) |
| **Channel Index** | Yes (`YYYYMMDD`) | Multi | 30d | JSON | N entries | None |
| **Follow List** | No | Single | Default 7d embedded expiry; DHT EXCLUSIVE | FLST blob with encrypted JSON | N fingerprints | Owner self-encryption (Kyber+AES Seal) |
| **Media Blobs** | No | Single | Non-zero | Binary, media chunks | 64 MiB total ceiling | Caller-provided encrypted bytes, if requested |
| **Debug Log** | No | Single | 1h | Binary | N/A | E2E (Kyber+AES) |

### Key Observations

- **Value versus media storage**: ordinary values are individual PUTs of at most 4 MiB; media uses its separate chunked protocol.
- **Daily buckets versus metadata**: Messages and wall posts use daily buckets; wall metadata uses a separate single key.
- **Multi-owner via value_id**: Nodus stores multiple values per key (one per writer's `value_id`). `nodus_ops_get_all()` retrieves all writers' values.
- **Expiration depends on value type**: Ephemeral values expire after their TTL; EXCLUSIVE wall buckets and metadata do not expire automatically.

---

## 11. Common Patterns

### 11.1 Daily Bucket Pattern

Used by: DM, Group Messages, Wall Posts, Channel Posts, Channel Index.

```
Key = prefix + entity_id + day_number
Day = unix_timestamp / 86400

Sync recent:  [yesterday, today, tomorrow]     → 3 GET calls
Sync full:    [today-6 ... today+1]            → 8 GET calls
```

**Why daily buckets?**
1. **Size control**: Prevents any single DHT value from growing unbounded
2. **Automatic cleanup**: TTL expires old days without manual pruning
3. **Clock skew tolerance**: Fetching ±1 day handles timezone/clock differences
4. **Efficient sync**: Only fetch days that might have new data

**Listener rotation**: At midnight UTC, cancel old listener, subscribe to new day's key. Sync previous day to catch stragglers.

### 11.2 Single Key Pattern

Used by: Wall metadata, Channel Metadata.

```
Key = prefix + entity_id

Write: GET existing → modify → PUT entire blob
```

Appropriate when:
- The individual value has an application-defined bound
- Updates are infrequent
- Read-modify-write race is acceptable

### 11.3 Multi-Owner Pattern

Used by: Group Messages, Wall Comments, Channel Posts, Channel Index.

```
DHT Key: shared_key
  ├── value_id=writer_A  →  [writer A's data]
  ├── value_id=writer_B  →  [writer B's data]
  └── value_id=writer_C  →  [writer C's data]
```

- Each writer uses their identity's `value_id` (derived from Dilithium5 public key)
- `nodus_ops_get_all()` retrieves all writers' values at once
- No coordination needed between writers — each manages their own slot

### 11.4 Salt-Based Privacy (DM + Groups)

DM keys carry a REQUIRED per-contact salt, group outbox keys a REQUIRED per-group salt (CORE-04, v0.9.196+):
```
sender_fp:outbox:recipient_fp:day:SALT_HEX
dna:group:<uuid>:out:<day>:SALT_HEX
```

Without salt, anyone who knows both fingerprints (or the group UUID) could derive the key and monitor message activity (not content — it's encrypted). The 32-byte salt makes the key unpredictable to third parties. The pre-CORE-04 unsalted fallback branches were deleted — `salt == NULL` is an error, not a legacy path.

---

## 12. Source File Reference

| Component | Source File | Header |
|-----------|-----------|--------|
| DM Outbox | `dht/shared/dht_dm_outbox.c` | `dht/shared/dht_dm_outbox.h` |
| DM Offline Queue | `dht/shared/dht_offline_queue.c` | `dht/shared/dht_offline_queue.h` |
| Group Outbox | `dht/client/dna_group_outbox.c` | `dht/client/dna_group_outbox.h` |
| Wall Posts | `dht/client/dna_wall.c` | `dht/client/dna_wall.h` |
| Wall Comments | `dht/client/dna_wall_comments.c` | (in `dna_wall.h`) |
| Channels | `dht/client/dna_channels.c` | `dht/client/dna_channels.h` |
| Follow List | `dht/client/dht_followlist.c` | `dht/client/dht_followlist.h` |
| Media Upload | `src/api/engine/dna_engine_media.c` | `include/dna/dna_engine.h` |
| Debug Log | `src/api/engine/dna_debug_log_wire.c` | `src/api/engine/dna_debug_log_wire.h` |
| Nodus Ops | `dht/shared/nodus_ops.c` | `dht/shared/nodus_ops.h` |

### Related Documentation

- **[DHT_SYSTEM.md](DHT_SYSTEM.md)** — DHT architecture, bootstrap, key derivation
- **[MESSAGE_SYSTEM.md](MESSAGE_SYSTEM.md)** — Message encryption, format, lifecycle
- **[ARCHITECTURE_DETAILED.md](ARCHITECTURE_DETAILED.md)** — Overall system architecture
- **[PROTOCOL.md](PROTOCOL.md)** — Wire formats (Seal, Spillway, Anchor)

---

**Priority:** When adding new data types to DHT storage, follow the daily bucket pattern for time-series data and the single key pattern for entity-centric data. Use multi-owner when multiple identities need to write to the same logical entity.
