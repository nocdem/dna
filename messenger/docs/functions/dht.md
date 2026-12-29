# DHT Functions

**Directory:** `dht/`

Domain-layer DHT wrappers used by the messenger for offline messaging, groups, profiles, contact lists, keyserver lookups, wall posts, and media.

> **Architectural note:** raw DHT primitives (`dht_put`, `dht_get`, `dht_context_*`, `dht_singleton_*`, `dht_value_storage_*`, `dht_chunked_*`, `dht_publish_queue_*`, `dht_bootstrap_discovery_*`, `dht_identity_*`) **no longer live in messenger**. The DHT layer is provided by **Nodus**, a purpose-built post-quantum Kademlia DHT (repo root: `/opt/dna/nodus/`). Messenger talks to Nodus through `nodus_ops_*` (Section 12 below); the domain wrappers in this file sit on top of that.
>
> - Need PUT/GET on an arbitrary key? Use `nodus_ops_put()` / `nodus_ops_get()` from `dht/shared/nodus_ops.h`.
> - Need LISTEN on a key? Use `nodus_ops_listen()` / `nodus_ops_listen_v2()`.
> - Need chunked large values / media? Use `nodus_ops_media_put()` / `nodus_ops_media_get()` (replaces the removed `dht_chunked_*`).
>
> **2026-12-22:** the three pointers above and the sections 9 to 13 describe the retired messenger and its `nodus_ops_*` layer over the old client calls (`put`, `get`, `get_all`, `get_batch`, `cnt_batch`, `listen`, media), which were removed from the Nodus client together with the old DHT. The present client calls, `dput` and `dget`, and the records are in section 15 below and in `nodus/docs/DHT.md`.

---

## 9. DHT Core wrappers

**Directory:** `dht/core/`

### 9.1 DHT Listen Helpers — REMOVED

`dht_listen.h` no longer exists: `dht_listen`, `dht_listen_ex` and `dht_cancel_listen` have no definition in the tree (only source comments still name them). Use `nodus_ops_listen()` / `nodus_ops_listen_v2()` (Section 12).

### 9.2 DHT Keyserver (`dht_keyserver.h`)

| Function | Description |
|----------|-------------|
| `int dht_keyserver_publish(const char *fingerprint, const char *name, const uint8_t *dilithium_pubkey, const uint8_t *kyber_pubkey, const uint8_t *dilithium_privkey, const char *wallet_address, const char *eth_address, const char *sol_address, const char *trx_address, const uint8_t *mlkem_pubkey)` | Publish identity to DHT. **CHANGED (KEM Faz 1):** gained trailing `mlkem_pubkey` (nullable — NULL if the identity has not migrated). Callers: `keygen.c:595` (passes local `identity.mlkem` ek when present), `keys.c:110` (passes NULL — predates ML-KEM, no local key available at that call site) |
| `int dht_keyserver_publish_alias( const char *name, const char *fingerprint )` | Publish name → fingerprint alias |
| `int dht_keyserver_lookup( const char *name_or_fingerprint, dna_unified_identity_t **identity_out )` | Lookup identity by name or fingerprint |
| `int dht_keyserver_update(const char *identity, const uint8_t *new_dilithium_pubkey, const uint8_t *new_kyber_pubkey, const uint8_t *new_dilithium_privkey, const uint8_t *mlkem_pubkey)` | Update public keys (version-bump re-sign). **CHANGED (KEM Faz 1):** gained trailing `mlkem_pubkey` (nullable). Previously had ZERO callers in-tree; its first caller is the KEM Faz 1 migration path (`dna_engine_identity.c`, `dna_kem_f1_migrate_to_mlkem`) — passes the identity's OWN current Dilithium/Kyber pubkeys as "new" (no rotation, fingerprint unchanged) plus the freshly-derived `mlkem_pubkey`. Returns -2 if the identity has no published record yet (via its internal `dht_keyserver_lookup`) — the migration path treats that as non-fatal ("will attach on next normal publish") |
| `int dht_keyserver_reverse_lookup(const char*, char**)` | Reverse lookup by fingerprint. Returns 0+name on success, -2 if no name, -3 if verification failed. `*identity_out` is NULL on any failure. |
| `void dht_keyserver_reverse_lookup_async(const char*, void(*)(char*, void*), void*)` | Async reverse lookup. Callback receives NULL identity on any failure. |
| `bool dht_keyserver_is_valid_registered_name(const char*)` | Rejects NULL/empty/overlong/fingerprint-format strings. Used as invariant check by reverse_lookup and as migration guard for stale caches. |

### 9.3 DNA Name System (`dht_keyserver.h`)

| Function | Description |
|----------|-------------|
| `void dna_compute_fingerprint(const uint8_t*, char*)` | Compute SHA3-512 fingerprint |
| `int dna_register_name( const char *fingerprint, const char *name, const char *tx_hash, const char *network, const uint8_t *dilithium_privkey )` | Register DNA name |
| `int dna_update_profile(const char *fingerprint, const dna_profile_t *profile, const uint8_t *dilithium_privkey, const uint8_t *dilithium_pubkey, const uint8_t *kyber_pubkey, const uint8_t *mlkem_pubkey)` | Update profile data. **CHANGED (D6, M1 delta 1b-2):** gained trailing `mlkem_pubkey` (nullable — sets identity->mlkem_pubkey/has_mlkem_pubkey on every branch when non-NULL, leaves the loaded record's field untouched when NULL). Note: this row previously showed a leading `dht_context_t*` parameter that does not exist in the actual header (`dht/core/dht_keyserver.h`) — pre-existing drift, corrected here along with the D6 param. |
| `int dna_renew_name( const char *fingerprint, const char *renewal_tx_hash, const uint8_t *dilithium_privkey )` | Renew name registration |
| `int dna_load_identity( const char *fingerprint, dna_unified_identity_t **identity_out )` | Load identity from DHT |
| `int dna_lookup_by_name( const char *name, char **fingerprint_out )` | Lookup fingerprint by name |
| `bool dna_is_name_expired(const dna_unified_identity_t*)` | Check if name expired |
| `int dna_resolve_address( const char *name, const char *network, char **address_out )` | Resolve name to wallet address |

---

## 10. DHT Shared (domain wrappers)

**Directory:** `dht/shared/`

Shared DHT modules for offline messaging, groups, profiles, contact requests, and GEK storage.

### 10.1 DM Outbox Daily Buckets (`dht_dm_outbox.h`)

| Function | Description |
|----------|-------------|
| `uint64_t dht_dm_outbox_get_day_bucket(void)` | Get current day bucket (timestamp/86400). Defined in `codec/dm_outbox_codec.c` (NC-1, §14) |
| `int dht_dm_outbox_make_key(..., const uint8_t *salt)` | Generate DHT key for day bucket (salt REQUIRED, returns -1 if NULL — v0.9.196+). Defined in `codec/dm_outbox_codec.c` (NC-1, §14) |
| `int dht_dm_queue_message(..., const uint8_t *salt)` | Queue message to daily bucket (salt-aware) |
| `int dht_dm_outbox_sync_day(..., const uint8_t *salt)` | Sync messages from specific day (salt-aware) |
| `int dht_dm_outbox_sync_recent(..., const uint8_t *salt)` | Sync 3 days (salt-aware) |
| `int dht_dm_outbox_sync_full(..., const uint8_t *salt)` | Sync last 8 days (salt-aware) |
| `int dht_dm_outbox_sync_all_contacts_recent(..., const uint8_t **salt_list)` | Sync 3 days from all contacts (parallel, salt array) |
| `int dht_dm_outbox_sync_all_contacts_full(..., const uint8_t **salt_list)` | Sync 8 days from all contacts (salt array) |
| `int dht_dm_outbox_subscribe(..., const uint8_t *salt)` | Subscribe with day rotation (salt-aware) |
| `void dht_dm_outbox_unsubscribe(...)` | Unsubscribe from contact's outbox |
| `int dht_dm_outbox_check_day_rotation(...)` | Check/rotate listener at midnight |
| `void dht_dm_outbox_cache_clear(void)` | Clear local outbox cache |
| `int dht_dm_outbox_cache_sync_pending(...)` | Sync pending cached entries |

#### Offline Queue Legacy (`dht_offline_queue.h`)

**Note:** `dht_queue_message()` redirects to `dht_dm_queue_message()` (v0.5.0+)

| Function | Description |
|----------|-------------|
| `int dht_queue_message(..., const uint8_t *salt)` | Store message (redirects to daily bucket API, salt-aware) |
| `void dht_offline_message_free(dht_offline_message_t*)` | Free single message. Defined in `codec/offline_queue_codec.c` (NC-1, §14) |
| `void dht_offline_messages_free(dht_offline_message_t*, size_t)` | Free message array. Defined in `codec/offline_queue_codec.c` (NC-1, §14) |
| `int dht_serialize_messages(...)` | Serialize messages to binary. Defined in `codec/offline_queue_codec.c` (NC-1, §14) |
| `int dht_deserialize_messages(...)` | Deserialize messages from binary. Defined in `codec/offline_queue_codec.c` (NC-1, §14) |

**CORE-04 (v0.9.197+):** Removed `dht_retrieve_queued_messages_from_contacts`, `dht_retrieve_queued_messages_from_contacts_parallel`, and `dht_generate_outbox_key`. These produced deterministic unsalted `SHA3-512(sender:outbox:recipient)` keys leaking communication metadata, had zero callers, and were removed per the No Dead Code rule. The live salted DM retrieval path is `dht_dm_outbox_fetch_*` in `dht_dm_outbox.h`.

### 10.2 ACK API (`dht_offline_queue.h`) — v15 replaces watermarks

Simple per-contact ACK timestamps for delivery confirmation. When recipient syncs messages, they publish an ACK. Sender marks ALL sent messages as RECEIVED.

| Function | Description |
|----------|-------------|
| `int dht_generate_ack_key(const char*, const char*, const uint8_t *salt, uint8_t*)` | Generate ACK DHT key (salt REQUIRED, returns -1 if NULL — v0.9.196+). Defined in `codec/offline_queue_codec.c` (NC-1, §14) |
| `int dht_publish_ack(const char*, const char*, const uint8_t *salt)` | Publish ACK timestamp (salt-aware). The 8-byte value is `dht_ack_value_encode` (NC-1b, §14) |
| `void dht_ack_value_encode(uint64_t, uint8_t[8])` / `uint64_t dht_ack_value_decode(const uint8_t[8])` | ACK value = unix time, 8 bytes big-endian (NC-1b; declared in `codec/offline_queue_codec.h`, §14). The listener checks the 8-byte length itself |
| `size_t dht_listen_ack(const char*, const char*, const uint8_t *salt, dht_ack_callback_t, void*)` | Listen for ACK updates (salt-aware) |
| `void dht_cancel_ack_listener( size_t token )` | Cancel ACK listener |

**v15 Changes:** Removed watermark seq_num tracking. ACK uses simple timestamp (8 bytes). Per-contact, not per-message.

### 10.3 DHT Groups (`dht_groups.h`)

| Function | Description |
|----------|-------------|
| `int dht_groups_init(const char*, const char*)` | Initialize groups subsystem (identity, db_key) |
| `void dht_groups_cleanup(void)` | Cleanup groups subsystem |
| `int dht_groups_create(...)` | Create new group in DHT |
| `int dht_groups_get( const char *group_uuid, dht_group_metadata_t **metadata_out )` | Get group metadata |
| `int dht_groups_update(...)` | Update group metadata |
| `int dht_groups_add_member( const char *group_uuid, const char *new_member, const char *adder )` | Add member to group |
| `int dht_groups_remove_member( const char *group_uuid, const char *member, const char *remover )` | Remove member from group |
| `int dht_groups_update_gek_version( const char *group_uuid, uint32_t new_gek_version )` | Update GEK version in metadata |
| `int dht_groups_delete( const char *group_uuid, const char *deleter )` | Delete group |
| `int dht_groups_list_for_user(const char*, dht_group_cache_entry_t**, int*)` | List user's groups |
| `int dht_groups_get_uuid_by_local_id(const char*, int, char*)` | Get UUID from local ID |
| `int dht_groups_sync_from_dht( const char *group_uuid )` | Sync group from DHT |
| `int dht_groups_get_member_count(const char*, int*)` | Get member count |
| `void dht_groups_free_metadata(dht_group_metadata_t*)` | Free metadata |
| `void dht_groups_free_cache_entries(dht_group_cache_entry_t*, int)` | Free cache entries |

### 10.4 Contact Requests (`dht_contact_request.h`)

| Function | Description |
|----------|-------------|
| `void dht_generate_requests_inbox_key(const char*, uint8_t*)` | Generate requests inbox key. Defined in `codec/contact_request_codec.c` together with `dht_verify_contact_request`, `dht_serialize_contact_request`, `dht_deserialize_contact_request`, `dht_fingerprint_to_value_id` (NC-1, §14) |
| `int dht_send_contact_request(..., const uint8_t *dht_salt)` | Send contact request (v2 with salt) |
| `int dht_fetch_contact_requests( const char *my_fingerprint, dht_contact_request_t **requests_out, size_t *count_out )` | Fetch pending requests |
| `int dht_verify_contact_request(const dht_contact_request_t*)` | Verify request signature (over `dht_contact_request_signing_preimage`) |
| `int dht_contact_request_signing_preimage(const dht_contact_request_t*, uint8_t **out, size_t *len_out)` | **NC-1b.** The exact bytes the request signature covers; the ONE builder both `dht_send_contact_request` (sign) and `dht_verify_contact_request` (verify) call. Declared in `codec/contact_request_codec.h` (§14) |
| `int dht_cancel_contact_request( const char *sender_fingerprint, const char *recipient_fingerprint )` | Cancel sent request |
| `int dht_serialize_contact_request(const dht_contact_request_t*, uint8_t**, size_t*)` | Serialize request |
| `int dht_deserialize_contact_request(const uint8_t*, size_t, dht_contact_request_t*)` | Deserialize request |
| `void dht_contact_requests_free(dht_contact_request_t*, size_t)` | Free requests array |
| `uint64_t dht_fingerprint_to_value_id(const char*)` | Convert fingerprint to value_id |

### 10.5 DHT Profile (`dht_profile.h`)

| Function | Description |
|----------|-------------|
| `int dht_profile_init(void)` | Initialize profile subsystem |
| `void dht_profile_cleanup(void)` | Cleanup profile subsystem |
| `int dht_profile_publish( const char *user_fingerprint, const dht_profile_t *profile, const uint8_t *dilithium_privkey )` | Publish profile to DHT |
| `int dht_profile_fetch( const char *user_fingerprint, dht_profile_t *profile_out )` | Fetch profile from DHT |
| `int dht_profile_delete( const char *user_fingerprint )` | Delete profile (best-effort) |
| `bool dht_profile_validate(const dht_profile_t*)` | Validate profile data |
| `void dht_profile_init_empty(dht_profile_t*)` | Create empty profile |

### 10.6 GEK Storage (`dht_gek_storage.h`)

| Function | Description |
|----------|-------------|
| `int dht_gek_publish(const char *group_uuid, uint32_t gek_version, const uint8_t *packet, size_t packet_size)` | Publish GEK packet |
| `int dht_gek_fetch(const char *group_uuid, uint32_t gek_version, uint8_t **packet_out, size_t *packet_size_out)` | Fetch GEK packet |
| `int dht_gek_make_chunk_key(const char*, uint32_t, uint32_t, char[65])` | Generate chunk key |
| `int dht_gek_serialize_chunk(const dht_gek_chunk_t*, uint8_t**, size_t*)` | Serialize chunk |
| `int dht_gek_deserialize_chunk(const uint8_t*, size_t, dht_gek_chunk_t*)` | Deserialize chunk |
| `void dht_gek_free_chunk(dht_gek_chunk_t*)` | Free chunk |

---

## 11. DHT Client (`dht/client/`)

High-level DHT client operations including identity import/export, contact lists, group lists, GEK sync, profiles, wall, message backup, and group outbox.

### 11.1 Identity Backup — REMOVED (v0.3.0)

As of v0.3.0, DHT identity is derived deterministically from the BIP39 master seed. The backup system is no longer needed. Same mnemonic = same DHT identity.

Files removed:
- `dht/client/dht_identity_backup.c`
- `dht/client/dht_identity_backup.h`

### 11.2 Contact List (`dht_contactlist.h`)

| Function | Description |
|----------|-------------|
| `int dht_contactlist_init(void)` | Initialize contact list subsystem |
| `void dht_contactlist_cleanup(void)` | Cleanup contact list subsystem |
| `int dht_contactlist_publish(const char*, const char**, size_t, const uint8_t**, ...)` | Publish encrypted contact list (v2 with salts) |
| `int dht_contactlist_fetch(const char*, char***, size_t*, uint8_t***, ...)` | Fetch and decrypt contact list (v2 returns salts). v0.11.12+: blobs past the embedded 7-day expiry are accepted (logged only) — DHT storage is permanent, expiry must not block seed restore |
| `char* dht_contactlist_serialize_to_json(...)` / `int dht_contactlist_deserialize_from_json(...)` | **NC-1:** the contact-list JSON codec (formerly `static serialize_to_json` / `deserialize_from_json` in this file), now in `codec/contactlist_codec.{c,h}` — see §14 |
| `int dht_contactlist_blob_encode(...)` / `int dht_contactlist_blob_parse(...)` | **NC-1b:** the `CLST` blob build (publish "Step 4") and header parse (fetch "Step 3"), formerly inline here, now in `codec/contactlist_codec.{c,h}` — see §14 |
| `void dht_contactlist_free_contacts(char**, size_t)` | Free contacts array |
| `void dht_contactlist_free_salts(uint8_t**, size_t)` | Free salts array from fetch |
| `void dht_contactlist_free(dht_contactlist_t*)` | Free contact list structure |
| `bool dht_contactlist_exists( const char *identity )` | Check if contact list exists |
| `int dht_contactlist_get_timestamp( const char *identity, uint64_t *timestamp_out )` | Get contact list timestamp |

### 11.3 Group List (`dht_grouplist.h`) — v0.5.26+

Per-identity encrypted group membership list storage in DHT.

| Function | Description |
|----------|-------------|
| `int dht_grouplist_init(void)` | Initialize group list subsystem |
| `void dht_grouplist_cleanup(void)` | Cleanup group list subsystem |
| `int dht_grouplist_publish(dht_context_t*, const char*, const char**, size_t, ...)` | Publish encrypted group list (Kyber1024 + Dilithium5) |
| `int dht_grouplist_fetch(dht_context_t*, const char*, char***, size_t*, ...)` | Fetch and decrypt group list |
| `void dht_grouplist_free_groups(char**, size_t)` | Free groups array |
| `void dht_grouplist_free(dht_grouplist_t*)` | Free group list structure |
| `bool dht_grouplist_exists( const char *identity )` | Check if group list exists in DHT |
| `int dht_grouplist_get_timestamp( const char *identity, uint64_t *timestamp_out )` | Get group list timestamp |

**DHT Key:** `SHA3-512(fingerprint + ":grouplist")`
**Magic:** `GLST` (0x474C5354)
**Security:** Self-encrypted with Kyber1024, signed with Dilithium5

### 11.4 GEK Sync (`dht_geks.h`) — v0.6.49+

Per-identity encrypted GEK (Group Encryption Key) storage in DHT for multi-device sync. GEKs are self-encrypted and synced across devices, eliminating the need for per-device IKP fetches.

| Function | Description |
|----------|-------------|
| `int dht_geks_init(void)` | Initialize GEK sync subsystem |
| `void dht_geks_cleanup(void)` | Cleanup GEK sync subsystem |
| `int dht_geks_publish(dht_context_t*, const char*, const dht_gek_entry_t*, size_t, ...)` | Publish encrypted GEK cache (Kyber1024 + Dilithium5). **CHANGED (D12, M1 delta 1b-2):** gained trailing nullable `mlkem_pubkey` (session-loaded via `gek_get_mlkem_keys()` at the gek.c call site, D17) — self-encrypts alg 3 when non-NULL. No more by-path `identity.mlkem` load inside this file. |
| `int dht_geks_fetch(dht_context_t*, const char*, dht_gek_entry_t**, size_t*, ...)` | Fetch and decrypt GEK cache. **CHANGED (D12):** gained trailing nullable `mlkem_privkey`, same source/reason as `dht_geks_publish` above. |
| `void dht_geks_free_entries(dht_gek_entry_t*, size_t)` | Free entries array |
| `void dht_geks_free_cache(dht_geks_cache_t*)` | Free cache structure |
| `bool dht_geks_exists( const char *identity )` | Check if GEKs exist in DHT |
| `int dht_geks_get_timestamp( const char *identity, uint64_t *timestamp_out )` | Get GEK cache timestamp |

**DHT Key:** `SHA3-512(fingerprint + ":geks")`
**Magic:** `GEKS` (0x47454B53)
**Security:** Self-encrypted with Kyber1024, signed with Dilithium5
**Format:** JSON with base64-encoded GEKs, organized by group UUID

### 11.5 DNA Profile (`dna_profile.h`)

| Function | Description |
|----------|-------------|
| `dna_unified_identity_t* dna_identity_create(void)` | Create new unified identity |
| `void dna_identity_free(dna_unified_identity_t*)` | Free unified identity |
| `char* dna_identity_to_json(const dna_unified_identity_t*)` | Serialize identity to JSON (signed). **Behavior CHANGED (KEM Faz 1):** now includes `"mlkem_pubkey"` (hex) when `identity->has_mlkem_pubkey` |
| `char* dna_identity_to_json_unsigned(const dna_unified_identity_t*)` | Serialize identity without signature (the signature preimage). **Does NOT and must never** include `mlkem_pubkey` (KEM Faz 1) — it stays outside the signed scope so old clients that drop the field still verify the unchanged main signature |
| `int dna_identity_from_json(const char*, dna_unified_identity_t**)` | Parse identity from JSON. **Behavior CHANGED (KEM Faz 1):** reads `"mlkem_pubkey"` when present, setting `has_mlkem_pubkey=true`; absent on old-format records (defaults false, struct is calloc'd) |
| `bool dna_validate_wallet_address(const char*, const char*)` | Validate wallet address format |
| `bool dna_validate_name(const char*)` | Validate DNA name format |
| `bool dna_network_is_cellframe(const char*)` | Check if Cellframe network |
| `bool dna_network_is_external(const char*)` | Check if external blockchain |
| `void dna_network_normalize(char*)` | Normalize network name to lowercase |
| `const char* dna_identity_get_wallet(const dna_unified_identity_t*, const char*)` | Get wallet for network |
| `int dna_identity_set_wallet(dna_unified_identity_t*, const char*, const char*)` | Set wallet for network |

### 11.6 Wall (Personal Wall Posts — Daily Bucket Storage v0.9.141+)

Wall posts use daily bucket storage: each day's posts stored under `dna:wall:<fp>:<YYYY-MM-DD>`, with a meta key `dna:wall:meta:<fp>` listing which days have posts. Buckets are written as `NODUS_VALUE_EXCLUSIVE` (since v0.9.160 / 2026-04-01) — never expire and only the original writer can update. Refresh only fetches today's bucket; older days loaded on scroll (lazy load). Note: buckets created before v0.9.160 were written as ephemeral with a 30-day TTL and may have expired naturally; `dna_wall_delete()` treats DHT NOT_FOUND as idempotent success.

| Function | Description |
|----------|-------------|
| `void dna_wall_make_key(const char *fingerprint, char *out_key)` | Derive DHT key SHA3-512("dna:wall:<fingerprint>") |
| `int dna_wall_post(const char *fingerprint, const uint8_t *private_key, const char *text, dna_wall_post_t *out_post)` | Post to own wall — writes to today's bucket + updates meta |
| `int dna_wall_post_with_image(const char *fingerprint, const uint8_t *private_key, const char *text, const char *image_json, dna_wall_post_t *out_post)` | Post with image to today's bucket + updates meta |
| `int dna_wall_delete(const char *fingerprint, const uint8_t *private_key, const char *post_uuid, uint64_t post_timestamp)` | Delete post from its day bucket (timestamp used to derive bucket day) |
| `int dna_wall_load(const char *fingerprint, dna_wall_t *wall)` | Load user's wall — reads meta then aggregates all day buckets |
| `int dna_wall_load_day(const char *fingerprint, const char *date_str, dna_wall_t *wall)` | Load a single day's bucket from DHT (v0.9.141+) |
| `int dna_wall_load_meta(const char *fingerprint, dna_wall_meta_t *meta)` | Load wall metadata from DHT (v0.9.141+) |
| `int dna_wall_update_meta(const char *fingerprint, const char *date_str, int delta)` | Update meta after post/delete (+1/-1) (v0.9.141+) |
| `char* dna_wall_meta_to_json(const dna_wall_meta_t *meta)` | Serialize meta to JSON (v0.9.141+) |
| `int dna_wall_meta_from_json(const char *json, dna_wall_meta_t *meta)` | Deserialize meta from JSON (v0.9.141+) |
| `void dna_wall_meta_free(dna_wall_meta_t *meta)` | Free meta structure (v0.9.141+) |
| `void dna_wall_free(dna_wall_t *wall)` | Free wall structure |
| `int dna_wall_post_verify(const dna_wall_post_t *post, const uint8_t *public_key)` | Verify post Dilithium5 signature (0=valid) |
| `char* dna_wall_to_json(const dna_wall_t *wall)` | Serialize wall to JSON string |
| `int dna_wall_from_json(const char *json, dna_wall_t *wall)` | Deserialize wall from JSON string |

### 11.6a Wall Comments (`dna_wall.h`) — v0.7.0+

Single-level threaded comment system for wall posts. Comments are stored as multi-owner chunked values under a per-post DHT key (`SHA3-512("dna:wall:comments:<post_uuid>")`). Each commenter stores their own value_id slot, allowing concurrent writers without conflict.

| Function | Description |
|----------|-------------|
| `int dna_wall_comment_add(dht_context_t *dht_ctx, const char *post_uuid, const char *parent_comment_uuid, const char *body, const char *author_fingerprint, const uint8_t *private_key, char *uuid_out)` | Add a comment to a wall post; parent_comment_uuid may be NULL for top-level comments |
| `int dna_wall_comments_get(const char *post_uuid, dna_wall_comment_t **comments_out, size_t *count_out)` | Fetch all comments for a wall post from DHT; returns 0 on success, -2 if none found |
| `int dna_wall_comment_verify(const dna_wall_comment_t *comment, const uint8_t *public_key)` | Verify comment Dilithium5 signature (0=valid) |
| `void dna_wall_comments_free(dna_wall_comment_t *comments, size_t count)` | Free comments array returned by dna_wall_comments_get |

#### Wall Likes (v0.9.52+) — `dna_wall.h`

| Function | Description |
|----------|-------------|
| `int dna_wall_like_add(const char *post_uuid, const char *author_fingerprint, const uint8_t *private_key)` | Add a like to a wall post; returns -3 if already liked, -4 if max (100) reached |
| `int dna_wall_likes_get(const char *post_uuid, dna_wall_like_t **likes_out, size_t *count_out)` | Fetch all likes for a wall post from DHT; returns 0 on success, -2 if none found |
| `int dna_wall_like_verify(const dna_wall_like_t *like, const char *post_uuid, const uint8_t *public_key)` | Verify like Dilithium5 signature (0=valid) |
| `void dna_wall_likes_free(dna_wall_like_t *likes, size_t count)` | Free likes array returned by dna_wall_likes_get |

### 11.7 Group Outbox (`dna_group_outbox.h`)

#### Send/Receive API

| Function | Description |
|----------|-------------|
| `int dna_group_outbox_send( const char *group_uuid, const char *sender_fingerprint, const char *plaintext, const uint8_t *dilithium_privkey, char *message_id_out )` | Send message to group outbox |
| `int dna_group_outbox_fetch( const char *group_uuid, uint64_t day_bucket, dna_group_message_t **messages_out, size_t *count_out )` | Fetch messages from group outbox |
| `int dna_group_outbox_sync( const char *group_uuid, size_t *new_message_count_out )` | Sync all days since last sync |
| `int dna_group_outbox_sync_all( const char *my_fingerprint, size_t *total_new_messages_out )` | Sync all groups with smart sync (v0.5.22+) |
| `int dna_group_outbox_sync_recent( const char *group_uuid, size_t *new_message_count_out )` | Sync 3 days: yesterday, today, tomorrow (v0.5.22+) |
| `int dna_group_outbox_sync_full( const char *group_uuid, size_t *new_message_count_out )` | Sync 8 days: today-6 to today+1 (v0.5.22+) |

#### Utility Functions

| Function | Description |
|----------|-------------|
| `uint64_t dna_group_outbox_get_day_bucket(void)` | Get current day bucket (timestamp/86400) |
| `int dna_group_outbox_make_key(const char*, uint64_t, const uint8_t*, char*, size_t)` | Generate salted DHT key for outbox (CORE-04: salt is MANDATORY, 32 bytes, NULL → -1) |
| `int dna_group_outbox_make_message_id(const char*, const char*, uint64_t, char*)` | Generate message ID |
| `const char* dna_group_outbox_strerror(int)` | Get error message |

#### Database Functions

| Function | Description |
|----------|-------------|
| `int dna_group_outbox_db_init(void)` | Initialize group outbox tables |
| `int dna_group_outbox_db_store_message(const dna_group_message_t*)` | Store message in database |
| `int dna_group_outbox_db_message_exists(const char*)` | Check if message exists |
| `int dna_group_outbox_db_get_messages(const char*, size_t, size_t, dna_group_message_t**, size_t*)` | Get messages for group |
| `int dna_group_outbox_db_get_last_sync_day(const char*, uint64_t*)` | Get last sync day bucket |
| `int dna_group_outbox_db_set_last_sync_day(const char*, uint64_t)` | Update last sync day bucket |
| `int dna_group_outbox_db_get_sync_timestamp(const char*, uint64_t*)` | Get smart sync timestamp (v0.5.22+) |
| `int dna_group_outbox_db_set_sync_timestamp(const char*, uint64_t)` | Set smart sync timestamp (v0.5.22+) |

#### Memory Management

| Function | Description |
|----------|-------------|
| `void dna_group_outbox_free_message(dna_group_message_t*)` | Free single message |
| `void dna_group_outbox_free_messages(dna_group_message_t*, size_t)` | Free message array |
| `void dna_group_outbox_free_bucket(dna_group_outbox_bucket_t*)` | Free bucket structure |
| `void dna_group_outbox_set_db(void*)` | Set database handle |

### 11.8 Message Backup (`dht_message_backup.h`)

| Function | Description |
|----------|-------------|
| `int dht_message_backup_init(void)` | Initialize message backup subsystem |
| `void dht_message_backup_cleanup(void)` | Cleanup message backup subsystem |
| `int dht_message_backup_publish(dht_context_t*, message_backup_context_t*, const char*, ...)` | Backup messages to DHT. **CHANGED (D12, M1 delta 1b-2):** gained trailing nullable `mlkem_pubkey` (session-loaded via `dna_load_mlkem_key(engine)` in `dna_engine_backup.c`) — self-encrypts alg 3 when non-NULL. No more by-path `identity.mlkem` load inside this file. |
| `int dht_message_backup_restore(dht_context_t*, message_backup_context_t*, const char*, ...)` | Restore messages from DHT. **CHANGED (D12):** gained trailing nullable `mlkem_privkey`, same source/reason as `dht_message_backup_publish` above. |
| `bool dht_message_backup_exists( const char *fingerprint )` | Check if backup exists |
| `int dht_message_backup_get_info( const char *fingerprint, uint64_t *timestamp_out, int *message_count_out )` | Get backup info |

---

## 12. Nodus Ops (`dht/shared/nodus_ops.h`)

Convenience wrappers around the Nodus singleton for DHT operations, presence, and media. **This is the authoritative messenger→DHT interface. New code should reach for these, not the legacy `dht_*` primitives.**

### 12.1 Presence (v0.9.0+)

| Function | Description |
|----------|-------------|
| `int nodus_ops_presence_query(const char **fingerprints, int count, bool *online_out, uint64_t *last_seen_out)` | Batch-query presence for multiple contacts via single TCP call to Nodus server. Writes online/offline status to `online_out` and accepts an optional `last_seen_out` array. |

### 12.2 Batch Operations (v0.9.123+)

| Function | Description |
|----------|-------------|
| `int nodus_ops_get_batch_str(const char **str_keys, int key_count, nodus_ops_batch_result_t **results_out, int *count_out)` | Batch GET_ALL — retrieve full data for N string keys in one request. Max 32 keys. Caller frees with `nodus_ops_free_batch_result()`. |
| `int nodus_ops_count_batch_str(const char **str_keys, int key_count, nodus_ops_count_result_t **results_out, int *count_out)` | Batch COUNT — get value counts + has_mine for N string keys. No value data transferred. Caller frees with `nodus_ops_free_count_result()`. |
| `void nodus_ops_free_batch_result(nodus_ops_batch_result_t *results, int count)` | Free batch get results. |
| `void nodus_ops_free_count_result(nodus_ops_count_result_t *results, int count)` | Free batch count results. |

### 12.3 Per-call Timeout (v0.10.5+)

| Function | Description |
|----------|-------------|
| `int nodus_ops_put_with_timeout(const uint8_t *key, size_t key_len, const uint8_t *data, size_t data_len, uint32_t ttl, uint64_t vid, int timeout_ms)` | Same as `nodus_ops_put` but overrides the default 10s request timeout. Use for large payloads (debug logs, media) or mobile-link callers that need more time after reconnect bursts. `timeout_ms <= 0` falls back to client default. |

### 12.3b Singleton endpoint introspection (`dht/shared/nodus_init.h`, v0.11.18+)

| Function | Description |
|----------|-------------|
| `int nodus_messenger_get_connected_endpoint(char *ip_out, size_t ip_len, uint16_t *port_out)` | Endpoint the READY nodus singleton is currently connected to (live connection, not the possibly-stale config index). Returns 0 with `ip_out`/`port_out` filled, -1 when not connected. O15C-C D3: quorum fan-outs that open short-lived per-peer clients with the same identity MUST route this endpoint's query through the singleton — a rival same-fingerprint session would evict the singleton's session server-side (one session per fingerprint) and the next singleton RPC fails on a dead connection. |

### 12.4 LISTEN timeout semantics (v0.10.6+)

`nodus_ops_listen()` / `nodus_ops_listen_v2()` treat `NODUS_ERR_TIMEOUT` from the underlying client as a **soft success**: the callback is still installed in the listener table and a valid token is returned. Rationale: when LISTEN times out, the server may already have registered the subscription (only the `listen_ok` response was lost). Discarding the callback would cause silent push-event loss. The nodus client also tracks the key in `listen_keys[]` so `resubscribe_all()` retries the LISTEN on the next reconnect.

Server-side error responses (`type == 'e'`) remain hard failures — no token is returned.

### 12.5 Media Operations (v0.9.147+)

Replaces the removed `dht_chunked_*` API. Hashes chunks, distributes them across the Nodus DHT, and reassembles on read.

| Function | Description |
|----------|-------------|
| `int nodus_ops_media_put(const uint8_t content_hash[64], const uint8_t *data, size_t data_len, uint8_t media_type, bool encrypted, uint32_t ttl, uint32_t start_chunk, nodus_ops_media_progress_cb progress_cb, void *progress_user_data)` | Upload media to DHT using `NODUS_OPS_MEDIA_CHUNK_SIZE` (512 KiB); accepts a resume chunk index and progress callback. Returns 0 on success. |
| `int nodus_ops_media_get(const uint8_t content_hash[64], uint8_t **data_out, size_t *data_len_out)` | Download media from DHT. Fetches metadata + all chunks, reassembles into contiguous buffer. Caller frees `*data_out`. Returns 0 on success. |
| `int nodus_ops_media_exists(const uint8_t content_hash[64], bool *exists)` | Check if media exists on DHT (deduplication). Returns 0 on success. |

### 12.6 Nodus client SDK — server-key pin, monotonic waits, browser build (`nodus/include/nodus/nodus.h`, `nodus/src/transport/nodus_tcp.h`)

The initial Web wallet NODUS send package (c1) added optional pinning to the
former handshake. Current network clients require a non-empty trusted-node
fingerprint list and a chain ID at initialization; zero configuration is
refused before any socket is opened. Local-tool Unix-socket mode is a separate
exception. TCP 4001 and its WebSocket entry use the shared SecretConnection
handshake (ML-KEM-1024 and ML-DSA-87).

The frozen libdna / Messenger caller still omits those required inputs and
fails initialization. This is the approved end-of-life incompatibility: the
[encrypted-session design](../../../docs/plans/approved/2026-10-28-encrypted-sessions.md)
§3.5 explicitly gives it no trusted list or release, and the
[4001/WebSocket build plan](../../../docs/plans/approved/2026-11-02-4001-ws-session-build-plan.md)
§1.6 and §7 retain that exclusion. It does not continue with an unpinned
network session.
Details: `nodus/docs/ARCHITECTURE.md` Client SDK → "Timeouts and the clock",
"Server key pin", "Browser build".

| Function / field | Description |
|----------|-------------|
| `const nodus_key_t *pinned_server_fps; int pinned_server_fp_count;` (fields of `nodus_client_config_t`) | Trusted server fingerprints (SHA3-512 of the ML-DSA-87 public key). Required and non-empty for network clients, together with `has_chain_id` / `chain_id`; absent trust or chain ID makes `nodus_client_init` return -1. The trusted list is installed before dialing; the shared session checks the remote identity against it. Caller-owned array must outlive the client. Local-tool mode does not need these network-session inputs. Instead of the general list a caller may set `const nodus_key_t *server_pins` (one key per address, `server_count` entries): a dial then passes only the key of its own address (`ledger.md` 37.3). |
| `int nodus_client_tick(nodus_client_t *client)` | **NEW.** For a client with no read thread (browser build): sends the 60 s keepalive ping when due, then `nodus_client_poll(client, 0)` (delivers input, runs a due reconnect). No-op returning 0 when a read thread runs; -1 on NULL client / no transport. `EMSCRIPTEN_KEEPALIVE` in the browser build, where it must be an async (Asyncify/JSPI) export. |
| `uint64_t nodus_time_mono_ms(void)` | **NEW.** Monotonic milliseconds (`CLOCK_MONOTONIC`; Windows `GetTickCount64`). Intervals/deadlines only; never compared with `nodus_time_now*()`. |
| `int nodus_client_poll(nodus_client_t *client, int timeout_ms)` | **CHANGED (browser build only):** `nodus_tcp_poll` does not wait there, so the requested wait is an `emscripten_sleep`. Native behaviour and signature unchanged. |
| `static bool pin_matches(nodus_tcp_conn_t *conn, const uint8_t *remote)` (`nodus/src/server/nodus_inter_session.c`) | The shared-session trusted-list check: hashes the remote ML-DSA-87 public key and compares its fingerprint with the installed list. An identity mismatch aborts before encapsulation. Replaces the former client AUTH_OK pin gate. |
| `static void keepalive_if_due(nodus_client_t *client)` (`nodus_client.c`) | **NEW (internal).** The 60 s ping, shared by the read thread and `nodus_client_tick`. Caller holds `poll_mutex`. |
| `static uint64_t elapsed_since(uint64_t start)`, `static bool deadline_passed(uint64_t start, int limit_ms)` (`nodus_client.c`) | **NEW (internal).** Monotonic deadline helpers for `wait_response`, `do_connect_one` and the channel-connection waits (was a count of loop turns). `limit_ms <= 0` has always passed. |
| `static void client_yield(void)` (`nodus_client.c`, `__EMSCRIPTEN__` only) | **NEW (internal).** `emscripten_sleep(10)` after each poll in the thread-less loops so SOCKFS can deliver bytes. |

### 12.7 Transport write lock — concurrent send vs the read thread (nodus 0.23.5)

A caller's `nodus_tcp_send` and the read thread's write drain inside `nodus_tcp_poll`
used to touch one connection's write buffer with no common lock; one frame could leave
the socket twice, and a realloc under the other thread's write crashed the process
(regression `nodus/tests/test_client_concurrent_send.c`).

| Function / field | Description |
|----------|-------------|
| `void nodus_tcp_set_write_lock(nodus_tcp_t *tcp, void (*fn)(void *ctx, bool lock), void *ctx)` (`nodus_tcp.h`) | **NEW.** Installs a write-side lock: `fn(ctx, true)` acquires, `fn(ctx, false)` releases one non-recursive lock. The transport then holds it inside `nodus_tcp_send` / `_send_progress` / `_send_raw` / `_pending_flush` and around the poll side's write drain, `conn_free` and every "unsent bytes?" read — never across a callback (`progress_cb` and `on_pending_full` run under it and must not send). A caller already holding it when calling those functions deadlocks. NULL `fn` removes it. The server never installs one: its I/O is one thread, behaviour unchanged. |
| `void (*write_lock)(void *ctx, bool lock); void *write_lock_ctx;` (fields of `nodus_tcp_t`) | **NEW.** Set by `nodus_tcp_set_write_lock`; zeroed by `nodus_tcp_init`. |
| `pthread_mutex_t wbuf_mutex;` (field of `nodus_client_t` and `nodus_ch_conn_t`, `nodus.h`) | **NEW.** The mutex the client installs as its transport's write lock (`nodus_client_init`, `nodus_channel_init`); destroyed in the close paths after the transport. |
| `static void client_wbuf_lock(void *ctx, bool lock)` (`nodus_client.c`) | **NEW (internal).** The lock callback over `wbuf_mutex`. |
| `static void wl_enter(nodus_tcp_t *)`, `static void wl_leave(nodus_tcp_t *)`, `static bool conn_has_unsent(nodus_tcp_t *, nodus_tcp_conn_t *)`, `static bool handle_write_locked(...)`, `static int pending_flush_locked(...)`, `static int send_progress_locked(...)` (`nodus_tcp.c`) | **NEW (internal).** The lock helpers and the locked bodies the public functions wrap. |

### 12.8 Unix domain socket entry + read-only identity load (component split S2; `nodus/src/transport/nodus_tcp.h`, `nodus/src/crypto/nodus_identity.h`)

Decision `docs/plans/decisions/2026-10-01-nodus-component-split.md` items 7 (UDS IPC, 0600, `SO_PEERCRED`) and 10 (only core writes identity files). **Callers since split S3** (opt-in `witness_external` only; the combined `nodus-server` behaves as before): `nodus_tcp_unix_listen` — the witness IPC listener (`nodus_witness_ipc_listen`); `nodus_tcp_unix_connect` — the IPC chain backend's control and session dials (`nodus_chain_backend_ipc.c`); `nodus_identity_load_readonly` — `nodus-witness` (`tools/nodus-witness.c`). Those functions: `messenger/docs/functions/ledger.md` §19. Narrative: `nodus/docs/ARCHITECTURE.md` §10 "Component split". Linux only (`NODUS_TCP_EPOLL`).

| Function / field | Description |
|----------|-------------|
| `NODUS_TCP_UNIX_PEER_IP` (`"unix"`), `NODUS_TCP_UNIX_UID_SELF` (`UINT32_MAX`), `NODUS_TCP_UNIX_PATH_MAX` (108) | **NEW.** `conn->ip` of every AF_UNIX connection (not an address; `inet_pton` fails on it); "this process's euid" sentinel resolved at listen/connect; `sizeof(sockaddr_un.sun_path)` (`_Static_assert`ed). |
| `int nodus_tcp_unix_listen(nodus_tcp_t *tcp, const char *path, uint32_t allowed_uid)` | **NEW.** A third listening socket of `tcp` (pool, framing, callbacks shared). Order: path fits / one per transport; parent directory by `lstat` must be a non-symlink directory owned by euid or root with `mode & 022 == 0` (else ERROR, -1, nothing touched); existing non-socket or live socket → -1 untouched, stale socket (`ECONNREFUSED`) → unlinked; `bind` under `umask(0177)` → file 0600, verified by `lstat` (not exactly 0600 → -1; no `chmod`); dev/ino recorded and every later failure — and `nodus_tcp_close` — unlinks only that dev/ino. Accept: up to 64 peers per event; `SO_PEERCRED` uid must equal `allowed_uid` (`UID_SELF` → `geteuid()`), checked before a connection is allocated (`on_accept` never runs for a refused peer). 0 / -1. |
| `nodus_tcp_conn_t *nodus_tcp_unix_connect(nodus_tcp_t *tcp, const char *path, uint32_t expected_uid)` | **NEW.** Connects at once (AF_UNIX never `EINPROGRESS`); then `SO_PEERCRED` on the dialing fd (the LISTENING process) must show `uid == expected_uid` (`UID_SELF` → euid) — else WARN, NULL, no connection allocated. Returns a CONNECTED, `is_unix`, plaintext connection with `on_connect` run; inherits `tcp->auth_required`. NULL on any failure or if `on_connect` closed it. |
| `bool nodus_tcp_unix_peercred_ok(uint32_t peer_uid, uint32_t allowed_uid)` | **NEW.** The admission decision: `peer_uid == allowed_uid`; an unresolved `NODUS_TCP_UNIX_UID_SELF` admits nobody. Exported for tests with injected credentials. |
| `bool is_unix; bool peer_cred_set; uint32_t peer_uid; int32_t peer_pid;` (fields of `nodus_tcp_conn_t`) | **NEW.** `is_unix`: `ip = "unix"`, `port = 0`; skips the per-IP limit, TCP keepalive, `TCP_NODELAY`; never returned by `nodus_tcp_find_by_addr`; stays plaintext (the transport encrypts only when `channel_crypto.established`, set only by the host's `key_init` — a host must not run that handshake on an `is_unix` conn). `peer_uid` / `peer_pid` recorded on accept (`peer_cred_set`). |
| `int unix_listen_fd; uint32_t unix_allowed_uid; char unix_path[NODUS_TCP_UNIX_PATH_MAX]; uint64_t unix_dev; uint64_t unix_ino;` (fields of `nodus_tcp_t`) | **NEW.** `unix_listen_fd` -1 = off (`nodus_tcp_init`); the rest set only by a successful listen. |
| `nodus_tcp_conn_t *nodus_tcp_find_by_addr(nodus_tcp_t *tcp, const char *ip, uint16_t port)` | **CHANGED (behaviour note):** never returns an `is_unix` connection. Signature unchanged. |
| `static bool accept_one_unix(nodus_tcp_t *)`, `static void handle_accept_unix(nodus_tcp_t *)`, `static int unix_path_probe(const struct sockaddr_un *)`, `static int unix_addr_fill(struct sockaddr_un *, const char *)`, `static int unix_parent_dir_ok(const char *)`, `static void unix_unlink_if_ours(const char *, uint64_t dev, uint64_t ino)`, `static bool conn_connected_now(nodus_tcp_t *, nodus_tcp_conn_t *)` (`nodus_tcp.c`) | **NEW (internal).** Accept + admit one peer; the bounded accept loop (`NODUS_TCP_UNIX_ACCEPT_BURST` 64); live/stale probe (1 / 0 / -1 undecidable); address fill; the parent-directory rule; the dev/ino-guarded unlink; the shared "connect returned 0" completion of `nodus_tcp_connect` and `nodus_tcp_unix_connect`. |
| `int nodus_identity_load_readonly(const char *path, nodus_identity_t *id_out)` (`nodus_identity.h`) | **NEW.** Reads the same six files as `nodus_identity_load` (`nodus.pk`, `nodus.sk`, `nodus.kyber_pk`, `nodus.kyber_sk`, `nodus.mlkem_pk`, `nodus.mlkem_sk`) with exact lengths, derives `node_id` / fingerprint the same way, same ML-KEM pair check (pk == sk offset 1536). Never writes: where `nodus_identity_load` would generate/save/regenerate, this returns -1. Files read unbuffered (`_IONBF`) so no key bytes stay in a stdio buffer. 0 (`has_kyber` and `has_mlkem` true) / -1 (`id_out` cleared, failing file logged). |
| `static int identity_read_file_exact(const char *dir, const char *name, uint8_t *out, size_t len)` (`nodus_identity.c`) | **NEW (internal).** `fopen "rb"`, unbuffered, exactly `len` bytes; logs the failing file. |

### 12.9 Nodus server DHT half — component split S4 (`nodus/src/dht/nodus_dht.h`, `nodus/src/server/nodus_dht_backend.h`)

**Superseded 2026-12-22:** the `nodus_dht_t` state and `nodus_dht_*` API named here were removed with the old DHT; the seam that remains (origins, host view, backend door) is listed in `ledger.md` §20 and the DHT itself is `nodus/docs/DHT.md`. History follows. The nodus server's own DHT / storage half (routing table, lookups, replication, republish, hinted handoff, listen subscriptions, batch forward, `nodus.db`, `channels.db`) has its own state `nodus_dht_t` and API (`nodus_dht_*`, `nodus_dht_backend_*`, `nodus_server_dht_host`) since split S4; `nodus_server_replicate_value` / `_media_chunk` and `nodus_server_bf_*` are now `nodus_dht_replicate_value` / `_media_chunk` and `nodus_dht_bf_*`, and the media handlers moved to `nodus/src/dht/nodus_dht_media.h` with `(nodus_dht_t *dht, int slot, …)` signatures. Server-side only — the client SDK (`nodus.h`) and `nodus_ops` are unchanged. Entries: `ledger.md` §20. Narrative: `nodus/docs/ARCHITECTURE.md` §10 "Component split", S4.

### 12.10 Plain TCP listener on Windows (`nodus/src/transport/nodus_tcp.h`, 2026-10-16)

The Windows build of `nodus_tcp.c` used to be client-only; it now compiles the plain TCP listener as well, for the Windows bandwidth / storage node (decision `docs/plans/decisions/2026-10-16-relay-port-4003-bandwidth-role.md`). The WebSocket entry (`nodus_tcp_ws_listen`) and the Unix socket entry (`nodus_tcp_unix_listen` / `nodus_tcp_unix_connect`) stay Linux-only and still return -1 / NULL on Windows. No Windows program calls `nodus_tcp_listen` yet: its callers (`nodus_server.c`, the channel server) are in the Linux-only source list. Narrative: `nodus/docs/ARCHITECTURE.md` §11 "Windows build — the plain TCP listener". Test: `nodus/tests/test_tcp_listen_portable.c`.

| Function / field | Description |
|----------|-------------|
| `int nodus_tcp_listen(nodus_tcp_t *tcp, const char *bind_ip, uint16_t port)` | **CHANGED (platforms; signature unchanged).** Linux/Android and Windows; returns -1 only in the browser build (was: -1 on Windows too). `port` 0 = an ephemeral port, read back into `tcp->port`. Accepted connections are served by `nodus_tcp_poll`: pool cap `NODUS_TCP_MAX_CONNS`, at most `NODUS_MAX_CONNS_PER_IP` per peer IP — the same `handle_accept` code on both platforms. Linux sets `SO_REUSEADDR`; Windows sets `SO_EXCLUSIVEADDRUSE` (never `SO_REUSEADDR`, which on Winsock lets another socket take over a listening port) and a non-blocking socket, and returns -1 if either fails. Linux registers the listener with epoll; Windows puts `listen_fd` into `nodus_tcp_poll`'s read set. 0 / -1. |
| `int nodus_tcp_poll(nodus_tcp_t *tcp, int timeout_ms)` | **CHANGED (Windows build only; signature unchanged).** The select loop adds `listen_fd` (when ≥ 0) to the read set and, AFTER the pool walk, runs at most one `handle_accept` per call when it is readable (the level-triggered Linux pacing: one accept per EPOLLIN); a queued backlog is reported again next call. With no listener and no connection it sleeps `timeout_ms` instead of calling `select()` on three empty sets (`WSAEINVAL`). Linux and browser behaviour unchanged. |
| `#define NODUS_MAX_CONNS_PER_IP 20` (`nodus_tcp.h`) | **MOVED** from `nodus_tcp.c` (where it was defined inside the `NODUS_TCP_EPOLL` block) to `nodus_tcp.h`; value unchanged. CRIT-5: plain-listener connections per peer IP, counted in `handle_accept`; WebSocket (`is_ws`) and Unix-socket (`is_unix`) connections are not counted. Same on Linux and Windows. |
| `NODUS_TCP_LISTEN` (`nodus_tcp.c`) | **NEW (internal macro).** Defined when `NODUS_TCP_EPOLL` or `_WIN32` is: marks the plain listener (`handle_accept`, `handle_read_fwd`, the body of `nodus_tcp_listen`). `NODUS_TCP_EPOLL` still marks what is Linux-only (epoll, WebSocket entry, Unix socket entry). |
| `#define FD_SETSIZE 1025` (`nodus_tcp.c`, `_WIN32`, unless already defined) | **NEW (internal).** Defined before `<winsock2.h>` so one `fd_set` holds the whole pool plus the listener (Winsock's default is 64, and `FD_SET` would silently truncate a 1024-connection pool); `_Static_assert(FD_SETSIZE >= NODUS_TCP_MAX_CONNS + 1, …)`. `fd_set` is local to this file. |
| `static int set_exclusiveaddruse(int fd)` (`nodus_tcp.c`, `_WIN32`) | **NEW (internal).** `setsockopt(fd, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, 1)`; returns the `setsockopt` result. |
| `static void handle_accept(nodus_tcp_t *tcp)`, `static void handle_read_fwd(nodus_tcp_t *tcp, nodus_tcp_conn_t *conn)` (`nodus_tcp.c`) | **CHANGED (internal):** now under `NODUS_TCP_LISTEN` (Linux/Android + Windows) instead of `NODUS_TCP_EPOLL`. The `epoll_add` of the accepted socket stays Linux-only; the immediate read after accept also runs on Windows, where it returns `WSAEWOULDBLOCK` if nothing has arrived. |

---

## 13. Salt Agreement (`dht/shared/dht_salt_agreement.h`)

Per-contact salt agreement via DHT. Round-3 Kyber1024 dual-encrypted (v1) or,
since KEM Faz 1, ML-KEM-1024 (v2, all-or-nothing gate) — Dilithium5 signed.

| Function | Description |
|----------|-------------|
| `int salt_agreement_make_key(const char *fp_a, const char *fp_b, char *key_out, size_t key_out_size)` | Compute deterministic DHT key for contact pair. `SHA3-512(min(fp)+":"+max(fp)+":salt_agreement")`. Output: 128-char hex. Defined in `codec/salt_agreement_codec.c`, with the four packet-parse helpers `salt_agreement_fp_hex_to_bin` / `_packet_data_size_for_version` / `_packet_decrypt_salt` / `_packet_verify_signature` (NC-1, §14) |
| `int salt_agreement_publish(const char *my_fp, const char *contact_fp, const uint8_t salt[32], const uint8_t *my_kyber_pub, const uint8_t *contact_kyber_pub, const uint8_t *my_dilithium_priv)` | Publish salt dual-encrypted for both parties (v1 only). **Signature UNCHANGED (KEM Faz 1)** — thin wrapper: `salt_agreement_publish_internal(..., NULL, NULL, ...)`, which builds the packet with `salt_agreement_build_packet` (NC-1b, §14) and PUTs it. Returns 0 on success. |
| `int salt_agreement_publish_v2(const char *my_fp, const char *contact_fp, const uint8_t salt[32], const uint8_t *my_kyber_pub, const uint8_t *contact_kyber_pub, const uint8_t *my_mlkem_pub, const uint8_t *contact_mlkem_pub, const uint8_t *my_dilithium_priv)` | **NEW (KEM Faz 1).** Publishes packet v2 (per-entry `alg` byte, ML-KEM-1024 for both parties) ONLY when BOTH `my_mlkem_pub` and `contact_mlkem_pub` are non-NULL; otherwise falls back to the unchanged v1 packet |
| `int salt_agreement_fetch(const char *my_fp, const char *contact_fp, const uint8_t *my_kyber_priv, const uint8_t *my_sign_pub, const uint8_t *contact_sign_pub, uint8_t salt_out[32])` | Fetch authenticated salt from DHT. **Signature UNCHANGED (KEM Faz 1)** — thin wrapper: `salt_agreement_fetch_internal(..., NULL, ...)`; can verify/read v2 values but not decrypt an alg=ML-KEM entry without the key. Returns 0 on success, -1 on error, -2 if not found. |
| `int salt_agreement_fetch_v2(const char *my_fp, const char *contact_fp, const uint8_t *my_kyber_priv, const uint8_t *my_mlkem_priv, const uint8_t *my_sign_pub, const uint8_t *contact_sign_pub, uint8_t salt_out[32])` | **NEW (KEM Faz 1).** Accepts both v1 and v2 values; `my_mlkem_priv` (nullable) decrypts a v2 entry whose alg is ML-KEM-1024 |
| `int salt_agreement_verify(const char *my_fp, const char *contact_fp, const uint8_t *my_kyber_pub, const uint8_t *my_kyber_priv, const uint8_t *contact_kyber_pub, const uint8_t *my_sign_pub, const uint8_t *my_dilithium_priv, const uint8_t *contact_sign_pub)` | Verify and reconcile salt for a contact. **UNCHANGED (not wired to v2 in this package — its two callers, `dna_engine_contacts.c`/`dna_engine_listeners.c`, are outside package M1's whitelist)**. Compares local vs DHT, applies tiebreaker if diverged, re-publishes winner. Returns 0 on success, 1 if pre-salt contact. |

**Constants (KEM Faz 1):** `SALT_AGREEMENT_VERSION_V2 = 2`, `SALT_AGREEMENT_ALG_KYBER_R3 = 2`, `SALT_AGREEMENT_ALG_MLKEM1024 = 3`.

---

## 14. Codec units (`codec/`, NC-1)

**Directory:** `codec/` (messenger root). Pure encode/decode/derive functions
moved **verbatim** out of the DHT I/O files (Web Connect design rev 5 §1.3,
operator decision 2026-09-30 Q2 = a) so the native library and the web thin
core compile the same source. No network I/O, no database. Behaviour and wire
bytes are unchanged (before/after vectors: `tests/test_codec_extract_vectors.c`).
The five units below are compiled into `dht_lib` (the library the functions
lived in before), added from `messenger/CMakeLists.txt` via `target_sources`.

Functions that were already public keep their name and their declaration in
the original header. Former `static` helpers became external and got a module
prefix (bodies unchanged) — marked **RENAMED** below.

| Function | Defined in | Declared in | Moved from |
|----------|-----------|-------------|------------|
| `void dht_offline_message_free(dht_offline_message_t*)` | `codec/offline_queue_codec.c` | `dht/shared/dht_offline_queue.h` | `dht/shared/dht_offline_queue.c` |
| `void dht_offline_messages_free(dht_offline_message_t*, size_t)` | `codec/offline_queue_codec.c` | `dht/shared/dht_offline_queue.h` | `dht/shared/dht_offline_queue.c` |
| `int dht_serialize_messages(const dht_offline_message_t*, size_t, uint8_t**, size_t*)` | `codec/offline_queue_codec.c` | `dht/shared/dht_offline_queue.h` | `dht/shared/dht_offline_queue.c` |
| `int dht_deserialize_messages(const uint8_t*, size_t, dht_offline_message_t**, size_t*)` | `codec/offline_queue_codec.c` | `dht/shared/dht_offline_queue.h` | `dht/shared/dht_offline_queue.c` |
| `static int make_ack_base_key(const char*, const char*, const uint8_t*, char*, size_t)` | `codec/offline_queue_codec.c` (still `static`) | — | `dht/shared/dht_offline_queue.c` |
| `int dht_generate_ack_key(const char*, const char*, const uint8_t *salt, uint8_t*)` | `codec/offline_queue_codec.c` | `dht/shared/dht_offline_queue.h` | `dht/shared/dht_offline_queue.c` |
| `uint64_t dht_dm_outbox_get_day_bucket(void)` | `codec/dm_outbox_codec.c` | `dht/shared/dht_dm_outbox.h` | `dht/shared/dht_dm_outbox.c` |
| `int dht_dm_outbox_make_key(const char*, const char*, uint64_t, const uint8_t *salt, char*, size_t)` | `codec/dm_outbox_codec.c` | `dht/shared/dht_dm_outbox.h` | `dht/shared/dht_dm_outbox.c` |
| `int salt_agreement_make_key(const char*, const char*, char*, size_t)` | `codec/salt_agreement_codec.c` | `dht/shared/dht_salt_agreement.h` | `dht/shared/dht_salt_agreement.c` |
| `int salt_agreement_fp_hex_to_bin(const char *hex, uint8_t bin[FP_BIN_SIZE])` | `codec/salt_agreement_codec.c` | `codec/salt_agreement_codec.h` | **RENAMED** from `static fp_hex_to_bin`, `dht_salt_agreement.c` |
| `size_t salt_agreement_packet_data_size_for_version(uint16_t)` | `codec/salt_agreement_codec.c` | `codec/salt_agreement_codec.h` | **RENAMED** from `static packet_data_size_for_version` |
| `int salt_agreement_packet_decrypt_salt(const uint8_t*, size_t, const uint8_t[FP_BIN_SIZE], const uint8_t *kyber_priv, const uint8_t *mlkem_priv, uint8_t salt_out[32])` | `codec/salt_agreement_codec.c` | `codec/salt_agreement_codec.h` | **RENAMED** from `static packet_decrypt_salt` |
| `int salt_agreement_packet_verify_signature(const uint8_t*, size_t, size_t data_size, const uint8_t *pub_a, const uint8_t *pub_b)` | `codec/salt_agreement_codec.c` | `codec/salt_agreement_codec.h` | **RENAMED** from `static packet_verify_signature` |
| `char* dht_contactlist_serialize_to_json(const char *identity, const char **contacts, const uint8_t **salts, size_t count, uint64_t timestamp)` | `codec/contactlist_codec.c` | `codec/contactlist_codec.h` | **RENAMED** from `static serialize_to_json`, `dht/client/dht_contactlist.c` |
| `int dht_contactlist_deserialize_from_json(const char*, char***, size_t*, uint8_t***, uint64_t*)` | `codec/contactlist_codec.c` | `codec/contactlist_codec.h` | **RENAMED** from `static deserialize_from_json` |
| `static int hex_to_bytes(const char*, uint8_t*, size_t)` | `codec/contactlist_codec.c` (still `static`) | — | `dht/client/dht_contactlist.c` |
| `void dht_generate_requests_inbox_key(const char*, uint8_t*)` | `codec/contact_request_codec.c` | `dht/shared/dht_contact_request.h` | `dht/shared/dht_contact_request.c` |
| `uint64_t dht_fingerprint_to_value_id(const char*)` | `codec/contact_request_codec.c` | `dht/shared/dht_contact_request.h` | `dht/shared/dht_contact_request.c` |
| `int dht_serialize_contact_request(const dht_contact_request_t*, uint8_t**, size_t*)` | `codec/contact_request_codec.c` | `dht/shared/dht_contact_request.h` | `dht/shared/dht_contact_request.c` |
| `int dht_deserialize_contact_request(const uint8_t*, size_t, dht_contact_request_t*)` | `codec/contact_request_codec.c` | `dht/shared/dht_contact_request.h` | `dht/shared/dht_contact_request.c` |
| `int dht_verify_contact_request(const dht_contact_request_t*)` | `codec/contact_request_codec.c` | `dht/shared/dht_contact_request.h` | `dht/shared/dht_contact_request.c` |

**NC-1b — the four sequences NC-1 left inline in I/O functions**, moved the
same way (operator decision 2026-09-30 Q2 = a; package NC-1b). Each is a new
function; the moved statements are unchanged, only parameter plumbing is new
(listed in the comment above each function). The I/O functions call them and
behave exactly as before (before/after vectors in
`tests/test_codec_extract_vectors.c`, `vec_nc1b_*`).

| Function | Defined in | Declared in | Moved from |
|----------|-----------|-------------|------------|
| `void dht_ack_value_encode(uint64_t timestamp, uint8_t value[8])` | `codec/offline_queue_codec.c` | `codec/offline_queue_codec.h` (new) | inline in `dht_publish_ack`, `dht/shared/dht_offline_queue.c` |
| `uint64_t dht_ack_value_decode(const uint8_t value[8])` | `codec/offline_queue_codec.c` | `codec/offline_queue_codec.h` | inline in `static ack_listen_callback`, `dht_offline_queue.c` (the 8-byte length check stays there) |
| `int dht_contactlist_blob_encode(uint64_t timestamp, uint64_t expiry, const uint8_t *encrypted_data, size_t encrypted_len, const uint8_t *signature, size_t sig_len, uint8_t **blob_out, size_t *blob_size_out)` | `codec/contactlist_codec.c` | `codec/contactlist_codec.h` | inline "Step 4" of `dht_contactlist_publish`, `dht/client/dht_contactlist.c`. The caller keeps ownership of `encrypted_data` |
| `int dht_contactlist_blob_parse(const uint8_t *blob, size_t blob_size, uint64_t *timestamp_out, uint64_t *expiry_out, const uint8_t **encrypted_out, uint32_t *encrypted_len_out)` | `codec/contactlist_codec.c` | `codec/contactlist_codec.h` | inline "Step 3" of `dht_contactlist_fetch`. `*encrypted_out` points into `blob`; timestamp/expiry outputs nullable; the embedded expiry is only logged (reads `time(NULL)` for that log line) |
| `int salt_agreement_build_packet(const char *my_fp, const char *contact_fp, const uint8_t salt[32], const uint8_t *my_kyber_pub, const uint8_t *contact_kyber_pub, const uint8_t *my_mlkem_pub, const uint8_t *contact_mlkem_pub, const uint8_t *my_dilithium_priv, uint8_t packet[PACKET_TOTAL_SIZE_V2], size_t *total_size_out)` | `codec/salt_agreement_codec.c` | `codec/salt_agreement_codec.h` | inline in `static salt_agreement_publish_internal`, `dht/shared/dht_salt_agreement.c` (the DHT key is still computed by the caller first). v2 only when both ML-KEM keys are non-NULL; randomized (KEM + ML-DSA) |
| `int dht_contact_request_signing_preimage(const dht_contact_request_t *request, uint8_t **out, size_t *len_out)` | `codec/contact_request_codec.c` | `codec/contact_request_codec.h` (new) | built inline TWICE: in `dht_verify_contact_request` (codec) and in `dht_send_contact_request` (`dht/shared/dht_contact_request.c`). The function carries the verify's salt condition `version >= 2`; the send path used `has_dht_salt`, which it sets exactly when it sets version 2 — equal for every request it builds |

**Macros moved:** `FP_BIN_SIZE`, `PACKET_VERSION_SIZE`, `PACKET_ENTRY_SIZE[_V2]`,
`PACKET_DATA_SIZE[_V2]`, `PACKET_TOTAL_SIZE[_V2]` → `codec/salt_agreement_codec.h`;
`DHT_OFFLINE_MAX_MESSAGES_PER_OUTBOX` (1000) → `codec/offline_queue_codec.c`.

**Two value_id derivations — deliberately separate (design §6.4 F6):**
`dht_fingerprint_to_value_id` = first 16 hex chars of the fingerprint read
big-endian (contact requests); `nodus_identity_value_id` = first 8 bytes of
node_id little-endian (every other record). Not merged into one helper.

**Compiled with:** the NC-1b functions live in codec files that every build
compiling the matching I/O file already compiles (`dht_lib`, the fuzz targets,
`tests/fuzz/build_wasm32.sh`); `test_len_wrap_32` compiles
`dht_contactlist.c` alone and resolves `dht_contactlist_blob_*` from
`libdna.so`. No build file changed.

---

## 15. Nodus Connect thin core (`web-wallet/connect/`, NC-2) + the client calls of the new DHT

**Not part of libdna.** The web thin core (Web Connect design rev 5 §1.4,
package NC-2) is a separate C library under `web-wallet/connect/`, compiled to
WebAssembly by `web-wallet/scripts/build-connect-wasm.sh` and natively by
`web-wallet/connect/tests/CMakeLists.txt`. It calls the §14 codec units,
`dna_api.c` and `dht/client/dna_profile.c` as-is. Full contracts: the header
`web-wallet/connect/nc_core.h`.

**Nodus client calls on the new DHT** (`nodus/include/nodus/nodus.h`; messages and codes in `nodus/docs/DHT.md`, section 9). Since 2026-12-22 these replace every earlier client call (`nodus_client_put`, `get`, `get_all`, `get_batch`, `get_batch_ex`, `cnt_batch`, `listen`, `unlisten`, the media calls, and `nodus_client_strict.h` with `get_strict`, `get_all_strict`, `get_owner`, `get_all_page`, `get_all_page_strict`, `get_all_page_strict_many`, `reply_value_shape`), which no longer exist:

| Function | Description |
|----------|-------------|
| `int nodus_client_dput(nodus_client_t *client, const kad_record_t *rec, int timeout_ms, nodus_dput_result_t *out)` | Store one signed record (`kad_record_sign` builds it). Returns 0 when an answer arrived, `NODUS_ERR_TIMEOUT`, `NODUS_ERR_PROTOCOL_ERROR`, a node error code (`out->node_error`) or -1 (nothing sent); every non-zero return leaves `outcome` COULD NOT. `out`: `outcome` (STORED / STALE / NOT_STORED / REFUSED / COULD_NOT), `stored_by`, `asked`, `reason`, `has_newer_seq`, `newer_seq`, `node_error`. COULD NOT is the zero value and means no answer; it is never read as STORED |
| `int nodus_client_dget(nodus_client_t *client, const nodus_dget_req_t *reqs, size_t n, uint64_t now, int timeout_ms, nodus_dget_result_t *out)` | Read `n` keys (1 to 8) in one frame; returns 0 when every get got an answer frame, `NODUS_ERR_TIMEOUT` when some got none, a node error code, or -1 (nothing sent); one `out[i]` per request, all initialised also on failure: `outcome` (FOUND / EMPTY / UNAVAILABLE / COULD_NOT), `usable`, `asked`, `reason`, `node_error`, `recs`, `count`, `expired`, `more`, `next`, `frame`. Records that are not authentic, not what was asked for, or ended by `now` are not returned as FOUND |
| `void nodus_dget_results_free(nodus_dget_result_t *out, size_t n)` | Free what `nodus_client_dget` filled in; safe on a zeroed array |
**Thin core library** (`web-wallet/connect/nc_core.h`):

| Function | Description |
|----------|-------------|
| `int nc_keys_from_words(const char *words, nc_keys_t *out)` / `void nc_keys_wipe(nc_keys_t*)` | Words → ML-DSA-87 identity, round-3 Kyber, ML-KEM-1024 (the app's derivation) |
| `int nc_addr_key(const nc_addr_t *a, nodus_key_t *key_out)`; `int nc_addr_profile(const char *fp, nc_addr_t *a)`, `nc_addr_contactlist`, `nc_addr_requests`, `nc_addr_salt`, `nc_addr_outbox`, `nc_addr_ack`, `nc_addr_group_owned`, `nc_addr_group_bucket` | Where a record lives: kind (OWNED / OPEN), 64-byte label (SHA3-512 of the strings in `nodus/docs/DHT.md` section 15) and writer. 0, or -1 for an argument that does not parse |
| `void nc_classify_get(int rc, const nodus_dget_result_t *r, nc_read_t *out)` | Pure: FOUND / EMPTY / UNREADABLE(why) from one `dget` answer; the best record by the selection rule becomes `out->value`. Only EMPTY and FOUND can open a write |
| `void nc_read_one(const nc_ctx_t*, const nc_addr_t*, nc_read_t*)` / `void nc_read_clear(nc_read_t*)` | One record at an address: one `dget`. OWNED: the owner's record; OPEN: the entry of `a->who` only |
| `int nc_read_owner_many(const nc_ctx_t*, const nc_addr_t *addrs, size_t n, nc_read_t *outs)` | `nc_read_one` for `n` ≤ `NC_READ_MANY_MAX` (8) addresses in ONE `dget` frame. `NC_OK` / `NC_ERR_ARG` |
| `void nc_read_open(const nc_ctx_t*, const nc_addr_t*, nc_page_fn fn, void *user, const nodus_key_t *after, nc_open_t *out)` | Read an OPEN key page by page (`more`, `next`), one STEP of at most `NC_READ_MAX_PAGES` (64) pages, continuing after the writer `after` (NULL = from the beginning); rows are borrowed inside the callback; a read cut short is UNREADABLE, never EMPTY. `out->more` is set when the end of the key was not reached (page bound, a page that could not be read, a cancel, a stop) and `out->next` (`has_next`) is the writer the next call continues after; with nothing read in the call it is `after`. An EMPTY first answer of a continuing call is the end of the key, not an empty key (`more` false). The caller keeps `next` between its checks (web: `src/connect/open-scan.js`) |
| `int nc_put(const nc_ctx_t*, const nc_addr_t*, const uint8_t *body, size_t body_len, uint64_t end, uint64_t base_seq, nc_put_t *res)` | One signed store under the own identity; sequence number = greater of the clock, `base_seq` + 1 and the highest this library signed for the key + 1; no STALE handling |
| `int nc_put_blind(const nc_ctx_t*, const nc_addr_t*, const uint8_t *body, size_t body_len, uint64_t end, nc_put_t *res)` | `nc_put` for a body that does not depend on what the key holds; on STALE reads the own record once and signs the same body again (at most one retry) |
| `int nc_withdraw(const nc_ctx_t*, const nc_addr_t*, bool *nothing, nc_put_t *res)` | Withdraw the own entry: an empty body with the same end, numbered above it; the record is read first. Unreadable → `NC_ERR_UNREADABLE`, nothing written |
| `int nc_fp_parse(const char *hex, nodus_key_t *out)` | 128 lowercase hex → `nodus_key_t`. 0 / -1 |
| `const char *nc_why_str(nc_why_t)` / `const char *nc_outcome_str(nc_outcome_t)` | names |
| `void nc_profile_read(const nc_ctx_t*, const char *fp, nc_read_t*, dna_unified_identity_t**, nc_peer_t*)` | R1 read + the app's record checks |
| `int nc_profile_publish(const nc_ctx_t*, const char *patch_json, nc_profile_result_t*)` | R1 update / Q1-gated create; stores the OWNED record `profile` with end "no end" when `ctx->named`, else `NC_LIFE_LIMIT_SEC` from now; STALE reads and signs again once |
| `int nc_request_build(const nc_keys_t*, const char *recipient_fp, const char *message, const uint8_t *salt, uint64_t now, uint8_t **out, size_t *out_len)` | R2 request bytes, signed over `dht_contact_request_signing_preimage` (NC-1b), checked with the codec's verify |
| `int nc_request_send(const nc_ctx_t*, const char *recipient_fp, const char *message, const uint8_t *salt, nc_put_t *put)` / `int nc_request_accept(const nc_ctx_t*, const char *requester_fp, const uint8_t *salt_or_null, nc_put_t *put)` / `int nc_request_cancel(const nc_ctx_t*, const char *recipient_fp, nc_put_t *put)` | R2 stores into the OPEN request box (ends 7 days from now): send, the app's ACCEPT, cancel (= withdraw: empty body, same end). `NC_OK` when STORED (a withdrawal also when nothing was there); `NC_ERR_NOT_STORED` (-5) when the node answered but not STORED |
| `int nc_requests_fetch(const nc_ctx_t*, nc_requests_t*)` / `int nc_requests_fetch_from(const nc_ctx_t*, const nodus_key_t *after, nc_requests_t*)` / `void nc_requests_clear(nc_requests_t*)` | R2 inbox: one step of the own request box (`nc_read_open`), from the beginning or after the writer `after`; `out->read.more` / `next` say where the next step goes on, `items` hold this step's requests only. The browser export `nc_requests_get(after_hex)` takes `""` or 128 lowercase hex (anything else is refused) and answers `next` (hex, `""`, or null at the end of the box); `nc_group_bucket_fetch(…, after_hex)` does the same for a day bucket |
| `int nc_salt_read(const nc_ctx_t*, const nc_peer_t*, nc_salt_read_t*)` / `void nc_salt_read_clear(nc_salt_read_t*)` | R3 read |
| `nc_salt_choice_t nc_salt_choose(const uint8_t *local, const uint8_t *dht, uint8_t chosen[32], bool *republish_wanted)` | R3 reconcile rule, pure |
| `int nc_salt_build(const nc_keys_t*, const nc_peer_t*, const uint8_t salt[32], uint8_t **out, size_t *out_len)` | R3 packet v1 via `salt_agreement_build_packet` (NC-1b), read back with the codec before it is returned |
| `int nc_salt_sync(const nc_ctx_t*, const nc_peer_t*, const uint8_t *local_or_null, nc_salt_sync_t*)` / `void nc_salt_sync_clear(nc_salt_sync_t*)` | R3 read + reconcile + gated publish: UNREADABLE / FOUND-without-usable-salt / EMPTY-for-a-restored-identity → WAIT, no write |
| `void nc_contactlist_read(const nc_ctx_t*, nc_contactlist_t*)` / `void nc_contactlist_clear(nc_contactlist_t*)` | R4 read: R0 (owner = own fp) + `dht_contactlist_blob_parse` + self-Seal decode + authorship + JSON parse; any record failure = UNREADABLE(bad_record) |
| `int nc_contactlist_build(const nc_keys_t*, const nc_contact_t*, size_t, uint64_t timestamp, uint8_t **out, size_t *out_len)` | R4 value as `dht_contactlist_publish` builds it (JSON, ML-DSA-87, self-Seal round-3, `dht_contactlist_blob_encode`), read back before it is returned |
| `int nc_contactlist_add(const nc_ctx_t*, const nc_contact_t *add, size_t n_add, nc_list_result_t*)` | R4 merge-only add into the list read in the same call; stored as the OWNED record `contactlist` (end "no end" when `ctx->named`, else `NC_LIFE_LIMIT_SEC`; `n_add` 0 allowed with `ctx->renew_list`); UNREADABLE / EMPTY-for-a-restored-identity → WAIT |
| `int nc_outbox_build(...)` / `int nc_outbox_publish(...)` | R5 day blob (2-recipient Seal, alg all-or-nothing); publish stores it as the OWNED record `nc_addr_outbox` ending 7 days from now |
| `int nc_outbox_fetch_day(const nc_ctx_t*, const nc_peer_t*, const uint8_t salt[32], uint64_t day, const uint8_t *skip_blob, nc_inbox_t*)` / `void nc_inbox_clear(nc_inbox_t*)` | R5 one bucket + authorship gate; `skip_blob` (nullable, 32 B) = the bucket's SHA3-256 already stored → not decoded (`unchanged`) |
| `int nc_outbox_fetch_days(const nc_ctx_t*, const nc_peer_t*, const uint8_t salt[32], const nc_outbox_day_req_t *days, size_t n, nc_inbox_t *outs, int *rcs)` | R5 up to 8 buckets of one peer: reads via `nc_read_owner_many`, then each day through `nc_outbox_fetch_day`'s own post-read code; `outs[i]` / `rcs[i]` = that day's single-call answer |
| `int nc_ack_publish(const nc_ctx_t*, const char *peer_fp, const uint8_t salt[NC_SALT_LEN], uint64_t ack_ts, nc_put_t *put)` / `void nc_ack_read(const nc_ctx_t*, const char *peer_fp, const uint8_t salt[NC_SALT_LEN], nc_read_t *raw, uint64_t *ack_ts)` | R5 ACK: the recipient's OWNED record, value exactly 8 bytes (`dht_ack_value_encode` / `_decode`, NC-1b); a watermark, not a list |
| `int nc_own_set(int named, const char *floor_dec, int renew_list)` | wasm export (`nc_wasm.c`): whether the account has a chain name, the lowest own-profile sequence number (decimal) and whether the list is to be renewed; no network, outside the operation bracket |
| `int nc_servers_parse(const char *json, nc_servers_t*, char *why, size_t why_len)` | embedded server list (`nodus-connect-servers` v1, `kind`-tagged entries) |

The WebAssembly exports (`nc_unlock`, `nc_profile_get`, `nc_outbox_send`, …)
are listed in `build-connect-wasm.sh` and documented in `web-wallet/connect/nc_wasm.c`
and `web-wallet/src/connect/core.js`.
