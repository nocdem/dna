# DNA Connect Function Reference

**Library version:** 0.11.36 (entries are updated in the same commit as signature changes — see `git log -- messenger/docs/functions/` for deltas)
**Last full audit sweep:** 2026-04-24 (triage via code-hit grep)
**Scope:** Public + static/internal function signatures, organized by module.

This directory provides a function-level reference for the DNA Connect codebase. Functions are grouped by subsystem.

> **Reading order:** start at `public-api.md` (the engine façade UI/FFI uses). Drop into subject files only when implementing a new feature in that subsystem.

> **Authoritative note:** file paths listed below are the current headers. When you update a function signature, update the corresponding `docs/functions/*.md` entry in the same commit.

---

## Quick Navigation

| Module | File | Description |
|--------|------|-------------|
| **Public API** | [public-api.md](public-api.md) | Main engine API (`dna_engine.h`) - all UI/FFI bindings |
| **DNA API** | [dna-api.md](dna-api.md) | Low-level cryptographic API (`dna_api.h`) |
| **Messenger** | [messenger.md](messenger.md) | Core messenger + message backup |
| **Cryptography** | [crypto.md](crypto.md) | Utils, KEM (Kyber), DSA (Dilithium), BIP39/BIP32 |
| **DHT** | [dht.md](dht.md) | Core, Shared, and Client DHT operations of the retired messenger on the old DHT; its section 15 lists the client calls `nodus_client_dput` / `nodus_client_dget` and the Connect core of the new DHT (the DHT itself: `nodus/docs/DHT.md`) |
| **Transport** | [transport.md](transport.md) | DHT transport layer (presence, offline queue) + the nodus network readiness layer `nodus_net_poll` (`nodus/src/net/nodus_net_poll.h`, net-layer package N1: readiness set, connect probe, socket shims, `NODUS_NET_IS_*` error classes) and the 4004 host io-seam fields it changed + the witness-free 4004 host `nodus_p2p_host` (`nodus/src/net/nodus_p2p_host.h`, net-layer package N3: config, socket host `nodus_p2p_io_*`, policy rows, `_init` / `_start` / `_poll` / poll steps / `_free`, accessors) |
| **Database** | [database.md](database.md) | SQLite databases (contacts, cache, profiles) |
| **Blockchain** | [blockchain.md](blockchain.md) | Multi-chain wallet (Cellframe, ETH, Solana, TRON) |
| **DNA Chain ledger** | [ledger.md](ledger.md) | Tagged state-root hashing (`shared/dnac/ledger_roots_v2.h`, in libdna) + the nodus witness treasury / genesis entries it covers + §25 light client packages 1-3 (`cmt_light_*`, `cmt_fraction.h`, the moved `cmt_time_*` helpers; §25.9 the client `cmt_light_client.h`, §25.10 the detector `cmt_light_detector.h`) + §26 the `dnac_light_block` RPC (server builder, client SDK `nodus_client_dnac_light_block` + codec, `NODUS_ERR_HEIGHT_TOO_HIGH`, the pinned provider `nodus_light_provider.h`, the node-wide limiter `nodus_witness_light_block_admit` / `_serve`) + the K25-10 attack lock (`cmt_light_client_attack_locked` / `_attack_clear`, the light store's attack records §25.6) + §24.8 the archive segment files (`nodus_seg_*`, the P-B1 hash source `nodus_seg_hash_src_t`) + §24.11 the portable segment-file layer `nodus_fs` (`nodus/src/storage/nodus_fs.h`, storage P-B4: POSIX = the former libc calls, the Windows arm, errno contract, UTF-8 paths, the Windows unlink-aside `NODUS_FS_ASIDE_TAG`, 64-bit `off_t`) and the Linux-only segment export file + §19 the witness IPC (`nodus_witness_ipc.h`) + §34 HF-10 (rule-set generation 7: the generation-7 client builders and their error codes -25 / -26 / -27, `_decode_ex`, the SYS v8 root and the new leaf hashes, the penalty `nodus_witness_v2_slash_*`, Z-32 / Z-22 / Z-04 at the node, the evidence pool `cmt_evpool_*` / `cmt_evr_*`, `dnac_light_evidence`, schema S21, the genesis vesting lock) + §35 the light storage node (node parts since nodus 0.27.2: the rows method `dnac_storage_rows` and its client calls, the fair admission on 4001, the proof service's switch, channel 0x74 and the reachability check, the eligibility / dial-list / holder rows of the 4004 host, the fetch client `nodus_seg_fetch_*`, `nodus_storage_assign` / `nodus_storage_db` / `nodus_span_fill`, and the `nodus-light storage` program; §24.12, the light hash list, is removed) + §37 the wallet node list (the kept light blocks, the strangers' byte limit and the share of one internet address, `dnac_node_addrs` with `nodus_p2p_host_node_addr`, the announcement of the browser entry, the client's `server_pins` / `nodus_client_dnac_state_proof_raw` / `nodus_client_dnac_node_addrs`, the provider memory, `nodus_light_root.h` and `nodus_state_check.h`) |
| **Nodus EVM** | [evm.md](evm.md) | EVM engine (`shared/evm/evm.h`, `evm_precompile.h`), node EVM runtime (`nodus_witness_rt_evm.h`), call wire codec (`shared/dnac/evm_call_wire.h`), envelope builder (`nodus_v2_evm.h`), S17 storage / log scan, apply-side EVM checks, client SDK `nodus_client_evm_*` |
| **Engine** | [engine.md](engine.md) | Internal engine implementation |
| **Calls** | [calls.md](calls.md) | PQ VoIP call subsystem (signaling, key agreement, FSM, orchestrator) |
| **Key Sizes** | [key-sizes.md](key-sizes.md) | Cryptographic key size reference |

---

## Module Overview

### 1. Public API ([public-api.md](public-api.md))
The main public API for DNA Connect. All UI/FFI bindings use these functions.
- Lifecycle management
- Identity management
- Contacts and contact requests
- Messaging (P2P + DHT)
- Groups (GEK encryption)
- Wallet (multi-chain)
- P2P & Presence
- Listeners (outbox, presence, delivery)
- Feed (DNA Board)
- Debug logging

### 2. DNA API ([dna-api.md](dna-api.md))
Low-level cryptographic API for message encryption/decryption.
- Context and buffer management
- Message encryption/decryption
- Signature operations
- GEK group messaging

### 3. Messenger ([messenger.md](messenger.md))
Core messenger functionality.
- Initialization and key generation
- Public key management
- Message operations and status
- Group management and GEK

### 4. Cryptography ([crypto.md](crypto.md))
All cryptographic primitives and utilities.
- AES-256-GCM, SHA3-512
- Kyber1024 KEM, Dilithium5 DSA
- Key encryption, seed storage
- Platform abstraction
- BIP39/BIP32 key derivation
- Internal Kyber and Dilithium implementations

### 5. DHT ([dht.md](dht.md))
Distributed Hash Table operations.
- Core context and operations
- Keyserver and name system
- Offline queue and watermarks
- Groups, profiles, and feeds
- Contact requests
- Message backup

### 6. Transport ([transport.md](transport.md))
DHT-based transport layer.
- Transport initialization
- DHT presence system
- Offline message queue
- Messenger transport integration
- Nodus network readiness layer (`nodus_net_poll`: epoll / Windows select, wake, connect probe, socket shims)
- Nodus witness-free 4004 host (`nodus_p2p_host`: policy rows, two-step start, poll steps, free, accessors)

### 7. Database ([database.md](database.md))
Local SQLite databases.
- Contacts database
- Profile manager and cache
- Keyserver cache
- Presence cache
- Group invitations
- Bootstrap cache

### 8. Blockchain ([blockchain.md](blockchain.md))
Multi-chain wallet operations.
- Common interface
- Cellframe (Dilithium PQ signatures)
- Ethereum (secp256k1)
- Solana (Ed25519)
- TRON (secp256k1)

### 9. Engine ([engine.md](engine.md))
Internal engine implementation.
- Task queue
- Worker threading
- Task handlers (identity, contacts, messaging, groups, wallet, P2P, feed)

### 10. Key Sizes ([key-sizes.md](key-sizes.md))
Quick reference for cryptographic algorithm sizes.
- Post-quantum (Kyber, Dilithium)
- Symmetric (AES-256-GCM)
- Hash functions (SHA3)
- Key derivation (BIP39)
- Classical (Ed25519, secp256k1)

### 11. Nodus EVM ([evm.md](evm.md))
The Ethereum (Prague) execution engine and its integration into the version-3 chain as the third domain. Engine and node runtime are nodus-only (standalone nodus build, non-Windows, `NODUS_EVM_ENABLED`); the call wire codec is pure C shared with `nodus-cli` and the web wallet.
- Engine public API (`shared/evm/evm.h`) and the precompile self-test (`evm_precompile.h`)
- Node EVM runtime: descriptor, hooks, §18 simulation, per-leg trie batch (`nodus_witness_rt_evm.h`)
- Call-head decoder, pairing rule, conflict keys, block gas share (`nodus_witness_runtime.h`)
- EVM / EVMFUND call bytes and canonical receipt codec (`shared/dnac/evm_call_wire.h`)
- `[CORE EVMFUND] + [EVM op]` envelope builder (`nodus/src/client/nodus_v2_evm.h`)
- Schema S17, `evm_logs` cursor scan, apply-side checks (VM-less dry run, price-0 judge, block facts), CORE EVM reserve
- Client SDK §18 read RPC (`nodus_client_evm_*`, `nodus_client_dnac_query_raw`)

---

## Usage Guidelines

**ALWAYS check these files when:**
- Writing new code that calls existing functions
- Modifying existing function signatures
- Debugging issues (to understand available APIs)
- Adding new features (to find relevant functions)

**ALWAYS update these files when:**
- Adding new functions (public or internal)
- Changing function signatures
- Removing functions
- Adding new header files

**Format:** Each function entry follows table format:
```
| `return_type function_name(params)` | Brief one-line description |
```
