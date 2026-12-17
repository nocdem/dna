# P2P Architecture - Transport Layer

**Current Version:** Nodus v0.26.38, Messenger v0.11.36 | **Last Updated:** 2026-08-27 (header pass; body verified 2026-04-24)

## Overview

DNA Connect uses a DHT-only transport layer built on the Nodus client SDK. All messaging goes through the Nodus DHT network -- there are no direct peer-to-peer TCP connections between clients.

**Key properties:**
- DHT-only messaging via Spillway format (no direct P2P since v0.3.154)
- ICE/STUN/TURN removed for privacy (v0.4.61)
- Nodus-native presence tracking (v0.9.0+)
- Internal read thread for instant push delivery (v0.5.6 / v0.9.12)

## Transport Architecture

```
Flutter App (Dart)
    |
    v  FFI
DNA Engine (C)
    |
    v
messenger_transport.c  --  transport.c
    |
    v
nodus_ops.c / nodus_init.c
    |
    v
Nodus Client SDK (nodus_client.c)
    |
    |  Internal read thread (epoll_wait)
    |  Push notifications delivered instantly via callbacks
    |
    v  TCP 4001
Nodus Server Cluster
```

### Nodus Client SDK Internal Read Thread (v0.5.6+)

The Nodus client SDK runs an internal read thread that continuously reads the TCP connection for server-pushed notifications. This is a significant change from the previous model where a heartbeat thread polled every 60s.

**How it works:**
- The read thread starts automatically after `nodus_client_connect()` completes authentication
- It waits in `nodus_tcp_poll(tcp, 100)` (`read_thread_fn` in `nodus/src/client/nodus_client.c`): an `epoll_wait` bounded at 100 ms, so an idle thread sleeps in the kernel and wakes about ten times a second
- When a push notification arrives (value_changed, ch_ntf, offline messages), the read thread processes it immediately and invokes the registered callback
- `nodus_client_poll()` is now a no-op when the read thread is running (returns 0 immediately)
- The read thread stops on `nodus_client_close()` or `nodus_client_force_disconnect()`

**Thread safety:**
- `poll_mutex` -- read thread locks during `epoll_wait` to serialize TCP reads
- `send_mutex` -- protects TCP writes (send operations from any thread)
- `pending_mutex` -- protects pending request slot management
- `nodus_pending_t.ready` is `_Atomic bool` for cross-thread visibility between read thread and waiting callers

**Push notification types handled by read thread:**
- `value_changed` -- DHT key updates (new messages, profile changes, group updates)
- `ch_ntf` -- Channel post notifications
- Offline message delivery

**Battery impact:** Small. The read thread sleeps in the kernel between wakeups (no CPU spin), but its 100 ms bounded wait wakes it about ten times a second even when idle.

### Presence System (Nodus-native, v0.9.0+)

Presence is tracked server-side by Nodus. Connected clients are tracked automatically.

- Heartbeat sends a batch presence query via TCP every 60s (battery-optimized, v0.9.11+)
- Server responds with online/offline status for all queried fingerprints
- Status transitions fire C events (`DNA_EVENT_CONTACT_ONLINE`/`OFFLINE`) directly to Flutter
- No DHT PUT for presence -- purely server-side tracking with 45s TTL on remote entries
- Cross-node presence propagated via `p_sync` broadcast between Nodus servers (30s interval)

### DHT Offline Queue

Messages for offline recipients are stored in the DHT with 7-day TTL (Spillway format):

1. Sender encrypts message (Kyber1024 + AES-256-GCM), signs with Dilithium5
2. Message queued to recipient's DHT inbox key
3. Recipient receives message via push notification (if online) or fetches on next connect

With the internal read thread, push notifications for new offline messages arrive instantly -- no polling delay.

## Key Source Files

| File | Purpose |
|------|---------|
| `messenger/transport/transport.c` | Transport layer core (DHT bootstrap, offline queue) |
| `messenger/messenger_transport.c` | Messenger-transport integration |
| `messenger/dht/shared/nodus_ops.c` | Nodus singleton convenience wrappers |
| `messenger/dht/shared/nodus_init.c` | Nodus lifecycle, known_nodes TOFU cache, bootstrap order |
| `nodus/src/client/nodus_client.c` | Client SDK with internal read thread |
| `nodus/include/nodus/nodus.h` | Client SDK public API |

## Circuit Relay / VPN Mesh (Faz 1 + E2E)

Circuit relay enables peer-to-peer data forwarding through Nodus nodes, forming the foundation for VPN mesh networking.

**Architecture:**
- **Local bridge:** Two clients on the same Nodus node are connected directly via session bridging
- **Inter-node relay:** Clients on different Nodus nodes are connected via TCP 4002 forwarding

**Per-circuit E2E encryption:** circuits opened with `nodus_circuit_open_e2e()` are end-to-end encrypted between the two clients: the initiator Kyber1024-encapsulates to the peer's static Kyber public key (from its DHT profile), the ciphertext rides `circ_open`/`circ_inbound` opaquely through the relay, and both ends derive an AES-256-GCM session key via HKDF-SHA3-256 with a monotonic counter nonce (replay-protected). Relay servers cannot decrypt circuit payloads. Limitations: incoming circuits are **auto-accepted** (no consent hook yet), and E2E uses the peer's static key (no forward secrecy). Full spec: `nodus/docs/CIRCUIT_PROTOCOL.md`.

**Messenger integration status:** the C library and Flutter app do not use circuits yet — no engine module or FFI bindings exist. The SDK is infrastructure for future file transfer and voice/video calls.

**Protocol messages (TCP 4001 - client-facing):**
- `circ_open` — Request circuit to a target fingerprint
- `circ_data` — Send data over an established circuit
- `circ_close` — Tear down a circuit

**Protocol messages (TCP 4002 - inter-node):**
- `ri_open` — Open relay to a peer session on another Nodus node
- `ri_data` — Forward data between Nodus nodes
- `ri_close` — Close inter-node relay

**Source files:**
- `nodus/src/circuit/nodus_circuit.h` — Per-session circuit table
- `nodus/src/circuit/nodus_inter_circuit.h` — Inter-node circuit forwarding

## Kyber1024 Channel Encryption

The historical TCP 4003 channel design uses Kyber1024 key encapsulation after
Dilithium5 authentication. Its signed-Kyber-key exchange must not be read as
the current TCP 4001 node-session model; see "Transport encryption" below.
Channel availability and this separate protocol require their own verification.

## Transport Ports

| Port | Protocol | Purpose |
|------|----------|---------|
| UDP 4000 | Kademlia | Peer discovery (ping, find_node, put, get) |
| TCP 4001 | Client | Auth, DHT ops, listen, circuit relay |
| TCP 4002 | Inter-node | Replication, heartbeat, inter-node circuit forwarding |
| TCP 4003 | Channels | Dedicated channel traffic (PRIMARY/BACKUP) |
| TCP 4004 | Witness BFT | DNAC consensus (propose, prevote, precommit, commit) |

## Removed Components

| Component | Removed In | Reason |
|-----------|-----------|--------|
| Direct P2P TCP messaging | v0.3.154 | DHT-only for privacy |
| ICE/STUN/TURN | v0.4.61 | Avoid direct peer IP disclosure; DHT entry nodes still observe client IPs |
| OpenDHT-PQ | v0.8.0 | Replaced by Nodus |
| Manual `nodus_client_poll()` cycling | v0.5.6 | Replaced by internal read thread |

## Server Discovery & TOFU Key Cache (introduced v0.9.172)

Client bootstrap order: **known_nodes → config → hardcoded fallback**.

1. **`data_dir/known_nodes`** — persistent file with previously connected servers (IP, port, Dilithium fingerprint, Kyber PK hash, RTT). Populated automatically on successful connection.
2. **Config file** — `bootstrap_nodes=` in dna_config (merged, dedup)
3. **Hardcoded fallback** — 7 IPs compiled into `nodus_init.c` (last resort)

**Historical TOFU model (Trust On First Use):** the pre-migration description
cached a server Kyber-key hash after authentication and warned on a later change;
it described a Dilithium5-signed Kyber key in `AUTH_OK` since v0.10.10. Those
authentication details are superseded by the shared node-session contract below;
the discovery/cache order above is a separate claim and is not established by
that historical handshake description.

## Transport encryption (current node sessions)

TCP 4001 and inter-node 4002 sessions use the shared node-session module
`nodus_inter_session` and `cmt_p2p_secret`, with ML-KEM-1024 key agreement and
AES-256-GCM records. The client creates an initiator session for protocol 4001;
the server configures the same module for client 4001 and inter-node 4002.
The older `AUTH_OK` / signed-Kyber-key / `KEY_INIT` exchange is not the current
node-session handshake. See `nodus/README.md`, "Session Encryption", for the
current contract and source references. This describes session implementation,
not proof that a particular live node runs this build.

The pre-migration v0.10.10 transport description was: after authentication, the
server sent its Kyber1024 public key signed over `kyber_pk || challenge_nonce`;
the client verified that signature, encapsulated, and derived an AES-GCM channel.
That historical description does not govern the shared-session handshake.
