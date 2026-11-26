# Nodus Circuit Protocol (VPN Mesh — Faz 1 + E2E)

**Scope checked 2026-11-13:** Cumulative circuit reference, including original Faz 1
history and later KEM/keyed APIs. The compatibility `nodus_circuit_open_e2e()`
wrapper uses round-3 Kyber1024; the algorithm-aware API also supports ML-KEM-1024.
Session-hop encryption is a separate shared-session contract; see
[../README.md](../README.md). No current live reachability or liveness test is
claimed by this documentation pass. DNA Connect integration plans below are
historical under the [EOL decision](../../docs/plans/decisions/2026-10-01-dna-connect-eol.md).
**Introduced:** Nodus v0.10.0 (foundation); per-circuit E2E layer added in
v0.10.2–v0.10.5 (commits `d474ba24`, `436f2b5b`, `37e813c9`)
**Scope:** Peer-to-peer circuit relay through the Nodus cluster. Two authenticated
Nodus clients (DNA Connect users) establish a bidirectional stream through one or
two Nodus servers. Foundation for future file transfer, VoIP, and bulk-data
infrastructure.

---

## 1. Overview

A **circuit** is a bidirectional byte stream tunneled between two Nodus clients
(source user and target user) via the Nodus cluster. It reuses the existing
authenticated TCP 4001 (client) and TCP 4002 (inter-node) transports — no new
ports, no new auth.

Circuits are addressed per-session by a 64-bit `cid`. The initiating client
chooses its own `cid`; the remote client receives a server-assigned `cid` in an
inbound push. Each side uses its own `cid` to tag outbound data frames.

**Faz 1 targets:**
- File transfer (chunked over `circ_data`).
- VoIP signalling (control channel only; media in Faz 2).
- General bulk-data tunnelling between authenticated peers.

**Shipped after the original Faz 1 scope:**
- **Per-circuit E2E encryption.** `nodus_circuit_open_e2e()` Kyber1024-encapsulates
  to the peer's Kyber public key; both ends derive an AES-256-GCM session key.
  Relay servers forward the ciphertext opaquely (see § 3.3). Circuits opened via
  plain `nodus_circuit_open()` remain cleartext at the relay.

**Still NOT:**
- Onion-routed (no per-hop Kyber wrapping — both servers learn `(src_fp, dst_fp)`).
- Forward-secret (E2E encapsulates to the peer's *static* Kyber key from its
  profile; compromise of that key exposes past circuit traffic).
- Offline-capable (peer offline → immediate error, no queuing).
- Rate-limited per-circuit (no token bucket yet).

---

## 2. Architecture

Routing is chosen automatically by the originating Nodus server from the target
user's presence: `nodus_presence_is_online(dst_fp, &peer_idx)`.

### 2.1 Cross-nodus (3 hops — default)

```
  User1                 Nodus A                 Nodus B                 User2
   │                      │                        │                      │
   │──circ_open(cid=C1,──▶│                        │                      │
   │    fp=User2)         │                        │                      │
   │   (TCP 4001)         │──ri_open(ups=U1,──────▶│                      │
   │                      │    src=User1,dst=User2)│                      │
   │                      │       (TCP 4002)       │──circ_inbound(cid=C2,▶
   │                      │                        │    fp=User1)         │
   │                      │                        │   (TCP 4001)         │
   │                      │◀──ri_open_ok(ups=U1,───│                      │
   │                      │      dns=D1)           │                      │
   │◀──circ_open_ok(C1)───│                        │                      │
   │                      │                        │                      │
   │═══circ_data(C1,d)═══▶│═══ri_data(D1,d)═══════▶│═══circ_data(C2,d)═══▶│
   │◀══circ_data(C1,d)════│◀══ri_data(U1,d)════════│◀══circ_data(C2,d)════│
   │                      │                        │                      │
   │──circ_close(C1)─────▶│──ri_close(D1)─────────▶│──circ_close(C2)─────▶│
```

- `U1` / `D1` live in each node's global inter-node circuit table
  (`nodus_inter_circuit_table_t`).
- `C1` / `C2` live in each user-session's per-session circuit table
  (`nodus_circuit_table_t`).
- Each side addresses the other by **the peer's `cid`**. When Nodus A sends
  `ri_data`, it writes the cid Nodus B expects (`D1`). When Nodus B sends
  `ri_data` back, it writes `U1`.

### 2.2 Same-nodus (2 hops — local bridge)

```
  User1                     Nodus A                     User2
   │                          │                           │
   │──circ_open(cid=C1,──────▶│                           │
   │    fp=User2)             │                           │
   │   (TCP 4001)             │──circ_inbound(cid=C2,────▶│
   │                          │    fp=User1)              │
   │◀──circ_open_ok(C1)───────│   (TCP 4001)              │
   │                          │                           │
   │═══circ_data(C1,d)═══════▶│═══circ_data(C2,d)════════▶│
   │◀══circ_data(C1,d)════════│◀══circ_data(C2,d)═════════│
   │                          │                           │
   │──circ_close(C1)─────────▶│──circ_close(C2)──────────▶│
```

- No inter-node circuit; the server copies frames directly between the two
  TCP 4001 sessions.
- Each session's entry has `is_local_bridge=true`, `bridge_peer_sess`,
  `bridge_peer_cid` pointing at the other user.

---

## 3. Wire Protocol

All circuit messages ride the existing CBOR-framed Nodus wire format:
7-byte header (`magic=0x4E44`, `version=0x01`, `length=u32`) followed by a CBOR
map `{y, t, q, tok?, a}` where `y ∈ {'q','r','e'}`, `t` is a txn-id, `q` is the
method string, `tok` is the 32-byte session token (where required), and `a` is
the method-specific argument map.

### 3.1 Client ↔ Nodus (TCP 4001, Tier 2)

Encoders live in `nodus/src/protocol/nodus_tier2.c`; decoder populates
`nodus_tier2_msg_t::circ_*` fields.

| Method | Dir | Query/Resp | `a` arguments | Notes |
|--------|-----|------------|----------------|-------|
| `circ_open` | C→N | query | `{ cid: u64, fp: bytes(64), ect?: bytes(1568), alg?: 1 }` | `fp` = target peer fingerprint. `cid` = client's own session-unique id. `ect` = optional per-circuit KEM ciphertext used by the E2E open APIs; `alg:1` selects ML-KEM-1024, otherwise round-3 Kyber1024. |
| `circ_open_ok` | N→C | response | `{ cid: u64 }` | Echoes client's `cid`. |
| `circ_open_err` | N→C | error | `{ cid: u64, code: int }` | `code` ∈ `NODUS_ERR_{CIRCUIT_LIMIT,PEER_OFFLINE,…}`. |
| `circ_inbound` | N→C | query (push) | `{ cid: u64, fp: bytes(64), ect?: bytes(1568), alg?: 1 }` | `cid` = server-assigned id on target's session. `fp` = originator. `ect` relayed opaquely from the originator's `circ_open`. Delivered only to a registered inbound handler after local acceptance checks. |
| `circ_data` | C↔N | query (no resp) | `{ cid: u64, d: bytes }` | `d` ≤ 64 KiB. Fire-and-forget. |
| `circ_close` | C↔N | query (no resp) | `{ cid: u64 }` | Idempotent. |

Client → Nodus calls require `tok=session_token`. Nodus → Client pushes carry no
token. `circ_data` / `circ_close` are explicitly fire-and-forget — no `_ok`
response frame, the server simply forwards.

### 3.2 Inter-node (TCP 4002)

Inter-node TCP 4002 is already Dilithium5-mutually-authed at connect time. The
circuit messages add no extra signing. Encoders live in the same
`nodus_tier2.c`; decoder populates `nodus_tier2_msg_t::ri_*` fields.

| Method | Dir | Query/Resp | `a` arguments | Notes |
|--------|-----|------------|----------------|-------|
| `ri_open` | A→B | query | `{ ups: u64, src: bytes(64), dst: bytes(64), ect?: bytes(1568), alg?: 1 }` | `ups` = A's upstream circuit id. `ect` relayed opaquely (E2E onion layer — neither server can decrypt it). |
| `ri_open_ok` | B→A | response | `{ ups: u64, dns: u64 }` | `dns` = B's downstream circuit id. |
| `ri_open_err` | B→A | error | `{ ups: u64, code: int }` | Target session missing → `PEER_OFFLINE`. |
| `ri_data` | A↔B | query (no resp) | `{ cid: u64, d: bytes }` | `cid` = the id the *receiver* stored as `our_cid`. |
| `ri_close` | A↔B | query (no resp) | `{ cid: u64 }` | Idempotent. |

### 3.3 Per-circuit E2E encryption (onion layer)

When a circuit is opened with `nodus_circuit_open_e2e()`:

1. The initiator Kyber1024-encapsulates to the **peer's static Kyber public key**
   (obtained out-of-band, e.g. from the peer's DHT profile), producing
   `(e2e_ct, e2e_ss)`. `e2e_ct` rides the `circ_open` as the `ect` field.
2. Every relay hop (`handle_t2_circ_open` → `ri_open` → `circ_inbound` in
   `nodus_server.c`) forwards `ect` **opaquely** — servers cannot decapsulate it.
3. The target decapsulates `ect` with its Kyber secret key on `circ_inbound`.
4. Both ends derive the session key with the shared channel-crypto KDF
   (`nodus_channel_crypto_init`, `src/crypto/nodus_channel_crypto.h`):
   `key = HKDF-SHA3-256(salt = nc ‖ ns, ikm = e2e_ss, info = "nodus-channel-v1")`
   where the nonces are **deterministic**: `nc` = first 32 bytes of the
   initiator's fingerprint, `ns` = first 32 bytes of the target's fingerprint
   (`nodus_client.c` — both sides compute the same values, no extra round-trip).
5. Each `circ_data` payload is then AES-256-GCM encrypted:
   `[12-byte nonce ‖ ciphertext ‖ 16-byte tag]` (+28 bytes overhead), with a
   monotonic counter nonce and minimum-expected-counter replay check on receive
   (correct over TCP's ordered delivery; a UDP transport would need
   window-based replay protection instead).

   **Nonce layout + direction separation (C1, v0.18.12).** The 12-byte GCM nonce
   is `[counter u64 LE (bytes 0-7)] ‖ [role (byte 8)] ‖ [0x00 ×3]`. Both ends of a
   channel derive the SAME AES key and each encrypts from `tx_counter=0`, so
   without a direction marker the two directions reused every (key, nonce) — a
   two-time pad plus GHASH key exposure. The role byte is the nonce's fixed
   field: `0x01` = initiator (dialed/opened), `0x02` = responder
   (accepted/attached), per NIST SP 800-38D §8.2.1 ("no two distinct devices
   shall share the same fixed field"). Values are non-zero because `0x00` is what
   a legacy peer emits. The role MUST be a static per-callsite constant, never
   derived by comparing fingerprints (a self-connection would collapse both ends
   to the same role). The nonce is transmitted, so the scheme is
   **self-describing**: a legacy peer decrypts a role-tagged frame fine and vice
   versa — no flag day, no coordinated cutover.

   **Reflection guard.** A receiver rejects any frame whose role byte equals its
   OWN role — a node never legitimately receives a frame it could have sent.
   Without it, an on-path attacker could reflect a node's own ciphertext back and
   it would authenticate (shared key) and dispatch as peer-origin, and its
   counter would advance the replay window against the real peer. The check runs
   on the plaintext wire nonce before any GCM work (denying a decrypt CPU-DoS).
   Residual: legacy↔legacy (both `0x00`) is unguarded until both ends upgrade; an
   upgraded node is guarded even against a legacy peer. The replay window is
   tracked per role, so the two directions cannot advance each other's baseline.
6. **AEAD completeness (v0.18.10).** On an `e2e_active` circuit **every**
   inbound `circ_data` frame must authenticate: the receive path decrypts any
   frame of `len >= NODUS_CHANNEL_OVERHEAD` (28 B — note a 28-byte frame is a
   valid *empty-plaintext* AEAD frame and is delivered as 0 bytes), and
   **fail-closed drops** anything shorter, plus any decrypt failure or
   allocation failure. A frame is never delivered raw/unauthenticated on an
   encrypted circuit. (Previously the gate was `len > 28`, so a ≤28-byte frame
   bypassed AEAD entirely and reached the application unauthenticated with
   `rx_counter` untouched — i.e. indefinitely replayable.) The **non-e2e**
   passthrough is unchanged and remains length-agnostic: plain circuits
   legitimately carry raw bytes of any length. The same rule applies to the
   client↔server / inter-node tunnel receive path (`nodus_tcp.c`), where a
   short frame previously reached the post-auth method dispatcher.

For a recognized E2E ciphertext (`has_e2e_ct`), if the target has no matching
local KEM key or decapsulation fails, the client frees the allocated slot,
attempts to send `circ_close`, and returns before
calling the inbound handler. It never leaves that requested-E2E circuit available
for plaintext replies. A client with no inbound handler, or a full circuit table,
also refuses the circuit.

**Algorithm-aware E2E:** `nodus_circuit_open_e2e_alg(..., peer_pk, peer_alg, ...)`
selects ML-KEM-1024 for `peer_alg == 1`, otherwise round-3 Kyber1024. The existing
`nodus_circuit_open_e2e()` wrapper passes 0. Encoders emit `alg:1` only for ML-KEM;
relay branches forward `ect` and its algorithm tag, and the receiving client
selects its matching local key. This per-circuit choice is separate from the
ML-KEM-only shared-session handshake on transport hops.

**Historical test-coverage record:** this section records prior E2E reachability
checks; neither path was rerun live during the 2026-11-13 documentation audit.
`tests/test_circuit_live.c` covers same-nodus E2E; `tests/test_circuit_cross_live.c`
covers cross-nodus E2E (v0.18.7) — the Kyber1024 handshake + AES-256-GCM
round-trip surviving inter-node `ri_open`/`ri_data` forwarding of the opaque
`ect`, both directions, plus close propagation. This is a **reachability**
proof (the encrypted path works between two servers); it is NOT a **liveness**
proof — latency/jitter behaviour under real network loss is unmeasured and
must be characterised (e.g. `tc netem`) before the circuit is relied on for
real-time media.

---

## 4. State Machines

### 4.1 Same-nodus bridge

```
  (User1 sess)                          (User2 sess)
  ────────────                          ────────────
  IDLE                                  IDLE
    │ circ_open(C1, User2_fp)            │
    ▼                                    │
  ALLOC local_bridge slot C1 ──────────▶ ALLOC local_bridge slot C2
    │                                    │  (bridge_peer_sess = User1 sess,
    │                                    │   bridge_peer_cid = C1)
    │     ◀── circ_inbound(C2, User1_fp)─┤
  OPEN  ◀── circ_open_ok(C1) ────────────┤
    │                                    │
    │ circ_data(C1,d) ───────────────────▶ circ_data(C2,d)  (forwarded)
    │ circ_data(C1,d) ◀──────────────────── circ_data(C2,d) (forwarded)
    │                                    │
    │ circ_close(C1) ─────────────────────▶ circ_close(C2)
  FREED                                  FREED
```

### 4.2 Cross-nodus

Originator side (Nodus A, User1's session):

```
  IDLE
    │ circ_open(C1, User2_fp)
    ▼
  presence lookup → peer_idx=B
    │
    ▼
  ALLOC inter-circuit U1 on A (is_originator=true, pending_open=true,
                               local_sess=User1, local_cid=C1,
                               client_txn_id=txn)
    │
    │ send ri_open(ups=U1, src=User1, dst=User2) on TCP 4002 to B
    ▼
  WAIT_OPEN_OK ──── ri_open_err ─────▶ circ_open_err(C1, code) → FREE U1, C1
    │
    │ ri_open_ok(ups=U1, dns=D1)
    ▼
  RECORD peer_cid=D1, clear pending_open; send circ_open_ok(C1) to User1
    │
  OPEN
    │ circ_data(C1,d)  → ri_data(D1,d) to B
    │ ri_data(U1,d)    → circ_data(C1,d) to User1
    │
    │ circ_close(C1) | ri_close(U1) | session drop
    ▼
  FREE U1, FREE C1
```

Target side (Nodus B, User2's session):

```
  listens on TCP 4002 from A
    │ ri_open(ups=U1, src=User1, dst=User2)
    ▼
  find_session_by_fp(User2) → User2 sess (or NOT_FOUND → ri_open_err PEER_OFFLINE)
    │
    ▼
  ALLOC inter-circuit D1 on B (is_originator=false, peer_cid=U1, peer_conn=A,
                               local_sess=User2, local_cid=C2)
  ALLOC session circuit C2 on User2 sess (inter=D1)
    │
    │ send ri_open_ok(ups=U1, dns=D1) on TCP 4002 to A
    │ send circ_inbound(C2, User1_fp) to User2 on TCP 4001
    ▼
  OPEN
    │ circ_data(C2,d) → ri_data(U1,d) to A
    │ ri_data(D1,d)   → circ_data(C2,d) to User2
    │
    │ circ_close | ri_close | session drop
    ▼
  FREE D1, FREE C2
```

---

## 5. Constants

Declared in `nodus/include/nodus/nodus_types.h`:

| Constant | Value | Meaning |
|----------|-------|---------|
| `NODUS_MAX_CIRCUITS_PER_SESSION` | `16` | Hard cap on concurrent circuits per TCP 4001 session. |
| `NODUS_MAX_CIRCUIT_PAYLOAD` | `65536` (64 KiB) | Max `d` bytes per `circ_data` / `ri_data` frame. |
| `NODUS_INTER_CIRCUITS_MAX` | `256` | Hard cap on concurrent inter-node circuits this server participates in (originator+target combined). |

Client SDK mirror: `NODUS_CLIENT_MAX_CIRCUITS` in `nodus/include/nodus/nodus.h`.

---

## 6. Error Codes

Declared in `nodus/include/nodus/nodus_types.h`:

| Code | Name | Meaning |
|------|------|---------|
| 16 | `NODUS_ERR_CIRCUIT_LIMIT` | Per-session or server-wide circuit table full. |
| 17 | `NODUS_ERR_CIRCUIT_NOT_FOUND` | `cid` does not refer to a live circuit. |
| 18 | `NODUS_ERR_PEER_OFFLINE` | Target peer not connected to any cluster member. |
| 19 | `NODUS_ERR_CIRCUIT_CLOSED` | Peer tore down the circuit (reported on data after close). |

Returned inside `circ_open_err.code` (client-visible) or `ri_open_err.code`
(inter-node only).

---

## 7. Client SDK API

Declared in `nodus/include/nodus/nodus.h`; implemented in
`nodus/src/client/nodus_client.c`.

```c
int  nodus_circuit_open(nodus_client_t *client, const nodus_key_t *peer_fp,
                        nodus_circuit_data_cb  on_data,
                        nodus_circuit_close_cb on_close,
                        void *user,
                        nodus_circuit_handle_t **out);

int  nodus_circuit_open_e2e(nodus_client_t *client, const nodus_key_t *peer_fp,
                            const uint8_t *peer_kyber_pk,
                            nodus_circuit_data_cb  on_data,
                            nodus_circuit_close_cb on_close,
                            void *user,
                            nodus_circuit_handle_t **out);

int  nodus_circuit_open_keyed(nodus_client_t *client, const nodus_key_t *peer_fp,
                              const uint8_t k_call[32],
                              nodus_circuit_data_cb  on_data,
                              nodus_circuit_close_cb on_close,
                              void *user,
                              nodus_circuit_handle_t **out);

int  nodus_circuit_attach_keyed(nodus_circuit_handle_t *h,
                                const nodus_key_t *caller_fp,
                                const uint8_t k_call[32],
                                nodus_circuit_data_cb  on_data,
                                nodus_circuit_close_cb on_close,
                                void *user);

void nodus_circuit_set_inbound_cb(nodus_client_t *client,
                                  nodus_circuit_inbound_cb cb, void *user);

int  nodus_circuit_attach(nodus_circuit_handle_t *h,
                          nodus_circuit_data_cb  on_data,
                          nodus_circuit_close_cb on_close,
                          void *user);

int  nodus_circuit_send(nodus_circuit_handle_t *h,
                        const uint8_t *data, size_t len);

int  nodus_circuit_close(nodus_circuit_handle_t *h);
```

- `nodus_circuit_open` — allocate a client-side circuit handle, send `circ_open`,
  resolve on `circ_open_ok` / `circ_open_err`. **No E2E** — payload is cleartext
  at the relay unless the application encrypts it itself.
- `nodus_circuit_open_e2e` — same as above but Kyber1024-encapsulates to
  `peer_kyber_pk` and sends the ciphertext as `ect`; all `circ_data` payloads on
  the handle are transparently AES-256-GCM encrypted/decrypted (see § 3.3).
- `nodus_circuit_open_keyed` / `nodus_circuit_attach_keyed` — E2E using an
  **externally-agreed 32-byte `K_call`** (from PQ VoIP call signaling, Faz A)
  instead of an in-circuit Kyber handshake. A plain `circ_open` is sent (no
  `ect`); both ends derive the identical channel key from `K_call` +
  `(caller_fp, callee_fp)` via `nodus_channel_crypto_init`, so `circ_data` is
  transparently AES-256-GCM. This is the media substrate for VoIP Faz B (media
  keyed by the call's agreed secret). No new wire format; relay stays blind.
- `nodus_circuit_set_inbound_cb` — install the process-wide callback invoked when
  an incoming `circ_inbound` arrives; callback receives an unattached handle.
- `nodus_circuit_attach` — bind data/close callbacks to an inbound handle (must
  be called before the first `circ_data` is delivered).
- `nodus_circuit_send` — enqueue a `circ_data` frame (≤ `NODUS_MAX_CIRCUIT_PAYLOAD`).
- `nodus_circuit_close` — send `circ_close` and free the handle.

Handles are statically allocated inside `nodus_client_t::circuits[]`
(`NODUS_CLIENT_MAX_CIRCUITS` slots).

---

## 8. Threat Model & Faz 1 Limitations

Faz 1 is an **infrastructure preview** intended for authenticated clients on a
trusted Nodus cluster. Known limitations:

- **E2E is opt-in.** Circuits opened via `nodus_circuit_open_e2e` are end-to-end
  encrypted (Kyber1024 + AES-256-GCM, § 3.3) and the relay sees only ciphertext.
  Circuits opened via plain `nodus_circuit_open` carry cleartext payloads at the
  relay. The historical v0.10.2 hop layer used Kyber1024 channel encryption
  (commits `b0881f1a`, `3e858320`). Current TCP 4001 and inter-node TCP 4002 use the
  shared-session handshake: ML-KEM-1024, tagged ML-DSA-87 authentication, and
  AES-256-GCM. The circuit's optional E2E layer remains a separate payload layer.
- **No forward secrecy.** E2E encapsulates to the peer's long-lived static Kyber
  key; compromising it retroactively exposes recorded circuit traffic. Per-circuit
  ephemeral keys are future work.
- **No onion mixing.** The originating Nodus server learns
  `(src_fp, dst_fp)`; the target server learns the same. No per-hop wrapping.
- **Liveness unmeasured.** Both E2E paths are reachability-tested (§ 3.3), but
  latency/jitter under real network loss is not characterised — the circuit is
  not yet proven fit for real-time media.
- **Auto-accept for handler-registered clients.** A client that registered a
  circuit-inbound handler auto-accepts incoming circuits — the application has
  no hook to reject a specific circuit before data flows (only
  `nodus_circuit_close` after). A client with **no** handler default-denies:
  since v0.18.7 it never allocates a slot and immediately returns `circ_close`
  to the originator (closes the slot-exhaustion / black-hole vector). A
  pre-data accept/reject handshake for handler-registered clients is future
  work (Faz 2).
- **No offline queueing.** If `presence_is_online(dst_fp)` returns false, the
  originator gets `circ_open_err(PEER_OFFLINE)` immediately.
- **Trust cluster membership.** Routing assumes the cluster's
  `nodus_presence_is_online` / inter-node TCP 4002 topology is honest.
- **No rate limits.** A malicious client can saturate `NODUS_MAX_CIRCUITS_PER_SESSION`
  and send 64 KiB frames as fast as the server loop will forward them. Global
  `NODUS_INTER_CIRCUITS_MAX` is the only backstop.
- **No replay/ordering guarantees beyond TCP.** `circ_data` is fire-and-forget;
  delivery order is TCP's, but no per-circuit sequence number is enforced.
- **Peer addressing trusts the fingerprint.** No per-circuit identity handshake
  between User1 and User2 — applications must verify the far-end fingerprint at
  the payload layer.

---

## 9. Faz 2 Roadmap

- ~~**Kyber1024 E2E crypto.**~~ **DONE** (v0.10.2–v0.10.5) — per-circuit
  client↔client encryption, § 3.3. Remaining crypto work: per-hop ML-KEM
  wrapping (true onion, so each Nodus server learns only its immediate
  neighbours) and per-circuit **ephemeral** keys for forward secrecy.
- **3-hop configurable routing.** Client-selectable path through N Nodus
  servers (not just 1 or 2).
- **DNA Connect Flutter integration.** Dart FFI bindings over
  `nodus_circuit_*`, wired into file-transfer and call-signalling UI.
- **Offline-peer queueing.** Short-lived DHT hints so `circ_open` can resolve
  when the target comes online.
- **Accept / reject UX.** Pre-data accept handshake so the target client can
  decline based on peer identity, circuit purpose, etc.
- **Per-circuit rate limits.** Token-bucket on bytes/sec per circuit + global
  fairness across circuits on one session.
- **UDP / QUIC fast path.** Lossy-tolerant transport mode for VoIP media.

---

## 10. Source Map

| Concern | File(s) |
|---------|---------|
| Wire protocol encode/decode | `nodus/src/protocol/nodus_tier2.{h,c}` |
| Per-session circuit table | `nodus/src/circuit/nodus_circuit.{h,c}` |
| Global inter-node circuit table | `nodus/src/circuit/nodus_inter_circuit.{h,c}` |
| Server dispatch (circ_*, ri_*) | `nodus/src/server/nodus_server.c` (`handle_t2_circ_*`, `handle_inter_ri_*`) |
| Client SDK | `nodus/src/client/nodus_client.c`, `nodus/include/nodus/nodus.h` |
| Constants / error codes | `nodus/include/nodus/nodus_types.h` |
